"""Completed command records retain native outputs and own no durable authority."""

from contextlib import ExitStack, closing
from pathlib import Path

import pytest

from bundleInspector.core.report_context import provision_dashboard_join_context
from bundleInspector.reporter import package_html, package_output, package_sarif, redaction
from bundleInspector.reporter.dashboard_reporter import DashboardReporter
from bundleInspector.reporter.json_reporter import JSONReporter
from bundleInspector.reporter.package_html_data import HTMLRecordSource
from bundleInspector.reporter.package_html_index import HTMLIndex
from bundleInspector.reporter.prepared_snapshot import secret_group_refs
from bundleInspector.reporter.record_source import _FinalizedRecordSource
from bundleInspector.reporter.sarif_reporter import SARIFReporter
from bundleInspector.storage.atomic import atomic_publish_text_chunks
from bundleInspector.storage.models import FindingSourceProtectionInterval, Report
from bundleInspector.storage.report_record_spool import ReportRecordSpool, SpoolIntegrityError
from tests.test_reporter.test_renderer_streaming import _report


def _raw_report():
    report = _report(3)
    template = report.findings.pop()
    for ordinal, raw in enumerate(("demo-first-secret-endz", "demo-other-secret-endz", "demo-first-secret-endz")):
        finding = template.model_copy(deep=True)
        finding.id = f"secret-{ordinal}"
        finding.value_type = "fixture_token"
        finding.extracted_value = raw
        finding.masked_value = None
        finding.evidence.snippet = raw
        finding.source_protection_intervals = (FindingSourceProtectionInterval(
            file_hash=finding.evidence.file_hash,
            codepoint_start=ordinal * 4, codepoint_end=ordinal * 4 + 2,
        ),)
        report.findings.append(finding)
    report.findings[1].id = report.findings[0].id
    report.assets.append(report.assets[0].model_copy(deep=True))
    provision_dashboard_join_context(report)
    return report


def _source(report, directory, resources):
    def spool():
        return resources.enter_context(ReportRecordSpool(directory, max_bytes=64 * 1024 * 1024))

    raw = redaction._sanitizer_core_model_snapshot(report, Report)
    provisional = spool()
    projected, _ = redaction._project_report_snapshot(
        raw, visible_chars=4, public=False, include_raw_assets=False,
        honor_existing_mask=False, recordwise_redaction=True, source_reader=None,
        _record_sink=redaction._ReportProjectionSink(provisional),
    )
    final = redaction._finalize_spooled_report(projected, spool())
    provisional.close()
    return _FinalizedRecordSource(final, secret_group_refs=secret_group_refs(report)), final


def _renderer(kind):
    if kind == "json":
        return JSONReporter(recordwise_redaction=True), package_output.iter_record_json
    if kind == "sarif":
        return SARIFReporter(recordwise_redaction=True), package_sarif.iter_record_sarif
    locale = kind.removeprefix("html-")
    return DashboardReporter(locale=locale, recordwise_redaction=True), (
        lambda source: package_html.iter_record_html(source, locale=locale)
    )


@pytest.mark.parametrize("kind", ["json", "sarif", "html-en", "html-ko"])
@pytest.mark.parametrize("empty", [False, True])
def test_completed_records_match_native_reporter_without_resanitizing(tmp_path, monkeypatch, kind, empty):
    report = Report(id="empty", job_id="job") if empty else _raw_report()
    reporter, render = _renderer(kind)
    expected = reporter.generate(report)
    before = report.model_dump()
    with ExitStack() as resources:
        source, final = _source(report, tmp_path, resources)
        assert final._spool.closed is False
        assert all(getattr(source.header(), name) == [] for name in source.counts)

        def forbidden(*_args, **_kwargs):
            pytest.fail("record renderer reran report sanitization")

        monkeypatch.setattr(redaction, "sanitize_report_copy", forbidden)
        monkeypatch.setattr(redaction, "_sanitizer_core_model_snapshot", forbidden)
        actual = "".join(render(source))
        assert actual == expected
        assert ("demo-first-secret-endz" in actual) is not empty
        assert ("demo-other-secret-endz" in actual) is not empty
        assert report.model_dump() == before
    assert final._spool.closed


def test_raw_secret_groups_survive_equal_masks_and_duplicate_occurrences(tmp_path):
    report = _raw_report()
    with ExitStack() as resources:
        source, _ = _source(report, tmp_path, resources)
        secrets = list(source.records("findings"))[3:]
        assert len({finding.extracted_value for finding in secrets}) == 2
        assert all(redaction._has_finding_redaction_proof(finding) for finding in secrets)
        assert [finding.source_protection_intervals[0].codepoint_start for finding in secrets] == [0, 4, 8]
        with HTMLIndex() as index:
            indexed = HTMLRecordSource.from_records(source, index)
            view = package_html._view_model(indexed, "en")
            index.finish()
            first, second, duplicate = (view["fragments"][str(index)] for index in (3, 4, 5))
            assert first["group_id"] == duplicate["group_id"] != second["group_id"]
            assert first["group_occurrence_count"] == duplicate["group_occurrence_count"] == 2
            assert second["group_occurrence_count"] == 1
            assert indexed.analysis_ref is not None
        header = source.header()
        header.warnings.append("consumer mutation")
        assert "consumer mutation" not in source.header().warnings
        assert source.header().source_redaction_authority is None


@pytest.mark.parametrize("kind", ["sarif", "html-en"])
def test_early_close_releases_index_but_caller_keeps_spool(tmp_path, monkeypatch, kind):
    report = _raw_report()
    _, render = _renderer(kind)
    with ExitStack() as resources:
        source, final = _source(report, tmp_path, resources)
        roots = []
        create = package_sarif.tempfile.mkdtemp

        def tracked(*args, **kwargs):
            kwargs["dir"] = tmp_path
            path = Path(create(*args, **kwargs))
            roots.append(path)
            return str(path)

        monkeypatch.setattr(package_sarif.tempfile, "mkdtemp", tracked)
        unused = render(source)
        unused.close()
        assert roots == []
        chunks = render(source)
        next(chunks)
        assert roots and all(path.is_dir() for path in roots)
        chunks.close()
        assert all(not path.exists() for path in roots)
        assert final._spool.closed is False
        source.validate()
    assert final._spool.closed


@pytest.mark.parametrize("kind", ["json", "sarif", "html-en"])
def test_closed_source_aborts_atomic_output_and_preserves_previous_file(tmp_path, kind):
    _, render = _renderer(kind)
    output = tmp_path / "previous.out"
    output.write_text("previous", encoding="utf-8")
    with ExitStack() as resources:
        source, final = _source(_raw_report(), tmp_path, resources)
        chunks = render(source)
        first = next(chunks)
        final._spool.close()

        def changed():
            with closing(chunks):
                yield first
                yield from chunks

        with closing(changed()) as parts, pytest.raises(SpoolIntegrityError):
            atomic_publish_text_chunks(output, parts)
    assert output.read_text(encoding="utf-8") == "previous"
