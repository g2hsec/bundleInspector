"""Native fallback renderers validate deferred evidence within one command."""

import pytest

from bundleInspector.core.report_finalizer import finalize_report
from bundleInspector.core.security import mask_sensitive_value
from bundleInspector.reporter import source_session
from bundleInspector.reporter.dashboard_reporter import DashboardReporter
from bundleInspector.reporter.json_reporter import JSONReporter
from bundleInspector.reporter.sarif_reporter import SARIFReporter
from bundleInspector.storage.artifact_store import ArtifactStore
from bundleInspector.storage.report_source_reader import ReportSourceReader
from bundleInspector.storage.source_reference import SourceReference
from tests.test_storage.test_source_redaction_authority_v2_recipes import (
    _actual_secret_report,
    _escaped_report,
    _template_report,
)


def _reporter(kind, **kwargs):
    reporter_type = {"json": JSONReporter, "sarif": SARIFReporter, "html": DashboardReporter}[kind]
    return reporter_type(recordwise_redaction=True, **kwargs)


async def _defer(report, store):
    references = []
    for asset in report.assets:
        await store.store_js(asset.content, asset.url)
        references.append(SourceReference.from_asset(asset))
        asset.content = b""
    return ReportSourceReader(report, store, source_references=references)


def _grouped_report():
    first = _escaped_report()[2]
    second = _actual_secret_report(
        r'const key = "\x41KIAZYXWVUTSRQPONMLK";',
        report_id="second-secret", expected_secret="AKIAZYXWVUTSRQPONMLK",
    )[2]
    third = _template_report()[2]
    first.assets.extend(second.assets + third.assets)
    first.findings.extend(second.findings + third.findings)
    # Dropping the middle finding changes both the replacement set and the
    # dashboard grouping indexes. A filtered renderer must recompute both.
    first.findings[0].metadata["neighbor_note"] = second.findings[0].extracted_value
    for index, finding in enumerate(first.findings):
        finding.id = f"secret-{index}"
    finalize_report(first)
    first.compute_summary()
    return first


@pytest.mark.parametrize("kind", ["json", "sarif", "html"])
@pytest.mark.parametrize("policy", ["default", "visible", "custom-mask", "filtered"])
async def test_native_fallback_preserves_source_snippets_policy_and_filtered_groups(
    tmp_path, kind, policy,
):
    raw = _grouped_report()
    if policy == "custom-mask":
        for finding in raw.findings:
            finding.masked_value = mask_sensitive_value(
                finding.extracted_value, visible_start=1, visible_end=1,
            )
    deferred = raw.model_copy(deep=True)
    reader = await _defer(deferred, ArtifactStore(tmp_path))
    reporter = _reporter(kind, secret_visible_chars=2 if policy == "visible" else 4)
    if policy == "filtered":
        raw.findings = [raw.findings[0], raw.findings[2]]
    expected = reporter.generate(raw)

    with source_session.report_source_session():
        assert source_session.register_report_sources(deferred, reader)
        if policy == "filtered":
            projected = deferred.model_copy(deep=True)
            projected.findings = [projected.findings[0], projected.findings[2]]
            assert source_session.share_report_sources(deferred, projected)
        else:
            projected = deferred
        before = projected.model_dump()
        assert reporter.generate(projected) == expected
        assert "".join(reporter.iter_generate(projected)) == expected
        assert projected.model_dump() == before
        assert reader._cache is None
    assert source_session.report_source_reader(projected) is None
    assert all(asset.content == b"" for asset in deferred.assets)


@pytest.mark.parametrize("kind", ["json", "sarif", "html"])
async def test_source_loss_during_native_fallback_preserves_previous_output(tmp_path, monkeypatch, kind):
    report = _escaped_report()[2]
    store = ArtifactStore(tmp_path / "store")
    reader = await _defer(report, store)
    output = tmp_path / "report.out"
    output.write_text("previous complete output", encoding="utf-8")
    with source_session.report_source_session():
        assert source_session.register_report_sources(report, reader)
        monkeypatch.setattr(store, "get_js_exact_sync", lambda *_args: None)
        await _reporter(kind).write(report, output)
    assert output.read_text(encoding="utf-8") == _reporter(kind).generate(report)
    assert reader._cache is None


@pytest.mark.parametrize("kind", ["json", "sarif", "html"])
def test_custom_reporter_subclasses_do_not_consume_command_source_context(monkeypatch, kind):
    reporter_type = type(_reporter(kind))

    class CustomReporter(reporter_type):
        pass

    def forbidden(_report):
        raise AssertionError("custom reporter consulted command source context")

    monkeypatch.setattr(source_session, "checked_report_sources", forbidden)
    CustomReporter().generate(_escaped_report()[2])
