"""A committed native sanitizer result can serve unchanged native outputs."""

import gc
import weakref

import pytest

from bundleInspector.core.report_context import dashboard_join_references
from bundleInspector.core.report_finalizer import finalize_report, finalize_report_for_output
from bundleInspector.reporter import prepared_snapshot as snapshots
from bundleInspector.reporter import redaction
from bundleInspector.reporter.dashboard_reporter import DashboardReporter
from bundleInspector.reporter.json_reporter import JSONReporter
from bundleInspector.reporter.sarif_reporter import SARIFReporter
from bundleInspector.storage.finding_store import FindingStore, supports_report_source_reader
from bundleInspector.storage.models import CompletenessIssue, CompletenessStatus, Confidence, Report
from tests.test_reporter.test_renderer_streaming import _report


def _ready_report():
    report = _report()
    # Equal secret values must retain one dashboard group after the originals
    # have been masked. A raw-free reconstruction cannot recover this equality.
    duplicate = report.findings[-1].model_copy(deep=True)
    duplicate.id = "same-secret"
    report.findings.append(duplicate)
    finalize_report(report)
    report.compute_summary()
    assert dashboard_join_references(report) is not None
    return report


def _observe_redaction(monkeypatch):
    calls = []
    original = redaction._secret_replacements

    def observe(*args, **kwargs):
        calls.append(True)
        return original(*args, **kwargs)

    monkeypatch.setattr(redaction, "_secret_replacements", observe)
    return calls


@pytest.mark.parametrize("kind", ["json", "sarif", "html-en", "html-ko"])
async def test_native_store_then_renderer_reuses_exact_sanitized_output(tmp_path, monkeypatch, kind):
    report = _ready_report()
    reporter = (
        JSONReporter(recordwise_redaction=True) if kind == "json"
        else SARIFReporter(recordwise_redaction=True) if kind == "sarif"
        else DashboardReporter(locale=kind.split("-")[1], recordwise_redaction=True)
    )
    expected = reporter.generate(report)
    before = report.model_dump()
    calls = _observe_redaction(monkeypatch)
    await FindingStore(tmp_path, stream_reports=True).store_report(report)
    # The production publication paths recompute summary after persistence.
    report.compute_summary()
    assert calls == [True]
    assert reporter.generate(report) == expected
    assert "".join(reporter.iter_generate(report)) == expected
    assert calls == [True]
    assert report.model_dump() == before


@pytest.mark.parametrize("change", [
    "report", "finding", "asset", "completeness", "join", "authority", "proof",
])
async def test_mutation_invalidates_whole_report_generation(tmp_path, monkeypatch, change):
    report = _ready_report()
    await FindingStore(tmp_path, stream_reports=True).store_report(report)
    if change == "report":
        report.warnings.append("changed")
    elif change == "finding":
        report.findings[0].metadata["added"] = report.findings[-1].extracted_value
    elif change == "asset":
        report.assets[0].content += b"new bytes"
    elif change == "completeness":
        report.completeness.status = CompletenessStatus.PARTIAL
    elif change == "join":
        report.dashboard_join_context = None
    elif change == "authority":
        # Even a valid authority revision is part of the raw generation.
        stored = await FindingStore(tmp_path).get_report(report.id)
        report.source_redaction_authority = stored.source_redaction_authority
        if report.source_redaction_authority is None:
            report.job_id = "different-job"
    else:
        report.findings[-1].__dict__[snapshots._PROOF_FIELD] = b"external assertion"
    calls = _observe_redaction(monkeypatch)
    assert snapshots.prepared_report_copy(report, renderer="json", visible_chars=4) is None
    output = JSONReporter().generate(report)
    assert calls == [True]
    assert report.findings[-1].extracted_value in output


@pytest.mark.parametrize("kind", ["copy", "external", "custom-mask", "custom-reporter", "raw", "visible"])
async def test_incompatible_policies_and_external_models_use_existing_sanitizer(
    tmp_path, monkeypatch, kind,
):
    report = _ready_report()
    if kind == "custom-mask":
        report.findings[-1].masked_value = redaction.mask_sensitive_value(
            report.findings[-1].extracted_value, visible_start=1, visible_end=1,
        )
    await FindingStore(tmp_path, stream_reports=True).store_report(report)
    if kind == "copy":
        report = report.model_copy(deep=True)
    elif kind == "external":
        report = Report.model_validate_json(report.model_dump_json())
    if kind == "custom-reporter":
        class CustomJSON(JSONReporter):
            pass
        reporter = CustomJSON()
    else:
        reporter = JSONReporter(
            include_raw=kind == "raw", secret_visible_chars=2 if kind == "visible" else 4,
        )
    calls = _observe_redaction(monkeypatch)
    reporter.generate(report)
    assert calls == ([] if kind == "custom-mask" else [True])


async def test_default_native_masks_are_equivalent_and_locale_copies_are_independent(tmp_path):
    report = _ready_report()
    for finding in report.findings[-2:]:
        finding.masked_value = redaction.mask_sensitive_value(
            finding.extracted_value, visible_start=4, visible_end=4,
        )
    await FindingStore(tmp_path, stream_reports=True).store_report(report)
    english = snapshots.prepared_report_copy(report, renderer="html", visible_chars=4, locale="en")
    korean = snapshots.prepared_report_copy(report, renderer="html", visible_chars=4, locale="ko")
    assert english is not None and korean is not None
    assert english.projection_key != korean.projection_key
    assert english.secret_groups == korean.secret_groups
    assert english.secret_groups[len(report.findings) - 1] == english.secret_groups[len(report.findings) - 2]
    assert all(asset.content == b"" and asset.sourcemap_content is None for asset in english.report.assets)
    english.report.findings[0].metadata["private mutation"] = "value"
    assert "private mutation" not in korean.report.findings[0].metadata
    again = snapshots.prepared_report_copy(report, renderer="html", visible_chars=4, locale="en")
    assert "private mutation" not in again.report.findings[0].metadata


async def test_revision_change_and_failed_commit_do_not_grant_reuse(tmp_path, monkeypatch):
    report = _ready_report()
    await FindingStore(tmp_path, stream_reports=True).store_report(report)
    monkeypatch.setattr(redaction, "_REDACTION_PROFILE_VERSION", redaction._REDACTION_PROFILE_VERSION + 1)
    assert snapshots.prepared_report_copy(report, renderer="json", visible_chars=4) is None
    other = _ready_report()
    store = FindingStore(tmp_path / "failed", stream_reports=True)

    def fail(*_args):
        raise OSError("simulated commit failure")

    monkeypatch.setattr(store, "_commit_report", fail)
    with pytest.raises(OSError):
        await store.store_report(other)
    assert snapshots.prepared_report_copy(other, renderer="json", visible_chars=4) is None


async def test_prepared_generation_does_not_keep_raw_owner_alive(tmp_path):
    report = _ready_report()
    await FindingStore(tmp_path, stream_reports=True).store_report(report)
    identity = id(report)
    reference = weakref.ref(report)
    assert identity in snapshots._GENERATIONS
    del report
    gc.collect()
    assert reference() is None and identity not in snapshots._GENERATIONS


def test_fingerprint_never_calls_unknown_hooks_or_whole_model_dump(monkeypatch):
    class Unknown:
        def __str__(self):
            raise AssertionError("unknown string hook was invoked")

        def __repr__(self):
            raise AssertionError("unknown representation hook was invoked")

    report = _ready_report()

    def forbidden(*_args, **_kwargs):
        raise AssertionError("whole report dump was invoked")

    monkeypatch.setattr(Report, "model_dump", forbidden)
    assert snapshots._fingerprint(report) is not None
    report.config["unknown"] = Unknown()
    assert snapshots._fingerprint(report) is None


def test_source_reader_capability_rejects_custom_store_methods(tmp_path, monkeypatch):
    store = FindingStore(tmp_path)
    assert supports_report_source_reader(store)

    class CustomStore(FindingStore):
        pass

    assert not supports_report_source_reader(CustomStore(tmp_path))
    original = FindingStore.store_report
    monkeypatch.setattr(store, "store_report", original.__get__(store, FindingStore))
    assert not supports_report_source_reader(store)
    monkeypatch.delattr(store, "store_report")

    async def replacement(self, report):
        return await original(self, report)

    monkeypatch.setattr(FindingStore, "store_report", replacement)
    assert not supports_report_source_reader(store)


async def test_prepared_generation_query_does_not_copy_or_relax_policy(tmp_path, monkeypatch):
    report = _ready_report()
    copied = report.model_copy(deep=True)
    await FindingStore(tmp_path, stream_reports=True).store_report(report)

    def forbidden(*_args, **_kwargs):
        pytest.fail("availability checks must not allocate a Report copy")

    monkeypatch.setattr(Report, "model_copy", forbidden)
    assert snapshots.has_prepared_generation(report)
    assert snapshots.has_prepared_generation(report, renderer="html")
    assert not snapshots.has_prepared_generation(copied)
    assert not snapshots.has_prepared_generation(report, visible_chars=2)
    assert not snapshots.has_prepared_generation(report, include_raw_assets=True)
    assert not snapshots.has_prepared_generation(report, renderer="custom")
    report.warnings.append("changed")
    assert not snapshots.has_prepared_generation(report)
    assert id(report) not in snapshots._GENERATIONS


@pytest.mark.parametrize("finding_index", [0, -1])
async def test_stale_projected_finding_proof_does_not_disable_native_generation(
    tmp_path, monkeypatch, finding_index,
):
    report = _ready_report()
    finding = report.findings[finding_index]
    redaction._mark_finding_redaction_proof(finding)
    finding.id += "-projected"
    finalize_report(report)
    report.compute_summary()
    assert not redaction._has_finding_redaction_proof(finding)
    expected = JSONReporter().generate(report)
    calls = _observe_redaction(monkeypatch)
    await FindingStore(tmp_path, stream_reports=True).store_report(report)
    assert snapshots.has_prepared_generation(report)
    assert JSONReporter().generate(report) == expected
    assert calls == [True]
    finding.__dict__[snapshots._PROOF_FIELD] = b"changed after publication"
    assert not snapshots.has_prepared_generation(report)


@pytest.mark.parametrize("kind", ["plain", "vendor", "entropy", "pem", "download", "collector"])
def test_repeated_output_finalization_stabilizes_after_first_refresh(kind):
    report = _report()
    secret = report.findings[-1]
    if kind == "vendor":
        secret.evidence.file_url = "https://example.test/jquery.min.js"
    elif kind == "entropy":
        secret.value_type = "potential_secret"
        secret.confidence = Confidence.LOW
        secret.tags = ["entropy", "entropy-no-context"]
        secret.metadata["downgrade_reason"] = "no_secret_context"
    elif kind == "pem":
        secret.value_type = "private_key"
        secret.evidence.snippet = "-----BEGIN PRIVATE KEY-----"
    elif kind == "download":
        report.findings[0].extracted_value = "/download?filePath=example.pdf"
        report.findings[0].evidence.snippet = 'fetch(url).then(response => response.blob())'
    elif kind == "collector":
        report.completeness.status = CompletenessStatus.PARTIAL
        report.completeness.issues = [CompletenessIssue(
            code="static_http_terminal", stage="crawl", retryable=False, affected_count=2,
            message="Crawl phase 'static' lost coverage because one or more requests were terminally rejected",
            details={"phase": "static", "failure_count": 2, "status_codes": [404, 403]},
        )]
    finalize_report(report)
    report.compute_summary()
    first = snapshots._fingerprint(report)
    original = report.model_dump()
    finalize_report_for_output(report)
    second = snapshots._fingerprint(report)
    finalize_report_for_output(report)
    third = snapshots._fingerprint(report)
    assert report.model_dump() == original
    assert second == third and third is not None
    if kind in {"vendor", "entropy", "pem"}:
        # Classifier key reinsertion changes serialized metadata ordering once.
        assert first != second
