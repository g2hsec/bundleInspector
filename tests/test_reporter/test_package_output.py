"""Native package JSON keeps authenticated V1 presentation without full arrays."""

from __future__ import annotations

import asyncio
import json
from dataclasses import replace

import pytest

from bundleInspector.core.report_context import provision_dashboard_join_context
from bundleInspector.reporter import package_output, redaction
from bundleInspector.reporter.json_reporter import JSONReporter
from bundleInspector.storage.artifact_store import ArtifactStore
from bundleInspector.storage.atomic import _lock_path, atomic_publish_text_chunks, atomic_write_text
from bundleInspector.storage.finding_store import (
    FindingStore,
    read_authenticated_report_snapshot,
    report_transaction_path,
)
from bundleInspector.storage.job_repository import JobAccessError, JobRepository
from bundleInspector.storage.models import (
    CompletenessIssue,
    CompletenessStatus,
    Report,
    ReportSummary,
    RiskTier,
)
from bundleInspector.storage.report_package import (
    AuthenticatedReportPackageV2,
    ReportPackageIntegrityError,
    is_report_package_payload,
)
from bundleInspector.storage.staged_report_payload import StagedReportPayload
from tests.fixtures.fake_secrets import FAKE_STRIPE_LIVE
from tests.test_reporter.test_json_streaming import _report as _rich_report
from tests.test_reporter.test_stored_output import _tree
from tests.test_storage.test_source_redaction_authority_v2_recipes import _escaped_report


def _report(kind="rich"):
    if kind == "source":
        report = _escaped_report()[2]
    elif kind == "empty":
        report = Report(id="empty")
    else:
        report = _rich_report()
        report.findings[0].value_type = "api_endpoint"
        report.findings[0].risk_tier = RiskTier.P1
        report.findings[0].metadata["request_contract"] = {
            "method": "POST", "url": "/fixture/0",
            "auth": {"scheme": "bearer", "in": "header", "header": "Authorization"},
            "headers": {"Authorization": FAKE_STRIPE_LIVE},
        }
    report.id = "package-report"
    report.job_id = "package-job"
    report.warnings = ["ordinary " * 3000]
    report.completeness.status = CompletenessStatus.PARTIAL
    report.completeness.issues = [CompletenessIssue(
        code="fixture_partial", stage="parse", message="Preserved partial coverage",
        retryable=True, affected_count=1,
    )]
    report.summary = ReportSummary(total_findings=999, findings_by_category={"stale": 999})
    provision_dashboard_join_context(report)
    return report


async def _commit(tmp_path, monkeypatch, *, kind="rich", package=True):
    cache = tmp_path / "cache"
    report = _report(kind)
    JobRepository(cache).register_owner(report.job_id, "local")
    job_path = cache / report.job_id
    store = FindingStore(job_path, stream_reports=True)
    await store.store_report(report)
    decoded = await store.get_report(report.id)
    assert decoded is not None
    assert decoded.summary.total_findings == 999
    if package:
        prepare = StagedReportPayload.prepare.__func__

        def force_package(cls, directory, chunks, *, max_bytes):
            return prepare(cls, directory, chunks, max_bytes=8192)

        # Only the staging threshold is reduced. Native HEAD/read limits and
        # recovery prepare_bytes retain their production values.
        with monkeypatch.context() as forcing:
            forcing.setattr(StagedReportPayload, "prepare", classmethod(force_package))
            await FindingStore(
                job_path, stream_reports=True, report_package_max_bytes=2 * 1024 * 1024,
            ).store_report(report)
        native = read_authenticated_report_snapshot(
            job_path, report.id, expected_job_id=report.job_id, existing_only=True,
        )
        assert native is not None and is_report_package_payload(native.payload)
    return cache, report, decoded


@pytest.mark.parametrize("kind", ["rich", "source", "empty"])
@pytest.mark.parametrize("indent", [None, 2])
async def test_package_json_matches_authenticated_v1_presentation(
    tmp_path, monkeypatch, kind, indent,
):
    cache, report, decoded = await _commit(tmp_path, monkeypatch, kind=kind)
    expected = JSONReporter(indent=indent).generate(decoded)
    before = _tree(cache)
    snapshot = await package_output.load_stored_package(cache, report.job_id, report.id)
    assert snapshot is not None and snapshot.sequence == 2
    actual = "".join(package_output.iter_package_json(snapshot, indent=indent))
    assert actual == expected
    payload = json.loads(actual)
    assert payload["summary"]["total_findings"] == len(report.findings)
    assert "stale" not in payload["summary"]["findings_by_category"]
    assert payload["completeness"]["status"] == "partial"
    assert payload["completeness"]["retryable"] is True
    assert payload["completeness"]["is_complete"] is False
    assert not {"dashboard_join_context", "source_redaction_authority", "_redaction_profile_version"} & payload.keys()
    assert all("dashboard_join_context" not in finding for finding in payload["findings"])
    assert all("content" not in asset and "sourcemap_content" not in asset for asset in payload["assets"])
    if kind == "rich":
        assert FAKE_STRIPE_LIVE in actual
        finding = payload["findings"][0]
        assert finding["evidence"]["file_url"] == "https://example.test/src.ts"
        assert finding["metadata"]["normalized_evidence"]["file_url"] == "https://example.test/app.js"
        assert finding["metadata"]["request_contract"]["method"] == "POST"
    assert _tree(cache) == before


async def test_package_json_never_reconstructs_arrays_or_resanitizes(tmp_path, monkeypatch):
    cache, report, decoded = await _commit(tmp_path, monkeypatch)
    expected = JSONReporter().generate(decoded)
    original_validate = Report.model_validate.__func__
    headers = []

    def header_only(cls, data, *args, **kwargs):
        assert all(data.get(kind, []) == [] for kind in (
            "assets", "findings", "correlations", "clusters",
        ))
        headers.append(True)
        return original_validate(cls, data, *args, **kwargs)

    def forbidden(*_args, **_kwargs):
        pytest.fail("package JSON reconstructed a Report or entered an analysis/redaction writer")

    monkeypatch.setattr(Report, "model_validate", classmethod(header_only))
    monkeypatch.setattr(AuthenticatedReportPackageV2, "reconstruct_payload", forbidden)
    monkeypatch.setattr(redaction, "sanitize_report_copy", forbidden)
    monkeypatch.setattr(ArtifactStore, "__init__", forbidden)
    monkeypatch.setattr(FindingStore, "__init__", forbidden)
    snapshot = await package_output.load_stored_package(cache, report.job_id)
    assert "".join(package_output.iter_package_json(snapshot)) == expected
    assert headers == [True]


async def test_authenticated_v1_selects_the_unchanged_legacy_path(tmp_path, monkeypatch):
    cache, report, _decoded = await _commit(tmp_path, monkeypatch, package=False)
    before = _tree(cache)
    assert await package_output.load_stored_package(cache, report.job_id) is None
    assert _tree(cache) == before


async def test_owner_is_rechecked_after_package_snapshot_read(tmp_path, monkeypatch):
    cache, report, _decoded = await _commit(tmp_path, monkeypatch)
    original = package_output.read_authenticated_report_snapshot

    def changed_owner(*args, **kwargs):
        result = original(*args, **kwargs)
        atomic_write_text(cache / report.job_id / ".owner", "other")
        return result

    monkeypatch.setattr(package_output, "read_authenticated_report_snapshot", changed_owner)
    with pytest.raises(JobAccessError):
        await package_output.load_stored_package(cache, report.job_id)


@pytest.mark.parametrize("missing", ["cache", "read-lock"])
async def test_package_load_does_not_provision_missing_state(tmp_path, monkeypatch, missing):
    if missing == "cache":
        cache = tmp_path / "absent-cache"
        with pytest.raises(FileNotFoundError):
            await package_output.load_stored_package(cache, "package-job")
        assert not cache.exists()
    else:
        cache, report, _decoded = await _commit(tmp_path, monkeypatch)
        lock = _lock_path(report_transaction_path(cache / report.job_id))
        lock.unlink()
        before = _tree(cache)
        with pytest.raises(FileNotFoundError, match="read-lock state"):
            await package_output.load_stored_package(cache, report.job_id)
        assert _tree(cache) == before and not lock.exists()


async def test_latest_change_does_not_replace_the_selected_package_generation(tmp_path, monkeypatch):
    cache, report, decoded = await _commit(tmp_path, monkeypatch)
    expected = JSONReporter().generate(decoded)
    original = package_output.read_authenticated_report_snapshot
    selected = []
    replacement = report.model_copy(deep=True)
    replacement.warnings.append("later valid generation")
    writer = FindingStore(cache / report.job_id, stream_reports=True)

    def replace_after_read(*args, **kwargs):
        result = original(*args, **kwargs)
        selected.append(result.head)
        asyncio.run(writer.store_report(replacement))
        return result

    monkeypatch.setattr(package_output, "read_authenticated_report_snapshot", replace_after_read)
    snapshot = await package_output.load_stored_package(cache, report.job_id)
    assert snapshot.sequence == selected[0].sequence == 2
    assert snapshot.report_revision == selected[0].content_sha256
    assert "".join(package_output.iter_package_json(snapshot)) == expected


async def test_unissued_snapshot_copy_cannot_bypass_the_loader(tmp_path, monkeypatch):
    cache, report, _decoded = await _commit(tmp_path, monkeypatch)
    snapshot = await package_output.load_stored_package(cache, report.job_id)
    with pytest.raises(ValueError, match="snapshot is unavailable"):
        package_output.iter_package_json(replace(snapshot))


@pytest.mark.parametrize("mutation", ["manifest", "reader", "pins"])
async def test_issued_snapshot_contents_cannot_be_replaced(tmp_path, monkeypatch, mutation):
    cache, report, _decoded = await _commit(tmp_path, monkeypatch)
    snapshot = await package_output.load_stored_package(cache, report.job_id)
    if mutation == "manifest":
        object.__setattr__(snapshot.package.manifest, "logical_size_bytes", 1)
    elif mutation == "reader":
        object.__setattr__(snapshot, "package", replace(snapshot.package))
    else:
        object.__setattr__(snapshot.package, "_file_identities", {})
    with pytest.raises(ValueError, match="changed after admission"):
        package_output.iter_package_json(snapshot)


async def test_late_snapshot_mutation_rejects_atomic_output(tmp_path, monkeypatch):
    cache, report, _decoded = await _commit(tmp_path, monkeypatch)
    snapshot = await package_output.load_stored_package(cache, report.job_id)
    chunks = package_output.iter_package_json(snapshot)
    first = next(chunks)
    object.__setattr__(snapshot.package.manifest, "logical_size_bytes", 1)
    output = tmp_path / "report.json"
    output.write_bytes(b"previous complete output")

    def changed():
        yield first
        yield from chunks

    with pytest.raises(ValueError, match="changed after admission"):
        atomic_publish_text_chunks(output, changed())
    assert output.read_bytes() == b"previous complete output"


async def test_changed_page_during_output_preserves_previous_destination(tmp_path, monkeypatch):
    cache, report, _decoded = await _commit(tmp_path, monkeypatch)
    snapshot = await package_output.load_stored_package(cache, report.job_id)
    chunks = package_output.iter_package_json(snapshot)
    page = next(snapshot.package._root.glob("findings-*.json"))
    page.write_bytes(b"changed page")
    output = tmp_path / "report.json"
    output.write_bytes(b"previous complete output")
    with pytest.raises(ReportPackageIntegrityError):
        atomic_publish_text_chunks(output, chunks)
    assert output.read_bytes() == b"previous complete output"
    assert not list(tmp_path.glob(".report.json.*"))


async def test_page_tamper_never_falls_back_to_a_legacy_projection(tmp_path, monkeypatch):
    cache, report, _decoded = await _commit(tmp_path, monkeypatch)
    snapshot = await package_output.load_stored_package(cache, report.job_id)
    page = next(snapshot.package._root.glob("metadata-*.json"))
    page.write_bytes(b"changed metadata")
    with pytest.raises(ReportPackageIntegrityError):
        package_output.iter_package_json(snapshot)


async def test_expected_commit_requires_all_authenticated_head_fields(tmp_path, monkeypatch):
    cache, report, _decoded = await _commit(tmp_path, monkeypatch)
    head = read_authenticated_report_snapshot(cache / report.job_id, report.id).head
    # Matching ID, sequence, nonce and content digest alone are insufficient.
    changed = replace(head, authentication="0" * 64)
    with pytest.raises(ValueError, match="commit changed"):
        await package_output.load_stored_package(
            cache, report.job_id, report.id, expected_head=changed,
        )
    with pytest.raises(ValueError, match="requested identity"):
        await package_output.load_stored_package(cache, report.job_id, expected_head=head)


async def test_expected_package_admission_uses_exact_id_after_another_latest_commit(tmp_path, monkeypatch):
    cache, report, decoded = await _commit(tmp_path, monkeypatch)
    head = read_authenticated_report_snapshot(cache / report.job_id, report.id).head
    other = report.model_copy(deep=True)
    other.id = "another-report"
    await FindingStore(cache / report.job_id, stream_reports=True).store_report(other)
    assert read_authenticated_report_snapshot(cache / report.job_id, None).head.report_id == other.id
    snapshot = await package_output.load_stored_package(
        cache, report.job_id, report.id, expected_head=head,
    )
    assert snapshot.sequence == head.sequence
    assert snapshot.report_revision == head.content_sha256
    assert "".join(package_output.iter_package_json(snapshot)) == JSONReporter().generate(decoded)
