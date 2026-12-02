"""Explicit partial replay uses only authenticated, already captured inputs."""

from dataclasses import replace

import httpx
import pytest

from bundleInspector.classifier.risk_model import RiskClassifier
from bundleInspector.core import report_finalizer
from bundleInspector.core.partial_publication import (
    PARTIAL_PUBLICATION_ISSUE_CODE,
    PARTIAL_PUBLICATION_REVISION,
    PartialPublicationUnavailable,
    adapt_partial_checkpoint,
)
from bundleInspector.core.terminal_analysis import capture_terminal_analysis
from bundleInspector.correlator.graph import Correlator
from bundleInspector.parser.js_parser import JSParser
from bundleInspector.storage.checkpoint_snapshot import (
    CheckpointSnapshotError,
    load_authenticated_checkpoint,
)
from bundleInspector.storage.finding_store import FindingStore
from bundleInspector.storage.job_repository import JobRepository
from bundleInspector.storage.models import (
    AnalysisCompleteness,
    CompletenessIssue,
    CompletenessStatus,
    PipelineCheckpoint,
)
from tests.test_core.test_terminal_analysis import _checkpoint, _terminal_report


async def _snapshot(tmp_path, *, status=CompletenessStatus.COMPLETE, change=None, terminal=False):
    fixture = _terminal_report()
    checkpoint = _checkpoint(capture_terminal_analysis(fixture)) if terminal else PipelineCheckpoint(
        job_id=fixture.job_id, seed_urls=fixture.seed_urls, created_at=fixture.created_at,
        stage="analyze", asset_hashes=["a" * 64], findings=fixture.findings,
        stage_state={"local_asset_metadata": [
            asset.model_dump(
                mode="json", exclude={"content", "sourcemap_content"},
                exclude_computed_fields=True,
            )
            for asset in fixture.assets
        ]},
        completeness=AnalysisCompleteness(status=status, issues=[CompletenessIssue(
            code="recorded_analysis_loss", stage="analyze", message="Recorded fixture loss",
            retryable=True, affected_count=7, details={"retained": ["one", "two"]},
        )]),
    )
    if change is not None:
        change(checkpoint)
    cache = tmp_path / "cache"
    JobRepository(cache).register_owner(checkpoint.job_id, "local")
    await FindingStore(cache / checkpoint.job_id).store_checkpoint(checkpoint)
    return await load_authenticated_checkpoint(cache, checkpoint.job_id)


def _forbid_analysis(monkeypatch):
    def forbidden(*_args, **_kwargs):
        raise AssertionError("partial publication must not run analysis or finalization")

    monkeypatch.setattr(report_finalizer, "finalize_report", forbidden)
    monkeypatch.setattr(report_finalizer, "finalize_report_for_output", forbidden)
    monkeypatch.setattr(RiskClassifier, "classify", forbidden)
    monkeypatch.setattr(Correlator, "correlate", forbidden)
    monkeypatch.setattr(JSParser, "parse", forbidden)
    monkeypatch.setattr(httpx.AsyncClient, "send", forbidden)


@pytest.mark.parametrize("status", list(CompletenessStatus))
async def test_partial_adapter_preserves_counts_loss_order_and_terminal_status(tmp_path, monkeypatch, status):
    snapshot = await _snapshot(tmp_path, status=status)
    _forbid_analysis(monkeypatch)
    report, references = await adapt_partial_checkpoint(snapshot)
    checkpoint = snapshot.checkpoint
    expected = CompletenessStatus.PARTIAL if status is CompletenessStatus.COMPLETE else status
    assert report.completeness.status is expected
    assert not report.completeness.is_complete
    assert report.completeness.issues[:-1] == checkpoint.completeness.issues
    assert report.completeness.issues[0].affected_count == 7
    assert report.completeness.issues[-1].code == PARTIAL_PUBLICATION_ISSUE_CODE
    assert report.completeness.issues[-1].details == {
        "compatibility_revision": PARTIAL_PUBLICATION_REVISION,
    }
    assert report.summary.total_findings == len(checkpoint.findings)
    assert [finding.model_dump() for finding in report.findings] == [
        finding.model_dump() for finding in checkpoint.findings
    ]
    assert report.correlations == [] and report.clusters == []
    assert [asset.id for asset in report.assets] == ["asset", "other-path"]
    assert [reference.asset_id for reference in references] == ["asset", "other-path"]
    assert all(reference.content_hash == "a" * 64 for reference in references)
    assert all(reference.source_hash == "b" * 64 for reference in references)
    assert all(asset.content == b"" and asset.sourcemap_content is None for asset in report.assets)
    assert report.dashboard_join_context is None and report.source_redaction_authority is None
    assert all(finding.dashboard_join_context is None for finding in report.findings)
    assert all(not finding.source_protection_intervals for finding in report.findings)
    captured = capture_terminal_analysis(report)
    repeated, repeated_references = await adapt_partial_checkpoint(snapshot)
    assert capture_terminal_analysis(repeated).analysis_revision == captured.analysis_revision
    assert repeated_references == references
    report.findings[0].metadata["changed"] = True
    report.assets[0].provenance[0].url = "changed"
    report.completeness.issues[0].details["retained"].append("changed")
    snapshot.validate_contents()
    assert "changed" not in checkpoint.findings[0].metadata


async def test_empty_checkpoint_without_asset_metadata_can_be_explicitly_partial(tmp_path, monkeypatch):
    def empty(checkpoint):
        checkpoint.asset_hashes = []
        checkpoint.findings = []
        checkpoint.stage_state = {}

    snapshot = await _snapshot(tmp_path, change=empty)
    _forbid_analysis(monkeypatch)
    report, references = await adapt_partial_checkpoint(snapshot)
    assert report.assets == [] and report.findings == [] and references == ()
    assert report.completeness.status is CompletenessStatus.PARTIAL
    assert report.created_at == report.completed_at == snapshot.checkpoint.created_at


@pytest.mark.parametrize("damage", ["absent", "not-list", "body", "extra", "identity", "size", "coverage"])
async def test_missing_or_invalid_authenticated_descriptors_fail_closed(tmp_path, damage):
    def change(checkpoint):
        if damage == "absent":
            checkpoint.stage_state = {}
        elif damage == "not-list":
            checkpoint.stage_state["local_asset_metadata"] = None
        else:
            record = checkpoint.stage_state["local_asset_metadata"][0]
            if damage == "body":
                record["content"] = "forbidden body"
            elif damage == "extra":
                record["raw_ast"] = {"type": "Program"}
            elif damage == "identity":
                record["content_hash"] = "../untrusted"
            elif damage == "size":
                record["size"] = True
            else:
                record["content_hash"] = "c" * 64

    snapshot = await _snapshot(tmp_path, change=change)
    with pytest.raises(PartialPublicationUnavailable):
        await adapt_partial_checkpoint(snapshot)
    snapshot.validate_contents()


@pytest.mark.parametrize("change", ["forged-wrapper", "nested-mutation"])
async def test_partial_adapter_rejects_unissued_or_changed_snapshot_before_reading_inputs(tmp_path, change):
    snapshot = await _snapshot(tmp_path)
    if change == "forged-wrapper":
        snapshot = replace(snapshot)
    else:
        snapshot.checkpoint.findings[0].metadata["changed"] = True
    with pytest.raises(CheckpointSnapshotError):
        await adapt_partial_checkpoint(snapshot)


async def test_native_terminal_snapshot_does_not_enter_partial_compatibility_path(tmp_path):
    snapshot = await _snapshot(tmp_path, terminal=True)
    with pytest.raises(PartialPublicationUnavailable, match="nonterminal"):
        await adapt_partial_checkpoint(snapshot)
