"""Terminal inputs remain exact and inert across encrypted-checkpoint payloads."""

import hashlib
import json
from datetime import datetime, timezone

import pytest
from pydantic import ValidationError

from bundleInspector.core.report_context import dashboard_join_references
from bundleInspector.core.report_finalizer import finalize_report
from bundleInspector.core.terminal_analysis import (
    capture_terminal_analysis,
    reconstruct_terminal_report,
    terminal_source_references,
)
from bundleInspector.storage.finding_store import FindingStore
from bundleInspector.storage.models import (
    AnalysisCompleteness,
    AssetProvenance,
    Cluster,
    CompletenessIssue,
    CompletenessStatus,
    Confidence,
    Correlation,
    EdgeType,
    PipelineCheckpoint,
    TerminalAnalysisPublicationSnapshotV1,
)
from bundleInspector.storage.source_reference import SourceUnavailable
from tests.test_reporter.test_renderer_streaming import _report


def _terminal_report():
    report = _report()
    report.created_at = datetime(2026, 10, 1, tzinfo=timezone.utc)
    report.completed_at = datetime(2026, 10, 1, 0, 0, 5, tzinfo=timezone.utc)
    report.duration_seconds = 5
    report.seed_urls = ["https://example.test/"]
    asset = report.assets[0]
    asset.normalized_hash = "b" * 64
    asset.size = len(asset.content)
    asset.provenance = [AssetProvenance(url=asset.url)]
    duplicate = asset.model_copy(deep=True)
    duplicate.id = "other-path"
    duplicate.url = "https://example.test/other.js"
    duplicate.provenance = [AssetProvenance(url=duplicate.url, initiator="fixture")]
    report.assets.append(duplicate)
    report.correlations = [Correlation(
        id="correlation", edge_type=next(iter(EdgeType)),
        source_finding_id=report.findings[0].id,
        target_finding_id=report.findings[1].id,
        confidence=Confidence.HIGH, reasoning="fixture relationship",
        metadata={"context": ["first", "second"]}, created_at=report.created_at,
    )]
    report.clusters = [Cluster(
        id="cluster", name="fixture cluster", finding_ids=[report.findings[0].id],
        common_traits={"kind": "fixture"},
    )]
    finalize_report(report)
    report.compute_summary()
    return report


def _checkpoint(snapshot, **changes):
    values = {
        "schema_version": 2, "job_id": snapshot.job_id,
        "seed_urls": list(snapshot.seed_urls), "stage": "analyze",
        # The producer's stage inventory can be deduplicated while report
        # descriptors retain multiple paths for the same bytes.
        "asset_hashes": list(dict.fromkeys(snapshot.asset_hashes)),
        "completeness": snapshot.completeness.model_copy(deep=True),
        "terminal_analysis_snapshot": snapshot,
    }
    values.update(changes)
    return PipelineCheckpoint(**values)


def test_frozen_roundtrip_retains_nonempty_final_semantics_without_bodies_or_authority():
    report = _terminal_report()
    report.findings[0].__dict__["__bundleinspector_redaction_proof"] = object()
    assert dashboard_join_references(report) is not None
    snapshot = capture_terminal_analysis(report)
    payload = snapshot.model_dump(mode="json", exclude_computed_fields=True)
    assert all("content" not in item and "sourcemap_content" not in item for item in payload["assets"])
    assert "source_redaction_authority" not in payload
    assert all("dashboard_join_context" not in item for item in payload["findings"])
    restored = PipelineCheckpoint.model_validate_json(_checkpoint(snapshot).model_dump_json())
    captured = restored.terminal_analysis_snapshot
    assert captured.analysis_revision == snapshot.analysis_revision
    rebuilt = reconstruct_terminal_report(captured)
    assert rebuilt.model_dump(exclude={"assets"}) == report.model_dump(exclude={"assets"})
    assert rebuilt.dashboard_join_context is None and rebuilt.source_redaction_authority is None
    assert dashboard_join_references(rebuilt) is None
    assert all(not item.source_protection_intervals for item in rebuilt.findings)
    assert "__bundleinspector_redaction_proof" not in vars(rebuilt.findings[0])
    assert all(asset.content == b"" and asset.sourcemap_content is None for asset in rebuilt.assets)
    assert [asset.id for asset in rebuilt.assets] == ["asset", "other-path"]
    assert [asset.url for asset in rebuilt.assets] == [asset.url for asset in report.assets]
    assert [asset.provenance for asset in rebuilt.assets] == [asset.provenance for asset in report.assets]
    with pytest.raises(ValidationError, match="frozen"):
        snapshot.job_id = "changed"


def test_capture_and_reconstruction_are_independent_from_later_model_mutation():
    report = _terminal_report()
    snapshot = capture_terminal_analysis(report)
    before = snapshot.model_dump_json()
    report.config["fixture"] = "changed"
    report.assets[0].provenance[0].url = "changed"
    report.findings[0].metadata["changed"] = True
    report.correlations[0].metadata["context"].append("changed")
    report.clusters[0].common_traits["kind"] = "changed"
    assert snapshot.model_dump_json() == before
    rebuilt = reconstruct_terminal_report(snapshot)
    rebuilt.findings[0].metadata["after"] = True
    rebuilt.assets[0].headers["after"] = "changed"
    assert snapshot.model_dump_json() == before


@pytest.mark.parametrize("status", list(CompletenessStatus))
def test_terminal_completeness_and_older_finalization_revision_are_preserved(status):
    report = _terminal_report()
    report.config["report_finalization"]["revision"] = "historical-finalizer-v0"
    report.completeness = AnalysisCompleteness(
        status=status,
        issues=[] if status is CompletenessStatus.COMPLETE else [CompletenessIssue(
            code="fixture_loss", stage="analyze", message="fixture coverage loss", affected_count=2,
        )],
    )
    snapshot = capture_terminal_analysis(report)
    rebuilt = reconstruct_terminal_report(snapshot)
    assert rebuilt.completeness == report.completeness
    assert rebuilt.config["report_finalization"]["revision"] == "historical-finalizer-v0"
    assert _checkpoint(snapshot).terminal_analysis_snapshot.completeness == report.completeness


@pytest.mark.parametrize("change", ["finding", "asset", "config", "completeness"])
def test_nested_mutation_cannot_reuse_the_captured_analysis_revision(change):
    snapshot = capture_terminal_analysis(_terminal_report())
    if change == "finding":
        snapshot.findings[0].metadata["changed"] = True
    elif change == "asset":
        snapshot.assets[0].url = "https://example.test/changed.js"
    elif change == "config":
        snapshot.report_config["changed"] = True
    else:
        snapshot.completeness.status = CompletenessStatus.FAILED
    with pytest.raises(ValueError, match="revision"):
        snapshot.validate_snapshot()
    with pytest.raises(ValueError, match="revision"):
        reconstruct_terminal_report(snapshot)
    with pytest.raises(ValueError, match="revision"):
        _checkpoint(snapshot)


@pytest.mark.parametrize("field,value", [
    ("schema_version", 1), ("job_id", "other"), ("seed_urls", ["https://other.test/"]),
    ("asset_hashes", ["c" * 64]),
    ("completeness", AnalysisCompleteness(status=CompletenessStatus.PARTIAL)),
])
def test_checkpoint_rejects_incompatible_terminal_binding(field, value):
    snapshot = capture_terminal_analysis(_terminal_report())
    with pytest.raises(ValidationError):
        _checkpoint(snapshot, **{field: value})


@pytest.mark.parametrize("field", [
    "schema_version", "job_id", "seed_urls", "asset_hashes", "completeness",
])
async def test_mutated_terminal_parent_cannot_serialize_or_replace_valid_checkpoint(tmp_path, field):
    snapshot = capture_terminal_analysis(_terminal_report())
    checkpoint = _checkpoint(snapshot)
    store = FindingStore(tmp_path)
    path = await store.store_checkpoint(checkpoint)
    original = path.read_bytes()
    if field == "schema_version":
        checkpoint.schema_version = 1
    elif field == "job_id":
        checkpoint.job_id = "other"
    elif field == "seed_urls":
        checkpoint.seed_urls.append("https://other.test/")
    elif field == "asset_hashes":
        checkpoint.asset_hashes.append("c" * 64)
    else:
        checkpoint.completeness.status = CompletenessStatus.PARTIAL

    with pytest.raises(ValueError, match="terminal analysis snapshot"):
        checkpoint.model_dump()
    with pytest.raises(ValueError, match="terminal analysis snapshot"):
        checkpoint.model_dump_json()
    with pytest.raises(ValueError, match="terminal analysis snapshot"):
        await store.store_checkpoint(checkpoint)
    assert path.read_bytes() == original
    restored = await store.get_checkpoint()
    assert restored is not None
    assert restored.terminal_analysis_snapshot.analysis_revision == snapshot.analysis_revision


def test_incremental_revision_preserves_canonical_json_digest(monkeypatch):
    from bundleInspector.reporter import streaming

    report = _terminal_report()
    report.config["encoding_fixture"] = {
        "long": "\uD55C\\\"\n" * 20_000, "fraction": 1e-20, "negative_zero": -0.0,
    }
    snapshot = capture_terminal_analysis(report)
    expected = hashlib.sha256(
        b"bundleinspector.terminal-analysis.v1\0" + json.dumps(
            snapshot._projection(), ensure_ascii=True, allow_nan=False,
            separators=(",", ":"), sort_keys=True,
        ).encode("ascii")
    ).hexdigest()
    original = streaming.iter_json_chunks
    largest_piece = 0
    piece_count = 0

    def observed_chunks(*args, **kwargs):
        nonlocal largest_piece, piece_count
        for piece in original(*args, **kwargs):
            largest_piece = max(largest_piece, len(piece))
            piece_count += 1
            yield piece

    monkeypatch.setattr(streaming, "iter_json_chunks", observed_chunks)
    assert snapshot._expected_revision() == expected == snapshot.analysis_revision
    assert piece_count > 1 and largest_piece < len(report.config["encoding_fixture"]["long"])


@pytest.mark.parametrize("change", ["revision", "body", "sourcemap", "ast", "authority"])
def test_serialized_snapshot_rejects_tampered_or_forbidden_inputs(change):
    payload = capture_terminal_analysis(_terminal_report()).model_dump(mode="json")
    if change == "revision":
        payload["analysis_revision"] = "0" * 64
    elif change in {"body", "sourcemap", "ast"}:
        field = {"body": "content", "sourcemap": "sourcemap_content", "ast": "raw_ast"}[change]
        payload["assets"][0][field] = "forbidden fixture bytes"
    else:
        payload["findings"][0]["__bundleinspector_redaction_proof"] = "forged"
    with pytest.raises(ValidationError):
        TerminalAnalysisPublicationSnapshotV1.model_validate(payload)


def test_source_references_preserve_normalized_size_and_duplicate_asset_identity():
    snapshot = capture_terminal_analysis(_terminal_report())
    references = terminal_source_references(snapshot)
    assert [reference.asset_id for reference in references] == ["asset", "other-path"]
    assert all(reference.content_hash == "a" * 64 for reference in references)
    assert all(reference.source_hash == "b" * 64 for reference in references)
    assert [reference.size for reference in references] == [asset.size for asset in snapshot.assets]
    report = _terminal_report()
    report.assets[0].size = -1
    malformed = capture_terminal_analysis(report)
    with pytest.raises(SourceUnavailable):
        terminal_source_references(malformed)


def test_empty_terminal_snapshot_and_legacy_checkpoint_shapes_remain_supported():
    report = _terminal_report()
    report.assets = []
    report.findings = []
    report.correlations = []
    report.clusters = []
    report.compute_summary()
    snapshot = capture_terminal_analysis(report)
    assert reconstruct_terminal_report(snapshot).summary.total_findings == 0
    assert terminal_source_references(snapshot) == ()
    for schema in (1, 2):
        checkpoint = PipelineCheckpoint(schema_version=schema, job_id="legacy", stage="analyze")
        assert PipelineCheckpoint.model_validate_json(checkpoint.model_dump_json()).terminal_analysis_snapshot is None


def test_capture_requires_completed_finalized_inputs_and_reconstruction_never_finalizes(monkeypatch):
    report = _terminal_report()
    snapshot = capture_terminal_analysis(report)

    def forbidden(*_args, **_kwargs):
        raise AssertionError("semantic finalization must not run during reconstruction")

    monkeypatch.setattr("bundleInspector.core.report_finalizer.finalize_report", forbidden)
    reconstruct_terminal_report(snapshot)
    report.completed_at = None
    with pytest.raises(ValueError, match="completion"):
        capture_terminal_analysis(report)
    report.completed_at = report.created_at
    del report.config["report_finalization"]
    with pytest.raises(ValueError, match="finalized"):
        capture_terminal_analysis(report)
