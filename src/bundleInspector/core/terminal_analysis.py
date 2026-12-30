"""Capture and reconstruct inert terminal report inputs without running analysis.

These helpers establish no ownership, sanitization, or publication authority.
A publication service must first authenticate and pin the enclosing checkpoint,
validate that read's contents, and resolve source references through existing
authenticated storage. Permitted dashboard join state must be provisioned
explicitly at that service's trusted boundary using report_context helpers.
"""

from __future__ import annotations

from datetime import datetime

from bundleInspector.storage.analysis_finding_journal import JournalFindings
from bundleInspector.storage.models import (
    Finding,
    JSAsset,
    PipelineCheckpoint,
    Report,
    TerminalAnalysisPublicationSnapshotV1,
    TerminalAnalysisPublicationSnapshotV2,
)
from bundleInspector.storage.source_reference import SourceReference

_FINALIZATION_MARKER = "report_finalization"


def capture_terminal_analysis(report: Report) -> TerminalAnalysisPublicationSnapshotV1:
    """Copy already finalized, post-classification report inputs into a snapshot.

    The finalization marker is only a readiness check for the producer contract;
    it cannot prove that a caller ran any stage. Historical finalizer revisions
    remain data and need not equal the currently installed implementation.
    """
    if type(report) is not Report:
        raise TypeError("terminal capture requires the native Report model")
    if report.completed_at is None:
        raise ValueError("terminal capture requires a completion timestamp")
    marker = report.config.get(_FINALIZATION_MARKER)
    if (
        type(marker) is not dict or set(marker) != {"state", "revision"}
        or marker.get("state") not in {"canonical", "presentation_only"}
        or type(marker.get("revision")) is not str or not marker["revision"]
    ):
        raise ValueError("terminal capture requires finalized report inputs")
    if any(type(asset) is not JSAsset for asset in report.assets):
        raise TypeError("terminal capture requires native asset descriptors")
    # JSON projection copies ordinary persisted values and excludes all native
    # proof/join/source authority fields. Raw bodies are excluded before any
    # byte serializer can allocate an encoded copy of them.
    data = report.model_dump(
        mode="json", exclude_computed_fields=True,
        exclude={"assets": {"__all__": {"content", "sourcemap_content"}}},
    )
    return TerminalAnalysisPublicationSnapshotV1._capture_inputs({
        "report_id": data["id"],
        "job_id": data["job_id"],
        "report_created_at": data["created_at"],
        "report_completed_at": data["completed_at"],
        "duration_seconds": data["duration_seconds"],
        "seed_urls": data["seed_urls"],
        # `Report._serialize_attribution` drops an empty target list, so this key is absent for a
        # local analysis or any run without targets.
        "targets": data.get("targets", []),
        "report_config": data["config"],
        "assets": data["assets"],
        "findings": data["findings"],
        "correlations": data["correlations"],
        "clusters": data["clusters"],
        "errors": data["errors"],
        "warnings": data["warnings"],
        "completeness": data["completeness"],
        "server_info": data.get("server_info"),
    })


def _inert_terminal_finding(finding: Finding) -> Finding:
    values = finding.model_dump(mode="json", exclude_computed_fields=True)
    # Decode the projected timestamp with the standard library so the inert
    # codec receives a native fixed-offset timezone, not Pydantic's TzInfo.
    # Parsing the JSON value retains V1's timestamp projection semantics.
    # Pydantic writes UTC as "Z", which Python 3.10 cannot read.
    values["created_at"] = datetime.fromisoformat(values["created_at"].replace("Z", "+00:00"))
    return Finding.model_validate(values)


def capture_terminal_analysis_journal(
    header: Report, finalized: JournalFindings,
) -> TerminalAnalysisPublicationSnapshotV2:
    """Stream inert final finding records into the existing encrypted journal.

    The returned snapshot owns only ordered descriptors. Callers keep the
    journal lifetime separately and may reopen these pages with its checkpoint
    key. Projection deliberately discards proof, join and source authority just
    as the existing V1 terminal capture does.
    """
    if type(header) is not Report:
        raise TypeError("terminal capture requires the native Report model")
    if header.findings:
        raise ValueError("journal terminal capture requires a header without inline findings")
    if type(finalized) is not JournalFindings:
        raise TypeError("journal terminal capture requires native journal findings")
    values = capture_terminal_analysis(header).model_dump(
        mode="json", exclude_computed_fields=True,
        exclude={"schema_version", "analysis_revision", "findings"},
    )
    # Never R2-01b's journal rule here: a record that does not fit raises `SpoolLimitError`, and the
    # caller does not store this terminal checkpoint, instead of storing one unlike the report.
    inert = JournalFindings(finalized.journal, record_limit_rule=False)
    inert.extend(_inert_terminal_finding(finding) for finding in finalized)
    values["finding_blocks"] = inert.blocks
    return TerminalAnalysisPublicationSnapshotV2._capture_inputs(values)


def hydrate_terminal_checkpoint(
    checkpoint: PipelineCheckpoint, findings: JournalFindings,
) -> PipelineCheckpoint:
    """Explicitly materialize authenticated V2 terminal records for legacy APIs.

    Authentication belongs to the caller. Before consuming records, validate
    the compact revision and its parent binding. Recompute the unchanged V1
    revision from the inert values instead of carrying the descriptor revision
    across formats.
    """
    if type(checkpoint) is not PipelineCheckpoint or checkpoint.schema_version != 4:
        raise TypeError("terminal hydration requires a native checkpoint schema v4")
    checkpoint.validate_checkpoint()
    snapshot = checkpoint.terminal_analysis_snapshot
    if type(snapshot) is not TerminalAnalysisPublicationSnapshotV2:
        raise TypeError("terminal hydration requires a native snapshot v2")
    if type(findings) is not JournalFindings or findings.blocks != snapshot.finding_blocks:
        raise ValueError("terminal hydration finding blocks do not match snapshot")
    values = snapshot.model_dump(
        mode="json", exclude_computed_fields=True,
        exclude={"schema_version", "analysis_revision", "finding_blocks"},
    )
    values["findings"] = list(findings)
    legacy = TerminalAnalysisPublicationSnapshotV1._capture_inputs(values)
    restored = checkpoint.model_copy(update={
        "schema_version": 2,
        "findings": list(legacy.findings),
        "finding_blocks": [],
        "terminal_analysis_snapshot": legacy,
    })
    restored.validate_checkpoint()
    return restored


def reconstruct_terminal_report(snapshot: TerminalAnalysisPublicationSnapshotV1) -> Report:
    """Reconstruct a fresh body-free Report; never analyze or mint authority.

    The resulting asset contents are deliberately absent. They must be paired
    with terminal_source_references and an authenticated reader before canonical
    publication. No caller may treat empty bodies as successfully loaded input.
    """
    if type(snapshot) is not TerminalAnalysisPublicationSnapshotV1:
        raise TypeError("terminal reconstruction requires a native snapshot")
    # Checked serialization also catches nested edits after initial validation.
    data = snapshot.model_dump(mode="json", exclude_computed_fields=True)
    report = Report.model_validate({
        "id": data["report_id"],
        "job_id": data["job_id"],
        "created_at": data["report_created_at"],
        "completed_at": data["report_completed_at"],
        "duration_seconds": data["duration_seconds"],
        "seed_urls": data["seed_urls"],
        "targets": data["targets"],
        "config": data["report_config"],
        "assets": data["assets"],
        "findings": data["findings"],
        "correlations": data["correlations"],
        "clusters": data["clusters"],
        "errors": data["errors"],
        "warnings": data["warnings"],
        "completeness": data["completeness"],
        "server_info": data.get("server_info"),
    })
    report.compute_summary()
    return report


def terminal_source_references(
    snapshot: TerminalAnalysisPublicationSnapshotV1 | TerminalAnalysisPublicationSnapshotV2,
) -> tuple[SourceReference, ...]:
    """Describe each ordered original/normalized source without reading a body.

    JSAsset.size describes the currently normalized body when normalized_hash is
    set, exactly as in SourceReference. Duplicate hashes retain distinct asset
    IDs. Descriptors with missing/invalid source identities fail through the
    existing SourceUnavailable contract rather than becoming empty sources.
    """
    if type(snapshot) not in (
        TerminalAnalysisPublicationSnapshotV1, TerminalAnalysisPublicationSnapshotV2,
    ):
        raise TypeError("terminal source references require a native snapshot")
    snapshot.validate_snapshot()
    return tuple(
        SourceReference(asset.id, asset.content_hash, asset.normalized_hash, asset.size)
        for asset in snapshot.assets
    )
