"""Focused coverage for terminal-analysis publication snapshot capture."""

from __future__ import annotations

import asyncio
import hashlib
from types import MethodType

import pytest

from bundleInspector.config import AuthConfig, Config
from bundleInspector.core.orchestrator import Orchestrator
from bundleInspector.core.progress import PipelineStage, ProgressTracker
from bundleInspector.core.resume_policy import build_remote_resume_signature
from bundleInspector.correlator.graph import CorrelationGraph
from bundleInspector.storage.models import (
    TERMINAL_ANALYSIS_REVISION_CONFIG_KEY,
    AnalysisCompleteness,
    JSAsset,
    PipelineCheckpoint,
    TerminalAnalysisPublicationSnapshotV1,
)


def test_terminal_snapshot_is_raw_free_revision_bound_and_reconstructable() -> None:
    credential_canary = "synthetic-auth-canary-not-a-secret"
    raw_body_canary = b"synthetic-raw-js-body-canary"
    config = Config(
        job_id="terminal-snapshot-job",
        auth=AuthConfig(bearer_token=credential_canary),
    )
    orchestrator = object.__new__(Orchestrator)
    orchestrator.config = config
    orchestrator.job_id = config.job_id
    orchestrator._resume_signature = build_remote_resume_signature(config)
    orchestrator.progress = ProgressTracker()
    orchestrator._crawl_warnings = []
    orchestrator._runtime_observation_state = "not_collected"
    orchestrator._observed_requests = set()
    orchestrator._build_completeness = MethodType(
        lambda _self: AnalysisCompleteness(),
        orchestrator,
    )

    captured: dict[str, object] = {}

    async def _capture_store(_self: Orchestrator, stage: PipelineStage, seed_urls: list[str], **kwargs: object) -> None:
        captured.update(stage=stage, seed_urls=seed_urls, **kwargs)

    orchestrator._store_checkpoint = MethodType(_capture_store, orchestrator)
    asset = JSAsset(
        url="https://example.test/app.js",
        content=raw_body_canary,
        content_hash=hashlib.sha256(raw_body_canary).hexdigest(),
        size=len(raw_body_canary),
    )
    snapshot = asyncio.run(
        orchestrator._capture_terminal_analysis_snapshot(
            ["https://example.test"],
            [asset],
            [],
            CorrelationGraph(),
        )
    )

    assert captured["stage"] is PipelineStage.CLASSIFY
    assert captured["terminal_analysis_snapshot"] is snapshot
    assert len(snapshot.analysis_revision) == 64
    assert snapshot.analysis_revision == snapshot.analysis_revision.lower()

    checkpoint = PipelineCheckpoint(
        schema_version=2,
        job_id=snapshot.job_id,
        seed_urls=snapshot.seed_urls,
        stage=PipelineStage.CLASSIFY.value,
        asset_hashes=snapshot.asset_hashes,
        findings=snapshot.findings,
        terminal_analysis_snapshot=snapshot,
    )
    serialized = checkpoint.model_dump_json()
    assert raw_body_canary.decode() not in serialized
    assert credential_canary not in serialized

    restored = PipelineCheckpoint.model_validate_json(serialized)
    assert restored.terminal_analysis_snapshot is not None
    report = restored.terminal_analysis_snapshot.build_report([asset])
    assert report.id == snapshot.report_id
    assert report.created_at == snapshot.report_created_at
    assert report.completed_at == snapshot.report_completed_at
    assert report.config[TERMINAL_ANALYSIS_REVISION_CONFIG_KEY] == {
        "schema_version": 1,
        "analysis_revision": snapshot.analysis_revision,
    }

    tampered = snapshot.model_dump(mode="json")
    tampered["warnings"] = ["changed after capture"]
    with pytest.raises(ValueError, match="analysis_revision does not match"):
        TerminalAnalysisPublicationSnapshotV1.model_validate(tampered)


@pytest.mark.parametrize("schema_version", [1, 2])
def test_historical_checkpoint_without_terminal_snapshot_still_validates(
    schema_version: int,
) -> None:
    checkpoint = PipelineCheckpoint.model_validate(
        {
            "schema_version": schema_version,
            "job_id": "historical-job",
            "seed_urls": ["https://example.test"],
            "stage": "analyze",
        }
    )

    assert checkpoint.terminal_analysis_snapshot is None


def test_terminal_snapshot_requires_raw_body_free_checkpoint_schema() -> None:
    report = TerminalAnalysisPublicationSnapshotV1(
        report_id="terminal-report",
        job_id="terminal-job",
        report_created_at="2026-08-27T00:00:00Z",
        report_completed_at="2026-08-27T00:00:01Z",
        duration_seconds=1.0,
    )

    with pytest.raises(ValueError, match="requires checkpoint schema v2"):
        PipelineCheckpoint(
            schema_version=1,
            job_id="terminal-job",
            terminal_analysis_snapshot=report,
        )
