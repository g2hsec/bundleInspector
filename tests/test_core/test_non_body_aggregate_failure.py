from __future__ import annotations

from pathlib import Path

import pytest

from bundleInspector.config import Config
from bundleInspector.core.orchestrator import Orchestrator
from bundleInspector.core.progress import PipelineStage
from bundleInspector.core.report_context import (
    dashboard_analysis_ref,
    dashboard_finding_ref,
)
from bundleInspector.core.report_finalizer import (
    REPORT_PERSISTENCE_FAILED_CODE,
    finalize_report,
    is_canonical_report,
)
from bundleInspector.correlator.graph import CorrelationGraph
from bundleInspector.storage import finding_store as finding_store_module
from bundleInspector.storage.finding_store import (
    REPORT_HEAD_KEY_NAME,
    FindingStore,
)
from bundleInspector.storage.models import (
    Category,
    Confidence,
    Evidence,
    Finding,
    PipelineCheckpoint,
    Report,
    Severity,
)


def _non_body_findings(count: int) -> list[Finding]:
    return [
        Finding(
            rule_id="aggregate-proof",
            category=Category.ENDPOINT,
            severity=Severity.INFO,
            confidence=Confidence.HIGH,
            title=f"Non-body aggregate {index}",
            description=f"valid-non-body-{index}-" + ("x" * 512),
            evidence=Evidence(
                file_url=f"https://example.test/app-{index}.js",
                file_hash=f"{index:064x}",
                line=index + 1,
            ),
            extracted_value=f"/api/non-body/{index}",
        )
        for index in range(count)
    ]


def _report_state_bytes(job_root: Path) -> dict[str, bytes]:
    report_root = job_root / "reports"
    return {
        str(path.relative_to(job_root)): path.read_bytes()
        for path in sorted(report_root.iterdir(), key=lambda item: item.name)
        if path.is_file()
    }


@pytest.mark.asyncio
async def test_real_non_body_checkpoint_overflow_preserves_prior_authority(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    config = Config(
        cache_dir=tmp_path / "cache",
        job_id="non-body-checkpoint-overflow",
    )
    orchestrator = Orchestrator(config)
    assert orchestrator._finding_store is not None
    store = orchestrator._finding_store
    baseline = PipelineCheckpoint(
        schema_version=2,
        job_id=orchestrator.job_id,
        seed_urls=["https://example.test"],
        stage=PipelineStage.CRAWL.value,
    )
    checkpoint_path = await store.store_checkpoint(baseline)
    baseline_bytes = checkpoint_path.read_bytes()
    orchestrator._checkpoint_snapshot = baseline
    injected_limit = len(baseline_bytes) + 512
    monkeypatch.setattr(
        finding_store_module,
        "_MAX_CHECKPOINT_BYTES",
        injected_limit,
    )

    # FIX-R4T (R4-01): the overflow no longer ends the scan; it is a disclosed resumability loss,
    # the prior stored checkpoint keeps its authority on disk, and the unstored checkpoint is the
    # in-memory merge base of the next one.
    await orchestrator._store_checkpoint(
        PipelineStage.ANALYZE,
        ["https://example.test"],
        findings=_non_body_findings(16),
        stage_state={
            "analyze_complete_hashes": [f"{index:064x}" for index in range(16)]
        },
    )

    (loss,) = [
        issue for issue in orchestrator._completeness_issues
        if issue.code == "checkpoint_persistence_failed"
    ]
    assert loss.details["reason"] == "size_limit"
    assert loss.details["max_bytes"] == injected_limit
    assert loss.details["envelope_bytes"] > injected_limit
    assert orchestrator._checkpoint_snapshot is not None
    assert orchestrator._checkpoint_snapshot.stage == PipelineStage.ANALYZE.value
    assert checkpoint_path.read_bytes() == baseline_bytes
    restored = await store.get_checkpoint()
    assert restored is not None
    assert restored.stage == PipelineStage.CRAWL.value
    assert restored.findings == []
    assert "analyze_complete_hashes" not in restored.stage_state


@pytest.mark.asyncio
async def test_real_non_body_report_overflow_is_presentation_only_and_keeps_prior_head(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    config = Config(
        cache_dir=tmp_path / "cache",
        job_id="non-body-report-overflow",
    )
    orchestrator = Orchestrator(config)
    assert orchestrator._finding_store is not None
    store: FindingStore = orchestrator._finding_store
    job_root = config.cache_dir / orchestrator.job_id
    prior = Report(
        job_id=orchestrator.job_id,
        seed_urls=["https://prior.example.test"],
    )
    finalize_report(prior)
    prior.compute_summary()
    prior_path = await store.store_report(prior)
    prior_payload = prior_path.read_bytes()
    prior_state = _report_state_bytes(job_root)
    key_path = job_root / REPORT_HEAD_KEY_NAME
    prior_key = key_path.read_bytes()
    prior_membership = await store.list_reports()
    injected_limit = len(prior_payload) + 512
    monkeypatch.setattr(
        finding_store_module,
        "MAX_STORED_REPORT_BYTES",
        injected_limit,
    )
    findings = _non_body_findings(16)

    candidate = await orchestrator._stage_report(
        ["https://candidate.example.test"],
        [],
        findings,
        CorrelationGraph(),
    )

    assert not is_canonical_report(candidate)
    assert candidate.completeness.status.value == "partial"
    assert [issue.code for issue in candidate.completeness.issues] == [
        REPORT_PERSISTENCE_FAILED_CODE
    ]
    issue = candidate.completeness.issues[0]
    assert issue.retryable is True
    assert issue.affected_count == 1
    assert issue.details == {}
    assert dashboard_analysis_ref(candidate) is None
    assert all(
        dashboard_finding_ref(candidate, finding) is None
        for finding in candidate.findings
    )
    assert await store.get_report(candidate.id) is None
    latest = await store.get_latest_report()
    assert latest is not None
    assert latest.id == prior.id
    assert await store.list_reports() == prior_membership == [prior.id]
    assert prior_path.read_bytes() == prior_payload
    assert _report_state_bytes(job_root) == prior_state
    assert key_path.read_bytes() == prior_key
