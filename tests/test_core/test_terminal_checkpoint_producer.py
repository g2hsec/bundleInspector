"""Offline terminal checkpoint capture precedes remote report publication."""

import asyncio
import threading

import pytest

from bundleInspector.config import Config
from bundleInspector.core.orchestrator import Orchestrator
from bundleInspector.core.progress import PipelineStage
from bundleInspector.core.report_finalizer import REPORT_PERSISTENCE_FAILED_CODE
from bundleInspector.core.terminal_analysis import (
    capture_terminal_analysis,
    reconstruct_terminal_report,
)
from bundleInspector.correlator.graph import CorrelationGraph
from bundleInspector.storage.analysis_finding_journal import JournalFindings
from bundleInspector.storage.models import (
    AnalysisCompleteness,
    CompletenessIssue,
    CompletenessStatus,
    JSReference,
    JSReferenceBodyRef,
    LoadMethod,
)
from bundleInspector.storage.source_reference import SourceUnavailable
from tests.fixtures.runtime_traits import originally_raised
from tests.test_core.test_terminal_analysis import _checkpoint, _terminal_report


def _owner(tmp_path):
    return Orchestrator(Config(
        cache_dir=tmp_path / "cache", job_id="terminal-producer",
        crawler={"use_headless": False},
    ))


def _graph(monkeypatch, report):
    graph = CorrelationGraph()
    graph.clusters = report.clusters
    monkeypatch.setattr(graph, "to_correlations", lambda: report.correlations)
    return graph


@pytest.mark.parametrize("status", list(CompletenessStatus))
async def test_terminal_snapshot_preserves_final_inputs_before_publication_failure(
    tmp_path, monkeypatch, status,
):
    owner = _owner(tmp_path)
    owner._artifact_store = None
    fixture = _terminal_report()
    monkeypatch.setattr(owner, "_build_completeness", lambda: AnalysisCompleteness(status=status))
    await owner._store_checkpoint(
        PipelineStage.ANALYZE, fixture.seed_urls, assets=fixture.assets,
        findings=fixture.findings, stage_state={"analyze_complete_hashes": ["a" * 64]},
    )
    observed = []

    async def failed_publication(report, **_options):
        checkpoint = await owner._finding_store.get_checkpoint()
        snapshot = checkpoint.terminal_analysis_snapshot
        assert snapshot is not None
        assert checkpoint.stage_state["analyze_complete_hashes"] == ["a" * 64]
        assert checkpoint.completeness == report.completeness == snapshot.completeness
        rebuilt = reconstruct_terminal_report(snapshot)
        assert rebuilt.model_dump(exclude={"assets"}) == report.model_dump(exclude={"assets"})
        assert [asset.id for asset in rebuilt.assets] == ["asset", "other-path"]
        assert [asset.provenance for asset in rebuilt.assets] == [
            asset.provenance for asset in report.assets
        ]
        assert all(asset.content == b"" and asset.sourcemap_content is None for asset in rebuilt.assets)
        observed.append(snapshot.analysis_revision)
        return False

    async def forbidden(*_args, **_kwargs):
        raise AssertionError("terminal checkpoint capture must not re-enter analysis")

    for name in ("_stage_crawl", "_stage_download", "_stage_normalize", "_stage_parse",
                 "_stage_analyze", "_stage_correlate", "_stage_classify"):
        monkeypatch.setattr(owner, name, forbidden)
    monkeypatch.setattr(owner, "_persist_report", failed_publication)
    report = await owner._stage_report(
        fixture.seed_urls, fixture.assets, fixture.findings, _graph(monkeypatch, fixture),
    )
    checkpoint = await owner._finding_store.get_checkpoint()
    assert checkpoint.schema_version == 2
    assert checkpoint.terminal_analysis_snapshot.analysis_revision == observed[0]
    assert checkpoint.terminal_analysis_snapshot.completeness.status is status
    assert REPORT_PERSISTENCE_FAILED_CODE in {issue.code for issue in report.completeness.issues}
    assert REPORT_PERSISTENCE_FAILED_CODE not in {
        issue.code for issue in checkpoint.terminal_analysis_snapshot.completeness.issues
    }
    # Resuming ordinary stage progress cannot retain the prior terminal claim.
    await owner._store_checkpoint(PipelineStage.ANALYZE, fixture.seed_urls)
    assert (await owner._finding_store.get_checkpoint()).terminal_analysis_snapshot is None


async def test_terminal_snapshot_includes_report_source_loss(tmp_path, monkeypatch):
    owner = _owner(tmp_path)
    fixture = _terminal_report()

    async def unavailable(asset, _store):
        if asset.id == "asset":
            raise SourceUnavailable()

    async def published(_report, **_options):
        return True

    monkeypatch.setattr(owner._asset_bodies, "materialize_report", unavailable)
    monkeypatch.setattr(owner, "_persist_report", published)
    report = await owner._stage_report(
        fixture.seed_urls, fixture.assets, fixture.findings, _graph(monkeypatch, fixture),
    )
    checkpoint = await owner._finding_store.get_checkpoint()
    captured = checkpoint.terminal_analysis_snapshot
    assert captured.completeness == report.completeness
    assert captured.completeness.status is CompletenessStatus.PARTIAL
    assert [issue.code for issue in captured.completeness.issues] == ["asset_source_unavailable"]
    assert captured.warnings == tuple(report.warnings)


async def test_terminal_checkpoint_failure_keeps_previous_checkpoint_and_stops_publication(
    tmp_path, monkeypatch,
):
    owner = _owner(tmp_path)
    await owner._store_checkpoint(PipelineStage.ANALYZE, [])
    store = owner._finding_store
    original = store._checkpoint_path.read_bytes()

    def unavailable(_payload):
        raise OSError("fixture checkpoint publication failed")

    async def forbidden(*_args, **_kwargs):
        raise AssertionError("report publication must not pass a failed terminal checkpoint")

    monkeypatch.setattr(store, "_write_checkpoint_transaction", unavailable)
    monkeypatch.setattr(owner, "_persist_report", forbidden)
    # FIX-R4T (R4-01): the unstored terminal checkpoint no longer ends the scan. The report is
    # still not published (publication never passes a failed terminal checkpoint); it is returned
    # presentation-only and discloses both losses.
    report = await owner._stage_report([], [], [], CorrelationGraph())
    codes = {issue.code for issue in report.completeness.issues}
    assert {"checkpoint_persistence_failed", REPORT_PERSISTENCE_FAILED_CODE} <= codes
    assert store._checkpoint_path.read_bytes() == original
    assert (await store.get_checkpoint()).terminal_analysis_snapshot is None


async def test_journal_terminal_checkpoint_precedes_public_report_publication(tmp_path, monkeypatch):
    owner = _owner(tmp_path)
    owner.config.performance.execution = "isolated"
    owner._artifact_store = None
    owner._completeness_issues.append(CompletenessIssue(
        code="asset_analysis_failed", stage="analyze", retryable=True,
        message="fixture retryable analysis failure",
    ))
    fixture = _terminal_report()
    source = JournalFindings(await owner._finding_store.create_analysis_finding_journal(owner.job_id))
    source.extend(fixture.findings)
    observed = []

    async def published(report, **_options):
        compact = await owner._finding_store.get_checkpoint(referenced_findings=True)
        assert compact.schema_version == 4
        assert compact.findings == [] and compact.finding_blocks
        assert "findings" not in compact.terminal_analysis_snapshot.model_dump()
        assert list(compact.terminal_analysis_snapshot.finding_blocks) == compact.finding_blocks
        restored = await owner._finding_store.get_checkpoint()
        rebuilt = reconstruct_terminal_report(restored.terminal_analysis_snapshot)
        assert rebuilt.model_dump(exclude={"assets"}) == report.model_dump(exclude={"assets"})
        observed.append(report.summary.total_findings)
        return True

    monkeypatch.setattr(owner, "_persist_report", published)
    report = await owner._stage_report(
        fixture.seed_urls, fixture.assets, source, _graph(monkeypatch, fixture),
    )
    assert type(report.findings) is list
    assert observed == [len(fixture.findings)]

    owner.config.resume = True
    resumed = await owner._load_checkpoint(fixture.seed_urls)
    assert resumed is not None and resumed.schema_version == 3
    assert resumed.terminal_analysis_snapshot is None
    assert resumed.findings == [] and resumed.finding_blocks == []
    resumed.model_dump_json()


async def test_terminal_checkpoint_cancellation_settles_before_propagating(tmp_path, monkeypatch):
    owner = _owner(tmp_path)
    store = owner._finding_store
    entered, release = threading.Event(), threading.Event()
    original_write = store._write_checkpoint_transaction

    def blocked_write(payload):
        entered.set()
        assert release.wait(5), "fixture checkpoint writer was not released"
        original_write(payload)

    async def forbidden(*_args, **_kwargs):
        raise AssertionError("cancelled terminal capture must not start report publication")

    monkeypatch.setattr(store, "_write_checkpoint_transaction", blocked_write)
    monkeypatch.setattr(owner, "_persist_report", forbidden)
    task = asyncio.create_task(owner._stage_report([], [], [], CorrelationGraph()))
    try:
        assert await asyncio.to_thread(entered.wait, 5)
        task.cancel("terminal cancellation")
        await asyncio.sleep(0)
        assert not task.done()
        assert owner._checkpoint_lock.locked() and store._checkpoint_lock.locked()
        release.set()
        with pytest.raises(asyncio.CancelledError) as cancelled:
            await task
        assert originally_raised(cancelled.value).args == ("terminal cancellation",)
        assert not owner._checkpoint_lock.locked() and not store._checkpoint_lock.locked()
        checkpoint = await store.get_checkpoint()
        assert checkpoint.terminal_analysis_snapshot is not None
        assert not checkpoint.terminal_analysis_snapshot.assets
    finally:
        release.set()
        await asyncio.gather(task, return_exceptions=True)


@pytest.mark.parametrize("legacy", [False, True])
async def test_reference_recovery_drops_invalidated_terminal_snapshot(tmp_path, legacy):
    owner = _owner(tmp_path)
    fixture = _terminal_report()
    reference = JSReference(
        url=fixture.assets[0].url, method=LoadMethod.NETWORK_CAPTURE,
        body_ref=None if legacy else JSReferenceBodyRef(
            kind="captured_bytes", sha256="a" * 64, plaintext_size=1,
        ),
    )
    checkpoint = _checkpoint(capture_terminal_analysis(fixture), js_refs=[reference])
    if legacy:
        owner.config.crawler.use_headless = True
        invalidated = owner._migrate_legacy_bodyless_headless_checkpoint(
            checkpoint, fixture.seed_urls,
        )
    else:
        invalidated = owner._invalidate_reference_body_checkpoint(
            checkpoint, fixture.seed_urls, [reference],
        )
    assert invalidated.terminal_analysis_snapshot is None
    assert not invalidated.asset_hashes
    await owner._finding_store.store_checkpoint(invalidated)
    restored = await owner._finding_store.get_checkpoint()
    assert restored.terminal_analysis_snapshot is None and not restored.asset_hashes
