"""Offline remote receipts observe native terminals without changing scan behavior."""

import asyncio
import json

import pytest
from click.testing import CliRunner

import bundleInspector.cli as cli
from bundleInspector.config import Config, OutputFormat
from bundleInspector.core import performance_cli, performance_remote
from bundleInspector.core.orchestrator import BundleInspector, Orchestrator
from bundleInspector.core.performance_metrics import PerformanceCollector, activate_collector
from bundleInspector.core.progress import PipelineStage
from bundleInspector.storage.finding_store import FindingStore
from bundleInspector.storage.models import PipelineCheckpoint, Report


def _pipeline(tmp_path, monkeypatch, *, error=None, execution="auto"):
    config = Config(
        cache_dir=tmp_path / "cache", job_id="remote-receipt",
        crawler={"use_headless": False}, quiet=True, performance={"execution": execution},
    )

    async def crawl(owner, *_args):
        owner.progress.start_stage(PipelineStage.CRAWL)
        if error is not None:
            raise error
        owner.progress.complete_stage()
        return []

    async def download(owner, *_args):
        owner.progress.start_stage(PipelineStage.DOWNLOAD)
        owner.progress.complete_stage()
        return []

    monkeypatch.setattr(Orchestrator, "_stage_crawl", crawl)
    monkeypatch.setattr(Orchestrator, "_stage_download", download)
    return config


@pytest.mark.parametrize("enabled", [False, True])
def test_remote_cli_receipt_is_opt_in_and_native_output_is_preserved(tmp_path, monkeypatch, enabled):
    config = _pipeline(tmp_path, monkeypatch)
    monkeypatch.setattr(cli, "_build_config", lambda **_kwargs: config)
    receipt_path = tmp_path / "receipt.json"
    output_path = tmp_path / "report.json"
    arguments = ["scan", "https://private-receipt.example/secret", "-q", "-o", str(output_path)]
    config.output.output_file = output_path
    config.output.format = OutputFormat.JSON
    if enabled:
        arguments += ["--performance-receipt", str(receipt_path)]
    else:
        def forbidden(**_kwargs):
            raise AssertionError("disabled receipt constructed a collector")
        monkeypatch.setattr(performance_cli, "PerformanceCollector", forbidden)
    result = CliRunner().invoke(cli.main, arguments)
    assert result.exit_code == 0, result.output
    assert json.loads(output_path.read_text(encoding="utf-8"))["job_id"] == "remote-receipt"
    assert receipt_path.exists() is enabled
    if enabled:
        text = receipt_path.read_text(encoding="utf-8")
        receipt = json.loads(text)
        assert receipt["terminal"] == {
            "collection": "completed", "analysis": "completed",
            "publication": "completed", "output": "completed",
        }
        assert receipt["checkpoint_generation"] >= 1
        assert receipt["metadata"]["workload_manifest_digest"] is not None
        assert receipt["phases"]["checkpoint"]["completed"] >= 1
        assert "private-receipt.example" not in text
        assert "remote-receipt" not in text
        assert "conflicting_metadata" not in receipt["invalid_reasons"]


@pytest.mark.parametrize("cancelled", [False, True])
async def test_remote_collection_failure_closes_span_and_preserves_exception(
    tmp_path, monkeypatch, cancelled,
):
    error = asyncio.CancelledError("private-receipt-error") if cancelled else ValueError("private-receipt-error")
    config = _pipeline(tmp_path, monkeypatch, error=error)
    collector = PerformanceCollector()
    with activate_collector(collector), pytest.raises(type(error)) as caught:
        await BundleInspector(config).scan(["https://example.test"])
    assert caught.value is error
    receipt = collector.finish()
    status = "cancelled" if cancelled else "failed"
    assert receipt["terminal"]["collection"] == status
    assert receipt["terminal"]["analysis"] == status
    assert receipt["terminal"]["publication"] == "not_started"
    assert receipt["phases"]["crawl"][status] == 1
    assert "active_spans" not in receipt["invalid_reasons"]
    assert "private-receipt-error" not in json.dumps(receipt)


async def test_remote_store_failure_does_not_replace_completed_analysis(tmp_path, monkeypatch):
    config = _pipeline(tmp_path, monkeypatch)

    async def failed(*_args, **_kwargs):
        raise OSError("private-storage-error")

    monkeypatch.setattr(FindingStore, "store_report", failed)
    collector = PerformanceCollector()
    with activate_collector(collector):
        report = await BundleInspector(config).scan(["https://example.test"])
    receipt = collector.finish()
    assert receipt["terminal"]["analysis"] == "completed"
    assert receipt["terminal"]["publication"] == "failed"
    assert report.completeness.status.value == "partial"
    assert "private-storage-error" not in json.dumps(receipt)


@pytest.mark.parametrize("execution", ["legacy", "isolated"])
@pytest.mark.parametrize("cancelled", [False, True])
def test_remote_output_failure_keeps_storage_and_analysis_complete(tmp_path, monkeypatch, cancelled, execution):
    config = _pipeline(tmp_path, monkeypatch, execution=execution)
    monkeypatch.setattr(cli, "_build_config", lambda **_kwargs: config)
    receipt_path = tmp_path / "receipt.json"
    output_path = tmp_path / "report.json"
    output_path.write_text("existing-output", encoding="utf-8")
    config.output.output_file = output_path
    config.output.format = OutputFormat.JSON
    error = KeyboardInterrupt("private-output-error") if cancelled else OSError("private-output-error")

    def failed(*_args, **_options):
        raise error

    writer = "atomic_publish_text" if execution == "legacy" else "atomic_publish_text_chunks"
    monkeypatch.setattr(cli, writer, failed)
    result = CliRunner().invoke(cli.main, [
        "scan", "https://example.test", "-q", "--performance-receipt", str(receipt_path),
    ])
    assert result.exit_code == 1
    assert output_path.read_text(encoding="utf-8") == "existing-output"
    receipt = json.loads(receipt_path.read_text(encoding="utf-8"))
    assert receipt["terminal"]["analysis"] == "completed"
    assert receipt["terminal"]["publication"] == "completed"
    assert receipt["terminal"]["output"] == ("cancelled" if cancelled else "failed")
    assert "private-output-error" not in json.dumps(receipt)


async def test_checkpoint_only_advances_after_durable_success_and_legacy_stays_unknown(tmp_path, monkeypatch):
    config = _pipeline(tmp_path, monkeypatch)
    owner = Orchestrator(config)
    collector = PerformanceCollector()
    with activate_collector(collector):
        await owner._store_checkpoint(PipelineStage.CRAWL, [])
        assert owner._checkpoint_snapshot.stage_state["remote_checkpoint_generation"] == 1
        error = OSError("checkpoint-write-failed")

        async def failed(*_args):
            raise error

        monkeypatch.setattr(owner._finding_store, "store_checkpoint", failed)
        # FIX-R4T2 (R4-01 b): the failed write no longer raises. It is disclosed once with the
        # primary error identity, and neither the durable generation nor the in-memory snapshot's
        # generation advances.
        await owner._store_checkpoint(PipelineStage.CRAWL, [])
        assert owner._checkpoint_snapshot.stage_state["remote_checkpoint_generation"] == 1
        (loss,) = [
            issue for issue in owner._completeness_issues
            if issue.code == "checkpoint_persistence_failed"
        ]
        assert (loss.affected_count, loss.details["error_type"], loss.details["reason"]) == (
            1, type(error).__name__, "store_error",
        )
    assert collector.finish()["checkpoint_generation"] == 1

    owner._checkpoint_snapshot = PipelineCheckpoint(job_id=owner.job_id, seed_urls=[], stage="crawl")
    stored = []

    async def save(checkpoint):
        stored.append(checkpoint)

    monkeypatch.setattr(owner._finding_store, "store_checkpoint", save)
    legacy = PerformanceCollector()
    with activate_collector(legacy):
        await owner._store_checkpoint(PipelineStage.CRAWL, [])
    assert stored[0].stage_state["remote_checkpoint_generation"] is None
    assert legacy.finish()["checkpoint_generation"] is None


async def test_remote_resume_does_not_claim_collection_or_publication(tmp_path, monkeypatch):
    config = _pipeline(tmp_path, monkeypatch)
    config.resume = True
    report = Report(job_id=config.job_id)

    async def resume(*_args):
        return report

    monkeypatch.setattr(BundleInspector, "_try_resume_report", resume)
    collector = PerformanceCollector()
    with activate_collector(collector):
        assert await BundleInspector(config).scan(["https://example.test"]) is report
    assert collector.finish()["terminal"] == {
        "collection": "not_started", "analysis": "completed",
        "publication": "not_started", "output": None,
    }


async def test_remote_instrumentation_failure_cannot_change_native_result(tmp_path, monkeypatch):
    config = _pipeline(tmp_path, monkeypatch)
    collector = PerformanceCollector()

    def failed(*_args, **_kwargs):
        raise RuntimeError("private-observer-error")

    monkeypatch.setattr(collector, "start_span", failed)
    monkeypatch.setattr(performance_remote, "bind_local_identity", failed)
    with activate_collector(collector):
        report = await BundleInspector(config).scan(["https://example.test"])
    assert report.job_id == config.job_id
    receipt = collector.finish()
    assert "incomplete_instrumentation" in receipt["invalid_reasons"]
    assert receipt["terminal"]["analysis"] == "completed"


@pytest.mark.parametrize("cancelled", [False, True])
async def test_remote_asset_counts_exclude_resume_and_keep_completed_sibling(tmp_path, monkeypatch, cancelled):
    from bundleInspector.core import orchestrator as orchestration
    from bundleInspector.core.asset_executor import SlotOutcome, WorkerFailure
    from tests.test_core.test_remote_analysis_prefix import _owner, _result
    from tests.test_core.test_remote_checkpoint_schedule import _assets

    owner = _owner(tmp_path, monkeypatch)
    assets = _assets(3)
    for asset in assets:
        asset.size = len(asset.content)

    async def slots(_task, requests, *, on_result, **_kwargs):
        requests = list(requests)
        assert len(requests) == 2
        await on_result(SlotOutcome(0, _result(requests[0].payload)))
        if cancelled:
            raise asyncio.CancelledError()
        await on_result(SlotOutcome(1, error=WorkerFailure("asset_worker_crashed")))

    monkeypatch.setattr(orchestration, "run_configured_asset_slots", slots)

    @performance_remote.observe_remote_run
    async def run(owner, _urls):
        await owner._stage_analyze(assets, processed_hashes={assets[0].content_hash})
        return Report(job_id=owner.job_id)

    collector = PerformanceCollector()
    with activate_collector(collector):
        if cancelled:
            with pytest.raises(asyncio.CancelledError):
                await run(owner, [])
        else:
            await run(owner, [])
    work = collector.finish()["work"]["asset"]
    assert work["admitted"] == {"count": 2, "bytes": assets[1].size + assets[2].size}
    assert work["completed"] == {"count": 1, "bytes": assets[1].size}
    assert work["cancelled" if cancelled else "failed"] == {"count": 1, "bytes": assets[2].size}
    assert work["partial"]["count"] is None


@pytest.mark.parametrize("mode", ["isolated", "serial_rule", "serial_virtual", "serial_ir"])
async def test_rule_incompleteness_is_an_asset_partial_without_inventing_parse_errors(
    tmp_path, monkeypatch, mode,
):
    from types import SimpleNamespace

    from bundleInspector.core import orchestrator as orchestration
    from bundleInspector.core.asset_executor import SlotOutcome
    from tests.test_core.test_remote_analysis_prefix import _owner, _result
    from tests.test_core.test_remote_checkpoint_schedule import _assets, _install_serial_analysis

    owner = _owner(tmp_path, monkeypatch, isolated=mode == "isolated")
    assets = _assets(1)
    assets[0].size = len(assets[0].content)
    event = {"component": "custom_rule_regex", "reason": "budget_exceeded", "partial_results": True}
    if mode == "isolated":
        async def slots(_task, requests, *, on_result, **_kwargs):
            result = list(_result(next(iter(requests)).payload))
            result[6] = [event]
            await on_result(SlotOutcome(0, tuple(result)))

        monkeypatch.setattr(orchestration, "run_configured_asset_slots", slots)
    else:
        monkeypatch.setattr(orchestration, "_parallel_workers", lambda: 1)
        _install_serial_analysis(owner, assets, monkeypatch)

        def analyze(_ir, context):
            if mode == "serial_rule":
                context.metadata["analysis_incomplete"] = [event]
            return []

        monkeypatch.setattr(owner.rule_engine, "analyze", analyze)
        if mode == "serial_virtual":
            def virtual(*_args, incomplete_events, **_kwargs):
                incomplete_events.append(event)
                return []
            monkeypatch.setattr(owner._analyzer, "_analyze_virtual_sources", virtual)
        if mode == "serial_ir":
            monkeypatch.setattr(owner.ir_builder, "build", lambda *_args: SimpleNamespace(partial=True, errors=[]))

    @performance_remote.observe_remote_run
    async def run(owner, _urls):
        await owner._stage_analyze(assets)
        return Report(job_id=owner.job_id, completeness=owner._build_completeness())

    collector = PerformanceCollector()
    with activate_collector(collector):
        report = await run(owner, [])
    receipt = collector.finish()
    assert report.completeness.status.value == "partial"
    assert receipt["terminal"]["analysis"] == "partial"
    assert receipt["work"]["asset"]["partial"] == {"count": 1, "bytes": assets[0].size}
    assert receipt["work"]["asset"]["completed"]["count"] is None
    assert assets[0].parse_errors == []


async def test_analysis_checkpoint_reuse_does_not_claim_new_collection(tmp_path, monkeypatch):
    config = _pipeline(tmp_path, monkeypatch)
    owner = Orchestrator(config)
    checkpoint = PipelineCheckpoint(job_id=owner.job_id, seed_urls=[], stage="analyze")

    async def restored(*_args):
        return checkpoint

    async def forbidden(*_args):
        pytest.fail("completed checkpoint repeated collection")

    monkeypatch.setattr(owner, "_load_checkpoint", restored)
    monkeypatch.setattr(owner, "_stage_crawl", forbidden)
    monkeypatch.setattr(owner, "_stage_download", forbidden)
    collector = PerformanceCollector()
    with activate_collector(collector):
        report = await owner.run([])
    receipt = collector.finish()
    assert report.completeness.status.value == "complete"
    assert receipt["terminal"]["collection"] == "not_started"
    assert receipt["phases"]["crawl"] is receipt["phases"]["download"] is None
    assert receipt["metadata"]["workload_manifest_digest"] is not None


@pytest.mark.parametrize("execution", ["legacy", "isolated"])
@pytest.mark.parametrize("phase", ["output", "commit"])
@pytest.mark.parametrize("boundary", ["start", "end"])
def test_cli_output_observation_failure_does_not_change_native_publication(
    tmp_path, monkeypatch, execution, phase, boundary,
):
    config = _pipeline(tmp_path, monkeypatch)
    config.performance.execution = execution
    config.output.output_file = tmp_path / "report.json"
    config.output.format = OutputFormat.JSON
    monkeypatch.setattr(cli, "_build_config", lambda **_kwargs: config)
    receipt_path = tmp_path / "receipt.json"
    start = PerformanceCollector.start_span
    end = PerformanceCollector.end_span
    tokens = set()

    def start_fault(self, observed_phase, **kwargs):
        if observed_phase == phase and boundary == "start":
            raise RuntimeError("private-span-fault")
        token = start(self, observed_phase, **kwargs)
        if observed_phase == phase:
            tokens.add(token)
        return token

    def end_fault(self, token, **kwargs):
        if token in tokens and boundary == "end":
            raise RuntimeError("private-span-fault")
        return end(self, token, **kwargs)

    monkeypatch.setattr(PerformanceCollector, "start_span", start_fault)
    monkeypatch.setattr(PerformanceCollector, "end_span", end_fault)
    result = CliRunner().invoke(cli.main, [
        "scan", "https://example.test", "-q", "--performance-receipt", str(receipt_path),
    ])
    assert result.exit_code == 0, result.output
    assert json.loads(config.output.output_file.read_text(encoding="utf-8"))["job_id"] == config.job_id
    receipt = json.loads(receipt_path.read_text(encoding="utf-8"))
    assert receipt["terminal"]["output"] == "completed"
    assert "incomplete_instrumentation" in receipt["invalid_reasons"]
    assert "private-span-fault" not in json.dumps(receipt)
