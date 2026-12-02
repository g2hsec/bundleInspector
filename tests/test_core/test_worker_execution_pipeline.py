"""Child execution summaries preserve native outputs and parent clock ownership."""

from __future__ import annotations

import asyncio
import hashlib
import json

import pytest

from bundleInspector.config import Config
from bundleInspector.core import performance_metrics as metrics
from bundleInspector.core import performance_worker as worker
from bundleInspector.core.asset_analysis import analyze_asset_task_with_telemetry, init_worker
from bundleInspector.core.asset_executor import run_configured_asset_slots
from bundleInspector.normalizer.sourcemap import SourceMapInfo
from bundleInspector.storage.models import JSAsset

_REFERENCE = "hmac:" + "a" * 64


def _task(value):
    collector = metrics.current_collector()
    if collector is not None:
        with collector._work_scope("pass") as complete, metrics.observed_span("rules", component="PRIVATE_TASK"):
            collector.work("pass", "admitted", bytes_count=7)
            if isinstance(value, BaseException):
                raise value
            collector.work("pass", "completed", bytes_count=7)
            complete()
    if isinstance(value, BaseException):
        raise value
    return value


def test_child_capture_restores_parent_and_does_not_duplicate_native_work():
    collector = metrics.PerformanceCollector()
    native = object()
    with metrics.activate_collector(collector), metrics.capture_counter_observations() as counters:
        envelope = worker._run_worker(worker._WorkerRequest(_task, native, _REFERENCE))
        assert metrics.current_collector() is collector
        assert metrics._COUNTER_CAPTURE.get() is counters
        assert collector._work["pass"]["admitted"]["count"] is None
    assert worker.WorkerObserver(collector).result(envelope, _REFERENCE) is native
    receipt = collector.finish()
    assert receipt["work"]["pass"]["completed"] == {"count": 1, "bytes": 7}
    assert receipt["worker_execution_observations"]["received"] == 1
    assert receipt["worker_execution_observations"]["phases"]["rules"]["count"] == 1
    assert receipt["phases"]["rules"] is None
    assert all(value is None for value in receipt["terminal"].values())
    assert "PRIVATE" not in json.dumps(receipt)


@pytest.mark.parametrize("error", [None, RuntimeError("PRIVATE_FAILURE"), asyncio.CancelledError()])
def test_execution_capture_entry_failure_preserves_result_or_original_error(monkeypatch, error):
    collector = metrics.PerformanceCollector()
    native = object()

    def fail():
        raise MemoryError("PRIVATE_CAPTURE")

    monkeypatch.setattr(worker, "capture_worker_execution", fail)
    observer = worker.WorkerObserver(collector)
    call, request, reference = observer.prepare(_task, native if error is None else error, capture_failure=True)
    with metrics.activate_collector(collector):
        capture = worker.begin_worker_failure_capture((call, request))
        try:
            if error is None:
                envelope = call(request)
                assert envelope.execution is None and envelope.incomplete
                assert observer.result(envelope, reference) is native
            else:
                with pytest.raises(type(error)) as caught:
                    call(request)
                assert caught.value is error
        finally:
            observation = worker.finish_worker_failure_capture(capture)
        assert metrics.current_collector() is collector
    if error is not None:
        observer.failure(observation, reference)
    receipt = collector.finish()
    assert receipt["worker_execution_observations"]["received"] == 0
    assert receipt["worker_execution_observations"]["missing"] == 1
    assert receipt["work"]["pass"]["admitted"]["count"] is None
    assert "PRIVATE" not in json.dumps(receipt)


def test_reference_mismatch_does_not_merge_valid_execution_summary():
    collector = metrics.PerformanceCollector()
    native = object()
    envelope = worker._run_worker(worker._WorkerRequest(_task, native, _REFERENCE))
    assert worker.WorkerObserver(collector).result(envelope, "hmac:" + "b" * 64) is native
    receipt = collector.finish()
    assert receipt["worker_execution_observations"]["received"] == 0
    assert receipt["worker_execution_observations"]["missing"] == 1
    assert receipt["work"]["pass"]["completed"]["count"] is None


async def test_spawned_actual_analyzer_replays_pass_and_virtual_work_without_asset_duplication(tmp_path):
    config = Config(cache_dir=tmp_path, performance={"execution": "isolated", "workers": 1})
    content = b"const generatedLocal = 1;"
    original = "const originalLocal = 2;"
    asset = JSAsset(
        id="execution-fixture", url="https://example.invalid/PRIVATE_SOURCE.js", content=content,
        content_hash=hashlib.sha256(content).hexdigest(), size=len(content), is_first_party=True,
    )
    sourcemap = SourceMapInfo(
        url=None, content=None, is_inline=True, sources=["src/PRIVATE_ORIGINAL.js"],
        sources_content=[original], mappings="",
    )
    payload = (0, asset, None, sourcemap, config)
    direct_collector = metrics.PerformanceCollector()
    init_worker(config)
    with metrics.activate_collector(direct_collector):
        expected = analyze_asset_task_with_telemetry((0, asset.model_copy(deep=True), None, sourcemap, config))
    direct = direct_collector.finish()
    collector = metrics.PerformanceCollector()
    # The caller already owns the asset boundary; only inner work is imported.
    collector.work("asset", "admitted", bytes_count=len(content))
    with metrics.activate_collector(collector):
        (actual,) = await run_configured_asset_slots(
            analyze_asset_task_with_telemetry, [payload], config=config, initializer=init_worker, initargs=(config,),
        )
    assert actual == expected
    receipt = collector.finish()
    for kind in ("pass", "virtual_source"):
        assert receipt["work"][kind] == direct["work"][kind]
        assert receipt["work"][kind]["completed"]["count"] > 0
    assert receipt["work"]["asset"]["admitted"] == {"count": 1, "bytes": len(content)}
    assert receipt["work"]["asset"]["completed"]["count"] is None
    execution = receipt["worker_execution_observations"]
    assert execution["received"] == 1 and execution["missing"] == 0
    for phase in ("parse", "ir", "rules", "virtual_source"):
        assert execution["phases"][phase]["count"] > 0
        assert execution["phases"][phase]["wall_ns"] >= 0
        assert receipt["phases"][phase] is None
    assert "PRIVATE" not in json.dumps(receipt)
