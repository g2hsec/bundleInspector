"""Native worker transport stays compatible when optional observations are on."""

from __future__ import annotations

import asyncio
import hashlib
import multiprocessing
from concurrent.futures import ProcessPoolExecutor

import pytest

from bundleInspector.core import performance_metrics as metrics
from bundleInspector.core import performance_worker as worker

_marker = None


def _initialize(marker):
    global _marker
    _marker = marker


def _native_tuple(param):
    # Match the existing legacy/extended request and structured result arities.
    assert len(param) in (5, 8)
    return (param[0], True, [], "native-hash", "native-parser", [], [], _marker, ())


def _identity(param):
    return param


def _native_failure(param):
    raise ValueError(param)


def _fail(*_args, **_kwargs):
    raise RuntimeError("private-instrumentation-failure")


class _Collector:
    def __init__(self):
        self.observations = []
        self.missing_count = 0
        self.incomplete_codes = []
        self.serial = 0

    def reference(self, _value):
        self.serial += 1
        return "hmac:" + f"{self.serial:064x}"

    def worker_observation(self, reference, timings):
        self.observations.append((reference, timings))

    def worker_missing(self):
        self.missing_count += 1

    def incomplete(self, code):
        self.incomplete_codes.append(code)


def _spawn_results(task, payloads, initializer, initargs, observer=None):
    if observer is not None:
        initializer, initargs = observer.pool_options(initializer, initargs)
    results = []
    with ProcessPoolExecutor(
        max_workers=1,
        mp_context=multiprocessing.get_context("spawn"),
        initializer=initializer,
        initargs=initargs,
    ) as pool:
        for param in payloads:
            call, request, reference = (
                observer.prepare(task, param) if observer is not None else (task, param, None)
            )
            result = pool.submit(call, request).result(timeout=60)
            results.append(observer.result(result, reference) if observer is not None else result)
    return results


def test_spawn_native_tuple_parity_and_initializer_reported_once():
    with metrics.activate_collector(None):
        assert worker.create_worker_observer() is None
    payloads = [(1, "private-source", None, None, "config"), (2,) + (None,) * 7]
    baseline = _spawn_results(_native_tuple, payloads, _initialize, ("ready",))
    collector = _Collector()
    with metrics.activate_collector(collector):
        observer = worker.create_worker_observer()
        observed = _spawn_results(_native_tuple, payloads, _initialize, ("ready",), observer)
    assert observed == baseline
    assert all(type(result) is tuple and len(result) == 9 for result in observed)
    assert len(collector.observations) == 2
    first, second = (timings for _, timings in collector.observations)
    assert set(first) == {"call", "initializer"}
    assert first["initializer"]["wall_ns"] >= 0
    assert second["initializer"] is None
    assert all(row["call"]["wall_ns"] >= 0 and row["call"]["cpu_ns"] >= 0 for row in (first, second))
    assert "private-source" not in repr(collector.observations)


def test_spawn_native_exception_remains_exception_and_initializer_survives():
    collector = _Collector()
    observer = worker.WorkerObserver(collector)
    initializer, initargs = observer.pool_options(_initialize, ("ready",))
    with ProcessPoolExecutor(
        max_workers=1, mp_context=multiprocessing.get_context("spawn"),
        initializer=initializer, initargs=initargs,
    ) as pool:
        task, param, reference = observer.prepare(_native_failure, "native-error")
        with pytest.raises(ValueError, match="^native-error$"):
            pool.submit(task, param).result(timeout=60)
        observer.missing(reference)
        task, param, reference = observer.prepare(_identity, ("native",))
        assert observer.result(pool.submit(task, param).result(timeout=60), reference) == ("native",)
    assert collector.missing_count == 1
    assert len(collector.observations) == 1
    assert collector.observations[0][1]["initializer"] is not None


def test_spawn_actual_asset_analyzer_result_parity():
    from bundleInspector.config import Config
    from bundleInspector.core.asset_analysis import analyze_asset_task_with_telemetry, init_worker
    from bundleInspector.storage.models import JSAsset

    config = Config()
    content = b"const workerLocalValue = 1;"
    asset = JSAsset(
        id="native-worker-fixture", url="https://example.invalid/local.js", content=content,
        content_hash=hashlib.sha256(content).hexdigest(), size=len(content),
    )
    payloads = [(0, asset, None, None, config)]
    baseline = _spawn_results(analyze_asset_task_with_telemetry, payloads, init_worker, (config,))
    collector = _Collector()
    observed = _spawn_results(
        analyze_asset_task_with_telemetry, payloads, init_worker, (config,), worker.WorkerObserver(collector)
    )
    assert observed == baseline
    assert observed[0][1] is True
    assert len(observed[0]) == 9
    assert len(collector.observations) == 1


def test_bounded_process_helper_unwraps_native_results():
    from bundleInspector.core.orchestrator import _run_bounded_process_batches

    async def run():
        return await _run_bounded_process_batches(
            _native_tuple, [(0, None, None, None, None)], workers=1, timeout=60,
            initializer=_initialize, initargs=("ready",),
        )

    with metrics.activate_collector(None):
        baseline = asyncio.run(run())
    collector = metrics.PerformanceCollector()
    with metrics.activate_collector(collector):
        observed = asyncio.run(run())
    assert observed == baseline
    assert type(observed[0]) is tuple and len(observed[0]) == 9
    receipt = collector.finish()
    assert receipt["worker_observations"]["received"] == 1
    assert receipt["worker_observations"]["call"]["count"] == 1
    assert receipt["worker_observations"]["initializer"]["count"] == 1
    assert receipt["phases"]["work"] is None
    assert receipt["phases"]["startup"] is None
    assert receipt["phases"]["ipc"] is None


def test_prepare_failure_keeps_native_request_and_result_identity(monkeypatch):
    collector = _Collector()
    observer = worker.WorkerObserver(collector)
    monkeypatch.setattr(collector, "reference", _fail)
    native = worker._WorkerResult(object(), "native-reference", {"call": None, "initializer": None})
    task, param, reference = observer.prepare(_identity, native)
    assert task is _identity and param is native and reference is None
    assert observer.result(task(param), reference) is native
    assert collector.incomplete_codes == ["incomplete_instrumentation"]


def test_initializer_and_sampling_failures_do_not_change_native_calls(monkeypatch):
    collector = _Collector()
    observer = worker.WorkerObserver(collector)
    initializer, initargs = observer.pool_options(_initialize, ("ready",))
    with monkeypatch.context() as patch:
        patch.setattr(worker, "_elapsed", _fail)
        initializer(*initargs)
    monkeypatch.setattr(worker, "_sample", _fail)
    native = ("native-value",)
    task, param, reference = observer.prepare(_identity, native)
    with metrics.activate_collector(collector):
        envelope = task(param)
        assert metrics.current_collector() is collector
    assert observer.result(envelope, reference) is native
    assert collector.observations[0][1] == {"call": None, "initializer": None}
    assert collector.incomplete_codes == ["incomplete_instrumentation"]
    task, param, _ = observer.prepare(_native_failure, "native-error")
    with pytest.raises(ValueError, match="^native-error$"):
        task(param)
