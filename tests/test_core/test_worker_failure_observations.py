"""Caught native slot errors can return observations without returning exception data."""

from __future__ import annotations

import asyncio
import json
import multiprocessing
import os
from dataclasses import asdict

import pytest

from bundleInspector.config import Config
from bundleInspector.core import asset_executor as executor
from bundleInspector.core import performance_metrics as metrics
from bundleInspector.core import performance_worker as worker
from bundleInspector.core.asset_executor import WorkerFailure, run_configured_asset_slots


def _emit():
    metrics.record_counter_observation(
        "protected_parse_cache.cache", hits=1, misses=0, bypasses=0, reuses=1, evictions=0,
    )


def _raise(error):
    _emit()
    raise error


def _initialize():
    pass


def _failed_initializer():
    raise RuntimeError("PRIVATE_INITIALIZER_FAILURE")


def _fixed_rss_initializer():
    worker._rss_sample = lambda: 40000


def _unserializable_result(_payload):
    _emit()
    return lambda: "PRIVATE_RESULT"


def _native_task(mode):
    _emit()
    collector = metrics.current_collector()
    with collector._work_scope("pass") as complete, metrics.observed_span("rules", component="PRIVATE_NATIVE"):
        collector.work("pass", "admitted", bytes_count=3)
        if mode == "caught":
            collector.work("pass", "failed", bytes_count=3)
            raise ValueError("PRIVATE_NATIVE_EXCEPTION")
        if mode == "lost":
            os._exit(7)
        collector.work("pass", "completed", bytes_count=3)
        complete()
        return os.getpid()


def _retry_initialize(attempt_log, crash_stage, retry_succeeds):
    with attempt_log.open("a", encoding="utf-8") as stream:
        stream.write(f"{os.getpid()}\n")
    attempt = len(attempt_log.read_text(encoding="utf-8").splitlines())
    if crash_stage == "initializer" and (attempt == 1 or not retry_succeeds):
        os._exit(7)


def _retry_task(payload):
    attempt_log, crash_stage, retry_succeeds = payload
    attempt = len(attempt_log.read_text(encoding="utf-8").splitlines())
    lost = crash_stage == "call" and (attempt == 1 or not retry_succeeds)
    return "native", _native_task("lost" if lost else "ok")


@pytest.mark.parametrize("error", [ValueError("PRIVATE_NATIVE"), MemoryError("PRIVATE_NATIVE"), asyncio.CancelledError()])
def test_opted_in_failure_preserves_exception_and_call_local_context(monkeypatch, error):
    collector = metrics.PerformanceCollector()
    observer = worker.WorkerObserver(collector)
    monkeypatch.setattr(worker, "_initializer_pending", True)
    monkeypatch.setattr(worker, "_initializer_duration", {"wall_ns": 3, "cpu_ns": 2})
    monkeypatch.setattr(worker, "_initializer_incomplete", False)
    call, request, reference = observer.prepare(_raise, error, capture_failure=True)
    with metrics.activate_collector(collector), metrics.capture_counter_observations() as inherited:
        capture = worker.begin_worker_failure_capture((call, request))
        assert capture is not None
        try:
            with pytest.raises(type(error)) as caught:
                call(request)
            assert caught.value is error
        finally:
            observation = worker.finish_worker_failure_capture(capture)
        assert metrics.current_collector() is collector
        assert metrics._COUNTER_CAPTURE.get() is inherited
        assert inherited.snapshot() == {}
        assert worker._FAILURE_CAPTURE.get() is None
    assert type(observation) is worker._WorkerFailureObservation
    assert not worker._initializer_pending
    assert worker.finish_worker_failure_capture(capture) is None
    assert "PRIVATE" not in json.dumps(asdict(observation))
    observer.failure(observation, reference)
    receipt = collector.finish()
    assert receipt["worker_observations"]["received"] == 1
    assert receipt["worker_observations"]["missing"] == 0
    assert receipt["worker_observations"]["initializer"] == {"count": 1, "wall_ns": 3, "cpu_ns": 2}
    (row,) = receipt["counter_observations"]
    assert row["values"]["hits"] == row["values"]["reuses"] == 1


@pytest.mark.parametrize("stage", ["snapshot", "envelope"])
def test_failure_telemetry_fault_never_replaces_original_error(monkeypatch, stage):
    collector = metrics.PerformanceCollector()
    observer = worker.WorkerObserver(collector)
    native_error = RuntimeError("PRIVATE_NATIVE")
    call, request, reference = observer.prepare(_raise, native_error, capture_failure=True)

    def fail(*_args, **_kwargs):
        raise MemoryError("PRIVATE_OBSERVER")

    if stage == "snapshot":
        monkeypatch.setattr(metrics._CounterCapture, "snapshot", fail)
    else:
        monkeypatch.setattr(worker, "_observation_fields", fail)
    capture = worker.begin_worker_failure_capture((call, request))
    try:
        with pytest.raises(RuntimeError) as caught:
            call(request)
        assert caught.value is native_error
    finally:
        observation = worker.finish_worker_failure_capture(capture)
    assert worker._FAILURE_CAPTURE.get() is None
    observer.failure(observation, reference)
    receipt = collector.finish()
    assert receipt["counter_observations"] == []
    assert all(value is None for value in receipt["cache"].values())
    if stage == "snapshot":
        assert observation.incomplete and observation.counters is None
        assert "incomplete_instrumentation" in receipt["incomplete_codes"]
    else:
        assert observation is None
        assert receipt["worker_observations"]["missing"] == 1
    assert "PRIVATE" not in json.dumps(receipt)


def test_failure_reference_mismatch_does_not_replay_observations():
    collector = metrics.PerformanceCollector()
    observer = worker.WorkerObserver(collector)
    observation = worker._WorkerFailureObservation(
        "hmac:" + "a" * 64,
        {"call": {"wall_ns": 1, "cpu_ns": 1}, "initializer": None},
        counters={"protected_parse_cache.cache": {"hits": 1, "misses": 0, "bypasses": 0, "reuses": 1, "evictions": 0}},
    )
    observer.failure(observation, "hmac:" + "b" * 64)
    receipt = collector.finish()
    assert receipt["worker_observations"]["received"] == 0
    assert receipt["worker_observations"]["missing"] == 1
    assert receipt["counter_observations"] == []


async def test_native_caught_failure_returns_subtotal_but_lost_process_remains_unknown(tmp_path):
    config = Config(
        cache_dir=tmp_path,
        performance={"execution": "isolated", "workers": 1, "infrastructure_retries": 0},
    )
    collector = metrics.PerformanceCollector()
    outcomes = []

    async def received(outcome):
        outcomes.append(outcome)
        assert outcome.worker_observation is None  # The private observation has already been consumed.
        return False

    with metrics.activate_collector(collector):
        results = await run_configured_asset_slots(
            _native_task, ["caught", "ok", "lost", "ok"], config=config,
            initializer=_initialize, initargs=(), on_result=received,
        )
    assert type(results[0]) is type(results[2]) is WorkerFailure
    assert str(results[0]) == "asset_worker_task_failed"
    assert str(results[2]) == "asset_worker_crashed"
    assert type(results[1]) is type(results[3]) is int
    assert results[1] != results[3]
    assert [outcome.state for outcome in outcomes] == ["failed", "result_received", "failed", "result_received"]
    assert all(outcome.attempts == 1 for outcome in outcomes)
    receipt = collector.finish()
    assert receipt["worker_observations"]["received"] == 3
    assert receipt["worker_observations"]["missing"] == 1
    assert receipt["worker_observations"]["initializer"]["count"] == 3
    execution = receipt["worker_execution_observations"]
    assert execution["received"] == 3 and execution["missing"] == 1
    assert execution["phases"]["rules"]["count"] == 3
    assert execution["phases"]["rules"]["failed"] == 1
    assert receipt["phases"]["rules"] is None
    assert receipt["work"]["pass"]["admitted"] == {"count": 3, "bytes": 9}
    assert receipt["work"]["pass"]["completed"] == {"count": 2, "bytes": 6}
    assert receipt["work"]["pass"]["failed"] == {"count": 1, "bytes": 3}
    assert receipt["work"]["pass"]["cancelled"] == {"count": None, "bytes": None}
    observations = {row["scope"]: row["values"] for row in receipt["counter_observations"]}
    assert observations["protected_parse_cache.cache"]["hits"] == 3
    assert receipt["cache"]["entries"] is None
    assert "unobserved_worker_telemetry" in receipt["invalid_reasons"]
    assert "PRIVATE" not in json.dumps(receipt)
    assert not list((tmp_path / ".worker-transport").glob("*"))


@pytest.mark.parametrize("crash_stage", ["call", "initializer"])
@pytest.mark.parametrize("retry_succeeds", [True, False], ids=["success", "crash"])
async def test_crashed_attempt_is_missing_even_after_retry_settles(
    tmp_path, crash_stage, retry_succeeds,
):
    config = Config(
        cache_dir=tmp_path,
        performance={
            "execution": "isolated", "workers": 1, "infrastructure_retries": 1,
            "worker_start_timeout_s": 30,
        },
    )
    attempt_log = tmp_path / "PRIVATE_RETRY_ATTEMPTS"
    payload = attempt_log, crash_stage, retry_succeeds
    original_children = {child.pid for child in multiprocessing.active_children()}
    collector = metrics.PerformanceCollector()
    outcomes = []

    async def received(outcome):
        outcomes.append(outcome)
        assert outcome.worker_observation is None
        return False

    with metrics.activate_collector(collector):
        results = await run_configured_asset_slots(
            _retry_task, [payload], config=config,
            initializer=_retry_initialize, initargs=payload, on_result=received,
        )
    pids = [int(value) for value in attempt_log.read_text(encoding="utf-8").splitlines()]
    assert len(pids) == len(set(pids)) == 2
    (outcome,) = outcomes
    assert outcome.attempts == 2
    if retry_succeeds:
        assert results == [("native", pids[-1])]
        assert outcome.value == results[0] and outcome.error is None
        assert outcome.state == "result_received"
    else:
        assert len(results) == 1 and type(results[0]) is WorkerFailure
        assert str(results[0]) == "asset_worker_crashed"
        assert outcome.error is results[0] and outcome.state == "failed"

    receipt = collector.finish()
    received_count = int(retry_succeeds)
    missing_count = 2 - received_count
    observations = receipt["worker_observations"]
    assert observations["received"] == received_count
    assert observations["missing"] == missing_count
    if retry_succeeds:
        assert observations["initializer"]["count"] == 1
    else:
        assert observations["initializer"] is None
    execution = receipt["worker_execution_observations"]
    assert execution["received"] == received_count and execution["missing"] == missing_count
    assert receipt["retries"] == {
        "attempts": 1, "succeeded": received_count, "failed": int(not retry_succeeds),
    }
    assert "unobserved_worker_telemetry" in receipt["invalid_reasons"]
    assert receipt["active_span_count"] == 0
    serialized = json.dumps(receipt)
    assert "PRIVATE" not in serialized and str(attempt_log) not in serialized
    assert "asset_worker_crashed" not in serialized
    attempts = receipt["worker_attempts"]["rows"]
    assert [row["attempt"] for row in attempts] == [1, 2]
    assert attempts[0]["terminal"] == "crashed"
    assert attempts[0]["stage"] == ("startup" if crash_stage == "initializer" else "work")
    assert attempts[1]["terminal"] == ("result_received" if retry_succeeds else "crashed")
    assert attempts[0]["reference"] == attempts[1]["reference"]
    assert attempts[0]["attempt_reference"] != attempts[1]["attempt_reference"]
    (estimate,) = receipt["estimation_observations"]["rows"]
    assert estimate["attempts"] == 2
    assert estimate["unobserved_attempts"] == missing_count
    assert {child.pid for child in multiprocessing.active_children()} <= original_children
    assert not list((tmp_path / ".worker-transport").glob("*"))


async def test_retry_then_cancellation_counts_each_lost_attempt_once(tmp_path, monkeypatch):
    config = Config(
        cache_dir=tmp_path,
        performance={"execution": "isolated", "workers": 1, "infrastructure_retries": 1},
    )
    collector = metrics.PerformanceCollector()
    cancellation = asyncio.CancelledError("PRIVATE_CANCELLED_RETRY")
    native_results = []

    async def received(outcome):
        native_results.append(outcome)

    async def cancelled_slots(_task, payloads, *, on_transition, **_kwargs):
        (prepared,) = payloads
        assert prepared is not None
        for state in ("queued", "starting", "ready", "running", "retrying", "starting", "ready", "running"):
            on_transition(0, state)
        raise cancellation

    monkeypatch.setattr(executor, "run_isolated_slots", cancelled_slots)
    with metrics.activate_collector(collector), pytest.raises(asyncio.CancelledError) as caught:
        await run_configured_asset_slots(
            _native_task, ["PRIVATE_INPUT"], config=config,
            initializer=_initialize, initargs=(), on_result=received,
        )
    assert caught.value is cancellation and native_results == []
    receipt = collector.finish()
    assert receipt["worker_observations"]["received"] == 0
    assert receipt["worker_observations"]["missing"] == 2
    execution = receipt["worker_execution_observations"]
    assert execution["received"] == 0 and execution["missing"] == 2
    assert [row["terminal"] for row in receipt["worker_attempts"]["rows"]] == ["crashed", "cancelled"]
    assert [row["attempt"] for row in receipt["worker_attempts"]["rows"]] == [1, 2]
    assert receipt["active_span_count"] == 0
    assert "PRIVATE" not in json.dumps(receipt)
    assert not list((tmp_path / ".worker-transport").glob("*"))


@pytest.mark.parametrize("failure_stage", ["initializer", "packing"])
async def test_native_initializer_and_output_packing_failures_preserve_child_observations(tmp_path, failure_stage):
    config = Config(
        cache_dir=tmp_path,
        performance={"execution": "isolated", "workers": 1, "infrastructure_retries": 0},
    )
    collector = metrics.PerformanceCollector()
    with metrics.activate_collector(collector):
        results = await run_configured_asset_slots(
            _unserializable_result, ["PRIVATE_INPUT"], config=config,
            initializer=_failed_initializer if failure_stage == "initializer" else _initialize,
            initargs=(),
        )
    assert len(results) == 1 and isinstance(results[0], Exception)
    receipt = collector.finish()
    observed = receipt["worker_observations"]
    assert observed["received"] == 1 and observed["initializer"]["count"] == 1
    (attempt,) = receipt["worker_attempts"]["rows"]
    assert attempt["attempt"] == 1 and attempt["terminal"] == "failed"
    if failure_stage == "initializer":
        assert observed["call"] is None and observed["missing"] == 1
        assert attempt["stage"] == "startup"
        assert receipt["counter_observations"] == [
            {"scope": "isolated_slots.admission", "family": "budget", "values": {"checks": 3, "rejections": 0}},
            {"scope": "isolated_slots.retries", "family": "retries", "values": {"attempts": 0, "succeeded": 0, "failed": 0}},
        ]
    else:
        assert observed["call"]["count"] == 1 and observed["missing"] == 0
        assert attempt["stage"] == "transport"
        assert receipt["cache"]["hits"] == 1
        assert receipt["worker_execution_observations"]["received"] == 1
    assert "PRIVATE" not in json.dumps(receipt)
    assert not list((tmp_path / ".worker-transport").glob("*"))


@pytest.mark.parametrize("failure", [False, True])
def test_rss_observer_failure_preserves_native_success_and_exception(monkeypatch, failure):
    collector = metrics.PerformanceCollector()
    observer = worker.WorkerObserver(collector)
    native = ValueError("PRIVATE_NATIVE") if failure else ("native",)

    def task(value):
        if failure:
            raise value
        return value

    def unavailable():
        raise RuntimeError("PRIVATE_OBSERVER")

    monkeypatch.setattr(worker, "_rss_sample", unavailable)
    call, request, reference = observer.prepare(task, native, capture_failure=True)
    capture = worker.begin_worker_failure_capture((call, request))
    try:
        if failure:
            with pytest.raises(ValueError) as caught:
                call(request)
            assert caught.value is native
        else:
            assert observer.result(call(request), reference) is native
    finally:
        observation = worker.finish_worker_failure_capture(capture)
    if failure:
        assert observation.rss == {"samples": 0, "sampled_peak_bytes": None}
        observer.failure(observation, reference)
    assert collector.finish()["worker_observations"]["received"] == 1


async def test_profile_miss_adjusts_later_admission_and_preserves_successful_native_results(tmp_path):
    config = Config(
        cache_dir=tmp_path,
        performance={
            "execution": "isolated", "workers": 1,
            "admission_profile": {
                "evidence_sha256": "c" * 64, "fixed_worker_overhead_bytes": 100,
                "buckets": [{"input_max_bytes": 100000, "observed_peak_bytes": 1000, "samples": 2}],
            },
        },
    )
    collector = metrics.PerformanceCollector()
    with metrics.activate_collector(collector):
        results = await run_configured_asset_slots(
            _native_task, ["ok", "ok"], config=config,
            initializer=_fixed_rss_initializer, initargs=(),
        )
    assert len(results) == 2 and type(results[0]) is int and results[0] == results[1]
    receipt = collector.finish()
    (estimate,) = receipt["estimation_observations"]["rows"]
    assert estimate["observed_attempts"] == 2 and estimate["sampled_exceedances"] == 1
    assert estimate["max_estimate_bytes"] == 50100
    (reservation,) = receipt["resource_reservations"]
    assert reservation["estimate_basis"] == "measured_bucket_with_multiplier_fallback"
    assert reservation["peaks"]["estimated_memory_bytes"] == 50100
    assert all(row["terminal"] == "result_received" for row in receipt["worker_attempts"]["rows"])
