"""Returned worker-call counters stay bounded, source-free and fail open."""

from __future__ import annotations

import asyncio
import json

import pytest

from bundleInspector.core import performance_metrics as metrics
from bundleInspector.core import performance_worker as worker

_REFERENCE = "hmac:" + "a" * 64
_MAX_COUNTER = 2**63 - 1
_TIMINGS = {"call": {"wall_ns": 1, "cpu_ns": 1}, "initializer": None}


def _cache_values(**changes):
    values = dict.fromkeys(metrics.COUNTER_SCOPES["protected_parse_cache.cache"][1], 0)
    values.update(changes)
    return values


def _emit(value):
    metrics.record_counter_observation("protected_parse_cache.cache", **_cache_values(hits=1, reuses=1))
    if isinstance(value, BaseException):
        raise value
    return value


def _observations(receipt):
    return {row["scope"]: row["values"] for row in receipt["counter_observations"]}


def test_capture_is_call_local_and_restores_inherited_collector_and_sink():
    collector = metrics.PerformanceCollector()
    observer = worker.WorkerObserver(collector)
    native = object()
    with metrics.activate_collector(collector), metrics.capture_counter_observations() as inherited:
        _emit(None)
        envelope = worker._run_worker(worker._WorkerRequest(_emit, native, _REFERENCE))
        assert metrics.current_collector() is collector
        assert metrics._COUNTER_CAPTURE.get() is inherited
        assert inherited.snapshot() == {"protected_parse_cache.cache": _cache_values(hits=1, reuses=1)}
        assert not collector._counter_observations
    assert observer.result(envelope, _REFERENCE) is native
    assert _observations(collector.finish()) == {
        "protected_parse_cache.cache": _cache_values(hits=1, reuses=1),
    }


@pytest.mark.parametrize("error", [RuntimeError("PRIVATE_NATIVE"), asyncio.CancelledError(), KeyboardInterrupt()])
def test_failed_native_call_keeps_exception_identity_and_no_counter_reply(error):
    collector = metrics.PerformanceCollector()
    observer = worker.WorkerObserver(collector)
    with metrics.activate_collector(collector), metrics.capture_counter_observations() as inherited:
        with pytest.raises(type(error)) as caught:
            worker._run_worker(worker._WorkerRequest(_emit, error, _REFERENCE))
        assert caught.value is error
        assert metrics.current_collector() is collector
        assert metrics._COUNTER_CAPTURE.get() is inherited
        assert inherited.snapshot() == {}
    observer.missing(_REFERENCE)
    receipt = collector.finish()
    assert receipt["worker_observations"]["missing"] == 1
    assert receipt["counter_observations"] == []
    assert all(value is None for value in receipt["cache"].values())


@pytest.mark.parametrize("stage", ["create", "record", "snapshot"])
def test_capture_failure_keeps_native_result_and_marks_incomplete(monkeypatch, stage):
    collector = metrics.PerformanceCollector()

    def fail(*_args, **_kwargs):
        raise MemoryError("PRIVATE_CAPTURE_FAILURE")

    name = {"create": "__init__", "record": "record", "snapshot": "snapshot"}[stage]
    monkeypatch.setattr(metrics._CounterCapture, name, fail)
    native = object()
    with metrics.activate_collector(collector):
        envelope = worker._run_worker(worker._WorkerRequest(_emit, native, _REFERENCE))
        assert metrics.current_collector() is collector
    assert envelope.value is native and envelope.counters is None and envelope.incomplete
    assert worker.WorkerObserver(collector).result(envelope, _REFERENCE) is native
    receipt = collector.finish()
    assert receipt["counter_observations"] == []
    assert all(value is None for value in receipt["cache"].values())
    assert "incomplete_instrumentation" in receipt["incomplete_codes"]
    assert "PRIVATE_CAPTURE_FAILURE" not in json.dumps(receipt)


def test_disabled_observer_does_not_create_capture(monkeypatch):
    def fail(*_args, **_kwargs):
        raise AssertionError("disabled path tried to create a counter capture")

    monkeypatch.setattr(metrics._CounterCapture, "__init__", fail)
    native = object()
    with metrics.activate_collector(None):
        assert worker.create_worker_observer() is None
        assert _emit(native) is native
    assert metrics._COUNTER_CAPTURE.get() is None


def test_capture_entry_failure_does_not_reactivate_inherited_observers(monkeypatch):
    collector = metrics.PerformanceCollector()
    native = object()

    def fail():
        raise MemoryError("PRIVATE_CAPTURE_ENTRY")

    with metrics.activate_collector(collector), metrics.capture_counter_observations() as inherited:
        monkeypatch.setattr(worker, "capture_counter_observations", fail)
        envelope = worker._run_worker(worker._WorkerRequest(_emit, native, _REFERENCE))
        assert metrics.current_collector() is collector
        assert metrics._COUNTER_CAPTURE.get() is inherited
        assert inherited.snapshot() == {}
        assert not collector._counter_observations
    assert envelope.value is native and envelope.counters is None and envelope.incomplete


class _StringSubclass(str):
    pass


class _DictSubclass(dict):
    pass


@pytest.mark.parametrize("malformed", [
    [],
    _DictSubclass(),
    {"PRIVATE_SOURCE_SCOPE": {}},
    {_StringSubclass("protected_parse_cache.cache"): _cache_values(hits=1)},
    {"protected_parse_cache.cache": _DictSubclass(_cache_values(hits=1))},
    {"protected_parse_cache.cache": {_StringSubclass(name): value for name, value in _cache_values().items()}},
    {"protected_parse_cache.cache": _cache_values(hits=True)},
    {"protected_parse_cache.cache": _cache_values(hits=-1)},
    {"protected_parse_cache.cache": _cache_values(hits=_MAX_COUNTER + 1)},
    {"protected_parse_cache.cache": {"hits": 1}},
    {"protected_parse_cache.cache": _cache_values(PRIVATE_LABEL=1)},
    {"public_static_analysis.ast_nodes": {"work": "PRIVATE_SOURCE", "limit": 1, "exhausted": 0}},
])
def test_malformed_child_counters_are_rejected_before_any_replay(malformed):
    # A valid earlier row must not leak through when a later row is malformed.
    if type(malformed) is dict and "protected_ir_cache.cache" not in malformed:
        malformed = {"protected_ir_cache.cache": _cache_values(hits=2), **malformed}
    collector = metrics.PerformanceCollector()
    native = object()
    envelope = worker._WorkerResult(native, _REFERENCE, _TIMINGS, counters=malformed)
    assert worker.WorkerObserver(collector).result(envelope, _REFERENCE) is native
    receipt = collector.finish()
    assert receipt["worker_observations"]["received"] == 1
    assert receipt["counter_observations"] == []
    assert all(value is None for value in receipt["cache"].values())
    assert "incomplete_instrumentation" in receipt["incomplete_codes"]
    assert "PRIVATE_" not in json.dumps(receipt)


def test_child_sum_overflow_discards_the_entire_capture():
    def overflow(native):
        _emit(None)
        metrics.record_counter_observation("protected_ir_cache.cache", **_cache_values(hits=_MAX_COUNTER))
        metrics.record_counter_observation("protected_ir_cache.cache", **_cache_values(hits=1))
        return native

    native = object()
    envelope = worker._run_worker(worker._WorkerRequest(overflow, native, _REFERENCE))
    assert envelope.value is native and envelope.counters is None and envelope.incomplete
    collector = metrics.PerformanceCollector()
    worker.WorkerObserver(collector).result(envelope, _REFERENCE)
    assert collector.finish()["counter_observations"] == []


def test_capture_accepts_only_fixed_scopes_and_returns_owned_native_rows():
    with metrics.capture_counter_observations() as capture:
        for scope, (_family, names) in metrics.COUNTER_SCOPES.items():
            metrics.record_counter_observation(scope, **dict.fromkeys(names, 1))
        snapshot = capture.snapshot()
        assert len(snapshot) == len(metrics.COUNTER_SCOPES)
        snapshot["protected_parse_cache.cache"]["hits"] = 99
        assert capture.snapshot()["protected_parse_cache.cache"]["hits"] == 1
        metrics.record_counter_observation("PRIVATE_EXTRA_SCOPE", hits=1)
        assert capture.snapshot() is None


@pytest.mark.parametrize("counters", [None, {}])
def test_empty_or_legacy_reply_does_not_fabricate_counter_zeroes(counters):
    collector = metrics.PerformanceCollector()
    native = worker._WorkerResult(object(), "native-reference", {})
    envelope = worker._WorkerResult(native, _REFERENCE, _TIMINGS, counters=counters)
    assert worker.WorkerObserver(collector).result(envelope, _REFERENCE) is native
    receipt = collector.finish()
    assert receipt["counter_observations"] == []
    assert all(value is None for value in receipt["cache"].values())
    assert "incomplete_instrumentation" not in receipt["incomplete_codes"]


def test_wrong_reference_never_replays_child_counters():
    collector = metrics.PerformanceCollector()
    native = object()
    envelope = worker._WorkerResult(
        native, "hmac:" + "b" * 64, _TIMINGS,
        counters={"protected_parse_cache.cache": _cache_values(hits=1)},
    )
    assert worker.WorkerObserver(collector).result(envelope, _REFERENCE) is native
    receipt = collector.finish()
    assert receipt["worker_observations"]["missing"] == 1
    assert receipt["counter_observations"] == []


def test_parent_observation_failure_preserves_native_result(monkeypatch):
    collector = metrics.PerformanceCollector()
    native = object()
    envelope = worker._run_worker(worker._WorkerRequest(_emit, native, _REFERENCE))

    def fail(*_args, **_kwargs):
        raise RuntimeError("PRIVATE_PARENT_FAILURE")

    monkeypatch.setattr(collector, "counter_observation", fail)
    assert worker.WorkerObserver(collector).result(envelope, _REFERENCE) is native
    receipt = collector.finish()
    assert "incomplete_instrumentation" in receipt["incomplete_codes"]
    assert "PRIVATE_PARENT_FAILURE" not in json.dumps(receipt)
