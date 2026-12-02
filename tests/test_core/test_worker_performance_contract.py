"""Source-free child durations are not parent-clock spans or analysis outcomes."""

from __future__ import annotations

import json

import pytest

from bundleInspector.core import performance_metrics as metrics


def _timings(wall=20, cpu=10, initializer=None):
    return {"call": {"wall_ns": wall, "cpu_ns": cpu}, "initializer": initializer}


def test_worker_durations_do_not_extend_parent_wall_union(monkeypatch):
    clock = [0]
    monkeypatch.setattr(metrics.time, "perf_counter_ns", lambda: clock[0])
    monkeypatch.setattr(metrics.time, "thread_time_ns", lambda: clock[0] // 2)
    collector = metrics.PerformanceCollector(mode="diagnostic")
    clock[0] = 10
    token = collector.start_span("wait", component="worker_batch")
    clock[0] = 40
    collector.end_span(token)
    reference = collector.reference("private-source-and-task-canary")
    collector.worker_observation(
        reference, _timings(1_000_000, 500_000, {"wall_ns": 3_000, "cpu_ns": 2_000})
    )
    clock[0] = 50
    receipt = collector.finish()
    assert receipt["elapsed_wall_ns"] == 50
    assert receipt["attributed_wall_ns"] == 30
    assert receipt["unattributed_wall_ns"] == 20
    assert receipt["phases"]["wait"]["wall_ns"] == 30
    assert receipt["phases"]["work"] is None
    assert receipt["phases"]["startup"] is None
    assert receipt["phases"]["ipc"] is None
    worker = receipt["worker_observations"]
    assert worker["call"] == {"count": 1, "wall_ns": 1_000_000, "cpu_ns": 500_000}
    assert worker["initializer"] == {"count": 1, "wall_ns": 3_000, "cpu_ns": 2_000}
    assert worker["received"] == 1
    assert worker["missing"] == 0
    assert set(worker["unobserved_boundaries"]) == {
        "os_startup", "executor_queue_wait", "request_transport", "response_transport"
    }
    assert all(value is None for value in receipt["terminal"].values())
    assert receipt["work"]["asset"]["completed"]["count"] is None
    assert "unobserved_worker_telemetry" in receipt["invalid_reasons"]
    assert "private-source-and-task-canary" not in json.dumps(receipt)


def test_worker_initializer_absence_is_not_a_zero_sample():
    collector = metrics.PerformanceCollector()
    reference = collector.reference("task")
    collector.worker_observation(reference, _timings(initializer={"wall_ns": 5, "cpu_ns": 2}))
    collector.worker_observation(reference, _timings(30, 15))
    worker = collector.finish()["worker_observations"]
    assert worker["received"] == 2
    assert worker["call"] == {"count": 2, "wall_ns": 50, "cpu_ns": 25}
    assert worker["initializer"] == {"count": 1, "wall_ns": 5, "cpu_ns": 2}


def test_missing_worker_timing_does_not_supply_zero_duration():
    collector = metrics.PerformanceCollector()
    collector.worker_missing()
    receipt = collector.finish()
    worker = receipt["worker_observations"]
    assert worker["received"] == 0
    assert worker["missing"] == 1
    assert worker["call"] is None
    assert worker["initializer"] is None
    assert "unobserved_worker_telemetry" in receipt["invalid_reasons"]


def test_unknown_call_and_cpu_are_explicitly_incomplete():
    collector = metrics.PerformanceCollector()
    reference = collector.reference("task")
    collector.worker_observation(reference, {"call": None, "initializer": None})
    collector.worker_observation(reference, _timings(cpu=None))
    collector.worker_observation(reference, _timings())
    receipt = collector.finish()
    assert receipt["worker_observations"]["received"] == 3
    assert receipt["worker_observations"]["missing"] == 1
    assert receipt["worker_observations"]["call"] == {"count": 2, "wall_ns": 40, "cpu_ns": None}
    assert "worker_cpu_unobserved" in receipt["invalid_reasons"]


@pytest.mark.parametrize(
    "timings",
    [
        None,
        {},
        {"call": None, "initializer": None, "private-source-canary": "private-source-canary"},
        _timings(-1),
        _timings(True),
        _timings(2**63),
        _timings(cpu=float("nan")),
        _timings(initializer={"wall_ns": 1, "cpu_ns": 1, "source": "private-source-canary"}),
    ],
)
def test_invalid_worker_telemetry_is_rejected_atomically_without_leaking(timings):
    collector = metrics.PerformanceCollector(mode="diagnostic")
    collector.worker_observation(collector.reference("task"), timings)
    receipt = collector.finish()
    assert receipt["worker_observations"]["received"] == 0
    assert receipt["worker_observations"]["missing"] == 1
    assert receipt["worker_observations"]["call"] is None
    assert receipt["worker_observations"]["initializer"] is None
    assert "invalid_worker_telemetry" in receipt["invalid_reasons"]
    assert "private-source-canary" not in json.dumps(receipt)


def test_worker_reference_rejects_raw_label():
    collector = metrics.PerformanceCollector(mode="diagnostic")
    collector.worker_observation("https://private-canary.example/source.js", _timings())
    receipt = collector.finish()
    assert "invalid_worker_telemetry" in receipt["invalid_reasons"]
    assert "private-canary" not in json.dumps(receipt)


@pytest.mark.parametrize("nested", [False, True])
def test_worker_labels_reject_string_subclasses(nested):
    class AliasKey(str):
        def __new__(cls, alias):
            value = super().__new__(cls, "private-key-canary")
            value.alias = alias
            return value

        def __hash__(self):
            return hash(self.alias)

        def __eq__(self, other):
            return self.alias == other

    timings = _timings()
    if nested:
        timings["call"] = {AliasKey("wall_ns"): 1, "cpu_ns": 1}
    else:
        timings = {AliasKey("call"): timings["call"], "initializer": None}
    collector = metrics.PerformanceCollector(mode="diagnostic")
    collector.worker_observation(collector.reference("task"), timings)
    receipt = collector.finish()
    assert "invalid_worker_telemetry" in receipt["invalid_reasons"]
    assert receipt["worker_observations"]["call"] is None
    assert "private-key-canary" not in json.dumps(receipt)


def test_worker_aggregates_survive_event_ring_overflow():
    collector = metrics.PerformanceCollector(mode="diagnostic", event_limit=1)
    for index in range(4):
        collector.worker_observation(collector.reference(str(index)), _timings())
    receipt = collector.finish()
    assert receipt["worker_observations"]["received"] == 4
    assert receipt["worker_observations"]["call"] == {"count": 4, "wall_ns": 80, "cpu_ns": 40}
    assert receipt["event_count"] == 1
    assert receipt["dropped_events"] == 3


def test_worker_observations_after_finish_do_not_mutate_receipt():
    collector = metrics.PerformanceCollector()
    receipt = collector.finish()
    collector.worker_observation(collector.reference("late"), _timings())
    collector.worker_missing()
    assert collector.finish() == receipt
    receipt["worker_observations"]["received"] = 99
    assert collector.finish()["worker_observations"]["received"] == 0
