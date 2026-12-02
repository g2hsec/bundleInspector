"""Contracts for optional, bounded, source-free performance observations."""

from __future__ import annotations

import asyncio
import json
from types import SimpleNamespace

import pytest

from bundleInspector.core import performance_metrics as metrics


@pytest.fixture
def clock(monkeypatch):
    value = SimpleNamespace(wall=0, cpu=0)
    monkeypatch.setattr(metrics.time, "perf_counter_ns", lambda: value.wall)
    monkeypatch.setattr(metrics.time, "thread_time_ns", lambda: value.cpu)
    return value


def _at(clock, value):
    clock.wall = value
    clock.cpu = value // 2


def test_nested_and_overlapping_spans_attribute_wall_union(clock):
    collector = metrics.PerformanceCollector()
    _at(clock, 10)
    outer = collector.start_span("parse")
    _at(clock, 20)
    inner = collector.start_span("ir")
    _at(clock, 40)
    collector.end_span(inner)
    _at(clock, 50)
    collector.end_span(outer)
    _at(clock, 60)
    left = collector.start_span("analyze")
    _at(clock, 70)
    right = collector.start_span("detector")
    _at(clock, 80)
    collector.end_span(left)
    _at(clock, 90)
    collector.end_span(right)
    _at(clock, 100)
    receipt = collector.finish()
    assert receipt["attributed_wall_ns"] == 70
    assert receipt["unattributed_wall_ns"] == 30
    assert receipt["phases"]["parse"]["wall_ns"] == 40
    assert receipt["phases"]["parse"]["cpu_ns"] == 20
    assert sum(row["wall_ns"] for row in receipt["phases"].values() if row) == 100
    assert receipt["peak_active_spans"] == 2
    assert receipt["active_span_count"] == 0
    receipt["terminal"]["analysis"] = "changed"
    assert collector.finish()["terminal"]["analysis"] is None


@pytest.mark.parametrize(
    ("error", "status"),
    [
        (ValueError("private-error"), "failed"),
        (asyncio.CancelledError("private-error"), "cancelled"),
        (KeyboardInterrupt("private-error"), "cancelled"),
    ],
)
def test_measured_span_closes_and_preserves_failure(clock, error, status):
    collector = metrics.PerformanceCollector(mode="diagnostic")
    with metrics.activate_collector(collector):
        _at(clock, 10)
        with pytest.raises(type(error)) as caught:
            with metrics.measured_span("rules", component="private-rule"):
                _at(clock, 30)
                raise error
        assert caught.value is error
    receipt = collector.finish()
    assert receipt["phases"]["rules"][status] == 1
    assert receipt["phases"]["rules"]["wall_ns"] == 20
    assert receipt["active_span_count"] == 0
    assert "private-error" not in json.dumps(receipt)
    assert "private-rule" not in json.dumps(receipt)


def test_off_is_noop_and_nested_activation_restores_context():
    assert metrics.current_collector() is None
    with metrics.measured_span("unobserved-label", component=object()):
        assert metrics.current_collector() is None
    first, second = metrics.PerformanceCollector(), metrics.PerformanceCollector()
    with metrics.activate_collector(first):
        assert metrics.current_collector() is first
        with metrics.activate_collector(second):
            assert metrics.current_collector() is second
        assert metrics.current_collector() is first
    assert metrics.current_collector() is None


@pytest.mark.parametrize("boundary", ["start_span", "end_span"])
@pytest.mark.parametrize("error", [None, ValueError("native-error"), asyncio.CancelledError(), KeyboardInterrupt()])
def test_measured_span_observation_fault_preserves_native_result_or_exception(monkeypatch, boundary, error):
    collector = metrics.PerformanceCollector()

    def broken(*_args, **_kwargs):
        raise RuntimeError("private-observation-error")

    monkeypatch.setattr(collector, boundary, broken)
    ran = []

    def work():
        with metrics.measured_span("rules"):
            ran.append(True)
            if error is not None:
                raise error
            return "native-result"

    with metrics.activate_collector(collector):
        if error is None:
            assert work() == "native-result"
        else:
            with pytest.raises(type(error)) as caught:
                work()
            assert caught.value is error
    assert ran == [True]
    receipt = collector.finish()
    assert "incomplete_instrumentation" in receipt["invalid_reasons"]
    assert "private-observation-error" not in json.dumps(receipt)


def test_counts_bytes_terminal_and_fixed_counters(clock):
    collector = metrics.PerformanceCollector()
    for kind in metrics.KINDS:
        for number, status in enumerate(metrics.STATUSES, 1):
            collector.work(kind, status, count=number, bytes_count=number * 10)
    collector.work("pass", "completed", count=2, bytes_count=None)
    collector.work("pass", "completed", count=1, bytes_count=20)
    collector.terminal("analysis", "complete")
    collector.terminal("analysis", "completed")
    collector.terminal("output", "failed")
    collector.counter("cache", "hits", 2)
    collector.counter("budget", "exhausted")
    collector.counter("retries", "attempts", 3)
    collector.checkpoint(4)
    receipt = collector.finish()
    assert receipt["work"]["asset"]["admitted"] == {"count": 1, "bytes": 10}
    assert receipt["work"]["virtual_source"]["not_started"] == {"count": 6, "bytes": 60}
    assert receipt["work"]["pass"]["completed"] == {"count": 5, "bytes": None}
    assert receipt["terminal"]["analysis"] == "completed"
    assert receipt["terminal"]["output"] == "failed"
    assert receipt["cache"]["hits"] == 2
    assert receipt["budget"]["exhausted"] == 1
    assert receipt["retries"]["attempts"] == 3
    assert receipt["checkpoint_generation"] == 4
    assert "work_bytes_unobserved" in receipt["invalid_reasons"]
    assert "conflicting_terminal" not in receipt["invalid_reasons"]
    assert receipt["events"] == []


@pytest.mark.parametrize(("count", "size"), [(1, 20), (2, 19)])
def test_observed_work_terminal_mismatch_is_invalid(clock, count, size):
    collector = metrics.PerformanceCollector()
    for status in metrics.STATUSES:
        collector.work("asset", status, count=0, bytes_count=0)
    collector.work("asset", "admitted", count=2, bytes_count=20)
    collector.work("asset", "completed", count=count, bytes_count=size)
    assert "work_terminal_mismatch" in collector.finish()["invalid_reasons"]


def test_complete_balanced_observations_can_be_valid(clock):
    collector = metrics.PerformanceCollector(
        metadata={
            "engine_revision": "a" * 40,
            "package_fingerprint": "b" * 64,
            "config_fingerprint": "c" * 64,
            "workload_manifest_digest": "d" * 64,
            "workload_id": "test",
            "environment_profile": "test",
            "cache_mode": "cold",
            "worker_policy": "one",
        }
    )
    for kind in metrics.KINDS:
        for status in metrics.STATUSES:
            collector.work(kind, status, count=0, bytes_count=0)
    collector.work("asset", "admitted", count=2, bytes_count=20)
    collector.work("asset", "completed", count=2, bytes_count=20)
    for axis in metrics.AXES:
        collector.terminal(axis, "completed")
    for family, names in metrics.COUNTERS.items():
        for name in names:
            collector.counter(family, name, amount=0)
    for resource in metrics.RESOURCES:
        collector.resource(resource, 0)
    for phase in ("queue", "startup", "ipc", "wait", "commit"):
        collector.end_span(collector.start_span(phase))
    collector.checkpoint(0)
    collector.memory_cap(1000)
    collector.memory_sample(100, process_count=1)
    token = collector.start_span("work")
    _at(clock, 100)
    collector.end_span(token)
    receipt = collector.finish()
    assert receipt["valid"] is True
    assert receipt["invalid_reasons"] == []


@pytest.mark.parametrize(
    "limits",
    [
        {"event_limit": 2},
        {"detail_bytes_limit": 180},
        {"event_bytes_limit": 20},
    ],
)
def test_diagnostic_limits_drop_details_not_aggregates_or_terminal(clock, limits):
    collector = metrics.PerformanceCollector(mode="diagnostic", **limits)
    for _ in range(6):
        collector.work("asset", "admitted", bytes_count=10)
    collector.terminal("output", "completed")
    receipt = collector.finish()
    assert receipt["work"]["asset"]["admitted"] == {"count": 6, "bytes": 60}
    assert receipt["terminal"]["output"] == "completed"
    assert receipt["dropped_events"] > 0
    assert receipt["event_count"] <= limits.get("event_limit", metrics.MAX_EVENTS)
    assert receipt["event_bytes"] <= limits.get("detail_bytes_limit", metrics.MAX_DETAIL_BYTES)
    assert all(
        len(json.dumps(event, separators=(",", ":"), ensure_ascii=True).encode())
        <= limits.get("event_bytes_limit", metrics.MAX_EVENT_BYTES)
        for event in receipt["events"]
    )


@pytest.mark.parametrize(
    "limits",
    [
        {"event_limit": metrics.MAX_EVENTS + 1},
        {"detail_bytes_limit": metrics.MAX_DETAIL_BYTES + 1},
        {"event_bytes_limit": metrics.MAX_EVENT_BYTES + 1},
        {"component_limit": metrics.MAX_COMPONENTS + 1},
    ],
)
def test_limits_cannot_exceed_hard_caps(limits):
    with pytest.raises(ValueError, match="invalid_performance_limit"):
        metrics.PerformanceCollector(**limits)


def test_hmac_metadata_and_unknown_labels_never_emit_raw_data(clock):
    private = "https://private.invalid/path?token=secret-value"
    collector = metrics.PerformanceCollector(
        mode="diagnostic",
        metadata={
            "workload_id": private,
            "environment_profile": private,
            "worker_policy": private,
            "config_fingerprint": private,
            "unexpected-private-field": private,
        },
    )
    assert collector.reference(private) == collector.reference(private.encode())
    assert collector.reference(private) != metrics.PerformanceCollector().reference(private)
    token = collector.start_span("detector", component=private)
    _at(clock, 10)
    collector.end_span(token)
    collector.start_span(private)
    collector.terminal(private, private)
    collector.counter("cache", private)
    collector.invalidate(private)
    collector.incomplete("component_incomplete")
    receipt = collector.finish()
    serialized = json.dumps(receipt)
    assert private not in serialized
    assert "secret-value" not in serialized
    assert "unexpected-private-field" not in serialized
    assert collector._key.hex() not in serialized
    assert receipt["components"][0]["reference"] == collector.reference(private)
    assert receipt["metadata"]["config_fingerprint"] is None
    assert {"invalid_label", "invalid_metadata", "component_incomplete"} <= set(
        receipt["invalid_reasons"]
    )


def test_unobserved_metrics_remain_null_and_invalid(clock):
    receipt = metrics.PerformanceCollector().finish()
    assert receipt["valid"] is False
    assert all(status is None for status in receipt["terminal"].values())
    assert receipt["phases"]["parse"] is None
    assert receipt["work"]["asset"]["completed"] == {"count": None, "bytes": None}
    assert receipt["memory"]["peak_process_tree_rss_bytes"] is None
    assert receipt["resources"]["max_workers"] is None
    assert {"metadata_unobserved", "memory_unobserved", "terminal_unobserved"} <= set(
        receipt["invalid_reasons"]
    )


def test_late_metadata_is_private_validated_and_cannot_rewrite_identity(clock):
    private = "https://private.invalid/local/path?token=secret-value"
    collector = metrics.PerformanceCollector(metadata={"engine_revision": "a" * 40})
    facts = {
        "run_id": private,
        "config_fingerprint": "b" * 64,
        "environment_profile": private,
    }
    collector.bind_metadata(facts)
    collector.bind_metadata(facts)
    collector.bind_metadata({"engine_revision": "c" * 40})
    collector.bind_metadata({"config_fingerprint": private, private: private})
    receipt = collector.finish()
    assert receipt["metadata"]["engine_revision"] == "a" * 40
    assert receipt["metadata"]["config_fingerprint"] == "b" * 64
    assert receipt["metadata"]["run_id"] == collector.reference(private)
    assert receipt["metadata"]["environment_profile"] == collector.reference(private)
    assert {"invalid_metadata", "conflicting_metadata"} <= set(receipt["invalid_reasons"])
    assert private not in json.dumps(receipt)
    collector.bind_metadata({"package_fingerprint": "d" * 64})
    assert collector.finish() == receipt


def test_memory_observations_preserve_peak_and_explicit_completeness(clock):
    collector = metrics.PerformanceCollector()
    collector.memory_cap(1000)
    collector.memory_sample(100, process_count=1)
    _at(clock, 100_000_000)
    collector.memory_sample(120, process_count=2)
    collector.resource("workers", 2)
    collector.resource("workers", 1)
    receipt = collector.finish()
    assert receipt["memory"]["sample_count"] == 2
    assert receipt["memory"]["peak_process_tree_rss_bytes"] == 120
    assert receipt["memory"]["cap_bytes"] == 1000
    assert receipt["resources"]["max_workers"] == 2
    assert "memory_unobserved" not in receipt["invalid_reasons"]
    assert receipt["memory"]["complete"] is True
    incomplete = metrics.PerformanceCollector()
    incomplete.memory_sample(120, complete=False)
    assert "memory_incomplete" in incomplete.finish()["invalid_reasons"]


@pytest.mark.parametrize("missing_slots", [(50,), (50, 51)])
def test_memory_missing_sample_threshold_is_strictly_above_one_percent(clock, missing_slots):
    collector = metrics.PerformanceCollector()
    for slot in range(100):
        _at(clock, slot * metrics.MEMORY_SAMPLE_INTERVAL_NS)
        if slot not in missing_slots:
            collector.memory_sample(100, process_count=1)
    receipt = collector.finish()
    assert receipt["memory"]["expected_sample_slots"] == 100
    assert receipt["memory"]["missing_sample_slots"] == len(missing_slots)
    assert ("memory_incomplete" in receipt["invalid_reasons"]) == (len(missing_slots) > 1)


@pytest.mark.parametrize("gap_start", [0, 990, 1989])
def test_memory_long_head_internal_and_tail_gaps_are_invalid(clock, gap_start):
    collector = metrics.PerformanceCollector()
    for slot in range(2000):
        _at(clock, slot * metrics.MEMORY_SAMPLE_INTERVAL_NS)
        if not gap_start <= slot < gap_start + 11:
            collector.memory_sample(100, process_count=1)
    receipt = collector.finish()
    assert receipt["memory"]["missing_sample_slots"] == 11
    assert receipt["memory"]["missing_sample_slots"] * 100 < 2000
    assert receipt["memory"]["max_sample_gap_ns"] > metrics.MAX_MEMORY_SAMPLE_GAP_NS
    assert "memory_incomplete" in receipt["invalid_reasons"]


def test_duplicate_samples_do_not_fill_missing_slots_and_future_time_is_invalid(clock):
    collector = metrics.PerformanceCollector()
    for _ in range(5):
        collector.memory_sample(100, process_count=1)
    _at(clock, 300_000_000)
    collector.memory_sample(100, process_count=1)
    receipt = collector.finish()
    assert receipt["memory"]["sample_count"] == 6
    assert receipt["memory"]["observed_sample_slots"] == 2
    assert receipt["memory"]["missing_sample_slots"] == 2
    assert "memory_incomplete" in receipt["invalid_reasons"]
    future = metrics.PerformanceCollector()
    future.memory_sample(100, timestamp_ns=clock.wall + 1, process_count=1)
    assert {"clock_invalid", "memory_incomplete"} <= set(future.finish()["invalid_reasons"])


def test_active_span_and_terminal_conflict_cannot_be_success(clock):
    collector = metrics.PerformanceCollector(component_limit=1)
    collector.start_span("parse", component="first")
    collector.start_span("parse", component="second")
    collector.terminal("analysis", "completed")
    collector.terminal("analysis", "failed")
    _at(clock, 10)
    receipt = collector.finish()
    assert receipt["phases"]["parse"]["count"] == 2
    assert len(receipt["components"]) == 1
    assert receipt["active_span_count"] == 2
    assert {"active_spans", "component_limit", "conflicting_terminal"} <= set(
        receipt["invalid_reasons"]
    )


@pytest.mark.parametrize("complete", [False, True])
def test_work_scope_closes_only_explicitly_completed_observation(clock, complete):
    collector = metrics.PerformanceCollector()
    with collector._work_scope("virtual_source") as mark_complete:
        if complete:
            mark_complete()
            mark_complete()
    mark_complete()  # An expired callback cannot close an incomplete observation.
    receipt = collector.finish()
    value = 0 if complete else None
    assert all(
        row == {"count": value, "bytes": value}
        for row in receipt["work"]["virtual_source"].values()
    )
    for kind in ("asset", "pass"):
        assert all(row == {"count": None, "bytes": None} for row in receipt["work"][kind].values())
    assert receipt["valid"] is False


@pytest.mark.parametrize("byte_count", [7, None])
def test_work_scope_preserves_totals_and_unknown_bytes(clock, byte_count):
    collector = metrics.PerformanceCollector()
    for _ in range(2):
        with collector._work_scope("virtual_source") as mark_complete:
            collector.work("virtual_source", "admitted", bytes_count=byte_count)
            collector.work("virtual_source", "completed", bytes_count=byte_count)
            mark_complete()
            mark_complete()
    receipt = collector.finish()
    group = receipt["work"]["virtual_source"]
    expected = {"count": 2, "bytes": None if byte_count is None else 14}
    assert group["admitted"] == group["completed"] == expected
    assert all(group[status] == {"count": 0, "bytes": 0} for status in metrics.STATUSES[2:])
    assert ("work_bytes_unobserved" in receipt["invalid_reasons"]) == (byte_count is None)
    assert "work_terminal_mismatch" not in receipt["invalid_reasons"]
    assert collector.finish() == receipt


@pytest.mark.parametrize("failure_first", [False, True])
def test_work_scope_failure_is_not_repaired_by_completed_scope(clock, failure_first):
    collector = metrics.PerformanceCollector()
    native_error = asyncio.CancelledError("PRIVATE_SCOPE_ABORT")
    for failed in (failure_first, not failure_first):
        if failed:
            with pytest.raises(asyncio.CancelledError) as caught:
                with collector._work_scope("virtual_source") as mark_complete:
                    # Even all observed rows and an early completion marker cannot hide an abort.
                    for kind in metrics.KINDS:
                        for status in metrics.STATUSES:
                            collector.work(kind, status, count=0, bytes_count=0)
                    mark_complete()
                    raise native_error
            assert caught.value is native_error
        else:
            with collector._work_scope("virtual_source") as mark_complete:
                mark_complete()
    receipt = collector.finish()
    assert "work_unobserved" in receipt["invalid_reasons"]
    assert receipt["valid"] is False
    assert "PRIVATE_SCOPE_ABORT" not in json.dumps(receipt)


def test_work_scope_completed_inner_cannot_close_active_outer(clock):
    collector = metrics.PerformanceCollector()
    with collector._work_scope("virtual_source") as outer_complete:
        with collector._work_scope("virtual_source") as inner_complete:
            inner_complete()
        receipt = collector.finish()
        assert all(
            row == {"count": None, "bytes": None}
            for row in receipt["work"]["virtual_source"].values()
        )
        assert "work_unobserved" in receipt["invalid_reasons"]
        outer_complete()
    assert collector.finish() == receipt


def test_work_scope_does_not_complete_unscoped_work(clock):
    collector = metrics.PerformanceCollector()
    collector.work("virtual_source", "admitted", bytes_count=9)
    with collector._work_scope("virtual_source") as mark_complete:
        mark_complete()
    group = collector.finish()["work"]["virtual_source"]
    assert group["admitted"] == {"count": 1, "bytes": 9}
    assert all(
        group[status] == {"count": None, "bytes": None} for status in metrics.STATUSES[1:]
    )


@pytest.mark.parametrize(("count", "size"), [(1, 20), (2, 19)])
def test_work_scope_completion_keeps_terminal_mismatch_invalid(clock, count, size):
    collector = metrics.PerformanceCollector()
    with collector._work_scope("virtual_source") as mark_complete:
        collector.work("virtual_source", "admitted", count=2, bytes_count=20)
        collector.work("virtual_source", "completed", count=count, bytes_count=size)
        mark_complete()
    assert "work_terminal_mismatch" in collector.finish()["invalid_reasons"]
