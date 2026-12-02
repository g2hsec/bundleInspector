"""Returned child work is bounded and does not change parent clock ownership."""

from __future__ import annotations

import copy
import json
from contextlib import contextmanager
from types import SimpleNamespace

import pytest

from bundleInspector.core import performance_metrics as metrics
from bundleInspector.core import worker_execution_observations as execution


@pytest.fixture
def clock(monkeypatch):
    value = SimpleNamespace(wall=0, cpu=0)
    monkeypatch.setattr(metrics.time, "perf_counter_ns", lambda: value.wall)
    monkeypatch.setattr(metrics.time, "thread_time_ns", lambda: value.cpu)
    return value


def _work(collector, *, count=1, size=8, status="completed", close=True):
    with collector._work_scope("pass") as complete:
        collector.work("pass", "admitted", count, size)
        collector.work("pass", status, count, size)
        if close:
            complete()
    with collector._work_scope("virtual_source") as complete:
        complete()


def _snapshot(**kwargs):
    with execution.capture_worker_execution() as capture:
        _work(metrics.current_collector(), **kwargs)
    return capture.snapshot()


def test_child_work_and_phase_snapshot_keeps_asset_and_parent_time_ownership(clock):
    parent = metrics.PerformanceCollector(mode="diagnostic")
    with parent._work_scope("asset") as complete:
        parent.work("asset", "admitted", bytes_count=5)
        parent.work("asset", "completed", bytes_count=5)
        complete()
    clock.wall = 10
    token = parent.start_span("wait")
    clock.wall = 20
    parent.end_span(token)
    with metrics.activate_collector(parent):
        with execution.capture_worker_execution() as capture:
            child = metrics.current_collector()
            _work(child)
            child.work("asset", "admitted", count=99, bytes_count=999)
            clock.wall, clock.cpu = 100, 30
            with metrics.measured_span("rules", component="PRIVATE_RULE"):
                clock.wall, clock.cpu = 130, 40
            child.incomplete("component_incomplete")
            assert not child._events and not child._components
        assert metrics.current_collector() is parent
    snapshot = capture.snapshot()
    assert set(snapshot) == set(execution.SNAPSHOT_FIELDS)
    assert set(snapshot["work"]) == {"pass", "virtual_source"}
    assert snapshot["work"]["pass"]["failed"] == {"count": None, "bytes": None}
    assert all(row["count"] is None for row in snapshot["work"]["virtual_source"].values())
    assert snapshot["invalid_codes"] == []
    assert snapshot["incomplete_codes"] == ["component_incomplete"]
    assert "PRIVATE" not in json.dumps(snapshot)
    parent.worker_execution_observation(snapshot)
    snapshot["work"]["pass"]["admitted"]["count"] = 999
    clock.wall = 200
    receipt = parent.finish()
    assert receipt["attributed_wall_ns"] == 10
    assert receipt["phases"]["rules"] is None
    assert receipt["work"]["asset"]["admitted"] == {"count": 1, "bytes": 5}
    assert receipt["work"]["pass"]["admitted"] == {"count": 1, "bytes": 8}
    assert receipt["work"]["pass"]["failed"] == {"count": 0, "bytes": 0}
    assert all(row == {"count": 0, "bytes": 0} for row in receipt["work"]["virtual_source"].values())
    observed = receipt["worker_execution_observations"]
    assert observed["received"] == 1 and observed["missing"] == 0
    assert observed["phases"]["rules"] == {
        "count": 1, "wall_ns": 30, "cpu_ns": 10, "completed": 1, "failed": 0, "cancelled": 0,
    }
    assert receipt["terminal"] == dict.fromkeys(metrics.AXES)


@pytest.mark.parametrize("unknown_first", [False, True])
def test_missing_child_poisoned_coverage_does_not_fill_unseen_status_zeroes(unknown_first):
    collector = metrics.PerformanceCollector()
    items = [None, _snapshot()] if unknown_first else [_snapshot(), None]
    for item in items:
        collector.worker_execution_observation(item)
    receipt = collector.finish()
    assert receipt["work"]["pass"]["admitted"] == {"count": 1, "bytes": 8}
    assert receipt["work"]["pass"]["failed"] == {"count": None, "bytes": None}
    assert all(row["count"] is None for row in receipt["work"]["virtual_source"].values())
    assert receipt["worker_execution_observations"]["received"] == 1
    assert receipt["worker_execution_observations"]["missing"] == 1
    assert {"work_unobserved", "unobserved_worker_execution"} <= set(receipt["invalid_reasons"])


def test_unobserved_scope_and_unknown_bytes_survive_other_closed_children():
    collector = metrics.PerformanceCollector()
    collector.worker_execution_observation(_snapshot(size=None))
    collector.worker_execution_observation(_snapshot(size=8))
    with execution.capture_worker_execution() as empty:
        pass
    collector.worker_execution_observation(empty.snapshot())
    receipt = collector.finish()
    assert receipt["work"]["pass"]["admitted"] == {"count": 2, "bytes": None}
    assert receipt["work"]["pass"]["completed"] == {"count": 2, "bytes": None}
    assert receipt["work"]["pass"]["cancelled"] == {"count": None, "bytes": None}
    assert {"work_unobserved", "work_bytes_unobserved"} <= set(receipt["invalid_reasons"])


def test_open_child_spans_and_scopes_are_not_synthetic_terminal_observations():
    with execution.capture_worker_execution() as capture:
        child = metrics.current_collector()
        _work(child, status="partial", close=False)
        child.start_span("rules")
    snapshot = capture.snapshot()
    assert snapshot["active_span_count"] == 1
    assert snapshot["phases"]["rules"]["count"] == 1
    assert snapshot["phases"]["rules"]["completed"] == 0
    collector = metrics.PerformanceCollector()
    collector.worker_execution_observation(snapshot)
    receipt = collector.finish()
    assert receipt["worker_execution_observations"]["unfinished_spans"] == 1
    assert receipt["work"]["pass"]["partial"] == {"count": 1, "bytes": 8}
    assert receipt["work"]["pass"]["failed"]["count"] is None
    assert {"active_spans", "work_unobserved"} <= set(receipt["invalid_reasons"])


def test_individual_child_terminal_mismatch_is_not_hidden_by_balanced_sibling():
    collector = metrics.PerformanceCollector()
    for admitted, completed in ((2, 1), (1, 2)):
        with execution.capture_worker_execution() as capture:
            child = metrics.current_collector()
            with child._work_scope("pass") as complete:
                child.work("pass", "admitted", admitted, admitted)
                child.work("pass", "completed", completed, completed)
                complete()
        snapshot = capture.snapshot()
        assert "work_terminal_mismatch" in snapshot["invalid_codes"]
        collector.worker_execution_observation(snapshot)
    receipt = collector.finish()
    assert receipt["work"]["pass"]["admitted"]["count"] == 3
    assert receipt["work"]["pass"]["completed"]["count"] == 3
    assert "work_terminal_mismatch" in receipt["invalid_reasons"]


@pytest.mark.parametrize("bad_field", ["extra", "kind", "bool", "bytes", "phase", "code", "active"])
def test_invalid_child_payload_is_atomic_source_free_and_marks_coverage_unknown(bad_field):
    snapshot = _snapshot()
    if bad_field == "extra":
        snapshot["PRIVATE_SOURCE"] = "PRIVATE_SOURCE"
    elif bad_field == "kind":
        snapshot["work"]["asset"] = snapshot["work"]["pass"]
    elif bad_field == "bool":
        snapshot["work"]["pass"]["admitted"]["count"] = True
    elif bad_field == "bytes":
        snapshot["work"]["pass"]["failed"]["bytes"] = 1
    elif bad_field == "phase":
        snapshot["phases"]["PRIVATE_PHASE"] = None
    elif bad_field == "code":
        snapshot["invalid_codes"] = ["PRIVATE_ERROR"]
    else:
        snapshot["active_span_count"] = 1
    collector = metrics.PerformanceCollector()
    collector.worker_execution_observation(snapshot)
    receipt = collector.finish()
    assert receipt["worker_execution_observations"]["received"] == 0
    assert receipt["worker_execution_observations"]["missing"] == 1
    assert receipt["work"]["pass"]["admitted"]["count"] is None
    assert "invalid_worker_execution" in receipt["invalid_reasons"]
    assert "PRIVATE" not in json.dumps(receipt)


@pytest.mark.parametrize("overflow", ["work", "phase"])
def test_child_subtotal_overflow_rejects_entire_merge(overflow):
    first, second = _snapshot(), _snapshot()
    if overflow == "work":
        first["work"]["pass"]["admitted"]["count"] = execution.MAX_VALUE
    else:
        row = {"count": 1, "wall_ns": execution.MAX_VALUE, "cpu_ns": 1, "completed": 1, "failed": 0, "cancelled": 0}
        first["phases"]["rules"] = row
        second["phases"]["rules"] = {**row, "wall_ns": 1}
    collector = metrics.PerformanceCollector()
    collector.worker_execution_observation(first)
    expected_work = copy.deepcopy(collector._work)
    expected_phases = copy.deepcopy(collector._worker_execution_observations["phases"])
    collector.worker_execution_observation(second)
    assert collector._work == expected_work
    assert collector._worker_execution_observations["phases"] == expected_phases
    assert collector._worker_execution_observations["received"] == 1
    assert collector._worker_execution_observations["missing"] == 1
    assert "invalid_worker_execution" in collector.finish()["invalid_reasons"]


@pytest.mark.parametrize("method", ["work", "start_span", "end_span", "incomplete"])
def test_child_direct_observer_failure_keeps_native_result_and_invalidates_capture(monkeypatch, method):
    def fail(*_args, **_kwargs):
        raise MemoryError("PRIVATE_OBSERVER")

    native = object()
    monkeypatch.setattr(metrics.PerformanceCollector, method, fail)
    with execution.capture_worker_execution() as capture:
        child = metrics.current_collector()
        _work(child)
        with metrics.measured_span("rules"):
            result = native
        child.incomplete("component_incomplete")
    assert result is native
    assert metrics.current_collector() is None
    with pytest.raises(ValueError, match="invalid_worker_execution_observation"):
        capture.snapshot()


@pytest.mark.parametrize("stage", ["enter", "mark", "exit"])
def test_child_scope_observer_fault_does_not_replace_native_exception(monkeypatch, stage):
    @contextmanager
    def broken_scope(_self, _kind):
        if stage == "enter":
            raise MemoryError("PRIVATE_OBSERVER")

        def mark():
            if stage == "mark":
                raise MemoryError("PRIVATE_OBSERVER")

        try:
            yield mark
        finally:
            if stage == "exit":
                raise MemoryError("PRIVATE_OBSERVER")

    monkeypatch.setattr(metrics.PerformanceCollector, "_work_scope", broken_scope)
    error = RuntimeError("PRIVATE_NATIVE")
    with pytest.raises(RuntimeError) as caught:
        with execution.capture_worker_execution() as capture:
            with metrics.current_collector()._work_scope("pass") as complete:
                complete()
                raise error
    assert caught.value is error
    assert metrics.current_collector() is None
    with pytest.raises(ValueError, match="invalid_worker_execution_observation"):
        capture.snapshot()


def test_finished_receipt_owns_child_aggregates_and_ignores_late_observations():
    collector = metrics.PerformanceCollector()
    collector.worker_execution_observation(_snapshot())
    receipt = collector.finish()
    collector.worker_execution_observation(_snapshot())
    collector.worker_execution_observation(None)
    receipt["worker_execution_observations"]["received"] = 999
    assert collector.finish()["worker_execution_observations"]["received"] == 1
