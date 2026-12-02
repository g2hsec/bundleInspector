"""FIX-T: per-work-item analysis deadline (core/analysis_deadline.py)."""

from __future__ import annotations

import functools
import pickle
import threading
import time

import pytest

from bundleInspector.core import analysis_deadline as deadline_module
from bundleInspector.core.analysis_deadline import (
    AnalysisDeadlineReached,
    WorkDeadline,
    activate,
    current_deadline,
    deadline_checkpoint,
    deadline_seconds,
    effective_work_timeout,
    finish_deadline_passed,
    run_with_work_deadline,
    soft_deadline_passed,
    walk_deadline_passed,
)

_S = 1_000_000_000


@pytest.mark.parametrize(
    ("timeout", "reserve", "walk_slice", "margin"),
    [
        (30.0, 7.5, 4.5, 1.5),
        (85.2, 21.3, 12.78, 4.26),
        (600.0, 60.0, 30.0, 10.0),
        (8.0, 3.0, 2.0, 0.8),
        (2.0, 1.0, 0.5, 0.2),
    ],
)
def test_instants_follow_the_documented_shares(timeout, reserve, walk_slice, margin) -> None:
    hard = 1_000 * _S
    deadline = WorkDeadline.ending_at(hard, timeout)
    microsecond = 1_000
    assert deadline.hard_ns == hard
    assert abs(deadline.soft_ns - (hard - reserve * _S)) <= microsecond
    assert abs(deadline.walk_ns - (hard - (reserve + walk_slice) * _S)) <= microsecond
    assert abs(deadline.finish_ns - (hard - margin * _S)) <= microsecond
    assert deadline.timeout_s == timeout


@pytest.mark.parametrize("timeout", [0.1, 0.5, 1.0, 2.0, 3.0, 12.0, 30.0, 90.0, 240.0, 600.0])
def test_instants_are_ordered_for_every_valid_window(timeout) -> None:
    hard = 50 * _S
    deadline = WorkDeadline.ending_at(hard, timeout)
    start = hard - int(timeout * _S)
    assert start <= deadline.walk_ns <= deadline.soft_ns <= deadline.finish_ns <= deadline.hard_ns


@pytest.mark.parametrize("timeout", [0.0, -1.0, float("inf"), float("nan")])
def test_invalid_windows_are_rejected(timeout) -> None:
    with pytest.raises(ValueError):
        WorkDeadline.ending_at(10 * _S, timeout)


def test_no_active_deadline_makes_every_check_a_no_op() -> None:
    assert current_deadline() is None
    assert deadline_seconds() is None
    assert not soft_deadline_passed()
    assert not walk_deadline_passed()
    assert not finish_deadline_passed()
    deadline_checkpoint()  # does not raise


def test_checks_follow_the_active_deadline_and_activation_is_scoped() -> None:
    expired = WorkDeadline.ending_at(time.monotonic_ns() - _S, 30.0)
    future = WorkDeadline.starting_now(3_000.0 / 10)
    with activate(expired):
        assert current_deadline() is expired
        assert soft_deadline_passed() and walk_deadline_passed() and finish_deadline_passed()
        with pytest.raises(AnalysisDeadlineReached):
            deadline_checkpoint()
        with activate(future):
            assert not soft_deadline_passed()
            deadline_checkpoint()
            assert deadline_seconds() == 300.0
        assert current_deadline() is expired
    assert current_deadline() is None


def test_deadline_exception_is_not_an_ordinary_exception() -> None:
    assert not issubclass(AnalysisDeadlineReached, Exception)
    expired = WorkDeadline.ending_at(time.monotonic_ns() - _S, 30.0)
    caught_by_exception_handler = False
    with activate(expired), pytest.raises(AnalysisDeadlineReached):
        try:
            deadline_checkpoint()
        except Exception:  # noqa: BLE001 - the point is that this does not catch it
            caught_by_exception_handler = True
    assert not caught_by_exception_handler


def test_activation_does_not_leak_into_other_threads() -> None:
    seen: list[object] = []
    with activate(WorkDeadline.starting_now(30.0)):
        thread = threading.Thread(target=lambda: seen.append(current_deadline()))
        thread.start()
        thread.join()
    assert seen == [None]


@pytest.mark.parametrize(
    ("base", "per_mib", "size", "expected"),
    [
        (30.0, 90.0, None, 30.0),
        (30.0, 90.0, 0, 30.0),
        (30.0, 0.0, 10 * 1024 * 1024, 30.0),
        (30.0, 90.0, 1_181, 30.0 + 90.0 * 1_181 / 1_048_576),
        (30.0, 90.0, 643_042, 30.0 + 90.0 * 643_042 / 1_048_576),
        (30.0, 90.0, 1_048_576, 120.0),
        (30.0, 90.0, 10 * 1_048_576, 120.0),
        (200.0, 90.0, 10 * 1_048_576, 600.0),
        (600.0, 90.0, 10 * 1_048_576, 600.0),
        (0.1, 90.0, 1_048_576, 0.4),
    ],
)
def test_effective_work_timeout_is_bounded(base, per_mib, size, expected) -> None:
    assert effective_work_timeout(base, per_mib, size) == pytest.approx(expected)


def test_effective_work_timeout_is_monotonic_in_size() -> None:
    values = [effective_work_timeout(30.0, 90.0, size) for size in range(0, 6 * 1_048_576, 65_536)]
    assert values == sorted(values)
    assert min(values) == 30.0 and max(values) == 120.0


@pytest.mark.parametrize("base", [0.0, -5.0, float("nan"), float("inf")])
def test_effective_work_timeout_rejects_invalid_base(base) -> None:
    with pytest.raises(ValueError):
        effective_work_timeout(base, 90.0, 1)


def _observe_deadline(payload: object) -> tuple[object, float | None, bool]:
    return payload, deadline_seconds(), soft_deadline_passed()


def test_run_with_work_deadline_activates_the_given_stop_instant() -> None:
    hard = time.monotonic_ns() + 60 * _S
    payload, seconds, passed = run_with_work_deadline(_observe_deadline, hard, 60.0, "x")
    assert (payload, seconds, passed) == ("x", 60.0, False)
    assert current_deadline() is None


def test_wrapped_task_is_picklable_for_process_pools() -> None:
    wrapped = functools.partial(run_with_work_deadline, _observe_deadline, 123, 30.0)
    restored = pickle.loads(pickle.dumps(wrapped))
    assert restored.func is deadline_module.run_with_work_deadline
    assert restored.args == (_observe_deadline, 123, 30.0)
