"""FIX-R4T S-3: a legacy-pool work window starts when the worker begins the item.

A fresh `ProcessPoolExecutor` spawns its workers, imports the analysis and runs the initializer
only after the first submissions. The window used to start at submission, so that start-up was
charged to the first items (measured 4.4-5.0 s of a 30 s window under load), and after a timeout
the fresh pool's next item could time out before it started.
"""

from __future__ import annotations

import multiprocessing
import time

import pytest

from bundleInspector.core import analysis_deadline
from bundleInspector.core.analysis_deadline import current_deadline, run_started_work
from bundleInspector.core.orchestrator import _receive_start_reports, _run_bounded_process_batches

_SECOND = 1_000_000_000
_SLOW_START_S = 2.5


def _slow_initializer() -> None:
    """A worker whose start-up (spawn + import + initializer) takes noticeably long."""
    time.sleep(_SLOW_START_S)


_VERY_SLOW_START_S = 20.0


def _very_slow_initializer() -> None:
    time.sleep(_VERY_SLOW_START_S)


def _report_window(payload: object) -> tuple[object, int, int, float]:
    """Cooperative task: the instant it began and the stop instant of the window it runs in."""
    began = time.monotonic_ns()
    deadline = current_deadline()
    assert deadline is not None
    return payload, began, deadline.hard_ns, deadline.timeout_s


def _quick(payload: object) -> object:
    return payload


def _sleep_forever(payload: object) -> object:
    time.sleep(60)
    return payload


@pytest.mark.asyncio
async def test_slow_worker_start_up_is_not_charged_to_the_window() -> None:
    results = await _run_bounded_process_batches(
        _report_window, ["a", "b"], workers=2, timeout=30.0,
        initializer=_slow_initializer, initargs=(), timeout_for=lambda _payload: 6.0,
        startup_timeout=15.0,
    )

    for payload, (echo, began, hard_ns, seconds) in zip(["a", "b"], results, strict=True):
        assert echo == payload and seconds == 6.0
        # The whole window is still ahead when the item begins (start-up excluded).
        assert hard_ns - began > int(5.9 * _SECOND)


@pytest.mark.asyncio
async def test_an_item_shorter_than_the_start_up_still_runs() -> None:
    # Before: the 2 s window ended while the worker was still starting -> TimeoutError.
    results = await _run_bounded_process_batches(
        _quick, ["x", "y"], workers=1, timeout=2.0, initializer=_slow_initializer, initargs=(),
        startup_timeout=15.0,
    )

    assert results == ["x", "y"]


@pytest.mark.asyncio
async def test_a_non_cooperative_item_is_still_stopped_one_window_after_it_began() -> None:
    before = {child.pid for child in multiprocessing.active_children()}
    begin = time.monotonic()
    results = await _run_bounded_process_batches(
        _sleep_forever, ["slow"], workers=1, timeout=30.0,
        initializer=_slow_initializer, initargs=(), timeout_for=lambda _payload: 1.5,
        startup_timeout=15.0,
    )
    elapsed = time.monotonic() - begin

    assert isinstance(results[0], TimeoutError) and "1.500s" in str(results[0])
    # Stopped after start-up + its own 1.5 s window, not after a full sleep.
    assert _SLOW_START_S + 1.5 <= elapsed + 0.5 and elapsed < _SLOW_START_S + 15
    assert {child.pid for child in multiprocessing.active_children() if child.pid not in before} == set()


@pytest.mark.asyncio
async def test_a_worker_that_does_not_start_is_stopped_after_window_and_start_up_bound() -> None:
    before = {child.pid for child in multiprocessing.active_children()}
    begin = time.monotonic()
    results = await _run_bounded_process_batches(
        _quick, ["never"], workers=1, timeout=1.0,
        initializer=_very_slow_initializer, initargs=(), startup_timeout=1.0,
    )
    elapsed = time.monotonic() - begin

    assert isinstance(results[0], TimeoutError)
    assert 2.0 <= elapsed + 0.25 and elapsed < _VERY_SLOW_START_S
    assert {child.pid for child in multiprocessing.active_children() if child.pid not in before} == set()


class _Channel:
    def __init__(self, reports: list[tuple[int, int]]) -> None:
        self.reports = list(reports)

    def empty(self) -> bool:
        return not self.reports

    def get(self) -> tuple[int, int]:
        return self.reports.pop(0)


def test_start_reports_set_each_reported_items_own_stop() -> None:
    submitted = 5 * _SECOND
    # Unreported stops: window + a 10 s start-up allowance from submission.
    stops: list[float] = [20 * _SECOND, 20 * _SECOND, 20 * _SECOND, float("inf")]
    unreported = {0, 1, 2}
    channel = _Channel([(7, 12 * _SECOND), (8, 1 * _SECOND), (99, 50 * _SECOND), (7, 30 * _SECOND)])

    _receive_start_reports(channel, {7: 0, 8: 1, 9: 2}, [5.0, 5.0, 5.0, float("inf")], stops, submitted, unreported)

    # 7 began at 12 s -> 17 s (a later duplicate is ignored); 8 cannot begin before submission;
    # 9 has not reported and keeps its start-up allowance; 99 belongs to another batch.
    assert stops == [17 * _SECOND, 10 * _SECOND, 20 * _SECOND, float("inf")]
    assert unreported == {2} and channel.empty()
    _receive_start_reports(None, {}, [], stops, submitted, unreported)


def test_run_started_work_reports_its_start_and_times_from_it(monkeypatch) -> None:
    reports: list[tuple[int, int]] = []

    class _Sink:
        def put(self, report: tuple[int, int]) -> None:
            reports.append(report)

    monkeypatch.setattr(analysis_deadline, "_START_CHANNEL", _Sink())
    before = time.monotonic_ns()
    echo, began, hard_ns, seconds = run_started_work(_report_window, 41, 3.0, "p")

    ((token, start_ns),) = reports
    assert (echo, token, seconds) == ("p", 41, 3.0)
    assert before <= start_ns <= began and hard_ns == start_ns + 3 * _SECOND


def test_run_started_work_runs_when_the_channel_is_closed(monkeypatch) -> None:
    class _Closed:
        def put(self, _report: tuple[int, int]) -> None:
            raise OSError("handle is closed")

    monkeypatch.setattr(analysis_deadline, "_START_CHANNEL", _Closed())
    assert run_started_work(_quick, 1, 1.0, "q") == "q"
    monkeypatch.setattr(analysis_deadline, "_START_CHANNEL", None)
    assert run_started_work(_quick, 2, 1.0, "r") == "r"
