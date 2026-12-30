"""Functional/fault checks, not performance measurements."""

from __future__ import annotations

import asyncio
import multiprocessing
import os
import time
from dataclasses import replace

import pytest

from bundleInspector.core.asset_executor import (
    SlotPolicy,
    WorkerDeadlineExceeded,
    WorkerFailure,
    run_isolated_slots,
)
from bundleInspector.core.performance_metrics import PerformanceCollector, activate_collector

_gate = None
_calls = 0


def _initialize(gate=None, delay=0):
    global _gate, _calls
    _gate, _calls = gate, 0
    time.sleep(delay)


def _bad_initialize():
    raise ValueError("private initializer text")


def _task(payload):
    global _calls
    _calls += 1
    if payload == "wait":
        if not _gate.wait(10):
            raise AssertionError("gate not released")
    elif payload == "timeout":
        time.sleep(10)
    elif payload == "crash":
        os._exit(9)
    elif payload == "fail":
        raise ValueError("private task text")
    elif payload == "print":
        print("private Python output", flush=True)
        os.write(1, b"private native stdout\n")
        os.write(2, b"private native stderr\n")
    return payload, os.getpid(), _calls


def _policy(**kwargs):
    return replace(SlotPolicy(startup_timeout=20, transport_timeout=10), **kwargs)


@pytest.mark.asyncio
async def test_slots_fill_without_barrier_and_commit_in_completion_order():
    gate = multiprocessing.get_context("spawn").Event()
    order, states, admitted = [], [], []

    def payloads():
        for value in ("wait", "fast", "next"):
            admitted.append(value)
            yield value

    async def commit(outcome):
        order.append(outcome.index)
        if outcome.index == 1:
            assert admitted == ["wait", "fast"]
        if outcome.index == 2:
            gate.set()
        return True

    outcomes = await run_isolated_slots(
        _task,
        payloads(),
        policy=_policy(workers=2),
        initializer=_initialize,
        initargs=(gate,),
        on_result=commit,
        on_transition=lambda index, state: states.append((index, state)),
    )
    assert order == [1, 2, 0]
    assert [outcome.index for outcome in outcomes] == [0, 1, 2]
    assert all(outcome.state == "committed" for outcome in outcomes)
    assert outcomes[1].value[1] == outcomes[2].value[1]
    assert outcomes[1].value[2] == 1 and outcomes[2].value[2] == 2
    assert [state for index, state in states if index == 2] == [
        "queued",
        "ready",
        "running",
        "result_received",
        "committed",
    ]
    assert outcomes[0].value[1] != outcomes[1].value[1]


@pytest.mark.asyncio
async def test_initialization_is_not_charged_to_work_and_no_implicit_commit():
    outcomes = await run_isolated_slots(
        _task,
        ["ok"],
        policy=_policy(work_timeout=0.1),
        initializer=_initialize,
        initargs=(None, 0.25),
    )
    assert outcomes[0].error is None
    assert outcomes[0].state == "result_received"


@pytest.mark.asyncio
async def test_timeout_stops_only_its_process_and_preserves_siblings():
    outcomes = await run_isolated_slots(
        _task,
        ["timeout", "fast", "next"],
        policy=_policy(workers=2, work_timeout=0.2),
        initializer=_initialize,
        initargs=(),
    )
    assert isinstance(outcomes[0].error, WorkerDeadlineExceeded)
    assert outcomes[0].error.phase == "work"
    assert outcomes[0].attempts == 1
    assert outcomes[0].state == "timed_out"
    assert outcomes[1].error is None and outcomes[2].error is None
    assert outcomes[1].value[1] == outcomes[2].value[1]


@pytest.mark.asyncio
async def test_failure_is_source_free_no_retry_and_process_replaced(capfd):
    outcomes = await run_isolated_slots(
        _task,
        ["print", "fail", "ok"],
        policy=_policy(),
        initializer=_initialize,
        initargs=(),
    )
    assert outcomes[0].error is None
    assert isinstance(outcomes[1].error, WorkerFailure)
    assert str(outcomes[1].error) == "asset_worker_task_failed"
    assert outcomes[1].attempts == 1
    assert outcomes[2].value[1] != outcomes[0].value[1]
    assert "private" not in "".join(capfd.readouterr())


@pytest.mark.asyncio
async def test_crash_retries_once_then_continues_next_input():
    collector = PerformanceCollector()
    with activate_collector(collector):
        outcomes = await run_isolated_slots(
            _task,
            ["crash", "ok"],
            policy=_policy(),
            initializer=_initialize,
            initargs=(),
        )
    assert str(outcomes[0].error) == "asset_worker_crashed"
    assert outcomes[0].attempts == 2
    assert outcomes[1].error is None
    receipt = collector.finish()
    assert receipt["retries"] == {"attempts": 1, "succeeded": 0, "failed": 1}
    assert receipt["active_span_count"] == 0


@pytest.mark.asyncio
async def test_initializer_failure_not_retried():
    outcomes = await run_isolated_slots(
        _task,
        ["ok"],
        policy=_policy(),
        initializer=_bad_initialize,
        initargs=(),
    )
    assert str(outcomes[0].error) == "asset_worker_initialization_failed"
    assert outcomes[0].attempts == 1


@pytest.mark.asyncio
async def test_cancel_reaps_owned_children_and_does_not_admit_remaining_work():
    running = asyncio.Event()
    admitted = []
    original_children = {child.pid for child in multiprocessing.active_children()}

    def inputs():
        for value in ("timeout", "not-started"):
            admitted.append(value)
            yield value

    collector = PerformanceCollector()
    with activate_collector(collector):
        job = asyncio.create_task(
            run_isolated_slots(
                _task,
                inputs(),
                policy=_policy(),
                initializer=_initialize,
                initargs=(),
                on_transition=lambda _, state: running.set() if state == "running" else None,
            )
        )
    await asyncio.wait_for(running.wait(), 20)
    job.cancel()
    with pytest.raises(asyncio.CancelledError):
        await job
    assert admitted == ["timeout"]
    assert {child.pid for child in multiprocessing.active_children()} <= original_children
    receipt = collector.finish()
    assert receipt["phases"]["work"]["cancelled"] == 1
    assert receipt["active_span_count"] == 0


@pytest.mark.asyncio
async def test_commit_failure_aborts_no_ack_or_readmission():
    states = []
    original = RuntimeError("commit failed")

    async def commit(_outcome):
        raise original

    with pytest.raises(RuntimeError) as exc:
        await run_isolated_slots(
            _task,
            ["ok", "not-started"],
            policy=_policy(),
            initializer=_initialize,
            initargs=(),
            on_result=commit,
            on_transition=lambda i, state: states.append((i, state)),
        )
    assert exc.value is original
    assert (0, "committed") not in states
    assert (1, "queued") not in states


@pytest.mark.asyncio
async def test_commit_timeout_is_distinct_and_never_acknowledged():
    states = []

    async def commit(_outcome):
        await asyncio.Event().wait()

    with pytest.raises(WorkerDeadlineExceeded, match="commit_timeout"):
        await run_isolated_slots(
            _task,
            ["ok"],
            policy=_policy(commit_timeout=0.05),
            initializer=_initialize,
            initargs=(),
            on_result=commit,
            on_transition=lambda i, state: states.append((i, state)),
        )
    assert (0, "committed") not in states


@pytest.mark.asyncio
async def test_empty_does_not_start_a_process():
    states = []
    assert (
        await run_isolated_slots(
            _task,
            [],
            policy=_policy(workers=4),
            initializer=_initialize,
            initargs=(),
            on_transition=lambda *event: states.append(event),
        )
        == []
    )
    assert states == []


@pytest.mark.parametrize(
    "kwargs",
    [
        {"workers": 0},
        {"workers": True},
        {"workers": 65},
        {"work_timeout": float("inf")},
        {"work_timeout": float("nan")},
        {"work_timeout": 0},
        {"work_timeout": True},
        {"infrastructure_retries": 2},
        {"infrastructure_retries": True},
    ],
)
def test_policy_rejects_invalid_limits(kwargs):
    with pytest.raises(ValueError):
        _policy(**kwargs)


@pytest.mark.asyncio
@pytest.mark.parametrize("ack", [None, False, 1, "stored"])
async def test_only_explicit_true_ack_commits(monkeypatch, ack):
    import bundleInspector.core.asset_executor as executor

    class Pool:
        def __init__(self, **_kwargs):
            pass

        def submit(self, function, *args):
            from concurrent.futures import Future

            future = Future()
            future.set_result(
                True if function is executor._ready_probe else executor._CallResult("ok")
            )
            return future

    async def receive(future, *_args):
        return await future

    async def stop(*_args):
        pass

    async def commit(_outcome):
        return ack

    monkeypatch.setattr(executor, "ProcessPoolExecutor", Pool)
    monkeypatch.setattr(executor, "_receive_call", receive)
    monkeypatch.setattr(executor, "_finish_cleanup", stop)
    outcomes = await run_isolated_slots(
        _task,
        ["ok"],
        policy=_policy(),
        initializer=_initialize,
        initargs=(),
        on_result=commit,
    )
    assert outcomes[0].state == "result_received"


@pytest.mark.asyncio
async def test_startup_deadline_not_work_deadline():
    outcomes = await run_isolated_slots(
        _task,
        ["ok"],
        policy=_policy(startup_timeout=0.05),
        initializer=_initialize,
        initargs=(None, 10),
    )
    assert outcomes[0].error.phase == "startup"
    assert outcomes[0].attempts == 1


class _Signals:
    def __init__(self, packets):
        self.packets = list(packets)

    def poll(self):
        return bool(self.packets)

    def recv_bytes(self, limit):
        packet = self.packets.pop(0)
        if len(packet) > limit:
            raise OSError("oversized")
        return packet


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "packets,code",
    [
        ([(2, 1, 10), (2, 2, 11)], "stale_reply"),
        ([(1, 2, 10)], "protocol_error"),
        ([(1, 1, 10), (1, 1, 11)], "protocol_error"),
        ([(1, 1, 10), (1, 2, 9)], "clock_invalid"),
        ([(1, 1, 30)], "clock_invalid"),
        ([], "protocol_error"),
    ],
)
async def test_control_protocol_rejects_stale_and_invalid_states(monkeypatch, packets, code):
    import bundleInspector.core.asset_executor as executor

    monkeypatch.setattr(executor.time, "monotonic_ns", lambda: 20)
    future = asyncio.get_running_loop().create_future()
    future.set_result(executor._CallResult("value"))
    receiver = _Signals([executor._SIGNAL.pack(*packet) for packet in packets])
    with pytest.raises(WorkerFailure, match=code):
        await executor._receive_call(future, receiver, 1, _policy(), lambda _: None)


@pytest.mark.asyncio
@pytest.mark.parametrize("packet", [b"short", b"x" * 30])
async def test_malformed_control_packet_is_closed(packet):
    import bundleInspector.core.asset_executor as executor

    future = asyncio.get_running_loop().create_future()
    with pytest.raises(WorkerFailure, match="protocol_error"):
        await executor._receive_call(future, _Signals([packet]), 1, _policy(), lambda _: None)


@pytest.mark.asyncio
async def test_late_completed_work_is_timeout_not_success(monkeypatch):
    import bundleInspector.core.asset_executor as executor

    monkeypatch.setattr(executor.time, "monotonic_ns", lambda: 4_000_000_000)
    future = asyncio.get_running_loop().create_future()
    future.set_result(executor._CallResult("value"))
    receiver = _Signals(
        [
            executor._SIGNAL.pack(1, executor._RUNNING, 1_000_000_000),
            executor._SIGNAL.pack(1, executor._FINISHED, 3_000_000_000),
        ]
    )
    with pytest.raises(WorkerDeadlineExceeded, match="work_timeout"):
        await executor._receive_call(future, receiver, 1, _policy(work_timeout=1), lambda _: None)


@pytest.mark.asyncio
async def test_dispatch_timeout_has_no_work_admission():
    import bundleInspector.core.asset_executor as executor

    future = asyncio.get_running_loop().create_future()
    states = []
    with pytest.raises(WorkerDeadlineExceeded, match="dispatch_timeout"):
        await executor._receive_call(
            future, _Signals([]), 1, _policy(transport_timeout=0.01), states.append
        )
    assert states == []


@pytest.mark.asyncio
async def test_missing_result_transport_has_separate_deadline():
    import bundleInspector.core.asset_executor as executor

    future = asyncio.get_running_loop().create_future()
    now = time.monotonic_ns()
    receiver = _Signals(
        [
            executor._SIGNAL.pack(1, executor._RUNNING, now),
            executor._SIGNAL.pack(1, executor._FINISHED, now),
        ]
    )
    with pytest.raises(WorkerDeadlineExceeded, match="transport_timeout"):
        await executor._receive_call(
            future, receiver, 1, _policy(transport_timeout=0.01), lambda _: None
        )


def test_unreaped_slot_cannot_be_reused():
    import bundleInspector.core.asset_executor as executor

    class Unkillable:
        def is_alive(self):
            return True

        def terminate(self):
            pass

        def join(self, *, timeout):
            pass

        def kill(self):
            pass

    class Pool:
        _processes = {1: Unkillable()}

        def shutdown(self, **_kwargs):
            pass

    with pytest.raises(executor.WorkerCleanupError):
        executor._stop_pool(Pool(), 0.01)


@pytest.mark.parametrize("late_answers", [1, 5])
def test_an_exit_code_stored_a_moment_later_is_an_exit(late_answers):
    """POSIX: the pool's manager thread has collected the exit status and not stored it yet."""
    import bundleInspector.core.asset_executor as executor

    class Collected:
        calls = []
        answers = 0

        def is_alive(self):
            self.answers += 1
            return self.answers <= 1 + late_answers

        def terminate(self):
            self.calls.append("terminate")

        def join(self, *, timeout):
            self.calls.append("join")

        def kill(self):
            self.calls.append("kill")  # the number can belong to another process by now

    process = Collected()

    class Pool:
        _processes = {1: process}

        def shutdown(self, **_kwargs):
            pass

    process.calls.clear()
    executor._stop_pool(Pool(), 5)
    assert process.calls == ["terminate", "join"]
