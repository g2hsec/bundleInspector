"""Parent worker observation preserves native executor boundaries and outcomes."""

from __future__ import annotations

import asyncio
from contextlib import contextmanager
from dataclasses import dataclass
from types import SimpleNamespace

import pytest

from bundleInspector.core import orchestrator, performance_worker
from bundleInspector.core.analysis_deadline import initialize_with_start_channel
from bundleInspector.core.performance_metrics import PerformanceCollector, activate_collector


def _native_initializer(*_args):
    pass


def _native_task(payload):
    if isinstance(payload, BaseException):
        raise payload
    return payload


@dataclass(frozen=True)
class _Envelope:
    reference: int
    value: object


def _wrapped_task(payload):
    task, argument, reference = payload
    return _Envelope(reference, task(argument))


def _wrapped_initializer(initializer, initargs):
    initializer(*initargs)


def _deadline_inner(function):
    """The task a submission runs: each one runs under its own work window, from its start (FIX-T, S-3)."""
    from functools import partial

    from bundleInspector.core.analysis_deadline import run_started_work

    assert type(function) is partial and function.func is run_started_work
    assert len(function.args) == 3 and not function.keywords
    return function.args[0]


class _Observer:
    def __init__(self):
        self.prepared = []
        self.received = []
        self.unobserved = []
        self.boundaries = []

    def pool_options(self, initializer, initargs):
        return _wrapped_initializer, (initializer, initargs)

    def prepare(self, task, payload):
        reference = len(self.prepared)
        self.prepared.append((task, payload, reference))
        return _wrapped_task, (task, payload, reference), reference

    def result(self, value, reference):
        assert isinstance(value, _Envelope)
        assert value.reference == reference
        self.received.append(reference)
        return value.value

    def missing(self, reference):
        self.unobserved.append(reference)

    @contextmanager
    def span(self, boundary):
        self.boundaries.append(boundary)
        yield


def _install_executor(monkeypatch, *, pending=(), submit_failure_at=None, submit_error=None):
    """Use real asyncio futures, but no processes, threads, or external resources."""
    loop = asyncio.get_running_loop()
    state = SimpleNamespace(pools=[], submissions=[], futures=[])

    class Pool:
        def __init__(self, *, max_workers, initializer, initargs):
            self.max_workers = max_workers
            self.initializer = initializer
            self.initargs = initargs
            self._processes = {}
            self.shutdowns = []
            state.pools.append(self)

        def shutdown(self, *, wait, cancel_futures):
            self.shutdowns.append((wait, cancel_futures))

    def run_in_executor(executor, function, *args):
        if executor is None:
            # asyncio.to_thread uses this path for the existing pool cleanup.
            future = loop.create_future()
            try:
                future.set_result(function(*args))
            except BaseException as error:
                future.set_exception(error)
            return future
        index = len(state.submissions)
        state.submissions.append((executor, function, args))
        if index == submit_failure_at:
            raise submit_error
        future = loop.create_future()
        state.futures.append(future)
        if index not in pending:
            try:
                future.set_result(function(*args))
            except BaseException as error:
                future.set_exception(error)
        return future

    monkeypatch.setattr(orchestrator, "ProcessPoolExecutor", Pool)
    monkeypatch.setattr(loop, "run_in_executor", run_in_executor)
    return state


async def _run(payloads, *, workers=2, timeout=1.0, initargs=()):
    return await orchestrator._run_bounded_process_batches(
        _native_task,
        payloads,
        workers=workers,
        timeout=timeout,
        initializer=_native_initializer,
        initargs=initargs,
    )


@pytest.mark.asyncio
async def test_disabled_observation_preserves_exact_callable_payload_and_pool_args(monkeypatch):
    monkeypatch.setattr(performance_worker, "create_worker_observer", lambda: None)
    state = _install_executor(monkeypatch)
    payloads = [(0, object()), (1, object())]
    initargs = (object(),)

    results = await _run(payloads, initargs=initargs)

    assert all(result is payload for result, payload in zip(results, payloads, strict=True))
    assert len(state.pools) == 1
    # FIX-R4T (S-3): the pool's initializer installs the start channel, then runs the exact
    # native initializer with the exact native arguments.
    assert state.pools[0].initializer is initialize_with_start_channel
    assert len(state.pools[0].initargs) == 3
    assert state.pools[0].initargs[1] is _native_initializer
    assert state.pools[0].initargs[2] is initargs
    for (_, function, args), payload in zip(state.submissions, payloads, strict=True):
        assert _deadline_inner(function) is _native_task
        assert len(args) == 1
        assert args[0] is payload
    assert state.pools[0].shutdowns == [(True, True)]


@pytest.mark.asyncio
async def test_empty_payloads_do_not_create_an_observer(monkeypatch):
    def unexpected():
        raise AssertionError("empty work created an observer")

    monkeypatch.setattr(performance_worker, "create_worker_observer", unexpected)
    assert await _run([]) == []


@pytest.mark.asyncio
async def test_enabled_results_keep_native_tuple_identity_and_submission_order(monkeypatch):
    observer = _Observer()
    monkeypatch.setattr(performance_worker, "create_worker_observer", lambda: observer)
    state = _install_executor(monkeypatch)
    payloads = [(index, True, [], None, None, [], [], {}, ()) for index in (4, 2)]

    results = await _run(payloads)

    assert all(result is payload for result, payload in zip(results, payloads, strict=True))
    assert observer.received == [0, 1]
    assert observer.unobserved == []
    assert [_deadline_inner(function) for _, function, _ in state.submissions] == [
        _wrapped_task, _wrapped_task,
    ]
    assert observer.boundaries == [
        "pool_setup",
        "submit",
        "submit",
        "wait",
        "receive",
        "receive",
        "shutdown",
    ]


@pytest.mark.asyncio
async def test_submit_error_retains_entire_batch_outcome_and_later_batch(monkeypatch):
    observer = _Observer()
    monkeypatch.setattr(performance_worker, "create_worker_observer", lambda: observer)
    error = ValueError("native submit failure")
    state = _install_executor(monkeypatch, submit_failure_at=1, submit_error=error)
    payloads = [object(), object(), object()]

    results = await _run(payloads)

    assert results[0] is error
    assert results[1] is error
    assert results[2] is payloads[2]
    assert observer.unobserved == [0, 1]
    assert observer.received == [2]
    assert [pool.shutdowns for pool in state.pools] == [[(False, True)], [(True, True)]]


@pytest.mark.asyncio
async def test_wait_cancellation_closes_pool_and_reraises_same_exception(monkeypatch):
    observer = _Observer()
    monkeypatch.setattr(performance_worker, "create_worker_observer", lambda: observer)
    state = _install_executor(monkeypatch)
    error = asyncio.CancelledError("native wait cancellation")

    async def cancelled_wait(_futures, *, timeout):
        assert timeout == 1.0
        raise error

    monkeypatch.setattr(asyncio, "wait", cancelled_wait)
    with pytest.raises(asyncio.CancelledError) as caught:
        await _run([object(), object()])

    assert caught.value is error
    assert observer.unobserved == [0, 1]
    assert observer.received == []
    assert state.pools[0].shutdowns == [(False, True)]


@pytest.mark.asyncio
async def test_timeout_keeps_completed_result_and_restarts_for_later_batch(monkeypatch):
    observer = _Observer()
    monkeypatch.setattr(performance_worker, "create_worker_observer", lambda: observer)
    state = _install_executor(monkeypatch, pending=(0,))
    payloads = [object(), object(), object()]

    results = await _run(payloads, timeout=0.0)

    assert isinstance(results[0], TimeoutError)
    assert str(results[0]) == "asset work exceeded 0.000s"
    assert results[1] is payloads[1]
    assert results[2] is payloads[2]
    assert state.futures[0].cancelled()
    assert observer.unobserved == [0]
    assert observer.received == [1, 2]
    assert [pool.shutdowns for pool in state.pools] == [[(False, True)], [(True, True)]]


@pytest.mark.asyncio
async def test_future_exception_remains_native_outcome_without_pool_restart(monkeypatch):
    observer = _Observer()
    monkeypatch.setattr(performance_worker, "create_worker_observer", lambda: observer)
    state = _install_executor(monkeypatch)
    error = RuntimeError("native worker failure")
    payload = object()

    results = await _run([payload, error])

    assert results[0] is payload
    assert results[1] is error
    assert observer.received == [0]
    assert observer.unobserved == [1]
    assert len(state.pools) == 1
    assert state.pools[0].shutdowns == [(True, True)]


@pytest.mark.asyncio
@pytest.mark.parametrize("native_failure", [False, True])
async def test_collector_failure_does_not_replace_native_parent_behavior(
    monkeypatch, native_failure
):
    state = _install_executor(monkeypatch)
    collector = PerformanceCollector()

    def failed_span(*_args, **_kwargs):
        raise RuntimeError("private telemetry failure")

    monkeypatch.setattr(collector, "start_span", failed_span)
    payload = ValueError("native worker failure") if native_failure else (0, object())
    with activate_collector(collector):
        results = await _run([payload])

    assert results[0] is payload
    assert state.pools[0].shutdowns == [(True, True)]
