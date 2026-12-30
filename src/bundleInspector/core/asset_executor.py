"""Reusable single-process slots for trusted per-asset callables.

The existing worker/analyzer contracts are reused. A slot owns exactly one process,
so a deadline never requires terminating a sibling. Only owned child processes are
stopped. An explicit native memory policy additionally owns each worker tree;
this is not an untrusted-code sandbox or a whole-application RSS cap.
"""

from __future__ import annotations

import asyncio
import functools
import math
import multiprocessing
import os
import struct
import time
from collections.abc import AsyncIterable, AsyncIterator, Awaitable, Callable, Iterable, Iterator
from concurrent.futures import ProcessPoolExecutor
from concurrent.futures.process import BrokenProcessPool
from contextlib import ExitStack
from dataclasses import dataclass, field, replace
from typing import TYPE_CHECKING, Any, cast

from bundleInspector.core.admission_dimensions import AdmissionDimensions
from bundleInspector.core.analysis_deadline import WorkDeadline, activate, effective_work_timeout
from bundleInspector.core.execution_policy import automatic_worker_count, resolve_execution_plan
from bundleInspector.core.performance_metrics import (
    current_collector,
    observed_lock,
    observed_span,
    record_counter_observation,
    record_reservation_observation,
    record_resource_observation,
    record_transport_observation,
    record_transport_write_observation,
)
from bundleInspector.core.resource_admission import (
    AdmissionPolicy,
    MemoryBucket,
    ReferencedPayload,
    ResourceCall,
    ResourceLease,
    SlotResources,
    initialize_bounded_worker,
    settled_io,
)
from bundleInspector.core.worker_memory import (
    MemoryJob,
    MemoryJobCleanupError,
    MemoryJobSpec,
    create_memory_job,
    join_memory_job,
)
from bundleInspector.core.worker_memory_watch import WatchedMemoryLimit
from bundleInspector.core.worker_reserve import (
    REUSED_WORKER_INPUT_BYTES,
    IdleWorker,
    WorkerReserve,
    current_worker_reserve,
)
from bundleInspector.parser.text_mode import (
    MEMORY_LIMIT,
    TIME_LIMIT,
    WORKER_LOST,
    set_process_memory_limit,
    text_only_analysis,
)
from bundleInspector.storage.worker_transport import (
    TransportPolicy,
    TransportWriteSummary,
    WorkerResourceError,
    bounded_dumps,
    bounded_size,
    capture_transport_writes,
)
from bundleInspector.utils.process_tuning import tune_garbage_collection

if TYPE_CHECKING:
    from bundleInspector.config import Config
    from bundleInspector.core.worker_memory_linux import LinuxMemoryJobSpec

_SIGNAL = struct.Struct("!QBQ")
_RUNNING = 1
_FINISHED = 2
_child_signal: Any = None
_child_ready: bool | str = False
_child_initializer_observation_missing = False


class WorkerFailure(RuntimeError):
    """Source-free worker failure; never contains task payload/exception text."""


class WorkerCleanupError(WorkerFailure):
    """A slot may not be replaced when its previous process has not exited."""


class WorkerDeadlineExceeded(TimeoutError):
    def __init__(self, phase: str) -> None:
        self.phase = phase
        super().__init__(f"asset_worker_{phase}_timeout")


@dataclass(frozen=True)
class SlotPolicy:
    workers: int = 1
    startup_timeout: float = 15.0
    work_timeout: float = 30.0
    transport_timeout: float = 15.0
    commit_timeout: float = 30.0
    stop_grace: float = 1.0
    infrastructure_retries: int = 1
    # The user's own limit, enforced by the operating system.
    worker_memory_bytes: int | None = None
    worker_cgroup_parent: str | None = None
    # The automatic limit, kept by watching the worker (core.worker_memory_watch).
    watched_memory_bytes: int | None = None

    def __post_init__(self) -> None:
        for limit in (self.worker_memory_bytes, self.watched_memory_bytes):
            if limit is not None and (type(limit) is not int or not 1 <= limit <= 65536 * 1024 * 1024):
                raise ValueError("worker_memory_bytes_invalid")
        if self.worker_memory_bytes is not None and self.watched_memory_bytes is not None:
            raise ValueError("worker_memory_bytes_ambiguous")
        if self.worker_cgroup_parent is not None and type(self.worker_cgroup_parent) is not str:
            raise ValueError("worker_cgroup_parent_invalid")
        if type(self.workers) is not int or not 1 <= self.workers <= 64:
            raise ValueError("workers_must_be_in_1_64")
        if type(self.infrastructure_retries) is not int or self.infrastructure_retries not in (
            0,
            1,
        ):
            raise ValueError("infrastructure_retries_must_be_0_or_1")
        for name in (
            "startup_timeout",
            "work_timeout",
            "transport_timeout",
            "commit_timeout",
            "stop_grace",
        ):
            value = getattr(self, name)
            if type(value) not in (int, float) or not math.isfinite(value) or value <= 0:
                raise ValueError(f"{name}_must_be_finite_positive")


@dataclass(frozen=True)
class SlotOutcome:
    index: int
    value: Any = None
    error: Exception | None = None
    attempts: int = 1
    # result_received is not a claim of durable storage. Only the caller's ACK
    # can promote it to committed.
    state: str = "result_received"
    worker_observation: Any = field(default=None, repr=False, compare=False)
    stage: str | None = field(default=None, repr=False, compare=False)


@dataclass(frozen=True)
class _CallResult:
    value: Any = None
    failed: bool = False
    failure_code: str | None = None
    transport_write: TransportWriteSummary | None = None
    worker_observation: Any = field(default=None, repr=False, compare=False)
    failure_stage: str | None = None
    admission_rss: dict[str, int | None] | None = field(default=None, repr=False, compare=False)


@dataclass(frozen=True)
class _ReadyResult:
    ready: bool | str
    observation: Any


# Transport reserves 16 KiB outside an inline native body. Use at most half for
# optional observations, leaving fixed reply/transport framing and the existing
# ProcessPool reserve intact. This bound never counts or copies native output.
_WORKER_OBSERVATION_BYTES_MAX = 8 * 1024


def _bounded_worker_observation(observation: Any) -> Any:
    try:
        from bundleInspector.core.performance_worker import _WorkerFailureObservation

        if type(observation) is not _WorkerFailureObservation:
            return None
        bounded_size(observation, _WORKER_OBSERVATION_BYTES_MAX)
        return observation
    except BaseException:
        try:
            reduced = replace(observation, incomplete=True, counters=None, execution=None)
            bounded_size(reduced, _WORKER_OBSERVATION_BYTES_MAX)
            return reduced
        except BaseException:
            return None


def _initialize_slot(
    sender: Any,
    initializer: Callable[..., Any],
    initargs: tuple[Any, ...],
    memory_job: MemoryJobSpec | LinuxMemoryJobSpec | None = None,
    analysis_memory_bytes: int | None = None,
) -> None:
    global _child_signal
    _child_signal = sender
    # Neither Python logging nor native libraries may send source-bearing output
    # through the parent's stdout/stderr. Results have their own executor channel.
    with open(os.devnull, "w") as sink:
        os.dup2(sink.fileno(), 1)
        os.dup2(sink.fileno(), 2)
    tune_garbage_collection()
    _prepare_worker(initializer, initargs, analysis_memory_bytes, memory_job)


def _prepare_worker(
    initializer: Callable[..., Any],
    initargs: tuple[Any, ...],
    analysis_memory_bytes: int | None,
    memory_job: MemoryJobSpec | LinuxMemoryJobSpec | None = None,
) -> None:
    global _child_ready, _child_initializer_observation_missing
    _child_ready = _child_initializer_observation_missing = False
    set_process_memory_limit(analysis_memory_bytes)
    try:
        if memory_job is not None:
            join_memory_job(memory_job)
        observation_missing = initializer(*initargs)
        _child_initializer_observation_missing = (
            initializer is initialize_bounded_worker and observation_missing is True
        )
    except WorkerResourceError as exc:
        _child_ready = exc.code
        return
    except MemoryError:
        _child_ready = "asset_worker_memory_exhausted"
        return
    except BaseException:
        return
    _child_ready = True


def _next_stage(
    initializer: Callable[..., Any], initargs: tuple[Any, ...], analysis_memory_bytes: int | None,
) -> bool:
    """Prepare a worker that finished an earlier stage for the task of this one."""
    _prepare_worker(initializer, initargs, analysis_memory_bytes)
    return _child_ready is True


def _ready_probe() -> bool | str | _ReadyResult:
    if _child_ready is not True:
        try:
            from bundleInspector.core.performance_worker import take_initializer_failure

            observation = take_initializer_failure()
            if observation is not None:
                return _ReadyResult(_child_ready, observation)
        except BaseException:
            pass
    return _child_ready


def _run_task(task: Callable[[Any], Any], payload: Any, deadline: WorkDeadline | None) -> Any:
    if deadline is None:
        return task(payload)
    with activate(deadline):
        return task(payload)


def _call_in_slot(
    task: Callable[[Any], Any], payload: Any, sequence: int, work_timeout: float | None = None,
) -> _CallResult:
    """Run one call in this slot's process.

    With ``work_timeout``, the analysis sees a work deadline that ends exactly where the parent's
    work window ends (``RUNNING`` timestamp + ``work_timeout``), so it can return what completed
    before the parent has to stop the process (core.analysis_deadline).
    """
    bounded = payload if type(payload) is ResourceCall else None
    failure: WorkerResourceError | None = None
    if bounded is not None:
        try:
            # Loading the input is dispatch, not native analysis work.
            payload = bounded.transport.unpack(bounded.transfer, bounded.owner, "input")
        except WorkerResourceError as exc:
            failure = exc
        except MemoryError:
            failure = WorkerResourceError("asset_worker_memory_exhausted")
    running_ns = time.monotonic_ns()
    deadline = (
        WorkDeadline.ending_at(running_ns + int(work_timeout * 1e9), work_timeout)
        if work_timeout is not None else None
    )
    _child_signal.send_bytes(_SIGNAL.pack(sequence, _RUNNING, running_ns))
    failure_capture = None
    if failure is None and (
        task is _invoke_prepared
        or type(task) is functools.partial and task.func is _invoke_prepared_as_text
    ):
        try:
            from bundleInspector.core.performance_worker import (
                begin_worker_failure_capture,
                finish_worker_failure_capture,
                observe_prepared_input,
            )

            prepared = payload.value if type(payload) is ReferencedPayload else payload
            if bounded is not None and bounded.worker_reference is not None:
                prepared = observe_prepared_input(prepared, bounded.worker_reference)
                payload = replace(payload, value=prepared) if type(payload) is ReferencedPayload else prepared
            failure_capture = begin_worker_failure_capture(prepared)
        except BaseException:
            pass
    observation = None
    rss_start = None
    if bounded is not None and bounded.observe_admission:
        try:
            from bundleInspector.core.performance_worker import _safe_rss_sample

            rss_start = _safe_rss_sample()
        except BaseException:
            pass
    try:
        try:
            result = (
                _CallResult(failed=True, failure_code=failure.code)
                if failure is not None
                else _CallResult(value=_run_task(task, payload, deadline))
            )
        except MemoryError:
            result = _CallResult(failed=True, failure_code="asset_worker_memory_exhausted")
        except BaseException:
            result = _CallResult(failed=True)
    finally:
        if failure_capture is not None:
            try:
                observation = finish_worker_failure_capture(failure_capture)
            except BaseException:
                pass
    admission_rss = None
    if bounded is not None and bounded.observe_admission:
        try:
            from bundleInspector.core.performance_worker import _rss_observation, _safe_rss_sample

            admission_rss = _rss_observation(rss_start, _safe_rss_sample())
        except BaseException:
            pass
    _child_signal.send_bytes(_SIGNAL.pack(sequence, _FINISHED, time.monotonic_ns()))
    if bounded is not None:
        with capture_transport_writes(
            bounded.owner,
            "output",
            enabled=bounded.observe_transport is True,
        ) as capture:
            if not result.failed:
                if observation is None:
                    try:
                        from bundleInspector.core.performance_worker import result_observation

                        observation = result_observation(result.value)
                    except BaseException:
                        pass
                try:
                    raw = bounded_dumps(
                        result.value, bounded.transport.policy.payload_bytes, result=True
                    )
                    result = _CallResult(value=bounded.transport.pack(raw, bounded.owner, "output"))
                except WorkerResourceError as exc:
                    result = _CallResult(failed=True, failure_code=exc.code, failure_stage="transport")
                except MemoryError:
                    result = _CallResult(
                        failed=True, failure_code="asset_worker_memory_exhausted", failure_stage="transport",
                    )
                except BaseException:
                    result = _CallResult(
                        failed=True, failure_code="asset_transport_serialization_failed", failure_stage="transport",
                    )
        if capture is not None:
            try:
                result = replace(result, transport_write=capture.snapshot())
            except BaseException:
                pass
    if observation is not None:
        try:
            if _child_initializer_observation_missing:
                observation = replace(observation, incomplete=True)
            result = replace(result, worker_observation=_bounded_worker_observation(observation))
        except BaseException:
            pass
    # Admission owns this observation independently of optional telemetry. Keep
    # it outside the native value, including task and serialization failures.
    return replace(result, admission_rss=admission_rss)


def _ended(process: Any, timeout: float) -> bool:
    """Wait for a pool process to end.

    On POSIX the pool's own manager thread can collect the exit status first. Until it has stored
    the exit code, `join` returns at once and `is_alive` still answers True for a process that is
    gone, so the answer counts only when the whole time is over.
    """
    deadline = time.monotonic() + timeout
    process.join(timeout=timeout)
    while process.is_alive():
        if time.monotonic() >= deadline:
            return False
        time.sleep(0.001)
    return True


def stop_worker_processes(pool: ProcessPoolExecutor, grace: float) -> bool:
    """Terminate, then kill the processes of one pool; whether every one of them has ended."""
    processes = tuple((getattr(pool, "_processes", None) or {}).values())
    for process in processes:
        if process.is_alive():
            process.terminate()
    remaining = [process for process in processes if not _ended(process, grace)]
    for process in remaining:
        process.kill()
    return sum(not _ended(process, grace) for process in remaining) == 0


def _stop_pool(pool: ProcessPoolExecutor, grace: float) -> None:
    """Stop only this slot's process, verifying exit before admitting a replacement."""
    try:
        if not stop_worker_processes(pool, grace):
            raise WorkerCleanupError("asset_worker_cleanup_failed")
    except Exception as exc:
        raise WorkerCleanupError("asset_worker_cleanup_failed") from exc
    finally:
        try:
            pool.shutdown(wait=False, cancel_futures=True)
        except Exception as exc:
            raise WorkerCleanupError("asset_worker_cleanup_failed") from exc


async def _finish_cleanup(pool: ProcessPoolExecutor, grace: float) -> None:
    cleanup = asyncio.create_task(asyncio.to_thread(_stop_pool, pool, grace))
    cancelled = False
    while not cleanup.done():
        try:
            await asyncio.shield(cleanup)
        except asyncio.CancelledError:
            cancelled = True
    cleanup.result()
    if cancelled:
        raise asyncio.CancelledError


async def _finish_memory_cleanup(job: MemoryJob, grace: float) -> None:
    """A late cleanup failure takes priority over concurrent cancellation."""
    cleanup = asyncio.create_task(asyncio.to_thread(job.close, grace))
    cancelled = False
    while not cleanup.done():
        try:
            await asyncio.shield(cleanup)
        except asyncio.CancelledError:
            cancelled = True
    # Unlike general transport I/O, uncertain tree cleanup must never be hidden
    # by cancellation when both become ready in the same scheduler turn.
    cleanup.result()
    if cancelled:
        raise asyncio.CancelledError


async def _create_memory_job(policy: SlotPolicy) -> MemoryJob:
    """Settle setup before cancellation; retain uncertain native ownership."""
    if policy.watched_memory_bytes is not None:
        return WatchedMemoryLimit(policy.watched_memory_bytes)
    if policy.worker_memory_bytes is None:
        raise WorkerResourceError("asset_os_memory_limit_unavailable")
    setup = asyncio.create_task(
        asyncio.to_thread(
            create_memory_job,
            policy.worker_memory_bytes,
            cgroup_parent=policy.worker_cgroup_parent,
            startup_timeout=policy.startup_timeout,
        )
    )
    cancelled = False
    while not setup.done():
        try:
            await asyncio.shield(setup)
        except asyncio.CancelledError:
            cancelled = True
        except BaseException:
            break
    try:
        job = setup.result()
    except MemoryJobCleanupError:
        raise
    except BaseException:
        if cancelled:
            raise asyncio.CancelledError from None
        raise
    if cancelled:
        await _finish_memory_cleanup(job, policy.stop_grace)
        raise asyncio.CancelledError
    return job


async def _create_memory_job_in_time(policy: SlotPolicy) -> MemoryJob:
    """`asyncio.wait_for` of Python 3.10 and 3.11 replaces a failed cleanup with the cancellation."""
    setup = asyncio.create_task(_create_memory_job(policy))
    try:
        return await asyncio.wait_for(setup, policy.startup_timeout)
    except asyncio.CancelledError:
        if setup.done() and not setup.cancelled() and (error := setup.exception()) is not None:
            raise error from None
        raise


async def _finish_slot_cleanup(
    pool: ProcessPoolExecutor | None, job: MemoryJob | None, grace: float
) -> None:
    failure: BaseException | None = None
    try:
        if pool is not None:
            with observed_span("shutdown", component="worker_pool_cleanup"):
                await _finish_cleanup(pool, grace)
    except BaseException as exc:
        failure = exc
    try:
        if job is not None:
            with observed_span("shutdown", component="worker_memory_cleanup"):
                await _finish_memory_cleanup(job, grace)
    except MemoryJobCleanupError as exc:
        raise WorkerCleanupError("asset_os_memory_cleanup_failed") from exc
    except BaseException as exc:
        # A safely completed native cleanup can report late cancellation. It
        # cannot erase uncertainty already reported by the direct-worker reap.
        if not isinstance(failure, WorkerCleanupError):
            failure = exc
    if failure is not None:
        raise failure


def _bind_memory_worker(job: MemoryJob, pool: ProcessPoolExecutor) -> None:
    processes = tuple((getattr(pool, "_processes", None) or {}).values())
    if len(processes) != 1:
        raise WorkerResourceError("asset_os_memory_monitor_failed")
    process = processes[0]
    if type(process.pid) is not int or process.pid <= 0 or not process.is_alive():
        raise WorkerResourceError("asset_os_memory_monitor_failed")
    job.bind_worker(process.pid)


async def _receive_call(
    future: asyncio.Future[Any],
    receiver: Any,
    sequence: int,
    policy: SlotPolicy,
    transition: Callable[[str], None],
    check_resource: Callable[[], None] | None = None,
) -> _CallResult:
    phase = "dispatch"
    deadline = time.monotonic() + policy.transport_timeout
    started_ns: int | None = None
    with ExitStack() as spans:
        # These are parent-observed boundaries, not wire-only IPC or child CPU.
        # Existing child timestamps continue to govern deadlines independently.
        spans.enter_context(observed_span("ipc", component="worker_dispatch_wait"))
        while True:
            if check_resource is not None:
                check_resource()
            # Control messages are fixed-size and carry only sequence/state/clock.
            # Process results travel separately; stdout and stderr are never parsed.
            while receiver.poll():
                try:
                    packet = receiver.recv_bytes(_SIGNAL.size)
                    received_sequence, state, timestamp = _SIGNAL.unpack(packet)
                except (EOFError, OSError, struct.error) as exc:
                    raise WorkerFailure("asset_worker_protocol_error") from exc
                if received_sequence != sequence:
                    raise WorkerFailure("asset_worker_stale_reply")
                if timestamp > time.monotonic_ns():
                    raise WorkerFailure("asset_worker_clock_invalid")
                if state == _RUNNING and phase == "dispatch":
                    started_ns = timestamp
                    phase = "work"
                    deadline = timestamp / 1e9 + policy.work_timeout
                    spans.close()
                    spans.enter_context(observed_span("work", component="worker_running_wait"))
                    transition("running")
                elif state == _FINISHED and phase == "work" and started_ns is not None:
                    if timestamp < started_ns:
                        raise WorkerFailure("asset_worker_clock_invalid")
                    if (timestamp - started_ns) / 1e9 > policy.work_timeout:
                        raise WorkerDeadlineExceeded("work")
                    phase = "transport"
                    deadline = timestamp / 1e9 + policy.transport_timeout
                    spans.close()
                    spans.enter_context(observed_span("ipc", component="worker_result_wait"))
                else:
                    raise WorkerFailure("asset_worker_protocol_error")
            if future.done():
                result = future.result()  # BrokenProcessPool is the sole retryable class.
                if phase != "transport" or type(result) is not _CallResult:
                    raise WorkerFailure("asset_worker_protocol_error")
                if time.monotonic() > deadline:
                    raise WorkerDeadlineExceeded(phase)
                return result
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise WorkerDeadlineExceeded(phase)
            await asyncio.wait((future,), timeout=min(0.01, remaining))


def _input_work_timeout(
    policy: SlotPolicy, work_timeout_for: Callable[[int], float] | None, index: int,
) -> float:
    """Work window of input ``index``: the policy's, or the caller's per-input value."""
    if work_timeout_for is None:
        return policy.work_timeout
    value = work_timeout_for(index)
    if type(value) not in (int, float) or not math.isfinite(value) or value <= 0:
        raise ValueError("work_timeout_must_be_finite_positive")
    return float(value)


async def run_isolated_slots(
    task: Callable[[Any], Any],
    payloads: Iterable[Any] | AsyncIterable[Any],
    *,
    policy: SlotPolicy,
    initializer: Callable[..., Any],
    initargs: tuple[Any, ...],
    on_result: Callable[[SlotOutcome], Awaitable[bool | None]] | None = None,
    on_transition: Callable[[int, str], None] | None = None,
    resources: SlotResources | None = None,
    retain_values: bool = True,
    ordered_delivery: bool = False,
    observation_reference: Callable[[int], str | None] | None = None,
    observe_initializer: bool = False,
    work_timeout_for: Callable[[int], float] | None = None,
    fallback: Callable[[Exception], Callable[[Any], Any] | None] | None = None,
    reserve: WorkerReserve | None = None,
) -> list[SlotOutcome]:
    """Pull at most one payload per slot and return input-ordered outcomes.

    Completion callbacks normally run in completion order under one writer lock.
    Ordered delivery keeps each completed outcome and its reservation in its slot
    until all earlier callbacks and lease releases settle. No slot pulls another
    input while waiting, so a slow earlier input cannot accumulate an unbounded
    caller-side reorder buffer. This wait is outside the callback's commit timeout.
    A failed
    commit aborts the run (its durability is unknown), never retries analysis, and
    never reports an ACK. Only a literal True callback return acknowledges a
    durable commit; absent/deferred callbacks leave outcomes result_received.
    Task failures/timeouts are not retried. A process crash gets at most one retry
    in a fresh slot. Queued work is not admitted following cancellation.

    ``fallback`` may name another task for an input whose attempts failed: it gets the same input and
    window once more, in a fresh slot, and its outcome replaces the failure.

    A slot takes its worker from ``reserve`` if one is idle there, and leaves it there when no input
    is left. A worker that failed, that holds the user's own memory limit or that read a large input
    is stopped instead.
    """
    if not callable(task) or not callable(initializer):
        raise TypeError("asset_worker_callable_required")
    if type(ordered_delivery) is not bool:
        raise TypeError("asset_worker_ordered_delivery_must_be_boolean")
    if type(observe_initializer) is not bool or (observe_initializer and resources is None):
        raise TypeError("asset_worker_initializer_observation_requires_bounded_slots")
    if isinstance(payloads, AsyncIterable):
        pending_async = aiter(payloads)
        pending = None
    else:
        pending_async = None
        pending = enumerate(payloads)
    input_lock = asyncio.Lock()
    next_index = 0
    delivery_turn = asyncio.Condition() if ordered_delivery else None
    admission_turn = asyncio.Condition() if ordered_delivery and resources is not None else None
    next_delivery = next_admission = 0

    async def acquire_resources(index: int, payload: Any) -> ResourceLease:
        nonlocal next_admission
        assert resources is not None
        if admission_turn is None:
            return await resources.acquire(payload)
        # Establish input-order admission explicitly: a later result must never
        # own the budget needed by an earlier input whose delivery it awaits.
        async with admission_turn:
            while index != next_admission:
                with observed_span("queue", component="worker_ordered_admission_wait"):
                    await admission_turn.wait()
            settled = False
            try:
                acquired = await resources.acquire(payload)
                settled = True
                return acquired
            except WorkerResourceError:
                settled = True  # A rejected input still has an ordered failed outcome.
                raise
            finally:
                if settled:
                    next_admission += 1
                    admission_turn.notify_all()

    async def wait_for_delivery(index: int) -> None:
        if delivery_turn is None:
            return
        async with delivery_turn:
            while index != next_delivery:
                with observed_span("wait", component="worker_ordered_delivery_wait"):
                    await delivery_turn.wait()

    async def finish_delivery(index: int) -> None:
        nonlocal next_delivery
        if delivery_turn is None:
            return
        async with delivery_turn:
            if index != next_delivery:
                raise WorkerFailure("asset_worker_delivery_order_invalid")
            next_delivery += 1
            delivery_turn.notify_all()

    async def pull() -> tuple[int, Any] | None:
        nonlocal next_index
        if pending_async is None:
            assert pending is not None
            return next(pending, None)
        # Async generators may not be resumed concurrently. Fetch only when a
        # slot is ready, holding no earlier task body or completed result.
        async with input_lock:
            try:
                payload = await anext(pending_async)
            except StopAsyncIteration:
                return None
            index = next_index
            next_index += 1
            return index, payload

    results: dict[int, SlotOutcome] = {}
    writer = asyncio.Lock()
    loop = asyncio.get_running_loop()
    context = multiprocessing.get_context("spawn")
    bootstrap_error: WorkerResourceError | None = None
    cleanup_safe = True
    observed_pools: dict[int, ProcessPoolExecutor] = {}

    def observe_workers() -> None:
        collector = current_collector()
        if collector is None:
            return
        try:
            alive = sum(
                int(process.is_alive())
                for observed_pool in observed_pools.values()
                for process in (getattr(observed_pool, "_processes", None) or {}).values()
            )
            record_resource_observation("workers", alive)
        except BaseException:
            try:
                collector.incomplete("resource_sample_unobserved")
            except BaseException:
                pass
    record_counter_observation("isolated_slots.retries", attempts=0, succeeded=0, failed=0)
    if policy.worker_memory_bytes is not None:
        reserve = None
    # What a source may need is only asked where a task can do with less.
    analysis_memory_bytes = (
        (policy.worker_memory_bytes or policy.watched_memory_bytes) if fallback is not None else None
    )
    if resources is not None:
        try:
            bootstrap = bounded_dumps(
                (initializer, initargs), resources.transport_policy.ipc_bytes - 16384
            )
            initializer, initargs = initialize_bounded_worker, (bootstrap, observe_initializer)
        except WorkerResourceError as exc:
            bootstrap_error = WorkerResourceError(exc.code)

    async def run_slot() -> None:
        nonlocal cleanup_safe
        pool: ProcessPoolExecutor | None = None
        memory_job: MemoryJob | None = None
        receiver: Any = None
        sender: Any = None
        sequence = 0
        active_future: asyncio.Future[Any] | None = None
        lease: ResourceLease | None = None
        reply: _CallResult | None = None
        # The largest input this slot's worker read, and whether the slot ran out of inputs.
        largest_input = 0
        exhausted = False

        async def close_slot() -> None:
            nonlocal pool, memory_job, receiver, sender, cleanup_safe
            closing, pool = pool, None
            closing_job, memory_job = memory_job, None
            try:
                await _finish_slot_cleanup(closing, closing_job, policy.stop_grace)
                if closing is not None:
                    observed_pools.pop(id(closing), None)
                    observe_workers()
            except WorkerCleanupError:
                # A still-running writer owns its files. Do not delete or reuse
                # their reservation after a failed process-exit verification.
                cleanup_safe = False
                if resources is not None:
                    resources.prevent_admission()
                raise
            finally:
                for connection in (receiver, sender):
                    if connection is not None:
                        connection.close()
                receiver = sender = None

        async def reuse_worker(kept: WorkerReserve) -> bool:
            """Take an idle worker of an earlier stage; ``False`` if none is left or usable."""
            nonlocal pool, memory_job, receiver, sender, sequence
            idle = kept.take(policy.watched_memory_bytes)
            if idle is None:
                return False
            pool, memory_job, receiver, sender = idle.pool, idle.memory_job, idle.receiver, idle.sender
            sequence = idle.sequence
            assert pool is not None
            observed_pools[id(pool)] = pool
            try:
                ready = await asyncio.wait_for(
                    loop.run_in_executor(pool, _next_stage, initializer, initargs, analysis_memory_bytes),
                    policy.startup_timeout,
                )
            except Exception:
                ready = False
            if ready is not True:
                # A new worker takes over, and tells why if it cannot start either.
                await close_slot()
            return pool is not None

        def leave_worker(kept: WorkerReserve) -> None:
            """Hand the idle worker to the next stage."""
            nonlocal pool, memory_job, receiver, sender
            stopped_pool, stopped_job, connections = pool, memory_job, (receiver, sender)

            async def stop() -> None:
                try:
                    await _finish_slot_cleanup(stopped_pool, stopped_job, policy.stop_grace)
                finally:
                    for connection in connections:
                        connection.close()

            if kept.keep(IdleWorker(
                policy.watched_memory_bytes, pool, memory_job, receiver, sender, sequence, stop,
            )):
                observed_pools.pop(id(pool), None)
                pool = memory_job = receiver = sender = None

        try:
            while (item := await pull()) is not None:
                index, payload = item
                del item
                last_stage = "admission"
                work_timeout = _input_work_timeout(policy, work_timeout_for, index)
                # The parent enforces this input's window through a per-call policy, so injected
                # receive collaborators keep their signature.
                call_policy = (
                    policy if work_timeout == policy.work_timeout
                    else replace(policy, work_timeout=work_timeout)
                )

                def transition(state: str, index: int = index) -> None:
                    nonlocal last_stage
                    last_stage = {
                        "queued": "admission", "starting": "startup", "ready": "dispatch", "running": "work",
                    }.get(state, last_stage)
                    if on_transition is not None:
                        on_transition(index, state)

                transition("queued")
                outcome: SlotOutcome | None = None
                if resources is not None:
                    try:
                        if bootstrap_error is not None:
                            raise WorkerResourceError(bootstrap_error.code)
                        lease = await acquire_resources(index, payload)
                        if observation_reference is not None:
                            try:
                                from bundleInspector.core.performance_worker import _valid_reference

                                reference = observation_reference(index)
                                if _valid_reference(reference):
                                    lease = replace(lease, call=replace(lease.call, worker_reference=reference))
                            except BaseException:
                                # The native body is already admitted; an observer
                                # failure cannot replace its task or exception.
                                pass
                    except WorkerResourceError as exc:
                        outcome = SlotOutcome(
                            index, error=WorkerResourceError(exc.code), attempts=0, state="failed"
                        )
                call_task = task
                for attempt in range(1, policy.infrastructure_retries + 2 + (fallback is not None)):
                    if outcome is not None:
                        break
                    if attempt > 1:
                        record_counter_observation(
                            "isolated_slots.retries", attempts=1, succeeded=0, failed=0
                        )
                    future: asyncio.Future[Any] | None = None
                    output_capture_pending = False
                    worker_observation = None
                    estimate_observed = False
                    try:
                        if pool is None:
                            transition("starting")
                            largest_input = 0
                        if pool is None and reserve is not None:
                            with observed_span("startup", component="worker_startup"):
                                await reuse_worker(reserve)
                        if pool is None:
                            with observed_span("startup", component="worker_startup"):
                                startup_deadline = loop.time() + policy.startup_timeout
                                if (policy.worker_memory_bytes or policy.watched_memory_bytes) is not None:
                                    try:
                                        memory_job = await _create_memory_job_in_time(policy)
                                    except asyncio.TimeoutError as exc:
                                        raise WorkerDeadlineExceeded("startup") from exc
                                if loop.time() >= startup_deadline:
                                    raise WorkerDeadlineExceeded("startup")
                                receiver, sender = context.Pipe(duplex=False)
                                pool = ProcessPoolExecutor(
                                    max_workers=1,
                                    mp_context=context,
                                    initializer=_initialize_slot,
                                    initargs=(
                                        sender,
                                        initializer,
                                        initargs,
                                        memory_job.spec if memory_job is not None else None,
                                        analysis_memory_bytes,
                                    ),
                                )
                                observed_pools[id(pool)] = pool
                                try:
                                    startup_remaining = startup_deadline - loop.time()
                                    if startup_remaining <= 0:
                                        raise WorkerDeadlineExceeded("startup")
                                    ready = await asyncio.wait_for(
                                        loop.run_in_executor(pool, _ready_probe),
                                        startup_remaining,
                                    )
                                except asyncio.TimeoutError as exc:
                                    raise WorkerDeadlineExceeded("startup") from exc
                                if type(ready) is _ReadyResult:
                                    try:
                                        from bundleInspector.core.performance_worker import (
                                            bind_initializer_failure,
                                            bind_initializer_failure_reference,
                                        )

                                        prepared = payload.value if type(payload) is ReferencedPayload else payload
                                        worker_observation = (
                                            bind_initializer_failure_reference(ready.observation, lease.call.worker_reference)
                                            if lease is not None and lease.call.worker_reference is not None
                                            else bind_initializer_failure(ready.observation, prepared)
                                        )
                                    except BaseException:
                                        pass
                                    ready = ready.ready
                                observe_workers()
                                if type(ready) is str:
                                    raise WorkerResourceError(ready)
                                if ready is not True:
                                    raise WorkerFailure("asset_worker_initialization_failed")
                                if memory_job is not None:
                                    startup_remaining = startup_deadline - loop.time()
                                    if startup_remaining <= 0:
                                        raise WorkerDeadlineExceeded("startup")
                                    try:
                                        await asyncio.wait_for(
                                            settled_io(_bind_memory_worker, memory_job, pool),
                                            startup_remaining,
                                        )
                                    except asyncio.TimeoutError as exc:
                                        raise WorkerDeadlineExceeded("startup") from exc
                        if memory_job is not None:
                            await settled_io(memory_job.ensure_quiescent)
                        transition("ready")
                        sequence += 1
                        if lease is not None:
                            assert resources is not None
                            # Include ownership/path/policy metadata and the task
                            # callable, not just its body, in the application IPC
                            # bound. Reserve room for ProcessPool's fixed wrapper.
                            bounded_size(
                                (call_task, lease.call, sequence),
                                resources.transport_policy.ipc_bytes - 4096,
                            )
                            largest_input = max(largest_input, lease.body + (
                                payload.source_bytes if type(payload) is ReferencedPayload else 0
                            ))
                        future = loop.run_in_executor(
                            pool,
                            _call_in_slot,
                            call_task,
                            lease.call if lease is not None else payload,
                            sequence,
                            work_timeout,
                        )
                        active_future = future
                        output_capture_pending = lease is not None and lease.call.observe_transport
                        if memory_job is None:
                            reply = await _receive_call(
                                future, receiver, sequence, call_policy, transition
                            )
                        else:
                            reply = await _receive_call(
                                future, receiver, sequence, call_policy, transition, memory_job.check
                            )
                        if output_capture_pending:
                            record_transport_write_observation("output", reply.transport_write)
                            output_capture_pending = False
                        last_stage = "transport"
                        if lease is not None:
                            assert resources is not None
                            resources.output_received(lease, reply.value if not reply.failed else None)
                        if memory_job is not None:
                            await settled_io(memory_job.ensure_quiescent)
                        if reply.failed:
                            outcome = SlotOutcome(
                                index,
                                error=(
                                    WorkerResourceError(reply.failure_code)
                                    if reply.failure_code is not None
                                    else WorkerFailure("asset_worker_task_failed")
                                ),
                                attempts=attempt,
                                state="failed",
                                worker_observation=reply.worker_observation,
                                stage=reply.failure_stage or "work",
                            )
                            # A failed task may leave mutable analyzer state dirty.
                            await close_slot()
                        else:
                            value = reply.value
                            if lease is not None:
                                try:
                                    last_stage = "decode"
                                    with observed_span("ipc", component="worker_result_decode"):
                                        value = await asyncio.wait_for(
                                            settled_io(
                                                lease.call.transport.unpack,
                                                value,
                                                lease.call.owner,
                                                "output",
                                            ),
                                            policy.transport_timeout,
                                        )
                                except asyncio.TimeoutError as exc:
                                    raise WorkerDeadlineExceeded("decode") from exc
                                record_transport_observation(reply.value)
                            outcome = SlotOutcome(
                                index, value=value, attempts=attempt, stage="decode",
                                worker_observation=reply.worker_observation,
                            )
                        if lease is not None:
                            assert resources is not None
                            resources.observe_estimate(lease, reply.admission_rss)
                            estimate_observed = True
                        if outcome.error is None:
                            break
                    except MemoryJobCleanupError as exc:
                        cleanup_safe = False
                        if resources is not None:
                            resources.prevent_admission()
                        raise WorkerCleanupError("asset_os_memory_cleanup_failed") from exc
                    except WorkerCleanupError:
                        raise
                    except BrokenProcessPool:
                        constrained_error = None
                        if memory_job is not None and memory_job.spec is not None:
                            # Windows need not deliver every hard-limit message.
                            # An unattributed constrained crash must not retry a
                            # potentially memory-exhausting input automatically.
                            constrained_error = WorkerResourceError(
                                "asset_worker_crashed_under_memory_limit"
                            )
                            try:
                                memory_job.check()
                            except WorkerResourceError as exc:
                                constrained_error = WorkerResourceError(exc.code)
                        await close_slot()
                        if constrained_error is None and attempt <= policy.infrastructure_retries:
                            transition("retrying")
                            continue
                        outcome = SlotOutcome(
                            index,
                            error=constrained_error or WorkerFailure("asset_worker_crashed"),
                            attempts=attempt,
                            state="failed",
                            stage=last_stage,
                        )
                    except Exception as exc:
                        caught_error = exc
                        if future is not None:
                            # Cancellation does not stop CPU work. close_slot below does.
                            future.cancel()
                        # A native parser may catch allocation failure itself;
                        # retain OS limit evidence rather than a protocol error.
                        if memory_job is not None:
                            try:
                                memory_job.check()
                            except WorkerResourceError as resource_error:
                                caught_error = resource_error
                        await close_slot()
                        # Stored outcomes must not keep exception tracebacks that
                        # retain a whole input/result graph after admission ends.
                        error: WorkerResourceError | WorkerDeadlineExceeded | WorkerFailure
                        if isinstance(caught_error, WorkerResourceError):
                            error = WorkerResourceError(caught_error.code)
                        elif isinstance(caught_error, WorkerDeadlineExceeded):
                            error = WorkerDeadlineExceeded(caught_error.phase)
                        elif isinstance(caught_error, WorkerFailure):
                            error = WorkerFailure(str(caught_error))
                        else:
                            error = WorkerFailure("asset_worker_transport_failed")
                        del caught_error
                        outcome = SlotOutcome(
                            index,
                            error=error,
                            attempts=attempt,
                            state="timed_out" if isinstance(error, TimeoutError) else "failed",
                            worker_observation=worker_observation,
                            stage=(
                                {"startup": "startup", "dispatch": "dispatch", "work": "work", "transport": "transport", "decode": "decode"}.get(error.phase, last_stage)
                                if isinstance(error, WorkerDeadlineExceeded) else last_stage
                            ),
                        )
                    finally:
                        if output_capture_pending:
                            record_transport_write_observation("output", None)
                        if lease is not None and not estimate_observed:
                            assert resources is not None
                            resources.observe_estimate(lease, None)
                    assert outcome is not None and outcome.error is not None
                    # Every failure above has closed its slot: the replacement starts in a new one.
                    replacement = (
                        fallback(outcome.error) if fallback is not None and call_task is task else None
                    )
                    if replacement is None:
                        break
                    transition("replaced")
                    call_task, outcome = replacement, None
                if outcome is not None and outcome.error is None and memory_job is not None:
                    # Check after output decoding too, before any durable writer.
                    try:
                        await settled_io(memory_job.ensure_quiescent)
                    except WorkerResourceError as exc:
                        await close_slot()
                        outcome = SlotOutcome(
                            index,
                            error=WorkerResourceError(exc.code),
                            attempts=attempt,
                            state="failed",
                        )
                assert outcome is not None
                if outcome.attempts > 1:
                    record_counter_observation(
                        "isolated_slots.retries",
                        attempts=0,
                        succeeded=int(outcome.error is None),
                        failed=int(outcome.error is not None),
                    )
                transition(outcome.state)
                await wait_for_delivery(index)
                if on_result is not None:
                    async with observed_lock(writer, "wait", component="worker_commit_wait"):
                        try:
                            with observed_span("commit", component="worker_result_callback"):
                                acknowledged = await asyncio.wait_for(
                                    on_result(outcome), policy.commit_timeout
                                )
                        except asyncio.TimeoutError as exc:
                            raise WorkerDeadlineExceeded("commit") from exc
                    if outcome.error is None and acknowledged is True:
                        outcome = SlotOutcome(
                            index, outcome.value, attempts=outcome.attempts, state="committed"
                        )
                        transition("committed")
                results[index] = outcome if retain_values else replace(outcome, value=None)
                if lease is not None:
                    assert resources is not None
                    finished, lease = lease, None
                    await resources.release(finished)
                    del finished
                active_future = None
                # Do not retain a previous result's Future/value in an idle slot.
                future = None
                reply = value = outcome = None
                # Release task input before pulling the next descriptor.
                del payload
                await finish_delivery(index)
            exhausted = True
        finally:
            if active_future is not None and not active_future.done():
                active_future.cancel()
            if (
                exhausted and reserve is not None and resources is not None and pool is not None
                and largest_input <= REUSED_WORKER_INPUT_BYTES
            ):
                leave_worker(reserve)
            await close_slot()
            if lease is not None and resources is not None and cleanup_safe:
                finished, lease = lease, None
                await resources.release(finished)
                del finished

    slot_count = policy.workers if resources is None else max(1, resources.workers)
    slots = [asyncio.create_task(run_slot()) for _ in range(slot_count)]
    try:
        await asyncio.gather(*slots)
    finally:
        for slot in slots:
            if not slot.done():
                slot.cancel()
        drain = asyncio.gather(*slots, return_exceptions=True)
        cancelled = False
        while not drain.done():
            try:
                await asyncio.shield(drain)
            except asyncio.CancelledError:
                cancelled = True
        cleanup_results = drain.result()
        cleanup_failure = next(
            (result for result in cleanup_results if isinstance(result, WorkerCleanupError)), None
        )
        try:
            if cleanup_failure is not None:
                raise cleanup_failure
            if resources is not None and cleanup_safe:
                await resources.close()
            if cancelled:
                raise asyncio.CancelledError
        finally:
            try:
                if pending_async is not None:
                    close = getattr(pending_async, "aclose", None)
                    if callable(close):
                        await close()
            finally:
                # Iterator finalization may fail after resource cleanup settled.
                # Keep the known reservation snapshot without masking that error.
                if resources is not None:
                    record_reservation_observation(resources)
    return [results[index] for index in sorted(results)]


def configured_worker_count(config: Config) -> int:
    """Explicit policy wins over the legacy environment-only adapter."""
    workers = config.performance.workers
    if workers != "auto":
        return workers
    return automatic_worker_count()


async def run_configured_asset_slots(
    task: Callable[[Any], Any],
    payloads: Iterable[Any] | AsyncIterable[Any],
    *,
    config: Config,
    initializer: Callable[..., None],
    initargs: tuple[Any, ...],
    on_result: Callable[[SlotOutcome], Awaitable[bool | None]] | None = None,
    retain_values: bool = True,
    referenced_input_bytes: Callable[[Any], int] | None = None,
    input_dimensions: Callable[[Any], AdmissionDimensions] | None = None,
    ordered_delivery: bool = False,
    work_bytes: Callable[[Any], int | None] | None = None,
    unbounded: Callable[[Any], bool] | None = None,
    text_fallback: bool = False,
) -> list[Any | BaseException]:
    """Compatibility adapter preserving the existing worker result tuples.

    Each input's work window is ``parser.analysis_worker_timeout`` plus the size allowance
    ``parser.analysis_worker_timeout_per_mib`` for the bytes the work scales with: ``work_bytes``
    when given, else ``referenced_input_bytes``, else none (the flat window).

    ``unbounded`` marks the inputs of a first-party asset collected without the default limits
    (F-05 §10): their window is held to ``parser.first_party_analysis_timeout_ceiling`` instead
    of the bounded allowance, and one whose estimated memory exceeds the admission budget runs
    alone instead of being refused.

    ``text_fallback`` is for tasks that parse and analyze: an input that reached the memory or time
    limit, or whose worker process ended, runs once more as text only (`parser.text_mode`), and one
    that certainly needs more memory than the limit is read as text at once.
    """
    from bundleInspector.core.performance_worker import create_worker_observer

    if type(ordered_delivery) is not bool:
        raise TypeError("asset_worker_ordered_delivery_must_be_boolean")
    settings = config.performance
    profile = settings.admission_profile
    plan = resolve_execution_plan(config)
    automatic_limit = settings.worker_memory_limit_mib == "auto"
    policy = SlotPolicy(
        workers=configured_worker_count(config),
        startup_timeout=settings.worker_start_timeout_s,
        work_timeout=config.parser.analysis_worker_timeout,
        transport_timeout=settings.result_timeout_s,
        commit_timeout=settings.commit_timeout_s,
        stop_grace=settings.cancel_grace_s,
        infrastructure_retries=settings.infrastructure_retries,
        worker_memory_bytes=None if automatic_limit else plan.worker_memory_limit_bytes,
        worker_cgroup_parent=settings.worker_cgroup_parent,
        watched_memory_bytes=plan.worker_memory_limit_bytes if automatic_limit else None,
    )
    workers = plan.effective_workers
    reserve = current_worker_reserve()
    if reserve is not None and settings.workers == "auto":
        workers = reserve.worker_count(workers)
    automatic_budget = settings.job_memory_mib == "auto"
    resources = SlotResources(
        workers=workers,
        policy=AdmissionPolicy(
            job_bytes=plan.job_memory_bytes,
            controller_bytes=settings.controller_reserve_mib * 1024 * 1024,
            worker_bytes=settings.worker_reserve_mib * 1024 * 1024,
            input_multiplier=plan.input_memory_multiplier,
            queue_bytes=settings.queue_body_mib * 1024 * 1024,
            spill_bytes=settings.spill_max_mib * 1024 * 1024,
            buckets=tuple(MemoryBucket(**bucket.model_dump()) for bucket in profile.buckets) if profile else (),
            fixed_worker_overhead_bytes=profile.fixed_worker_overhead_bytes if profile else 0,
            evidence_sha256=profile.evidence_sha256 if profile else None,
        ),
        transport_policy=TransportPolicy(
            ipc_bytes=settings.ipc_message_kib * 1024,
            payload_bytes=settings.serialized_payload_max_mib * 1024 * 1024,
        ),
        parent=(config.temp_dir or config.cache_dir) / ".worker-transport",
    )
    observer = create_worker_observer()
    references: dict[int, str | None] = {}
    attempt_states: dict[int, tuple[int, str]] = {}
    windows: dict[int, float] = {}
    size_of = work_bytes if work_bytes is not None else referenced_input_bytes

    def prepare(index: int, payload: Any) -> tuple[Callable[[Any], Any], Any] | ReferencedPayload:
        without_limits = unbounded is not None and unbounded(payload) is True
        # An estimate over an automatic budget is no reason to lose the file: it runs alone.
        solo = without_limits or automatic_budget
        windows[index] = effective_work_timeout(
            policy.work_timeout,
            config.parser.analysis_worker_timeout_per_mib,
            size_of(payload) if size_of is not None else None,
            config.parser.first_party_analysis_timeout_ceiling if without_limits else None,
        )
        source_bytes = referenced_input_bytes(payload) if referenced_input_bytes else 0
        dimensions = input_dimensions(payload) if input_dimensions else AdmissionDimensions()
        if type(dimensions) is not AdmissionDimensions:
            raise TypeError("asset_worker_input_dimensions_invalid")
        prepared = (task, payload)
        if observer is not None:
            _observed_task, _observed_payload, reference = observer.prepare(task, payload, capture_failure=True)
            references[index] = reference
        return (
            ReferencedPayload(
                prepared, source_bytes, dimensions.ast_nodes, dimensions.virtual_sources, solo,
            )
            if referenced_input_bytes is not None or input_dimensions is not None or solo
            else prepared
        )

    def prepared_payloads() -> Iterator[tuple[Callable[[Any], Any], Any] | ReferencedPayload]:
        for index, payload in enumerate(cast(Iterable[Any], payloads)):
            yield prepare(index, payload)

    async def async_prepared_payloads() -> AsyncIterator[tuple[Callable[[Any], Any], Any] | ReferencedPayload]:
        iterator = aiter(cast(AsyncIterable[Any], payloads))
        index = 0
        try:
            async for payload in iterator:
                yield prepare(index, payload)
                index += 1
                del payload
        finally:
            close = getattr(iterator, "aclose", None)
            if callable(close):
                await close()

    def observe_retry(index: int, state: str) -> None:
        if index not in references:
            return
        number, stage = attempt_states.get(index, (0, "admission"))
        stage = {
            "queued": "admission", "starting": "startup", "ready": "dispatch", "running": "work",
        }.get(state, stage)
        if state in {"starting", "ready", "running"}:
            number = max(1, number)
        if state in {"retrying", "replaced"} and observer is not None:
            # The final outcome accounts only for the last attempt. Retain the previous
            # failure as missing even if its successor succeeds or is cancelled.
            observer.missing(references.get(index))
            observer.attempt(
                references.get(index), number, stage, "crashed" if state == "retrying" else "failed",
            )
            number += 1
        attempt_states[index] = number, stage

    async def received(outcome: SlotOutcome) -> bool | None:
        value = outcome.value
        if observer is not None:
            reference = references.pop(outcome.index, None)
            number, stage = attempt_states.pop(outcome.index, (outcome.attempts, "admission"))
            observer.attempt(
                reference, outcome.attempts, outcome.stage or stage,
                "crashed" if (
                    type(outcome.error) is WorkerFailure and str(outcome.error) == "asset_worker_crashed"
                ) else outcome.state if outcome.state in {"result_received", "failed", "timed_out"} else "failed",
            )
            if outcome.error is not None:
                observer.failure(outcome.worker_observation, reference)
            else:
                value = observer.native_result(outcome.value, outcome.worker_observation, reference)
        if retain_values:
            values[outcome.index] = value
        if on_result is not None:
            return await on_result(
                SlotOutcome(
                    outcome.index,
                    value,
                    outcome.error,
                    outcome.attempts,
                    outcome.state,
                )
            )
        return False

    values: dict[int, Any] = {}
    terminal = "aborted"
    slot_options: dict[str, Any] = {}
    if observer is not None:
        slot_options.update(
            on_transition=observe_retry,
            observation_reference=references.get,
            observe_initializer=True,
        )
    if ordered_delivery:
        slot_options["ordered_delivery"] = True
    if text_fallback:
        slot_options["fallback"] = _text_only_task
    if reserve is not None:
        slot_options["reserve"] = reserve
    try:
        outcomes = await run_isolated_slots(
            _invoke_prepared,
            async_prepared_payloads()
            if isinstance(payloads, AsyncIterable)
            else prepared_payloads(),
            policy=policy,
            initializer=initializer,
            initargs=initargs,
            on_result=received,
            resources=resources,
            retain_values=False,
            work_timeout_for=lambda index: windows.get(index, policy.work_timeout),
            **slot_options,
        )
    except (asyncio.CancelledError, KeyboardInterrupt):
        terminal = "cancelled"
        raise
    finally:
        if observer is not None:
            for index, reference in references.items():
                observer.missing(reference)
                number, stage = attempt_states.get(index, (0, "admission"))
                observer.attempt(reference, number, stage, terminal)
    return [
        outcome.error if outcome.error is not None else values.get(outcome.index)
        for outcome in outcomes
    ]


# Failures of the full analysis that the text of the same input can still survive.
_TEXT_FALLBACK_REASONS = {
    "asset_os_memory_limit": MEMORY_LIMIT,
    "asset_worker_memory_exhausted": MEMORY_LIMIT,
    "asset_worker_crashed_under_memory_limit": WORKER_LOST,
    "asset_worker_crashed": WORKER_LOST,
    "asset_worker_work_timeout": TIME_LIMIT,
}


def _text_only_task(error: Exception) -> Callable[[Any], Any] | None:
    """The task that reads an input as text after this failure of its full analysis, if any."""
    reason = _TEXT_FALLBACK_REASONS.get(str(error))
    return None if reason is None else functools.partial(_invoke_prepared_as_text, reason)


def _invoke_prepared_as_text(
    reason: str, payload: tuple[Callable[[Any], Any], Any] | ReferencedPayload,
) -> Any:
    with text_only_analysis(reason):
        return _invoke_prepared(payload)


def _invoke_prepared(payload: tuple[Callable[[Any], Any], Any] | ReferencedPayload) -> Any:
    prepared = payload.value if type(payload) is ReferencedPayload else cast(tuple[Callable[[Any], Any], Any], payload)
    task, param = prepared
    return task(param)
