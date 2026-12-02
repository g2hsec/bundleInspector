"""Optional, fail-open observations around native process-pool callables.

Only the outer transport envelope changes. Native requests, successful results,
and exceptions retain their existing contracts. Child-local durations do not
measure OS startup, executor queueing, or either direction of IPC transport.
"""

from __future__ import annotations

import asyncio
import os
import secrets
import time
from collections.abc import Callable, Iterator
from contextlib import AbstractContextManager, ExitStack, contextmanager
from contextvars import ContextVar, Token
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, cast

from bundleInspector.core.performance_metrics import (
    activate_collector,
    capture_counter_observations,
    current_collector,
    suspend_counter_observations,
    validate_counter_capture,
)
from bundleInspector.core.worker_execution_observations import capture_worker_execution

if TYPE_CHECKING:
    from bundleInspector.core.performance_metrics import _CounterCapture
    from bundleInspector.core.performance_types import (
        ExecutionSnapshot,
        WorkerDuration,
        WorkerTimings,
    )
    from bundleInspector.core.windows_platform_types import WindowsCTypes
    from bundleInspector.core.worker_execution_observations import _WorkerExecutionCapture

_MAX_NS = 2**63 - 1
_BOUNDARIES = {
    "pool_setup": ("init", "worker_pool_setup"),
    "submit": ("submit", "worker_submit"),
    "wait": ("wait", "worker_wait"),
    "receive": ("receive", "worker_receive"),
    "shutdown": ("shutdown", "worker_shutdown"),
}
_initializer_pending = False
_initializer_duration: WorkerDuration | None = None
_initializer_incomplete = False
_initializer_failed = False


@dataclass(frozen=True)
class _WorkerRequest:
    task: Callable[[Any], Any]
    param: Any
    reference: str
    capture_failure: bool = False
    # Native bounded slots publish observations on their existing control reply.
    # Generic ProcessPool adapters retain the historical result envelope.
    detached_observation: bool = False


@dataclass(frozen=True)
class _WorkerResult:
    value: Any
    reference: str
    timings: WorkerTimings
    incomplete: bool = False
    counters: dict[str, dict[str, int]] | None = None
    execution: ExecutionSnapshot | None = None
    rss: dict[str, int | None] | None = None


@dataclass(frozen=True, slots=True)
class _WorkerFailureObservation:
    """Only observations: no exception, task payload, traceback or result."""

    reference: str
    timings: WorkerTimings
    incomplete: bool = False
    counters: dict[str, dict[str, int]] | None = None
    execution: ExecutionSnapshot | None = None
    rss: dict[str, int | None] | None = None


@dataclass(frozen=True, slots=True)
class _InitializerFailureObservation:
    duration: WorkerDuration | None
    incomplete: bool


def take_initializer_failure() -> _InitializerFailureObservation | None:
    global _initializer_pending
    if not _initializer_pending or not _initializer_failed:
        return None
    _initializer_pending = False
    return _InitializerFailureObservation(_initializer_duration, _initializer_incomplete)


def bind_initializer_failure(value: Any, prepared: Any) -> _WorkerFailureObservation | None:
    if type(value) is not _InitializerFailureObservation:
        return None
    if type(prepared) is tuple and len(prepared) == 2 and type(prepared[1]) is _WorkerRequest:
        return bind_initializer_failure_reference(value, prepared[1].reference)
    return None


def bind_initializer_failure_reference(value: Any, reference: Any) -> _WorkerFailureObservation | None:
    if type(value) is not _InitializerFailureObservation or not _valid_reference(reference):
        return None
    return _WorkerFailureObservation(
        reference, {"call": None, "initializer": value.duration}, value.incomplete, {}, None,
    )


def observe_prepared_input(prepared: Any, reference: Any) -> Any:
    """Wrap a hydrated native input; optional metadata never sizes its admission."""
    if (
        not _valid_reference(reference) or type(prepared) is not tuple or len(prepared) != 2
        or not callable(prepared[0])
    ):
        return prepared
    return _run_worker, _WorkerRequest(prepared[0], prepared[1], reference, True, True)


def result_observation(value: Any) -> _WorkerFailureObservation | None:
    """Preserve already captured work if serializing its native result fails."""
    if type(value) is not _WorkerResult:
        return None
    return _WorkerFailureObservation(
        value.reference, value.timings, value.incomplete, value.counters, value.execution, value.rss,
    )


def _rss_sample() -> int | None:
    """Current child RSS at an observed boundary; never a lifetime or inferred peak."""
    try:
        if os.name == "nt":
            import ctypes as ct
            from ctypes import wintypes

            class Counters(ct.Structure):
                _fields_ = [("cb", wintypes.DWORD), ("faults", wintypes.DWORD)] + [
                    (name, ct.c_size_t) for name in (
                        "peak", "working", "paged_peak", "paged", "nonpaged_peak",
                        "nonpaged", "pagefile", "pagefile_peak",
                    )
                ]

            kernel = cast("WindowsCTypes", ct).WinDLL("kernel32", use_last_error=True)
            kernel.GetCurrentProcess.restype = wintypes.HANDLE
            read = cast("WindowsCTypes", ct).WinDLL("psapi", use_last_error=True).GetProcessMemoryInfo
            read.argtypes = (wintypes.HANDLE, ct.POINTER(Counters), wintypes.DWORD)
            read.restype = wintypes.BOOL
            counters = Counters()
            counters.cb = ct.sizeof(counters)
            if not read(kernel.GetCurrentProcess(), ct.byref(counters), counters.cb):
                return None
            value = counters.working
        elif os.name == "posix" and os.path.exists("/proc/self/statm"):
            with open("/proc/self/statm", encoding="ascii") as stream:
                native_sysconf = getattr(os, "sysconf", None)
                if not callable(native_sysconf):
                    return None
                sysconf = cast(Callable[[str], int], native_sysconf)
                value = int(stream.read(128).split()[1]) * sysconf("SC_PAGE_SIZE")
        else:
            return None
        return value if type(value) is int and 0 < value <= _MAX_NS else None
    except BaseException:
        return None


def _rss_observation(start: int | None, end: int | None) -> dict[str, int | None]:
    values = [value for value in (start, end) if value is not None]
    return {"samples": len(values), "sampled_peak_bytes": max(values) if values else None}


def _safe_rss_sample() -> int | None:
    try:
        return _rss_sample()
    except BaseException:
        return None


@dataclass(slots=True)
class _WorkerFailureCapture:
    reference: str
    token: Token | None = None
    observation: _WorkerFailureObservation | None = None


_FAILURE_CAPTURE: ContextVar[_WorkerFailureCapture | None] = ContextVar(
    "bundleinspector_worker_failure_observation", default=None,
)


def begin_worker_failure_capture(prepared: Any) -> _WorkerFailureCapture | None:
    """Opt in only for a native observed slot request; disabled calls allocate no sink."""
    try:
        if (
            type(prepared) is not tuple or len(prepared) != 2
            or prepared[0] is not _run_worker or type(prepared[1]) is not _WorkerRequest
            or prepared[1].capture_failure is not True
            or not _valid_reference(prepared[1].reference)
        ):
            return None
        capture = _WorkerFailureCapture(prepared[1].reference)
        capture.token = _FAILURE_CAPTURE.set(capture)
        return capture
    except BaseException:
        return None


def finish_worker_failure_capture(capture: _WorkerFailureCapture | None) -> _WorkerFailureObservation | None:
    """Detach a native call's source-free observation, including detached success."""
    if type(capture) is not _WorkerFailureCapture or capture.token is None:
        return None
    try:
        _FAILURE_CAPTURE.reset(capture.token)
        observation = capture.observation
        capture.token = None
        capture.observation = None
        return observation
    except BaseException:
        return None


def _read_clock(clock: Callable[[], int]) -> int | None:
    try:
        value = clock()
        return value if type(value) is int and 0 <= value <= _MAX_NS else None
    except BaseException:
        return None


def _sample() -> tuple[int | None, int | None]:
    return _read_clock(time.perf_counter_ns), _read_clock(time.process_time_ns)


def _safe_sample() -> tuple[int | None, int | None]:
    try:
        return _sample()
    except BaseException:
        return None, None


def _elapsed(
    start: tuple[int | None, int | None], end: tuple[int | None, int | None]
) -> tuple[WorkerDuration | None, bool]:
    wall = None if start[0] is None or end[0] is None else end[0] - start[0]
    cpu = None if start[1] is None or end[1] is None else end[1] - start[1]
    if wall is None or not 0 <= wall <= _MAX_NS:
        return None, True
    if cpu is None or not 0 <= cpu <= _MAX_NS:
        return {"wall_ns": wall, "cpu_ns": None}, True
    return {"wall_ns": wall, "cpu_ns": cpu}, False


def _detach_collector() -> ExitStack | None:
    """Do not mutate an inherited parent's collector after a fork."""
    try:
        with ExitStack() as manager:
            manager.enter_context(activate_collector(None))
            manager.enter_context(suspend_counter_observations())
            return manager.pop_all()
    except BaseException:
        return None


def _restore_collector(manager: AbstractContextManager[object] | None) -> bool:
    if manager is None:
        return False
    try:
        manager.__exit__(None, None, None)
        return True
    except BaseException:
        return False


def _initialize_worker(initializer: Callable[..., Any] | None, initargs: tuple[Any, ...]) -> None:
    global _initializer_pending, _initializer_duration, _initializer_incomplete, _initializer_failed
    _initializer_pending = False
    _initializer_duration = None
    _initializer_incomplete = False
    _initializer_failed = False
    manager = _detach_collector()
    start = _safe_sample() if initializer is not None else (None, None)
    try:
        if initializer is not None:
            initializer(*initargs)
    except BaseException:
        _initializer_failed = True
        raise
    finally:
        end = _safe_sample()
        restored = _restore_collector(manager)
        if initializer is not None:
            try:
                _initializer_duration, incomplete = _elapsed(start, end)
                _initializer_incomplete = incomplete or not restored
            except BaseException:
                _initializer_duration = None
                _initializer_incomplete = True
            _initializer_pending = True


def _observation_fields(
    start: tuple[int | None, int | None],
    end: tuple[int | None, int | None],
    capture: _CounterCapture | None,
    capture_restored: bool,
    restored: bool,
    execution_capture: _WorkerExecutionCapture | None,
    execution_restored: bool,
) -> tuple[WorkerTimings, bool, dict[str, dict[str, int]] | None, ExecutionSnapshot | None]:
    duration, incomplete = _elapsed(start, end)
    counters = None
    try:
        if capture is not None and capture_restored:
            counters = capture.snapshot()
    except BaseException:
        pass
    execution = None
    try:
        if execution_capture is not None and execution_restored:
            execution = execution_capture.snapshot()
    except BaseException:
        pass
    return (
        {"call": duration, "initializer": _initializer_duration if _initializer_pending else None},
        incomplete or not restored or counters is None or execution is None
        or (_initializer_pending and _initializer_incomplete),
        counters,
        execution,
    )


def _publish_failed_call(
    request: _WorkerRequest,
    start: tuple[int | None, int | None],
    end: tuple[int | None, int | None],
    capture: _CounterCapture | None,
    capture_restored: bool,
    restored: bool,
    execution_capture: _WorkerExecutionCapture | None,
    execution_restored: bool,
    rss: dict[str, int | None] | None,
) -> None:
    global _initializer_pending
    try:
        sink = _FAILURE_CAPTURE.get()
        if (
            request.capture_failure is not True or type(sink) is not _WorkerFailureCapture
            or sink.reference != request.reference or sink.observation is not None
        ):
            return
        timings, incomplete, counters, execution = _observation_fields(
            start, end, capture, capture_restored, restored, execution_capture, execution_restored,
        )
        sink.observation = _WorkerFailureObservation(request.reference, timings, incomplete, counters, execution, rss)
        # Generic ProcessPool exceptions have no sink and retain the previous
        # initializer contract. A returned native failure carries it once.
        _initializer_pending = False
    except BaseException:
        # Optional telemetry cannot replace the exception currently propagating.
        pass


def _run_worker(request: _WorkerRequest) -> Any:
    global _initializer_pending
    manager = _detach_collector()
    capture_manager = capture = None
    try:
        capture_manager = capture_counter_observations()
        capture = capture_manager.__enter__()
    except BaseException:
        capture_manager = None
    execution_manager = execution_capture = None
    try:
        execution_manager = capture_worker_execution()
        execution_capture = execution_manager.__enter__()
    except BaseException:
        execution_manager = None
    failed = False
    rss: dict[str, int | None] | None
    rss_start = _safe_rss_sample()
    try:
        start = _safe_sample()
        value = request.task(request.param)
        end = _safe_sample()
    except BaseException:
        failed = True
        end = _safe_sample()
        raise
    finally:
        try:
            rss = _rss_observation(rss_start, _safe_rss_sample())
        except BaseException:
            rss = None
        execution_restored = _restore_collector(execution_manager)
        capture_restored = _restore_collector(capture_manager)
        restored = _restore_collector(manager)
        if failed:
            _publish_failed_call(
                request, start, end, capture, capture_restored, restored,
                execution_capture, execution_restored, rss,
            )
    try:
        timings, incomplete, counters, execution = _observation_fields(
            start, end, capture, capture_restored, restored, execution_capture, execution_restored,
        )
        if request.detached_observation:
            sink = _FAILURE_CAPTURE.get()
            if (
                type(sink) is _WorkerFailureCapture and sink.reference == request.reference
                and sink.observation is None
            ):
                sink.observation = _WorkerFailureObservation(
                    request.reference, timings, incomplete, counters, execution, rss,
                )
                _initializer_pending = False
            # Never wrap native output in optional metadata: its serialized
            # acceptance and reducer calls belong solely to the native value.
            return value
        envelope = _WorkerResult(
            value=value,
            reference=request.reference,
            timings=timings,
            incomplete=incomplete,
            counters=counters,
            execution=execution,
            rss=rss,
        )
        # This returned success carries the pending initializer observation once.
        _initializer_pending = False
        return envelope
    except BaseException:
        return value


def _valid_reference(reference: Any) -> bool:
    return (
        type(reference) is str
        and len(reference) == 69
        and reference.startswith("hmac:")
        and all(char in "0123456789abcdef" for char in reference[5:])
    )


class WorkerObserver:
    """Parent-only adapter; never send the collector or its lock to a child."""

    def __init__(self, collector: Any) -> None:
        self._collector = collector

    def _incomplete(self) -> None:
        try:
            self._collector.incomplete("incomplete_instrumentation")
        except BaseException:
            pass

    def attempt(self, reference: str | None, number: int, stage: str, terminal: str) -> None:
        if reference is None:
            return
        try:
            self._collector.worker_attempt(reference, number, stage, terminal)
        except BaseException:
            self._incomplete()

    def pool_options(
        self, initializer: Callable[..., Any] | None, initargs: tuple[Any, ...]
    ) -> tuple[Callable[..., Any] | None, tuple[Any, ...]]:
        try:
            return _initialize_worker, (initializer, initargs)
        except BaseException:
            self._incomplete()
            return initializer, initargs

    def prepare(
        self, task: Callable[[Any], Any], param: Any, *, capture_failure: bool = False,
    ) -> tuple[Callable[[Any], Any], Any, str | None]:
        try:
            reference = self._collector.reference(secrets.token_hex(16))
            if not _valid_reference(reference):
                raise ValueError("invalid_worker_reference")
            return _run_worker, _WorkerRequest(task, param, reference, capture_failure), reference
        except BaseException:
            self._incomplete()
            return task, param, None

    def result(self, value: Any, reference: str | None) -> Any:
        if reference is None:
            return value
        if not isinstance(value, _WorkerResult):
            self.missing(reference)
            return value
        original = value.value
        self._observe(value, reference)
        return original

    def native_result(self, value: Any, observation: Any, reference: str | None) -> Any:
        """Consume a detached slot observation without inspecting its native value."""
        self.failure(observation, reference)
        return value

    def failure(self, observation: Any, reference: str | None) -> None:
        if reference is None:
            return
        if type(observation) is not _WorkerFailureObservation:
            self.missing(reference)
            return
        self._observe(observation, reference)

    def _observe(self, value: _WorkerResult | _WorkerFailureObservation, reference: str) -> None:
        try:
            if not _valid_reference(reference) or value.reference != reference:
                self._incomplete()
                self.missing(reference)
            else:
                self._observe_execution(value.execution)
                if value.incomplete:
                    self._incomplete()
                counters = None
                if value.counters is not None:
                    try:
                        counters = validate_counter_capture(value.counters)
                    except BaseException:
                        self._incomplete()
                self._collector.worker_observation(reference, value.timings)
                if counters is not None:
                    for scope, values in counters.items():
                        self._collector.counter_observation(scope, values)
        except BaseException:
            self._incomplete()

    def missing(self, reference: str | None) -> None:
        if reference is None:
            return
        try:
            self._collector.worker_missing()
        except BaseException:
            self._incomplete()
        self._observe_execution(None)

    def _observe_execution(self, payload: Any) -> None:
        try:
            observe = getattr(self._collector, "worker_execution_observation", None)
            if callable(observe):
                observe(payload)
        except BaseException:
            self._incomplete()

    @contextmanager
    def span(self, boundary: str) -> Iterator[None]:
        token = None
        try:
            phase, component = _BOUNDARIES[boundary]
            token = self._collector.start_span(phase, component=component)
        except BaseException:
            self._incomplete()
        status = "completed"
        try:
            yield
        except BaseException as error:
            status = "cancelled" if isinstance(error, (asyncio.CancelledError, KeyboardInterrupt)) else "failed"
            raise
        finally:
            if token is not None:
                try:
                    self._collector.end_span(token, status=status)
                except BaseException:
                    self._incomplete()


def create_worker_observer() -> WorkerObserver | None:
    """Default-off: callers retain their exact original initializer and task."""
    try:
        collector = current_collector()
        return WorkerObserver(collector) if collector is not None else None
    except BaseException:
        return None
