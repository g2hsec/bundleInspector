"""Per-work-item analysis deadline: degrade instead of erase (FIX-T, R2-03).

An executor analyses one asset inside a wall-clock window and stops the worker process when the
window ends (``parser.analysis_worker_timeout`` plus the size allowance of
``parser.analysis_worker_timeout_per_mib``). A stopped worker returns nothing, so every rule that
had already finished used to be lost with it. This module lets the analysis see the window it runs
in, so that it can hand back everything that completed before the executor has to stop it.

The executor activates one :class:`WorkDeadline` per work item, computed from the same instant the
parent uses to enforce the window. Its instants, in order:

* ``walk``   -- the endpoint provenance walk stops here, through its existing work-budget path, so
  that the linear rules that run after the EndpointDetector still get a slice of the window;
* ``soft``   -- no rule starts after it; budgeted passes (taint) leave through their existing
  budget-exhaustion paths;
* ``finish`` -- best-effort enrichment stops, and :func:`deadline_checkpoint` raises
  :class:`AnalysisDeadlineReached` in long loops that have no budget path, so the rest of the asset's
  findings survive instead of being lost with a stopped process;
* ``hard``   -- the instant at which the executor stops the worker.

Outside an executor (local ``analyze`` without isolated execution, unit tests, the detection gates)
no deadline is active and every check is a no-op: analysis without a deadline is unchanged. No clock
value ever enters a finding or an event; only the configured window length does.
"""

from __future__ import annotations

import math
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager, suppress
from contextvars import ContextVar
from dataclasses import dataclass
from typing import Any, Final, TypeVar

_NANOSECONDS: Final = 1_000_000_000
_MIB: Final = 1024 * 1024

# Upper bound of every effective window (the validator bound of `analysis_worker_timeout`).
MAX_EFFECTIVE_TIMEOUT_S: Final = 600.0
# The size allowance never makes a window longer than this many base windows.
MAX_SIZE_ALLOWANCE_FACTOR: Final = 4.0

# Share of the window kept after the soft instant: rules started just before it (their linear,
# non-budgeted work), post-processing, annotation and the result transfer.
SOFT_RESERVE_RATIO: Final = 0.25
SOFT_RESERVE_MIN_S: Final = 3.0
SOFT_RESERVE_MAX_S: Final = 60.0
# Share of the window the endpoint walk leaves, before the soft instant, for the rules after it.
WALK_SLICE_RATIO: Final = 0.15
WALK_SLICE_MIN_S: Final = 2.0
WALK_SLICE_MAX_S: Final = 30.0
# Time kept after the finish instant for line/source mapping and the result transfer.
FINISH_MARGIN_RATIO: Final = 0.05
FINISH_MARGIN_MIN_S: Final = 1.0
FINISH_MARGIN_MAX_S: Final = 10.0
# For very short windows every share is additionally capped to this fraction of the window, so the
# instants stay ordered (walk <= soft <= finish <= hard) and a 1-2 s window still runs some rules.
_SHORT_WINDOW_SOFT_RESERVE_CAP: Final = 0.5
_SHORT_WINDOW_WALK_SLICE_CAP: Final = 0.25
_SHORT_WINDOW_FINISH_MARGIN_CAP: Final = 0.1

_Result = TypeVar("_Result")


# `reason` of every analysis event that the work deadline causes (rule engine, virtual sources).
ANALYSIS_DEADLINE_REASON: Final = "analysis_deadline"


class AnalysisDeadlineReached(BaseException):
    """The finish instant of the active work deadline has passed.

    Derived from ``BaseException`` on purpose: detector code contains failures with
    ``except Exception`` and continues; a deadline must reach the rule engine instead, which keeps
    every result already converted and reports the rule as interrupted.
    """


def _share(window_s: float, ratio: float, minimum_s: float, maximum_s: float, cap: float) -> float:
    return min(max(ratio * window_s, minimum_s), maximum_s, cap * window_s)


@dataclass(frozen=True, slots=True)
class WorkDeadline:
    """The instants of one work item, on the ``time.monotonic_ns()`` clock (system-wide)."""

    hard_ns: int
    soft_ns: int
    walk_ns: int
    finish_ns: int
    timeout_s: float

    @classmethod
    def ending_at(cls, hard_ns: int, timeout_s: float) -> WorkDeadline:
        """Deadline of a window of ``timeout_s`` seconds whose stop instant is ``hard_ns``."""
        if type(hard_ns) is not int or not math.isfinite(timeout_s) or timeout_s <= 0:
            raise ValueError("work deadline requires an integer stop instant and a positive window")
        reserve = _share(
            timeout_s, SOFT_RESERVE_RATIO, SOFT_RESERVE_MIN_S, SOFT_RESERVE_MAX_S,
            _SHORT_WINDOW_SOFT_RESERVE_CAP,
        )
        walk_slice = _share(
            timeout_s, WALK_SLICE_RATIO, WALK_SLICE_MIN_S, WALK_SLICE_MAX_S,
            _SHORT_WINDOW_WALK_SLICE_CAP,
        )
        margin = _share(
            timeout_s, FINISH_MARGIN_RATIO, FINISH_MARGIN_MIN_S, FINISH_MARGIN_MAX_S,
            _SHORT_WINDOW_FINISH_MARGIN_CAP,
        )
        soft_ns = hard_ns - int(reserve * _NANOSECONDS)
        return cls(
            hard_ns=hard_ns,
            soft_ns=soft_ns,
            walk_ns=soft_ns - int(walk_slice * _NANOSECONDS),
            finish_ns=hard_ns - int(margin * _NANOSECONDS),
            timeout_s=float(timeout_s),
        )

    @classmethod
    def starting_now(cls, timeout_s: float) -> WorkDeadline:
        """Deadline of a window that starts at the current instant."""
        return cls.ending_at(time.monotonic_ns() + int(timeout_s * _NANOSECONDS), timeout_s)


_ACTIVE: ContextVar[WorkDeadline | None] = ContextVar(
    "bundleinspector_work_deadline", default=None
)


def current_deadline() -> WorkDeadline | None:
    """The deadline of the work item running in this context, if an executor set one."""
    return _ACTIVE.get()


@contextmanager
def activate(deadline: WorkDeadline | None) -> Iterator[None]:
    """Make ``deadline`` the active deadline for the duration of the block (``None`` clears it)."""
    token = _ACTIVE.set(deadline)
    try:
        yield
    finally:
        _ACTIVE.reset(token)


def soft_deadline_passed() -> bool:
    """True once the soft instant of the active deadline has passed (no rule may start)."""
    deadline = _ACTIVE.get()
    return deadline is not None and time.monotonic_ns() >= deadline.soft_ns


def walk_deadline_passed() -> bool:
    """True once the endpoint-walk instant of the active deadline has passed."""
    deadline = _ACTIVE.get()
    return deadline is not None and time.monotonic_ns() >= deadline.walk_ns


def finish_deadline_passed() -> bool:
    """True once the finish instant of the active deadline has passed."""
    deadline = _ACTIVE.get()
    return deadline is not None and time.monotonic_ns() >= deadline.finish_ns


def deadline_checkpoint() -> None:
    """Raise :class:`AnalysisDeadlineReached` once the finish instant has passed; else no-op.

    For long loops without a work-budget path. Callers sample it (every few thousand iterations);
    without an active deadline it costs one context-variable read.
    """
    deadline = _ACTIVE.get()
    if deadline is not None and time.monotonic_ns() >= deadline.finish_ns:
        raise AnalysisDeadlineReached


def deadline_seconds() -> float | None:
    """Length of the active window (a configured value, safe to report), or ``None``."""
    deadline = _ACTIVE.get()
    return None if deadline is None else deadline.timeout_s


def effective_work_timeout(
    base_s: float,
    per_mib_s: float,
    size_bytes: int | None,
    first_party_ceiling_s: float | None = None,
) -> float:
    """Window of one work item: the base plus the size allowance, bounded.

    ``min(600, base + per_mib x size_in_MiB, 4 x base)`` -- never shorter than ``base`` (the
    validator keeps ``base`` within ``[0.1, 600]``) and never longer than 600 s.

    ``first_party_ceiling_s`` (``parser.first_party_analysis_timeout_ceiling``) is given for the
    work of a first-party, in-scope asset collected without the default limits (F-05 §10): its
    allowance is not held to ``4 x base`` and 600 s but to that ceiling,
    ``min(ceiling, base + per_mib x size_in_MiB)``, and it is never shorter than the window above.
    """
    if not math.isfinite(base_s) or base_s <= 0:
        raise ValueError("base work timeout must be finite and positive")
    if (
        size_bytes is None
        or type(size_bytes) is not int
        or size_bytes <= 0
        or not math.isfinite(per_mib_s)
        or per_mib_s <= 0
    ):
        return float(base_s)
    allowance = per_mib_s * (size_bytes / _MIB)
    bounded = max(base_s, min(MAX_EFFECTIVE_TIMEOUT_S, base_s + allowance, MAX_SIZE_ALLOWANCE_FACTOR * base_s))
    if first_party_ceiling_s is None or not math.isfinite(first_party_ceiling_s):
        return float(bounded)
    return float(max(bounded, min(first_party_ceiling_s, base_s + allowance)))


def run_with_work_deadline(
    task: Callable[[Any], _Result], hard_ns: int, timeout_s: float, payload: Any,
) -> _Result:
    """Run ``task(payload)`` under the deadline that ends at ``hard_ns``.

    Module-level so ``functools.partial(run_with_work_deadline, task, hard_ns, timeout_s)`` can be
    submitted to a process pool: the parent fixes the stop instant when it starts timing the work
    item, and the child sees exactly that instant (``time.monotonic_ns`` is system-wide).

    The analysis contains every :class:`AnalysisDeadlineReached` it raises. Should one ever leave
    the task, the work item returned nothing within its window, which is what the parent's stop
    means too: it becomes the same ``TimeoutError`` the parent records for a stopped item instead
    of a ``BaseException`` that the parent's result handling does not expect.
    """
    with activate(WorkDeadline.ending_at(hard_ns, timeout_s)):
        try:
            return task(payload)
        except AnalysisDeadlineReached:
            raise TimeoutError(f"asset work exceeded {timeout_s:.3f}s") from None


# Legacy process pools (core.orchestrator._run_bounded_process_batches): the channel on which a
# worker reports the instant it begins each work item, installed by `initialize_with_start_channel`.
_START_CHANNEL: Any = None


def initialize_with_start_channel(
    channel: Any, initializer: Callable[..., object] | None, initargs: tuple[Any, ...],
) -> None:
    """Pool initializer: keep the start channel, then run the pool's own initializer."""
    global _START_CHANNEL
    _START_CHANNEL = channel
    if initializer is not None:
        initializer(*initargs)


def run_started_work(
    task: Callable[[Any], _Result], token: int, timeout_s: float, payload: Any,
) -> _Result:
    """Run one work item whose window starts when this worker begins it (S-3).

    A fresh process pool spawns its workers, imports the analysis and runs its initializer only
    once the first items are submitted; a window started at submission charged that to those
    items. The worker reports ``(token, start instant)`` on its pool's start channel before the
    work starts, and the parent's stop for the item is that instant plus the window, which is also
    the item's deadline here. Without a channel (or if the report cannot be sent) the parent keeps
    the submission instant as the start, which is never later than this one.
    """
    start_ns = time.monotonic_ns()
    channel = _START_CHANNEL
    if channel is not None:
        # A closed or broken channel only costs the parent the exact start instant.
        with suppress(OSError, ValueError, EOFError):
            channel.put((token, start_ns))
    return run_with_work_deadline(task, start_ns + int(timeout_s * _NANOSECONDS), timeout_s, payload)
