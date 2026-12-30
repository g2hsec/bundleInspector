"""Worker processes that one run keeps from stage to stage.

A run normalizes, reads source maps, parses and analyzes in workers. Starting one takes about a
second of processor time, which is more than all the work on a few small scripts. So a stage leaves
its idle workers here, and the next one prepares them for its own task instead of starting new ones.
"""

from __future__ import annotations

import asyncio
import functools
from collections.abc import AsyncIterator, Awaitable, Callable, Hashable
from contextlib import asynccontextmanager
from contextvars import ContextVar
from dataclasses import dataclass
from typing import Any, Final, ParamSpec, TypeVar

_P = ParamSpec("_P")
_T = TypeVar("_T")

# A worker that read a larger file ends with its stage: its memory goes back to the system, and the
# start of another one is little beside the work on such a file.
REUSED_WORKER_INPUT_BYTES: Final = 256 * 1024
# The source that pays for one more worker: about four seconds of analysis, against more than a
# second of processor time and 90 MB for the worker.
_SOURCE_PER_WORKER: Final = 64 * 1024


@dataclass
class IdleWorker:
    """One worker process between two stages, with everything its slot owns."""

    # Workers with different limits are not interchangeable.
    kind: Hashable
    pool: Any
    memory_job: Any
    receiver: Any
    sender: Any
    # The number of the last call: the worker and its slot count on.
    sequence: int
    stop: Callable[[], Awaitable[None]]


class WorkerReserve:
    """The idle workers of one run. Its owner closes it, whatever became of the run."""

    def __init__(self) -> None:
        self._idle: list[IdleWorker] = []
        self._closed = False
        self._source_bytes: int | None = None

    def expect(self, source_bytes: int) -> None:
        """Tell how much source the run works on (see `worker_count`)."""
        self._source_bytes = source_bytes

    def worker_count(self, automatic: int) -> int:
        """How many of ``automatic`` workers are worth their start for the expected source."""
        if self._source_bytes is None:
            return automatic
        return min(automatic, 1 + self._source_bytes // _SOURCE_PER_WORKER)

    def take(self, kind: Hashable) -> IdleWorker | None:
        for position, worker in enumerate(self._idle):
            if worker.kind == kind:
                return self._idle.pop(position)
        return None

    def keep(self, worker: IdleWorker) -> bool:
        """Take over an idle worker; ``False`` leaves it with its slot, which has to stop it."""
        if self._closed:
            return False
        self._idle.append(worker)
        return True

    async def close(self) -> None:
        """Stop the idle workers. Later stages start and stop their own."""
        self._closed = True
        idle, self._idle = self._idle, []
        if not idle:
            return
        stopping = asyncio.gather(*(worker.stop() for worker in idle), return_exceptions=True)
        cancelled = False
        while not stopping.done():
            try:
                await asyncio.shield(stopping)
            except asyncio.CancelledError:
                cancelled = True
        for result in stopping.result():
            if isinstance(result, BaseException) and not isinstance(result, asyncio.CancelledError):
                raise result
        if cancelled:
            raise asyncio.CancelledError


_CURRENT: ContextVar[WorkerReserve | None] = ContextVar("bundleinspector_worker_reserve", default=None)


def current_worker_reserve() -> WorkerReserve | None:
    return _CURRENT.get()


@asynccontextmanager
async def worker_reserve() -> AsyncIterator[WorkerReserve]:
    """The stages started in this block share idle workers."""
    reserve = WorkerReserve()
    token = _CURRENT.set(reserve)
    try:
        yield reserve
    finally:
        _CURRENT.reset(token)
        await reserve.close()


def shares_workers(run: Callable[_P, Awaitable[_T]]) -> Callable[_P, Awaitable[_T]]:
    """Run the decorated coroutine function in a `worker_reserve` block."""
    @functools.wraps(run)
    async def sharing(*args: _P.args, **kwargs: _P.kwargs) -> _T:
        async with worker_reserve():
            return await run(*args, **kwargs)

    return sharing


__all__ = [
    "REUSED_WORKER_INPUT_BYTES",
    "IdleWorker",
    "WorkerReserve",
    "current_worker_reserve",
    "shares_workers",
    "worker_reserve",
]
