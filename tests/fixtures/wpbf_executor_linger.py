"""WP-BF: deterministic executor scheduling window for snapshot-lifetime tests.

``asyncio.to_thread`` runs its callable in a ``concurrent.futures`` work item. The worker thread
completes the item's future and only afterwards drops the item. A lifetime regression that leaves a
value referenced by that item is therefore only visible when the event loop resumes before the
worker lets go, which used to need a loaded machine. ``lingering_work_items`` holds every finished
work item in exactly that window until the test is done observing, so the worst-case ordering
happens on every run; ``roomy_default_executor`` gives the running loop enough worker threads that
the held ones cannot starve the later storage stages.

The patch follows both layouts of the private work item: Python 3.10-3.13 keep the callable in
``item.fn`` and call ``run(item)``; Python 3.14 keeps ``(fn, args, kwargs)`` in ``item.task`` and
calls ``run(item, worker_context)``.
"""

from __future__ import annotations

import asyncio
import concurrent.futures.thread as executor_thread
import threading
from collections.abc import AsyncIterator, Iterator
from concurrent.futures import ThreadPoolExecutor
from contextlib import asynccontextmanager, contextmanager
from dataclasses import dataclass, field

# Upper bound for a held worker if a test fails before releasing it; passing tests release at once.
LINGER_TIMEOUT_SECONDS = 30.0


@dataclass
class LingeringWorkItems:
    """Finished executor work items are held by their worker thread until ``release`` is set."""

    release: threading.Event = field(default_factory=threading.Event)
    lock: threading.Lock = field(default_factory=threading.Lock)
    lingering: int = 0
    held: int = 0

    def currently_lingering(self) -> int:
        with self.lock:
            return self.lingering


@contextmanager
def lingering_work_items() -> Iterator[LingeringWorkItems]:
    """Hold each finished executor work item in its worker until the block ends."""
    state = LingeringWorkItems()
    original_run = executor_thread._WorkItem.run

    def run_then_linger(item: executor_thread._WorkItem, *run_args: object) -> None:
        task = getattr(item, "task", None)
        work = task[0] if task is not None else item.fn
        counted = False

        def work_then_count(*args: object, **kwargs: object) -> object:
            nonlocal counted
            try:
                return work(*args, **kwargs)
            finally:
                # Counted before ``run`` publishes the result: an observer woken by this item's
                # future must already see it lingering, whatever the thread scheduling.
                with state.lock:
                    state.lingering += 1
                    state.held += 1
                counted = True

        if task is not None:
            item.task = (work_then_count, *task[1:])
        else:
            item.fn = work_then_count
        original_run(item, *run_args)
        if not counted:
            return  # cancelled before it ran: nothing finished, nothing to hold
        # The future is complete; the worker still holds ``item`` and its arguments here.
        try:
            state.release.wait(LINGER_TIMEOUT_SECONDS)
        finally:
            with state.lock:
                state.lingering -= 1

    executor_thread._WorkItem.run = run_then_linger
    try:
        yield state
    finally:
        state.release.set()
        executor_thread._WorkItem.run = original_run


@asynccontextmanager
async def roomy_default_executor(max_workers: int = 16) -> AsyncIterator[None]:
    """Give the running loop a default executor large enough for held workers."""
    loop = asyncio.get_running_loop()
    executor = ThreadPoolExecutor(max_workers=max_workers, thread_name_prefix="wpbf-linger")
    loop.set_default_executor(executor)
    try:
        yield
    finally:
        executor.shutdown(wait=False, cancel_futures=True)
