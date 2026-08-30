"""Regression tests for the headless browser-lifecycle + Windows shutdown-noise fixes.

Reproduces the reported failure: with the browser not installed, setup() raised from
__aenter__ so __aexit__/teardown never ran, orphaning the Playwright Node driver
subprocess -> Windows Proactor loop printed 'I/O operation on closed pipe' from transport
__del__ at interpreter shutdown.
"""

from __future__ import annotations

import asyncio
import multiprocessing
import sys

import pytest

import bundleInspector.collector.headless as headless_mod
from bundleInspector.collector.headless import (
    HeadlessCollector,
    HeadlessMultiPageCollector,
    _RouteTaskGroup,
)
from bundleInspector.collector.scope import ScopePolicy
from bundleInspector.config import CrawlerConfig, ScopeConfig


class _LifecyclePage:
    def __init__(self, events: list[str], *, close_error: BaseException | None = None):
        self._events = events
        self._close_error = close_error
        self.closed = False

    async def close(self):
        self._events.append("page.close")
        self.closed = True
        if self._close_error is not None:
            raise self._close_error


class _LifecycleContext:
    def __init__(
        self,
        events: list[str],
        *,
        page: _LifecyclePage | None = None,
        unroute_gate: asyncio.Event | None = None,
        close_gate: asyncio.Event | None = None,
        unroute_error: BaseException | None = None,
        close_error: BaseException | None = None,
    ):
        self._events = events
        self._page = page
        self._unroute_gate = unroute_gate
        self._close_gate = close_gate
        self._unroute_error = unroute_error
        self._close_error = close_error
        self.closed = False

    async def new_page(self):
        assert self._page is not None
        return self._page

    async def unroute_all(self, *, behavior):
        self._events.append(f"context.unroute_all:{behavior}")
        if self._unroute_gate is not None:
            await self._unroute_gate.wait()
        if self._unroute_error is not None:
            raise self._unroute_error

    async def close(self):
        self._events.append("context.close")
        if self._close_gate is not None:
            await self._close_gate.wait()
        self.closed = True
        if self._close_error is not None:
            raise self._close_error


class _NavigationFailurePage(_LifecyclePage):
    url = "https://example.invalid/"

    def on(self, event, handler):
        self._events.append(f"page.on:{event}")

    def off(self, event, handler):
        self._events.append(f"page.off:{event}")

    async def goto(self, *args, **kwargs):
        raise RuntimeError("synthetic navigation failure")


class _LinkExtractionPage(_LifecyclePage):
    async def goto(self, *args, **kwargs):
        return None

    async def content(self):
        return '<a href="/next">next</a>'

    async def evaluate(self, script):
        return {
            "links": ["https://example.invalid/next"],
            "discovered": 1,
        }


@pytest.mark.asyncio
async def test_route_task_group_seals_cancels_and_gathers_hanging_tasks():
    group = _RouteTaskGroup()
    started = asyncio.Event()
    release = asyncio.Event()

    async def _hang() -> None:
        started.set()
        await release.wait()

    task = asyncio.create_task(_hang())
    assert group.admit(task) is True
    await started.wait()

    group.seal()
    assert group.snapshot.state == "closing"
    assert group.pending_tasks() == (task,)

    cancelled = group.cancel_remaining()
    assert cancelled == (task,)
    results = await asyncio.gather(*cancelled, return_exceptions=True)
    group.complete(task, cancelled=task.cancelled())
    group.mark_closed()

    assert len(results) == 1
    assert isinstance(results[0], asyncio.CancelledError)
    assert task.done() and task.cancelled()
    assert group.snapshot.state == "closed"
    assert group.snapshot.cancelled == 1
    assert group.snapshot.pending == 0


@pytest.mark.asyncio
async def test_route_task_group_rejects_late_work_after_seal():
    group = _RouteTaskGroup()
    mutable_work: list[str] = []

    async def _mutate() -> None:
        mutable_work.append("ran")

    group.seal()
    closing_task = asyncio.create_task(_mutate())
    assert group.admit(closing_task) is False
    closing_task.cancel()
    await asyncio.gather(closing_task, return_exceptions=True)
    group.complete(closing_task, cancelled=True)

    group.mark_closed()
    closed_task = asyncio.create_task(_mutate())
    assert group.admit(closed_task) is False
    closed_task.cancel()
    await asyncio.gather(closed_task, return_exceptions=True)

    assert mutable_work == []
    assert group.snapshot.late_admitted == 1
    assert group.snapshot.late_rejected == 1
    assert group.snapshot.pending == 0


@pytest.mark.asyncio
async def test_close_context_is_ordered_idempotent_and_terminal():
    events: list[str] = []
    collector = HeadlessCollector(CrawlerConfig(request_timeout=0.1, page_timeout=0.1))
    context = _LifecycleContext(events)
    page = _LifecyclePage(events)
    collector._track_context_page(context, page)

    assert collector.active_context_lease_count == 1
    await collector._close_context(context)
    await collector._close_context(context)

    assert events == ["context.unroute_all:wait", "page.close", "context.close"]
    assert page.closed is True
    assert context.closed is True
    assert collector.active_context_lease_count == 0
    assert collector.route_task_group_snapshot.state == "closed"
    assert collector.route_task_group_snapshot.pending == 0
    assert collector.cleanup_failures == ()


@pytest.mark.asyncio
async def test_close_context_cancels_hanging_route_before_page_and_context():
    events: list[str] = []
    collector = HeadlessCollector(CrawlerConfig(request_timeout=0.1, page_timeout=0.1))
    context = _LifecycleContext(events)
    page = _LifecyclePage(events)
    collector._track_context_page(context, page)
    lease = collector._ensure_context_lease(context)
    route_started = asyncio.Event()

    async def _hanging_route() -> None:
        route_started.set()
        try:
            await asyncio.Future()
        except asyncio.CancelledError:
            events.append("route.cancelled")
            raise

    route_task = asyncio.create_task(_hanging_route())
    assert lease.route_group.admit(route_task) is True
    await route_started.wait()

    await collector._close_context(context)

    assert events == [
        "context.unroute_all:wait",
        "route.cancelled",
        "page.close",
        "context.close",
    ]
    assert route_task.done() and route_task.cancelled()
    assert collector.route_task_group_snapshot.state == "closed"
    assert collector.route_task_group_snapshot.cancelled == 1
    assert collector.route_task_group_snapshot.pending == 0


@pytest.mark.asyncio
async def test_cleanup_deadline_records_only_allowlisted_raw_free_fields():
    events: list[str] = []
    never = asyncio.Event()
    collector = HeadlessCollector(CrawlerConfig(request_timeout=0.1, page_timeout=0.1))
    context = _LifecycleContext(events, unroute_gate=never, close_gate=never)
    page = _LifecyclePage(events)
    collector._track_context_page(context, page)

    await collector._close_context(context)

    assert len(collector.cleanup_failures) == 1
    failure = collector.cleanup_failures[0]
    assert set(failure) == {
        "code",
        "reason",
        "retryable",
        "phase",
        "route_group_state",
        "admitted_tasks",
        "completed_tasks",
        "cancelled_tasks",
        "pending_tasks",
    }
    assert failure["code"] == "headless_context_cleanup_deadline"
    assert failure["reason"] == "headless context cleanup deadline exceeded"
    assert failure["retryable"] is True
    assert "http" not in repr(failure).lower()
    assert collector.active_context_lease_count == 0
    assert collector.route_task_group_snapshot.state == "closed"
    assert collector.route_task_group_snapshot.pending == 0


@pytest.mark.asyncio
async def test_main_collect_uses_retained_context_close_helper(monkeypatch):
    events: list[str] = []
    page = _NavigationFailurePage(events)
    context = _LifecycleContext(events, page=page)
    collector = HeadlessCollector(
        CrawlerConfig(
            request_timeout=0.1,
            page_timeout=0.1,
            max_retries=0,
            retry_delay=0,
            explore_routes=False,
        )
    )
    collector._browser = object()
    close_calls: list[_LifecycleContext] = []
    original_close = collector._close_context

    async def _create_context(url, scope):
        return context

    async def _spy_close(target):
        close_calls.append(target)
        await original_close(target)

    monkeypatch.setattr(collector, "_create_context", _create_context)
    monkeypatch.setattr(collector, "_close_context", _spy_close)

    references = [
        reference
        async for reference in collector.collect(
            "https://example.invalid/",
            ScopePolicy(ScopeConfig()),
        )
    ]

    assert references == []
    assert close_calls == [context]
    assert page.closed is True
    assert context.closed is True
    assert collector.active_context_lease_count == 0
    assert collector.route_task_group_snapshot.state == "closed"


@pytest.mark.asyncio
async def test_multipage_link_extraction_uses_same_context_close_helper(monkeypatch):
    events: list[str] = []
    page = _LinkExtractionPage(events)
    context = _LifecycleContext(events, page=page)
    collector = HeadlessMultiPageCollector(
        CrawlerConfig(request_timeout=0.1, page_timeout=0.1, max_depth=1)
    )
    nested = collector._collector
    nested._browser = object()
    close_calls: list[_LifecycleContext] = []
    original_close = nested._close_context

    async def _create_context(url, scope):
        return context

    async def _spy_close(target):
        close_calls.append(target)
        await original_close(target)

    monkeypatch.setattr(nested, "_create_context", _create_context)
    monkeypatch.setattr(nested, "_close_context", _spy_close)

    links = await collector._find_page_links(
        "https://example.invalid/",
        ScopePolicy(ScopeConfig()),
    )

    assert links == ["https://example.invalid/next"]
    assert close_calls == [context]
    assert page.closed is True
    assert context.closed is True
    assert nested.active_context_lease_count == 0
    assert nested.route_task_group_snapshot.state == "closed"


@pytest.mark.asyncio
async def test_close_context_finishes_before_propagating_outer_cancellation():
    events: list[str] = []
    unroute_gate = asyncio.Event()
    collector = HeadlessCollector(CrawlerConfig(request_timeout=0.1, page_timeout=0.1))
    context = _LifecycleContext(events, unroute_gate=unroute_gate)
    page = _LifecyclePage(events)
    collector._track_context_page(context, page)

    close_call = asyncio.create_task(collector._close_context(context))
    for _ in range(10):
        await asyncio.sleep(0)
        if events:
            break
    assert events == ["context.unroute_all:wait"]

    close_call.cancel()
    asyncio.get_running_loop().call_soon(unroute_gate.set)
    with pytest.raises(asyncio.CancelledError):
        await close_call

    assert events == ["context.unroute_all:wait", "page.close", "context.close"]
    assert collector.active_context_lease_count == 0
    assert collector.route_task_group_snapshot.state == "closed"
    assert collector.route_task_group_snapshot.pending == 0


@pytest.mark.asyncio
async def test_expected_close_errors_are_not_collector_cleanup_failures():
    events: list[str] = []
    already_closed = RuntimeError("Target page, context or browser has been closed")
    collector = HeadlessCollector(CrawlerConfig(request_timeout=0.1, page_timeout=0.1))
    context = _LifecycleContext(
        events,
        unroute_error=already_closed,
        close_error=already_closed,
    )
    page = _LifecyclePage(events, close_error=already_closed)
    collector._track_context_page(context, page)

    await collector._close_context(context)

    assert events == ["context.unroute_all:wait", "page.close", "context.close"]
    assert collector.active_context_lease_count == 0
    assert collector.route_task_group_snapshot.expected_close_exceptions == 3
    assert collector.route_task_group_snapshot.unexpected_exceptions == 0
    assert collector.cleanup_failures == ()


@pytest.mark.asyncio
async def test_repeated_context_close_has_zero_task_page_context_or_child_leaks():
    current = asyncio.current_task()
    baseline_tasks = {task for task in asyncio.all_tasks() if task is not current}
    baseline_children = {(child.pid, child.name) for child in multiprocessing.active_children()}
    collector = HeadlessCollector(CrawlerConfig(request_timeout=0.1, page_timeout=0.1))
    contexts: list[_LifecycleContext] = []
    pages: list[_LifecyclePage] = []

    for _ in range(25):
        events: list[str] = []
        context = _LifecycleContext(events)
        page = _LifecyclePage(events)
        contexts.append(context)
        pages.append(page)
        collector._track_context_page(context, page)
        await collector._close_context(context)

    await asyncio.sleep(0)
    remaining_tasks = {task for task in asyncio.all_tasks() if task is not current}
    remaining_children = {(child.pid, child.name) for child in multiprocessing.active_children()}

    assert remaining_tasks == baseline_tasks
    assert remaining_children == baseline_children
    assert all(context.closed for context in contexts)
    assert all(page.closed for page in pages)
    assert collector.active_context_lease_count == 0
    assert collector.route_task_group_snapshot.state == "closed"
    assert collector.route_task_group_snapshot.pending == 0


@pytest.mark.asyncio
async def test_setup_stops_driver_when_launch_fails(monkeypatch):
    """If chromium.launch() fails (browser not installed), setup() must stop the driver it
    just started (so the subprocess/pipes close in-loop) and re-raise -- otherwise the
    driver leaks because __aenter__ failing means teardown() never runs."""
    stopped = {"v": False}

    class _Chromium:
        async def launch(self, **kwargs):
            raise RuntimeError("BrowserType.launch: Executable doesn't exist at ...")

    class _PW:
        chromium = _Chromium()

        async def stop(self):
            stopped["v"] = True

    class _Starter:
        async def start(self):
            return _PW()

    monkeypatch.setattr(headless_mod, "async_playwright", lambda: _Starter())

    collector = HeadlessCollector(CrawlerConfig())
    with pytest.raises(RuntimeError, match="Executable doesn't exist"):
        await collector.setup()
    assert stopped["v"] is True            # driver stopped on the failure path
    assert collector._playwright is None    # and reference cleared


@pytest.mark.asyncio
async def test_setup_stops_driver_when_launch_is_cancelled(monkeypatch):
    stopped = False

    class _Chromium:
        async def launch(self, **kwargs):
            raise asyncio.CancelledError

    class _PW:
        chromium = _Chromium()

        async def stop(self):
            nonlocal stopped
            stopped = True

    class _Starter:
        async def start(self):
            return _PW()

    monkeypatch.setattr(headless_mod, "async_playwright", lambda: _Starter())
    collector = HeadlessCollector(CrawlerConfig())

    with pytest.raises(asyncio.CancelledError):
        await collector.setup()

    assert stopped is True
    assert collector._playwright is None


@pytest.mark.asyncio
async def test_context_creation_failure_closes_lazy_security_proxy(monkeypatch):
    closed = {"value": False}

    class _Proxy:
        url = "socks5://127.0.0.1:43210"

        def __init__(self, **kwargs):
            self.started = False

        async def start(self):
            self.started = True

        async def close(self):
            closed["value"] = True

    class _Browser:
        async def new_context(self, **kwargs):
            raise RuntimeError("context failed")

    monkeypatch.setattr(headless_mod, "PLAYWRIGHT_AVAILABLE", True)
    monkeypatch.setattr(headless_mod, "ValidatingSocksProxy", _Proxy)
    collector = HeadlessCollector(CrawlerConfig())
    collector._browser = _Browser()

    with pytest.raises(RuntimeError, match="context failed"):
        await collector._create_context(
            "https://example.com/app",
            ScopePolicy(ScopeConfig()),
        )

    assert closed["value"] is True
    assert collector._socks_proxy is None


@pytest.mark.asyncio
async def test_teardown_closes_proxy_and_driver_when_browser_close_raises(monkeypatch):
    events: list[str] = []

    class _Browser:
        async def close(self):
            events.append("browser")
            raise RuntimeError("browser crashed")

    class _Proxy:
        async def close(self):
            events.append("proxy")

    class _Playwright:
        async def stop(self):
            events.append("playwright")

    monkeypatch.setattr(headless_mod, "PLAYWRIGHT_AVAILABLE", True)
    collector = HeadlessCollector(CrawlerConfig())
    collector._browser = _Browser()
    collector._socks_proxy = _Proxy()
    collector._playwright = _Playwright()

    with pytest.raises(RuntimeError, match="browser crashed"):
        await collector.teardown()

    assert events == ["browser", "proxy", "playwright"]
    assert collector._browser is None
    assert collector._playwright is None
    assert collector._socks_proxy is None


@pytest.mark.asyncio
async def test_teardown_clears_references_when_driver_stop_raises(monkeypatch):
    events: list[str] = []

    class _Browser:
        async def close(self):
            events.append("browser")

    class _Proxy:
        async def close(self):
            events.append("proxy")

    class _Playwright:
        async def stop(self):
            events.append("playwright")
            raise RuntimeError("driver shutdown failed")

    monkeypatch.setattr(headless_mod, "PLAYWRIGHT_AVAILABLE", True)
    collector = HeadlessCollector(CrawlerConfig())
    collector._browser = _Browser()
    collector._socks_proxy = _Proxy()
    collector._playwright = _Playwright()

    with pytest.raises(RuntimeError, match="driver shutdown failed"):
        await collector.teardown()

    assert events == ["browser", "proxy", "playwright"]
    assert collector._browser is None
    assert collector._playwright is None
    assert collector._socks_proxy is None


@pytest.mark.skipif(sys.platform != "win32", reason="Proactor transports are Windows-only")
def test_silence_proactor_shutdown_noise_is_idempotent():
    from asyncio.base_subprocess import BaseSubprocessTransport
    from asyncio.proactor_events import _ProactorBasePipeTransport

    from bundleInspector.cli import _silence_proactor_shutdown_noise

    _silence_proactor_shutdown_noise()
    assert getattr(_ProactorBasePipeTransport.__del__, "_bi_silenced", False)
    assert getattr(BaseSubprocessTransport.__del__, "_bi_silenced", False)

    # Calling again must not double-wrap.
    del1 = _ProactorBasePipeTransport.__del__
    del2 = BaseSubprocessTransport.__del__
    _silence_proactor_shutdown_noise()
    assert _ProactorBasePipeTransport.__del__ is del1
    assert BaseSubprocessTransport.__del__ is del2
