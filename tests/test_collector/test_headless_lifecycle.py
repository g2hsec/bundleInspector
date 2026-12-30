"""Regression tests for the headless browser-lifecycle + Windows shutdown-noise fixes.

Reproduces the reported failure: with the browser not installed, setup() raised from
__aenter__ so __aexit__/teardown never ran, orphaning the Playwright Node driver
subprocess -> Windows Proactor loop printed 'I/O operation on closed pipe' from transport
__del__ at interpreter shutdown.
"""

from __future__ import annotations

import asyncio
import sys

import pytest

import bundleInspector.collector.headless as headless_mod
from bundleInspector.collector.headless import HeadlessCollector
from bundleInspector.collector.scope import ScopePolicy
from bundleInspector.config import CrawlerConfig, ScopeConfig
from tests.fixtures.runtime_traits import originally_raised


@pytest.mark.parametrize("value", [0, -1, 10.01, float("inf"), float("nan"), True, "1"])
def test_cleanup_timeout_requires_a_finite_positive_number_at_most_ten(value):
    with pytest.raises(ValueError):
        CrawlerConfig(cleanup_timeout_s=value)


@pytest.mark.parametrize("budget", [None, 0.01, 10])
def test_cleanup_timeout_default_and_cancellation_allowance(monkeypatch, budget):
    clock = [40.0]
    monkeypatch.setattr(headless_mod, "monotonic", lambda: clock[0])
    collector = HeadlessCollector(CrawlerConfig(cleanup_timeout_s=budget))
    deadline = collector._cleanup_deadline()

    assert deadline == pytest.approx(40 + (60 if budget is None else budget))
    clock[0] = deadline
    assert collector._cleanup_remaining(deadline) == 0
    assert collector._cleanup_remaining(deadline, cancelling=True) == pytest.approx(
        0.1 if budget is None else 0
    )


@pytest.mark.asyncio
@pytest.mark.parametrize("interrupted_cleanup", [False, True])
async def test_teardown_shares_explicit_deadline_and_does_not_renew_interruption(
    monkeypatch, interrupted_cleanup,
):
    clock = [40.0]
    monkeypatch.setattr(headless_mod, "monotonic", lambda: clock[0])
    events = []
    deadlines = []

    class Browser:
        async def close(self):
            events.append("browser")
            clock[0] = 41.5

    class Proxy:
        async def close(self):
            events.append("proxy")
            clock[0] = 42.0

    class Playwright:
        async def stop(self):
            events.append("playwright")
            await asyncio.Event().wait()

    collector = HeadlessCollector(CrawlerConfig(cleanup_timeout_s=2))
    collector._browser = Browser()
    collector._socks_proxy = Proxy()
    collector._playwright = Playwright()
    if interrupted_cleanup:
        collector._begin_cleanup()
        clock[0] = 41.0
    await_cleanup = collector._await_cleanup

    async def record_deadline(operation, deadline):
        deadlines.append(deadline)
        return await await_cleanup(operation, deadline)

    monkeypatch.setattr(collector, "_await_cleanup", record_deadline)
    with pytest.raises(asyncio.TimeoutError, match="cleanup deadline"):
        await asyncio.wait_for(collector.teardown(), timeout=0.5)

    assert events == ["browser", "proxy", "playwright"]
    assert deadlines == [42.0, 42.0, 42.0]
    assert collector._active_cleanup_deadline == 42.0
    assert collector._cleanup_remaining(42.0, cancelling=True) == 0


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
@pytest.mark.parametrize("exit_fails", [False, True])
async def test_setup_retains_manager_when_driver_start_fails(monkeypatch, exit_fails):
    original = RuntimeError("driver initialization failed")
    exited = []

    class Starter:
        async def start(self):
            raise original

        async def __aexit__(self, *args):
            exited.append(True)
            if exit_fails:
                raise RuntimeError("connection cleanup failed")

    monkeypatch.setattr(headless_mod, "async_playwright", Starter)
    collector = HeadlessCollector(CrawlerConfig(cleanup_timeout_s=0.1))

    with pytest.raises(RuntimeError) as raised:
        await collector.setup()

    assert raised.value is original
    assert exited == [True]
    assert collector._playwright is None
    assert collector._has_pending_cleanup() is exit_fails
    owner = collector._playwright_startup
    if exit_fails:
        assert owner in headless_mod._PENDING_PLAYWRIGHT_CLEANUPS
        try:
            with pytest.raises(RuntimeError, match="incomplete driver cleanup"):
                await collector.setup()
        finally:
            # This fake intentionally never confirms cleanup; release only its test owner.
            headless_mod._PENDING_PLAYWRIGHT_CLEANUPS.discard(owner)
    else:
        assert owner is None


@pytest.mark.asyncio
@pytest.mark.parametrize("late_start", [False, True])
async def test_cancelled_setup_owns_startup_until_late_driver_stop(monkeypatch, late_start):
    entered = asyncio.Event()
    release = asyncio.Event()
    events = []

    class Browser:
        async def close(self):
            events.append("browser")

    class Chromium:
        async def launch(self, **kwargs):
            events.append("launch")
            return Browser()

    class Playwright:
        chromium = Chromium()

        async def stop(self):
            events.append("stop")

    class Starter:
        async def start(self):
            entered.set()
            await release.wait()
            events.append("started")
            return Playwright()

        async def __aexit__(self, *args):
            pytest.fail("pending startup must not exit before its pipes exist")

    monkeypatch.setattr(headless_mod, "async_playwright", Starter)
    collector = HeadlessCollector(CrawlerConfig(cleanup_timeout_s=0.01 if late_start else 1))
    setup = asyncio.create_task(collector.setup())
    await entered.wait()
    owner = collector._playwright_startup
    setup.cancel("cancel startup")
    if not late_start:
        release.set()

    with pytest.raises(asyncio.CancelledError) as cancelled:
        await asyncio.wait_for(setup, timeout=0.5)
    assert originally_raised(cancelled.value).args == ("cancel startup",)

    assert collector._playwright is None
    assert not owner.task.cancelled()
    if late_start:
        assert events == []
        assert collector._has_pending_cleanup()
        assert owner in headless_mod._PENDING_PLAYWRIGHT_CLEANUPS
        cleanup_task = owner.cleanup_task
        deadline = collector._active_cleanup_deadline
        with pytest.raises(asyncio.TimeoutError):
            await asyncio.wait_for(collector.teardown(), timeout=0.5)
        assert collector._active_cleanup_deadline == deadline
        assert owner.cleanup_task is cleanup_task
        assert not cleanup_task.cancelled()
        release.set()
        await asyncio.wait_for(asyncio.shield(cleanup_task), timeout=0.5)

    assert events == ["started", "stop"]
    assert owner.closed
    assert owner not in headless_mod._PENDING_PLAYWRIGHT_CLEANUPS
    assert not collector._has_pending_cleanup()
    if late_start:
        await collector.setup()
        assert collector._active_cleanup_deadline is None
        await collector.teardown()
        assert events == ["started", "stop", "started", "launch", "browser", "stop"]


@pytest.mark.asyncio
async def test_setup_cleanup_cancellation_preserves_error_and_eventual_stop(monkeypatch):
    original = RuntimeError("launch failed")
    stopping = asyncio.Event()
    release = asyncio.Event()
    stopped = []

    class Chromium:
        async def launch(self, **kwargs):
            raise original

    class Playwright:
        chromium = Chromium()

        async def stop(self):
            stopping.set()
            await release.wait()
            stopped.append(True)

    class Starter:
        async def start(self):
            return Playwright()

    monkeypatch.setattr(headless_mod, "async_playwright", Starter)
    collector = HeadlessCollector(CrawlerConfig(cleanup_timeout_s=1))
    setup = asyncio.create_task(collector.setup())
    await stopping.wait()
    owner = collector._playwright_startup
    setup.cancel()

    with pytest.raises(RuntimeError) as raised:
        await setup

    assert raised.value is original
    assert collector._has_pending_cleanup()
    assert not owner.cleanup_task.cancelled()
    assert owner in headless_mod._PENDING_PLAYWRIGHT_CLEANUPS
    release.set()
    await asyncio.wait_for(asyncio.shield(owner.cleanup_task), timeout=0.5)
    assert stopped == [True]
    assert owner.closed
    assert owner not in headless_mod._PENDING_PLAYWRIGHT_CLEANUPS


@pytest.mark.asyncio
async def test_successful_setup_is_ready_before_owned_driver_teardown(monkeypatch):
    events = []

    class Browser:
        async def close(self):
            events.append("browser")

    class Chromium:
        async def launch(self, **kwargs):
            return Browser()

    class Playwright:
        chromium = Chromium()

        async def stop(self):
            events.append("driver")

    class Starter:
        async def start(self):
            return Playwright()

    monkeypatch.setattr(headless_mod, "async_playwright", Starter)
    collector = HeadlessCollector(CrawlerConfig(cleanup_timeout_s=1))

    await collector.setup()
    assert not collector._has_pending_cleanup()
    await collector.teardown()

    assert events == ["browser", "driver"]
    assert collector._playwright_startup is None
    assert collector._playwright is None


@pytest.mark.asyncio
@pytest.mark.parametrize("interrupt", ["timeout", "cancel"])
async def test_context_close_remains_owned_until_its_single_late_completion(interrupt):
    entered = asyncio.Event()
    release = asyncio.Event()
    attempts = []
    cancelled = []

    class Context:
        async def close(self):
            attempts.append(True)
            entered.set()
            try:
                await release.wait()
            except asyncio.CancelledError:
                cancelled.append(True)
                raise

    context = Context()
    collector = HeadlessCollector(CrawlerConfig(cleanup_timeout_s=0.02))
    deadline = collector._begin_cleanup()
    waiter = asyncio.create_task(collector._close_context(context, deadline=deadline))
    await entered.wait()
    lifecycle = collector._context_lifecycle(context)
    close_task = lifecycle.close_task
    try:
        if interrupt == "cancel":
            waiter.cancel("cancel context wait")
            with pytest.raises(asyncio.CancelledError) as interrupted:
                await asyncio.wait_for(waiter, timeout=0.5)
            assert originally_raised(interrupted.value).args == ("cancel context wait",)
        else:
            with pytest.raises(asyncio.TimeoutError, match="cleanup deadline"):
                await asyncio.wait_for(waiter, timeout=0.5)

        assert collector._has_pending_cleanup()
        assert not lifecycle.accepting
        assert close_task in headless_mod._PENDING_CONTEXT_CLOSES
        assert not close_task.done()
        assert cancelled == []
        with pytest.raises(asyncio.TimeoutError, match="cleanup deadline"):
            await asyncio.wait_for(
                collector._close_context(context, deadline=deadline), timeout=0.5,
            )
        assert lifecycle.close_task is close_task
        assert collector._active_cleanup_deadline == deadline
        assert attempts == [True]
    finally:
        release.set()
        await asyncio.wait_for(asyncio.shield(close_task), timeout=0.5)

    assert lifecycle.closed
    assert close_task not in headless_mod._PENDING_CONTEXT_CLOSES
    assert not collector._context_lifecycles
    assert not collector._has_pending_cleanup()
    assert cancelled == []


@pytest.mark.asyncio
async def test_failed_context_close_is_not_retried_as_a_false_success():
    original = RuntimeError("context close failed after marking closing")
    attempts = []

    class Context:
        async def close(self):
            attempts.append(True)
            # Match the public close contract's one-shot behavior after failure.
            if len(attempts) == 1:
                raise original

    context = Context()
    collector = HeadlessCollector(CrawlerConfig(cleanup_timeout_s=0.1))
    for _ in range(2):
        with pytest.raises(RuntimeError) as raised:
            await collector._close_context(context)
        assert raised.value is original
        assert collector._has_pending_cleanup()

    lifecycle = collector._context_lifecycle(context)
    assert attempts == [True]
    assert not lifecycle.closed
    assert lifecycle.close_task not in headless_mod._PENDING_CONTEXT_CLOSES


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
