"""FIX-R4G headless scan-context policy, wired through `setup` / `_create_context` (test doubles).

The real-Chromium behaviour of the same switches, script and routes is proven in
`test_fixr4g_real_chromium.py`; these tests pin the wiring and the decisions:
- R4-02 / R4-03 / S-4: the browser is launched with the scan switches (Blink features off,
  WebRTC restricted to proxied transports, no name resolution by Chromium), and every context gets
  the policy init script before any page exists;
- R4-05: page WebSockets pass a route that applies the HTTP request's request-URL and scope
  decisions;
- R4-06: navigation redirect hops, and the navigation / API requests the scanner's own UI driving
  induces, are refused when they would end the session;
- transport backstop: the SOCKS proxy admits a host only while every accepting context's scope
  admits it;
- no address-based blocking: loopback, private, link-local and cloud-metadata destinations get the
  same decisions as any other host (the real request-URL policy runs in these tests).
"""

from __future__ import annotations

import asyncio
from typing import Any

import pytest

from bundleInspector.collector import headless as headless_module
from bundleInspector.collector.headless import (
    _DISABLED_BLINK_FEATURES,
    _SCAN_BROWSER_ARGS,
    _SCAN_CONTEXT_POLICY_SCRIPT,
    HeadlessCollector,
)
from bundleInspector.collector.scope import ScopePolicy
from bundleInspector.config import CrawlerConfig, ScopeConfig, ThirdPartyPolicy
from tests.test_collector.test_headless import (
    _FakeBrowser,
    _FakeContext,
    _FakePage,
    _FakeRequest,
    _FakeRoute,
    _FakeSocksProxy,
    _route_handler_for,
)


@pytest.fixture
def _enable_headless(monkeypatch):
    monkeypatch.setattr(headless_module, "PLAYWRIGHT_AVAILABLE", True)
    monkeypatch.setattr(headless_module, "ValidatingSocksProxy", _FakeSocksProxy)
    _FakeSocksProxy.instances.clear()


def _denied_scope() -> ScopePolicy:
    return ScopePolicy(
        ScopeConfig(denied_paths=["/denied"], denied_domains=["evil.test"], third_party_policy=ThirdPartyPolicy.TAG_ONLY)
    )


async def test_setup_launches_the_scan_browser_switches(monkeypatch) -> None:
    launched: list[dict[str, Any]] = []

    class _Chromium:
        async def launch(self, **kwargs):
            launched.append(kwargs)
            return object()

    class _PW:
        chromium = _Chromium()

        async def stop(self):
            return None

    class _Starter:
        async def start(self):
            return _PW()

    monkeypatch.setattr(headless_module, "PLAYWRIGHT_AVAILABLE", True)
    monkeypatch.setattr(headless_module, "async_playwright", lambda: _Starter())
    collector = HeadlessCollector(CrawlerConfig())

    await collector.setup()

    assert launched == [{"headless": True, "args": list(_SCAN_BROWSER_ARGS)}]
    assert _SCAN_BROWSER_ARGS == (
        "--disable-blink-features=SharedWorker,WebSocketStream,FetchLaterAPI,SharedStorageAPI,Fledge,FedCm",
        "--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
        "--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE 127.0.0.1",
    )
    assert "SharedWorker" in _DISABLED_BLINK_FEATURES


async def test_every_context_gets_the_policy_script_and_both_routes(_enable_headless) -> None:
    page = _FakePage()
    context = _FakeContext(page)
    collector = HeadlessCollector(CrawlerConfig())
    collector._browser = _FakeBrowser(context)
    scope = _denied_scope()

    created = await collector._create_context("https://app.example/", scope)

    assert created.init_scripts == [_SCAN_CONTEXT_POLICY_SCRIPT]
    assert [pattern for pattern, _ in created.routes] == ["**/*"]
    assert [pattern for pattern, _ in created.websocket_routes] == ["**/*"]
    proxy = _FakeSocksProxy.instances[-1]
    assert proxy.is_host_allowed == collector._socks_host_allowed
    assert collector._context_lifecycle(created).scope is scope


def test_the_policy_script_names_every_page_level_origin() -> None:
    for needle in (
        "'RTCPeerConnection'", "'webkitRTCPeerConnection'", "'audioWorklet'",
        "ServiceWorkerContainer.prototype, 'register'", "'pagehide'", "'visibilitychange'",
        "Navigator.prototype, 'sendBeacon'", "globalThis, 'fetch'", "'keepalive'",
    ):
        assert needle in _SCAN_CONTEXT_POLICY_SCRIPT


class _WebSocketRoute:
    def __init__(self, url: str) -> None:
        self.url = url
        self.connected = False
        self.closed: tuple[int | None, str | None] | None = None

    def connect_to_server(self) -> _WebSocketRoute:
        self.connected = True
        return self

    async def close(self, *, code: int | None = None, reason: str | None = None) -> None:
        self.closed = (code, reason)


async def _websocket_handler(collector: HeadlessCollector, scope: ScopePolicy):
    context = _FakeContext(_FakePage())
    collector._browser = _FakeBrowser(context)
    created = await collector._create_context("https://app.example/", scope)
    return created, created.websocket_routes[-1][1]


@pytest.mark.parametrize(
    ("url", "connected", "reason"),
    [
        ("wss://app.example/live", True, None),
        ("ws://app.example:8080/ok/socket", True, None),
        ("ws://app.example/denied/socket-from-page", False, "URL is outside configured scope"),
        ("wss://evil.test/exfil", False, "URL is outside configured scope"),
        ("ws://169.254.169.254/latest", True, None),
        ("ws://127.0.0.1:8080/live", True, None),
        ("ws://10.0.0.5/live", True, None),
        ("ws://:8080/socket", False, "invalid request URL"),
    ],
)
async def test_page_websockets_get_the_http_url_and_scope_decision(_enable_headless, url, connected, reason) -> None:
    collector = HeadlessCollector(CrawlerConfig())
    _context, handler = await _websocket_handler(collector, _denied_scope())
    socket = _WebSocketRoute(url)

    await handler(socket)

    assert socket.connected is connected
    if connected:
        assert socket.closed is None and collector.blocked_requests == []
    else:
        assert socket.closed == (1008, "blocked by the scan's request policy")
        assert collector.blocked_requests[-1] == {
            "method": "GET", "resource_type": "websocket", "url": url, "reason": reason,
        }
        # A refused socket is no runtime evidence of a dispatched WebSocket.
        assert collector.dispatched_websockets == set()


async def test_a_sealed_context_connects_no_websocket(_enable_headless) -> None:
    collector = HeadlessCollector(CrawlerConfig())
    context, handler = await _websocket_handler(collector, _denied_scope())
    collector._seal_context(context)
    socket = _WebSocketRoute("wss://app.example/live")

    await handler(socket)

    assert socket.connected is False and socket.closed is not None
    assert collector.blocked_requests[-1]["reason"] == "browser context is closing"


@pytest.mark.parametrize(
    ("resource_type", "url"),
    [
        ("document", "http://127.0.0.1:8080/admin"),
        ("script", "http://169.254.169.254/latest/meta-data/app.js"),
        ("script", "http://[fd00:ec2::254]/latest/app.js"),
        ("image", "http://10.0.0.7/pixel"),
        ("xhr", "http://localhost/api"),
        ("fetch", "http://[::1]/api"),
        ("websocket", "ws://192.168.1.5/live"),
        ("websocket", "wss://metadata.google.internal/live"),
    ],
)
async def test_internal_network_targets_pass_the_route(_enable_headless, resource_type, url) -> None:
    collector, handler = await _route_handler_for(
        CrawlerConfig(block_state_changing_requests=False),
        scope=ScopePolicy(ScopeConfig(third_party_policy=ThirdPartyPolicy.ANALYZE)),
    )
    route = _FakeRoute()

    await handler(route, _FakeRequest(url=url, resource_type=resource_type))

    assert route.continued and not route.aborted
    assert collector.blocked_requests == []


def _hop(url: str, *, resource_type: str = "document", method: str = "GET") -> _FakeRequest:
    first = _FakeRequest(resource_type=resource_type, url="https://example.com/sr/go", method=method)
    return _FakeRequest(resource_type=resource_type, url=url, method=method, redirected_from=first)


@pytest.mark.parametrize(
    "target", ["https://example.com/sr/logout", "https://example.com/session/delete", "https://example.com/users/me/delete"],
)
async def test_a_navigation_redirect_hop_to_a_session_ending_target_is_refused(_enable_headless, target) -> None:
    collector, handler = await _route_handler_for(CrawlerConfig())
    route = _FakeRoute()

    await handler(route, _hop(target))

    assert route.aborted and not route.continued
    assert collector.blocked_requests[-1]["reason"] == "redirect target would end the session"


async def test_ordinary_hops_and_hops_of_other_requests_keep_their_behaviour(_enable_headless) -> None:
    collector, handler = await _route_handler_for(CrawlerConfig())
    ordinary, api_hop, script_hop = _FakeRoute(), _FakeRoute(), _FakeRoute()

    await handler(ordinary, _hop("https://example.com/home"))
    # Disarmed (initial load): a page's own subresource / API redirect is not a navigation.
    await handler(api_hop, _hop("https://example.com/logout", resource_type="fetch"))
    await handler(script_hop, _hop("https://example.com/static/js/logout.chunk.js", resource_type="script"))

    assert ordinary.continued and api_hop.continued and script_hop.continued
    assert collector.blocked_requests == []


@pytest.mark.parametrize(
    ("resource_type", "method", "url"),
    [
        ("document", "GET", "https://example.com/logout"),
        ("fetch", "GET", "https://example.com/api/session/invalidate"),
        ("xhr", "GET", "https://example.com/auth/logout"),
        ("ping", "POST", "https://example.com/deauth"),
    ],
)
async def test_while_the_scanner_drives_the_page_induced_session_ending_requests_are_held(
    _enable_headless, resource_type, method, url
) -> None:
    # The method guard is disabled here: the session filter holds even a GET, independently.
    collector, handler = await _route_handler_for(CrawlerConfig(block_state_changing_requests=False))
    collector._suppress_mutations = True
    route = _FakeRoute()

    await handler(route, _FakeRequest(resource_type=resource_type, method=method, url=url))

    assert route.aborted and not route.continued
    assert collector.blocked_requests[-1]["reason"] == "request induced by UI exploration would end the session"


async def test_driven_requests_that_do_not_end_the_session_and_scripts_still_pass(_enable_headless) -> None:
    collector, handler = await _route_handler_for(CrawlerConfig(block_state_changing_requests=False))
    collector._suppress_mutations = True
    routes = [_FakeRoute() for _ in range(3)]

    await handler(routes[0], _FakeRequest(resource_type="fetch", url="https://example.com/api/session"))
    await handler(routes[1], _FakeRequest(resource_type="script", url="https://example.com/static/js/logout.chunk.js"))
    await handler(routes[2], _FakeRequest(resource_type="document", url="https://example.com/catalog"))

    assert all(route.continued for route in routes)
    assert collector.blocked_requests == []


async def test_the_initial_load_is_not_judged_by_the_session_filter(_enable_headless) -> None:
    # Before exploration the page's own requests are untouched, as for the method guard; the
    # scan's own target is the operator's choice.
    collector, handler = await _route_handler_for(CrawlerConfig())
    route = _FakeRoute()

    await handler(route, _FakeRequest(resource_type="fetch", url="https://example.com/api/logout"))

    assert route.continued


async def test_socks_backstop_admits_hosts_only_for_accepting_contexts(_enable_headless) -> None:
    collector = HeadlessCollector(CrawlerConfig())
    assert collector._socks_host_allowed("app.example") is False  # no context: nothing to serve

    first = _FakeContext(_FakePage())
    collector._browser = _FakeBrowser(first)
    await collector._create_context("https://app.example/", _denied_scope())
    assert collector._socks_host_allowed("app.example") is True
    assert collector._socks_host_allowed("evil.test") is False

    narrow = ScopePolicy(ScopeConfig(allowed_domains=["app.example"], third_party_policy=ThirdPartyPolicy.SKIP))
    second = _FakeContext(_FakePage())
    collector._browser = _FakeBrowser(second)
    await collector._create_context("https://app.example/", narrow)
    # Two live contexts: a host must be admitted by both scopes.
    assert collector._socks_host_allowed("cdn.example") is False
    assert collector._socks_host_allowed("app.example") is True

    collector._seal_context(first)
    collector._seal_context(second)
    assert collector._socks_host_allowed("app.example") is False


async def _guarded_page(collector: HeadlessCollector, scope: ScopePolicy | None = None):
    page = _FakePage()
    context = _FakeContext(page)
    collector._browser = _FakeBrowser(context)
    created = await collector._create_context("https://example.com/", scope or _denied_scope())
    await collector._guard_navigation_hops(created, page, scope or _denied_scope())
    session = created.cdp_sessions[-1]
    return created, page, session


def _paused(url: str, *, hop: bool, network_id: str = "net-1", frame: str = "main-frame") -> dict:
    event = {"requestId": f"job-{url}", "request": {"url": url, "method": "GET"}, "resourceType": "Document",
             "networkId": network_id, "frameId": frame}
    if hop:
        event["redirectedRequestId"] = "previous"
    return event


async def test_the_hop_guard_intercepts_document_requests_of_the_page(_enable_headless) -> None:
    collector = HeadlessCollector(CrawlerConfig())
    _context, _page, session = await _guarded_page(collector)

    assert session.sent[-1] == (
        "Fetch.enable",
        {"patterns": [{"urlPattern": "*", "resourceType": "Document", "requestStage": "Request"}]},
    )
    assert "Fetch.requestPaused" in session.handlers


@pytest.mark.parametrize(
    ("url", "hop", "reason"),
    [
        ("https://example.com/sr/go", False, None),                      # a first request: the route judges it
        ("https://example.com/home", True, None),                        # an ordinary hop
        ("https://example.com/sr/logout", True, "redirect target would end the session"),
        ("https://example.com/users/me/delete", True, "redirect target would end the session"),
        ("https://example.com/denied/x", True, "URL is outside configured scope"),
        ("https://evil.test/collect", True, "URL is outside configured scope"),
        ("http://169.254.169.254/latest/meta-data/", True, None),        # no address-based block
        ("http://localhost:3000/dashboard", True, None),
        ("http://:8080/x", True, "invalid request URL"),
    ],
)
async def test_a_redirect_hop_gets_the_route_decision_before_it_is_sent(_enable_headless, url, hop, reason) -> None:
    collector = HeadlessCollector(CrawlerConfig())
    _context, _page, session = await _guarded_page(collector)

    await session.handlers["Fetch.requestPaused"](_paused(url, hop=hop))

    method, params = session.sent[-1]
    if reason is None:
        assert (method, params) == ("Fetch.continueRequest", {"requestId": f"job-{url}"})
        assert collector.blocked_requests == []
    else:
        assert (method, params) == (
            "Fetch.failRequest", {"requestId": f"job-{url}", "errorReason": "BlockedByClient"}
        )
        assert collector.blocked_requests[-1] == {
            "method": "GET", "resource_type": "document", "url": url, "reason": reason,
        }
        assert collector._terminal_navigation_block == reason


async def test_a_refused_hop_of_a_frame_is_not_a_terminal_page_failure(_enable_headless) -> None:
    collector = HeadlessCollector(CrawlerConfig())
    _context, _page, session = await _guarded_page(collector)

    await session.handlers["Fetch.requestPaused"](
        _paused("https://example.com/sr/logout", hop=True, frame="child-frame")
    )

    assert session.sent[-1][0] == "Fetch.failRequest"
    assert collector._terminal_navigation_block is None


async def test_the_redirect_policy_applies_to_navigation_hops(_enable_headless) -> None:
    disabled = HeadlessCollector(CrawlerConfig(follow_redirects=False))
    _context, _page, session = await _guarded_page(disabled)
    await session.handlers["Fetch.requestPaused"](_paused("https://example.com/home", hop=True))
    assert disabled.blocked_requests[-1]["reason"] == "redirects are disabled"

    # F-05 §6.2: first-party navigation hops are uncounted by default; this pins the bounded count.
    limited = HeadlessCollector(CrawlerConfig(max_redirects=2, first_party_unbounded=False))
    _context, _page, session = await _guarded_page(limited)
    for index in range(3):
        await session.handlers["Fetch.requestPaused"](_paused(f"https://example.com/hop{index}", hop=True))
    assert [method for method, _ in session.sent[-3:]] == [
        "Fetch.continueRequest", "Fetch.continueRequest", "Fetch.failRequest",
    ]
    assert limited.blocked_requests[-1]["reason"] == "redirect limit exceeded"


async def test_repeated_document_stops_before_redirect_and_a_new_navigation_starts_fresh(_enable_headless):
    collector = HeadlessCollector(CrawlerConfig(max_redirects=10))
    _context, _page, session = await _guarded_page(collector)
    pause = session.handlers["Fetch.requestPaused"]
    await pause(_paused("https://example.com/start", hop=False))
    await pause(_paused("https://example.com/next", hop=True))
    await pause(_paused("https://example.com/start#top", hop=True))
    assert session.sent[-1][0] == "Fetch.failRequest"
    assert collector.blocked_requests[-1]["reason"] == "redirect_loop"
    await pause(_paused("https://example.com/start", hop=False))
    assert session.sent[-1][0] == "Fetch.continueRequest"
    # Another navigation counts its own hops.
    await session.handlers["Fetch.requestPaused"](_paused("https://example.com/other", hop=True, network_id="net-2"))
    assert session.sent[-1][0] == "Fetch.continueRequest"


async def test_a_sealed_context_lets_no_document_request_through(_enable_headless) -> None:
    collector = HeadlessCollector(CrawlerConfig())
    context, _page, session = await _guarded_page(collector)
    collector._seal_context(context)

    await session.handlers["Fetch.requestPaused"](_paused("https://example.com/next", hop=False))

    assert session.sent[-1][0] == "Fetch.failRequest"
    assert collector.blocked_requests[-1]["reason"] == "browser context is closing"


async def test_a_page_is_guarded_once_and_its_popups_are_guarded_too(_enable_headless) -> None:
    collector = HeadlessCollector(CrawlerConfig())
    context, page, _session = await _guarded_page(collector)

    await collector._guard_navigation_hops(context, page, _denied_scope())
    assert len(context.cdp_sessions) == 1

    popup = _FakePage()
    for handler in page.handlers["popup"]:
        handler(popup)
    for _ in range(5):
        await asyncio.sleep(0)
    assert len(context.cdp_sessions) == 2


async def test_a_hop_the_guard_cannot_judge_is_failed_not_left_paused(_enable_headless, monkeypatch) -> None:
    collector = HeadlessCollector(CrawlerConfig())
    _context, _page, session = await _guarded_page(collector)

    def broken(*_args: Any) -> str | None:
        raise RuntimeError("decision failed")

    monkeypatch.setattr(collector, "_navigation_hop_block", broken)
    await session.handlers["Fetch.requestPaused"](_paused("https://example.com/x", hop=True))

    assert session.sent[-1] == (
        "Fetch.failRequest", {"requestId": "job-https://example.com/x", "errorReason": "Failed"}
    )


async def test_an_admitted_websocket_whose_page_is_gone_does_not_raise(_enable_headless) -> None:
    collector = HeadlessCollector(CrawlerConfig())
    _context, handler = await _websocket_handler(collector, _denied_scope())

    class _Gone(_WebSocketRoute):
        def connect_to_server(self) -> _WebSocketRoute:
            raise RuntimeError("Target page, context or browser has been closed")

    socket = _Gone("wss://app.example/live")
    await handler(socket)

    assert socket.closed is None and collector.blocked_requests == []
