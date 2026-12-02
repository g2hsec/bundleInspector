"""FIX-G S-5: the armed headless state-change guard is an allowlist of safe methods.

While the collector drives the UI (route exploration, interactive clicks) only GET and HEAD reach
the target without confirmation. Every other verb - including WebDAV, cache and custom verbs,
lower-case spellings and an explicit OPTIONS request - is held: blocked by default, or sent only
when a confirmation handler approves. A browser-generated CORS preflight is the one OPTIONS shape
that passes. The request shapes below are the ones real Chromium hands to a context route
(Playwright 1.62: PROPFIND, a lower-case `purge`, QUERY, explicit OPTIONS, HEAD; `sendBeacon`
and `<a ping>` as POST "ping"; EventSource as GET "eventsource").
"""

from __future__ import annotations

import pytest

from bundleInspector.collector import headless as headless_module
from bundleInspector.config import CrawlerConfig
from tests.test_collector.test_headless import (
    _FakeRequest,
    _FakeRoute,
    _FakeSocksProxy,
    _route_handler_for,
)


@pytest.fixture
def _enable_headless(monkeypatch):
    """The in-memory browser of tests/test_collector/test_headless.py, without network policy."""
    monkeypatch.setattr(headless_module, "PLAYWRIGHT_AVAILABLE", True)
    monkeypatch.setattr(headless_module, "ValidatingSocksProxy", _FakeSocksProxy)
    monkeypatch.setattr(
        headless_module,
        "is_url_safe",
        lambda url, resolve_dns=True, allow_private_ips=False: (True, "OK"),
    )
    _FakeSocksProxy.instances.clear()

HELD_VERBS = (
    "POST",
    "PUT",
    "PATCH",
    "DELETE",
    "PROPFIND",
    "PROPPATCH",
    "MKCOL",
    "COPY",
    "MOVE",
    "LOCK",
    "UNLOCK",
    "PURGE",
    "purge",
    "QUERY",
    "REPORT",
    "SEARCH",
    "LINK",
    "X-SYNC-NOW",
    "OPTIONS",
)


@pytest.mark.parametrize("method", HELD_VERBS)
async def test_every_verb_outside_the_allowlist_is_held_while_armed(_enable_headless, method) -> None:
    collector, handler = await _route_handler_for(CrawlerConfig())
    collector._suppress_mutations = True
    route = _FakeRoute()

    await handler(route, _FakeRequest(method=method, resource_type="fetch", url="https://example.com/api/x"))

    assert route.aborted and not route.continued
    assert collector.blocked_state_change_count == 1
    attempt = collector.attempted_state_changes[-1]
    assert attempt["method"] == method.upper() and attempt["allowed"] is False
    assert collector.dispatched_requests == set()


@pytest.mark.parametrize(
    ("method", "resource_type", "headers"),
    [
        ("GET", "fetch", None),
        ("get", "xhr", None),
        ("HEAD", "fetch", None),
        ("GET", "eventsource", None),
        ("GET", "document", None),
        ("GET", "script", None),
        # A browser-generated CORS preflight: Access-Control-Request-Method is a forbidden
        # header name, page script cannot add it to an OPTIONS request of its own.
        ("OPTIONS", "fetch", {"Access-Control-Request-Method": "PUT"}),
    ],
)
async def test_safe_requests_and_a_cors_preflight_pass_while_armed(
    _enable_headless, method, resource_type, headers
) -> None:
    collector, handler = await _route_handler_for(CrawlerConfig())
    collector._suppress_mutations = True
    route = _FakeRoute()

    await handler(route, _FakeRequest(method=method, resource_type=resource_type, headers=headers))

    assert route.continued and not route.aborted
    assert collector.attempted_state_changes == []


@pytest.mark.parametrize("url", ["https://example.com/api/beacon", "https://example.com/api/a-ping"])
async def test_beacon_and_hyperlink_ping_are_held_while_armed(_enable_headless, url) -> None:
    # navigator.sendBeacon and <a ping> reach the route as POST requests of resource type "ping".
    collector, handler = await _route_handler_for(CrawlerConfig())
    collector._suppress_mutations = True
    route = _FakeRoute()

    await handler(route, _FakeRequest(method="POST", resource_type="ping", url=url))

    assert route.aborted and not route.continued
    assert collector.attempted_state_changes == [
        {"method": "POST", "url": url, "resource_type": "ping", "allowed": False}
    ]


async def test_preflight_of_a_held_request_does_not_let_the_request_itself_through(_enable_headless) -> None:
    collector, handler = await _route_handler_for(CrawlerConfig())
    collector._suppress_mutations = True
    preflight, actual = _FakeRoute(), _FakeRoute()
    url = "https://example.com/api/items/1"

    await handler(preflight, _FakeRequest(method="OPTIONS", resource_type="fetch", url=url,
                                          headers={"access-control-request-method": "DELETE"}))
    await handler(actual, _FakeRequest(method="DELETE", resource_type="fetch", url=url))

    assert preflight.continued and actual.aborted
    assert [item["method"] for item in collector.attempted_state_changes] == ["DELETE"]


async def test_confirmation_handler_decides_for_every_held_verb(_enable_headless) -> None:
    collector, handler = await _route_handler_for(CrawlerConfig())
    asked: list[str] = []
    collector.on_state_change_attempt = lambda info: (asked.append(info["method"]) or info["method"] == "PURGE")
    collector._suppress_mutations = True
    purge, lock = _FakeRoute(), _FakeRoute()

    await handler(purge, _FakeRequest(method="purge", resource_type="fetch"))
    await handler(lock, _FakeRequest(method="LOCK", resource_type="fetch"))

    assert asked == ["PURGE", "LOCK"]
    assert purge.continued and lock.aborted
    assert [item["allowed"] for item in collector.attempted_state_changes] == [True, False]


async def test_guard_only_applies_while_armed_and_when_enabled(_enable_headless) -> None:
    # The page's own initial load is not driven by the scanner and stays untouched.
    collector, handler = await _route_handler_for(CrawlerConfig())
    assert collector._suppress_mutations is False
    route = _FakeRoute()
    await handler(route, _FakeRequest(method="PROPFIND", resource_type="fetch"))
    assert route.continued

    disabled, disabled_handler = await _route_handler_for(
        CrawlerConfig(block_state_changing_requests=False)
    )
    disabled._suppress_mutations = True
    route = _FakeRoute()
    await disabled_handler(route, _FakeRequest(method="PROPFIND", resource_type="fetch"))
    assert route.continued
    assert collector.attempted_state_changes == [] and disabled.attempted_state_changes == []


class _Socket:
    def __init__(self, url: str) -> None:
        self.url = url
        self.handlers: dict[str, object] = {}

    def on(self, event: str, handler: object) -> None:
        self.handlers[event] = handler


async def test_websocket_is_observed_not_routed_while_armed(_enable_headless) -> None:
    # A WebSocket upgrade never reaches an HTTP route (real Chromium: `GET /ws 101` and the
    # first frame reached the server with the route installed). The collector only observes
    # the socket as runtime evidence; messages over it are outside the HTTP guard, so they are
    # neither held nor counted as state-change attempts.
    collector, _handler = await _route_handler_for(CrawlerConfig())
    collector._suppress_mutations = True
    socket = _Socket("wss://example.com/live")

    collector._on_websocket(socket)
    socket.handlers["framesent"]("{\"op\":\"delete\"}")

    assert "wss://example.com/live" in collector.dispatched_websockets
    assert "wss://example.com/live" in collector.observed_websockets
    assert collector.attempted_state_changes == []
    assert collector.blocked_state_change_count == 0
