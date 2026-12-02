"""FIX-A R1-07 / R1-11: in-file replacement of a network primitive.

00_WORKPLAN §2.1: an explicit in-file overwrite with a value that does not reach the
original primitive is a proven negative (P1: nothing in any lane); a replacement that may
still reach it (an interceptor, a wrapper, a `Proxy`, `.bind`, a subclass) or a write that
may target it (`top.fetch`) is in-file ambiguity (P2: Lane B candidate, never Lane A).
"""

from __future__ import annotations

import pytest

from tests.fixtures.wpa_lane_support import analyze, assumed, candidates, lane_a, strict

_CALLS = (
    'export function load(){ return fetch("/orders/list", { method: "POST" }); }\n'
    'export function api(){ return fetch("/api/v1/items"); }\n'
)


@pytest.mark.parametrize(
    "source",
    [
        'global.fetch = function(){ return 1; };\nfetch("/orders/global-fn");\n',
        'global.fetch = jest.fn();\nfetch("/orders/global-jest");\n',
        'window.window.fetch = function(){ return Promise.resolve(null); };\nfetch("/orders/fetch-noop", { method: "DELETE" });\n',
        'Object.defineProperties(window, { fetch: { value: function(){ return 1; } } });\nfetch("/orders/define-properties");\n',
        'XMLHttpRequest.prototype.open = function () {};\nvar x = new XMLHttpRequest();\nx.open("POST", "/orders/xhr-noop");\nx.send();\n',
        'XMLHttpRequest.prototype.send = function(){ };\nvar x = new XMLHttpRequest(); x.open("GET", "/orders/xhr-proto-send"); x.send();\n',
        'Object.defineProperty(XMLHttpRequest.prototype, "open", { value: function(){ } });\nvar x = new XMLHttpRequest(); x.open("GET", "/orders/xhr-proto-define"); x.send();\n',
        'var P = XMLHttpRequest.prototype;\nP.open = function(){ };\nvar x = new XMLHttpRequest(); x.open("GET", "/orders/xhr-proto-alias"); x.send();\n',
        'window.XMLHttpRequest.prototype.open = function(){ };\nvar x = new XMLHttpRequest(); x.open("POST", "/orders/window-xhr-proto"); x.send();\n',
        'Navigator.prototype.sendBeacon = function(){ return true; };\nnavigator.sendBeacon("/orders/nav-proto", "x");\n',
    ],
    ids=[
        "global-function", "global-mock", "window-window", "define-properties", "xhr-open-noop",
        "xhr-send-noop", "xhr-open-definer", "xhr-prototype-alias", "window-xhr-prototype", "beacon-prototype",
    ],
)
def test_replacement_that_does_not_reach_the_primitive_is_a_proven_negative(source: str) -> None:
    for wrapped in (source, "(self.webpackChunkapp=self.webpackChunkapp||[]).push([[1],{7:function(e,t,n){" + source + "}}]);"):
        results, _ = analyze(wrapped)
        assert lane_a(results) == []
        assert candidates(results) == []


@pytest.mark.parametrize(
    "patch",
    [
        "const originalFetch = window.fetch;\nwindow.fetch = async (...args) => { const r = await originalFetch(...args); if (r.status === 401) logout(); return r; };\n",
        "window.fetch = new Proxy(window.fetch, { apply(t, self, args){ return Reflect.apply(t, self, args); } });\n",
        "window.fetch = withRetry(window.fetch);\n",
        "window.fetch = window.fetch.bind(window);\n",
        'const _f = globalThis.fetch;\nglobalThis.fetch = function(input, init){ init = init || {}; init.headers = Object.assign({ "X-Requested-With": "app" }, init.headers); return _f.call(this, input, init); };\n',
        "if (config.trace) { const f0 = window.fetch; window.fetch = function(){ return f0.apply(this, arguments); }; }\n",
        "top.fetch = function(){ return 1; };\n",
    ],
    ids=["interceptor", "proxy", "wrap-call", "bind", "globalthis-patch", "conditional-patch", "top"],
)
def test_replacement_that_may_reach_the_primitive_keeps_native_sites_in_lane_b(patch: str) -> None:
    results, _ = analyze(patch + _CALLS)
    assert lane_a(results) == []
    rows = candidates(results)
    assert ("/orders/list", "POST", "fetch") in rows
    assert ("/api/v1/items", "GET", "fetch") in rows
    for result in results:
        if result.value_type == "request_site_candidate":
            assert "callee_replacement_unverified" in result.metadata["projection_assumptions"]


@pytest.mark.parametrize(
    ("source", "expected"),
    [
        (
            "const NativeXHR = window.XMLHttpRequest;\nwindow.XMLHttpRequest = class extends NativeXHR { open(m, u){ this._u = u; return super.open(m, u); } };\n"
            'export function load(){ var x = new XMLHttpRequest(); x.open("POST", "/orders/xhr-list"); x.send(); }\n',
            ("/orders/xhr-list", "POST", "xhr"),
        ),
        (
            "var orig = XMLHttpRequest.prototype.open;\nXMLHttpRequest.prototype.open = function(m, u){ this._u = u; return orig.apply(this, arguments); };\n"
            'var x = new XMLHttpRequest(); x.open("GET", "/orders/xhr-proto-wrapper"); x.send();\n',
            ("/orders/xhr-proto-wrapper", "GET", "xhr"),
        ),
        (
            "const sb = navigator.sendBeacon.bind(navigator);\nnavigator.sendBeacon = function(u, d){ return sb(u, d); };\n"
            'export function ping(){ navigator.sendBeacon("/orders/beacon", "x"); }\n',
            ("/orders/beacon", "POST", "beacon"),
        ),
    ],
    ids=["xhr-subclass", "xhr-prototype-wrapper", "beacon-wrapper"],
)
def test_xhr_and_beacon_wrappers_are_candidates_not_assumed_requests(source: str, expected: tuple) -> None:
    results, _ = analyze(source)
    assert assumed(results) == []
    assert expected in candidates(results)


def test_no_replacement_keeps_the_authenticated_requests() -> None:
    results, _ = analyze(_CALLS)
    assert set(strict(results)) == {("/orders/list", "POST"), ("/api/v1/items", "GET")}
    assert candidates(results) == []


def test_walk_followed_wrapper_is_not_repeated_as_a_candidate() -> None:
    # The walk follows the in-file wrapper to the saved native fetch and authenticates the
    # request there; the call of the replaced name adds no second, weaker row.
    results, _ = analyze(
        "const nativeFetch = window.fetch;\n"
        "function tracedFetch(input, init){ trace(input); return nativeFetch(input, init); }\n"
        "window.fetch = tracedFetch;\n" + _CALLS
    )
    assert {target for target, _method in strict(results)} == {"/orders/list", "/api/v1/items"}
    assert candidates(results) == []


def test_websocket_wrapper_is_not_repeated_as_a_candidate() -> None:
    results, _ = analyze(
        "const NativeWS = window.WebSocket;\n"
        "window.WebSocket = function(url, protocols){ log(url); return new NativeWS(url, protocols); };\n"
        'export function open(){ return new WebSocket("wss://rt.example.test/orders/socket"); }\n'
    )
    assert strict(results) == [("wss://rt.example.test/orders/socket", "")]
    assert candidates(results) == []


def test_unrelated_property_named_fetch_is_still_no_evidence() -> None:
    results, _ = analyze(
        "(self.webpackChunkapp=self.webpackChunkapp||[]).push([[1],{7:function(e,t,n){"
        't.fetch=function(){};e.exports={fetch:t.fetch};fetch("/api/v1/unrelated",{method:"POST"});'
        "}}]);"
    )
    assert assumed(results) == [("/api/v1/unrelated", "POST")]
