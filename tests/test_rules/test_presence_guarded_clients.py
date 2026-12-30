"""A client with a stand-in for browsers without it: `window.fetch || polyfill` (F10-c)."""

from __future__ import annotations

from typing import Any

import pytest

from tests.fixtures.wpa_lane_support import ASSUMED_TAG, analyze

OPTIONS = '{method: "POST", headers: {"X-A": "1"}, body: JSON.stringify({a: 1})}'
POLYFILL = "function polyfill(u, o) {} "


def requests(source: str) -> list[tuple[str, str, str, str]]:
    """(lane, method, URL, confidence) of every request the file reports."""
    rows: list[tuple[str, str, str, str]] = []
    for finding in analyze(source)[0]:
        metadata: dict[str, Any] = finding.metadata or {}
        if finding.value_type == "api_endpoint":
            lane = "assumed" if ASSUMED_TAG in (finding.tags or ()) else "proven"
        elif finding.value_type == "request_site_candidate":
            lane = "candidate"
        else:
            continue
        method = metadata.get("method") or metadata.get("expected_method")
        rows.append((lane, str(method), finding.extracted_value, finding.confidence.value))
    return sorted(rows)


@pytest.mark.parametrize("source", [
    "var fetch = window.fetch || polyfill; fetch(URL, OPTIONS);",
    "var f = window.fetch ?? polyfill; f(URL, OPTIONS);",
    "const f = window.fetch || polyfill; f(URL, OPTIONS);",
    'const f = globalThis.fetch || require("node-fetch"); f(URL, OPTIONS);',
    'import polyfill from "whatwg-fetch"; var fetch = window.fetch || polyfill; fetch(URL, OPTIONS);',
    "var f = window.fetch && window.fetch.bind(window) || polyfill; f(URL, OPTIONS);",
    "(function () { var fetch = window.fetch || polyfill; fetch(URL, OPTIONS); })();",
    "(window.fetch || polyfill)(URL, OPTIONS);",
    "const f = window.fetch || polyfill; function go() { return f(URL, OPTIONS); }",
    "window.fetch = window.fetch || polyfill; fetch(URL, OPTIONS);",
    "var fetch = window.fetch || polyfill; window.fetch(URL, OPTIONS);",
    # The stand-in is known, and is not called.
    POLYFILL + "var fetch = window.fetch || polyfill; fetch(URL, OPTIONS);",
    "var f = window.fetch || function (u, o) { var x = new XMLHttpRequest();"
    ' x.open(o.method || "GET", u); x.send(o.body); }; f(URL, OPTIONS);',
    "!function (e) { var t = {}; function n(r) { if (t[r]) return t[r].exports; var o = t[r] = {exports: {}};"
    " e[r].call(o.exports, o, o.exports, n); return o.exports } n(1) }({1: function (e, t, n) {"
    " var fetch = window.fetch || n(2); fetch(URL, OPTIONS); }, 2: function (e, t) { e.exports = function () {} }});",
])
@pytest.mark.parametrize("url", ["/api/x", "https://a.example/v1/users"])
def test_the_request_is_reported_with_all_its_parts(source: str, url: str) -> None:
    findings, _ = analyze(source.replace("OPTIONS", OPTIONS).replace("URL", f'"{url}"'))
    found = [finding for finding in findings if finding.value_type == "api_endpoint"]
    assert [(finding.extracted_value, finding.confidence.value) for finding in found] == [(url, "high")]
    contract = found[0].metadata["request_contract"]
    assert contract["method"] == "POST" and contract["headers"] == {"X-A": "1"}
    assert contract["body"]["raw_preview"] == '{"a":1}'


def test_a_get_has_no_options() -> None:
    assert requests('var fetch = window.fetch || polyfill; fetch("/api/x");') == [("proven", "GET", "/api/x", "high")]


@pytest.mark.parametrize("value", [
    "window.fetch || polyfill",
    "window.fetch ?? polyfill",
    "window.fetch && window.fetch.bind(window) || polyfill",
    'typeof fetch === "function" ? fetch : polyfill',
    'typeof window.fetch !== "undefined" ? window.fetch : polyfill',
    'typeof fetch < "u" ? fetch : polyfill',
    'typeof fetch > "u" ? polyfill : fetch',
    '"u" > typeof fetch ? fetch : polyfill',
    '"fetch" in window ? window.fetch : polyfill',
    "window.fetch != null ? window.fetch : polyfill",
    "!window.fetch ? polyfill : window.fetch",
    "!!window.fetch && opts ? window.fetch : polyfill",
    "native ? window.fetch : fetch",
])
def test_an_alias_in_a_handler_stays_the_global(value: str) -> None:
    # Only the call inventory sees a handler nobody calls; it relies on the page keeping `fetch`.
    source = f'window.onload = function () {{ const f = {value}; f("/api/x", {OPTIONS}); }};'
    assert requests(source) == [("assumed", "POST", "/api/x", "medium")]
    called = f'window.onload = function () {{ ({value})("/api/x", {OPTIONS}); }};'
    assert requests(called) == [("assumed", "POST", "/api/x", "medium")]


@pytest.mark.parametrize("value", [
    "polyfill || window.fetch", "opts.fetch ?? globalThis.fetch", "opts.native ? fetch : polyfill",
    "opts.old ? polyfill : fetch", "opts.native && window.fetch",
    # The test says that the global is missing: something else is called there.
    'typeof fetch > "u" ? fetch : polyfill',
])
def test_a_value_that_may_be_another_function_is_a_candidate(value: str) -> None:
    assert requests(f'window.onload = function () {{ const f = {value}; f("/api/x"); }};') == [
        ("candidate", "GET", "/api/x", "low"),
    ]


@pytest.mark.parametrize("source", [
    'function custom(u, o) {} const f = custom || window.fetch; f("/api/x");',
    'const custom = (u) => null; const f = custom ?? window.fetch; f("/api/x");',
    POLYFILL + 'const f = window.fetch && polyfill; f("/api/x");',
    'function custom(u, o) {} window.onload = function () { const f = custom || window.fetch; f("/api/x"); };',
    POLYFILL + 'window.onload = function () { const f = window.fetch && polyfill; f("/api/x"); };',
    # Replaced before the alias is made.
    'window.fetch = function (u) { return null; }; const f = window.fetch || polyfill; f("/api/x");',
    "window.onload = function () { window.fetch = function () {}; };"
    ' window.onclick = function () { const f = window.fetch || polyfill; f("/api/x"); };',
])
def test_another_function_is_not_a_request(source: str) -> None:
    findings, _ = analyze(source)
    assert requests(source) == []
    assert "/api/x" in {finding.extracted_value for finding in findings}  # the text stays a clue


def test_a_computed_write_before_the_alias_is_never_proven() -> None:
    assert requests('window[k] = g; const f = window.fetch || polyfill; f("/api/x");') == [
        ("candidate", "GET", "/api/x", "low"),
    ]


@pytest.mark.parametrize("guard, lane", [
    ('if (typeof window.fetch !== "function") window.fetch = polyfill;', "assumed"),
    ("if (!window.fetch) window.fetch = polyfill;", "assumed"),
    ('typeof window.fetch > "u" && (window.fetch = polyfill);', "assumed"),
    # Written only where the global exists: a replacement, not a default.
    ('"u" > typeof window.fetch && (window.fetch = function (u) {});', ""),
    ("if (window.fetch) window.fetch = function (u) {};", ""),
])
def test_a_default_is_not_a_replacement(guard: str, lane: str) -> None:
    source = f'{guard} window.onload = function () {{ fetch("/api/x"); }};'
    assert requests(source) == ([(lane, "GET", "/api/x", "medium")] if lane else [])


def test_code_after_the_alias_keeps_its_requests() -> None:
    source = 'var fetch = window.fetch || polyfill; fetch("/api/x"); axios.get("/api/keep");'
    assert ("proven", "GET", "/api/keep", "high") in requests(source)


def test_the_value_of_a_default_object_stays_open() -> None:
    source = 'function call(init) { init = init || {}; return fetch("/api/x", init); } call({method: "PUT"}); call();'
    assert {(method, url) for _, method, url, _ in requests(source)} == {("UNKNOWN", "/api/x")}
