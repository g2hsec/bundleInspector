"""FIX-A R1-10 / R1-05 / R1-06: request-context clues, socket.io paths, confidence threshold.

* EP-06 request context needs request-specific evidence: generic keys (`type`, `data`,
  `params`, `body`, `headers` without header names) and a bare `action` or `urls` holder do
  not turn page links, store actions, file entries or tables into API paths.
* Every socket.io `path` stays visible in some lane, whatever spells the connection.
* With `rules.min_confidence: medium` (fast / conservative / ultra-safe profiles) a LOW
  candidate never suppresses the MEDIUM clue of the same literal.
"""

from __future__ import annotations

import hashlib

import pytest

from bundleInspector.config import RuleConfig
from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.rules.base import AnalysisContext
from bundleInspector.rules.engine import RuleEngine
from tests.fixtures.wpa_lane_support import analyze, candidates, literals


def _engine(source: str, min_confidence: str = "low") -> list:
    parsed = parse_js(source)
    assert parsed.success and not parsed.partial
    digest = hashlib.sha256(source.encode("utf-8")).hexdigest()
    context = AnalysisContext(file_url="fixa-engine.js", file_hash=digest, source_content=source)
    engine = RuleEngine(RuleConfig(min_confidence=min_confidence))
    engine.register_defaults()
    return list(engine.analyze(build_ir(parsed.ast, context.file_url, digest), context))


def _endpoint_rows(findings: list) -> set[tuple[str, str]]:
    return {(finding.value_type, finding.extracted_value) for finding in findings if finding.category.value == "endpoint"}


# --------------------------------------------------------------------------- R1-10 (EP-06)


@pytest.mark.parametrize(
    "source",
    [
        'export const nav = [{ label: "Pricing", url: "/pricing/nav-link", type: "internal" }];\n',
        'store.dispatch({ type: "NAVIGATE", path: "/dashboard/redux" });\n',
        'export const entry = { path: "/var/log/app-fs", type: "file" };\n',
        'export const crumb = { url: "/a/b/breadcrumb", params: { id: 1 } };\n',
        'export const menu = { title: "Users", path: "/users/menu-path", data: { icon: "u" } };\n',
        'export const hero = { url: "/images/hero-noext", type: "image" };\n',
        'track("page_view", { url: "/pricing/page-view", type: "pageview" });\n',
        'export const col = { path: "/name/col-path", headers: ["Name"] };\n',
        'export const doc = { url: "/docs/guide-openapi", type: "doc", body: "..." };\n',
        'export const button = { action: "/close", label: "Close" };\n',
        'dispatch({ type: "GO", action: "/home/redux-action" });\n',
        'export const URLS = { home: "/", pricing: "/pricing/urls-map", docs: "/docs/intro" };\n',
    ],
    ids=[
        "nav-link", "redux-path", "file-entry", "breadcrumb", "menu", "image", "analytics", "table-column",
        "doc", "ui-action", "action-creator", "urls-map",
    ],
)
def test_generic_siblings_do_not_make_a_request_context(source: str) -> None:
    results, _ = analyze(source)
    assert [row for row in literals(results) if row[0] == "api_path"] == []


@pytest.mark.parametrize(
    ("source", "value"),
    [
        ('export const req = { url: "/orders/with-method", method: "POST" };\n', "/orders/with-method"),
        ('export const req = { url: "/orders/with-verb-type", type: "PUT" };\n', "/orders/with-verb-type"),
        ('export const req = { url: "/orders/with-headers", headers: { "Content-Type": "application/json" } };\n', "/orders/with-headers"),
        ('export const req = { path: "/orders/with-credentials", withCredentials: true };\n', "/orders/with-credentials"),
        ('export const form = { action: "/search/form-action", method: "get" };\n', "/search/form-action"),
        ('export const cfg = { endpoint: "/collect/endpoint-key" };\n', "/collect/endpoint-key"),
        ('export const API_ENDPOINTS = { users: "/users/api-map", orders: "/orders/api-map" };\n', "/users/api-map"),
        ('export const SERVICE_URLS = { users: "/api/v2/users", docs: "/docs/svc-urls" };\n', "/docs/svc-urls"),
    ],
    ids=["method", "verb-type", "header-names", "with-credentials", "form-action-method", "endpoint-key", "api-map", "urls-map-with-api"],
)
def test_request_specific_evidence_still_makes_a_clue(source: str, value: str) -> None:
    results, _ = analyze(source)
    assert ("api_path", value) in literals(results)


# --------------------------------------------------------------------------- R1-05 (socket.io)


@pytest.mark.parametrize(
    ("source", "path"),
    [
        ('var r = n(7046);\nvar sock = (0, r.io)("https://rt.example.test", { path: "/realtime", transports: ["websocket"] });\n', "/realtime"),
        ('var r = n(7046);\nvar sock = Object(r.io)("https://rt.example.test", { path: "/realtime-object" });\n', "/realtime-object"),
        ('function xt(e, t) { return new Zt(e, t); }\nvar sock = xt("https://rt.example.test", { path: "/realtime-mangled", transports: ["websocket"], reconnectionAttempts: 5 });\n', "/realtime-mangled"),
        ('var m = new Manager("https://rt.example.test", { path: "/realtime-manager", autoConnect: false });\n', "/realtime-manager"),
        ('class C { constructor(io) { this.socket = io("https://rt.example.test", { path: "/realtime-param" }); } }\n', "/realtime-param"),
        ('const io = require("socket.io-client");\nconst sock = io("https://rt.example.test", { path: "/realtime-require" });\n', "/realtime-require"),
        ('var a = n(11);\nvar sock = a.default("https://rt.example.test", { path: "/realtime-default", transports: ["websocket"] });\n', "/realtime-default"),
        ('const srv = new Server(httpServer, { path: "/realtime-server", serveClient: false, pingTimeout: 20000 });\n', "/realtime-server"),
        ('var sock = io("https://chat.contoso.com", { path: "/ws/chat", transports: ["websocket"] });\n', "/ws/chat"),
        ('setOptions({ path: "/account/opts-path", transports: ["a"] });\n', "/account/opts-path"),
    ],
    ids=["interop-comma", "object-interop", "mangled", "manager", "parameter", "require", "default-member", "server", "global-io", "bag-only"],
)
def test_socket_io_path_stays_visible_in_some_lane(source: str, path: str) -> None:
    for threshold in ("low", "medium"):
        rows = _endpoint_rows(_engine(source, threshold))
        assert any(value.endswith(path) for _type, value in rows), (threshold, rows)


@pytest.mark.parametrize(
    ("source", "path"),
    [
        ('configure({ path: "/admin/console", upgrade: true });\n', "/admin/console"),
        ('openPanel({ path: "/reports/annual", pingTimeout: 30, title: "x" });\n', "/reports/annual"),
    ],
)
def test_generic_option_bag_keeps_its_route_clue(source: str, path: str) -> None:
    assert ("route_path", path) in _endpoint_rows(_engine(source))


def test_socket_io_candidate_carries_host_and_path_and_owns_its_literal() -> None:
    findings = _engine('var sock = (0, r.io)("https://rt.example.test", { path: "/realtime", transports: ["websocket"] });\n')
    rows = _endpoint_rows(findings)
    assert rows == {("request_site_candidate", "https://rt.example.test/realtime")}


# --------------------------------------------------------------------------- R1-06 (threshold)


_MIN_CONF = (
    '$.post("/api/comments", { text: t });\n'
    'this.http.get("/api/orders");\n'
    'var sock = io("https://chat.contoso.com", { path: "/ws/chat" });\n'
)


def test_default_threshold_reports_one_finding_per_site_and_lane() -> None:
    rows = _endpoint_rows(_engine(_MIN_CONF))
    assert ("request_site_candidate", "/api/comments") in rows
    assert ("request_site_candidate", "https://chat.contoso.com/ws/chat") in rows
    # The candidates own their literals: no repeated clue.
    assert ("api_path", "/api/comments") not in rows and ("api_path", "/ws/chat") not in rows


def test_medium_threshold_keeps_every_literal_that_a_dropped_candidate_owned() -> None:
    rows = _endpoint_rows(_engine(_MIN_CONF, "medium"))
    assert ("api_path", "/api/comments") in rows
    assert ("api_path", "/ws/chat") in rows
    assert not any(value_type == "request_site_candidate" for value_type, _value in rows)


def test_medium_threshold_keeps_request_settings_literals_of_dropped_candidates() -> None:
    source = (
        "export function send(api){\n"
        '  var settings = { url: "/orders/settings-target", method: "POST" };\n'
        "  return api.request(settings);\n"
        "}\n"
    )
    assert ("request_site_candidate", "/orders/settings-target") in _endpoint_rows(_engine(source))
    assert ("api_path", "/orders/settings-target") in _endpoint_rows(_engine(source, "medium"))


def test_candidate_lane_rows_keep_their_contract() -> None:
    results, _ = analyze(_MIN_CONF)
    assert ("/api/comments", "POST", "jquery") in candidates(results)
