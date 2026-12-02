"""WP-E RT-05 / EP-08 (route part): `route_path` clues vs structural `client_route`s.

The engine prefers the RouteDetector's `client_route` over ChunkAnalyzer's `path:` regex clue at the
same occurrence (file, line, value). ChunkAnalyzer reports a route record's `path` literal at the
record's start line with the route detector's joined path, so duplicates collapse even after the CLI
beautifies a minified bundle (record `{` and `path:` on different lines) and for relative children.
A clue is never dropped when no structural route covers it. `path:` keys of provably non-route
objects (socket.io/cookie/polyfill maps/SVG data/global fetch init) are not route clues at all.
"""

from __future__ import annotations

from typing import Any

import pytest

from bundleInspector.config import RuleConfig
from bundleInspector.parser.chunk_analyzer import ChunkAnalyzer
from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.parser.js_string_codec import attach_ast_source_coordinate_metadata
from bundleInspector.rules.base import AnalysisContext, RuleResult
from bundleInspector.rules.detectors.routes import RouteDetector
from bundleInspector.rules.engine import RuleEngine

BENCH_ROUTES = (
    'const r=[{path:"/",element:Ie},{path:"/login",element:Le},{path:"/admin",element:Ae,'
    'children:[{path:"users",element:Ue},{path:"billing/invoices",element:Be}]},'
    '{path:"/internal/debug-tools",element:De},{path:"/settings/security",element:Se}];'
    "const router=createBrowserRouter(r);\n"
    'const vr=new VueRouter({mode:"history",routes:[{path:"/dashboard",component:Da},'
    '{path:"/reports/:reportId",component:Ra,meta:{requiresAuth:!0,roles:["admin"]}}]});'
)
BENCH_ROUTES_BEAUTIFIED = """const r = [{
  path: "/",
  element: Ie
}, {
  path: "/login",
  element: Le
}, {
  path: "/admin",
  element: Ae,
  children: [{
    path: "users",
    element: Ue
  }, {
    path: "billing/invoices",
    element: Be
  }]
}, {
  path: "/internal/debug-tools",
  element: De
}, {
  path: "/settings/security",
  element: Se
}];
const router = createBrowserRouter(r);
const vr = new VueRouter({
  mode: "history",
  routes: [{
    path: "/dashboard",
    component: Da
  }, {
    path: "/reports/:reportId",
    component: Ra,
    meta: {
      requiresAuth: !0,
      roles: ["admin"]
    }
  }]
});
"""
BENCH_CLIENT_ROUTES = {
    "/",
    "/login",
    "/admin",
    "/admin/users",
    "/admin/billing/invoices",
    "/internal/debug-tools",
    "/settings/security",
    "/dashboard",
    "/reports/:reportId",
}


def _inputs(source: str) -> tuple[Any, AnalysisContext]:
    parsed = parse_js(source)
    assert parsed.success and not parsed.partial and parsed.ast is not None
    context = AnalysisContext(file_url="bundle.js", file_hash="h", source_content=source)
    return build_ir(parsed.ast, context.file_url, context.file_hash), context


def _chunk_route_paths(source: str) -> list[RuleResult]:
    ir, context = _inputs(source)
    return [r for r in ChunkAnalyzer().match(ir, context) if r.value_type == "route_path"]


def _engine(source: str, *, without_route_detector: bool = False) -> list[Any]:
    ir, context = _inputs(source)
    engine = RuleEngine(RuleConfig())
    engine.register_defaults()
    if without_route_detector:
        engine.rules = [rule for rule in engine.rules if type(rule) is not RouteDetector]
    return engine.analyze(ir, context)


def _values(findings: list[Any], value_type: str) -> list[str]:
    return sorted(f.extracted_value for f in findings if f.value_type == value_type)


@pytest.mark.parametrize("source", [BENCH_ROUTES, BENCH_ROUTES_BEAUTIFIED])
def test_bench_routes_have_no_route_path_duplicates(source: str) -> None:
    findings = _engine(source)
    assert set(_values(findings, "client_route")) == BENCH_CLIENT_ROUTES
    assert _values(findings, "route_path") == []


def test_beautified_record_clue_uses_record_line_and_joined_child_path() -> None:
    clues = {(r.extracted_value, r.line, r.metadata.get("raw_path")) for r in _chunk_route_paths(
        BENCH_ROUTES_BEAUTIFIED
    )}
    assert ("/login", 4, None) in clues
    assert ("/admin/users", 10, "users") in clues
    assert ("/admin/billing/invoices", 13, "billing/invoices") in clues
    # record `{` opens on line 27 (`routes: [{`); its `path:` key sits on line 28
    assert ("/dashboard", 27, None) in clues


def test_clue_occurrence_matches_route_detector_occurrence() -> None:
    ir, context = _inputs(BENCH_ROUTES_BEAUTIFIED)
    clues = {(r.extracted_value, r.line) for r in ChunkAnalyzer().match(ir, context) if r.value_type == "route_path"}
    routes = {(r.extracted_value, r.line) for r in RouteDetector().match(ir, context) if r.value_type == "client_route"}
    assert clues
    assert clues <= routes


@pytest.mark.parametrize(
    ("source", "expected_routes"),
    [
        (
            "RouterModule.forRoot([\n  {\n    path: 'admin',\n    component: AdminComponent,\n"
            "    children: [\n      {\n        path: 'users',\n        component: UsersComponent\n"
            "      }\n    ]\n  }\n]);",
            {"/admin", "/admin/users"},
        ),
        (
            "const routes = [\n  {\n    path: 'settings',\n    component: SettingsPage\n  }\n];",
            {"/settings"},
        ),
        (
            "const app = createRouter({\n  history: h,\n  routes: [\n    {\n      path: '/shop',\n"
            "      component: Shop,\n      children: [\n        {\n          path: 'cart',\n"
            "          component: Cart\n        }\n      ]\n    }\n  ]\n});",
            {"/shop", "/shop/cart"},
        ),
        (
            "const tree = (0, r.jsx)(Route, {\n  path: \"/admin\",\n  element: A,\n  children: [(0, r.jsx)(Route, {\n"
            "    path: \"audit\",\n    element: B\n  })]\n});",
            {"/admin", "/admin/audit"},
        ),
        (
            "const tree = (0, r.jsx)(Routes, {\n  children: (0, r.jsx)(Route, {\n    path: \"reports\",\n"
            "    element: R\n  })\n});",
            {"/reports"},
        ),
        (
            "const nav = useRoutes([\n  {\n    element: Layout,\n    path: '/',\n    children: [\n"
            "      {\n        index: true,\n        element: Home\n      },\n      {\n"
            "        path: 'team/:id',\n        element: Team\n      }\n    ]\n  }\n]);",
            {"/", "/team/:id"},
        ),
    ],
)
def test_framework_shapes_collapse_relative_and_multiline_duplicates(
    source: str, expected_routes: set[str]
) -> None:
    findings = _engine(source)
    assert expected_routes <= set(_values(findings, "client_route"))
    assert _values(findings, "route_path") == []


def test_identifier_resolved_children_keep_the_raw_clue_instead_of_guessing() -> None:
    source = (
        "const adminChildren = [\n  {\n    path: 'audit',\n    element: Audit\n  }\n];\n"
        "const router = createBrowserRouter([\n  {\n    path: '/admin',\n    element: Admin,\n"
        "    children: adminChildren\n  }\n]);"
    )
    clues = {r.extracted_value: r for r in _chunk_route_paths(source)}
    assert "audit" in clues and "/audit" not in clues
    assert "raw_path" not in clues["audit"].metadata
    findings = _engine(source)
    assert "/admin/audit" in _values(findings, "client_route")


def test_unreconstructed_route_record_clue_is_never_erased() -> None:
    source = "router.addRoute({\n  path: '/beta/console',\n  component: BetaConsole\n});"
    findings = _engine(source)
    assert _values(findings, "client_route") == []
    assert _values(findings, "route_path") == ["/beta/console"]


def test_alignment_never_drops_a_clue_when_no_structural_route_is_emitted() -> None:
    findings = _engine(BENCH_ROUTES_BEAUTIFIED, without_route_detector=True)
    assert set(_values(findings, "route_path")) == BENCH_CLIENT_ROUTES - {"/"}


def test_ast_not_sealed_to_the_analyzed_text_keeps_text_only_behavior() -> None:
    parsed = parse_js(BENCH_ROUTES_BEAUTIFIED)
    assert parsed.ast is not None
    ir = build_ir(parsed.ast, "bundle.js", "h")
    shifted = "\n" + BENCH_ROUTES_BEAUTIFIED
    context = AnalysisContext(file_url="bundle.js", file_hash="h", source_content=shifted)
    clues = {(r.extracted_value, r.line) for r in ChunkAnalyzer().match(ir, context) if r.value_type == "route_path"}
    assert ("users", 12) in clues
    assert ("/login", 6) in clues


def _utf16_inputs(source: str) -> tuple[Any, AnalysisContext]:
    parsed = parse_js(source)
    assert parsed.success and parsed.ast is not None
    astral = [index for index, char in enumerate(source) if ord(char) > 0xFFFF]

    def remap(node: Any) -> None:
        if isinstance(node, dict):
            span = node.get("range")
            if isinstance(span, list) and len(span) == 2:
                node["range"] = [
                    bound + sum(1 for index in astral if index < bound) for bound in span
                ]
            for key, value in node.items():
                if key != "range" and not key.startswith("_bundleinspector"):
                    remap(value)
        elif isinstance(node, list):
            for item in node:
                remap(item)

    remap(parsed.ast)
    attach_ast_source_coordinate_metadata(parsed.ast, source, "utf16_code_unit")
    context = AnalysisContext(file_url="bundle.js", file_hash="h", source_content=source)
    return build_ir(parsed.ast, context.file_url, context.file_hash), context


@pytest.mark.parametrize("space", ["unicode_code_point", "utf16_code_unit"])
def test_literals_after_astral_characters_are_located_in_either_coordinate_space(space: str) -> None:
    source = (
        'const label = "\U0001F600\U0001F680";\nconst r = [{\n  path: "/admin",\n  element: A,\n'
        '  children: [{\n    path: "users",\n    element: U\n  }]\n}];\ncreateBrowserRouter(r);'
    )
    ir, context = _utf16_inputs(source) if space == "utf16_code_unit" else _inputs(source)
    clues = {(r.extracted_value, r.line) for r in ChunkAnalyzer().match(ir, context) if r.value_type == "route_path"}
    assert clues == {("/admin", 2), ("/admin/users", 5)}


@pytest.mark.parametrize(
    "source",
    [
        'var s=io("https://chat.contoso.com",{path:"/ws/chat",transports:["websocket"]});',
        'var s=io("https://chat.contoso.com",{path:"/realtime"});',
        'var s=(0,o.io)("https://chat.contoso.com",{path:"/socket/v2"});',
        'var s=io.connect("https://chat.contoso.com",{path:"/push"});',
        'var m=new Manager("https://chat.contoso.com",{path:"/mgr"});',
        'var s=e({path:"/live",reconnection:!0,reconnectionAttempts:5});',
        'o().set("tok",e,{path:"/admin",expires:7,secure:!0});',
        'cookie.serialize("sid",v,{path:"/account",httpOnly:!0,sameSite:"strict"});',
        'var c={fallback:{path:"/polyfill/path",stream:"stream-browserify",crypto:"crypto-browserify"}};',
        'fetch("/x",{method:"POST",path:"/orders/export"});',
        'window.fetch("/x",{path:"/orders/export"});',
        'var i={width:24,height:24,path:"M12,2C6.48,2,2,6.48,2,12z"};',
        'var i={path:"m4.5 12.75 6 6 9-13.5"};',
        'var a={path:"path-browserify"};',
        'var a={path:"node:path"};',
        'var a={path:"javascript:void(0)"};',
        'var a={subpath:"/admin/secret",filepath:"/etc/app",$path:"/x"};',
    ],
)
def test_non_route_path_option_shapes_are_not_route_clues(source: str) -> None:
    assert _chunk_route_paths(source) == []


@pytest.mark.parametrize(
    ("source", "expected"),
    [
        ('this.$router.push({path:"/register",query:{plan:"private"}});', "/register"),
        ('function f(c){return c.request({method:"GET",path:"/orders"})}', "/orders"),
        ('api.call({method:"DELETE",path:"/v1/customers/cus_1",headers:{a:1}});', "/v1/customers/cus_1"),
        ('api.fetch({path:"/users"});', "/users"),
        ('local.fetch("/x",{path:"/kept"});', "/kept"),
        ('Cookies.remove("tok",{path:"/account"});', "/account"),
        ('var r={path:"/admin",url:"https://api.example.com"};', "/admin"),
        ('var r={path:"/live",component:Live,transports:"ws"};', "/live"),
        ('var r={path:"m2",component:M};', "m2"),
        ('var r={path:"v2/users",component:V};', "v2/users"),
        ('var r={ path: "/settings" };', "/settings"),
    ],
)
def test_route_and_request_lookalikes_keep_their_path_clue(source: str, expected: str) -> None:
    assert [r.extracted_value for r in _chunk_route_paths(source)] == [expected]


def test_bench_socket_io_path_is_not_a_route_path_but_stays_an_endpoint_clue() -> None:
    source = (
        'var s=new WebSocket("wss://realtime.contoso-internal.com/socket?token="+t);'
        'var io_=io("https://chat.contoso.com",{path:"/ws/chat",transports:["websocket"]});'
        'var es=new EventSource("/api/stream/notifications");'
        'navigator.sendBeacon("/analytics/collect",JSON.stringify(ev));'
    )
    findings = _engine(source)
    assert not [f for f in findings if f.value_type == "route_path"]
    # The socket.io handshake path stays visible as endpoint evidence: since EP-08 it is the target
    # of the socket.io request-site candidate (host joined), which supersedes the bare path clue.
    assert [
        f.extracted_value
        for f in findings
        if f.value_type == "request_site_candidate"
        and (f.metadata or {}).get("request_family") == "socket.io"
    ] == ["https://chat.contoso.com/ws/chat"]
