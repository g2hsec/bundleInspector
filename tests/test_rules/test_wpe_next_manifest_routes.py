"""WP-E RT-01 / RT-02 / RT-03: Next.js build and SSG manifests.

Routes come from the manifest page KEYS and `sortedPages`, never from the content-hashed chunk
file names those keys map to; Next special page modules are neither routes nor hidden endpoints;
rewrite rules whose destination is an absolute URL surface that server-side proxy target.
"""

from __future__ import annotations

from typing import Any

import pytest

from bundleInspector.config import RuleConfig
from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.rules.base import AnalysisContext, RuleResult
from bundleInspector.rules.detectors.routes import RouteDetector, next_page_route_pattern
from bundleInspector.rules.engine import RuleEngine
from bundleInspector.storage.models import Confidence

BENCH_MANIFEST = (
    'self.__BUILD_MANIFEST=function(s,a,c,e){return{__rewrites:{afterFiles:[{source:"/api/proxy/:path*",'
    'destination:"https://internal-gw.hooli.xyz/:path*"}],beforeFiles:[],fallback:[]},'
    '"/":[s,"static/chunks/pages/index-1a2b3c.js"],'
    '"/admin/users":[s,a,"static/chunks/pages/admin/users-4d5e6f.js"],'
    '"/account/[id]/billing":[s,c,"static/chunks/pages/account/[id]/billing-7a8b9c.js"],'
    '"/_error":["static/chunks/pages/_error-0d1e2f.js"],'
    'sortedPages:["/","/_app","/_error","/account/[id]/billing","/admin/users"]}}'
    '("static/chunks/1-aaa.js","static/chunks/2-bbb.js","static/chunks/3-ccc.js"),'
    "self.__BUILD_MANIFEST_CB&&self.__BUILD_MANIFEST_CB();"
)


def _route_results(source: str) -> tuple[list[RuleResult], AnalysisContext]:
    parsed = parse_js(source)
    assert parsed.success and not parsed.partial and parsed.ast is not None
    context = AnalysisContext(file_url="_buildManifest.js", file_hash="h", source_content=source)
    ir = build_ir(parsed.ast, context.file_url, context.file_hash)
    return list(RouteDetector().match(ir, context)), context


def _client_routes(results: list[RuleResult]) -> dict[str, RuleResult]:
    return {r.extracted_value: r for r in results if r.value_type == "client_route"}


def _reasons(context: AnalysisContext) -> set[str]:
    return {
        str(event.get("reason"))
        for event in context.metadata.get("analysis_incomplete", [])
        if isinstance(event, dict)
    }


def _engine_findings(source: str) -> list[Any]:
    parsed = parse_js(source)
    assert parsed.success and parsed.ast is not None
    context = AnalysisContext(file_url="_buildManifest.js", file_hash="h", source_content=source)
    ir = build_ir(parsed.ast, context.file_url, context.file_hash)
    engine = RuleEngine(RuleConfig())
    engine.register_defaults()
    return engine.analyze(ir, context)


def test_bench_iife_manifest_routes_come_from_keys_not_hashed_chunks() -> None:
    results, context = _route_results(BENCH_MANIFEST)
    routes = _client_routes(results)

    assert set(routes) == {"/", "/admin/users", "/account/:id/billing"}
    for route in routes.values():
        assert route.metadata["kind"] == "next_build_manifest"
        assert route.metadata["framework"] == "next"
        assert route.confidence == Confidence.HIGH
    assert routes["/account/:id/billing"].metadata["manifest_path"] == "/account/[id]/billing"
    assert routes["/admin/users"].metadata["chunk"] == "static/chunks/pages/admin/users-4d5e6f.js"
    assert "sensitive-route" in routes["/admin/users"].tags
    assert _reasons(context) == set()


def test_bench_rewrite_destination_is_reported_as_proxy_target() -> None:
    results, _ = _route_results(BENCH_MANIFEST)
    rewrites = [r for r in results if r.metadata.get("kind") == "next_rewrite"]

    assert len(rewrites) == 1
    rewrite = rewrites[0]
    assert rewrite.value_type == "full_url"
    assert rewrite.extracted_value == "https://internal-gw.hooli.xyz/:path*"
    assert rewrite.metadata["rewrite_source"] == "/api/proxy/:path*"
    assert rewrite.metadata["rewrite_phase"] == "afterFiles"
    assert rewrite.line == 1


def test_bench_engine_has_no_hashed_routes_internal_pages_or_hidden_endpoints() -> None:
    findings = _engine_findings(BENCH_MANIFEST)
    client_routes = {f.extracted_value for f in findings if f.value_type == "client_route"}

    assert client_routes == {"/", "/admin/users", "/account/:id/billing"}
    assert not [f for f in findings if f.value_type == "hidden_endpoint"]
    assert not [f for f in findings if f.value_type == "client_route" and "-" in f.extracted_value]
    assert any(
        f.value_type == "full_url" and "internal-gw.hooli.xyz" in f.extracted_value
        for f in findings
    )


@pytest.mark.parametrize(
    "assignment",
    [
        "self.__BUILD_MANIFEST=",
        "window.__BUILD_MANIFEST=",
        "globalThis.__BUILD_MANIFEST=",
        'self["__BUILD_MANIFEST"]=',
    ],
)
def test_literal_dev_manifest_normalizes_dynamic_and_catch_all_segments(assignment: str) -> None:
    source = assignment + (
        '{__rewrites:{beforeFiles:[],afterFiles:[],fallback:[]},'
        '"/":["static/chunks/pages/index.js"],'
        '"/blog/[...slug]":["static/chunks/pages/blog/[...slug].js"],'
        '"/docs/[[...path]]":["static/chunks/pages/docs/[[...path]].js"],'
        '"/_app":["static/chunks/pages/_app.js"],'
        '"/404":["static/chunks/pages/404.js"],'
        'sortedPages:["/","/_app","/404","/blog/[...slug]","/docs/[[...path]]","/settings"],'
        'polyfillFiles:["static/chunks/polyfills.js"],lowPriorityFiles:["static/x/_buildManifest.js"]};'
    )
    results, context = _route_results(source)
    routes = _client_routes(results)

    assert set(routes) == {"/", "/blog/*", "/docs/*", "/404", "/settings"}
    assert {r.metadata.get("kind") for r in routes.values()} == {"next_build_manifest"}
    assert routes["/settings"].metadata["chunk"] is None
    assert _reasons(context) == set()


def test_arrow_iife_manifest_and_param_bound_rewrite_destination() -> None:
    source = (
        'self.__BUILD_MANIFEST=((g,d)=>({__rewrites:[{source:"/backend/:p*",destination:d}],'
        '"/orders":[g,"static/chunks/pages/orders-0123456789abcdef.js"]}))'
        '("static/chunks/framework.js","http://10.20.30.40:8080/:p*");'
    )
    results, _ = _route_results(source)

    assert set(_client_routes(results)) == {"/orders"}
    rewrites = [r for r in results if r.metadata.get("kind") == "next_rewrite"]
    assert [(r.extracted_value, r.metadata["rewrite_phase"]) for r in rewrites] == [
        ("http://10.20.30.40:8080/:p*", "")
    ]


def test_ssg_manifest_pages_are_routes() -> None:
    results, context = _route_results(
        'self.__SSG_MANIFEST=new Set(["/blog/[slug]","/about","/_error"]);'
        "self.__SSG_MANIFEST_CB&&self.__SSG_MANIFEST_CB();"
    )
    routes = _client_routes(results)

    assert set(routes) == {"/blog/:slug", "/about"}
    assert {r.metadata["kind"] for r in routes.values()} == {"next_ssg_manifest"}
    assert _reasons(context) == set()


def test_empty_ssg_manifest_is_silent() -> None:
    results, context = _route_results("self.__SSG_MANIFEST=new Set;self.__SSG_MANIFEST_CB&&0;")
    assert _client_routes(results) == {}
    assert _reasons(context) == set()


@pytest.mark.parametrize(
    ("literal", "expected"),
    [
        ("static/chunks/pages/admin/users-4d5e6f1a2b3c4d5e.js", {"/admin/users"}),
        ("/_next/static/chunks/pages/index-4d5e6f1a2b3c4d5e.js", {"/"}),
        ("static/chunks/app/(shop)/cart/page-0123abcd4567ef89.js", {"/cart"}),
        ("static/chunks/app/@modal/login/page-0123abcd4567ef89.js", {"/login"}),
        ("static/chunks/app/layout-0123abcd4567ef89.js", set()),
        ("static/chunks/app/_components/x/page-0123abcd4567ef89.js", set()),
        ("static/chunks/app/(.)photo/page-0123abcd4567ef89.js", set()),
        ("static/chunks/pages/_app-0123abcd4567ef89.js", set()),
        ("static/chunks/pages/404-0123abcd4567ef89.js", {"/404"}),
        ("static/chunks/pages/legacy.tsx", {"/legacy"}),
        ("pages/_app.tsx", set()),
        ("pages/docs/[...slug].tsx", {"/docs/*"}),
        ("pages/account/[id].tsx", {"/account/:id"}),
    ],
)
def test_next_file_routes_never_carry_a_build_hash_or_internal_page(
    literal: str, expected: set[str]
) -> None:
    results, _ = _route_results(f'const chunk="{literal}";')
    routes = {r.extracted_value for r in results if r.metadata.get("kind") == "next_file_route"}
    assert routes == expected


def test_manifest_chunk_literals_do_not_duplicate_manifest_keys() -> None:
    results, _ = _route_results(
        'self.__BUILD_MANIFEST={"/admin/users":["static/chunks/pages/admin/users.js"],'
        'sortedPages:["/admin/users"]};'
    )
    kinds = sorted(
        (r.extracted_value, r.metadata.get("kind")) for r in results if r.value_type == "client_route"
    )
    assert kinds == [("/admin/users", "next_build_manifest")]


@pytest.mark.parametrize(
    "source",
    [
        'function boot(self){self.__BUILD_MANIFEST={"/admin":["static/chunks/pages/admin.js"]};}',
        'const self={};self.__BUILD_MANIFEST={"/admin":["static/chunks/pages/admin.js"]};',
        'const m={"/admin":["static/chunks/pages/admin.js"],sortedPages:["/admin"]};',
        'self.__BUILD_MANIFESTS={"/admin":["x"]};',
        'self.manifest={"/admin":["x"],sortedPages:["/admin"]};',
    ],
)
def test_non_manifest_or_shadowed_objects_are_not_next_manifests(source: str) -> None:
    results, _ = _route_results(source)
    assert not [r for r in results if r.metadata.get("kind") == "next_build_manifest"]


@pytest.mark.parametrize(
    "source",
    [
        "self.__BUILD_MANIFEST=computeManifest();",
        'self.__BUILD_MANIFEST={...base,"/admin":["x"]};',
        'self.__BUILD_MANIFEST={"/admin":["a"],"/admin":["b"]};',
        'self.__BUILD_MANIFEST=function(s){var x=1;return{"/admin":[s]}}("a");',
        "self.__SSG_MANIFEST=buildSet();",
        'function f(Set){self.__SSG_MANIFEST=new Set(["/admin"]);}',
    ],
)
def test_unresolved_manifest_shapes_invent_no_route_and_disclose(source: str) -> None:
    results, context = _route_results(source)
    assert not [r for r in results if str(r.metadata.get("kind", "")).startswith("next_")]
    assert "route_manifest_unresolved" in _reasons(context)


@pytest.mark.parametrize(
    "rewrites",
    [
        '{afterFiles:[{source:"/old/:p",destination:"/new/:p"}]}',
        '[{source:"/docs",destination:"/help"}]',
        '{afterFiles:[{source:"/x",destination:"mailto:ops@example.test"}]}',
    ],
)
def test_same_origin_or_non_network_rewrite_destinations_are_not_reported(rewrites: str) -> None:
    results, context = _route_results(
        "self.__BUILD_MANIFEST={__rewrites:" + rewrites + ',"/home":["static/chunks/pages/home.js"]};'
    )
    assert not [r for r in results if r.metadata.get("kind") == "next_rewrite"]
    assert set(_client_routes(results)) == {"/home"}
    assert _reasons(context) == set()


def test_unresolved_rewrite_destination_is_disclosed_not_invented() -> None:
    results, context = _route_results(
        'self.__BUILD_MANIFEST={__rewrites:{afterFiles:[{source:"/a",destination:base+"/x"}]},'
        '"/home":["x.js"]};'
    )
    assert not [r for r in results if r.metadata.get("kind") == "next_rewrite"]
    assert "route_manifest_unresolved" in _reasons(context)


@pytest.mark.parametrize(
    ("page", "route"),
    [
        ("/account/[id]/billing", "/account/:id/billing"),
        ("/blog/[...slug]", "/blog/*"),
        ("/docs/[[...slug]]", "/docs/*"),
        ("/post-[id]", "/post-[id]"),
        ("/", "/"),
        ("/a/[b]/[c]", "/a/:b/:c"),
    ],
)
def test_next_page_route_pattern(page: str, route: str) -> None:
    assert next_page_route_pattern(page) == route
