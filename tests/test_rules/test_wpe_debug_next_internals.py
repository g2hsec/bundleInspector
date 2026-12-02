"""WP-E RT-02: Next.js special page identifiers are not hidden/debug endpoints.

`/_app`, `/_document`, `/_error` and `/_not-found` are framework page-module names that every
Next.js build manifest and client router carries; Next refuses to serve them as URLs. Genuine
underscore-prefixed paths (and anything below the special names) must still be reported.
"""

from __future__ import annotations

import pytest

from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.rules.base import AnalysisContext
from bundleInspector.rules.detectors.debug import DebugDetector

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


def _hidden(source: str) -> list[str]:
    parsed = parse_js(source)
    assert parsed.success and parsed.ast is not None
    ir = build_ir(parsed.ast, "f.js", "h")
    context = AnalysisContext(file_url="f.js", file_hash="h", source_content=source)
    return [
        finding.extracted_value
        for finding in DebugDetector().match(ir, context)
        if finding.value_type == "hidden_endpoint"
    ]


def test_bench_build_manifest_reports_no_hidden_endpoint() -> None:
    assert _hidden(BENCH_MANIFEST) == []


@pytest.mark.parametrize(
    "value",
    ["/_app", "/_document", "/_error", "/_not-found", "/_error/", "https://shop.example/_app"],
)
def test_next_special_pages_are_not_hidden_endpoints(value: str) -> None:
    assert _hidden(f'var page = "{value}";') == []


@pytest.mark.parametrize(
    "value",
    [
        "/_admin",
        "/_internal/config",
        "/_error/details",
        "/_app/secret-panel",
        "/_errors",
        "/_application",
        "/_documents/export",
        "https://shop.example/_approval",
    ],
)
def test_lookalike_underscore_paths_are_still_hidden_endpoints(value: str) -> None:
    assert _hidden(f'var page = "{value}";') == [value]


def test_next_build_asset_exclusion_is_unchanged() -> None:
    assert _hidden('var a="/_next/static/chunks/main.js",b="/_nuxt/entry.js";') == []
    assert _hidden('var a="/_nextgen/panel";') == ["/_nextgen/panel"]
