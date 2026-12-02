"""Framework manifest definitions retain quoted keys and parent path semantics."""

import json

import pytest

from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.rules.base import AnalysisContext
from bundleInspector.rules.detectors.routes import RouteDetector


def routes(source):
    parsed = parse_js(source)
    assert parsed.success and not parsed.partial
    context = AnalysisContext(file_url="manifest.js", file_hash="source", source_content=source)
    detector = RouteDetector()
    rows = list(detector.match(build_ir(parsed.ast, context.file_url, context.file_hash), context))
    return [row for row in rows if row.metadata.get("kind") == "framework_manifest_definition"], context


def manifest(records, name="__reactRouterManifest"):
    return f"window.{name} = " + json.dumps({"routes": records}) + ";"


@pytest.mark.parametrize("name", ["__reactRouterManifest", "__remixManifest"])
def test_quoted_manifest_preserves_optional_parent_and_relative_child(name):
    source = manifest({
        "root": {"id": "root", "module": "/root.js"},
        "locale": {"id": "locale", "parentId": "root", "path": ":locale?", "module": "/layout.js"},
        "security": {"id": "security", "parentId": "locale", "path": "bugbounty", "module": "/security.js"},
        "form": {"id": "form", "parentId": "security", "path": "report", "module": "/form.js"},
    }, name)
    rows, _ = routes(source)
    assert {"/:locale?/bugbounty", "/:locale?/bugbounty/report"} <= {r.extracted_value for r in rows}
    assert all(r.value_type == "client_route" for r in rows)


@pytest.mark.parametrize("prefix", ["const window={};", "function init(window){"])
def test_shadowed_window_is_not_a_framework_manifest(prefix):
    source = prefix + manifest({"root": {"id": "root", "path": "admin", "module": "/admin.js"}})
    if prefix.endswith("{"):
        source += "}"
    assert routes(source)[0] == []


@pytest.mark.parametrize("body", [
    '{routes:{root:{id:"root",path:computed,module:"/root.js"}}}',
    '{routes:{root:{id:"root",path:"old",...override,module:"/root.js"}}}',
    '{routes:{root:{id:"root",path:"old",path:"new",module:"/root.js"}}}',
    '{routes:{root:{id:"root",parentId:"missing",path:"child",module:"/root.js"}}}',
    '{routes:{a:{id:"a",parentId:"b",path:"a",module:"/a.js"},b:{id:"b",parentId:"a",path:"b",module:"/b.js"}}}',
])
def test_ambiguous_or_broken_manifest_does_not_invent_a_route(body):
    rows, context = routes("window.__reactRouterManifest=" + body)
    assert rows == []
    assert any(event.get("reason") == "route_manifest_unresolved" for event in context.metadata.get("analysis_incomplete", []))


def test_ordinary_object_with_matching_fields_is_not_a_manifest():
    assert routes('const data={routes:{a:{id:"a",path:"admin",module:"/admin.js"}}};')[0] == []
