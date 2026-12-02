"""FIX-R3A R3-02: bundler-renamed HTTP clients surface as Lane-B request sites with their verb.

Production builds rename the receivers of axios and jQuery calls: webpack 5 mangles export names
(`r.Z.get`), webpack 4 reads a default export through its compat getter (`o().get`, `o.a.get`),
Rollup/Vite rename imports (`import {a as h} from "./index-1b2c3d4e.js"`), and terser renames a
jQuery plugin's `$` parameter (`!function(e){e.post(...)}(jQuery)`). Before FIX-R3A none of these
calls produced a row in any lane. They are now unverified candidates (Lane B) that keep the verb,
recognized only on a receiver that is a bundler-interop or module binding, or a parameter bound to
the jQuery global; never by a bare member name on an arbitrary receiver. The request-context clue
(EP-06) also takes the path-shaped static prefix of a concatenated or template `url`.
"""

from __future__ import annotations

from typing import Any

import pytest

from bundleInspector.config import RuleConfig
from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.rules.base import AnalysisContext
from bundleInspector.rules.engine import RuleEngine
from tests.fixtures.wpa_lane_support import analyze, method_of

_CHUNK = '(self.webpackChunkapp=self.webpackChunkapp||[]).push([[1],{1:function(e,t,n){%s}}]);'
_REQUESTS = frozenset({"api_endpoint", "request_site_candidate"})


def _requests(source: str) -> list[tuple[str, str, str, str, str]]:
    results, _ = analyze(source)
    return sorted(
        (
            result.value_type, result.extracted_value, method_of(result),
            str((result.metadata or {}).get("request_family", "")),
            str((result.metadata or {}).get("request_callee_basis", "")),
        )
        for result in results
        if result.value_type in _REQUESTS
    )


def _engine_rows(source: str, *, min_confidence: str = "low") -> list[tuple[str, str, dict[str, Any]]]:
    parsed = parse_js(source)
    assert parsed.success and parsed.ast is not None
    context = AnalysisContext(file_url="bundle.js", file_hash="h", source_content=source, is_first_party=True)
    engine = RuleEngine(RuleConfig(min_confidence=min_confidence))
    engine.register_defaults()
    findings = engine.analyze(build_ir(parsed.ast, context.file_url, context.file_hash), context)
    return sorted(
        (finding.value_type, finding.extracted_value, dict(finding.metadata or {}))
        for finding in findings
        if finding.category.value == "endpoint"
    )


# --------------------------------------------------------------------- module-export receivers

_MODULE_EXPORT_SITES = {
    "webpack5-default-get": (_CHUNK % 'var r=n(4569);t.s=function(){return r.Z.get("/orders")};', "/orders", "GET"),
    "webpack5-default-delete-concat": (
        _CHUNK % 'var r=n(4569);t.s=function(i){return r.Z.delete("/carts/"+i)};', "/carts/${dynamic}", "DELETE",
    ),
    "webpack5-default-post-template": (
        _CHUNK % 'var r=n(4569);t.s=function(i,d){return r.Z.post(`/projects/${i}/members`,d)};',
        "/projects/${dynamic}/members", "POST",
    ),
    "webpack5-config-call": (
        _CHUNK % 'var r=n(4569);t.s=function(i){return(0,r.Z)({url:"/admin/users/"+i,method:"delete"})};',
        "/admin/users/${dynamic}", "DELETE",
    ),
    "webpack5-other-mangled-name": (
        _CHUNK % 'var r=n(4569);t.s=function(i){return r.A.put("/audit/"+i,{})};', "/audit/${dynamic}", "PUT",
    ),
    "webpack5-request-config": (
        _CHUNK % 'var r=n(4569);r.Z.request({url:"/orders/req",method:"patch"});', "/orders/req", "PATCH",
    ),
    "webpack4-compat-getter-call": (
        _CHUNK % 'var r=n(9669),o=n.n(r);t.s=function(){return o().get("/invoices")};', "/invoices", "GET",
    ),
    "webpack4-compat-getter-a": (
        _CHUNK % 'var r=n(9669),o=n.n(r);t.s=function(d){return o.a.post("/invoices",d)};', "/invoices", "POST",
    ),
    "webpack4-default-member": (
        _CHUNK % 'var r=n(9669);t.s=function(i){return r.default.delete("/tenants/"+i)};', "/tenants/${dynamic}", "DELETE",
    ),
    "webpack4-getter-config-call": (
        _CHUNK % 'var r=n(9669),o=n.n(r);o()({url:"/admin/keys",method:"post"});', "/admin/keys", "POST",
    ),
    "commonjs-module-call": (
        _CHUNK % 'var r=n(9669);r({url:"/admin/cjs",method:"put"});', "/admin/cjs", "PUT",
    ),
    "webpack4-array-table": (
        '!function(m){}([function(e,t,n){var r=n(3);r.Z.post("/array/items",{})}]);', "/array/items", "POST",
    ),
    "webpack-dev-named-require": (
        'var m={"./src/a.js":function(module,exports,__webpack_require__){'
        'var r=__webpack_require__("./node_modules/axios/index.js");r.default.get("/dev/items")}};',
        "/dev/items", "GET",
    ),
    "vite-renamed-import": (
        'import{a as h}from"./index-1b2c3d4e.js";export const s=()=>h.get("/orders");', "/orders", "GET",
    ),
    "vite-renamed-import-delete": (
        'import{a as h}from"./index-1b2c3d4e.js";export const d=i=>h.delete("/carts/"+i);',
        "/carts/${dynamic}", "DELETE",
    ),
    "vite-import-config-call": (
        'import{c as x}from"./index-1b2c3d4e.js";export const e=i=>x({url:"/exports/"+i,method:"post"});',
        "/exports/${dynamic}", "POST",
    ),
    "namespace-import": (
        'import*as m from"./chunk-8f7e6d5c.js";export const s=d=>m.post("/orders",d);', "/orders", "POST",
    ),
}


@pytest.mark.parametrize("case", sorted(_MODULE_EXPORT_SITES))
def test_a_verb_on_a_bundled_module_export_is_a_lane_b_request_with_its_verb(case: str) -> None:
    source, target, method = _MODULE_EXPORT_SITES[case]
    rows = _requests(source)
    assert ("request_site_candidate", target, method, "http_client", "module_binding_convention") in rows
    # Convention only: never authenticated.
    assert not [row for row in rows if row[0] == "api_endpoint"]


# ------------------------------------------------------------------------ jQuery bound receivers

_JQUERY_SITES = {
    "terser-plugin-post": ('!function(e){e.post("/carts/1/items",{sku:"FAKE"})}(jQuery);', "/carts/1/items", "POST"),
    "terser-plugin-getjson": ('!function(e){e.getJSON("/catalog/featured")}(jQuery);', "/catalog/featured", "GET"),
    "window-jquery-argument": ('(function(e){e.get("/catalog/list")})(window.jQuery);', "/catalog/list", "GET"),
    "call-this-jquery": ('(function(e){e.post("/call/save",{})}).call(this,jQuery);', "/call/save", "POST"),
    "ready-callback": ('jQuery(function(e){e.post("/ready/save",{a:1})});', "/ready/save", "POST"),
    "document-ready": ('$(document).ready(function(t){t.getJSON("/session/flags")});', "/session/flags", "GET"),
    "noconflict-alias": ('var e=jQuery.noConflict();e.post("/alias/save",{a:1});', "/alias/save", "POST"),
    "nested-ready-in-plugin": ('!function(e){e(function(t){t.post("/nested/save",{})})}(jQuery);', "/nested/save", "POST"),
}


@pytest.mark.parametrize("case", sorted(_JQUERY_SITES))
def test_a_receiver_bound_to_jquery_keeps_jquerys_ajax_shorthands(case: str) -> None:
    source, target, method = _JQUERY_SITES[case]
    assert ("request_site_candidate", target, method, "jquery", "library_global_binding") in _requests(source)


def test_the_unrenamed_spellings_keep_their_lanes() -> None:
    # Controls: an exactly known axios stays Lane A; `$.post` stays the jQuery convention.
    assert _requests('import axios from"axios";export const s=()=>axios.get("/orders");') == [
        ("api_endpoint", "/orders", "GET", "", ""),
    ]
    assert _requests('$.post("/api/comments",{a:1});') == [
        ("request_site_candidate", "/api/comments", "POST", "jquery", "library_convention"),
    ]


# -------------------------------------------------------------------- look-alikes stay negative

_LOOKALIKES = {
    "map-get": 'const m=new Map;export const g=()=>m.get("/orders");',
    "parameter-get": 'export function f(m){return m.get("/orders")}',
    "lodash-get": _CHUNK % 'var r=n(96486),o=n.n(r);t.s=function(x){return o().get(x,"a.b")};',
    "route-registration": _CHUNK % 'var r=n(1);r.Z.get("/orders",function(q,s){s.send(1)});',
    "message-key": _CHUNK % 'var r=n(4569);r.Z.get("common.title");',
    "whole-dynamic-target": _CHUNK % 'var r=n(4569);t.s=function(u){return r.Z.get(u)};',
    "config-without-url": _CHUNK % 'var r=n(4569);(0,r.Z)({path:"/x",method:"post"});',
    "url-without-request-keys": _CHUNK % 'var r=n(4569);(0,r.Z)({url:"/docs/intro",title:"Docs"});',
    "plain-function-third-parameter": 'function f(a,b,n){var r=n(1);return r.Z.get("/x/plain")}f();',
    "event-handler-parameter": 'jQuery(window).on("load",function(e){e.post("/not/jquery")});',
    "iife-of-another-global": '!function(e){e.post("/not/jquery/either",{})}(window.Widgets);',
    "in-file-replaced-jquery": 'jQuery={post:function(){}};!function(e){e.post("/replaced",{})}(jQuery);',
}


@pytest.mark.parametrize("case", sorted(_LOOKALIKES))
def test_look_alike_receivers_produce_no_request(case: str) -> None:
    assert _requests(_LOOKALIKES[case]) == []


# ---------------------------------------------------------------- EP-06: computed request targets


@pytest.mark.parametrize(
    ("source", "value", "context"),
    [
        ('export const s=i=>({url:"/admin/users/"+i,method:"delete"});', "/admin/users/", "request_settings:url"),
        ("export const s=i=>({url:`/admin/users/${i}`,method:\"delete\"});", "/admin/users/", "request_settings:url"),
        ('export const s=i=>({url:"/orders/"+i+"/items",method:"post",data:i});', "/orders/", "request_settings:url"),
        ('export const c={endpoint:"/billing/charge/"+x};', "/billing/charge/", "object_key:endpoint"),
    ],
)
def test_request_context_clue_reports_the_static_path_prefix_of_a_computed_target(
    source: str, value: str, context: str,
) -> None:
    clues = [
        (target, metadata) for value_type, target, metadata in _engine_rows(source) if value_type == "api_path"
    ]
    assert clues == [(value, {"literal_context": context, "literal_part": "static_prefix", "is_first_party": True})]


@pytest.mark.parametrize(
    "source",
    [
        'export const s=(b,i)=>({url:b+"/orders/"+i,method:"post"});',
        "export const s=(b,i)=>({url:`${b}/orders/${i}`,method:\"post\"});",
        'export const s=i=>({url:"/docs/"+i,title:"Docs"});',
        'export const s=i=>({url:"/"+i,method:"post"});',
    ],
)
def test_request_context_clue_needs_a_path_prefix_and_a_request_context(source: str) -> None:
    assert [row for row in _engine_rows(source) if row[0] == "api_path"] == []


def test_a_reported_request_site_owns_its_computed_target() -> None:
    source = _CHUNK % 'var r=n(4569);t.s=function(e){return(0,r.Z)({url:`/account/prefs/${e}`,method:"patch"})};'
    rows = _engine_rows(source)
    assert [(value_type, target) for value_type, target, _ in rows] == [
        ("request_site_candidate", "/account/prefs/${dynamic}"),
    ]
    # Under a threshold that hides the candidate, the clue keeps the path visible.
    assert [(value_type, target) for value_type, target, _ in _engine_rows(source, min_confidence="medium")] == [
        ("api_path", "/account/prefs/"),
    ]
