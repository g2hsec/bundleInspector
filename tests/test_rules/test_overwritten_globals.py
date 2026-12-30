"""A value the code replaces before a request is not the value the request sends.

`window.base = v` writes a script's top-level `var base`. Such a write, a second assignment and a
write of an object's member decide the value of a later read when they run in straight-line code;
any other write leaves it open. The expected URLs are the ones Node requests for the same script.
"""

from __future__ import annotations

import hashlib

import pytest

from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.parser.tree_sitter_backend import parse_tree_sitter
from bundleInspector.rules.base import AnalysisContext
from bundleInspector.rules.module_exports import ModuleExportIndex, module_export_index
from tests.fixtures.node_requests import script_requests_in_node
from tests.fixtures.wpa_lane_support import analyze

# Scripts whose every request has a URL that straight-line code decides.
DECIDED = [
    'var base="/api"; window.base="/v2"; fetch(base+"/x");',
    'var base="/api"; self.base="/v2"; fetch(base+"/x");',
    'var base="/api"; window.base="/v2"; $.ajax({url:base+"/x"});',
    'var base="/api"; window.base="/v2"; fetch(window.base+"/x");',
    'var base="/api"; base="/v2"; window.o=1; fetch(base+"/x");',
    'var base="/api"; base="/v2"; $.ajax({url:base+"/x"});',
    'var base="/api"; fetch(base+"/x"); window.base="/v2"; fetch(base+"/y");',
    'var base="/api"; window.base="/v2"; window.base="/v3"; fetch(base+"/x");',
    'var base="/api"; window.base=base; $.ajax({url:base+"/x"});',
    # Bindings that are no properties of the global object keep their value.
    'const base="/api"; window.base="/v2"; fetch(base+"/x");',
    'let base="/api"; window.base="/v2"; $.ajax({url:base+"/x"});',
    '!function(){var base="/api"; window.base="/v2"; fetch(base+"/x");}();',
    'if(window){let base="/api"; base="/v2"; fetch(base+"/x");}',
    # The branch that is taken follows from the last value.
    'var on=false; on=true; $.ajax({url:on?"/api/a":"/api/b"});',
    'var C={on:false}; C.on=true; $.ajax({url:C.on?"/api/a":"/api/b"});',
    # Members, also of nested objects.
    'var C={u:"/api"}; window.C.u="/v2"; $.ajax({url:C.u+"/x"});',
    'var C={u:"/api"}; window.C={u:"/v2"}; fetch(C.u+"/x");',
    'var C={u:"/api"}; C.u="/v2"; window.o=1; fetch(C.u+"/x");',
    'var C={a:{u:"/api"}}; C.a.u="/v2"; window.o=1; fetch(C.a.u+"/x");',
    'var C={u:"/api",v:"/keep"}; C.u="/v2"; $.ajax({url:C.v+"/x"});',
    # A function reads the value of the time it runs.
    'var base="/api"; window.base="/v2"; run(); function run(){fetch(base+"/x")}',
    'var base="/api"; window.base="/v2"; var run=function(){fetch(base+"/x")}; run();',
    'var base="/api"; run(); base="/v2"; window.o=1; function run(){fetch(base+"/x")}',
    'var C={u:"/api"}; run(); C.u="/v2"; window.o=1; function run(){fetch(C.u+"/x")}',
    # axios reads an instance's defaults when it sends the request.
    'var api=axios.create({baseURL:"https://a.example"}); window.api.defaults.baseURL="https://b.example"; api.get("/x");',
    'const api=axios.create({baseURL:"https://a.example"}); api.get("/x"); api.defaults.baseURL="https://b.example";',
    'const api=axios.create({baseURL:"https://a.example"}); api.defaults.baseURL="https://b.example";'
    ' const run=()=>api.get("/x"); run();',
    'const a=axios; a.defaults.baseURL="https://b.example"; axios.get("/x");',
    'window.axios.defaults.baseURL="https://b.example"; axios.get("/x");',
    'var base="/api"; function set(){window.base="/v2"} fetch(base+"/x");',
    # An alias of the client, with and without a declaration.
    'f=fetch; f("/api/x");',
    'var f=null; f=fetch; window.o=1; f("/api/x");',
]

# Reads whose value depends on when or whether a write runs: never one of the spelled values alone.
OPEN = [
    'var base="/api"; if(window.q)window.base="/v2"; fetch(base+"/x");',
    'var base="/api"; window.o=1; function set(){base="/v2"} fetch(base+"/x");',
    'var base="/api"; for(var i=0;i<2;i++)base+="/v2"; $.ajax({url:base+"/x"});',
    'var base="/api"; window.run=function(){fetch(base+"/x")}; base="/v2";',
    'var base="/api"; window.o=1; window.run=run; base="/v2"; function run(){fetch(base+"/x")}',
    'var base="/api"; window.o=1; window.go=go; base="/v2"; function go(){run()} function run(){fetch(base+"/x")}',
    'var C={u:"/api"}; window.run=function(){fetch(C.u+"/x")}; C.u="/v2";',
    'var C={u:"/api"}; C.u="/v2"; C.u="/v3"; window.o=1; $.ajax({url:C.u+"/x"});',
    'var C={u:"/api"}; C[window.k]="/v2"; $.ajax({url:C.u+"/x"});',
]


def _requests(source: str) -> list[tuple[str, str]]:
    results, _context = analyze(source, file_url="https://app.example/a.js")
    return [
        (item.extracted_value, item.confidence.value) for item in results if item.value_type == "api_endpoint"
    ]


def test_straight_line_writes_give_the_requested_url() -> None:
    sent = script_requests_in_node(DECIDED)
    reported = [[url for url, _ in _requests(source)] for source in DECIDED]
    assert dict(zip(DECIDED, reported, strict=True)) == dict(zip(DECIDED, sent, strict=True))
    assert all(urls for urls in sent)


@pytest.mark.parametrize("source", OPEN)
def test_a_write_of_unknown_time_leaves_the_value_open(source: str) -> None:
    ((url, confidence),) = _requests(source)
    assert (url, confidence) == ("${...}/x", "medium")


@pytest.mark.parametrize(("source", "expected"), [
    # A module's top-level variables are its own.
    ('import q from "q"; var base="/api"; window.base="/v2"; fetch(base+"/x");', "/api/x"),
    # `delete` does not remove a declared variable.
    ('var base="/api"; delete window.base; fetch(base+"/x");', "/api/x"),
    # The wrapper keeps the function it is given.
    ('var load=function(){return fetch("/api/x")}; window.load=debounce(load);', "/api/x"),
])
def test_writes_that_do_not_replace_the_variable(source: str, expected: str) -> None:
    assert [url for url, _ in _requests(source)] == [expected]


def test_a_computed_global_write_lowers_the_call_instead_of_the_value() -> None:
    # `window[k] = g` may have replaced `fetch` or `f`: the request stays, one level lower.
    for source in (
        'window[k]=g; fetch("/api/u");',
        'var f=fetch; window[k]=g; f("/api/u");',
        'f=fetch; window[k]=g; f("/api/u");',
        'var f=q; f=fetch; window[k]=g; f("/api/u");',
    ):
        results, _context = analyze(source, file_url="https://app.example/a.js")
        assert [
            (item.value_type, item.extracted_value, item.confidence.value)
            for item in results if item.rule_id == "endpoint-detector"
        ] == [("request_site_candidate", "/api/u", "low")], source


def test_two_base_urls_stay_candidates_when_the_order_is_open() -> None:
    results, _context = analyze(
        'const api=axios.create({baseURL:"https://a.example"});'
        'if(q)api.defaults.baseURL="https://b.example";api.get("/x");',
        file_url="https://app.example/a.js",
    )
    (row,) = [item for item in results if item.value_type == "api_endpoint"]
    url = row.metadata["request_reconstruction"]["url"]
    assert row.extracted_value == "/x"
    assert [(item["url"], item["basis"], item["confidence"]) for item in url["absolute"]] == [
        ("https://a.example/x", "base_candidate", "low"), ("https://b.example/x", "base_candidate", "low"),
    ]


# -- values a module exports ---------------------------------------------------------------------

_MODULE = "(self.webpackChunka=self.webpackChunka||[]).push([[1],{1:function(e,t,n){%s}}]);"
_FILE = "https://cdn.example.com/a.js"

EXPORTS = [
    # A member written later is not known; the others stay, as an assumption.
    ('t.L={b:"2",c:"3"};t.L.b="9";', {("L",): ({("c",): "3"}, "medium")}),
    ('t.L={b:"2"};t.L.b="9";', {}),
    ('t.L={b:"2"};t.L[k]="9";', {}),
    ('t.L={a:{b:"2",c:"3"}};t.L.a.b="9";', {("L",): ({("a", "c"): "3"}, "medium")}),
    ('t.L=["a","b"];t.L[0]="z";', {}),
    ('t.L={b:"2"};delete t.L.b;', {}),
    # A write that is no statement of the module runs at an unknown time, or not at all.
    ('t.L="1";t.M="m";if(q)t.L="2";', {("M",): ({(): "m"}, "high")}),
    ('t.L="1";t.M="m";function f(){t.L="2"}', {("M",): ({(): "m"}, "high")}),
    ('e.exports={b:"2",c:"3"};if(q)e.exports={b:"9"};', {}),
    # Statements run in order: the last value, for every target of a chain.
    ('t.L="1";t.L="2";', {("L",): ({(): "2"}, "high")}),
    ('t.B=t.A=void 0;t.A="x";t.B="y";', {("A",): ({(): "x"}, "high"), ("B",): ({(): "y"}, "high")}),
    ('t.A=t.B="x";', {("A",): ({(): "x"}, "high"), ("B",): ({(): "x"}, "high")}),
    ('e.exports={b:"2",c:"3"};e.exports.b="9";', {(): ({("c",): "3"}, "medium"), ("b",): ({(): "9"}, "high")}),
    ('e.exports={b:"2",c:"3"};e.exports.b=g();', {(): ({("c",): "3"}, "medium")}),
    # `export * from`, compiled: which names it writes is not known.
    ('t.L="1";Object.keys(r).forEach(function(k){t[k]=r[k]});', {("L",): ({(): "1"}, "medium")}),
    # The interop code of compiled modules hands on the exports themselves.
    (
        't.default={u:"/a"};void 0===t.default.__esModule&&(Object.assign(t.default,t),e.exports=t.default);',
        {("default",): ({("u",): "/a"}, "high")},
    ),
    ('e.exports={u:"/a"};e.exports.default=e.exports;', {(): ({("u",): "/a"}, "high")}),
]


def _index(source: str, backend: str) -> ModuleExportIndex:
    parsed = parse_js(source) if backend == "esprima" else parse_tree_sitter(source, language_hint="javascript")
    assert parsed.success and parsed.ast is not None
    file_hash = hashlib.sha256(source.encode("utf-8")).hexdigest()
    index = module_export_index(
        build_ir(parsed.ast, _FILE, file_hash),
        AnalysisContext(file_url=_FILE, file_hash=file_hash, source_content=source),
    )
    assert index is not None
    return index


@pytest.mark.parametrize("backend", ["esprima", "tree-sitter"])
def test_an_export_keeps_only_the_values_no_write_can_replace(backend: str) -> None:
    for body, expected in EXPORTS:
        exports = _index(_MODULE % body, backend).modules.get("1", {})
        assert {
            path: ({leaf: value.value for leaf, value in export.leaves.items()}, export.confidence)
            for path, export in exports.items()
        } == expected, body


def test_a_written_forward_is_dropped() -> None:
    kept = _index(_MODULE % "t.L=n(5).Z;", "esprima").modules["1"]
    assert kept[("L",)].forward == ("5", ("Z",))
    assert "1" not in _index(_MODULE % 't.L=n(5).Z;t.L.b="9";', "esprima").modules


@pytest.mark.parametrize(("source", "expected"), [
    ('export const L={b:"2",c:"3"};L.b="9";', {("L",): {("c",): "3"}}),
    ('export let L="1";L="2";', {}),
    ('export const L={b:"2"};Object.assign(L,q);', {}),
    ('export const L={b:"2"};', {("L",): {("b",): "2"}}),
])
def test_an_exported_declaration_that_is_written_later(
    source: str, expected: dict[tuple[str, ...], dict[tuple[str, ...], str]],
) -> None:
    exports = _index(source, "esprima").modules.get(_FILE, {})
    assert {
        path: {leaf: value.value for leaf, value in export.leaves.items()} for path, export in exports.items()
    } == expected
