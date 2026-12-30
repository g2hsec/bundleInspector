"""``var x;`` stores nothing and a second ``var x = ...`` is an ordinary assignment.

A redeclared name is neither `undefined` nor a reason to call the code after it unreachable, and a
parameter redeclared in the body keeps its argument. The expected requests are the ones Node sends.
"""

from __future__ import annotations

import pytest

from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.rules.base import AnalysisContext, RuleResult
from bundleInspector.rules.detectors.endpoints import EndpointDetector
from bundleInspector.storage.models import Confidence
from tests.fixtures.node_requests import requests_in_node
from tests.fixtures.wpa_lane_support import analyze


def _rows(source: str) -> list[RuleResult]:
    results, _context = analyze(source, file_url="https://app.example/a.js")
    return [item for item in results if item.value_type == "api_endpoint"]


def _requests(source: str) -> list[tuple[str, str]]:
    return [(item.metadata["method"], item.extracted_value) for item in _rows(source)]


# Requests after a call of a redeclared name.
KEPT = [
    ('var g=init;var g=other;g();fetch("/api/after");axios.post("/api/pay",{a:1});',
     [("GET", "/api/after"), ("POST", "/api/pay")]),
    ('(function(){if(a){var r=x();r.go()}else{var r=y();r.go()}fetch("/api/after",{method:"POST",body:"x"})})();',
     [("POST", "/api/after")]),
    ('async function a(){var r=await x();use(r.ok);var r=await y();use(r.ok);await fetch("/api/in")}a();',
     [("GET", "/api/in")]),
    ('var App={load:function(){var self=this;self.a();if(z){var self=App;self.b()}fetch("/api/load")},'
     'a:function(){},b:function(){}};App.load();', [("GET", "/api/load")]),
    ('(function(){var g=init();g.a();var g=other();g.b();fetch("/api/in")})();(function(){fetch("/api/other")})();',
     [("GET", "/api/in"), ("GET", "/api/other")]),
    ('function a(){var r=x();r.go();var r=y();r.go();fetch("/api/in")}function b(){fetch("/api/b")}a();b();',
     [("GET", "/api/in"), ("GET", "/api/b")]),
]

# `var x;` keeps the value the name already has.
VALUES = [
    ('var f=fetch;var f;f("/api/x");', [("GET", "/api/x")]),
    ('var api=axios.create({baseURL:"https://a.example"});var api;api.get("/x");', [("GET", "https://a.example/x")]),
    ('var api;var api=axios.create({baseURL:"https://a.example"});api.get("/x");', [("GET", "https://a.example/x")]),
    ('var base="/api";var base;fetch(base+"/x");', [("GET", "/api/x")]),
    ('var base="/api";var base="/v2";fetch(base+"/x");', [("GET", "/v2/x")]),
    ('function f(u){return fetch(u)}var f;f("/api/x");', [("GET", "/api/x")]),
    ('var f=fetch;for(;;){var f;f("/api/x");break}', [("GET", "/api/x")]),
    ('var u="/api/x";try{throw 1}catch(e){var u;fetch(u)}', [("GET", "/api/x")]),
    ('var u="/api/x";{var u;fetch(u)}', [("GET", "/api/x")]),
]

# A parameter redeclared in the body starts with its argument.
PARAMETERS = [
    ('function run(arg){var arg;fetch(arg+"/x")}run("/api");', [("GET", "/api/x")]),
    ('function run(arg){fetch(arg+"/x");var arg}run("/api");', [("GET", "/api/x")]),
    ('function run(arg){var arg=arg||"/d";fetch(arg+"/x")}run("/api");', [("GET", "/api/x")]),
    ('function run(arg){if(0){var arg="/z"}fetch(arg+"/x")}run("/api");', [("GET", "/api/x")]),
    ('function run({arg}){var arg;fetch(arg+"/x")}run({arg:"/api"});', [("GET", "/api/x")]),
    ('function run(arg="/api"){var arg;fetch(arg+"/x")}run();', [("GET", "/api/x")]),
    ('var run=function(arg){var arg;fetch(arg+"/x")};run("/api");', [("GET", "/api/x")]),
    ('(function(w){var w;w("/api/x")})(fetch);', [("GET", "/api/x")]),
    ('function*g(arg){var arg;yield fetch(arg+"/x")}for(const r of g("/api"));', [("GET", "/api/x")]),
]


@pytest.mark.parametrize(("source", "expected"), [*KEPT, *VALUES, *PARAMETERS])
def test_the_requests_node_sends_are_reported(source: str, expected: list[tuple[str, str]]) -> None:
    assert _requests(source) == expected


def test_the_expected_requests_are_the_ones_node_sends() -> None:
    cases = [*KEPT, *VALUES, *PARAMETERS]
    observed = requests_in_node([source for source, _ in cases])
    assert [[(method, url) for method, url, _ in rows] for rows in observed] == [rows for _, rows in cases]


def test_a_redeclared_config_keeps_its_header() -> None:
    (row,) = _rows('var h={"X-A":"1"};var h;fetch("/api/x",{headers:h});')
    headers = row.metadata["request_reconstruction"]["headers"]
    assert [(item["name"], item["value"]) for item in headers] == [("X-A", "1")]
    assert row.confidence is Confidence.HIGH


@pytest.mark.parametrize(
    ("source", "expected"),
    [
        # The name is `undefined` when it is called: nothing after the call runs.
        ('!function(){var f;f();fetch("/api/x")}();', []),
        ('(function f(){var f;f();fetch("/api/x")})();', []),
        # An inner `var` is another binding.
        ('var u="/api/x";function g(){var u;return u}g();fetch(u);', [("GET", "/api/x")]),
        # The loop variable is written by each pass, whatever an earlier declaration holds.
        ('var x="/a";for(var x of ["/api/x"]){}fetch(x);', [("GET", "/api/x")]),
    ],
)
def test_other_bindings_of_the_name_are_not_mixed_up(source: str, expected: list[tuple[str, str]]) -> None:
    assert _requests(source) == expected
    assert [(method, url) for method, url, _ in requests_in_node([source])[0]] == expected


def test_a_var_declared_by_eval_never_reads_as_undefined() -> None:
    # The value is given up at the `eval`, the request is not.
    assert _requests('var u="/api/x";eval("var u;");fetch(u);') == [("GET", "${dynamic}")]


def test_an_unknown_loop_value_does_not_become_the_earlier_value() -> None:
    assert _requests('var x="/a";for(var x of list){}fetch(x);') != [("GET", "/a")]


def test_a_module_var_named_like_a_global_still_shadows_it() -> None:
    source = 'var fetch;export const load=()=>fetch("/api/x");'
    parsed = parse_js(source)
    assert parsed.success and parsed.ast is not None
    context = AnalysisContext(file_url="https://app.example/a.mjs", file_hash="h", source_content=source)
    results = EndpointDetector().match(build_ir(parsed.ast, context.file_url, "h"), context)
    assert [item for item in results if item.value_type == "api_endpoint"] == []


@pytest.mark.parametrize("prefix", ["", '"use strict";'])
@pytest.mark.parametrize("suffix", ["", "export {};"])
def test_scripts_modules_and_strict_code_agree(prefix: str, suffix: str) -> None:
    source = f'{prefix}var g=init;var g=other;g();var b="/api";var b;fetch(b+"/x");{suffix}'
    assert _requests(source) == [("GET", "/api/x")]
