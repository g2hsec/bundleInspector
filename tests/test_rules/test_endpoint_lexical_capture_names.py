"""Closure metadata distinguishes free cells from each function's own bindings."""

from __future__ import annotations

import copy
import json
import shutil
import subprocess

import pytest

from bundleInspector.config import Config
from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.rules.base import AnalysisContext
from bundleInspector.rules.detectors import endpoints as endpoint_module
from bundleInspector.rules.detectors.endpoints import EndpointDetector
from bundleInspector.rules.engine import RuleEngine


def _projected_factory(inner):
    return (
        "const send=fetch;const factory=(function(){let flag=true;return function(){"
        f"return flag?{inner}:function(){{}};}};}})();"
        "function work(){'use strict';const action=factory();opaque(action);send('/api/control');}work();"
    )


_PROJECTION_CASES = {
    "own-var": _projected_factory("function(){var local=1;return local;}"),
    "hoisted-var": _projected_factory("function(){if(true){var local=1;}return local;}"),
    "own-parameter": _projected_factory("function(local){return local;}"),
    "destructured-parameter": _projected_factory("function({value:local=1}={}){return local;}"),
    "normal-arguments": _projected_factory("function(){return arguments[0];}"),
    "expression-self-name": _projected_factory("function named(){return named;}"),
    "constant-control": _projected_factory("function(){return 1;}"),
    "explicit-global-arguments": (
        "const send=fetch,arguments='/api/control';"
        "opaque(()=>arguments);send(arguments);"
    ),
    "explicit-retained-arguments": (
        "const send=fetch;function make(){const arguments='/api/control';"
        "return ()=>arguments;}const action=make();opaque(action);send('/api/control');"
    ),
    "explicit-parameter-arguments": (
        "const send=fetch;function work(arguments){opaque(()=>arguments);"
        "send('/api/control');}work('value');"
    ),
    "explicit-parameter-var-arguments": (
        "const send=fetch;function work(arguments){var arguments;opaque(()=>arguments);"
        "send('/api/control');}work('value');"
    ),
    "explicit-initialized-var-arguments": (
        "const send=fetch;function make(){var arguments='/api/control';"
        "return ()=>arguments;}const action=make();opaque(action);send('/api/control');"
    ),
}

# Keep the original sloppy fixtures too. Caller reflection can reenter work,
# reach the factory callable, and expose its real retired mutable flag cell.
# That is separate from mistakenly recording the returned function's own names.
_SLOPPY_PROJECTION_CASES = {
    "sloppy-" + name: source.replace("function work(){'use strict';", "function work(){")
    for name, source in _PROJECTION_CASES.items()
    if "function work(){'use strict';" in source
}

_HEAP_CASES = {
    "returned-mutable-parameter": (
        "const send=fetch,box={url:'/api/before'};"
        "function make(o){return function(){var local=1;o.url='/api/after'}}"
        "const action=make(box);function work(){opaque(action);send(box.url)}work();"
    ),
    "active-retired-parameter": (
        "const send=fetch,box={url:'/api/before'};"
        "function make(o){return function action(){var local=1;"
        "opaque(function(){var local=2;o.url='/api/after'});};}"
        "make(box)();send(box.url);"
    ),
    "registered-retired-parameter": (
        "const send=fetch,box={url:'/api/before'};"
        "function make(o){return function(){var local=1;o.url='/api/after'}}"
        "const action=make(box);document.addEventListener('x',action);"
        "function work(){opaque();send(box.url)}work();"
    ),
    "active-listener-retired-parameter": (
        "const send=fetch,box={url:'/api/before'};"
        "function make(o){return function(){var local=1;"
        "document.addEventListener('x',()=>{o.url='/api/after'});opaque();};}"
        "make(box)();send(box.url);"
    ),
    "default-captures-before-body-var": (
        "const send=fetch,box={url:'/api/before'};"
        "function callback(run=()=>{box.url='/api/after'}){var box;run();}"
        "opaque(callback);send(box.url);"
    ),
    "nested-arrow-arguments": (
        "const send=fetch,box={url:'/api/before'};"
        "function make(){return ()=>{arguments[0].url='/api/after'}}"
        "const action=make(box);opaque(action);send(box.url);"
    ),
    "implicit-arguments-shadows-outer-name": (
        "const send=fetch,box={url:'/api/before'},other={url:'/api/other'},arguments=[other];"
        "function make(){return ()=>{arguments[0].url='/api/after'}}"
        "const action=make(box);opaque(action);send(box.url);"
    ),
    "implicit-arguments-nested-active-barrier": (
        "const send=fetch,box={url:'/api/before'},other={url:'/api/other'},arguments=[other];"
        "function make(){return ()=>{opaque(()=>arguments[0].url='/api/after')}}"
        "make(box)();send(box.url);"
    ),
    "implicit-arguments-direct-active-barrier": (
        "const send=fetch,box={url:'/api/before'},other={url:'/api/other'},arguments=[other];"
        "function make(){return ()=>{arguments[0].url='/api/after'}}"
        "make(box)();send(box.url);"
    ),
    "implicit-arguments-survives-var": (
        "const send=fetch,box={url:'/api/before'},other={url:'/api/other'},arguments=[other];"
        "function make(){var arguments;return ()=>{arguments[0].url='/api/after'}}"
        "const action=make(box);opaque(action);send(box.url);"
    ),
    "implicit-arguments-shadows-expression-self-name": (
        "const send=fetch,box={url:'/api/before'};"
        "const make=function arguments(){return ()=>{arguments[0].url='/api/after'}};"
        "const action=make(box);opaque(action);send(box.url);"
    ),
    "generator-implicit-arguments-shadows-outer-name": (
        "const send=fetch,box={url:'/api/before'},other={url:'/api/other'},arguments=[other];"
        "function* make(){yield ()=>{arguments[0].url='/api/after'}}"
        "const action=make(box).next().value;opaque(action);send(box.url);"
    ),
    "parameter-default-arguments-survives-body-shadow": (
        "const send=fetch,box={url:'/api/before'};"
        "function make(value,read=()=>arguments[0]){"
        "const arguments=[{url:'/api/other'}];return ()=>{read().url='/api/after'}}"
        "const action=make(box);opaque(action);send(box.url);"
    ),
}


@pytest.fixture(scope="module")
def oracle():
    executable = shutil.which("node")
    if executable is None:
        pytest.skip("Node is required for the authored lexical capture oracle")
    script = r"""
const vm=require('node:vm'),fs=require('node:fs'),out={};
for(const [name,source] of Object.entries(JSON.parse(fs.readFileSync(0,'utf8')))){
  const calls=[],listeners=[];
  const sandbox={fetch:value=>calls.push(String(value)),
    document:{addEventListener:(type,callback)=>listeners.push(callback)},
    opaque:fn=>{if(typeof fn==='function')return fn();for(const cb of listeners)cb();}};
  sandbox.window=sandbox;sandbox.self=sandbox;sandbox.document.defaultView=sandbox;
  vm.runInNewContext(source,sandbox,{timeout:1000});out[name]=calls;
}
process.stdout.write(JSON.stringify(out));
"""
    result = subprocess.run(
        [executable, "-e", script], input=json.dumps({
            **_PROJECTION_CASES, **_SLOPPY_PROJECTION_CASES, **_HEAP_CASES,
        }),
        text=True, capture_output=True, check=True, timeout=15,
    )
    return json.loads(result.stdout)


def _analyze(source, whole_engine):
    parsed = parse_js(source)
    assert parsed.success and not parsed.partial and parsed.ast is not None
    ir = build_ir(parsed.ast, "lexical-capture-names.js", "lexical-capture-names")
    context = AnalysisContext(ir.file_url, ir.file_hash, source)
    if whole_engine:
        engine = RuleEngine(Config().rules)
        engine.register_defaults()
        findings = engine.analyze(ir, context)
    else:
        findings = list(EndpointDetector().match(ir, context))
    return {(row.extracted_value, row.confidence.value) for row in findings
            if row.value_type == "api_endpoint"}, context.metadata


@pytest.mark.parametrize("whole_engine", [False, True])
@pytest.mark.parametrize("name", _PROJECTION_CASES)
def test_projected_closure_own_names_do_not_become_outer_capture_cells(name, whole_engine, oracle):
    assert oracle[name] == ["/api/control"]
    actual, metadata = _analyze(_PROJECTION_CASES[name], whole_engine)
    assert actual == {("/api/control", "high")}
    assert "exposed_callable_capture_unresolved" not in {
        row.get("reason") for row in metadata.get("analysis_incomplete", [])
    }


@pytest.mark.parametrize("whole_engine", [False, True])
@pytest.mark.parametrize("name", _SLOPPY_PROJECTION_CASES)
def test_original_sloppy_projection_preserves_control_and_reports_retired_capture(
    name, whole_engine, oracle,
):
    assert oracle[name] == ["/api/control"]
    actual, metadata = _analyze(_SLOPPY_PROJECTION_CASES[name], whole_engine)
    assert actual == {("/api/control", "high")}
    incomplete = metadata.get("analysis_incomplete", [])
    assert {row.get("reason") for row in incomplete} == {
        "exposed_callable_capture_unresolved", "prior_exposure_unresolved",
    }
    assert all(row.get("partial_results") is True for row in incomplete)


@pytest.mark.parametrize("whole_engine", [False, True])
@pytest.mark.parametrize("name", _HEAP_CASES)
def test_capture_filter_never_restores_stale_heap_authority(name, whole_engine, oracle):
    assert oracle[name] == ["/api/after"]
    actual, _metadata = _analyze(_HEAP_CASES[name], whole_engine)
    assert ("/api/before", "high") not in actual


def _function(source):
    parsed = parse_js(source)
    assert parsed.success and not parsed.partial and parsed.ast is not None
    statement = parsed.ast["body"][0]
    if statement["type"] == "VariableDeclaration":
        return statement["declarations"][0]["init"]
    return statement


_METADATA_CASES = [
    ("function f(){var local=1;return local;}", set()),
    ("function f(){if(flag){var local=outside;}return local;}", {"flag", "outside"}),
    ("function f(local){return local;}", set()),
    ("function f(){return arguments[0];}", set()),
    ("const f=()=>arguments[0];", {"arguments"}),
    ("function f(){return()=>arguments[0];}", set()),
    ("const f=()=>function(){return arguments[0]};", set()),
    ("const f=function self(value=self){return()=>self;};", set()),
    ("function f(){return f;}", {"f"}),
    ("function f(){function local(){return local;}return local;}", set()),
    ("function f(a=()=>outer){var outer;return a;}", {"outer"}),
    ("function f(a=helper){function helper(){}return a;}", {"helper"}),
    ("function f(a=b,b=1){return a;}", set()),
    ("function f({[key]:value=fallback},[x=next]){return value+x;}", {"key", "fallback", "next"}),
    ("function f(){return()=>outside;}", {"outside"}),
    ("function f(){return function(outside){return outside;};}", set()),
    ("function f(){function nested(){var outside=1;return outside;}return outside;}", {"outside"}),
    ("function f(){({[key]:target=fallback}=source);target++;}", {"key", "target", "fallback", "source"}),
    ("function f(){var {[key]:local=fallback}=source;return local;}", {"key", "fallback", "source"}),
    ("function f(){return {plain:outside,[key]:other};}", {"outside", "key", "other"}),
    ("function f(){return object.plain+object[key];}", {"object", "key"}),
    ("function f(){label:for(;;){break label;}}", set()),
    ("function f(){class Local{static{var outside=1;}}return outside;}", {"outside"}),
]


@pytest.mark.parametrize(("source", "expected"), _METADATA_CASES)
def test_capture_names_follow_function_context_and_parameter_phase(source, expected):
    assert EndpointDetector()._flow_bounded_capture_names(_function(source)) == frozenset(expected)


@pytest.mark.parametrize("source", [
    "function f(){if(flag){let outside=1;use(outside);}return outside;}",
    "function f(){try{throw 0;}catch(outside){use(outside);}return outside;}",
    "function f(){class Local{method(){var outside=1;return outside;}}return outside;}",
])
def test_uncertain_lexical_scopes_cannot_globally_hide_an_outer_reference(source):
    names = EndpointDetector()._flow_bounded_capture_names(_function(source))
    assert names is not None and "outside" in names


@pytest.mark.parametrize("source", [
    "function f(){with(object){outside;}}",
    "function f(){eval(code);}",
    "function f(){return()=>eval(code);}",
])
def test_dynamic_scope_capture_proof_is_incomplete(source):
    assert EndpointDetector()._flow_bounded_capture_names(_function(source)) is None


@pytest.mark.parametrize("malformation", ["cycle", "parameter", "body", "identifier"])
def test_malformed_capture_syntax_fails_closed(malformation):
    node = copy.deepcopy(_function("function f(value){return value;}"))
    if malformation == "cycle":
        node["body"]["body"].append(node)
    elif malformation == "parameter":
        node["params"] = [None]
    elif malformation == "body":
        node["body"] = "missing"
    else:
        node["params"][0]["name"] = []
    assert EndpointDetector()._flow_bounded_capture_names(node) is None


def test_capture_budget_includes_non_identifier_prepass_work(monkeypatch):
    node = _function("function f(){" + "0;" * 50 + "}")
    monkeypatch.setattr(endpoint_module, "_MAX_FLOW_INDEXED_STATE_ENTRIES", 32)
    assert EndpointDetector()._flow_bounded_capture_names(node) is None


@pytest.mark.parametrize("decorators", [
    [{"type": "Decorator", "expression": {"type": "Identifier", "name": "outside"}}],
    None,
    "missing",
])
def test_unmodeled_decorator_execution_cannot_hide_outer_captures(decorators):
    node = _function("function f(){return class Local{};}")
    node["body"]["body"][0]["argument"]["decorators"] = decorators
    assert EndpointDetector()._flow_bounded_capture_names(node) is None
