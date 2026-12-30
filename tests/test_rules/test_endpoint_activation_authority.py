"""Reflective activation exposure must follow lexical authority and live aliases."""
from __future__ import annotations

import hashlib
import json
import shutil
import subprocess

import pytest

from bundleInspector.config import Config
from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.rules.base import AnalysisContext
from bundleInspector.rules.detectors import endpoints as endpoint_module
from bundleInspector.rules.engine import RuleEngine

_CASES = {
    "strict-script": "'use strict';const send=fetch;function run(o){opaque();send(o.url);send('/api/control')}run({url:'/api/before'});",
    "strict-script-astral-prefix": "/* 🚀 */'use strict';const send=fetch;function run(o){opaque();send(o.url);send('/api/control')}run({url:'/api/before'});",
    "strict-outer": "const send=fetch;function outer(){'use strict';function run(o){opaque();send(o.url);send('/api/control')}run({url:'/api/before'})}outer();",
    "strict-class-method": "const send=fetch;class C{run(o){opaque();send(o.url);send('/api/control')}}new C().run({url:'/api/before'});",
    "strict-class-static": "const send=fetch;class C{static run(o){opaque();send(o.url);send('/api/control')}}C.run({url:'/api/before'});",
    "strict-class-constructor": "const send=fetch;class C{constructor(o){opaque();send(o.url);send('/api/control')}}new C({url:'/api/before'});",
    "strict-class-nested": "const send=fetch;class C{run(){function inner(o){opaque();send(o.url);send('/api/control')}inner({url:'/api/before'})}}new C().run();",
    "sloppy-from-strict-caller": "const send=fetch;function run(o){opaque();send(o.url);send('/api/control')}function strictCaller(){'use strict';run({url:'/api/before'})}strictCaller();",
    "escaped-script-directive": "'use\\x20strict';const send=fetch;function run(o){opaque();send(o.url);send('/api/control')}run({url:'/api/before'});",
    "parenthesized-script-directive": "('use strict');const send=fetch;function run(o){opaque();send(o.url);send('/api/control')}run({url:'/api/before'});",
    "reentry-scalar": "const send=fetch;let url='/api/before';function run(again){if(again){url='/api/after';return}opaque();send(url);send('/api/control')}run(false);",
    "reentry-callable": "const send=fetch;let request=send;function run(again){if(again){request=()=>0;return}opaque();request('/api/before');send('/api/control')}run(false);",
    "reentry-heap": "const send=fetch,box={url:'/api/before'};function run(again){if(again){box.url='/api/after';return}opaque();send(box.url);send('/api/control')}run(false);",
    "reentry-local-closure": "const send=fetch;function outer(){let url='/api/before';function run(again){if(again){url='/api/after';return}opaque();send(url);send('/api/control')}run(false)}outer();",
    "reentry-readonly-heap": "const send=fetch;function outer(){const box={url:'/api/before'};function run(again){if(again){box.url='/api/after';return}opaque();send(box.url);send('/api/control')}run(false)}outer();",
    "join-scalar-control": "const send=fetch;function run(o){let n;if(flag)n=1;else n=2;opaque();send('/api/control')}run({});",
    "join-scalar-live-heap": "const send=fetch,box={url:'/api/before'};function run(o){let n;if(flag)n=1;else n=2;opaque();send(o.url);send('/api/control')}run(box);",
    "join-scalar-strong-overwrite": "const send=fetch,box={url:'/api/before'};function run(o){let n;if(flag)n=1;else n=2;opaque();o={url:'/api/after'};send(o.url);send('/api/control')}run(box);",
    "join-extra-argument": "const send=fetch,box={url:'/api/before'};function run(){let n;if(flag)n=1;else n=2;opaque();send(box.url);send('/api/control')}run(box);",
    "join-shared-arguments": "const send=fetch,box={url:'/api/before'};function run(o,p){let n;if(flag)n=1;else n=2;opaque();send(p.url);send('/api/control')}run(box,box);",
    "join-return-alias": "const send=fetch,box={url:'/api/before'};function run(o){function pick(){let n;if(flag)n=1;else n=2;return o}const alias=pick();opaque();send(alias.url);send('/api/control')}run(box);",
    "join-alias-swap": "const send=fetch,a={url:'/api/before'},b={url:'/api/before'};function run(o){let alias=a;if(flag)alias=b;opaque();send(alias.url);send('/api/control')}run(a);",
    "symbolic-parameter": "const send=fetch;function run(o){opaque();send('/api/control')}run(unknownValue);",
    "strict-reentry-blocked": "'use strict';const send=fetch;let url='/api/before';function run(again){if(again){url='/api/after';return}opaque();send(url);send('/api/control')}run(false);",
}

_EXACT = {
    name: {"/api/before", "/api/control"}
    for name in _CASES if name.startswith("strict-")
}
_EXACT.update({
    name: {"/api/control"}
    for name in _CASES if name not in _EXACT
})
_EXACT["join-scalar-strong-overwrite"].add("/api/after")


@pytest.fixture(scope="module")
def oracle():
    executable = shutil.which("node")
    if executable is None:
        pytest.skip("Node is required for the authored activation oracle")
    script = r"""
const vm=require('node:vm'),fs=require('node:fs'),out={};
for(const [name,source] of Object.entries(JSON.parse(fs.readFileSync(0,'utf8')))){
 out[name]=[];
 for(const flag of [false,true]){
  const calls=[],sandbox={flag,unknownValue:flag?null:7,fetch:x=>calls.push(String(x))};
  let entered=false;
  sandbox.opaque=function opaque(){
   const caller=sandbox.opaque.caller;
   if(!caller||entered)return;
   entered=true;
   if(name.includes('reentry-'))caller(true);
   else {
    const argument=caller.arguments[0];
    if(argument&&typeof argument==='object')argument.url='/api/after';
   }
  };
  sandbox.window=sandbox;sandbox.self=sandbox;
  vm.runInNewContext(source,sandbox,{timeout:1000});
  out[name].push(calls);
 }
}
process.stdout.write(JSON.stringify(out));
"""
    result = subprocess.run([executable, "-e", script], input=json.dumps(_CASES), text=True,
                            capture_output=True, check=True, timeout=15)
    return json.loads(result.stdout)


@pytest.fixture(scope="module")
def results():
    output = {}
    for name, source in _CASES.items():
        parsed = parse_js(source)
        assert parsed.success and not parsed.partial and parsed.ast is not None
        ir = build_ir(parsed.ast, name + ".js", hashlib.sha256(source.encode()).hexdigest())
        context = AnalysisContext(ir.file_url, ir.file_hash, source)
        engine = RuleEngine(Config().rules)
        engine.register_defaults()
        findings = engine.analyze(ir, context)
        output[name] = (
            {(row.extracted_value, row.confidence.value) for row in findings if row.value_type == "api_endpoint"},
            context.metadata.get("analysis_incomplete", []),
        )
    return output


@pytest.mark.parametrize("name", _CASES)
def test_reflective_activation_cannot_publish_stale_high(name, oracle, results):
    actual, incomplete = results[name]
    for calls in oracle[name]:
        assert {value for value, confidence in actual if confidence == "high"} <= set(calls), (
            name, calls, actual, incomplete,
        )


@pytest.mark.parametrize("name", _CASES)
def test_activation_keeps_unaffected_exact_endpoints(name, oracle, results):
    actual, incomplete = results[name]
    expected = _EXACT[name]
    assert all(expected <= set(calls) for calls in oracle[name]), (name, oracle[name])
    assert expected <= {value for value, confidence in actual if confidence == "high"}, (
        name, expected, actual, incomplete,
    )


@pytest.mark.parametrize("cycle_kind", ["list", "dict"])
def test_lexical_strict_index_rejects_cyclic_source_graphs(cycle_kind):
    source = "'use strict';function run(){}"
    parsed = parse_js(source)
    assert parsed.success and parsed.ast is not None
    program = parsed.ast
    if cycle_kind == "list":
        program["body"].append(program["body"])
    else:
        program["cycle"] = program
    assert endpoint_module.EndpointDetector()._flow_activation_strict_functions(program, source) == {}


def test_lexical_strict_index_abandons_incomplete_bounded_walk(monkeypatch):
    source = "'use strict';function run(){}"
    parsed = parse_js(source)
    assert parsed.success and parsed.ast is not None
    monkeypatch.setattr(endpoint_module, "_MAX_CALLABLE_SUMMARY_STEPS", 3)
    assert endpoint_module.EndpointDetector()._flow_activation_strict_functions(parsed.ast, source) == {}


@pytest.mark.parametrize("state", [
    {"implicit_retained_values": ()},
    {"implicit_retained_values": [None]},
    {"implicit_retained_values_truncated": True},
    {"implicit_retained_alias_join_uncertain": True},
])
def test_unresolved_retained_hooks_cannot_be_treated_as_an_empty_graph(state):
    with pytest.raises(endpoint_module._FlowExposureUnresolved) as caught:
        endpoint_module.EndpointDetector()._flow_implicit_retained_values(state)
    assert type(caught.value) is endpoint_module._FlowExposureUnresolved


def test_retained_hook_capacity_uses_the_existing_exposure_budget():
    detector = endpoint_module.EndpointDetector()
    state = {"implicit_retained_values": [detector._flow_unknown()] * (
        endpoint_module._MAX_ESCAPED_CALLBACK_BINDINGS + 1
    )}
    with pytest.raises(endpoint_module._FlowExposureGraphLimit):
        detector._flow_implicit_retained_values(state)


def test_opaque_retained_cycle_still_reaches_the_original_heap_once():
    detector = endpoint_module.EndpointDetector()
    child = detector._flow_static_object(
        {"type": "ObjectExpression", "properties": []},
        evaluated_property_bindings={"url": detector._flow_static_string("/api/before")},
    )
    root = detector._flow_binding("unknown", state={"implicit_retained_values": []})
    root["state"]["implicit_retained_values"].extend([root, child, child])
    env = [detector._flow_lexical_scope_frame("program", {"alias": child})]
    retained = detector._flow_invalidate_exposed_values(
        [root], env, {}, depth=0, collect_only=True, require_supported_heap=True,
    )
    assert retained is not None
    assert sum(value is child for value in retained) == 1
    assert child is env[0]["alias"]


def test_independent_binding_join_does_not_silently_discard_retained_hooks():
    detector = endpoint_module.EndpointDetector()
    left = detector._flow_binding("unknown", state={
        "implicit_retained_values": [detector._flow_static_string("known-edge")],
    })
    joined = detector._flow_join_binding(left, detector._flow_unknown(), {})
    with pytest.raises(endpoint_module._FlowExposureUnresolved):
        detector._flow_implicit_retained_values(joined["state"])


_BIGINT_REFLECTIVE_CASES = {
    "base": "let side=0;let box={n:1n};function base(){if(globalThis.pick){side=1;throw 0}side=2;return box}try{base().n++ + 1;fetch('/dead')}catch{fetch('/side/'+side)}",
    "key": "let side=0;let box={n:1n};function key(){if(globalThis.pick){side=1;throw 0}side=2;return 'n'}try{box[key()]++ + 1;fetch('/dead')}catch{fetch('/side/'+side)}",
    "complement": "let side=0;function rhs(){if(globalThis.pick){side=1;throw 0}side=2;return 1n}try{~rhs();fetch('/normal')}catch{fetch('/side/'+side)}",
    "addition": "let side=0;function rhs(){if(globalThis.pick){side=1;throw 0}side=2;return 1n}try{(~rhs())+1;fetch('/normal')}catch{fetch('/side/'+side)}",
}


@pytest.fixture(scope="module")
def bigint_reflective_oracle():
    node = shutil.which("node")
    if node is None:
        pytest.skip("Node is required for the authored reflective getter oracle")
    script = r"""
// Not in a `vm` context: Node 24 loses an exception that a getter of its global object throws.
const fs=require('node:fs'),results={};
for(const [name,source] of Object.entries(JSON.parse(fs.readFileSync(0,'utf8')))){
 const calls=[],callers=[];let entered=false;
 Object.defineProperty(globalThis,'pick',{configurable:true,get:function pickGet(){
  if(entered)return false;
  entered=true;
  const active=pickGet.caller;callers.push(active&&active.name);
  active();throw 0;
 }});
 new Function('fetch',source)(x=>calls.push(x));results[name]={calls,callers};
}
process.stdout.write(JSON.stringify(results));
"""
    completed = subprocess.run(
        [node, "-e", script], input=json.dumps(_BIGINT_REFLECTIVE_CASES),
        text=True, capture_output=True, check=True, timeout=15,
    )
    return json.loads(completed.stdout)


@pytest.mark.parametrize("name", _BIGINT_REFLECTIVE_CASES)
def test_original_sloppy_numeric_helpers_keep_reflective_uncertainty_and_fixed_controls(
    name, bigint_reflective_oracle,
):
    # A getter can reenter the numeric helper, then throw before its outer
    # assignment. The catch cannot assume that side still has its initial 0.
    observed = bigint_reflective_oracle[name]
    assert observed["calls"] == ["/side/2"]
    assert observed["callers"] == [name if name in {"base", "key"} else "rhs"]
    source = _BIGINT_REFLECTIVE_CASES[name]
    for preserve_callee in (False, True):
        candidate = source
        if preserve_callee:
            candidate = "const send=fetch;" + source.replace("fetch(", "send(") + "send('/api/control');"
        parsed = parse_js(candidate)
        assert parsed.success and parsed.ast is not None
        context = AnalysisContext(name + ".js", "reflective-numeric", candidate)
        engine = RuleEngine(Config().rules)
        engine.register_defaults()
        rows = engine.analyze(build_ir(parsed.ast, context.file_url, context.file_hash), context)
        exact = {
            row.extracted_value for row in rows
            if row.value_type == "api_endpoint" and row.confidence.value == "high"
        }
        assert "/side/0" not in exact
        assert any(
            event.get("reason") == "scalar_write_value_unresolved"
            for event in context.metadata.get("analysis_incomplete", [])
        )
        if preserve_callee:
            assert "/api/control" in exact
