"""Unresolved exposure preserves prior calls and revokes continuation authority."""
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
from bundleInspector.rules.detectors.endpoints import EndpointDetector
from bundleInspector.rules.engine import RuleEngine
from tests.fixtures.wpa_lane_support import authenticated

_PREFIX = "class C{}const send=fetch;"
_CASES = {
    "prefix-and-later-fixed": (
        _PREFIX + "send('/api/prefix');function run(o){opaque();send('/api/inside')}"
        "run(new C());send('/api/suffix');",
        {"/api/prefix", "/api/inside", "/api/suffix"},
    ),
    "completed-call-in-failed-sequence": (
        _PREFIX + "function run(o){send('/api/prefix'),opaque();send('/api/suffix')}run(new C());",
        {"/api/prefix", "/api/suffix"},
    ),
    "fresh-sibling-after-recovery": (
        _PREFIX + "function run(o){opaque();const sibling=()=>send('/api/sibling');"
        "sibling();send('/api/control')}run(new C());",
        {"/api/sibling", "/api/control"},
    ),
    "definite-scalar-overwrite": (
        _PREFIX + "function run(o){let url='/api/before';opaque();url='/api/after';"
        "send(url);send('/api/control')}run(new C());",
        {"/api/after", "/api/control"},
    ),
    "definite-heap-overwrite": (
        _PREFIX + "function run(o){opaque();o={url:'/api/after'};send(o.url);"
        "send('/api/control')}run(new C());",
        {"/api/after", "/api/control"},
    ),
    "return-does-not-fall-through": (
        _PREFIX + "send('/api/prefix');function run(o){return opaque();send('/api/unreachable')}"
        "run(new C());send('/api/suffix');",
        {"/api/prefix", "/api/suffix"},
    ),
    "throw-catch-finally": (
        _PREFIX + "function run(o){throw opaque();send('/api/unreachable')}"
        "try{run(new C())}catch(e){send('/api/caught')}finally{send('/api/finally')}send('/api/suffix');",
        {"/api/caught", "/api/finally", "/api/suffix"},
    ),
    "return-finally": (
        _PREFIX + "function run(o){try{return opaque()}finally{send('/api/finally')}}"
        "run(new C());send('/api/suffix');",
        {"/api/finally", "/api/suffix"},
    ),
    "break-stays-abrupt": (
        _PREFIX + "function run(o){while(true){opaque();break;send('/api/unreachable')}"
        "send('/api/after')}run(new C());",
        {"/api/after"},
    ),
    "continue-stays-abrupt": (
        _PREFIX + "function run(o){do{opaque();continue;send('/api/unreachable')}while(false);"
        "send('/api/after')}run(new C());",
        {"/api/after"},
    ),
    "argument-work-before-unresolved": (
        _PREFIX + "function run(o){send('/api/prefix');send('/api/argument-call',opaque());"
        "send('/api/suffix')}run(new C());",
        {"/api/prefix", "/api/suffix"},
    ),
    "mutable-scalar-listener": (
        _PREFIX + "let url='/api/before';document.addEventListener('tick',()=>{url='/api/after'});"
        "function run(o){opaque();send(url);send('/api/control')}run(new C());",
        {"/api/control"},
    ),
    "immutable-heap-listener": (
        _PREFIX + "const box={url:'/api/before'};document.addEventListener('tick',()=>{box.url='/api/after'});"
        "function run(o){opaque();send(box.url);send('/api/control')}run(new C());",
        {"/api/control"},
    ),
    "mutable-callee-listener": (
        _PREFIX + "let request=fetch;document.addEventListener('tick',()=>{request=()=>0});"
        "function run(o){opaque();request('/api/not-called');send('/api/control')}run(new C());",
        {"/api/control"},
    ),
    "global-native-listener": (
        _PREFIX + "document.addEventListener('tick',()=>{window.fetch=()=>0});"
        "function run(o){opaque();fetch('/api/not-called');send('/api/control')}run(new C());",
        {"/api/control"},
    ),
    "linked-caller-heap-listener": (
        _PREFIX + "function outer(){const box={url:'/api/before'};"
        "document.addEventListener('tick',()=>{box.url='/api/after'});"
        "function run(o){opaque();send('/api/inside')}run(new C());send(box.url);send('/api/control')}outer();",
        {"/api/inside", "/api/control"},
    ),
    "retired-capture-preserves-prefix": (
        "const send=fetch,box={url:'/api/before'};send('/api/prefix');"
        "function make(o){return function(){opaque(()=>{o.url='/api/after'});send('/api/inside')}}"
        "make(box)();send(box.url);send('/api/suffix');",
        {"/api/prefix", "/api/inside", "/api/suffix"},
    ),
    "immutable-primitive-survives": (
        _PREFIX + "const url='/api/constant';function run(o){opaque();send(url);send('/api/control')}run(new C());",
        {"/api/constant", "/api/control"},
    ),
    "unrelated-scalar-join": (
        "const send=fetch;send('/api/prefix');function run(o){let n;if(flag)n=1;else n=2;"
        "opaque();send('/api/control')}run({});send('/api/suffix');",
        {"/api/prefix", "/api/control", "/api/suffix"},
    ),
    "nested-immutable-heap-alias": (
        _PREFIX + "const box={child:{url:'/api/before'}},alias=box.child;"
        "document.addEventListener('tick',()=>{box.child.url='/api/after'});"
        "function run(o){opaque();send(alias.url);send('/api/control')}run(new C());",
        {"/api/control"},
    ),
    "enclosing-call-retains-argument": (
        _PREFIX + "const box={url:'/api/before'};"
        "document.addEventListener('tick',()=>{box.url='/api/after'});"
        "function run(o){opaque();send('/api/inside')}"
        "function consume(o,ignored){send(o.url);send('/api/control')}"
        "consume(box,run(new C()));send('/api/suffix');",
        {"/api/inside", "/api/suffix"},
    ),
    "enclosing-call-retains-callee": (
        _PREFIX + "const box={url:'/api/before'};"
        "document.addEventListener('tick',()=>{box.url='/api/after'});"
        "function run(o){opaque();send('/api/inside')}"
        "function consume(ignored){send(box.url);send('/api/control')}"
        "consume(run(new C()));send('/api/suffix');",
        {"/api/inside", "/api/suffix"},
    ),
    "second-opaque-keeps-revocation": (
        _PREFIX + "let url='/api/before';"
        "document.addEventListener('tick',()=>{url='/api/after'});"
        "function run(o){opaque()}run(new C());url='/api/reset';"
        "opaque();send(url);send('/api/control');",
        {"/api/control"},
    ),
    "initializer-failure-keeps-sibling": (
        _PREFIX + "function run(o){const value=opaque();send('/api/control')}run(new C());",
        {"/api/control"},
    ),
    "async-hoist-is-not-reinitialized": (
        _PREFIX + "document.addEventListener('tick',()=>{request=()=>0});"
        "function run(o){opaque()}run(new C());"
        "async function request(){send('/api/not-called')}request();send('/api/control');",
        {"/api/control"},
    ),
    "generator-hoist-is-not-reinitialized": (
        _PREFIX + "document.addEventListener('tick',()=>{request=()=>({next(){}})});"
        "function run(o){opaque()}run(new C());"
        "function* request(){send('/api/not-called')}request().next();send('/api/control');",
        {"/api/control"},
    ),
    "recovery-budget-preserves-only-prefix": (
        _PREFIX + "send('/api/prefix');const box={"
        + ",".join(f"p{i}:{{url:'/api/hidden{i}'}}" for i in range(32))
        + "};function run(o){opaque();send('/api/inside')}run(new C());send('/api/suffix');",
        {"/api/prefix"},
    ),
    "inline-abrupt-tail-does-not-return": (
        _PREFIX + "function run(o){return opaque(),(()=>{throw 1})();send('/api/never')}"
        "try{run(new C());send('/api/unreachable')}catch(e){send('/api/caught')}",
        {"/api/caught"},
    ),
    "inline-abrupt-tail-finally-overrides": (
        _PREFIX + "function run(o){return opaque(),(()=>{try{return 1}finally{throw 1}})()}"
        "try{run(new C());send('/api/unreachable')}catch(e){send('/api/caught')}",
        {"/api/caught"},
    ),
    "primitive-abrupt-tail-does-not-return": (
        _PREFIX + "function run(o){return opaque(),(1n+1)}"
        "try{run(new C());send('/api/unreachable')}catch(e){send('/api/caught')}",
        {"/api/caught"},
    ),
    "unary-abrupt-tail-does-not-return": (
        _PREFIX + "function run(o){return opaque(),(+(1n+1n))}"
        "try{run(new C());send('/api/unreachable')}catch(e){send('/api/caught')}",
        {"/api/caught"},
    ),
    "aborted-conditional-does-not-invent-branch": (
        _PREFIX + "function run(o){if(opaque()){send('/api/never')}send('/api/control')}run(new C());",
        {"/api/control"},
    ),
    "dormant-sibling-is-not-called": (
        _PREFIX + "function run(o){opaque()}run(new C());"
        "const dormant=()=>send('/api/never');send('/api/control');",
        {"/api/control"},
    ),
}


_RECOVERY_GRAPH_LIMIT_CASES = {
    "linked-caller-heap-listener", "nested-immutable-heap-alias",
    "enclosing-call-retains-argument", "enclosing-call-retains-callee",
}


def _compact_receiver_source(source):
    return source.replace("class C{}", "").replace("new C()", "{}")


def _analyze(name, source, whole_engine=True):
    parsed = parse_js(source)
    assert parsed.success and not parsed.partial and parsed.ast is not None
    digest = hashlib.sha256(source.encode()).hexdigest()
    ir = build_ir(parsed.ast, name + ".js", digest)
    context = AnalysisContext(ir.file_url, digest, source)
    if whole_engine:
        engine = RuleEngine(Config().rules)
        engine.register_defaults()
        findings = authenticated(engine.analyze(ir, context), context.source_content)
    else:
        findings = list(authenticated(EndpointDetector().match(ir, context), context.source_content))
    return {
        row.extracted_value for row in findings
        if row.value_type == "api_endpoint" and row.confidence.value == "high"
    }, context.metadata.get("analysis_incomplete", [])


@pytest.fixture(scope="module")
def oracle():
    executable = shutil.which("node")
    if executable is None:
        pytest.skip("Node is required for authored exposure recovery cases")
    script = r"""
const vm=require('node:vm'),fs=require('node:fs'),out={};
for(const [name,source] of Object.entries(JSON.parse(fs.readFileSync(0,'utf8')))){
 out[name]=[];
 for(const flag of [false,true]){
  const calls=[],listeners=[];
  const sandbox={flag,fetch:value=>calls.push(String(value)),
   document:{addEventListener(type,callback){listeners.push(callback)}},
   opaque:function opaque(value){
    if(typeof value==='function')value();
    for(const callback of [...listeners])callback();
   }};
  sandbox.window=sandbox;sandbox.self=sandbox;
  vm.runInNewContext(source,sandbox,{timeout:1000});
  out[name].push(calls);
 }
}
process.stdout.write(JSON.stringify(out));
"""
    sources = {name: case[0] for name, case in _CASES.items()}
    sources.update({name + "-compact": _compact_receiver_source(_CASES[name][0]) for name in _RECOVERY_GRAPH_LIMIT_CASES})
    result = subprocess.run(
        [executable, "-e", script],
        input=json.dumps(sources),
        text=True, capture_output=True, check=True, timeout=15,
    )
    return json.loads(result.stdout)


@pytest.fixture(scope="module", params=[False, True])
def results(request):
    return {name: _analyze(name, source, request.param) for name, (source, _) in _CASES.items()}


@pytest.mark.parametrize("name", _CASES)
def test_unresolved_statement_keeps_independent_exact_calls(name, oracle, results):
    exact, incomplete = results[name]
    expected = _CASES[name][1]
    assert all(expected <= set(calls) for calls in oracle[name])
    if name in _RECOVERY_GRAPH_LIMIT_CASES:
        assert exact == set()
        assert incomplete == [{
            "component": "endpoint_detector", "rule_id": "endpoint-detector",
            "phase": "http_provenance", "reason": reason,
            "partial_results": True, "limit": limit,
            "coverage_preserved": True,
        } for reason, limit in (
            ("dynamic_caller_arguments_unresolved", 0),
            ("partial_recovery_graph_budget_exhausted", 512),
        )]
    else:
        assert expected <= exact, (name, exact, incomplete)


@pytest.mark.parametrize("name", _CASES)
def test_unresolved_statement_never_reuses_stale_authority(name, oracle, results):
    exact, incomplete = results[name]
    assert all(exact <= set(calls) for calls in oracle[name]), (name, exact, incomplete)
    assert all(row.get("reason") != "rule_execution_error" for row in incomplete)
    if name != "unrelated-scalar-join":
        assert any(row.get("partial_results") is True for row in incomplete), (name, incomplete)
    if name == "recovery-budget-preserves-only-prefix":
        assert exact == {"/api/prefix"}
        assert any(row.get("reason") == "partial_recovery_graph_budget_exhausted" for row in incomplete)


@pytest.mark.parametrize("name", sorted(_RECOVERY_GRAPH_LIMIT_CASES))
@pytest.mark.parametrize("whole_engine", [False, True])
def test_compact_receivers_retain_partial_continuations(name, whole_engine, oracle):
    original, expected = _CASES[name]
    source = _compact_receiver_source(original)
    exact, events = _analyze(name + "-compact", source, whole_engine)
    assert expected <= exact
    assert oracle[name + "-compact"] == oracle[name]
    assert all(exact <= set(calls) for calls in oracle[name + "-compact"])
    assert events
    assert all(event["reason"] not in {"rule_execution_error", "partial_recovery_graph_budget_exhausted"} for event in events)
