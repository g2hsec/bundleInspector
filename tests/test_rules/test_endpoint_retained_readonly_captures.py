"""Returned helpers retain proven readonly cells and their live heap aliases."""

from __future__ import annotations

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

_EXACT_SOURCES = {
    "const-string": "function make(){const x='/api/value';return ()=>x}fetch(make()());",
    "var-string": "function make(){var x='/api/value';return ()=>x}fetch(make()());",
    "var-array": "function make(){var a=['/api/value'];return ()=>a[0]}fetch(make()());",
    "two-instances": "function make(v){const a=[v];return ()=>a[0]}const a=make('/api/a');const b=make('/api/b');fetch(a());fetch(b());",
    "returned-array-alias": "function make(){const a=['/api/before'];return {a,read:()=>a[0]}}const p=make();p.a[0]='/api/after';fetch(p.read());",
    "returned-var-array-alias": "function make(){var a=['/api/before'];return {a,read:()=>a[0]}}const p=make();p.a[0]='/api/after';fetch(p.read());",
    "closure-array-write": "function make(){const a=['/api/before'];return {a,write:()=>a[0]='/api/after'}}const p=make();p.write();fetch(p.a[0]);",
    "nested-return": "function make(){const a=['/api/value'];return ()=>()=>a[0]}fetch(make()()());",
    "noop-branch-alias": "function make(){const a=['/api/before'];return {a,read:()=>a[0]}}const p=make();if(flag){}p.a[0]='/api/after';fetch(p.read());",
    "equal-branch-alias": "function make(){const a=['/api/before'];return {a,read:()=>a[0]}}const p=make();if(flag)p.a[0]='/api/equal';else p.a[0]='/api/equal';p.a[0]='/api/after';fetch(p.read());",
    "native-global-alias": "function make(){const w=window;return ()=>w.fetch('/api/value')}const read=make();read();",
    "global-alias-updated": "function make(){const w=window;return ()=>w.fetch('/api/unreachable')}const read=make();window.fetch=x=>0;read();",
    "self-replacing-factory": "function make(){var a=['/api/value'];make=function(){return a};return make()}fetch(make()[0]);fetch(make()[0]);",
    "rotating-decoder": "function data(){var a=['7junk','11junk','5junk'];data=()=>a;return data()}function decode(i){var a=data();decode=function(i){return a[i]};return decode(i)}(function(get,target){var a=get();while(true){try{var v=parseInt(decode(0))*2+parseInt(decode(1));if(v===target)break;else a.push(a.shift())}catch{a.push(a.shift())}}})(data,17);fetch('/api/'+decode(0));",
}

_CONSERVATIVE_SOURCES = {
    "branch-alias": "function make(){const a=['/api/before'];return {a,read:()=>a[0]}}const p=make();if(flag)p.a[0]='/api/branch';p.a[0]='/api/after';fetch(p.read());",
    "separate-alias-branch": "function make(){const a=['/api/before'];return {a,read:()=>a[0]}}const p=make();const a=p.a;if(flag)a[0]='/api/branch';a[0]='/api/after';fetch(p.read());",
}

_UNSTABLE_SOURCES = {
    "later-write": "function make(){var x='/api/stale';const read=()=>x;x='/api/after';return read}fetch(make()());",
    "closure-write": "function make(){var x='/api/stale';return {read:()=>x,write:()=>x='/api/after'}}const p=make();p.write();fetch(p.read());",
    "before-initializer": "function make(){const read=()=>x;var x='/api/after';return read}fetch(make()());",
    "loop-initializer": "function make(){var read;for(var i=0;i<2;i++){var x=i?'/api/after':'/api/stale';if(i===0)read=()=>x}return read}fetch(make()());",
    "eval-write": "function make(){var x='/api/stale';const read=()=>x;eval(\"x='/api/after'\");return read}fetch(make()());",
    "mapped-argument": "function make(x){const read=()=>x;arguments[0]='/api/after';return read}fetch(make('/api/stale')());",
    "const-tdz": "function make(){return ()=>x;const x='/api/stale'}try{fetch(make()())}catch{fetch('/api/caught')}",
    "opaque-array-write": "function make(){const a=['/api/stale'];return {a,read:()=>a[0]}}const p=make();opaque(p.a);fetch(p.read());",
    "opaque-captured-callback": "let parser=fetch;function make(){const cb=()=>parser=x=>0;return ()=>cb()}opaque(make());parser('/api/stale');",
    "with-object-capture": "let holder;function make(){const x='/api/stale';const obj={x};holder=obj;with(obj){return ()=>x}}const read=make();holder.x='/api/after';fetch(read());",
    "opaque-captured-scalar": "let url='/api/stale';function make(){const cb=()=>url='/api/after';return ()=>cb()}opaque(make());fetch(url);",
    "eval-const-array-before": "function make(){const a=['/api/stale'];eval(\"a[0]='/api/after'\");return ()=>a[0]}fetch(make()());",
    "eval-const-array-after": "function make(){const a=['/api/stale'];const read=()=>a[0];eval(\"a[0]='/api/after'\");return read}fetch(make()());",
    "eval-const-object": "function make(){const o={value:'/api/stale'};eval(\"o.value='/api/after'\");return ()=>o.value}fetch(make()());",
}


def _endpoints(source, whole_engine):
    parsed = parse_js(source)
    assert parsed.success and not parsed.partial and parsed.ast is not None
    ir = build_ir(parsed.ast, "retained-capture.js", "retained-capture")
    context = AnalysisContext(ir.file_url, ir.file_hash, source)
    if whole_engine:
        engine = RuleEngine(Config().rules)
        engine.register_defaults()
        findings = engine.analyze(ir, context)
    else:
        findings = list(EndpointDetector().match(ir, context))
    return [
        (row.extracted_value, row.confidence.value)
        for row in findings if row.value_type == "api_endpoint"
    ]


@pytest.fixture(scope="module")
def oracle():
    executable = shutil.which("node")
    if executable is None:
        pytest.skip("Node is required for the retained capture oracle")
    script = """
const vm=require('node:vm'),fs=require('node:fs'),out={};
for(const [name,source] of Object.entries(JSON.parse(fs.readFileSync(0,'utf8')))){
  const observed=new Set();
  for(const flag of [false,true]){
    const calls=[],context={flag,fetch:x=>calls.push(String(x))};
    context.window=context;context.self=context;
    vm.runInNewContext(source,context,{timeout:1000});
    calls.forEach(x=>observed.add(x));
  }
  out[name]=[...observed];
}
process.stdout.write(JSON.stringify(out));
"""
    result = subprocess.run(
        [executable, "-e", script], input=json.dumps({**_EXACT_SOURCES, **_CONSERVATIVE_SOURCES}),
        text=True, capture_output=True, check=True, timeout=10,
    )
    return json.loads(result.stdout)


@pytest.mark.parametrize("whole_engine", [False, True])
@pytest.mark.parametrize("name", _EXACT_SOURCES)
def test_retained_readonly_captures_preserve_values_and_aliases(name, whole_engine, oracle):
    actual = _endpoints(_EXACT_SOURCES[name], whole_engine)
    assert {value for value, _ in actual} == set(oracle[name])
    assert all(confidence == "high" for _, confidence in actual)


@pytest.mark.parametrize("whole_engine", [False, True])
@pytest.mark.parametrize("name", _UNSTABLE_SOURCES)
def test_unstable_or_exposed_captures_do_not_retain_stale_authority(name, whole_engine):
    actual = _endpoints(_UNSTABLE_SOURCES[name], whole_engine)
    assert ("/api/stale", "high") not in actual


@pytest.mark.parametrize("whole_engine", [False, True])
@pytest.mark.parametrize("name", _CONSERVATIVE_SOURCES)
def test_divergent_capture_join_never_restores_stale_agreement(name, whole_engine, oracle):
    # The bounded heap join may forget correspondence across distinct paths.
    # It may publish an unknown, but never an old value that happens to agree.
    assert oracle[name] == ["/api/after"]
    actual = _endpoints(_CONSERVATIVE_SOURCES[name], whole_engine)
    assert actual
    assert set(actual) <= {("/api/after", "high"), ("${dynamic}", "low")}
