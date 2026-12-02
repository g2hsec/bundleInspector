"""Dense native Array mutations preserve order, receiver identity and authority."""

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

_EXACT = {
    "rotation": "const a=['/api/first','/api/second'];a.push(a.shift());fetch(a[0]);",
    "push-order-return": "const a=[];fetch('/api/'+a.push('first','second'));fetch('/api/'+a[0]);fetch('/api/'+a[1]);",
    "push-empty": "const a=['/api/value'];fetch('/api/'+a.push());fetch(a[0]);",
    "shift-return": "const a=['/api/first','/api/second'];fetch(a.shift());fetch(a[0]);fetch('/api/'+a.length);",
    "shift-empty": "const a=[];fetch('/api/'+a.shift());fetch('/api/'+a.length);",
    "computed-method": "const a=['/api/first','/api/second'];const k='shift';a['push'](a[k]());fetch(a[0]);",
    "captured-alias": "function make(){const a=['/api/first','/api/second'];return {a,read:()=>a[0]}}const p=make();p.a.push(p.a.shift());fetch(p.read());",
    "argument-rebind": "let a=['/api/first'];const alias=a;a.push((a=['/api/other'],'/api/added'));fetch(alias[1]);fetch(a[0]);",
    "argument-helper": "const a=['/api/first'];function change(){a[0]='/api/changed';return '/api/added'}a.push(change());fetch(a[0]);fetch(a[1]);",
    "argument-abrupt": "const a=['/api/first'];try{a.push((()=>{throw 1})())}catch{}fetch('/api/'+a.length);",
    "shift-argument-effect": "const a=['/api/first','/api/second'];a.shift(fetch('/api/argument'));fetch(a[0]);",
    "pushed-object-alias": "const a=[];const child={url:'/api/before'};a.push(child);child.url='/api/after';fetch(a[0].url);",
    "shifted-object-alias": "const child={url:'/api/before'};const a=[child];const saved=a.shift();child.url='/api/after';fetch(saved.url);",
    "own-override": "const a=['/api/value'];a.shift=function(){return '/api/custom'};fetch(a.shift());fetch(a[0]);",
    "nonenumerable-index": "const a=['/api/first','/api/second'];Object.defineProperty(a,0,{enumerable:false});a.shift();fetch(a[0]);",
    "argument-freezes-array": "const saved=fetch;const a=['x'];try{a.push(Object.freeze(a));saved('/api/unreachable')}catch{saved('/api/caught')}",
    "detached-receiver": "const saved=fetch;const a=['x'];const shift=a.shift;try{shift();saved('/api/unreachable')}catch{saved('/api/caught')}",
    "rotating-decoder": "function data(){var a=['7junk','11junk','5junk'];data=()=>a;return data()}function decode(i){var a=data();decode=function(i){return a[i]};return decode(i)}(function(get,target){var a=get();while(true){var v=parseInt(decode(0))*2+parseInt(decode(1));if(v===target)break;a.push(a.shift())}})(data,17);fetch('/api/'+decode(0));",
}

_CONSERVATIVE = {
    "prototype-override": "Array.prototype.shift=function(){return '/api/custom'};const a=['/api/first','/api/second'];a.push(a.shift());fetch(a[0]);",
    "prototype-alias": "const p=Array.prototype;p.shift=function(){return '/api/custom'};const a=['/api/first','/api/second'];a.push(a.shift());fetch(a[0]);",
    "prototype-helper": "function change(){Array.prototype.shift=function(){return '/api/custom'}}change();const a=['/api/first','/api/second'];a.push(a.shift());fetch(a[0]);",
    "opaque-prototype-write": "opaque();const a=['/api/first','/api/second'];a.push(a.shift());fetch(a[0]);",
    "opaque-argument-prototype-write": "const a=['/api/first','/api/second'];a.push(opaque());a.shift();fetch(a[0]);",
    "proto-setter": "const a=['/api/first','/api/second'];a.__proto__={shift(){return '/api/custom'},push(){}};a.push(a.shift());fetch(a[0]);",
    "set-prototype": "const a=['/api/first','/api/second'];Object.setPrototypeOf(a,{shift(){return '/api/custom'},push(){}});a.push(a.shift());fetch(a[0]);",
    "sparse": "const a=[,'/api/second'];a.push(a.shift());fetch(a[0]);",
    "getter": "const a=['/api/first','/api/second'];Object.defineProperty(a,0,{get(){return '/api/getter'}});try{a.shift()}catch{}fetch(a[0]);",
    "readonly-length": "const a=['/api/first','/api/second'];Object.defineProperty(a,'length',{writable:false});try{a.shift()}catch{}fetch(a[0]);",
    "nonconfigurable-tail": "const a=['/api/first','/api/second'];Object.defineProperty(a,1,{configurable:false});try{a.shift()}catch{}fetch(a[0]);",
    "readonly-index": "const a=['/api/first','/api/second'];Object.defineProperty(a,0,{writable:false});try{a.shift()}catch{}fetch(a[0]);",
    "captured-native-getter": "const saved=fetch;let url='/api/before';const a=['x'];const shift=a.shift;Object.defineProperty(a,'0',{get(){url='/api/after';return 'x'}});shift.call(a);saved(url);",
    "argument-installs-getter": "const saved=fetch;let url='/api/before';const a=['x'];a.shift(Object.defineProperty(a,'0',{get(){url='/api/after';return 'x'}}));saved(url);",
}


@pytest.fixture(scope="module")
def oracle():
    node = shutil.which("node")
    if node is None:
        pytest.skip("Node is required for the native Array mutation oracle")
    script = """
const vm=require('node:vm'),fs=require('node:fs'),out={};
for(const [name,source] of Object.entries(JSON.parse(fs.readFileSync(0,'utf8')))){
  const calls=[],context={fetch:x=>calls.push(String(x))};
  vm.runInNewContext("function opaque(){Array.prototype.shift=function(){return '/api/custom'}}"+source,context,{timeout:1000});
  out[name]=calls;
}
process.stdout.write(JSON.stringify(out));
"""
    result = subprocess.run(
        [node, "-e", script], input=json.dumps({**_EXACT, **_CONSERVATIVE}),
        text=True, capture_output=True, check=True, timeout=10,
    )
    return json.loads(result.stdout)


def _endpoints(source, whole_engine):
    parsed = parse_js(source)
    assert parsed.success and not parsed.partial and parsed.ast is not None
    ir = build_ir(parsed.ast, "native-array.js", "native-array")
    context = AnalysisContext(ir.file_url, ir.file_hash, source)
    if whole_engine:
        engine = RuleEngine(Config().rules)
        engine.register_defaults()
        rows = engine.analyze(ir, context)
    else:
        rows = list(EndpointDetector().match(ir, context))
    return [(row.extracted_value, row.confidence.value) for row in rows if row.value_type == "api_endpoint"]


@pytest.mark.parametrize("whole_engine", [False, True])
@pytest.mark.parametrize("name", _EXACT)
def test_dense_native_array_mutation_matches_runtime(name, whole_engine, oracle):
    assert set(_endpoints(_EXACT[name], whole_engine)) == {
        (value, "high") for value in oracle[name]
    }


@pytest.mark.parametrize("whole_engine", [False, True])
@pytest.mark.parametrize("name", _CONSERVATIVE)
def test_unproved_array_mutation_cannot_publish_false_exact_values(name, whole_engine, oracle):
    actual = _endpoints(_CONSERVATIVE[name], whole_engine)
    assert all(confidence != "high" or value in oracle[name] for value, confidence in actual)
