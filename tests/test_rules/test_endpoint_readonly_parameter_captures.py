"""Primitive factory parameters survive retirement only under a cell-write proof."""

from __future__ import annotations

import json
import shutil
import subprocess

import pytest

from tests.test_rules.test_endpoint_retained_readonly_captures import _endpoints

_EXACT = {
    "arrow": "function make(v){return ()=>v}fetch(make('/api/value')());",
    "function": "function make(v){return function(){return v}}fetch(make('/api/value')());",
    "declaration": "function make(v){function read(){return v}return read}fetch(make('/api/value')());",
    "variable": "function make(v){const read=()=>v;return read}fetch(make('/api/value')());",
    "arrow-factory": "const make=v=>()=>v;fetch(make('/api/value')());",
    "number": "function make(v){return ()=>'/api/'+v}fetch(make(7)());",
    "boolean": "function make(v){return ()=>v?'/api/yes':'/api/no'}fetch(make(true)());",
    "instances": "function make(v){return ()=>v}const a=make('/api/a'),b=make('/api/b');fetch(a());fetch(b());",
    "nested": "function make(v){return ()=>()=>v}fetch(make('/api/nested')()());",
    "constructor": "function Make(v){return ()=>v}fetch((new Make('/api/value'))());",
    "class-constructor": "class Make{constructor(v){return ()=>v}}fetch((new Make('/api/value'))());",
    "native-callable": "function make(fn){return value=>fn(value)}const read=make(atob);window.atob=x=>x;fetch(read('L2FwaS92YWx1ZQ=='));",
    "helper-callable": "let decode=x=>'/api/'+x;function make(fn){return value=>fn(value)}const read=make(decode);decode=x=>'/other';fetch(read('value'));",
    "nested-callable": "function make(fn){return ()=>value=>fn(value)}const read=make(atob)();window.atob=x=>x;fetch(read('L2FwaS92YWx1ZQ=='));",
    "native-own-property": "function make(fn){return value=>fn(value)}const read=make(atob);atob.call=()=>'/api/other';fetch(read('L2FwaS92YWx1ZQ=='));",
}

_UNSTABLE = {
    "direct-write": "function make(v){const read=()=>v;v='/api/after';return read}fetch(make('/api/stale')());",
    "closure-write": "function make(v){return ()=>{v='/api/after';return v}}fetch(make('/api/stale')());",
    "sibling-write": "function make(v){function write(){v='/api/after'}return {read:()=>v,write}}const p=make('/api/stale');p.write();fetch(p.read());",
    "mapped-arguments": "function make(v){const read=()=>v;arguments[0]='/api/after';return read}fetch(make('/api/stale')());",
    "retained-arguments": "function make(v){const args=arguments;return ()=>{args[0]='/api/after';return v}}fetch(make('/api/stale')());",
    "returned-heap": "function make(v){return ()=>v.url}const box={url:'/api/stale'};const read=make(box);box.url='/api/after';fetch(read());",
    "default-write": "function make(v,write=()=>v='/api/after'){write();return ()=>v}fetch(make('/api/stale')());",
    "eval-write": "function make(v){const read=()=>v;eval(\"v='/api/after'\");return read}fetch(make('/api/stale')());",
    "var-redeclaration": "function make(v){const read=()=>v;var v='/api/after';return read}fetch(make('/api/stale')());",
    "duplicate-parameter": "function make(v,v){return ()=>v}fetch(make('/api/stale','/api/after')());",
    "callable-mapped-arguments": "function make(fn){const read=()=>fn();arguments[0]=()=>'/api/after';return read}fetch(make(()=>'/api/stale')());",
    "callable-live-capture": "let value='/api/stale';function make(fn){return ()=>fn()}const read=make(()=>value);value='/api/after';fetch(read());",
    "callable-own-method": "function make(fn){return ()=>fn.call(null)}const fn=()=>'/api/stale';const read=make(fn);fn.call=()=>'/api/after';fetch(read());",
    "native-inherited-setter": "const box={url:'/api/stale'};Object.defineProperty(Function.prototype,'call',{set(){box.url='/api/after'}});atob.call=()=>0;fetch(box.url);",
    "native-own-setter": "const box={url:'/api/stale'};Object.defineProperty(atob,'call',{set(){box.url='/api/after'}});atob.call=()=>0;fetch(box.url);",
    "native-frozen": "(()=>{'use strict';Object.freeze(atob);try{atob.call=()=>0;fetch('/api/stale')}catch{fetch('/api/after')}})();",
}


@pytest.fixture(scope="module")
def oracle():
    node = shutil.which("node")
    if node is None:
        pytest.skip("Node is required for authored parameter-capture fixtures")
    script = """
const vm=require('node:vm'),fs=require('node:fs'),out={};
for(const [name,source] of Object.entries(JSON.parse(fs.readFileSync(0,'utf8')))){
  const calls=[],context={fetch:x=>calls.push(String(x)),decode:x=>Buffer.from(x,'base64').toString('latin1')};context.window=context;
  vm.runInNewContext('globalThis.atob=value=>decode(value);'+source,context,{timeout:1000});out[name]=calls;
}
process.stdout.write(JSON.stringify(out));
"""
    result = subprocess.run(
        [node, "-e", script], input=json.dumps({**_EXACT, **_UNSTABLE}),
        capture_output=True, text=True, check=True, timeout=10,
    )
    return json.loads(result.stdout)


@pytest.mark.parametrize("whole_engine", [False, True])
@pytest.mark.parametrize("name", _EXACT)
def test_readonly_scalar_parameters_retain_exact_activation_values(name, whole_engine, oracle):
    actual = _endpoints(_EXACT[name], whole_engine)
    assert set(actual) == {(value, "high") for value in oracle[name]}


@pytest.mark.parametrize("whole_engine", [False, True])
@pytest.mark.parametrize("name", _UNSTABLE)
def test_parameter_writes_and_heap_aliases_never_restore_stale_values(name, whole_engine, oracle):
    assert oracle[name] == ["/api/after"]
    assert ("/api/stale", "high") not in _endpoints(_UNSTABLE[name], whole_engine)
