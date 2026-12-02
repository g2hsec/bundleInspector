"""Materialized spread values reach call parameters in evaluation order."""

from __future__ import annotations

import json
import subprocess

import pytest

from tests.test_rules.test_endpoint_retained_readonly_captures import _endpoints

_EXACT = {
    "direct": "function f(v){return v}fetch(f(...['/api/value']));",
    "multiple": "function f(a,b){return '/api/'+a+b}fetch(f(...['a'],...['b']));",
    "empty": "function f(a,b){return '/api/'+a+b}fetch(f(...[],'a',...[],'b'));",
    "call": "function f(v){return v}fetch(f.call(null,...['/api/value']));",
    "bound": "function f(a,b){return '/api/'+a+b}const b=f.bind(null,...['a']);fetch(b(...['b']));",
    "constructor": "function F(v){return {url:v}}fetch(new F(...['/api/value']).url);",
    "snapshot": "const a=['/api/before'];function f(v){return v}fetch(f(...a,(a[0]='/api/after')));",
    "live-object": "const a=[{url:'/api/before'}];function f(v){return v.url}fetch(f(...a,(a[0].url='/api/after')));",
    "getter": "const a=['wrong'];Object.defineProperty(a,0,{get(){return '/api/getter'}});function f(v){return v}fetch(f(...a));",
    "getter-order": "let value='/api/before';const a=['wrong'];Object.defineProperty(a,0,{get(){value='/api/after';return value}});function f(a,b){return b}fetch(f(...a,value));",
    "abrupt": "const send=fetch,a=['wrong'];Object.defineProperty(a,0,{get(){throw 1}});try{send(...a);send('/api/stale')}catch{send('/api/caught')}",
    "decoded": "function decode(v){return atob(v)}fetch(decode(...['L2FwaS92YWx1ZQ==']));",
}


@pytest.fixture(scope="module")
def oracle():
    script = """
const vm=require('node:vm'),fs=require('node:fs'),out={};
for(const [name,source] of Object.entries(JSON.parse(fs.readFileSync(0,'utf8')))){
 const calls=[],context={fetch:x=>calls.push(String(x)),atob};context.window=context;
 vm.runInNewContext(source,context,{timeout:1000});out[name]=calls;
}process.stdout.write(JSON.stringify(out));
"""
    result = subprocess.run(["node", "-e", script], input=json.dumps(_EXACT), capture_output=True, text=True, check=True, timeout=10)
    return json.loads(result.stdout)


@pytest.mark.parametrize("whole_engine", [False, True])
@pytest.mark.parametrize("name", _EXACT)
def test_native_array_spread_preserves_parameter_values_and_effects(name, whole_engine, oracle):
    assert set(_endpoints(_EXACT[name], whole_engine)) == {(value, "high") for value in oracle[name]}


@pytest.mark.parametrize("whole_engine", [False, True])
def test_replaced_iterator_cannot_restore_original_array_values(whole_engine):
    source = "const a=['/api/stale'];a[Symbol.iterator]=function*(){yield '/api/after'};function f(v){return v}fetch(f(...a));"
    assert ("/api/stale", "high") not in _endpoints(source, whole_engine)
