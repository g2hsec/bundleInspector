"""Thrown closures retain proved readonly parameter cells across their factory exit."""

from __future__ import annotations

import json
import subprocess

import pytest

from tests.test_rules.test_endpoint_retained_readonly_captures import _endpoints

_EXACT = {
    "sync": "function make(v){throw ()=>fetch(v)}try{make('/api/value')}catch(fn){fn()}fetch('/after');",
    "declaration": "function make(v){function read(){fetch(v)}throw read}try{make('/api/value')}catch(fn){fn()}fetch('/after');",
    "async": "async function make(v){throw ()=>fetch(v)}make('/api/value').catch(fn=>fn());fetch('/after');",
    "async-decode": "async function make(v){throw ()=>fetch(atob(v))}make('L2FwaS92YWx1ZQ==').catch(fn=>fn());fetch('/after');",
}
_WRITTEN = {
    "closure-write": "function make(v){throw ()=>{v='/api/changed';fetch(v)}}try{make('/api/stale')}catch(fn){fn()}",
    "mapped-arguments": "function make(v){const args=arguments;throw ()=>{args[0]='/api/changed';fetch(v)}}try{make('/api/stale')}catch(fn){fn()}",
    "heap-alias": "const box={url:'/api/stale'};function make(v){throw ()=>fetch(v.url)}try{make(box)}catch(fn){box.url='/api/changed';fn()}",
    "async-closure-write": "async function make(v){throw ()=>{v='/api/changed';fetch(v)}}make('/api/stale').catch(fn=>fn());",
}
_UNRESOLVED_NATIVE = (
    "function make(fn){throw value=>fetch(fn(value))}try{make(atob)}"
    "catch(fn){atob=x=>x;fn('L2FwaS92YWx1ZQ==')}fetch('/after');"
)


@pytest.fixture(scope="module")
def oracle():
    driver = r'''
const vm=require('node:vm'),fs=require('node:fs'),out={};
(async()=>{
 for(const [name,source] of Object.entries(JSON.parse(fs.readFileSync(0,'utf8')))){
  const calls=[],context=vm.createContext({atob,fetch:value=>calls.push(String(value))});
  vm.runInContext(source,context,{timeout:1000});
  for(let i=0;i<4;i++)await new Promise(resolve=>setImmediate(resolve));
  out[name]=calls;
 }
 process.stdout.write(JSON.stringify(out));
})().catch(error=>{process.stderr.write(error.stack);process.exitCode=1;});
'''
    result = subprocess.run(["node", "-e", driver], input=json.dumps({
        **_EXACT, **_WRITTEN, "native-alias": _UNRESOLVED_NATIVE,
    }),
                            capture_output=True, text=True, check=True, timeout=15)
    return json.loads(result.stdout)


@pytest.mark.parametrize("whole_engine", [False, True])
@pytest.mark.parametrize("name", _EXACT)
def test_thrown_readonly_parameter_is_preserved(name, whole_engine, oracle):
    assert set(oracle[name]) == {"/api/value", "/after"}
    assert set(_endpoints(_EXACT[name], whole_engine)) == {(value, "high") for value in oracle[name]}


@pytest.mark.parametrize("whole_engine", [False, True])
@pytest.mark.parametrize("name", _WRITTEN)
def test_thrown_mutable_parameter_never_restores_stale_value(name, whole_engine, oracle):
    assert oracle[name] == ["/api/changed"]
    assert ("/api/stale", "high") not in _endpoints(_WRITTEN[name], whole_engine)


@pytest.mark.parametrize("whole_engine", [False, True])
def test_throw_retention_does_not_invent_decoder_producer_evidence(whole_engine, oracle):
    # Retaining the callable cell alone does not authenticate a native atob
    # occurrence through the synchronous catch parameter in the public producer.
    assert oracle["native-alias"] == ["/api/value", "/after"]
    assert set(_endpoints(_UNRESOLVED_NATIVE, whole_engine)) == {
        ("${dynamic}", "low"), ("/after", "high"),
    }
