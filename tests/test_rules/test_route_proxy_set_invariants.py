"""Proxy success traps must still respect the target's property invariants."""

from __future__ import annotations

import json
import subprocess

import pytest

from tests.test_detection_quality.test_route_unused_inventory_completeness import (
    _analyze,
    _catalog_values,
)


@pytest.mark.parametrize("operation", [
    "P.Admin='/new'", "Object.assign(P,{Admin:'/new'})", "Reflect.set(P,'Admin','/new')",
])
@pytest.mark.parametrize("descriptor", [
    "{writable:false,configurable:false}",
    "{get(){return '/admin'},set:undefined,configurable:false}",
])
def test_successful_proxy_trap_cannot_reach_suffix_after_invariant_violation(operation, descriptor):
    source = (
        "const ROUTES={Home:'/home',Admin:'/admin'};"
        f"Object.defineProperty(ROUTES,'Admin',{descriptor});"
        "const P=new Proxy(ROUTES,{set(){return true}});"
        f"{operation};ROUTES.Home='/unreachable';"
    )
    results, context, partial = _analyze(source)
    assert not partial
    assert "/unreachable" not in _catalog_values(results)
    assert "/home" in _catalog_values(results)
    assert context.metadata.get("analysis_incomplete", []) == []
    script = r"""
const vm=require('node:vm'),fs=require('node:fs'),context=vm.createContext({});
let thrown=null;try{vm.runInContext(JSON.parse(fs.readFileSync(0,'utf8')),context)}catch(e){thrown=e.name}
process.stdout.write(JSON.stringify({thrown,home:vm.runInContext('ROUTES.Home',context)}));
"""
    done = subprocess.run(["node", "-e", script], input=json.dumps(source),
                          capture_output=True, text=True, check=True, timeout=10)
    assert json.loads(done.stdout) == {"thrown": "TypeError", "home": "/home"}


@pytest.mark.parametrize("descriptor,value", [
    ("{writable:false,configurable:false}", "'/admin'"),
    ("{writable:false,configurable:true}", "'/new'"),
    ("{writable:true,configurable:false}", "'/new'"),
    ("{get(){return '/admin'},set(value){},configurable:false}", "'/new'"),
])
def test_valid_successful_trap_keeps_unchanged_target_and_live_suffix(descriptor, value):
    source = (
        "const ROUTES={Home:'/home',Admin:'/admin'};"
        f"Object.defineProperty(ROUTES,'Admin',{descriptor});"
        "const P=new Proxy(ROUTES,{set(){return true}});"
        f"Object.assign(P,{{Admin:{value}}});ROUTES.Home='/after';"
    )
    results, context, partial = _analyze(source)
    assert not partial
    assert _catalog_values(results) == ["/after", "/admin"]
    assert context.metadata.get("analysis_incomplete", []) == []


@pytest.mark.parametrize("descriptor,exact", [
    ("{writable:true,configurable:false}", True),
    ("{writable:false,configurable:true}", True),
    ("{writable:false,configurable:false}", False),
])
def test_composed_proxy_result_can_ignore_dynamic_value_only_when_invariants_allow(descriptor, exact):
    source = (
        "const T={value:'/old'};"
        f"Object.defineProperty(T,'value',{descriptor});"
        "let X='/first';if(flag)X='/second';"
        "const P=new Proxy(T,{set(){return true}});"
        "const ROUTES={Home:'/home',Admin:Object.assign(P,{value:X}).value};"
    )
    results, context, partial = _analyze(source)
    assert not partial
    assert ("/old" in _catalog_values(results)) is exact
    assert bool(context.metadata.get("analysis_incomplete", [])) is not exact
    script = r"""
const vm=require('node:vm'),fs=require('node:fs'),source=JSON.parse(fs.readFileSync(0,'utf8'));
const results=[false,true].map(flag=>{
  const context=vm.createContext({flag});
  try{vm.runInContext(source,context);return vm.runInContext('ROUTES.Admin',context)}
  catch(error){return error.name}
});process.stdout.write(JSON.stringify(results));
"""
    done = subprocess.run(["node", "-e", script], input=json.dumps(source),
                          capture_output=True, text=True, check=True, timeout=10)
    assert json.loads(done.stdout) == ["/old" if exact else "TypeError"] * 2
