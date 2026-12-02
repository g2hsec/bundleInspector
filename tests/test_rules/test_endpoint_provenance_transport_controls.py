"""Runtime evidence for independent decoder and transport acquisition."""

from __future__ import annotations

import json
import subprocess

import pytest

from tests.test_rules import test_endpoint_provenance as provenance

_CASES = tuple(
    (case.id, *case.values)
    for function in (
        provenance.test_static_atob_opaque_effect_authority_matrix,
        provenance.test_object_descriptor_completion_and_accessor_authority_matrix,
    )
    for mark in function.pytestmark if mark.name == "parametrize"
    for case in mark.args[1]
)


@pytest.fixture(scope="module")
def runtime():
    sources = {name: source.replace("{E}", "L2FwaS9lZmZlY3QtYXV0aG9yaXR5")
               for name, source, _raw, _captured in _CASES}
    payload = {name: {"original": source, "captured": provenance._with_saved_fetch(source)}
               for name, source in sources.items()}
    driver = r"""
const vm=require('node:vm'),fs=require('node:fs'),out={};
for(const [name,variants] of Object.entries(JSON.parse(fs.readFileSync(0,'utf8')))){
 out[name]={};
 for(const [variant,source] of Object.entries(variants)){
  out[name][variant]=[];
  for(const mutate of [false,true]){
   const calls=[],sandbox={fetch:value=>calls.push(String(value))};
   const decode=value=>Buffer.from(String(value),'base64').toString('binary');
   sandbox.atob=decode;
   const effect=()=>{
    if(mutate){
     sandbox.fetch=()=>undefined;
     sandbox.atob=()=>'/api/replaced';
     decode.call=decode.apply=()=>'/api/member-replaced';
     decode.bind=()=>()=>'/api/member-replaced';
    }
    return false;
   };
   sandbox.runtimeEffect=effect;
   sandbox.RuntimeEffect=function(){effect()};
   Object.defineProperty(sandbox,'runtimeValue',{get:effect});
   sandbox.window=sandbox;sandbox.self=sandbox;
   try{vm.runInNewContext(source,sandbox,{timeout:1000})}catch{}
   out[name][variant].push([...new Set(calls)].sort());
  }
 }
}
process.stdout.write(JSON.stringify(out));
"""
    completed = subprocess.run(
        ["node", "-e", driver], input=json.dumps(payload), capture_output=True,
        text=True, check=True, timeout=20,
    )
    return json.loads(completed.stdout)


@pytest.mark.parametrize(("name", "source", "original", "captured"), _CASES)
def test_original_and_saved_transport_runtime_authority(name, source, original, captured, runtime):
    observations = runtime[name]
    has_opaque_effect = any(token in source for token in (
        "globalThis.runtimeEffect", "globalThis.RuntimeEffect", "globalThis.runtimeValue",
    ))
    if not has_opaque_effect:
        assert observations["original"] == [sorted(original), sorted(original)]
        assert observations["captured"] == [sorted(captured), sorted(captured)]
        return
    # All authored opaque functions are inert in the first scenario. In the
    # second they replace both ambient transport and native decoder methods.
    assert observations["original"][0] == ["/api/effect-authority"]
    assert observations["captured"][0] == ["/api/effect-authority"]
    if original:
        assert observations["original"][1] == sorted(original)
    else:
        assert observations["original"][1] == []
    if captured == ("${dynamic}",):
        assert observations["captured"][1] in (["/api/replaced"], ["/api/member-replaced"])
    else:
        assert observations["captured"][1] == sorted(captured)
