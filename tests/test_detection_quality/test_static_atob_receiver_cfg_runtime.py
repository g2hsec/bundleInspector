"""Retain ambient negative controls while exercising receiver joins with lexical choices."""

from __future__ import annotations

import json
import subprocess

import pytest

from tests.test_detection_quality import test_static_atob_execution_authority_v2 as matrix


def _cases():
    for function in (
        matrix.test_scalar_atob_conditional_final_state,
        matrix.test_object_slot_effective_receiver_join,
        matrix.test_array_slot_bound_receiver_invocation_final_state,
    ):
        mark = next(mark for mark in function.pytestmark if mark.name == "parametrize")
        for case_id, (template, executed, ambiguous) in zip(mark.kwargs["ids"], mark.args[1], strict=True):
            if "globalThis.flag" in template:
                yield case_id, template.replace("{E}", matrix._ENCODED), executed, ambiguous


_CASES = tuple(_cases())


@pytest.mark.parametrize("name,source,executed,ambiguous", _CASES, ids=[case[0] for case in _CASES])
def test_original_ambient_branch_getter_cannot_confirm_native_calls(name, source, executed, ambiguous):
    decoded, endpoints, events = matrix._authority_endpoint_snapshot(source)
    assert decoded == []
    assert endpoints == []
    prefix = ("static_atob_origin_ambiguous",) if ambiguous else (
        ("static_atob_effect_authority_unresolved",) if executed else ()
    )
    http_reasons = ["ambient_property_read_unresolved"]
    if name in {
        "conditional-equivalent-valid", "conditional-unbound-or-valid", "conditional-all-invalid",
        "conditional-valid-or-invalid", "conditional-member-unbound-or-invalid", "capture-after-all-valid-join",
    }:
        http_reasons.append("escaped_callback_graph_unresolved")
    if name in {"conditional-all-invalid", "bound-object-or-bound-array-is-invalid"}:
        http_reasons.append("exposed_array_state_unresolved")
    assert [event["reason"] for event in events] == [*prefix, *http_reasons]
    matrix._assert_engine_origin_semantics(
        source, target_type="api_endpoint", decoded_value=matrix._DECODED, encoded_value=matrix._ENCODED,
        origin_executed=False, expect_endpoint=False, expected_incomplete_reasons=(*prefix, *http_reasons),
    )


def test_controlled_receiver_joins_and_original_ambient_sources_in_runtime():
    driver = r'''
const vm=require('node:vm');const result={};
(async()=>{
 for(const [name,original,controlled] of JSON.parse(process.argv[1])){
  const rows={controlled:[],ambient:[]};
  for(const flag of [false,true]){
   for(const mode of ['controlled','ambient']){
    const calls=[];const context=vm.createContext({nativeAtob:atob,fetch:v=>calls.push(String(v))});
    vm.runInContext(`globalThis.window=globalThis;globalThis.atob=function(value){
      'use strict';if(this!==undefined&&this!==null&&this!==globalThis)throw new TypeError();
      return nativeAtob(value);
    };`,context);
    try{
     if(mode==='controlled'){
      const controls=new vm.SyntheticModule(['flag'],function(){this.setExport('flag',flag);},{context});
      const module=new vm.SourceTextModule(controlled,{context});
      await module.link(()=>controls);await module.evaluate({timeout:1000});
     }else{
      vm.runInContext(`Object.defineProperty(globalThis,'flag',{get(){fetch=()=>{};return ${flag};}});`,context);
      vm.runInContext(original,context,{timeout:1000});
     }
    }catch(error){if(error.name!=='TypeError')throw error;}
    rows[mode].push(calls);
   }
  }
  result[name]=rows;
 }
 process.stdout.write(JSON.stringify(result));
})().catch(error=>{process.stderr.write(error.stack);process.exitCode=1;});
'''
    run = subprocess.run(
        ["node", "--experimental-vm-modules", "--no-warnings", "-e", driver,
         json.dumps([(name, source, matrix._atob_flag_control_source(source)) for name, source, _, _ in _CASES])],
        capture_output=True, encoding="utf-8", check=True, timeout=20,
    )
    results = json.loads(run.stdout)
    for name, _source, executed, ambiguous in _CASES:
        assert results[name]["ambient"] == [[], []], name
        if executed:
            expected = {(matrix._DECODED,)}
        elif name == "conditional-native-or-custom":
            expected = {(matrix._DECODED,), (matrix._ENCODED,)}
        elif ambiguous:
            expected = {(), (matrix._DECODED,)}
        else:
            expected = {()}
        assert {tuple(calls) for calls in results[name]["controlled"]} == expected, name


def test_additional_original_receivers_preserve_outer_callee_acquisition_order():
    sources = []
    for function in (
        matrix.test_webidl_atob_receiver_ambiguity_is_atomic,
        matrix.test_object_slot_atob_reference_and_receiver_authority,
        matrix.test_webidl_receiver_alias_and_bind_snapshot_order,
        matrix.test_direct_object_slot_projection_cannot_override_invalid_receiver,
        matrix.test_ambiguous_receiver_globally_abstains_with_independent_valid_decode,
    ):
        mark = next(mark for mark in function.pytestmark if mark.name == "parametrize")
        for name, row in zip(mark.kwargs["ids"], mark.args[1], strict=True):
            source = row if isinstance(row, str) else row[0]
            if "globalThis." in source:
                sources.append((name, source.replace("{E}", matrix._ENCODED)))
    driver = r'''
const vm=require('node:vm'),fs=require('node:fs'),result={};
for(const [name,source] of JSON.parse(fs.readFileSync(0,'utf8'))){
 const calls=[],context=vm.createContext({nativeAtob:atob,fetch:v=>calls.push(String(v))});
 vm.runInContext(`globalThis.window=globalThis;globalThis.self=globalThis;
   globalThis.atob=function(value){'use strict';
     if(this!==null&&this!==undefined&&this!==globalThis)throw new TypeError();return nativeAtob(value);
   };
   for(const name of ['flag','receiver','key','descriptor'])Object.defineProperty(globalThis,name,{configurable:true,get(){
     fetch=()=>{};return name==='flag'?true:name==='receiver'?globalThis:name==='key'?'decode':{value:()=>'/safe'};
   }});`,context);
 try{vm.runInContext(source,context,{timeout:1000});}catch(error){
   if(!['TypeError','InvalidCharacterError'].includes(error.name))throw error;
 }
 result[name]=calls;
}
process.stdout.write(JSON.stringify(result));
'''
    run = subprocess.run(["node", "-e", driver], input=json.dumps(sources), capture_output=True, text=True, check=True, timeout=10)
    actual = json.loads(run.stdout)
    # These calls acquired fetch before the getter ran; later lookups were replaced.
    captured_before_getter = {"apply-dynamic", "parameter-dynamic", "valid-first"}
    assert actual == {name: [matrix._DECODED] if name in captured_before_getter else [] for name, _ in sources}


def test_custom_eval_original_taint_sources_execute_the_selected_callable():
    function = matrix.test_custom_eval_execution_cannot_confirm_stale_taint
    mark = next(mark for mark in function.pytestmark if mark.name == "parametrize")
    sources = [(name, row[0]) for name, row in zip(mark.kwargs["ids"], mark.args[1], strict=True)]
    driver = r'''
const vm=require('node:vm'),out={};
for(const [name,source] of JSON.parse(process.argv[1])){
 const values=[],context=vm.createContext({location:{hash:'tainted'},el:{set innerHTML(value){values.push(value)}}});
 vm.runInContext(source,context,{timeout:1000});out[name]=values;
}
process.stdout.write(JSON.stringify(out));
'''
    run = subprocess.run(["node", "-e", driver, json.dumps(sources)], capture_output=True, text=True, check=True, timeout=10)
    assert json.loads(run.stdout) == {
        "custom-global-eval-cleans-location-alias": ["safe"],
        "custom-eval-call-cleans-location-alias": ["safe"],
        "native-indirect-eval-control": ["tainted"],
    }
