"""Separate scalar control-flow facts from observable host acquisition effects."""

from __future__ import annotations

import json
import subprocess

import pytest

from tests.test_detection_quality import test_static_atob_execution_authority_v2 as matrix

_GROUPS = (
    matrix._SCALAR_ATOB_D5A10_STATEMENT_FRONTIER_CASES,
    matrix._SCALAR_ATOB_D5A10_EVALUATED_EFFECT_CASES,
    matrix._SCALAR_ATOB_D5A10_PATTERN_VALUE_ABRUPT_CASES,
    matrix._SCALAR_ATOB_D5A10_COMPLETION_ITERATION_CASES,
    matrix._SCALAR_ATOB_D5A10_CORRELATION_WORK_CASES,
)
_CASES = tuple((f"{case.name}-{index}", variant) for group in _GROUPS for case in group
               for index, variant in enumerate(case.variants))
_CONTROLLED = tuple((f"{case.name}-{index}", variant)
                    for case in matrix._SCALAR_ATOB_D5A10_CORRELATION_WORK_CASES
                    for index, variant in enumerate(case.variants) if variant.outcome == "decoded")


def _lexical_source(source: str) -> str:
    return matrix._scalar_frontier_lexical_source(source)


@pytest.mark.parametrize("name,variant", _CONTROLLED, ids=[name for name, _ in _CONTROLLED])
def test_lexical_frontier_inputs_preserve_positive_correlation(name, variant) -> None:
    source = _lexical_source(variant.source())
    analysis, endpoints, events = matrix._scalar_atob_cfg_analysis_snapshot(source)
    assert analysis.authority_valid
    assert [row.decoded_value for row in analysis.atob_candidates] == [matrix._DECODED]
    unresolved_first_call = name == "two-use-frontier-cache-is-occurrence-specific-1"
    assert endpoints == (["${dynamic}", matrix._DECODED] if unresolved_first_call else [matrix._DECODED])
    assert events == (matrix._http_partial_events("implicit_coercion_unresolved") if unresolved_first_call else [])


def test_lexical_frontier_sources_retain_runtime_results() -> None:
    driver = r'''
const vm=require('node:vm'),fs=require('node:fs'),out={};
(async()=>{
 for(const [name,source] of JSON.parse(fs.readFileSync(0,'utf8'))){
  out[name]=[];
  for(const flag of [false,true,2]){
   const calls=[],context=vm.createContext({atob,fetch:value=>calls.push(String(value))});
   const names=['flag','other',...Array.from({length:16},(_,i)=>'noise'+i)];
   const controls=new vm.SyntheticModule(names,function(){
     for(const key of names)this.setExport(key,key==='flag'?flag:key==='other'?!flag:false);
   },{context});
   const module=new vm.SourceTextModule(source,{context});
   await module.link(()=>controls);await module.evaluate({timeout:1000});out[name].push(calls);
  }
 }
 process.stdout.write(JSON.stringify(out));
})().catch(error=>{process.stderr.write(error.stack);process.exitCode=1;});
'''
    completed = subprocess.run(
        ["node", "--experimental-vm-modules", "--no-warnings", "-e", driver],
        input=json.dumps([(name, _lexical_source(variant.source())) for name, variant in _CONTROLLED]),
        capture_output=True, text=True, check=True, timeout=15,
    )
    assert json.loads(completed.stdout) == {name: [[matrix._DECODED]] * 3 for name, _ in _CONTROLLED}


def test_original_frontier_sources_follow_runtime_completion_and_host_getters() -> None:
    driver = r'''
const vm=require('node:vm'),fs=require('node:fs'),result={};
const scenarios=[
 {flag:false,other:true,values:'[]',object:'{value:0}',throws:false},
 {flag:true,other:false,values:'[atob]',object:'{value:atob}',throws:true},
 {flag:2,other:2,values:'undefined',object:'null',throws:false},
 {flag:true,other:true,values:'[0,atob]',object:'{value:atob}',throws:false},
];
for(const [name,source] of JSON.parse(fs.readFileSync(0,'utf8'))){
 const ordinary=[],getters=[];
 for(const scenario of scenarios){
  for(const mode of ['ordinary','getters']){
   const calls=[],context=vm.createContext({atob,fetch:value=>calls.push(String(value))});
   vm.runInContext(`globalThis.window=globalThis;
     globalThis.flag=${JSON.stringify(scenario.flag)};globalThis.other=${JSON.stringify(scenario.other)};
     globalThis.once=true;globalThis.table={};globalThis.values=${scenario.values};globalThis.object=${scenario.object};
     globalThis.maybe=function(){if(${scenario.throws})throw 0;};
     globalThis.consume=function(){};globalThis.Constructor=function(){};globalThis.tag=function(){};
     for(let i=0;i<16;i++)globalThis['noise'+i]=Boolean(i%2);`,context);
   if(mode==='getters')vm.runInContext(`for(const name of [
     'flag','other','once','table','values','object','maybe','consume','Constructor','tag',
     ...Array.from({length:16},(_,i)=>'noise'+i)
   ]){const value=globalThis[name];Object.defineProperty(globalThis,name,{get(){fetch=()=>{};return value;}});}`,context);
   let error=null;
   try{vm.runInContext(source,context,{timeout:100});}catch(caught){
    error=caught.code==='ERR_SCRIPT_EXECUTION_TIMEOUT'?'timeout':caught.name;
    if(!['timeout','TypeError','ReferenceError'].includes(error))throw caught;
   }
   (mode==='ordinary'?ordinary:getters).push({calls,error});
  }
 }
 result[name]={ordinary,getters};
}
process.stdout.write(JSON.stringify(result));
'''
    completed = subprocess.run(
        ["node", "-e", driver], input=json.dumps([(name, variant.source()) for name, variant in _CASES]),
        capture_output=True, text=True, check=True, timeout=30,
    )
    actual = json.loads(completed.stdout)
    observed_ambiguous = 0
    for name, variant in _CASES:
        rows = actual[name]
        calls = {tuple(row["calls"]) for row in rows["ordinary"]}
        if variant.outcome == "decoded":
            assert calls == {(matrix._DECODED,)}, name
        elif variant.outcome == "empty":
            assert calls == {()}, name
        else:
            assert variant.outcome == "ambiguous", name
            assert calls <= {(), (matrix._DECODED,)}, name
            observed_ambiguous += calls == {(), (matrix._DECODED,)}
        if "globalThis." in variant.source():
            assert all(row["calls"] == [] for row in rows["getters"]), name
        for row in rows["ordinary"]:
            if row["error"] == "timeout":
                assert name.startswith(("known-true-while-continue-only", "known-true-normal-loops")), name
    assert observed_ambiguous >= 10


def test_number_pattern_can_observe_a_prototype_callable() -> None:
    case = next(case for case in matrix._SCALAR_ATOB_D5A10_PATTERN_VALUE_ABRUPT_CASES
                if case.name == "null-versus-nonnull-literal-object-pattern")
    source = case.variants[1].source()
    driver = r'''
const vm=require('node:vm'),calls=[];
const context=vm.createContext({atob,fetch:value=>calls.push(value)});
vm.runInContext('Object.defineProperty(Number.prototype,"value",{get(){return atob;}});',context);
vm.runInContext(JSON.parse(process.argv[1]),context);
process.stdout.write(JSON.stringify(calls));
'''
    completed = subprocess.run(["node", "-e", driver, json.dumps(source)], capture_output=True, text=True, check=True, timeout=10)
    assert json.loads(completed.stdout) == [matrix._DECODED]


def test_call_graph_work_inputs_distinguish_object_conversion_from_primitives() -> None:
    sources = [
        (f"{count}-{first}-{primitive}", matrix._static_atob_call_graph_work_source(
            noise_count=count, candidate_first=first, primitive_result=primitive,
        ))
        for count in (2, 3, 4) for first in (False, True) for primitive in (False, True)
    ]
    driver = r'''
const vm=require('node:vm'),fs=require('node:fs'),result={};
(async()=>{
 for(const [name,source] of JSON.parse(fs.readFileSync(0,'utf8'))){
  const calls=[],context=vm.createContext({atob,fetch:value=>calls.push(String(value))});
  const value=vm.runInContext('({toString(){atob=()=>"/api/replaced";return "/api/runtime";}})',context);
  const inputs=new vm.SyntheticModule(['runtimeValue'],function(){this.setExport('runtimeValue',value);},{context});
  const module=new vm.SourceTextModule(source,{context});
  await module.link(()=>inputs);await module.evaluate({timeout:1000});result[name]=calls;
 }
 process.stdout.write(JSON.stringify(result));
})().catch(error=>{process.stderr.write(error.stack);process.exitCode=1;});
'''
    completed = subprocess.run(
        ["node", "--experimental-vm-modules", "--no-warnings", "-e", driver],
        input=json.dumps(sources), capture_output=True, text=True, check=True, timeout=15,
    )
    expected = {}
    for count in (2, 3, 4):
        for first in (False, True):
            for primitive in (False, True):
                runtime = "object" if primitive else "/api/runtime"
                decoded = matrix._DECODED if primitive or first else "/api/replaced"
                expected[f"{count}-{first}-{primitive}"] = [decoded, runtime] if first else [runtime, decoded]
    assert json.loads(completed.stdout) == expected


@pytest.mark.parametrize("count,reverse", [(count, reverse) for count in (4, 5) for reverse in (False, True)])
def test_original_fallback_guards_report_ambient_authority(count, reverse, monkeypatch) -> None:
    monkeypatch.setattr(matrix.public_config_module, "_MAX_STATIC_ATOB_TRACE_WORK", 4)
    source = matrix._d5a10_fallback_nested_guard_source(count, reverse=reverse)
    if count == 5:
        source += "fetch(globalThis.runtimeValue);"
    analysis, endpoints, events = matrix._scalar_atob_cfg_analysis_snapshot(source)
    assert analysis.atob_candidates == ()
    assert endpoints == []
    event = matrix._call_graph_fallback_event(4)
    if count == 4:
        event = {**event, "phase": "static_atob_authority",
                 "reason": "static_atob_effect_authority_unresolved", "limit": 256}
    assert events == [event, *matrix._http_partial_events("ambient_property_read_unresolved")]


def test_original_linear_fallback_guard_reports_ambient_authority() -> None:
    analysis, endpoints, events = matrix._scalar_atob_cfg_analysis_snapshot(
        matrix._d5a10_fallback_independent_guard_source(12),
    )
    assert analysis.authority_valid and analysis.atob_candidates == ()
    assert endpoints == []
    assert events == matrix._http_partial_events("ambient_property_read_unresolved")


def test_fallback_guard_getters_can_replace_the_transport() -> None:
    sources = [("linear", matrix._d5a10_fallback_independent_guard_source(12))] + [
        (f"{count}-{reverse}", matrix._d5a10_fallback_nested_guard_source(count, reverse=reverse))
        for count in (4, 5) for reverse in (False, True)
    ]
    driver = r'''
const vm=require('node:vm'),fs=require('node:fs'),result={};
for(const [name,source] of JSON.parse(fs.readFileSync(0,'utf8'))){
 result[name]=['ordinary','getter'].map(mode=>{
  const calls=[],context=vm.createContext({atob,fetch:value=>calls.push(String(value))});
  for(const key of ['livePath',...Array.from({length:12},(_,i)=>'constructorPath'+i),
                   ...Array.from({length:5},(_,i)=>'guard'+i)]){
   if(mode==='ordinary')context[key]=true;
   else Object.defineProperty(context,key,{get(){context.fetch=()=>{};return true;}});
  }
  vm.runInContext(source,context,{timeout:1000});return calls;
 });
}
process.stdout.write(JSON.stringify(result));
'''
    result = subprocess.run(["node", "-e", driver], input=json.dumps(sources),
                            capture_output=True, text=True, check=True, timeout=15)
    assert json.loads(result.stdout) == {
        name: [["/api/fallback-frontier-linear" if name == "linear" else matrix._DECODED], []]
        for name, _ in sources
    }


def test_ambiguous_decoder_and_independent_call_remain_distinct_at_runtime() -> None:
    for branch, first in (("false", matrix._DECODED), ("true", matrix._ENCODED)):
        source = (
            f"const flag={branch},runtimeValue={{}};let d=atob;if(flag){{d=value=>value}}"
            f'fetch(d("{matrix._ENCODED}"));fetch(typeof runtimeValue);'
        )
        assert matrix._d5a14_node_fetch_oracle(source, mode="none") == [first, "object"]
    original = (
        'Object.defineProperty(globalThis,"flag",{get(){fetch=()=>{};return false;}});'
        "let d=atob;if(globalThis.flag){d=value=>value}"
        f'fetch(d("{matrix._ENCODED}"));fetch(globalThis.runtimeValue);'
    )
    assert matrix._d5a14_node_fetch_oracle(original, mode="none") == []
