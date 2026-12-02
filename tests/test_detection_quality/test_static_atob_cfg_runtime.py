"""Execute the same lexical CFG controls independently of the static analyzer."""

from __future__ import annotations

import json
import subprocess

from tests.test_detection_quality import test_static_atob_execution_authority_v2 as matrix


def test_scalar_cfg_controlled_sources_match_runtime_branches() -> None:
    cases = tuple(
        case
        for group in (
            matrix._SCALAR_ATOB_CFG_SWITCH_CASES,
            matrix._SCALAR_ATOB_CFG_TRY_CASES,
            matrix._SCALAR_ATOB_CFG_DESTRUCTURING_CASES,
            matrix._SCALAR_ATOB_CFG_LOGICAL_CASES,
            matrix._SCALAR_ATOB_CFG_ITERATION_CASES,
            matrix._SCALAR_ATOB_CFG_CORRELATION_CASES,
        )
        for case in group
    )
    driver = r'''
const vm=require('node:vm');const result={};
const scenarios=[
  ['left',false,false,false,false], ['blocked',true,true,true,true],
  ['repair',true,false,true,false], ['other',false,true,false,true],
  ['pre',true,true,false,false], ['left',false,false,true,true],
];
(async()=>{
 for(const [name,source] of JSON.parse(process.argv[1])){
  result[name]=[];
  for(const values of scenarios){
   const calls=[];const context=vm.createContext({
     nativeAtob:globalThis.atob,fetch:value=>calls.push(String(value)),
   });
   vm.runInContext(`globalThis.window=globalThis;globalThis.atob=function(value){
     'use strict';if(this!==null&&this!==undefined&&this!==globalThis)throw new TypeError();
     return nativeAtob(value);
   }`,context);
   const names=['fixtureMode','fixtureFlag','fixtureFirstFlag','fixtureSecondFlag','fixtureThrows'];
   const controls=new vm.SyntheticModule(names,function(){
     for(let i=0;i<names.length;i++)this.setExport(names[i],values[i]);
   },{context});
   const module=new vm.SourceTextModule(source,{context});
   await module.link(name=>{if(name!=='fixture-controls')throw new Error(name);return controls;});
   try{await module.evaluate({timeout:1000});}catch(error){
     if(!['TypeError','ReferenceError'].includes(error.name))throw error;
   }
   result[name].push(calls);
  }
 }
 process.stdout.write(JSON.stringify(result));
})().catch(error=>{process.stderr.write(String(error.stack));process.exitCode=1;});
'''
    completed = subprocess.run(
        ['node', '--experimental-vm-modules', '--no-warnings', '-e', driver,
         json.dumps([(case.name, case.source()) for case in cases])],
        check=True, capture_output=True, encoding='utf-8', timeout=20,
    )
    results = json.loads(completed.stdout)
    expected = {
        'decoded': {(matrix._DECODED,)},
        'encoded': {(matrix._ENCODED,)},
        'empty': {()},
        'ambiguous': {(), (matrix._DECODED,)},
    }
    for case in cases:
        assert {tuple(row) for row in results[case.name]} == expected[case.outcome], case.name


def test_original_cfg_ambient_getters_can_replace_the_transport() -> None:
    cases = [
        next(c for c in matrix._SCALAR_ATOB_CFG_SWITCH_CASES if c.name == 'unknown-all-valid'),
        next(c for c in matrix._SCALAR_ATOB_CFG_CORRELATION_CASES
             if c.name == 'captured-same-condition-repairs-invalid-path'),
        next(c for c in matrix._SCALAR_ATOB_CFG_TRY_CASES
             if c.name == 'unknown-call-both-completions-valid'),
    ]
    driver = r'''
const vm=require('node:vm');const result=[];
for(const source of JSON.parse(process.argv[1])){
 const calls=[];const context=vm.createContext({nativeAtob:globalThis.atob,fetch:v=>calls.push(String(v))});
 vm.runInContext(`globalThis.window=globalThis;globalThis.atob=nativeAtob;
   for(const name of ['mode','flag','maybe'])Object.defineProperty(globalThis,name,{get(){
     globalThis.fetch=()=>{};return name==='maybe'?()=>{}:name==='mode'?'left':true;
   }});`,context);
 vm.runInContext(source,context,{timeout:1000});result.push(calls);
}
process.stdout.write(JSON.stringify(result));
'''
    completed = subprocess.run(
        ['node', '-e', driver, json.dumps([case.original_source() for case in cases])],
        check=True, capture_output=True, encoding='utf-8', timeout=10,
    )
    assert json.loads(completed.stdout) == [[], [], []]
