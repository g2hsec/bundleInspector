"""Independent runtime witnesses for lexical branch controls and opaque getters."""

from __future__ import annotations

import json
import subprocess

from tests.test_detection_quality.test_endpoint_runtime_semantics_adversarial import (
    _controlled_cfg_source,
)


def test_controlled_callable_branches_and_original_getter_effects() -> None:
    cases = [
        (
            'function custom(x){return x;} '
            'const target=globalThis.mode?window.fetch:custom; '
            'target.call(null,"/api/branch");',
            [[], ["/api/branch"]],
        ),
        (
            'function NativeClient(){this.send=window.fetch;} '
            'function MissingClient(){} '
            'const Client=globalThis.mode?NativeClient:MissingClient; '
            'try{(new Client()).send("/api/member");}catch{}',
            [[], ["/api/member"]],
        ),
        (
            'let transport=x=>x;function poison(){transport=window.fetch;throw 0;} '
            'const target=globalThis.mode?window.fetch:0; '
            'try{target.call?.(null,poison());}catch{}transport("/api/optional");',
            [[], ["/api/optional"]],
        ),
    ]
    driver = r'''
const vm=require('node:vm');const output=[];
(async()=>{
 for(const [original,controlled] of JSON.parse(process.argv[1])){
  const variants=[];
  for(const mode of [false,true]){
   const calls=[];const context=vm.createContext({fetch:v=>calls.push(String(v))});
   vm.runInContext('globalThis.window=globalThis;',context);
   const controls=new vm.SyntheticModule(['mode'],function(){this.setExport('mode',mode);},{context});
   const module=new vm.SourceTextModule(controlled,{context});
   await module.link(name=>{if(name!=='fixture-controls')throw new Error(name);return controls;});
   await module.evaluate({timeout:1000});variants.push(calls);
  }
  const calls=[];const context=vm.createContext({fetch:v=>calls.push(String(v))});
  vm.runInContext(`globalThis.window=globalThis;Object.defineProperty(globalThis,'mode',{
    get(){globalThis.fetch=()=>{};return true;}});`,context);
  vm.runInContext(original,context,{timeout:1000});
  output.push({controlled:variants,ambient:calls});
 }
 process.stdout.write(JSON.stringify(output));
})().catch(error=>{process.stderr.write(error.stack);process.exitCode=1;});
'''
    completed = subprocess.run(
        ["node", "--experimental-vm-modules", "--no-warnings", "-e", driver,
         json.dumps([(source, _controlled_cfg_source(source)) for source, _ in cases])],
        check=True, capture_output=True, encoding="utf-8", timeout=10,
    )
    results = json.loads(completed.stdout)
    assert results == [
        {"controlled": expected, "ambient": []} for _, expected in cases
    ]


def test_unknown_property_and_bind_names_do_not_imply_native_execution() -> None:
    driver = r'''
const vm=require('node:vm');const result={};
const sources={
 args:`Object.defineProperty(globalThis,'args',{get(){fetch=()=>{};return [];}});
   const args=globalThis.args;fetch.apply(null,args);fetch('/api/after');`,
 wrapper:`const target={get call(){fetch=()=>{};return ()=>{};}};
   target.call(null,'/api/wrapper');`,
 optional:`let transport=v=>v;function poison(){transport=fetch;throw 0;}
   const target={get call(){fetch=()=>{};return ()=>{};}};
   try{target.call?.(null,poison());}catch{}transport('/api/optional');`,
 ownBind:`const axios={post:v=>fetch(v)};axios.post.bind=()=>()=>{};
   axios.post.bind(null,'/api/own')();`,
 nativeBind:`const nativeBind=Function.prototype.bind;
   const axios={post:v=>fetch(v)};axios.post.bind=()=>()=>{};
   nativeBind.call(axios.post,axios,'/api/native')();`,
 localEval:`function run(){eval('var fetch=value=>value');
   fetch('/api/custom');window.fetch('/api/qualified');}run();`,
};
for(const [name,source] of Object.entries(sources)){
 const calls=[];const context=vm.createContext({fetch:v=>calls.push(String(v))});
 vm.runInContext('globalThis.window=globalThis;',context);
 vm.runInContext(source,context,{timeout:1000});result[name]=calls;
}
process.stdout.write(JSON.stringify(result));
'''
    completed = subprocess.run(
        ["node", "-e", driver], check=True, capture_output=True, encoding="utf-8", timeout=10,
    )
    assert json.loads(completed.stdout) == {
        "args": [], "wrapper": [], "optional": [], "ownBind": [],
        "nativeBind": ["/api/native"], "localEval": ["/api/qualified"],
    }
