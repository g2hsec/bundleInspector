"""Reflect.apply preserves the acquired target, receiver and live argument list."""

from __future__ import annotations

import json
import subprocess

import pytest

from tests.test_rules.test_endpoint_capture_runtime_authority import _scanner_snapshot

_CASES = {
    "fetch": ("Reflect.apply(fetch,null,['/native']);", ["/native", "/after"]),
    "alias": ("const invoke=Reflect.apply;invoke(fetch,null,['/native']);", ["/native", "/after"]),
    "helper": ("function use(url){fetch(url)}Reflect.apply(use,null,['/helper']);", ["/helper", "/after"]),
    "receiver": ("function use(){fetch(this.url)}Reflect.apply(use,{url:'/receiver'},[]);", ["/receiver", "/after"]),
    "return": ("function make(){return '/return'}fetch(Reflect.apply(make,null,[]));", ["/return", "/after"]),
    "throw": ("function fail(){throw 1}Reflect.apply(fail,null,[]);", []),
    "catch": ("function fail(){throw 1}try{Reflect.apply(fail,null,[])}catch{fetch('/caught')}", ["/caught", "/after"]),
    "late-vector": ("const args=['/old'];args[0]='/new';Reflect.apply(fetch,null,args);", ["/new", "/after"]),
    "getter-vector": ("const args=['/old'];Object.defineProperty(args,'0',{get(){fetch('/get');return '/new'}});Reflect.apply(fetch,null,args);", ["/get", "/new", "/after"]),
    "noncallable": ("Reflect.apply(0,null,[]);", []),
    "missing-vector": ("Reflect.apply(fetch,null);", []),
    "null-vector": ("Reflect.apply(fetch,null,null);", []),
    "primitive-vector": ("Reflect.apply(fetch,null,1);", []),
    "argument-prefix": ("Reflect.apply(0,null,[],fetch('/argument'));", ["/argument"]),
    "acquired-target": ("const send=fetch;Reflect.apply(fetch,null,[(fetch=()=>{},'/acquired')]);", ["/acquired", "/after"]),
    "replacement": ("Reflect.apply=()=>'/custom';fetch(Reflect.apply(fetch,null,[]));", ["/custom", "/after"]),
    "acquired-intrinsic": ("const invoke=Reflect.apply;Reflect.apply=()=>{};invoke(fetch,null,['/saved']);", ["/saved", "/after"]),
    "alias-replacement": ("const alias=Reflect;alias.apply=()=>'/custom';fetch(Reflect.apply(fetch,null,[]));", ["/custom", "/after"]),
    "descriptor": ("Object.defineProperty(Reflect,'apply',{value:()=>'/descriptor'});fetch(Reflect.apply());", ["/descriptor", "/after"]),
    "shadow": ("const Reflect={apply(){return '/shadow'}};fetch(Reflect.apply());", ["/shadow", "/after"]),
    "bound-fetch": ("const send=fetch.bind(null,'/bound');Reflect.apply(send,null,[]);", ["/bound", "/after"]),
    "bound-helper": ("function use(a,b){fetch(a+b)}const send=use.bind(null,'/bound');Reflect.apply(send,null,['-helper']);", ["/bound-helper", "/after"]),
    "bound-receiver": ("function use(){fetch(this.url)}const send=use.bind({url:'/bound'});Reflect.apply(send,{url:'/wrong'},[]);", ["/bound", "/after"]),
    "bound-rebound-arguments": ("function use(a,b,c){fetch(a+b+c)}const first=use.bind(null,'/one'),second=first.bind(null,'-two');Reflect.apply(second,null,['-three']);", ["/one-two-three", "/after"]),
    "bound-native-call": ("const call=Function.prototype.call.bind(fetch);Reflect.apply(call,null,[null,'/bound-call']);", ["/bound-call", "/after"]),
    "borrowed-call-bound": ("const send=fetch.bind(null);Reflect.apply(Function.prototype.call,send,[null,'/borrowed']);", ["/borrowed", "/after"]),
    "borrowed-apply-bound": ("const send=fetch.bind(null);Reflect.apply(Function.prototype.apply,send,[null,['/borrowed']]);", ["/borrowed", "/after"]),
}


@pytest.mark.parametrize("source,expected", _CASES.values(), ids=_CASES)
def test_reflect_apply_dispatch(source: str, expected: list[str]) -> None:
    rows, _events = _scanner_snapshot("const after=fetch;" + source + "after('/after');")
    assert sorted(value for value, _confidence in rows) == sorted(expected)


def test_reflect_apply_node_oracle() -> None:
    driver = r'''
const vm=require('node:vm');const cases=JSON.parse(process.argv[1]);const results={};
for(const [name,[source]] of Object.entries(cases)){
 const calls=[];const context=vm.createContext({fetch:value=>calls.push(String(value))});
 try{vm.runInContext("const after=fetch;"+source+"after('/after');",context,{timeout:1000})}
 catch(error){if(error!==1 && error.name!=='TypeError')throw error}
 results[name]=calls;
}
process.stdout.write(JSON.stringify(results));
'''
    completed = subprocess.run(
        ["node", "-e", driver, json.dumps(_CASES)], check=True, capture_output=True,
        text=True, timeout=10,
    )
    assert json.loads(completed.stdout) == {name: expected for name, (_source, expected) in _CASES.items()}
