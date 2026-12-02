"""Ordinary Set observes inherited callable and array descriptors."""

from __future__ import annotations

import json
import subprocess

import pytest

from tests.test_rules.test_endpoint_capture_runtime_authority import _scanner_snapshot

_ENCODED = "L2FwaS9wcm90b3R5cGU="
_CASES = {
    "native-inherited-setter": (
        "let url='/before';Object.defineProperty(Function.prototype,'call',"
        "{set(v){url='/after'}});atob.call=()=>0;fetch(url);", ["/after"],
    ),
    "native-setter-throw": (
        "let url='/before';Object.defineProperty(Function.prototype,'call',"
        "{set(v){url='/after';throw 1}});try{atob.call=fetch('/rhs');"
        "fetch('/wrong')}catch{fetch(url)}", ["/rhs", "/after"],
    ),
    "native-getter-only-sloppy": (
        "Object.defineProperty(Function.prototype,'call',{get(){return ()=>'/prototype'}});"
        "atob.call=()=>'/wrong';fetch(atob.call());", ["/prototype"],
    ),
    "native-getter-only-strict": (
        "'use strict';Object.defineProperty(Function.prototype,'call',{get(){return ()=>0}});"
        "try{atob.call=()=>0;fetch('/wrong')}catch{fetch('/caught')}", ["/caught"],
    ),
    "native-readonly-sloppy": (
        "Object.defineProperty(Function.prototype,'call',{writable:false});"
        f"atob.call=()=>'/wrong';fetch(atob.call(null,'{_ENCODED}'));", ["/api/prototype"],
    ),
    "native-readonly-strict": (
        "'use strict';Object.defineProperty(Function.prototype,'call',{writable:false});"
        "try{atob.call=()=>0;fetch('/wrong')}catch{fetch('/caught')}", ["/caught"],
    ),
    "native-own-data-masks-setter": (
        "let url='/before';atob.call=()=>'/own';"
        "Object.defineProperty(Function.prototype,'call',{set(){url='/wrong'}});"
        "atob.call=()=>'/after';fetch(atob.call());fetch(url);", ["/after", "/before"],
    ),
    "native-assign-setter": (
        "let url='/before';Object.defineProperty(Function.prototype,'call',"
        "{set(v){url='/after'}});Object.assign(atob,{call:()=>0});fetch(url);", ["/after"],
    ),
    "native-reflect-inherited-receiver": (
        "const receiver={url:'/before'};Object.defineProperty(Function.prototype,'call',"
        "{set(v){this.url=v}});if(Reflect.set(atob,'call','/after',receiver))fetch(receiver.url);",
        ["/after"],
    ),
    "native-reflect-receiver-setter-not-called": (
        "let url='/before';Object.defineProperty(Function.prototype,'call',"
        "{set(){url='/wrong'}});const target={call:0};"
        "Reflect.set(target,'call',()=>'/own',atob);fetch(atob.call());fetch(url);",
        ["/own", "/before"],
    ),
    "array-inherited-setter": (
        "let url='/before';const a=[];Object.defineProperty(Array.prototype,'push',"
        "{set(){url='/after'}});a.push=()=>0;fetch(url);", ["/after"],
    ),
    "array-getter-only-strict": (
        "'use strict';const a=[];Object.defineProperty(Array.prototype,'push',{get(){return ()=>0}});"
        "try{a.push=()=>0;fetch('/wrong')}catch{fetch('/caught')}", ["/caught"],
    ),
    "array-readonly-sloppy": (
        "const a=['/a','b'];Object.defineProperty(Array.prototype,'join',{writable:false});"
        "a.join=()=>'/wrong';fetch(a.join('/'));", ["/a/b"],
    ),
    "array-own-data-masks-setter": (
        "let url='/before';const a=[];a.push=()=>'/own';"
        "Object.defineProperty(Array.prototype,'push',{set(){url='/wrong'}});"
        "a.push=()=>'/after';fetch(a.push());fetch(url);", ["/after", "/before"],
    ),
}


@pytest.mark.parametrize("source,expected", _CASES.values(), ids=_CASES)
def test_intrinsic_prototype_set_effects(source: str, expected: list[str]) -> None:
    endpoints, _events = _scanner_snapshot(source)
    assert sorted(value for value, _confidence in endpoints) == sorted(expected)


def test_authored_intrinsic_prototype_set_node_oracle() -> None:
    worker = r"""
const vm=require('node:vm'),fs=require('node:fs'),out={};
for(const [name,[source]] of Object.entries(JSON.parse(fs.readFileSync(0,'utf8')))){
 const calls=[],context=vm.createContext({nativeAtob:atob,fetch:value=>calls.push(String(value))});
 vm.runInContext('globalThis.atob=function(value){return nativeAtob(value)}',context);
 vm.runInContext(source,context,{timeout:1000});out[name]=calls;
}process.stdout.write(JSON.stringify(out));
"""
    done = subprocess.run(
        ["node", "-e", worker], input=json.dumps(_CASES),
        text=True, capture_output=True, check=True, timeout=10,
    )
    assert json.loads(done.stdout) == {name: expected for name, (_source, expected) in _CASES.items()}
