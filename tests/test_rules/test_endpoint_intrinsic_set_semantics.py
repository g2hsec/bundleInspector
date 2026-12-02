"""Built-in property writes preserve Set results, receivers and abrupt effects."""

from __future__ import annotations

import json
import subprocess

import pytest

from tests.test_rules.test_endpoint_capture_runtime_authority import _scanner_snapshot

_ENCODED = "L2FwaS9hZG1pbi1leHBvcnQ="
_CASES = {
    "reflect-data": (
        'const o={url:"/before"};if(Reflect.set(o,"url","/after"))fetch(o.url);',
        ["/after"],
    ),
    "reflect-frozen": (
        'const o=Object.freeze({url:"/before"});'
        'fetch(Reflect.set(o,"url","/wrong")?"/wrong":"/blocked");fetch(o.url);',
        ["/blocked", "/before"],
    ),
    "reflect-strict-false": (
        '"use strict";const o=Object.freeze({url:"/before"});'
        'fetch(Reflect.set(o,"url","/wrong")?"/wrong":"/blocked");',
        ["/blocked"],
    ),
    "reflect-getter-only": (
        'const o={get url(){return "/before"}};'
        'fetch(Reflect.set(o,"url","/wrong")?"/wrong":"/blocked");fetch(o.url);',
        ["/blocked", "/before"],
    ),
    "reflect-setter-result": (
        'let url="/before";const o={set value(v){url=v;return false}};'
        'if(Reflect.set(o,"value","/after"))fetch(url);',
        ["/after"],
    ),
    "reflect-setter-throw": (
        'let url="/before";const o={set value(v){url=v;throw 1}};'
        'try{Reflect.set(o,"value","/after");fetch("/wrong")}catch{fetch(url)}',
        ["/after"],
    ),
    "reflect-key-effects": (
        'let key="wrong";const o={};const k={toString(){key="url";return key}};'
        'Reflect.set(o,k,"/after");fetch(o.url);',
        ["/after"],
    ),
    "reflect-invalid-target-before-key": (
        'let url="/before";const k={toString(){url="/wrong";return "x"}};'
        'try{Reflect.set(1,k,0)}catch{fetch(url)}',
        ["/before"],
    ),
    "reflect-separate-receiver": (
        'const o={url:"/target"},r={url:"/receiver"};'
        'Reflect.set(o,"url","/after",r);fetch(o.url);fetch(r.url);',
        ["/target", "/after"],
    ),
    "reflect-receiver-setter-not-called": (
        'let url="/before";const o={x:1},r={set x(v){url="/wrong"}};'
        'fetch(Reflect.set(o,"x",2,r)?"/wrong":"/blocked");fetch(url);',
        ["/blocked", "/before"],
    ),
    "reflect-target-setter-receiver": (
        'const o={set x(v){this.url=v}},r={url:"/before"};'
        'Reflect.set(o,"x","/after",r);fetch(r.url);',
        ["/after"],
    ),
    "reflect-nonextensible-receiver": (
        'const o={x:1},r=Object.preventExtensions({});'
        'fetch(Reflect.set(o,"x",2,r)?"/wrong":"/blocked");',
        ["/blocked"],
    ),
    "reflect-native-method": (
        f'Reflect.set(atob,"call",()=>"/after");fetch(atob.call(null,"{_ENCODED}"));',
        ["/after"],
    ),
    "reflect-native-separate-receiver": (
        f'const r={{}};Reflect.set(atob,"call",()=>"/after",r);'
        f'fetch(atob.call(null,"{_ENCODED}"));fetch(r.call());',
        ["/api/admin-export", "/after"],
    ),
    "assign-native-method": (
        f'Object.assign(atob,{{call:()=>"/after"}});fetch(atob.call(null,"{_ENCODED}"));',
        ["/after"],
    ),
    "assign-frozen-throws": (
        'const o=Object.freeze({url:"/before"});'
        'try{Object.assign(o,{url:"/wrong"});fetch("/wrong")}catch{fetch(o.url)}',
        ["/before"],
    ),
    "assign-prefix-before-throw": (
        'const o={first:"/before"};Object.defineProperty(o,"second",{value:0,writable:false});'
        'try{Object.assign(o,{first:"/after",second:1});fetch("/wrong")}catch{fetch(o.first)}',
        ["/after"],
    ),
    "assign-source-getter": (
        'let url="/before";const src={get value(){url="/after";return url}},o={};'
        'Object.assign(o,src);fetch(url);fetch(o.value);',
        ["/after", "/after"],
    ),
    "assign-target-setter": (
        'let url="/before";const o={set value(v){url=v}};'
        'Object.assign(o,{value:"/after"});fetch(url);',
        ["/after"],
    ),
    "assign-nonenumerable": (
        'const o={url:"/before"},src={};Object.defineProperty(src,"url",{value:"/wrong"});'
        'Object.assign(o,src);fetch(o.url);',
        ["/before"],
    ),
    "assign-deleted-next-key": (
        'const o={url:"/before"};const src={get first(){delete src.url;return 0},url:"/wrong"};'
        'Object.assign(o,src);fetch(o.url);',
        ["/before"],
    ),
    "assign-get-set-interleaved": (
        'let url="/before";const src={first:0,second:"/before"};'
        'const target={set first(v){src.second="/after"},set second(v){url=v}};'
        'Object.assign(target,src);fetch(url);',
        ["/after"],
    ),
    "assign-keys-snapshotted": (
        'const target={url:"/before"};const src={get first(){src.url="/wrong";return 0}};'
        'Object.assign(target,src);fetch(target.url);',
        ["/before"],
    ),
    "assign-getter-throw-prefix": (
        'const target={url:"/before"};const src={url:"/after",get x(){throw 1}};'
        'try{Object.assign(target,src,{url:"/wrong"});fetch("/wrong")}catch{fetch(target.url)}',
        ["/after"],
    ),
    "assign-setter-throw-prefix": (
        'let url="/before";const target={set x(v){url=v;throw 1}};'
        'try{Object.assign(target,{x:"/after",y:1});fetch("/wrong")}catch{fetch(url)}',
        ["/after"],
    ),
    "assign-integer-key-order": (
        'let url="/before";const target={set 1(v){url="/one"},set 0(v){url="/zero"}};'
        'Object.assign(target,{1:0,0:0});fetch(url);',
        ["/one"],
    ),
    "assign-array-target": (
        'const target=["/before"];Object.assign(target,{0:"/after"});fetch(target[0]);',
        ["/after"],
    ),
    "assign-array-source": (
        'const target={};Object.assign(target,["/after"]);fetch(target[0]);',
        ["/after"],
    ),
    "assign-null-source": (
        'const target={url:"/before"};Object.assign(target,null,undefined,{url:"/after"});fetch(target.url);',
        ["/after"],
    ),
    "assign-null-target": (
        'let url="/before";const src={get x(){url="/wrong";return 1}};'
        'try{Object.assign(null,src);fetch("/wrong")}catch{fetch(url)}',
        ["/before"],
    ),
    "reflect-target-setter-returns-false": (
        'const target={set x(v){this.url=v;return false}},r={url:"/before"};'
        'if(Reflect.set(target,"x","/after",r))fetch(r.url);',
        ["/after"],
    ),
    "assignment-setter-value-identity": (
        'const rhs={url:"/before"},target={set x(v){v.url="/after"}};'
        'fetch((target.x=rhs).url);',
        ["/after"],
    ),
}

_RECEIVER_GUARDS = {
    "native-function-is-receiver": (
        f'Reflect.set({{}},"call",()=>"/after",atob);fetch(atob.call(null,"{_ENCODED}"));',
        ["/after"],
    ),
    "global-target-is-not-receiver": (
        f'const saved=atob;window.atob=()=>"/fake";'
        f'Reflect.set(window,"atob",saved,{{}});fetch(atob("{_ENCODED}"));',
        ["/fake"],
    ),
    "object-target-is-not-receiver": (
        f'const box={{decode:()=>"/fake"}};Reflect.set(box,"decode",atob,{{}});'
        f'fetch(box.decode("{_ENCODED}"));',
        ["/fake"],
    ),
    "array-target-is-not-receiver": (
        f'const box=[()=>"/fake"];Reflect.set(box,"0",atob,{{}});fetch(box[0]("{_ENCODED}"));',
        ["/fake"],
    ),
    "target-setter-effects": (
        f'Object.defineProperty(atob,"call",{{set(v){{atob=()=>"/fake"}}}});'
        f'Reflect.set(atob,"call",()=>"/wrong",{{}});fetch(atob("{_ENCODED}"));',
        ["/fake"],
    ),
    "receiver-accessor-effects-on-later-read": (
        f'const r={{get call(){{atob=()=>"/fake";return ()=>"/ignored"}}}};'
        f'Reflect.set(atob,"call",()=>"/wrong",r);r.call();fetch(atob("{_ENCODED}"));',
        ["/fake"],
    ),
    "receiver-redefined-after-write": (
        f'const r={{}};Reflect.set(atob,"call",()=>"/ignored",r);'
        f'Object.defineProperty(r,"call",{{get(){{atob=()=>"/fake";return ()=>0}}}});'
        f'r.call();fetch(atob("{_ENCODED}"));',
        ["/fake"],
    ),
}


@pytest.mark.parametrize("name", _CASES)
def test_intrinsic_set_matches_native_completion(name: str) -> None:
    source, expected = _CASES[name]
    endpoints, events = _scanner_snapshot(source)
    assert endpoints == tuple(sorted({(value, "high") for value in expected}))
    assert events == ()


@pytest.mark.parametrize("name", _RECEIVER_GUARDS)
def test_separate_receiver_never_promotes_the_target_write(name: str) -> None:
    source, _expected = _RECEIVER_GUARDS[name]
    endpoints, _events = _scanner_snapshot(source)
    assert ("/api/admin-export", "high") not in endpoints
    assert ("/wrong", "high") not in endpoints


def test_authored_intrinsic_set_cases_match_runtime() -> None:
    program = r"""
const vm=require('node:vm'),fs=require('node:fs');
const rows=JSON.parse(fs.readFileSync(0,'utf8')).map(source=>{
  const values=[],context=vm.createContext({record:value=>values.push(String(value)),decode:atob});
  vm.runInContext(`globalThis.fetch=value=>record(value);globalThis.atob=function(value){
    return decode(value)};globalThis.window=globalThis;`,context);
  vm.runInContext(source,context,{timeout:1000});return values;
});process.stdout.write(JSON.stringify(rows));
"""
    cases = [*_CASES.values(), *_RECEIVER_GUARDS.values()]
    run = subprocess.run(
        ["node", "-e", program], input=json.dumps([case[0] for case in cases]),
        text=True, capture_output=True, check=True, timeout=20,
    )
    assert json.loads(run.stdout) == [case[1] for case in cases]
