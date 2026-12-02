"""Tracked array methods share their prototype while preserving acquired bodies."""

from __future__ import annotations

import json
import subprocess

import pytest

from tests.test_rules.test_endpoint_capture_runtime_authority import _scanner_snapshot

_CASES = {
    "read": ("const p=Array.prototype;const push=p.push;fetch('/read');", ["/read"]),
    "custom-push": ("const a=['/old'];Array.prototype.push=function(v){this[0]=v};a.push('/new');fetch(a[0]);", ["/new"]),
    "custom-shift": ("const a=['/old'];Array.prototype.shift=()=>'/custom';fetch(a.shift());fetch(a[0]);", ["/custom", "/old"]),
    "custom-fill": ("const a=['/old'];Array.prototype.fill=function(){};a.fill('/unused');fetch(a[0]);", ["/old"]),
    "custom-join": ("const a=['/old'];Array.prototype.join=()=>'/custom';fetch(a.join());", ["/custom"]),
    "alias": ("const p=Array.prototype;const a=['/old'];p.shift=()=>'/custom';fetch(a.shift());", ["/custom"]),
    "restore": ("const p=Array.prototype,shift=p.shift;const a=['/old'];p.shift=()=>'/custom';p.shift=shift;fetch(a.shift());", ["/old"]),
    "cross-name": ("const p=Array.prototype,a=['/first','/second'];p.push=p.shift;fetch(a.push());fetch(a[0]);", ["/first", "/second"]),
    "own-wins": ("const a=['/old'];a.shift=()=>'/own';Array.prototype.shift=()=>'/prototype';fetch(a.shift());", ["/own"]),
    "delete": ("delete Array.prototype.shift;try{['/old'].shift()}catch{fetch('/caught')}", ["/caught"]),
    "readonly": ("Object.defineProperty(Array.prototype,'shift',{writable:false});Array.prototype.shift=()=>'/custom';fetch(['/old'].shift());", ["/old"]),
    "shadow": ("const Array={prototype:{}};Array.prototype.shift=()=>'/custom';fetch(['/old'].shift());", ["/old"]),
}


@pytest.mark.parametrize("source,expected", _CASES.values(), ids=_CASES)
def test_array_prototype_dispatch(source: str, expected: list[str]) -> None:
    rows, _events = _scanner_snapshot(source)
    assert sorted(value for value, _confidence in rows) == sorted(expected)


def test_array_prototype_node_oracle() -> None:
    driver = r'''
const vm=require('node:vm');const cases=JSON.parse(process.argv[1]);const results={};
for(const [name,[source]] of Object.entries(cases)){
 const calls=[];const context=vm.createContext({fetch:value=>calls.push(String(value))});
 vm.runInContext(source,context,{timeout:1000});results[name]=calls;
}
process.stdout.write(JSON.stringify(results));
'''
    completed = subprocess.run(
        ["node", "-e", driver, json.dumps(_CASES)], check=True, capture_output=True,
        text=True, timeout=10,
    )
    assert json.loads(completed.stdout) == {name: expected for name, (_source, expected) in _CASES.items()}
