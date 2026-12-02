"""Known object values decide logical assignment without evaluating the RHS."""

from __future__ import annotations

import json
import subprocess

import pytest

from tests.test_rules.test_endpoint_capture_runtime_authority import _scanner_snapshot

_CASES = {
    'function-or': ("let f=v=>v;f||=v=>'/wrong';fetch(f('/right'));", ['/right']),
    'function-nullish': ("let f=v=>v;f??=v=>'/wrong';fetch(f('/right'));", ['/right']),
    'function-and': ("let f=v=>'/wrong';f&&=v=>v;fetch(f('/right'));", ['/right']),
    'const-function-or': ("const f=v=>v;try{f||=v=>'/wrong';fetch(f('/right'))}catch{fetch('/caught')}", ['/right']),
    'const-function-nullish': ("const f=v=>v;try{f??=v=>'/wrong';fetch(f('/right'))}catch{fetch('/caught')}", ['/right']),
    'object-or-effect': ("let n=0;const x={};x||=(n++);fetch('/n/'+n);", ['/n/0']),
    'array-nullish-effect': ("let n=0;const x=[];x??=(n++);fetch('/n/'+n);", ['/n/0']),
    'object-and-effect': ("let n=0;let x={};x&&=(++n);fetch('/n/'+n);fetch('/x/'+x);", ['/n/1', '/x/1']),
    'nullish-positive': ("let f=null;f??=v=>v;fetch(f('/right'));", ['/right']),
    'falsy-or-positive': ("let f=0;f||=v=>v;fetch(f('/right'));", ['/right']),
}


@pytest.mark.parametrize('source,expected', _CASES.values(), ids=_CASES)
def test_object_logical_assignment_uses_binding_truthiness(source: str, expected: list[str]) -> None:
    rows, events = _scanner_snapshot(source)
    assert sorted(value for value, _confidence in rows) == sorted(expected)
    assert all(confidence == 'high' for _value, confidence in rows)
    assert events == ()


def test_object_logical_assignment_runtime_oracle() -> None:
    script = r'''
const vm=require('node:vm');const out={};
for(const [name,[source]] of Object.entries(JSON.parse(process.argv[1]))){
 const calls=[];vm.runInNewContext(source,{fetch:v=>calls.push(String(v))},{timeout:1000});out[name]=calls;
}process.stdout.write(JSON.stringify(out));
'''
    result = subprocess.run(['node', '-e', script, json.dumps(_CASES)], check=True, capture_output=True, encoding='utf-8', timeout=10)
    assert json.loads(result.stdout) == {name: expected for name, (_source, expected) in _CASES.items()}
