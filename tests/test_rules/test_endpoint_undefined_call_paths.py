"""A definitely undefined callee throws without invalidating a separate HTTP path."""

from __future__ import annotations

import json
import subprocess

import pytest

from tests.test_rules.test_endpoint_capture_runtime_authority import _scanner_snapshot

_CASES = (
    'const f=flag?fetch:undefined;f("/real");',
    'const f=flag?undefined:fetch;f("/real");',
    'const f=flag?{send:fetch}:{};f.send("/real");',
    'const f=flag?{}:{send:fetch};f.send("/real");',
    'function A(){this.send=fetch}function B(){}const C=flag?A:B;new C().send("/real");',
    'function A(){this.send=fetch}function B(){}const C=flag?B:A;new C().send("/real");',
    'const send=fetch;const f=flag?fetch:undefined;f((send("/argument"),"/real"));',
    'const send=fetch;const f=flag?{send:fetch}:{};f.send((send("/argument"),"/real"));',
)


@pytest.mark.parametrize('source', _CASES)
def test_undefined_call_does_not_erase_completed_native_alternative(source: str) -> None:
    rows, events = _scanner_snapshot('import{flag}from"fixture-controls";' + source)
    expected = {'/real', '/argument'} if '/argument' in source else {'/real'}
    assert {value for value, _confidence in rows} == expected
    assert all(confidence == 'high' for _value, confidence in rows)
    assert events == ()


def test_undefined_call_branches_and_argument_order_match_runtime() -> None:
    driver = r'''
const vm=require('node:vm');const rows=[];
for(const source of JSON.parse(process.argv[1])){
 const paths=[];
 for(const flag of [false,true]){
  const calls=[];
  try{vm.runInNewContext(source,{flag,fetch:v=>calls.push(String(v))},{timeout:1000})}
  catch(error){if(error.name!=='TypeError')throw error}
  paths.push(calls);
 }
 rows.push(paths);
}process.stdout.write(JSON.stringify(rows));
'''
    completed = subprocess.run(
        ['node', '-e', driver, json.dumps(_CASES)],
        check=True, capture_output=True, encoding='utf-8', timeout=10,
    )
    observed = json.loads(completed.stdout)
    for source, paths in zip(_CASES, observed, strict=True):
        expected = {('/argument',), ('/argument', '/real')} if '/argument' in source else {(), ('/real',)}
        assert {tuple(path) for path in paths} == expected
