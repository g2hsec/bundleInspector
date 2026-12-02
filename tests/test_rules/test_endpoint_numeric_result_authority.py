"""Arithmetic's normal result is never callable, even when its value is unknown."""

from __future__ import annotations

import json
import subprocess

import pytest

from tests.test_rules.test_endpoint_capture_runtime_authority import _scanner_snapshot

_OPERATIONS = (
    'd+=""', 'd-=1', 'd*=2', 'd/=2', 'd%=2', 'd**=2',
    'd<<=1', 'd>>=1', 'd>>>=1', 'd&=1', 'd|=1', 'd^=1', 'd++', '--d',
)


def _source(operation: str, *, member: bool = False) -> str:
    declaration = 'const box={d:atob};' if member else 'let d=atob;'
    target = 'box.d' if member else 'd'
    update = operation.replace('d', target)
    statement = f'const result=({update});' if member else update + ';'
    callee = 'result' if member else target
    return (
        'const send=fetch;'
        + declaration
        + f'try{{{statement}{callee}(send("/argument"));send("/unreachable")}}'
        'catch(error){send("/caught")}'
    )


@pytest.mark.parametrize('operation', _OPERATIONS)
@pytest.mark.parametrize('member', [False, True], ids=['binding', 'member-expression-result'])
def test_unknown_arithmetic_result_cannot_reach_a_call(operation: str, member: bool) -> None:
    rows, events = _scanner_snapshot(_source(operation, member=member))
    assert sorted(value for value, _confidence in rows) == ['/argument', '/caught']
    assert events == ({
        'component': 'endpoint_detector',
        'rule_id': 'endpoint-detector',
        'phase': 'http_provenance',
        'reason': 'member_update_semantics_unresolved',
        'partial_results': True,
        'limit': 0,
        'coverage_preserved': True,
    },)


def test_arithmetic_result_callability_matches_independent_runtime() -> None:
    cases = {
        f'{member}:{operation}': _source(operation, member=member)
        for member in (False, True)
        for operation in _OPERATIONS
    }
    driver = r'''
const vm=require('node:vm');const result={};
for(const [key,source] of Object.entries(JSON.parse(process.argv[1]))){
  const hits=[];
  vm.runInNewContext(source,{atob:globalThis.atob,fetch:v=>hits.push(String(v))},{timeout:1000});
  result[key]=hits;
}
process.stdout.write(JSON.stringify(result));
'''
    completed = subprocess.run(
        ['node', '-e', driver, json.dumps(cases)],
        check=True, capture_output=True, encoding='utf-8', timeout=10,
    )
    assert json.loads(completed.stdout) == {key: ['/argument', '/caught'] for key in cases}
