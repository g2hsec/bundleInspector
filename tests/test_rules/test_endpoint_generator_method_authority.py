"""Generator continuations need an intact method and the invocation's receiver."""

from __future__ import annotations

import json
import subprocess

import pytest

from tests.test_rules.test_endpoint_capture_runtime_authority import _scanner_snapshot

_PREFIX = 'const send=fetch;function*g(){send("/generator-body");yield 1}const it=g();'
_NEGATIVES = {
    "own-getter": 'Object.defineProperty(it,"next",{get(){return ()=>({done:true})}});it.next();',
    "descriptor-map": 'Object.defineProperties(it,{next:{value:()=>({done:true})}});it.next();',
    "alias-getter": 'const alias=it;Object.defineProperty(alias,"next",{get(){return ()=>0}});it.next();',
    "conditional-getters": 'if(globalThis.flag)Object.defineProperty(it,"next",{get(){return ()=>0}});'
    'else Object.defineProperty(it,"next",{get(){return ()=>0}});it.next();',
    "spread-getter": 'Object.defineProperty(it,"next",{get(){return ()=>({done:true})}});[...it];',
    "for-of-getter": 'Object.defineProperty(it,"next",{get(){return ()=>({done:true})}});for(const x of it){}',
    "detached": 'const advance=it.next;try{advance()}catch{}',
    "wrong-object": 'const box={next:it.next};try{box.next()}catch{}',
    "wrong-call-receiver": 'try{it.next.call({})}catch{}',
    "wrong-bound-receiver": 'const advance=it.next.bind({});try{advance()}catch{}',
}
_POSITIVES = {
    "direct": (_PREFIX + 'it.next();', ["/generator-body"]),
    "bound": (_PREFIX + 'const advance=it.next.bind(it);advance();', ["/generator-body"]),
    "captured-before-getter": (
        _PREFIX + 'const advance=it.next.bind(it);'
        'Object.defineProperty(it,"next",{get(){return ()=>0}});advance();',
        ["/generator-body"],
    ),
    "borrowed-next": (
        'const send=fetch;function*a(){send("/wrong");yield 0}'
        'function*b(){send("/receiver-body");yield 0}'
        'const first=a(),second=b();first.next.call(second);',
        ["/receiver-body"],
    ),
}


@pytest.mark.parametrize("name", _NEGATIVES)
def test_mutated_or_detached_generator_cannot_publish_native_body(name: str) -> None:
    rows, _events = _scanner_snapshot(_PREFIX + _NEGATIVES[name])
    assert "/generator-body" not in {value for value, _confidence in rows}


@pytest.mark.parametrize("source,expected", _POSITIVES.values(), ids=_POSITIVES)
def test_generator_uses_effective_receiver(source: str, expected: list[str]) -> None:
    rows, _events = _scanner_snapshot(source)
    assert [value for value, _confidence in rows] == expected


def test_generator_method_authority_native_oracle() -> None:
    cases = {
        **{name: (_PREFIX + suffix, []) for name, suffix in _NEGATIVES.items()},
        **_POSITIVES,
    }
    driver = r'''
const vm=require('node:vm');
const cases=JSON.parse(process.argv[1]);const result={};
for(const [name,[source]] of Object.entries(cases)){
  const calls=[];const context=vm.createContext({fetch:url=>calls.push(String(url)),flag:true});
  vm.runInContext(source,context,{timeout:1000});result[name]=calls;
}
process.stdout.write(JSON.stringify(result));
'''
    completed = subprocess.run(
        ["node", "-e", driver, json.dumps(cases)], check=True, capture_output=True, text=True,
        timeout=10,
    )
    assert json.loads(completed.stdout) == {name: expected for name, (_source, expected) in cases.items()}
