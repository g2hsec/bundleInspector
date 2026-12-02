"""An unknown host getter may replace globals after a callee was acquired."""

from __future__ import annotations

import json
import subprocess

import pytest

from tests.test_rules.test_endpoint_capture_runtime_authority import _scanner_snapshot

_CASES = {
    "read-before-call": ('const value=globalThis.input;fetch("/after");', []),
    "qualified-call": ('void globalThis.input;globalThis.fetch("/after");', []),
    "saved-callee": ('const send=fetch;void globalThis.input;send("/captured");', ["/captured"]),
    "argument-after-callee": ('fetch((globalThis.input,"/captured"));fetch("/after");', ["/captured"]),
    "ordinary-data-control": (
        'Object.defineProperty(globalThis,"input",{value:true});void globalThis.input;fetch("/after");', ["/after"],
    ),
    "known-getter-control": (
        'Object.defineProperty(globalThis,"input",{get(){return true}});void globalThis.input;fetch("/after");', ["/after"],
    ),
}


@pytest.mark.parametrize("name", _CASES)
def test_unknown_host_get_preserves_only_acquired_native_calls(name: str) -> None:
    source, expected = _CASES[name]
    rows, events = _scanner_snapshot(source)
    assert sorted(value for value, _confidence in rows) == sorted(expected)
    if name in {"read-before-call", "qualified-call", "saved-callee", "argument-after-callee"}:
        assert any(event.get("reason") == "ambient_property_read_unresolved" for event in events)


def test_unknown_host_get_native_oracle() -> None:
    driver = r'''
const vm=require('node:vm');const cases=JSON.parse(process.argv[1]);const results={};
for(const [name,[source]] of Object.entries(cases)){
  const calls=[];const scope={fetch:url=>calls.push(String(url))};
  Object.defineProperty(scope,'input',{configurable:true,get(){scope.fetch=()=>null;return true}});
  vm.runInNewContext(source,scope,{timeout:1000});results[name]=calls;
}
process.stdout.write(JSON.stringify(results));
'''
    completed = subprocess.run(
        ["node", "-e", driver, json.dumps(_CASES)], check=True, capture_output=True,
        text=True, timeout=10,
    )
    assert json.loads(completed.stdout) == {name: expected for name, (_source, expected) in _CASES.items()}
