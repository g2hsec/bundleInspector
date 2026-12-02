"""Invalid native atob inputs have no normal return, including late apply vectors."""

from __future__ import annotations

import json
import subprocess

import pytest

from tests.test_rules.test_endpoint_capture_runtime_authority import _scanner_snapshot

_ENCODED = "L2FwaS9hdG9iLWFyZ3VtZW50"
_CASES = {
    "missing": ("atob();", []),
    "undefined": ("atob(undefined);", []),
    "false": ("atob(false);", []),
    "negative-number": ("atob(-12);", []),
    "invalid-string": ("atob('*');", []),
    "call-missing": ("atob.call(null);", []),
    "call-unknown-receiver-invalid": ("atob.call(globalThis.receiver,'*');", []),
    "apply-empty": ("atob.apply(null,[]);", []),
    "apply-undefined-vector": ("atob.apply(null,undefined);", []),
    "apply-deleted": (
        f"const args=['{_ENCODED}'];const decode=atob.apply.bind(atob,null,args);"
        "delete args[0];decode();", [],
    ),
    "apply-truncated": (
        f"const args=['{_ENCODED}'];const decode=atob.apply.bind(atob,null,args);"
        "args.length=0;decode();", [],
    ),
    "apply-nonconfigurable-control": (
        f"const args=['{_ENCODED}'];const decode=atob.apply.bind(atob,null,args);"
        "Object.freeze(args);delete args[0];decode();", ["/after"],
    ),
    "apply-nonconfigurable-strict": (
        f"const args=['{_ENCODED}'];Object.freeze(args);"
        "function remove(){'use strict';delete args[0]}remove();", [],
    ),
    "bound-missing": ("const decode=atob.bind(null);decode();", []),
    "bound-invalid": ("const decode=atob.bind(null,undefined);decode();", []),
    "argument-prefix": ("atob(undefined,send('/argument'));", ["/argument"]),
    "caught": ("try{atob(undefined)}catch{send('/caught')}", ["/caught", "/after"]),
    "finally": ("try{atob(undefined)}finally{send('/finally')}", ["/finally"]),
    "null-control": ("atob(null);", ["/after"]),
    "true-control": ("atob(true);", ["/after"]),
    "number-control": ("atob(12);", ["/after"]),
    "empty-control": ("atob('');", ["/after"]),
    "bound-first-argument-control": (
        f"const decode=atob.bind(null,'{_ENCODED}');decode(undefined);", ["/after"],
    ),
    "custom-control": ("const atob=()=>null;atob();", ["/after"]),
    "coercion-control": (
        "atob({toString(){send('/coercion');return '*'}});", ["/coercion"],
    ),
}


@pytest.mark.parametrize("source,expected", _CASES.values(), ids=_CASES)
def test_native_atob_completion(source: str, expected: list[str]) -> None:
    rows, _events = _scanner_snapshot("const send=fetch;" + source + "send('/after');")
    assert sorted(value for value, _confidence in rows) == sorted(expected)


def test_native_atob_argument_completion_oracle() -> None:
    driver = r'''
const vm=require('node:vm');const cases=JSON.parse(process.argv[1]);const results={};
for(const [name,[source]] of Object.entries(cases)){
  const calls=[];const context=vm.createContext({atob,fetch:url=>calls.push(String(url))});
  try{vm.runInContext('const send=fetch;'+source+"send('/after');",context,{timeout:1000})}
  catch(error){if(!['TypeError','InvalidCharacterError'].includes(error.name))throw error}
  results[name]=calls;
}
process.stdout.write(JSON.stringify(results));
'''
    completed = subprocess.run(
        ["node", "-e", driver, json.dumps(_CASES)], check=True, capture_output=True,
        text=True, timeout=10,
    )
    assert json.loads(completed.stdout) == {name: expected for name, (_source, expected) in _CASES.items()}
