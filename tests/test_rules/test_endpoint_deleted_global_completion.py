"""A deleted global name differs from an undefined property read."""

from __future__ import annotations

import json
import subprocess

import pytest

from tests.test_rules.test_endpoint_capture_runtime_authority import _scanner_snapshot

_CASES = {
    "bare-callee": ('const send=fetch;delete globalThis.fetch;fetch(send("/api/dead"));globalThis.fetch=send;fetch("/api/after");', []),
    "qualified-callee": ('const send=fetch;delete globalThis.fetch;globalThis.fetch(send("/api/argument"));globalThis.fetch=send;fetch("/api/dead");', ["/api/argument"]),
    "bare-optional": ('const send=fetch;delete globalThis.fetch;fetch?.(send("/api/dead"));send("/api/after");', []),
    "qualified-optional": ('const send=fetch;delete globalThis.fetch;globalThis.fetch?.(send("/api/dead"));send("/api/after");', ["/api/after"]),
    "plain-read": ('const send=fetch;delete globalThis.fetch;const value=fetch;send("/api/dead");', []),
    "qualified-read": ('const send=fetch;delete globalThis.fetch;send(globalThis.fetch===undefined?"/api/missing":"/api/dead");', ["/api/missing"]),
    "typeof-bare": ('const send=fetch;delete globalThis.fetch;send(typeof fetch==="undefined"?"/api/missing":"/api/dead");', ["/api/missing"]),
    "caught-restore": ('const send=fetch;delete globalThis.fetch;try{fetch("/api/dead")}catch{globalThis.fetch=send}fetch("/api/restored");', ["/api/restored"]),
    "nonconfigurable": ('Object.defineProperty(globalThis,"fetch",{configurable:false});delete globalThis.fetch;fetch("/api/native");', ["/api/native"]),
    "strict-nonconfigurable": ('"use strict";Object.defineProperty(globalThis,"fetch",{configurable:false});try{delete globalThis.fetch;fetch("/api/dead")}catch{fetch("/api/caught")}', ["/api/caught"]),
    "lexical-shadow": ('const send=fetch;{const fetch=send;delete globalThis.fetch;fetch("/api/lexical");}', ["/api/lexical"]),
    "update-missing": ('const send=fetch;delete globalThis.fetch;try{fetch++;send("/api/dead")}catch{send("/api/caught")}', ["/api/caught"]),
    "compound-missing": ('const send=fetch;delete globalThis.fetch;try{fetch+=(send("/api/dead"),1)}catch{send("/api/caught")}', ["/api/caught"]),
    "strict-put": ('"use strict";const send=fetch;delete globalThis.fetch;try{fetch=(send("/api/rhs"),send);send("/api/dead")}catch{send("/api/caught")}', ["/api/rhs", "/api/caught"]),
    "sloppy-put": ('const send=fetch;delete globalThis.fetch;fetch=send;fetch("/api/restored");', ["/api/restored"]),
    "bare-delete": ('const send=fetch;delete fetch;try{fetch("/api/dead")}catch{send("/api/caught")}', ["/api/caught"]),
    "delete-missing": ('const send=fetch;delete globalThis.fetch;delete fetch;send("/api/after");', ["/api/after"]),
    "delete-lexical": ('const send=fetch;{const fetch=send;send(delete fetch?"/api/dead":"/api/retained");fetch("/api/lexical")}', ["/api/retained", "/api/lexical"]),
    "logical-missing": ('const send=fetch;delete globalThis.fetch;try{fetch||=send("/api/dead")}catch{send("/api/caught")}', ["/api/caught"]),
    "strict-pattern": ('"use strict";const send=fetch;delete globalThis.fetch;try{({value:fetch}={value:send});send("/api/dead")}catch{send("/api/caught")}', ["/api/caught"]),
    "sloppy-pattern": ('const send=fetch;delete globalThis.fetch;({value:fetch}={value:send});fetch("/api/restored");', ["/api/restored"]),
}
for _native, _expression in {
    "Request": 'new Request("/api/dead")',
    "URL": 'new URL("/api/dead","https://example.test")',
    "XMLHttpRequest": "new XMLHttpRequest()",
    "atob": 'atob("L2FwaS9kZWFk")',
}.items():
    _CASES["deleted-" + _native] = (
        f'delete globalThis.{_native};try{{{_expression};fetch("/api/dead")}}catch{{fetch("/api/caught")}}',
        ["/api/caught"],
    )


@pytest.mark.parametrize("name", _CASES)
def test_deleted_global_completion(name):
    source, expected = _CASES[name]
    rows, _events = _scanner_snapshot(source)
    assert sorted(value for value, _confidence in rows) == sorted(expected)


def test_deleted_global_native_oracle():
    driver = r'''
const cp=require('node:child_process');const cases=JSON.parse(process.argv[1]);const results={};
const child=`const calls=[];globalThis.fetch=v=>calls.push(String(v));globalThis.Request=class{};globalThis.XMLHttpRequest=class{};globalThis.atob=v=>Buffer.from(v,'base64').toString('binary');try{new Function(process.argv[1])()}catch(error){if(!['ReferenceError','TypeError'].includes(error.name))throw error}process.stdout.write(JSON.stringify(calls));`;
for(const [name,[source]] of Object.entries(cases)){
  // A fresh real global also checks strict Put/Delete; Node's contextified
  // sandbox has different descriptor behavior for these operations.
  const result=cp.spawnSync(process.execPath,['-e',child,source],{encoding:'utf8',timeout:1000});
  if(result.status!==0)throw new Error(result.stderr);results[name]=JSON.parse(result.stdout);
}process.stdout.write(JSON.stringify(results));
'''
    result = subprocess.run(["node", "-e", driver, json.dumps(_CASES)],
                            capture_output=True, text=True, check=True, timeout=10)
    assert json.loads(result.stdout) == {name: expected for name, (_source, expected) in _CASES.items()}
