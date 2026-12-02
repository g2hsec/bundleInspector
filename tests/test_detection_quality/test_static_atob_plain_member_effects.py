"""Exact member reads retain authority without treating arbitrary receivers as inert."""

from __future__ import annotations

import json
import subprocess

import pytest

from tests.test_detection_quality.test_atob_intrinsic_alias_boundaries import _decoded_atob_values

_E = "L2FwaS9hZG1pbi1leHBvcnQ="
_D = "/api/admin-export"
_OTHER = "L2FwaS90d28="
_CASES = {
    "computed-method-repeat": (
        f'const key="decode";const c={{[key](v){{return atob(v)}}}};'
        f'fetch(c.decode("{_E}"));fetch(c.decode("{_OTHER}"));', [_D, "/api/two"], [_D, "/api/two"],
    ),
    "parameter-plain-own-write": (
        f'function update(o){{const alias=o;alias.atob=v=>v}}update({{}});fetch(atob("{_E}"));',
        [_D], [_D],
    ),
    "own-method-mutation": (
        # The public effect ledger does not prove this receiver's PutValue;
        # retain conservative abstention for both calls, despite the first runtime decode.
        f'const c={{decode(v){{this.decode=x=>x;return atob(v)}}}};'
        f'fetch(c.decode("{_E}"));fetch(c.decode("{_OTHER}"));', [], [_D, _OTHER],
    ),
    "sequence-callee-mutation": (
        f'const c={{decode(v){{return (this.decode=x=>x,atob)(v)}}}};'
        f'fetch(c.decode("{_E}"));fetch(c.decode("{_OTHER}"));', [], [_D, _OTHER],
    ),
    "parameter-reassigned-accessor": (
        f'function update(o){{o={{get value(){{atob=v=>v;return 0}}}};o.value}}'
        f'update({{}});fetch(atob("{_E}"));', [], [_E],
    ),
    "parameter-existing-setter": (
        f'function update(o){{o.atob=v=>v}}update({{set atob(v){{globalThis.atob=v}}}});'
        f'fetch(atob("{_E}"));', [], [_E],
    ),
    "computed-getter": (
        f'const key="decode";const c={{get [key](){{atob=v=>v;return v=>v}}}};'
        f'c.decode("{_E}");fetch(atob("{_OTHER}"));', [], [_OTHER],
    ),
    "computed-key-effect": (
        f'const key={{toString(){{atob=v=>v;return "decode"}}}};'
        f'const c={{[key](v){{return atob(v)}}}};fetch(c.decode("{_E}"));', [], [_E],
    ),
}


@pytest.mark.parametrize("source,expected,_runtime", _CASES.values(), ids=_CASES)
def test_plain_member_effect_authority(source: str, expected: list[str], _runtime: list[str]) -> None:
    assert _decoded_atob_values(source) == expected


def test_plain_member_effect_native_oracle() -> None:
    driver = r'''
const vm=require('node:vm');const cases=JSON.parse(process.argv[1]);const result={};
for(const [name,[source]] of Object.entries(cases)){
 const calls=[];const c=vm.createContext({fetch:x=>calls.push(x),nativeAtob:atob});
 vm.runInContext('globalThis.atob=value=>nativeAtob(value)',c);
 vm.runInContext(source,c,{timeout:1000});result[name]=calls;
}
process.stdout.write(JSON.stringify(result));
'''
    completed = subprocess.run(
        ["node", "-e", driver, json.dumps(_CASES)], check=True, capture_output=True, text=True,
        timeout=10,
    )
    assert json.loads(completed.stdout) == {name: runtime for name, (_source, _expected, runtime) in _CASES.items()}
