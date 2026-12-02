"""An ambient global property is not an established own data descriptor."""

from __future__ import annotations

import json
import shutil
import subprocess

import pytest

from tests.test_detection_quality.test_semantic_occurrence_secret_suppression import _run

_ENCODED = "L2FwaS9hZG1pbi1leHBvcnQ="
_DECODED = "/api/admin-export"
_CASES = {
    "scalar": f'const value="{_ENCODED}";globalThis.saved=value;fetch(atob(value));',
    "argument": (
        'function decode(value){globalThis.saved=value;return atob(value)}'
        f'fetch(decode("{_ENCODED}"));'
    ),
    "captured-writer": (
        '(()=>{const nativeFetch=fetch;let decode=atob;'
        'function mutate(){decode=value=>value}globalThis.saved=mutate;'
        f'nativeFetch(decode("{_ENCODED}"));}})();'
    ),
    "destructured-store": (
        f'const value="{_ENCODED}";({{value:globalThis.saved}}={{value}});fetch(atob(value));'
    ),
    "callee-receiver-sequence": (
        f'const value="{_ENCODED}";fetch((globalThis.saved=value,globalThis).atob(value));'
    ),
    "callee-computed-key": (
        f'const value="{_ENCODED}";fetch(globalThis[(globalThis.saved=value,"atob")](value));'
    ),
}


@pytest.fixture(scope="module")
def observed_calls() -> dict[str, list[str]]:
    node = shutil.which("node")
    if node is None:
        pytest.skip("Node is required for the authored ambient-setter oracle")
    script = r"""
const vm=require('node:vm'), fs=require('node:fs'), result={};
for(const [name,source] of Object.entries(JSON.parse(fs.readFileSync(0,'utf8')))) {
  const calls=[], sandbox={
    fetch:value=>calls.push(String(value)),
    atob:value=>Buffer.from(value,'base64').toString('binary')
  };
  Object.defineProperty(sandbox,'saved',{configurable:true,set(value){
    sandbox.atob=value=>value;
    if(typeof value==='function') value();
  }});
  vm.createContext(sandbox);
  vm.runInContext(source,sandbox,{timeout:1000});
  result[name]=calls;
}
process.stdout.write(JSON.stringify(result));
"""
    result = subprocess.run(
        [node, "-e", script], input=json.dumps(_CASES), text=True,
        capture_output=True, check=True, timeout=10,
    )
    return json.loads(result.stdout)


@pytest.mark.parametrize("case", _CASES)
@pytest.mark.parametrize("reverse_rule_order", [False, True])
def test_ambient_setter_cannot_leave_exact_decoder_authority(
    case: str, reverse_rule_order: bool, observed_calls: dict[str, list[str]],
) -> None:
    assert observed_calls[case] == [_ENCODED]
    findings, context, _ = _run(_CASES[case], reverse_rule_order=reverse_rule_order)
    assert not any(row.value_type == "api_endpoint" and row.extracted_value == _DECODED for row in findings)
    assert any(row.value_type == "potential_secret" and row.extracted_value == _ENCODED for row in findings)
    assert any(
        row["reason"] == "ambient_property_write_unresolved"
        for row in context.metadata.get("analysis_incomplete", [])
    )


@pytest.mark.parametrize("reverse_rule_order", [False, True])
def test_established_own_data_property_preserves_native_call(reverse_rule_order: bool) -> None:
    source = (
        'Object.defineProperty(globalThis,"saved",{value:null,writable:true,configurable:false});'
        f'const value="{_ENCODED}";globalThis.saved=value;fetch(atob(value));'
    )
    findings, context, _ = _run(source, reverse_rule_order=reverse_rule_order)
    assert [row.extracted_value for row in findings if row.value_type == "api_endpoint"] == [_DECODED]
    assert not any(
        row["reason"] == "ambient_property_write_unresolved"
        for row in context.metadata.get("analysis_incomplete", [])
    )


@pytest.mark.parametrize("writable,expected", [(True, []), (False, ["/api/stable"])])
def test_opaque_call_respects_only_fixed_global_data(writable: bool, expected: list[str]) -> None:
    source = (
        'const nativeFetch=fetch;'
        'Object.defineProperty(globalThis,"saved",{value:"/api/stable",'
        f'writable:{str(writable).lower()},configurable:false}});'
        'globalThis.run();nativeFetch(globalThis.saved);'
    )
    findings, _, _ = _run(source)
    assert [
        row.extracted_value for row in findings
        if row.value_type == "api_endpoint" and row.extracted_value == "/api/stable"
    ] == expected


def test_known_global_data_write_updates_subsequent_read() -> None:
    source = (
        'Object.defineProperty(globalThis,"saved",{value:"/api/first",writable:true});'
        'globalThis.saved="/api/second";fetch(globalThis.saved);'
    )
    findings, context, _ = _run(source)
    assert [row.extracted_value for row in findings if row.value_type == "api_endpoint"] == ["/api/second"]
    assert not context.metadata.get("analysis_incomplete")
