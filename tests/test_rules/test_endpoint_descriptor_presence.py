"""Descriptor field presence must not turn uncertainty into a definite throw."""

from __future__ import annotations

import json
import subprocess

import pytest

from tests.test_rules.test_endpoint_member_key_abrupt_completion import scan

_CASES = (
    (
        "unknown-prototype-fields",
        "const observed=fetch;Object.defineProperty(Object.prototype,'0',"
        "{get(){throw 0}});observed('/after');",
        ("/after",),
        (),
    ),
    (
        "unknown-prototype-completion",
        "const observed=fetch;Object.prototype;try{Object.defineProperty({},'n',"
        "{get(){return 1}});observed('/normal')}catch{observed('/catch')}",
        ("/normal",),
        (),
    ),
    (
        "own-unknown-data-conflicts-with-accessor",
        "const observed=fetch;const value=globalThis.value;try{"
        "Object.defineProperty({},'n',{value,get(){return 1}});"
        "observed('/dead')}catch{observed('/catch')}",
        ("/catch",),
        ("/dead",),
    ),
    (
        "unmodeled-inherited-data-keeps-completions",
        "const observed=fetch;try{Object.defineProperty({},'n',"
        "{__proto__:{value:1},get(){return 1}});observed('/dead')}"
        "catch{observed('/catch')}",
        ("/catch",),
        (),
    ),
    (
        "unmodeled-null-prototype-keeps-completions",
        "const observed=fetch;Object.prototype;try{Object.defineProperty({},'n',"
        "{__proto__:null,get(){return 1}});observed('/normal')}"
        "catch{observed('/dead')}",
        ("/normal",),
        (),
    ),
)


@pytest.mark.parametrize(("name", "source", "reachable", "unreachable"), _CASES)
@pytest.mark.parametrize("whole_engine", (False, True))
def test_descriptor_presence_preserves_possible_completion(
    name, source, reachable, unreachable, whole_engine,
):
    values, metadata = scan(source, whole_engine)
    assert set(reachable) <= set(values), name
    assert not set(unreachable) & set(values), name
    if name.startswith("unmodeled-") or name == "unknown-prototype-completion":
        assert set(values) == {"/normal", "/dead"} if "null-prototype" in name else (
            set(values) == {"/dead", "/catch"} if "inherited-data" in name
            else set(values) == {"/normal", "/catch"}
        )
    reasons = ["ambient_property_read_unresolved"]
    if name != "own-unknown-data-conflicts-with-accessor":
        reasons.insert(0, "member_update_semantics_unresolved")
    assert metadata["analysis_incomplete"] == [{
        "component": "endpoint_detector", "rule_id": "endpoint-detector",
        "phase": "http_provenance", "reason": reason, "partial_results": True,
        "limit": 0,
        "coverage_preserved": True,
    } for reason in reasons]


def test_descriptor_presence_runtime_oracle():
    driver = r"""
const vm=require('node:vm'),fs=require('node:fs'),out={};
for(const [name,source] of JSON.parse(fs.readFileSync(0,'utf8'))){
 const calls=[];
 vm.runInNewContext(source,{value:undefined,fetch:v=>calls.push(String(v))},{timeout:1000});
 out[name]=calls;
}
process.stdout.write(JSON.stringify(out));
"""
    result = subprocess.run(
        ["node", "-e", driver], input=json.dumps([(n, s) for n, s, *_ in _CASES]),
        text=True, capture_output=True, check=True, timeout=10,
    )
    assert json.loads(result.stdout) == {name: list(reachable) for name, _, reachable, _ in _CASES}
