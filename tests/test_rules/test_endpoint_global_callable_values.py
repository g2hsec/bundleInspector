"""Known global replacements retain their function body and lexical cells."""

from __future__ import annotations

import json
import subprocess

import pytest

from tests.test_rules.test_endpoint_capture_runtime_authority import _scanner_snapshot
from tests.test_rules.test_invalid_atob_root_barriers import _analyze

_CASES = {
    "identity-atob": ('window.atob=value=>value;atob("*");fetch("/after");', ["/after"]),
    "custom-atob-value": ('window.atob=value=>"/custom";fetch(atob("L2FwaS9vcmlnaW5hbA=="));', ["/custom"]),
    "custom-atob-effect": ('let path="/before";window.atob=()=>{path="/after"};atob();fetch(path);', ["/after"]),
    "custom-fetch-delegate": (
        'const send=fetch;window.fetch=path=>send("/proxy"+path);fetch("/api");', ["/proxy/api"],
    ),
    "custom-fetch-throw": (
        'const send=fetch;window.fetch=()=>{throw 1};fetch("/not-http");send("/dead");', [],
    ),
    "custom-fetch-pure": ('window.fetch=path=>path;fetch("/not-http");', []),
    "custom-atob-throw": ('window.atob=()=>{throw 1};atob("valid");fetch("/dead");', []),
    "saved-before-replacement": (
        'const send=fetch;window.fetch=()=>null;send("/saved");fetch("/not-http");', ["/saved"],
    ),
    "custom-capture-updated": (
        'const send=fetch;let path="/before";window.fetch=()=>send(path);path="/after";fetch();', ["/after"],
    ),
    "custom-atob-replaces-fetch": (
        'window.atob=()=>{window.fetch=()=>null;return "/not-http"};const url=atob();fetch(url);', [],
    ),
    "custom-atob-evaluated-after-fetch": (
        'window.atob=()=>{window.fetch=()=>null;return "/acquired"};fetch(atob());', ["/acquired"],
    ),
    "custom-atob-keeps-encoded-text": (
        'window.atob=value=>value;fetch(atob("L2FwaS9vcmlnaW5hbA=="));', ["L2FwaS9vcmlnaW5hbA=="],
    ),
}


@pytest.mark.parametrize("source,expected", _CASES.values(), ids=_CASES)
def test_exact_global_function_value(source: str, expected: list[str]) -> None:
    rows, _events = _scanner_snapshot(source)
    assert sorted(value for value, _confidence in rows) == sorted(expected)


def test_global_replacement_native_oracle() -> None:
    driver = r'''
const vm=require('node:vm');const cases=JSON.parse(process.argv[1]);const results={};
for(const [name,[source]] of Object.entries(cases)){
  const calls=[];const scope={atob,fetch:url=>calls.push(String(url))};scope.window=scope;
  try{vm.runInNewContext(source,scope,{timeout:1000})}catch(error){if(error!==1)throw error}
  results[name]=calls;
}
process.stdout.write(JSON.stringify(results));
'''
    completed = subprocess.run(
        ["node", "-e", driver, json.dumps(_CASES)], check=True, capture_output=True,
        text=True, timeout=10,
    )
    assert json.loads(completed.stdout) == {name: expected for name, (_source, expected) in _CASES.items()}


def test_custom_atob_return_does_not_claim_native_secret_consumption() -> None:
    source, _expected = _CASES["custom-atob-keeps-encoded-text"]
    analysis, findings, _metadata = _analyze(source)
    assert analysis.atob_candidates == ()
    assert not any(finding.extracted_value == "/api/original" for finding in findings)
    assert any(
        finding.value_type == "potential_secret" and finding.extracted_value == "L2FwaS9vcmlnaW5hbA=="
        for finding in findings
    )
