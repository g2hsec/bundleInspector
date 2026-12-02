"""Native iteration may transfer an authenticated occurrence without a raw use."""

from __future__ import annotations

import json
import shutil
import subprocess

import pytest

from tests.test_detection_quality.test_semantic_occurrence_secret_suppression import (
    _ENCODED_ENDPOINT,
    _ENDPOINT,
    _potential_secrets,
    _run,
    _values,
)

_EXACT = {
    "direct": 'fetch(atob(...["{E}"]));',
    "const-vector": 'const args=["{E}"];fetch(atob(...args));',
    "const-alias": 'const args=["{E}"],alias=args;fetch(atob(...alias));',
    "apply-vector": 'fetch(atob.apply(null,[...["{E}"]]));',
    "nested-vector": 'fetch(atob(...[...["{E}"]]));',
}
_RAW = {
    "own-iterator": (
        'const args=["{E}"];args[Symbol.iterator]=function*(){consumeRaw(this[0]);yield this[0]};'
        'fetch(atob(...args));'
    ),
    "prototype-iterator": (
        'Array.prototype[Symbol.iterator]=function*(){consumeRaw(this[0]);yield this[0]};'
        'fetch(atob(...["{E}"]));'
    ),
    "raw-escape": 'const args=["{E}"];fetch(atob(...args));consumeRaw(args);',
    "unused-slot": 'fetch(atob(...["L2FwaS9zYWZl","{E}"]));',
    "overwritten-slot": 'const args=["{E}"];args[0]="L2FwaS9zYWZl";fetch(atob(...args));',
    "unconsumed-result": 'function fail(){throw 0}try{fetch(atob(...["{E}"]),fail())}catch{}',
}


@pytest.mark.parametrize("source_template", _EXACT.values(), ids=_EXACT)
@pytest.mark.parametrize("reverse_rule_order", [False, True])
def test_native_spread_suppression_requires_exact_consumption(
    source_template: str, reverse_rule_order: bool,
) -> None:
    source = source_template.replace("{E}", _ENCODED_ENDPOINT)
    findings, context, _ = _run(source, reverse_rule_order=reverse_rule_order)
    assert _values(findings, "api_endpoint") == [_ENDPOINT]
    assert _potential_secrets(findings) == []
    assert context.metadata.get("analysis_incomplete", []) == []


@pytest.mark.parametrize("source_template", _RAW.values(), ids=_RAW)
def test_spread_does_not_hide_raw_iteration_escape_or_unused_occurrences(source_template: str) -> None:
    source = source_template.replace("{E}", _ENCODED_ENDPOINT)
    findings, _, _ = _run(source)
    assert [finding.extracted_value for finding in _potential_secrets(findings)] == [_ENCODED_ENDPOINT]


def test_spread_does_not_credit_an_equal_unused_occurrence() -> None:
    source = f'const used=["{_ENCODED_ENDPOINT}"],spare=["{_ENCODED_ENDPOINT}"];fetch(atob(...used));'
    findings, _, _ = _run(source)
    assert _values(findings, "api_endpoint") == [_ENDPOINT]
    secrets = _potential_secrets(findings)
    assert len(secrets) == 1
    assert secrets[0].extracted_value == _ENCODED_ENDPOINT
    assert secrets[0].evidence.column == source.index(_ENCODED_ENDPOINT, source.index(_ENCODED_ENDPOINT) + 1) - 1


def test_spread_runtime_controls_use_the_same_sources() -> None:
    node = shutil.which("node")
    if node is None:
        pytest.skip("Node.js is needed for the authored-fixture runtime oracle")
    sources = {name: source.replace("{E}", _ENCODED_ENDPOINT) for name, source in {**_EXACT, **_RAW}.items()}
    script = r"""
const vm=require('node:vm');
const input=JSON.parse(require('node:fs').readFileSync(0,'utf8'));
const out={};
for(const [name,source] of Object.entries(input)){
  const urls=[],raw=[];
  vm.runInNewContext(source,{
    atob(value){return Buffer.from(String(value),'base64').toString('binary')},
    fetch(value){urls.push(value)},consumeRaw(value){raw.push(value)},
  },{timeout:1000});
  out[name]={urls,raw};
}
process.stdout.write(JSON.stringify(out));
"""
    result = subprocess.run([node, "-e", script], input=json.dumps(sources), text=True, capture_output=True, check=True)
    actual = json.loads(result.stdout)
    for name in _EXACT:
        assert actual[name] == {"urls": [_ENDPOINT], "raw": []}
    for name in ("own-iterator", "prototype-iterator"):
        assert actual[name] == {"urls": [_ENDPOINT], "raw": [_ENCODED_ENDPOINT]}
    assert actual["raw-escape"] == {"urls": [_ENDPOINT], "raw": [[_ENCODED_ENDPOINT]]}
    for name in ("unused-slot", "overwritten-slot"):
        assert actual[name] == {"urls": ["/api/safe"], "raw": []}
    assert actual["unconsumed-result"] == {"urls": [], "raw": []}
