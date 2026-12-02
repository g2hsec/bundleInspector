"""Follow consumed bound native results through exact constructor parameters."""

from __future__ import annotations

import json
import subprocess

import pytest

from tests.test_detection_quality.test_static_atob_execution_authority_v2 import (
    _DECODED,
    _ENCODED,
    _engine_snapshot,
)

_FACTORY = "function Maker(value){return atob.bind(null,value)}"
_CASES = {
    "constructor": (_FACTORY + f'const decode=new Maker("{_ENCODED}");fetch(decode());', 0, True),
    "class": (
        "class Maker{constructor(value){return atob.bind(null,value)}}"
        + f'const decode=new Maker("{_ENCODED}");fetch(decode());', 0, True,
    ),
    "bound-constructor": (
        _FACTORY + f'const Bound=Maker.bind(null,"{_ENCODED}");const decode=new Bound();fetch(decode());', 0, True,
    ),
    "nested-bound-constructor": (
        _FACTORY + f'const Bound=Maker.bind(null,"{_ENCODED}").bind(null,"ignored");'
        'const decode=new Bound("also ignored");fetch(decode());', 0, True,
    ),
    "unused-result": (_FACTORY + f'const decode=new Maker("{_ENCODED}");', 1, False),
    "unused-parameter": (
        _FACTORY + f'const decode=new Maker("L3NhZmU=","{_ENCODED}");fetch(decode());', 1, False,
    ),
    "raw-alias": (
        "function Maker(value){const raw=value;return atob.bind(null,value)}"
        + f'const decode=new Maker("{_ENCODED}");fetch(decode());', 1, False,
    ),
    "distinct-equal-origin": (
        _FACTORY + f'const raw="{_ENCODED}";const decode=new Maker("{_ENCODED}");fetch(decode());', 1, True,
    ),
    "custom-bind": (
        "atob.bind=()=>()=>'/custom';" + _FACTORY
        + f'const decode=new Maker("{_ENCODED}");fetch(decode());', 1, False,
    ),
}


@pytest.mark.parametrize("source,raw_count,decoded", _CASES.values(), ids=_CASES)
@pytest.mark.parametrize("reverse", [False, True])
def test_constructor_native_bound_origin_requires_consumption_and_all_uses(
    source: str, raw_count: int, decoded: bool, reverse: bool,
) -> None:
    findings, _metadata = _engine_snapshot(source, target_type="api_endpoint", reverse_rule_order=reverse)
    assert sum(finding.value_type == "potential_secret" and finding.extracted_value == _ENCODED
               for finding in findings) == raw_count
    assert any(finding.value_type == "api_endpoint" and finding.extracted_value == _DECODED
               for finding in findings) is decoded


def test_constructor_bound_native_runtime_uses_the_original_argument() -> None:
    sources = [source for source, raw, decoded in _CASES.values() if raw == 0 and decoded]
    script = """
const vm=require('node:vm');const sources=JSON.parse(process.argv[1]);const results=[];
for(const source of sources){const calls=[];const context={atob,fetch:value=>calls.push(value)};
vm.runInNewContext(source,context,{timeout:1000});results.push(calls);}
process.stdout.write(JSON.stringify(results));
"""
    result = subprocess.run(["node", "-e", script, json.dumps(sources)], capture_output=True, text=True, timeout=10)
    assert result.returncode == 0, result.stderr
    assert json.loads(result.stdout) == [[_DECODED]] * 4
