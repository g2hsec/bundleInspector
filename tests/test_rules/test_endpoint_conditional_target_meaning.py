"""A finite URL alternative remains conditional through finding projection."""

from __future__ import annotations

import json
import subprocess

import pytest

from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.rules.base import AnalysisContext
from bundleInspector.rules.detectors.endpoints import EndpointDetector
from bundleInspector.storage.models import Finding

_SOURCES = {
    "direct": 'const send=fetch;send(globalThis.pick?"/api/a":"/api/b");',
    "alias": 'const send=fetch;const url=globalThis.pick?"/api/a":"/api/b";send(url);',
    "helper": 'const send=fetch;function target(pick){return pick?"/api/a":"/api/b"}send(target(globalThis.pick));',
    "concatenated-alias": 'const send=fetch;const part=globalThis.pick?"a":"b";send("/api/"+part);',
    "template-alias": 'const send=fetch;const part=globalThis.pick?"a":"b";send(`/api/${part}`);',
}


def _findings(source):
    parsed = parse_js(source)
    assert parsed.success and parsed.ast is not None
    context = AnalysisContext("conditional-target.js", "conditional-target", source)
    ir = build_ir(parsed.ast, context.file_url, context.file_hash)
    detector = EndpointDetector()
    return [detector.to_finding(row, context) for row in detector.match(ir, context)
            if row.value_type == "api_endpoint"]


@pytest.mark.parametrize("source", _SOURCES.values(), ids=_SOURCES)
def test_finite_targets_preserve_conditional_meaning(source):
    findings = _findings(source)
    assert {row.extracted_value for row in findings} == {"/api/a", "/api/b"}
    for row in findings:
        assert row.confidence.value == "medium"
        assert row.metadata["request_target_conditional"] is True
        contract = row.metadata["request_contract"]
        assert contract["confidence"] == "medium"
        assert "Request target is conditional on a path-dependent value" in contract["notes"]
        assert "conditional_projection_unverified" in row.meaning.limitations
        restored = Finding.model_validate_json(row.model_dump_json())
        assert restored.meaning == row.meaning


@pytest.mark.parametrize("source", [
    'fetch(true?"/api/a":"/api/dead");',
    'const send=fetch;send(globalThis.pick?"/api/a":"/api/a");',
    'fetch("/api/a");',
])
def test_single_proven_target_keeps_exact_contract(source):
    findings = _findings(source)
    assert len(findings) == 1 and findings[0].extracted_value == "/api/a"
    assert findings[0].confidence.value == "high"
    assert not findings[0].metadata.get("request_target_conditional")
    assert "conditional_projection_unverified" not in findings[0].meaning.limitations


def test_native_oracle_chooses_one_target_per_invocation():
    driver = r'''
const vm=require('node:vm');const cases=JSON.parse(process.argv[1]);const results={};
for(const [name,source] of Object.entries(cases)){
  results[name]=[];
  for(const pick of [false,true]){
    const calls=[];vm.runInNewContext(source,{pick,fetch:v=>calls.push(String(v))},{timeout:1000});
    results[name].push(calls);
  }
}process.stdout.write(JSON.stringify(results));
'''
    result = subprocess.run(["node", "-e", driver, json.dumps(_SOURCES)],
                            capture_output=True, text=True, check=True, timeout=10)
    assert json.loads(result.stdout) == {name: [["/api/b"], ["/api/a"]] for name in _SOURCES}
