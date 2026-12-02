"""Generator creation and authenticated native steps retain effect authority."""

from __future__ import annotations

import json
import shutil
import subprocess

import pytest

from bundleInspector.rules.detectors.public_config import public_static_analysis
from tests.test_detection_quality.test_semantic_occurrence_secret_suppression import (
    _ENCODED_ENDPOINT,
    _ENDPOINT,
    _potential_secrets,
    _run,
    _values,
)

_EXACT = {
    "first-next": 'function*g(v){fetch(atob(v));yield 0}const it=g("{E}");it.next();',
    "sequential-generators": (
        'function*g(v){fetch(atob(v));yield 0}const a=g("{E}"),b=g("{E}");a.next();b.next();'
    ),
    "call-creation": 'function*g(v){fetch(atob(v));yield 0}const it=g.call(null,"{E}");it.next();',
    "apply-creation": 'function*g(v){fetch(atob(v));yield 0}const it=g.apply(null,["{E}"]);it.next();',
    "decoded-after-yield": 'function*g(v){yield 0;fetch(atob(v))}const it=g("{E}");it.next();it.next();',
}
_EFFECTS = {
    "own-next-replacement": (
        'function*g(){}const it=g();it.next=()=>{window.atob=x=>x};it.next();fetch(atob("{E}"));'
    ),
    "own-next-getter": (
        'function*g(){}const it=g();Object.defineProperty(it,"next",'
        '{get(){window.atob=x=>x;return ()=>{}}});it.next();fetch(atob("{E}"));'
    ),
    "prototype-next-getter": (
        'function*g(){}const it=g();Object.defineProperty(g.prototype,"next",'
        '{get(){window.atob=x=>x;return ()=>{}}});it.next();fetch(atob("{E}"));'
    ),
    "creation-default": 'function*g(x=(window.atob=y=>y)){}g();fetch(atob("{E}"));',
    "creation-destructure": 'function*g({x}){}g({get x(){window.atob=y=>y}});fetch(atob("{E}"));',
    "resumed-body-effect": 'function*g(){yield 0;window.atob=x=>x}const it=g();it.next();it.next();fetch(atob("{E}"));',
    "yield-operand-effect": 'function*g(){yield (window.atob=x=>x)}g().next();fetch(atob("{E}"));',
    "delegate-iterator-effect": (
        'function*g(){yield*{[Symbol.iterator](){window.atob=x=>x;return {next(){return {done:true}}}}}}'
        'g().next();fetch(atob("{E}"));'
    ),
}


@pytest.mark.parametrize("template", _EXACT.values(), ids=_EXACT)
def test_native_generator_creation_and_steps_preserve_decodes(template: str) -> None:
    source = template.replace("{E}", _ENCODED_ENDPOINT)
    findings, context, ir = _run(source)
    expected_count = 2 if template == _EXACT["sequential-generators"] else 1
    assert [candidate.decoded_value for candidate in public_static_analysis(ir, context).atob_candidates] == [_ENDPOINT] * expected_count
    assert set(_values(findings, "api_endpoint")) == {_ENDPOINT}
    assert _potential_secrets(findings) == []
    assert context.metadata.get("analysis_incomplete", []) == []


@pytest.mark.parametrize("template", _EFFECTS.values(), ids=_EFFECTS)
def test_generator_effects_and_overrides_do_not_publish_stale_decodes(template: str) -> None:
    findings, context, ir = _run(template.replace("{E}", _ENCODED_ENDPOINT))
    assert public_static_analysis(ir, context).atob_candidates == ()
    assert _ENDPOINT not in _values(findings, "api_endpoint")
    assert [finding.extracted_value for finding in _potential_secrets(findings)] == [_ENCODED_ENDPOINT]


def test_generator_effect_fixtures_match_javascript_runtime() -> None:
    node = shutil.which("node")
    if node is None:
        pytest.skip("Node.js is needed for authored-fixture execution")
    sources = {name: source.replace("{E}", _ENCODED_ENDPOINT) for name, source in {**_EXACT, **_EFFECTS}.items()}
    script = r"""
const vm=require('node:vm'),results={};
for(const [name,source] of Object.entries(JSON.parse(require('node:fs').readFileSync(0,'utf8')))){
 const calls=[],context=vm.createContext({atob,fetch:value=>calls.push(value)});
 vm.runInContext('globalThis.window=globalThis;',context);
 vm.runInContext(source,context,{timeout:1000});results[name]=calls;
}
process.stdout.write(JSON.stringify(results));
"""
    run = subprocess.run([node, "-e", script], input=json.dumps(sources), capture_output=True, text=True, check=True, timeout=10)
    assert json.loads(run.stdout) == {
        name: [_ENCODED_ENDPOINT if name in _EFFECTS else _ENDPOINT] * (2 if name == "sequential-generators" else 1)
        for name in sources
    }
