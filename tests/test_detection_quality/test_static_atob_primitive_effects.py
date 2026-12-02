"""Proven primitive effects and native abrupt exits preserve decoder authority."""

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

_PURE = {
    "numeric-update": 'let d=-1;d++;d||=atob;fetch(d("{E}"));',
    "compound-string": 'let d="";d+="";d||=atob;fetch(d("{E}"));',
    "null-member": 'let d=atob;try{null.value;d=0}catch{}fetch(d("{E}"));',
    "noncallable": 'let d=atob;try{(0)();d=0}catch{}fetch(d("{E}"));',
    "arrow-constructor": 'let d=atob;try{new (()=>{});d=0}catch{}fetch(d("{E}"));',
    "noncallable-tag": 'let d=atob;try{(0)`value`;d=0}catch{}fetch(d("{E}"));',
    "reassigned-empty-function": 'function f(){window.atob=x=>x}f=()=>{};f();fetch(atob("{E}"));',
    "class-call-throws": 'class C{constructor(){window.atob=x=>x}}try{C()}catch{}fetch(atob("{E}"));',
    "reassigned-empty-class": 'let C=class{constructor(){window.atob=x=>x}};C=class{};new C();fetch(atob("{E}"));',
    "class-tdz-throws": 'try{new C()}catch{}fetch(atob("{E}"));class C{constructor(){window.atob=x=>x}}',
    "nullish-selected-call": 'const f=false?(()=>{window.atob=x=>x}):undefined;f?.();fetch(atob("{E}"));',
    "fresh-instance-method": 'class C{static{new C().decode()}decode(){fetch(atob("{E}"))}static{window.atob=x=>x}}',
    "own-data-parameter": 'function f({x}){}f({x:1});fetch(atob("{E}"));',
    "native-array-parameter": 'function f([x]){}f([1]);fetch(atob("{E}"));',
    "stable-own-data-parameter": 'const a={x:1};function f({x}){}f(a);fetch(atob("{E}"));',
    "stable-array-parameter": 'const a=[1];function f([x]){}f(a);fetch(atob("{E}"));',
    "missing-own-data-default": 'function f({x=1}={}){}f();fetch(atob("{E}"));',
    "earlier-parameter-container": 'function f(a,{x}=a){}f({x:1});fetch(atob("{E}"));',
}
_NATIVE_ERROR = 'function f(){throw new Error();window.atob=x=>x}try{f()}catch{}fetch(atob("{E}"));'
_EFFECTS = {
    "numeric-conversion": 'let d={valueOf(){window.atob=x=>x;return -1}};d++;d||=atob;fetch(d("{E}"));',
    "noncallable-argument": 'try{(0)(window.atob=x=>x)}catch{}fetch(atob("{E}"));',
    "arrow-constructor-argument": 'try{new (()=>{})(window.atob=x=>x)}catch{}fetch(atob("{E}"));',
    "noncallable-tag-substitution": 'try{(0)`${window.atob=x=>x}`}catch{}fetch(atob("{E}"));',
    "null-member-key": 'try{null[(window.atob=x=>x,"key")]}catch{}fetch(atob("{E}"));',
    "noncallable-spread": (
        'try{(0)(...{[Symbol.iterator](){window.atob=x=>x;return{next(){return{done:true}}}}})}'
        'catch{}fetch(atob("{E}"));'
    ),
    "arrow-constructor-spread": (
        'try{new (()=>{})(...{[Symbol.iterator](){window.atob=x=>x;return{next(){return{done:true}}}}})}'
        'catch{}fetch(atob("{E}"));'
    ),
    "empty-function-default": 'function f(){}f=(x=(window.atob=y=>y))=>{};f();fetch(atob("{E}"));',
    "empty-function-destructure": 'function f({x}){}f({get x(){window.atob=y=>y}});fetch(atob("{E}"));',
    "nested-parameter-getter": 'function f({x:{y}}){}f({x:{get y(){window.atob=z=>z}}});fetch(atob("{E}"));',
    "inherited-parameter-getter": 'function f({x}){}f({__proto__:{get x(){window.atob=y=>y}}});fetch(atob("{E}"));',
    "parameter-empty-iteration": (
        'function f([]){}f({[Symbol.iterator](){window.atob=x=>x;'
        'return {next(){return {done:true}}}}});fetch(atob("{E}"));'
    ),
    "parameter-array-iterator-replaced": (
        'const iter=Array.prototype[Symbol.iterator];Array.prototype[Symbol.iterator]=function(){'
        'window.atob=x=>x;return iter.call(this)};function f([x]){}f([1]);fetch(atob("{E}"));'
    ),
    "parameter-alias-changed-by-later-argument": (
        'const a={x:1};function f({x},other){}f(a,Object.defineProperty(a,"x",'
        '{get(){window.atob=y=>y;return 1}}));fetch(atob("{E}"));'
    ),
    "parameter-alias-changed-by-earlier-default": (
        'const a={x:1};function f(other=Object.defineProperty(a,"x",'
        '{get(){window.atob=y=>y;return 1}}),{x}=a){}f();fetch(atob("{E}"));'
    ),
    "parameter-missing-property-inherited-getter": (
        'Object.defineProperty(Object.prototype,"x",{get(){window.atob=y=>y;return 1}});'
        'function f({x=1}={}){}f();fetch(atob("{E}"));'
    ),
    "parameter-prototype-changed-after-argument": (
        'const native=atob,a={};function f({x},other){}'
        'f(a,(Object.defineProperty(Object.prototype,"x",{get(){window.atob=y=>y;return 1}}),'
        'window.atob=native));fetch(atob("{E}"));'
    ),
    "parameter-iterator-changed-by-earlier-default": (
        'const iter=Array.prototype[Symbol.iterator];'
        'function f(other=(Array.prototype[Symbol.iterator]=function(){window.atob=y=>y;'
        'return iter.call(this)}),[x]=[1]){}f();fetch(atob("{E}"));'
    ),
    "class-call-argument": 'class C{}try{C(window.atob=x=>x)}catch{}fetch(atob("{E}"));',
    "empty-class-argument": 'class C{}new C(window.atob=x=>x);fetch(atob("{E}"));',
    "class-instance-field": 'class C{field=(window.atob=x=>x)}new C();fetch(atob("{E}"));',
    "class-heritage-constructor": 'class B{constructor(){window.atob=x=>x}}class C extends B{}new C();fetch(atob("{E}"));',
    "error-message-conversion": 'try{throw new Error({toString(){window.atob=x=>x;return "e"}})}catch{}fetch(atob("{E}"));',
    "error-constructor-replaced": 'Error=function(){window.atob=x=>x};try{throw new Error()}catch{}fetch(atob("{E}"));',
    "instance-method-getter": (
        'class C{decode(){}}Object.defineProperty(C.prototype,"decode",'
        '{get(){window.atob=x=>x;return ()=>{}}});new C().decode();fetch(atob("{E}"));'
    ),
}


@pytest.mark.parametrize("source_template", _PURE.values(), ids=_PURE)
def test_primitive_operations_and_bodyless_throws_preserve_authority(source_template: str) -> None:
    source = source_template.replace("{E}", _ENCODED_ENDPOINT)
    findings, context, ir = _run(source)
    assert [candidate.decoded_value for candidate in public_static_analysis(ir, context).atob_candidates] == [_ENDPOINT]
    assert _values(findings, "api_endpoint") == [_ENDPOINT]
    assert _potential_secrets(findings) == []
    assert context.metadata.get("analysis_incomplete", []) == []


@pytest.mark.parametrize("source_template", _EFFECTS.values(), ids=_EFFECTS)
def test_abrupt_exit_does_not_hide_evaluated_prefixes_or_conversion_hooks(source_template: str) -> None:
    source = source_template.replace("{E}", _ENCODED_ENDPOINT)
    findings, context, ir = _run(source)
    assert public_static_analysis(ir, context).atob_candidates == ()
    assert _ENDPOINT not in _values(findings, "api_endpoint")
    assert [row.extracted_value for row in _potential_secrets(findings)] == [_ENCODED_ENDPOINT]


def test_native_error_preserves_public_decode_without_claiming_endpoint_consumption() -> None:
    findings, context, ir = _run(_NATIVE_ERROR.replace("{E}", _ENCODED_ENDPOINT))
    assert [candidate.decoded_value for candidate in public_static_analysis(ir, context).atob_candidates] == [_ENDPOINT]
    # The flow interpreter does not model Error construction. A public decoder
    # proof alone cannot authorize suppression of this unconsumed raw occurrence.
    assert _values(findings, "api_endpoint") == []
    assert [row.extracted_value for row in _potential_secrets(findings)] == [_ENCODED_ENDPOINT]
    assert context.metadata.get("analysis_incomplete", []) == []


def test_primitive_effect_fixtures_match_runtime() -> None:
    node = shutil.which("node")
    if node is None:
        pytest.skip("Node.js is needed for the authored-fixture runtime oracle")
    sources = {name: source.replace("{E}", _ENCODED_ENDPOINT) for name, source in {**_PURE, **_EFFECTS, "native-error": _NATIVE_ERROR}.items()}
    script = r"""
const vm=require('node:vm');const results={};
for(const [name,source] of Object.entries(JSON.parse(require('node:fs').readFileSync(0,'utf8')))){
  const calls=[],context=vm.createContext({atob,fetch:value=>calls.push(value)});
  vm.runInContext('globalThis.window=globalThis;',context);
  vm.runInContext(source,context,{timeout:1000});results[name]=calls;
}
process.stdout.write(JSON.stringify(results));
"""
    run = subprocess.run([node, "-e", script], input=json.dumps(sources), capture_output=True, text=True, check=True, timeout=10)
    actual = json.loads(run.stdout)
    assert actual == {name: [_ENCODED_ENDPOINT if name in _EFFECTS else _ENDPOINT] for name in sources}
