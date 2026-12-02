"""Array join preserves evaluated receivers and refuses conversion/prototype assumptions."""

from __future__ import annotations

import json
import shutil
import subprocess

import pytest

from bundleInspector.rules.detectors.public_config import public_static_analysis
from tests.test_detection_quality.test_semantic_occurrence_secret_suppression import _run

_ENCODED = "L2FwaS9sYXN0LWV4cG9ydA=="
_DECODED = "/api/last-export"
_EXACT = {
    "direct": "fetch(['/api','value'].join('/'));",
    "computed": "const a=['/api','value'];fetch(a['join']('/'));",
    "default-separator": "fetch(['/api/one','two'].join());",
    "null-separator": "fetch(['/api/one','two'].join(null));",
    "primitive-elements": "fetch(['/api',null,undefined,1,true].join('/'));",
    "empty-array": "fetch('/api/'+[].join('/'));",
    "call": "const a=['/api','value'];fetch(a.join.call(a,'/'));",
    "call-other": "const a=['wrong'];fetch(a.join.call(['/api','other'],'/'));",
    "apply": "const a=['/api','value'];fetch(a.join.apply(a,['/']));",
    "bound": "const a=['/api','value'];const f=a.join.bind(a,'/');fetch(f());",
    "bound-argument-write": "const a=['/api','before'];const f=a.join.bind(a);fetch(f((a[1]='after','/')));",
    "argument-write": "const a=['/api','before'];fetch(a.join((a[1]='after','/')));",
    "argument-helper": "const a=['/api','before'];function change(){a[1]='after';return '/'}fetch(a.join(change()));",
    "argument-rebind": "let a=['/api','original'];fetch(a.join((a=['wrong'],'/')));",
    "tagged-empty": "const a=['/api/','value'];fetch(a.join``);",
    "tagged-separator": "const a=['/api','value'];fetch(a.join`/`);",
    "empty-constructor": "const a=['wrong'];const empty=new a.constructor();fetch('/api/'+empty.length);",
    "detached-throws": "const send=fetch;const f=[].join;try{f();send('/api/unreachable')}catch{send('/api/caught')}",
    "join-not-constructor": "const send=fetch;const a=[];try{new a.join();send('/api/unreachable')}catch{send('/api/caught')}",
    "null-receiver-no-conversion": "try{[].join.call(null,{toString(){fetch=()=>{};return ''}})}catch{}fetch('/api/caught');",
    "undefined-receiver-no-conversion": "const f=[].join;try{f({toString(){fetch=()=>{};return ''}})}catch{}fetch('/api/caught');",
    "null-receiver-argument-effect": "const send=fetch;let path='/api/before';try{[].join.call(null,path='/api/after')}catch{}send(path);",
    "null-receiver-argument-throws": "const send=fetch;function fail(){send('/api/argument');throw 0}try{[].join.call(null,fail())}catch{send('/api/caught')}",
    "null-bound-receiver": "const f=[].join.bind(null);try{f({toString(){fetch=()=>{};return ''}})}catch{}fetch('/api/caught');",
    "null-receiver-captured-value": "const box={path:'/api/kept'};try{[].join.call(null,{toString(){box.path='/api/changed';return ''}})}catch{}fetch(box.path);",
    "undefined-receiver-captured-value": "const box={path:'/api/kept'};const fn=[].join;try{fn({toString(){box.path='/api/changed';return ''}})}catch{}fetch(box.path);",
    "null-bound-captured-value": "const box={path:'/api/kept'};const fn=[].join.bind(null);try{fn({toString(){box.path='/api/changed';return ''}})}catch{}fetch(box.path);",
}
_SAFE_EFFECTS = {
    "plain": "['a','b'].join('-');",
    "ignored-extra-object": "['a'].join('',{toString(){window.atob=x=>x;return ''}});",
    "helper-return": "function decode(a){a.join('');return atob(a[0])}fetch(decode(['L2FwaS9maXJzdA==']));",
    "length-helper-return": "function decode(a){void a.length;return atob(a[0])}fetch(decode(['L2FwaS9maXJzdA==']));",
    "captured-call-helper": "function decode(a){const fn=a.join;fn.call([],'');return atob(a[0])}fetch(decode(['L2FwaS9maXJzdA==']));",
    "captured-alias-helper": "function decode(a){const fn=a.join,alias=fn;alias.apply([],['']);return atob(a[0])}fetch(decode(['L2FwaS9maXJzdA==']));",
    "bound-helper": "function decode(a){const fn=a.join.bind([]);fn('');return atob(a[0])}fetch(decode(['L2FwaS9maXJzdA==']));",
    "immediate-bound-carrier": "function decode(a){a.join.bind(a)();return atob(a[0])}fetch(decode(['L2FwaS9maXJzdA==']));",
    "bound-alias-helper": "function decode(a){const fn=a.join.bind([],'-'),alias=fn;alias();return atob(a[0])}fetch(decode(['L2FwaS9maXJzdA==']));",
    "tagged": "function use(a){a.join``}use(['a']);",
    "construct": "function use(a){new a.constructor()}use(['a']);",
}
_UNSAFE_EFFECTS = {
    "separator-conversion": "['a'].join({toString(){window.atob=x=>x;return ''}});",
    "empty-separator-conversion": "[].join({toString(){window.atob=x=>x;return ''}});",
    "element-conversion": "[{toString(){window.atob=x=>x;return 'a'}}].join('');",
    "own-method": "const a=['a'];a.join=()=>{window.atob=x=>x;return ''};a.join('');",
    "own-getter": "const a=['a'];Object.defineProperty(a,'join',{get(){window.atob=x=>x;return original}});a.join('YQ==');",
    "index-getter": "const a=['a'];Object.defineProperty(a,0,{get(){window.atob=x=>x;return 'a'}});a.join('');",
    "prototype-method": "Array.prototype.join=function(){window.atob=x=>x;return ''};['a'].join('');",
    "prototype-via-alias": "const p=Array.prototype;p.join=function(){window.atob=x=>x;return ''};['a'].join('');",
    "prototype-getter": "Object.defineProperty(Array.prototype,'join',{get(){window.atob=x=>x;return ()=>''}});['a'].join('');",
    "own-call": "const a=[],j=a.join;j.call=()=>{window.atob=x=>x;return ''};j.call(a);",
    "shared-native-call": "const a=[],j=a.join;j.call=()=>{window.atob=x=>x;return ''};[].join.call([]);",
    "prototype-call": "Function.prototype.call=function(){window.atob=x=>x;return ''};[].join.call([]);",
    "bind-method": "const a=[];a.join.bind=()=>{window.atob=x=>x;return ()=>''};a.join.bind(a)();",
    "explicit-object-receiver": "[].join.call({get length(){window.atob=x=>x;return 0}});",
    "apply-vector-getter": "const a=[];a.join.apply(a,{get length(){window.atob=x=>x;return 0}});",
    "constructor-override": "const a=[];a.constructor=function(){window.atob=x=>x};new a.constructor();",
    "tagged-prototype-conversion": "const a=['a'];Array.prototype.toString=function(){window.atob=x=>x;return ''};a.join``;",
    "tagged-prototype-descriptor": "const a=['a'];Object.defineProperty(Array.prototype,'toString',{value:function(){window.atob=x=>x;return ''}});a.join``;",
    "helper-return-object": "function get(){void 0;return {toString(){window.atob=x=>x;return '/first'}}}fetch(get());",
    "captured-call-replacement": "const a=[],fn=a.join;fn.call=()=>{window.atob=x=>x;return ''};fn.call([]);",
    "captured-alias-reassigned": "let fn=[].join;const other=()=>{window.atob=x=>x;return ''};fn=other;fn.call([]);",
    "bound-receiver-mutated": "const a=['a'],fn=a.join.bind(a);a[0]={toString(){window.atob=x=>x;return ''}};fn();",
    "immediate-bound-argument-mutation": "const a=['a'];a.join.bind(a,(a[0]={toString(){window.atob=x=>x;return ''}},''))();",
    "immediate-bound-invocation-mutation": "const a=['a'];a.join.bind(a)((a[0]={toString(){window.atob=x=>x;return ''}},''));",
    "bound-separator-conversion": "const fn=[].join.bind([],{toString(){window.atob=x=>x;return ''}});fn();",
}
_EFFECT_SOURCES = {
    name: "const send=fetch,original=atob;" + body + f'send(atob("{_ENCODED}"));'
    for name, body in {**_SAFE_EFFECTS, **_UNSAFE_EFFECTS}.items()
}


@pytest.fixture(scope="module")
def runtime_calls() -> dict[str, list[str]]:
    node = shutil.which("node")
    if node is None:
        pytest.skip("Node is required for the authored Array oracle")
    script = r"""
const vm=require('node:vm'),fs=require('node:fs'),out={};
for(const [name,source] of Object.entries(JSON.parse(fs.readFileSync(0,'utf8')))) {
  const calls=[],sandbox={fetch:x=>calls.push(String(x)),atob:x=>Buffer.from(x,'base64').toString('binary')};
  sandbox.window=sandbox;
  vm.runInNewContext(source,sandbox,{timeout:1000});
  out[name]=calls;
}
process.stdout.write(JSON.stringify(out));
"""
    result = subprocess.run(
        [node, "-e", script], input=json.dumps({**_EXACT, **_EFFECT_SOURCES}),
        text=True, capture_output=True, check=True, timeout=10,
    )
    return json.loads(result.stdout)


@pytest.mark.parametrize("name", _EXACT)
def test_join_matches_native_argument_and_receiver_order(name: str, runtime_calls: dict[str, list[str]]) -> None:
    findings, _context, _ir = _run(_EXACT[name])
    actual = [row.extracted_value for row in findings if row.value_type == "api_endpoint"]
    assert sorted(actual) == sorted(runtime_calls[name])


@pytest.mark.parametrize("name", _EFFECT_SOURCES)
@pytest.mark.parametrize("reverse", [False, True])
def test_join_does_not_hide_conversion_or_method_writes(
    name: str, reverse: bool, runtime_calls: dict[str, list[str]],
) -> None:
    findings, context, ir = _run(_EFFECT_SOURCES[name], reverse_rule_order=reverse)
    candidates = public_static_analysis(ir, context).atob_candidates
    decoded = any(row.value_type == "api_endpoint" and row.extracted_value == _DECODED for row in findings)
    raw = any(row.value_type == "potential_secret" and row.extracted_value == _ENCODED for row in findings)
    if name in _SAFE_EFFECTS:
        assert runtime_calls[name][-1] == _DECODED
        assert any(candidate.decoded_value == _DECODED for candidate in candidates)
        assert decoded and not raw
    else:
        assert runtime_calls[name][-1] == _ENCODED
        assert all(candidate.decoded_value != _DECODED for candidate in candidates)
        assert not decoded and raw
