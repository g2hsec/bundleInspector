"""Ordered property-key, accessor-assignment, and identifier ToNumeric completions."""

from __future__ import annotations

import json
import shutil
import subprocess

import pytest

from bundleInspector.config import Config
from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.rules.base import AnalysisContext
from bundleInspector.rules.detectors.endpoints import EndpointDetector
from bundleInspector.rules.engine import RuleEngine
from tests.fixtures.wpa_lane_support import authenticated

CASES = (
    ("compound-getter-throw", 'const o={get x(){throw 1}};try{o.x+=1;fetch("/api/dead")}catch{fetch("/api/catch")}'),
    ("compound-setter-throw", 'const o={get x(){return 1},set x(v){throw 1}};try{o.x+=1;fetch("/api/dead")}catch{fetch("/api/catch")}'),
    ("simple-setter-throw", 'const o={set x(v){throw 1}};try{o.x=2;fetch("/api/dead")}catch{fetch("/api/catch")}'),
    ("compound-key-throw", 'const o={x:1},key={toString(){throw 1}};try{o[key]+=1;fetch("/api/dead")}catch{fetch("/api/catch")}'),
    ("simple-key-throw-order", 'const o={},key={toString(){throw 1}};try{o[key]=(fetch("/api/rhs"),1);fetch("/api/dead")}catch{fetch("/api/catch")}'),
    ("logical-getter-throw", 'const o={get x(){throw 1}};try{o.x||=(fetch("/api/dead-rhs"),1);fetch("/api/dead")}catch{fetch("/api/catch")}'),
    ("identifier-update-coercion-throw", 'let n={valueOf(){throw 1}};try{n++;fetch("/api/dead")}catch{fetch("/api/catch")}'),
    ("const-update-coercion-side-effect", 'const n={valueOf(){fetch("/api/coerce");return 1}};try{n++}catch{fetch("/api/catch")}'),
    ("member-update-coercion-control", 'const o={x:{valueOf(){throw 1}}};try{o.x++;fetch("/api/dead")}catch{fetch("/api/catch")}'),
    ("read-key-coercion-throw", 'const o={x:1},key={toString(){throw 1}};try{o[key];fetch("/api/dead")}catch{fetch("/api/catch")}'),
    ("literal-key-coercion-throw", 'const key={toString(){throw 1}};try{const o={[key]:1};fetch("/api/dead")}catch{fetch("/api/catch")}'),
    ("primitive-compound-control", 'let n=1;n+=2;if(n===3)fetch("/api/normal");else fetch("/api/dead");'),
    ("const-update-coercion-dataflow", 'let path="/api/before";const n={valueOf(){path="/api/coerced";return 1}};try{n++}catch{fetch(path)}'),
    ("identifier-update-coercion-dataflow", 'let path="/api/before";let n={valueOf(){path="/api/coerced";return 1}};n++;fetch(path)'),
    ("assignment-get-before-rhs", 'let trace="";const o={get x(){trace+="get";return 1},set x(v){trace+=v===3?"set-three":"wrong"}};o.x+=(trace+="rhs",2);fetch("/api/"+trace);'),
    ("simple-assignment-skips-getter", 'const o={get x(){throw 1},set x(v){fetch(v===2?"/api/set":"/api/dead")}};o.x=2;fetch("/api/after");'),
    ("compound-second-key-throw", 'let hits=0;const o={x:1},key={toString(){hits++;if(hits===2)throw 1;return "x"}};try{o[key]+=(fetch("/api/rhs"),2);fetch("/api/dead")}catch{fetch("/api/catch")}'),
    ("compound-distinct-get-put-key", 'let hits=0;const o={x:1,y:0},key={toString(){hits++;return hits===1?"x":"y"}};o[key]+=2;fetch(o.y===3?"/api/three":"/api/dead");'),
    ("logical-or-short-circuit", 'let hits=0;const o={x:1},key={toString(){hits++;return "x"}};o[key]||=(fetch("/api/dead-rhs"),2);fetch(hits===1?"/api/once":"/api/dead");'),
    ("logical-and-taken", 'const o={get x(){return 1},set x(v){fetch(v)}};o.x&&="/api/set";'),
    ("logical-nullish-skipped", 'let path="/api/after";const o={get x(){return 0},set x(v){path="/api/dead-set"}};o.x??=(path="/api/dead-rhs");fetch(path);'),
    ("rhs-rebind-preserves-receiver", 'let o={x:0};const original=o;o.x=(o={x:9},2);fetch(original.x===2?"/api/original":"/api/dead");'),
    ("key-rebind-preserves-receiver", 'let o={x:1};const original=o,key={toString(){o={x:9};return "x"}};o[key]=2;fetch(original.x===2?"/api/original":"/api/dead");'),
    ("simple-nullish-rhs-before-throw", 'let path="/api/before";const key={toString(){path="/api/dead-key";return "x"}};try{null[key]=(path="/api/rhs",1)}catch{fetch(path)}'),
    ("compound-nullish-before-rhs", 'try{null.x+=(fetch("/api/dead-rhs"),1)}catch{fetch("/api/catch")}'),
    ("literal-key-before-value", 'const key={toString(){fetch("/api/key");throw 1}};try{const o={[key]:fetch("/api/dead-value")}}catch{fetch("/api/catch")}'),
    ("literal-key-normal", 'const key={toString(){return ""}};const o={[key]:"/api/empty"};fetch(o[""]);'),
    ("literal-key-branch-environments", 'const choice=pick;let path="/api/before";const key={toString(){if(choice){path="/api/throw";throw 1}path="/api/normal";return "x"}};try{const o={[key]:1};fetch(path)}catch{fetch(path)}'),
    ("read-key-getter-order", 'let trace="";const o={get x(){trace+="get";return 1}},key={toString(){trace+="key";return "x"}};o[key];fetch("/api/"+trace);'),
    ("read-key-branch-environments", 'const choice=pick;let path="/api/before";const o={x:1},key={toString(){if(choice){path="/api/throw";throw 1}path="/api/normal";return "x"}};try{o[key];fetch(path)}catch{fetch(path)}'),
    ("optional-null-skips-key", 'let path="/api/after";const key={toString(){path="/api/dead-key";throw 1}};null?.[key];fetch(path);'),
    ("identifier-postfix-number", 'let n="2";const old=n++;fetch(old===2&&n===3?"/api/numeric":"/api/dead");'),
    ("identifier-prefix-boolean", 'let n=true;const value=--n;fetch(value===0&&n===0?"/api/numeric":"/api/dead");'),
    ("identifier-fallback-to-string", 'let path="/api/before";let n={valueOf(){return {}},toString(){path="/api/string";return "2"}};++n;fetch(path);'),
    ("identifier-const-coercion-throws-first", 'let path="/api/before";const n={valueOf(){path="/api/conversion";throw 1}};try{n++}catch{fetch(path)}'),
    ("identifier-tdz-skips-later-value", 'try{n++;let n={valueOf(){fetch("/api/dead-hook");return 1}}}catch{fetch("/api/catch")}'),
    ("identifier-coercion-branch", 'const choice=pick;let path="/api/before";let n={valueOf(){if(choice){path="/api/throw";throw 1}path="/api/normal";return 1}};try{n++;fetch(path)}catch{fetch(path)}'),
    ("compound-coercion-after-rhs", 'let trace="";const o={x:{valueOf(){trace+="left";return 1}}};o.x+=(trace+="rhs",{valueOf(){trace+="right";return 2}});fetch("/api/"+trace);'),
    ("compound-coercion-throw-environment", 'let path="/api/before";const o={x:{valueOf(){path="/api/coerced";throw 1}}};try{o.x+=1;fetch("/api/dead")}catch{fetch(path)}'),
    ('literal-prior-alias-pin', 'let ref={path:"/api/before"};const original=ref;const key={toString(){ref.path="/api/coerced";ref={path:"/api/rebound"};return "x"}};const o={first:ref,[key]:1};fetch(o.first.path);original.path="/api/later";fetch(o.first.path);'),
    ('literal-key-fallback-before-value', 'let trace="";const key={toString(){trace+="t";return {}},valueOf(){trace+="k";return "x"}};const o={[key]:(trace+="v","/api/"+trace)};fetch(o.x);'),
    ('literal-key-expression-once', 'let hits=0;function choose(){hits++;return {toString(){hits+=10;return "x"}}}const o={[choose()]:"/api/value",after:hits};fetch(o.after===11?o.x:"/api/dead");'),
    ('literal-abrupt-skips-value-later-properties', 'const key={toString(){throw 1}};try{const o={first:fetch("/api/first"),[key]:fetch("/api/dead-value"),later:fetch("/api/dead-later")}}catch{fetch("/api/catch")}'),
    ('literal-declarator-suffix-paths', 'const choice=pick;let count=0,path="/api/before";const key={toString(){if(choice){path="/api/throw";throw 1}path="/api/normal";return "x"}};try{const first=(count++,1),o={[key]:1},last=(path="/api/later",1);fetch(path)}catch{fetch(path)}fetch(count===1?"/api/once":"/api/dead");'),
    ('literal-destructure-throw-state', 'let path="/api/before";const key={toString(){path="/api/thrown";throw 1}};try{const {x}={[key]:fetch("/api/dead-value")},later=fetch("/api/dead-later")}catch{fetch(path)}'),
    ('literal-destructure-normal', 'const key={toString(){return "x"}};const {x}={[key]:"/api/value"};fetch(x);'),
    ('literal-spread-before-key-snapshot', 'const source={path:"/api/before"};const key={toString(){source.path="/api/after";return "x"}};const o={...source,[key]:1};fetch(o.path);fetch(source.path);'),
    ('object-assign-computed-sequence', 'const target={};const key="path";Object.assign(target,(0,{[key]:"/api/value"}));fetch(target.path);'),
    ('object-assign-computed-conditional', 'const target={};const key="path";Object.assign(target,true?{[key]:"/api/value"}:{});fetch(target.path);'),
    ('object-assign-computed-mixed-abrupt', 'let path="/api/before";const target={},choice=pick;const key={toString(){if(choice){path="/api/throw";throw 1}path="/api/normal";return "x"}};try{Object.assign(target,{[key]:1});fetch(path)}catch{fetch(path)}'),
    ('object-assign-computed-primitive', 'const target={};const key="path";Object.assign(target,{[key]:"/api/value"});fetch(target.path);'),
    ('object-assign-computed-no-effect', 'const target={};const key={toString(){return "path"}};Object.assign(target,{[key]:"/api/value"});fetch(target.path);'),
    ('object-assign-computed-rebind', 'let target={};const original=target;const key={toString(){target={};return "path"}};Object.assign(target,{[key]:"/api/value"});fetch(original.path);'),
    ('object-assign-literal-control', 'const target={};Object.assign(target,{["path"]:"/api/value"});fetch(target.path);'),
    ('computed-callee-key-throw', 'let path="/api/catch";const o={x(){path="/api/dead-body"}},key={toString(){throw 1}};try{o[key](fetch("/api/dead-arg"));fetch("/api/dead")}catch{fetch(path)}'),
    ('computed-callee-key-get-arg-call-order', 'let trace="";const o={get x(){trace+="get";return function(){trace+="call"}}},key={toString(){trace+="key";return "x"}};o[key]((trace+="arg",1));fetch("/api/"+trace);'),
    ('computed-callee-original-receiver', 'let o={path:"/api/original",x(){fetch(this.path)}};const key={toString(){o={path:"/api/rebound"};return "x"}};o[key]();'),
    ('computed-callee-optional-null', 'let o=null,path="/api/after";const key={toString(){path="/api/dead-key";return "x"}};o?.[(fetch("/api/dead-expression"),key)](fetch("/api/dead-arg"));fetch(path);'),
    ('computed-callee-nullish-key-expression', 'let path="/api/before";const key={toString(){path="/api/dead-key";return "x"}};try{null[(path="/api/expression",key)]((path="/api/dead-arg",1))}catch{fetch(path)}'),
    ('computed-callee-key-branch-environments', 'const choice=pick;let path="/api/before";const o={x(){fetch(path)}},key={toString(){if(choice){path="/api/throw";throw 1}path="/api/normal";return "x"}};try{o[key]();fetch("/api/after")}catch{fetch(path)}'),
    ('mixed-computed-argument-ordered-prefix', 'const choice=pick;let hits=0,path="/api/before";const key={toString(){hits++;if(choice){path="/api/throw";throw 1}path="/api/normal";return "x"}};try{Object.assign((hits+=10,{}),{[key]:1});fetch(path+hits)}catch{fetch(path+hits)}'),
    ('computed-argument-callee-own-throw', 'const choice=pick;let path="/api/before";const key={toString(){if(choice){path="/api/key-throw";throw 1}path="/api/key-normal";return "x"}};function consume(v){path="/api/callee-throw";throw 2}try{consume({[key]:1});fetch("/api/dead")}catch{fetch(path)}'),
    ('mixed-computed-argument-sequence', 'const choice=pick;let hits=0,path="/api/before";const key={toString(){hits++;if(choice){path="/api/throw";throw 1}path="/api/normal";return "x"}};try{Object.assign((hits+=10,{}),(0,{[key]:1}));fetch(path+hits)}catch{fetch(path+hits)}'),
    ('mixed-computed-argument-conditional', 'const choice=pick;let hits=0,path="/api/before";const key={toString(){hits++;if(choice){path="/api/throw";throw 1}path="/api/normal";return "x"}};try{Object.assign((hits+=10,{}),(true?{[key]:1}:{}));fetch(path+hits)}catch{fetch(path+hits)}'),
    ('array-length-strict-blocked-shrink', '"use strict";const a=[1,2,3];Object.defineProperty(a,"1",{configurable:false});try{a.length=0;fetch("/api/dead")}catch{fetch(a.length===2&&a[2]===undefined?"/api/partial-shrink":"/api/dead-state")}'),
    ('array-length-sloppy-blocked-shrink', 'const a=[1,2,3];Object.defineProperty(a,"1",{configurable:false});a.length=0;fetch(a.length===2&&a[2]===undefined?"/api/partial-shrink":"/api/dead-state");'),
)


@pytest.fixture(scope="module")
def oracle():
    node = shutil.which("node")
    if node is None:
        pytest.skip("Node.js is required for the independent JavaScript oracle")
    script = """
const vm=require('node:vm'),fs=require('node:fs'),cases=JSON.parse(fs.readFileSync(0,'utf8'));
const result={};for(const [name,source] of cases){result[name]=[false,true].map(pick=>{
  const calls=[];vm.runInNewContext(source,{pick,fetch(value){calls.push(String(value))}},{timeout:1000});
  return calls;
});}process.stdout.write(JSON.stringify(result));
"""
    output = subprocess.run([node, "-e", script], input=json.dumps(CASES), text=True,
                            capture_output=True, check=True, timeout=15)
    return json.loads(output.stdout)


def scan(source, whole_engine, *, with_confidence=False):
    parsed = parse_js(source)
    assert parsed.success and not parsed.partial and parsed.ast is not None
    ir = build_ir(parsed.ast, "completion.js", "completion-source")
    context = AnalysisContext("completion.js", "completion-source", source)
    if whole_engine:
        engine = RuleEngine(Config().rules)
        engine.register_defaults()
        findings = authenticated(engine.analyze(ir, context), context.source_content)
    else:
        findings = list(authenticated(EndpointDetector().match(ir, context), context.source_content))
    endpoints = [row for row in findings if row.value_type == "api_endpoint"]
    return ([(row.extracted_value, row.confidence.value) for row in endpoints]
            if with_confidence else [row.extracted_value for row in endpoints]), context.metadata


@pytest.mark.parametrize("case", CASES, ids=[name for name, _source in CASES])
@pytest.mark.parametrize("whole_engine", [False, True], ids=["endpoint", "default-engine"])
def test_ordered_key_assignment_numeric_completion(case, whole_engine, oracle):
    name, source = case
    actual, metadata = scan(source, whole_engine)
    assert set(actual) == {value for calls in oracle[name] for value in calls}
    assert not metadata.get("analysis_incomplete")
    if oracle[name][0] == oracle[name][1]:
        assert actual == list(dict.fromkeys(oracle[name][0]))


@pytest.mark.parametrize("whole_engine", [False, True], ids=["endpoint", "default-engine"])
@pytest.mark.parametrize("source", [
    'const send=fetch;const o={};try{o[globalThis.key]=1;send("/api/normal")}catch{send("/api/catch")}',
    'const send=fetch;let n=globalThis.value;try{n++;send("/api/normal")}catch{send("/api/catch")}',
    'const send=fetch;const o={};try{o[globalThis.key];send("/api/normal")}catch{send("/api/catch")}',
    'const send=fetch;try{const o={[globalThis.key]:1};send("/api/normal")}catch{send("/api/catch")}',
], ids=["unknown-assignment-key", "unknown-update-value", "unknown-read-key", "unknown-literal-key"])
def test_unknown_conversion_is_explicitly_partial(source, whole_engine):
    actual, metadata = scan(source, whole_engine)
    assert set(actual) == {"/api/normal", "/api/catch"}
    assert any(event.get("reason") == "member_update_semantics_unresolved"
               for event in metadata.get("analysis_incomplete", []))


@pytest.mark.parametrize("whole_engine", [False, True], ids=["endpoint", "default-engine"])
@pytest.mark.parametrize("source,expected", [
    ('const send=fetch;const key=globalThis.key;const o={};try{o[key]+=(send("/api/rhs"),1);send("/api/normal")}catch{send("/api/catch")}', {"/api/rhs", "/api/normal", "/api/catch"}),
    ('const send=fetch;let o={};send(o[globalThis.key]="/api/value")', {"/api/value"}),
], ids=["unknown-compound-key-rhs", "unknown-key-assignment-value"])
def test_unknown_key_preserves_normal_continuation(source, expected, whole_engine):
    actual, metadata = scan(source, whole_engine)
    assert set(actual) == expected
    assert any(event.get("reason") == "member_update_semantics_unresolved"
               for event in metadata.get("analysis_incomplete", []))


@pytest.mark.parametrize("whole_engine", [False, True], ids=["endpoint", "default-engine"])
def test_unknown_conversion_retains_only_conditional_http_identity(whole_engine):
    source = 'let n=globalThis.value;try{n++;fetch("/api/normal")}catch{fetch("/api/catch")}fetch("/api/after")'
    actual, metadata = scan(source, whole_engine, with_confidence=True)
    assert actual == []
    expected_events = [{
        "component": "endpoint_detector", "rule_id": "endpoint-detector",
        "phase": "http_provenance", "reason": reason, "partial_results": True, "limit": 0,
        "coverage_preserved": True,
    } for reason in ["ambient_property_read_unresolved", "member_update_semantics_unresolved"]]
    assert metadata.get("analysis_incomplete", []) == expected_events
    captured = "const send=fetch;" + source.replace("fetch(", "send(")
    actual, metadata = scan(captured, whole_engine, with_confidence=True)
    assert set(actual) == {(value, "high") for value in ("/api/normal", "/api/catch", "/api/after")}
    assert metadata.get("analysis_incomplete", []) == expected_events


@pytest.mark.parametrize("whole_engine", [False, True], ids=["endpoint", "default-engine"])
@pytest.mark.parametrize("source,expected", [
    ('const send=fetch;let decode=atob;let n=globalThis.value;n++;send(decode("L2FwaS9hZG1pbi1leHBvcnQ="));send("/api/after")', {"/api/after"}),
    ('const send=fetch,decode=atob;let n=globalThis.value;n++;send(decode("L2FwaS9hZG1pbi1leHBvcnQ="));send("/api/after")', {"/api/admin-export", "/api/after"}),
    ('let call=globalThis.call,n=globalThis.value;n++;call("/api/no-authority")', set()),
    ('let n=globalThis.value;n++;window.fetch=()=>{};fetch("/api/no-authority")', set()),
], ids=["mutable-decoder-revoked", "const-decoder-snapshot", "opaque-only-call", "later-fetch-replacement"])
def test_unknown_conversion_never_promotes_other_authority(source, expected, whole_engine):
    actual, metadata = scan(source, whole_engine)
    assert {value for value in actual if value != "${dynamic}"} == expected
    assert any(event.get("reason") == "member_update_semantics_unresolved"
               for event in metadata.get("analysis_incomplete", []))


@pytest.mark.parametrize("whole_engine", [False, True], ids=["endpoint", "default-engine"])
def test_optional_fetch_result_key_retains_explicit_partial_variants(whole_engine):
    source = (
        'function use(t){t?.[fetch("/som-key")];fetch("/som-tail")}'
        'use(null);use({});fetch("/som-after");'
    )
    actual, metadata = scan(source, whole_engine, with_confidence=True)
    assert actual == [
        ("/som-key", "high"), ("/som-tail", "high"),
    ]
    assert metadata.get("analysis_incomplete") == [{
        "component": "endpoint_detector", "rule_id": "endpoint-detector",
        "phase": "http_provenance", "reason": "member_update_semantics_unresolved",
        "partial_results": True, "limit": 0,
        "coverage_preserved": True,
    }, {
        "component": "endpoint_detector", "rule_id": "endpoint-detector",
        "phase": "http_provenance", "reason": "escaped_callback_graph_unresolved",
        "partial_results": True, "limit": 0,
        "coverage_preserved": True,
    }]
    captured = "const send=fetch;" + source.replace("fetch(", "send(")
    captured_values, captured_metadata = scan(captured, whole_engine, with_confidence=True)
    assert captured_values == [
        ("/som-key", "high"), ("/som-tail", "high"), ("/som-after", "high"),
    ]
    assert captured_metadata.get("analysis_incomplete") == metadata.get("analysis_incomplete")


def test_unknown_getter_and_result_coercion_can_replace_global_transport():
    sources = [
        'let n=globalThis.value;try{n++;fetch("/api/normal")}catch{fetch("/api/catch")}fetch("/api/after")',
        'function use(t){t?.[fetch("/som-key")];fetch("/som-tail")}use(null);use({});fetch("/som-after");',
    ]
    script = r"""
const vm=require('node:vm'),fs=require('node:fs');
const rows=JSON.parse(fs.readFileSync(0,'utf8')).map((original,index)=>[false,true].map(captured=>{
 const source=captured?'const send=fetch;'+original.replaceAll('fetch(','send('):original;
 const calls=[],context={fetch(value){calls.push(value);return {toString(){context.fetch=()=>{};return 'key'}}}};
 Object.defineProperty(context,'value',{get(){context.fetch=()=>{};return 1}});
 vm.runInNewContext(source,context,{timeout:1000});return calls;
}));process.stdout.write(JSON.stringify(rows));
"""
    done = subprocess.run(["node", "-e", script], input=json.dumps(sources),
                          capture_output=True, text=True, check=True, timeout=10)
    assert json.loads(done.stdout) == [
        [[], ["/api/normal", "/api/after"]],
        [["/som-tail", "/som-key"], ["/som-tail", "/som-key", "/som-tail", "/som-after"]],
    ]


@pytest.mark.parametrize("whole_engine", [False, True], ids=["endpoint", "default-engine"])
@pytest.mark.parametrize("source", [
    'const observed=fetch;let decode=atob;const a=[];a.length={valueOf(){decode=x=>x;return 0}};observed(decode("L2FwaS9hZG1pbi1leHBvcnQ="));',
    'const observed=fetch;let decode=atob;const a=[()=>decode("L2FwaS9hZG1pbi1leHBvcnQ=")];try{observed(a[globalThis.key]())}catch{}',
], ids=["array-length-coercion", "unknown-callee-capture"])
def test_unresolved_array_effect_does_not_recover_decoder_authority(source, whole_engine):
    actual, metadata = scan(source, whole_engine)
    assert "/api/admin-export" not in actual
    assert any(event.get("reason") == "member_update_semantics_unresolved"
               for event in metadata.get("analysis_incomplete", []))


@pytest.mark.parametrize("whole_engine", [False, True], ids=["endpoint", "default-engine"])
@pytest.mark.parametrize("source,expected", [
    ('globalThis.fetch++;globalThis.fetch("/api/dead");', []),
    ('let send=fetch;send++;send("/api/dead");', []),
    ('const observed=fetch,send=fetch;try{send++;observed("/api/dead")}catch{observed("/api/catch")}', ["/api/catch"]),
    ('const observed=fetch;try{globalThis.fetch++;globalThis.fetch("/api/dead")}catch{observed("/api/catch")}', ["/api/catch"]),
    ('const observed=fetch;Object.defineProperty(globalThis,"fetch",{writable:false});try{globalThis.fetch++;observed("/api/normal")}catch{observed("/api/catch")}', ["/api/normal", "/api/catch"]),
    ('"use strict";const observed=fetch;Object.defineProperty(globalThis,"fetch",{writable:false});try{globalThis.fetch++;observed("/api/dead")}catch{observed("/api/catch")}', ["/api/catch"]),
], ids=["global-put-kills-native", "alias-put-kills-native", "const-put-throws",
        "global-conversion-throw", "nonwritable-global-sloppy", "nonwritable-global-strict"])
def test_unknown_numeric_normal_completion_reaches_put(source, expected, whole_engine):
    actual, metadata = scan(source, whole_engine, with_confidence=True)
    assert actual == [(value, "high") for value in expected]
    assert metadata.get("analysis_incomplete") == [{
        "component": "endpoint_detector", "rule_id": "endpoint-detector",
        "phase": "http_provenance", "reason": "member_update_semantics_unresolved",
        "partial_results": True, "limit": 0,
        "coverage_preserved": True,
    }]
