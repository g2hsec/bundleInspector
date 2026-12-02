"""Valid member keys and ordered abrupt member-update completion regressions."""
from __future__ import annotations

import json
import re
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

CASES = [('empty-object-key', "let o={'':1n};try{o['']++ + 1;fetch('/normal')}catch{fetch('/catch')}fetch('/after')"),
 ('empty-array-key',
  "let o=[];o['']=1n;try{o['']++ + 1;fetch('/normal')}catch{fetch('/catch')}fetch('/after')"),
 ('utf16-object-key',
  "let o={'\\u{10000}':1n};try{o['\\uD800\\uDC00']++ + "
  "1;fetch('/normal')}catch{fetch('/catch')}fetch('/after')"),
 ('bigint-literal-key',
  "let o={'1':1n};try{o[1n]++ + 1;fetch('/normal')}catch{fetch('/catch')}fetch('/after')"),
 ('bigint-alias-key',
  "let o={'1':1n};let k=1n;try{o[k]++ + 1;fetch('/normal')}catch{fetch('/catch')}fetch('/after')"),
 ('null-key', "let o={'null':1n};try{o[null]++ + 1;fetch('/normal')}catch{fetch('/catch')}fetch('/after')"),
 ('undefined-key',
  "let o={'undefined':1n};try{o[undefined]++ + 1;fetch('/normal')}catch{fetch('/catch')}fetch('/after')"),
 ('boolean-key',
  "let o={'false':1n};try{o[false]++ + 1;fetch('/normal')}catch{fetch('/catch')}fetch('/after')"),
 ('key-tostring-throws',
  'let o={n:1n};let k={toString(){throw '
  "0}};try{o[k]++;fetch('/normal')}catch{fetch('/catch')}fetch('/after')"),
 ('key-tostring-side-effect',
  "let o={n:1n};let k={toString(){fetch('/key');return 'n'}};try{o[k]++ + "
  "1;fetch('/normal')}catch{fetch('/catch')}fetch('/after')"),
 ('key-valueof-throws',
  'let o={n:1n};let k={toString(){return {}},valueOf(){throw '
  "0}};try{o[k]++;fetch('/normal')}catch{fetch('/catch')}fetch('/after')"),
 ('key-number-rebind',
  "let o={n:1n};try{o[(o={n:0},'n')]++ + 1;fetch('/normal')}catch{fetch('/catch')}fetch('/after')"),
 ('readonly-strict',
  "'use strict';let "
  "o={n:1n};Object.defineProperty(o,'n',{writable:false});try{o.n++;fetch('/normal')}catch{fetch('/catch')}fetch('/after')"),
 ('readonly-sloppy-type',
  "let o={n:1n};Object.defineProperty(o,'n',{writable:false});try{o.n++ + "
  "1;fetch('/normal')}catch{fetch('/catch')}fetch('/after')"),
 ('getter-bigint-setter-throws',
  'let o={get n(){return 1n},set n(v){throw '
  "0}};try{o.n++;fetch('/normal')}catch{fetch('/catch')}fetch('/after')"),
 ('frozen-strict',
  "'use strict';let "
  "o=Object.freeze({n:1n});try{o.n++;fetch('/normal')}catch{fetch('/catch')}fetch('/after')"),
 ('const-bigint-binding', "const n=1n;try{n++;fetch('/normal')}catch{fetch('/catch')}fetch('/after')"),
 ('const-bigint-container',
  "const o={n:1n};try{o.n++ + 1;fetch('/normal')}catch{fetch('/catch')}fetch('/after')"),
 ('array-bigint-index', "let o=[1n];try{o[0n]++ + 1;fetch('/normal')}catch{fetch('/catch')}fetch('/after')"),
 ('unary-branch-plus',
  "function get(){if(globalThis.pick)return 1n;return 1}try{+get();fetch('/normal')}catch{fetch('/catch')}"),
 ('unary-branch-complement',
  'function get(){if(globalThis.pick)return 1n;return '
  "1}try{(~get())+1;fetch('/normal')}catch{fetch('/catch')}"),
 ('unary-negative-bigint', "try{(-1n)+1;fetch('/normal')}catch{fetch('/catch')}fetch('/after')"),
 ('utf16-helper-equality',
  "function get(){return '\\u{10000}'}if(get()==='\\uD800\\uDC00')fetch('/right');else fetch('/wrong')"),
 ('utf16-bound-switch',
  "let s='\\u{10000}';switch(s){case '\\uD800\\uDC00':fetch('/right');break;default:fetch('/wrong')}"),
 ('utf16-case-side-effect',
  "switch('\\u{10000}'){case "
  "(fetch('/case'),'\\uD800\\uDC00'):fetch('/right');break;default:fetch('/wrong')}"),
 ('utf16-helper-inequality',
  "function get(){return '\\u{10000}'}if(get()!=='\\uD800\\uDC00')fetch('/wrong');else fetch('/right')"),
 ('utf16-summary-write',
  "function mutate(){if('\\u{10000}'==='\\uD800\\uDC00')fetch=()=>{}}mutate();fetch('/dead')"),
 ('utf16-summary-switch',
  "function mutate(){switch('\\u{10000}'){case '\\uD800\\uDC00':fetch=()=>{};break}}mutate();fetch('/dead')"),
 ('nullish-key-side-effect', "let n=0;try{null[(n++,'x')]++}catch{fetch('/key/'+n)}"),
 ('inherited-bigint-update',
  "let p={n:1n};let o=Object.create(p);try{o.n++ + 1;fetch('/normal')}catch{fetch('/catch')}fetch('/after')"),
 ('empty-key-read-control',
  "let o={'':1n};try{o[''] + 1;fetch('/normal')}catch{fetch('/catch')}fetch('/after')"),
 ('null-key-read-control',
  "let o={'null':1n};try{o[null] + 1;fetch('/normal')}catch{fetch('/catch')}fetch('/after')"),
 ('number-key-tostring-throws-control',
  'let o={n:0};let k={toString(){throw '
  "0}};try{o[k]++;fetch('/normal')}catch{fetch('/catch')}fetch('/after')"),
 ('number-readonly-strict-control',
  "'use strict';let "
  "o={n:0};Object.defineProperty(o,'n',{writable:false});try{o.n++;fetch('/normal')}catch{fetch('/catch')}fetch('/after')"),
 ('getter-throws-control',
  "let o={get n(){throw 0}};try{o.n++;fetch('/normal')}catch{fetch('/catch')}fetch('/after')"),
 ('valueof-throws-control',
  "let o={n:{valueOf(){throw 0}}};try{o.n++;fetch('/normal')}catch{fetch('/catch')}fetch('/after')"),
 ('nullish-skips-key-conversion',
  "let hits=0;let k={toString(){hits++;return 'n'}};try{null[k]++}catch{fetch('/hits/'+hits)}"),
 ('update-read-numeric-write-order',
  'let n=0;let o={get value(){n++;return {valueOf(){n++;return 1}}},set value(v){n++}};let '
  "previous=o.value++;fetch('/hits/'+n);fetch('/previous/'+previous)"),
 ('update-prefix-value', "let o={n:1};fetch('/value/'+(++o.n));fetch('/stored/'+o.n)"),
 ('update-getter-rebinds-receiver',
  "let o={get n(){o={n:9};return 1},set n(v){fetch('/setter/'+v)}};o.n++;fetch('/rebound/'+o.n)"),
 ('key-conversion-twice',
  "let hits=0;let o={n:1n};let key={toString(){hits++;return 'n'}};try{o[key]++ + "
  "1}catch{fetch('/hits/'+hits)}"),
 ('getter-revokes-fetch',
  "let o={get n(){fetch=()=>{};throw 0}};fetch('/before');try{o.n++}catch{fetch('/dead')}"),
 ('numeric-revokes-fetch',
  "let o={n:{valueOf(){fetch=()=>{};throw 0}}};fetch('/before');try{o.n++}catch{fetch('/dead')}"),
 ('setter-revokes-fetch',
  'let o={get n(){return 1},set n(v){fetch=()=>{};throw '
  "0}};fetch('/before');try{o.n++}catch{fetch('/dead')}"),
 ('readonly-coercion-before-put',
  "'use strict';let o={n:{valueOf(){fetch('/numeric');return "
  "1}}};Object.defineProperty(o,'n',{writable:false});try{o.n++;fetch('/dead')}catch{fetch('/catch')}"),
 ('empty-key-fetch-alias', "let o={'':fetch};o['']('/empty')"),
 ('empty-key-distinct-unknown',
  "let o={'':1n};try{o[globalThis.key]++ + 1;fetch('/normal')}catch{fetch('/catch')}"),
 ('regexp-key-not-null', "let o={'null':1n};try{o[/x/]++ + 1;fetch('/normal')}catch{fetch('/catch')}")]
CASES.extend([
    ("second-key-conversion-throws", "let hits=0;let key={toString(){if(++hits===2)throw 0;return 'n'}};let o={n:1};try{o[key]++;fetch('/dead')}catch{fetch('/hits/'+hits)}fetch('/value/'+o.n)"),
    ("second-key-conversion-different", "let hits=0;let key={toString(){return ++hits===1?'a':'b'}};let o={a:1,b:9};let old=o[key]++;fetch('/old/'+old);fetch('/a/'+o.a);fetch('/b/'+o.b)"),
    ("key-expression-once-conversion-twice", "let expressionHits=0,conversionHits=0;let key={toString(){conversionHits++;return 'n'}};let o={n:1};o[(expressionHits++,key)]++;fetch('/expressions/'+expressionHits);fetch('/conversions/'+conversionHits)"),
    ("literal-null-key", "let o={null:1n};try{o[null]++ + 1;fetch('/dead')}catch{fetch('/catch')}"),
    ("literal-undefined-key", "let o={undefined:1n};try{o[undefined]++ + 1;fetch('/dead')}catch{fetch('/catch')}"),
    ("computed-null-key", "let k=null;let o={[k]:1n};try{o[null]++ + 1;fetch('/dead')}catch{fetch('/catch')}"),
    ("computed-empty-key", "let k='';let o={[k]:1n};try{o['']++ + 1;fetch('/dead')}catch{fetch('/catch')}"),
    ("undefined-shadowed-key", "{const undefined='n';let o={n:1,undefined:1n};fetch('/value/'+o[undefined]++)}"),
    ("undefined-tdz-key", "let o={undefined:1n};try{o[undefined]++;const undefined='n';fetch('/dead')}catch{fetch('/catch')}"),
    ("getter-only-strict", "'use strict';let o={get n(){fetch('/get');return 1}};try{o.n++;fetch('/dead')}catch{fetch('/catch')}"),
    ("getter-only-sloppy", "let o={get n(){fetch('/get');return 1}};let old=o.n++;fetch('/old/'+old)"),
    ("primitive-number-conversions", "let o={a:'2',b:true,c:null,d:undefined};fetch('/a/'+o.a++);fetch('/b/'+(++o.b));fetch('/c/'+o.c--);fetch('/d/'+o.d++)"),
    ("decrement-prefix", "let o={n:3};fetch('/value/'+(--o.n));fetch('/stored/'+o.n)"),
    ("unknown-destructure-not-empty", "const o={'':fetch};const {[globalThis.key]:f}=o;try{f('/dead')}catch{fetch('/catch')}"),
    ("empty-destructure", "const o={'':fetch};const {'':f}=o;f('/empty')"),
    ("empty-class-member", "class C{};const o=new C();o['']=fetch;o['']('/empty')"),
    ("unknown-class-member-not-empty", "class C{};const o=new C();o['']=fetch;try{o[globalThis.key]('/dead')}catch{fetch('/catch')}"),
    ("inherited-symbol-coercion", "Object.prototype[Symbol.toPrimitive]=function(){throw 0};const observed=fetch;let o={n:1};let k={toString(){return 'n'}};try{o[k]++;observed('/normal')}catch{observed('/catch')}"),
    ("hook-mutates-fallback-prototype", "const observed=fetch;let o={n:{valueOf(){Object.prototype.toString=function(){throw 0};return {}}}};try{o.n++;observed('/normal')}catch{observed('/catch')}"),
    ("inherited-absent-getter", "const observed=fetch;let o={__proto__:{get n(){throw 0}}};try{o.n++;observed('/normal')}catch{observed('/catch')}"),
    ("array-length-underflow", "const observed=fetch;let o=[];try{o.length--;observed('/normal')}catch{observed('/catch')}"),
    ("array-nonextensible-absent-slot", "'use strict';const observed=fetch;let o=[];Object.preventExtensions(o);try{o.n++;observed('/normal')}catch{observed('/catch')}"),
    ("array-inherited-absent-getter", "const observed=fetch;Object.defineProperty(Object.prototype,'0',{get(){throw 0}});let o=[];o.length=1;try{o[0]++;observed('/normal')}catch{observed('/catch')}"),
    ("array-prototype-absent-getter", "const observed=fetch;Object.defineProperty(Array.prototype,'0',{get(){throw 0}});let o=[];o.length=1;try{o[0]++;observed('/normal')}catch{observed('/catch')}"),
    ("array-fresh-empty-name", "let o=['/array-stable'];o['']++;fetch(o[0])"),
    ("immutable-atob-snapshot", "const observed=fetch,decode=atob;let key={[Symbol.toPrimitive](){return 'n'}};let o={n:1};o[key]++;observed(decode('L2FwaS9hZG1pbi1leHBvcnQ='))"),
])
CASES.append((
    "coercion-path-cap",
    "const observed=fetch;let choice=globalThis.choice;let o={n:1};let key={toString(){"
    + "".join(f"if(choice==={index}){{o.p{index}={index};return 'n'}}" for index in range(40))
    + "return 'n'}};try{o[key]++;observed('/normal')}catch{observed('/catch')}",
))
OPAQUE_EFFECTS = {"inherited-bigint-update", "empty-key-distinct-unknown", "regexp-key-not-null"}
CONSERVATIVE = {"bigint-alias-key", "frozen-strict", "inherited-symbol-coercion", "hook-mutates-fallback-prototype", "inherited-absent-getter", "array-length-underflow", "array-nonextensible-absent-slot", "array-inherited-absent-getter", "array-prototype-absent-getter", "immutable-atob-snapshot", "coercion-path-cap", *OPAQUE_EFFECTS}


_AMBIENT_CASE_REASONS = {
    "unary-branch-plus": ("ambient_property_read_unresolved",),
    "unary-branch-complement": (
        "ambient_property_read_unresolved", "implicit_coercion_unresolved",
        "member_update_semantics_unresolved",
    ),
    "unknown-destructure-not-empty": (
        "ambient_property_read_unresolved", "member_update_semantics_unresolved",
    ),
    "unknown-class-member-not-empty": (
        "ambient_property_read_unresolved", "member_update_semantics_unresolved",
    ),
    "inherited-symbol-coercion": (
        "ambient_property_read_unresolved", "member_update_semantics_unresolved",
        "escaped_callback_graph_unresolved",
    ),
}
CONSERVATIVE.remove("frozen-strict")


def _saved_transport(source):
    return "const earlyFetch=fetch;" + re.sub(r"(?<![\w$.])fetch\b", "earlyFetch", source)


def _http_events(*reasons):
    return [{
        "component": "endpoint_detector", "rule_id": "endpoint-detector",
        "phase": "http_provenance", "reason": reason,
        "partial_results": True, "limit": 0,
        "coverage_preserved": True,
    } for reason in reasons]


def authority_source(capture):
    prefix, mutation, suffix = {
        "alias": ("let decode=atob;", "decode=x=>x", "observed(decode('L2FwaS9hZG1pbi1leHBvcnQ='))"),
        "container": ("const holder={decode:atob};", "holder.decode=x=>x", "observed(holder.decode('L2FwaS9hZG1pbi1leHBvcnQ='))"),
        "closure": ("let decode=atob;const run=()=>decode('L2FwaS9hZG1pbi1leHBvcnQ=');", "decode=x=>x", "observed(run())"),
        "mutable-fetch": ("let send=fetch;", "send=()=>{}", "send('/api/admin-export')"),
    }[capture]
    return (
        "const observed=fetch;" + prefix
        + "let key={[Symbol.toPrimitive](){" + mutation + ";return 'n'}};"
        + "let o={n:1};o[key]++;" + suffix
    )

@pytest.fixture(scope="module")
def oracle():
    node = shutil.which("node")
    if node is None:
        pytest.skip("Node.js is required for the independent JavaScript oracle")
    script = """
const fs=require('node:fs'),vm=require('node:vm');
const cases=JSON.parse(fs.readFileSync(0,'utf8'));
let out={};
for(const [name,source] of cases){
  out[name]=[false,true].map(pick=>{
    const calls=[];
    const sandbox={pick,atob,fetch(value){calls.push(String(value))}};
    if(name.endsWith('-getters')){
      const replace=()=>{sandbox.fetch=()=>undefined;return pick};
      Object.defineProperty(sandbox,'pick',{get:replace});
      Object.defineProperty(sandbox,'key',{get(){replace();return undefined}});
      sandbox.Symbol={get toPrimitive(){replace();return Symbol.toPrimitive}};
    }
    vm.runInNewContext(source,sandbox,{timeout:1000});
    return calls;
  });
}
process.stdout.write(JSON.stringify(out));
"""
    oracle_cases = [*CASES, *((f"authority-{capture}", authority_source(capture)) for capture in ("alias", "container", "closure", "mutable-fetch"))]
    for name, source in CASES:
        if name in _AMBIENT_CASE_REASONS:
            oracle_cases.extend([
                (name + "-captured", _saved_transport(source)),
                (name + "-getters", source),
                (name + "-captured-getters", _saved_transport(source)),
            ])
    result = subprocess.run([node, "-e", script], input=json.dumps(oracle_cases), text=True,
                            capture_output=True, check=True, timeout=15)
    return json.loads(result.stdout)


def scan(source, whole_engine, *, with_confidence=False):
    parsed = parse_js(source)
    assert parsed.success and not parsed.partial and parsed.ast is not None
    ir = build_ir(parsed.ast, "member-key-abrupt.js", "member-key-abrupt-hash")
    context = AnalysisContext("member-key-abrupt.js", "member-key-abrupt-hash", source)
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
def test_member_keys_and_update_paths(case, whole_engine, oracle):
    name, source = case
    actual, metadata = scan(source, whole_engine)
    expected = {value for calls in oracle[name] for value in calls}
    if name in _AMBIENT_CASE_REASONS:
        assert actual == []
        assert metadata["analysis_incomplete"] == _http_events(*_AMBIENT_CASE_REASONS[name])
        captured, captured_metadata = scan(_saved_transport(source), whole_engine)
        assert captured_metadata["analysis_incomplete"] == _http_events(*_AMBIENT_CASE_REASONS[name])
        assert set(captured) == (
            {"/normal", "/catch"} if name.startswith("unary-") or name == "inherited-symbol-coercion"
            else {"/catch"}
        )
        assert oracle[name + "-captured"] == oracle[name]
        assert oracle[name + "-getters"] == [[], []]
        assert oracle[name + "-captured-getters"] == oracle[name]
        return
    if name in CONSERVATIVE:
        assert metadata.get("analysis_incomplete")
        # Unknown observable hooks may replace fetch itself. A const snapshot of
        # the native sink still demonstrates that both completion paths survive.
        if name in OPAQUE_EFFECTS:
            captured, captured_metadata = scan(
                "const observed=fetch;" + source.replace("fetch(", "observed("), whole_engine,
            )
            assert captured_metadata.get("analysis_incomplete")
            assert expected <= set(captured)
        else:
            assert expected <= set(actual)
    else:
        assert set(actual) == expected
        if name in {"unknown-class-member-not-empty", "unknown-destructure-not-empty"}:
            assert metadata.get("analysis_incomplete") == [{
                "component": "endpoint_detector", "rule_id": "endpoint-detector",
                "phase": "http_provenance", "reason": "member_update_semantics_unresolved",
                "partial_results": True, "limit": 0,
                "coverage_preserved": True,
            }]
            assert scan(source, whole_engine, with_confidence=True)[0] == [("/catch", "medium")]
        else:
            assert not metadata.get("analysis_incomplete")
        if oracle[name][0] == oracle[name][1]:
            # Findings deduplicate repeated visits to the same source call.
            assert actual == list(dict.fromkeys(oracle[name][0]))


@pytest.mark.parametrize("whole_engine", [False, True], ids=["endpoint", "default-engine"])
@pytest.mark.parametrize("capture", ["alias", "container", "closure", "mutable-fetch"])
def test_unknown_conversion_revokes_mutable_native_authority(capture, whole_engine, oracle):
    expected_calls = [] if capture == "mutable-fetch" else ["L2FwaS9hZG1pbi1leHBvcnQ="]
    assert oracle[f"authority-{capture}"] == [expected_calls, expected_calls]
    actual, metadata = scan(authority_source(capture), whole_engine)
    if capture == "mutable-fetch":
        assert scan(authority_source(capture), whole_engine, with_confidence=True)[0] == [
            ("/api/admin-export", "medium"),
        ]
    else:
        assert "/api/admin-export" not in actual
    reasons = ["ambient_property_read_unresolved", "member_update_semantics_unresolved"]
    if capture != "mutable-fetch":
        reasons.append("escaped_callback_graph_unresolved")
    if capture in {"alias", "closure"}:
        reasons.append("implicit_coercion_unresolved")
    expected_events = _http_events(*reasons)
    if capture in {"alias", "closure"}:
        expected_events.insert(0, {
            "component": "public_config_detector", "rule_id": "public-config-detector",
            "phase": "static_atob_authority", "reason": "static_atob_effect_authority_unresolved",
            "partial_results": True, "limit": 256,
        })
    assert metadata.get("analysis_incomplete") == expected_events



@pytest.mark.parametrize("whole_engine", [False, True], ids=["endpoint", "default-engine"])
@pytest.mark.parametrize("source", [
    'const a=["/api/admin-export"];a[globalThis.key]++;fetch(a[0]||globalThis.safe);',
    'globalThis.getterReads=0;globalThis.getterReads++;fetch("/api/admin-export");',
], ids=["ordinary-global-fetch-after-unknown-key", "ambient-counter-effect"])
def test_unmodeled_ambient_effect_revokes_ordinary_native_authority(source, whole_engine):
    actual, metadata = scan(source, whole_engine, with_confidence=True)
    # The unsupported host-property Put may invoke effects that replace fetch.
    assert actual == []
    assert metadata.get("analysis_incomplete") == _http_events(
        "ambient_property_read_unresolved" if source.startswith("const a=")
        else "ambient_property_write_unresolved",
        "member_update_semantics_unresolved",
    )
