"""Ordered reference, descriptor and destructuring completion against a Node oracle."""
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

_AMBIENT_PATTERN_MIXED_SOURCE = (
    'let x="/api/before";const o={get x(){if(globalThis.pick)throw 1;return "/api/assigned"}};'
    'try{({x}=o);fetch(x)}catch{fetch(x)}'
)

CASES = {
    "pattern-getter-throw": 'const o={get x(){throw 1}};try{const {x}=o;fetch("/api/dead")}catch{fetch("/api/catch")}',
    "pattern-getter-effects": 'let path="/api/before";const o={get x(){path="/api/getter";return 1}};const {x}=o;fetch(path);',
    "pattern-key-throw": 'const key={toString(){throw 1}},o={x:1};try{const {[key]:x}=o;fetch("/api/dead")}catch{fetch("/api/catch")}',
    "pattern-rest-getter-throw": 'const o={get x(){throw 1}};try{const {...rest}=o;fetch("/api/dead")}catch{fetch("/api/catch")}',
    "pattern-null": 'try{const {x}=null;fetch("/api/dead")}catch{fetch("/api/catch")}',
    "pattern-data": 'const {x}={x:"/api/value"};fetch(x);',
    "pattern-member-setter-throw": 'const target={set x(v){throw 1}};try{({x:target.x}={x:1});fetch("/api/dead")}catch{fetch("/api/catch")}',
    "pattern-order": 'let trace="/api/";const key={toString(){trace+="key-";return "x"}};const o={get x(){trace+="get-";return undefined}};const {[key]:x=(trace+="default")}=o;fetch(trace);',
    "pattern-rest-excludes": 'let n=0;const o={get x(){n++;return 1},get y(){n++;return "/api/rest"}};const {x,...rest}=o;fetch(rest.y);fetch("/api/count/"+n);',
    "pattern-rest-nonenumerable": 'const o={};Object.defineProperty(o,"x",{get(){throw 1},enumerable:false});const {...rest}=o;fetch("/api/normal");',
    "pattern-source-alias": 'let o={a:1,b:"/api/original"};const alias=o;const {a=(o={}),b}=alias;fetch(b);',
    "pattern-partial-write": 'let x="/api/before";const o={a:"/api/assigned",get b(){throw 1}};try{({a:x,b:y}=o)}catch{fetch(x)}',
    "pattern-target-before-get": 'let trace="/api/";const target={};const source={get x(){trace+="get";return 1}};({x:target[(trace+="key-","x")]}=source);fetch(trace);',
    "delete-key-throw": 'const key={toString(){throw 1}},o={x:1};try{delete o[key];fetch("/api/dead")}catch{fetch("/api/catch")}',
    "delete-null": 'try{delete null.x;fetch("/api/dead")}catch{fetch("/api/catch")}',
    "delete-readonly-sloppy": 'const o={};Object.defineProperty(o,"x",{value:1,configurable:false});fetch(delete o.x?"/api/dead":"/api/false");',
    "delete-readonly-strict": '"use strict";const o={};Object.defineProperty(o,"x",{value:1,configurable:false});try{delete o.x;fetch("/api/dead")}catch{fetch("/api/catch")}',
    "delete-optional-null": 'let path="/api/after";delete null?.[(path="/api/dead")];fetch(path);',
    "delete-own": 'const o={x:1};fetch(delete o.x?"/api/true":"/api/dead");',
    "delete-does-not-get": 'const o={get x(){throw 1}};delete o.x;fetch("/api/normal");',
    "delete-captured-base": 'let o={x:"/api/original"};const alias=o;const key={toString(){o={x:"/api/rebound"};return "x"}};delete o[key];fetch(o.x);const {x="/api/deleted"}=alias;fetch(x);',
    "delete-array-nonconfigurable": 'const a=[1];Object.defineProperty(a,"0",{configurable:false});fetch(delete a[0]?"/api/dead":"/api/false");',
    "delete-primitive-string-index": 'fetch(delete "abc"[0]?"/api/dead":"/api/false");',
    "class-setter-throw": 'class C{set x(v){throw 1}}const c=new C();try{c.x=2;fetch("/api/dead")}catch{fetch("/api/catch")}',
    "class-compound-setter-throw": 'class C{get x(){return 1}set x(v){throw 1}}const c=new C();try{c.x+=2;fetch("/api/dead")}catch{fetch("/api/catch")}',
    "inherited-setter": 'let path="/api/before";class Base{set x(v){path=v}}class C extends Base{}const c=new C();c.x="/api/assigned";fetch(path);',
    "setter-receiver": 'class Base{set x(v){this.path=v}}class C extends Base{}const c=new C();c.x="/api/assigned";fetch(c.path);',
    "global-readonly-strict": '"use strict";const observed=fetch;Object.defineProperty(globalThis,"fetch",{writable:false});try{globalThis.fetch=()=>{};observed("/api/dead")}catch{observed("/api/catch")}',
    "global-readonly-sloppy": 'const observed=fetch;Object.defineProperty(globalThis,"fetch",{writable:false});globalThis.fetch=()=>{};observed("/api/normal");',
    "class-readonly-strict": '"use strict";class C{}const c=new C();Object.defineProperty(c,"x",{value:1,writable:false});try{c.x=2;fetch("/api/dead")}catch{fetch("/api/catch")}',
    "primitive-put-strict": '"use strict";try{(1).x=2;fetch("/api/dead")}catch{fetch("/api/catch")}',
    "primitive-put-sloppy": '(1).x=2;fetch("/api/normal");',
    "identifier-coercion-throw": 'let n={valueOf(){throw 1}};try{n+=1;fetch("/api/dead")}catch{fetch("/api/catch")}',
    "identifier-coercion-effects": 'let path="/api/before";let n={valueOf(){path="/api/coerced";return 1}};n+=2;fetch(path);',
    "identifier-const-coercion": 'let path="/api/before";const n={valueOf(){path="/api/coerced";return 1}};try{n+=2}catch{fetch(path)}',
    "identifier-capture-order": 'let trace="/api/";let n={valueOf(){trace+="left-";return 1}};const r={valueOf(){trace+="right";return 2}};n+=(trace+="rhs-",r);fetch(trace);fetch("/api/value/"+n);',
    "identifier-rhs-rebind": 'let n={valueOf(){return 1}};n+=(n=10,2);fetch("/api/value/"+n);',
    "identifier-const-simple-no-coercion": 'let path="/api/catch";const n={valueOf(){path="/api/dead";return 1}};try{n=2}catch{fetch(path)}',
    "identifier-logical-no-coercion": 'let path="/api/normal";const n={valueOf(){path="/api/dead";return 1}};n||=2;fetch(path);',
    "own-setter-throw": 'const c={set x(v){throw 1}};try{c.x=2;fetch("/api/dead")}catch{fetch("/api/catch")}',
    "pattern-mixed-declaration": 'function run(pick){let path="/api/start";const o={get x(){if(pick){path="/api/thrown";throw 1}path="/api/normal";return 1}};try{const {x}=o;fetch(path)}catch{fetch(path)}}run(globalThis.pick);',
    "pattern-mixed-assignment": 'const send=fetch;' + _AMBIENT_PATTERN_MIXED_SOURCE.replace('fetch(', 'send('),
    "pattern-mixed-default": 'function run(pick){let path="/api/start";function choose(){if(pick){path="/api/thrown";throw 1}path="/api/default";return 1}try{const {x=choose()}={};fetch(path)}catch{fetch(path)}}run(globalThis.pick);',
    "pattern-nested-array-exits": 'function run(pick){let path="/api/start";const o={get x(){if(pick){path="/api/thrown";throw 1}path="/api/normal";return 1}};try{const [{x}]=[o];fetch(path)}catch{fetch(path)}}run(globalThis.pick);',
    "pattern-member-default-capture": 'let target={x:"/api/before"};const alias=target;({x:target.x=(target={x:"/api/rebound"},"/api/assigned")}={});fetch(alias.x);fetch(target.x);',
    "pattern-rest-key-snapshot": 'const o={get a(){o.c="/api/new";return "/api/a"},b:"/api/b"};const {...r}=o;const {c="/api/missing"}=r;fetch(r.a);fetch(r.b);fetch(c);',
    "pattern-rest-getter-deletes-next": 'const o={get a(){delete o.b;return "/api/a"},b:"/api/dead"};const {...r}=o;const {b="/api/missing"}=r;fetch(b);',
    "pattern-array-rest-control": 'const [x,...rest]=["/api/first","/api/rest"];fetch(x);fetch(rest[0]);',
    "global-setter-throw": 'const observed=fetch;Object.defineProperty(globalThis,"fetch",{set(v){throw 1}});try{globalThis.fetch=2;observed("/api/dead")}catch{observed("/api/catch")}',
    "inherited-readonly-strict": '"use strict";class C{}Object.defineProperty(C.prototype,"x",{value:1,writable:false});const c=new C();try{c.x=2;fetch("/api/dead")}catch{fetch("/api/catch")}',
    "static-setter-receiver": 'class B{static set x(v){this.path=v}}class C extends B{}C.x="/api/static";fetch(C.path);',
    "identifier-const-both-coercions": 'let path="/api/";const n={valueOf(){path+="left-";return 1}};const r={valueOf(){path+="right";return 2}};try{n+=r}catch{fetch(path)}',
    "delete-class-nonconfigurable": 'class C{}const c=new C();Object.defineProperty(c,"x",{value:1,configurable:false});fetch(delete c.x?"/api/dead":"/api/false");',
    "rest-target-before-copy": 'let trace="/api/";const o={get x(){trace+="get";return 1}};const target={};({...target[(trace+="key-","rest")]}=o);fetch(trace);',
    "array-target-before-get": 'let trace="/api/";const a=[];Object.defineProperty(a,"0",{get(){trace+="get";return 1}});a.length=1;const target={};[target[(trace+="key-","x")]]=a;fetch(trace);',
    "class-nonextensible-inherited-strict": '"use strict";class A{}A.prototype.x="/api/before";const a=new A();Object.preventExtensions(a);try{a.x="/api/after";fetch("/api/dead")}catch{fetch("/api/caught")}fetch(a.x);',
    "class-nonextensible-inherited-sloppy": 'class A{}A.prototype.x="/api/before";const a=new A();Object.preventExtensions(a);a.x="/api/after";fetch(a.x);',
    "class-nonextensible-setter-control": '"use strict";let path="/api/before";class A{set x(v){path=v}}const a=new A();Object.preventExtensions(a);a.x="/api/assigned";fetch(path);',
    "number-compound-subtract": 'let n=4;try{n-=1;fetch("/api/"+n)}catch{fetch("/api/dead")}',
    "number-compound-multiply": 'let n=4;try{n*=2;fetch("/api/"+n)}catch{fetch("/api/dead")}',
    "object-spread-getter-throw": 'const o={get path(){throw 1}};try{const copy={...o};fetch("/api/dead")}catch{fetch("/api/catch")}',
    "object-spread-getter-once": 'let n=0;const o={get path(){n++;return "/api/value"}};const copy={...o};fetch(copy.path);fetch(copy.path);fetch("/api/count/"+n);',
    "object-spread-copy-order": 'let path="/api/";const a={get x(){path+="a-";return 1}},b={get x(){path+="b-";return 2}};const copy={before:(path+="before-"),...a,middle:(path+="middle-"),...b,after:(path+="after")};fetch(path);',
    "object-spread-data-overwrites-accessor": 'let path="/api/normal";const copy={set x(v){path="/api/dead"},...{x:"/api/copied"}};fetch(path);fetch(copy.x);',
    "object-spread-skips-nonenumerable": 'const o={};Object.defineProperty(o,"x",{get(){throw 1},enumerable:false});const copy={...o};fetch("/api/normal");',
    "object-spread-snapshot-before-get": 'const o={get a(){o.c="/api/dead";return "/api/a"},b:"/api/b"};const copy={...o};const {c="/api/missing"}=copy;fetch(c);',
    "object-spread-get-deletes-next": 'const o={get a(){delete o.b;return "/api/a"},b:"/api/dead"};const copy={...o};const {b="/api/missing"}=copy;fetch(b);',
    "object-spread-empty-primitives": 'const copy={...null,...undefined,...1,...true,x:"/api/normal"};fetch(copy.x);',
    "object-spread-string": 'const copy={..."ab"};fetch("/api/"+copy[0]+copy[1]);',
    "object-spread-array": 'const a=[,"/api/value"];a.path="/api/named";const copy={...a};const {0:x="/api/hole"}=copy;fetch(copy[1]);fetch(copy.path);fetch(x);',
    "object-spread-mixed-exits": 'function run(pick){let path="/api/start";const o={get x(){if(pick){path="/api/thrown";throw 1}path="/api/normal";return 1}};try{const copy={...o};fetch(path)}catch{fetch(path)}}run(globalThis.pick);',
    "object-spread-keeps-earlier-alias": 'const a={path:"/api/before"};const source={get x(){a.path="/api/after";return 1}};const copy={a,...source};fetch(copy.a.path);',
    "object-spread-computed-key": 'let trace="/api/";const source={get x(){trace+="get-";return 1}};const key={toString(){trace+="key";return "x"}};const copy={...source,[key]:2};fetch(trace);',
    "missing-get-strict-undefined": 'const o={};fetch(o.x===undefined?"/api/missing":"/api/dead");fetch(o["y"]!==undefined?"/api/dead":"/api/missing");',
    "missing-delete-alias-undefined": 'let o={x:"/api/original"};const alias=o;const key={toString(){o={x:"/api/rebound"};return "x"}};delete o[key];fetch(o.x);fetch(alias.x===undefined?"/api/deleted":"/api/dead");',
    "missing-inherited-value-control": 'class Base{}Base.prototype.x=1;class C extends Base{}const c=new C();fetch(c.x===undefined?"/api/dead":"/api/inherited");',
    "missing-null-control": 'const o={x:null};fetch(o.x===undefined?"/api/dead":"/api/null");',
    "missing-tdz-control": 'try{value===undefined;let value;fetch("/api/dead")}catch{fetch("/api/tdz")}',
}

_AMBIENT_CASES = {
    "pattern-mixed-declaration", "pattern-mixed-assignment", "pattern-mixed-default",
    "pattern-nested-array-exits", "object-spread-mixed-exits",
}
for _name in _AMBIENT_CASES - {"pattern-mixed-assignment"}:
    # Acquire both the native transport and the local helper before reading the
    # external flag. That Get can replace globals; it cannot replace these values.
    CASES[_name] = "const send=fetch;" + CASES[_name].replace(
        "function run(pick)", "(function run(pick)",
    ).replace("}run(globalThis.pick);", "})(globalThis.pick);").replace("fetch(", "send(")

for _operator, _left, _right in (
    ("/=", "5", "-0"), ("/=", "0", "0"), ("%=", "-7", "3"),
    ("**=", "-2", "3"), ("**=", "-2", "0.5"), ("**=", "-0", "-3"),
    ("<<=", "2147483647", "1"), (">>=", "-8", "1"), (">>>=", "-1", "1"),
    ("&=", "7", "3"), ("|=", "4", "1"), ("^=", "7", "3"),
):
    CASES[f"number-compound-{_operator}-{_left}-{_right}"] = (
        f'let n={_left};try{{n{_operator}{_right};fetch("/api/"+n)}}catch{{fetch("/api/dead")}}'
    )


@pytest.fixture(scope="module")
def oracle():
    node = shutil.which("node")
    if node is None:
        pytest.skip("Node is required for the JavaScript semantic oracle")
    script = '''const vm=require("node:vm"),fs=require("node:fs");const cases=JSON.parse(fs.readFileSync(0,"utf8"));const result={};for(const [name,source] of Object.entries(cases)){const calls=[];for(const pick of [false,true]){const scope={fetch:v=>calls.push(String(v)),pick};vm.runInNewContext(source,scope,{timeout:1000});}result[name]=calls}process.stdout.write(JSON.stringify(result))'''
    result = subprocess.run([node, "-e", script], input=json.dumps(CASES), text=True, capture_output=True, check=True, timeout=20)
    return json.loads(result.stdout)


@pytest.mark.parametrize("name", CASES)
def test_reference_completion_matches_native_calls(name, oracle):
    source = CASES[name]
    parsed = parse_js(source)
    assert parsed.success and not parsed.partial and parsed.ast is not None
    ir = build_ir(parsed.ast, "reference-completion.js", "reference-completion")
    expected = set(oracle[name])
    for whole_engine in (False, True):
        context = AnalysisContext("reference-completion.js", "reference-completion", source)
        if whole_engine:
            engine = RuleEngine(Config().rules)
            engine.register_defaults()
            rows = authenticated(engine.analyze(ir, context), context.source_content)
        else:
            rows = list(authenticated(EndpointDetector().match(ir, context), context.source_content))
        actual = {row.extracted_value for row in rows if row.value_type == "api_endpoint"}
        assert actual == expected, (name, whole_engine, context.metadata.get("analysis_incomplete"))
        expected_reasons = {"ambient_property_read_unresolved"} if name in _AMBIENT_CASES else set()
        assert {event["reason"] for event in context.metadata.get("analysis_incomplete", [])} == expected_reasons


@pytest.mark.parametrize("preserve_callee", [False, True])
def test_original_ambient_pattern_assignment_cannot_recover_a_replaced_fetch(preserve_callee):
    source = _AMBIENT_PATTERN_MIXED_SOURCE
    if preserve_callee:
        source = 'const send=fetch;' + source + 'send("/api/control");'
    node = shutil.which("node")
    if node is None:
        pytest.skip("Node is required for the ambient accessor oracle")
    script = r'''
const vm=require('node:vm'),fs=require('node:fs'),calls=[];
const scope={fetch:value=>calls.push(String(value))};
Object.defineProperty(scope,'pick',{get(){scope.fetch=()=>undefined;return false}});
vm.runInNewContext(fs.readFileSync(0,'utf8'),scope,{timeout:1000});
process.stdout.write(JSON.stringify(calls));
'''
    completed = subprocess.run(
        [node, "-e", script], input=source, text=True,
        capture_output=True, check=True, timeout=10,
    )
    expected = {"/api/control"} if preserve_callee else set()
    assert set(json.loads(completed.stdout)) == expected
    parsed = parse_js(source)
    assert parsed.success and parsed.ast is not None
    ir = build_ir(parsed.ast, "ambient-pattern.js", "ambient-pattern")
    for whole_engine in (False, True):
        context = AnalysisContext(ir.file_url, ir.file_hash, source)
        if whole_engine:
            engine = RuleEngine(Config().rules)
            engine.register_defaults()
            rows = authenticated(engine.analyze(ir, context), context.source_content)
        else:
            rows = list(authenticated(EndpointDetector().match(ir, context), context.source_content))
        exact = {
            row.extracted_value for row in rows
            if row.value_type == "api_endpoint" and row.confidence.value == "high"
        }
        assert exact == expected


@pytest.mark.parametrize("whole_engine", [False, True], ids=["detector", "engine"])
@pytest.mark.parametrize("captured", [False, True], ids=["global-transport", "captured-transport"])
def test_unknown_get_does_not_become_proven_undefined(whole_engine, captured):
    source = 'const o=globalThis.input;fetch(o.x===undefined?"/api/missing":"/api/present");'
    if captured:
        source = "const send=fetch;" + source.replace("fetch(", "send(")
    parsed = parse_js(source)
    assert parsed.success and parsed.ast is not None
    ir = build_ir(parsed.ast, "unknown-get.js", "unknown-get")
    context = AnalysisContext("unknown-get.js", "unknown-get", source)
    if whole_engine:
        engine = RuleEngine(Config().rules)
        engine.register_defaults()
        rows = authenticated(engine.analyze(ir, context), context.source_content)
    else:
        rows = list(authenticated(EndpointDetector().match(ir, context), context.source_content))
    endpoints = [row for row in rows if row.value_type == "api_endpoint"]
    assert {row.extracted_value for row in endpoints} == ({"/api/missing", "/api/present"} if captured else set())
    if captured:
        assert all(row.confidence.value == "medium" for row in endpoints)
        assert all(row.metadata["request_target_conditional"] is True for row in endpoints)
    assert "ambient_property_read_unresolved" in {
        event["reason"] for event in context.metadata.get("analysis_incomplete", [])
    }


@pytest.mark.parametrize("source", [
    'const o={__proto__:{x:1}};fetch(o.x===undefined?"/api/absent":"/api/present");',
    'Object.prototype.x=1;const o={};fetch(o.x===undefined?"/api/absent":"/api/present");',
    'const o={};fetch(o.toString===undefined?"/api/absent":"/api/present");',
    'class C{}const o=new C();fetch(o.toString===undefined?"/api/absent":"/api/present");',
], ids=["explicit-prototype", "mutated-prototype", "inherited-builtin", "class-inherited-builtin"])
def test_unmodeled_inherited_property_is_not_proven_absent(source):
    parsed = parse_js(source)
    assert parsed.success and parsed.ast is not None
    ir = build_ir(parsed.ast, "uncertain-prototype.js", "uncertain-prototype")
    for whole_engine in (False, True):
        context = AnalysisContext(ir.file_url, ir.file_hash, source)
        if whole_engine:
            engine = RuleEngine(Config().rules)
            engine.register_defaults()
            rows = authenticated(engine.analyze(ir, context), context.source_content)
        else:
            rows = list(authenticated(EndpointDetector().match(ir, context), context.source_content))
        endpoints = [row for row in rows if row.value_type == "api_endpoint"]
        assert {row.extracted_value for row in endpoints} == {"/api/absent", "/api/present"}
        assert all(row.confidence.value == "medium" for row in endpoints)
        assert all(row.metadata["request_target_conditional"] is True for row in endpoints)
        assert any(event["reason"] == "member_update_semantics_unresolved"
                   for event in context.metadata.get("analysis_incomplete", []))
