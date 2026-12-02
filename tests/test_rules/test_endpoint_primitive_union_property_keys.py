"""Complete primitive key alternatives preserve native authority and reference identity."""
from __future__ import annotations

import json
import shutil
import subprocess

import pytest

from bundleInspector.config import Config
from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.rules.base import AnalysisContext
from bundleInspector.rules.detectors import endpoints as endpoint_module
from bundleInspector.rules.detectors.endpoints import EndpointDetector
from bundleInspector.rules.engine import RuleEngine
from tests.fixtures.wpa_lane_support import authenticated

XHR = "const xhr=new XMLHttpRequest();xhr.open('GET','/api/union-xhr');xhr.send();"


def key_source(when_false, when_true):
    # A joined helper return preserves the complete value union, unlike a direct
    # conditional whose expression exits still carry separate environments.
    return (f"function chooseKey(){{let key={when_false};if(globalThis.pick)key={when_true};"
            "return key}let key=chooseKey();")


CASES = [
    (
        "global-read-preserves-xhr",
        key_source("'XMLHttpRequest'", "'fetch'") + "globalThis[key];" + XHR,
    ),
    (
        "number-keys",
        key_source("1", "0") + "const o={0:1,1:2};o[key];" + XHR,
    ),
    (
        "null-undefined-keys",
        key_source("undefined", "null") +
        "const o={null:1,undefined:2};o[key];" + XHR,
    ),
    (
        "boolean-keys",
        key_source("false", "true") +
        "const o={true:1,false:2};o[key];" + XHR,
    ),
    (
        "key-expression-and-getter-once",
        key_source("'b'", "'a'") + "let expressions=0,gets=0;"
        "const o={get a(){gets++;return 1},get b(){gets++;return 2}};"
        "o[(expressions++,key)];fetch('/api/expressions/'+expressions);"
        "fetch('/api/gets/'+gets);",
    ),
    (
        "assignment-rhs-once",
        key_source("'b'", "'a'") + "let expressions=0,rhs=0;const o={a:1,b:10};"
        "o[(expressions++,key)]=(rhs++,7);fetch('/api/a/'+o.a);fetch('/api/b/'+o.b);"
        "fetch('/api/expressions/'+expressions);fetch('/api/rhs/'+rhs);",
    ),
    (
        "compound-key-correlation",
        key_source("'b'", "'a'") + "let expressions=0,rhs=0;const o={a:1,b:10};"
        "o[(expressions++,key)]+=(rhs++,2);fetch('/api/a/'+o.a);fetch('/api/b/'+o.b);"
        "fetch('/api/expressions/'+expressions);fetch('/api/rhs/'+rhs);",
    ),
    (
        "update-key-correlation",
        key_source("'b'", "'a'") + "let expressions=0,gets=0,sets=0,a=0,b=0;"
        "const o={get a(){gets++;return 1},set a(v){sets++;a=v},"
        "get b(){gets++;return 10},set b(v){sets++;b=v}};"
        "o[(expressions++,key)]++;fetch('/api/expressions/'+expressions);"
        "fetch('/api/gets/'+gets);fetch('/api/sets/'+sets);fetch('/api/a/'+a);fetch('/api/b/'+b);",
    ),
    (
        "getter-rebinds-key",
        key_source("'b'", "'a'") + "let a=0,b=0;"
        "const o={get a(){key='b';return 1},set a(v){a=v},"
        "get b(){key='a';return 10},set b(v){b=v}};o[key]+=2;"
        "fetch('/api/a/'+a);fetch('/api/b/'+b);",
    ),
    (
        "rhs-rebinds-key",
        key_source("'b'", "'a'") + "const o={a:1,b:10};"
        "o[key]+=(key='c',2);fetch('/api/a/'+o.a);fetch('/api/b/'+o.b);"
        "fetch('/api/key/'+key);",
    ),
    (
        "getter-throw-completion",
        key_source("'b'", "'a'") + "const o={get a(){throw 0},get b(){return 1}};"
        "try{o[key];fetch('/api/normal')}catch{fetch('/api/catch')}fetch('/api/after');",
    ),
    (
        "rhs-throw-skips-compound-write",
        key_source("'b'", "'a'") + "const o={a:1,b:10};function fail(){throw 0}"
        "try{o[key]+=fail();fetch('/api/dead')}catch{fetch('/api/catch')}"
        "fetch('/api/a/'+o.a);fetch('/api/b/'+o.b);",
    ),
    (
        "receiver-alias-survives-key-choice",
        key_source("'b'", "'a'") + "const o={a:1,b:10};const alias=o;"
        "o[key]+=2;fetch('/api/a/'+alias.a);fetch('/api/b/'+alias.b);",
    ),
]

# The branch's ambient getter can replace realm-native properties. Keep key
# conversion/reference checks independent of that separate authority boundary,
# while preserving every original source in the getter-revocation tests below.
AMBIENT_CASES = CASES
CASES = [
    (name, "const observedFetch=fetch,ObservedXHR=XMLHttpRequest;"
     + source.replace("fetch(", "observedFetch(").replace("new XMLHttpRequest(", "new ObservedXHR("))
    for name, source in AMBIENT_CASES
]

MIXED_OBJECT = (
    key_source("{toString(){XMLHttpRequest=function(){};return 'a'}}", "'a'") +
    "const o={a:1};o[key];try{" + XHR + "}catch{}"
)
TRUNCATED = (
    "function chooseKey(){let key="
    + "".join(f"globalThis.choice==={index}?'k{index}':" for index in range(33))
    + "'k33';return key}let key=chooseKey();globalThis[key];" + XHR
)


@pytest.fixture(scope="module")
def oracle():
    node = shutil.which("node")
    if node is None:
        pytest.skip("Node.js is required for the independent authored-JavaScript oracle")
    script = """
const fs=require('node:fs'),vm=require('node:vm');
const out={};
for(const [name,source] of JSON.parse(fs.readFileSync(0,'utf8'))){
  out[name]=[false,true].map(pick=>{
    const calls=[];
    class XMLHttpRequest{
      open(method,url){this.url=String(url)}
      send(){calls.push(this.url)}
    }
    vm.runInNewContext(source,{pick,choice:pick?0:33,XMLHttpRequest,
      fetch(value){calls.push(String(value))}},{timeout:1000});
    return calls;
  });
}
process.stdout.write(JSON.stringify(out));
"""
    result = subprocess.run(
        [node, "-e", script],
        input=json.dumps([*CASES, ("mixed-object", MIXED_OBJECT), ("truncated", TRUNCATED)]),
        text=True, capture_output=True, check=True, timeout=15,
    )
    return json.loads(result.stdout)


@pytest.fixture(scope="module")
def revoking_getter_oracle():
    node = shutil.which("node")
    if node is None:
        pytest.skip("Node.js is required for the ambient getter authority oracle")
    script = """
const fs=require('node:fs'),vm=require('node:vm'),out={};
for(const [name,forms] of Object.entries(JSON.parse(fs.readFileSync(0,'utf8')))){
  out[name]={};
  for(const [form,source] of Object.entries(forms))out[name][form]=[false,true].map(pick=>{
    const calls=[],callers=[];
    class XMLHttpRequest{open(method,url){this.url=String(url)}send(){calls.push(this.url)}}
    const sandbox={XMLHttpRequest,fetch:value=>calls.push(String(value))};
    Object.defineProperty(sandbox,'pick',{get:function pickGetter(){
      callers.push(pickGetter.caller?.name||null);
      this.fetch=()=>{};this.XMLHttpRequest=class{open(){}send(){}};return pick;
    }});
    vm.runInNewContext(source,sandbox,{timeout:1000});return {calls,callers};
  });
}
process.stdout.write(JSON.stringify(out));
"""
    isolated = dict(CASES)
    sources = {name: {"ambient": source, "saved": isolated[name]} for name, source in AMBIENT_CASES}
    result = subprocess.run([node, "-e", script], input=json.dumps(sources), text=True,
                            capture_output=True, check=True, timeout=15)
    return json.loads(result.stdout)


def scan(source, whole_engine):
    parsed = parse_js(source)
    assert parsed.success and not parsed.partial and parsed.ast is not None
    ir = build_ir(parsed.ast, "primitive-union-keys.js", "primitive-union-keys-hash")
    context = AnalysisContext(ir.file_url, ir.file_hash, source)
    if whole_engine:
        engine = RuleEngine(Config().rules)
        engine.register_defaults()
        findings = authenticated(engine.analyze(ir, context), context.source_content)
    else:
        findings = list(authenticated(EndpointDetector().match(ir, context), context.source_content))
    return [row.extracted_value for row in findings if row.value_type == "api_endpoint"], context.metadata


@pytest.mark.parametrize("whole_engine", [False, True], ids=["endpoint", "default-engine"])
@pytest.mark.parametrize("case", CASES, ids=[name for name, _source in CASES])
def test_primitive_key_alternatives_match_node(case, whole_engine, oracle):
    name, source = case
    actual, metadata = scan(source, whole_engine)
    expected = {value for calls in oracle[name] for value in calls}
    assert set(actual) == expected
    assert metadata.get("analysis_incomplete") == [{
        "component": "endpoint_detector", "rule_id": "endpoint-detector",
        "phase": "http_provenance", "reason": reason,
        "partial_results": True, "limit": 0,
        "coverage_preserved": True,
    } for reason in ("escaped_callback_graph_unresolved", "ambient_property_read_unresolved")]


@pytest.mark.parametrize("whole_engine", [False, True], ids=["endpoint", "default-engine"])
@pytest.mark.parametrize("case", AMBIENT_CASES, ids=[name for name, _source in AMBIENT_CASES])
def test_original_ambient_getter_can_revoke_native_authority(case, whole_engine, oracle, revoking_getter_oracle):
    name, source = case
    native = revoking_getter_oracle[name]
    assert [row["calls"] for row in native["ambient"]] == [[], []]
    assert [row["calls"] for row in native["saved"]] == oracle[name]
    assert all(row["callers"] == ["chooseKey"] for rows in native.values() for row in rows)
    actual, _metadata = scan(source, whole_engine)
    assert actual == []


@pytest.mark.parametrize("whole_engine", [False, True], ids=["endpoint", "default-engine"])
@pytest.mark.parametrize("name,source", [("mixed-object", MIXED_OBJECT), ("truncated", TRUNCATED)],
                         ids=["mixed-object", "truncated"])
def test_unproven_key_alternatives_remain_conservative(name, source, whole_engine, oracle):
    assert oracle[name] == ([[], ["/api/union-xhr"]] if name == "mixed-object" else [["/api/union-xhr"]] * 2)
    actual, metadata = scan(source, whole_engine)
    assert "/api/union-xhr" not in actual
    assert any(event["reason"] == "member_update_semantics_unresolved"
               for event in metadata.get("analysis_incomplete", []))


def test_selected_primitive_keeps_pin_aliases_and_owns_each_exit():
    detector = EndpointDetector()
    union = detector._flow_path_union([detector._flow_static_string("a"), detector._flow_static_string("b")])
    union[detector._FLOW_IMMUTABLE_BINDING] = True
    receiver = detector._flow_binding("static_object", state={"properties": {}})
    slot = detector._FLOW_UPDATE_RECEIVER_SLOT + ":primitive-union-test"
    pin = detector._flow_binding("update_reference", state={"receiver": receiver, "raw_key": union})
    env = [{"key": union, "receiver": receiver, "alias": receiver, slot: pin}]

    exits = detector._flow_update_to_primitive_exits(union, env, {}, hint="string", depth=0)

    assert len(exits) == 2
    assert [detector._flow_static_value(exit.binding) for exit in exits] == ["a", "b"]
    for exit in exits:
        assert exit.outcome == "normal"
        assert exit.env is not env
        assert exit.env[0]["key"] is exit.binding
        assert exit.env[0][slot]["state"]["raw_key"] is exit.binding
        assert exit.binding[detector._FLOW_IMMUTABLE_BINDING] is True
        assert exit.env[0][slot]["state"]["receiver"] is exit.env[0]["receiver"]
        assert exit.env[0]["alias"] is exit.env[0]["receiver"]
    exits[0].env[0]["receiver"]["state"]["properties"]["changed"] = True
    assert not exits[1].env[0]["receiver"]["state"]["properties"]
    assert not receiver["state"]["properties"]
    assert union["kind"] == "path_union"


@pytest.mark.parametrize("kind,values,expected", [
    ("static_number", [0, 1], ["0", "1"]),
    ("static_bool", [False, True], ["false", "true"]),
    ("nullish", [None, None], ["null", "undefined"]),
])
def test_primitive_union_key_conversion_retains_distinct_native_keys(kind, values, expected):
    detector = EndpointDetector()
    alternatives = (
        [detector._flow_binding("static_null"), detector._flow_binding("static_undefined")]
        if kind == "nullish" else
        [detector._flow_binding(kind, state={"value": value}) for value in values]
    )
    union = detector._flow_path_union(alternatives)
    exits = detector._flow_to_property_key_exits(union, [{"key": union}], {}, depth=0)
    assert [detector._flow_static_value(exit.binding) for exit in exits] == expected
    assert all(exit.outcome == "normal" for exit in exits)
    assert [exit.env[0]["key"]["kind"] for exit in exits] == [value["kind"] for value in alternatives]


def test_primitive_choice_preserves_cell_metadata_and_selected_restrictions():
    detector = EndpointDetector()
    alternatives = [detector._flow_static_string("a"), detector._flow_static_string("b")]
    alternatives[0].update({
        detector._FLOW_IMMUTABLE_BINDING: True,
        detector._FLOW_STATIC_ATOB_CAPTURE_STABILITY: "const",
        "suppress_endpoint": True,
        "block_flat_resolution": True,
        detector._FLOW_STATIC_ATOB_UNPUBLISHED_RESULT: True,
    })
    alternatives[1]["block_flat_resolution"] = False
    union = detector._flow_path_union(alternatives)
    union.update({"declared": True, "was_http": True, "block_flat_resolution": True,
                  detector._FLOW_STATIC_ATOB_CAPTURE_STABILITY: "parameter_no_write",
                  detector._FLOW_CAPTURE_INITIALIZED: True})
    exits = detector._flow_update_to_primitive_exits(union, [{"key": union}], {}, hint="string", depth=0)
    for exit in exits:
        assert exit.binding["declared"] is True
        assert exit.binding["was_http"] is True
        assert detector._FLOW_IMMUTABLE_BINDING not in exit.binding
        assert exit.binding[detector._FLOW_STATIC_ATOB_CAPTURE_STABILITY] == "parameter_no_write"
        assert exit.binding[detector._FLOW_CAPTURE_INITIALIZED] is True
        assert exit.binding["block_flat_resolution"] is True
    assert exits[0].binding["suppress_endpoint"] is True
    assert exits[0].binding[detector._FLOW_STATIC_ATOB_UNPUBLISHED_RESULT] is True


@pytest.mark.parametrize("case", ["truncated", "unknown", "object", "empty", "malformed", "over-cap"])
def test_incomplete_or_nonprimitive_union_never_takes_primitive_shortcut(case):
    detector = EndpointDetector()
    alternatives = [detector._flow_static_string("a"), detector._flow_static_string("b")]
    if case == "unknown":
        alternatives[1] = detector._flow_unknown()
    elif case == "object":
        alternatives[1] = detector._flow_binding("static_object", state={"evaluated_property_bindings": {}})
    elif case == "empty":
        alternatives = []
    elif case == "malformed":
        alternatives.append(None)
    elif case == "over-cap":
        alternatives = [detector._flow_static_string(str(index))
                        for index in range(endpoint_module._MAX_HTTP_FLOW_PATHS + 1)]
    union = detector._flow_binding("path_union", state={"alternatives": alternatives, "truncated": case == "truncated"})
    browser = detector._flow_binding("global_object", state={"properties": {}})
    env = [{detector._FLOW_BROWSER_GLOBAL_SLOT: browser}]
    exits = detector._flow_update_to_primitive_exits(union, env, {}, hint="string", depth=0)
    assert {exit.outcome for exit in exits} == {"normal", "throw"}
    assert browser["state"]["properties"]["XMLHttpRequest"]["kind"] == "unknown"
