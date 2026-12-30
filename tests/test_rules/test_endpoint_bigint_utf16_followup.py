"""BigInt type preservation and exact JavaScript string equality after the audit."""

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


def _caught(expression: str, prefix: str = "") -> str:
    return prefix + f"try{{{expression};fetch('/normal')}}catch{{fetch('/catch')}}fetch('/after')"


_CASES = [
    ("bigint-complement", _caught("(~1n)+1")),
    ("bigint-complement-alias", _caught("n+1", "let n=~1n;")),
    ("bigint-complement-nested", _caught("(~~1n)+1")),
    ("bigint-object-postfix", _caught("(box.n++)+1", "let box={n:1n};")),
    ("bigint-object-prefix", _caught("(++box.n)+1", "let box={n:1n};")),
    ("bigint-object-decrement-postfix", _caught("(box.n--)+1", "let box={n:1n};")),
    ("bigint-object-decrement-prefix", _caught("(--box.n)+1", "let box={n:1n};")),
    ("bigint-array-update", _caught("box[0]++;box[0]+1", "let box=[1n];")),
    ("bigint-object-update", _caught("box.n++;box.n+1", "let box={n:1n};")),
    ("bigint-member-alias", _caught("alias.n--;box.n+1", "const box={n:1n};let alias=box;")),
    ("bigint-const-container", _caught("(++box.n)+1", "const box={n:1n};")),
    ("bigint-computed-once", "let hits=0;let box={n:1n};try{box[(hits++,'n')]++ + 1;fetch('/dead')}catch{fetch('/hits/'+hits)}"),
    ("bigint-base-once", "let hits=0;let box={n:1n};function base(){hits++;return box}try{base().n++ + 1;fetch('/dead')}catch{fetch('/hits/'+hits)}"),
    ("bigint-key-mutates-to-number", "let box={n:1n};function key(){box.n=0;return 'n'}try{box[key()]++ + 1;fetch('/normal')}catch{fetch('/catch')}"),
    ("bigint-key-mutates-to-bigint", "let box={n:0};function key(){box.n=1n;return 'n'}try{box[key()]++ + 1;fetch('/normal')}catch{fetch('/catch')}"),
    ("bigint-key-rebinds-base", "let box={n:1n};const original=box;function key(){box={n:0};return 'n'}try{box[key()]++ + 1;fetch('/dead')}catch{fetch('/catch')}fetch('/rebound/'+box.n)"),
    ("bigint-nested-key-update", "let box={n:1n};let other={n:1n};let hits=0;function key(){try{other[(hits++,'n')]++ + 1}catch{box.n=0}return 'n'}try{box[key()]++ + 1;fetch('/normal')}catch{fetch('/wrong')}fetch('/hits/'+hits)"),
    ("bigint-update-control", _caught("n++;n+1", "let n=1n;")),
    ("bigint-complement-normal", _caught("~1n")),
    ("bigint-complement-string", _caught("(~1n)+'x'")),
    ("bigint-member-string", _caught("(box.n++)+'x'", "let box={n:1n};")),
    ("utf16-equality", r"if('\u{10000}'==='\uD800\uDC00')fetch('/right');else fetch('/wrong')"),
    ("utf16-inequality", r"if('\u{10000}'!=='\uD800\uDC00')fetch('/wrong');else fetch('/right')"),
    ("utf16-concatenated", r"const a='\uD800'+'\uDC00';if(a==='\u{10000}')fetch('/right');else fetch('/wrong')"),
    ("utf16-switch", r"switch('\u{10000}'){case '\uD800\uDC00':fetch('/right');break;default:fetch('/wrong')}"),
    ("utf16-distinct", r"if('\u{10000}'==='\uD800\uDC01')fetch('/wrong');else fetch('/right')"),
    ("utf16-lone-surrogate", r"if('\uD800'==='\u{10000}')fetch('/wrong');else fetch('/right')"),
    ("utf16-relational-control", r"if('\u{10000}'<'\uE000')fetch('/right');else fetch('/wrong')"),
    ("const-pattern-control", "let first=0;const second=0;try{[first,second]=[1,2];fetch('/dead')}catch{fetch('/first/'+first);fetch('/second/'+second)}"),
]


@pytest.fixture(scope="module")
def oracle() -> dict[str, list[str]]:
    node = shutil.which("node")
    if node is None:
        pytest.skip("Node.js is required for the independent primitive oracle")
    script = """
const fs=require('node:fs'),vm=require('node:vm');
const cases=JSON.parse(fs.readFileSync(0,'utf8'));
const result=Object.fromEntries(cases.map(([name,source])=>{
  const calls=[];
  vm.runInNewContext(source,{fetch(value){calls.push(String(value))}},{timeout:1000});
  return [name,calls];
}));
process.stdout.write(JSON.stringify(result));
"""
    result = subprocess.run(
        [node, "-e", script], input=json.dumps(_CASES), text=True,
        capture_output=True, check=True, timeout=10,
    )
    return json.loads(result.stdout)


def _scan(source: str, *, whole_engine: bool, ambient_read: bool = False) -> list[str]:
    parsed = parse_js(source)
    assert parsed.success and not parsed.partial and parsed.ast is not None
    ir = build_ir(parsed.ast, "primitive-audit.js", "primitive-audit-hash")
    context = AnalysisContext("primitive-audit.js", "primitive-audit-hash", source)
    if whole_engine:
        engine = RuleEngine(Config().rules)
        engine.register_defaults()
        findings = authenticated(engine.analyze(ir, context), context.source_content)
    else:
        findings = list(authenticated(EndpointDetector().match(ir, context), context.source_content))
    assert context.metadata.get("analysis_incomplete", []) == ([{
        "component": "endpoint_detector", "rule_id": "endpoint-detector",
        "phase": "http_provenance", "reason": "ambient_property_read_unresolved",
        "partial_results": True, "limit": 0,
        "coverage_preserved": True,
    }] if ambient_read else [])
    return [row.extracted_value for row in findings if row.value_type == "api_endpoint"]


def _saved_native_source(source: str) -> str:
    return "(()=>{const send=fetch;" + source.replace("fetch(", "send(") + "})();"


def _assert_ambient_primitive_paths(source: str, expected: set[str]) -> None:
    assert _scan(source, whole_engine=True, ambient_read=True) == []
    saved = _saved_native_source(source)
    assert set(_scan(saved, whole_engine=True, ambient_read=True)) == expected
    node = shutil.which("node")
    if node is None:
        pytest.skip("Node is required for the authored getter oracle")
    # The names come from an object in scope: the `vm` module of Node 24 drops what a getter of its
    # context throws, and the source would then go on as if the getter had answered `undefined`.
    script = r"""
const fs=require('node:fs');
const sources=JSON.parse(fs.readFileSync(0,'utf8')),results=[];
for(const source of sources)for(const replace of [false,true]){
 const all=new Set();for(const value of [false,true,'x','other','throw']){
  const calls=[],context={fetch:x=>calls.push(String(x)),get globalThis(){return context}};
  for(const key of ['input','pick'])Object.defineProperty(context,key,{get(){
   if(replace)context.fetch=()=>{};if(value==='throw')throw 'getter';return value;
  }});
  try{new Function('context','with(context){'+source+'}')(context)}catch(e){if(e!=='getter')throw e}
  calls.forEach(x=>all.add(x));
 }results.push([...all].sort());
}process.stdout.write(JSON.stringify(results));
"""
    result = subprocess.run([node, "-e", script], input=json.dumps([source, saved]),
                            text=True, capture_output=True, check=True, timeout=10)
    assert json.loads(result.stdout) == [sorted(expected), [], sorted(expected), sorted(expected)]


@pytest.mark.parametrize("case", _CASES, ids=[name for name, _source in _CASES])
@pytest.mark.parametrize("whole_engine", [False, True], ids=["endpoint", "default-engine"])
def test_exact_primitive_paths_match_node(case, whole_engine, oracle):
    name, source = case
    assert _scan(source, whole_engine=whole_engine) == oracle[name]


@pytest.mark.parametrize("operator", ["===", "!=="])
def test_unknown_string_operand_does_not_prune_branches(operator):
    source = f"if(globalThis.input{operator}'x')fetch('/yes');else fetch('/no')"
    _assert_ambient_primitive_paths(source, {"/yes", "/no"})


def test_exact_primitive_union_compares_utf16_code_units():
    detector = EndpointDetector()
    binding = detector._flow_path_union([
        detector._flow_static_string("\U00010000"),
        detector._flow_static_string("\ud800\udc00"),
    ])
    exact = detector._flow_exact_primitive_binding(binding)
    assert exact is not None and exact[0] == "string"
    assert exact[1].encode("utf-16-be", "surrogatepass") == b"\xd8\x00\xdc\x00"


@pytest.mark.parametrize("phase", ["base", "key"])
def test_bigint_member_update_keeps_abrupt_reference_environments(phase):
    prefix = "let side=0;let box={n:1n};"
    # Isolate numeric completion: a sloppy helper is observable through the
    # ambient getter's caller and can be reentered before that getter throws.
    if phase == "base":
        helper = "function base(){'use strict';if(globalThis.pick){side=1;throw 0}side=2;return box}"
        expression = "base().n++ + 1"
    else:
        helper = "function key(){'use strict';if(globalThis.pick){side=1;throw 0}side=2;return 'n'}"
        expression = "box[key()]++ + 1"
    source = prefix + helper + f"try{{{expression};fetch('/dead')}}catch{{fetch('/side/'+side)}}"
    _assert_ambient_primitive_paths(source, {"/side/0", "/side/1", "/side/2"})


@pytest.mark.parametrize("operator", ["==", "!=", "===", "!=="])
def test_legacy_string_equality_uses_utf16_units(operator):
    parsed = parse_js(r"'\u{10000}'" + operator + r"'\uD800\uDC00'")
    assert parsed.ast is not None
    expression = parsed.ast["body"][0]["expression"]
    assert EndpointDetector()._resolve_bool_expr(expression, {}, {}, {}) is (
        operator in {"==", "==="}
    )


@pytest.mark.parametrize("body", [
    r"if('\u{10000}'==='\uD800\uDC00')intrinsic=value=>value;",
    r"if('\u{10000}'=='\uD800\uDC00')intrinsic=value=>value;",
    r"switch('\u{10000}'){case '\uD800\uDC00':intrinsic=value=>value;break}",
])
def test_callable_summary_keeps_writes_guarded_by_equal_utf16_strings(body):
    source = "function mutate(){" + body + "}"
    parsed = parse_js(source)
    assert parsed.ast is not None
    summary = endpoint_module._FlowCallableWriteInterpreter(
        EndpointDetector(), parsed.ast["body"][0],
    ).run()
    assert summary.free_writes == frozenset({"intrinsic"})
    assert not summary.unknown_free_write


@pytest.mark.parametrize("shape", [
    "unknown-key", "missing-slot", "accessor", "uncertain-object", "readonly-object",
    "unknown-writability", "array-accessor", "readonly-array", "unknown-array-writability",
    "uncertain-array", "unknown-indexed-array", "untracked-receiver",
])
def test_exact_bigint_update_does_not_admit_observable_or_uncertain_slots(shape):
    detector = EndpointDetector()
    bigint = detector._flow_opaque_bigint()
    key = detector._flow_property_key("n")
    receiver = detector._flow_static_object(
        {"type": "ObjectExpression", "properties": []},
        evaluated_property_bindings={"n": bigint},
    )
    state = receiver["state"]
    if shape == "unknown-key":
        key = None
    elif shape == "missing-slot":
        state["evaluated_property_bindings"].clear()
    elif shape == "accessor":
        state["evaluated_property_bindings"]["n"] = detector._flow_binding("property_accessor")
    elif shape == "uncertain-object":
        state["uncertain_properties"] = True
    elif shape in {"readonly-object", "unknown-writability"}:
        state["property_writable"] = {"n": False if shape == "readonly-object" else None}
    elif shape == "untracked-receiver":
        receiver = detector._flow_unknown()
    else:
        receiver = detector._flow_static_array({"type": "ArrayExpression", "elements": []}, [bigint])
        key = detector._flow_property_key("0")
        state = receiver["state"]
        entry = state["indexed_entries"][0]
        if shape == "array-accessor":
            entry["value"] = detector._flow_binding("property_accessor")
        elif shape in {"readonly-array", "unknown-array-writability"}:
            entry["writable"] = False if shape == "readonly-array" else None
        elif shape == "uncertain-array":
            state["uncertain"] = True
        elif shape == "unknown-indexed-array":
            state["indexed_unknown"] = True
    assert detector._flow_own_data_bigint_member(receiver, key) is None


@pytest.mark.parametrize("expression", ["~rhs()", "(~rhs())+1"])
def test_bigint_complement_retains_argument_throw_environments(expression):
    source = (
        "let side=0;function rhs(){'use strict';if(globalThis.pick){side=1;throw 0}side=2;return 1n}"
        f"try{{{expression};fetch('/normal')}}catch{{fetch('/side/'+side)}}"
    )
    expected = {"/side/0", "/side/1"}
    expected.add("/side/2" if expression.endswith("+1") else "/normal")
    _assert_ambient_primitive_paths(source, expected)


def test_nested_reference_pin_restores_the_cloned_previous_alias_graph():
    detector = EndpointDetector()
    receiver = detector._flow_static_object(
        {"type": "ObjectExpression", "properties": []},
        evaluated_property_bindings={"n": detector._flow_opaque_bigint()},
    )
    previous = detector._flow_binding("update_reference", state={"receiver": receiver})
    current = detector._flow_binding(
        "update_reference", state={"receiver": receiver, "previous": previous},
    )
    slot = detector._FLOW_UPDATE_RECEIVER_SLOT + ":1"
    env = detector._flow_clone_env([{"alias": receiver, slot: current}])
    actual = detector._flow_pop_update_receiver(env, slot)
    assert actual is env[0]["alias"]
    assert env[0][slot]["state"]["receiver"] is actual
    assert env[0][slot] is not previous
    assert detector._flow_pop_update_receiver(env, slot) is actual
    assert slot not in env[0]
