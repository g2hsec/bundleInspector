"""Direct primitive addition follows JS semantics without widening flow admission."""

from __future__ import annotations

import json
import math
import shutil
import subprocess
import sys
from collections import Counter
from typing import Any

import pytest

from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.rules.base import AnalysisContext
from bundleInspector.rules.detectors import endpoints as module
from tests.fixtures.wpa_lane_support import authenticated

_UNDEFINED = object()
_CASES = (
    ("numeric", "0", "2", 0, 2),
    ("negative", "-3", "2", -3, 2),
    ("float", "0.1", "0.2", 0.1, 0.2),
    ("bool", "true", "false", True, False),
    ("null", "null", "2", None, 2),
    ("undefined", "undefined", "2", _UNDEFINED, 2),
    ("string-left", "'0'", "2", "0", 2),
    ("string-right", "0", "'2'", 0, "2"),
    ("string-bool", "'x'", "true", "x", True),
    ("string-null", "'x'", "null", "x", None),
    ("string-undefined", "'x'", "undefined", "x", _UNDEFINED),
    ("negative-zero", "-0", "-0", -0.0, -0.0),
    ("mixed-zero", "-0", "0", -0.0, 0.0),
    ("safe-boundary", "9007199254740991", "2", 9007199254740991, 2),
    ("rounding", "9007199254740992", "1", 9007199254740992, 1),
    ("rounded-input", "9007199254740993", "-9007199254740992", 9007199254740993, -9007199254740992),
    ("overflow", "1e308", "1e308", 1e308, 1e308),
    ("opposite-infinities", "Infinity", "-Infinity", math.inf, -math.inf),
    ("nan", "NaN", "2", math.nan, 2),
    ("string-negative-zero", "'x'", "-0", "x", -0.0),
    ("string-infinity", "'x'", "Infinity", "x", math.inf),
    ("string-nan", "'x'", "NaN", "x", math.nan),
    ("integral-float-string", "'x'", "1.0", "x", 1.0),
    ("small-exponent-string", "'x'", "1e-7", "x", 1e-7),
    ("large-exponent-string", "'x'", "1e21", "x", 1e21),
)


@pytest.fixture(scope="module")
def node_oracle() -> dict[str, dict[str, Any]]:
    executable = shutil.which("node")
    if executable is None:
        pytest.skip("Node.js is required for the independent scalar oracle")
    rows = ",".join(
        f"[{json.dumps(name)},()=>({left}),()=>({right})]"
        for name, left, right, _left_value, _right_value in _CASES
    )
    source = (
        f"const cases=[{rows}];"
        "const view=value=>({type:typeof value,text:String(value),negativeZero:Object.is(value,-0)});"
        "console.log(JSON.stringify(Object.fromEntries(cases.map(([name,left,right])=>{"
        "const a=left(),b=right();let assigned=a;const result=assigned+=b;"
        "return [name,{addition:view(a+b),assignment:view(assigned),result:view(result)}];"
        "}))));"
    )
    result = subprocess.run(
        [executable, "-"], input=source, text=True, capture_output=True, check=True, timeout=5,
    )
    return json.loads(result.stdout)


def _binding(detector: module.EndpointDetector, value: Any) -> dict[str, Any]:
    if value is _UNDEFINED:
        return detector._flow_binding("static_undefined")
    if value is None:
        return detector._flow_static_null()
    if type(value) is bool:
        return detector._flow_static_bool(value)
    if type(value) is str:
        return detector._flow_static_string(value)
    return detector._flow_static_number(value)


def _view(detector: module.EndpointDetector, binding: dict[str, Any]) -> dict[str, Any]:
    value = binding["state"]["value"]
    key = detector._flow_property_key(value)
    assert key is not None
    return {
        "type": "string" if binding["kind"] == "static_string" else "number",
        "text": key.text,
        "negativeZero": type(value) is float and value == 0 and math.copysign(1, value) < 0,
    }


@pytest.mark.parametrize("case", _CASES, ids=[case[0] for case in _CASES])
def test_direct_primitive_helper_matches_independent_node_oracle(case, node_oracle):
    name, _left_js, _right_js, left, right = case
    detector = module.EndpointDetector()
    left_binding = _binding(detector, left)
    right_binding = _binding(detector, right)

    result = detector._flow_add_direct_primitives(left_binding, right_binding)

    assert result is not None
    actual = _view(detector, result)
    assert actual == node_oracle[name]["addition"]
    assert actual == node_oracle[name]["assignment"] == node_oracle[name]["result"]
    if result["kind"] == "static_number":
        assert type(result["state"]["value"]) is float
    assert result is not left_binding and result is not right_binding


@pytest.mark.parametrize("sign", [-1, 1])
@pytest.mark.parametrize("string_operand", [False, True])
def test_huge_python_integer_conversion_has_bounded_number_work(sign, string_operand):
    detector = module.EndpointDetector()
    huge = sign * (1 << 100_000)
    result = detector._flow_add_direct_primitives(
        _binding(detector, "x" if string_operand else 2), _binding(detector, huge),
    )
    assert result is not None
    value = result["state"]["value"]
    if string_operand:
        assert value == ("x-Infinity" if sign < 0 else "xInfinity")
    else:
        assert value == (-math.inf if sign < 0 else math.inf)


def _snapshot(source: str) -> tuple[list[str], dict[str, Any], list[int]]:
    parsed = parse_js(source)
    assert parsed.success and not parsed.partial and parsed.ast is not None
    context = AnalysisContext("addition.js", "addition-hash", source)
    loop_activations: list[int] = []
    loop_code = module.EndpointDetector._flow_bounded_tested_loop_exits.__code__
    previous_profile = sys.getprofile()

    def profile(frame, event, _arg):
        if event == "return" and frame.f_code is loop_code:
            loop_activations.append(frame.f_locals["body_activations"])

    sys.setprofile(profile)
    try:
        findings = list(authenticated(module.EndpointDetector().match(
            build_ir(parsed.ast, context.file_url, context.file_hash), context,
        ), context.source_content))
    finally:
        sys.setprofile(previous_profile)
    return (
        [finding.extracted_value for finding in findings if finding.value_type == "api_endpoint"],
        context.metadata,
        loop_activations,
    )


@pytest.mark.parametrize("operator", ["+", "+="])
@pytest.mark.parametrize("case", _CASES, ids=[case[0] for case in _CASES])
def test_main_flow_addition_and_assignment_have_js_scalar_results(operator, case, node_oracle):
    name, left, right, _left_value, _right_value = case
    # Derive nonfinite values from finite literals without relying on global-name authority.
    left = left.replace("Infinity", "(1e308+1e308)").replace("NaN", "((void 0)+0)")
    right = right.replace("Infinity", "(1e308+1e308)").replace("NaN", "((void 0)+0)")
    expression = f"value{operator}({right})"
    source = f"var value=({left});var result={expression};fetch('/result/'+result);"

    endpoints, _metadata, _loops = _snapshot(source)

    assert endpoints == ["/result/" + node_oracle[name]["addition"]["text"]]


@pytest.mark.parametrize("update", ["j+=2", "j=j+2"])
def test_bounded_numeric_loop_finishes_after_two_bodies_without_degradation(update):
    source = f"for(var j=0;j<4;{update}){{fetch('/tick/'+j)}}fetch('/after');"

    endpoints, metadata, loops = _snapshot(source)

    assert endpoints == ["/tick/0", "/tick/2", "/after"]
    assert loops == [2]
    assert metadata.get("analysis_incomplete", []) == []


@pytest.mark.parametrize(
    ("source", "expected"),
    [
        (
            "let n=1;function rhs(){n=20;fetch('/rhs');return 2}"
            "const result=n+=rhs();fetch('/n/'+n);fetch('/r/'+result);",
            ["/rhs", "/n/3", "/r/3"],
        ),
        (
            "let n=1;function rhs(){fetch('/rhs');throw 0}"
            "try{n+=rhs()}catch{fetch('/n/'+n)}fetch('/after');",
            ["/rhs", "/n/1", "/after"],
        ),
        (
            "var hits=0;function rhs(){hits++;fetch('/rhs');return 2}"
            "var n=1;n+=rhs();fetch('/hits/'+hits);fetch('/n/'+n);",
            ["/rhs", "/hits/1", "/n/3"],
        ),
        (
            "let n=1;const result=n+(n=5,2);fetch('/n/'+n);fetch('/r/'+result);",
            ["/n/5", "/r/3"],
        ),
        (
            "let n=1;function read(){return n}n+=2;fetch('/captured/'+read());",
            ["/captured/3"],
        ),
    ],
    ids=["captured-before-rhs-write", "rhs-throw", "rhs-once", "binary-left-before-rhs", "later-capture"],
)
def test_addition_preserves_evaluation_and_assignment_order(source, expected):
    endpoints, metadata, _loops = _snapshot(source)
    assert Counter(endpoints) == Counter(expected)
    assert metadata.get("analysis_incomplete", []) == []


def test_string_addition_preserves_source_protection_ranges():
    detector = module.EndpointDetector()
    left = detector._flow_static_string("/api/", source_protection_ranges=((1, 5),))
    right = detector._flow_static_string("item", source_protection_ranges=((10, 14),))
    result = detector._flow_add_direct_primitives(left, right)
    assert result is not None
    assert result["state"]["value"] == "/api/item"
    assert result["state"][detector._FLOW_SOURCE_PROTECTION_SLOT] == ((1, 5), (10, 14))


@pytest.mark.parametrize("kind", ["unknown", "symbolic_parameter", "static_object", "static_array", "path_union"])
def test_non_direct_primitive_bindings_remain_unsupported(kind):
    detector = module.EndpointDetector()
    other = detector._flow_binding(kind, state={"value": 1, "alternatives": [
        detector._flow_static_number(-0.0), detector._flow_static_number(0.0),
    ]})
    assert detector._flow_add_direct_primitives(other, detector._flow_static_number(2)) is None
    assert detector._flow_add_direct_primitives(detector._flow_static_number(2), other) is None


@pytest.mark.parametrize("kind,base", [("static_number", int), ("static_string", str)])
def test_custom_scalar_conversion_hooks_are_not_invoked(kind, base):
    calls = []

    class Custom(base):
        def __float__(self):
            calls.append("float")
            raise AssertionError("custom numeric conversion")

        def __str__(self):
            calls.append("str")
            raise AssertionError("custom string conversion")

    detector = module.EndpointDetector()
    binding = detector._flow_binding(kind, state={"value": Custom(1)})
    assert detector._flow_add_direct_primitives(binding, detector._flow_static_number(2)) is None
    assert calls == []


def test_bigint_node_oracle_requires_a_separate_numeric_domain():
    executable = shutil.which("node")
    if executable is None:
        pytest.skip("Node.js is required for the independent BigInt oracle")
    source = """
const cases = [
  () => 1n + 2,
  () => {let value=1n;value+=2;return value},
  () => 9007199254740993n + 2n,
  () => {let value=9007199254740993n;value+=2n;return value}
];
console.log(JSON.stringify(cases.map(run=>{
  try {const value=run();return {type:typeof value,text:String(value)}}
  catch(error) {return {error:error.name}}
})));
"""
    result = subprocess.run(
        [executable, "-"], input=source, text=True, capture_output=True, check=True, timeout=5,
    )
    assert json.loads(result.stdout) == [
        {"error": "TypeError"}, {"error": "TypeError"},
        {"type": "bigint", "text": "9007199254740995"},
        {"type": "bigint", "text": "9007199254740995"},
    ]


@pytest.mark.parametrize(
    ("source", "reachable"),
    [
        ("fetch('/api/'+(1n+2));", False),
        ("var n=1n;n+=2;fetch('/api/'+n);", False),
        ("var n=9007199254740993n;n+=2n;fetch('/api/'+n);", True),
        ("fetch('/api/'+(-1n+2));", False),
        ("function pass(v){return v}var n=pass(1n);n+=2;fetch('/api/'+n);", False),
        ("function make(){return 1n}var n=make();n+=2;fetch('/api/'+n);", False),
        ("const box=[1n];let n=box[0];n+=2;fetch('/api/'+n);", False),
        ("const box={v:1n};let n=box.v;n+=2;fetch('/api/'+n);", False),
        ("var n=1n;function take(){return n}const x=take()+2;fetch('/api/'+x);", False),
    ],
    ids=["direct", "assigned", "large", "negative", "parameter", "returned", "array", "object", "closure"],
)
def test_bigint_origins_cannot_be_reinterpreted_as_exact_numbers(source, reachable):
    executable = shutil.which("node")
    if executable is None:
        pytest.skip("Node.js is required for the independent BigInt reachability oracle")
    result = subprocess.run(
        [executable, "-e", """
const fs=require('node:fs'),vm=require('node:vm');
const calls=[];let thrown=null;
try{vm.runInNewContext(fs.readFileSync(0,'utf8'),{fetch(value){calls.push(value)}},{timeout:1000})}
catch(error){thrown=error.name}
process.stdout.write(JSON.stringify({calls,thrown}));
"""], input=source, text=True, capture_output=True, check=True, timeout=5,
    )
    assert json.loads(result.stdout) == (
        {"calls": ["/api/9007199254740995"], "thrown": None}
        if reachable else {"calls": [], "thrown": "TypeError"}
    )
    endpoints, _metadata, _loops = _snapshot(source)
    # Exact BigInt values stay opaque (an unresolved slot after the literal prefix);
    # a definite TypeError has no HTTP successor.
    assert endpoints == (["/api/${...}"] if reachable else [])


def test_bigint_rejection_does_not_modify_the_original_literal_ast():
    source = "var n=9007199254740993n;n+=2n;fetch('/api/'+n);"
    parsed = parse_js(source)
    assert parsed.success and parsed.ast is not None
    detector = module.EndpointDetector()
    literals = [node for node in detector._iter_nodes(parsed.ast) if "bigint" in node]
    before = [(node["value"], node["bigint"], tuple(node["range"])) for node in literals]
    context = AnalysisContext("bigint.js", "bigint-hash", source)

    list(detector.match(build_ir(parsed.ast, context.file_url, context.file_hash), context))

    assert [(node["value"], node["bigint"], tuple(node["range"])) for node in literals] == before
