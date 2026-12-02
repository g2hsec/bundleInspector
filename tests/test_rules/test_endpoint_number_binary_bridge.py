"""Direct Number arithmetic and signed-zero ownership at the ordinary endpoint boundary."""
from __future__ import annotations

import json
import math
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

EXPRESSIONS = {
    "division": "12/3",
    "subtract": "12-3",
    "multiply": "12*3",
    "remainder": "-7%3",
    "power": "(-2)**3",
    "fractional-power": "(-2)**0.5",
    "left-shift": "2147483647<<1",
    "right-shift": "-8>>1",
    "unsigned-shift": "-1>>>1",
    "bit-and": "7&3",
    "bit-or": "4|1",
    "bit-xor": "7^3",
    "primitive-string": "'12'/3",
    "primitive-bool": "true*4",
    "primitive-null": "null-3",
    "primitive-undefined": "(void 0)*3",
    "nan-divide-zero": "((void 0)+0)/0",
    "divide-negative-zero": "5/-0",
    "zero-divide-zero": "0/0",
    "remainder-infinity": "-7%(1e308+1e308)",
    "infinite-remainder": "(1e308+1e308)%3",
    "nan-power-zero": "((void 0)+0)**0",
    "one-power-infinity": "1**(1e308+1e308)",
    "negative-zero-power": "(-0)**-3",
    "negative-zero-remainder": "1/(-0%3)",
    "negative-zero-multiply": "1/(-0*3)",
    "strict-zero": "(-0===+0)?1:2",
}
CASES = {name: f'const n=({expression});fetch("/api/"+n);' for name, expression in EXPRESSIONS.items()}
CASES.update({
    "switch-zero": 'switch(-0){case +0:fetch("/api/equal");break;default:fetch("/api/dead")}',
    "left-right-order": 'let trace="";function l(){trace+="L";return 12}function r(){trace+="R";return 3}const n=l()/r();fetch("/api/"+trace+"/"+n);',
    "left-throw-prefix": 'const pick=globalThis.pick;let path="/api/before";function l(){if(pick)throw 0;path="/api/normal";return 12}try{const n=l()/(path="/api/right",3);fetch("/api/"+n)}catch{fetch(path)}',
    "right-throw-prefix": 'const pick=globalThis.pick;let path="/api/before";function r(){if(pick){path="/api/throw";throw 0}path="/api/normal";return 3}try{const n=12/r();fetch("/api/"+n)}catch{fetch(path)}',
    "mixed-bigint": 'try{const n=1n/2;fetch("/api/dead")}catch{fetch("/api/mixed")}',
    "single-call-initializer": 'const pick=globalThis.pick;let path="/api/before";function r(){if(pick){path="/api/throw";throw 0}path="/api/normal";return 3}try{const n=r();fetch("/api/"+n)}catch{fetch(path)}',
    "all-throw-initializer": 'let path="/api/before";function fail(){path="/api/throw";throw 0}try{const first=fail(),last=fetch("/api/dead");fetch("/api/unreachable")}catch{fetch(path)}',
})
for declaration_kind in ("const", "let", "var"):
    CASES[f"multiple-initializers-{declaration_kind}"] = (
        'const pick=globalThis.pick;let path="/api/before";'
        'function r(){if(pick){path="/api/throw";throw 0}path="/api/normal";return 3}'
        f'try{{{declaration_kind} first=(path="/api/prefix",1),second=r(),'
        'last=(path="/api/suffix",1);fetch(path)}catch{fetch(path)}'
    )


_AMBIENT_EVENT = {
    "component": "endpoint_detector", "rule_id": "endpoint-detector",
    "phase": "http_provenance", "reason": "ambient_property_read_unresolved",
    "partial_results": True, "limit": 0,
    "coverage_preserved": True,
}


def _captured_source(source):
    return "const observedFetch=fetch;" + re.sub(r"(?<![\w$.])fetch\(", "observedFetch(", source)


@pytest.fixture(scope="module")
def oracle():
    node = shutil.which("node")
    if node is None:
        pytest.skip("Node is required for the JavaScript semantic oracle")
    script = '''const vm=require("node:vm"),fs=require("node:fs");const cases=JSON.parse(fs.readFileSync(0,"utf8"));const result={};for(const [name,source] of Object.entries(cases)){const calls=[];for(const pick of [false,true]){const scope={fetch:v=>calls.push(String(v)),pick};vm.runInNewContext(source,scope,{timeout:1000});}result[name]=calls}process.stdout.write(JSON.stringify(result))'''
    sources = dict(CASES)
    sources.update({name + "-captured": _captured_source(source) for name, source in CASES.items() if "globalThis.pick" in source})
    result = subprocess.run([node, "-e", script], input=json.dumps(sources), text=True, capture_output=True, check=True, timeout=20)
    return json.loads(result.stdout)


def _endpoints(source: str, whole_engine: bool):
    parsed = parse_js(source)
    assert parsed.success and not parsed.partial and parsed.ast is not None
    ir = build_ir(parsed.ast, "number-binary.js", "number-binary")
    context = AnalysisContext("number-binary.js", "number-binary", source)
    if whole_engine:
        engine = RuleEngine(Config().rules)
        engine.register_defaults()
        rows = authenticated(engine.analyze(ir, context), context.source_content)
    else:
        rows = list(authenticated(EndpointDetector().match(ir, context), context.source_content))
    return {row.extracted_value for row in rows if row.value_type == "api_endpoint"}, context


@pytest.mark.parametrize("name", CASES)
def test_number_binary_matches_native_calls(name, oracle):
    for whole_engine in (False, True):
        actual, context = _endpoints(CASES[name], whole_engine)
        if "globalThis.pick" in CASES[name]:
            assert actual == set()
            assert context.metadata["analysis_incomplete"] == [_AMBIENT_EVENT]
            captured, captured_context = _endpoints(_captured_source(CASES[name]), whole_engine)
            assert captured == set(oracle[name])
            assert captured_context.metadata["analysis_incomplete"] == [_AMBIENT_EVENT]
            assert oracle[name + "-captured"] == oracle[name]
        else:
            assert actual == set(oracle[name]), (name, whole_engine, context.metadata)
            assert not context.metadata.get("analysis_incomplete"), (name, whole_engine, context.metadata)


def test_signed_zero_join_and_projection_preserve_uncertainty():
    detector = EndpointDetector()
    positive = detector._flow_static_number(0.0)
    negative = detector._flow_static_number(-0.0)
    assert not detector._flow_states_equal(positive, negative)
    assert detector._flow_states_equal(negative, detector._flow_static_number(-0.0))
    union = detector._flow_path_union((positive, negative))
    assert union["kind"] == "path_union"
    assert len(union["state"]["alternatives"]) == 2
    assert detector._flow_static_value(union) is None
    assert detector._flow_exact_number_binary_operation("/", detector._flow_static_number(1), union, {}) is None
    assert detector._flow_switch_values_equal(0.0, -0.0)
    assert math.copysign(1, detector._flow_static_value(negative)) == -1


def test_signed_zero_comparison_preserves_cycle_fallback():
    detector = EndpointDetector()
    left = {"value": 0.0}
    right = {"value": -0.0}
    left["cycle"] = left
    right["cycle"] = right
    assert not detector._flow_states_equal(left, right)


@pytest.mark.parametrize("unary", ["", "+", "-"])
def test_ambiguous_signed_zero_does_not_become_one_exact_infinity(unary):
    source = f'const z=globalThis.pick?-0:+0;const q={unary}z;fetch("/api/"+(1/q));'
    for whole_engine in (False, True):
        original, original_context = _endpoints(source, whole_engine)
        assert original == set()
        assert original_context.metadata["analysis_incomplete"] == [_AMBIENT_EVENT]
        actual, context = _endpoints(_captured_source(source), whole_engine)
        # Both concrete branch values are valid; collapsing either sign is not.
        assert actual == {"/api/Infinity", "/api/-Infinity"}, actual
        assert context.metadata["analysis_incomplete"] == [_AMBIENT_EVENT]


@pytest.mark.parametrize("kind", ["unknown", "static_object", "static_array", "opaque_bigint"])
def test_number_bridge_declines_non_direct_primitives_without_effects(kind):
    detector = EndpointDetector()
    context = AnalysisContext("number-control.js", "number-control", "")
    detector._analysis_context = context
    binding = detector._flow_binding(kind, state={})
    assert detector._flow_exact_number_binary_operation("/", binding, detector._flow_static_number(2), {}) is None
    assert context.metadata == {}


def test_number_bridge_declines_over_budget_primitive_string_without_throw():
    detector = EndpointDetector()
    context = AnalysisContext("number-control.js", "number-control", "")
    detector._analysis_context = context
    assert detector._flow_exact_number_binary_operation(
        "/", detector._flow_static_string("1" * 1025), detector._flow_static_number(2), {},
    ) is None
    assert context.metadata == {}
