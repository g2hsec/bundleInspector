"""Callable-summary arithmetic must not manufacture stable decoder authority."""

from __future__ import annotations

import math

import pytest

from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.rules.base import AnalysisContext
from bundleInspector.rules.detectors import endpoints as module
from tests.test_detection_quality.atob_summary_support import opaque_callback_source

_ENCODED = "L2FwaS9hZG1pbi1leHBvcnQ="
_DECODED = "/api/admin-export"


def _snapshot(body: str) -> tuple[set[str], bool, list[tuple[str, str]]]:
    source = opaque_callback_source(body)
    parsed = parse_js(source)
    assert parsed.success and not parsed.partial and parsed.ast is not None
    callback = parse_js(f"function mutate(){{{body}}}")
    assert callback.success and callback.ast is not None
    function = callback.ast["body"][0]
    detector = module.EndpointDetector()
    summary = module._FlowCallableWriteInterpreter(detector, function).run()
    context = AnalysisContext("synthetic.js", "synthetic-hash", source)
    findings = detector.match(build_ir(parsed.ast, "synthetic.js", "synthetic-hash"), context)
    return (
        set(summary.free_writes),
        summary.unknown_free_write,
        [
            (finding.extracted_value, finding.confidence.value)
            for finding in findings
            if finding.value_type == "api_endpoint"
        ],
    )


@pytest.mark.parametrize(
    "body",
    [
        "if(9007199254740992+1===9007199254740992)intrinsic=x=>x;",
        "if(9007199254740993===9007199254740992)intrinsic=x=>x;",
        "if(1===1.0)intrinsic=x=>x;",
        "if(0.1+0.2===0.30000000000000004)intrinsic=x=>x;",
        'if("1"+2==="12")intrinsic=x=>x;',
        'if("x"+true==="xtrue")intrinsic=x=>x;',
        "if(null+2===2)intrinsic=x=>x;",
        "let n=9007199254740992;n++;if(n===9007199254740992)intrinsic=x=>x;",
        "const values=[0];if(values.length===1.0)intrinsic=x=>x;",
        "const values=[];if(values.push(0)===1.0)intrinsic=x=>x;",
        "const callbacks=[()=>{intrinsic=x=>x}];callbacks[0.0]();",
        "const callbacks=[];callbacks[1]=()=>{intrinsic=x=>x};callbacks[1.0]();",
    ],
)
def test_exact_number_and_string_operations_preserve_reachable_writes(body: str) -> None:
    writes, unknown, endpoints = _snapshot(body)
    assert "intrinsic" in writes and not unknown
    assert endpoints == [("${dynamic}", "low")]


@pytest.mark.parametrize(
    "body",
    [
        'if("1"+2==="3")intrinsic=x=>x;',
        "if(1+1===3)intrinsic=x=>x;",
        "try{1+1}catch(e){intrinsic=x=>x;}",
        "if(false){try{1n+1}catch(e){intrinsic=x=>x;}}",
        "function never(){try{1n+1}catch(e){intrinsic=x=>x;}}",
        "try{void 1n}catch(e){intrinsic=x=>x;}",
    ],
)
def test_nonthrowing_and_unreached_controls_keep_decoder_authority(body: str) -> None:
    writes, unknown, endpoints = _snapshot(body)
    assert not writes and not unknown
    assert endpoints == [(_DECODED, "high")]


@pytest.mark.parametrize(
    "body",
    [
        "try{1n+1}catch(e){intrinsic=x=>x;}",
        "let value=1n;try{value+=1}catch(e){intrinsic=x=>x;}",
        "let value=1n+2n;try{value+1}catch(e){intrinsic=x=>x;}",
        "const original=1n;const alias=original;try{alias+1}catch(e){intrinsic=x=>x;}",
        "function make(){return 1n}try{make()+1}catch(e){intrinsic=x=>x;}",
        "const values=[1n];try{values[0]+1}catch(e){intrinsic=x=>x;}",
        "const value={item:1n};try{value.item+1}catch(e){intrinsic=x=>x;}",
        "try{+1n}catch(e){intrinsic=x=>x;}",
        "let value=1n;try{+value++}catch(e){intrinsic=x=>x;}",
        "try{1n+1}finally{intrinsic=x=>x;}",
        "try{1n+(intrinsic=x=>x,1)}catch(e){}",
    ],
)
def test_unsupported_primitive_coercion_keeps_exception_writes(body: str) -> None:
    writes, unknown, endpoints = _snapshot(body)
    assert "intrinsic" in writes and not unknown
    assert endpoints == [("${dynamic}", "low")]


@pytest.mark.parametrize(
    "body",
    [
        "const callbacks=[()=>{intrinsic=x=>x}];callbacks[0n]();",
        "const callbacks=[()=>{intrinsic=x=>x}];const key=0n;callbacks[key]();",
        "const callbacks=[()=>{intrinsic=x=>x}];function key(){return 0n}callbacks[key()]();",
        "const callbacks=[()=>{intrinsic=x=>x}];callbacks[0x0n]();",
        'const callbacks={"9007199254740993":()=>{intrinsic=x=>x}};callbacks[9007199254740993n]();',
        "const callbacks={9007199254740993n:()=>{intrinsic=x=>x}};callbacks[9007199254740993n]();",
        'const callbacks={"9007199254740993":()=>{intrinsic=x=>x}};'
        "const {9007199254740993n:callback}=callbacks;callback();",
        "const callbacks={9007199254740993n:()=>{intrinsic=x=>x},9007199254740992n:()=>{}};"
        "callbacks[9007199254740993n]();",
        "const callbacks={9007199254740993n:()=>{intrinsic=x=>x}};"
        "const {9007199254740993n:callback}=callbacks;callback();",
    ],
)
def test_bounded_bigint_literal_keys_preserve_reachable_callbacks(body: str) -> None:
    writes, unknown, endpoints = _snapshot(body)
    assert "intrinsic" in writes and not unknown
    assert endpoints == [("${dynamic}", "low")]


@pytest.mark.parametrize(
    "body",
    [
        "const callbacks=[()=>{intrinsic=x=>x}];callbacks[1n-1n]();",
        "const callbacks=[()=>{intrinsic=x=>x},()=>{}];const key=flag?1n-1n:1;callbacks[key]();",
    ],
)
def test_unsupported_derived_keys_cannot_prove_callback_writes_absent(body: str) -> None:
    _writes, unknown, endpoints = _snapshot(body)
    assert unknown
    assert endpoints == [("${dynamic}", "low")]


def test_distinct_known_bigint_key_does_not_invoke_unselected_callback() -> None:
    writes, unknown, endpoints = _snapshot(
        "const callbacks=[()=>{intrinsic=x=>x},()=>{}];callbacks[1n]();",
    )
    assert not writes and not unknown
    assert endpoints == [(_DECODED, "high")]


@pytest.mark.parametrize("access", ["callbacks[9007199254740993n]()", "const {9007199254740993n:callback}=callbacks;callback()"])
def test_adjacent_noncomputed_bigint_keys_do_not_select_different_callback(access: str) -> None:
    writes, unknown, endpoints = _snapshot(
        "const callbacks={9007199254740992n:()=>{intrinsic=x=>x},9007199254740993n:()=>{}};"
        + access + ";",
    )
    assert not writes and not unknown
    assert endpoints == [(_DECODED, "high")]


def test_unsupported_key_boundary_also_invalidates_parameter_write_proof() -> None:
    parsed = parse_js(
        "function mutate(intrinsic){const callbacks=[()=>{intrinsic=x=>x}];callbacks[1n-1n]();}",
    )
    assert parsed.success and parsed.ast is not None
    summary = module._FlowCallableWriteInterpreter(
        module.EndpointDetector(),
        parsed.ast["body"][0],
    ).run()
    assert summary.unknown_free_write and summary.unknown_parameter_write


def test_over_budget_bigint_is_only_imprecise_at_reached_key_boundary() -> None:
    literal = "9" * (module._MAX_FLOW_LITERAL_BIGINT_DIGITS + 1) + "n"
    parsed = parse_js(literal + ";")
    assert parsed.success and parsed.ast is not None
    interpreter = module._FlowCallableWriteInterpreter(module.EndpointDetector(), {})
    exits = interpreter._eval_expression(
        parsed.ast["body"][0]["expression"],
        module._FlowSummaryState([{}], {}, {}),
        depth=0,
    )
    assert len(exits) == 1 and exits[0].outcome == "normal"
    assert not interpreter.unknown_free_write and not interpreter.unknown_parameter_write
    assert interpreter._static_property_name(exits[0].value) is None
    assert interpreter.unknown_free_write


@pytest.mark.parametrize(("second", "expected"), [("0", "0"), ("1n", None)])
def test_marker_key_union_requires_one_common_canonical_key(
    second: str, expected: str | None
) -> None:
    parsed = parse_js("0n;" + second + ";")
    assert parsed.success and parsed.ast is not None
    interpreter = module._FlowCallableWriteInterpreter(module.EndpointDetector(), {})
    values = [
        interpreter._eval_expression(
            node["expression"],
            module._FlowSummaryState([{}], {}, {}),
            depth=0,
        )[0].value
        for node in parsed.ast["body"]
    ]
    assert interpreter._static_property_name(interpreter._union(values)) == expected
    assert interpreter.unknown_free_write is (expected is None)


@pytest.mark.parametrize(
    ("value", "expected"),
    [(1.0, "1"), (-0.0, "0"), (1e21, "1e+21"), (math.inf, "Infinity"), (math.nan, "NaN")],
)
def test_numeric_property_keys_keep_javascript_spelling(value: float, expected: str) -> None:
    interpreter = module._FlowCallableWriteInterpreter(module.EndpointDetector(), {})
    assert interpreter._static_property_name(interpreter._literal_value(value)) == expected


def test_number_admission_rounds_before_subsequent_arithmetic() -> None:
    interpreter = module._FlowCallableWriteInterpreter(module.EndpointDetector(), {})
    admitted = interpreter._literal_value(9_007_199_254_740_993)
    assert admitted.kind == "number" and admitted.scalar == 9_007_199_254_740_992
    result = interpreter._binary_value(
        "-", admitted, interpreter._literal_value(9_007_199_254_740_992)
    )
    assert result.kind == "number" and result.scalar == 0


@pytest.mark.parametrize(
    ("right_kind", "right_scalar", "equal"), [("number", 1.0, True), ("bool", True, False)]
)
def test_strict_equality_uses_javascript_number_kind(
    right_kind: str,
    right_scalar: object,
    equal: bool,
) -> None:
    interpreter = module._FlowCallableWriteInterpreter(module.EndpointDetector(), {})
    result = interpreter._binary_value(
        "===",
        module._FlowSummaryValue("number", 1),
        module._FlowSummaryValue(right_kind, right_scalar),
    )
    assert result.kind == "bool" and result.scalar is equal


def test_compound_throw_retains_rhs_effects_without_committing_lhs_write() -> None:
    parsed = parse_js("x += (y=2,1n);")
    assert parsed.success and parsed.ast is not None
    interpreter = module._FlowCallableWriteInterpreter(module.EndpointDetector(), {})
    number = module._FlowSummaryValue("number", 1)
    state = module._FlowSummaryState(
        [{"x": 1, "y": 2}],
        {
            1: module._FlowSummaryBinding("local", number),
            2: module._FlowSummaryBinding("local", number),
        },
        {},
    )
    exits = interpreter._eval_expression(parsed.ast["body"][0]["expression"], state, depth=0)
    assert {exit.outcome for exit in exits} == {"normal", "throw"}
    for exit in exits:
        assert exit.state.cells[2].value.scalar == 2
        if exit.outcome == "throw":
            assert exit.state.cells[1].value == number
        else:
            assert exit.state.cells[1].value.kind not in {"number", "string", "bool"}


def test_update_throw_does_not_commit_normal_branch_cell_value() -> None:
    parsed = parse_js("x++;")
    assert parsed.success and parsed.ast is not None
    interpreter = module._FlowCallableWriteInterpreter(module.EndpointDetector(), {})
    original = interpreter._union(
        (interpreter._UNSUPPORTED_PRIMITIVE, interpreter._literal_value(1))
    )
    state = module._FlowSummaryState(
        [{"x": 1}],
        {1: module._FlowSummaryBinding("local", original)},
        {},
    )
    exits = interpreter._eval_expression(parsed.ast["body"][0]["expression"], state, depth=0)
    assert {exit.outcome for exit in exits} == {"normal", "throw"}
    for exit in exits:
        if exit.outcome == "throw":
            assert exit.state.cells[1].value == original
        else:
            assert exit.state.cells[1].value == interpreter._UNSUPPORTED_PRIMITIVE
