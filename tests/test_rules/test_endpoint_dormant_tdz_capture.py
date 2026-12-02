"""Dormant capture pruning must preserve initialized owners recorded in the TDZ."""

from __future__ import annotations

from typing import Any

import pytest

from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.rules.base import AnalysisContext
from bundleInspector.rules.detectors.endpoints import EndpointDetector
from bundleInspector.rules.detectors.public_config import public_static_analysis
from tests.test_rules.test_endpoint_closure_execution import _analyze

_SEND_BODY = 'fetch(url, {method: "PATCH", headers: {"X-Late": "yes"}})'
_DECLARATIONS = (
    f"const zSend = url => {_SEND_BODY};",
    f"let zSend = url => {_SEND_BODY};",
    f"const zSend = function named(url) {{ {_SEND_BODY}; }};",
    f"let zSend = function(url) {{ {_SEND_BODY}; }};",
)


def _assert_concrete_contract(source: str) -> None:
    findings, context, _ = _analyze(source)
    assert len(findings) == 1
    finding = findings[0]
    assert finding.extracted_value == "/api/late-function"
    assert finding.value_type == "api_endpoint"
    assert finding.confidence.value == "high"
    assert finding.metadata["request_contract"] == {
        "method": "PATCH",
        "url": "/api/late-function",
        "headers": {"X-Late": "yes"},
        "auth": None,
        "query_params": {},
        "body": {"kind": "none", "shape": {}, "raw_preview": None},
        "content_type": None,
        "confidence": "high",
        "notes": [],
    }
    assert not context.metadata.get("analysis_incomplete")


@pytest.mark.parametrize("declaration", _DECLARATIONS)
@pytest.mark.parametrize("reverse", (False, True))
@pytest.mark.parametrize("exported", (False, True))
def test_dormant_function_keeps_lexical_helper(
    declaration: str, reverse: bool, exported: bool
) -> None:
    definitions = ['function aEntry() { zSend("/api/late-function"); }', declaration]
    if reverse:
        definitions.reverse()
    source = "\n".join(("export " if exported else "") + item for item in definitions)
    _assert_concrete_contract(source)


@pytest.mark.parametrize("entry_first", (False, True))
def test_dormant_function_keeps_later_function_alias(entry_first: bool) -> None:
    entry = 'function aEntry() { alias("/api/late-function"); }'
    declarations = f"const zSend = url => {_SEND_BODY}; const alias = zSend;"
    _assert_concrete_contract(
        entry + declarations if entry_first else declarations + entry
    )


@pytest.mark.parametrize("declaration", _DECLARATIONS)
def test_late_helper_is_available_at_actual_call_after_initialization(declaration: str) -> None:
    _assert_concrete_contract(
        'function aEntry() { zSend("/api/late-function"); }'
        + declaration
        + "aEntry();"
    )


@pytest.mark.parametrize("declaration", _DECLARATIONS)
def test_early_tdz_failure_does_not_block_later_initialized_invocation(declaration: str) -> None:
    _assert_concrete_contract(
        'function aEntry() { zSend("/api/late-function"); }'
        + "try { aEntry(); } catch {}"
        + declaration
        + "aEntry();"
    )


@pytest.mark.parametrize(
    ("source", "forbidden"),
    (
        (
            'function aEntry(){zSend("/api/too-early")}aEntry();'
            "const zSend=url=>fetch(url);",
            "/api/too-early",
        ),
        (
            'function aEntry(){zSend("/api/never-init")}throw 1;'
            "const zSend=url=>fetch(url);",
            "/api/never-init",
        ),
        (
            'function aEntry(){zSend("/api/replaced")}let zSend=url=>fetch(url);'
            "zSend=externalTransport;",
            "/api/replaced",
        ),
        (
            'function aEntry(){zSend("/api/non-callable")}let zSend=url=>fetch(url);'
            "zSend=0;",
            "/api/non-callable",
        ),
    ),
)
def test_dormant_capture_does_not_invent_initialized_callable(
    source: str, forbidden: str
) -> None:
    findings, _, _ = _analyze(source)
    assert all(
        finding.extracted_value != forbidden or finding.value_type != "api_endpoint"
        for finding in findings
    )


def _capture_env() -> tuple[EndpointDetector, list[dict[str, dict[str, Any]]]]:
    detector = EndpointDetector()
    env = [detector._flow_lexical_scope_frame("program")]
    parsed = parse_js(
        "function entry() { return target(); } const target = external; "
        "function unused() { return 0; }"
    )
    assert parsed.success and parsed.ast is not None
    detector._flow_predeclare(parsed.ast["body"], env)
    return detector, env


def test_pruning_keeps_current_function_identity_and_does_not_mutate_input() -> None:
    detector, env = _capture_env()
    detector._flow_declare(env, "target", detector._flow_legacy_function("currentTarget"))
    original_target = env[0]["target"]
    original_unused = env[0]["unused"]
    original_state = env[0]["entry"]["state"]
    original_tdz_names = original_state[detector._FLOW_LEXICAL_CAPTURE_TDZ_NAMES]

    pruned = detector._flow_dormant_capture_env(env, "entry")

    assert pruned[0]["target"] is original_target
    assert pruned[0]["target"]["state"]["function_name"] == "currentTarget"
    assert "unused" not in pruned[0]
    assert env[0]["unused"] is original_unused
    assert env[0]["entry"]["state"] is original_state
    assert original_state[detector._FLOW_LEXICAL_CAPTURE_TDZ_NAMES] is original_tdz_names


def test_pruning_preserves_uninitialized_state_until_declaration_runs() -> None:
    detector, env = _capture_env()
    marker = env[0][detector._FLOW_TDZ_SLOT]

    pruned = detector._flow_dormant_capture_env(env, "entry")

    assert pruned[0][detector._FLOW_TDZ_SLOT] is marker
    assert detector._flow_lookup(pruned, "target")["kind"] == "uninitialized"
    assert detector._flow_lookup(env, "target")["kind"] == "uninitialized"


@pytest.mark.parametrize(
    "malformed",
    (None, [], (), (set(),), (frozenset({1}),), (frozenset(), frozenset())),
)
def test_malformed_tdz_capture_proof_disables_pruning(malformed: Any) -> None:
    detector, env = _capture_env()
    env[0]["entry"]["state"][detector._FLOW_LEXICAL_CAPTURE_TDZ_NAMES] = malformed

    assert detector._flow_dormant_capture_env(env, "entry") is env


def test_missing_tdz_capture_proof_disables_pruning() -> None:
    detector, env = _capture_env()
    del env[0]["entry"]["state"][detector._FLOW_LEXICAL_CAPTURE_TDZ_NAMES]

    assert detector._flow_dormant_capture_env(env, "entry") is env


def test_pruning_retains_nearest_initialized_lexical_owner_only() -> None:
    detector, env = _capture_env()
    outer = detector._flow_lexical_scope_frame(
        "program", {"target": detector._flow_legacy_function("outerTarget")}
    )
    env.insert(0, outer)
    parsed = parse_js("function entry() { return target(); } const target = external;")
    assert parsed.success and parsed.ast is not None
    detector._flow_predeclare(parsed.ast["body"], env)
    detector._flow_declare(env, "target", detector._flow_legacy_function("innerTarget"))

    pruned = detector._flow_dormant_capture_env(env, "entry")

    assert "target" not in pruned[0]
    assert detector._flow_lookup(pruned, "target")["state"]["function_name"] == "innerTarget"
    assert outer["target"]["state"]["function_name"] == "outerTarget"


@pytest.mark.parametrize(
    ("source", "call", "phase"),
    (
        ("function entry(){target()} const target=()=>{};", "target()", None),
        ("function entry(){target()} let target=()=>{};", "target()", None),
        ("function entry(){target()} var target=()=>{};", "target()", None),
        ("function entry(){box.run()} let box={run(){}};", "box.run()", None),
        (
            "function entry(){consume(target)} const target=1;",
            "consume(target)",
            None,
        ),
        (
            "function outer(){function inner(){target()}let target=()=>{}}",
            "target()",
            None,
        ),
        ("target(); const target=()=>{};", "target()", "callee"),
        ("target(); let target=()=>{};", "target()", "callee"),
        ("target(); var target=()=>{};", "target()", "post_arguments"),
        (
            "function entry(){target();let target=()=>{}}",
            "target()",
            "callee",
        ),
        ("const target=target();", "target()", "callee"),
        ("consume(target); const target=1;", "consume(target)", "argument"),
    ),
)
def test_static_initialization_barrier_requires_same_execution_scope(
    source: str, call: str, phase: str | None
) -> None:
    parsed = parse_js(source)
    assert parsed.success and parsed.ast is not None
    ir = build_ir(parsed.ast, "fixture.js", "hash")
    context = AnalysisContext(file_url="fixture.js", file_hash="hash", source_content=source)
    analysis = public_static_analysis(ir, context)
    assert analysis.authority_valid
    start = source.index(call)
    observed = {
        barrier.phase
        for barrier in analysis._no_normal_completion_barriers
        if barrier.expression_range == (start, start + len(call))
    }

    assert observed == ({phase} if phase is not None else set())
