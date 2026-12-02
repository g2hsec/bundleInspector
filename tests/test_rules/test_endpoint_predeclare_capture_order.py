"""Hoisted declarations must all exist before lexical capture proofs are recorded."""

from __future__ import annotations

from itertools import permutations
from typing import Any

import pytest

from bundleInspector.parser.js_parser import parse_js
from bundleInspector.rules.detectors.endpoints import EndpointDetector
from tests.test_rules.test_endpoint_closure_execution import _analyze, _helper_chain


@pytest.mark.parametrize("order", tuple(permutations(range(3))))
@pytest.mark.parametrize("exported", (False, True))
def test_capture_proof_contains_later_hoisted_and_tdz_names(
    order: tuple[int, ...], exported: bool
) -> None:
    declarations = (
        "function entry() { return later(target); }",
        "function later(url) { fetch(url); }",
        'const target = "/api/later-target";',
    )
    source = "\n".join(
        ("export " if exported else "") + declarations[index] for index in order
    )
    parsed = parse_js(source)
    assert parsed.success and parsed.ast is not None
    detector = EndpointDetector()
    env: list[dict[str, dict[str, Any]]] = [detector._flow_lexical_scope_frame("program")]

    detector._flow_predeclare(parsed.ast["body"], env)

    state = env[0]["entry"]["state"]
    assert state[detector._FLOW_LEXICAL_CAPTURE_COMPLETE] is True
    assert "later" in state[detector._FLOW_LEXICAL_CAPTURE_NAMES][0]
    assert "target" in state[detector._FLOW_LEXICAL_CAPTURE_TDZ_NAMES][0]
    assert env[0]["later"]["kind"] == "legacy_function"
    assert env[0]["target"]["kind"] == "unknown"
    assert detector._flow_lexical_capture_match_depth(state, env, 1) == 1


@pytest.mark.parametrize("reverse", (False, True))
@pytest.mark.parametrize("exported", (False, True))
def test_dormant_forward_helper_keeps_concrete_request_contract(
    reverse: bool, exported: bool
) -> None:
    definitions = [
        'function aEntry() { return zSend("/api/forward-capture"); }',
        'function zSend(url) { fetch(url, {method: "POST", '
        'headers: {"X-Mode": "forward"}}); }',
    ]
    if reverse:
        definitions.reverse()
    source = "\n".join(("export " if exported else "") + item for item in definitions)

    findings, context, detector = _analyze(source)

    assert len(findings) == 1
    finding = findings[0]
    assert finding.extracted_value == "/api/forward-capture"
    assert finding.value_type == "api_endpoint"
    assert finding.confidence.value == "high"
    assert finding.metadata["request_contract"] == {
        "method": "POST",
        "url": "/api/forward-capture",
        "headers": {"X-Mode": "forward"},
        "auth": None,
        "query_params": {},
        "body": {"kind": "none", "shape": {}, "raw_preview": None},
        "content_type": None,
        "confidence": "high",
        "notes": [],
    }
    assert not context.metadata.get("analysis_incomplete")
    assert detector._last_http_flow_stats["helper_evaluations"] == 1


@pytest.mark.parametrize("length", (2, 12, 40))
def test_helper_work_is_declaration_order_independent(length: int) -> None:
    lines = _helper_chain(length).splitlines()
    observations = []
    detector = EndpointDetector()
    for declarations in (lines[:-2], list(reversed(lines[:-2])), lines[:-2]):
        findings, context, _ = _analyze(
            "\n".join([*declarations, *lines[-2:]]), detector=detector
        )
        observations.append(
            (
                [(item.extracted_value, item.value_type, item.metadata) for item in findings],
                context.metadata.get("analysis_incomplete"),
                detector._last_http_flow_stats,
            )
        )
    assert observations[0] == observations[1] == observations[2]
    assert observations[0][2]["helper_evaluations"] <= length
    assert observations[0][2]["function_index_size"] == length


def test_capture_owner_is_nearest_scope_even_when_declared_later() -> None:
    detector = EndpointDetector()
    outer = detector._flow_lexical_scope_frame(
        "program", {"later": detector._flow_legacy_function("outerLater")}
    )
    inner = detector._flow_lexical_scope_frame("block")
    env = [outer, inner]
    parsed = parse_js("function entry() { return later(); } function later() { return fetch; }")
    assert parsed.success and parsed.ast is not None

    detector._flow_predeclare(parsed.ast["body"], env)

    state = inner["entry"]["state"]
    assert "later" not in state[detector._FLOW_LEXICAL_CAPTURE_NAMES][0]
    assert "later" in state[detector._FLOW_LEXICAL_CAPTURE_NAMES][1]
    assert outer["later"]["state"]["function_name"] == "outerLater"


@pytest.mark.parametrize("declaration", ("let", "const", "class"))
def test_predeclaration_does_not_initialize_later_lexical_value(declaration: str) -> None:
    target = (
        "class target {}" if declaration == "class" else f'{declaration} target = "/api/tdz";'
    )
    findings, _, _ = _analyze(
        "function entry() { fetch(target); } entry(); "
        + target
        + ' fetch("/api/after-tdz");'
    )
    assert all(item.value_type != "api_endpoint" for item in findings)
