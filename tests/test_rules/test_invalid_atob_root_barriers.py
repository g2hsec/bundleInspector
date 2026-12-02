"""Invalid native root calls stop flow without poisoning helper invocations."""

from __future__ import annotations

from typing import Any

import pytest

from bundleInspector.config import Config
from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.rules.base import AnalysisContext
from bundleInspector.rules.detectors.public_config import (
    PublicStaticAnalysis,
    public_static_analysis,
)
from bundleInspector.rules.engine import RuleEngine
from bundleInspector.storage.models import Category, Finding

_ENCODED = "L2FwaS9hZG1pbi1leHBvcnQ="
_DECODED = "/api/admin-export"


def _analyze(
    source: str,
    *,
    reverse_rules: bool = False,
) -> tuple[PublicStaticAnalysis, list[Finding], dict[str, Any]]:
    parsed = parse_js(source)
    assert parsed.success and not parsed.partial and parsed.ast is not None
    ir = build_ir(parsed.ast, "fixture.js", "fixture-hash")
    context = AnalysisContext(
        file_url="fixture.js",
        file_hash="fixture-hash",
        source_content=source,
    )
    analysis = public_static_analysis(ir, context)
    engine = RuleEngine(Config().rules)
    engine.register_defaults()
    if reverse_rules:
        engine.rules.reverse()
    return analysis, engine.analyze(ir, context), context.metadata


def _endpoints(findings: list[Finding]) -> list[str]:
    return sorted(
        finding.extracted_value
        for finding in findings
        if finding.value_type == "api_endpoint"
    )


@pytest.mark.parametrize("reverse_rules", [False, True], ids=["normal", "reverse"])
@pytest.mark.parametrize(
    ("source", "expected_endpoints"),
    [
        (f'atob("*");fetch(atob("{_ENCODED}"));', []),
        (f'try{{atob("*");fetch(atob("{_ENCODED}"))}}catch(error){{}}', []),
        (f'fetch(atob("*"),fetch(atob("{_ENCODED}")));', []),
        (
            f'try{{atob("*");fetch(atob("{_ENCODED}"))}}'
            "catch(error){fetch('/caught')}fetch('/after');",
            ["/after", "/caught"],
        ),
    ],
    ids=["uncaught", "caught-block", "later-argument", "catch-and-following-sibling"],
)
def test_invalid_root_call_retains_unconsumed_raw_literal(
    source: str,
    expected_endpoints: list[str],
    reverse_rules: bool,
) -> None:
    analysis, findings, metadata = _analyze(source, reverse_rules=reverse_rules)

    assert analysis.atob_candidates == ()
    assert _endpoints(findings) == expected_endpoints
    secrets = [finding for finding in findings if finding.category is Category.SECRET]
    assert [finding.extracted_value for finding in secrets] == [_ENCODED]
    assert secrets[0].value_type == "potential_secret"
    assert "static-transform-atob" not in secrets[0].tags
    assert secrets[0].metadata.get("static_transform") is None
    assert metadata.get("analysis_incomplete", []) == []
    start = source.index('atob("*")')
    barrier = (start, start + len('atob("*")'))
    assert barrier in analysis._no_normal_completion_expression_ranges
    assert any(
        item.expression_range == barrier
        and item.phase == "post_arguments"
        and item.barrier_range is None
        and item.argument_index is None
        for item in analysis._no_normal_completion_barriers
    )


@pytest.mark.parametrize(
    ("source", "expected_endpoints", "expected_decoded"),
    [
        ('atob("*",fetch("/argument"));fetch("/after");', ["/argument"], []),
        (
            f'try{{atob("*")}}catch(error){{}}fetch(atob("{_ENCODED}"));',
            [_DECODED],
            [_DECODED],
        ),
        ('if(flag){atob("*")}fetch("/after");', ["/after"], []),
        ('try{atob("*")}finally{fetch("/finally")}fetch("/after");', ["/finally"], []),
    ],
    ids=["arguments-before-throw", "catch-completion", "conditional-sibling", "finally"],
)
def test_root_barrier_preserves_javascript_completion_order(
    source: str,
    expected_endpoints: list[str],
    expected_decoded: list[str],
) -> None:
    analysis, findings, metadata = _analyze(source)

    assert _endpoints(findings) == expected_endpoints
    assert [candidate.decoded_value for candidate in analysis.atob_candidates] == expected_decoded
    assert metadata.get("analysis_incomplete", []) == []


@pytest.mark.parametrize(
    ("prefix", "invalid_call"),
    [
        ("const decode=atob;", 'decode("*")'),
        ("", 'atob.call(null,"*")'),
        ("", 'atob.apply(null,["*"])'),
        ("const decode=atob.bind(null);", 'decode("*")'),
    ],
    ids=["alias", "call", "apply", "bound"],
)
def test_authenticated_native_root_call_shapes_publish_the_same_barrier(
    prefix: str,
    invalid_call: str,
) -> None:
    source = prefix + invalid_call + f';fetch(atob("{_ENCODED}"));'
    analysis, findings, metadata = _analyze(source)

    start = len(prefix)
    assert (start, start + len(invalid_call)) in analysis._no_normal_completion_expression_ranges
    assert _endpoints(findings) == []
    assert [
        finding.extracted_value for finding in findings if finding.category is Category.SECRET
    ] == [_ENCODED]
    assert metadata.get("analysis_incomplete", []) == []


@pytest.mark.parametrize(
    "source",
    [
        'function atob(value){return value}atob("*");fetch("/after");',
        '{const atob=value=>value;atob("*");fetch("/after")}',
        'window.atob=value=>value;atob("*");fetch("/after");',
        'const object={atob(value){return value}};object.atob("*");fetch("/after");',
        'if(false){atob("*")}fetch("/after");',
        'atob(value);fetch("/after");',
        'atob("L29r");fetch("/after");',
    ],
    ids=["shadowed", "block-shadowed", "replaced", "custom-member", "unreachable", "unknown", "valid"],
)
def test_only_reachable_resolved_native_invalid_calls_publish_barriers(source: str) -> None:
    analysis, findings, _metadata = _analyze(source)

    assert analysis._no_normal_completion_expression_ranges == ()
    assert analysis._no_normal_completion_barriers == ()
    assert "/after" in _endpoints(findings)


def test_invalid_native_input_has_no_normal_return_with_unknown_receiver() -> None:
    source = 'atob.call(globalThis.receiver,"*");fetch("/after");'
    analysis, findings, _metadata = _analyze(source)

    # Public occurrence authority does not prove the receiver. The execution
    # model still knows that an invalid primitive cannot return for any receiver.
    assert analysis._no_normal_completion_expression_ranges == ()
    assert analysis._no_normal_completion_barriers == ()
    assert _endpoints(findings) == []


@pytest.mark.parametrize(
    "source",
    [
        f'function decode(value){{return atob(value)}}'
        f'try{{decode("*")}}catch(error){{}}fetch(decode("{_ENCODED}"));',
        f'function decode(value){{return atob(value)}}'
        f'fetch(decode("{_ENCODED}"));try{{decode("*")}}catch(error){{}}',
        f'function invalid(){{atob("*")}}function valid(){{return atob("{_ENCODED}")}}'
        'try{invalid()}catch(error){}fetch(valid());',
    ],
    ids=["invalid-then-valid", "valid-then-invalid", "sibling-functions"],
)
def test_helper_invalid_invocation_does_not_publish_shared_ast_barrier(source: str) -> None:
    analysis, findings, _metadata = _analyze(source)

    assert analysis._no_normal_completion_expression_ranges == ()
    assert analysis._no_normal_completion_barriers == ()
    assert [candidate.decoded_value for candidate in analysis.atob_candidates] == [_DECODED]
    assert _DECODED in _endpoints(findings)
