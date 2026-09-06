"""WP-04B focused contract for bounded structured endpoint templates."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

import pytest

from bundleInspector.core.endpoint_structured_ir import (
    EndpointHoleResolutionState,
    EndpointIrBuildStatus,
    EndpointIrFailureReason,
    EndpointTemplateResolutionState,
    HoleSegment,
    LiteralSegment,
)
from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.rules.base import AnalysisContext, RuleResult
from bundleInspector.rules.detectors.endpoints import EndpointDetector


@dataclass(frozen=True)
class _TemplateFixture:
    source: str
    literals: tuple[str, ...]
    holes: tuple[str, ...]
    constants: dict[str, str]
    exact_value: str | None
    method: str


_SIX_TEMPLATES = (
    _TemplateFixture(
        'const env=".prod";fetch(`https://api.payments${env}`);',
        ("https://api.payments", ""),
        ("env",),
        {"env": ".prod"},
        "https://api.payments.prod",
        "GET",
    ),
    _TemplateFixture(
        "fetch(`/v2/payment-methods/${paymentMethodId}/confirm`, options);",
        ("/v2/payment-methods/", "/confirm"),
        ("paymentMethodId",),
        {},
        None,
        "UNKNOWN",
    ),
    _TemplateFixture(
        'fetch(`/settings/${scope}/resource/${resource}/${key}`, {method:"POST"});',
        ("/settings/", "/resource/", "/", ""),
        ("scope", "resource", "key"),
        {},
        None,
        "POST",
    ),
    _TemplateFixture(
        "axios.get(`/api/teams/${teamId}/members`);",
        ("/api/teams/", "/members"),
        ("teamId",),
        {},
        None,
        "GET",
    ),
    _TemplateFixture(
        "fetch(`/graphql/${operationName}`);",
        ("/graphql/", ""),
        ("operationName",),
        {},
        None,
        "GET",
    ),
    _TemplateFixture(
        "fetch(`/v3/accounts/${accountId}/invoices/${invoiceId}`);",
        ("/v3/accounts/", "/invoices/", ""),
        ("accountId", "invoiceId"),
        {},
        None,
        "GET",
    ),
)


def _parse(source: str) -> tuple[dict[str, Any], dict[str, Any]]:
    parsed = parse_js(source)
    assert parsed.success and not parsed.partial and parsed.ast is not None
    stack: list[Any] = [parsed.ast]
    while stack:
        current = stack.pop()
        if isinstance(current, dict):
            if current.get("type") == "TemplateLiteral":
                return parsed.ast, current
            stack.extend(reversed(tuple(current.values())))
        elif isinstance(current, list):
            stack.extend(reversed(current))
    raise AssertionError("fixture must contain one template literal")


def _legacy_findings(source: str) -> tuple[RuleResult, ...]:
    ast, _template = _parse(source)
    ir = build_ir(ast, "wp04b.js", "wp04b-source-revision")
    context = AnalysisContext(
        file_url="wp04b.js",
        file_hash="wp04b-source-revision",
        source_content=source,
    )
    return tuple(EndpointDetector().match(ir, context))


def _legacy_snapshot(findings: tuple[RuleResult, ...]) -> tuple[tuple[object, ...], ...]:
    return tuple(
        (
            finding.rule_id,
            finding.category,
            finding.extracted_value,
            finding.value_type,
            finding.line,
            finding.column,
            finding.title,
            finding.description,
            finding.severity,
            finding.confidence,
            finding.metadata,
        )
        for finding in findings
    )


@pytest.mark.parametrize("fixture", _SIX_TEMPLATES)
def test_six_templates_preserve_typed_segments_exact_spans_and_bounded_provenance(
    fixture: _TemplateFixture,
) -> None:
    ast, template = _parse(fixture.source)
    findings = _legacy_findings(fixture.source)
    endpoints = [finding for finding in findings if finding.value_type == "api_endpoint"]
    assert len(endpoints) == 1
    assert endpoints[0].metadata["method"] == fixture.method

    detector = EndpointDetector()
    result = detector._build_structured_endpoint_template_ir(
        template,
        fixture.constants,
        {},
        {},
        method_state=endpoints[0].metadata["method"],
    )

    assert result.telemetry.status is EndpointIrBuildStatus.AVAILABLE
    assert result.telemetry.structured_output_count == 1
    assert result.telemetry.production_wired is False
    assert result.telemetry.report_payload_mutated is False
    assert result.ir is not None
    structured = result.ir
    assert structured.expression_span.start == template["range"][0]
    assert structured.expression_span.end == template["range"][1]
    assert structured.method_state == fixture.method
    assert len(structured.provenance_edges) == len(structured.template_segments)
    assert len(structured.template_segments) <= 17

    literals = tuple(
        segment for segment in structured.template_segments if isinstance(segment, LiteralSegment)
    )
    holes = tuple(
        segment for segment in structured.template_segments if isinstance(segment, HoleSegment)
    )
    assert tuple(segment.value for segment in literals) == fixture.literals
    assert tuple(segment.display_name for segment in holes) == tuple(
        f"${{{name}}}" for name in fixture.holes
    )
    assert tuple(segment.binding_id for segment in holes) == tuple(
        f"lexical:{name}" for name in fixture.holes
    )
    assert tuple((item.source_span.start, item.source_span.end) for item in literals) == tuple(
        tuple(quasi["range"]) for quasi in template["quasis"]
    )
    assert tuple((item.source_span.start, item.source_span.end) for item in holes) == tuple(
        tuple(expression["range"]) for expression in template["expressions"]
    )
    assert all(
        edge.source_span == segment.source_span
        for edge, segment in zip(
            structured.provenance_edges,
            structured.template_segments,
            strict=True,
        )
    )

    if fixture.exact_value is None:
        assert structured.resolution_state is EndpointTemplateResolutionState.PARTIAL
        assert structured.exact_value is None
        assert result.telemetry.exact_derived_output_count == 0
        assert all(
            hole.resolution_state is EndpointHoleResolutionState.UNRESOLVED for hole in holes
        )
    else:
        assert structured.resolution_state is EndpointTemplateResolutionState.EXACT
        assert structured.exact_value == fixture.exact_value
        assert result.telemetry.exact_derived_output_count == 1
        assert all(hole.resolution_state is EndpointHoleResolutionState.RESOLVED for hole in holes)

    assert _legacy_snapshot(_legacy_findings(fixture.source)) == _legacy_snapshot(findings)
    assert "endpoint_template_ir" not in endpoints[0].metadata
    assert "template_segments" not in endpoints[0].metadata


def test_unknown_expression_is_a_typed_hole_and_never_an_exact_prefix() -> None:
    source = "fetch(`/api/search/${runtimeKey()}/items`);"
    _ast, template = _parse(source)

    result = EndpointDetector()._build_structured_endpoint_template_ir(
        template,
        {},
        {},
        {},
        method_state="GET",
    )

    assert result.ir is not None
    holes = tuple(
        segment for segment in result.ir.template_segments if isinstance(segment, HoleSegment)
    )
    assert len(holes) == 1
    assert holes[0].display_name == "${...}"
    assert holes[0].binding_id.startswith("ast-range:")
    assert holes[0].resolution_state is EndpointHoleResolutionState.UNRESOLVED
    assert result.ir.exact_value is None
    assert result.telemetry.exact_derived_output_count == 0


def test_resolver_failure_is_closed_unavailable_and_keeps_legacy_results(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    source = "fetch(`/api/items/${itemId}`);"
    _ast, template = _parse(source)
    legacy_before = _legacy_snapshot(_legacy_findings(source))
    detector = EndpointDetector()

    def fail_resolver(*_args: object, **_kwargs: object) -> object:
        raise RuntimeError("synthetic endpoint structured IR producer failure")

    monkeypatch.setattr(detector, "_resolve_string_expr_result", fail_resolver)
    result = detector._build_structured_endpoint_template_ir(
        template,
        {},
        {},
        {},
        method_state="GET",
    )

    assert result.ir is None
    assert result.telemetry.status is EndpointIrBuildStatus.UNAVAILABLE
    assert result.telemetry.failure_reason is EndpointIrFailureReason.RESOLVER_UNAVAILABLE
    assert result.telemetry.structured_output_count == 0
    assert result.telemetry.exact_derived_output_count == 0
    assert result.telemetry.legacy_unchanged is True
    assert _legacy_snapshot(_legacy_findings(source)) == legacy_before
