"""WP-04A regressions for closed method inference and atomic endpoint emission."""

from __future__ import annotations

import pytest

from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.rules.base import AnalysisContext, RuleResult
from bundleInspector.rules.detectors.endpoints import EndpointDetector
from tests.fixtures.wpa_lane_support import authenticated


def _findings(source: str) -> list[RuleResult]:
    parsed = parse_js(source)
    assert parsed.success and not parsed.partial and parsed.ast is not None
    ir = build_ir(parsed.ast, "wp04a.js", "wp04a-source-revision")
    context = AnalysisContext(
        file_url="wp04a.js",
        file_hash="wp04a-source-revision",
        source_content=source,
    )
    return list(authenticated(EndpointDetector().match(ir, context), context.source_content))


def _endpoint(source: str, value: str) -> RuleResult:
    matches = [
        finding
        for finding in _findings(source)
        if finding.value_type == "api_endpoint" and finding.extracted_value == value
    ]
    assert len(matches) == 1
    return matches[0]


@pytest.mark.parametrize(
    ("source", "value"),
    [
        ('fetch("/api/dynamic-options", options);', "/api/dynamic-options"),
        ('fetch("/api/spread-options", {...options});', "/api/spread-options"),
        ('fetch("/api/dynamic-method", {method: runtimeMethod});', "/api/dynamic-method"),
        ('request("/api/generic-wrapper");', "/api/generic-wrapper"),
    ],
    ids=["dynamic-options", "spread-options", "dynamic-method", "generic-wrapper"],
)
def test_unresolved_method_is_closed_unknown_instead_of_guessed_get(
    source: str,
    value: str,
) -> None:
    finding = _endpoint(source, value)

    assert finding.metadata["method"] == "UNKNOWN"
    assert finding.metadata["request_contract"]["method"] == "UNKNOWN"
    assert finding.title.startswith("API Endpoint: UNKNOWN ")
    assert "unknown" in finding.tags
    assert "get" not in finding.tags


@pytest.mark.parametrize(
    ("source", "value", "method"),
    [
        ('fetch("/api/fetch-default");', "/api/fetch-default", "GET"),
        (
            'fetch("/api/fetch-object-default", {headers: {Accept: "text/plain"}});',
            "/api/fetch-object-default",
            "GET",
        ),
        ('fetch("/api/fetch-explicit", {method: "POST"});', "/api/fetch-explicit", "POST"),
        ('axios.get("/api/axios-get");', "/api/axios-get", "GET"),
        (
            'const xhr=new XMLHttpRequest();xhr.open("PATCH","/api/xhr-patch");',
            "/api/xhr-patch",
            "PATCH",
        ),
    ],
    ids=["fetch-default", "fetch-object-default", "fetch-explicit", "axios-get", "xhr"],
)
def test_complete_known_method_positive_recall_is_preserved(
    source: str,
    value: str,
    method: str,
) -> None:
    finding = _endpoint(source, value)

    assert finding.metadata["method"] == method
    assert finding.metadata["request_contract"]["method"] == method


@pytest.mark.parametrize(
    ("source", "expected", "forbidden_prefix"),
    [
        (
            'fetch("/api/users/" + userId);',
            "/api/users/${...}",
            "/api/users/",
        ),
        (
            "fetch(`/api/orders/${orderId}`);",
            "/api/orders/${...}",
            "/api/orders/",
        ),
        (
            'fetch(new Request("/api/teams/" + teamId));',
            "/api/teams/${...}",
            "/api/teams/",
        ),
    ],
    ids=["binary", "template", "request-constructor"],
)
def test_enclosing_endpoint_emits_atomically_without_descendant_prefix(
    source: str,
    expected: str,
    forbidden_prefix: str,
) -> None:
    findings = _findings(source)

    assert [
        finding.extracted_value for finding in findings if finding.value_type == "api_endpoint"
    ] == [expected]
    assert forbidden_prefix not in {finding.extracted_value for finding in findings}
    concrete = 'const userId="42",orderId="42",teamId="42";' + source
    controlled = _findings(concrete)
    assert [row.extracted_value for row in controlled if row.value_type == "api_endpoint"] == [
        forbidden_prefix + "42",
    ]
    assert forbidden_prefix not in {row.extracted_value for row in controlled}


def test_standalone_and_non_http_literals_remain_in_legacy_inventory() -> None:
    findings = _findings(
        'const standalone="/api/standalone";log("/api/log-only");'
        'fetch("/api/atomic/" + itemId);'
    )
    values = {finding.extracted_value for finding in findings}

    assert "/api/standalone" in values
    assert "/api/log-only" in values
    assert "/api/atomic/${...}" in values
    assert "/api/atomic/" not in values
