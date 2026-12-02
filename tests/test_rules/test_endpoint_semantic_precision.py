"""Matched endpoint negatives/positives for path and protocol provenance."""

from __future__ import annotations

import pytest

from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.rules.base import AnalysisContext, RuleResult
from bundleInspector.rules.detectors.endpoints import EndpointDetector
from bundleInspector.storage.models import Severity
from tests.fixtures.wpa_lane_support import authenticated


def _findings(source: str) -> list[RuleResult]:
    parsed = parse_js(source)
    assert parsed.success
    ir = build_ir(parsed.ast, "fixture.js", "hash")
    context = AnalysisContext(
        file_url="fixture.js",
        file_hash="hash",
        source_content=source,
    )
    return list(authenticated(EndpointDetector().match(ir, context), context.source_content))


def _by_value(source: str) -> dict[str, RuleResult]:
    return {finding.extracted_value: finding for finding in _findings(source)}


@pytest.mark.parametrize(
    ("source", "expected"),
    [
        pytest.param(
            'if (runtime === "admin") { fetch("/then"); } else { fetch("/else"); }',
            {"/then", "/else"},
            id="unknown-equals-string",
        ),
        pytest.param(
            'if (runtime !== "admin") { fetch("/then"); } else { fetch("/else"); }',
            {"/then", "/else"},
            id="unknown-not-equals-string",
        ),
        pytest.param(
            'if (left === right) { fetch("/then"); } else { fetch("/else"); }',
            {"/then", "/else"},
            id="unknown-equals-unknown",
        ),
        pytest.param(
            'if (runtime === null) { fetch("/then"); } else { fetch("/else"); }',
            {"/then", "/else"},
            id="unknown-equals-null",
        ),
        pytest.param(
            'if (null === undefined) { fetch("/then"); } else { fetch("/else"); }',
            {"/else"},
            id="null-does-not-equal-undefined",
        ),
        pytest.param(
            'if (null !== undefined) { fetch("/then"); } else { fetch("/else"); }',
            {"/then"},
            id="null-not-equals-undefined",
        ),
        pytest.param(
            'if (1 === "1") { fetch("/then"); } else { fetch("/else"); }',
            {"/else"},
            id="number-does-not-equal-string",
        ),
        pytest.param(
            'if (1 !== "1") { fetch("/then"); } else { fetch("/else"); }',
            {"/then"},
            id="number-not-equals-string",
        ),
        pytest.param(
            (
                'const decoded = atob("eA=="); let value; '
                'if (runtime) { value = decoded; } else { value = "x"; } '
                'if (value === "x") { fetch("/then"); } else { fetch("/else"); }'
            ),
            {"/then"},
            id="same-value-path-union",
        ),
        pytest.param(
            (
                'let value; if (runtime) { value = "x"; } else { value = "y"; } '
                'if (value === "x") { fetch("/then"); } else { fetch("/else"); }'
            ),
            {"/then", "/else"},
            id="divergent-path-union",
        ),
    ],
)
def test_strict_comparison_requires_exact_primitive_operands(
    source: str,
    expected: set[str],
) -> None:
    endpoints = {
        finding.extracted_value
        for finding in _findings(source)
        if finding.value_type == "api_endpoint"
    }

    assert endpoints == expected


def test_path_parameters_do_not_imply_idor_without_object_selector_context() -> None:
    findings = _by_value(
        """
        fetch("/api/reports/2024/07");
        fetch("/api/search/:query");
        new WebSocket("wss://example.test/socket/1");
        """
    )

    for value in (
        "/api/reports/2024/07",
        "/api/search/:query",
        "wss://example.test/socket/1",
    ):
        finding = findings[value]
        assert "path_parameter" in finding.tags
        assert "idor_candidate" not in finding.tags
        assert "path_params" in finding.metadata
        assert "idor_params" not in finding.metadata
        assert finding.severity is Severity.INFO


def test_entity_selectors_retain_idor_candidate_evidence() -> None:
    findings = _by_value(
        """
        fetch("/api/users/123");
        fetch("/api/accounts/:accountId/balance");
        fetch("/api/orgs/550e8400-e29b-41d4-a716-446655440000");
        """
    )

    for value in (
        "/api/users/123",
        "/api/accounts/:accountId/balance",
        "/api/orgs/550e8400-e29b-41d4-a716-446655440000",
    ):
        finding = findings[value]
        assert {"path_parameter", "idor_candidate"} <= set(finding.tags)
        assert finding.metadata["idor_params"]
        assert finding.severity is Severity.LOW


def test_lexical_request_and_ajax_shadows_are_not_http_calls() -> None:
    source = """
        function request(url) { return localCache.get(url); }
        request("/api/local-function");
        const ajax = (url) => localQueue.push(url);
        ajax("/api/local-arrow");
        function invoke(request) { request("/api/local-param"); }
        window.fetch("/api/verified-global");
        """
    findings = _findings(source)
    endpoints = {
        finding.extracted_value for finding in findings if finding.value_type == "api_endpoint"
    }

    assert endpoints == set()
    captured = "const send=window.fetch;" + source.replace("window.fetch(", "send(")
    assert {
        row.extracted_value for row in _findings(captured) if row.value_type == "api_endpoint"
    } == {"/api/verified-global"}


def test_unshadowed_request_name_fallback_remains_available() -> None:
    finding = _by_value('request("/api/legacy-client");')["/api/legacy-client"]

    assert finding.value_type == "api_endpoint"
    assert finding.metadata["function"] == "request"
    assert finding.metadata["request_contract"]["confidence"] == "low"


def test_plain_graphql_document_requires_transport_or_client_context() -> None:
    findings = _findings(
        """
        const docs = {query: "query Docs { title }"};
        const payload = {query: "query Users { users { id } }"};
        const {ApolloClient} = require("@apollo/client");
        const client = new ApolloClient({uri: "/graphql"});
        fetch("/graphql", {
          method: "POST",
          body: JSON.stringify(payload)
        });
        client.query({query: "query Feed { feed { id } }"});
        """
    )
    operations = {
        finding.extracted_value for finding in findings if finding.value_type == "graphql_operation"
    }

    assert operations == {"query Users", "query Feed"}


def test_non_socket_emit_is_rejected_while_verified_socket_send_remains() -> None:
    findings = _findings(
        """
        const db = {emit(name, value) {}};
        db.emit("write", row);
        const ws = new WebSocket("wss://example.test/events");
        ws.send(JSON.stringify({type: "ping"}));
        """
    )
    messages = [finding for finding in findings if finding.value_type == "ws_message"]

    assert [finding.extracted_value for finding in messages] == ["ping"]
    assert messages[0].metadata["receiver"] == "ws"
