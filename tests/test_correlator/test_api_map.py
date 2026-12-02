"""Tests for API map output."""

import json

from bundleInspector.correlator.api_map import APIMapBuilder
from bundleInspector.storage.models import (
    Category,
    Confidence,
    Evidence,
    Finding,
    Report,
    Severity,
)


def _endpoint_finding(url: str, value: str) -> Finding:
    return Finding(
        rule_id="endpoint-detector",
        category=Category.ENDPOINT,
        severity=Severity.INFO,
        confidence=Confidence.HIGH,
        title="Endpoint",
        evidence=Evidence(
            file_url=url,
            file_hash=f"hash-{abs(hash((url, value)))}",
            line=1,
            column=0,
        ),
        extracted_value=value,
        value_type="api_endpoint",
    )


def test_api_map_tree_uses_box_drawing_connectors():
    report = Report(
        findings=[
            _endpoint_finding("https://example.com/app.js", "https://api.example.com/api/users"),
            _endpoint_finding("https://example.com/app.js", "https://api.example.com/health"),
        ]
    )

    builder = APIMapBuilder()
    builder.build(report)
    tree = builder.to_tree_string()

    assert "├── " in tree
    assert "└── " in tree
    assert "health" in tree
    assert "users" in tree
    assert "戌" not in tree
    assert "戍" not in tree


def test_template_and_concrete_id_merge_into_one_route():
    """A template-param route (`/users/${uid}`) and a concrete-id instance (`/users/42`) map to ONE
    canonical `/users/{id}` node, not two siblings that double-count the endpoint."""
    from bundleInspector.correlator.api_map import build_api_map
    from bundleInspector.storage.models import (
        Category,
        Confidence,
        Evidence,
        Finding,
        Report,
        Severity,
    )

    def _ep(v, m):
        return Finding(
            rule_id="r",
            category=Category.ENDPOINT,
            severity=Severity.LOW,
            confidence=Confidence.MEDIUM,
            title="t",
            evidence=Evidence(file_url="f", file_hash="h", line=1),
            extracted_value=v,
            value_type="api_endpoint",
            metadata={"method": m},
        )

    res = build_api_map(Report(findings=[_ep("/users/42", "GET"), _ep("/users/${uid}", "POST")]))
    assert sum(dom.total_endpoints for dom in res.domains.values()) == 1


def test_client_route_inventory_is_not_reinterpreted_as_http_api() -> None:
    route = _endpoint_finding("https://example.com/app.js", "/reports/export")
    route.value_type = "client_route"
    route.metadata = {
        "framework": "static-catalog",
        "kind": "route_catalog",
    }

    result = APIMapBuilder().build(Report(findings=[route]))

    assert result == {}


def test_dynamic_import_inventory_is_not_reinterpreted_as_http_api() -> None:
    dynamic_import = _endpoint_finding(
        "https://example.com/app.js",
        "/reports/export",
    )
    dynamic_import.value_type = "dynamic_import"

    result = APIMapBuilder().build(Report(findings=[dynamic_import]))

    assert result == {}


def test_finding_indexes_are_dashboard_opt_in_and_default_json_is_unchanged() -> None:
    endpoint = _endpoint_finding(
        "https://example.com/app.js",
        "/api/users/42",
    )
    report = Report(findings=[endpoint])

    default_builder = APIMapBuilder()
    default_builder.build(report)
    dashboard_builder = APIMapBuilder(include_finding_indexes=True)
    dashboard_builder.build(report)

    assert "finding_indexes" not in default_builder.to_json()
    dashboard_leaf = json.loads(dashboard_builder.to_json())["(relative)"]["routes"][
        "api"
    ]["children"]["users"]["children"]["{id}"]
    assert dashboard_leaf["finding_indexes"] == [0]
