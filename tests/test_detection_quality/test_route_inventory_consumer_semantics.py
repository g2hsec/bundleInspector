"""Route inventory must not be consumed as evidence of a network request.

These tests lock the semantic boundary at every downstream consumer while retaining
positive controls for real HTTP and WebSocket request findings.
"""

from __future__ import annotations

from typing import Any

import pytest

from bundleInspector.config import Config
from bundleInspector.core.download_surface import classify_download_surface
from bundleInspector.correlator.api_map import APIMapBuilder
from bundleInspector.correlator.graph import Correlator
from bundleInspector.correlator.runtime_surface import surface_runtime_endpoints
from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.reporter.chain_view import build_chains
from bundleInspector.reporter.dashboard_viewmodel import build_view_model
from bundleInspector.rules.access_control import annotate_client_side_gating
from bundleInspector.storage.models import (
    Category,
    Confidence,
    EdgeType,
    Evidence,
    Finding,
    Report,
    Severity,
)

_FILE_URL = "https://app.example/static/app.js"
_FILE_HASH = "a" * 64


def _finding(
    finding_id: str,
    value: str,
    value_type: str,
    *,
    category: Category = Category.ENDPOINT,
    line: int = 1,
    column: int = 0,
    file_url: str = _FILE_URL,
    metadata: dict[str, Any] | None = None,
) -> Finding:
    return Finding(
        id=finding_id,
        rule_id=f"rule-{finding_id}",
        category=category,
        severity=Severity.LOW,
        confidence=Confidence.HIGH,
        title=f"Finding {finding_id}",
        evidence=Evidence(
            file_url=file_url,
            file_hash=_FILE_HASH,
            line=line,
            column=column,
        ),
        extracted_value=value,
        value_type=value_type,
        metadata=metadata or {},
    )


def _has_edge(
    graph: Any,
    edge_type: EdgeType,
    source_id: str,
    target_id: str,
) -> bool:
    return any(
        edge.edge_type is edge_type
        and edge.source_id == source_id
        and edge.target_id == target_id
        for edge in graph.edges
    )


def _guarded_finding(value: str, value_type: str) -> Finding:
    source = (
        "function gate(user) {\n"
        "  if (user.isAdmin) {\n"
        "    marker();\n"
        "  }\n"
        "}"
    )
    parsed = parse_js(source)
    assert parsed.success
    ir = build_ir(parsed.ast, _FILE_URL, _FILE_HASH)
    finding = _finding(
        f"guarded-{value_type}",
        value,
        value_type,
        line=3,
        column=4,
        metadata={"call_sites": [[3, 4]]},
    )

    annotate_client_side_gating([finding], ir, source)

    return finding


def _confirmed_chain_with(endpoint: Finding) -> dict[str, Any]:
    taint = _finding(
        "confirmed-taint",
        "location.search -> innerHTML",
        "taint_flow",
        category=Category.SINK,
        line=20,
        metadata={
            "source_kind": "url",
            "source_line": 19,
            "sink": "innerHTML=",
            "sink_line": 20,
            "sink_source": "location.search",
            "flow_path": ["source", "value", "sink"],
        },
    )
    chains = build_chains(Report(findings=[taint, endpoint]))
    return next(chain for chain in chains if chain["kind"] == "confirmed")


def _static_runtime_finding_indexes(view_model: dict[str, Any]) -> set[int]:
    indexes: set[int] = set()
    static_runtime = view_model["static_runtime"]
    for bucket in ("declared_only", "observed_only", "both", "not_measured"):
        for item in static_runtime[bucket]:
            for key in (
                "declared_indexes",
                "runtime_indexes",
                "not_measured_indexes",
            ):
                indexes.update(item[key])
    return indexes


def test_route_inventory_does_not_suppress_runtime_http_observation() -> None:
    route = _finding(
        "static-route",
        "/api/live",
        "client_route",
        metadata={"method": "GET", "kind": "route_catalog"},
    )
    findings = [route]

    added = surface_runtime_endpoints(
        findings,
        {("GET", "https://app.example/api/live")},
        set(),
        Config().rules,
        primary_hosts={"https://app.example"},
    )

    assert added == 1
    assert [finding.value_type for finding in findings] == [
        "client_route",
        "api_endpoint",
    ]
    assert findings[-1].metadata["observed_at_runtime"] is True


def test_static_http_declaration_still_suppresses_matching_runtime_http() -> None:
    endpoint = _finding(
        "static-http",
        "/api/live",
        "api_endpoint",
        metadata={"method": "GET"},
    )
    findings = [endpoint]

    added = surface_runtime_endpoints(
        findings,
        {("GET", "https://app.example/api/live")},
        set(),
        Config().rules,
        primary_hosts={"https://app.example"},
    )

    assert added == 0
    assert findings == [endpoint]


def test_route_inventory_does_not_form_secret_call_chain() -> None:
    secret = _finding(
        "secret",
        "test-secret-value",
        "api_key",
        category=Category.SECRET,
        line=10,
    )
    route = _finding("route", "/admin", "client_route", line=12)

    graph = Correlator().correlate([secret, route])

    assert not _has_edge(graph, EdgeType.CALL_CHAIN, secret.id, route.id)


def test_http_endpoint_still_forms_secret_call_chain() -> None:
    secret = _finding(
        "secret-control",
        "test-secret-value",
        "api_key",
        category=Category.SECRET,
        line=10,
    )
    endpoint = _finding("http-control", "/api/admin", "api_endpoint", line=12)

    graph = Correlator().correlate([secret, endpoint])

    assert _has_edge(graph, EdgeType.CALL_CHAIN, secret.id, endpoint.id)


def test_route_inventory_does_not_form_upload_taint_edge() -> None:
    route = _finding("upload-route", "/upload", "client_route", line=5)
    sink = _finding(
        "route-sink",
        "element.src",
        "dom_attr_sink",
        category=Category.SINK,
        line=12,
        metadata={"sink_attr": "src", "sink_source": "data.imageUrl"},
    )

    graph = Correlator().correlate([route, sink])

    assert not _has_edge(graph, EdgeType.TAINT, route.id, sink.id)


def test_http_upload_endpoint_still_forms_upload_taint_edge() -> None:
    endpoint = _finding("upload-http", "/api/upload", "api_endpoint", line=5)
    sink = _finding(
        "http-sink",
        "element.src",
        "dom_attr_sink",
        category=Category.SINK,
        line=12,
        metadata={"sink_attr": "src", "sink_source": "data.imageUrl"},
    )

    graph = Correlator().correlate([endpoint, sink])

    assert _has_edge(graph, EdgeType.TAINT, endpoint.id, sink.id)


def test_route_inventory_does_not_form_http_config_or_api_clusters() -> None:
    route = _finding(
        "absolute-route",
        "https://api.example/api/admin",
        "client_route",
    )
    endpoint = _finding(
        "single-http",
        "https://api.example/api/users",
        "api_endpoint",
    )

    graph = Correlator().correlate([route, endpoint])
    violations = [
        "config-edge"
        for edge in graph.edges
        if edge.edge_type is EdgeType.CONFIG
        and {edge.source_id, edge.target_id} == {route.id, endpoint.id}
    ]
    violations.extend(
        f"{cluster.common_traits.get('type')}-cluster"
        for cluster in graph.clusters
        if route.id in cluster.finding_ids
        and cluster.common_traits.get("type") in {"base_url", "prefix"}
    )

    assert violations == []


def test_http_endpoints_still_form_config_and_api_clusters() -> None:
    first = _finding(
        "first-http",
        "https://api.example/api/admin",
        "api_endpoint",
    )
    second = _finding(
        "second-http",
        "https://api.example/api/users",
        "api_endpoint",
    )

    graph = Correlator().correlate([first, second])
    cluster_types = {
        cluster.common_traits.get("type")
        for cluster in graph.clusters
        if {first.id, second.id} <= set(cluster.finding_ids)
    }

    assert _has_edge(graph, EdgeType.CONFIG, first.id, second.id)
    assert {"base_url", "prefix"} <= cluster_types


def test_route_inventory_is_not_marked_client_side_gated() -> None:
    route = _guarded_finding("/admin", "client_route")

    assert "client_side_gated_endpoint" not in route.tags
    assert "access-control" not in route.tags
    assert "client_side_gated" not in route.metadata


@pytest.mark.parametrize(
    ("value", "value_type"),
    [
        ("/api/admin", "api_endpoint"),
        ("wss://app.example/admin", "websocket_url"),
    ],
)
def test_network_request_is_still_marked_client_side_gated(
    value: str,
    value_type: str,
) -> None:
    endpoint = _guarded_finding(value, value_type)

    assert "client_side_gated_endpoint" in endpoint.tags
    assert endpoint.metadata["client_side_gated"] is True
    assert endpoint.metadata["guard_kind"] == "role"


def test_route_inventory_is_not_listed_as_confirmed_chain_replay_endpoint() -> None:
    route = _finding("chain-route", "/admin", "client_route", line=4)

    chain = _confirmed_chain_with(route)

    assert chain["endpoints"] == []


def test_http_endpoint_remains_confirmed_chain_replay_context() -> None:
    endpoint = _finding("chain-http", "/api/orders", "api_endpoint", line=4)

    chain = _confirmed_chain_with(endpoint)

    assert chain["endpoints"] == ["/api/orders"]


def test_dynamic_import_is_not_reinterpreted_as_http_api_map() -> None:
    dynamic_import = _finding(
        "dynamic-import",
        "./AdminPanel",
        "dynamic_import",
    )

    domains = APIMapBuilder().build(Report(findings=[dynamic_import]))

    assert domains == {}


def test_http_endpoint_remains_in_api_map() -> None:
    endpoint = _finding("api-map-http", "/api/orders", "api_endpoint")

    domains = APIMapBuilder().build(Report(findings=[endpoint]))

    assert set(domains) == {"(relative)"}
    assert domains["(relative)"].total_endpoints == 1


def test_react_lazy_import_is_not_reinterpreted_as_download_surface() -> None:
    lazy_import = _finding(
        "lazy-import",
        "./DownloadReport",
        "react_lazy",
    )

    assert classify_download_surface(lazy_import) is None


def test_http_download_endpoint_remains_download_surface() -> None:
    endpoint = _finding(
        "download-http",
        "/reports/download.csv",
        "api_endpoint",
    )

    descriptor = classify_download_surface(endpoint)

    assert descriptor is not None
    assert descriptor["is_download"] is True


def test_dashboard_excludes_import_findings_from_http_consumer_views() -> None:
    endpoint = _finding("dashboard-http", "/api/live", "api_endpoint")
    dynamic_import = _finding(
        "dashboard-dynamic",
        "./AdminPanel",
        "dynamic_import",
    )
    lazy_import = _finding(
        "dashboard-lazy",
        "./DownloadReport",
        "react_lazy",
    )

    view_model = build_view_model(
        Report(findings=[endpoint, dynamic_import, lazy_import])
    )

    assert [
        entry["finding_index"] for entry in view_model["catalogs"]["endpoints"]
    ] == [0]
    assert _static_runtime_finding_indexes(view_model) == {0}


def test_dashboard_keeps_http_and_route_inventory_in_distinct_views() -> None:
    endpoint = _finding("dashboard-http-control", "/api/live", "api_endpoint")
    route = _finding(
        "dashboard-route",
        "/admin",
        "client_route",
        metadata={"kind": "route_catalog"},
    )

    view_model = build_view_model(Report(findings=[endpoint, route]))

    assert [
        entry["finding_index"] for entry in view_model["catalogs"]["endpoints"]
    ] == [0]
    assert [
        entry["finding_index"] for entry in view_model["catalogs"]["routes"]
    ] == [1]
    assert _static_runtime_finding_indexes(view_model) == {0}
