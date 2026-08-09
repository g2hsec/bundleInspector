"""Canonical semantic classes for endpoint-category findings.

``Category.ENDPOINT`` contains request surfaces, client-side route inventory, module
imports, GraphQL artifacts, and custom-rule output. Consumers must opt into the narrowest
positive semantic class they support instead of treating the category as executable.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from bundleInspector.storage.models import Category, Finding

_MAX_IJSON_INTEGER = (1 << 53) - 1
SEMANTIC_OCCURRENCE_CLASSIFICATION_BUDGET_EXHAUSTED_CODE = (
    "semantic_occurrence_classification_budget_exhausted"
)
_SEMANTIC_OCCURRENCE_INCOMPLETE_DETAIL_KEYS = frozenset(
    {
        "component",
        "phase",
        "reason",
        "partial_results",
        "limit",
    }
)

ROUTE_INVENTORY_VALUE_TYPES: frozenset[str] = frozenset(
    {"client_route", "route_path", "chunk_route", "nextjs_page"}
)

REPLAYABLE_HTTP_VALUE_TYPES: frozenset[str] = frozenset(
    {
        "api_endpoint",
        "api_path",
        "full_url",
        "url",
        "endpoint",
        "relative_url",
    }
)

WEBSOCKET_ENDPOINT_VALUE_TYPES: frozenset[str] = frozenset({"websocket_url"})

NETWORK_REQUEST_VALUE_TYPES: frozenset[str] = (
    REPLAYABLE_HTTP_VALUE_TYPES | WEBSOCKET_ENDPOINT_VALUE_TYPES
)

FUZZABLE_PATH_VALUE_TYPES: frozenset[str] = (
    REPLAYABLE_HTTP_VALUE_TYPES | ROUTE_INVENTORY_VALUE_TYPES
)

ROUTE_INVENTORY_INCOMPLETE_CODES: frozenset[str] = frozenset(
    {
        "route_ast_node_budget_exhausted",
        "route_catalog_depth_exhausted",
        "route_catalog_dynamic_mutation",
        "route_catalog_item_budget_exhausted",
        "route_collection_depth_exhausted",
        "route_finding_budget_exhausted",
        "route_static_resolution_budget_exhausted",
        "route_static_resolution_depth_exhausted",
        "route_static_value_length_exhausted",
    }
)

_ROUTE_INCOMPLETE_COUNTERS: dict[str, tuple[str, ...]] = {
    "route_static_resolution_budget_exhausted": ("work", "max_work"),
    "route_ast_node_budget_exhausted": ("processed", "limit"),
    "route_static_resolution_depth_exhausted": ("max_depth",),
    "route_static_value_length_exhausted": ("value_length", "max_value_length"),
    "route_catalog_depth_exhausted": ("max_depth",),
    "route_catalog_dynamic_mutation": (),
    "route_catalog_item_budget_exhausted": ("processed", "limit"),
    "route_finding_budget_exhausted": ("produced", "limit"),
    "route_collection_depth_exhausted": ("max_depth",),
}
_ROUTE_INCOMPLETE_COUNTER_NAMES = frozenset(
    name for names in _ROUTE_INCOMPLETE_COUNTERS.values() for name in names
)


def _is_endpoint_with_type(finding: Finding, value_types: frozenset[str]) -> bool:
    return finding.category == Category.ENDPOINT and finding.value_type in value_types


def is_route_inventory_finding(finding: Finding) -> bool:
    """Return whether a finding declares a client-side route rather than a request."""
    return _is_endpoint_with_type(finding, ROUTE_INVENTORY_VALUE_TYPES)


def is_replayable_http_finding(finding: Finding) -> bool:
    """Return whether a finding represents an HTTP request that can be replayed."""
    return _is_endpoint_with_type(finding, REPLAYABLE_HTTP_VALUE_TYPES)


def replayable_http_request_contract(
    finding: Finding,
) -> dict[str, Any] | None:
    """Return exact request-contract metadata only for a replayable HTTP finding."""
    if not is_replayable_http_finding(finding):
        return None
    metadata = finding.metadata
    if type(metadata) is not dict:
        return None
    contract = dict.get(metadata, "request_contract")
    return contract if type(contract) is dict else None


def is_websocket_endpoint_finding(finding: Finding) -> bool:
    """Return whether a finding represents a WebSocket endpoint."""
    return _is_endpoint_with_type(finding, WEBSOCKET_ENDPOINT_VALUE_TYPES)


def is_network_request_finding(finding: Finding) -> bool:
    """Return whether a finding represents an HTTP or WebSocket network request."""
    return _is_endpoint_with_type(finding, NETWORK_REQUEST_VALUE_TYPES)


def is_fuzzable_path_finding(finding: Finding) -> bool:
    """Return whether a finding contributes an HTTP or client-route path inventory."""
    return _is_endpoint_with_type(finding, FUZZABLE_PATH_VALUE_TYPES)


def project_route_incomplete_details(
    raw_code: object,
    stage: object,
    details: object,
) -> tuple[str, dict[str, int | bool]] | None:
    """Validate and project one exact route-detector truncation event.

    Diagnostic text and unrecognized counters stay private. Malformed events remain the generic
    ``rule_analysis_incomplete`` issue rather than acquiring a more specific public meaning.
    """
    if (
        raw_code != "rule_analysis_incomplete"
        or stage != "analyze"
        or not isinstance(details, Mapping)
        or details.get("component") != "route_detector"
        or details.get("partial_results") is not True
    ):
        return None

    reason = details.get("reason")
    if not isinstance(reason, str) or reason not in ROUTE_INVENTORY_INCOMPLETE_CODES:
        return None
    required = _ROUTE_INCOMPLETE_COUNTERS[reason]
    present_counters = _ROUTE_INCOMPLETE_COUNTER_NAMES.intersection(details)
    if present_counters != frozenset(required):
        return None

    counters: dict[str, int] = {}
    for name in required:
        value = details.get(name)
        if (
            isinstance(value, bool)
            or not isinstance(value, int)
            or value < 0
            or value > _MAX_IJSON_INTEGER
        ):
            return None
        counters[name] = value

    if reason == "route_static_resolution_budget_exhausted":
        if counters["work"] <= counters["max_work"]:
            return None
    elif reason == "route_ast_node_budget_exhausted":
        if counters["processed"] < counters["limit"]:
            return None
    elif reason == "route_static_value_length_exhausted":
        if counters["value_length"] <= counters["max_value_length"]:
            return None
    elif reason == "route_catalog_item_budget_exhausted":
        if counters["processed"] <= counters["limit"]:
            return None
    elif reason == "route_finding_budget_exhausted":
        if counters["produced"] < counters["limit"]:
            return None

    return reason, {"partial_results": True, **counters}


def is_semantic_occurrence_incomplete_candidate(
    raw_code: object,
    details: object,
) -> bool:
    """Identify semantic-cap candidates whose private diagnostics must not be projected."""

    if raw_code == SEMANTIC_OCCURRENCE_CLASSIFICATION_BUDGET_EXHAUSTED_CODE:
        return True
    if not isinstance(details, Mapping):
        return False
    return (
        _SEMANTIC_OCCURRENCE_INCOMPLETE_DETAIL_KEYS.issubset(details)
        or details.get("component") == "semantic_evidence"
        or details.get("phase") == "occurrence_classification"
        or details.get("reason") == "semantic_relation_work_cap"
    )


def project_semantic_occurrence_incomplete_details(
    raw_code: object,
    stage: object,
    details: object,
) -> tuple[str, dict[str, int | bool]] | None:
    """Validate and project one exact semantic occurrence-classification cap event."""

    if (
        raw_code != "rule_analysis_incomplete"
        or stage != "analyze"
        or not isinstance(details, Mapping)
        or set(details) != _SEMANTIC_OCCURRENCE_INCOMPLETE_DETAIL_KEYS
        or details.get("component") != "semantic_evidence"
        or details.get("phase") != "occurrence_classification"
        or details.get("reason") != "semantic_relation_work_cap"
        or details.get("partial_results") is not True
    ):
        return None
    limit = details.get("limit")
    if (
        isinstance(limit, bool)
        or not isinstance(limit, int)
        or limit < 0
        or limit > _MAX_IJSON_INTEGER
    ):
        return None
    return (
        SEMANTIC_OCCURRENCE_CLASSIFICATION_BUDGET_EXHAUSTED_CODE,
        {"partial_results": True, "limit": limit},
    )


__all__ = [
    "FUZZABLE_PATH_VALUE_TYPES",
    "NETWORK_REQUEST_VALUE_TYPES",
    "REPLAYABLE_HTTP_VALUE_TYPES",
    "ROUTE_INVENTORY_INCOMPLETE_CODES",
    "ROUTE_INVENTORY_VALUE_TYPES",
    "SEMANTIC_OCCURRENCE_CLASSIFICATION_BUDGET_EXHAUSTED_CODE",
    "WEBSOCKET_ENDPOINT_VALUE_TYPES",
    "is_fuzzable_path_finding",
    "is_network_request_finding",
    "is_replayable_http_finding",
    "is_route_inventory_finding",
    "is_semantic_occurrence_incomplete_candidate",
    "is_websocket_endpoint_finding",
    "project_route_incomplete_details",
    "project_semantic_occurrence_incomplete_details",
    "replayable_http_request_contract",
]
