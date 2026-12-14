"""Canonical semantic classes for endpoint-category findings.

``Category.ENDPOINT`` contains request surfaces, client-side route inventory, module
imports, GraphQL artifacts, and custom-rule output. Consumers must opt into the narrowest
positive semantic class they support instead of treating the category as executable.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any, cast

from bundleInspector.core.evidence_meaning import (
    ROUTE_DEFINITION_VALUE_TYPES,
    CredentialRole,
    MeaningLimitation,
)
from bundleInspector.storage.models import Category, Finding, FindingMeaning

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

ROUTE_INVENTORY_VALUE_TYPES: frozenset[str] = ROUTE_DEFINITION_VALUE_TYPES

HTTP_LOCATION_CLUE_VALUE_TYPES: frozenset[str] = frozenset(
    {
        "api_path",
        "full_url",
        "url",
        "endpoint",
        "relative_url",
        "request_site_candidate",
        "route_path",
        "chunk_route",
    }
)

# An executable GraphQL document that no reported `graphql_operation` covers (FIX-UD9): a
# Lane-C literal clue to the GraphQL surface. It is not a path, so it is neither a fuzzable
# path nor an HTTP location clue.
GRAPHQL_DOCUMENT_VALUE_TYPES: frozenset[str] = frozenset({"graphql_document"})

# A URL-shaped literal establishes an inventory item, not an invocation.  Keep
# these classes disjoint so request-contract, runtime and replay consumers cannot
# silently promote a string match to an HTTP operation.
REPLAYABLE_HTTP_VALUE_TYPES: frozenset[str] = frozenset({"api_endpoint"})

WEBSOCKET_ENDPOINT_VALUE_TYPES: frozenset[str] = frozenset({"websocket_url"})

NETWORK_REQUEST_VALUE_TYPES: frozenset[str] = (
    REPLAYABLE_HTTP_VALUE_TYPES | WEBSOCKET_ENDPOINT_VALUE_TYPES
)

FUZZABLE_PATH_VALUE_TYPES: frozenset[str] = (
    REPLAYABLE_HTTP_VALUE_TYPES | ROUTE_INVENTORY_VALUE_TYPES | HTTP_LOCATION_CLUE_VALUE_TYPES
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


def is_decoded_string_clue(metadata: object) -> bool:
    """Whether finding metadata marks a string read from decoded base64 that is not code.

    A finding of a decoded ``code`` payload (F04 §9.2) comes from a program the page runs: its
    requests are requests, under the ``decoded_payload_executed`` assumption (or proven by an
    ``eval``/``data:`` execution). JSON and text payloads only carry strings, so what they hold
    is a Lane C clue that never becomes a request, a replay or a fuzzing input.
    """
    if not isinstance(metadata, Mapping) or "decoded_payload" not in metadata:
        return False
    payload = metadata["decoded_payload"]
    return not (isinstance(payload, Mapping) and payload.get("mode") == "code")


def is_route_inventory_finding(finding: Finding) -> bool:
    """Return whether a finding declares a client-side route rather than a request."""
    return _is_endpoint_with_type(finding, ROUTE_INVENTORY_VALUE_TYPES)


def is_replayable_http_finding(finding: Finding) -> bool:
    """Admit HTTP request evidence to contract consumers.

    The name is retained for callers; a dynamic target still needs resolution
    before a replay, and this predicate never authorizes network execution.
    """
    return not is_decoded_string_clue(finding.metadata) and _is_endpoint_with_type(
        finding, REPLAYABLE_HTTP_VALUE_TYPES,
    )


def is_http_location_finding(finding: Finding) -> bool:
    """Accept HTTP request locations and literal clues for inventory/redaction only."""
    return _is_endpoint_with_type(
        finding, REPLAYABLE_HTTP_VALUE_TYPES | HTTP_LOCATION_CLUE_VALUE_TYPES,
    )


def finding_meaning(finding: Finding) -> FindingMeaning:
    """Project all detectors onto one raw-free evidence vocabulary.

    The existing occurrence analyzer owns binding, alias and terminal-use proof.
    This projection does not rerun it or turn confidence, severity, or the legacy
    ``confirmed`` data-flow flag into proof of a security impact.  Legacy reports
    are interpreted by the same conservative vocabulary as fresh findings.
    """
    value_type = finding.value_type
    metadata = finding.metadata if type(finding.metadata) is dict else {}
    if finding.category == Category.ENDPOINT and (
        value_type == "base_url" or is_decoded_string_clue(metadata)
    ):
        return FindingMeaning(
            kind="string_clue", basis="syntax" if value_type == "base_url" else "text",
            execution="not_applicable", security_impact="not_assessed",
        )
    if is_network_request_finding(finding):
        observed = (
            finding.rule_id == "runtime_observed_endpoint"
            and metadata.get("observed_at_runtime") is True
        )
        limits: tuple[MeaningLimitation, ...] = () if observed else ("runtime_execution_unverified",)
        if "${" in finding.extracted_value or metadata.get("url_confidence") == "dynamic":
            limits += ("request_details_incomplete",)
        if not observed and metadata.get("request_target_conditional") is True:
            limits += ("conditional_projection_unverified",)
        return FindingMeaning(
            kind="runtime_request" if observed else "request_site",
            basis="runtime" if observed else "static_flow",
            execution="observed" if observed else "unverified",
            security_impact="not_assessed", limitations=limits,
        )
    if value_type == "request_site_candidate":
        limits = ("request_target_unresolved", "runtime_execution_unverified")
        if metadata.get("evidence_basis") == "conditional_table_projection":
            limits += ("conditional_projection_unverified",)
        return FindingMeaning(
            kind="request_site", basis="syntax", execution="unverified",
            security_impact="not_assessed",
            limitations=limits,
        )
    if finding.category == Category.ENDPOINT and value_type == "client_route":
        return FindingMeaning(
            kind="route_definition", basis="syntax", execution="not_applicable",
            security_impact="not_assessed", limitations=("runtime_route_availability_unverified",),
        )
    if finding.category == Category.ENDPOINT and value_type in GRAPHQL_DOCUMENT_VALUE_TYPES:
        # The document parsed from syntax; whether and where it is sent is not established.
        return FindingMeaning(
            kind="string_clue", basis="syntax", execution="not_applicable",
            security_impact="not_assessed",
        )
    if value_type == "taint_flow":
        return FindingMeaning(
            kind="data_flow", basis="static_flow", execution="unverified",
            security_impact="unverified",
            limitations=("runtime_execution_unverified", "exploitability_unverified"),
        )
    if finding.category == Category.SECRET:
        contexts = metadata.get("source_context")
        roles: set[CredentialRole] = set()
        conditional = False
        if type(contexts) is list:
            for context in contexts[:16]:
                if type(context) is not dict or context.get("basis") not in {"syntax", "conditional_table_projection"}:
                    continue
                role = context.get("role")
                if type(role) is str and role in {"csrf", "session", "authentication", "password", "api_key", "private_key"}:
                    roles.add(cast(CredentialRole, role))
                    conditional |= context.get("basis") == "conditional_table_projection"
        return FindingMeaning(
            kind="credential_candidate", basis="syntax" if finding.evidence.ast_node_type else "text",
            execution="not_applicable", security_impact="unverified",
            source_context_roles=tuple(sorted(roles)),
            source_context_basis="conditional_table_projection" if conditional else "syntax" if roles else "none",
            limitations=("credential_validity_unverified", "exploitability_unverified") + (("conditional_projection_unverified",) if conditional else ()),
        )
    if value_type in {"source_map_reference", "source_name_reference"}:
        return FindingMeaning(
            kind="resource_reference", basis="text", execution="not_applicable",
            security_impact="not_assessed", limitations=("resource_availability_unverified",),
        )
    if value_type in {
        "dynamic_import", "static_import", "chunk_import", "webpack_chunk", "webpack_chunk_map",
        "chunk_module", "webpack_named_chunk", "react_lazy", "loadable_import", "lazy_component",
        "nextjs_page", "webpack_require_ensure",
    }:
        return FindingMeaning(
            kind="module_reference", basis="text" if finding.rule_id == "chunk-analyzer" else "syntax", execution="unverified",
            security_impact="not_assessed", limitations=("runtime_execution_unverified",),
        )
    if finding.category in {Category.CONFIG, Category.FLAG}:
        return FindingMeaning(
            kind="configuration", basis="syntax" if finding.evidence.ast_node_type else "text",
            execution="not_applicable", security_impact="not_assessed",
        )
    if finding.category in {Category.SINK, Category.UPLOAD} or value_type in {
        "debug_logging", "debugger_statement", "graphql_operation", "ws_message",
        "vite_map_deps", "vite_preload", "webpack_chunk_loader",
    }:
        return FindingMeaning(
            kind="code_usage", basis="text" if finding.rule_id == "chunk-analyzer" else "syntax", execution="unverified",
            security_impact="unverified" if finding.category == Category.SINK else "not_assessed",
            limitations=("runtime_execution_unverified",),
        )
    if is_fuzzable_path_finding(finding) or finding.category in {Category.DOMAIN, Category.DEBUG} or value_type == "webpack_public_path":
        return FindingMeaning(
            kind="string_clue", basis="text", execution="not_applicable",
            security_impact="not_assessed",
        )
    return FindingMeaning(
        kind="unclassified", basis="unknown", execution="unverified",
        security_impact="not_assessed", limitations=("semantic_classification_unavailable",),
    )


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


def replayable_http_request_reconstruction(
    finding: Finding,
) -> dict[str, Any] | None:
    """Return the structured request reconstruction only for a replayable HTTP finding.

    `metadata.request_reconstruction` (F02-9, version 1) follows the request contract: a
    finding whose contract is not replayable carries no reconstruction either.
    """
    if replayable_http_request_contract(finding) is None:
        return None
    reconstruction = dict.get(finding.metadata, "request_reconstruction")
    if type(reconstruction) is not dict or reconstruction.get("version") != 1:
        return None
    return reconstruction


def is_websocket_endpoint_finding(finding: Finding) -> bool:
    """Return whether a finding represents a WebSocket endpoint."""
    return _is_endpoint_with_type(finding, WEBSOCKET_ENDPOINT_VALUE_TYPES)


def is_network_request_finding(finding: Finding) -> bool:
    """Return whether a finding represents an HTTP or WebSocket network request."""
    return not is_decoded_string_clue(finding.metadata) and _is_endpoint_with_type(
        finding, NETWORK_REQUEST_VALUE_TYPES,
    )


def is_fuzzable_path_finding(finding: Finding) -> bool:
    """Return whether a finding contributes an HTTP or client-route path inventory."""
    return not is_decoded_string_clue(finding.metadata) and _is_endpoint_with_type(
        finding, FUZZABLE_PATH_VALUE_TYPES,
    )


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
    "HTTP_LOCATION_CLUE_VALUE_TYPES",
    "NETWORK_REQUEST_VALUE_TYPES",
    "REPLAYABLE_HTTP_VALUE_TYPES",
    "ROUTE_INVENTORY_INCOMPLETE_CODES",
    "ROUTE_INVENTORY_VALUE_TYPES",
    "SEMANTIC_OCCURRENCE_CLASSIFICATION_BUDGET_EXHAUSTED_CODE",
    "WEBSOCKET_ENDPOINT_VALUE_TYPES",
    "is_fuzzable_path_finding",
    "is_http_location_finding",
    "finding_meaning",
    "is_network_request_finding",
    "is_replayable_http_finding",
    "is_route_inventory_finding",
    "is_semantic_occurrence_incomplete_candidate",
    "is_websocket_endpoint_finding",
    "project_route_incomplete_details",
    "project_semantic_occurrence_incomplete_details",
    "replayable_http_request_contract",
    "replayable_http_request_reconstruction",
]
