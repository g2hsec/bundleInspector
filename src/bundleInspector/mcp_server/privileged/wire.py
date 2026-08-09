"""Typed FastMCP wire projection for the privileged evidence server.

The passive and collaboration services intentionally return focused DTOs. This module is the single
transport boundary that wraps those DTOs in the normative success/error envelopes while preserving
MCP ``isError`` semantics and equivalent canonical JSON text.

It imports the optional ``mcp`` dependency and must therefore be imported only after the privileged
server has confirmed that MCP support is installed.
"""

from __future__ import annotations

import copy
import secrets
from collections.abc import Mapping, Sequence
from functools import lru_cache
from typing import Annotated, Any, Literal, TypeAlias

import jsonschema
from mcp.types import CallToolResult, TextContent
from pydantic import BaseModel, Field, RootModel, StrictBool, ValidationError

from bundleInspector.core.source_limits import SOURCE_DISCLOSURE_CANDIDATES_MAX
from bundleInspector.mcp_server.contract.analysis import (
    AnalysisCompletenessView,
    AnalysisManifest,
    AuthorizedAnalysisPage,
    FindingContext,
    FindingQuery,
    FindingQueryPage,
    FindingSortKey,
)
from bundleInspector.mcp_server.contract.base import ContractModel, StrictNonNegativeInt
from bundleInspector.mcp_server.contract.canonical import (
    CanonicalizationError,
    canonical_json_text,
)
from bundleInspector.mcp_server.contract.capabilities import CapabilityDocument
from bundleInspector.mcp_server.contract.collaboration import (
    CollaborationManifest,
    EvidenceAppendResult,
    ExternalObservationInput,
    FeedbackAppendResult,
    FeedbackAssessmentInput,
    FeedbackOverlayPage,
    ValidationEvidencePage,
    ValidationHandoff,
)
from bundleInspector.mcp_server.contract.envelopes import (
    AnalysisSubject,
    AvailabilityState,
    CapabilityTier,
    Completeness,
    CompletenessComponent,
    ErrorCode,
    ErrorDetail,
    ErrorEnvelope,
    ReasonCode,
    ResourceLink,
    SuccessEnvelope,
    TotalItemsKnown,
    TotalItemsUnknown,
    Truncation,
)
from bundleInspector.mcp_server.contract.flow import FlowPathView
from bundleInspector.mcp_server.contract.limits import (
    PRIVILEGED_CANONICAL_DATA_TARGET_BYTES,
    PRIVILEGED_UNDERFILLED_PAGE_MIN_BYTES,
)
from bundleInspector.mcp_server.contract.neighborhood import CorrelationNeighborhoodView
from bundleInspector.mcp_server.contract.provenance import ProvenanceView
from bundleInspector.mcp_server.contract.request_contract import RequestContractView
from bundleInspector.mcp_server.contract.source import (
    DEFAULT_DISCLOSURE_BUDGET_CAP_BYTES,
    CancelPlanView,
    DisclosurePlanView,
    SourceSlice,
)
from bundleInspector.mcp_server.privileged.collaboration_service import (
    CollaborationCursorError,
    CollaborationOutputBudgetExceeded,
    CollaborationServiceUnavailable,
)
from bundleInspector.mcp_server.privileged.disclosure import disclosure_budget
from bundleInspector.mcp_server.privileged.projector import (
    PrivilegedCursorError,
    PrivilegedProjectionError,
)
from bundleInspector.mcp_server.privileged.redact import strip_local_paths
from bundleInspector.mcp_server.privileged.service import (
    AuditError,
    ContextUnavailable,
    PassiveResourceUnavailable,
    RevisionConflict,
)
from bundleInspector.reporter.redaction import redact_text

__all__ = [
    "AuthorizedAnalysesData",
    "PrivilegedToolResult",
    "PrivilegedWireEnvelope",
    "ServiceOutputError",
    "WireRequestContext",
    "capability_denied_result",
    "cursor_invalid_result",
    "error_result",
    "success_result",
    "tool_output_schema",
]


AuthorizedAnalysesData: TypeAlias = AuthorizedAnalysisPage
CompletenessStatus: TypeAlias = Literal[
    "complete",
    "partial",
    "failed",
    "cancelled",
    "unknown",
    "not_applicable",
]


class ServiceOutputError(RuntimeError):
    """A service returned data outside its registered privileged-tool contract."""


class WireRequestContext(ContractModel):
    """Closed transport-only request facts used to verify a service response."""

    limit: StrictNonNegativeInt | None = None
    cursor_present: StrictBool | None = None
    collaboration_enabled: StrictBool | None = None
    dashboard_analysis_ref: str | None = None
    finding_id: str | None = None
    finding_query: FindingQuery | None = None
    candidate_anchor_refs: tuple[str, ...] | None = Field(
        default=None,
        max_length=SOURCE_DISCLOSURE_CANDIDATES_MAX,
    )
    disclosure_plan_id: str | None = None
    item_id: str | None = None
    subject_refs: tuple[str, ...] | None = Field(default=None, max_length=20)
    seed_refs: tuple[str, ...] | None = Field(default=None, max_length=20)
    allowed_edge_types: tuple[str, ...] | None = None
    max_hops: StrictNonNegativeInt | None = None
    max_nodes: StrictNonNegativeInt | None = None
    max_edges: StrictNonNegativeInt | None = None
    field_selector: tuple[str, ...] | None = Field(default=None, max_length=200)
    direction: str | None = None
    max_steps: StrictNonNegativeInt | None = None
    finding_refs: tuple[str, ...] | None = Field(default=None, max_length=20)
    observation_requirements: tuple[str, ...] | None = Field(default=None, max_length=8)
    ttl_seconds: StrictNonNegativeInt | None = None
    observations: tuple[ExternalObservationInput, ...] | None = Field(
        default=None,
        max_length=100,
    )
    assessment: FeedbackAssessmentInput | None = None
    handoff_id: str | None = None
    include_superseded: StrictBool | None = None


WirePayload = Annotated[
    SuccessEnvelope | ErrorEnvelope,
    Field(discriminator="schema_version"),
]


class PrivilegedWireEnvelope(RootModel[WirePayload]):
    """Closed success/error output schema advertised by every privileged tool."""


PrivilegedToolResult: TypeAlias = Annotated[CallToolResult, PrivilegedWireEnvelope]

_OUTPUT_MODELS: Mapping[str, type[BaseModel]] = {
    "get_capabilities": CapabilityDocument,
    "list_authorized_analyses": AuthorizedAnalysesData,
    "get_analysis_manifest": AnalysisManifest,
    "query_findings": FindingQueryPage,
    "get_finding_context": FindingContext,
    "get_completeness": AnalysisCompletenessView,
    "plan_source_disclosure": DisclosurePlanView,
    "get_source_slice": SourceSlice,
    "cancel_source_disclosure_plan": CancelPlanView,
    "get_provenance": ProvenanceView,
    "get_correlation_neighborhood": CorrelationNeighborhoodView,
    "get_request_contract": RequestContractView,
    "get_flow_path": FlowPathView,
    "create_validation_handoff": ValidationHandoff,
    "get_collaboration_manifest": CollaborationManifest,
    "append_validation_evidence": EvidenceAppendResult,
    "query_validation_evidence": ValidationEvidencePage,
    "append_feedback_assessment": FeedbackAppendResult,
    "get_feedback_overlay": FeedbackOverlayPage,
}
_ANALYSIS_TARGET_TOOLS = frozenset(_OUTPUT_MODELS) - {
    "get_capabilities",
    "list_authorized_analyses",
}
_OUTPUT_STRING_MAX = 65_536
_OUTPUT_ARRAY_MAX = 1_000
_OUTPUT_MAP_MAX = 256
_MAX_DATA_PAYLOAD_BYTES = 128 * 1024
_MAX_HOST_VISIBLE_RESULT_BYTES = 256 * 1024
_JSON_SAFE_INTEGER_MAX = (1 << 53) - 1
_SEVERITY_SORT_RANK = {
    "critical": 0,
    "high": 1,
    "medium": 2,
    "low": 3,
    "info": 4,
}
_CONFIDENCE_SORT_RANK = {"high": 0, "medium": 1, "low": 2}
_PROVENANCE_KIND_SORT_RANK = {
    "collector": 0,
    "parser": 1,
    "sourcemap": 2,
    "load_context": 3,
}
_RECOVERABLE_PAGE_TOOLS = frozenset(
    {
        "list_authorized_analyses",
        "query_findings",
        "get_completeness",
        "get_provenance",
        "get_correlation_neighborhood",
        "get_request_contract",
        "get_flow_path",
        "get_collaboration_manifest",
        "query_validation_evidence",
        "get_feedback_overlay",
    }
)
_BYTE_PREFIX_PAGE_TOOLS = frozenset(
    {
        "query_findings",
        "get_completeness",
        "get_provenance",
        "get_correlation_neighborhood",
        "get_request_contract",
        "get_collaboration_manifest",
        "query_validation_evidence",
        "get_feedback_overlay",
    }
)
_MANIFEST_FEATURES = frozenset(
    {
        "runtime_observation",
        "source_slice",
        "request_contract",
        "flow_path",
        "correlations",
        "provenance",
        "completeness",
        "external_validation",
    }
)
_FINDING_CONTEXT_COMPONENTS = frozenset(
    {
        "source_slice",
        "request_contract",
        "flow_path",
        "provenance",
        "completeness",
        "correlations",
        "validation",
    }
)


def _bound_output_schema(node: object) -> None:
    if isinstance(node, list):
        for item in node:
            _bound_output_schema(item)
        return
    if not isinstance(node, dict):
        return

    node_type = node.get("type")
    if node_type == "object" or "properties" in node or "additionalProperties" in node:
        additional = node.get("additionalProperties")
        if additional is True:
            raise ServiceOutputError("open output object is not allowed")
        if additional is None:
            node["additionalProperties"] = False
        elif isinstance(additional, dict):
            node.setdefault("maxProperties", _OUTPUT_MAP_MAX)
            node.setdefault("propertyNames", {"type": "string", "maxLength": 256})
        node.setdefault("maxProperties", _OUTPUT_MAP_MAX)
    elif node_type == "string":
        if "maxLength" not in node:
            values = node.get("enum")
            constant = node.get("const")
            if isinstance(values, list) and all(isinstance(value, str) for value in values):
                node["maxLength"] = max((len(value) for value in values), default=0)
            elif isinstance(constant, str):
                node["maxLength"] = len(constant)
            else:
                node["maxLength"] = _OUTPUT_STRING_MAX
    elif node_type == "array":
        node.setdefault("maxItems", _OUTPUT_ARRAY_MAX)
    elif node_type in {"integer", "number"}:
        node.setdefault("maximum", _JSON_SAFE_INTEGER_MAX)

    for value in tuple(node.values()):
        _bound_output_schema(value)


@lru_cache(maxsize=len(_OUTPUT_MODELS))
def _data_contract(
    tool_name: str,
) -> tuple[dict[str, Any], jsonschema.Draft202012Validator]:
    model = _OUTPUT_MODELS.get(tool_name)
    if model is None:
        raise ServiceOutputError("unknown privileged tool output contract")
    schema = model.model_json_schema()
    _bound_output_schema(schema)
    try:
        jsonschema.Draft202012Validator.check_schema(schema)
    except jsonschema.SchemaError as exc:
        raise ServiceOutputError("tool data schema is invalid") from exc
    return schema, jsonschema.Draft202012Validator(schema)


@lru_cache(maxsize=len(_OUTPUT_MODELS))
def _output_contract(
    tool_name: str,
) -> tuple[dict[str, Any], jsonschema.Draft202012Validator]:
    model = _OUTPUT_MODELS.get(tool_name)
    if model is None:
        raise ServiceOutputError("unknown privileged tool output contract")
    schema = PrivilegedWireEnvelope.model_json_schema()
    definitions = schema.get("$defs")
    if not isinstance(definitions, dict):
        raise ServiceOutputError("wire output definitions are unavailable")
    success = definitions.get("SuccessEnvelope")
    error_detail = definitions.get("ErrorDetail")
    if not isinstance(success, dict) or not isinstance(error_detail, dict):
        raise ServiceOutputError("wire envelope definitions are unavailable")
    success_properties = success.get("properties")
    error_properties = error_detail.get("properties")
    if not isinstance(success_properties, dict) or not isinstance(error_properties, dict):
        raise ServiceOutputError("wire envelope properties are unavailable")

    data_schema = model.model_json_schema()
    data_definitions = data_schema.pop("$defs", {})
    if not isinstance(data_definitions, dict):
        raise ServiceOutputError("tool output definitions are invalid")
    for name, definition in data_definitions.items():
        prior = definitions.get(name)
        if prior is not None and prior != definition:
            raise ServiceOutputError("tool output definition conflicts with the envelope")
        definitions[name] = definition
    success_properties["data"] = data_schema
    error_properties["safe_details"] = {
        "type": "object",
        "additionalProperties": False,
        "maxProperties": 0,
    }

    _bound_output_schema(schema)
    try:
        jsonschema.Draft202012Validator.check_schema(schema)
    except jsonschema.SchemaError as exc:
        raise ServiceOutputError("tool output schema is invalid") from exc
    return schema, jsonschema.Draft202012Validator(schema)


def tool_output_schema(tool_name: str) -> dict[str, Any]:
    """Return the exact closed/bounded output schema advertised for one tool."""

    schema, _validator = _output_contract(tool_name)
    return copy.deepcopy(schema)


def _request_id() -> str:
    return f"req-{secrets.token_hex(16)}"


def _payload(
    tool_name: str,
    value: BaseModel | Mapping[str, Any],
) -> tuple[BaseModel, dict[str, Any]]:
    model = _OUTPUT_MODELS.get(tool_name)
    if model is None:
        raise ServiceOutputError("unknown privileged tool output contract")
    if isinstance(value, BaseModel):
        raw: object = value.model_dump(mode="json")
    elif isinstance(value, Mapping):
        raw = dict(value)
    else:
        raise ServiceOutputError("service output must be a model or mapping")
    _data_schema, data_validator = _data_contract(tool_name)
    try:
        data_validator.validate(raw)
    except jsonschema.ValidationError as exc:
        raise ServiceOutputError(
            "service output violates its registered data schema"
        ) from exc
    try:
        validated = model.model_validate(raw)
    except ValidationError as exc:
        raise ServiceOutputError("service output violates its registered contract") from exc
    payload = validated.model_dump(mode="json")
    try:
        payload_bytes = len(canonical_json_text(payload).encode("utf-8"))
    except CanonicalizationError as exc:
        raise ServiceOutputError("service output is not canonicalizable") from exc
    if payload_bytes > _MAX_DATA_PAYLOAD_BYTES:
        raise ServiceOutputError("service output exceeds the data payload byte limit")
    _require_redacted_output_strings(tool_name, payload)
    return validated, payload


def _require_redacted_output_strings(
    tool_name: str,
    payload: Mapping[str, Any],
) -> None:
    """Reject service strings that are not already privacy-boundary fixed points."""

    stack: list[tuple[tuple[str, ...], object]] = [((), payload)]
    while stack:
        path, value = stack.pop()
        if isinstance(value, str):
            _require_safe_output_string(
                value,
                allow_local_path=(
                    tool_name == "get_source_slice" and path == ("text",)
                ),
            )
            continue
        if isinstance(value, Mapping):
            for key, item in value.items():
                if not isinstance(key, str):
                    raise ServiceOutputError("service output contains a non-string object key")
                _require_safe_output_string(key, allow_local_path=False)
                stack.append((path + (key,), item))
            continue
        if isinstance(value, Sequence) and not isinstance(
            value,
            (bytes, bytearray),
        ):
            stack.extend(
                (path + (str(index),), item)
                for index, item in enumerate(value)
            )


def _require_safe_output_string(
    value: str,
    *,
    allow_local_path: bool,
) -> None:
    if redact_text(value, public=False, max_length=None) != value:
        raise ServiceOutputError("service output contains unredacted credential material")
    if not allow_local_path and strip_local_paths(value) != value:
        raise ServiceOutputError("service output contains a local resource path")


def _path(value: object, *parts: str) -> object | None:
    current = value
    for part in parts:
        if not isinstance(current, Mapping):
            return None
        current = current.get(part)
    return current


def _text(value: object, *parts: str) -> str | None:
    candidate = _path(value, *parts)
    return candidate if isinstance(candidate, str) else None


def _integer(value: object, *parts: str) -> int | None:
    candidate = _path(value, *parts)
    if isinstance(candidate, bool) or not isinstance(candidate, int) or candidate < 0:
        return None
    return candidate


def _boolean(value: object, *parts: str) -> bool | None:
    candidate = _path(value, *parts)
    return candidate if isinstance(candidate, bool) else None


def _items(value: object, *parts: str) -> Sequence[object]:
    candidate = _path(value, *parts)
    if isinstance(candidate, Sequence) and not isinstance(candidate, (str, bytes, bytearray)):
        return candidate
    return ()


def _require_page_consistency(
    payload: Mapping[str, Any],
    *,
    collection: tuple[str, ...],
) -> None:
    returned = _integer(payload, "returned")
    total = _integer(payload, "total")
    truncated = _boolean(payload, "truncated")
    raw_cursor = _path(payload, "next_cursor")
    if (
        returned is None
        or total is None
        or truncated is None
        or returned != len(_items(payload, *collection))
        or returned > total
        or (raw_cursor is not None and not isinstance(raw_cursor, str))
        or truncated != (raw_cursor is not None)
    ):
        raise ServiceOutputError("service output page facts are inconsistent")


def _require_unique_text_field(
    rows: Sequence[object],
    *,
    field: str,
    message: str,
) -> None:
    values = tuple(_text(row, field) for row in rows)
    if any(value is None for value in values) or len(values) != len(set(values)):
        raise ServiceOutputError(message)


def _require_unique_optional_text_field(
    rows: Sequence[object],
    *,
    field: str,
    message: str,
) -> None:
    values: list[str] = []
    for row in rows:
        value = _path(row, field)
        if value is None:
            continue
        if not isinstance(value, str):
            raise ServiceOutputError(message)
        values.append(value)
    if len(values) != len(set(values)):
        raise ServiceOutputError(message)


def _require_sorted_unique_text_collection(
    payload: Mapping[str, Any],
    *,
    field: str,
    message: str,
) -> None:
    values = tuple(_items(payload, field))
    if any(not isinstance(value, str) for value in values):
        raise ServiceOutputError(message)
    text_values = tuple(value for value in values if isinstance(value, str))
    if len(text_values) != len(set(text_values)) or text_values != tuple(
        sorted(text_values)
    ):
        raise ServiceOutputError(message)


def _require_availability_rows(
    rows: Sequence[object],
    *,
    name_key: str,
    expected_names: frozenset[str] | None,
    require_sorted: bool,
    message: str,
) -> dict[str, Mapping[str, Any]]:
    normalized: dict[str, Mapping[str, Any]] = {}
    names: list[str] = []
    for row in rows:
        if not isinstance(row, Mapping):
            raise ServiceOutputError(message)
        name = _text(row, name_key)
        state = _availability(row.get("state"))
        reason = row.get("reason_code")
        if (
            name is None
            or state is None
            or name in normalized
            or (state is AvailabilityState.AVAILABLE and reason is not None)
            or (
                state is not AvailabilityState.AVAILABLE
                and (not isinstance(reason, str) or not reason)
            )
        ):
            raise ServiceOutputError(message)
        normalized[name] = row
        names.append(name)
    if expected_names is not None and frozenset(names) != expected_names:
        raise ServiceOutputError(message)
    if require_sorted and names != sorted(names):
        raise ServiceOutputError(message)
    return normalized


def _validate_manifest_registry(payload: Mapping[str, Any]) -> None:
    for field in (
        "parser_identities",
        "rule_identities",
        "correlator_identities",
    ):
        _require_sorted_unique_text_collection(
            payload,
            field=field,
            message="analysis manifest identities are not canonical",
        )
    _require_availability_rows(
        _items(payload, "feature_availability"),
        name_key="feature",
        expected_names=_MANIFEST_FEATURES,
        require_sorted=False,
        message="analysis manifest feature registry is inconsistent",
    )
    _require_availability_rows(
        _items(payload, "stage_completeness"),
        name_key="stage",
        expected_names=None,
        require_sorted=True,
        message="analysis manifest stage registry is inconsistent",
    )


def _validate_finding_context_registry(payload: Mapping[str, Any]) -> None:
    links = _require_availability_rows(
        _items(payload, "links"),
        name_key="component",
        expected_names=_FINDING_CONTEXT_COMPONENTS,
        require_sorted=False,
        message="finding context component registry is inconsistent",
    )
    for component, row in links.items():
        state = _availability(row.get("state"))
        anchor = row.get("anchor")
        if component == "source_slice":
            if (
                state is AvailabilityState.AVAILABLE
                and (not isinstance(anchor, str) or not anchor)
            ) or (
                state is not AvailabilityState.AVAILABLE
                and anchor is not None
            ):
                raise ServiceOutputError("source availability and anchor are inconsistent")
        elif anchor is not None:
            raise ServiceOutputError("only an available source link may carry an anchor")


def _validate_evidence_page(payload: Mapping[str, Any]) -> None:
    events = _items(payload, "events")
    _require_unique_text_field(
        events,
        field="event_id",
        message="evidence page contains duplicate event identities",
    )
    _require_unique_text_field(
        events,
        field="event_digest",
        message="evidence page contains duplicate event digests",
    )
    producer_identities: list[tuple[str, str]] = []
    head_sequence = _integer(payload, "evidence_head", "sequence")
    head_revision = _text(payload, "evidence_head", "revision")
    if head_sequence is None or head_revision is None:
        raise ServiceOutputError("evidence page lacks its authoritative head")

    positions: list[tuple[int, int]] = []
    transition_revisions: dict[int, tuple[str, str]] = {}
    for event in events:
        sequence = _integer(event, "head_sequence")
        ordinal = _integer(event, "ordinal")
        parent_revision = _text(event, "parent_evidence_revision")
        evidence_revision = _text(event, "evidence_revision")
        handoff_id = _text(event, "handoff_id")
        producer_ref = _text(event, "producer_observation_ref")
        if (
            sequence is None
            or sequence == 0
            or sequence > head_sequence
            or ordinal is None
            or parent_revision is None
            or evidence_revision is None
            or handoff_id is None
            or producer_ref is None
        ):
            raise ServiceOutputError("evidence page contains invalid lineage facts")
        producer_identities.append((handoff_id, producer_ref))
        position = (sequence, ordinal)
        positions.append(position)
        transition = (parent_revision, evidence_revision)
        prior_transition = transition_revisions.setdefault(sequence, transition)
        if prior_transition != transition:
            raise ServiceOutputError("evidence transition lineage is inconsistent")
        if sequence == head_sequence and evidence_revision != head_revision:
            raise ServiceOutputError("evidence event does not bind its pinned head")

    if len(positions) != len(set(positions)):
        raise ServiceOutputError("evidence page contains duplicate journal positions")
    if len(producer_identities) != len(set(producer_identities)):
        raise ServiceOutputError("evidence page contains duplicate producer identities")
    if positions != sorted(positions):
        raise ServiceOutputError("evidence page is not in journal order")
    for previous, current in zip(positions, positions[1:], strict=False):
        if current[0] == previous[0] + 1:
            previous_revision = transition_revisions[previous[0]][1]
            current_parent = transition_revisions[current[0]][0]
            if previous_revision != current_parent:
                raise ServiceOutputError("evidence transition lineage is discontinuous")


def _validate_feedback_page(payload: Mapping[str, Any]) -> None:
    events = _items(payload, "events")
    _require_unique_text_field(
        events,
        field="feedback_id",
        message="feedback page contains duplicate event identities",
    )
    _require_unique_text_field(
        events,
        field="feedback_digest",
        message="feedback page contains duplicate event digests",
    )
    head_sequence = _integer(payload, "evidence_head", "sequence")
    head_revision = _text(payload, "evidence_head", "revision")
    if head_sequence is None or head_revision is None:
        raise ServiceOutputError("feedback page lacks its authoritative head")

    sequences: list[int] = []
    revisions: dict[int, tuple[str, str]] = {}
    for event in events:
        sequence = _integer(event, "head_sequence")
        parent_revision = _text(event, "parent_evidence_revision")
        evidence_revision = _text(event, "evidence_revision")
        if (
            sequence is None
            or sequence == 0
            or sequence > head_sequence
            or parent_revision is None
            or evidence_revision is None
        ):
            raise ServiceOutputError("feedback page contains invalid lineage facts")
        sequences.append(sequence)
        revisions[sequence] = (parent_revision, evidence_revision)
        if sequence == head_sequence and evidence_revision != head_revision:
            raise ServiceOutputError("feedback event does not bind its pinned head")

    if any(
        current <= previous
        for previous, current in zip(sequences, sequences[1:], strict=False)
    ):
        raise ServiceOutputError("feedback page is not in journal order")
    for previous, current in zip(sequences, sequences[1:], strict=False):
        if current == previous + 1 and revisions[previous][1] != revisions[current][0]:
            raise ServiceOutputError("feedback transition lineage is discontinuous")


def _require_finding_triage_consistency(summary: object) -> None:
    confirmed = _boolean(summary, "confirmed")
    is_noise = _boolean(summary, "is_noise")
    if confirmed is None or is_noise is None:
        raise ServiceOutputError("finding output lacks canonical triage facts")
    if confirmed and is_noise:
        raise ServiceOutputError("confirmed finding output cannot be noise")


def _validate_output_facts(tool_name: str, payload: Mapping[str, Any]) -> None:
    if tool_name == "list_authorized_analyses":
        analyses = _items(payload, "analyses")
        _require_page_consistency(payload, collection=("analyses",))
        _require_unique_text_field(
            analyses,
            field="analysis_id",
            message="analysis page contains duplicate identities",
        )
        _require_unique_optional_text_field(
            analyses,
            field="dashboard_analysis_ref",
            message="analysis page contains duplicate dashboard identities",
        )
        return

    if tool_name == "get_analysis_manifest":
        _validate_manifest_registry(payload)

    page_collections = {
        "query_findings": ("findings",),
        "get_completeness": ("issues",),
        "get_provenance": ("records",),
        "query_validation_evidence": ("events",),
        "get_feedback_overlay": ("events",),
        "get_collaboration_manifest": ("handoffs",),
    }
    collection = page_collections.get(tool_name)
    if collection is not None:
        _require_page_consistency(payload, collection=collection)

    if tool_name == "query_findings":
        findings = _items(payload, "findings")
        _require_unique_text_field(
            findings,
            field="finding_id",
            message="finding page contains duplicate identities",
        )
        _require_unique_optional_text_field(
            findings,
            field="dashboard_finding_ref",
            message="finding page contains duplicate dashboard identities",
        )
        for finding in findings:
            _require_finding_triage_consistency(finding)
    elif tool_name == "get_finding_context":
        _require_finding_triage_consistency(_path(payload, "summary"))
        _validate_finding_context_registry(payload)
    elif tool_name == "get_completeness":
        legacy = _boolean(payload, "issues_truncated")
        if legacy is not None and legacy is not _boolean(payload, "truncated"):
            raise ServiceOutputError("completeness truncation facts are inconsistent")
    elif tool_name == "get_correlation_neighborhood":
        nodes = _items(payload, "nodes")
        edges = _items(payload, "edges")
        node_count = _integer(payload, "node_count")
        edge_count = _integer(payload, "edge_count")
        returned = _integer(payload, "returned")
        total = _integer(payload, "total")
        truncated = _boolean(payload, "truncated")
        cursor = _path(payload, "next_cursor")
        if (
            node_count is None
            or edge_count is None
            or node_count != len(nodes)
            or edge_count != len(edges)
            or returned is None
            or returned != node_count + edge_count
            or total is None
            or returned > total
            or truncated is None
            or (cursor is not None and not isinstance(cursor, str))
            or truncated != (cursor is not None)
        ):
            raise ServiceOutputError("graph page facts are inconsistent")
        _require_unique_text_field(
            nodes,
            field="finding_ref",
            message="graph page contains duplicate node identities",
        )
        _require_unique_text_field(
            edges,
            field="edge_id",
            message="graph page contains duplicate edge identities",
        )
    elif tool_name == "get_request_contract":
        returned = _integer(payload, "returned")
        total = _integer(payload, "total")
        truncated = _boolean(payload, "truncated")
        cursor = _path(payload, "next_cursor")
        actual = (
            len(_items(payload, "headers"))
            + len(_items(payload, "query_params"))
            + len(_items(payload, "body", "fields"))
            + len(_items(payload, "notes"))
        )
        if (
            returned is None
            or total is None
            or returned != actual
            or returned > total
            or truncated is None
            or (cursor is not None and not isinstance(cursor, str))
            or truncated != (cursor is not None)
        ):
            raise ServiceOutputError("request-contract page facts are inconsistent")
    elif tool_name == "get_flow_path":
        steps = _items(payload, "steps")
        step_count = _integer(payload, "step_count")
        returned = _integer(payload, "returned")
        total = _integer(payload, "total")
        truncated = _boolean(payload, "truncated")
        cursor = _path(payload, "next_cursor")
        if (
            step_count is None
            or returned is None
            or total is None
            or step_count != len(steps)
            or returned != step_count
            or returned > total
            or truncated is None
            or (cursor is not None and not isinstance(cursor, str))
            or truncated != (cursor is not None)
        ):
            raise ServiceOutputError("flow page facts are inconsistent")
        orders = tuple(_integer(step, "order") for step in steps)
        if any(order is None for order in orders):
            raise ServiceOutputError("flow page contains an invalid step order")
        if orders:
            first = orders[0]
            assert first is not None
            expected = tuple(range(first, first + len(orders)))
            if orders != expected or expected[-1] >= total:
                raise ServiceOutputError(
                    "flow page step order is not strictly consecutive"
                )
    elif tool_name == "get_provenance":
        record_keys: list[tuple[str, int]] = []
        for record in _items(payload, "records"):
            asset_ref = _text(record, "asset_ref")
            kind = _text(record, "kind")
            rank = _PROVENANCE_KIND_SORT_RANK.get(kind) if kind is not None else None
            if asset_ref is None or rank is None:
                raise ServiceOutputError("provenance page contains an invalid record key")
            record_keys.append((asset_ref, rank))
        if len(record_keys) != len(set(record_keys)):
            raise ServiceOutputError("provenance page contains duplicate record identities")
        if record_keys != sorted(record_keys):
            raise ServiceOutputError("provenance page is not deterministically ordered")
    elif tool_name == "get_collaboration_manifest":
        handoffs = _items(payload, "handoffs")
        _require_unique_text_field(
            handoffs,
            field="handoff_id",
            message="collaboration manifest contains duplicate handoff identities",
        )
        _require_unique_text_field(
            handoffs,
            field="handoff_digest",
            message="collaboration manifest contains duplicate handoff digests",
        )
        for handoff in handoffs:
            subjects = tuple(_items(handoff, "subject_refs"))
            issued_at = _integer(handoff, "issued_at")
            expires_at = _integer(handoff, "expires_at")
            if (
                any(not isinstance(subject, str) for subject in subjects)
                or len(subjects) != len(set(subjects))
                or issued_at is None
                or expires_at is None
                or issued_at >= expires_at
            ):
                raise ServiceOutputError(
                    "collaboration manifest contains invalid subject or lifetime facts"
                )
    elif tool_name == "query_validation_evidence":
        _validate_evidence_page(payload)
    elif tool_name == "get_feedback_overlay":
        _validate_feedback_page(payload)


_CONTEXT_FIELDS: Mapping[str, frozenset[str]] = {
    "get_capabilities": frozenset(),
    "list_authorized_analyses": frozenset(
        {"limit", "dashboard_analysis_ref", "cursor_present"}
    ),
    "get_analysis_manifest": frozenset({"collaboration_enabled"}),
    "query_findings": frozenset({"finding_query", "limit", "cursor_present"}),
    "get_finding_context": frozenset({"finding_id", "collaboration_enabled"}),
    "get_completeness": frozenset({"limit", "cursor_present"}),
    "plan_source_disclosure": frozenset({"candidate_anchor_refs"}),
    "get_source_slice": frozenset({"disclosure_plan_id", "item_id"}),
    "cancel_source_disclosure_plan": frozenset({"disclosure_plan_id"}),
    "get_provenance": frozenset({"subject_refs", "limit", "cursor_present"}),
    "get_correlation_neighborhood": frozenset(
        {
            "seed_refs",
            "allowed_edge_types",
            "max_hops",
            "max_nodes",
            "max_edges",
            "cursor_present",
        }
    ),
    "get_request_contract": frozenset(
        {"finding_id", "field_selector", "limit", "cursor_present"}
    ),
    "get_flow_path": frozenset(
        {"finding_id", "direction", "max_steps", "cursor_present"}
    ),
    "create_validation_handoff": frozenset(
        {"finding_refs", "observation_requirements", "ttl_seconds"}
    ),
    "get_collaboration_manifest": frozenset({"limit", "cursor_present"}),
    "append_validation_evidence": frozenset({"observations"}),
    "query_validation_evidence": frozenset(
        {"handoff_id", "subject_refs", "limit", "cursor_present"}
    ),
    "append_feedback_assessment": frozenset({"assessment"}),
    "get_feedback_overlay": frozenset(
        {
            "handoff_id",
            "subject_refs",
            "include_superseded",
            "limit",
            "cursor_present",
        }
    ),
}


def _require_equal(value: object, expected: object, message: str) -> None:
    if value != expected:
        raise ServiceOutputError(message)


def _validate_finding_query(
    query: FindingQuery,
    payload: Mapping[str, Any],
) -> None:
    rows = _items(payload, "findings")
    for row in rows:
        if not isinstance(row, Mapping):
            raise ServiceOutputError("finding output is invalid")
        for field in ("category", "severity", "confidence", "risk_tier", "value_type"):
            expected = getattr(query, field)
            if expected is not None and row.get(field) != expected:
                raise ServiceOutputError("finding output does not match its filter")
        if query.tag is not None and query.tag not in _items(row, "tags"):
            raise ServiceOutputError("finding output does not match its tag filter")
        for field in ("is_noise", "confirmed", "likely_false_positive"):
            expected = getattr(query, field)
            if expected is not None and row.get(field) is not expected:
                raise ServiceOutputError("finding output does not match its boolean filter")
        if (
            query.dashboard_finding_ref is not None
            and row.get("dashboard_finding_ref") != query.dashboard_finding_ref
        ):
            raise ServiceOutputError("finding output does not match its dashboard selector")
        if query.literal is not None:
            title = row.get("title")
            if not isinstance(title, str) or query.literal.casefold() not in title.casefold():
                raise ServiceOutputError("finding output does not match its literal filter")
    sort_keys = tuple(_finding_sort_key(row, query.sort) for row in rows)
    if sort_keys != tuple(sorted(sort_keys)):
        raise ServiceOutputError("finding output does not match its requested sort")


def _finding_sort_key(
    row: object,
    sort: FindingSortKey,
) -> tuple[object, ...]:
    if not isinstance(row, Mapping):
        raise ServiceOutputError("finding output is invalid")
    finding_id = row.get("finding_id")
    if not isinstance(finding_id, str):
        raise ServiceOutputError("finding output lacks a stable sort key")
    if sort is FindingSortKey.FINDING_ID:
        return (finding_id,)
    risk_score = row.get("risk_score_permille")
    severity = row.get("severity")
    confidence = row.get("confidence")
    is_noise = row.get("is_noise")
    confirmed = row.get("confirmed")
    if (
        isinstance(risk_score, bool)
        or not isinstance(risk_score, int)
        or not isinstance(severity, str)
        or not isinstance(confidence, str)
        or not isinstance(is_noise, bool)
        or not isinstance(confirmed, bool)
    ):
        raise ServiceOutputError("finding output lacks authoritative sort facts")
    noise_key = 1 if is_noise else 0
    confirmed_key = 0 if confirmed else 1
    severity_key = _SEVERITY_SORT_RANK.get(severity, 99)
    confidence_key = _CONFIDENCE_SORT_RANK.get(confidence, 99)
    risk_key = -risk_score
    if sort is FindingSortKey.CONFIDENCE:
        return (
            noise_key,
            confirmed_key,
            confidence_key,
            severity_key,
            risk_key,
            finding_id,
        )
    if sort is FindingSortKey.RISK:
        return (
            noise_key,
            confirmed_key,
            risk_key,
            severity_key,
            confidence_key,
            finding_id,
        )
    return (
        noise_key,
        confirmed_key,
        severity_key,
        confidence_key,
        risk_key,
        finding_id,
    )


def _validate_observation_bindings(
    observations: tuple[ExternalObservationInput, ...],
    payload: Mapping[str, Any],
) -> None:
    events = _items(payload, "events")
    if len(events) != len(observations):
        raise ServiceOutputError("evidence output count does not match its request")
    for requested, event in zip(observations, events, strict=True):
        if not isinstance(event, Mapping):
            raise ServiceOutputError("evidence output is invalid")
        requested_fields = requested.model_dump(mode="json")
        for name, expected in requested_fields.items():
            if name in {
                "producer_observation_ref",
                "request_revision",
                "response_revision",
            }:
                continue
            _require_equal(
                event.get(name),
                expected,
                "evidence output does not match its request",
            )
        for name, role in (
            ("producer_observation_ref", "producer"),
            ("request_revision", "request"),
            ("response_revision", "response"),
        ):
            expected = requested_fields[name]
            projected = event.get(name)
            if expected is None:
                if projected is not None:
                    raise ServiceOutputError(
                        "evidence output reference nullability does not match its request"
                    )
                continue
            prefix = f"collab-{role}-"
            if (
                not isinstance(projected, str)
                or not projected.startswith(prefix)
                or len(projected) != len(prefix) + 32
                or any(character not in "0123456789abcdef" for character in projected[len(prefix) :])
                or secrets.compare_digest(projected, expected)
            ):
                raise ServiceOutputError(
                    "evidence output reference projection is invalid"
                )


def _validate_initial_page_capacity(
    tool_name: str,
    payload: Mapping[str, Any],
    context: WireRequestContext,
) -> None:
    if tool_name not in _RECOVERABLE_PAGE_TOOLS:
        return
    if context.cursor_present is None:
        raise ServiceOutputError("page request lacks cursor-presence context")
    returned = _integer(payload, "returned")
    total = _integer(payload, "total")
    truncated = _boolean(payload, "truncated")
    if returned is None or total is None or truncated is None:
        raise ServiceOutputError("service output page facts are inconsistent")

    byte_limited_underfill = False
    if tool_name in _BYTE_PREFIX_PAGE_TOOLS and truncated and returned > 0:
        next_cursor = _text(payload, "next_cursor")
        payload_bytes = len(canonical_json_text(payload).encode("utf-8"))
        byte_limited_underfill = (
            next_cursor is not None
            and PRIVILEGED_UNDERFILLED_PAGE_MIN_BYTES
            <= payload_bytes
            <= PRIVILEGED_CANONICAL_DATA_TARGET_BYTES
        )

    if (
        not context.cursor_present
        and tool_name == "get_flow_path"
        and returned > 0
    ):
        steps = _items(payload, "steps")
        if not steps or _integer(steps[0], "order") != 0:
            raise ServiceOutputError(
                "initial flow page omits the ordered path prefix"
            )

    if tool_name == "get_correlation_neighborhood":
        node_count = _integer(payload, "node_count")
        edge_count = _integer(payload, "edge_count")
        if (
            node_count is None
            or edge_count is None
            or context.max_nodes is None
            or context.max_edges is None
            or node_count > context.max_nodes
            or edge_count > context.max_edges
            or (
                truncated
                and node_count != context.max_nodes
                and edge_count != context.max_edges
                and not byte_limited_underfill
            )
        ):
            raise ServiceOutputError(
                "graph page does not match its requested capacity"
            )
        if (
            not context.cursor_present
            and truncated is not (total > returned)
        ):
            raise ServiceOutputError(
                "initial graph page omits rows without a continuation"
            )
        return

    capacity = context.max_steps if tool_name == "get_flow_path" else context.limit
    if capacity is None:
        raise ServiceOutputError("page request lacks its capacity context")
    if truncated and returned != capacity and not byte_limited_underfill:
        raise ServiceOutputError(
            "truncated page does not fill its requested capacity"
        )
    if context.cursor_present:
        return
    has_more = total > returned
    expected_returned = min(total, capacity)
    if (
        (
            returned != expected_returned
            and not (
                byte_limited_underfill
                and returned < expected_returned
            )
        )
        or truncated is not has_more
    ):
        raise ServiceOutputError(
            "initial page does not match its requested capacity"
        )


def _require_collaboration_discoverability(
    row: object,
    *,
    name_key: str,
    expected_name: str,
    enabled: bool | None,
) -> None:
    if enabled is None or not isinstance(row, Mapping):
        raise ServiceOutputError("collaboration runtime context is missing")
    expected_reason = (
        "collaboration_evidence_not_collected"
        if enabled
        else "collaboration_tier_not_enabled"
    )
    if (
        _text(row, name_key) != expected_name
        or _availability(row.get("state")) is not AvailabilityState.NOT_COLLECTED
        or _text(row, "reason_code") != expected_reason
    ):
        raise ServiceOutputError(
            "collaboration availability does not match the enabled runtime"
        )


def _validate_request_context(
    tool_name: str,
    payload: Mapping[str, Any],
    context: WireRequestContext | None,
) -> None:
    allowed = _CONTEXT_FIELDS[tool_name]
    supplied = frozenset() if context is None else frozenset(context.model_fields_set)
    if supplied != allowed:
        raise ServiceOutputError("request context is invalid for this tool")
    if context is None:
        if allowed:
            raise ServiceOutputError("required request context is missing")
        return

    _validate_initial_page_capacity(tool_name, payload, context)

    limit = context.limit
    if limit is not None:
        page_returned = _integer(payload, "returned")
        if page_returned is not None and page_returned > limit and tool_name not in {
            "get_correlation_neighborhood"
        }:
            raise ServiceOutputError("service output exceeds its requested limit")

    if tool_name == "list_authorized_analyses":
        _require_equal(
            _path(payload, "dashboard_analysis_ref"),
            context.dashboard_analysis_ref,
            "analysis-list output does not match its dashboard selector",
        )
        if context.dashboard_analysis_ref is not None and any(
            not isinstance(item, Mapping)
            or item.get("dashboard_analysis_ref") != context.dashboard_analysis_ref
            for item in _items(payload, "analyses")
        ):
            raise ServiceOutputError("analysis output does not match its dashboard selector")
    elif tool_name == "get_analysis_manifest":
        external = next(
            (
                row
                for row in _items(payload, "feature_availability")
                if _text(row, "feature") == "external_validation"
            ),
            None,
        )
        _require_collaboration_discoverability(
            external,
            name_key="feature",
            expected_name="external_validation",
            enabled=context.collaboration_enabled,
        )
    elif tool_name == "query_findings":
        if context.finding_query is None:
            raise ServiceOutputError("finding query context is missing")
        _validate_finding_query(context.finding_query, payload)
    elif tool_name == "get_finding_context":
        _require_equal(
            _text(payload, "summary", "finding_id"),
            context.finding_id,
            "finding context does not match its selector",
        )
        validation = next(
            (
                row
                for row in _items(payload, "links")
                if _text(row, "component") == "validation"
            ),
            None,
        )
        _require_collaboration_discoverability(
            validation,
            name_key="component",
            expected_name="validation",
            enabled=context.collaboration_enabled,
        )
    elif tool_name == "plan_source_disclosure":
        total_bytes = _integer(payload, "total_bytes")
        budget_bytes = _integer(payload, "budget_bytes")
        if (
            total_bytes is None
            or budget_bytes != disclosure_budget(total_bytes)
        ):
            raise ServiceOutputError(
                "disclosure output does not match the runtime budget profile"
            )
        committed_bytes = _integer(payload, "committed_bytes")
        reserved_bytes = _integer(payload, "reserved_bytes")
        remaining_bytes = _integer(payload, "remaining_bytes")
        if (
            committed_bytes is None
            or reserved_bytes is None
            or remaining_bytes is None
            or remaining_bytes
            < max(0, budget_bytes - committed_bytes - reserved_bytes)
        ):
            raise ServiceOutputError(
                "disclosure output contradicts the default outstanding-plan profile"
            )
        requested = set(context.candidate_anchor_refs or ())
        returned_anchors = {
            anchor
            for item in _items(payload, "items")
            for anchor in _items(item, "anchor_refs")
            if isinstance(anchor, str)
        } | {
            anchor
            for item in _items(payload, "rejected")
            if isinstance(item, Mapping)
            and isinstance((anchor := item.get("anchor_ref")), str)
        }
        _require_equal(
            returned_anchors,
            requested,
            "disclosure output does not match its candidates",
        )
    elif tool_name == "get_source_slice":
        _require_equal(
            (_text(payload, "disclosure_plan_id"), _text(payload, "item_id")),
            (context.disclosure_plan_id, context.item_id),
            "source slice does not match its selectors",
        )
        committed_bytes = _integer(payload, "disclosure_committed_bytes")
        remaining_bytes = _integer(payload, "disclosure_remaining_bytes")
        if (
            committed_bytes is None
            or remaining_bytes is None
            or committed_bytes + remaining_bytes
            > DEFAULT_DISCLOSURE_BUDGET_CAP_BYTES
        ):
            raise ServiceOutputError(
                "source slice exceeds the runtime disclosure budget profile"
            )
    elif tool_name == "cancel_source_disclosure_plan":
        _require_equal(
            _text(payload, "plan_id"),
            context.disclosure_plan_id,
            "cancellation output does not match its plan",
        )
        released_bytes = _integer(payload, "released_uncommitted_bytes")
        retained_bytes = _integer(payload, "retained_committed_bytes")
        if (
            released_bytes is None
            or retained_bytes is None
            or released_bytes + retained_bytes
            > DEFAULT_DISCLOSURE_BUDGET_CAP_BYTES
        ):
            raise ServiceOutputError(
                "cancellation exceeds the runtime disclosure budget profile"
            )
    elif tool_name == "get_provenance":
        _require_equal(
            set(_items(payload, "subject_refs")),
            set(context.subject_refs or ()),
            "provenance output does not match its subjects",
        )
    elif tool_name == "get_correlation_neighborhood":
        _require_equal(
            tuple(_items(payload, "seed_refs")),
            context.seed_refs,
            "graph output does not match its seeds",
        )
        for name in ("max_hops", "max_nodes", "max_edges"):
            _require_equal(
                _integer(payload, name),
                getattr(context, name),
                "graph output does not match its budgets",
            )
        _require_equal(
            tuple(_items(payload, "allowed_edge_types"))
            if _path(payload, "allowed_edge_types") is not None
            else None,
            context.allowed_edge_types,
            "graph output does not match its edge filter",
        )
        node_count = _integer(payload, "node_count")
        edge_count = _integer(payload, "edge_count")
        if (
            node_count is None
            or edge_count is None
            or context.max_nodes is None
            or context.max_edges is None
            or context.max_hops is None
            or node_count > context.max_nodes
            or edge_count > context.max_edges
            or any(
                not isinstance(node, Mapping)
                or (hop := _integer(node, "hop")) is None
                or hop > context.max_hops
                for node in _items(payload, "nodes")
            )
        ):
            raise ServiceOutputError("graph output exceeds its requested budgets")
        if context.allowed_edge_types is not None and any(
            not isinstance(edge, Mapping)
            or edge.get("edge_type") not in context.allowed_edge_types
            for edge in _items(payload, "edges")
        ):
            raise ServiceOutputError("graph output does not match its edge filter")
    elif tool_name == "get_request_contract":
        _require_equal(
            _text(payload, "finding_ref"),
            context.finding_id,
            "request contract does not match its finding",
        )
        response_selector = _path(payload, "field_selector")
        _require_equal(
            tuple(response_selector) if isinstance(response_selector, Sequence) else None,
            context.field_selector,
            "request contract does not match its field selector",
        )
        if context.field_selector is not None:
            allowed_names = set(context.field_selector)
            returned_names = {
                item.get("name")
                for collection in (
                    _items(payload, "headers"),
                    _items(payload, "query_params"),
                    _items(payload, "body", "fields"),
                )
                for item in collection
                if isinstance(item, Mapping)
            }
            if not returned_names <= allowed_names:
                raise ServiceOutputError("request contract contains an unselected field")
    elif tool_name == "get_flow_path":
        _require_equal(
            (_text(payload, "finding_ref"), _text(payload, "direction")),
            (context.finding_id, context.direction),
            "flow output does not match its selectors",
        )
        if context.max_steps is None or len(_items(payload, "steps")) > context.max_steps:
            raise ServiceOutputError("flow output exceeds its requested budget")
    elif tool_name == "create_validation_handoff":
        _require_equal(
            {item.get("finding_ref") for item in _items(payload, "subjects") if isinstance(item, Mapping)},
            set(context.finding_refs or ()),
            "handoff output does not match its finding subjects",
        )
        _require_equal(
            set(_items(payload, "observation_requirements")),
            set(context.observation_requirements or ()),
            "handoff output does not match its observation requirements",
        )
        issued = _integer(payload, "issued_at")
        expires = _integer(payload, "expires_at")
        if (
            context.ttl_seconds is None
            or issued is None
            or expires is None
            or not 0 < expires - issued <= context.ttl_seconds
        ):
            raise ServiceOutputError("handoff output exceeds its requested lifetime")
    elif tool_name == "append_validation_evidence":
        if context.observations is None:
            raise ServiceOutputError("evidence append context is missing")
        _validate_observation_bindings(context.observations, payload)
    elif tool_name == "query_validation_evidence":
        for event in _items(payload, "events"):
            if not isinstance(event, Mapping):
                raise ServiceOutputError("evidence page output is invalid")
            if context.handoff_id is not None and event.get("handoff_id") != context.handoff_id:
                raise ServiceOutputError("evidence page does not match its handoff filter")
            finding_ref = _text(event, "subject", "finding_ref")
            if context.subject_refs is not None and finding_ref not in context.subject_refs:
                raise ServiceOutputError("evidence page does not match its subject filter")
    elif tool_name == "append_feedback_assessment":
        if context.assessment is None:
            raise ServiceOutputError("feedback append context is missing")
        event = _path(payload, "event")
        if not isinstance(event, Mapping):
            raise ServiceOutputError("feedback append output is invalid")
        for name, expected in context.assessment.model_dump(mode="json").items():
            _require_equal(event.get(name), expected, "feedback output does not match its request")
    elif tool_name == "get_feedback_overlay":
        for event in _items(payload, "events"):
            if not isinstance(event, Mapping):
                raise ServiceOutputError("feedback page output is invalid")
            if context.handoff_id is not None and event.get("handoff_id") != context.handoff_id:
                raise ServiceOutputError("feedback page does not match its handoff filter")
            event_subjects = set(_items(event, "subject_refs"))
            if (
                context.subject_refs is not None
                and event_subjects.isdisjoint(context.subject_refs)
            ):
                raise ServiceOutputError("feedback page does not match its subject filter")


def _authoritative_revisions(
    tool_name: str,
    payload: Mapping[str, Any],
    *,
    analysis_id: str | None,
    expected_analysis_revision: str | None,
    expected_evidence_revision: str | None,
    expected_parent_evidence_revision: str | None,
) -> tuple[str | None, str | None, str | None]:
    if tool_name not in _ANALYSIS_TARGET_TOOLS:
        if (
            analysis_id is not None
            or expected_analysis_revision is not None
            or expected_evidence_revision is not None
            or expected_parent_evidence_revision is not None
        ):
            raise ServiceOutputError("non-analysis output received analysis context")
        return None, None, None

    ref_key = "ref" if tool_name == "get_analysis_manifest" else "analysis_ref"
    response_analysis_id = _text(payload, ref_key, "analysis_id")
    analysis_revision = _text(payload, ref_key, "analysis_revision")
    projection_revision = _text(payload, ref_key, "projection_revision")
    if (
        analysis_id is None
        or response_analysis_id is None
        or analysis_revision is None
        or projection_revision is None
        or not secrets.compare_digest(response_analysis_id, analysis_id)
    ):
        raise ServiceOutputError("service output analysis context is inconsistent")
    if (
        expected_analysis_revision is not None
        and not secrets.compare_digest(analysis_revision, expected_analysis_revision)
    ):
        raise ServiceOutputError("service output analysis revision is inconsistent")
    for name, authoritative in (
        ("analysis_revision", analysis_revision),
        ("projection_revision", projection_revision),
    ):
        duplicate = _text(payload, name)
        if duplicate is not None and not secrets.compare_digest(duplicate, authoritative):
            raise ServiceOutputError("service output duplicate revision is inconsistent")

    evidence_revision: str | None = None
    if tool_name in {"get_collaboration_manifest", "query_validation_evidence", "get_feedback_overlay"}:
        evidence_revision = _text(payload, "evidence_head", "revision")
    elif tool_name in {"append_validation_evidence", "append_feedback_assessment"}:
        evidence_revision = _text(payload, "current_head", "revision")

    if tool_name in {"query_validation_evidence", "get_feedback_overlay"}:
        if (
            expected_evidence_revision is None
            or evidence_revision is None
            or not secrets.compare_digest(evidence_revision, expected_evidence_revision)
        ):
            raise ServiceOutputError("service output evidence revision is inconsistent")
    elif expected_evidence_revision is not None:
        raise ServiceOutputError("unexpected evidence revision precondition")

    if tool_name in {"append_validation_evidence", "append_feedback_assessment"}:
        previous = _text(payload, "previous_head", "revision")
        if (
            expected_parent_evidence_revision is None
            or previous is None
            or not secrets.compare_digest(previous, expected_parent_evidence_revision)
        ):
            raise ServiceOutputError("service output parent evidence revision is inconsistent")
    elif expected_parent_evidence_revision is not None:
        raise ServiceOutputError("unexpected parent evidence revision precondition")

    return analysis_revision, projection_revision, evidence_revision


def _availability(value: object) -> AvailabilityState | None:
    if not isinstance(value, str):
        return None
    try:
        return AvailabilityState(value)
    except ValueError:
        return None


def _reason_code(value: object) -> ReasonCode | None:
    if not isinstance(value, str):
        return None
    try:
        return ReasonCode(value)
    except ValueError:
        return None


def _completeness_status(value: object) -> CompletenessStatus | None:
    if value == "complete":
        return "complete"
    if value == "partial":
        return "partial"
    if value == "failed":
        return "failed"
    if value == "cancelled":
        return "cancelled"
    if value == "unknown":
        return "unknown"
    if value == "not_applicable":
        return "not_applicable"
    return None


def _component_rows(
    payload: Mapping[str, Any],
    *,
    collection: str,
    name_key: str,
) -> tuple[CompletenessComponent, ...]:
    components: list[CompletenessComponent] = []
    for row in _items(payload, collection):
        if not isinstance(row, Mapping):
            continue
        name = row.get(name_key)
        state = _availability(row.get("state"))
        reason = _reason_code(row.get("reason_code"))
        if not isinstance(name, str) or state is None:
            continue
        components.append(
            CompletenessComponent(
                name=name,
                state=state,
                reason_code=reason,
            )
        )
    return tuple(components)


def _completeness(tool_name: str, payload: Mapping[str, Any]) -> Completeness:
    if tool_name == "get_capabilities":
        return Completeness(status="not_applicable")

    if tool_name in {"get_analysis_manifest", "get_completeness"}:
        components = _component_rows(
            payload,
            collection="stage_completeness",
            name_key="stage",
        )
        explicit_status = _completeness_status(payload.get("status"))
        if explicit_status is not None:
            status = explicit_status
        elif not components:
            status = "unknown"
        else:
            status = (
                "partial"
                if any(component.state is not AvailabilityState.AVAILABLE for component in components)
                else "complete"
            )
        return Completeness(status=status, components=components)

    if tool_name == "get_finding_context":
        components = _component_rows(payload, collection="links", name_key="component")
        status = (
            "partial"
            if any(component.state is not AvailabilityState.AVAILABLE for component in components)
            else "unknown"
        )
        return Completeness(status=status, components=components)

    if tool_name == "get_source_slice" and _boolean(payload, "truncated") is True:
        return Completeness(
            status="partial",
            components=(
                CompletenessComponent(
                    name="source_slice",
                    state=AvailabilityState.TRUNCATED,
                    reason_code=ReasonCode.SOURCE_SLICE_LIMIT,
                ),
            ),
        )

    if tool_name == "get_request_contract":
        loss_components: list[CompletenessComponent] = []
        if _boolean(payload, "names_truncated") is True:
            loss_components.append(
                CompletenessComponent(
                    name="request_contract_names",
                    state=AvailabilityState.TRUNCATED,
                    reason_code=ReasonCode.REQUEST_CONTRACT_NAME_LIMIT,
                )
            )
        if _boolean(payload, "body", "fields_truncated") is True:
            loss_components.append(
                CompletenessComponent(
                    name="request_contract_body",
                    state=AvailabilityState.TRUNCATED,
                    reason_code=ReasonCode.REQUEST_CONTRACT_SOURCE_LIMIT,
                )
            )
        if _boolean(payload, "notes_truncated") is True:
            loss_components.append(
                CompletenessComponent(
                    name="request_contract_notes",
                    state=AvailabilityState.TRUNCATED,
                    reason_code=ReasonCode.REQUEST_CONTRACT_NOTE_LIMIT,
                )
            )
        if loss_components:
            return Completeness(
                status="partial",
                components=tuple(loss_components),
            )

    return Completeness(
        status="unknown",
        components=(
            CompletenessComponent(
                name="analysis_completeness",
                state=AvailabilityState.UNAVAILABLE,
                reason_code=ReasonCode.COMPLETENESS_NOT_REPORTED,
            ),
        ),
    )


def _page_truncation(
    payload: Mapping[str, Any],
    *,
    reason_code: ReasonCode,
) -> tuple[
    bool,
    tuple[ReasonCode, ...],
    int,
    int | None,
    ReasonCode | None,
    str | None,
]:
    returned = _integer(payload, "returned")
    total = _integer(payload, "total")
    truncated = _boolean(payload, "truncated")
    next_cursor = _text(payload, "next_cursor")
    return (
        truncated is True,
        (reason_code,) if truncated is True else (),
        returned if returned is not None else 0,
        total,
        None if total is not None else ReasonCode.TOTAL_NOT_COMPUTED,
        next_cursor,
    )


def _truncation_facts(
    tool_name: str,
    payload: Mapping[str, Any],
) -> tuple[
    bool,
    tuple[ReasonCode, ...],
    int,
    int | None,
    ReasonCode | None,
    str | None,
]:
    if tool_name in {
        "query_findings",
        "get_completeness",
        "get_provenance",
        "get_collaboration_manifest",
        "query_validation_evidence",
        "get_feedback_overlay",
    }:
        reason_code = {
            "get_completeness": ReasonCode.COMPLETENESS_ISSUE_LIMIT,
            "get_collaboration_manifest": ReasonCode.HANDOFF_HISTORY_LIMIT,
        }.get(tool_name, ReasonCode.PAGE_LIMIT)
        return _page_truncation(payload, reason_code=reason_code)

    if tool_name == "list_authorized_analyses":
        return _page_truncation(payload, reason_code=ReasonCode.PAGE_LIMIT)

    if tool_name == "get_source_slice":
        truncated = _boolean(payload, "truncated") is True
        return (
            truncated,
            (ReasonCode.SOURCE_SLICE_LIMIT,) if truncated else (),
            1,
            None if truncated else 1,
            ReasonCode.SOURCE_EXTENT_NOT_DISCLOSED if truncated else None,
            None,
        )

    if tool_name == "get_correlation_neighborhood":
        return _page_truncation(payload, reason_code=ReasonCode.GRAPH_LIMIT)

    if tool_name == "get_request_contract":
        page_truncated = _boolean(payload, "truncated") is True
        names_truncated = _boolean(payload, "names_truncated") is True
        body_truncated = _boolean(payload, "body", "fields_truncated") is True
        notes_truncated = _boolean(payload, "notes_truncated") is True
        source_truncated = names_truncated or body_truncated or notes_truncated
        reasons = (
            *((ReasonCode.REQUEST_CONTRACT_LIMIT,) if page_truncated else ()),
            *((ReasonCode.REQUEST_CONTRACT_NAME_LIMIT,) if names_truncated else ()),
            *((ReasonCode.REQUEST_CONTRACT_SOURCE_LIMIT,) if body_truncated else ()),
            *((ReasonCode.REQUEST_CONTRACT_NOTE_LIMIT,) if notes_truncated else ()),
        )
        returned = _integer(payload, "returned")
        total = _integer(payload, "total")
        return (
            page_truncated or source_truncated,
            reasons,
            returned if returned is not None else 0,
            None if source_truncated else total,
            (
                ReasonCode.REQUEST_CONTRACT_SOURCE_EXTENT_NOT_COMPUTED
                if source_truncated
                else None
            ),
            _text(payload, "next_cursor"),
        )

    if tool_name == "get_flow_path":
        return _page_truncation(payload, reason_code=ReasonCode.FLOW_DEPTH_LIMIT)

    if tool_name == "plan_source_disclosure":
        returned = len(_items(payload, "items")) + len(_items(payload, "rejected"))
        return False, (), returned, returned, None, None

    if tool_name == "create_validation_handoff":
        returned = len(_items(payload, "subjects"))
        return False, (), returned, returned, None, None

    if tool_name == "append_validation_evidence":
        accepted = _integer(payload, "accepted_count")
        count = accepted if accepted is not None else len(_items(payload, "events"))
        return False, (), count, count, None, None

    return False, (), 1, 1, None, None


def _resource_links(tool_name: str) -> tuple[ResourceLink, ...]:
    if tool_name != "get_capabilities":
        return ()
    return (
        ResourceLink(
            uri="bundleinspector://capabilities",
            mime_type="application/json",
            name="capabilities",
        ),
    )


def success_result(
    tool_name: str,
    value: BaseModel | Mapping[str, Any],
    *,
    capability_tier: CapabilityTier,
    analysis_id: str | None = None,
    expected_analysis_revision: str | None = None,
    expected_evidence_revision: str | None = None,
    expected_parent_evidence_revision: str | None = None,
    request_context: WireRequestContext | None = None,
) -> CallToolResult:
    """Build a validated success envelope and equivalent canonical MCP text."""

    _validated, payload = _payload(tool_name, value)
    _validate_output_facts(tool_name, payload)
    _validate_request_context(tool_name, payload, request_context)
    (
        truncated,
        reason_codes,
        returned_items,
        known_total,
        unknown_total_reason,
        next_cursor,
    ) = _truncation_facts(tool_name, payload)
    analysis_revision, projection_revision, evidence_revision = _authoritative_revisions(
        tool_name,
        payload,
        analysis_id=analysis_id,
        expected_analysis_revision=expected_analysis_revision,
        expected_evidence_revision=expected_evidence_revision,
        expected_parent_evidence_revision=expected_parent_evidence_revision,
    )
    total_items = (
        TotalItemsKnown(state="known", value=known_total)
        if known_total is not None
        else TotalItemsUnknown(
            state="unknown",
            reason_code=unknown_total_reason or ReasonCode.TOTAL_NOT_COMPUTED,
        )
    )
    request_id = _request_id()
    estimated_tokens = 0
    result: CallToolResult | None = None
    for _ in range(8):
        envelope = SuccessEnvelope(
            request_id=request_id,
            capability_tier=capability_tier,
            subject=AnalysisSubject(analysis_id=analysis_id),
            analysis_revision=analysis_revision,
            projection_revision=projection_revision,
            evidence_revision=evidence_revision,
            data=payload,
            completeness=_completeness(tool_name, payload),
            truncation=Truncation(
                truncated=truncated,
                reason_codes=reason_codes,
                returned_items=returned_items,
                total_items=total_items,
                estimated_context_tokens=estimated_tokens,
                next_cursor=next_cursor,
            ),
            resource_links=_resource_links(tool_name),
        )
        structured = envelope.model_dump(mode="json")
        canonical_text = canonical_json_text(structured)
        candidate = CallToolResult(
            content=[TextContent(type="text", text=canonical_text)],
            structuredContent=structured,
            isError=False,
        )
        host_visible_bytes = len(
            canonical_json_text(
                candidate.model_dump(
                    mode="json",
                    by_alias=True,
                    exclude_none=True,
                )
            ).encode("utf-8")
        )
        if host_visible_bytes > _MAX_HOST_VISIBLE_RESULT_BYTES:
            raise ServiceOutputError("service output exceeds the host-visible byte limit")
        if host_visible_bytes <= estimated_tokens:
            result = candidate
            break
        # One UTF-8 byte per context token is a conservative tokenizer-independent upper bound.
        # The complete result framing counts structured content, text, and embedded resource links.
        # Rebuilding reaches a fixed point after only the decimal digit width changes.
        estimated_tokens = host_visible_bytes
    else:
        raise RuntimeError("wire context estimate did not converge")
    if result is None:
        raise RuntimeError("wire context estimate did not produce a result")
    _schema, validator = _output_contract(tool_name)
    try:
        validator.validate(result.structuredContent)
    except jsonschema.ValidationError as exc:
        raise ServiceOutputError("final wire output violates its advertised contract") from exc
    return result


def _error_chain(error: Exception) -> tuple[Exception, ...]:
    chain: list[Exception] = []
    current = error
    for _ in range(8):
        chain.append(current)
        cause = current.__cause__
        if not isinstance(cause, Exception) or cause is current:
            break
        current = cause
    return tuple(chain)


def _typed_error_detail(error: Exception) -> ErrorDetail | None:
    if isinstance(error, RevisionConflict):
        return ErrorDetail(
            code=ErrorCode.REVISION_CONFLICT,
            message="revision conflict",
            retryable=True,
        )
    if isinstance(error, ContextUnavailable):
        return ErrorDetail(
            code=ErrorCode.CONTEXT_UNAVAILABLE,
            message="context unavailable",
            retryable=False,
        )
    if isinstance(error, (PrivilegedCursorError, CollaborationCursorError)):
        return ErrorDetail(
            code=ErrorCode.CURSOR_INVALID,
            message="cursor invalid",
            retryable=False,
        )
    if isinstance(error, CollaborationOutputBudgetExceeded):
        return ErrorDetail(
            code=ErrorCode.BUDGET_EXCEEDED,
            message="output budget exceeded",
            retryable=False,
        )
    if isinstance(
        error,
        (
            PassiveResourceUnavailable,
            CollaborationServiceUnavailable,
        ),
    ):
        return ErrorDetail(
            code=ErrorCode.RESOURCE_UNAVAILABLE,
            message="resource unavailable",
            retryable=False,
        )
    if isinstance(error, (CanonicalizationError, ServiceOutputError, AuditError)):
        return ErrorDetail(
            code=ErrorCode.INTERNAL_ERROR,
            message="internal error",
            retryable=False,
        )
    if isinstance(error, (ValidationError, PrivilegedProjectionError, ValueError)):
        return ErrorDetail(
            code=ErrorCode.INVALID_ARGUMENT,
            message="invalid argument",
            retryable=False,
        )
    return None


def _error_detail(error: Exception) -> ErrorDetail:
    for candidate in _error_chain(error):
        detail = _typed_error_detail(candidate)
        if detail is not None:
            return detail
    return ErrorDetail(
        code=ErrorCode.INTERNAL_ERROR,
        message="internal error",
        retryable=False,
    )


def error_result(error: Exception) -> CallToolResult:
    """Map an expected or unexpected failure to one closed, leak-free error envelope."""

    return _error_result(_error_detail(error))


def capability_denied_result() -> CallToolResult:
    """Return the closed error used when a requested tool is not registered."""

    return _error_result(
        ErrorDetail(
            code=ErrorCode.CAPABILITY_DENIED,
            message="capability denied",
            retryable=False,
        )
    )


def cursor_invalid_result() -> CallToolResult:
    """Return the closed error used for malformed signed-cursor arguments."""

    return _error_result(
        ErrorDetail(
            code=ErrorCode.CURSOR_INVALID,
            message="cursor invalid",
            retryable=False,
        )
    )


def _error_result(detail: ErrorDetail) -> CallToolResult:
    envelope = ErrorEnvelope(request_id=_request_id(), error=detail)
    structured = envelope.model_dump(mode="json")
    return CallToolResult(
        content=[TextContent(type="text", text=canonical_json_text(structured))],
        structuredContent=structured,
        isError=True,
    )
