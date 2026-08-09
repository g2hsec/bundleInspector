"""Common wire contract for privileged-MCP tools (doc 09 sec. 8).

Typed, ``extra="forbid"``, frozen models for the shared success/error envelopes, the availability
discriminated union, truncation, and the ``total_items`` tagged union. These are the schema-level
foundation validated by ``G0``/``VAL-030``. They are pure data contracts: no runtime wiring, no
cryptography, and no import by the shipped public MCP server.
"""

from __future__ import annotations

from enum import Enum
from typing import Annotated, Any, Literal

from pydantic import Field, model_validator

from bundleInspector.mcp_server.contract.base import ContractModel, StrictNonNegativeInt

__all__ = [
    "SUCCESS_SCHEMA_VERSION",
    "ERROR_SCHEMA_VERSION",
    "AvailabilityState",
    "CapabilityTier",
    "ErrorCode",
    "ReasonCode",
    "AnalysisSubject",
    "AvailabilityComponent",
    "Completeness",
    "CompletenessComponent",
    "ErrorDetail",
    "ErrorEnvelope",
    "ResourceLink",
    "SuccessEnvelope",
    "TotalItems",
    "TotalItemsKnown",
    "TotalItemsUnknown",
    "Truncation",
]

SUCCESS_SCHEMA_VERSION: Literal["mcp-ai-1"] = "mcp-ai-1"
ERROR_SCHEMA_VERSION: Literal["mcp-ai-error-1"] = "mcp-ai-error-1"


class CapabilityTier(str, Enum):
    """The four isolated privilege namespaces (doc 09 sec. 6)."""

    PUBLIC = "public"
    PASSIVE = "passive-privileged"
    COLLABORATION = "collaboration-privileged"
    ACTIVE = "active-privileged"


class AvailabilityState(str, Enum):
    """Discriminated availability of an optional evidence component (doc 09 sec. 5.2)."""

    AVAILABLE = "available"
    NOT_COLLECTED = "not_collected"
    UNAVAILABLE = "unavailable"
    REDACTED = "redacted"
    TRUNCATED = "truncated"
    FAILED = "failed"


class ErrorCode(str, Enum):
    """The closed set of expected error codes (doc 09 sec. 8.2)."""

    INVALID_ARGUMENT = "INVALID_ARGUMENT"
    RESOURCE_UNAVAILABLE = "RESOURCE_UNAVAILABLE"
    CAPABILITY_DENIED = "CAPABILITY_DENIED"
    APPROVAL_REQUIRED = "APPROVAL_REQUIRED"
    SCOPE_DENIED = "SCOPE_DENIED"
    REVISION_CONFLICT = "REVISION_CONFLICT"
    CURSOR_INVALID = "CURSOR_INVALID"
    CONTEXT_UNAVAILABLE = "CONTEXT_UNAVAILABLE"
    BUDGET_EXCEEDED = "BUDGET_EXCEEDED"
    RATE_LIMITED = "RATE_LIMITED"
    BUSY = "BUSY"
    CANCELLED = "CANCELLED"
    INTERNAL_ERROR = "INTERNAL_ERROR"


class ReasonCode(str, Enum):
    """Closed privacy-safe reasons emitted by passive DTOs and their wire envelopes."""

    ANALYSIS_MODE_LOCAL = "analysis_mode_local"
    COLLECTOR_EVIDENCE_COMPLETE = "collector_evidence_complete"
    COLLECTOR_EVIDENCE_INCOMPLETE = "collector_evidence_incomplete"
    COLLECTOR_EVIDENCE_UNAVAILABLE = "collector_evidence_unavailable"
    LEGACY_RESUME_RUNTIME_OBSERVATION_UNKNOWN = (
        "legacy_resume_runtime_observation_unknown"
    )
    RUNTIME_OBSERVATION_MARKER_MISSING = "runtime_observation_marker_missing"
    RUNTIME_OBSERVATION_REASON_UNSPECIFIED = (
        "runtime_observation_reason_unspecified"
    )
    SOURCE_NOT_COLLECTED = "source_not_collected"
    REQUEST_CONTRACT_NOT_DETECTED = "request_contract_not_detected"
    FLOW_PATH_NOT_DETECTED = "flow_path_not_detected"
    CORRELATIONS_NOT_DETECTED = "correlations_not_detected"
    COLLABORATION_TIER_NOT_ENABLED = "collaboration_tier_not_enabled"
    COLLABORATION_EVIDENCE_NOT_COLLECTED = (
        "collaboration_evidence_not_collected"
    )
    SOURCE_DISCLOSURE_NOT_PROVISIONED = "source_disclosure_not_provisioned"
    SOURCE_ARTIFACT_UNAVAILABLE = "source_artifact_unavailable"
    PROVENANCE_NOT_AVAILABLE = "provenance_not_available"
    PROVENANCE_INCOMPLETE = "provenance_incomplete"
    COMPLETENESS_NOT_AVAILABLE = "completeness_not_available"
    CORRELATION_ANALYSIS_COMPLETE = "correlation_analysis_complete"
    CORRELATION_GRAPH_TRUNCATED = "correlation_graph_truncated"
    CORRELATION_QUALITY_MARKER_MISSING = "correlation_quality_marker_missing"
    CORRELATION_QUALITY_INVALID = "correlation_quality_invalid"
    LEGACY_RESUME_CORRELATION_QUALITY_UNKNOWN = (
        "legacy_resume_correlation_quality_unknown"
    )
    ANALYSIS_ISSUE = "analysis_issue"
    RETRYABLE = "retryable"
    NO_SOURCEMAP = "no_sourcemap"

    PAGE_LIMIT = "PAGE_LIMIT"
    COMPLETENESS_ISSUE_LIMIT = "COMPLETENESS_ISSUE_LIMIT"
    HANDOFF_HISTORY_LIMIT = "HANDOFF_HISTORY_LIMIT"
    SOURCE_SLICE_LIMIT = "SOURCE_SLICE_LIMIT"
    GRAPH_LIMIT = "GRAPH_LIMIT"
    REQUEST_CONTRACT_LIMIT = "REQUEST_CONTRACT_LIMIT"
    REQUEST_CONTRACT_NAME_LIMIT = "REQUEST_CONTRACT_NAME_LIMIT"
    REQUEST_CONTRACT_SOURCE_LIMIT = "REQUEST_CONTRACT_SOURCE_LIMIT"
    REQUEST_CONTRACT_NOTE_LIMIT = "REQUEST_CONTRACT_NOTE_LIMIT"
    FLOW_DEPTH_LIMIT = "FLOW_DEPTH_LIMIT"
    TOTAL_NOT_COMPUTED = "TOTAL_NOT_COMPUTED"
    SOURCE_EXTENT_NOT_DISCLOSED = "SOURCE_EXTENT_NOT_DISCLOSED"
    REQUEST_CONTRACT_SOURCE_EXTENT_NOT_COMPUTED = (
        "REQUEST_CONTRACT_SOURCE_EXTENT_NOT_COMPUTED"
    )
    COMPLETENESS_NOT_REPORTED = "COMPLETENESS_NOT_REPORTED"


_ANALYSIS_STAGES = frozenset(
    {
        "analyze",
        "classify",
        "collect",
        "correlate",
        "crawl",
        "download",
        "normalize",
        "parse",
        "report",
        "unknown",
    }
)
_AVAILABLE_COMPONENTS = frozenset(
    {
        *_ANALYSIS_STAGES,
        "runtime_observation",
        "source_slice",
        "request_contract",
        "flow_path",
        "correlations",
        "provenance",
        "completeness",
    }
)
_COMPONENT_REASON_MATRIX: dict[
    tuple[str, AvailabilityState], frozenset[ReasonCode]
] = {
    (
        "runtime_observation",
        AvailabilityState.NOT_COLLECTED,
    ): frozenset(
        {
            ReasonCode.ANALYSIS_MODE_LOCAL,
            ReasonCode.COLLECTOR_EVIDENCE_UNAVAILABLE,
            ReasonCode.RUNTIME_OBSERVATION_REASON_UNSPECIFIED,
        }
    ),
    (
        "runtime_observation",
        AvailabilityState.TRUNCATED,
    ): frozenset(
        {
            ReasonCode.COLLECTOR_EVIDENCE_INCOMPLETE,
            ReasonCode.LEGACY_RESUME_RUNTIME_OBSERVATION_UNKNOWN,
            ReasonCode.RUNTIME_OBSERVATION_REASON_UNSPECIFIED,
        }
    ),
    (
        "runtime_observation",
        AvailabilityState.UNAVAILABLE,
    ): frozenset(
        {
            ReasonCode.RUNTIME_OBSERVATION_MARKER_MISSING,
            ReasonCode.RUNTIME_OBSERVATION_REASON_UNSPECIFIED,
        }
    ),
    ("source_slice", AvailabilityState.UNAVAILABLE): frozenset(
        {
            ReasonCode.SOURCE_NOT_COLLECTED,
            ReasonCode.SOURCE_ARTIFACT_UNAVAILABLE,
        }
    ),
    ("source_slice", AvailabilityState.NOT_COLLECTED): frozenset(
        {ReasonCode.SOURCE_DISCLOSURE_NOT_PROVISIONED}
    ),
    ("source_slice", AvailabilityState.TRUNCATED): frozenset(
        {ReasonCode.SOURCE_SLICE_LIMIT}
    ),
    ("request_contract", AvailabilityState.UNAVAILABLE): frozenset(
        {ReasonCode.REQUEST_CONTRACT_NOT_DETECTED}
    ),
    ("flow_path", AvailabilityState.UNAVAILABLE): frozenset(
        {ReasonCode.FLOW_PATH_NOT_DETECTED}
    ),
    ("correlations", AvailabilityState.UNAVAILABLE): frozenset(
        {ReasonCode.CORRELATIONS_NOT_DETECTED}
    ),
    ("provenance", AvailabilityState.UNAVAILABLE): frozenset(
        {ReasonCode.PROVENANCE_NOT_AVAILABLE}
    ),
    ("provenance", AvailabilityState.TRUNCATED): frozenset(
        {ReasonCode.PROVENANCE_INCOMPLETE}
    ),
    ("completeness", AvailabilityState.UNAVAILABLE): frozenset(
        {ReasonCode.COMPLETENESS_NOT_AVAILABLE}
    ),
    ("validation", AvailabilityState.NOT_COLLECTED): frozenset(
        {
            ReasonCode.COLLABORATION_TIER_NOT_ENABLED,
            ReasonCode.COLLABORATION_EVIDENCE_NOT_COLLECTED,
        }
    ),
    ("external_validation", AvailabilityState.NOT_COLLECTED): frozenset(
        {
            ReasonCode.COLLABORATION_TIER_NOT_ENABLED,
            ReasonCode.COLLABORATION_EVIDENCE_NOT_COLLECTED,
        }
    ),
    ("request_contract_names", AvailabilityState.TRUNCATED): frozenset(
        {ReasonCode.REQUEST_CONTRACT_NAME_LIMIT}
    ),
    ("request_contract_body", AvailabilityState.TRUNCATED): frozenset(
        {ReasonCode.REQUEST_CONTRACT_SOURCE_LIMIT}
    ),
    ("request_contract_notes", AvailabilityState.TRUNCATED): frozenset(
        {ReasonCode.REQUEST_CONTRACT_NOTE_LIMIT}
    ),
    ("analysis_completeness", AvailabilityState.UNAVAILABLE): frozenset(
        {ReasonCode.COMPLETENESS_NOT_REPORTED}
    ),
}
for _stage in _ANALYSIS_STAGES:
    _COMPONENT_REASON_MATRIX[(_stage, AvailabilityState.FAILED)] = frozenset(
        {ReasonCode.ANALYSIS_ISSUE}
    )
    _COMPONENT_REASON_MATRIX[(_stage, AvailabilityState.UNAVAILABLE)] = frozenset(
        {ReasonCode.RETRYABLE}
    )


def _component_reason_is_valid(
    *,
    name: str,
    state: AvailabilityState,
    reason_code: ReasonCode | None,
) -> bool:
    if state is AvailabilityState.AVAILABLE:
        return name in _AVAILABLE_COMPONENTS and reason_code is None
    allowed = _COMPONENT_REASON_MATRIX.get((name, state))
    return allowed is not None and reason_code in allowed


class AnalysisSubject(ContractModel):
    """The revision-bound analysis a response is about."""

    analysis_id: str | None = None


class TotalItemsKnown(ContractModel):
    state: Literal["known"]
    value: StrictNonNegativeInt


class TotalItemsUnknown(ContractModel):
    state: Literal["unknown"]
    reason_code: ReasonCode

    @model_validator(mode="after")
    def _known_unknown_reason(self) -> TotalItemsUnknown:
        if self.reason_code not in {
            ReasonCode.TOTAL_NOT_COMPUTED,
            ReasonCode.SOURCE_EXTENT_NOT_DISCLOSED,
            ReasonCode.REQUEST_CONTRACT_SOURCE_EXTENT_NOT_COMPUTED,
        }:
            raise ValueError("unknown total must carry an exact extent reason")
        return self


TotalItems = Annotated[
    TotalItemsKnown | TotalItemsUnknown,
    Field(discriminator="state"),
]
"""Exact tagged union; a bare number/string union is forbidden (doc 09 sec. 8.1)."""


class Truncation(ContractModel):
    truncated: bool
    reason_codes: tuple[ReasonCode, ...] = ()
    returned_items: StrictNonNegativeInt
    total_items: TotalItems
    estimated_context_tokens: StrictNonNegativeInt
    next_cursor: str | None = None

    @model_validator(mode="after")
    def _consistent_truncation(self) -> Truncation:
        allowed = {
            ReasonCode.PAGE_LIMIT,
            ReasonCode.COMPLETENESS_ISSUE_LIMIT,
            ReasonCode.HANDOFF_HISTORY_LIMIT,
            ReasonCode.SOURCE_SLICE_LIMIT,
            ReasonCode.GRAPH_LIMIT,
            ReasonCode.REQUEST_CONTRACT_LIMIT,
            ReasonCode.REQUEST_CONTRACT_NAME_LIMIT,
            ReasonCode.REQUEST_CONTRACT_SOURCE_LIMIT,
            ReasonCode.REQUEST_CONTRACT_NOTE_LIMIT,
            ReasonCode.FLOW_DEPTH_LIMIT,
        }
        if len(self.reason_codes) != len(set(self.reason_codes)):
            raise ValueError("truncation reason codes must be unique")
        if any(reason not in allowed for reason in self.reason_codes):
            raise ValueError("truncation carries a non-truncation reason")
        if self.truncated != bool(self.reason_codes):
            raise ValueError("truncated state and reason codes must agree")
        if self.next_cursor is not None and not self.truncated:
            raise ValueError("a continuation cursor requires truncation")
        return self


class AvailabilityComponent(ContractModel):
    """A named evidence component and its explicit availability state.

    ``available`` carries a typed value and provenance; every non-available state carries a
    stable ``reason_code`` and no value (doc 09 sec. 5.2).
    """

    name: str
    state: AvailabilityState
    reason_code: ReasonCode | None = None
    value: Any = None
    provenance_ref: str | None = None

    @model_validator(mode="after")
    def _enforce_state_invariant(self) -> AvailabilityComponent:
        if not _component_reason_is_valid(
            name=self.name,
            state=self.state,
            reason_code=self.reason_code,
        ):
            raise ValueError("component state and reason_code are inconsistent")
        if self.state is AvailabilityState.AVAILABLE:
            if self.value is None or self.provenance_ref is None:
                raise ValueError("available component must carry a value and provenance_ref")
            if self.reason_code is not None:
                raise ValueError("available component must not carry a reason_code")
        else:
            if self.reason_code is None:
                raise ValueError(f"{self.state.value} component must carry a reason_code")
            if self.value is not None or self.provenance_ref is not None:
                raise ValueError(f"{self.state.value} component must not carry a value/provenance")
        return self


class CompletenessComponent(ContractModel):
    name: str
    state: AvailabilityState
    reason_code: ReasonCode | None = None

    @model_validator(mode="after")
    def _enforce_state_invariant(self) -> CompletenessComponent:
        if not _component_reason_is_valid(
            name=self.name,
            state=self.state,
            reason_code=self.reason_code,
        ):
            raise ValueError("completeness component state and reason_code are inconsistent")
        return self


class Completeness(ContractModel):
    status: Literal[
        "complete",
        "partial",
        "failed",
        "cancelled",
        "unknown",
        "not_applicable",
    ]
    components: tuple[CompletenessComponent, ...] = ()

    @model_validator(mode="after")
    def _consistent_status(self) -> Completeness:
        if self.status in {"complete", "not_applicable"} and any(
            component.state is not AvailabilityState.AVAILABLE
            for component in self.components
        ):
            raise ValueError("complete/not-applicable status cannot carry reduced components")
        if self.status == "not_applicable" and self.components:
            raise ValueError("not-applicable completeness must not carry components")
        return self


class ResourceLink(ContractModel):
    uri: str
    mime_type: str | None = None
    name: str | None = None
    revision: str | None = None


class SuccessEnvelope(ContractModel):
    """The success envelope returned by every new privileged tool (doc 09 sec. 8.1)."""

    schema_version: Literal["mcp-ai-1"] = SUCCESS_SCHEMA_VERSION
    request_id: str
    capability_tier: CapabilityTier
    subject: AnalysisSubject
    analysis_revision: str | None = None
    projection_revision: str | None = None
    evidence_revision: str | None = None
    data: dict[str, Any] = Field(default_factory=dict)
    completeness: Completeness
    truncation: Truncation
    resource_links: tuple[ResourceLink, ...] = ()


class ErrorDetail(ContractModel):
    code: ErrorCode
    message: str
    retryable: bool
    safe_details: dict[str, Any] = Field(default_factory=dict)


class ErrorEnvelope(ContractModel):
    """The structured payload of an expected tool execution error (doc 09 sec. 8.2)."""

    schema_version: Literal["mcp-ai-error-1"] = ERROR_SCHEMA_VERSION
    request_id: str
    error: ErrorDetail
