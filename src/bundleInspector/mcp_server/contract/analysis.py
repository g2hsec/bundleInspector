"""I1 privileged-passive evidence DTOs (doc 09 sec. 5.1, 5.3, 7.2, 9.2).

Closed, frozen, strict DTOs for the analysis manifest, finding query/context, and completeness view
that the host-model evidence loop reads (doc 10 sec. 5.4). These are pure data contracts: no projection
logic, no redaction, no runtime state, and no dependency on the storage models. Closed string enums
keep public identities bounded while the projection maps `storage.models` enums into those values.
Numeric fields are exact integers because the canonical serializer rejects floats; a float risk score
is carried as `risk_score_permille` (score x 1000, rounded).
"""

from __future__ import annotations

from enum import Enum
from typing import Annotated, Literal, cast

from pydantic import (
    Field,
    SerializerFunctionWrapHandler,
    StrictBool,
    model_serializer,
    model_validator,
)

from bundleInspector.core.completeness_limits import (
    MAX_COMPLETENESS_COUNTER,
    MAX_COMPLETENESS_STATUS_CODES,
)
from bundleInspector.core.evidence_meaning import ROUTE_DEFINITION_VALUE_TYPES, FindingMeaning
from bundleInspector.mcp_server.contract.base import (
    ContractModel,
    StrictIJSONNonNegativeInt,
    StrictNonNegativeInt,
)
from bundleInspector.mcp_server.contract.envelopes import AvailabilityState, ReasonCode

__all__ = [
    "ANALYSIS_SCHEMA_VERSION",
    "AnalysisCompletenessView",
    "AnalysisCounts",
    "AnalysisKind",
    "AnalysisStage",
    "AnalysisManifest",
    "AnalysisRef",
    "AuthorizedAnalysis",
    "AuthorizedAnalysisPage",
    "CappedPassName",
    "CappedPassTelemetry",
    "CompletenessIssueView",
    "CompletenessIssueCode",
    "CompletenessTelemetry",
    "CorrelationQuality",
    "EvidenceRef",
    "FeatureAvailability",
    "FinalizationState",
    "FindingComponent",
    "FindingContext",
    "FindingContextLink",
    "FindingQuery",
    "FindingQueryPage",
    "FindingSortKey",
    "FindingSummary",
    "MAX_COMPLETENESS_STATUS_CODES",
    "RouteExecutionState",
    "RouteInventoryKind",
    "RouteInventorySummary",
    "StageCompleteness",
]

ANALYSIS_SCHEMA_VERSION: Literal["mcp-ai-analysis-9"] = "mcp-ai-analysis-9"

_BoundedOpaqueToken = Annotated[
    str,
    Field(
        strict=True,
        min_length=1,
        max_length=160,
        pattern=r"^[A-Za-z0-9][A-Za-z0-9._:-]*$",
    ),
]
_BoundedCursor = Annotated[str, Field(strict=True, min_length=1, max_length=4096)]
_RuleIdentity = Annotated[str, Field(strict=True, min_length=1, max_length=100)]
ParserIdentity = Literal[
    "acorn",
    "esprima",
    "esprima-normalized",
    "pyjsparser",
    "regex",
    "tree-sitter",
    "tree-sitter-javascript",
    "tree-sitter-jsx",
    "tree-sitter-typescript",
    "tree-sitter-tsx",
]
_CompletenessCounter = Annotated[
    int,
    Field(strict=True, ge=0, le=MAX_COMPLETENESS_COUNTER),
]
_SliceAnchor = Annotated[
    str,
    Field(
        strict=True,
        min_length=1,
        max_length=4096,
        pattern=r"^[A-Za-z0-9_-]+$",
    ),
]
_EvidenceDigest = Annotated[
    str,
    Field(
        strict=True,
        min_length=32,
        max_length=64,
        pattern=r"^(?:[0-9a-f]{32}|[0-9a-f]{64})$",
    ),
]


class AnalysisKind(str, Enum):
    """Mandatory, never inferred from a URL shape (doc 09 sec. 11.1)."""

    REMOTE = "remote"
    LOCAL = "local"


class FinalizationState(str, Enum):
    """Whether the report reached the canonical finalization point (doc 09 sec. 5.1 / 7.1)."""

    CANONICAL = "canonical"
    LEGACY_PRE_FINALIZATION = "legacy_pre_finalization"


class AnalysisStage(str, Enum):
    """Closed, privacy-safe stage names shared by local and remote analysis."""

    ANALYZE = "analyze"
    CLASSIFY = "classify"
    COLLECT = "collect"
    CORRELATE = "correlate"
    CRAWL = "crawl"
    DOWNLOAD = "download"
    NORMALIZE = "normalize"
    PARSE = "parse"
    REPORT = "report"
    UNKNOWN = "unknown"


class RouteInventoryKind(str, Enum):
    """How a client-visible route identity was recovered."""

    FRAMEWORK_DECLARATION = "framework_declaration"
    STATIC_CATALOG = "static_catalog"
    STATIC_ENUM = "static_enum"
    NEXT_FILE = "next_file"
    ROUTE_PATTERN = "route_pattern"
    CHUNK_INFERENCE = "chunk_inference"


class RouteExecutionState(str, Enum):
    """Execution status of a statically inventoried route."""

    NOT_ASSESSED = "not_assessed"


class RouteInventorySummary(ContractModel):
    """A bounded route identity without an unsupported runtime-reachability claim."""

    path: Annotated[str, Field(strict=True, min_length=1, max_length=2048)]
    kind: RouteInventoryKind
    execution_state: RouteExecutionState = RouteExecutionState.NOT_ASSESSED


class CompletenessIssueCode(str, Enum):
    """Safe issue identities retained by privileged completeness projection."""

    ANALYSIS_ISSUE = "analysis_issue"
    EXTERNAL_COLLECTOR_CAP = "external_collector_cap"
    COLLECTOR_TELEMETRY = "collector_telemetry"
    COLLECTOR_TELEMETRY_INVALID = "collector_telemetry_invalid"
    COLLECTOR_CAP_INVALID = "collector_cap_invalid"
    COLLECTOR_RETRYABLE_FAILURES_TRUNCATED = "collector_retryable_failures_truncated"
    COLLECTOR_TERMINAL_FAILURES_TRUNCATED = "collector_terminal_failures_truncated"
    COLLECTOR_CAP_EVENTS_TRUNCATED = "collector_cap_events_truncated"
    CRAWL_CAP_REACHED = "crawl_cap_reached"
    CRAWL_TERMINAL_FAILURE = "crawl_terminal_failure"
    CRAWL_TRANSIENT_FAILURE = "crawl_transient_failure"
    CRAWL_URL_BLOCKED = "crawl_url_blocked"
    STATIC_MAX_PAGES_REACHED = "static_max_pages_reached"
    STATIC_PAGE_LINK_LIMIT = "static_page_link_limit"
    STATIC_REDIRECT_NOT_FOLLOWED = "static_redirect_not_followed"
    STATIC_REQUEST_POLICY_BLOCKED = "static_request_policy_blocked"
    STATIC_RESPONSE_TOO_LARGE = "static_response_too_large"
    STATIC_REDIRECT_LIMIT_EXCEEDED = "static_redirect_limit_exceeded"
    STATIC_HTTP_TERMINAL = "static_http_terminal"
    HEADLESS_ROUTE_DISCOVERY_LIMIT = "headless_route_discovery_limit"
    HEADLESS_ROUTE_EXPLORATION_LIMIT = "headless_route_exploration_limit"
    HEADLESS_INTERACTIVE_ELEMENT_LIMIT = "headless_interactive_element_limit"
    HEADLESS_MAX_PAGES_REACHED = "headless_max_pages_reached"
    HEADLESS_PAGE_LINK_LIMIT = "headless_page_link_limit"
    HEADLESS_BROWSER_LINK_LIMIT = "headless_browser_link_limit"
    HEADLESS_RUNTIME_OBSERVATION_LIMIT = "headless_runtime_observation_limit"
    HEADLESS_RESPONSE_BODY_ADMISSION_CAP = "headless_response_body_admission_cap"
    HEADLESS_CRAWL_FAILED = "headless_crawl_failed"
    HEADLESS_NAVIGATION_HTTP_TERMINAL = "headless_navigation_http_terminal"
    HEADLESS_LINK_NAVIGATION_HTTP_TERMINAL = "headless_link_navigation_http_terminal"
    HEADLESS_LINK_NAVIGATION_POLICY_BLOCKED = "headless_link_navigation_policy_blocked"
    NAVIGATION_POLICY_BLOCKED = "navigation_policy_blocked"
    BROWSER_RESPONSE_TOO_LARGE = "browser_response_too_large"
    MANIFEST_ACCESS_DENIED = "manifest_access_denied"
    MANIFEST_REDIRECT_NOT_FOLLOWED = "manifest_redirect_not_followed"
    MANIFEST_REQUEST_POLICY_BLOCKED = "manifest_request_policy_blocked"
    MANIFEST_RESPONSE_TOO_LARGE = "manifest_response_too_large"
    MANIFEST_REDIRECT_LIMIT_EXCEEDED = "manifest_redirect_limit_exceeded"
    MAX_JS_FILES_REACHED = "max_js_files_reached"
    DOWNLOAD_POLICY_SKIP = "download_policy_skip"
    DOWNLOAD_HTTP_REJECTED = "download_http_rejected"
    DOWNLOAD_TRANSIENT_FAILURE = "download_transient_failure"
    FIRST_PARTY_ASSET_STORAGE_CEILING = "first_party_asset_storage_ceiling"
    FIRST_PARTY_LIMITS_BYPASSED = "first_party_limits_bypassed"
    SERVER_INFO_INCOMPLETE = "server_info_incomplete"
    SOURCEMAP_PROVENANCE_BASES_TRUNCATED = "sourcemap_provenance_bases_truncated"
    SOURCEMAP_SUPPLEMENTAL_SOURCES_TRUNCATED = "sourcemap_supplemental_sources_truncated"
    SOURCEMAP_MAPPING_TRUNCATED = "sourcemap_mapping_truncated"
    SOURCEMAP_PROVENANCE_RESOLUTION_FAILED = "sourcemap_provenance_resolution_failed"
    SOURCEMAP_RESOLUTION_FAILED = "sourcemap_resolution_failed"
    RESUME_PARSE_SOURCE_MISSING = "resume_parse_source_missing"
    RESUME_CAP_LOSS_LEDGER_INVALID = "resume_cap_loss_ledger_invalid"
    DEPENDENCY_FRONTIER_IR_FAILED = "dependency_frontier_ir_failed"
    DEPENDENCY_FRONTIER_TRUNCATED = "dependency_frontier_truncated"
    DEPENDENCY_FRONTIER_GUARD = "dependency_frontier_guard"
    PARSE_INCOMPLETE = "parse_incomplete"
    AST_PERSISTENCE_SKIPPED_LARGE = "ast_persistence_skipped_large"
    DEGRADED_PARSE = "degraded_parse"
    PARSE_FAILED = "parse_failed"
    PARSE_EXCEPTION = "parse_exception"
    PARALLEL_WORKER_TIMEOUT = "parallel_worker_timeout"
    ANALYSIS_PARSE_RESULT_MISSING = "analysis_parse_result_missing"
    ASSET_ANALYSIS_FAILED = "asset_analysis_failed"
    ASSET_ANALYSIS_INCOMPLETE = "asset_analysis_incomplete"
    ASSET_ANALYZED_AS_TEXT = "asset_analyzed_as_text"
    FINDING_ENRICHMENT_FAILED = "finding_enrichment_failed"
    IR_TRUNCATED = "ir_truncated"
    RULE_ANALYSIS_INCOMPLETE = "rule_analysis_incomplete"
    SEMANTIC_OCCURRENCE_CLASSIFICATION_BUDGET_EXHAUSTED = (
        "semantic_occurrence_classification_budget_exhausted"
    )
    ROUTE_STATIC_RESOLUTION_BUDGET_EXHAUSTED = "route_static_resolution_budget_exhausted"
    ROUTE_AST_NODE_BUDGET_EXHAUSTED = "route_ast_node_budget_exhausted"
    ROUTE_STATIC_RESOLUTION_DEPTH_EXHAUSTED = "route_static_resolution_depth_exhausted"
    ROUTE_STATIC_VALUE_LENGTH_EXHAUSTED = "route_static_value_length_exhausted"
    ROUTE_CATALOG_DEPTH_EXHAUSTED = "route_catalog_depth_exhausted"
    ROUTE_CATALOG_DYNAMIC_MUTATION = "route_catalog_dynamic_mutation"
    ROUTE_CATALOG_ITEM_BUDGET_EXHAUSTED = "route_catalog_item_budget_exhausted"
    ROUTE_FINDING_BUDGET_EXHAUSTED = "route_finding_budget_exhausted"
    ROUTE_COLLECTION_DEPTH_EXHAUSTED = "route_collection_depth_exhausted"
    CUSTOM_RULE_ANALYSIS_INCOMPLETE = "custom_rule_analysis_incomplete"
    VIRTUAL_SOURCE_ANALYSIS_INCOMPLETE = "virtual_source_analysis_incomplete"
    REPORT_PERSISTENCE_FAILED = "report_persistence_failed"
    REPORT_MCP_PUBLICATION_UNAVAILABLE = "report_mcp_publication_unavailable"
    MULTI_TARGET_TARGET_FAILED = "multi_target_target_failed"
    MULTI_TARGET_TARGET_BLOCKED = "multi_target_target_blocked"
    NORMALIZATION_FAILED = "normalization_failed"
    NORMALIZATION_EXCEPTION = "normalization_exception"
    ANALYSIS_EXCEPTION = "analysis_exception"
    LOCAL_SOURCEMAP_BLOCKED = "local_sourcemap_blocked"
    LOCAL_SOURCEMAP_MISSING = "local_sourcemap_missing"
    LOCAL_SOURCEMAP_OVERSIZED = "local_sourcemap_oversized"
    LOCAL_SOURCEMAP_UNREADABLE = "local_sourcemap_unreadable"
    LOCAL_COMPONENT_MALFORMED = "local_component_malformed"
    LOCAL_COMPONENT_TRUNCATED = "local_component_truncated"
    LOCAL_COMPONENT_UNSUPPORTED = "local_component_unsupported"
    LOCAL_PATH_BLOCKED = "local_path_blocked"
    LOCAL_FILE_OVERSIZED = "local_file_oversized"
    LOCAL_FILE_UNREADABLE = "local_file_unreadable"
    LOCAL_DIAGNOSTIC_CAP = "local_diagnostic_cap"
    CORRELATION_GRAPH_TRUNCATED = "correlation_graph_truncated"


_CLOSED_INCOMPLETE_TELEMETRY_FIELDS: dict[
    CompletenessIssueCode,
    frozenset[str],
] = {
    CompletenessIssueCode.SEMANTIC_OCCURRENCE_CLASSIFICATION_BUDGET_EXHAUSTED: frozenset({"limit"}),
    CompletenessIssueCode.ROUTE_STATIC_RESOLUTION_BUDGET_EXHAUSTED: frozenset({"work", "max_work"}),
    CompletenessIssueCode.ROUTE_AST_NODE_BUDGET_EXHAUSTED: frozenset({"processed", "limit"}),
    CompletenessIssueCode.ROUTE_STATIC_RESOLUTION_DEPTH_EXHAUSTED: frozenset({"max_depth"}),
    CompletenessIssueCode.ROUTE_STATIC_VALUE_LENGTH_EXHAUSTED: frozenset(
        {"value_length", "max_value_length"}
    ),
    CompletenessIssueCode.ROUTE_CATALOG_DEPTH_EXHAUSTED: frozenset({"max_depth"}),
    CompletenessIssueCode.ROUTE_CATALOG_DYNAMIC_MUTATION: frozenset(),
    CompletenessIssueCode.ROUTE_CATALOG_ITEM_BUDGET_EXHAUSTED: frozenset({"processed", "limit"}),
    CompletenessIssueCode.ROUTE_FINDING_BUDGET_EXHAUSTED: frozenset({"produced", "limit"}),
    CompletenessIssueCode.ROUTE_COLLECTION_DEPTH_EXHAUSTED: frozenset({"max_depth"}),
}
_CLOSED_INCOMPLETE_TELEMETRY_FIELD_NAMES = frozenset(
    {
        "partial_results",
        "work",
        "max_work",
        "processed",
        "limit",
        "max_depth",
        "value_length",
        "max_value_length",
        "produced",
    }
)


class CappedPassName(str, Enum):
    """Closed correlation-pass identities that may cross the privileged boundary."""

    ADD_CALL_GRAPH_EDGES = "_add_call_graph_edges"
    ADD_CONFIG_EDGES = "_add_config_edges"
    ADD_DYNAMIC_IMPORT_EDGES = "_add_dynamic_import_edges"
    ADD_EXECUTION_CALL_CHAIN_EDGES = "_add_execution_call_chain_edges"
    ADD_EXECUTION_CHAIN_EDGES = "_add_execution_chain_edges"
    ADD_EXECUTION_SCOPE_CALL_CHAIN_EDGES = "_add_execution_scope_call_chain_edges"
    ADD_IMPORT_CALL_CHAIN_EDGES = "_add_import_call_chain_edges"
    ADD_IMPORT_CHAIN_EDGES = "_add_import_chain_edges"
    ADD_IMPORT_EDGES = "_add_import_edges"
    ADD_IMPORT_SCOPE_CALL_CHAIN_EDGES = "_add_import_scope_call_chain_edges"
    ADD_INITIATOR_CHAIN_EDGES = "_add_initiator_chain_edges"
    ADD_INITIATOR_EXECUTION_CALL_CHAIN_EDGES = "_add_initiator_execution_call_chain_edges"
    ADD_INITIATOR_EXECUTION_SCOPE_CALL_CHAIN_EDGES = (
        "_add_initiator_execution_scope_call_chain_edges"
    )
    ADD_INTER_MODULE_CALL_EDGES = "_add_inter_module_call_edges"
    ADD_LOAD_CONTEXT_CALL_CHAIN_EDGES = "_add_load_context_call_chain_edges"
    ADD_LOAD_CONTEXT_CHAIN_EDGES = "_add_load_context_chain_edges"
    ADD_LOAD_CONTEXT_DOWNSTREAM_CALL_CHAIN_EDGES = "_add_load_context_downstream_call_chain_edges"
    ADD_LOAD_CONTEXT_EXECUTION_CALL_CHAIN_EDGES = "_add_load_context_execution_call_chain_edges"
    ADD_LOAD_CONTEXT_EXECUTION_CHAIN_EDGES = "_add_load_context_execution_chain_edges"
    ADD_LOAD_CONTEXT_EXECUTION_SCOPE_CALL_CHAIN_EDGES = (
        "_add_load_context_execution_scope_call_chain_edges"
    )
    ADD_LOAD_CONTEXT_IMPORT_CALL_CHAIN_EDGES = "_add_load_context_import_call_chain_edges"
    ADD_LOAD_CONTEXT_IMPORT_CHAIN_EDGES = "_add_load_context_import_chain_edges"
    ADD_LOAD_CONTEXT_IMPORT_SCOPE_CALL_CHAIN_EDGES = (
        "_add_load_context_import_scope_call_chain_edges"
    )
    ADD_LOAD_CONTEXT_INITIATOR_CALL_CHAIN_EDGES = "_add_load_context_initiator_call_chain_edges"
    ADD_LOAD_CONTEXT_INITIATOR_SCOPE_CALL_CHAIN_EDGES = (
        "_add_load_context_initiator_scope_call_chain_edges"
    )
    ADD_LOAD_CONTEXT_RUNTIME_EXECUTION_CALL_GRAPH_EDGES = (
        "_add_load_context_runtime_execution_call_graph_edges"
    )
    ADD_LOAD_CONTEXT_RUNTIME_EXECUTION_GRAPH_EDGES = (
        "_add_load_context_runtime_execution_graph_edges"
    )
    ADD_LOAD_CONTEXT_RUNTIME_EXECUTION_SCOPE_CALL_GRAPH_EDGES = (
        "_add_load_context_runtime_execution_scope_call_graph_edges"
    )
    ADD_LOAD_CONTEXT_SCOPE_CALL_CHAIN_EDGES = "_add_load_context_scope_call_chain_edges"
    ADD_RUNTIME_DOWNSTREAM_CALL_CHAIN_EDGES = "_add_runtime_downstream_call_chain_edges"
    ADD_RUNTIME_EDGES = "_add_runtime_edges"
    ADD_RUNTIME_EXECUTION_CALL_GRAPH_EDGES = "_add_runtime_execution_call_graph_edges"
    ADD_RUNTIME_EXECUTION_GRAPH_EDGES = "_add_runtime_execution_graph_edges"
    ADD_RUNTIME_EXECUTION_SCOPE_CALL_GRAPH_EDGES = "_add_runtime_execution_scope_call_graph_edges"
    ADD_RUNTIME_SCOPE_CALL_CHAIN_EDGES = "_add_runtime_scope_call_chain_edges"
    ADD_SAME_FILE_EDGES = "_add_same_file_edges"
    ADD_SECRET_ENDPOINT_EDGES = "_add_secret_endpoint_edges"
    ADD_TAINT_CHAIN_EDGES = "_add_taint_chain_edges"
    ADD_TRANSITIVE_IMPORT_EDGES = "_add_transitive_import_edges"


class FindingComponent(str, Enum):
    """The typed evidence components a finding context can link to (doc 09 sec. 9.2)."""

    SOURCE_SLICE = "source_slice"
    REQUEST_CONTRACT = "request_contract"
    FLOW_PATH = "flow_path"
    PROVENANCE = "provenance"
    COMPLETENESS = "completeness"
    CORRELATIONS = "correlations"
    VALIDATION = "validation"


class AnalysisRef(ContractModel):
    """Immutable, revision-bound reference to one privileged analysis (doc 09 sec. 5.1)."""

    analysis_id: _BoundedOpaqueToken
    analysis_revision: _BoundedOpaqueToken
    projection_revision: _BoundedOpaqueToken
    analysis_kind: AnalysisKind


class EvidenceRef(ContractModel):
    """Revision-bound anchor a material claim resolves to (doc 09 sec. 5.1, MCP-AI-016)."""

    analysis_id: _BoundedOpaqueToken
    analysis_revision: _BoundedOpaqueToken
    projection_revision: _BoundedOpaqueToken
    scoped_evidence_digest: _EvidenceDigest
    finding_id: _BoundedOpaqueToken | None = None
    asset_ref: _BoundedOpaqueToken | None = None
    coordinate_space: _BoundedOpaqueToken | None = None
    span: tuple[StrictNonNegativeInt, StrictNonNegativeInt] | None = None

    @model_validator(mode="after")
    def _consistent_coordinates(self) -> EvidenceRef:
        if (self.coordinate_space is None) is not (self.span is None):
            raise ValueError("evidence coordinate space and span must be provided together")
        if self.span is not None and self.span[1] <= self.span[0]:
            raise ValueError("evidence span must be non-empty")
        return self

    def matches_analysis(self, analysis_ref: AnalysisRef) -> bool:
        """Return whether this evidence belongs to the exact immutable analysis projection."""

        return (
            self.analysis_id == analysis_ref.analysis_id
            and self.analysis_revision == analysis_ref.analysis_revision
            and self.projection_revision == analysis_ref.projection_revision
        )

    def matches_subject(
        self,
        *,
        finding_id: str | None,
        asset_ref: str | None,
    ) -> bool:
        """Return whether both optional subject bindings match exactly, including absence."""

        return self.finding_id == finding_id and self.asset_ref == asset_ref


class FeatureAvailability(ContractModel):
    """Per-feature availability so reduced coverage is never mistaken for a clean result."""

    feature: Literal[
        "runtime_observation",
        "source_slice",
        "request_contract",
        "flow_path",
        "correlations",
        "provenance",
        "completeness",
        "external_validation",
    ]
    state: AvailabilityState
    reason_code: ReasonCode | None = None

    @model_validator(mode="after")
    def _consistent_feature_state(self) -> FeatureAvailability:
        allowed: dict[tuple[str, AvailabilityState], frozenset[ReasonCode | None]] = {
            ("runtime_observation", AvailabilityState.AVAILABLE): frozenset({None}),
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
            ("runtime_observation", AvailabilityState.TRUNCATED): frozenset(
                {
                    ReasonCode.COLLECTOR_EVIDENCE_INCOMPLETE,
                    ReasonCode.LEGACY_RESUME_RUNTIME_OBSERVATION_UNKNOWN,
                    ReasonCode.RUNTIME_OBSERVATION_REASON_UNSPECIFIED,
                }
            ),
            ("runtime_observation", AvailabilityState.UNAVAILABLE): frozenset(
                {
                    ReasonCode.RUNTIME_OBSERVATION_MARKER_MISSING,
                    ReasonCode.RUNTIME_OBSERVATION_REASON_UNSPECIFIED,
                }
            ),
            ("source_slice", AvailabilityState.AVAILABLE): frozenset({None}),
            ("source_slice", AvailabilityState.UNAVAILABLE): frozenset(
                {ReasonCode.SOURCE_NOT_COLLECTED}
            ),
            ("request_contract", AvailabilityState.AVAILABLE): frozenset({None}),
            ("request_contract", AvailabilityState.UNAVAILABLE): frozenset(
                {ReasonCode.REQUEST_CONTRACT_NOT_DETECTED}
            ),
            ("flow_path", AvailabilityState.AVAILABLE): frozenset({None}),
            ("flow_path", AvailabilityState.UNAVAILABLE): frozenset(
                {ReasonCode.FLOW_PATH_NOT_DETECTED}
            ),
            ("correlations", AvailabilityState.AVAILABLE): frozenset({None}),
            ("correlations", AvailabilityState.UNAVAILABLE): frozenset(
                {ReasonCode.CORRELATIONS_NOT_DETECTED}
            ),
            ("provenance", AvailabilityState.AVAILABLE): frozenset({None}),
            ("provenance", AvailabilityState.TRUNCATED): frozenset(
                {ReasonCode.PROVENANCE_INCOMPLETE}
            ),
            ("provenance", AvailabilityState.UNAVAILABLE): frozenset(
                {ReasonCode.PROVENANCE_NOT_AVAILABLE}
            ),
            ("completeness", AvailabilityState.AVAILABLE): frozenset({None}),
            (
                "external_validation",
                AvailabilityState.NOT_COLLECTED,
            ): frozenset(
                {
                    ReasonCode.COLLABORATION_TIER_NOT_ENABLED,
                    ReasonCode.COLLABORATION_EVIDENCE_NOT_COLLECTED,
                }
            ),
        }
        reasons = allowed.get((self.feature, self.state))
        if reasons is None or self.reason_code not in reasons:
            raise ValueError("feature state and reason_code are inconsistent")
        return self


class StageCompleteness(ContractModel):
    """Per-stage completeness with a stable reason and affected count."""

    stage: AnalysisStage
    state: AvailabilityState
    reason_code: ReasonCode | None = None
    affected_count: StrictNonNegativeInt | None = None

    @model_validator(mode="after")
    def _consistent_stage_state(self) -> StageCompleteness:
        expected = {
            AvailabilityState.AVAILABLE: None,
            AvailabilityState.FAILED: ReasonCode.ANALYSIS_ISSUE,
            AvailabilityState.UNAVAILABLE: ReasonCode.RETRYABLE,
        }.get(self.state)
        if (
            self.state
            not in {
                AvailabilityState.AVAILABLE,
                AvailabilityState.FAILED,
                AvailabilityState.UNAVAILABLE,
            }
            or self.reason_code != expected
        ):
            raise ValueError("stage state and reason_code are inconsistent")
        if self.state is AvailabilityState.AVAILABLE:
            if self.affected_count is not None:
                raise ValueError("available stage must not carry an affected count")
        elif self.affected_count is None:
            raise ValueError("reduced stage must carry an affected count")
        return self


class AnalysisCounts(ContractModel):
    findings: StrictNonNegativeInt
    assets: StrictNonNegativeInt
    correlations: StrictNonNegativeInt
    clusters: StrictNonNegativeInt


class CorrelationQuality(ContractModel):
    """Closed raw-free quality counters for the persisted correlation graph."""

    state: Literal["complete", "truncated", "unavailable"]
    reason_code: ReasonCode
    candidate_attempts: StrictIJSONNonNegativeInt | None = None
    emitted: StrictIJSONNonNegativeInt | None = None
    duplicate_dropped: StrictIJSONNonNegativeInt | None = None
    truncated_candidates: StrictIJSONNonNegativeInt | None = None
    truncated_candidates_lower_bound: StrictIJSONNonNegativeInt | None = None
    truncated_candidates_unknown: StrictIJSONNonNegativeInt | None = None

    @model_validator(mode="after")
    def _consistent_quality(self) -> CorrelationQuality:
        counters = (
            self.candidate_attempts,
            self.emitted,
            self.duplicate_dropped,
            self.truncated_candidates,
            self.truncated_candidates_lower_bound,
            self.truncated_candidates_unknown,
        )
        if self.state == "unavailable":
            if self.reason_code not in {
                ReasonCode.CORRELATION_QUALITY_MARKER_MISSING,
                ReasonCode.CORRELATION_QUALITY_INVALID,
                ReasonCode.LEGACY_RESUME_CORRELATION_QUALITY_UNKNOWN,
            } or any(value is not None for value in counters):
                raise ValueError("unavailable correlation quality is inconsistent")
            return self
        expected_reason = (
            ReasonCode.CORRELATION_GRAPH_TRUNCATED
            if self.state == "truncated"
            else ReasonCode.CORRELATION_ANALYSIS_COMPLETE
        )
        if self.reason_code is not expected_reason or any(value is None for value in counters):
            raise ValueError("correlation quality state is inconsistent")
        assert self.candidate_attempts is not None
        assert self.emitted is not None
        assert self.duplicate_dropped is not None
        assert self.truncated_candidates is not None
        assert self.truncated_candidates_lower_bound is not None
        assert self.truncated_candidates_unknown is not None
        if self.candidate_attempts != self.emitted + self.duplicate_dropped:
            raise ValueError("correlation quality candidate counts are inconsistent")
        if (
            self.truncated_candidates + self.truncated_candidates_unknown
            != self.truncated_candidates_lower_bound
        ):
            raise ValueError("correlation quality truncation counts are inconsistent")
        if (self.state == "truncated") is not (self.truncated_candidates_lower_bound > 0):
            raise ValueError("correlation quality truncation state is inconsistent")
        return self


class AuthorizedAnalysis(ContractModel):
    """One entry from ``list_authorized_analyses`` (doc 09 sec. 9.2) — opaque, no raw path/job id."""

    analysis_id: _BoundedOpaqueToken
    dashboard_analysis_ref: str | None = Field(
        default=None, pattern=r"^dashboard-analysis-[0-9a-f]{32}$"
    )
    analysis_kind: AnalysisKind
    finalization_state: FinalizationState
    counts: AnalysisCounts


class AuthorizedAnalysisPage(ContractModel):
    """One exact page of analyses authorized by the current protected grant."""

    schema_version: Literal["mcp-ai-analysis-9"] = ANALYSIS_SCHEMA_VERSION
    analyses: tuple[AuthorizedAnalysis, ...] = Field(max_length=100)
    dashboard_analysis_ref: str | None = Field(
        default=None,
        pattern=r"^dashboard-analysis-[0-9a-f]{32}$",
    )
    total: StrictNonNegativeInt
    returned: StrictNonNegativeInt
    truncated: StrictBool
    next_cursor: _BoundedCursor | None = None

    @model_validator(mode="after")
    def _consistent_page(self) -> AuthorizedAnalysisPage:
        if (
            self.returned != len(self.analyses)
            or self.total < self.returned
            or self.truncated != (self.next_cursor is not None)
        ):
            raise ValueError("authorized-analysis page counts and continuation must agree")
        return self


class AnalysisManifest(ContractModel):
    """Describes an analysis without loading all findings (doc 09 sec. 7.2 MCP-AI-010, sec. 9.2)."""

    schema_version: Literal["mcp-ai-analysis-9"] = ANALYSIS_SCHEMA_VERSION
    ref: AnalysisRef
    evidence_ref: EvidenceRef
    finalization_state: FinalizationState
    counts: AnalysisCounts
    parser_identities: tuple[ParserIdentity, ...] = Field(default=(), max_length=10)
    rule_identities: tuple[_RuleIdentity, ...] = Field(default=(), max_length=1_000)
    rule_identities_total: StrictNonNegativeInt
    rule_identities_truncated: StrictBool = False
    correlator_identities: tuple[str, ...] = ()
    correlation_quality: CorrelationQuality
    feature_availability: tuple[FeatureAvailability, ...] = ()
    stage_completeness: tuple[StageCompleteness, ...] = ()

    @model_validator(mode="after")
    def _canonical_registries(self) -> AnalysisManifest:
        if not self.evidence_ref.matches_analysis(
            self.ref
        ) or not self.evidence_ref.matches_subject(finding_id=None, asset_ref=None):
            raise ValueError("manifest evidence must match its aggregate analysis claim")
        features = tuple(item.feature for item in self.feature_availability)
        if len(features) != len(set(features)):
            raise ValueError("feature availability must contain unique features")
        if self.rule_identities != tuple(sorted(set(self.rule_identities))):
            raise ValueError("rule identities must be sorted and unique")
        if self.parser_identities != tuple(sorted(set(self.parser_identities))):
            raise ValueError("parser identities must be sorted and unique")
        if self.rule_identities_total < len(
            self.rule_identities
        ) or self.rule_identities_truncated is not (
            self.rule_identities_total > len(self.rule_identities)
        ):
            raise ValueError("rule identity counts and truncation must agree")
        stages = tuple(item.stage.value for item in self.stage_completeness)
        if len(stages) != len(set(stages)) or stages != tuple(sorted(stages)):
            raise ValueError("stage completeness must be sorted and unique")
        return self


class FindingContextLink(ContractModel):
    """A typed link from a finding to one evidence component and its availability.

    ``anchor`` is populated only on an available ``source_slice`` link: a server-issued opaque AEAD
    ``slice_anchor_id`` bound to the protected grant/analysis/source context and replayed into
    ``plan_source_disclosure`` (doc 09 sec. 9.2, VAL-038).
    """

    component: FindingComponent
    state: AvailabilityState
    evidence_ref: EvidenceRef
    reason_code: ReasonCode | None = None
    anchor: _SliceAnchor | None = None

    @model_validator(mode="after")
    def _consistent_component_state(self) -> FindingContextLink:
        allowed: dict[
            tuple[FindingComponent, AvailabilityState],
            frozenset[ReasonCode | None],
        ] = {
            (FindingComponent.SOURCE_SLICE, AvailabilityState.AVAILABLE): frozenset({None}),
            (
                FindingComponent.SOURCE_SLICE,
                AvailabilityState.NOT_COLLECTED,
            ): frozenset({ReasonCode.SOURCE_DISCLOSURE_NOT_PROVISIONED}),
            (
                FindingComponent.SOURCE_SLICE,
                AvailabilityState.UNAVAILABLE,
            ): frozenset(
                {
                    ReasonCode.SOURCE_NOT_COLLECTED,
                    ReasonCode.SOURCE_ARTIFACT_UNAVAILABLE,
                }
            ),
            (
                FindingComponent.REQUEST_CONTRACT,
                AvailabilityState.AVAILABLE,
            ): frozenset({None}),
            (
                FindingComponent.REQUEST_CONTRACT,
                AvailabilityState.UNAVAILABLE,
            ): frozenset({ReasonCode.REQUEST_CONTRACT_NOT_DETECTED}),
            (FindingComponent.FLOW_PATH, AvailabilityState.AVAILABLE): frozenset({None}),
            (
                FindingComponent.FLOW_PATH,
                AvailabilityState.UNAVAILABLE,
            ): frozenset({ReasonCode.FLOW_PATH_NOT_DETECTED}),
            (FindingComponent.PROVENANCE, AvailabilityState.AVAILABLE): frozenset({None}),
            (
                FindingComponent.PROVENANCE,
                AvailabilityState.UNAVAILABLE,
            ): frozenset({ReasonCode.PROVENANCE_NOT_AVAILABLE}),
            (
                FindingComponent.COMPLETENESS,
                AvailabilityState.AVAILABLE,
            ): frozenset({None}),
            (
                FindingComponent.COMPLETENESS,
                AvailabilityState.UNAVAILABLE,
            ): frozenset({ReasonCode.COMPLETENESS_NOT_AVAILABLE}),
            (
                FindingComponent.CORRELATIONS,
                AvailabilityState.AVAILABLE,
            ): frozenset({None}),
            (
                FindingComponent.CORRELATIONS,
                AvailabilityState.UNAVAILABLE,
            ): frozenset({ReasonCode.CORRELATIONS_NOT_DETECTED}),
            (
                FindingComponent.VALIDATION,
                AvailabilityState.NOT_COLLECTED,
            ): frozenset(
                {
                    ReasonCode.COLLABORATION_TIER_NOT_ENABLED,
                    ReasonCode.COLLABORATION_EVIDENCE_NOT_COLLECTED,
                }
            ),
        }
        reasons = allowed.get((self.component, self.state))
        if reasons is None or self.reason_code not in reasons:
            raise ValueError("finding component state and reason_code are inconsistent")
        if self.anchor is not None and (
            self.component is not FindingComponent.SOURCE_SLICE
            or self.state is not AvailabilityState.AVAILABLE
        ):
            raise ValueError("only an available source link may carry an anchor")
        return self


class FindingSummary(ContractModel):
    """Bounded finding summary returned by ``query_findings`` (doc 09 sec. 9.2 MCP-AI-011)."""

    schema_version: Literal["mcp-ai-analysis-9"] = ANALYSIS_SCHEMA_VERSION
    finding_id: _BoundedOpaqueToken
    evidence_ref: EvidenceRef
    dashboard_finding_ref: str | None = Field(
        default=None, pattern=r"^dashboard-finding-[0-9a-f]{32}$"
    )
    category: str
    severity: str
    confidence: str
    title: str
    value_type: str | None = None
    extracted_value: str = Field(default="", max_length=2048)
    value_truncated: StrictBool = False
    meaning: FindingMeaning
    route_inventory: RouteInventorySummary | None = None
    tags: tuple[str, ...] = ()
    tags_total: StrictIJSONNonNegativeInt
    tags_truncated: StrictBool
    asset_ref: _BoundedOpaqueToken | None = None
    risk_tier: str | None = None
    risk_score_permille: StrictNonNegativeInt | None = None
    raw_severity: str | None = None
    raw_risk_tier: str | None = None
    raw_risk_score_permille: StrictNonNegativeInt | None = None
    is_noise: StrictBool = False
    confirmed: StrictBool = False
    likely_false_positive: StrictBool = False

    @model_validator(mode="after")
    def _consistent_evidence_subject(self) -> FindingSummary:
        if not self.evidence_ref.matches_subject(
            finding_id=self.finding_id,
            asset_ref=self.asset_ref,
        ):
            raise ValueError("finding evidence must match its finding and asset subjects")
        if self.tags_total < len(self.tags) or self.tags_truncated is not (
            self.tags_total > len(self.tags)
        ):
            raise ValueError("finding tag counts and truncation must agree")
        route_inventory_required = self.category == "endpoint" and self.value_type in ROUTE_DEFINITION_VALUE_TYPES
        if route_inventory_required is not (self.route_inventory is not None):
            raise ValueError("route inventory must exist exactly for shared route finding types")
        return self


class FindingContext(ContractModel):
    """A finding summary plus typed availability links to its evidence (doc 09 MCP-AI-012)."""

    schema_version: Literal["mcp-ai-analysis-9"] = ANALYSIS_SCHEMA_VERSION
    analysis_ref: AnalysisRef
    evidence_ref: EvidenceRef
    summary: FindingSummary
    links: tuple[FindingContextLink, ...] = ()

    @model_validator(mode="after")
    def _consistent_evidence_bindings(self) -> FindingContext:
        subject = {
            "finding_id": self.summary.finding_id,
            "asset_ref": self.summary.asset_ref,
        }
        refs = (
            self.evidence_ref,
            self.summary.evidence_ref,
            *(link.evidence_ref for link in self.links),
        )
        if any(
            not ref.matches_analysis(self.analysis_ref) or not ref.matches_subject(**subject)
            for ref in refs
        ):
            raise ValueError("finding-context evidence bindings are inconsistent")
        return self


class CappedPassTelemetry(ContractModel):
    """One allowlisted correlation pass and its dropped-candidate lower bound."""

    pass_name: CappedPassName
    dropped_lower_bound: StrictNonNegativeInt


class CompletenessTelemetry(ContractModel):
    """Closed, non-sensitive loss counters for one completeness issue."""

    event_count: StrictNonNegativeInt | None = None
    failure_count: StrictNonNegativeInt | None = None
    discovered: StrictNonNegativeInt | None = None
    retained: StrictNonNegativeInt | None = None
    dropped: StrictNonNegativeInt | None = None
    request_limit: _CompletenessCounter | None = None
    websocket_limit: _CompletenessCounter | None = None
    resumable_frontier: StrictBool | None = None
    truncated: StrictBool | None = None
    status_codes: tuple[StrictNonNegativeInt, ...] = Field(
        default=(),
        max_length=MAX_COMPLETENESS_STATUS_CODES,
    )
    status_codes_truncated: StrictBool = False
    truncated_candidates: StrictNonNegativeInt | None = None
    truncated_candidates_lower_bound: StrictNonNegativeInt | None = None
    truncated_candidates_unknown: StrictNonNegativeInt | None = None
    capped_passes: tuple[CappedPassTelemetry, ...] = ()
    partial_results: StrictBool | None = None
    work: StrictIJSONNonNegativeInt | None = None
    max_work: StrictIJSONNonNegativeInt | None = None
    processed: StrictIJSONNonNegativeInt | None = None
    limit: StrictIJSONNonNegativeInt | None = None
    max_depth: StrictIJSONNonNegativeInt | None = None
    value_length: StrictIJSONNonNegativeInt | None = None
    max_value_length: StrictIJSONNonNegativeInt | None = None
    produced: StrictIJSONNonNegativeInt | None = None

    @model_validator(mode="after")
    def _canonical_capped_passes(self) -> CompletenessTelemetry:
        pass_names = tuple(item.pass_name.value for item in self.capped_passes)
        if len(pass_names) != len(set(pass_names)) or pass_names != tuple(sorted(pass_names)):
            raise ValueError("capped passes must be sorted and unique")
        return self

    @model_serializer(mode="wrap")
    def _omit_inapplicable_route_fields(
        self,
        handler: SerializerFunctionWrapHandler,
    ) -> dict[str, object]:
        payload = cast(dict[str, object], handler(self))
        for field_name in _CLOSED_INCOMPLETE_TELEMETRY_FIELD_NAMES:
            if getattr(self, field_name) is None:
                payload.pop(field_name, None)
        return payload


class CompletenessIssueView(ContractModel):
    code: CompletenessIssueCode
    stage: AnalysisStage
    state: AvailabilityState
    reason_code: ReasonCode
    affected_count: StrictNonNegativeInt
    telemetry: CompletenessTelemetry | None = None

    @model_validator(mode="after")
    def _consistent_issue_state(self) -> CompletenessIssueView:
        expected = {
            AvailabilityState.FAILED: ReasonCode.ANALYSIS_ISSUE,
            AvailabilityState.UNAVAILABLE: ReasonCode.RETRYABLE,
        }.get(self.state)
        if expected is None or self.reason_code is not expected:
            raise ValueError("completeness issue state and reason_code are inconsistent")
        expected_incomplete_fields = _CLOSED_INCOMPLETE_TELEMETRY_FIELDS.get(self.code)
        if expected_incomplete_fields is not None:
            if self.stage is not AnalysisStage.ANALYZE or self.telemetry is None:
                raise ValueError("typed analysis-limit issues require analyze-stage telemetry")
            populated = self.telemetry.model_dump(
                mode="python",
                exclude_defaults=True,
                exclude_none=True,
            )
            if self.telemetry.partial_results is not True or set(populated) != {
                "partial_results",
                *expected_incomplete_fields,
            }:
                raise ValueError("analysis-limit telemetry does not match its issue code")
            if self.code is CompletenessIssueCode.ROUTE_STATIC_RESOLUTION_BUDGET_EXHAUSTED:
                if (
                    self.telemetry.work is None
                    or self.telemetry.max_work is None
                    or self.telemetry.work <= self.telemetry.max_work
                ):
                    raise ValueError("route static work exhaustion arithmetic is invalid")
            elif self.code is CompletenessIssueCode.ROUTE_AST_NODE_BUDGET_EXHAUSTED:
                if (
                    self.telemetry.processed is None
                    or self.telemetry.limit is None
                    or self.telemetry.processed < self.telemetry.limit
                ):
                    raise ValueError("route AST exhaustion arithmetic is invalid")
            elif self.code is CompletenessIssueCode.ROUTE_STATIC_VALUE_LENGTH_EXHAUSTED:
                if (
                    self.telemetry.value_length is None
                    or self.telemetry.max_value_length is None
                    or self.telemetry.value_length <= self.telemetry.max_value_length
                ):
                    raise ValueError("route value-length exhaustion arithmetic is invalid")
            elif self.code is CompletenessIssueCode.ROUTE_CATALOG_ITEM_BUDGET_EXHAUSTED:
                if (
                    self.telemetry.processed is None
                    or self.telemetry.limit is None
                    or self.telemetry.processed <= self.telemetry.limit
                ):
                    raise ValueError("route catalog exhaustion arithmetic is invalid")
            elif self.code is CompletenessIssueCode.ROUTE_FINDING_BUDGET_EXHAUSTED:
                if (
                    self.telemetry.produced is None
                    or self.telemetry.limit is None
                    or self.telemetry.produced < self.telemetry.limit
                ):
                    raise ValueError("route finding exhaustion arithmetic is invalid")
        elif self.telemetry is not None and any(
            getattr(self.telemetry, field_name) is not None
            for field_name in _CLOSED_INCOMPLETE_TELEMETRY_FIELD_NAMES
        ):
            raise ValueError("analysis-limit telemetry is forbidden for non-typed issue codes")
        return self


class AnalysisCompletenessView(ContractModel):
    """Queryable completeness (doc 09 sec. 9.2 MCP-AI-017)."""

    schema_version: Literal["mcp-ai-analysis-9"] = ANALYSIS_SCHEMA_VERSION
    analysis_ref: AnalysisRef
    evidence_ref: EvidenceRef
    status: Literal["complete", "partial", "failed", "cancelled"]
    stage_completeness: tuple[StageCompleteness, ...] = ()
    issues: tuple[CompletenessIssueView, ...] = Field(default=(), max_length=100)
    total: StrictNonNegativeInt
    returned: StrictNonNegativeInt
    issues_truncated: StrictBool = False
    truncated: StrictBool = False
    next_cursor: _BoundedCursor | None = None

    @model_validator(mode="after")
    def _consistent_page(self) -> AnalysisCompletenessView:
        if not self.evidence_ref.matches_analysis(
            self.analysis_ref
        ) or not self.evidence_ref.matches_subject(finding_id=None, asset_ref=None):
            raise ValueError("completeness evidence must match its aggregate analysis claim")
        if (
            self.returned != len(self.issues)
            or self.total < self.returned
            or self.issues_truncated is not self.truncated
            or self.truncated != (self.next_cursor is not None)
        ):
            raise ValueError("completeness page counts and continuation must agree")
        stages = tuple(item.stage.value for item in self.stage_completeness)
        if len(stages) != len(set(stages)) or stages != tuple(sorted(stages)):
            raise ValueError("stage completeness must be sorted and unique")
        if self.status == "complete" and (
            self.issues
            or any(
                stage.state is not AvailabilityState.AVAILABLE for stage in self.stage_completeness
            )
        ):
            raise ValueError("complete analysis cannot carry reduced-coverage evidence")
        return self


class FindingSortKey(str, Enum):
    """The allowed deterministic sort keys for ``query_findings`` (no expression language)."""

    SEVERITY = "severity"
    CONFIDENCE = "confidence"
    RISK = "risk"
    FINDING_ID = "finding_id"


class FindingQuery(ContractModel):
    """Deterministic finding filter/sort (doc 09 sec. 9.2 MCP-AI-011).

    Every filter is an exact value or a bounded literal substring; no regex or expression language.
    ``literal`` is a case-insensitive substring match on the original projected title, capped at 256 scalars.
    """

    schema_version: Literal["mcp-ai-analysis-9"] = ANALYSIS_SCHEMA_VERSION
    category: str | None = None
    severity: str | None = None
    confidence: str | None = None
    risk_tier: str | None = None
    value_type: str | None = None
    tag: str | None = None
    is_noise: bool | None = None
    confirmed: bool | None = None
    likely_false_positive: bool | None = None
    literal: str | None = Field(default=None, max_length=256)
    dashboard_finding_ref: str | None = Field(
        default=None,
        pattern=r"^dashboard-finding-[0-9a-f]{32}$",
    )
    sort: FindingSortKey = FindingSortKey.SEVERITY


class FindingQueryPage(ContractModel):
    """One bounded, revision-bound page of finding summaries (doc 09 sec. 9.2 MCP-AI-011)."""

    schema_version: Literal["mcp-ai-analysis-9"] = ANALYSIS_SCHEMA_VERSION
    analysis_ref: AnalysisRef
    findings: tuple[FindingSummary, ...]
    total: StrictNonNegativeInt
    returned: StrictNonNegativeInt
    truncated: bool
    next_cursor: _BoundedCursor | None = None

    @model_validator(mode="after")
    def _consistent_page(self) -> FindingQueryPage:
        if (
            self.returned != len(self.findings)
            or self.total < self.returned
            or self.truncated != (self.next_cursor is not None)
        ):
            raise ValueError("finding page counts and continuation must agree")
        if any(
            not finding.evidence_ref.matches_analysis(self.analysis_ref)
            for finding in self.findings
        ):
            raise ValueError("finding page evidence revisions must match analysis_ref")
        return self
