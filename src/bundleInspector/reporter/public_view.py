"""Explicit allowlist projection for public/API/MCP report access."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import math
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Literal, TypeVar

from pydantic import BaseModel, ConfigDict, Field, StrictBool, model_validator

from bundleInspector.core.completeness_limits import (
    HEADLESS_RUNTIME_OBSERVATION_LIMIT_CODE,
    MAX_COMPLETENESS_STATUS_CODES,
)
from bundleInspector.core.correlation_quality import (
    MAX_IJSON_INTEGER,
    correlation_quality_marker,
)
from bundleInspector.core.finding_semantics import (
    ROUTE_INVENTORY_INCOMPLETE_CODES,
    is_semantic_occurrence_incomplete_candidate,
    project_route_incomplete_details,
    project_semantic_occurrence_incomplete_details,
)
from bundleInspector.core.informational_events import status_issues
from bundleInspector.core.report_finalizer import is_closed_runtime_observation_limit_issue
from bundleInspector.core.runtime_observation import runtime_observation_marker
from bundleInspector.core.triage import (
    finding_effective_risk_score,
    finding_effective_risk_tier,
    finding_effective_severity,
    finding_is_noise,
)
from bundleInspector.reporter.redaction import (
    REDACTED,
    _SecretReplacementIndex,
    _SecretReplacements,
    is_compatible_redaction_mask,
    redact_text,
    semantic_secret_variants,
)
from bundleInspector.storage.models import (
    Category,
    Cluster,
    Correlation,
    Finding,
    FindingMeaning,
    JSAsset,
    Report,
    RiskTier,
    Severity,
)

PublicPageKind = Literal["findings", "assets", "correlations", "clusters"]
PUBLIC_PROJECTION_SCHEMA_VERSION: Literal[6] = 6
_MAX_HEADER_ITEMS = 100
_MAX_CLUSTER_FINDING_IDS = 100
_MAX_CURSOR_LENGTH = 4096
_MAX_PUBLIC_SCALAR_INPUT = 65_536
_MAX_PUBLIC_COUNTER = (1 << 63) - 1
_PUBLIC_ISSUE_CODES = (
    frozenset(
        {
            "analysis_exception",
            "analysis_parse_result_missing",
            "asset_analysis_failed",
            "asset_analysis_incomplete",
            "asset_analyzed_as_text",
            "ast_persistence_skipped_large",
            "browser_response_too_large",
            "collector_cap_events_truncated",
            "collector_cap_invalid",
            "collector_retryable_failures_truncated",
            "collector_telemetry_invalid",
            "collector_terminal_failures_truncated",
            "correlation_graph_truncated",
            "crawl_cap_reached",
            "crawl_terminal_failure",
            "crawl_transient_failure",
            "crawl_url_blocked",
            "custom_rule_analysis_incomplete",
            "degraded_parse",
            "dependency_frontier_guard",
            "dependency_frontier_ir_failed",
            "dependency_frontier_truncated",
            "download_http_rejected",
            "download_policy_skip",
            "download_transient_failure",
            "finding_enrichment_failed",
            "first_party_asset_storage_ceiling",
            "first_party_limits_bypassed",
            "headless_browser_link_limit",
            "headless_crawl_failed",
            "headless_interactive_element_limit",
            "headless_link_navigation_http_terminal",
            "headless_link_navigation_policy_blocked",
            "headless_max_pages_reached",
            "headless_navigation_http_terminal",
            "headless_page_link_limit",
            "headless_response_body_admission_cap",
            "headless_route_discovery_limit",
            "headless_route_exploration_limit",
            "headless_runtime_observation_limit",
            "ir_truncated",
            "local_component_malformed",
            "local_component_truncated",
            "local_component_unsupported",
            "local_diagnostic_cap",
            "local_file_oversized",
            "local_file_unreadable",
            "local_path_blocked",
            "local_sourcemap_blocked",
            "local_sourcemap_missing",
            "local_sourcemap_oversized",
            "local_sourcemap_unreadable",
            "max_js_files_reached",
            "multi_target_target_blocked",
            "multi_target_target_failed",
            "manifest_access_denied",
            "manifest_redirect_limit_exceeded",
            "manifest_redirect_not_followed",
            "manifest_request_policy_blocked",
            "manifest_response_too_large",
            "navigation_policy_blocked",
            "normalization_exception",
            "normalization_failed",
            "parallel_worker_timeout",
            "parse_exception",
            "parse_failed",
            "parse_incomplete",
            "rule_analysis_incomplete",
            "report_mcp_publication_unavailable",
            "report_persistence_failed",
            "resume_cap_loss_ledger_invalid",
            "resume_parse_source_missing",
            "server_info_incomplete",
            "sourcemap_mapping_truncated",
            "sourcemap_provenance_bases_truncated",
            "sourcemap_provenance_resolution_failed",
            "sourcemap_resolution_failed",
            "sourcemap_supplemental_sources_truncated",
            "virtual_source_analysis_incomplete",
            "static_http_terminal",
            "static_max_pages_reached",
            "static_page_link_limit",
            "static_redirect_limit_exceeded",
            "static_redirect_not_followed",
            "static_request_policy_blocked",
            "static_response_too_large",
        }
    )
    | ROUTE_INVENTORY_INCOMPLETE_CODES
)
_PUBLIC_ISSUE_STAGES = frozenset(
    {
        "analyze",
        "classify",
        "collect",
        "complete",
        "correlate",
        "crawl",
        "download",
        "init",
        "normalize",
        "parse",
        "report",
        "resume",
    }
)
_PUBLIC_NUMERIC_DETAIL_KEYS = frozenset(
    {
        "affected_count",
        "affected_hosts",
        "analyzed_bytes",
        "analyzed_count",
        "assets_over_default_size",
        "attempts",
        "base_cap",
        "base_count",
        "byte_cap",
        "bytes",
        "candidate_count",
        "depth_cap_hit",
        "discovered",
        "dropped",
        "error_count",
        "event_cap",
        "event_count",
        "exception_cap_hit",
        "failure_count",
        "http_status",
        "largest_bytes",
        "limit",
        "loop_cap_hit",
        "max_call_depth",
        "max_depth",
        "max_exception_states",
        "max_loop_iterations",
        "max_value_length",
        "max_work",
        "occurrence_cap",
        "occurrence_count",
        "partial",
        "partial_results",
        "processed",
        "produced",
        "redirect_hops_uncounted",
        "request_limit",
        "resumable_frontier",
        "retained",
        "retained_bytes",
        "server_throttle_retries",
        "skipped_count",
        "source_cap",
        "source_count",
        "status",
        "status_codes_truncated",
        "timeout_seconds",
        "truncated",
        "truncated_candidates",
        "truncated_candidates_lower_bound",
        "truncated_candidates_unknown",
        "unbounded_hosts_total",
        "unpaced_requests",
        "value_length",
        "virtual_source",
        "websocket_limit",
        "work",
        "work_cap_hit",
    }
)
_PUBLIC_INTEGER_SEQUENCE_DETAIL_KEYS = frozenset({"status_codes"})
_PUBLIC_STRICT_INTEGER_DETAIL_KEYS = frozenset({"request_limit", "websocket_limit"})
# Fixed request-reconstruction coverage reasons (F02 §6.2, §9.2) by (component, phase).
# `rules.source_syntax.SYNTAX_INDEX_UNAVAILABLE_REASONS` and the endpoint detector own them.
_PUBLIC_REQUEST_COVERAGE_REASONS: dict[tuple[str, str], frozenset[str]] = {
    ("source_syntax", "syntax_inventory"): frozenset(
        f"syntax_index_unavailable:{cause}" for cause in (
            "raw_ast_missing", "regex_fallback", "partial_ast", "source_view_missing",
            "source_view_partial", "source_binding_invalid", "source_unavailable",
            "source_hash_mismatch",
        )
    ),
    ("endpoint_detector", "request_site_recovery"): frozenset({
        "request_sites_unpublished", "request_site_recovery_budget_exhausted",
    }),
}
_PUBLIC_CAPPED_PASS_NAMES = frozenset(
    {
        "_add_call_graph_edges",
        "_add_config_edges",
        "_add_dynamic_import_edges",
        "_add_execution_call_chain_edges",
        "_add_execution_chain_edges",
        "_add_execution_scope_call_chain_edges",
        "_add_import_call_chain_edges",
        "_add_import_chain_edges",
        "_add_import_edges",
        "_add_import_scope_call_chain_edges",
        "_add_initiator_chain_edges",
        "_add_initiator_execution_call_chain_edges",
        "_add_initiator_execution_scope_call_chain_edges",
        "_add_inter_module_call_edges",
        "_add_load_context_call_chain_edges",
        "_add_load_context_chain_edges",
        "_add_load_context_downstream_call_chain_edges",
        "_add_load_context_execution_call_chain_edges",
        "_add_load_context_execution_chain_edges",
        "_add_load_context_execution_scope_call_chain_edges",
        "_add_load_context_import_call_chain_edges",
        "_add_load_context_import_chain_edges",
        "_add_load_context_import_scope_call_chain_edges",
        "_add_load_context_initiator_call_chain_edges",
        "_add_load_context_initiator_scope_call_chain_edges",
        "_add_load_context_runtime_execution_call_graph_edges",
        "_add_load_context_runtime_execution_graph_edges",
        "_add_load_context_runtime_execution_scope_call_graph_edges",
        "_add_load_context_scope_call_chain_edges",
        "_add_runtime_downstream_call_chain_edges",
        "_add_runtime_edges",
        "_add_runtime_execution_call_graph_edges",
        "_add_runtime_execution_graph_edges",
        "_add_runtime_execution_scope_call_graph_edges",
        "_add_runtime_scope_call_chain_edges",
        "_add_same_file_edges",
        "_add_secret_endpoint_edges",
        "_add_taint_chain_edges",
        "_add_transitive_import_edges",
    }
)

_T = TypeVar("_T")


class PublicProjectionBudgetExceeded(LookupError):
    """A public report projection cannot fit within its caller-supplied work budget."""


@dataclass(frozen=True, slots=True)
class PublicProjectionLimits:
    """Independent construction limits for one immutable public report projection.

    ``max_bytes`` covers retained encoded snapshot bytes plus UTF-8 secret-pattern work. The
    snapshot's ``estimated_bytes`` remains the retained encoded weight only.
    """

    max_items: int
    max_bytes: int
    max_secret_patterns: int
    max_secret_pattern_bytes: int

    def __post_init__(self) -> None:
        values = (
            self.max_items,
            self.max_bytes,
            self.max_secret_patterns,
            self.max_secret_pattern_bytes,
        )
        if any(type(value) is not int or value <= 0 for value in values):
            raise ValueError("public projection limits must be positive integers")


@dataclass(slots=True)
class _PublicProjectionByteBudget:
    max_bytes: int
    used_bytes: int = 0

    def consume(self, size: int) -> None:
        if size > self.max_bytes - self.used_bytes:
            raise PublicProjectionBudgetExceeded("public report projection exceeds its byte budget")
        self.used_bytes += size


_REPORT_CURSOR_MISMATCH = (
    "cursor does not match this report revision and request context; "
    "restart pagination without a cursor"
)


def opaque_public_id(
    signing_key: bytes,
    kind: str,
    raw_id: str,
    *,
    namespace: str = "",
) -> str:
    """Return a stable, non-reversible ID suitable for an untrusted public boundary."""
    payload = f"{kind}\0{namespace}\0{raw_id}".encode("utf-8", "replace")
    digest = hmac.new(signing_key, payload, hashlib.sha256).digest()[:18]
    token = base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")
    return f"{kind}-{token}"


class PublicModel(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class PublicCompletenessIssue(PublicModel):
    code: str
    stage: str
    message: str
    retryable: bool
    affected_count: int = Field(ge=0)
    details: dict[str, object] = Field(default_factory=dict)


class PublicCompleteness(PublicModel):
    status: str
    is_complete: bool
    retryable: bool
    issue_count: int = Field(ge=0)
    issues_truncated: bool
    issues: list[PublicCompletenessIssue] = Field(default_factory=list)


class PublicSummary(PublicModel):
    total_js_files: int = Field(ge=0)
    total_findings: int = Field(ge=0)
    findings_by_severity: dict[str, int]
    findings_by_category: dict[str, int]
    findings_by_tier: dict[str, int]
    total_correlations: int = Field(ge=0)
    total_clusters: int = Field(ge=0)


class PublicRuntimeObservation(PublicModel):
    state: Literal["available", "not_collected", "truncated", "unavailable"]
    reason_code: (
        Literal[
            "analysis_mode_local",
            "collector_evidence_incomplete",
            "collector_evidence_unavailable",
            "legacy_resume_runtime_observation_unknown",
            "runtime_observation_marker_missing",
            "runtime_observation_reason_unspecified",
        ]
        | None
    ) = None
    observed_request_count: int | None = Field(
        default=None,
        strict=True,
        ge=0,
        le=MAX_IJSON_INTEGER,
    )

    @model_validator(mode="after")
    def _consistent_state(self) -> PublicRuntimeObservation:
        reasons = {
            "available": frozenset({None}),
            "not_collected": frozenset(
                {
                    "analysis_mode_local",
                    "collector_evidence_unavailable",
                    "runtime_observation_reason_unspecified",
                }
            ),
            "truncated": frozenset(
                {
                    "collector_evidence_incomplete",
                    "legacy_resume_runtime_observation_unknown",
                    "runtime_observation_reason_unspecified",
                }
            ),
            "unavailable": frozenset(
                {
                    "runtime_observation_marker_missing",
                    "runtime_observation_reason_unspecified",
                }
            ),
        }[self.state]
        if self.reason_code not in reasons:
            raise ValueError("runtime observation state and reason are inconsistent")
        if self.state == "unavailable":
            if self.observed_request_count is not None:
                raise ValueError("unavailable runtime observation must not carry a count")
        elif self.observed_request_count is None:
            raise ValueError("collected runtime observation must carry a count")
        elif self.state == "not_collected" and self.observed_request_count != 0:
            raise ValueError("not-collected runtime observation count must be zero")
        return self


class PublicCorrelationQuality(PublicModel):
    state: Literal["complete", "truncated", "unavailable"]
    reason_code: Literal[
        "correlation_analysis_complete",
        "correlation_graph_truncated",
        "correlation_quality_marker_missing",
        "correlation_quality_invalid",
        "legacy_resume_correlation_quality_unknown",
    ]
    candidate_attempts: int | None = Field(default=None, strict=True, ge=0, le=MAX_IJSON_INTEGER)
    emitted: int | None = Field(default=None, strict=True, ge=0, le=MAX_IJSON_INTEGER)
    duplicate_dropped: int | None = Field(default=None, strict=True, ge=0, le=MAX_IJSON_INTEGER)
    truncated_candidates: int | None = Field(default=None, strict=True, ge=0, le=MAX_IJSON_INTEGER)
    truncated_candidates_lower_bound: int | None = Field(
        default=None,
        strict=True,
        ge=0,
        le=MAX_IJSON_INTEGER,
    )
    truncated_candidates_unknown: int | None = Field(
        default=None,
        strict=True,
        ge=0,
        le=MAX_IJSON_INTEGER,
    )

    @model_validator(mode="after")
    def _consistent_state(self) -> PublicCorrelationQuality:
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
                "correlation_quality_marker_missing",
                "correlation_quality_invalid",
                "legacy_resume_correlation_quality_unknown",
            } or any(value is not None for value in counters):
                raise ValueError("unavailable correlation quality is inconsistent")
            return self
        expected_reason = (
            "correlation_graph_truncated"
            if self.state == "truncated"
            else "correlation_analysis_complete"
        )
        if self.reason_code != expected_reason or any(value is None for value in counters):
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


class PublicEvidence(PublicModel):
    uri: str
    line: int = Field(ge=0)
    column: int = Field(ge=0)
    end_line: int | None = Field(default=None, ge=0)
    end_column: int | None = Field(default=None, ge=0)
    original_uri: str | None = None
    original_line: int | None = Field(default=None, ge=0)
    original_column: int | None = Field(default=None, ge=0)


class PublicFinding(PublicModel):
    id: str
    rule_id: str
    category: str
    severity: str
    confidence: str
    title: str
    description: str
    value_type: str
    meaning: FindingMeaning
    extracted_value: str = ""
    value_truncated: StrictBool = False
    # Compatibility alias for older clients; this now contains the original value.
    masked_value: str
    risk_tier: str | None = None
    risk_score: float = Field(ge=0, allow_inf_nan=False)
    raw_severity: str | None = None
    raw_risk_tier: str | None = None
    raw_risk_score: float | None = Field(default=None, ge=0, allow_inf_nan=False)
    evidence: PublicEvidence
    tags: list[str] = Field(max_length=50)
    tags_total: int = Field(strict=True, ge=0, le=MAX_IJSON_INTEGER)
    tags_truncated: bool = Field(strict=True)
    is_noise: StrictBool = False
    confirmed: StrictBool = False
    likely_false_positive: StrictBool = False
    third_party_file: str | None = None

    @model_validator(mode="after")
    def _consistent_tag_projection(self) -> PublicFinding:
        if self.tags_total < len(self.tags) or self.tags_truncated is not (
            self.tags_total > len(self.tags)
        ):
            raise ValueError("finding tag counts and truncation must agree")
        return self


class PublicAsset(PublicModel):
    id: str
    uri: str
    content_hash: str
    size: int = Field(ge=0)
    source: str
    is_first_party: bool
    status_code: int = Field(ge=0)
    parse_success: bool
    parse_error_count: int = Field(ge=0)


class PublicCorrelation(PublicModel):
    id: str
    edge_type: str
    source_finding_id: str
    target_finding_id: str
    confidence: str
    reasoning: str


class PublicCluster(PublicModel):
    id: str
    name: str
    description: str
    finding_count: int = Field(ge=0)
    finding_ids_truncated: bool
    finding_ids: list[str]


class PublicReportView(PublicModel):
    schema_version: Literal[6] = PUBLIC_PROJECTION_SCHEMA_VERSION
    report_id: str
    job_id: str
    revision: str
    created_at: datetime
    completed_at: datetime | None
    duration_seconds: float = Field(ge=0, allow_inf_nan=False)
    target_count: int = Field(ge=0)
    targets_truncated: bool
    targets: list[str]
    summary: PublicSummary
    completeness: PublicCompleteness
    runtime_observation: PublicRuntimeObservation
    correlation_quality: PublicCorrelationQuality
    page_kind: PublicPageKind
    page_total: int = Field(ge=0)
    page_offset: int = Field(ge=0)
    page_count: int = Field(ge=0)
    page_truncated: bool
    findings: list[PublicFinding] = Field(default_factory=list)
    assets: list[PublicAsset] = Field(default_factory=list)
    correlations: list[PublicCorrelation] = Field(default_factory=list)
    clusters: list[PublicCluster] = Field(default_factory=list)
    next_cursor: str | None = None


class CursorError(ValueError):
    """Raised for malformed, stale, or context-mismatched public cursors."""


@dataclass(frozen=True, slots=True)
class PreparedPublicReportSnapshot:
    """Immutable original-value projection suitable for a generation-bound caller cache.

    ``estimated_items`` counts all retained collection rows. ``estimated_bytes`` is the exact
    deterministic encoded weight of the retained header, opaque cursor context, and item payloads;
    it intentionally does not claim to be interpreter-specific heap usage.
    """

    report_id: str
    revision: str
    principal_binding: str
    estimated_items: int
    estimated_bytes: int
    _header: bytes = field(repr=False)
    _findings: tuple[bytes, ...] = field(repr=False)
    _assets: tuple[bytes, ...] = field(repr=False)
    _correlations: tuple[bytes, ...] = field(repr=False)
    _clusters: tuple[bytes, ...] = field(repr=False)

    def _items(self, page_kind: PublicPageKind) -> tuple[bytes, ...]:
        if page_kind == "findings":
            return self._findings
        if page_kind == "assets":
            return self._assets
        if page_kind == "correlations":
            return self._correlations
        return self._clusters


class PublicReportProjector:
    """Build bounded public pages without exposing internal Pydantic models."""

    def __init__(self, signing_key: bytes):
        if len(signing_key) < 32:
            raise ValueError("public cursor signing key must be at least 32 bytes")
        self._signing_key = signing_key

    def revision(
        self,
        report: Report,
        *,
        replacements: _SecretReplacements | None = None,
        principal_id: str = "local",
    ) -> str:
        if replacements is None:
            replacements = self._secret_replacements(report)
        (
            _header,
            encoded_header,
            findings,
            assets,
            correlations,
            clusters,
        ) = self._projection_payloads(report, replacements)
        return self._revision_from_payloads(
            principal_id=principal_id,
            header=encoded_header,
            findings=findings,
            assets=assets,
            correlations=correlations,
            clusters=clusters,
        )

    def _projection_payloads(
        self,
        report: Report,
        replacements: _SecretReplacements,
    ) -> tuple[
        dict[str, object],
        bytes,
        tuple[bytes, ...],
        tuple[bytes, ...],
        tuple[bytes, ...],
        tuple[bytes, ...],
    ]:
        header = self._header_payload(report, replacements)
        return (
            header,
            self._payload_bytes(header),
            tuple(
                self._payload_bytes(self._finding_payload(report, finding, replacements))
                for finding in report.findings
            ),
            tuple(
                self._payload_bytes(self._asset_payload(report, asset, replacements))
                for asset in report.assets
            ),
            tuple(
                self._payload_bytes(self._correlation_payload(report, correlation, replacements))
                for correlation in report.correlations
            ),
            tuple(
                self._payload_bytes(self._cluster_payload(report, cluster, replacements))
                for cluster in report.clusters
            ),
        )

    def _bounded_projection_payloads(
        self,
        report: Report,
        replacements: _SecretReplacements,
        budget: _PublicProjectionByteBudget,
    ) -> tuple[
        dict[str, object],
        bytes,
        tuple[bytes, ...],
        tuple[bytes, ...],
        tuple[bytes, ...],
        tuple[bytes, ...],
    ]:
        header = self._header_payload(report, replacements)
        encoded_header = self._bounded_payload_bytes(header, budget)
        findings = self._bounded_payload_tuple(
            report.findings,
            lambda finding: self._finding_payload(report, finding, replacements),
            budget,
        )
        assets = self._bounded_payload_tuple(
            report.assets,
            lambda asset: self._asset_payload(report, asset, replacements),
            budget,
        )
        correlations = self._bounded_payload_tuple(
            report.correlations,
            lambda correlation: self._correlation_payload(
                report,
                correlation,
                replacements,
            ),
            budget,
        )
        clusters = self._bounded_payload_tuple(
            report.clusters,
            lambda cluster: self._cluster_payload(report, cluster, replacements),
            budget,
        )
        return header, encoded_header, findings, assets, correlations, clusters

    def _bounded_payload_tuple(
        self,
        values: Iterable[_T],
        payload: Callable[[_T], dict[str, object]],
        budget: _PublicProjectionByteBudget,
    ) -> tuple[bytes, ...]:
        # tuple() consumes the checked generator directly, avoiding a second list of row references.
        return tuple(self._bounded_payload_bytes(payload(value), budget) for value in values)

    def _bounded_payload_bytes(
        self,
        value: object,
        budget: _PublicProjectionByteBudget,
    ) -> bytes:
        encoded = self._payload_bytes(value)
        budget.consume(len(encoded))
        return encoded

    def _revision_from_payloads(
        self,
        *,
        principal_id: str,
        header: bytes,
        findings: tuple[bytes, ...],
        assets: tuple[bytes, ...],
        correlations: tuple[bytes, ...],
        clusters: tuple[bytes, ...],
    ) -> str:
        revision_key = hmac.new(
            self._signing_key,
            b"bundle-inspector-public-report-revision-key-v5\0",
            hashlib.sha256,
        ).digest()
        digest = hmac.new(
            revision_key,
            b"bundle-inspector-public-report-snapshot-v5\0",
            hashlib.sha256,
        )
        self._hash_revision_record(digest, "principal", principal_id)
        self._hash_revision_bytes(digest, "header", header)
        self._hash_revision_record(digest, "findings-count", len(findings))
        for finding in findings:
            self._hash_revision_bytes(digest, "finding", finding)
        self._hash_revision_record(digest, "assets-count", len(assets))
        for asset in assets:
            self._hash_revision_bytes(digest, "asset", asset)
        self._hash_revision_record(digest, "correlations-count", len(correlations))
        for correlation in correlations:
            self._hash_revision_bytes(digest, "correlation", correlation)
        self._hash_revision_record(digest, "clusters-count", len(clusters))
        for cluster in clusters:
            self._hash_revision_bytes(digest, "cluster", cluster)
        return digest.hexdigest()

    @classmethod
    def _hash_revision_record(cls, digest: Any, label: str, value: object) -> None:
        cls._hash_revision_bytes(digest, label, cls._payload_bytes(value))

    @staticmethod
    def _hash_revision_bytes(digest: Any, label: str, encoded_value: bytes) -> None:
        encoded_label = label.encode("ascii")
        digest.update(len(encoded_label).to_bytes(2, "big"))
        digest.update(encoded_label)
        digest.update(len(encoded_value).to_bytes(8, "big"))
        digest.update(encoded_value)

    @staticmethod
    def _payload_bytes(value: object) -> bytes:
        return json.dumps(value, sort_keys=True, separators=(",", ":")).encode("utf-8")

    def project(
        self,
        report: Report,
        *,
        page_kind: PublicPageKind = "findings",
        limit: int = 50,
        cursor: str | None = None,
        principal_id: str = "local",
    ) -> PublicReportView:
        self.validate_cursor_request(
            cursor,
            page_kind=page_kind,
            limit=limit,
            principal_id=principal_id,
            report_id=self._id("report", report.id),
        )
        prepared = self.prepare_report(report, principal_id=principal_id)
        return self.project_prepared(
            prepared,
            page_kind=page_kind,
            limit=limit,
            cursor=cursor,
        )

    def prepare_report(
        self,
        report: Report,
        *,
        principal_id: str = "local",
        limits: PublicProjectionLimits | None = None,
    ) -> PreparedPublicReportSnapshot:
        """Project a report once into immutable projected bytes for generation-bound caching."""

        estimated_items = (
            len(report.findings)
            + len(report.assets)
            + len(report.correlations)
            + len(report.clusters)
        )
        if limits is not None and not isinstance(limits, PublicProjectionLimits):
            raise TypeError("limits must be PublicProjectionLimits or None")
        if limits is not None and estimated_items > limits.max_items:
            raise PublicProjectionBudgetExceeded("public report projection exceeds its item budget")

        secret_work_bytes = 0
        budget: _PublicProjectionByteBudget | None = None
        if limits is None:
            replacements = self._secret_replacements(report)
            (
                header,
                encoded_header,
                findings,
                assets,
                correlations,
                clusters,
            ) = self._projection_payloads(report, replacements)
        else:
            replacements, secret_work_bytes = self._bounded_secret_replacements(
                report,
                limits,
            )
            budget = _PublicProjectionByteBudget(
                max_bytes=limits.max_bytes,
                used_bytes=secret_work_bytes,
            )
            (
                header,
                encoded_header,
                findings,
                assets,
                correlations,
                clusters,
            ) = self._bounded_projection_payloads(report, replacements, budget)
        revision = self._revision_from_payloads(
            principal_id=principal_id,
            header=encoded_header,
            findings=findings,
            assets=assets,
            correlations=correlations,
            clusters=clusters,
        )
        public_report_id = str(header["report_id"])
        principal_binding = self._id("principal", principal_id)
        context_bytes = self._payload_bytes(
            {
                "report_id": public_report_id,
                "revision": revision,
                "principal": principal_binding,
            }
        )
        if budget is None:
            estimated_bytes = (
                len(encoded_header)
                + sum(len(item) for item in findings)
                + sum(len(item) for item in assets)
                + sum(len(item) for item in correlations)
                + sum(len(item) for item in clusters)
                + len(context_bytes)
            )
        else:
            budget.consume(len(context_bytes))
            estimated_bytes = budget.used_bytes - secret_work_bytes
        return PreparedPublicReportSnapshot(
            report_id=public_report_id,
            revision=revision,
            principal_binding=principal_binding,
            estimated_items=estimated_items,
            estimated_bytes=estimated_bytes,
            _header=encoded_header,
            _findings=findings,
            _assets=assets,
            _correlations=correlations,
            _clusters=clusters,
        )

    def project_prepared(
        self,
        prepared: PreparedPublicReportSnapshot,
        *,
        page_kind: PublicPageKind = "findings",
        limit: int = 50,
        cursor: str | None = None,
    ) -> PublicReportView:
        """Validate a cursor, then decode at most one bounded page from a prepared snapshot."""

        self.validate_page_request(page_kind, limit)
        if not isinstance(prepared, PreparedPublicReportSnapshot):
            raise ValueError("prepared report snapshot is invalid")
        offset = 0
        if cursor is not None:
            state = self._decode_cursor(cursor)
            expected = {
                "schema_version": PUBLIC_PROJECTION_SCHEMA_VERSION,
                "kind": "report",
                "report_id": prepared.report_id,
                "revision": prepared.revision,
                "page_kind": page_kind,
                "limit": limit,
                "principal": prepared.principal_binding,
            }
            if any(state.get(key) != value for key, value in expected.items()):
                raise CursorError(_REPORT_CURSOR_MISMATCH)
            raw_offset = state.get("offset")
            if isinstance(raw_offset, bool) or not isinstance(raw_offset, int) or raw_offset < 0:
                raise CursorError("cursor offset is invalid")
            offset = raw_offset

        item_payloads = prepared._items(page_kind)
        item_count = len(item_payloads)
        if offset > item_count:
            raise CursorError("cursor offset is invalid")
        page_items = [
            self._project_prepared_item(page_kind, encoded)
            for encoded in item_payloads[offset : offset + limit]
        ]
        header = self._decode_projected_payload(prepared._header)
        next_offset = offset + len(page_items)
        page_truncated = next_offset < item_count
        next_cursor = None
        if page_truncated:
            next_cursor = self._encode_cursor(
                {
                    "schema_version": PUBLIC_PROJECTION_SCHEMA_VERSION,
                    "kind": "report",
                    "report_id": prepared.report_id,
                    "revision": prepared.revision,
                    "page_kind": page_kind,
                    "limit": limit,
                    "principal": prepared.principal_binding,
                    "offset": next_offset,
                }
            )

        payload: dict[str, object] = {
            "schema_version": header["schema_version"],
            "report_id": prepared.report_id,
            "job_id": header["job_id"],
            "revision": prepared.revision,
            "created_at": header["created_at"],
            "completed_at": header["completed_at"],
            "duration_seconds": header["duration_seconds"],
            "target_count": header["target_count"],
            "targets_truncated": header["targets_truncated"],
            "targets": header["targets"],
            "summary": header["summary"],
            "completeness": header["completeness"],
            "runtime_observation": header["runtime_observation"],
            "correlation_quality": header["correlation_quality"],
            "page_kind": page_kind,
            "page_total": item_count,
            "page_offset": offset,
            "page_count": len(page_items),
            "page_truncated": page_truncated,
            "next_cursor": next_cursor,
            page_kind: page_items,
        }
        return PublicReportView.model_validate(payload)

    @staticmethod
    def validate_page_request(page_kind: object, limit: object) -> None:
        if page_kind not in ("findings", "assets", "correlations", "clusters"):
            raise ValueError("page_kind is invalid")
        if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 100:
            raise ValueError("limit must be in [1, 100]")

    def validate_cursor_request(
        self,
        cursor: str | None,
        *,
        page_kind: PublicPageKind,
        limit: int,
        principal_id: str,
        report_id: str | None = None,
    ) -> None:
        """Authenticate and validate request-known cursor context before projection I/O."""

        self.validate_page_request(page_kind, limit)
        if cursor is None:
            return
        state = self._decode_cursor(cursor)
        expected: dict[str, object] = {
            "schema_version": PUBLIC_PROJECTION_SCHEMA_VERSION,
            "kind": "report",
            "page_kind": page_kind,
            "limit": limit,
            "principal": self._id("principal", principal_id),
        }
        if report_id is not None:
            expected["report_id"] = report_id
        revision = state.get("revision")
        if any(
            state.get(key) != value for key, value in expected.items()
        ) or not self._valid_public_revision(revision):
            raise CursorError(_REPORT_CURSOR_MISMATCH)
        raw_offset = state.get("offset")
        if isinstance(raw_offset, bool) or not isinstance(raw_offset, int) or raw_offset < 0:
            raise CursorError("cursor offset is invalid")

    @staticmethod
    def _valid_public_revision(value: object) -> bool:
        return (
            isinstance(value, str)
            and len(value) == 64
            and all(character in "0123456789abcdef" for character in value)
        )

    @staticmethod
    def _decode_projected_payload(encoded: bytes) -> dict[str, object]:
        try:
            payload = json.loads(encoded)
        except (UnicodeError, ValueError, json.JSONDecodeError) as exc:
            raise ValueError("prepared report snapshot is invalid") from exc
        if not isinstance(payload, dict):
            raise ValueError("prepared report snapshot is invalid")
        return payload

    def _project_prepared_item(
        self,
        page_kind: PublicPageKind,
        encoded: bytes,
    ) -> PublicModel:
        payload = self._decode_projected_payload(encoded)
        if page_kind == "findings":
            return PublicFinding.model_validate(payload)
        if page_kind == "assets":
            return PublicAsset.model_validate(payload)
        if page_kind == "correlations":
            return PublicCorrelation.model_validate(payload)
        return PublicCluster.model_validate(payload)

    def _header_payload(
        self,
        report: Report,
        replacements: _SecretReplacements = (),
    ) -> dict[str, object]:
        """Build only the bounded public header shared by every page."""
        targets = [
            self._public_uri(url, replacements=replacements)
            for url in report.seed_urls[:_MAX_HEADER_ITEMS]
        ]
        issues = [
            self._public_issue_payload(issue)
            for issue in report.completeness.issues[:_MAX_HEADER_ITEMS]
        ]
        public_status = report.completeness.status.value
        # The confidence-threshold note is listed but informs only (R3-06).
        reduced = status_issues(report.completeness.issues)
        if public_status == "complete" and reduced:
            public_status = "partial"
        completeness = {
            "status": public_status,
            "is_complete": public_status == "complete" and not reduced,
            "retryable": bool(report.completeness.retryable),
            "issue_count": len(report.completeness.issues),
            "issues_truncated": len(report.completeness.issues) > len(issues),
            "issues": issues,
        }
        runtime_marker = runtime_observation_marker(report)
        if runtime_marker is None:
            runtime_observation: dict[str, object] = {
                "state": "unavailable",
                "reason_code": "runtime_observation_marker_missing",
                "observed_request_count": None,
            }
        else:
            runtime_state = runtime_marker["state"]
            runtime_observation = {
                "state": {
                    "collected": "available",
                    "not_collected": "not_collected",
                    "partial": "truncated",
                }[str(runtime_state)],
                "reason_code": (
                    None if runtime_state == "collected" else runtime_marker["reason_code"]
                ),
                "observed_request_count": runtime_marker["observed_request_count"],
            }
        correlation_marker = correlation_quality_marker(report)
        correlation_quality = (
            {key: value for key, value in correlation_marker.items() if key != "revision"}
            if correlation_marker is not None
            else {
                "state": "unavailable",
                "reason_code": "correlation_quality_marker_missing",
                "candidate_attempts": None,
                "emitted": None,
                "duplicate_dropped": None,
                "truncated_candidates": None,
                "truncated_candidates_lower_bound": None,
                "truncated_candidates_unknown": None,
            }
        )
        return {
            "schema_version": PUBLIC_PROJECTION_SCHEMA_VERSION,
            "report_id": self._id("report", report.id),
            "job_id": self._id("job", report.job_id),
            "created_at": report.created_at.isoformat(),
            "completed_at": report.completed_at.isoformat() if report.completed_at else None,
            "duration_seconds": report.duration_seconds,
            "target_count": len(report.seed_urls),
            "targets_truncated": len(report.seed_urls) > len(targets),
            "targets": targets,
            "summary": self._summary_payload(report, replacements),
            "completeness": completeness,
            "runtime_observation": runtime_observation,
            "correlation_quality": correlation_quality,
        }

    @classmethod
    def _summary_payload(
        cls,
        report: Report,
        replacements: _SecretReplacements,
    ) -> dict[str, object]:
        def public_counts(counts: list[tuple[str, int]]) -> dict[str, int]:
            projected: dict[str, int] = {}
            for key, count in counts:
                public_key = cls._public_text(key, replacements, max_length=100)
                projected[public_key] = projected.get(public_key, 0) + count
            return projected

        severity_counts = {severity.value: 0 for severity in Severity}
        category_counts = {category.value: 0 for category in Category}
        tier_counts = {tier.value: 0 for tier in RiskTier}
        for finding in report.findings:
            severity_counts[finding_effective_severity(finding)] += 1
            category_counts[finding.category.value] += 1
            effective_tier = finding_effective_risk_tier(finding)
            if effective_tier is not None:
                tier_counts[effective_tier] += 1

        return {
            "total_js_files": len(report.assets),
            "total_findings": len(report.findings),
            "findings_by_severity": public_counts(list(severity_counts.items())),
            "findings_by_category": public_counts(list(category_counts.items())),
            "findings_by_tier": public_counts(list(tier_counts.items())),
            "total_correlations": len(report.correlations),
            "total_clusters": len(report.clusters),
        }

    def _asset_payload(
        self,
        report: Report,
        item: JSAsset,
        replacements: _SecretReplacements = (),
    ) -> dict[str, object]:
        return {
            "id": self._id("asset", item.id, report.id),
            "uri": self._public_uri(item.url, replacements=replacements),
            "content_hash": self._id("content", item.content_hash, report.id),
            "size": item.size,
            "source": item.source.value,
            "is_first_party": item.is_first_party,
            "status_code": item.status_code,
            "parse_success": item.parse_success,
            "parse_error_count": len(item.parse_errors),
        }

    def _correlation_payload(
        self,
        report: Report,
        item: Correlation,
        replacements: _SecretReplacements = (),
    ) -> dict[str, object]:
        return {
            "id": self._id("correlation", item.id, report.id),
            "edge_type": item.edge_type.value,
            "source_finding_id": self._id("finding", item.source_finding_id, report.id),
            "target_finding_id": self._id("finding", item.target_finding_id, report.id),
            "confidence": item.confidence.value,
            "reasoning": self._public_text(item.reasoning, replacements, max_length=500),
        }

    def _cluster_payload(
        self,
        report: Report,
        item: Cluster,
        replacements: _SecretReplacements = (),
    ) -> dict[str, object]:
        return {
            "id": self._id("cluster", item.id, report.id),
            "name": self._public_text(item.name, replacements, max_length=200),
            "description": self._public_text(
                item.description,
                replacements,
                max_length=500,
            ),
            "finding_count": len(item.finding_ids),
            "finding_ids_truncated": len(item.finding_ids) > _MAX_CLUSTER_FINDING_IDS,
            "finding_ids": [
                self._id("finding", finding_id, report.id)
                for finding_id in item.finding_ids[:_MAX_CLUSTER_FINDING_IDS]
            ],
        }

    def _finding_payload(
        self,
        report: Report,
        finding: Finding,
        replacements: _SecretReplacements = (),
    ) -> dict[str, object]:
        evidence = finding.evidence
        metadata = finding.metadata if isinstance(finding.metadata, dict) else {}
        if finding.category == Category.SECRET:
            source_value = (
                self._selected_secret_mask(
                    finding.extracted_value,
                    finding.masked_value,
                )
                if finding.extracted_value
                else ""
            )
        else:
            source_value = finding.extracted_value
        public_value = self._public_text(source_value[:300], (), max_length=300)
        return {
            "id": self._id("finding", finding.id, report.id),
            "rule_id": self._public_text(finding.rule_id, replacements, max_length=150),
            "category": finding.category.value,
            "severity": finding_effective_severity(finding),
            "confidence": finding.confidence.value,
            "title": self._public_text(finding.title, replacements, max_length=300),
            "description": self._public_text(
                finding.description,
                replacements,
                max_length=1000,
            ),
            "value_type": self._public_text(
                finding.value_type,
                replacements,
                max_length=100,
            ),
            "masked_value": public_value,
            "extracted_value": public_value,
            "value_truncated": len(source_value) > 300,
            "meaning": finding.meaning.model_dump(mode="json"),
            "risk_tier": finding_effective_risk_tier(finding),
            "risk_score": finding_effective_risk_score(finding),
            "raw_severity": finding.severity.value,
            "raw_risk_tier": finding.risk_tier.value if finding.risk_tier else None,
            "raw_risk_score": finding.risk_score,
            "evidence": {
                "uri": self._public_uri(
                    evidence.file_url,
                    replacements=replacements,
                ),
                "line": evidence.line,
                "column": evidence.column,
                "end_line": evidence.end_line,
                "end_column": evidence.end_column,
                "original_uri": (
                    self._public_uri(
                        evidence.original_file_url,
                        replacements=replacements,
                    )
                    if evidence.original_file_url
                    else None
                ),
                "original_line": evidence.original_line,
                "original_column": evidence.original_column,
            },
            "tags": [
                self._public_text(tag, replacements, max_length=100) for tag in finding.tags[:50]
            ],
            "tags_total": len(finding.tags),
            "tags_truncated": len(finding.tags) > 50,
            "confirmed": metadata.get("confirmed") is True,
            "is_noise": finding_is_noise(finding),
            "likely_false_positive": metadata.get("likely_fp") is True,
            "third_party_file": (
                self._public_uri(
                    str(metadata["third_party_file"]),
                    max_length=100,
                    replacements=replacements,
                )
                if metadata.get("third_party_file")
                else None
            ),
        }

    @staticmethod
    def _public_uri(
        value: str,
        *,
        max_length: int = 500,
        replacements: _SecretReplacements = (),
    ) -> str:
        return redact_text(value, max_length=max_length)

    @staticmethod
    def _secret_replacements(report: Report) -> _SecretReplacements:
        replacements, _pattern_bytes = PublicReportProjector._secret_replacement_candidates(
            report,
        )
        if not replacements:
            return ()
        return _SecretReplacementIndex(replacements)

    @staticmethod
    def _bounded_secret_replacements(
        report: Report,
        limits: PublicProjectionLimits,
    ) -> tuple[_SecretReplacements, int]:
        replacements, pattern_bytes = PublicReportProjector._secret_replacement_candidates(
            report,
            limits=limits,
        )
        if not replacements:
            return (), pattern_bytes
        return _SecretReplacementIndex(replacements), pattern_bytes

    @staticmethod
    def _secret_replacement_candidates(
        report: Report,
        *,
        limits: PublicProjectionLimits | None = None,
    ) -> tuple[tuple[tuple[str, str], ...], int]:
        return (), 0

    @staticmethod
    def _normalized_secret_mask(masked: str) -> str:
        if len(masked) > _MAX_PUBLIC_SCALAR_INPUT:
            return REDACTED
        return masked

    @staticmethod
    def _is_safe_secret_mask(raw: str, candidate: str) -> bool:
        return is_compatible_redaction_mask(raw, candidate)

    @staticmethod
    def _selected_secret_mask(raw: str, candidate: str | None) -> str:
        """The legacy field name is retained; its value is the original finding value."""
        return raw

    @staticmethod
    def _secret_match_variants(raw: str) -> tuple[str, ...]:
        return semantic_secret_variants(
            raw,
            max_scalar_chars=_MAX_PUBLIC_SCALAR_INPUT,
        )

    @staticmethod
    def _public_text(
        value: str,
        replacements: _SecretReplacements,
        *,
        max_length: int,
    ) -> str:
        return redact_text(value, max_length=max_length)

    def _id(self, kind: str, raw_id: str, namespace: str = "") -> str:
        return opaque_public_id(
            self._signing_key,
            kind,
            raw_id,
            namespace=namespace,
        )

    @staticmethod
    def _public_issue_payload(issue: Any) -> dict[str, object]:
        raw_code = getattr(issue, "code", None)
        raw_stage = getattr(issue, "stage", None)
        raw_details = getattr(issue, "details", None)
        if (
            raw_code == HEADLESS_RUNTIME_OBSERVATION_LIMIT_CODE
            and not is_closed_runtime_observation_limit_issue(issue)
        ):
            return {
                "code": "collector_telemetry_invalid",
                "stage": "crawl",
                "message": "Analysis coverage was reduced (collector_telemetry_invalid)",
                "retryable": False,
                "affected_count": 1,
                "details": {},
            }
        route_issue = project_route_incomplete_details(raw_code, raw_stage, raw_details)
        if route_issue is not None:
            code, details = route_issue
            return {
                "code": code,
                "stage": "analyze",
                "message": f"Analysis coverage was reduced ({code})",
                "retryable": bool(issue.retryable),
                "affected_count": issue.affected_count,
                "details": details,
            }
        semantic_issue = project_semantic_occurrence_incomplete_details(
            raw_code,
            raw_stage,
            raw_details,
        )
        if semantic_issue is not None:
            code, details = semantic_issue
            return {
                "code": code,
                "stage": "analyze",
                "message": f"Analysis coverage was reduced ({code})",
                "retryable": bool(issue.retryable),
                "affected_count": issue.affected_count,
                "details": details,
            }
        semantic_candidate = is_semantic_occurrence_incomplete_candidate(
            raw_code,
            raw_details,
        )
        code = (
            raw_code
            if isinstance(raw_code, str) and raw_code in _PUBLIC_ISSUE_CODES
            else "analysis_incomplete"
        )
        stage = (
            raw_stage
            if isinstance(raw_stage, str) and raw_stage in _PUBLIC_ISSUE_STAGES
            else "unknown"
        )
        public_details: dict[str, object] = {} if (
            isinstance(raw_details, dict) and raw_details.get("component") == "route_detector"
        ) or semantic_candidate else PublicReportProjector._public_issue_details(raw_details)
        if isinstance(raw_details, dict):
            reason = raw_details.get("reason")
            if code == "download_policy_skip" and stage == "download" and reason in (
                "redirect_loop", "redirect_ceiling", "redirect_limit", "redirect_not_followed",
                "scope", "url_invalid", "size", "storage_ceiling",
            ):
                public_details["reason"] = reason
            if code == "download_transient_failure" and stage == "download" and reason == "server_throttled":
                public_details["reason"] = reason
            if code == "crawl_transient_failure" and stage == "crawl" and reason == "server_throttled":
                public_details["reason"] = reason
            if code == "first_party_asset_storage_ceiling" and reason == "storage_ceiling":
                public_details["reason"] = reason
            if code == "server_info_incomplete" and stage == "collect" and reason in (
                "probe_deadline", "probe_budget", "evidence_limit", "blocked_by_edge",
                "resolver_unavailable", "internal_error",
            ):
                public_details["reason"] = reason
            if code == "asset_analyzed_as_text" and stage == "analyze" and reason in (
                "memory_limit", "time_limit", "worker_lost", "input_size",
            ):
                public_details["reason"] = reason
            if (code == "rule_analysis_incomplete" and stage == "analyze"
                    and raw_details.get("component") == "base64_rescan" and raw_details.get("partial_results") is True
                    and raw_details.get("phase") in ("decode", "analyze") and reason in (
                        "base64_rescan_candidate_cap", "base64_rescan_decoded_bytes_cap",
                        "base64_rescan_literal_too_large", "base64_rescan_code_payload_cap",
                        "base64_rescan_depth_limit", "base64_rescan_deadline", "base64_rescan_parse_failed",
                        "base64_rescan_failed",
                    )):
                public_details.update(component="base64_rescan", phase=raw_details["phase"], reason=reason)
            if (code == "rule_analysis_incomplete" and stage == "analyze"
                    and raw_details.get("component") == "location_urls" and raw_details.get("partial_results") is True
                    and (raw_details.get("phase"), reason) in (
                        ("location_variants", "location_variants_truncated"),
                        ("member_paths", "member_path_budget_exhausted"),
                    )):
                public_details.update(component="location_urls", phase=raw_details["phase"], reason=reason)
            if (code == "rule_analysis_incomplete" and stage == "analyze"
                    and raw_details.get("component") == "module_export_linker"
                    and raw_details.get("partial_results") is True
                    and reason in ("module_export_conflict", "module_link_budget_exhausted")):
                public_details.update(component="module_export_linker", reason=reason)
            component, phase = raw_details.get("component"), raw_details.get("phase")
            if (code == "rule_analysis_incomplete" and stage == "analyze"
                    and isinstance(component, str) and isinstance(phase, str)
                    and raw_details.get("partial_results") is True
                    and reason in _PUBLIC_REQUEST_COVERAGE_REASONS.get((component, phase), ())):
                public_details.update(component=component, phase=phase, reason=reason)
        message = ("Analysis completed without caching the oversized AST" if code == "ast_persistence_skipped_large"
                   else "First-party assets were collected beyond the default limits"
                   if code == "first_party_limits_bypassed"
                   else "Server information was collected only in part"
                   if code == "server_info_incomplete"
                   else "A JavaScript file was analyzed as text only, without a syntax tree"
                   if code == "asset_analyzed_as_text"
                   else f"Analysis coverage was reduced ({code})")
        return {"code": code, "stage": stage, "message": message, "retryable": bool(issue.retryable),
                "affected_count": issue.affected_count, "details": public_details}

    @staticmethod
    def _public_issue_details(details: object) -> dict[str, object]:
        """Project only fixed numeric/boolean counters; arbitrary diagnostic text stays private."""
        if not isinstance(details, dict):
            return {}
        projected: dict[str, object] = {}
        for key in sorted(_PUBLIC_NUMERIC_DETAIL_KEYS.intersection(details)):
            value = details[key]
            if isinstance(value, bool):
                projected[key] = None if key in _PUBLIC_STRICT_INTEGER_DETAIL_KEYS else value
            elif isinstance(value, int):
                projected[key] = value if 0 <= value <= _MAX_PUBLIC_COUNTER else None
            elif isinstance(value, float):
                projected[key] = (
                    value if math.isfinite(value) and 0 <= value <= _MAX_PUBLIC_COUNTER else None
                )
        for key in sorted(_PUBLIC_INTEGER_SEQUENCE_DETAIL_KEYS.intersection(details)):
            value = details[key]
            if not isinstance(value, (list, tuple)):
                continue
            projected[key] = [
                item
                for item in value[:MAX_COMPLETENESS_STATUS_CODES]
                if not isinstance(item, bool)
                and isinstance(item, int)
                and 0 <= item <= _MAX_PUBLIC_COUNTER
            ]
            if len(value) > MAX_COMPLETENESS_STATUS_CODES:
                projected["status_codes_truncated"] = True
        capped_passes = details.get("capped_passes")
        if isinstance(capped_passes, dict):
            public_caps: dict[str, int | None] = {}
            for name in sorted(_PUBLIC_CAPPED_PASS_NAMES.intersection(capped_passes)):
                count = capped_passes[name]
                public_caps[name] = (
                    count
                    if not isinstance(count, bool)
                    and isinstance(count, int)
                    and 1 <= count <= _MAX_PUBLIC_COUNTER
                    else None
                )
            if public_caps:
                projected["capped_passes"] = public_caps
        return projected

    def _encode_cursor(self, state: dict[str, object]) -> str:
        payload = json.dumps(state, sort_keys=True, separators=(",", ":")).encode()
        signature = hmac.new(self._signing_key, payload, hashlib.sha256).digest()
        return base64.urlsafe_b64encode(payload + signature).rstrip(b"=").decode("ascii")

    def _decode_cursor(self, cursor: str) -> dict[str, object]:
        if not isinstance(cursor, str) or len(cursor) > _MAX_CURSOR_LENGTH:
            raise CursorError("cursor is malformed")
        try:
            padded = cursor + "=" * (-len(cursor) % 4)
            packed = base64.urlsafe_b64decode(padded.encode("ascii"))
            canonical = base64.urlsafe_b64encode(packed).rstrip(b"=").decode("ascii")
            if not hmac.compare_digest(cursor, canonical):
                raise CursorError("cursor encoding is not canonical")
            payload, signature = packed[:-32], packed[-32:]
            expected = hmac.new(self._signing_key, payload, hashlib.sha256).digest()
            if len(signature) != 32 or not hmac.compare_digest(signature, expected):
                raise CursorError("cursor signature is invalid")
            state = json.loads(payload)
            if not isinstance(state, dict):
                raise CursorError("cursor payload is invalid")
            return state
        except CursorError:
            raise
        except (ValueError, UnicodeError, json.JSONDecodeError) as exc:
            raise CursorError("cursor is malformed") from exc
