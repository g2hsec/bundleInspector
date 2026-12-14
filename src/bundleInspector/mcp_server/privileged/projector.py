"""PrivilegedAnalysisProjector — report -> I1 passive evidence DTOs (sub-increment 2b).

Thick-Python projection of a canonical :class:`Report` into the privileged manifest / finding query /
finding context / completeness DTOs (doc 09 sec. 7.2, MCP-AI-010/011/012/017). One projection serves
both remote and local reports; mode differences are explicit availability states, never omitted fields
(MCP-AI-003). Security invariants:

* Available original values, including credentials and local paths, are preserved within the
  existing field, page, and disclosure limits. Legacy redaction helpers no longer mask values.
* Privileged opaque IDs are HMAC-derived with a ``priv-`` kind and a ``passive-privileged`` namespace,
  so a public ID and a privileged ID for the same object never collide (MCP-AI-004/030, VAL-026).
* Every fact is bound to ``analysis_revision`` + ``projection_revision``; cursors bind principal, tier,
  normalized filters, sort, and both revisions (MCP-AI-006/030).
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re
from collections import Counter, OrderedDict, deque
from collections.abc import Callable, Iterator, Mapping
from dataclasses import dataclass
from dataclasses import field as dataclass_field
from datetime import date, datetime
from enum import Enum
from heapq import nsmallest
from typing import Any, Literal, TypeVar, cast

from pydantic import BaseModel

from bundleInspector.core.completeness_limits import HEADLESS_RUNTIME_OBSERVATION_LIMIT_CODE
from bundleInspector.core.correlation_quality import correlation_quality_marker
from bundleInspector.core.finding_semantics import (
    ROUTE_INVENTORY_INCOMPLETE_CODES,
    is_route_inventory_finding,
    is_semantic_occurrence_incomplete_candidate,
    project_route_incomplete_details,
    project_semantic_occurrence_incomplete_details,
    replayable_http_request_contract,
)
from bundleInspector.core.informational_events import status_issues
from bundleInspector.core.report_context import (
    dashboard_join_references,
)
from bundleInspector.core.report_finalizer import is_closed_runtime_observation_limit_issue
from bundleInspector.core.runtime_observation import runtime_observation_marker
from bundleInspector.core.triage import (
    finding_effective_risk_score,
    finding_effective_risk_tier,
    finding_effective_severity,
    finding_is_noise,
)
from bundleInspector.mcp_server.contract.analysis import (
    ANALYSIS_SCHEMA_VERSION,
    AnalysisCompletenessView,
    AnalysisCounts,
    AnalysisKind,
    AnalysisManifest,
    AnalysisRef,
    AnalysisStage,
    AuthorizedAnalysis,
    AuthorizedAnalysisPage,
    CappedPassName,
    CappedPassTelemetry,
    CompletenessIssueCode,
    CompletenessIssueView,
    CompletenessTelemetry,
    EvidenceRef,
    FeatureAvailability,
    FinalizationState,
    FindingComponent,
    FindingContext,
    FindingContextLink,
    FindingQuery,
    FindingQueryPage,
    FindingSortKey,
    FindingSummary,
    RouteExecutionState,
    RouteInventoryKind,
    RouteInventorySummary,
    StageCompleteness,
)
from bundleInspector.mcp_server.contract.canonical import canonical_json_bytes, parse_strict_json
from bundleInspector.mcp_server.contract.envelopes import AvailabilityState, ReasonCode
from bundleInspector.mcp_server.contract.flow import (
    FLOW_MAX_STEPS,
    FlowEndpoint,
    FlowPathView,
    FlowStep,
)
from bundleInspector.mcp_server.contract.limits import (
    PRIVILEGED_CANONICAL_DATA_TARGET_BYTES,
)
from bundleInspector.mcp_server.contract.neighborhood import (
    EDGE_TYPE_REASONING,
    MAX_NEIGHBORHOOD_EDGES,
    MAX_NEIGHBORHOOD_HOPS,
    MAX_NEIGHBORHOOD_NODES,
    CorrelationNeighborhoodView,
    NeighborhoodEdge,
    NeighborhoodEdgeType,
    NeighborhoodNode,
)
from bundleInspector.mcp_server.contract.provenance import (
    PROVENANCE_MAX_RECORDS,
    ProvenanceAttribute,
    ProvenanceKind,
    ProvenanceRecord,
    ProvenanceView,
)
from bundleInspector.mcp_server.contract.request_contract import (
    CONTRACT_MAX_BODY_FIELDS,
    CONTRACT_MAX_NAMES,
    CONTRACT_MAX_NOTES,
    CONTRACT_PAGE_MAX_ITEMS,
    ContractBodyField,
    ContractField,
    RequestContractAuth,
    RequestContractBody,
    RequestContractView,
    request_auth_is_consistent,
)
from bundleInspector.mcp_server.privileged.redact import redact_scalar, strip_local_paths
from bundleInspector.reporter.public_view import (
    PublicProjectionBudgetExceeded,
    PublicProjectionLimits,
    PublicReportProjector,
    _SecretReplacements,
    opaque_public_id,
)
from bundleInspector.reporter.redaction import (
    _SecretReplacementIndex,
    credential_slot_for_name,
)
from bundleInspector.storage.models import (
    Category,
    Confidence,
    Correlation,
    Finding,
    JSAsset,
    Report,
    Severity,
    SourceRedactionAuthority,
    SourceRedactionAuthorityV2,
)

__all__ = [
    "PreparedFindingQuerySnapshot",
    "PrivilegedAnalysisProjector",
    "PrivilegedCursorError",
    "PrivilegedProjectionError",
]

_SEVERITY_RANK = {
    Severity.CRITICAL: 0,
    Severity.HIGH: 1,
    Severity.MEDIUM: 2,
    Severity.LOW: 3,
    Severity.INFO: 4,
}
_CONFIDENCE_RANK = {Confidence.HIGH: 0, Confidence.MEDIUM: 1, Confidence.LOW: 2}

_MAX_TITLE = 300
_MAX_VALUE_TYPE = 100
_MAX_TAG = 100
_MAX_TAGS = 50
_MAX_COMPLETENESS_ISSUES = 100
_MAX_PAGE_ITEMS = 100
_MAX_CURSOR_LENGTH = 4096
_MAX_CURSOR_OFFSET = (1 << 53) - 1
_MAX_GRAPH_SNAPSHOT_CACHE_ENTRIES = 16
_MAX_REQUEST_SNAPSHOT_CACHE_ENTRIES = 32
_MAX_SECRET_PATTERNS = 4_096
_MAX_SECRET_PATTERN_BYTES = 16 * 1_024
_RISK_PERMILLE_CAP = 100_000_000
_NAMESPACE = "passive-privileged"
_MAC_KEY_DOMAIN = b"bundleinspector.privileged-projector.mac.v1\0"
_SECRET_REPLACEMENT_LIMITS = PublicProjectionLimits(
    max_items=_MAX_SECRET_PATTERNS,
    max_bytes=_MAX_SECRET_PATTERN_BYTES,
    max_secret_patterns=_MAX_SECRET_PATTERNS,
    max_secret_pattern_bytes=_MAX_SECRET_PATTERN_BYTES,
)
_PROVENANCE_KIND_ORDER = {
    ProvenanceKind.COLLECTOR: 0,
    ProvenanceKind.PARSER: 1,
    ProvenanceKind.SOURCEMAP: 2,
    ProvenanceKind.LOAD_CONTEXT: 3,
}
# Only exact producer reasons survive runtime-marker projection.
_KNOWN_RUNTIME_REASONS: dict[str, frozenset[ReasonCode]] = {
    "not_collected": frozenset(
        {
            ReasonCode.ANALYSIS_MODE_LOCAL,
            ReasonCode.COLLECTOR_EVIDENCE_UNAVAILABLE,
        }
    ),
    "partial": frozenset(
        {
            ReasonCode.COLLECTOR_EVIDENCE_INCOMPLETE,
            ReasonCode.LEGACY_RESUME_RUNTIME_OBSERVATION_UNKNOWN,
        }
    ),
}
_EXTERNAL_COLLECTOR_CAP = re.compile(r"^collector_cap_external_[0-9a-f]{64}$")
_PROVENANCE_LANGUAGES = frozenset({"javascript", "jsx", "typescript", "tsx"})
_PARSER_IDENTITIES = frozenset(
    {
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
    }
)
_MAX_SAFE_INTEGER = (1 << 53) - 1
_ROUTE_LIMIT_CODES = frozenset(
    CompletenessIssueCode(reason) for reason in ROUTE_INVENTORY_INCOMPLETE_CODES
)
_NeighborhoodSeverity = Literal["critical", "high", "medium", "low", "info"]
_NeighborhoodRiskTier = Literal["P0", "P1", "P2", "P3"]
_NEIGHBORHOOD_SEVERITIES: dict[str, _NeighborhoodSeverity] = {
    "critical": "critical",
    "high": "high",
    "medium": "medium",
    "low": "low",
    "info": "info",
}
_NEIGHBORHOOD_RISK_TIERS: dict[str, _NeighborhoodRiskTier] = {
    "P0": "P0",
    "P1": "P1",
    "P2": "P2",
    "P3": "P3",
}
_CredentialSlot = Literal["authorization", "api_key", "cookie", "token", "credential", "signature"]
_RequestAuthScheme = Literal[
    "bearer",
    "basic",
    "digest",
    "bearer?",
    "apikey",
    "cookie",
    "token",
    "credential",
    "signature",
]
_RequestAuthLocation = Literal["header", "query"]
_CREDENTIAL_SLOT_VALUES: frozenset[_CredentialSlot] = frozenset(
    ("authorization", "api_key", "cookie", "token", "credential", "signature")
)
_HTTP_FIELD_NAME_CHARS = frozenset(
    "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789!#$%&'*+-.^_`|~"
)
_QUERY_FIELD_NAME_CHARS = frozenset(
    "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._~-"
)
_DASHBOARD_REF_UNSET = object()
_PageModel = TypeVar("_PageModel", bound=BaseModel)


@dataclass(frozen=True)
class _GraphSnapshot:
    nodes: tuple[tuple[Finding, int], ...]
    edges: tuple[Correlation, ...]
    has_cycles: bool


_RequestFieldTag = Literal["header", "query", "body", "note"]
_RequestFieldValue = ContractField | ContractBodyField | str


@dataclass(frozen=True)
class _RequestFieldSnapshot:
    tagged: tuple[tuple[_RequestFieldTag, _RequestFieldValue], ...]
    names_truncated: bool
    body_fields_truncated: bool
    notes_truncated: bool


@dataclass(frozen=True, slots=True)
class PreparedFindingQuerySnapshot:
    """Immutable projected result suitable for a generation-bound caller cache.

    ``estimated_items`` counts retained finding rows. ``estimated_bytes`` is the exact
    deterministic canonical weight of the opaque cursor context and projected item payloads;
    it intentionally does not claim to be interpreter-specific heap usage.
    """

    analysis_ref: AnalysisRef
    principal_binding: str
    policy_revision_mac: str
    filter_mac: str
    estimated_items: int
    estimated_bytes: int
    _findings: tuple[bytes, ...] = dataclass_field(repr=False)


class _DisjointSet:
    """Union-find for correlation-graph cycle detection (a cycle = an edge inside one component)."""

    def __init__(self) -> None:
        self._parent: dict[str, str] = {}

    def _find(self, node: str) -> str:
        self._parent.setdefault(node, node)
        root = node
        while self._parent[root] != root:
            root = self._parent[root]
        while self._parent[node] != root:  # path compression
            self._parent[node], node = root, self._parent[node]
        return root

    def union(self, a: str, b: str) -> bool:
        """Merge the components of ``a`` and ``b``; return ``False`` if they were already joined."""
        root_a, root_b = self._find(a), self._find(b)
        if root_a == root_b:
            return False
        self._parent[root_a] = root_b
        return True


class PrivilegedProjectionError(ValueError):
    """Stable error for invalid non-resource projection arguments."""


class PrivilegedCursorError(PrivilegedProjectionError):
    """Stable, leak-free failure for a malformed, stale, or context-mismatched cursor."""


class PrivilegedAnalysisProjector:
    """Projects one report into privileged evidence DTOs under a signing key."""

    def __init__(self, signing_key: bytes) -> None:
        if len(signing_key) < 32:
            raise ValueError("privileged projection signing key must be at least 32 bytes")
        self._key = signing_key
        self._graph_snapshot_cache: OrderedDict[str, _GraphSnapshot] = OrderedDict()
        self._request_snapshot_cache: OrderedDict[str, _RequestFieldSnapshot] = OrderedDict()

    @staticmethod
    def _largest_final_dto_prefix(
        candidate_count: int,
        build: Callable[[int], _PageModel],
    ) -> _PageModel:
        """Return the largest non-empty ordered prefix below the producer byte target."""

        if candidate_count < 0:
            raise PrivilegedProjectionError("page candidate count is invalid")

        full_page = build(candidate_count)
        if (
            len(canonical_json_bytes(full_page.model_dump(mode="json")))
            <= PRIVILEGED_CANONICAL_DATA_TARGET_BYTES
        ):
            return full_page
        if candidate_count == 0:
            raise PrivilegedProjectionError("projected page base exceeds the canonical byte budget")

        smallest_page = build(1)
        if (
            len(canonical_json_bytes(smallest_page.model_dump(mode="json")))
            > PRIVILEGED_CANONICAL_DATA_TARGET_BYTES
        ):
            raise PrivilegedProjectionError("projected page item exceeds the canonical byte budget")

        best = smallest_page
        low = 2
        high = candidate_count - 1
        while low <= high:
            middle = (low + high) // 2
            candidate = build(middle)
            if (
                len(canonical_json_bytes(candidate.model_dump(mode="json")))
                <= PRIVILEGED_CANONICAL_DATA_TARGET_BYTES
            ):
                best = candidate
                low = middle + 1
            else:
                high = middle - 1
        return best

    # -- opaque, tier-separated identifiers ----------------------------------------------------

    def _pid(self, kind: str, raw_id: str, *, scope: str = "") -> str:
        return opaque_public_id(
            self._key, f"priv-{kind}", raw_id, namespace=f"{_NAMESPACE}\0{scope}"
        )

    def analysis_id(self, raw_analysis_key: str) -> str:
        return self._pid("analysis", raw_analysis_key)

    def finding_id(self, raw_finding_id: str, raw_analysis_key: str) -> str:
        return self._pid("finding", raw_finding_id, scope=raw_analysis_key)

    def asset_id(self, raw_asset_id: str, raw_analysis_key: str) -> str:
        return self._pid("asset", raw_asset_id, scope=raw_analysis_key)

    def correlation_id(self, raw_correlation_id: str, raw_analysis_key: str) -> str:
        return self._pid("correlation", raw_correlation_id, scope=raw_analysis_key)

    def cluster_id(self, raw_cluster_id: str, raw_analysis_key: str) -> str:
        return self._pid("cluster", raw_cluster_id, scope=raw_analysis_key)

    # -- revisions -----------------------------------------------------------------------------

    @staticmethod
    def _digest(record: object) -> str:
        """Internal non-secret cache digest; never publish this value."""
        return hashlib.sha256(canonical_json_bytes(record)).hexdigest()[:32]

    def _mac(self, domain: str, record: object) -> str:
        """Full-length domain-separated MAC for model-visible commitments."""
        subkey = hmac.new(
            self._key,
            _MAC_KEY_DOMAIN + domain.encode("ascii"),
            hashlib.sha256,
        ).digest()
        return hmac.new(subkey, canonical_json_bytes(record), hashlib.sha256).hexdigest()

    @classmethod
    def _evidence_claim_value(cls, value: object) -> object:
        """Convert an already-safe projected claim into canonical JSON primitives."""

        if isinstance(value, BaseModel):
            return value.model_dump(mode="json")
        if isinstance(value, Enum):
            return value.value
        if isinstance(value, tuple | list):
            return [cls._evidence_claim_value(item) for item in value]
        if isinstance(value, dict):
            return {str(key): cls._evidence_claim_value(item) for key, item in value.items()}
        return value

    def _evidence_ref_from_analysis_ref(
        self,
        analysis_ref: AnalysisRef,
        *,
        component: str | FindingComponent,
        claim: object,
        finding_id: str | None = None,
        asset_ref: str | None = None,
        coordinate_space: str | None = None,
        span: tuple[int, int] | None = None,
    ) -> EvidenceRef:
        component_name = component.value if isinstance(component, FindingComponent) else component
        digest = self._mac(
            "scoped-evidence-ref.v2",
            {
                "schema_version": ANALYSIS_SCHEMA_VERSION,
                "analysis_id": analysis_ref.analysis_id,
                "analysis_revision": analysis_ref.analysis_revision,
                "projection_revision": analysis_ref.projection_revision,
                "component": component_name,
                "finding_id": finding_id,
                "asset_ref": asset_ref,
                "coordinate_space": coordinate_space,
                "span": list(span) if span is not None else None,
                "claim": self._evidence_claim_value(claim),
            },
        )
        return EvidenceRef(
            analysis_id=analysis_ref.analysis_id,
            analysis_revision=analysis_ref.analysis_revision,
            projection_revision=analysis_ref.projection_revision,
            scoped_evidence_digest=digest,
            finding_id=finding_id,
            asset_ref=asset_ref,
            coordinate_space=coordinate_space,
            span=span,
        )

    def finding_query_cache_keys(
        self,
        *,
        raw_analysis_key: str,
        analysis_kind: AnalysisKind,
        principal_id: str,
        policy_revision: str,
        finalization_state: FinalizationState,
        require_finalization_marker: bool,
        dashboard_analysis_ref: str | None,
        expected_analysis_revision: str | None,
        query: FindingQuery | None,
        generation_token: str,
        generation_size_bytes: int,
    ) -> tuple[str, str]:
        """Return raw-free context and generation keys for a prepared finding snapshot."""

        if (
            not isinstance(generation_token, str)
            or len(generation_token) != 64
            or any(character not in "0123456789abcdef" for character in generation_token)
            or isinstance(generation_size_bytes, bool)
            or not isinstance(generation_size_bytes, int)
            or generation_size_bytes < 0
        ):
            raise PrivilegedProjectionError("storage generation is invalid")
        normalized_query = query or FindingQuery()
        context_key = self._mac(
            "finding-query-cache-context.v1",
            {
                "raw_analysis_key": raw_analysis_key,
                "analysis_kind": analysis_kind.value,
                "principal_id": principal_id,
                "policy_revision": policy_revision,
                "tier": "passive-privileged",
                "finalization_state": finalization_state.value,
                "require_finalization_marker": require_finalization_marker,
                "dashboard_analysis_ref": dashboard_analysis_ref,
                "expected_analysis_revision": expected_analysis_revision,
                "query": normalized_query.model_dump(mode="json"),
            },
        )
        entry_key = self._mac(
            "finding-query-cache-entry.v1",
            {
                "context_key": context_key,
                "generation_token": generation_token,
                "generation_size_bytes": generation_size_bytes,
            },
        )
        return context_key, entry_key

    @staticmethod
    def _safe_hash(text: str) -> str:
        return hashlib.sha256(text.encode("utf-8")).hexdigest()[:16]

    @classmethod
    def _revision_value(cls, value: object) -> object:
        """Encode report facts without placing raw strings in revision material."""
        if value is None or isinstance(value, bool):
            return value
        if isinstance(value, Enum):
            return {"enum": cls._safe_hash(str(value.value))}
        if isinstance(value, str):
            return {"string_sha256": hashlib.sha256(value.encode("utf-8")).hexdigest()}
        if isinstance(value, bytes):
            return {"bytes_sha256": hashlib.sha256(value).hexdigest(), "length": len(value)}
        if isinstance(value, int):
            return {"integer": value}
        if isinstance(value, float):
            return {"float_hex": value.hex()}
        if isinstance(value, (datetime, date)):
            return {"datetime": value.isoformat()}
        if isinstance(value, dict):
            mapping_items = [
                [cls._revision_value(key), cls._revision_value(item)] for key, item in value.items()
            ]
            mapping_items.sort(key=canonical_json_bytes)
            return {"mapping": mapping_items}
        if isinstance(value, (list, tuple)):
            return {"sequence": [cls._revision_value(item) for item in value]}
        if isinstance(value, (set, frozenset)):
            set_items = [cls._revision_value(item) for item in value]
            set_items.sort(key=canonical_json_bytes)
            return {"set": set_items}
        return {
            "opaque_type": type(value).__qualname__,
            "opaque_sha256": hashlib.sha256(repr(value).encode("utf-8", "replace")).hexdigest(),
        }

    @staticmethod
    def _finding_revision_material(finding: Finding) -> dict[str, Any]:
        """Return revision material with request notes bounded to their projected semantics."""
        material = finding.model_dump(
            mode="python",
            exclude={"created_at", "metadata"},
        )
        raw_contract = replayable_http_request_contract(finding)
        metadata = dict(finding.metadata) if type(finding.metadata) is dict else {}
        if raw_contract is not None:
            bounded_contract = dict(raw_contract)
            raw_notes = bounded_contract.get("notes")
            bounded_contract["notes"] = (
                raw_notes[:CONTRACT_MAX_NOTES] if isinstance(raw_notes, list) else []
            )
            bounded_contract["notes_truncated"] = bounded_contract.get(
                "notes_truncated"
            ) is True or (isinstance(raw_notes, list) and len(raw_notes) > CONTRACT_MAX_NOTES)
            metadata["request_contract"] = bounded_contract
        else:
            metadata.pop("request_contract", None)
            metadata.pop("request_reconstruction", None)
        material["metadata"] = metadata
        return material

    def _analysis_revision(self, report: Report, *, raw_analysis_key: str) -> str:
        """Digest of the canonical semantic identity of the report (redaction-independent).

        Binds report identity, the validated runtime-observation marker, and the complete material
        finding, asset, correlation, cluster, and completeness models after excluding volatile
        timestamps and raw artifact bytes. Request-contract notes are represented by the same
        first-100-plus-loss-fact boundary as their projection, so hidden excess input cannot restore
        unbounded revision work. Top-level entity collections are ID-sorted, while semantically ordered
        nested sequences retain their order. Every string/byte leaf is one-way hashed before
        canonicalization, so the revision covers facts returned by every passive evidence projection
        without placing a raw credential in digest material.
        """
        findings = [
            self._finding_revision_material(finding)
            for finding in sorted(report.findings, key=lambda item: item.id)
        ]
        assets = [
            asset.model_dump(
                mode="python",
                exclude={"content", "sourcemap_content", "fetch_time"},
            )
            for asset in sorted(report.assets, key=lambda item: item.id)
        ]
        correlations = [
            correlation.model_dump(mode="python", exclude={"created_at"})
            for correlation in sorted(report.correlations, key=lambda item: item.id)
        ]
        clusters = [
            cluster.model_dump(mode="python")
            for cluster in sorted(report.clusters, key=lambda item: item.id)
        ]
        runtime_marker = runtime_observation_marker(report)
        join_references = dashboard_join_references(report)
        dashboard_join_commitment = self._mac(
            "dashboard-join-context.v1",
            (
                {
                    "analysis_ref": join_references.analysis_ref,
                    "finding_refs": list(join_references.finding_refs),
                }
                if join_references is not None
                else {"state": "unavailable"}
            ),
        )
        source_redaction_authority = self._source_redaction_authority_revision_material(report)
        material = {
            "version": "analysis-material.v6",
            "report_identity": {"report_id": report.id, "job_id": report.job_id},
            "dashboard_join_commitment": dashboard_join_commitment,
            "source_redaction_authority": source_redaction_authority,
            "findings": findings,
            "assets": assets,
            "correlations": correlations,
            "clusters": clusters,
            "completeness": report.completeness.model_dump(mode="python"),
            "runtime_observation": (
                runtime_marker if runtime_marker is not None else {"state": "missing"}
            ),
            "correlation_quality": (correlation_quality_marker(report) or {"state": "missing"}),
        }
        return self._mac(
            "analysis-revision.v1",
            {
                "raw_analysis_key": raw_analysis_key,
                "material": self._revision_value(material),
            },
        )

    @staticmethod
    def _source_redaction_authority_revision_material(
        report: Report,
    ) -> dict[str, object]:
        """Return the fixed, raw-free authority state committed by the analysis revision."""

        if not any(finding.category is Category.SECRET for finding in report.findings):
            return {"state": "not_required"}
        authority = report.source_redaction_authority
        if type(authority) is SourceRedactionAuthority:
            return {
                "state": "available",
                "version": authority.version,
                "authentication": authority.authentication,
            }
        if type(authority) is SourceRedactionAuthorityV2:
            return {
                "state": "available",
                "version": authority.version,
                "authentication": authority.authentication,
            }
        return {"state": "unavailable"}

    def _projection_revision(self, analysis_revision: str, analysis_kind: AnalysisKind) -> str:
        return self._mac(
            "projection-revision.v1",
            {
                "analysis_revision": analysis_revision,
                "analysis_kind": analysis_kind.value,
                "projection": "passive-privileged.v9",
                "schema_version": ANALYSIS_SCHEMA_VERSION,
                "redaction": "credential-safe.v1",
                "pagination": "canonical-page-prefix-96k.v1",
            },
        )

    def analysis_ref(
        self, report: Report, *, analysis_kind: AnalysisKind, raw_analysis_key: str
    ) -> AnalysisRef:
        analysis_revision = self._analysis_revision(
            report,
            raw_analysis_key=raw_analysis_key,
        )
        return AnalysisRef(
            analysis_id=self.analysis_id(raw_analysis_key),
            analysis_revision=analysis_revision,
            projection_revision=self._projection_revision(analysis_revision, analysis_kind),
            analysis_kind=analysis_kind,
        )

    def authorized_analyses_page(
        self,
        analyses: tuple[AuthorizedAnalysis, ...],
        *,
        snapshot_refs: tuple[AnalysisRef, ...],
        principal_id: str,
        policy_revision: str,
        dashboard_analysis_ref: str | None,
        limit: int,
        cursor: str | None,
    ) -> AuthorizedAnalysisPage:
        """Page a deterministically ordered, fully loaded authorization snapshot."""
        if (
            isinstance(limit, bool)
            or not isinstance(limit, int)
            or not 1 <= limit <= _MAX_PAGE_ITEMS
        ):
            raise PrivilegedProjectionError("limit must be in [1, 100]")
        if len(snapshot_refs) != len(analyses):
            raise PrivilegedProjectionError("analysis snapshot and entries must align")
        snapshot_mac = self._mac(
            "authorized-analysis-snapshot.v1",
            {
                "refs": [item.model_dump(mode="json") for item in snapshot_refs],
                "analyses": [item.model_dump(mode="json") for item in analyses],
            },
        )
        expected = {
            "kind": "authorized-analyses",
            "principal": self._pid("principal", principal_id),
            "policy_revision_mac": self._mac(
                "cursor-policy-revision.v1",
                policy_revision,
            ),
            "tier": "passive-privileged",
            "snapshot_mac": snapshot_mac,
            "filter_mac": self._mac(
                "authorized-analysis-filter.v1", {"dashboard_analysis_ref": dashboard_analysis_ref}
            ),
            "limit": limit,
        }
        total = len(analyses)
        offset = self._cursor_offset(cursor, expected=expected, total=total)
        page = analyses[offset : offset + limit]
        next_offset = offset + len(page)
        next_cursor = self._next_cursor(
            expected=expected,
            next_offset=next_offset,
            total=total,
        )
        return AuthorizedAnalysisPage(
            analyses=page,
            dashboard_analysis_ref=dashboard_analysis_ref,
            total=total,
            returned=len(page),
            truncated=next_cursor is not None,
            next_cursor=next_cursor,
        )

    # -- redaction (reuses the exact public fail-closed mechanism) ------------------------------

    @staticmethod
    def _replacements(report: Report) -> _SecretReplacements:
        try:
            replacements, _pattern_bytes = PublicReportProjector._bounded_secret_replacements(
                report,
                _SECRET_REPLACEMENT_LIMITS,
            )
        except PublicProjectionBudgetExceeded:
            raise PrivilegedProjectionError(
                "privileged secret replacement budget exceeded"
            ) from None
        return replacements

    @staticmethod
    def replacements(report: Report) -> _SecretReplacements:
        """Public accessor for the report's secret-replacement index (used by the source-slice tool)."""
        return PrivilegedAnalysisProjector._replacements(report)

    @staticmethod
    def _redact(value: str, replacements: _SecretReplacements, *, max_length: int) -> str:
        # Legacy helper name: retain the original text within the DTO's field bound.
        return redact_scalar(strip_local_paths(value), replacements, max_length=max_length)

    # -- finding projection --------------------------------------------------------------------

    @staticmethod
    def _risk_permille(finding: Finding) -> int:
        return max(
            0,
            min(_RISK_PERMILLE_CAP, round(finding_effective_risk_score(finding) * 1000)),
        )

    @staticmethod
    def _raw_risk_permille(finding: Finding) -> int:
        return max(0, min(_RISK_PERMILLE_CAP, round(finding.risk_score * 1000)))

    @staticmethod
    def resolve_finding_asset(report: Report, finding: Finding) -> JSAsset | None:
        """Resolve one unambiguous evidence subject by its exact URL and original hash."""

        target = (finding.evidence.file_url, finding.evidence.file_hash)
        resolved: JSAsset | None = None
        for asset in report.assets:
            if (asset.url, asset.content_hash) != target:
                continue
            if resolved is not None:
                return None
            resolved = asset
        return resolved

    def _asset_ref(self, report: Report, finding: Finding, *, scope: str) -> str | None:
        asset = self.resolve_finding_asset(report, finding)
        return self._pid("asset", asset.id, scope=scope) if asset is not None else None

    def _route_inventory_summary(
        self,
        finding: Finding,
        replacements: _SecretReplacements,
    ) -> RouteInventorySummary | None:
        if not is_route_inventory_finding(finding):
            return None

        metadata = finding.metadata if isinstance(finding.metadata, dict) else {}
        if metadata.get("kind") == "route_enum":
            kind = RouteInventoryKind.STATIC_ENUM
        elif metadata.get("kind") == "route_catalog":
            kind = RouteInventoryKind.STATIC_CATALOG
        elif metadata.get("kind") == "next_file_route":
            kind = RouteInventoryKind.NEXT_FILE
        else:
            kind = RouteInventoryKind.FRAMEWORK_DECLARATION

        path = self._redact_request_url(
            finding.extracted_value,
            replacements,
        )
        return RouteInventorySummary(
            path=path or "[REDACTED]",
            kind=kind,
            execution_state=RouteExecutionState.NOT_ASSESSED,
        )

    @staticmethod
    def _dashboard_finding_refs(report: Report) -> dict[int, str]:
        """Return one complete object-identity map, or no dashboard refs for an invalid snapshot."""
        references = dashboard_join_references(report)
        if references is None:
            return {}
        return {
            id(finding): reference
            for finding, reference in zip(
                report.findings,
                references.finding_refs,
                strict=True,
            )
        }

    def project_finding_summary(
        self,
        report: Report,
        finding: Finding,
        replacements: _SecretReplacements,
        *,
        scope: str,
        dashboard_ref: str | None | object = _DASHBOARD_REF_UNSET,
        analysis_ref: AnalysisRef | None = None,
        analysis_kind: AnalysisKind = AnalysisKind.LOCAL,
    ) -> FindingSummary:
        ref = analysis_ref or self.analysis_ref(
            report,
            analysis_kind=analysis_kind,
            raw_analysis_key=scope,
        )
        return FindingSummary.model_validate(
            self._finding_summary_payload(
                report,
                finding,
                replacements,
                scope=scope,
                dashboard_ref=dashboard_ref,
                analysis_ref=ref,
            )
        )

    def _finding_summary_payload(
        self,
        report: Report,
        finding: Finding,
        replacements: _SecretReplacements,
        *,
        scope: str,
        dashboard_ref: str | None | object = _DASHBOARD_REF_UNSET,
        analysis_ref: AnalysisRef,
    ) -> dict[str, object]:
        metadata = finding.metadata
        likely_fp = metadata.get("likely_fp") is True
        confirmed = metadata.get("confirmed") is True
        is_noise = finding_is_noise(finding)
        tags = [
            self._redact(tag, replacements, max_length=_MAX_TAG) for tag in finding.tags[:_MAX_TAGS]
        ]
        resolved_dashboard_ref = (
            self._dashboard_finding_refs(report).get(id(finding))
            if dashboard_ref is _DASHBOARD_REF_UNSET
            else cast(str | None, dashboard_ref)
        )
        finding_id = self._pid("finding", finding.id, scope=scope)
        asset_ref = self._asset_ref(report, finding, scope=scope)
        payload: dict[str, object] = {
            "finding_id": finding_id,
            "dashboard_finding_ref": resolved_dashboard_ref,
            "category": finding.category.value,
            "severity": finding_effective_severity(finding),
            "confidence": finding.confidence.value,
            "title": self._redact(finding.title, replacements, max_length=_MAX_TITLE),
            "value_type": (
                self._redact(finding.value_type, replacements, max_length=_MAX_VALUE_TYPE) or None
            ),
            "extracted_value": finding.extracted_value[:2048],
            "value_truncated": len(finding.extracted_value) > 2048,
            "meaning": finding.meaning.model_dump(mode="json"),
            "route_inventory": self._route_inventory_summary(
                finding,
                replacements,
            ),
            "tags": tags,
            "tags_total": len(finding.tags),
            "tags_truncated": len(finding.tags) > len(tags),
            "asset_ref": asset_ref,
            "risk_tier": finding_effective_risk_tier(finding),
            "risk_score_permille": self._risk_permille(finding),
            "raw_severity": finding.severity.value,
            "raw_risk_tier": finding.risk_tier.value if finding.risk_tier else None,
            "raw_risk_score_permille": self._raw_risk_permille(finding),
            "is_noise": is_noise,
            "confirmed": confirmed,
            "likely_false_positive": likely_fp,
        }
        payload["evidence_ref"] = self._evidence_ref_from_analysis_ref(
            analysis_ref,
            component="finding_summary",
            claim=payload,
            finding_id=finding_id,
            asset_ref=asset_ref,
        )
        return payload

    # -- manifest ------------------------------------------------------------------------------

    def _runtime_observation_availability(
        self,
        report: Report,
        _replacements: _SecretReplacements,
    ) -> FeatureAvailability:
        marker = runtime_observation_marker(report)
        if marker is None:
            return FeatureAvailability(
                feature="runtime_observation",
                state=AvailabilityState.UNAVAILABLE,
                reason_code=ReasonCode.RUNTIME_OBSERVATION_MARKER_MISSING,
            )
        state = marker.get("state")
        raw_reason = marker.get("reason_code")
        if state == "collected":
            availability = AvailabilityState.AVAILABLE
        elif state == "not_collected":
            availability = AvailabilityState.NOT_COLLECTED
        elif state == "partial":
            availability = AvailabilityState.TRUNCATED
        else:
            availability = AvailabilityState.UNAVAILABLE
        reason: ReasonCode | None = None
        if availability is not AvailabilityState.AVAILABLE:
            try:
                candidate = ReasonCode(raw_reason)
            except (TypeError, ValueError):
                candidate = ReasonCode.RUNTIME_OBSERVATION_REASON_UNSPECIFIED
            reason = (
                candidate
                if candidate in _KNOWN_RUNTIME_REASONS.get(str(state), frozenset())
                else ReasonCode.RUNTIME_OBSERVATION_REASON_UNSPECIFIED
            )
        return FeatureAvailability(
            feature="runtime_observation",
            state=availability,
            reason_code=reason,
        )

    def _feature_availability(
        self,
        report: Report,
        replacements: _SecretReplacements,
    ) -> tuple[FeatureAvailability, ...]:
        has_request = any(
            replayable_http_request_contract(finding) is not None for finding in report.findings
        )
        steps_for = self._stored_flow_steps(report)
        has_flow = any(steps_for(f) for f in report.findings)
        has_source = any(f.evidence.file_url for f in report.findings)

        def feature(
            name: Literal[
                "source_slice",
                "request_contract",
                "flow_path",
                "correlations",
            ],
            present: bool,
            unavailable_reason: ReasonCode,
        ) -> FeatureAvailability:
            return FeatureAvailability(
                feature=name,
                state=(AvailabilityState.AVAILABLE if present else AvailabilityState.UNAVAILABLE),
                reason_code=None if present else unavailable_reason,
            )

        provenance = self._provenance_availability(report)
        return (
            self._runtime_observation_availability(report, replacements),
            feature("source_slice", has_source, ReasonCode.SOURCE_NOT_COLLECTED),
            feature(
                "request_contract",
                has_request,
                ReasonCode.REQUEST_CONTRACT_NOT_DETECTED,
            ),
            feature("flow_path", has_flow, ReasonCode.FLOW_PATH_NOT_DETECTED),
            feature(
                "correlations",
                bool(report.correlations),
                ReasonCode.CORRELATIONS_NOT_DETECTED,
            ),
            provenance,
            FeatureAvailability(feature="completeness", state=AvailabilityState.AVAILABLE),
            FeatureAvailability(
                feature="external_validation",
                state=AvailabilityState.NOT_COLLECTED,
                reason_code=ReasonCode.COLLABORATION_TIER_NOT_ENABLED,
            ),
        )

    def _provenance_availability(self, report: Report) -> FeatureAvailability:
        """Describe whether report/finding subjects have an exact provenance asset."""

        if not report.assets:
            return FeatureAvailability(
                feature="provenance",
                state=AvailabilityState.UNAVAILABLE,
                reason_code=ReasonCode.PROVENANCE_NOT_AVAILABLE,
            )
        if any(self.resolve_finding_asset(report, finding) is None for finding in report.findings):
            return FeatureAvailability(
                feature="provenance",
                state=AvailabilityState.TRUNCATED,
                reason_code=ReasonCode.PROVENANCE_INCOMPLETE,
            )
        return FeatureAvailability(
            feature="provenance",
            state=AvailabilityState.AVAILABLE,
        )

    @staticmethod
    def _correlation_quality_payload(report: Report) -> dict[str, object]:
        marker = correlation_quality_marker(report)
        if marker is None:
            return {
                "state": "unavailable",
                "reason_code": ReasonCode.CORRELATION_QUALITY_MARKER_MISSING,
                "candidate_attempts": None,
                "emitted": None,
                "duplicate_dropped": None,
                "truncated_candidates": None,
                "truncated_candidates_lower_bound": None,
                "truncated_candidates_unknown": None,
            }
        return {key: value for key, value in marker.items() if key != "revision"}

    @staticmethod
    def _stored_flow_steps(report: Report) -> Callable[[Finding], tuple[str, ...]]:
        # The v9 view binds both endpoints and every step to the finding's one asset.
        # Explicit locations must fit that contract before a line can inherit its subject.
        versions: Counter[tuple[str, str]] | None = None

        def steps(finding: Finding) -> tuple[str, ...]:
            nonlocal versions
            metadata = finding.metadata
            raw = metadata.get("flow_path")
            if not isinstance(raw, list):
                return ()
            if "flow_locations" in metadata:
                anchors = metadata["flow_locations"]
                evidence = finding.evidence
                if (
                    finding.value_type != "taint_flow" or metadata.get("proof_scope") != "static_dataflow"
                    or not isinstance(anchors, dict) or metadata.get("sink_line") != evidence.line
                    or not evidence.file_url or not evidence.file_hash
                ):
                    return ()
                key = evidence.file_url, evidence.file_hash
                for role in ("source", "sink"):
                    anchor = anchors.get(role)
                    if not isinstance(anchor, dict) or anchor.get("coordinate_space") != "analyzed":
                        return ()
                    line, column = anchor.get("line"), anchor.get("column")
                    recorded_line = metadata.get(role + "_line")
                    if (
                        (anchor.get("file_url"), anchor.get("file_hash")) != key
                        or type(line) is not int or not 1 <= line < _MAX_SAFE_INTEGER
                        or type(recorded_line) is not int or line != recorded_line
                        or type(column) is not int or not 0 <= column < _MAX_SAFE_INTEGER
                        or (role == "sink" and column != evidence.column)
                    ):
                        return ()
                if versions is None:
                    versions = Counter((asset.url, asset.content_hash) for asset in report.assets)
                if versions[key] != 1:
                    return ()
            return tuple(step for step in raw if isinstance(step, str) and step.strip())

        return steps

    @staticmethod
    def _analysis_stage(stage: object) -> AnalysisStage:
        try:
            return AnalysisStage(stage)
        except (TypeError, ValueError):
            return AnalysisStage.UNKNOWN

    def _stage_completeness(self, report: Report) -> tuple[StageCompleteness, ...]:
        grouped: dict[AnalysisStage, tuple[bool, int]] = {}
        for issue in status_issues(report.completeness.issues):
            stage = self._analysis_stage(issue.stage)
            has_failure, affected = grouped.get(stage, (False, 0))
            grouped[stage] = (
                has_failure or not issue.retryable,
                min(
                    _MAX_SAFE_INTEGER,
                    affected + max(0, issue.affected_count),
                ),
            )
        return tuple(
            StageCompleteness(
                stage=stage,
                state=(AvailabilityState.FAILED if has_failure else AvailabilityState.UNAVAILABLE),
                reason_code=(ReasonCode.ANALYSIS_ISSUE if has_failure else ReasonCode.RETRYABLE),
                affected_count=affected,
            )
            for stage, (has_failure, affected) in sorted(
                grouped.items(),
                key=lambda item: item[0].value,
            )
        )

    def build_manifest(
        self,
        report: Report,
        *,
        analysis_kind: AnalysisKind,
        raw_analysis_key: str,
        finalization_state: FinalizationState = FinalizationState.CANONICAL,
    ) -> AnalysisManifest:
        replacements = self._replacements(report)
        # rule_id is a detector identifier but is redacted defensively: it is free text that a
        # detector (or the public-projection canary tests) can populate with a secret.
        rule_ids = tuple(
            sorted(
                {
                    redacted
                    for finding in report.findings
                    if (
                        redacted := self._redact(
                            finding.rule_id, replacements, max_length=_MAX_VALUE_TYPE
                        )
                    )
                }
            )
        )
        parser_ids = tuple(
            sorted(
                {
                    asset.parser_used
                    for asset in report.assets
                    if asset.parser_used in _PARSER_IDENTITIES
                }
            )
        )
        ref = self.analysis_ref(
            report,
            analysis_kind=analysis_kind,
            raw_analysis_key=raw_analysis_key,
        )
        base_payload: dict[str, object] = {
            "ref": ref,
            "finalization_state": finalization_state,
            "counts": AnalysisCounts(
                findings=len(report.findings),
                assets=len(report.assets),
                correlations=len(report.correlations),
                clusters=len(report.clusters),
            ),
            "parser_identities": parser_ids,
            "correlator_identities": tuple(
                sorted({correlation.edge_type.value for correlation in report.correlations})
            ),
            "correlation_quality": self._correlation_quality_payload(report),
            "feature_availability": self._feature_availability(report, replacements),
            "stage_completeness": self._stage_completeness(report),
        }

        def build(rule_count: int) -> AnalysisManifest:
            payload = {
                **base_payload,
                "rule_identities": rule_ids[:rule_count],
                "rule_identities_total": len(rule_ids),
                "rule_identities_truncated": rule_count < len(rule_ids),
            }
            return AnalysisManifest.model_validate(
                {
                    **payload,
                    "evidence_ref": self._evidence_ref_from_analysis_ref(
                        ref,
                        component="analysis_manifest",
                        claim=payload,
                    ),
                }
            )

        return self._largest_final_dto_prefix(
            min(len(rule_ids), 1_000),
            build,
        )

    def bind_analysis_manifest(self, manifest: AnalysisManifest) -> AnalysisManifest:
        """Rebind a final manifest after a trusted runtime availability overlay."""

        payload = manifest.model_dump(
            mode="json",
            exclude={"evidence_ref", "schema_version"},
        )
        return AnalysisManifest.model_validate(
            {
                **payload,
                "evidence_ref": self._evidence_ref_from_analysis_ref(
                    manifest.ref,
                    component="analysis_manifest",
                    claim=payload,
                ),
            }
        )

    # -- finding query -------------------------------------------------------------------------

    def _matches(
        self,
        finding: Finding,
        query: FindingQuery,
        replacements: _SecretReplacements,
        redacted_title: str | None,
        projected_dashboard_ref: str | None,
    ) -> bool:
        if query.category is not None and finding.category.value != query.category:
            return False
        if query.severity is not None and finding_effective_severity(finding) != query.severity:
            return False
        if query.confidence is not None and finding.confidence.value != query.confidence:
            return False
        risk_tier = finding_effective_risk_tier(finding)
        if query.risk_tier is not None and risk_tier != query.risk_tier:
            return False
        if query.value_type is not None:
            projected_value_type = (
                self._redact(
                    finding.value_type,
                    replacements,
                    max_length=_MAX_VALUE_TYPE,
                )
                or None
            )
            if projected_value_type != query.value_type:
                return False
        if query.tag is not None:
            projected_tags = (
                self._redact(tag, replacements, max_length=_MAX_TAG) for tag in finding.tags
            )
            if query.tag not in projected_tags:
                return False
        if query.is_noise is not None and finding_is_noise(finding) is not query.is_noise:
            return False
        metadata = finding.metadata if isinstance(finding.metadata, dict) else {}
        if (
            query.confirmed is not None
            and (metadata.get("confirmed") is True) is not query.confirmed
        ):
            return False
        if (
            query.likely_false_positive is not None
            and (metadata.get("likely_fp") is True) is not query.likely_false_positive
        ):
            return False
        if query.literal is not None:
            if redacted_title is None or query.literal.casefold() not in redacted_title.casefold():
                return False
        if (
            query.dashboard_finding_ref is not None
            and projected_dashboard_ref != query.dashboard_finding_ref
        ):
            return False
        return True

    def _sort_key(self, finding: Finding, query: FindingQuery, scope: str) -> tuple[object, ...]:
        privileged_id = self._pid("finding", finding.id, scope=scope)
        severity = _SEVERITY_RANK.get(Severity(finding_effective_severity(finding)), 99)
        confidence = _CONFIDENCE_RANK.get(finding.confidence, 99)
        risk = -self._risk_permille(finding)
        noise = 1 if finding_is_noise(finding) else 0
        confirmed = 0 if (finding.metadata or {}).get("confirmed") is True else 1
        if query.sort is FindingSortKey.CONFIDENCE:
            return (noise, confirmed, confidence, severity, risk, privileged_id)
        if query.sort is FindingSortKey.RISK:
            return (noise, confirmed, risk, severity, confidence, privileged_id)
        if query.sort is FindingSortKey.FINDING_ID:
            return (privileged_id,)
        return (noise, confirmed, severity, confidence, risk, privileged_id)

    def query_findings(
        self,
        report: Report,
        *,
        analysis_kind: AnalysisKind,
        raw_analysis_key: str,
        principal_id: str,
        policy_revision: str = "",
        query: FindingQuery | None = None,
        limit: int = 50,
        cursor: str | None = None,
    ) -> FindingQueryPage:
        self._validate_finding_query_limit(limit)
        prepared = self.prepare_finding_query(
            report,
            analysis_kind=analysis_kind,
            raw_analysis_key=raw_analysis_key,
            principal_id=principal_id,
            policy_revision=policy_revision,
            query=query,
        )
        return self.query_prepared_findings(prepared, limit=limit, cursor=cursor)

    def prepare_finding_query(
        self,
        report: Report,
        *,
        analysis_kind: AnalysisKind,
        raw_analysis_key: str,
        principal_id: str,
        policy_revision: str = "",
        query: FindingQuery | None = None,
    ) -> PreparedFindingQuerySnapshot:
        """Filter, sort, and redact one immutable finding-query snapshot exactly once."""

        query = query or FindingQuery()
        replacements = self._replacements(report)
        ref = self.analysis_ref(
            report, analysis_kind=analysis_kind, raw_analysis_key=raw_analysis_key
        )
        scope = raw_analysis_key
        filter_mac = self._mac(
            "finding-query-filter.v1",
            query.model_dump(mode="json"),
        )
        principal = self._pid("principal", principal_id)
        policy = self._mac("cursor-policy-revision.v1", policy_revision)

        need_title = query.literal is not None
        dashboard_refs = self._dashboard_finding_refs(report)
        matched: list[Finding] = []
        for finding in report.findings:
            redacted_title = (
                self._redact(finding.title, replacements, max_length=_MAX_TITLE)
                if need_title
                else None
            )
            if self._matches(
                finding,
                query,
                replacements,
                redacted_title,
                dashboard_refs.get(id(finding)),
            ):
                matched.append(finding)
        matched.sort(key=lambda finding: self._sort_key(finding, query, scope))
        projected = tuple(
            canonical_json_bytes(
                self._evidence_claim_value({
                    "schema_version": ANALYSIS_SCHEMA_VERSION,
                    **self._finding_summary_payload(
                        report,
                        finding,
                        replacements,
                        scope=scope,
                        dashboard_ref=dashboard_refs.get(id(finding)),
                        analysis_ref=ref,
                    )
                })
            )
            for finding in matched
        )
        context_bytes = canonical_json_bytes(
            {
                "analysis_ref": ref.model_dump(mode="json"),
                "principal": principal,
                "policy_revision_mac": policy,
                "filter_mac": filter_mac,
            }
        )
        estimated_bytes = len(context_bytes) + sum(len(item) for item in projected)
        return PreparedFindingQuerySnapshot(
            analysis_ref=ref,
            principal_binding=principal,
            policy_revision_mac=policy,
            filter_mac=filter_mac,
            estimated_items=len(projected),
            estimated_bytes=estimated_bytes,
            _findings=projected,
        )

    def query_prepared_findings(
        self,
        prepared: PreparedFindingQuerySnapshot,
        *,
        limit: int = 50,
        cursor: str | None = None,
    ) -> FindingQueryPage:
        """Validate a signed cursor, then decode at most one bounded prepared page."""

        self._validate_finding_query_limit(limit)
        if not isinstance(prepared, PreparedFindingQuerySnapshot):
            raise PrivilegedProjectionError("prepared finding snapshot is invalid")
        ref = prepared.analysis_ref
        expected = {
            "kind": "findings",
            "analysis_id": ref.analysis_id,
            "analysis_revision": ref.analysis_revision,
            "projection_revision": ref.projection_revision,
            "principal": prepared.principal_binding,
            "policy_revision_mac": prepared.policy_revision_mac,
            "tier": "passive-privileged",
            "filter_mac": prepared.filter_mac,
            "limit": limit,
        }

        offset = 0
        if cursor is not None:
            state = self._decode_cursor(cursor)
            if any(state.get(key) != value for key, value in expected.items()):
                raise PrivilegedCursorError("cursor does not match this revision/request context")
            raw_offset = state.get("offset")
            if isinstance(raw_offset, bool) or not isinstance(raw_offset, int) or raw_offset < 0:
                raise PrivilegedCursorError("cursor offset is invalid")
            offset = raw_offset

        total = len(prepared._findings)
        if offset > total:
            raise PrivilegedCursorError("cursor offset is out of range")
        candidate_count = min(limit, total - offset)
        encoded_candidates = prepared._findings[offset : offset + candidate_count]
        prefix_bytes = [0]
        for encoded in encoded_candidates:
            prefix_bytes.append(prefix_bytes[-1] + len(encoded))

        def page_context(prefix_count: int) -> dict[str, object]:
            next_offset = offset + prefix_count
            truncated = next_offset < total
            return {
                "schema_version": ANALYSIS_SCHEMA_VERSION,
                "analysis_ref": ref.model_dump(mode="json"),
                "findings": [],
                "total": total,
                "returned": prefix_count,
                "truncated": truncated,
                "next_cursor": (
                    self._encode_cursor({**expected, "offset": next_offset}) if truncated else None
                ),
            }

        def page_bytes(prefix_count: int) -> int:
            # Prepared rows already contain the complete canonical DTO payload.
            # Size the array from those bytes before decoding any of its rows.
            return (
                len(canonical_json_bytes(page_context(prefix_count)))
                + prefix_bytes[prefix_count] + max(0, prefix_count - 1)
            )

        returned = candidate_count
        if page_bytes(returned) > PRIVILEGED_CANONICAL_DATA_TARGET_BYTES:
            if not candidate_count:
                raise PrivilegedProjectionError("projected page base exceeds the canonical byte budget")
            if page_bytes(1) > PRIVILEGED_CANONICAL_DATA_TARGET_BYTES:
                raise PrivilegedProjectionError("projected page item exceeds the canonical byte budget")
            returned = 1
            low, high = 2, candidate_count - 1
            while low <= high:
                middle = (low + high) // 2
                if page_bytes(middle) <= PRIVILEGED_CANONICAL_DATA_TARGET_BYTES:
                    returned, low = middle, middle + 1
                else:
                    high = middle - 1

        payload = page_context(returned)
        payload["findings"] = tuple(
            self._finding_summary_from_prepared(encoded)
            for encoded in encoded_candidates[:returned]
        )
        page = FindingQueryPage.model_validate(payload)
        if len(canonical_json_bytes(page.model_dump(mode="json"))) != page_bytes(returned):
            raise PrivilegedProjectionError("prepared finding snapshot is not canonical")
        return page

    @staticmethod
    def _validate_finding_query_limit(limit: object) -> None:
        if (
            isinstance(limit, bool)
            or not isinstance(limit, int)
            or not 1 <= limit <= _MAX_PAGE_ITEMS
        ):
            raise PrivilegedProjectionError("limit must be in [1, 100]")

    @staticmethod
    def _finding_summary_from_prepared(encoded: bytes) -> FindingSummary:
        try:
            payload = parse_strict_json(encoded)
        except ValueError as exc:
            raise PrivilegedProjectionError("prepared finding snapshot is invalid") from exc
        if not isinstance(payload, dict):
            raise PrivilegedProjectionError("prepared finding snapshot is invalid")
        return FindingSummary.model_validate(payload)

    # -- finding context -----------------------------------------------------------------------

    def finding_context(
        self,
        report: Report,
        finding: Finding,
        *,
        analysis_kind: AnalysisKind,
        raw_analysis_key: str,
    ) -> FindingContext:
        replacements = self._replacements(report)
        analysis_ref = self.analysis_ref(
            report,
            analysis_kind=analysis_kind,
            raw_analysis_key=raw_analysis_key,
        )
        summary = self.project_finding_summary(
            report,
            finding,
            replacements,
            scope=raw_analysis_key,
            dashboard_ref=self._dashboard_finding_refs(report).get(id(finding)),
            analysis_ref=analysis_ref,
        )

        def link(
            component: FindingComponent,
            present: bool,
            unavailable_reason: ReasonCode,
        ) -> FindingContextLink:
            if present:
                candidate = FindingContextLink.model_construct(
                    component=component,
                    state=AvailabilityState.AVAILABLE,
                )
            else:
                candidate = FindingContextLink.model_construct(
                    component=component,
                    state=AvailabilityState.UNAVAILABLE,
                    reason_code=unavailable_reason,
                )
            return self.bind_finding_context_link(
                analysis_ref=analysis_ref,
                summary=summary,
                link=candidate,
            )

        links = (
            link(
                FindingComponent.SOURCE_SLICE,
                bool(finding.evidence.file_url),
                ReasonCode.SOURCE_NOT_COLLECTED,
            ),
            link(
                FindingComponent.REQUEST_CONTRACT,
                replayable_http_request_contract(finding) is not None,
                ReasonCode.REQUEST_CONTRACT_NOT_DETECTED,
            ),
            link(
                FindingComponent.FLOW_PATH,
                bool(self._stored_flow_steps(report)(finding)),
                ReasonCode.FLOW_PATH_NOT_DETECTED,
            ),
            link(
                FindingComponent.PROVENANCE,
                self.resolve_finding_asset(report, finding) is not None,
                ReasonCode.PROVENANCE_NOT_AVAILABLE,
            ),
            link(
                FindingComponent.COMPLETENESS,
                True,
                ReasonCode.COMPLETENESS_NOT_AVAILABLE,
            ),
            link(
                FindingComponent.CORRELATIONS,
                bool(finding.correlation_ids),
                ReasonCode.CORRELATIONS_NOT_DETECTED,
            ),
            self.bind_finding_context_link(
                analysis_ref=analysis_ref,
                summary=summary,
                link=FindingContextLink.model_construct(
                    component=FindingComponent.VALIDATION,
                    state=AvailabilityState.NOT_COLLECTED,
                    reason_code=ReasonCode.COLLABORATION_TIER_NOT_ENABLED,
                ),
            ),
        )
        return self.bind_finding_context(
            analysis_ref=analysis_ref,
            summary=summary,
            links=links,
        )

    def bind_finding_context_link(
        self,
        *,
        analysis_ref: AnalysisRef,
        summary: FindingSummary,
        link: FindingContextLink,
    ) -> FindingContextLink:
        """Rebind one final context-link claim after service-side source resolution."""

        payload = link.model_dump(mode="json", exclude={"evidence_ref"})
        return FindingContextLink.model_validate(
            {
                **payload,
                "evidence_ref": self._evidence_ref_from_analysis_ref(
                    analysis_ref,
                    component=f"finding_context_link:{link.component.value}",
                    claim=payload,
                    finding_id=summary.finding_id,
                    asset_ref=summary.asset_ref,
                ),
            }
        )

    def bind_finding_context(
        self,
        *,
        analysis_ref: AnalysisRef,
        summary: FindingSummary,
        links: tuple[FindingContextLink, ...],
    ) -> FindingContext:
        """Bind the exact final finding-context aggregate to its nested projected claims."""

        payload = {
            "analysis_ref": analysis_ref,
            "summary": summary,
            "links": links,
        }
        return FindingContext(
            analysis_ref=analysis_ref,
            evidence_ref=self._evidence_ref_from_analysis_ref(
                analysis_ref,
                component="finding_context",
                claim=payload,
                finding_id=summary.finding_id,
                asset_ref=summary.asset_ref,
            ),
            summary=summary,
            links=links,
        )

    def evidence_ref(
        self,
        report: Report,
        finding: Finding,
        *,
        analysis_kind: AnalysisKind,
        raw_analysis_key: str,
        component: FindingComponent,
    ) -> EvidenceRef:
        ref = self.analysis_ref(
            report,
            analysis_kind=analysis_kind,
            raw_analysis_key=raw_analysis_key,
        )
        finding_id = self._pid("finding", finding.id, scope=raw_analysis_key)
        asset_ref = self._asset_ref(report, finding, scope=raw_analysis_key)
        return self._evidence_ref_from_analysis_ref(
            ref,
            component=component,
            claim={
                "component": component.value,
                "finding_id": finding_id,
                "asset_ref": asset_ref,
            },
            finding_id=finding_id,
            asset_ref=asset_ref,
        )

    # -- completeness --------------------------------------------------------------------------

    @staticmethod
    def _completeness_issue_code(
        raw_code: object,
        *,
        stage: AnalysisStage,
    ) -> CompletenessIssueCode:
        if isinstance(raw_code, str) and len(raw_code) <= _MAX_VALUE_TYPE:
            try:
                candidate = CompletenessIssueCode(raw_code)
                if candidate not in _ROUTE_LIMIT_CODES:
                    return candidate
            except ValueError:
                if _EXTERNAL_COLLECTOR_CAP.fullmatch(raw_code):
                    return CompletenessIssueCode.EXTERNAL_COLLECTOR_CAP
        if stage in {AnalysisStage.COLLECT, AnalysisStage.CRAWL}:
            return CompletenessIssueCode.COLLECTOR_TELEMETRY
        return CompletenessIssueCode.ANALYSIS_ISSUE

    @staticmethod
    def _closed_route_limit_projection(
        raw_code: object,
        raw_stage: object,
        details: object,
    ) -> tuple[CompletenessIssueCode, CompletenessTelemetry] | None:
        """Promote only an exact detector-produced route-loss envelope."""
        projected = project_route_incomplete_details(
            raw_code,
            raw_stage,
            details,
        )
        if projected is None:
            return None
        reason, telemetry = projected
        return (
            CompletenessIssueCode(reason),
            CompletenessTelemetry.model_validate(telemetry),
        )

    @staticmethod
    def _closed_semantic_limit_projection(
        raw_code: object,
        raw_stage: object,
        details: object,
    ) -> tuple[CompletenessIssueCode, CompletenessTelemetry] | None:
        """Promote only the exact semantic occurrence-classification cap envelope."""

        projected = project_semantic_occurrence_incomplete_details(
            raw_code,
            raw_stage,
            details,
        )
        if projected is None:
            return None
        reason, telemetry = projected
        return (
            CompletenessIssueCode(reason),
            CompletenessTelemetry.model_validate(telemetry),
        )

    @staticmethod
    def _is_route_limit_candidate(
        raw_code: object,
        details: object,
    ) -> bool:
        if isinstance(raw_code, str) and raw_code in ROUTE_INVENTORY_INCOMPLETE_CODES:
            return True
        return (
            raw_code == CompletenessIssueCode.RULE_ANALYSIS_INCOMPLETE.value
            and isinstance(details, dict)
            and details.get("component") == "route_detector"
        )

    def completeness(
        self,
        report: Report,
        *,
        analysis_kind: AnalysisKind = AnalysisKind.LOCAL,
        raw_analysis_key: str | None = None,
        principal_id: str = "",
        policy_revision: str = "",
        limit: int = _MAX_COMPLETENESS_ISSUES,
        cursor: str | None = None,
    ) -> AnalysisCompletenessView:
        if (
            isinstance(limit, bool)
            or not isinstance(limit, int)
            or not 1 <= limit <= _MAX_COMPLETENESS_ISSUES
        ):
            raise PrivilegedProjectionError("limit must be in [1, 100]")
        raw_key = raw_analysis_key or report.job_id or report.id
        ref = self.analysis_ref(
            report,
            analysis_kind=analysis_kind,
            raw_analysis_key=raw_key,
        )
        # The confidence-threshold note informs; it is no reduced-coverage evidence (R3-06).
        coverage_issues = status_issues(report.completeness.issues)
        total = len(coverage_issues)
        expected = self._passive_cursor_context(
            kind="completeness",
            analysis_ref=ref,
            principal_id=principal_id,
            policy_revision=policy_revision,
            pins={"limit": limit},
        )
        offset = self._cursor_offset(cursor, expected=expected, total=total)
        candidate_count = min(limit, total - offset)
        issues: list[CompletenessIssueView] = []
        for issue in coverage_issues[offset : offset + candidate_count]:
            invalid_runtime_limit = (
                issue.code == HEADLESS_RUNTIME_OBSERVATION_LIMIT_CODE
                and not is_closed_runtime_observation_limit_issue(issue)
            )
            stage = self._analysis_stage(issue.stage)
            route_limit_projection = (
                None
                if invalid_runtime_limit
                else self._closed_route_limit_projection(
                    issue.code,
                    issue.stage,
                    issue.details,
                )
            )
            route_limit_candidate = self._is_route_limit_candidate(
                issue.code,
                issue.details,
            )
            semantic_limit_projection = (
                None
                if invalid_runtime_limit
                else self._closed_semantic_limit_projection(
                    issue.code,
                    issue.stage,
                    issue.details,
                )
            )
            semantic_limit_candidate = is_semantic_occurrence_incomplete_candidate(
                issue.code,
                issue.details,
            )
            generic_projected_code = self._completeness_issue_code(
                issue.code,
                stage=stage,
            )
            if (
                semantic_limit_candidate
                and generic_projected_code
                is CompletenessIssueCode.SEMANTIC_OCCURRENCE_CLASSIFICATION_BUDGET_EXHAUSTED
            ):
                generic_projected_code = CompletenessIssueCode.ANALYSIS_ISSUE
            projected_code = (
                CompletenessIssueCode.COLLECTOR_TELEMETRY_INVALID
                if invalid_runtime_limit
                else semantic_limit_projection[0]
                if semantic_limit_projection is not None
                else route_limit_projection[0]
                if route_limit_projection is not None
                else generic_projected_code
            )
            issues.append(
                CompletenessIssueView(
                    code=projected_code,
                    stage=AnalysisStage.CRAWL if invalid_runtime_limit else stage,
                    state=(
                        AvailabilityState.FAILED
                        if invalid_runtime_limit or not issue.retryable
                        else AvailabilityState.UNAVAILABLE
                    ),
                    reason_code=(
                        ReasonCode.ANALYSIS_ISSUE
                        if invalid_runtime_limit
                        else ReasonCode.RETRYABLE
                        if issue.retryable
                        else ReasonCode.ANALYSIS_ISSUE
                    ),
                    affected_count=(
                        1
                        if invalid_runtime_limit
                        else min(_MAX_SAFE_INTEGER, max(0, issue.affected_count))
                    ),
                    telemetry=(
                        None
                        if (
                            invalid_runtime_limit
                            or (route_limit_candidate and route_limit_projection is None)
                            or (semantic_limit_candidate and semantic_limit_projection is None)
                        )
                        else semantic_limit_projection[1]
                        if semantic_limit_projection is not None
                        else route_limit_projection[1]
                        if route_limit_projection is not None
                        else self._completeness_telemetry(issue.details)
                    ),
                )
            )
        stage_completeness = self._stage_completeness(report)

        def build(prefix_count: int) -> AnalysisCompletenessView:
            next_offset = offset + prefix_count
            next_cursor = self._next_cursor(
                expected=expected,
                next_offset=next_offset,
                total=total,
            )
            payload = {
                "analysis_ref": ref,
                "status": report.completeness.status.value,
                "stage_completeness": stage_completeness,
                "issues": tuple(issues[:prefix_count]),
                "total": total,
                "returned": prefix_count,
                "issues_truncated": next_cursor is not None,
                "truncated": next_cursor is not None,
                "next_cursor": next_cursor,
            }
            return AnalysisCompletenessView.model_validate(
                {
                    **payload,
                    "evidence_ref": self._evidence_ref_from_analysis_ref(
                        ref,
                        component="analysis_completeness",
                        claim=payload,
                    ),
                }
            )

        return self._largest_final_dto_prefix(
            candidate_count,
            build,
        )

    @staticmethod
    def _completeness_telemetry(details: object) -> CompletenessTelemetry | None:
        """Project only the public allowlisted loss counters into the closed privileged DTO."""
        projected = PublicReportProjector._public_issue_details(details)

        def counter(name: str) -> int | None:
            value = projected.get(name)
            if isinstance(value, int) and not isinstance(value, bool):
                return value
            return None

        raw_resumable = projected.get("resumable_frontier")
        resumable = raw_resumable if isinstance(raw_resumable, bool) else None
        raw_truncated = projected.get("truncated")
        truncated = raw_truncated if isinstance(raw_truncated, bool) else None
        raw_status_codes = projected.get("status_codes")
        status_codes = (
            tuple(
                value
                for value in raw_status_codes
                if isinstance(value, int) and not isinstance(value, bool)
            )
            if isinstance(raw_status_codes, list)
            else ()
        )
        raw_status_codes_truncated = projected.get("status_codes_truncated")
        status_codes_truncated = (
            raw_status_codes_truncated if isinstance(raw_status_codes_truncated, bool) else False
        )
        raw_capped_passes = projected.get("capped_passes")
        capped_passes = (
            tuple(
                CappedPassTelemetry(
                    pass_name=CappedPassName(name),
                    dropped_lower_bound=count,
                )
                for name, count in sorted(raw_capped_passes.items())
                if isinstance(count, int) and not isinstance(count, bool)
            )
            if isinstance(raw_capped_passes, dict)
            else ()
        )
        counters = {
            name: counter(name)
            for name in (
                "event_count",
                "failure_count",
                "discovered",
                "retained",
                "dropped",
                "request_limit",
                "websocket_limit",
                "truncated_candidates",
                "truncated_candidates_lower_bound",
                "truncated_candidates_unknown",
            )
        }
        if (
            all(value is None for value in counters.values())
            and resumable is None
            and truncated is None
            and not status_codes
            and not status_codes_truncated
            and not capped_passes
        ):
            return None
        return CompletenessTelemetry(
            event_count=counters["event_count"],
            failure_count=counters["failure_count"],
            discovered=counters["discovered"],
            retained=counters["retained"],
            dropped=counters["dropped"],
            request_limit=counters["request_limit"],
            websocket_limit=counters["websocket_limit"],
            resumable_frontier=resumable,
            truncated=truncated,
            status_codes=status_codes,
            status_codes_truncated=status_codes_truncated,
            truncated_candidates=counters["truncated_candidates"],
            truncated_candidates_lower_bound=counters["truncated_candidates_lower_bound"],
            truncated_candidates_unknown=counters["truncated_candidates_unknown"],
            capped_passes=capped_passes,
        )

    # -- provenance (bounded selected original fields) --------------------------------------

    @staticmethod
    def _flag(value: bool) -> str:
        return "true" if value else "false"

    @staticmethod
    def _safe_count(value: int) -> str:
        return str(min(_MAX_SAFE_INTEGER, max(0, value)))

    def _provenance_records(
        self, asset: JSAsset, asset_ref: str, analysis_ref: AnalysisRef
    ) -> list[ProvenanceRecord]:
        """Build the collector/parser/sourcemap/load-context records for one asset.

        Only enums, booleans, counts, and opaque hashes are emitted — never ``url``, ``initiator``,
        ``load_context``, ``sourcemap_url``, or parse-error text, all of which can carry absolute paths.
        """

        def record(
            kind: ProvenanceKind,
            state: AvailabilityState,
            attrs: dict[str, str],
            reason: ReasonCode | None = None,
        ) -> ProvenanceRecord:
            attributes = tuple(
                ProvenanceAttribute(name=name, value=value) for name, value in attrs.items()
            )
            claim = {
                "kind": kind,
                "asset_ref": asset_ref,
                "state": state,
                "reason_code": reason,
                "attributes": attributes,
            }
            evidence_ref = self._evidence_ref_from_analysis_ref(
                analysis_ref,
                component=f"provenance:{kind.value}",
                claim=claim,
                asset_ref=asset_ref,
            )
            return ProvenanceRecord(
                kind=kind,
                asset_ref=asset_ref,
                state=state,
                reason_code=reason,
                evidence_digest=evidence_ref.scoped_evidence_digest,
                evidence_ref=evidence_ref,
                attributes=attributes,
            )

        collector = record(
            ProvenanceKind.COLLECTOR,
            AvailabilityState.AVAILABLE,
            {
                "source": asset.source.value,
                "status_code": str(min(999, max(0, asset.status_code))),
                "discovery_paths": self._safe_count(len(asset.provenance)),
                "first_party": self._flag(asset.is_first_party),
            },
        )
        language = (
            asset.language_hint if asset.language_hint in _PROVENANCE_LANGUAGES else "unknown"
        )
        backend = asset.parser_used if asset.parser_used in _PARSER_IDENTITIES else "unknown"
        parser = record(
            ProvenanceKind.PARSER,
            AvailabilityState.AVAILABLE,
            {
                "language": language,
                "backend": backend,
                "parse_success": self._flag(asset.parse_success),
                "parse_errors": self._safe_count(len(asset.parse_errors)),
                "ast_present": self._flag(asset.ast_hash is not None),
                "normalized": self._flag(asset.normalized_hash is not None),
            },
        )
        has_sourcemap = asset.has_sourcemap or asset.sourcemap_hash is not None
        sourcemap = record(
            ProvenanceKind.SOURCEMAP,
            AvailabilityState.AVAILABLE if has_sourcemap else AvailabilityState.NOT_COLLECTED,
            {
                "declared": self._flag(asset.has_sourcemap),
                "resolved": self._flag(asset.sourcemap_hash is not None),
            },
            reason=None if has_sourcemap else ReasonCode.NO_SOURCEMAP,
        )
        load_context = record(
            ProvenanceKind.LOAD_CONTEXT,
            AvailabilityState.AVAILABLE,
            {
                "load_method": asset.load_method.value,
                "first_party": self._flag(asset.is_first_party),
            },
        )
        return [collector, parser, sourcemap, load_context]

    def provenance(
        self,
        report: Report,
        *,
        assets: tuple[JSAsset, ...],
        analysis_kind: AnalysisKind,
        raw_analysis_key: str,
        principal_id: str,
        policy_revision: str = "",
        subject_refs: tuple[str, ...] | None = None,
        limit: int = 50,
        cursor: str | None = None,
    ) -> ProvenanceView:
        if (
            isinstance(limit, bool)
            or not isinstance(limit, int)
            or not 1 <= limit <= PROVENANCE_MAX_RECORDS
        ):
            raise PrivilegedProjectionError("limit must be in [1, 200]")
        ref = self.analysis_ref(
            report, analysis_kind=analysis_kind, raw_analysis_key=raw_analysis_key
        )
        scope = raw_analysis_key
        principal = self._pid("principal", principal_id)
        policy = self._mac("cursor-policy-revision.v1", policy_revision)
        unique_assets = {asset.id: asset for asset in assets}
        normalized_subject_refs = (
            tuple(sorted(set(subject_refs)))
            if subject_refs is not None
            else tuple(
                sorted(self._pid("asset", asset_id, scope=scope) for asset_id in unique_assets)
            )
        )
        if not 1 <= len(normalized_subject_refs) <= 20:
            raise PrivilegedProjectionError("subject_refs must contain 1-20 unique refs")
        subjects_mac = self._mac(
            "provenance-subjects.v1",
            {
                "subject_refs": list(normalized_subject_refs),
                "asset_ids": sorted(unique_assets),
            },
        )

        records: list[ProvenanceRecord] = []
        for asset_id in sorted(unique_assets):
            asset = unique_assets[asset_id]
            asset_ref = self._pid("asset", asset.id, scope=scope)
            records.extend(self._provenance_records(asset, asset_ref, ref))
        records.sort(key=lambda item: (item.asset_ref, _PROVENANCE_KIND_ORDER[item.kind]))

        expected = {
            "kind": "provenance",
            "analysis_id": ref.analysis_id,
            "analysis_revision": ref.analysis_revision,
            "projection_revision": ref.projection_revision,
            "principal": principal,
            "policy_revision_mac": policy,
            "tier": "passive-privileged",
            "subjects_mac": subjects_mac,
            "limit": limit,
        }
        offset = 0
        if cursor is not None:
            state = self._decode_cursor(cursor)
            if any(state.get(key) != value for key, value in expected.items()):
                raise PrivilegedCursorError("cursor does not match this revision/request context")
            raw_offset = state.get("offset")
            if isinstance(raw_offset, bool) or not isinstance(raw_offset, int) or raw_offset < 0:
                raise PrivilegedCursorError("cursor offset is invalid")
            offset = raw_offset

        total = len(records)
        if offset > total:
            raise PrivilegedCursorError("cursor offset is out of range")
        candidate_count = min(limit, total - offset)
        candidates = tuple(records[offset : offset + candidate_count])

        def build(prefix_count: int) -> ProvenanceView:
            page = candidates[:prefix_count]
            next_offset = offset + prefix_count
            truncated = next_offset < total
            next_cursor = (
                self._encode_cursor({**expected, "offset": next_offset}) if truncated else None
            )
            payload = {
                "analysis_ref": ref,
                "subject_refs": normalized_subject_refs,
                "records": page,
                "total": total,
                "returned": prefix_count,
                "truncated": truncated,
                "next_cursor": next_cursor,
            }
            return ProvenanceView.model_validate(
                {
                    **payload,
                    "evidence_ref": self._evidence_ref_from_analysis_ref(
                        ref,
                        component="provenance",
                        claim=payload,
                    ),
                }
            )

        return self._largest_final_dto_prefix(
            candidate_count,
            build,
        )

    # -- flow path (ordered source->sink) -------------------------------------

    def flow_path(
        self,
        report: Report,
        finding: Finding,
        *,
        raw_analysis_key: str,
        analysis_kind: AnalysisKind = AnalysisKind.LOCAL,
        principal_id: str = "",
        policy_revision: str = "",
        direction: str = "forward",
        max_steps: int = FLOW_MAX_STEPS,
        cursor: str | None = None,
    ) -> FlowPathView | None:
        """Project a taint-flow finding's source->sink path, or ``None`` if it carries no flow.

        The step descriptions and endpoint labels retain original values; only line coordinates (never raw
        captured values) are emitted for the source/sink.
        """
        metadata = finding.metadata
        steps_source = list(self._stored_flow_steps(report)(finding))
        if not steps_source:
            return None
        if direction not in {"forward", "backward"}:
            raise PrivilegedProjectionError("direction must be forward or backward")
        if (
            isinstance(max_steps, bool)
            or not isinstance(max_steps, int)
            or not 1 <= max_steps <= FLOW_MAX_STEPS
        ):
            raise PrivilegedProjectionError("max_steps must be in [1, 8]")
        replacements = self._replacements(report)
        analysis_ref = self.analysis_ref(
            report,
            analysis_kind=analysis_kind,
            raw_analysis_key=raw_analysis_key,
        )
        finding_ref = self._pid("finding", finding.id, scope=raw_analysis_key)
        asset_ref = self._asset_ref(report, finding, scope=raw_analysis_key)

        def redact(value: object, *, max_length: int = 300) -> str:
            return self._redact(str(value), replacements, max_length=max_length)

        def line(value: object) -> int | None:
            return (
                value
                if isinstance(value, int) and not isinstance(value, bool) and value >= 0
                else None
            )

        if direction == "backward":
            steps_source = list(reversed(steps_source))
        total = len(steps_source)
        expected = self._passive_cursor_context(
            kind="flow-path",
            analysis_ref=analysis_ref,
            principal_id=principal_id,
            policy_revision=policy_revision,
            pins={
                "finding_ref": finding_ref,
                "direction": direction,
                "max_steps": max_steps,
            },
        )
        offset = self._cursor_offset(cursor, expected=expected, total=total)
        selected_steps = steps_source[offset : offset + max_steps]
        steps_list: list[FlowStep] = []
        for index, text in enumerate(selected_steps):
            order = offset + index
            description = redact(text)
            claim = {"order": order, "description": description}
            steps_list.append(
                FlowStep(
                    order=order,
                    description=description,
                    evidence_ref=self._evidence_ref_from_analysis_ref(
                        analysis_ref,
                        component="flow_step",
                        claim=claim,
                        finding_id=finding_ref,
                        asset_ref=asset_ref,
                    ),
                )
            )
        steps = tuple(steps_list)
        next_offset = offset + len(steps)
        next_cursor = self._next_cursor(
            expected=expected,
            next_offset=next_offset,
            total=total,
        )

        def endpoint(
            component: str,
            *,
            kind: str,
            line_number: int | None,
            attribute: str | None = None,
            sink_source: str | None = None,
        ) -> FlowEndpoint:
            claim = {
                "kind": kind,
                "line": line_number,
                "attribute": attribute,
                "sink_source": sink_source,
            }
            return FlowEndpoint(
                kind=kind,
                line=line_number,
                attribute=attribute,
                sink_source=sink_source,
                evidence_ref=self._evidence_ref_from_analysis_ref(
                    analysis_ref,
                    component=component,
                    claim=claim,
                    finding_id=finding_ref,
                    asset_ref=asset_ref,
                    coordinate_space=("source_line" if line_number is not None else None),
                    span=((line_number, line_number + 1) if line_number is not None else None),
                ),
            )

        source = endpoint(
            "flow_source",
            kind=redact(metadata.get("source_kind", "unknown"), max_length=100) or "unknown",
            line_number=line(metadata.get("source_line")),
        )
        sink = endpoint(
            "flow_sink",
            kind=redact(metadata.get("sink", "unknown"), max_length=100) or "unknown",
            line_number=line(metadata.get("sink_line")),
            attribute=redact(metadata.get("sink_attr", ""), max_length=100) or None,
            sink_source=redact(metadata.get("sink_source", ""), max_length=100) or None,
        )
        state = redact(metadata.get("evidence", "probable"), max_length=16) or "probable"
        payload = {
            "analysis_ref": analysis_ref,
            "finding_ref": finding_ref,
            "state": state,
            "direction": direction,
            "source": source,
            "sink": sink,
            "steps": steps,
            "step_count": len(steps),
            "total": total,
            "returned": len(steps),
            "truncated": next_cursor is not None,
            "next_cursor": next_cursor,
        }
        return FlowPathView.model_validate(
            {
                **payload,
                "evidence_ref": self._evidence_ref_from_analysis_ref(
                    analysis_ref,
                    component="flow_path",
                    claim=payload,
                    finding_id=finding_ref,
                    asset_ref=asset_ref,
                ),
            }
        )

    # -- request contract (original literals with bounded projection) -------------------

    @staticmethod
    def _credential_slot_for_name(name: str, *, location: str) -> _CredentialSlot | None:
        """Classify credential-bearing fields by semantic name, never by value shape."""
        slot = credential_slot_for_name(name, location=location)
        return cast(_CredentialSlot, slot) if slot is not None else None

    def _redact_request_url(self, value: object, replacements: _SecretReplacements) -> str:
        return self._redact(str(value), replacements, max_length=2048)

    def _project_request_auth(
        self,
        raw_auth: object,
        *,
        analysis_ref: AnalysisRef,
        finding_ref: str,
        asset_ref: str | None,
    ) -> RequestContractAuth | None:
        """Admit only detector-compatible, semantically matched auth metadata."""
        if not isinstance(raw_auth, dict):
            return None
        scheme = raw_auth.get("scheme")
        location = raw_auth.get("in")
        field_name = raw_auth.get("header")
        if (
            not isinstance(scheme, str)
            or not isinstance(location, str)
            or not isinstance(field_name, str)
            or location not in {"header", "query"}
            or not 1 <= len(field_name) <= 200
        ):
            return None
        allowed_chars = _HTTP_FIELD_NAME_CHARS if location == "header" else _QUERY_FIELD_NAME_CHARS
        if any(character not in allowed_chars for character in field_name):
            return None
        if not request_auth_is_consistent(
            scheme=scheme,
            location=location,
            field_name=field_name,
        ):
            return None
        projected_scheme = cast(_RequestAuthScheme, scheme)
        projected_location = cast(_RequestAuthLocation, location)
        claim = {
            "scheme": projected_scheme,
            "location": projected_location,
            "field_name": field_name,
        }
        return RequestContractAuth(
            scheme=projected_scheme,
            location=projected_location,
            field_name=field_name,
            evidence_ref=self._evidence_ref_from_analysis_ref(
                analysis_ref,
                component="request_auth",
                claim=claim,
                finding_id=finding_ref,
                asset_ref=asset_ref,
            ),
        )

    def _build_request_field_snapshot(
        self,
        raw: Mapping[str, Any],
        *,
        replacements: _SecretReplacements,
        field_selector: frozenset[str] | None,
        analysis_ref: AnalysisRef,
        finding_ref: str,
        asset_ref: str | None,
    ) -> _RequestFieldSnapshot:
        """Build one bounded, deterministic retained-field snapshot for all request pages."""

        def redact(value: object, *, max_length: int = 200) -> str:
            return self._redact(str(value), replacements, max_length=max_length)

        exact_secret_masks = dict(replacements)
        structural_name_pairs = tuple(
            (pattern, mask) for pattern, mask in replacements if len(pattern) > 1
        )
        structural_name_replacements: _SecretReplacements = (
            _SecretReplacementIndex(structural_name_pairs) if structural_name_pairs else ()
        )

        def project_name(value: object, *, max_length: int = 200) -> str:
            """Project a structural name without substring-masking ordinary identifiers."""

            raw_name = str(value)
            exact_mask = exact_secret_masks.get(raw_name)
            if exact_mask is not None:
                return redact_scalar(
                    exact_mask,
                    (),
                    max_length=max_length,
                    semantic_assignments=False,
                    js_literal_semantics=False,
                )
            return redact_scalar(
                strip_local_paths(raw_name),
                structural_name_replacements,
                max_length=max_length,
                semantic_assignments=False,
                js_literal_semantics=False,
            )

        def bounded_projected_items(
            source: Mapping[object, object],
            *,
            limit: int,
            excluded_name: str | None = None,
        ) -> tuple[list[tuple[str, object]], bool]:
            def raw_items() -> Iterator[tuple[object, object]]:
                for raw_name, value in source.items():
                    if raw_name != excluded_name:
                        yield raw_name, value

            if field_selector is None:
                selected_raw = nsmallest(
                    limit + 1,
                    raw_items(),
                    key=lambda item: str(item[0]),
                )
                return (
                    [
                        (project_name(raw_name, max_length=200), value)
                        for raw_name, value in selected_raw[:limit]
                    ],
                    len(selected_raw) > limit,
                )

            def projected_matches() -> Iterator[tuple[str, object]]:
                for raw_name, value in raw_items():
                    red_name = project_name(raw_name, max_length=200)
                    if red_name in field_selector:
                        yield red_name, value

            selected_projected = nsmallest(
                limit + 1,
                projected_matches(),
                key=lambda item: item[0],
            )
            return selected_projected[:limit], len(selected_projected) > limit

        tagged: list[tuple[_RequestFieldTag, _RequestFieldValue]] = []
        retained_names = 0
        names_truncated = False
        for location, source in (
            ("header", raw.get("headers")),
            ("query", raw.get("query_params")),
        ):
            if not isinstance(source, dict):
                continue
            remaining = CONTRACT_MAX_NAMES - retained_names
            selected_items, source_truncated = bounded_projected_items(
                source,
                limit=remaining,
            )
            if source_truncated:
                names_truncated = True
            for red_name, value in selected_items:
                retained_names += 1
                required: bool | None = None
                declared_slot: _CredentialSlot | None = None
                literal = value
                if isinstance(value, dict):
                    literal = value.get("value")
                    raw_required = value.get("required")
                    required = raw_required if isinstance(raw_required, bool) else None
                    raw_slot = value.get("credential_slot")
                    if isinstance(raw_slot, str) and raw_slot in _CREDENTIAL_SLOT_VALUES:
                        declared_slot = cast(_CredentialSlot, raw_slot)
                semantic_slot = self._credential_slot_for_name(
                    red_name,
                    location=location,
                )
                credential_slot = semantic_slot or declared_slot
                projected_value = (
                    None
                    if literal is None
                    else (redact(literal) or None)
                )
                claim = {
                    "location": location,
                    "name": red_name,
                    "value": projected_value,
                    "required": required,
                    "credential_slot": credential_slot,
                }
                tagged.append(
                    (
                        cast(_RequestFieldTag, location),
                        ContractField(
                            name=red_name,
                            value=projected_value,
                            required=required,
                            credential_slot=credential_slot,
                            evidence_ref=self._evidence_ref_from_analysis_ref(
                                analysis_ref,
                                component=f"request_{location}_field",
                                claim=claim,
                                finding_id=finding_ref,
                                asset_ref=asset_ref,
                            ),
                        ),
                    )
                )

        raw_body = raw.get("body")
        if not isinstance(raw_body, dict):
            raw_body = {}
        shape = raw_body.get("shape")
        body_fields_truncated = False
        if isinstance(shape, dict):
            body_fields_truncated = shape.get("__truncated__") is True
            selected_body, selected_body_truncated = bounded_projected_items(
                shape,
                limit=CONTRACT_MAX_BODY_FIELDS,
                excluded_name="__truncated__",
            )
            if selected_body_truncated:
                body_fields_truncated = True
            for red_name, value_type in selected_body:
                projected_type = redact(value_type, max_length=100) or "unknown"
                claim = {
                    "name": red_name,
                    "value_type": projected_type,
                }
                tagged.append(
                    (
                        "body",
                        ContractBodyField(
                            name=red_name,
                            value_type=projected_type,
                            evidence_ref=self._evidence_ref_from_analysis_ref(
                                analysis_ref,
                                component="request_body_field",
                                claim=claim,
                                finding_id=finding_ref,
                                asset_ref=asset_ref,
                            ),
                        ),
                    )
                )

        raw_notes = raw.get("notes")
        notes_truncated = raw.get("notes_truncated") is True or (
            isinstance(raw_notes, list) and len(raw_notes) > CONTRACT_MAX_NOTES
        )
        tagged.extend(
            ("note", redacted)
            for note in (raw_notes[:CONTRACT_MAX_NOTES] if isinstance(raw_notes, list) else [])
            if isinstance(note, str) and (redacted := redact(note, max_length=200))
        )
        return _RequestFieldSnapshot(
            tagged=tuple(tagged),
            names_truncated=names_truncated,
            body_fields_truncated=body_fields_truncated,
            notes_truncated=notes_truncated,
        )

    def _cached_request_field_snapshot(
        self,
        cache_key: str,
        raw: Mapping[str, Any],
        *,
        replacements: _SecretReplacements,
        field_selector: frozenset[str] | None,
        analysis_ref: AnalysisRef,
        finding_ref: str,
        asset_ref: str | None,
    ) -> _RequestFieldSnapshot:
        cached = self._request_snapshot_cache.pop(cache_key, None)
        if cached is not None:
            self._request_snapshot_cache[cache_key] = cached
            return cached
        snapshot = self._build_request_field_snapshot(
            raw,
            replacements=replacements,
            field_selector=field_selector,
            analysis_ref=analysis_ref,
            finding_ref=finding_ref,
            asset_ref=asset_ref,
        )
        self._request_snapshot_cache[cache_key] = snapshot
        while len(self._request_snapshot_cache) > _MAX_REQUEST_SNAPSHOT_CACHE_ENTRIES:
            self._request_snapshot_cache.popitem(last=False)
        return snapshot

    def request_contract(
        self,
        report: Report,
        finding: Finding,
        *,
        raw_analysis_key: str,
        analysis_kind: AnalysisKind = AnalysisKind.LOCAL,
        principal_id: str = "",
        policy_revision: str = "",
        field_selector: frozenset[str] | None = None,
        limit: int = CONTRACT_PAGE_MAX_ITEMS,
        cursor: str | None = None,
    ) -> RequestContractView | None:
        """Project a finding's ``request_contract`` metadata into an original-value contract.

        Returns ``None`` unless the finding is replayable HTTP with exact request-contract metadata
        (the service maps that to the actionable ``CONTEXT_UNAVAILABLE``). Names and available literal values are
        preserved, including the bounded resolved literal body (``raw_preview``).
        """
        raw = replayable_http_request_contract(finding)
        if raw is None:
            return None
        if (
            isinstance(limit, bool)
            or not isinstance(limit, int)
            or not 1 <= limit <= CONTRACT_PAGE_MAX_ITEMS
        ):
            raise PrivilegedProjectionError("limit must be in [1, 100]")
        if field_selector is not None and (
            not 1 <= len(field_selector) <= CONTRACT_MAX_NAMES
            or any(
                not isinstance(name, str) or not 1 <= len(name) <= 200 for name in field_selector
            )
        ):
            raise PrivilegedProjectionError("field_selector must contain 1-200 bounded field names")
        replacements = self._replacements(report)
        scope = raw_analysis_key
        normalized_selector = tuple(sorted(field_selector)) if field_selector is not None else None
        analysis_ref = self.analysis_ref(
            report,
            analysis_kind=analysis_kind,
            raw_analysis_key=raw_analysis_key,
        )
        finding_ref = self._pid("finding", finding.id, scope=scope)
        asset_ref = self._asset_ref(report, finding, scope=scope)

        def redact(value: object, *, max_length: int = 200) -> str:
            return self._redact(str(value), replacements, max_length=max_length)

        auth = self._project_request_auth(
            raw.get("auth"),
            analysis_ref=analysis_ref,
            finding_ref=finding_ref,
            asset_ref=asset_ref,
        )
        raw_body = raw.get("body")
        if not isinstance(raw_body, dict):
            raw_body = {}
        selector_mac = self._mac(
            "request-field-selector.v1",
            list(normalized_selector) if normalized_selector is not None else None,
        )
        expected = self._passive_cursor_context(
            kind="request-contract",
            analysis_ref=analysis_ref,
            principal_id=principal_id,
            policy_revision=policy_revision,
            pins={
                "finding_ref": finding_ref,
                "field_selector_mac": selector_mac,
                "limit": limit,
            },
        )
        offset = self._cursor_context_offset(cursor, expected=expected)
        snapshot_key = self._digest(
            self._passive_cursor_context(
                kind="request-contract-fields",
                analysis_ref=analysis_ref,
                principal_id=principal_id,
                policy_revision=policy_revision,
                pins={
                    "finding_ref": finding_ref,
                    "field_selector_mac": selector_mac,
                },
            )
        )
        snapshot = self._cached_request_field_snapshot(
            snapshot_key,
            raw,
            replacements=replacements,
            field_selector=field_selector,
            analysis_ref=analysis_ref,
            finding_ref=finding_ref,
            asset_ref=asset_ref,
        )
        tagged = snapshot.tagged
        total = len(tagged)
        if offset > total:
            raise PrivilegedCursorError("cursor offset is invalid")
        candidate_count = min(limit, total - offset)
        candidates = tagged[offset : offset + candidate_count]
        body_kind = redact(raw_body.get("kind", "unknown"), max_length=40) or "unknown"
        literal_body = raw_body.get("raw_preview")
        raw_preview = literal_body[:2048] if isinstance(literal_body, str) else None
        # The detector stores at most 2,048 restored characters and flags the rest (F02-7).
        raw_preview_truncated = isinstance(literal_body, str) and (
            len(literal_body) > 2048 or raw_body.get("raw_preview_truncated") is True
        )
        raw_content_type = raw.get("content_type")
        content_type = (
            redact(raw_content_type, max_length=100) or None
            if isinstance(raw_content_type, str)
            else None
        )
        method = redact(raw.get("method", ""), max_length=16).upper() or "GET"
        url_template = self._redact_request_url(raw.get("url", ""), replacements)
        confidence = redact(raw.get("confidence", "low"), max_length=16) or "low"

        def build(prefix_count: int) -> RequestContractView:
            selected = candidates[:prefix_count]
            headers = tuple(
                item
                for tag, item in selected
                if tag == "header" and isinstance(item, ContractField)
            )
            query_params = tuple(
                item for tag, item in selected if tag == "query" and isinstance(item, ContractField)
            )
            body_fields = tuple(
                item
                for tag, item in selected
                if tag == "body" and isinstance(item, ContractBodyField)
            )
            notes = tuple(item for tag, item in selected if tag == "note" and isinstance(item, str))
            body_claim = {
                "kind": body_kind,
                "fields": body_fields,
                "fields_truncated": snapshot.body_fields_truncated,
                "raw_preview": raw_preview,
                "raw_preview_truncated": raw_preview_truncated,
            }
            body = RequestContractBody(
                kind=body_kind,
                fields=body_fields,
                fields_truncated=snapshot.body_fields_truncated,
                raw_preview=raw_preview,
                raw_preview_truncated=raw_preview_truncated,
                evidence_ref=self._evidence_ref_from_analysis_ref(
                    analysis_ref,
                    component="request_body",
                    claim=body_claim,
                    finding_id=finding_ref,
                    asset_ref=asset_ref,
                ),
            )
            next_offset = offset + prefix_count
            next_cursor = self._next_cursor(
                expected=expected,
                next_offset=next_offset,
                total=total,
            )
            payload = {
                "analysis_ref": analysis_ref,
                "finding_ref": finding_ref,
                "field_selector": normalized_selector,
                "method": method,
                "url_template": url_template,
                "content_type": content_type,
                "confidence": confidence,
                "auth": auth,
                "headers": headers,
                "query_params": query_params,
                "body": body,
                "notes": notes,
                "notes_truncated": snapshot.notes_truncated,
                "names_truncated": snapshot.names_truncated,
                "total": total,
                "returned": prefix_count,
                "truncated": next_cursor is not None,
                "next_cursor": next_cursor,
            }
            return RequestContractView.model_validate(
                {
                    **payload,
                    "evidence_ref": self._evidence_ref_from_analysis_ref(
                        analysis_ref,
                        component="request_contract",
                        claim=payload,
                        finding_id=finding_ref,
                        asset_ref=asset_ref,
                    ),
                }
            )

        return self._largest_final_dto_prefix(
            candidate_count,
            build,
        )

    # -- correlation neighbourhood (bounded graph, internal metadata never exposed) ------------

    def _neighborhood_node(
        self,
        report: Report,
        finding: Finding,
        *,
        analysis_ref: AnalysisRef,
        scope: str,
        hop: int,
    ) -> NeighborhoodNode:
        severity = _NEIGHBORHOOD_SEVERITIES.get(
            finding_effective_severity(finding),
            "info",
        )
        risk_tier = _NEIGHBORHOOD_RISK_TIERS.get(finding_effective_risk_tier(finding) or "")
        finding_ref = self._pid("finding", finding.id, scope=scope)
        asset_ref = self._asset_ref(report, finding, scope=scope)
        claim = {
            "finding_ref": finding_ref,
            "category": finding.category.value,
            "severity": severity,
            "confidence": finding.confidence.value,
            "risk_tier": risk_tier,
            "asset_ref": asset_ref,
            "hop": hop,
        }
        return NeighborhoodNode(
            finding_ref=finding_ref,
            category=finding.category.value,
            severity=severity,
            confidence=finding.confidence.value,
            risk_tier=risk_tier,
            asset_ref=asset_ref,
            hop=hop,
            evidence_ref=self._evidence_ref_from_analysis_ref(
                analysis_ref,
                component="neighborhood_node",
                claim=claim,
                finding_id=finding_ref,
                asset_ref=asset_ref,
            ),
        )

    def _build_neighborhood_snapshot(
        self,
        report: Report,
        *,
        seed_finding_ids: tuple[str, ...],
        allowed_edge_types: frozenset[str] | None,
        max_hops: int,
    ) -> _GraphSnapshot:
        """Traverse once and retain only compact report-object references for page projection."""
        findings_by_id = {finding.id: finding for finding in report.findings}
        neighbors: dict[str, list[tuple[Correlation, str]]] = {}
        for correlation in report.correlations:
            if (
                allowed_edge_types is not None
                and correlation.edge_type.value not in allowed_edge_types
            ):
                continue
            neighbors.setdefault(correlation.source_finding_id, []).append(
                (correlation, correlation.target_finding_id)
            )
            if correlation.target_finding_id != correlation.source_finding_id:
                neighbors.setdefault(correlation.target_finding_id, []).append(
                    (correlation, correlation.source_finding_id)
                )

        visited: dict[str, int] = {}
        queue: deque[str] = deque()
        nodes: list[tuple[Finding, int]] = []
        edges: list[Correlation] = []
        edge_seen: set[str] = set()
        components = _DisjointSet()
        has_cycles = False

        for seed in sorted(set(seed_finding_ids)):
            finding = findings_by_id.get(seed)
            if finding is not None and seed not in visited:
                visited[seed] = 0
                queue.append(seed)
                nodes.append((finding, 0))

        while queue:
            current = queue.popleft()
            hop = visited[current]
            if hop >= max_hops:
                continue
            for correlation, other in sorted(
                neighbors.get(current, []),
                key=lambda pair: (
                    pair[0].edge_type.value,
                    pair[1],
                    pair[0].id,
                ),
            ):
                finding = findings_by_id.get(other)
                if finding is None:
                    continue
                if correlation.id not in edge_seen:
                    edge_seen.add(correlation.id)
                    edges.append(correlation)
                    if not components.union(current, other):
                        has_cycles = True
                if other not in visited:
                    visited[other] = hop + 1
                    nodes.append((finding, hop + 1))
                    queue.append(other)

        return _GraphSnapshot(
            nodes=tuple(nodes),
            edges=tuple(edges),
            has_cycles=has_cycles,
        )

    def _cached_neighborhood_snapshot(
        self,
        cache_key: str,
        report: Report,
        *,
        seed_finding_ids: tuple[str, ...],
        allowed_edge_types: frozenset[str] | None,
        max_hops: int,
    ) -> _GraphSnapshot:
        cached = self._graph_snapshot_cache.pop(cache_key, None)
        if cached is not None:
            self._graph_snapshot_cache[cache_key] = cached
            return cached
        snapshot = self._build_neighborhood_snapshot(
            report,
            seed_finding_ids=seed_finding_ids,
            allowed_edge_types=allowed_edge_types,
            max_hops=max_hops,
        )
        self._graph_snapshot_cache[cache_key] = snapshot
        while len(self._graph_snapshot_cache) > _MAX_GRAPH_SNAPSHOT_CACHE_ENTRIES:
            self._graph_snapshot_cache.popitem(last=False)
        return snapshot

    def correlation_neighborhood(
        self,
        report: Report,
        *,
        seed_finding_ids: tuple[str, ...],
        analysis_kind: AnalysisKind,
        raw_analysis_key: str,
        principal_id: str,
        policy_revision: str = "",
        seed_refs: tuple[str, ...] | None = None,
        allowed_edge_types: frozenset[str] | None = None,
        max_hops: int = 2,
        max_nodes: int = MAX_NEIGHBORHOOD_NODES,
        max_edges: int = MAX_NEIGHBORHOOD_EDGES,
        cursor: str | None = None,
    ) -> CorrelationNeighborhoodView:
        ref = self.analysis_ref(
            report, analysis_kind=analysis_kind, raw_analysis_key=raw_analysis_key
        )
        scope = raw_analysis_key
        for name, value, low, high in (
            ("max_hops", max_hops, 0, MAX_NEIGHBORHOOD_HOPS),
            ("max_nodes", max_nodes, 1, MAX_NEIGHBORHOOD_NODES),
            ("max_edges", max_edges, 1, MAX_NEIGHBORHOOD_EDGES),
        ):
            if isinstance(value, bool) or not isinstance(value, int) or not low <= value <= high:
                raise PrivilegedProjectionError(f"{name} must be in [{low}, {high}]")
        hops = max_hops
        node_budget = max_nodes
        edge_budget = max_edges
        normalized_seed_refs = (
            tuple(sorted(set(seed_refs)))
            if seed_refs is not None
            else tuple(
                sorted(self._pid("finding", seed, scope=scope) for seed in set(seed_finding_ids))
            )
        )
        if not 1 <= len(normalized_seed_refs) <= 20:
            raise PrivilegedProjectionError("seed_refs must contain 1-20 unique refs")
        expected = self._passive_cursor_context(
            kind="correlation-neighborhood",
            analysis_ref=ref,
            principal_id=principal_id,
            policy_revision=policy_revision,
            pins={
                "seed_refs_mac": self._mac(
                    "graph-seed-refs.v1",
                    list(normalized_seed_refs),
                ),
                "resolved_seed_mac": self._mac(
                    "graph-resolved-seeds.v1",
                    sorted(set(seed_finding_ids)),
                ),
                "edge_types": (
                    sorted(allowed_edge_types) if allowed_edge_types is not None else None
                ),
                "max_hops": hops,
                "max_nodes": node_budget,
                "max_edges": edge_budget,
            },
        )
        node_offset = 0
        edge_offset = 0
        if cursor is not None:
            state = self._decode_cursor(cursor)
            if set(state) != {*expected, "node_offset", "edge_offset"} or any(
                state.get(name) != value for name, value in expected.items()
            ):
                raise PrivilegedCursorError("cursor does not match this revision/request context")
            raw_node_offset = state["node_offset"]
            raw_edge_offset = state["edge_offset"]
            if any(
                isinstance(value, bool)
                or not isinstance(value, int)
                or not 0 <= value <= _MAX_CURSOR_OFFSET
                for value in (raw_node_offset, raw_edge_offset)
            ):
                raise PrivilegedCursorError("cursor offset is invalid")
            node_offset = cast(int, raw_node_offset)
            edge_offset = cast(int, raw_edge_offset)

        snapshot_key = self._digest(
            {
                "snapshot": "correlation-neighborhood.v1",
                "context": {
                    key: value
                    for key, value in expected.items()
                    if key not in {"max_nodes", "max_edges"}
                },
            }
        )
        snapshot = self._cached_neighborhood_snapshot(
            snapshot_key,
            report,
            seed_finding_ids=seed_finding_ids,
            allowed_edge_types=allowed_edge_types,
            max_hops=hops,
        )
        node_total = len(snapshot.nodes)
        edge_total = len(snapshot.edges)

        if node_offset > node_total or edge_offset > edge_total:
            raise PrivilegedCursorError("cursor offset is out of range")
        selected_nodes = snapshot.nodes[node_offset : node_offset + node_budget]
        selected_edges = snapshot.edges[edge_offset : edge_offset + edge_budget]
        candidate_nodes = tuple(
            self._neighborhood_node(
                report,
                finding,
                analysis_ref=ref,
                scope=scope,
                hop=hop,
            )
            for finding, hop in selected_nodes
        )
        candidate_edges = tuple(
            self._neighborhood_edge(correlation, analysis_ref=ref, scope=scope)
            for correlation in selected_edges
        )
        projected_edge_types = (
            tuple(
                sorted(
                    (NeighborhoodEdgeType(edge_type) for edge_type in allowed_edge_types),
                    key=lambda edge_type: edge_type.value,
                )
            )
            if allowed_edge_types is not None
            else None
        )
        candidate_count = len(candidate_nodes) + len(candidate_edges)

        def build(prefix_count: int) -> CorrelationNeighborhoodView:
            node_count = min(prefix_count, len(candidate_nodes))
            edge_count = prefix_count - node_count
            nodes = candidate_nodes[:node_count]
            edges = candidate_edges[:edge_count]
            next_node_offset = node_offset + node_count
            next_edge_offset = edge_offset + edge_count
            node_has_more = next_node_offset < node_total
            edge_has_more = next_edge_offset < edge_total
            next_cursor = (
                self._encode_cursor(
                    {
                        **expected,
                        "node_offset": next_node_offset,
                        "edge_offset": next_edge_offset,
                    }
                )
                if node_has_more or edge_has_more
                else None
            )
            payload = {
                "analysis_ref": ref,
                "seed_refs": normalized_seed_refs,
                "allowed_edge_types": projected_edge_types,
                "max_hops": hops,
                "max_nodes": node_budget,
                "max_edges": edge_budget,
                "nodes": nodes,
                "edges": edges,
                "node_count": node_count,
                "edge_count": edge_count,
                "total": node_total + edge_total,
                "returned": prefix_count,
                "has_cycles": snapshot.has_cycles,
                "truncated": next_cursor is not None,
                "next_cursor": next_cursor,
            }
            return CorrelationNeighborhoodView.model_validate(
                {
                    **payload,
                    "evidence_ref": self._evidence_ref_from_analysis_ref(
                        ref,
                        component="correlation_neighborhood",
                        claim=payload,
                    ),
                }
            )

        return self._largest_final_dto_prefix(
            candidate_count,
            build,
        )

    def _neighborhood_edge(
        self,
        correlation: Correlation,
        *,
        analysis_ref: AnalysisRef,
        scope: str,
    ) -> NeighborhoodEdge:
        # The raw ``Correlation.reasoning`` embeds arbitrary raw metadata — absolute paths (a Windows
        # `initiator` directory with spaces), endpoint URLs (upload->XSS taint edges), import sources —
        # that free-text redaction cannot sanitize reliably. Project a FIXED, safe phrase keyed by the
        # edge type instead (the structured equivalent, like get_provenance's enums); the specific detail
        # is recoverable via the linked findings' own tools.
        edge_type = NeighborhoodEdgeType(correlation.edge_type.value)
        edge_id = self._pid("correlation", correlation.id, scope=scope)
        source_ref = self._pid("finding", correlation.source_finding_id, scope=scope)
        target_ref = self._pid("finding", correlation.target_finding_id, scope=scope)
        reasoning = EDGE_TYPE_REASONING[edge_type]
        claim = {
            "edge_id": edge_id,
            "edge_type": edge_type,
            "source_ref": source_ref,
            "target_ref": target_ref,
            "confidence": correlation.confidence.value,
            "reasoning": reasoning,
        }
        return NeighborhoodEdge(
            edge_id=edge_id,
            edge_type=edge_type,
            source_ref=source_ref,
            target_ref=target_ref,
            confidence=correlation.confidence.value,
            reasoning=reasoning,
            evidence_ref=self._evidence_ref_from_analysis_ref(
                analysis_ref,
                component="neighborhood_edge",
                claim=claim,
            ),
        )

    # -- signed cursors ------------------------------------------------------------------------

    def _passive_cursor_context(
        self,
        *,
        kind: str,
        analysis_ref: AnalysisRef,
        principal_id: str,
        policy_revision: str,
        pins: dict[str, object] | None = None,
    ) -> dict[str, object]:
        return {
            "kind": kind,
            "analysis_id": analysis_ref.analysis_id,
            "analysis_revision": analysis_ref.analysis_revision,
            "projection_revision": analysis_ref.projection_revision,
            "principal": self._pid("principal", principal_id),
            "policy_revision_mac": self._mac(
                "cursor-policy-revision.v1",
                policy_revision,
            ),
            "tier": "passive-privileged",
            **(pins or {}),
        }

    def _cursor_offset(
        self,
        cursor: str | None,
        *,
        expected: dict[str, object],
        total: int,
    ) -> int:
        raw_offset = self._cursor_context_offset(cursor, expected=expected)
        if raw_offset > total:
            raise PrivilegedCursorError("cursor offset is invalid")
        return raw_offset

    def _cursor_context_offset(
        self,
        cursor: str | None,
        *,
        expected: dict[str, object],
    ) -> int:
        """Validate signed request context before any expensive page snapshot is built."""
        if cursor is None:
            return 0
        state = self._decode_cursor(cursor)
        if set(state) != {*expected, "offset"} or any(
            state.get(name) != value for name, value in expected.items()
        ):
            raise PrivilegedCursorError("cursor does not match this revision/request context")
        raw_offset = state["offset"]
        if (
            isinstance(raw_offset, bool)
            or not isinstance(raw_offset, int)
            or not 0 <= raw_offset <= _MAX_CURSOR_OFFSET
        ):
            raise PrivilegedCursorError("cursor offset is invalid")
        return raw_offset

    def _next_cursor(
        self,
        *,
        expected: dict[str, object],
        next_offset: int,
        total: int,
    ) -> str | None:
        if next_offset >= total:
            return None
        return self._encode_cursor({**expected, "offset": next_offset})

    def _encode_cursor(self, state: dict[str, object]) -> str:
        payload = canonical_json_bytes(state)
        signature = hmac.new(self._key, payload, hashlib.sha256).digest()
        return base64.urlsafe_b64encode(payload + signature).rstrip(b"=").decode("ascii")

    def _decode_cursor(self, cursor: str) -> dict[str, object]:
        if not isinstance(cursor, str) or len(cursor) > _MAX_CURSOR_LENGTH:
            raise PrivilegedCursorError("cursor is malformed")
        try:
            padded = cursor + "=" * (-len(cursor) % 4)
            packed = base64.urlsafe_b64decode(padded.encode("ascii"))
            canonical = base64.urlsafe_b64encode(packed).rstrip(b"=").decode("ascii")
            if not hmac.compare_digest(cursor, canonical):
                raise PrivilegedCursorError("cursor encoding is not canonical")
            payload, signature = packed[:-32], packed[-32:]
            expected = hmac.new(self._key, payload, hashlib.sha256).digest()
            if len(signature) != 32 or not hmac.compare_digest(signature, expected):
                raise PrivilegedCursorError("cursor signature is invalid")
            state = json.loads(payload)
        except (UnicodeError, ValueError) as exc:
            if isinstance(exc, PrivilegedCursorError):
                raise
            raise PrivilegedCursorError("cursor is malformed") from exc
        if not isinstance(state, dict):
            raise PrivilegedCursorError("cursor payload is invalid")
        return state
