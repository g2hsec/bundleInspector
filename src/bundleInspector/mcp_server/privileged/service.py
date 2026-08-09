"""PassiveMCPService — grant-gated dispatch of the privileged passive projection (sub-increment 2c).

Wraps :class:`PrivilegedAnalysisProjector` behind an explicit, expiring, least-privilege
:class:`PrivilegedGrant`. Every call is gated on the grant (tier -> expiry -> tool -> analysis) before a
report is loaded; missing, malformed, and unauthorized identifiers all collapse to one indistinguishable
error (doc 09 sec. 8.2, MCP-AI-004/021/026). A tamper-evident audit record is committed *before* any
privileged data is returned; if the audit fails, no data is released (MCP-AI-041, fail-closed).

The service is provisioned only from trusted startup state: the grant, the per-analysis kind bindings,
and the report loader are constructor inputs. No model-controlled argument can mint or widen the grant,
select a tier, or reach an analysis outside the grant's explicit set.
"""

from __future__ import annotations

import asyncio
import hashlib
import hmac
from collections import OrderedDict
from collections.abc import Callable
from contextlib import suppress
from types import MappingProxyType
from typing import Protocol, TypeGuard, runtime_checkable

from pydantic import model_validator

from bundleInspector.core.report_context import (
    dashboard_join_references,
)
from bundleInspector.core.report_finalizer import is_canonical_report
from bundleInspector.core.source_limits import SOURCE_DISCLOSURE_CANDIDATES_MAX
from bundleInspector.mcp_server.contract.analysis import (
    AnalysisCompletenessView,
    AnalysisKind,
    AnalysisManifest,
    AnalysisRef,
    AuthorizedAnalysis,
    AuthorizedAnalysisPage,
    FinalizationState,
    FindingComponent,
    FindingContext,
    FindingContextLink,
    FindingQuery,
    FindingQueryPage,
)
from bundleInspector.mcp_server.contract.base import ContractModel, StrictNonNegativeInt
from bundleInspector.mcp_server.contract.canonical import canonical_json_bytes
from bundleInspector.mcp_server.contract.envelopes import AvailabilityState, ReasonCode
from bundleInspector.mcp_server.contract.flow import FlowPathView
from bundleInspector.mcp_server.contract.neighborhood import CorrelationNeighborhoodView
from bundleInspector.mcp_server.contract.provenance import ProvenanceView
from bundleInspector.mcp_server.contract.request_contract import RequestContractView
from bundleInspector.mcp_server.contract.source import (
    CancelPlanView,
    DisclosureCandidate,
    DisclosurePlanView,
    SourceSlice,
)
from bundleInspector.mcp_server.privileged.disclosure import PER_CALL_MAX_BYTES
from bundleInspector.mcp_server.privileged.grant import GrantError, GrantTier, PrivilegedGrant
from bundleInspector.mcp_server.privileged.projector import (
    PreparedFindingQuerySnapshot,
    PrivilegedAnalysisProjector,
)
from bundleInspector.mcp_server.privileged.source_slice import (
    MAX_CONTEXT_LINES,
    SliceCandidate,
    SourceSliceEngine,
    SourceSliceError,
)
from bundleInspector.mcp_server.snapshot_cache import (
    SnapshotBudgetExceeded,
    SnapshotCacheLimits,
    WeightedSnapshotCache,
)
from bundleInspector.reporter.redaction import (
    _SecretReplacementIndex,
    is_canonical_redaction_mask,
)
from bundleInspector.storage.job_repository import ReportStorageGeneration
from bundleInspector.storage.models import (
    Category,
    Cluster,
    Correlation,
    Finding,
    JSAsset,
    Report,
    SourceRedactionAuthorityV2,
)
from bundleInspector.storage.source_redaction_authority import (
    RecoveredSourceRedactionContext,
)

__all__ = [
    "AuditError",
    "AuditEvent",
    "AuditSink",
    "ContextUnavailable",
    "AuthenticatedSliceArtifactResolver",
    "GenerationAwareReportLoader",
    "PassiveAnalysisBinding",
    "PassiveMCPService",
    "PassiveResourceUnavailable",
    "RecordingAuditSink",
    "ReportLoader",
    "RevisionConflict",
    "SliceArtifactResolver",
]

_MAX_LIST_ITEMS = 100
_MAX_DISCLOSURE_CANDIDATES = SOURCE_DISCLOSURE_CANDIDATES_MAX
_MAX_SUBJECT_IDS = 20


class SliceArtifactResolver(Protocol):
    """Maps a finding's original content hash to the normalized hash the slice engine indexes."""

    async def resolve_slice_hash(self, raw_key: str, original_hash: str) -> str | None: ...


@runtime_checkable
class AuthenticatedSliceArtifactResolver(Protocol):
    """Exact-job artifact and persisted-redaction authority boundary."""

    async def resolve_authenticated_slice_hash(
        self,
        raw_key: str,
        normalized_hash: str,
        expected_size: int,
    ) -> str | None: ...

    async def get_source_bytes_for_job(
        self,
        raw_key: str,
        content_hash: str,
        expected_size: int,
    ) -> bytes | None: ...

    async def recover_source_redaction_index(
        self,
        raw_key: str,
        report: Report,
    ) -> _SecretReplacementIndex | None: ...

    async def recover_source_redaction_context(
        self,
        raw_key: str,
        report: Report,
    ) -> RecoveredSourceRedactionContext | None: ...


class PassiveResourceUnavailable(LookupError):
    """Stable, indistinguishable error for missing, malformed, or unauthorized identifiers."""

    def __init__(self) -> None:
        super().__init__("resource unavailable")


class RevisionConflict(ValueError):
    """The caller's expected analysis revision is stale (actionable; distinct from unavailable)."""


class ContextUnavailable(LookupError):
    """The finding exists but lacks the requested evidence component (actionable ``CONTEXT_UNAVAILABLE``).

    Distinct from :class:`PassiveResourceUnavailable`: the caller already holds the authorized finding id
    (from ``query_findings``/``get_finding_context``), so signalling "no such component here" leaks
    nothing that finding-context availability did not already convey.
    """


class AuditError(RuntimeError):
    """A required audit record could not be committed; no privileged data may be released."""


class AuditEvent(ContractModel):
    """One tamper-evidence audit record for a privileged operation (doc 09 sec. 12, MCP-AI-041)."""

    principal_id: str
    tool: str
    tier: str
    outcome: str
    analysis_id: str | None
    input_digest: str
    timestamp: StrictNonNegativeInt


class AuditSink(Protocol):
    """Commits an audit record. A raising ``record`` makes the privileged read fail closed."""

    def record(self, event: AuditEvent) -> None: ...


class RecordingAuditSink:
    """Default in-memory audit sink. The durable tamper-evident chain is phase I4."""

    def __init__(self) -> None:
        self.events: list[AuditEvent] = []

    def record(self, event: AuditEvent) -> None:
        self.events.append(event)


class ReportLoader(Protocol):
    """Loads a report by its raw analysis key under a principal (e.g. an adapter over JobRepository)."""

    async def get_report(self, raw_key: str, principal_id: str) -> Report | None: ...


@runtime_checkable
class GenerationAwareReportLoader(ReportLoader, Protocol):
    """Opt-in loader contract for authenticated immutable report generations."""

    async def get_report_snapshot(
        self,
        raw_key: str,
        principal_id: str,
    ) -> tuple[Report, ReportStorageGeneration] | None: ...

    async def get_report_generation(
        self,
        raw_key: str,
        principal_id: str,
    ) -> ReportStorageGeneration | None: ...


class PassiveAnalysisBinding(ContractModel):
    """Trusted startup binding of a raw analysis key to its mode and finalization state.

    ``raw_key`` is never exposed to the model; the service returns only the opaque analysis id.
    """

    raw_key: str
    analysis_kind: AnalysisKind
    finalization_state: FinalizationState = FinalizationState.CANONICAL
    require_finalization_marker: bool = False
    dashboard_analysis_ref: str | None = None
    expected_analysis_revision: str | None = None

    @model_validator(mode="after")
    def _selector_commitments(self) -> PassiveAnalysisBinding:
        has_dashboard_ref = self.dashboard_analysis_ref is not None
        has_revision = self.expected_analysis_revision is not None
        if has_dashboard_ref != has_revision:
            raise ValueError("analysis selector commitments must be supplied together")
        if has_dashboard_ref:
            prefix = "dashboard-analysis-"
            dashboard_ref = self.dashboard_analysis_ref or ""
            revision = self.expected_analysis_revision or ""
            if (
                len(dashboard_ref) != len(prefix) + 32
                or not dashboard_ref.startswith(prefix)
                or any(
                    character not in "0123456789abcdef"
                    for character in dashboard_ref[len(prefix) :]
                )
                or len(revision) != 64
                or any(character not in "0123456789abcdef" for character in revision)
            ):
                raise ValueError("analysis selector commitments are malformed")
        return self


class PassiveMCPService:
    """Serves the passive evidence loop for one grant over a fixed set of authorized analyses."""

    def __init__(
        self,
        *,
        grant: PrivilegedGrant,
        projector: PrivilegedAnalysisProjector,
        loader: ReportLoader,
        bindings: tuple[PassiveAnalysisBinding, ...],
        clock: Callable[[], int],
        audit: AuditSink | None = None,
        slice_engine: SourceSliceEngine | None = None,
        slice_resolver: SliceArtifactResolver | None = None,
        snapshot_cache_limits: SnapshotCacheLimits | None = None,
    ) -> None:
        if grant.tier is not GrantTier.PASSIVE:
            raise ValueError("PassiveMCPService requires a passive-privileged grant")
        # Source disclosure is provisioned only when both the engine and the byte resolver are supplied
        # (server startup wires them together); otherwise the three source tools stay unavailable and
        # finding contexts carry no anchor, so the navigation-only service is unchanged.
        if (slice_engine is None) != (slice_resolver is None):
            raise ValueError("slice_engine and slice_resolver must be provided together")
        if slice_engine is not None and not slice_engine.is_bound_to_grant(
            principal_id=grant.principal_id,
            policy_revision=grant.policy_revision,
        ):
            raise ValueError("slice_engine must be bound to the passive grant")
        self._grant = grant
        self._projector = projector
        self._loader = loader
        self._bindings = {binding.raw_key: binding for binding in bindings}
        if len(self._bindings) != len(bindings):
            raise ValueError("analysis raw keys must be unique")
        self._dashboard_bindings: dict[str, str] = {}
        for binding in bindings:
            dashboard_ref = binding.dashboard_analysis_ref
            if dashboard_ref is None:
                continue
            if dashboard_ref in self._dashboard_bindings:
                raise ValueError("dashboard analysis references must be unique")
            self._dashboard_bindings[dashboard_ref] = binding.raw_key
        self._clock = clock
        self._audit = audit if audit is not None else RecordingAuditSink()
        self._slice_engine = slice_engine
        self._slice_resolver = slice_resolver
        cache_limits = (
            snapshot_cache_limits if snapshot_cache_limits is not None else SnapshotCacheLimits()
        )
        self._generation_loader = (
            loader if isinstance(loader, GenerationAwareReportLoader) else None
        )
        self._finding_snapshot_cache = WeightedSnapshotCache[PreparedFindingQuerySnapshot](
            cache_limits
        )
        self._finding_snapshot_keys: OrderedDict[str, str] = OrderedDict()
        self._finding_snapshot_max_entries = cache_limits.max_entries
        self._finding_snapshot_build_lock = asyncio.Lock()

    @property
    def enabled_analysis_modes(self) -> frozenset[str]:
        """Analysis modes represented by this protected startup binding."""

        return frozenset(binding.analysis_kind.value for binding in self._bindings.values())

    @property
    def permitted_tools(self) -> frozenset[str]:
        """Tool names enabled by the current protected passive grant."""

        return frozenset(self._grant.permitted_tools)

    def rebind_analysis_manifest(self, manifest: AnalysisManifest) -> AnalysisManifest:
        """Bind a trusted final manifest without exposing projector signing state."""

        return self._projector.bind_analysis_manifest(manifest)

    def rebind_finding_context(self, context: FindingContext) -> FindingContext:
        """Bind final context links and their aggregate after a trusted runtime overlay."""

        links = tuple(
            self._projector.bind_finding_context_link(
                analysis_ref=context.analysis_ref,
                summary=context.summary,
                link=link,
            )
            for link in context.links
        )
        return self._projector.bind_finding_context(
            analysis_ref=context.analysis_ref,
            summary=context.summary,
            links=links,
        )

    # -- public passive tools ------------------------------------------------------------------

    async def list_authorized_analyses(
        self,
        *,
        limit: int = 50,
        dashboard_analysis_ref: str | None = None,
    ) -> list[AuthorizedAnalysis]:
        """Compatibility list API; MCP transport uses the additive page method below."""
        page = await self.list_authorized_analyses_page(
            limit=limit,
            dashboard_analysis_ref=dashboard_analysis_ref,
        )
        return list(page.analyses)

    async def list_authorized_analyses_page(
        self,
        *,
        limit: int = 50,
        cursor: str | None = None,
        dashboard_analysis_ref: str | None = None,
    ) -> AuthorizedAnalysisPage:
        if (
            isinstance(limit, bool)
            or not isinstance(limit, int)
            or not 1 <= limit <= _MAX_LIST_ITEMS
        ):
            raise PassiveResourceUnavailable()
        if dashboard_analysis_ref is not None and not self._is_dashboard_analysis_ref(
            dashboard_analysis_ref
        ):
            raise PassiveResourceUnavailable()
        self._require_active_grant("list_authorized_analyses")
        listed: list[AuthorizedAnalysis] = []
        snapshot_refs: list[AnalysisRef] = []
        candidate_raw_keys: tuple[str, ...]
        if dashboard_analysis_ref is not None and self._dashboard_bindings:
            indexed_raw_key = self._dashboard_bindings.get(dashboard_analysis_ref)
            candidate_raw_keys = () if indexed_raw_key is None else (indexed_raw_key,)
        else:
            candidate_raw_keys = tuple(sorted(self._bindings))
        for raw_key in candidate_raw_keys:
            binding = self._bindings[raw_key]
            if not self._grant.covers_analysis(raw_key):
                continue
            try:
                report = await self._load(raw_key)
            except PassiveResourceUnavailable:
                self._audit_unavailable_binding("list_authorized_analyses", raw_key)
                continue
            join_references = dashboard_join_references(report)
            join_ref = join_references.analysis_ref if join_references is not None else None
            if dashboard_analysis_ref is not None:
                if join_ref is None or not hmac.compare_digest(
                    dashboard_analysis_ref,
                    join_ref,
                ):
                    continue
            manifest = self._build_manifest(report, raw_key, binding)
            snapshot_refs.append(manifest.ref)
            listed.append(
                AuthorizedAnalysis(
                    analysis_id=manifest.ref.analysis_id,
                    dashboard_analysis_ref=join_ref,
                    analysis_kind=binding.analysis_kind,
                    finalization_state=manifest.finalization_state,
                    counts=manifest.counts,
                )
            )
        page = self._projector.authorized_analyses_page(
            tuple(listed),
            snapshot_refs=tuple(snapshot_refs),
            principal_id=self._grant.principal_id,
            policy_revision=self._grant.policy_revision,
            dashboard_analysis_ref=dashboard_analysis_ref,
            limit=limit,
            cursor=cursor,
        )
        self._audit_read(
            "list_authorized_analyses",
            None,
            digest_input={
                "returned": page.returned,
                "total": page.total,
                "cursor": cursor is not None,
                "dashboard_filter": dashboard_analysis_ref is not None,
            },
        )
        return page

    async def get_analysis_manifest(
        self, analysis_id: str, *, expected_analysis_revision: str | None = None
    ) -> AnalysisManifest:
        raw_key, report = await self._gate_and_load(
            "get_analysis_manifest",
            analysis_id,
            expected_analysis_revision=expected_analysis_revision,
            allow_legacy=True,
        )
        manifest = self._build_manifest(report, raw_key, self._bindings[raw_key])
        self._audit_read(
            "get_analysis_manifest", analysis_id, digest_input={"analysis_id": analysis_id}
        )
        return manifest

    async def query_findings(
        self,
        analysis_id: str,
        *,
        query: FindingQuery | None = None,
        limit: int = 50,
        cursor: str | None = None,
        expected_analysis_revision: str | None = None,
    ) -> FindingQueryPage:
        if self._generation_loader is None:
            raw_key, report = await self._gate_and_load(
                "query_findings",
                analysis_id,
                expected_analysis_revision=expected_analysis_revision,
            )
            binding = self._bindings[raw_key]
            page = self._projector.query_findings(
                report,
                analysis_kind=binding.analysis_kind,
                raw_analysis_key=raw_key,
                principal_id=self._grant.principal_id,
                policy_revision=self._grant.policy_revision,
                query=query,
                limit=limit,
                cursor=cursor,
            )
        else:
            try:
                raw_key = self._resolve_analysis(analysis_id)
                self._authorize("query_findings", raw_key)
                initial_generation = await self._optional_report_generation(raw_key)
            except (PassiveResourceUnavailable, ContextUnavailable, RevisionConflict):
                self._audit_denied("query_findings", analysis_id)
                raise
            if initial_generation is None:
                raw_key, report = await self._gate_and_load(
                    "query_findings",
                    analysis_id,
                    expected_analysis_revision=expected_analysis_revision,
                )
                binding = self._bindings[raw_key]
                page = self._projector.query_findings(
                    report,
                    analysis_kind=binding.analysis_kind,
                    raw_analysis_key=raw_key,
                    principal_id=self._grant.principal_id,
                    policy_revision=self._grant.policy_revision,
                    query=query,
                    limit=limit,
                    cursor=cursor,
                )
            else:
                try:
                    page = await self._query_cached_findings(
                        raw_key,
                        query=query,
                        limit=limit,
                        cursor=cursor,
                        expected_analysis_revision=expected_analysis_revision,
                        initial_generation=initial_generation,
                    )
                except (PassiveResourceUnavailable, ContextUnavailable, RevisionConflict):
                    self._audit_denied("query_findings", analysis_id)
                    raise
        self._audit_read(
            "query_findings",
            analysis_id,
            digest_input={"analysis_id": analysis_id, "limit": limit, "cursor": cursor is not None},
        )
        return page

    async def get_finding_context(
        self,
        analysis_id: str,
        finding_id: str,
        *,
        expected_analysis_revision: str | None = None,
    ) -> FindingContext:
        raw_key, report = await self._gate_and_load(
            "get_finding_context",
            analysis_id,
            expected_analysis_revision=expected_analysis_revision,
        )
        binding = self._bindings[raw_key]
        finding = self._resolve_finding(report, raw_key, finding_id)
        context = self._projector.finding_context(
            report, finding, analysis_kind=binding.analysis_kind, raw_analysis_key=raw_key
        )
        context = await self._attach_source_anchor(context, analysis_id, raw_key, report, finding)
        self._audit_read(
            "get_finding_context",
            analysis_id,
            digest_input={"analysis_id": analysis_id, "finding_id": finding_id},
        )
        return context

    async def _attach_source_anchor(
        self,
        context: FindingContext,
        analysis_id: str,
        raw_key: str,
        report: Report,
        finding: Finding,
    ) -> FindingContext:
        """Mint the server-issued source anchor on an available ``source_slice`` link.

        When source disclosure is not provisioned, an otherwise available source link is marked
        ``NOT_COLLECTED``. When a provisioned resolver cannot locate the artifact bytes, the link is
        ``UNAVAILABLE``. Neither state advertises an anchor that cannot be sliced.
        """

        def rebind(link: FindingContextLink, **updates: object) -> FindingContextLink:
            return self._projector.bind_finding_context_link(
                analysis_ref=context.analysis_ref,
                summary=context.summary,
                link=link.model_copy(update=updates),
            )

        def rebind_context(links: tuple[FindingContextLink, ...]) -> FindingContext:
            return self._projector.bind_finding_context(
                analysis_ref=context.analysis_ref,
                summary=context.summary,
                links=links,
            )

        if self._slice_engine is None or self._slice_resolver is None:
            unprovisioned_links = tuple(
                rebind(
                    link,
                    state=AvailabilityState.NOT_COLLECTED,
                    reason_code=ReasonCode.SOURCE_DISCLOSURE_NOT_PROVISIONED,
                )
                if (
                    link.component is FindingComponent.SOURCE_SLICE
                    and link.state is AvailabilityState.AVAILABLE
                )
                else link
                for link in context.links
            )
            return rebind_context(unprovisioned_links)
        links = list(context.links)
        authenticated_resolver = (
            self._slice_resolver
            if isinstance(
                self._slice_resolver,
                AuthenticatedSliceArtifactResolver,
            )
            else None
        )
        exact_resolver = authenticated_resolver is not None
        for index, link in enumerate(links):
            if link.component is not FindingComponent.SOURCE_SLICE:
                continue
            if link.state is not AvailabilityState.AVAILABLE:
                return context
            asset = self._projector.resolve_finding_asset(report, finding)
            if asset is None and (exact_resolver or bool(report.assets)):
                slice_hash = None
            elif await self._source_redaction_context(raw_key, report) is None:
                slice_hash = None
            elif authenticated_resolver is not None:
                if asset is None:
                    slice_hash = None
                else:
                    slice_hash = await authenticated_resolver.resolve_authenticated_slice_hash(
                        raw_key,
                        asset.normalized_hash or asset.content_hash,
                        asset.size,
                    )
            else:
                slice_hash = await self._slice_resolver.resolve_slice_hash(
                    raw_key,
                    finding.evidence.file_hash,
                )
            if slice_hash is None:
                links[index] = rebind(
                    link,
                    state=AvailabilityState.UNAVAILABLE,
                    reason_code=ReasonCode.SOURCE_ARTIFACT_UNAVAILABLE,
                )
            else:
                ref = self._analysis_ref(report, raw_key)
                anchor = self._slice_engine.issue_anchor(
                    analysis_id=analysis_id,
                    analysis_revision=ref.analysis_revision,
                    projection_revision=ref.projection_revision,
                    content_hash=slice_hash,
                    line=max(1, finding.evidence.line),
                    finding_id=self._projector.finding_id(finding.id, raw_key),
                    asset_ref=context.summary.asset_ref,
                    artifact_job=raw_key if exact_resolver else None,
                    artifact_size=(asset.size if exact_resolver and asset is not None else None),
                )
                links[index] = rebind(link, anchor=anchor)
            return rebind_context(tuple(links))
        return context

    async def get_completeness(
        self,
        analysis_id: str,
        *,
        limit: int = 100,
        cursor: str | None = None,
        expected_analysis_revision: str | None = None,
    ) -> AnalysisCompletenessView:
        raw_key, report = await self._gate_and_load(
            "get_completeness", analysis_id, expected_analysis_revision=expected_analysis_revision
        )
        binding = self._bindings[raw_key]
        view = self._projector.completeness(
            report,
            analysis_kind=binding.analysis_kind,
            raw_analysis_key=raw_key,
            principal_id=self._grant.principal_id,
            policy_revision=self._grant.policy_revision,
            limit=limit,
            cursor=cursor,
        )
        self._audit_read(
            "get_completeness",
            analysis_id,
            digest_input={
                "analysis_id": analysis_id,
                "limit": limit,
                "cursor": cursor is not None,
            },
        )
        return view

    async def get_provenance(
        self,
        analysis_id: str,
        *,
        subject_ids: tuple[str, ...],
        limit: int = 50,
        cursor: str | None = None,
        expected_analysis_revision: str | None = None,
    ) -> ProvenanceView:
        raw_key, report = await self._gate_and_load(
            "get_provenance", analysis_id, expected_analysis_revision=expected_analysis_revision
        )
        binding = self._bindings[raw_key]
        assets = self._resolve_subject_assets(report, raw_key, subject_ids)
        view = self._projector.provenance(
            report,
            assets=assets,
            analysis_kind=binding.analysis_kind,
            raw_analysis_key=raw_key,
            principal_id=self._grant.principal_id,
            policy_revision=self._grant.policy_revision,
            subject_refs=tuple(sorted(set(subject_ids))),
            limit=limit,
            cursor=cursor,
        )
        self._audit_read(
            "get_provenance",
            analysis_id,
            digest_input={
                "analysis_id": analysis_id,
                "subjects": len(assets),
                "limit": limit,
                "cursor": cursor is not None,
            },
        )
        return view

    async def get_correlation_neighborhood(
        self,
        analysis_id: str,
        *,
        refs: tuple[str, ...],
        allowed_edge_types: tuple[str, ...] | None = None,
        max_hops: int = 2,
        max_nodes: int = 200,
        max_edges: int = 400,
        cursor: str | None = None,
        expected_analysis_revision: str | None = None,
    ) -> CorrelationNeighborhoodView:
        raw_key, report = await self._gate_and_load(
            "get_correlation_neighborhood",
            analysis_id,
            expected_analysis_revision=expected_analysis_revision,
        )
        binding = self._bindings[raw_key]
        seeds = self._resolve_seed_findings(report, raw_key, refs)
        allowed = frozenset(allowed_edge_types) if allowed_edge_types else None
        view = self._projector.correlation_neighborhood(
            report,
            seed_finding_ids=seeds,
            analysis_kind=binding.analysis_kind,
            raw_analysis_key=raw_key,
            principal_id=self._grant.principal_id,
            policy_revision=self._grant.policy_revision,
            seed_refs=tuple(sorted(set(refs))),
            allowed_edge_types=allowed,
            max_hops=max_hops,
            max_nodes=max_nodes,
            max_edges=max_edges,
            cursor=cursor,
        )
        self._audit_read(
            "get_correlation_neighborhood",
            analysis_id,
            digest_input={
                "analysis_id": analysis_id,
                "refs": len(refs),
                "hops": max_hops,
                "cursor": cursor is not None,
            },
        )
        return view

    async def get_request_contract(
        self,
        analysis_id: str,
        finding_id: str,
        *,
        field_selector: tuple[str, ...] | None = None,
        limit: int = 100,
        cursor: str | None = None,
        expected_analysis_revision: str | None = None,
    ) -> RequestContractView:
        raw_key, report = await self._gate_and_load(
            "get_request_contract",
            analysis_id,
            expected_analysis_revision=expected_analysis_revision,
        )
        binding = self._bindings[raw_key]
        finding = self._resolve_finding(report, raw_key, finding_id)
        selector = frozenset(field_selector) if field_selector else None
        contract = self._projector.request_contract(
            report,
            finding,
            raw_analysis_key=raw_key,
            analysis_kind=binding.analysis_kind,
            principal_id=self._grant.principal_id,
            policy_revision=self._grant.policy_revision,
            field_selector=selector,
            limit=limit,
            cursor=cursor,
        )
        if contract is None:
            raise ContextUnavailable("finding has no request contract")
        self._audit_read(
            "get_request_contract",
            analysis_id,
            digest_input={
                "analysis_id": analysis_id,
                "finding_id": finding_id,
                "selector": selector is not None,
                "limit": limit,
                "cursor": cursor is not None,
            },
        )
        return contract

    async def get_flow_path(
        self,
        analysis_id: str,
        finding_id: str,
        *,
        direction: str = "forward",
        max_steps: int = 8,
        cursor: str | None = None,
        expected_analysis_revision: str | None = None,
    ) -> FlowPathView:
        raw_key, report = await self._gate_and_load(
            "get_flow_path", analysis_id, expected_analysis_revision=expected_analysis_revision
        )
        binding = self._bindings[raw_key]
        finding = self._resolve_finding(report, raw_key, finding_id)
        view = self._projector.flow_path(
            report,
            finding,
            raw_analysis_key=raw_key,
            analysis_kind=binding.analysis_kind,
            principal_id=self._grant.principal_id,
            policy_revision=self._grant.policy_revision,
            direction=direction,
            max_steps=max_steps,
            cursor=cursor,
        )
        if view is None:
            raise ContextUnavailable("finding has no flow path")
        self._audit_read(
            "get_flow_path",
            analysis_id,
            digest_input={
                "analysis_id": analysis_id,
                "finding_id": finding_id,
                "direction": direction,
                "max_steps": max_steps,
                "cursor": cursor is not None,
            },
        )
        return view

    # -- source disclosure (server-issued anchors, cumulative unique-byte budget) ---------------

    async def plan_source_disclosure(
        self,
        analysis_id: str,
        *,
        candidates: tuple[DisclosureCandidate, ...],
        idempotency_key: str,
        expected_analysis_revision: str | None = None,
    ) -> DisclosurePlanView:
        raw_key, report, report_generation = await self._gate_and_load_source(
            "plan_source_disclosure",
            analysis_id,
            expected_analysis_revision=expected_analysis_revision,
        )
        engine = self._require_slice_engine("plan_source_disclosure", analysis_id)
        if not 1 <= len(candidates) <= _MAX_DISCLOSURE_CANDIDATES:
            self._audit_denied("plan_source_disclosure", analysis_id)
            raise PassiveResourceUnavailable()
        slice_candidates = [
            SliceCandidate(
                anchor_id=candidate.slice_anchor_id,
                before_lines=candidate.before,
                after_lines=candidate.after,
                max_bytes=candidate.max_utf8_bytes,
                purpose_code=candidate.purpose_code,
            )
            for candidate in candidates
        ]
        if await self._source_redaction_context(raw_key, report) is None:
            self._audit_denied("plan_source_disclosure", analysis_id)
            raise PassiveResourceUnavailable()
        ref = self._analysis_ref(report, raw_key)
        try:
            view = await engine.plan(
                analysis_id=analysis_id,
                analysis_ref=ref,
                principal_id=self._grant.principal_id,
                candidates=slice_candidates,
                idempotency_key=idempotency_key,
                now=self._clock(),
                analysis_revision=ref.analysis_revision,
                projection_revision=ref.projection_revision,
                post_provider_guard=lambda: self._source_post_provider_guard(
                    "plan_source_disclosure",
                    raw_key,
                    ref,
                    report_generation,
                ),
                require_artifact_scope=isinstance(
                    self._slice_resolver,
                    AuthenticatedSliceArtifactResolver,
                ),
            )
        except SourceSliceError:
            self._audit_denied("plan_source_disclosure", analysis_id)
            raise PassiveResourceUnavailable() from None
        normalized_candidates = sorted(
            slice_candidates,
            key=lambda candidate: (
                candidate.anchor_id,
                min(candidate.before_lines, MAX_CONTEXT_LINES),
                min(candidate.after_lines, MAX_CONTEXT_LINES),
                max(1, min(candidate.max_bytes, PER_CALL_MAX_BYTES)),
                candidate.purpose_code or "",
            ),
        )
        candidate_facts = [
            {
                "anchor": candidate.anchor_id,
                "before_lines": min(candidate.before_lines, MAX_CONTEXT_LINES),
                "after_lines": min(candidate.after_lines, MAX_CONTEXT_LINES),
                "max_bytes": max(
                    1,
                    min(candidate.max_bytes, PER_CALL_MAX_BYTES),
                ),
                "purpose_code": candidate.purpose_code,
            }
            for candidate in normalized_candidates
        ]
        self._audit_read(
            "plan_source_disclosure",
            analysis_id,
            digest_input={
                "analysis_id": analysis_id,
                "candidates": candidate_facts,
                "idempotency_key_digest": self._digest({"idempotency_key": idempotency_key}),
            },
        )
        return view

    async def get_source_slice(
        self,
        analysis_id: str,
        *,
        disclosure_plan_id: str,
        item_id: str,
        expected_analysis_revision: str | None = None,
    ) -> SourceSlice:
        # The report is loaded for its secret-replacement index so the exact detected credentials are
        # masked in the slice, on top of the pattern/URI redaction the engine always applies.
        raw_key, report, report_generation = await self._gate_and_load_source(
            "get_source_slice", analysis_id, expected_analysis_revision=expected_analysis_revision
        )
        engine = self._require_slice_engine("get_source_slice", analysis_id)
        redaction_context = await self._source_redaction_context(raw_key, report)
        if redaction_context is None:
            self._audit_denied("get_source_slice", analysis_id)
            raise PassiveResourceUnavailable()
        ref = self._analysis_ref(report, raw_key)
        try:
            source_slice = await engine.get_slice(
                analysis_id=analysis_id,
                analysis_ref=ref,
                principal_id=self._grant.principal_id,
                plan_id=disclosure_plan_id,
                item_id=item_id,
                replacements=redaction_context.replacements,
                protected_intervals_by_content_hash=(
                    redaction_context.protected_intervals_by_content_hash
                ),
                require_protected_content_family=(
                    type(report.source_redaction_authority) is SourceRedactionAuthorityV2
                ),
                now=self._clock(),
                analysis_revision=ref.analysis_revision,
                projection_revision=ref.projection_revision,
                post_provider_guard=lambda: self._source_post_provider_guard(
                    "get_source_slice",
                    raw_key,
                    ref,
                    report_generation,
                ),
                require_artifact_scope=isinstance(
                    self._slice_resolver,
                    AuthenticatedSliceArtifactResolver,
                ),
            )
        except SourceSliceError:
            self._audit_denied("get_source_slice", analysis_id)
            raise PassiveResourceUnavailable() from None
        self._audit_read(
            "get_source_slice",
            analysis_id,
            digest_input={
                "analysis_id": analysis_id,
                "plan_id": disclosure_plan_id,
                "item_id": item_id,
            },
        )
        return source_slice

    async def cancel_source_disclosure_plan(
        self,
        analysis_id: str,
        *,
        disclosure_plan_id: str,
        idempotency_key: str,
        expected_analysis_revision: str | None = None,
    ) -> CancelPlanView:
        raw_key, report = await self._gate_and_load(
            "cancel_source_disclosure_plan",
            analysis_id,
            expected_analysis_revision=expected_analysis_revision,
        )
        engine = self._require_slice_engine("cancel_source_disclosure_plan", analysis_id)
        ref = self._analysis_ref(report, raw_key)
        try:
            result = engine.cancel(
                analysis_id=analysis_id,
                analysis_ref=ref,
                principal_id=self._grant.principal_id,
                plan_id=disclosure_plan_id,
                idempotency_key=idempotency_key,
                now=self._clock(),
                analysis_revision=ref.analysis_revision,
                projection_revision=ref.projection_revision,
            )
        except SourceSliceError:
            self._audit_denied("cancel_source_disclosure_plan", analysis_id)
            raise PassiveResourceUnavailable() from None
        self._audit_read(
            "cancel_source_disclosure_plan",
            analysis_id,
            digest_input={
                "analysis_id": analysis_id,
                "plan_id": disclosure_plan_id,
                "idempotency_key_digest": self._digest({"idempotency_key": idempotency_key}),
            },
        )
        return result

    def _require_slice_engine(self, tool: str, analysis_id: str | None) -> SourceSliceEngine:
        if self._slice_engine is None:
            self._audit_denied(tool, analysis_id)
            raise PassiveResourceUnavailable()
        return self._slice_engine

    # -- gating + resolution -------------------------------------------------------------------

    def _build_manifest(
        self, report: Report, raw_key: str, binding: PassiveAnalysisBinding
    ) -> AnalysisManifest:
        return self._projector.build_manifest(
            report,
            analysis_kind=binding.analysis_kind,
            raw_analysis_key=raw_key,
            finalization_state=self._finalization_state(report, binding),
        )

    @staticmethod
    def _finalization_state(report: Report, binding: PassiveAnalysisBinding) -> FinalizationState:
        if binding.require_finalization_marker:
            return (
                FinalizationState.CANONICAL
                if is_canonical_report(report)
                else FinalizationState.LEGACY_PRE_FINALIZATION
            )
        return binding.finalization_state

    @staticmethod
    def _is_dashboard_analysis_ref(value: object) -> bool:
        prefix = "dashboard-analysis-"
        if not isinstance(value, str) or len(value) != len(prefix) + 32:
            return False
        suffix = value.removeprefix(prefix)
        return len(suffix) == 32 and all(character in "0123456789abcdef" for character in suffix)

    def _analysis_ref(self, report: Report, raw_key: str) -> AnalysisRef:
        binding = self._bindings[raw_key]
        return self._projector.analysis_ref(
            report,
            analysis_kind=binding.analysis_kind,
            raw_analysis_key=raw_key,
        )

    def _resolve_analysis(self, opaque_id: object) -> str:
        # Server-issued opaque ids are ASCII base64url; a non-ASCII id can never match and would make
        # hmac.compare_digest raise TypeError, so reject it as the one indistinguishable failure.
        if (
            not isinstance(opaque_id, str)
            or not opaque_id.isascii()
            or not opaque_id.startswith("priv-analysis-")
        ):
            raise PassiveResourceUnavailable()
        for raw_key in self._bindings:
            if hmac.compare_digest(opaque_id, self._projector.analysis_id(raw_key)):
                return raw_key
        raise PassiveResourceUnavailable()

    def _resolve_finding(self, report: Report, raw_key: str, opaque_id: object) -> Finding:
        if (
            not isinstance(opaque_id, str)
            or not opaque_id.isascii()
            or not opaque_id.startswith("priv-finding-")
        ):
            raise PassiveResourceUnavailable()
        for finding in report.findings:
            if hmac.compare_digest(opaque_id, self._projector.finding_id(finding.id, raw_key)):
                return finding
        raise PassiveResourceUnavailable()

    def _resolve_asset(self, report: Report, raw_key: str, opaque_id: object) -> JSAsset:
        if (
            not isinstance(opaque_id, str)
            or not opaque_id.isascii()
            or not opaque_id.startswith("priv-asset-")
        ):
            raise PassiveResourceUnavailable()
        for asset in report.assets:
            if hmac.compare_digest(opaque_id, self._projector.asset_id(asset.id, raw_key)):
                return asset
        raise PassiveResourceUnavailable()

    def _subject_to_asset(self, report: Report, raw_key: str, opaque_id: object) -> JSAsset:
        """Resolve a provenance subject (opaque finding or asset id) to its asset."""
        if isinstance(opaque_id, str) and opaque_id.startswith("priv-finding-"):
            finding = self._resolve_finding(report, raw_key, opaque_id)
            asset = self._projector.resolve_finding_asset(report, finding)
            if asset is not None:
                return asset
            raise PassiveResourceUnavailable()
        return self._resolve_asset(report, raw_key, opaque_id)

    async def _source_redaction_context(
        self,
        raw_key: str,
        report: Report,
    ) -> RecoveredSourceRedactionContext | None:
        """Recover one complete persisted or in-memory source redaction context."""

        resolver = self._slice_resolver
        generationless = self._generation_loader is None
        # Cross-literal recipes and v2 intervals are safe only after exact artifact recovery.
        # The legacy generationless path has a semantic matcher but no authenticated interval plane.
        if generationless and isinstance(
            report.source_redaction_authority,
            SourceRedactionAuthorityV2,
        ):
            return None
        has_secrets = any(finding.category is Category.SECRET for finding in report.findings)
        if not has_secrets and report.source_redaction_authority is None:
            replacements = self._projector.replacements(report)
            index = (
                replacements
                if type(replacements) is _SecretReplacementIndex
                else _SecretReplacementIndex(tuple(replacements))
            )
            return RecoveredSourceRedactionContext(
                replacements=index,
                protected_intervals_by_content_hash=MappingProxyType({}),
            )
        if (
            not has_secrets
            and type(report.source_redaction_authority) is not SourceRedactionAuthorityV2
        ):
            return None
        if generationless:
            for finding in report.findings:
                if finding.category is not Category.SECRET:
                    continue
                metadata = finding.metadata
                if type(metadata) is not dict:
                    return None
                if "static_composed" in metadata and (
                    type(metadata["static_composed"]) is not bool or metadata["static_composed"]
                ):
                    return None
            replacements = self._projector.replacements(report)
            if any(
                finding.category is Category.SECRET
                and (
                    finding.extracted_value == finding.masked_value
                    or is_canonical_redaction_mask(finding.extracted_value)
                )
                for finding in report.findings
            ):
                return None
            if type(replacements) is not _SecretReplacementIndex:
                return None
            return RecoveredSourceRedactionContext(
                replacements=replacements,
                protected_intervals_by_content_hash=MappingProxyType({}),
            )
        if not isinstance(resolver, AuthenticatedSliceArtifactResolver):
            return None
        if report.source_redaction_authority is None:
            return None
        try:
            recovered = await resolver.recover_source_redaction_context(raw_key, report)
        except Exception:
            return None
        return (
            recovered
            if type(recovered) is RecoveredSourceRedactionContext
            and type(recovered.replacements) is _SecretReplacementIndex
            else None
        )

    async def _source_post_provider_guard(
        self,
        tool: str,
        raw_key: str,
        expected_ref: AnalysisRef,
        expected_generation: ReportStorageGeneration | None,
    ) -> int | None:
        """Revalidate grant and exact canonical report generation before ledger mutation."""

        try:
            self._authorize(tool, raw_key)
            fresh_generation: ReportStorageGeneration | None
            if expected_generation is None:
                fresh_report = await self._load(raw_key)
                fresh_generation = None
            else:
                fresh_report, fresh_generation = await self._report_snapshot(raw_key)
            fresh_now = self._clock()
            self._grant.authorize(
                tool=tool,
                analysis_id=raw_key,
                now_epoch_seconds=fresh_now,
                required_tier=GrantTier.PASSIVE,
            )
            binding = self._bindings.get(raw_key)
            if (
                binding is None
                or self._finalization_state(fresh_report, binding)
                is not FinalizationState.CANONICAL
                or (
                    expected_generation is not None
                    and (
                        fresh_generation is None
                        or not self._same_generation(
                            expected_generation,
                            fresh_generation,
                        )
                    )
                )
            ):
                return None
            fresh_ref = self._analysis_ref(fresh_report, raw_key)
        except Exception:
            return None
        return fresh_now if fresh_ref == expected_ref else None

    def _resolve_subject_assets(
        self, report: Report, raw_key: str, subject_ids: object
    ) -> tuple[JSAsset, ...]:
        if (
            not isinstance(subject_ids, (list, tuple))
            or not 1 <= len(subject_ids) <= _MAX_SUBJECT_IDS
        ):
            raise PassiveResourceUnavailable()
        resolved: dict[str, JSAsset] = {}
        for subject_id in subject_ids:
            asset = self._subject_to_asset(report, raw_key, subject_id)
            resolved[asset.id] = asset
        return tuple(resolved.values())

    def _resolve_correlation(self, report: Report, raw_key: str, opaque_id: str) -> Correlation:
        for correlation in report.correlations:
            if hmac.compare_digest(
                opaque_id, self._projector.correlation_id(correlation.id, raw_key)
            ):
                return correlation
        raise PassiveResourceUnavailable()

    def _resolve_cluster(self, report: Report, raw_key: str, opaque_id: str) -> Cluster:
        for cluster in report.clusters:
            if hmac.compare_digest(opaque_id, self._projector.cluster_id(cluster.id, raw_key)):
                return cluster
        raise PassiveResourceUnavailable()

    def _resolve_seed_findings(self, report: Report, raw_key: str, refs: object) -> tuple[str, ...]:
        """Resolve 1-20 opaque finding/correlation/cluster refs to a de-duplicated set of raw finding ids."""
        if not isinstance(refs, (list, tuple)) or not 1 <= len(refs) <= _MAX_SUBJECT_IDS:
            raise PassiveResourceUnavailable()
        seeds: list[str] = []
        for ref in refs:
            if not isinstance(ref, str) or not ref.isascii():
                raise PassiveResourceUnavailable()
            if ref.startswith("priv-finding-"):
                seeds.append(self._resolve_finding(report, raw_key, ref).id)
            elif ref.startswith("priv-correlation-"):
                correlation = self._resolve_correlation(report, raw_key, ref)
                seeds.extend((correlation.source_finding_id, correlation.target_finding_id))
            elif ref.startswith("priv-cluster-"):
                seeds.extend(self._resolve_cluster(report, raw_key, ref).finding_ids)
            else:
                raise PassiveResourceUnavailable()
        return tuple(dict.fromkeys(seeds))

    def _require_active_grant(self, tool: str) -> None:
        if self._grant.is_expired(self._clock()) or not self._grant.permits_tool(tool):
            self._audit_denied(tool, None)
            raise PassiveResourceUnavailable()

    def _authorize(self, tool: str, raw_key: str) -> None:
        try:
            self._grant.authorize(
                tool=tool,
                analysis_id=raw_key,
                now_epoch_seconds=self._clock(),
                required_tier=GrantTier.PASSIVE,
            )
        except GrantError:
            raise PassiveResourceUnavailable() from None

    @staticmethod
    def _valid_generation(generation: object) -> TypeGuard[ReportStorageGeneration]:
        return (
            isinstance(generation, ReportStorageGeneration)
            and isinstance(generation.token, str)
            and len(generation.token) == 64
            and all(character in "0123456789abcdef" for character in generation.token)
            and not isinstance(generation.size_bytes, bool)
            and isinstance(generation.size_bytes, int)
            and generation.size_bytes >= 0
        )

    @staticmethod
    def _same_generation(
        first: ReportStorageGeneration,
        second: ReportStorageGeneration,
    ) -> bool:
        return first.size_bytes == second.size_bytes and hmac.compare_digest(
            first.token,
            second.token,
        )

    async def _optional_report_generation(
        self,
        raw_key: str,
    ) -> ReportStorageGeneration | None:
        loader = self._generation_loader
        if loader is None:
            raise PassiveResourceUnavailable()
        try:
            generation = await loader.get_report_generation(
                raw_key,
                self._grant.principal_id,
            )
        except (LookupError, OSError, ValueError):
            raise PassiveResourceUnavailable() from None
        if generation is None:
            return None
        if not self._valid_generation(generation):
            raise PassiveResourceUnavailable()
        return generation

    async def _report_generation(self, raw_key: str) -> ReportStorageGeneration:
        generation = await self._optional_report_generation(raw_key)
        if generation is None:
            raise PassiveResourceUnavailable()
        return generation

    async def _report_snapshot(
        self,
        raw_key: str,
    ) -> tuple[Report, ReportStorageGeneration]:
        loader = self._generation_loader
        if loader is None:
            raise PassiveResourceUnavailable()
        try:
            snapshot = await loader.get_report_snapshot(
                raw_key,
                self._grant.principal_id,
            )
        except (LookupError, OSError, ValueError):
            raise PassiveResourceUnavailable() from None
        if (
            not isinstance(snapshot, tuple)
            or len(snapshot) != 2
            or not isinstance(snapshot[0], Report)
            or not self._valid_generation(snapshot[1])
        ):
            raise PassiveResourceUnavailable()
        report, generation = snapshot
        return self._validate_loaded_report(raw_key, report), generation

    def _finding_snapshot_cache_keys(
        self,
        raw_key: str,
        query: FindingQuery | None,
        generation: ReportStorageGeneration,
    ) -> tuple[str, str]:
        binding = self._bindings.get(raw_key)
        if binding is None:
            raise PassiveResourceUnavailable()
        return self._projector.finding_query_cache_keys(
            raw_analysis_key=raw_key,
            analysis_kind=binding.analysis_kind,
            principal_id=self._grant.principal_id,
            policy_revision=self._grant.policy_revision,
            finalization_state=binding.finalization_state,
            require_finalization_marker=binding.require_finalization_marker,
            dashboard_analysis_ref=binding.dashboard_analysis_ref,
            expected_analysis_revision=binding.expected_analysis_revision,
            query=query,
            generation_token=generation.token,
            generation_size_bytes=generation.size_bytes,
        )

    def _discard_changed_finding_snapshot(
        self,
        context_key: str,
        entry_key: str,
    ) -> None:
        previous = self._finding_snapshot_keys.get(context_key)
        if previous is None or hmac.compare_digest(previous, entry_key):
            return
        self._finding_snapshot_keys.pop(context_key, None)
        self._finding_snapshot_cache.discard(previous)

    def _remember_finding_snapshot(self, context_key: str, entry_key: str) -> None:
        previous = self._finding_snapshot_keys.pop(context_key, None)
        if previous is not None and not hmac.compare_digest(previous, entry_key):
            self._finding_snapshot_cache.discard(previous)
        self._finding_snapshot_keys[context_key] = entry_key
        while len(self._finding_snapshot_keys) > self._finding_snapshot_max_entries:
            _discarded_context, discarded_entry = self._finding_snapshot_keys.popitem(last=False)
            self._finding_snapshot_cache.discard(discarded_entry)

    def _discard_finding_snapshot(self, context_key: str, entry_key: str) -> None:
        retained = self._finding_snapshot_keys.get(context_key)
        if retained is not None and hmac.compare_digest(retained, entry_key):
            self._finding_snapshot_keys.pop(context_key, None)
        self._finding_snapshot_cache.discard(entry_key)

    def _prepare_cached_findings(
        self,
        raw_key: str,
        report: Report,
        query: FindingQuery | None,
        expected_analysis_revision: str | None,
    ) -> PreparedFindingQuerySnapshot:
        binding = self._bindings.get(raw_key)
        if binding is None:
            raise PassiveResourceUnavailable()
        if self._finalization_state(report, binding) is not FinalizationState.CANONICAL:
            raise ContextUnavailable("analysis is not canonically finalized")
        if expected_analysis_revision is not None:
            current_revision = self._analysis_ref(report, raw_key).analysis_revision
            self._validate_expected_analysis_revision(
                current_revision,
                expected_analysis_revision,
            )
        return self._projector.prepare_finding_query(
            report,
            analysis_kind=binding.analysis_kind,
            raw_analysis_key=raw_key,
            principal_id=self._grant.principal_id,
            policy_revision=self._grant.policy_revision,
            query=query,
        )

    @staticmethod
    def _validate_expected_analysis_revision(
        current_revision: str,
        expected_analysis_revision: str | None,
    ) -> None:
        if expected_analysis_revision is None:
            return
        if not isinstance(expected_analysis_revision, str) or not hmac.compare_digest(
            current_revision,
            expected_analysis_revision,
        ):
            raise RevisionConflict("analysis revision is stale")

    async def _cached_finding_snapshot(
        self,
        raw_key: str,
        query: FindingQuery | None,
        *,
        expected_analysis_revision: str | None,
        initial_generation: ReportStorageGeneration | None = None,
    ) -> (
        tuple[
            PreparedFindingQuerySnapshot,
            ReportStorageGeneration,
            str,
            str,
        ]
        | None
    ):
        generation = (
            initial_generation
            if initial_generation is not None
            else await self._report_generation(raw_key)
        )
        context_key, entry_key = self._finding_snapshot_cache_keys(
            raw_key,
            query,
            generation,
        )
        prepared = self._finding_snapshot_cache.get(entry_key)
        if prepared is not None:
            self._remember_finding_snapshot(context_key, entry_key)
            return prepared, generation, context_key, entry_key

        async with self._finding_snapshot_build_lock:
            self._authorize("query_findings", raw_key)
            generation = await self._report_generation(raw_key)
            context_key, entry_key = self._finding_snapshot_cache_keys(
                raw_key,
                query,
                generation,
            )
            self._discard_changed_finding_snapshot(context_key, entry_key)
            prepared = self._finding_snapshot_cache.get(entry_key)
            if prepared is not None:
                self._remember_finding_snapshot(context_key, entry_key)
                return prepared, generation, context_key, entry_key

            report, snapshot_generation = await self._report_snapshot(raw_key)
            if not self._same_generation(generation, snapshot_generation):
                return None
            prepared = self._prepare_cached_findings(
                raw_key,
                report,
                query,
                expected_analysis_revision,
            )
            checked_generation = await self._report_generation(raw_key)
            if not self._same_generation(snapshot_generation, checked_generation):
                return None
            try:
                self._finding_snapshot_cache.put(
                    entry_key,
                    prepared,
                    estimated_items=prepared.estimated_items,
                    estimated_bytes=prepared.estimated_bytes,
                )
            except SnapshotBudgetExceeded:
                raise PassiveResourceUnavailable() from None
            self._remember_finding_snapshot(context_key, entry_key)
            return prepared, checked_generation, context_key, entry_key

    async def _query_cached_findings(
        self,
        raw_key: str,
        *,
        query: FindingQuery | None,
        limit: int,
        cursor: str | None,
        expected_analysis_revision: str | None,
        initial_generation: ReportStorageGeneration,
    ) -> FindingQueryPage:
        for attempt in range(2):
            cached = await self._cached_finding_snapshot(
                raw_key,
                query,
                expected_analysis_revision=expected_analysis_revision,
                initial_generation=initial_generation if attempt == 0 else None,
            )
            if cached is None:
                if attempt == 0:
                    continue
                raise PassiveResourceUnavailable()
            prepared, generation, context_key, entry_key = cached
            self._validate_expected_analysis_revision(
                prepared.analysis_ref.analysis_revision,
                expected_analysis_revision,
            )
            page = self._projector.query_prepared_findings(
                prepared,
                limit=limit,
                cursor=cursor,
            )
            checked_generation = await self._report_generation(raw_key)
            if self._same_generation(generation, checked_generation):
                return page
            async with self._finding_snapshot_build_lock:
                self._discard_finding_snapshot(context_key, entry_key)
            if attempt == 1:
                raise PassiveResourceUnavailable()
        raise PassiveResourceUnavailable()

    async def _load(self, raw_key: str) -> Report:
        try:
            report = await self._loader.get_report(raw_key, self._grant.principal_id)
        except (LookupError, OSError, ValueError):
            raise PassiveResourceUnavailable() from None
        if report is None:
            raise PassiveResourceUnavailable()
        return self._validate_loaded_report(raw_key, report)

    def _validate_loaded_report(self, raw_key: str, report: Report) -> Report:
        binding = self._bindings.get(raw_key)
        if binding is None or type(report) is not Report or report.job_id != raw_key:
            raise PassiveResourceUnavailable()
        if binding.dashboard_analysis_ref is not None:
            references = dashboard_join_references(report)
            current_ref = self._analysis_ref(report, raw_key)
            if (
                references is None
                or binding.expected_analysis_revision is None
                or not hmac.compare_digest(
                    references.analysis_ref,
                    binding.dashboard_analysis_ref,
                )
                or not hmac.compare_digest(
                    current_ref.analysis_revision,
                    binding.expected_analysis_revision,
                )
            ):
                raise PassiveResourceUnavailable()
        return report

    async def _gate_and_load(
        self,
        tool: str,
        analysis_id: str,
        *,
        expected_analysis_revision: str | None = None,
        allow_legacy: bool = False,
    ) -> tuple[str, Report]:
        try:
            raw_key = self._resolve_analysis(analysis_id)
            self._authorize(tool, raw_key)
            report = await self._load(raw_key)
        except PassiveResourceUnavailable:
            self._audit_denied(tool, analysis_id)
            raise
        binding = self._bindings[raw_key]
        if (
            not allow_legacy
            and self._finalization_state(report, binding) is not FinalizationState.CANONICAL
        ):
            self._audit_denied(tool, analysis_id)
            raise ContextUnavailable("analysis is not canonically finalized")
        if expected_analysis_revision is not None:
            current_revision = self._analysis_ref(report, raw_key).analysis_revision
            if not isinstance(expected_analysis_revision, str) or not hmac.compare_digest(
                current_revision, expected_analysis_revision
            ):
                self._audit_denied(tool, analysis_id)
                raise RevisionConflict("analysis revision is stale")
        return raw_key, report

    async def _gate_and_load_source(
        self,
        tool: str,
        analysis_id: str,
        *,
        expected_analysis_revision: str | None = None,
    ) -> tuple[str, Report, ReportStorageGeneration | None]:
        """Gate source disclosure and preserve an atomic generation when available."""

        if self._generation_loader is None:
            raw_key, report = await self._gate_and_load(
                tool,
                analysis_id,
                expected_analysis_revision=expected_analysis_revision,
            )
            return raw_key, report, None
        try:
            raw_key = self._resolve_analysis(analysis_id)
            self._authorize(tool, raw_key)
            report, generation = await self._report_snapshot(raw_key)
        except PassiveResourceUnavailable:
            self._audit_denied(tool, analysis_id)
            raise
        binding = self._bindings[raw_key]
        if self._finalization_state(report, binding) is not FinalizationState.CANONICAL:
            self._audit_denied(tool, analysis_id)
            raise ContextUnavailable("analysis is not canonically finalized")
        if expected_analysis_revision is not None:
            current_revision = self._analysis_ref(report, raw_key).analysis_revision
            if not isinstance(expected_analysis_revision, str) or not hmac.compare_digest(
                current_revision,
                expected_analysis_revision,
            ):
                self._audit_denied(tool, analysis_id)
                raise RevisionConflict("analysis revision is stale")
        return raw_key, report, generation

    # -- audit (commit before data release) ----------------------------------------------------

    @staticmethod
    def _digest(record: object) -> str:
        return hashlib.sha256(canonical_json_bytes(record)).hexdigest()[:32]

    def _event(
        self, tool: str, outcome: str, analysis_id: str | None, digest_input: object
    ) -> AuditEvent:
        return AuditEvent(
            principal_id=self._grant.principal_id,
            tool=tool,
            tier=GrantTier.PASSIVE.value,
            outcome=outcome,
            analysis_id=analysis_id,
            input_digest=self._digest({"tool": tool, "input": digest_input}),
            timestamp=max(0, self._clock()),
        )

    def _audit_read(self, tool: str, analysis_id: str | None, *, digest_input: object) -> None:
        # A read commits its audit record before returning; a raising sink fails the read closed.
        try:
            self._audit.record(self._event(tool, "read", analysis_id, digest_input))
        except Exception as exc:
            raise AuditError("audit record could not be committed") from exc

    def _audit_unavailable_binding(self, tool: str, raw_key: str) -> None:
        """Commit one opaque failure audit before a partial authorized-list result is released."""

        analysis_id = self._projector.analysis_id(raw_key)
        try:
            self._audit.record(
                self._event(
                    tool,
                    "denied",
                    analysis_id,
                    {"binding_unavailable": True},
                )
            )
        except Exception as exc:
            raise AuditError("audit record could not be committed") from exc

    def _audit_denied(self, tool: str, analysis_id: str | None) -> None:
        # Denials carry no data; best-effort audit that never overrides the denial itself.
        with suppress(Exception):
            self._audit.record(self._event(tool, "denied", analysis_id, {"denied": True}))
