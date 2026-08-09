"""Grant-gated host-mediated collaboration service over immutable scanner reports.

The service turns current remote ``JSAsset`` URLs or authenticated local startup mapping intents into
vendor-neutral, non-authorizing handoffs. It never performs network/process I/O and never changes a
``Report``. External observations and feedback are committed only to the sealed collaboration journal
as ``caller_asserted_unverified`` evidence with ``comparison_unavailable``.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import re
from collections.abc import Callable, Sequence
from contextlib import suppress
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, Literal, NoReturn, Protocol, TypeVar
from urllib.parse import unquote_to_bytes, urlsplit

from pydantic import ValidationError

from bundleInspector.core.report_finalizer import is_canonical_report
from bundleInspector.mcp_server.contract.analysis import AnalysisKind, AnalysisRef
from bundleInspector.mcp_server.contract.base import ContractModel
from bundleInspector.mcp_server.contract.canonical import canonical_json_bytes, parse_strict_json
from bundleInspector.mcp_server.contract.collaboration import (
    AssetBinding,
    CollaborationJournalContext,
    CollaborationManifest,
    CollaborationSnapshot,
    EntityByteDomain,
    EvidenceAppendResult,
    EvidenceHead,
    ExternalObservationInput,
    FeedbackAppendResult,
    FeedbackAssessmentInput,
    FeedbackEvent,
    FeedbackOverlayPage,
    ObservationKind,
    TargetDescriptor,
    TargetMappingBindingProjection,
    TargetQueryComponent,
    TargetScheme,
    ValidationEvidenceEvent,
    ValidationEvidencePage,
    ValidationHandoff,
    ValidationHandoffRequest,
    ValidationHandoffSummary,
    ValidationSubject,
)
from bundleInspector.mcp_server.contract.limits import (
    PRIVILEGED_CANONICAL_DATA_TARGET_BYTES,
)
from bundleInspector.mcp_server.privileged.collaboration_journal import (
    CollaborationJournal,
    CollaborationJournalError,
    CollaborationOutputBudgetError,
)
from bundleInspector.mcp_server.privileged.collaboration_journal import (
    CollaborationRevisionConflict as JournalRevisionConflict,
)
from bundleInspector.mcp_server.privileged.grant import GrantError, GrantTier, PrivilegedGrant
from bundleInspector.mcp_server.privileged.projector import PrivilegedAnalysisProjector
from bundleInspector.mcp_server.privileged.redact import redact_scalar
from bundleInspector.mcp_server.privileged.service import (
    AuditError,
    AuditEvent,
    AuditSink,
    RecordingAuditSink,
    ReportLoader,
    RevisionConflict,
)
from bundleInspector.mcp_server.privileged.startup_config import (
    CollaborationAnalysisConfig,
    LocalAssetSelector,
    LocalTargetMappingConfig,
)
from bundleInspector.storage.models import Finding, JSAsset, Report

if TYPE_CHECKING:
    from bundleInspector.reporter.public_view import _SecretReplacements

__all__ = [
    "CollaborationJournalFactory",
    "CollaborationMCPService",
    "CollaborationCursorError",
    "CollaborationOutputBudgetExceeded",
    "CollaborationServiceUnavailable",
]

_COLLABORATION_TOOLS = frozenset(
    {
        "create_validation_handoff",
        "get_collaboration_manifest",
        "append_validation_evidence",
        "query_validation_evidence",
        "append_feedback_assessment",
        "get_feedback_overlay",
    }
)
_MAX_FINDINGS = 20
_MAX_PAGE_ITEMS = 100
_MAX_CURSOR_LENGTH = 4096
_MAX_HANDOFF_TTL_SECONDS = 15 * 60
_MAX_TARGET_URL_LENGTH = 4096
_CURSOR_TAG_BYTES = 32
_HEX_64 = re.compile(r"^[0-9a-f]{64}$")
_SAFE_FILTER_REF = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,159}$")
_PERCENT_ESCAPE = re.compile(r"%[0-9A-Fa-f]{2}")
_UNRESERVED = frozenset(
    "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-._~"
)
_T = TypeVar("_T")
_PageT = TypeVar("_PageT", bound=ContractModel)


class CollaborationJournalFactory(Protocol):
    """Opens the durable journal for one exact principal/analysis/policy context."""

    def __call__(self, context: CollaborationJournalContext) -> CollaborationJournal: ...


class CollaborationServiceUnavailable(LookupError):
    """Stable denial for malformed, missing, unauthorized, or unsafe collaboration resources."""

    def __init__(self) -> None:
        super().__init__("resource unavailable")


class CollaborationOutputBudgetExceeded(CollaborationServiceUnavailable):
    """Stable service boundary for a result that cannot fit its canonical byte target."""


class CollaborationCursorError(CollaborationServiceUnavailable):
    """Stable, leak-free failure for a malformed, stale, or context-mismatched cursor."""


@dataclass(frozen=True)
class _AssetRevisions:
    entity_revision: str
    source_revision: str
    transform_revision: str
    material_commitment: str


class CollaborationMCPService:
    """Serves a bounded host-mediated collaboration loop for one fixed grant."""

    def __init__(
        self,
        *,
        grant: PrivilegedGrant,
        projector: PrivilegedAnalysisProjector,
        loader: ReportLoader,
        bindings: tuple[CollaborationAnalysisConfig, ...],
        journal_factory: CollaborationJournalFactory,
        binding_key: bytes,
        clock: Callable[[], int],
        audit: AuditSink | None = None,
    ) -> None:
        if grant.tier is not GrantTier.COLLABORATION:
            raise ValueError("CollaborationMCPService requires a collaboration-privileged grant")
        if len(binding_key) < 32:
            raise ValueError("collaboration binding key must be at least 32 bytes")
        if len({binding.raw_key for binding in bindings}) != len(bindings):
            raise ValueError("collaboration analysis bindings must have unique raw keys")
        self._grant = grant
        self._projector = projector
        self._loader = loader
        self._bindings = {binding.raw_key: binding for binding in bindings}
        self._journal_factory = journal_factory
        self._identity_key = hmac.new(
            binding_key,
            b"bundleinspector.collaboration-service.identity.v1",
            hashlib.sha256,
        ).digest()
        self._clock = clock
        self._audit = audit if audit is not None else RecordingAuditSink()

    @property
    def enabled_analysis_modes(self) -> frozenset[str]:
        """Analysis modes represented by this protected collaboration grant."""

        return frozenset(binding.analysis_kind.value for binding in self._bindings.values())

    @property
    def permitted_tools(self) -> frozenset[str]:
        """Tool names enabled by the current protected collaboration grant."""

        return frozenset(self._grant.permitted_tools)

    # -- served collaboration tools -----------------------------------------------------------

    async def create_validation_handoff(
        self,
        analysis_id: str,
        *,
        finding_refs: tuple[str, ...],
        observation_requirements: tuple[ObservationKind, ...],
        expected_analysis_revision: str,
        ttl_seconds: int,
        idempotency_key: str,
    ) -> ValidationHandoff:
        """Mint a data-only handoff for 1-20 exact findings under the current report revision."""

        tool = "create_validation_handoff"
        if (
            not self._valid_ref_collection(finding_refs, minimum=1, maximum=_MAX_FINDINGS)
            or len(set(finding_refs)) != len(finding_refs)
            or not isinstance(observation_requirements, (tuple, list))
            or not 1 <= len(observation_requirements) <= 8
            or any(not isinstance(item, ObservationKind) for item in observation_requirements)
            or len(set(observation_requirements)) != len(observation_requirements)
            or isinstance(ttl_seconds, bool)
            or not isinstance(ttl_seconds, int)
            or not 1 <= ttl_seconds <= _MAX_HANDOFF_TTL_SECONDS
        ):
            await self._audit_denied(tool, analysis_id)
            raise CollaborationServiceUnavailable()

        raw_key, report, binding, analysis_ref = await self._gate_and_load(
            tool,
            analysis_id,
            expected_analysis_revision=expected_analysis_revision,
        )
        now = self._now()
        subjects: list[ValidationSubject] = []
        audit_binding: dict[str, object] | None = None
        try:
            path_replacements = self._projector.replacements(report)
            derived_assets: dict[
                int,
                tuple[
                    _AssetRevisions,
                    TargetDescriptor,
                    TargetMappingBindingProjection | None,
                ],
            ] = {}
            for finding_ref in finding_refs:
                finding = self._resolve_finding(report, raw_key, finding_ref)
                asset = self._resolve_finding_asset(report, finding)
                derived = derived_assets.get(id(asset))
                if derived is None:
                    revisions = self._asset_revisions(
                        asset,
                        raw_key=raw_key,
                        analysis_ref=analysis_ref,
                    )
                    target, mapping = self._target_binding(
                        report=report,
                        asset=asset,
                        raw_key=raw_key,
                        analysis_ref=analysis_ref,
                        binding=binding,
                        revisions=revisions,
                        path_replacements=path_replacements,
                    )
                    derived = (revisions, target, mapping)
                    derived_assets[id(asset)] = derived
                else:
                    revisions, target, mapping = derived
                subjects.append(
                    ValidationSubject(
                        finding_ref=finding_ref,
                        finding_revision=self._mac(
                            "finding-revision",
                            {
                                "analysis_revision": analysis_ref.analysis_revision,
                                "finding_ref": finding_ref,
                            },
                        ),
                        asset_binding=AssetBinding(
                            asset_ref=self._projector.asset_id(asset.id, raw_key),
                            entity_revision=revisions.entity_revision,
                            source_revision=revisions.source_revision,
                            transform_revision=revisions.transform_revision,
                            entity_byte_domain=EntityByteDomain.HTTP_ENTITY_DECODED,
                            target=target,
                            target_mapping=mapping,
                        ),
                    )
                )
            if binding.analysis_kind is AnalysisKind.REMOTE:
                allowed_modes = tuple(binding.allowed_producer_modes)
            else:
                selected_modes = {
                    subject.asset_binding.target_mapping.observation_mode
                    for subject in subjects
                    if subject.asset_binding.target_mapping is not None
                }
                allowed_modes = tuple(
                    mode
                    for mode in binding.allowed_producer_modes
                    if mode in selected_modes
                )
            if not allowed_modes:
                raise CollaborationServiceUnavailable()
            subject_semantics = [
                {
                    "finding_ref": subject.finding_ref,
                    "finding_revision": subject.finding_revision,
                    "asset_ref": subject.asset_binding.asset_ref,
                    "entity_revision": subject.asset_binding.entity_revision,
                    "source_revision": subject.asset_binding.source_revision,
                    "transform_revision": subject.asset_binding.transform_revision,
                    "entity_byte_domain": subject.asset_binding.entity_byte_domain.value,
                    "target_revision": subject.asset_binding.target.target_revision,
                    "target_mapping_revision": (
                        subject.asset_binding.target_mapping.mapping_revision
                        if subject.asset_binding.target_mapping is not None
                        else None
                    ),
                }
                for subject in subjects
            ]
            request = ValidationHandoffRequest(
                analysis_ref=analysis_ref,
                policy_revision=self._grant.policy_revision,
                scope_claim_ref=binding.scope_claim_ref,
                scope_claim_revision=binding.scope_claim_revision,
                request_semantics_revision=self._mac(
                    "request-semantics",
                    {
                        "schema": "host-mediated-collaboration-v1",
                        "requirements": [item.value for item in observation_requirements],
                        "producer_modes": [item.value for item in allowed_modes],
                        "subjects": subject_semantics,
                    },
                ),
                subjects=tuple(subjects),
                observation_requirements=tuple(observation_requirements),
                allowed_producer_modes=allowed_modes,
                expires_at=now + ttl_seconds,
            )
            audit_binding = self._audit_operation_binding(
                tool,
                analysis_ref,
                {
                    "idempotency_key": idempotency_key,
                    "request": request.model_dump(mode="json"),
                },
            )
            await self._audit_write_intent(
                tool,
                analysis_id,
                digest_input=audit_binding,
            )
            journal = await self._open_journal(analysis_ref)
            handoff = await asyncio.to_thread(
                journal.create_handoff,
                request,
                idempotency_key=idempotency_key,
                now=now,
            )
        except CollaborationServiceUnavailable:
            await self._audit_denied(
                tool,
                analysis_id,
                digest_input=audit_binding,
            )
            raise
        except CollaborationJournalError as exc:
            await self._audit_denied(
                tool,
                analysis_id,
                digest_input=audit_binding,
            )
            self._raise_journal_error(exc)
        except (OSError, ValueError):
            await self._audit_denied(
                tool,
                analysis_id,
                digest_input=audit_binding,
            )
            raise CollaborationServiceUnavailable() from None
        await self._audit_success(
            tool,
            analysis_id,
            outcome="write",
            digest_input=audit_binding,
        )
        return handoff

    async def get_collaboration_manifest(
        self,
        analysis_id: str,
        *,
        expected_analysis_revision: str,
        limit: int = 100,
        cursor: str | None = None,
    ) -> CollaborationManifest:
        """Return the current durable evidence head and bounded handoff reconnect summaries."""

        tool = "get_collaboration_manifest"
        if (
            isinstance(limit, bool)
            or not isinstance(limit, int)
            or not 1 <= limit <= _MAX_PAGE_ITEMS
        ):
            await self._audit_denied(tool, analysis_id)
            raise CollaborationServiceUnavailable()
        _raw_key, _report, _binding, analysis_ref = await self._gate_and_load(
            tool,
            analysis_id,
            expected_analysis_revision=expected_analysis_revision,
        )
        try:
            snapshot = await self._snapshot(analysis_ref)
            filter_digest = self._mac(
                "query-filter",
                {
                    "handoff_id": None,
                    "subject_refs": None,
                    "extra": {
                        "handoff_snapshot": self._mac(
                            "manifest-handoff-snapshot",
                            [
                                {
                                    "handoff_id": item.handoff_id,
                                    "handoff_digest": item.handoff_digest,
                                }
                                for item in snapshot.handoffs
                            ],
                        )
                    },
                },
            )
            def build_manifest(
                handoffs: list[ValidationHandoff],
                next_cursor: str | None,
            ) -> CollaborationManifest:
                return CollaborationManifest(
                    analysis_ref=analysis_ref,
                    evidence_head=snapshot.head,
                    handoffs=tuple(
                        ValidationHandoffSummary(
                            handoff_id=item.handoff_id,
                            handoff_digest=item.handoff_digest,
                            subject_refs=tuple(
                                subject.finding_ref for subject in item.subjects
                            ),
                            issued_at=item.issued_at,
                            expires_at=item.expires_at,
                        )
                        for item in handoffs
                    ),
                    handoffs_truncated=next_cursor is not None,
                    total=len(snapshot.handoffs),
                    returned=len(handoffs),
                    truncated=next_cursor is not None,
                    next_cursor=next_cursor,
                    evidence_event_count=len(snapshot.evidence),
                    feedback_event_count=len(snapshot.feedback),
                )

            manifest = self._page(
                snapshot.handoffs,
                kind="collaboration-handoffs",
                analysis_ref=analysis_ref,
                evidence_head=snapshot.head,
                filter_digest=filter_digest,
                limit=limit,
                cursor=cursor,
                build_page=build_manifest,
            )
        except (CollaborationServiceUnavailable, RevisionConflict):
            await self._audit_denied(tool, analysis_id)
            raise
        await self._audit_success(
            tool,
            analysis_id,
            outcome="read",
            digest_input={
                "analysis_revision": analysis_ref.analysis_revision,
                "evidence_revision": snapshot.head.revision,
                "returned": manifest.returned,
                "cursor": cursor is not None,
            },
        )
        return manifest

    async def append_validation_evidence(
        self,
        analysis_id: str,
        *,
        observations: tuple[ExternalObservationInput, ...],
        expected_analysis_revision: str,
        expected_parent_evidence_revision: str,
        idempotency_key: str,
    ) -> EvidenceAppendResult:
        """Atomically append only allowlisted caller-asserted observations."""

        tool = "append_validation_evidence"
        if (
            not isinstance(observations, (tuple, list))
            or not 1 <= len(observations) <= 100
            or any(not isinstance(item, ExternalObservationInput) for item in observations)
        ):
            await self._audit_denied(tool, analysis_id)
            raise CollaborationServiceUnavailable()
        _raw_key, _report, _binding, analysis_ref = await self._gate_and_load(
            tool,
            analysis_id,
            expected_analysis_revision=expected_analysis_revision,
        )
        audit_binding = self._audit_operation_binding(
            tool,
            analysis_ref,
            {
                "expected_parent_evidence_revision": expected_parent_evidence_revision,
                "idempotency_key": idempotency_key,
                "observations": [
                    observation.model_dump(mode="json")
                    for observation in observations
                ],
            },
        )
        try:
            await self._audit_write_intent(
                tool,
                analysis_id,
                digest_input=audit_binding,
            )
            journal = await self._open_journal(analysis_ref)
            result = await asyncio.to_thread(
                journal.append_evidence,
                tuple(observations),
                expected_parent_revision=expected_parent_evidence_revision,
                idempotency_key=idempotency_key,
                now=self._now(),
            )
        except (CollaborationServiceUnavailable, RevisionConflict):
            await self._audit_denied(
                tool,
                analysis_id,
                digest_input=audit_binding,
            )
            raise
        except CollaborationJournalError as exc:
            await self._audit_denied(
                tool,
                analysis_id,
                digest_input=audit_binding,
            )
            self._raise_journal_error(exc)
        except (OSError, ValueError):
            await self._audit_denied(
                tool,
                analysis_id,
                digest_input=audit_binding,
            )
            raise CollaborationServiceUnavailable() from None
        await self._audit_success(
            tool,
            analysis_id,
            outcome="write",
            digest_input=audit_binding,
        )
        return result

    async def query_validation_evidence(
        self,
        analysis_id: str,
        *,
        expected_analysis_revision: str,
        evidence_revision: str,
        handoff_id: str | None = None,
        subject_refs: tuple[str, ...] | None = None,
        limit: int = 50,
        cursor: str | None = None,
    ) -> ValidationEvidencePage:
        """Read an immutable, revision-pinned page of external observations."""

        tool = "query_validation_evidence"
        filters = await self._validate_query_filters(
            analysis_id=analysis_id,
            handoff_id=handoff_id,
            subject_refs=subject_refs,
            limit=limit,
            tool=tool,
        )
        _raw_key, _report, _binding, analysis_ref = await self._gate_and_load(
            tool,
            analysis_id,
            expected_analysis_revision=expected_analysis_revision,
        )
        try:
            snapshot = await self._snapshot_at(analysis_ref, evidence_revision)
            events = [
                event
                for event in snapshot.evidence
                if (handoff_id is None or event.handoff_id == handoff_id)
                and (
                    subject_refs is None
                    or event.subject.finding_ref in subject_refs
                )
            ]
            def build_evidence_page(
                page: list[ValidationEvidenceEvent],
                next_cursor: str | None,
            ) -> ValidationEvidencePage:
                return ValidationEvidencePage(
                    analysis_ref=analysis_ref,
                    evidence_head=snapshot.head,
                    events=tuple(page),
                    total=len(events),
                    returned=len(page),
                    truncated=next_cursor is not None,
                    next_cursor=next_cursor,
                )

            result = self._page(
                events,
                kind="validation-evidence",
                analysis_ref=analysis_ref,
                evidence_head=snapshot.head,
                filter_digest=filters,
                limit=limit,
                cursor=cursor,
                build_page=build_evidence_page,
            )
        except (CollaborationServiceUnavailable, RevisionConflict):
            await self._audit_denied(tool, analysis_id)
            raise
        await self._audit_success(
            tool,
            analysis_id,
            outcome="read",
            digest_input={
                "analysis_revision": analysis_ref.analysis_revision,
                "evidence_revision": snapshot.head.revision,
                "returned": result.returned,
            },
        )
        return result

    async def append_feedback_assessment(
        self,
        analysis_id: str,
        *,
        assessment: FeedbackAssessmentInput,
        expected_analysis_revision: str,
        expected_parent_evidence_revision: str,
        idempotency_key: str,
    ) -> FeedbackAppendResult:
        """Append a cited overlay assessment without changing scanner findings or scores."""

        tool = "append_feedback_assessment"
        if not isinstance(assessment, FeedbackAssessmentInput):
            await self._audit_denied(tool, analysis_id)
            raise CollaborationServiceUnavailable()
        _raw_key, _report, _binding, analysis_ref = await self._gate_and_load(
            tool,
            analysis_id,
            expected_analysis_revision=expected_analysis_revision,
        )
        audit_binding = self._audit_operation_binding(
            tool,
            analysis_ref,
            {
                "assessment": assessment.model_dump(mode="json"),
                "expected_parent_evidence_revision": expected_parent_evidence_revision,
                "idempotency_key": idempotency_key,
            },
        )
        try:
            await self._audit_write_intent(
                tool,
                analysis_id,
                digest_input=audit_binding,
            )
            journal = await self._open_journal(analysis_ref)
            result = await asyncio.to_thread(
                journal.append_feedback,
                assessment,
                expected_parent_revision=expected_parent_evidence_revision,
                idempotency_key=idempotency_key,
                now=self._now(),
            )
        except (CollaborationServiceUnavailable, RevisionConflict):
            await self._audit_denied(
                tool,
                analysis_id,
                digest_input=audit_binding,
            )
            raise
        except CollaborationJournalError as exc:
            await self._audit_denied(
                tool,
                analysis_id,
                digest_input=audit_binding,
            )
            self._raise_journal_error(exc)
        except (OSError, ValueError):
            await self._audit_denied(
                tool,
                analysis_id,
                digest_input=audit_binding,
            )
            raise CollaborationServiceUnavailable() from None
        await self._audit_success(
            tool,
            analysis_id,
            outcome="write",
            digest_input=audit_binding,
        )
        return result

    async def get_feedback_overlay(
        self,
        analysis_id: str,
        *,
        expected_analysis_revision: str,
        evidence_revision: str,
        handoff_id: str | None = None,
        subject_refs: tuple[str, ...] | None = None,
        include_superseded: bool = False,
        limit: int = 50,
        cursor: str | None = None,
    ) -> FeedbackOverlayPage:
        """Read a revision-pinned active overlay, optionally including superseded history."""

        tool = "get_feedback_overlay"
        if not isinstance(include_superseded, bool):
            await self._audit_denied(tool, analysis_id)
            raise CollaborationServiceUnavailable()
        filters = await self._validate_query_filters(
            analysis_id=analysis_id,
            handoff_id=handoff_id,
            subject_refs=subject_refs,
            limit=limit,
            tool=tool,
            extra={"include_superseded": include_superseded},
        )
        _raw_key, _report, _binding, analysis_ref = await self._gate_and_load(
            tool,
            analysis_id,
            expected_analysis_revision=expected_analysis_revision,
        )
        try:
            snapshot = await self._snapshot_at(analysis_ref, evidence_revision)
            superseded = {
                feedback_id
                for event in snapshot.feedback
                for feedback_id in event.supersedes
            }
            events = [
                event
                for event in snapshot.feedback
                if (include_superseded or event.feedback_id not in superseded)
                and (handoff_id is None or event.handoff_id == handoff_id)
                and (
                    subject_refs is None
                    or bool(set(event.subject_refs).intersection(subject_refs))
                )
            ]
            def build_feedback_page(
                page: list[FeedbackEvent],
                next_cursor: str | None,
            ) -> FeedbackOverlayPage:
                return FeedbackOverlayPage(
                    analysis_ref=analysis_ref,
                    evidence_head=snapshot.head,
                    events=tuple(page),
                    total=len(events),
                    returned=len(page),
                    truncated=next_cursor is not None,
                    next_cursor=next_cursor,
                )

            result = self._page(
                events,
                kind="feedback-overlay",
                analysis_ref=analysis_ref,
                evidence_head=snapshot.head,
                filter_digest=filters,
                limit=limit,
                cursor=cursor,
                build_page=build_feedback_page,
            )
        except (CollaborationServiceUnavailable, RevisionConflict):
            await self._audit_denied(tool, analysis_id)
            raise
        await self._audit_success(
            tool,
            analysis_id,
            outcome="read",
            digest_input={
                "analysis_revision": analysis_ref.analysis_revision,
                "evidence_revision": snapshot.head.revision,
                "returned": result.returned,
                "include_superseded": include_superseded,
            },
        )
        return result

    # -- report -> handoff derivation ----------------------------------------------------------

    def _target_binding(
        self,
        *,
        report: Report,
        asset: JSAsset,
        raw_key: str,
        analysis_ref: AnalysisRef,
        binding: CollaborationAnalysisConfig,
        revisions: _AssetRevisions,
        path_replacements: _SecretReplacements,
    ) -> tuple[TargetDescriptor, TargetMappingBindingProjection | None]:
        if binding.analysis_kind is AnalysisKind.REMOTE:
            return (
                self._target_from_url(
                    asset.url,
                    path_replacements=path_replacements,
                ),
                None,
            )

        mapping = self._resolve_local_mapping(report, asset, binding.local_target_mappings)
        target = self._target_from_url(
            mapping.target_url,
            path_replacements=path_replacements,
        )
        canonical_target_revision = self._mac(
            "canonical-target-ref",
            {
                "startup_ref": mapping.canonical_target_ref,
                "target_revision": target.target_revision,
            },
        )
        mapping_core = {
            "analysis_revision": analysis_ref.analysis_revision,
            "asset_ref": self._projector.asset_id(asset.id, raw_key),
            "entity_revision": revisions.entity_revision,
            "source_revision": revisions.source_revision,
            "transform_revision": revisions.transform_revision,
            "material_commitment": revisions.material_commitment,
            "target": target.model_dump(mode="json"),
            "scope_claim_revision": binding.scope_claim_revision,
            "issued_at": mapping.issued_at,
            "expires_at": mapping.expires_at,
            "observation_mode": mapping.observation_mode.value,
            "canonical_target_revision": canonical_target_revision,
        }
        mapping_revision = self._mac("local-target-mapping-revision", mapping_core)
        projection = TargetMappingBindingProjection(
            mapping_ref=f"collab-mapping-{mapping_revision[:32]}",
            mapping_revision=mapping_revision,
            local_analysis_revision=analysis_ref.analysis_revision,
            asset_ref=self._projector.asset_id(asset.id, raw_key),
            expected_entity_revision=revisions.entity_revision,
            source_revision=revisions.source_revision,
            transform_revision=revisions.transform_revision,
            entity_byte_domain=EntityByteDomain.HTTP_ENTITY_DECODED,
            expected_entity_material_commitment=revisions.material_commitment,
            canonical_target_ref=f"collab-target-{canonical_target_revision[:32]}",
            target=target,
            observation_mode=mapping.observation_mode,
            scope_claim_revision=binding.scope_claim_revision,
            issued_at=mapping.issued_at,
            expires_at=mapping.expires_at,
        )
        return target, projection

    def _resolve_local_mapping(
        self,
        report: Report,
        asset: JSAsset,
        mappings: Sequence[LocalTargetMappingConfig],
    ) -> LocalTargetMappingConfig:
        matched: list[LocalTargetMappingConfig] = []
        for mapping in mappings:
            selected = self._resolve_local_selector(report, mapping.selector)
            if selected.id == asset.id:
                matched.append(mapping)
        if len(matched) != 1:
            raise CollaborationServiceUnavailable()
        return matched[0]

    @staticmethod
    def _resolve_local_selector(report: Report, selector: LocalAssetSelector) -> JSAsset:
        raw_asset_id = selector.raw_asset_id
        content_hash = selector.content_hash
        if raw_asset_id is not None:
            candidates = [asset for asset in report.assets if asset.id == raw_asset_id]
        elif content_hash is not None:
            candidates = [asset for asset in report.assets if asset.content_hash == content_hash]
        else:
            candidates = []
        if len(candidates) != 1:
            raise CollaborationServiceUnavailable()
        return candidates[0]

    def _asset_revisions(
        self,
        asset: JSAsset,
        *,
        raw_key: str,
        analysis_ref: AnalysisRef,
    ) -> _AssetRevisions:
        material = self._entity_material(asset)
        asset_scope = {
            "analysis_revision": analysis_ref.analysis_revision,
            "asset_ref": self._projector.asset_id(asset.id, raw_key),
        }
        entity_revision = self._mac(
            "entity-revision",
            {
                "asset_scope": asset_scope,
                "material": material,
            },
        )
        source_revision = self._mac(
            "source-revision",
            {
                "analysis_revision": analysis_ref.analysis_revision,
                "raw_analysis_key": self._sha256_text(raw_key),
                "raw_asset_id": self._sha256_text(asset.id),
                "url": self._sha256_text(asset.url),
                "source": asset.source.value,
                "load_method": asset.load_method.value,
                "entity_revision": entity_revision,
            },
        )
        transform_revision = self._mac(
            "transform-revision",
            {
                "entity_revision": entity_revision,
                "normalized_hash": asset.normalized_hash,
                "ast_hash": asset.ast_hash,
                "language_hint": asset.language_hint,
                "parse_success": asset.parse_success,
            },
        )
        return _AssetRevisions(
            entity_revision=entity_revision,
            source_revision=source_revision,
            transform_revision=transform_revision,
            material_commitment=self._mac(
                "entity-material-commitment",
                {
                    "asset_scope": asset_scope,
                    "material": material,
                },
            ),
        )

    @staticmethod
    def _entity_material(asset: JSAsset) -> dict[str, object]:
        if asset.content:
            digest = hashlib.sha256(asset.content).hexdigest()
            if asset.content_hash and (
                _HEX_64.fullmatch(asset.content_hash) is None
                or not hmac.compare_digest(asset.content_hash, digest)
            ):
                raise CollaborationServiceUnavailable()
            if asset.size not in {0, len(asset.content)}:
                raise CollaborationServiceUnavailable()
            return {"sha256": digest, "length": len(asset.content), "material": "report_bytes"}
        if _HEX_64.fullmatch(asset.content_hash) is None or asset.size < 0:
            raise CollaborationServiceUnavailable()
        return {
            "sha256": asset.content_hash,
            "length": asset.size,
            "material": "persisted_digest",
        }

    def _target_from_url(
        self,
        raw_url: str,
        *,
        path_replacements: _SecretReplacements,
    ) -> TargetDescriptor:
        if (
            not isinstance(raw_url, str)
            or not raw_url.isascii()
            or not 1 <= len(raw_url) <= _MAX_TARGET_URL_LENGTH
            or raw_url != raw_url.strip()
            or "\\" in raw_url
            or any(ord(character) < 0x21 or ord(character) > 0x7E for character in raw_url)
            or "#" in raw_url
        ):
            raise CollaborationServiceUnavailable()
        try:
            parsed = urlsplit(raw_url)
            port = parsed.port
        except ValueError:
            raise CollaborationServiceUnavailable() from None
        scheme = parsed.scheme.lower()
        if scheme not in {TargetScheme.HTTP.value, TargetScheme.HTTPS.value}:
            raise CollaborationServiceUnavailable()
        target_scheme = TargetScheme(scheme)
        if (
            parsed.username is not None
            or parsed.password is not None
            or parsed.fragment
            or not parsed.hostname
        ):
            raise CollaborationServiceUnavailable()
        try:
            host = parsed.hostname.encode("idna").decode("ascii").lower()
        except UnicodeError:
            raise CollaborationServiceUnavailable() from None
        path = self._canonical_path(parsed.path or "/")
        if (
            redact_scalar(
                path,
                path_replacements,
                max_length=_MAX_TARGET_URL_LENGTH,
            )
            != path
        ):
            raise CollaborationServiceUnavailable()
        effective_port = (
            port
            if port is not None
            else (443 if scheme == TargetScheme.HTTPS.value else 80)
        )
        target_scope = {
            "scheme": scheme,
            "ascii_host": host,
            "effective_port": effective_port,
            "normalized_path": path,
        }
        query = self._query_projection(parsed.query, target_scope=target_scope)
        target_core = {
            **target_scope,
            "query": [item.model_dump(mode="json") for item in query],
        }
        try:
            return TargetDescriptor(
                scheme=target_scheme,
                ascii_host=host,
                effective_port=effective_port,
                normalized_path=path,
                query=query,
                target_revision=self._mac("target-revision", target_core),
            )
        except ValidationError:
            raise CollaborationServiceUnavailable() from None

    @staticmethod
    def _canonical_path(raw_path: str) -> str:
        if not raw_path.isascii():
            raise CollaborationServiceUnavailable()
        output: list[str] = []
        index = 0
        while index < len(raw_path):
            character = raw_path[index]
            if character != "%":
                output.append(character)
                index += 1
                continue
            match = _PERCENT_ESCAPE.match(raw_path, index)
            if match is None:
                raise CollaborationServiceUnavailable()
            encoded = raw_path[index + 1 : index + 3].upper()
            decoded = chr(int(encoded, 16))
            output.append(decoded if decoded in _UNRESERVED else f"%{encoded}")
            index += 3
        return "".join(output)

    def _query_projection(
        self,
        raw_query: str,
        *,
        target_scope: dict[str, object],
    ) -> tuple[TargetQueryComponent, ...]:
        if not raw_query:
            return ()
        projected: list[TargetQueryComponent] = []
        seen: set[str] = set()
        for component in raw_query.split("&"):
            if not component:
                raise CollaborationServiceUnavailable()
            raw_name, separator, raw_value = component.partition("=")
            try:
                name = self._strict_unquote(raw_name).decode("ascii")
                value = self._strict_unquote(raw_value)
            except (UnicodeDecodeError, ValueError):
                raise CollaborationServiceUnavailable() from None
            if name in seen:
                raise CollaborationServiceUnavailable()
            seen.add(name)
            try:
                projected.append(
                    TargetQueryComponent(
                        name=name,
                        scoped_value_revision=self._mac(
                            "target-query-value",
                            {
                                "name": name,
                                "present_with_equals": bool(separator),
                                "target_scope": target_scope,
                                "value_sha256": hashlib.sha256(value).hexdigest(),
                            },
                        ),
                    )
                )
            except ValidationError:
                raise CollaborationServiceUnavailable() from None
        projected.sort(key=lambda item: item.name)
        return tuple(projected)

    @staticmethod
    def _strict_unquote(value: str) -> bytes:
        index = 0
        while index < len(value):
            if value[index] != "%":
                index += 1
                continue
            if _PERCENT_ESCAPE.match(value, index) is None:
                raise ValueError("malformed percent escape")
            index += 3
        return unquote_to_bytes(value)

    # -- authorization, report resolution, and journal context --------------------------------

    async def _gate_and_load(
        self,
        tool: str,
        analysis_id: str,
        *,
        expected_analysis_revision: str,
    ) -> tuple[str, Report, CollaborationAnalysisConfig, AnalysisRef]:
        try:
            raw_key = self._resolve_analysis(analysis_id)
            self._grant.authorize(
                tool=tool,
                analysis_id=raw_key,
                now_epoch_seconds=self._now(),
                required_tier=GrantTier.COLLABORATION,
            )
            binding = self._bindings[raw_key]
            report = await self._loader.get_report(raw_key, self._grant.principal_id)
            expected_report_id = binding.report_id
            if (
                report is None
                or (
                    expected_report_id is not None
                    and (
                        not report.id.isascii()
                        or not hmac.compare_digest(report.id, expected_report_id)
                    )
                )
                or not is_canonical_report(report)
            ):
                raise CollaborationServiceUnavailable()
            analysis_ref = self._projector.analysis_ref(
                report,
                analysis_kind=binding.analysis_kind,
                raw_analysis_key=raw_key,
            )
        except (GrantError, LookupError, OSError, ValueError):
            await self._audit_denied(tool, analysis_id)
            raise CollaborationServiceUnavailable() from None
        if (
            not isinstance(expected_analysis_revision, str)
            or not expected_analysis_revision.isascii()
            or not hmac.compare_digest(
                analysis_ref.analysis_revision,
                expected_analysis_revision,
            )
        ):
            await self._audit_denied(tool, analysis_id)
            raise RevisionConflict("analysis revision is stale")
        return raw_key, report, binding, analysis_ref

    def _resolve_analysis(self, opaque_id: object) -> str:
        if (
            not isinstance(opaque_id, str)
            or not opaque_id.isascii()
            or not opaque_id.startswith("priv-analysis-")
        ):
            raise CollaborationServiceUnavailable()
        for raw_key in self._bindings:
            if hmac.compare_digest(opaque_id, self._projector.analysis_id(raw_key)):
                return raw_key
        raise CollaborationServiceUnavailable()

    def _resolve_finding(self, report: Report, raw_key: str, opaque_id: object) -> Finding:
        if (
            not isinstance(opaque_id, str)
            or not opaque_id.isascii()
            or not opaque_id.startswith("priv-finding-")
        ):
            raise CollaborationServiceUnavailable()
        for finding in report.findings:
            expected = self._projector.finding_id(finding.id, raw_key)
            if hmac.compare_digest(opaque_id, expected):
                return finding
        raise CollaborationServiceUnavailable()

    @staticmethod
    def _resolve_finding_asset(report: Report, finding: Finding) -> JSAsset:
        candidates: list[JSAsset] = []
        for asset in report.assets:
            if asset.url != finding.evidence.file_url:
                continue
            if finding.evidence.file_hash and finding.evidence.file_hash not in {
                asset.content_hash,
                asset.normalized_hash,
            }:
                continue
            candidates.append(asset)
        if len(candidates) != 1:
            raise CollaborationServiceUnavailable()
        return candidates[0]

    def _context(self, analysis_ref: AnalysisRef) -> CollaborationJournalContext:
        return CollaborationJournalContext(
            principal_id=self._grant.principal_id,
            analysis_ref=analysis_ref,
            policy_revision=self._grant.policy_revision,
        )

    async def _open_journal(self, analysis_ref: AnalysisRef) -> CollaborationJournal:
        def open_and_validate() -> CollaborationJournal:
            context = self._context(analysis_ref)
            journal = self._journal_factory(context)
            if journal.snapshot().context != context:
                raise CollaborationServiceUnavailable()
            return journal

        try:
            return await asyncio.to_thread(open_and_validate)
        except CollaborationServiceUnavailable:
            raise
        except CollaborationJournalError as exc:
            self._raise_journal_error(exc)
        except (OSError, ValueError):
            raise CollaborationServiceUnavailable() from None

    async def _snapshot(self, analysis_ref: AnalysisRef) -> CollaborationSnapshot:
        try:
            journal = await self._open_journal(analysis_ref)
            return await asyncio.to_thread(journal.snapshot)
        except CollaborationJournalError as exc:
            self._raise_journal_error(exc)
        except (OSError, ValueError):
            raise CollaborationServiceUnavailable() from None

    async def _snapshot_at(
        self,
        analysis_ref: AnalysisRef,
        evidence_revision: str,
    ) -> CollaborationSnapshot:
        try:
            journal = await self._open_journal(analysis_ref)
            return await asyncio.to_thread(journal.snapshot_at, evidence_revision)
        except CollaborationJournalError as exc:
            self._raise_journal_error(exc)
        except (OSError, ValueError):
            raise CollaborationServiceUnavailable() from None

    @staticmethod
    def _raise_journal_error(error: CollaborationJournalError) -> NoReturn:
        if isinstance(error, CollaborationOutputBudgetError):
            raise CollaborationOutputBudgetExceeded() from None
        if isinstance(error, JournalRevisionConflict):
            raise RevisionConflict("evidence revision is stale") from None
        raise CollaborationServiceUnavailable() from None

    # -- revision-pinned HMAC pagination -------------------------------------------------------

    async def _validate_query_filters(
        self,
        *,
        analysis_id: str,
        handoff_id: str | None,
        subject_refs: tuple[str, ...] | None,
        limit: int,
        tool: str,
        extra: dict[str, object] | None = None,
    ) -> str:
        if (
            isinstance(limit, bool)
            or not isinstance(limit, int)
            or not 1 <= limit <= _MAX_PAGE_ITEMS
            or (handoff_id is not None and not self._valid_ref(handoff_id))
            or (
                subject_refs is not None
                and (
                    not self._valid_ref_collection(
                        subject_refs,
                        minimum=1,
                        maximum=_MAX_FINDINGS,
                    )
                    or len(set(subject_refs)) != len(subject_refs)
                )
            )
        ):
            await self._audit_denied(tool, analysis_id)
            raise CollaborationServiceUnavailable()
        return self._mac(
            "query-filter",
            {
                "handoff_id": handoff_id,
                "subject_refs": sorted(subject_refs) if subject_refs is not None else None,
                "extra": extra or {},
            },
        )

    def _page(
        self,
        items: Sequence[_T],
        *,
        kind: Literal[
            "validation-evidence",
            "feedback-overlay",
            "collaboration-handoffs",
        ],
        analysis_ref: AnalysisRef,
        evidence_head: EvidenceHead,
        filter_digest: str,
        limit: int,
        cursor: str | None,
        build_page: Callable[[list[_T], str | None], _PageT],
    ) -> _PageT:
        expected = {
            "kind": kind,
            "analysis_id": analysis_ref.analysis_id,
            "analysis_revision": analysis_ref.analysis_revision,
            "projection_revision": analysis_ref.projection_revision,
            "evidence_revision": evidence_head.revision,
            "principal": self._mac("cursor-principal", self._grant.principal_id),
            "policy_revision": self._mac(
                "cursor-policy",
                self._grant.policy_revision,
            ),
            "tier": GrantTier.COLLABORATION.value,
            "filter_digest": filter_digest,
            "limit": limit,
            "canonical_page_target_bytes": PRIVILEGED_CANONICAL_DATA_TARGET_BYTES,
        }
        offset = 0
        if cursor is not None:
            state = self._decode_cursor(cursor)
            if set(state) != {*expected, "offset"} or any(
                state.get(name) != value for name, value in expected.items()
            ):
                raise CollaborationCursorError()
            raw_offset = state["offset"]
            if (
                isinstance(raw_offset, bool)
                or not isinstance(raw_offset, int)
                or raw_offset < 0
            ):
                raise CollaborationCursorError()
            offset = raw_offset
        if offset > len(items):
            raise CollaborationCursorError()

        def candidate(count: int) -> _PageT:
            page = list(items[offset : offset + count])
            next_offset = offset + count
            next_cursor = None
            if next_offset < len(items):
                next_cursor = self._encode_cursor({**expected, "offset": next_offset})
            return build_page(page, next_cursor)

        requested_count = min(limit, len(items) - offset)
        full_page = candidate(requested_count)
        if self._fits_output_budget(full_page):
            return full_page
        if requested_count <= 1:
            raise CollaborationOutputBudgetExceeded()

        lower = 1
        upper = requested_count - 1
        largest: _PageT | None = None
        while lower <= upper:
            count = (lower + upper) // 2
            page = candidate(count)
            if self._fits_output_budget(page):
                largest = page
                lower = count + 1
            else:
                upper = count - 1
        if largest is None:
            raise CollaborationOutputBudgetExceeded()
        return largest

    @staticmethod
    def _fits_output_budget(page: ContractModel) -> bool:
        try:
            size = len(canonical_json_bytes(page.model_dump(mode="json")))
        except (TypeError, ValueError):
            raise CollaborationOutputBudgetExceeded() from None
        return size <= PRIVILEGED_CANONICAL_DATA_TARGET_BYTES

    def _encode_cursor(self, payload: dict[str, object]) -> str:
        raw = canonical_json_bytes(payload)
        tag = hmac.new(
            self._identity_key,
            b"cursor\0" + raw,
            hashlib.sha256,
        ).digest()
        return base64.urlsafe_b64encode(raw + tag).rstrip(b"=").decode("ascii")

    def _decode_cursor(self, cursor: object) -> dict[str, Any]:
        if (
            not isinstance(cursor, str)
            or not cursor.isascii()
            or not 1 <= len(cursor) <= _MAX_CURSOR_LENGTH
            or "=" in cursor
        ):
            raise CollaborationCursorError()
        try:
            decoded = base64.b64decode(
                cursor + "=" * (-len(cursor) % 4),
                altchars=b"-_",
                validate=True,
            )
        except (UnicodeEncodeError, ValueError):
            raise CollaborationCursorError() from None
        if len(decoded) <= _CURSOR_TAG_BYTES:
            raise CollaborationCursorError()
        raw, supplied = decoded[:-_CURSOR_TAG_BYTES], decoded[-_CURSOR_TAG_BYTES:]
        expected = hmac.new(
            self._identity_key,
            b"cursor\0" + raw,
            hashlib.sha256,
        ).digest()
        if not hmac.compare_digest(expected, supplied):
            raise CollaborationCursorError()
        try:
            payload = parse_strict_json(raw)
            if (
                not isinstance(payload, dict)
                or canonical_json_bytes(payload) != raw
                or self._encode_cursor(payload) != cursor
            ):
                raise CollaborationCursorError()
        except ValueError:
            raise CollaborationCursorError() from None
        return payload

    # -- HMAC and audit ------------------------------------------------------------------------

    def _mac(self, domain: str, record: object) -> str:
        return hmac.new(
            self._identity_key,
            domain.encode("ascii") + b"\0" + canonical_json_bytes(record),
            hashlib.sha256,
        ).hexdigest()

    @staticmethod
    def _sha256_text(value: str) -> str:
        return hashlib.sha256(value.encode("utf-8")).hexdigest()

    @staticmethod
    def _valid_ref(value: object) -> bool:
        return (
            isinstance(value, str)
            and value.isascii()
            and _SAFE_FILTER_REF.fullmatch(value) is not None
        )

    @classmethod
    def _valid_ref_collection(
        cls,
        values: object,
        *,
        minimum: int,
        maximum: int,
    ) -> bool:
        return (
            isinstance(values, (tuple, list))
            and minimum <= len(values) <= maximum
            and all(cls._valid_ref(value) for value in values)
        )

    def _now(self) -> int:
        now = self._clock()
        if (
            isinstance(now, bool)
            or not isinstance(now, int)
            or not 0 <= now <= (1 << 53) - 1
        ):
            raise CollaborationServiceUnavailable()
        return now

    @staticmethod
    def _digest(record: object) -> str:
        return hashlib.sha256(canonical_json_bytes(record)).hexdigest()[:32]

    def _event(
        self,
        tool: str,
        outcome: str,
        analysis_id: str | None,
        digest_input: object,
    ) -> AuditEvent:
        return AuditEvent(
            principal_id=self._grant.principal_id,
            tool=tool,
            tier=GrantTier.COLLABORATION.value,
            outcome=outcome,
            analysis_id=analysis_id,
            input_digest=self._digest({"tool": tool, "input": digest_input}),
            timestamp=max(0, self._clock()),
        )

    def _audit_operation_binding(
        self,
        tool: str,
        analysis_ref: AnalysisRef,
        canonical_input: object,
    ) -> dict[str, object]:
        return {
            "analysis_revision": analysis_ref.analysis_revision,
            "operation_ref": self._mac(
                "audit-operation-ref",
                {
                    "analysis_ref": analysis_ref.model_dump(mode="json"),
                    "canonical_input": canonical_input,
                    "policy_revision": self._grant.policy_revision,
                    "tool": tool,
                },
            ),
        }

    async def _audit_success(
        self,
        tool: str,
        analysis_id: str | None,
        *,
        outcome: Literal["read", "write"],
        digest_input: object,
    ) -> None:
        try:
            event = self._event(tool, outcome, analysis_id, digest_input)
            await asyncio.to_thread(self._audit.record, event)
        except Exception as exc:
            raise AuditError("audit record could not be committed") from exc

    async def _audit_write_intent(
        self,
        tool: str,
        analysis_id: str,
        *,
        digest_input: object,
    ) -> None:
        try:
            event = self._event(tool, "write_intent", analysis_id, digest_input)
            await asyncio.to_thread(self._audit.record, event)
        except Exception as exc:
            raise AuditError("audit intent could not be committed") from exc

    async def _audit_denied(
        self,
        tool: str,
        analysis_id: str | None,
        *,
        digest_input: object | None = None,
    ) -> None:
        with suppress(Exception):
            event = self._event(
                tool,
                "denied",
                analysis_id,
                {"denied": True} if digest_input is None else digest_input,
            )
            await asyncio.to_thread(self._audit.record, event)
