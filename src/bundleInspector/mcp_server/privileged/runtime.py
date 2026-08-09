"""Construct the default-off privileged MCP runtime from authenticated startup state."""

from __future__ import annotations

import hashlib
import hmac
import time
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from bundleInspector.core.report_context import dashboard_join_references
from bundleInspector.core.report_finalizer import is_canonical_report
from bundleInspector.mcp_server.contract.canonical import canonical_json_bytes
from bundleInspector.mcp_server.contract.collaboration import CollaborationJournalContext
from bundleInspector.mcp_server.privileged.artifact_provider import JobArtifactGateway
from bundleInspector.mcp_server.privileged.audit_journal import DurableAuditSink
from bundleInspector.mcp_server.privileged.collaboration_journal import CollaborationJournal
from bundleInspector.mcp_server.privileged.collaboration_service import CollaborationMCPService
from bundleInspector.mcp_server.privileged.disclosure import SourceDisclosureLedger
from bundleInspector.mcp_server.privileged.disclosure_journal import (
    DisclosureJournal,
    DisclosureJournalLeaseError,
)
from bundleInspector.mcp_server.privileged.projector import PrivilegedAnalysisProjector
from bundleInspector.mcp_server.privileged.service import (
    PassiveAnalysisBinding,
    PassiveMCPService,
)
from bundleInspector.mcp_server.privileged.source_slice import SourceSliceEngine
from bundleInspector.mcp_server.privileged.startup_config import (
    StartupAnalysisConfig,
    StartupRuntimeSpec,
    load_startup_runtime_spec,
)
from bundleInspector.storage.atomic import ensure_safe_directory
from bundleInspector.storage.job_repository import (
    JobRepository,
    ReportStorageGeneration,
)
from bundleInspector.storage.models import Report

__all__ = [
    "PrivilegedPassiveService",
    "PrivilegedRuntime",
    "PrivilegedRuntimeLeaseError",
    "load_privileged_runtime",
    "load_privileged_service",
]


class PrivilegedRuntimeLeaseError(RuntimeError):
    """The privileged runtime could not safely own its durable source-disclosure state."""


class BoundJobReportLoader:
    """Load only the exact report selected by protected startup configuration."""

    def __init__(
        self,
        repository: JobRepository,
        analyses: tuple[StartupAnalysisConfig, ...],
        *,
        projector: PrivilegedAnalysisProjector,
    ) -> None:
        self._repository = repository
        self._analyses = {analysis.raw_key: analysis for analysis in analyses}
        self._projector = projector

    def _bound_analysis(self, raw_key: str) -> StartupAnalysisConfig | None:
        analysis = self._analyses.get(raw_key)
        if (
            analysis is None
            or analysis.report_id is None
            or analysis.dashboard_analysis_ref is None
            or analysis.expected_analysis_revision is None
        ):
            return None
        return analysis

    async def get_report_generation(
        self,
        raw_key: str,
        principal_id: str,
    ) -> ReportStorageGeneration | None:
        """Return authenticated HEAD state only for an exact signed selector binding."""

        analysis = self._bound_analysis(raw_key)
        if analysis is None or analysis.report_id is None:
            return None
        return await self._repository.get_report_generation(
            raw_key,
            principal_id,
            report_id=analysis.report_id,
        )

    async def get_report_snapshot(
        self,
        raw_key: str,
        principal_id: str,
    ) -> tuple[Report, ReportStorageGeneration] | None:
        """Load and revalidate one report plus its authenticated storage generation."""

        analysis = self._bound_analysis(raw_key)
        if analysis is None or analysis.report_id is None:
            return None
        snapshot = await self._repository.get_report_snapshot(
            raw_key,
            principal_id,
            report_id=analysis.report_id,
        )
        if snapshot is None:
            return None
        report, generation = snapshot
        validated = self._validate_bound_report(raw_key, analysis, report)
        return (validated, generation) if validated is not None else None

    def _validate_bound_report(
        self,
        raw_key: str,
        analysis: StartupAnalysisConfig,
        report: Report,
    ) -> Report | None:
        expected_dashboard_ref = analysis.dashboard_analysis_ref
        expected_revision = analysis.expected_analysis_revision
        if expected_dashboard_ref is None or expected_revision is None:
            return None
        references = dashboard_join_references(report) if report is not None else None
        if (
            report.id != analysis.report_id
            or report.job_id != raw_key
            or not is_canonical_report(report)
            or references is None
            or not hmac.compare_digest(
                references.analysis_ref,
                expected_dashboard_ref,
            )
        ):
            return None
        current = self._projector.analysis_ref(
            report,
            analysis_kind=analysis.analysis_kind,
            raw_analysis_key=raw_key,
        )
        if not hmac.compare_digest(
            current.analysis_revision,
            expected_revision,
        ):
            return None
        return report

    async def get_report(self, raw_key: str, principal_id: str) -> Report | None:
        analysis = self._bound_analysis(raw_key)
        if analysis is None or analysis.report_id is None:
            return None
        report = await self._repository.get_report(
            raw_key,
            principal_id,
            report_id=analysis.report_id,
        )
        if report is None:
            return None
        return self._validate_bound_report(raw_key, analysis, report)


class PrivilegedPassiveService(PassiveMCPService):
    """Runtime-built passive service with an explicit source-disclosure lease lifetime."""

    _disclosure_journal: DisclosureJournal | None = None

    def _bind_disclosure_journal(self, journal: DisclosureJournal) -> None:
        if self._disclosure_journal is not None:
            raise RuntimeError("source-disclosure lease is already bound")
        self._disclosure_journal = journal

    def _assert_runtime_active(self) -> None:
        journal = self._disclosure_journal
        if journal is None:
            raise PrivilegedRuntimeLeaseError(
                "privileged source-disclosure state is closed"
            )
        try:
            journal.assert_active()
        except DisclosureJournalLeaseError:
            raise PrivilegedRuntimeLeaseError(
                "privileged source-disclosure state lease is unavailable"
            ) from None

    def __enter__(self) -> PrivilegedPassiveService:
        self._assert_runtime_active()
        return self

    def __exit__(
        self,
        _exc_type: object,
        _exc_value: object,
        _traceback: object,
    ) -> None:
        self.close()

    def close(self) -> None:
        """Idempotently revoke source tools and release the durable-ledger lease."""
        journal = self._disclosure_journal
        if journal is None:
            return
        self._disclosure_journal = None
        self._slice_engine = None
        self._slice_resolver = None
        journal.close()


@dataclass(frozen=True, slots=True)
class PrivilegedRuntime:
    """The separately grant-gated services served by one local stdio process."""

    passive: PrivilegedPassiveService
    collaboration: CollaborationMCPService | None
    startup: StartupRuntimeSpec

    def __enter__(self) -> PrivilegedRuntime:
        self.passive._assert_runtime_active()
        return self

    def __exit__(
        self,
        _exc_type: object,
        _exc_value: object,
        _traceback: object,
    ) -> None:
        self.close()

    def close(self) -> None:
        """Idempotently release every process-lifetime resource owned by this runtime."""
        self.passive.close()


def load_privileged_runtime(
    config_path: Path,
    *,
    key_path: Path,
    clock: Callable[[], int] | None = None,
) -> PrivilegedRuntime:
    """Authenticate startup state and construct passive plus optional collaboration services."""

    runtime_clock: Callable[[], int] = (
        clock if clock is not None else lambda: int(time.time())
    )
    now = runtime_clock()
    spec = load_startup_runtime_spec(
        config_path,
        key_path=key_path,
        now_epoch_seconds=now,
    )
    repository = JobRepository(spec.cache_dir)
    projector = PrivilegedAnalysisProjector(spec.keys.projector_key)
    loader = BoundJobReportLoader(
        repository,
        spec.passive_analyses,
        projector=projector,
    )
    raw_keys = tuple(analysis.raw_key for analysis in spec.passive_analyses)
    bindings = tuple(
        PassiveAnalysisBinding(
            raw_key=analysis.raw_key,
            analysis_kind=analysis.analysis_kind,
            require_finalization_marker=True,
            dashboard_analysis_ref=analysis.dashboard_analysis_ref,
            expected_analysis_revision=analysis.expected_analysis_revision,
        )
        for analysis in spec.passive_analyses
    )

    protected_dir = ensure_safe_directory(spec.cache_dir / "privileged")
    principal_tag = hashlib.sha256(
        spec.passive_grant.principal_id.encode("utf-8")
    ).hexdigest()[:16]
    audit = DurableAuditSink(
        path=protected_dir / f"audit_{principal_tag}.seal",
        key=spec.keys.audit_journal_key,
    )
    try:
        disclosure_journal = DisclosureJournal(
            path=protected_dir / f"disclosure_ledger_{principal_tag}.seal",
            key=spec.keys.disclosure_ledger_key,
        )
    except DisclosureJournalLeaseError as exc:
        message = (
            "privileged source-disclosure state is already active"
            if exc.contended
            else "privileged source-disclosure state lease is unavailable"
        )
        raise PrivilegedRuntimeLeaseError(message) from None

    try:
        gateway = JobArtifactGateway(cache_dir=spec.cache_dir, raw_keys=raw_keys)
        passive = PrivilegedPassiveService(
            grant=spec.passive_grant,
            projector=projector,
            loader=loader,
            bindings=bindings,
            clock=runtime_clock,
            audit=audit,
            slice_engine=SourceSliceEngine(
                signing_key=spec.keys.source_anchor_key,
                principal_id=spec.passive_grant.principal_id,
                policy_revision=spec.passive_grant.policy_revision,
                provider=gateway,
                ledger=SourceDisclosureLedger(journal=disclosure_journal),
            ),
            slice_resolver=gateway,
        )
        passive._bind_disclosure_journal(disclosure_journal)

        collaboration: CollaborationMCPService | None = None
        if spec.collaboration_grant is not None:

            def open_collaboration_journal(
                context: CollaborationJournalContext,
            ) -> CollaborationJournal:
                context_digest = hashlib.sha256(
                    canonical_json_bytes(context.model_dump(mode="json"))
                ).hexdigest()[:32]
                return CollaborationJournal(
                    path=protected_dir
                    / f"collaboration_{principal_tag}_{context_digest}.seal",
                    key=spec.keys.collaboration_key,
                    context=context,
                )

            collaboration = CollaborationMCPService(
                grant=spec.collaboration_grant,
                projector=projector,
                loader=loader,
                bindings=spec.collaboration_analyses,
                journal_factory=open_collaboration_journal,
                binding_key=spec.keys.collaboration_key,
                clock=runtime_clock,
                audit=audit,
            )

        return PrivilegedRuntime(
            passive=passive,
            collaboration=collaboration,
            startup=spec,
        )
    except BaseException:
        disclosure_journal.close()
        raise


def load_privileged_service(
    config_path: Path,
    *,
    key_path: Path,
    clock: Callable[[], int] | None = None,
) -> PrivilegedPassiveService:
    """Compatibility helper returning only the passive service from the authenticated runtime."""

    return load_privileged_runtime(
        config_path,
        key_path=key_path,
        clock=clock,
    ).passive
