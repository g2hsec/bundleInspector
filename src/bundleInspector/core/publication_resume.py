"""Publish pinned analysis inputs without collection, parsing, or classification.

Each attempt has a distinct report identity, retaining the original identity in
its authenticated binding. The native report commit remains the only authority;
the attempt journal records a prospective HEAD before that commit can happen.
"""

from __future__ import annotations

import asyncio
import uuid
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Literal, ParamSpec, TypeVar, cast

from bundleInspector.core.report_context import provision_dashboard_join_context
from bundleInspector.core.terminal_analysis import (
    capture_terminal_analysis,
    reconstruct_terminal_report,
    terminal_source_references,
)
from bundleInspector.reporter.package_output import StoredPackageSnapshot, load_stored_package
from bundleInspector.reporter.redaction import _REDACTION_PROFILE_VERSION
from bundleInspector.storage.artifact_store import ExistingArtifactReader
from bundleInspector.storage.checkpoint_snapshot import (
    AuthenticatedCheckpointSnapshot,
    read_authenticated_checkpoint_snapshot,
)
from bundleInspector.storage.finding_store import (
    AuthenticatedReportSnapshot,
    FindingStore,
    ReportCommitHead,
    ReportCommitPlan,
    materialize_report_snapshot,
    read_authenticated_report_snapshot,
)
from bundleInspector.storage.identifiers import validate_portable_component
from bundleInspector.storage.models import Report, TerminalAnalysisPublicationSnapshotV1
from bundleInspector.storage.publication_attempt import (
    CommitReceipt,
    PublicationAttempt,
    PublicationAttemptError,
    PublicationAttemptLease,
    PublicationBinding,
    PublicationPackagePolicy,
    publication_attempt_lease,
)
from bundleInspector.storage.report_package import is_report_package_payload
from bundleInspector.storage.report_source_reader import existing_report_source_reader
from bundleInspector.storage.source_redaction_authority import (
    decode_report_with_source_redaction_authority,
)

_REDACTION_REVISION = f"publication-v1-redaction-{_REDACTION_PROFILE_VERSION}-recordwise"
_BINDING_FIELD = "_publication_resume_v1"


@dataclass(frozen=True, slots=True)
class PublicationResumeResult:
    report: Report | None = field(repr=False)
    head: ReportCommitHead
    attempt_id: str
    reused_canonical: bool
    package: StoredPackageSnapshot | None = field(default=None, repr=False)

    def __post_init__(self) -> None:
        if (self.report is None) == (self.package is None):
            raise ValueError("publication result must contain exactly one presentation source")


_Params = ParamSpec("_Params")
_Result = TypeVar("_Result")


async def _settled_thread(
    function: Callable[_Params, _Result], *args: _Params.args, **kwargs: _Params.kwargs,
) -> _Result:
    """The owned thread retains its attempt lease until all commit work settles."""
    operation = asyncio.create_task(asyncio.to_thread(function, *args, **kwargs))
    cancellation = None
    while not operation.done():
        try:
            await asyncio.shield(operation)
        except asyncio.CancelledError as exc:
            if cancellation is None:
                cancellation = exc
        except BaseException:
            break
    try:
        return operation.result()
    finally:
        if cancellation is not None:
            raise cancellation


async def _exact(
    lease: PublicationAttemptLease, record: PublicationAttempt,
) -> AuthenticatedReportSnapshot | None:
    # The attempt lease belongs to the caller's thread. Native report reads use
    # a different thread and their own report lock; nested path locks are banned.
    return await asyncio.to_thread(
        read_authenticated_report_snapshot, lease.job_path, record.report_id,
        expected_job_id=lease.job_id, existing_only=True,
    )


async def _result(
    snapshot: AuthenticatedReportSnapshot, attempt_id: str, *, reused: bool,
    lease: PublicationAttemptLease, package_policy: PublicationPackagePolicy | None,
) -> PublicationResumeResult:
    if is_report_package_payload(snapshot.payload):
        if package_policy is None:
            raise PublicationAttemptError("publication package policy is unavailable")
        # The loader pins the exact authenticated HEAD and performs all native
        # storage reads on another thread, outside this thread's attempt lock.
        package = await load_stored_package(
            lease.repository.base_path, lease.job_id, snapshot.head.report_id,
            expected_head=snapshot.head, principal_id=lease.principal_id,
        )
        if package is None:
            raise PublicationAttemptError("publication package readback failed")
        lease.validate_access()
        return PublicationResumeResult(None, snapshot.head, attempt_id, reused, package)
    report = decode_report_with_source_redaction_authority(
        materialize_report_snapshot(snapshot, job_path=lease.job_path),
        report_head_key=snapshot.report_head_key, authenticated=True,
    )
    if report.id != snapshot.head.report_id or report.job_id != snapshot.head.job_id:
        raise PublicationAttemptError("published report identity does not match its commit")
    return PublicationResumeResult(report, snapshot.head, attempt_id, reused)


def _check_options(
    record: PublicationAttempt, requested_format: str, locale: str, allow_partial: bool,
    package_policy: PublicationPackagePolicy | None,
) -> None:
    binding = record.binding
    if (
        binding.requested_format != requested_format or binding.locale != locale
        or binding.allow_partial is not allow_partial
        or binding.package_policy != package_policy
    ):
        raise PublicationAttemptError("publication attempt options do not match")


async def _within_lease(
    lease: PublicationAttemptLease,
    snapshot: AuthenticatedCheckpointSnapshot | None,
    *,
    resume: bool,
    requested_format: Literal["json", "html", "sarif"],
    locale: Literal["en", "ko"],
    allow_partial: bool,
    package_policy: PublicationPackagePolicy | None,
) -> PublicationResumeResult:
    record = lease.read()
    if resume:
        if record is None:
            raise PublicationAttemptError("publication attempt is unavailable")
        _check_options(record, requested_format, locale, allow_partial, package_policy)
        if record.candidate is not None:
            existing = await _exact(lease, record)
            lease.validate_access()
            if existing is not None:
                if not record.candidate.matches(existing.head):
                    raise PublicationAttemptError("publication attempt commit was replaced")
                result = await _result(
                    existing, lease.attempt_id, reused=True, lease=lease,
                    package_policy=package_policy,
                )
                lease.update(record, phase="committed", error_code=None)
                return result
            if record.phase == "committed":
                raise PublicationAttemptError("committed publication is unavailable")
        # Committed attempts above remain recoverable after checkpoint rotation.
        # An uncommitted attempt must still have its original captured inputs.
        snapshot = await asyncio.to_thread(
            read_authenticated_checkpoint_snapshot,
            lease.repository.base_path, lease.job_id, lease.principal_id,
        )
    elif record is not None:
        raise PublicationAttemptError("publication attempt already exists; resume it explicitly")

    if snapshot is None:
        raise PublicationAttemptError("publication checkpoint is unavailable")
    snapshot.validate_contents()
    lease.validate_generation(snapshot.generation)
    terminal = snapshot.checkpoint.terminal_analysis_snapshot
    if terminal is None:
        if not allow_partial:
            raise PublicationAttemptError("checkpoint lacks terminal analysis; explicit partial acceptance is required")
        from bundleInspector.core.partial_publication import adapt_partial_checkpoint

        report, references = await adapt_partial_checkpoint(snapshot)
        terminal = capture_terminal_analysis(report)
    else:
        # The authenticated reader hydrates V2 journal snapshots to native V1.
        if type(terminal) is not TerminalAnalysisPublicationSnapshotV1:
            raise PublicationAttemptError("publication checkpoint was not hydrated")
        # Pydantic exposes the computed field as a bool property at runtime.
        if not cast(bool, terminal.completeness.is_complete) and not allow_partial:
            raise PublicationAttemptError("analysis is incomplete; explicit partial acceptance is required")
        report = reconstruct_terminal_report(terminal)
        references = terminal_source_references(terminal)
    validate_portable_component(report.id, label="terminal report_id")
    binding = PublicationBinding(
        job_id=lease.job_id,
        owner_ref=lease.token("owner", [lease.principal_id, lease.job_id]),
        checkpoint_generation=snapshot.generation.token,
        analysis_revision=terminal.analysis_revision,
        original_report_id=report.id,
        completeness_digest=lease.token(
            "completeness", report.completeness.model_dump(mode="json"),
        ),
        redaction_revision=_REDACTION_REVISION,
        requested_format=requested_format, locale=locale, allow_partial=allow_partial,
        package_policy=package_policy,
    )
    if record is None:
        record = lease.initialize(binding)
    elif record.binding != binding:
        raise PublicationAttemptError("publication attempt input or revision changed")

    # A publication owns a fresh identity. Frozen analysis values and their
    # original identity/revision remain unchanged in the checkpoint and binding.
    report.id = record.report_id
    report.config[_BINDING_FIELD] = binding.record()
    provision_dashboard_join_context(report)
    reader = None
    try:
        if report.assets:
            artifact_reader = ExistingArtifactReader(
                lease.job_path / "artifacts", storage_root=lease.repository.base_path,
            )
            reader = existing_report_source_reader(
                report, artifact_reader, source_references=references,
            )
        lease.validate_access()
        # Ownership and checkpoint authentication precede every create-capable
        # store constructor. This writer never creates or migrates input artifacts.
        store = FindingStore(
            lease.job_path, stream_reports=True,
            **({"report_package_max_bytes": package_policy.max_bytes} if package_policy else {}),
        )

        def before_commit(plan: ReportCommitPlan) -> None:
            nonlocal record
            if record is None:
                raise PublicationAttemptError("publication attempt is unavailable")
            if plan.existing_report:
                raise PublicationAttemptError("publication target already has a different commit")
            previous = CommitReceipt.from_head(plan.previous_head) if plan.previous_head else None
            if record.candidate is not None and record.previous != previous:
                raise PublicationAttemptError("publication baseline changed after an interrupted commit")
            snapshot.validate_contents()
            lease.validate_generation(snapshot.generation)
            if reader is not None:
                reader.validate_sources()
            record = lease.update(
                record, phase="prepared", error_code=None,
                candidate=CommitReceipt.from_head(plan.head), previous=previous,
            )

        try:
            await store.store_report(report, source_reader=reader, precommit_check=before_commit)
        except Exception:
            # Native key-state activation is already a commit even if writing a
            # stable projection or the final journal acknowledgement then fails.
            if record.candidate is not None:
                existing = await _exact(lease, record)
                if existing is not None:
                    if not record.candidate.matches(existing.head):
                        raise PublicationAttemptError("publication attempt commit was replaced") from None
                    result = await _result(
                        existing, lease.attempt_id, reused=False, lease=lease,
                        package_policy=package_policy,
                    )
                    lease.update(record, phase="committed", error_code=None)
                    return result
            raise
        existing = await _exact(lease, record)
        lease.validate_access()
        if existing is None or record.candidate is None or not record.candidate.matches(existing.head):
            raise PublicationAttemptError("publication commit readback failed")
        result = await _result(
            existing, lease.attempt_id, reused=False, lease=lease,
            package_policy=package_policy,
        )
        lease.update(record, phase="committed", error_code=None)
        return result
    except Exception:
        # Preserve prospective/prior receipts: a later retry needs them to
        # distinguish a never-committed candidate from an unavailable commit.
        try:
            lease.update(record, phase="failed", error_code="publication_failed")
        except Exception:
            pass
        raise
    finally:
        if reader is not None:
            reader.clear_cache()


def _resume_sync(
    cache_dir: Path, job_id: str, principal_id: str, attempt_id: str, *,
    requested_format: Literal["json", "html", "sarif"], locale: Literal["en", "ko"],
    allow_partial: bool, resume: bool,
    package_policy: PublicationPackagePolicy | None,
) -> PublicationResumeResult:
    # New attempts authenticate the entire input before creating their journal.
    # Resumed committed attempts require their journal/key/owner, not newer input.
    snapshot = None if resume else read_authenticated_checkpoint_snapshot(
        cache_dir, job_id, principal_id,
    )
    with publication_attempt_lease(
        cache_dir, job_id, principal_id, attempt_id, create=not resume,
    ) as lease:
        return asyncio.run(_within_lease(
            lease, snapshot, resume=resume, requested_format=requested_format,
            locale=locale, allow_partial=allow_partial,
            package_policy=package_policy,
        ))


async def resume_publication_only(
    *, cache_dir: Path, job_id: str, principal_id: str = "local",
    requested_format: Literal["json", "html", "sarif"] = "html",
    locale: Literal["en", "ko"] = "en",
    allow_partial_analysis: bool = False,
    attempt_id: str | None = None, resume_attempt: bool = False,
    report_package_max_bytes: int | None = None,
) -> PublicationResumeResult:
    """Recover/publish one attempt, with cancellation retaining commit ownership."""
    if requested_format not in {"json", "html", "sarif"} or locale not in {"en", "ko"}:
        raise ValueError("unsupported publication presentation options")
    if type(allow_partial_analysis) is not bool or type(resume_attempt) is not bool:
        raise ValueError("publication controls must be booleans")
    if report_package_max_bytes is not None:
        if type(report_package_max_bytes) is not int or not 1 <= report_package_max_bytes <= 1024**4:
            raise ValueError("report package byte quota must be an integer between 1 and 1 TiB")
    package_policy = (
        PublicationPackagePolicy(max_bytes=report_package_max_bytes)
        if report_package_max_bytes is not None else None
    )
    if resume_attempt and attempt_id is None:
        raise ValueError("resuming publication requires an explicit attempt ID")
    selected_attempt = attempt_id or str(uuid.uuid4())
    validate_portable_component(selected_attempt, label="attempt_id")
    validate_portable_component(job_id, label="job_id")
    return await _settled_thread(
        _resume_sync, cache_dir, job_id, principal_id, selected_attempt,
        requested_format=requested_format, locale=locale,
        allow_partial=allow_partial_analysis, resume=resume_attempt,
        package_policy=package_policy,
    )


def record_publication_output(
    *, cache_dir: Path, job_id: str, attempt_id: str, head: ReportCommitHead,
    succeeded: bool, principal_id: str = "local",
) -> None:
    """Acknowledge requested output separately, only against the same native commit."""
    if type(succeeded) is not bool:
        raise ValueError("output completion must be a boolean")
    with publication_attempt_lease(cache_dir, job_id, principal_id, attempt_id, create=False) as lease:
        record = lease.read()
        if record is None or record.candidate is None or not record.candidate.matches(head):
            raise PublicationAttemptError("output does not match the publication attempt")
        existing = asyncio.run(_exact(lease, record))
        if existing is None or not record.candidate.matches(existing.head):
            raise PublicationAttemptError("output publication commit is unavailable")
        lease.update(
            record, phase="committed", error_code=None,
            output_state="complete" if succeeded else "failed",
        )


__all__ = ["PublicationResumeResult", "resume_publication_only", "record_publication_output"]
