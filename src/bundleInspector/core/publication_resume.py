"""Authenticated publication-only recovery from a sealed analysis checkpoint.

This module deliberately imports no collector, parser, analyzer, correlator, classifier, browser,
or network implementation.  Its only raw-data boundary is an already authenticated checkpoint;
renderers still receive the typed publication result produced by the canonical store boundary.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import re
import uuid
from dataclasses import dataclass, replace
from datetime import datetime, timezone
from pathlib import Path
from typing import Literal

from bundleInspector.core.report_finalizer import finalize_report
from bundleInspector.reporter.publication import (
    PublicationAttemptManifestV1,
    PublicationFailureCode,
    PublicationFailureViewV1,
    PublicationPhase,
    PublicationResultV1,
    PublicationState,
    SanitizedReportSnapshotV1,
    bind_publication_attempt,
    complete_sanitized_publication,
    publication_result_for,
    raw_free_publication_failure,
)
from bundleInspector.storage.artifact_store import ArtifactStore
from bundleInspector.storage.atomic import (
    atomic_create_or_validate_bytes,
    atomic_read_bytes_bounded,
    atomic_write_text,
    ensure_safe_directory,
    load_or_create_key,
)
from bundleInspector.storage.finding_store import FindingStore
from bundleInspector.storage.identifiers import validate_portable_component
from bundleInspector.storage.job_repository import (
    CheckpointStorageGeneration,
    JobAccessError,
    JobRepository,
)
from bundleInspector.storage.models import (
    AnalysisCompleteness,
    CompletenessIssue,
    CompletenessStatus,
    JSAsset,
    PipelineCheckpoint,
    Report,
)

_ATTEMPT_SCHEMA_VERSION = 1
_ATTEMPT_MAX_BYTES = 64 * 1024
_ATTEMPT_KEY_BYTES = 32
_ATTEMPT_DIRECTORY = "publication-attempts"
_ATTEMPT_KEY_NAME = ".publication-attempt-key"
_REPORT_BINDING_FIELD = "_publication_resume_v1"
_REDACTION_PROFILE_REVISION = "redaction-v2"
_REPORT_SCHEMA_REVISION = "report-v1"
_LEGACY_ADAPTER_REVISION = "checkpoint-v2-pre-correlation-v1"
_HEX_SHA256_RE = re.compile(r"[0-9a-f]{64}\Z")
_OUTPUT_STATES = {"pending", "complete", "failure_artifact", "failed"}


class PublicationAttemptError(ValueError):
    """A durable attempt is unavailable, unauthenticated, or bound to different input."""


@dataclass(frozen=True, slots=True)
class PublicationResumeResult:
    """One typed publication-only result and its durable attempt authority, if available."""

    report: Report | None
    publication: PublicationResultV1
    attempt_id: str
    reused_canonical: bool
    _attempt_store: _PublicationAttemptStore | None = None
    _binding: dict[str, object] | None = None
    _report_id: str | None = None

    def record_output(
        self,
        *,
        publication: PublicationResultV1,
        succeeded: bool,
        failure_artifact: bool = False,
    ) -> None:
        """Record requested-output truth after the caller's atomic output operation."""
        if self._attempt_store is None or self._binding is None:
            return
        if failure_artifact and not succeeded:
            raise ValueError("a failure artifact must be atomically committed before recording")
        if failure_artifact:
            output_state: Literal["complete", "failure_artifact", "failed"] = "failure_artifact"
        elif succeeded and isinstance(publication, SanitizedReportSnapshotV1):
            output_state: Literal["complete", "failure_artifact", "failed"] = "complete"
        elif succeeded:
            output_state = "failure_artifact"
        else:
            output_state = "failed"
        self._attempt_store.write(
            binding=self._binding,
            manifest=publication.manifest,
            report_id=self._report_id,
            output_state=output_state,
        )


class _PublicationAttemptStore:
    """Small HMAC-authenticated, raw-free manifest store outside report authority."""

    def __init__(self, job_root: Path, attempt_id: str):
        self.attempt_id = validate_portable_component(attempt_id, label="attempt_id")
        self._job_root = job_root.resolve(strict=True)
        attempts = ensure_safe_directory(self._job_root / _ATTEMPT_DIRECTORY)
        if attempts.parent != self._job_root:
            raise PublicationAttemptError("publication attempt path is unavailable")
        self.path = attempts / f"{self.attempt_id}.json"
        self._key = load_or_create_key(
            self._job_root / _ATTEMPT_KEY_NAME,
            length=_ATTEMPT_KEY_BYTES,
        )

    def token(self, label: str, *values: object) -> str:
        digest = hmac.new(
            self._key,
            b"bundle-inspector-publication-resume-v1\0" + label.encode("ascii") + b"\0",
            hashlib.sha256,
        )
        for value in values:
            encoded = _canonical_json(value)
            digest.update(len(encoded).to_bytes(8, "big"))
            digest.update(encoded)
        return digest.hexdigest()

    def initialize(
        self,
        *,
        binding: dict[str, object],
        planning_manifest: PublicationAttemptManifestV1,
        report_id: str,
        resume: bool,
    ) -> dict[str, object] | None:
        """Create a planning record, or authenticate an explicitly resumed one."""
        if resume:
            current = self.read()
            if current.get("binding") != binding or current.get("report_id") != report_id:
                raise PublicationAttemptError("publication attempt binding does not match")
            return current

        planning = self._encode(
            {
                "schema_version": _ATTEMPT_SCHEMA_VERSION,
                "attempt_id": self.attempt_id,
                "binding": binding,
                "manifest": _manifest_payload(planning_manifest),
                "report_id": report_id,
                "output_state": "pending",
            }
        )

        def reject_existing(_payload: bytes) -> None:
            raise PublicationAttemptError("publication attempt already exists; use --resume-attempt")

        atomic_create_or_validate_bytes(self.path, planning, reject_existing)
        return None

    def read(self) -> dict[str, object]:
        try:
            encoded = atomic_read_bytes_bounded(self.path, max_bytes=_ATTEMPT_MAX_BYTES)
        except FileNotFoundError as exc:
            raise PublicationAttemptError("publication attempt is unavailable") from exc
        return self._decode(encoded)

    def write(
        self,
        *,
        binding: dict[str, object],
        manifest: PublicationAttemptManifestV1,
        report_id: str | None,
        output_state: str,
    ) -> None:
        if output_state not in _OUTPUT_STATES:
            raise ValueError("unsupported publication output state")
        current = self.read()
        if current.get("binding") != binding:
            raise PublicationAttemptError("publication attempt binding changed")
        payload = {
            "schema_version": _ATTEMPT_SCHEMA_VERSION,
            "attempt_id": self.attempt_id,
            "binding": binding,
            "manifest": _manifest_payload(manifest),
            "report_id": report_id,
            "output_state": output_state,
        }
        encoded = self._encode(payload)
        if len(encoded) > _ATTEMPT_MAX_BYTES:
            raise PublicationAttemptError("publication attempt manifest exceeds its fixed limit")
        atomic_write_text(self.path, encoded.decode("utf-8"))

    def _encode(self, payload: dict[str, object]) -> bytes:
        authentication = hmac.new(
            self._key,
            b"bundle-inspector-publication-attempt-manifest-v1\0" + _canonical_json(payload),
            hashlib.sha256,
        ).hexdigest()
        return _canonical_json({"payload": payload, "authentication": authentication})

    def _decode(self, encoded: bytes) -> dict[str, object]:
        if len(encoded) > _ATTEMPT_MAX_BYTES:
            raise PublicationAttemptError("publication attempt manifest exceeds its fixed limit")
        try:
            envelope = json.loads(encoded)
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise PublicationAttemptError("publication attempt manifest is invalid") from exc
        if not isinstance(envelope, dict) or set(envelope) != {"payload", "authentication"}:
            raise PublicationAttemptError("publication attempt manifest is invalid")
        payload = envelope.get("payload")
        authentication = envelope.get("authentication")
        if not isinstance(payload, dict) or not isinstance(authentication, str):
            raise PublicationAttemptError("publication attempt manifest is invalid")
        expected = hmac.new(
            self._key,
            b"bundle-inspector-publication-attempt-manifest-v1\0" + _canonical_json(payload),
            hashlib.sha256,
        ).hexdigest()
        if not hmac.compare_digest(authentication, expected):
            raise PublicationAttemptError("publication attempt manifest authentication failed")
        if (
            payload.get("schema_version") != _ATTEMPT_SCHEMA_VERSION
            or payload.get("attempt_id") != self.attempt_id
            or payload.get("output_state") not in _OUTPUT_STATES
        ):
            raise PublicationAttemptError("publication attempt manifest is invalid")
        return payload


def _canonical_json(value: object) -> bytes:
    return json.dumps(
        value,
        ensure_ascii=True,
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8")


def _manifest_payload(manifest: PublicationAttemptManifestV1) -> dict[str, object]:
    return {
        "schema_version": manifest.schema_version,
        "attempt_id": manifest.attempt_id,
        "analysis_state": manifest.analysis_state,
        "publication_state": manifest.publication_state.value,
        "phase": manifest.phase.value,
        "tier": manifest.tier.value if manifest.tier is not None else None,
        "retryable": manifest.retryable,
        "error_code": manifest.error_code.value if manifest.error_code is not None else None,
        "asset_count": manifest.asset_count,
        "finding_count": manifest.finding_count,
        "canonical": manifest.canonical,
        "created_at": manifest.created_at,
        "updated_at": manifest.updated_at,
        "job_id": manifest.job_id,
        "owner_ref": manifest.owner_ref,
        "checkpoint_generation": manifest.checkpoint_generation,
        "analysis_revision": manifest.analysis_revision,
        "completeness_digest": manifest.completeness_digest,
        "redaction_profile_revision": manifest.redaction_profile_revision,
        "report_schema_revision": manifest.report_schema_revision,
        "requested_formats": list(manifest.requested_formats),
        "committed_report_id": manifest.committed_report_id,
    }


def _planning_manifest(
    *,
    attempt_id: str,
    binding: dict[str, object],
    analysis_state: str,
    asset_count: int,
    finding_count: int,
) -> PublicationAttemptManifestV1:
    now = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
    return PublicationAttemptManifestV1(
        schema_version=1,
        attempt_id=attempt_id,
        analysis_state=analysis_state,  # type: ignore[arg-type]
        publication_state=PublicationState.PLANNING,
        phase=PublicationPhase.PLANNING,
        tier=None,
        retryable=False,
        error_code=None,
        asset_count=asset_count,
        finding_count=finding_count,
        canonical=False,
        created_at=now,
        updated_at=now,
        job_id=str(binding["job_id"]),
        owner_ref=str(binding["owner_ref"]),
        checkpoint_generation=str(binding["checkpoint_generation"]),
        analysis_revision=str(binding["analysis_revision"]),
        completeness_digest=str(binding["completeness_digest"]),
        redaction_profile_revision=str(binding["redaction_profile_revision"]),
        report_schema_revision=str(binding["report_schema_revision"]),
        requested_formats=tuple(str(item) for item in binding["requested_formats"]),
    )


def _bound_failure(
    *,
    attempt_id: str,
    error_code: PublicationFailureCode,
    retryable: bool,
    binding: dict[str, object] | None = None,
    analysis_state: str = "legacy_unknown",
    asset_count: int = 0,
    finding_count: int = 0,
) -> PublicationFailureViewV1:
    view = raw_free_publication_failure(
        attempt_id=attempt_id,
        error_code=error_code,
        retryable=retryable,
        analysis_state=analysis_state,  # type: ignore[arg-type]
        asset_count=asset_count,
        finding_count=finding_count,
    )
    if binding is None:
        return view
    manifest = replace(
        view.manifest,
        job_id=str(binding["job_id"]),
        owner_ref=str(binding["owner_ref"]),
        checkpoint_generation=str(binding["checkpoint_generation"]),
        analysis_revision=str(binding["analysis_revision"]),
        completeness_digest=str(binding["completeness_digest"]),
        redaction_profile_revision=str(binding["redaction_profile_revision"]),
        report_schema_revision=str(binding["report_schema_revision"]),
        requested_formats=tuple(str(item) for item in binding["requested_formats"]),
    )
    return PublicationFailureViewV1(manifest=manifest)


def _failure_result(
    *,
    attempt_id: str,
    error_code: PublicationFailureCode,
    retryable: bool,
    binding: dict[str, object] | None = None,
    attempt_store: _PublicationAttemptStore | None = None,
    report_id: str | None = None,
    analysis_state: str = "legacy_unknown",
    asset_count: int = 0,
    finding_count: int = 0,
) -> PublicationResumeResult:
    view = _bound_failure(
        attempt_id=attempt_id,
        error_code=error_code,
        retryable=retryable,
        binding=binding,
        analysis_state=analysis_state,
        asset_count=asset_count,
        finding_count=finding_count,
    )
    if attempt_store is not None and binding is not None:
        try:
            attempt_store.write(
                binding=binding,
                manifest=view.manifest,
                report_id=report_id,
                output_state="pending",
            )
        except Exception:
            attempt_store = None
    return PublicationResumeResult(
        report=None,
        publication=view,
        attempt_id=attempt_id,
        reused_canonical=False,
        _attempt_store=attempt_store,
        _binding=binding,
        _report_id=report_id,
    )


def _analysis_state(completeness: AnalysisCompleteness) -> str:
    value = getattr(completeness.status, "value", completeness.status)
    return value if value in {"complete", "partial", "failed", "cancelled"} else "legacy_unknown"


def _binding_for(
    *,
    checkpoint: PipelineCheckpoint,
    generation: CheckpointStorageGeneration,
    attempt_store: _PublicationAttemptStore,
    job_id: str,
    principal_id: str,
    requested_format: str,
) -> tuple[dict[str, object], object | None, AnalysisCompleteness, list[str]]:
    terminal = checkpoint.terminal_analysis_snapshot
    if terminal is not None:
        revision = terminal.analysis_revision
        if not isinstance(revision, str) or not _HEX_SHA256_RE.fullmatch(revision):
            raise PublicationAttemptError("terminal analysis revision is invalid")
        completeness = terminal.completeness.model_copy(deep=True)
        asset_hashes = list(terminal.asset_hashes)
    else:
        # Explicit compatibility adapter: the exact authenticated generation is the authority.
        # The historical resume signature is never copied into a public manifest.
        revision = attempt_store.token(
            "legacy-analysis-revision",
            _LEGACY_ADAPTER_REVISION,
            checkpoint.schema_version,
            checkpoint.stage,
            generation.token,
        )
        completeness = checkpoint.completeness.model_copy(deep=True)
        asset_hashes = list(checkpoint.asset_hashes)

    completeness_digest = attempt_store.token(
        "analysis-completeness",
        completeness.model_dump(mode="json"),
    )
    binding: dict[str, object] = {
        "job_id": job_id,
        "owner_ref": attempt_store.token("owner", principal_id, job_id),
        "checkpoint_generation": generation.token,
        "analysis_revision": revision,
        "completeness_digest": completeness_digest,
        "redaction_profile_revision": _REDACTION_PROFILE_REVISION,
        "report_schema_revision": _REPORT_SCHEMA_REVISION,
        "requested_formats": [requested_format],
    }
    return binding, terminal, completeness, asset_hashes


async def _load_asset_metadata(job_root: Path, asset_hashes: list[str]) -> list[JSAsset]:
    if not asset_hashes:
        return []
    artifacts_path = job_root / "artifacts"
    if not artifacts_path.is_dir():
        raise PublicationAttemptError("checkpoint artifact metadata is unavailable")
    store = ArtifactStore(artifacts_path)
    assets: list[JSAsset] = []
    for content_hash in asset_hashes:
        asset = await store.get_asset_meta(content_hash)
        if asset is None or asset.content_hash != content_hash:
            raise PublicationAttemptError("checkpoint artifact metadata is unavailable")
        assets.append(asset)
    return assets


def _legacy_report(
    checkpoint: PipelineCheckpoint,
    *,
    assets: list[JSAsset],
) -> Report:
    completeness = checkpoint.completeness.model_copy(deep=True)
    completeness.status = CompletenessStatus.PARTIAL
    if not any(issue.code == "publication_resume_legacy_checkpoint" for issue in completeness.issues):
        completeness.issues.append(
            CompletenessIssue(
                code="publication_resume_legacy_checkpoint",
                stage="publication",
                message="Historical checkpoint lacks post-classification publication state.",
                retryable=False,
                affected_count=len(checkpoint.findings),
                details={"adapter_revision": _LEGACY_ADAPTER_REVISION},
            )
        )
    return Report(
        job_id=checkpoint.job_id,
        created_at=checkpoint.created_at,
        completed_at=checkpoint.created_at,
        duration_seconds=0.0,
        seed_urls=list(checkpoint.seed_urls),
        config={
            "publication_resume_compatibility": {
                "adapter_revision": _LEGACY_ADAPTER_REVISION,
                "source_schema_version": checkpoint.schema_version,
                "source_stage": checkpoint.stage,
            }
        },
        assets=assets,
        findings=[finding.model_copy(deep=True) for finding in checkpoint.findings],
        correlations=[],
        clusters=[],
        warnings=["Historical checkpoint published through the partial compatibility adapter."],
        completeness=completeness,
    )


async def resume_publication_only(
    *,
    cache_dir: Path,
    job_id: str,
    principal_id: str,
    requested_format: Literal["html", "json", "sarif"],
    allow_partial_analysis: bool = False,
    attempt_id: str | None = None,
    resume_attempt: bool = False,
) -> PublicationResumeResult:
    """Publish from an authenticated checkpoint without invoking any live pipeline stage."""
    if requested_format not in {"html", "json", "sarif"}:
        raise ValueError("unsupported publication format")
    if resume_attempt and attempt_id is None:
        raise ValueError("--resume-attempt requires --attempt-id")
    selected_attempt = attempt_id or str(uuid.uuid4())
    try:
        validate_portable_component(selected_attempt, label="attempt_id")
        validate_portable_component(job_id, label="job_id")
    except ValueError:
        return _failure_result(
            attempt_id="unavailable",
            error_code=PublicationFailureCode.CHECKPOINT_UNAVAILABLE,
            retryable=False,
        )

    repository = JobRepository(cache_dir)
    try:
        checkpoint_snapshot = await repository.get_checkpoint_snapshot(job_id, principal_id)
    except (FileNotFoundError, JobAccessError):
        return _failure_result(
            attempt_id=selected_attempt,
            error_code=PublicationFailureCode.CHECKPOINT_UNAVAILABLE,
            retryable=False,
        )
    except Exception:
        return _failure_result(
            attempt_id=selected_attempt,
            error_code=PublicationFailureCode.CHECKPOINT_INTEGRITY,
            retryable=False,
        )
    if checkpoint_snapshot is None:
        return _failure_result(
            attempt_id=selected_attempt,
            error_code=PublicationFailureCode.CHECKPOINT_UNAVAILABLE,
            retryable=False,
        )
    checkpoint, generation = checkpoint_snapshot

    try:
        job_root = repository.assert_access(job_id, principal_id)
        attempt_store = _PublicationAttemptStore(job_root, selected_attempt)
        binding, terminal, completeness, asset_hashes = _binding_for(
            checkpoint=checkpoint,
            generation=generation,
            attempt_store=attempt_store,
            job_id=job_id,
            principal_id=principal_id,
            requested_format=requested_format,
        )
        analysis_state = _analysis_state(completeness)
        asset_count = len(asset_hashes)
        finding_count = (
            len(terminal.findings) if terminal is not None else len(checkpoint.findings)
        )
        report_id = "publication-" + attempt_store.token(
            "report-id", selected_attempt, binding
        )[:32]
        previous_attempt = attempt_store.initialize(
            binding=binding,
            planning_manifest=_planning_manifest(
                attempt_id=selected_attempt,
                binding=binding,
                analysis_state=analysis_state,
                asset_count=asset_count,
                finding_count=finding_count,
            ),
            report_id=report_id,
            resume=resume_attempt,
        )
    except PublicationAttemptError:
        return _failure_result(
            attempt_id=selected_attempt,
            error_code=PublicationFailureCode.PUBLICATION_BINDING_MISMATCH,
            retryable=False,
        )
    except Exception:
        return _failure_result(
            attempt_id=selected_attempt,
            error_code=PublicationFailureCode.CHECKPOINT_INTEGRITY,
            retryable=False,
        )

    if terminal is None and not allow_partial_analysis:
        return _failure_result(
            attempt_id=selected_attempt,
            error_code=PublicationFailureCode.CHECKPOINT_NOT_TERMINAL,
            retryable=False,
            binding=binding,
            attempt_store=attempt_store,
            report_id=report_id,
            analysis_state=analysis_state,
            asset_count=asset_count,
            finding_count=finding_count,
        )
    if completeness.status is not CompletenessStatus.COMPLETE and not allow_partial_analysis:
        return _failure_result(
            attempt_id=selected_attempt,
            error_code=PublicationFailureCode.CHECKPOINT_NOT_TERMINAL,
            retryable=False,
            binding=binding,
            attempt_store=attempt_store,
            report_id=report_id,
            analysis_state=analysis_state,
            asset_count=asset_count,
            finding_count=finding_count,
        )

    # Crash recovery/idempotency: an authenticated exact report with the same closed binding wins.
    if previous_attempt is not None:
        try:
            existing_snapshot = await repository.get_report_snapshot(
                job_id,
                principal_id,
                report_id,
            )
            generation_matches = await repository.checkpoint_generation_matches(
                job_id,
                principal_id,
                generation,
            )
        except Exception:
            existing_snapshot = None
            generation_matches = False
        if not generation_matches:
            return _failure_result(
                attempt_id=selected_attempt,
                error_code=PublicationFailureCode.CHECKPOINT_INTEGRITY,
                retryable=True,
                binding=binding,
                attempt_store=attempt_store,
                report_id=report_id,
                analysis_state=analysis_state,
                asset_count=asset_count,
                finding_count=finding_count,
            )
        if existing_snapshot is not None:
            existing, _report_generation = existing_snapshot
            marker = existing.config.get(_REPORT_BINDING_FIELD)
            if marker == {"attempt_id": selected_attempt, "binding": binding}:
                bind_publication_attempt(
                    existing,
                    attempt_id=selected_attempt,
                    job_id=job_id,
                    owner_ref=str(binding["owner_ref"]),
                    checkpoint_generation=str(binding["checkpoint_generation"]),
                    analysis_revision=str(binding["analysis_revision"]),
                    completeness_digest=str(binding["completeness_digest"]),
                    redaction_profile_revision=str(binding["redaction_profile_revision"]),
                    report_schema_revision=str(binding["report_schema_revision"]),
                    requested_formats=tuple(str(item) for item in binding["requested_formats"]),
                )
                publication = complete_sanitized_publication(existing, existing)
                attempt_store.write(
                    binding=binding,
                    manifest=publication.manifest,
                    report_id=report_id,
                    output_state=str(previous_attempt.get("output_state", "pending")),
                )
                return PublicationResumeResult(
                    report=existing,
                    publication=publication,
                    attempt_id=selected_attempt,
                    reused_canonical=True,
                    _attempt_store=attempt_store,
                    _binding=binding,
                    _report_id=report_id,
                )
            return _failure_result(
                attempt_id=selected_attempt,
                error_code=PublicationFailureCode.PUBLICATION_BINDING_MISMATCH,
                retryable=False,
                binding=binding,
                attempt_store=attempt_store,
                report_id=report_id,
                analysis_state=analysis_state,
                asset_count=asset_count,
                finding_count=finding_count,
            )

    try:
        assets = await _load_asset_metadata(job_root, asset_hashes)
        report = terminal.build_report(assets) if terminal is not None else _legacy_report(
            checkpoint,
            assets=assets,
        )
        if report.job_id != job_id:
            raise PublicationAttemptError("terminal report job identity does not match")
        report.id = report_id
        report.config[_REPORT_BINDING_FIELD] = {
            "attempt_id": selected_attempt,
            "binding": binding,
        }
        finalize_report(report)
        report.compute_summary()
        attempt = bind_publication_attempt(
            report,
            attempt_id=selected_attempt,
            job_id=job_id,
            owner_ref=str(binding["owner_ref"]),
            checkpoint_generation=str(binding["checkpoint_generation"]),
            analysis_revision=str(binding["analysis_revision"]),
            completeness_digest=str(binding["completeness_digest"]),
            redaction_profile_revision=str(binding["redaction_profile_revision"]),
            report_schema_revision=str(binding["report_schema_revision"]),
            requested_formats=tuple(str(item) for item in binding["requested_formats"]),
        )
        attempt_store.write(
            binding=binding,
            manifest=attempt,
            report_id=report_id,
            output_state="pending",
        )
        if not await repository.checkpoint_generation_matches(
            job_id,
            principal_id,
            generation,
        ):
            raise PublicationAttemptError("checkpoint generation changed before commit")

        async def verify_precommit_generation() -> None:
            if not await repository.checkpoint_generation_matches(
                job_id,
                principal_id,
                generation,
            ):
                raise PublicationAttemptError("checkpoint generation changed before commit")

        await FindingStore(job_root).store_report(
            report,
            precommit_check=verify_precommit_generation,
        )
    except Exception:
        if "report" in locals():
            publication = publication_result_for(report)
            if publication is not None:
                attempt_store.write(
                    binding=binding,
                    manifest=publication.manifest,
                    report_id=report_id,
                    output_state="pending",
                )
                return PublicationResumeResult(
                    report=report,
                    publication=publication,
                    attempt_id=selected_attempt,
                    reused_canonical=False,
                    _attempt_store=attempt_store,
                    _binding=binding,
                    _report_id=report_id,
                )
        return _failure_result(
            attempt_id=selected_attempt,
            error_code=PublicationFailureCode.REPORT_PERSISTENCE_FAILED,
            retryable=True,
            binding=binding,
            attempt_store=attempt_store,
            report_id=report_id,
            analysis_state=analysis_state,
            asset_count=asset_count,
            finding_count=finding_count,
        )

    publication = publication_result_for(report)
    if not isinstance(publication, SanitizedReportSnapshotV1):
        return _failure_result(
            attempt_id=selected_attempt,
            error_code=PublicationFailureCode.REPORT_PERSISTENCE_FAILED,
            retryable=True,
            binding=binding,
            attempt_store=attempt_store,
            report_id=report_id,
            analysis_state=analysis_state,
            asset_count=asset_count,
            finding_count=finding_count,
        )
    attempt_store.write(
        binding=binding,
        manifest=publication.manifest,
        report_id=report_id,
        output_state="pending",
    )
    return PublicationResumeResult(
        report=report,
        publication=publication,
        attempt_id=selected_attempt,
        reused_canonical=False,
        _attempt_store=attempt_store,
        _binding=binding,
        _report_id=report_id,
    )


__all__ = ["PublicationResumeResult", "resume_publication_only"]
