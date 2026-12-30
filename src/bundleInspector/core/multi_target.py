"""Run a multi-target scan: one sub-job per target, then one merged report (F01 §8, §10).

Each runnable target of a :class:`~bundleInspector.core.targets.TargetPlan` runs through the
unchanged single-target pipeline (``BundleInspector.scan``) as its own job,
``"<parent job id>--<target id>"``, with:

* the user's ``--scope`` patterns only (the sub-job adds its own seed domains, F01 §8.2);
* ``crawler.excluded_page_hosts`` set to the other targets' page hosts, so its link crawl never
  walks into another target (scripts still load from anywhere, F01 §8.3);
* the run's ``auth.per_origin`` plus the target's own credentials for its origins (F01 §8.4);
* one process-wide rate limiter shared with every other sub-job (F01 §8.6).

A target's failure is recorded as that target's outcome and never stops the others. The parent
job holds ``multi_target_manifest.json`` (per-target status and configuration signature, used by
``--resume``) and the merged report, stored with its asset bodies and a terminal-analysis
checkpoint so ``render`` and ``publish`` work on the parent job as on any other.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import uuid
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from time import perf_counter
from typing import TYPE_CHECKING, Any, Final, Literal, cast

import structlog

from bundleInspector.config import Config
from bundleInspector.core.execution_policy import concurrent_scans
from bundleInspector.core.orchestrator import BundleInspector
from bundleInspector.core.rate_limiter import AdaptiveRateLimiter
from bundleInspector.core.report_finalizer import mark_report_presentation_only
from bundleInspector.core.report_merge import (
    COLLECTION_FAILED_REASON,
    PageUrlFallback,
    SubJobOutcome,
    merge_reports,
    report_target_status,
)
from bundleInspector.core.request_urls import absolutize_from_target_pages
from bundleInspector.core.resume_policy import build_remote_resume_signature
from bundleInspector.core.targets import (
    TargetPlan,
    TargetSpec,
    TargetStatus,
    target_auth_per_origin,
)
from bundleInspector.core.terminal_analysis import capture_terminal_analysis
from bundleInspector.reporter.journal_command import JournalCommandReport, journal_command_output
from bundleInspector.storage.artifact_store import ArtifactStore, ExistingArtifactReader
from bundleInspector.storage.atomic import (
    AtomicCommitError,
    UnsafePathError,
    atomic_read_bytes_bounded,
    atomic_write_text,
)
from bundleInspector.storage.finding_store import FindingStore, store_finding_copies
from bundleInspector.storage.identifiers import PORTABLE_COMPONENT_MAX_LENGTH, is_portable_component
from bundleInspector.storage.job_repository import JobRepository
from bundleInspector.storage.models import JSAsset, PipelineCheckpoint, Report

if TYPE_CHECKING:
    from bundleInspector.core.server_info.probes.plan import ServerProbeCache

logger = structlog.get_logger()

MANIFEST_NAME: Final = "multi_target_manifest.json"
MANIFEST_VERSION: Final = 1
MAX_MANIFEST_BYTES: Final = 16 * 1024 * 1024
MAX_TARGET_CONCURRENCY: Final = 8
SUB_JOB_SEPARATOR: Final = "--"
# A sub-job id is "<parent>--t-<12 hex>", and every job id is at most 128 characters.
MAX_PARENT_JOB_ID_CHARS: Final = PORTABLE_COMPONENT_MAX_LENGTH - len(SUB_JOB_SEPARATOR) - 14
SUB_JOB_FAILED_REASON: Final = "sub_job_failed"

ManifestState = Literal["running", "partial", "complete"]
InspectorFactory = Callable[[Config, TargetSpec], BundleInspector]
TargetCallback = Callable[[TargetSpec], None]
TargetOutcomeCallback = Callable[[TargetSpec, SubJobOutcome], None]


def sub_job_id(parent_job_id: str, target_id: str) -> str:
    """The job id of one target's sub-job."""
    return f"{parent_job_id}{SUB_JOB_SEPARATOR}{target_id}"


def validate_parent_job_id(job_id: str) -> str:
    """Return ``job_id`` when it can prefix every sub-job id, else raise ``ValueError``."""
    if not is_portable_component(job_id) or len(job_id) > MAX_PARENT_JOB_ID_CHARS:
        raise ValueError(
            "a multi-target job id must be a lowercase portable identifier of at most "
            f"{MAX_PARENT_JOB_ID_CHARS} characters (each target's sub-job id appends "
            "'--t-<12 hex>')"
        )
    return job_id


def sub_job_config(parent: Config, plan: TargetPlan, spec: TargetSpec, *, parent_job_id: str) -> Config:
    """The configuration one target's sub-job runs with (F01 §8.2–8.4)."""
    config = parent.model_copy(deep=True)
    config.job_id = sub_job_id(parent_job_id, spec.id)
    config.crawler.excluded_page_hosts = plan.excluded_page_hosts(spec)
    own = target_auth_per_origin(spec)
    if own:
        config.auth.per_origin = {**config.auth.per_origin, **own}
    return config


def sub_job_entry_urls(spec: TargetSpec) -> list[str]:
    """A target's entries in the order its sub-job receives them (F01 §10).

    Sorted, so reordering a target's entries in the input still resumes the same sub-job: the
    sub-job's own resume requires the same seed list.
    """
    return sorted(dict.fromkeys(spec.entry_urls))


def config_signature(config: Config, spec: TargetSpec) -> str:
    """What a sub-job's stored state is valid for: its resume signature and its entries."""
    payload = json.dumps(
        [build_remote_resume_signature(config), sub_job_entry_urls(spec)],
        separators=(",", ":"), ensure_ascii=True,
    )
    return "sha256:" + hashlib.sha256(payload.encode("ascii")).hexdigest()


@dataclass
class ManifestEntry:
    id: str
    key: str
    sub_job_id: str
    status: TargetStatus | Literal["pending"]
    config_signature: str

    def to_dict(self) -> dict[str, str]:
        return {
            "id": self.id,
            "key": self.key,
            "sub_job_id": self.sub_job_id,
            "status": self.status,
            "config_signature": self.config_signature,
        }


_ENTRY_STATUSES: Final = frozenset({"pending", "complete", "partial", "failed", "blocked"})


@dataclass
class TargetManifest:
    """The parent job's record of its targets' sub-jobs (F01 §10)."""

    parent_job_id: str
    status: ManifestState = "running"
    entries: dict[str, ManifestEntry] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "version": MANIFEST_VERSION,
            "parent_job_id": self.parent_job_id,
            "status": self.status,
            "targets": [entry.to_dict() for entry in self.entries.values()],
        }

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), indent=2, ensure_ascii=True) + "\n"

    @classmethod
    def load(cls, path: Path, parent_job_id: str) -> TargetManifest | None:
        """The stored manifest of ``parent_job_id``, or ``None`` when absent or not valid."""
        try:
            data = json.loads(atomic_read_bytes_bounded(
                path, max_bytes=MAX_MANIFEST_BYTES, existing_only=True,
            ).decode("utf-8"))
        except FileNotFoundError:
            return None
        except (OSError, ValueError, UnicodeDecodeError) as error:
            logger.warning("multi_target_manifest_unreadable", error=type(error).__name__)
            return None
        if (
            not isinstance(data, dict)
            or data.get("version") != MANIFEST_VERSION
            or data.get("parent_job_id") != parent_job_id
            or data.get("status") not in ("running", "partial", "complete")
            or not isinstance(data.get("targets"), list)
        ):
            logger.warning("multi_target_manifest_invalid")
            return None
        entries: dict[str, ManifestEntry] = {}
        for item in data["targets"]:
            if (
                not isinstance(item, dict)
                or set(item) != {"id", "key", "sub_job_id", "status", "config_signature"}
                or not all(isinstance(value, str) for value in item.values())
                or item["status"] not in _ENTRY_STATUSES
            ):
                logger.warning("multi_target_manifest_invalid")
                return None
            entries[item["id"]] = ManifestEntry(
                id=item["id"],
                key=item["key"],
                sub_job_id=item["sub_job_id"],
                status=cast(TargetStatus | Literal["pending"], item["status"]),
                config_signature=item["config_signature"],
            )
        return cls(
            parent_job_id=parent_job_id, status=cast(ManifestState, data["status"]), entries=entries,
        )


class MultiTargetRunner:
    """Run every runnable target of ``plan`` as a sub-job and return the merged report.

    ``config`` is the run's configuration; its scope holds only the user's patterns and its
    ``job_id`` (when set) names the parent job. ``inspector_factory`` builds each sub-job's
    ``BundleInspector`` (the CLI attaches its label-prefixed progress callbacks there).
    """

    def __init__(
        self,
        plan: TargetPlan,
        config: Config,
        *,
        concurrency: int = 1,
        inspector_factory: InspectorFactory | None = None,
        on_target_start: TargetCallback | None = None,
        on_target_complete: TargetOutcomeCallback | None = None,
        page_url_fallback: PageUrlFallback | None = None,
    ) -> None:
        if type(concurrency) is not int or not 1 <= concurrency <= MAX_TARGET_CONCURRENCY:
            raise ValueError(f"target concurrency must be 1..{MAX_TARGET_CONCURRENCY}")
        if not plan.runnable:
            raise ValueError("a multi-target scan needs at least one valid target")
        self.plan = plan
        self.config = config
        self.concurrency = concurrency
        self.parent_job_id = validate_parent_job_id(config.job_id or str(uuid.uuid4()))
        self._inspector_factory = inspector_factory or (lambda sub_config, _spec: BundleInspector(sub_config))
        self._on_target_start = on_target_start
        self._on_target_complete = on_target_complete
        # F02 §13.2: an asset with no recorded page resolves in its targets' final URLs.
        self._page_url_fallback = (
            page_url_fallback if page_url_fallback is not None else absolutize_from_target_pages
        )
        self._manifest_lock = asyncio.Lock()

    async def run(self) -> Report:
        started_at = datetime.now(timezone.utc)
        repository = JobRepository(self.config.cache_dir)
        job_root, owned = repository.prepare_job(
            self.parent_job_id, "local", create=True, allow_legacy=True,
        )
        if job_root is None:
            raise ValueError("multi-target job storage is unavailable")
        manifest_path = job_root / MANIFEST_NAME
        previous = (
            await asyncio.to_thread(TargetManifest.load, manifest_path, self.parent_job_id)
            if self.config.resume else None
        )
        configs = {
            spec.id: sub_job_config(self.config, self.plan, spec, parent_job_id=self.parent_job_id)
            for spec in self.plan.runnable
        }
        manifest = TargetManifest(self.parent_job_id)
        for spec in self.plan.targets:
            sub_config = configs.get(spec.id)
            manifest.entries[spec.id] = ManifestEntry(
                id=spec.id,
                key=spec.key,
                sub_job_id=sub_job_id(self.parent_job_id, spec.id),
                status="blocked" if spec.blocked else "pending",
                config_signature=config_signature(sub_config, spec) if sub_config else "",
            )
        await self._write_manifest(manifest, manifest_path)

        limiter = AdaptiveRateLimiter(
            base_interval=self.config.crawler.rate_limit,
            max_concurrent=self.config.crawler.max_concurrent,
            per_domain=True,
        )
        probe_cache = None
        if self.config.server_info.enabled and self.config.server_info.probes:
            from bundleInspector.core.server_info.probes.plan import ServerProbeCache

            probe_cache = ServerProbeCache()  # an origin several targets have in common is probed once
        semaphore = asyncio.Semaphore(self.concurrency)
        outcomes: dict[str, SubJobOutcome] = {}

        async def run_one(spec: TargetSpec) -> None:
            async with semaphore:
                entry = manifest.entries[spec.id]
                prior = previous.entries.get(spec.id) if previous is not None else None
                resume = _resumes(prior, entry)
                outcome = await self._run_target(spec, configs[spec.id], limiter, probe_cache, resume=resume)
                outcomes[spec.id] = outcome
                entry.status = outcome.status
                await self._write_manifest(manifest, manifest_path)

        try:
            with concurrent_scans(min(self.concurrency, len(self.plan.runnable))):
                await asyncio.gather(*(run_one(spec) for spec in self.plan.runnable))
        except BaseException:
            # Interrupted (Ctrl+C) or a storage-integrity failure: every sub-job keeps its own
            # checkpoint, and the manifest records which targets finished for `--resume`.
            manifest.status = "partial"
            await self._write_manifest(manifest, manifest_path)
            raise
        report = merge_reports(
            self.plan,
            outcomes,
            job_id=self.parent_job_id,
            config=self.config.to_report_dict(),
            concurrency=self.concurrency,
            started_at=started_at,
            page_url_fallback=self._page_url_fallback,
        )
        await self._persist(report, repository, job_root, owned=owned)
        manifest.status = "complete"
        await self._write_manifest(manifest, manifest_path)
        return report

    async def _write_manifest(self, manifest: TargetManifest, path: Path) -> None:
        # The state is captured now and writes run in call order, so a slower earlier write
        # never replaces a later state.
        payload = manifest.to_json()
        async with self._manifest_lock:
            await asyncio.to_thread(atomic_write_text, path, payload)

    async def _run_target(
        self,
        spec: TargetSpec,
        sub_config: Config,
        limiter: AdaptiveRateLimiter,
        probe_cache: ServerProbeCache | None,
        *,
        resume: bool,
    ) -> SubJobOutcome:
        if self._on_target_start is not None:
            self._on_target_start(spec)
        job_id = sub_job_id(self.parent_job_id, spec.id)
        sub_config.resume = resume
        started_at = datetime.now(timezone.utc)
        clock = perf_counter()
        try:
            inspector = self._inspector_factory(sub_config, spec)
            # The merge needs every sub-job's findings as one native list.
            with journal_command_output(False):
                entry_urls = sub_job_entry_urls(spec)
                result = await (
                    inspector.scan(entry_urls, rate_limiter=limiter) if probe_cache is None
                    else inspector.scan(entry_urls, rate_limiter=limiter, server_probe_cache=probe_cache))
            report = result.materialize() if isinstance(result, JournalCommandReport) else result
        except (AtomicCommitError, UnsafePathError):
            # The job store's integrity contract: never continue past it.
            raise
        except Exception as error:
            logger.warning(
                "multi_target_sub_job_failed", target_id=spec.id, error=type(error).__name__,
            )
            outcome = SubJobOutcome(
                status="failed",
                sub_job_id=job_id,
                status_reason=f"{SUB_JOB_FAILED_REASON}:{type(error).__name__}",
                started_at=started_at,
                completed_at=datetime.now(timezone.utc),
                duration_seconds=perf_counter() - clock,
            )
        else:
            status = report_target_status(report)
            outcome = SubJobOutcome(
                status=status,
                report=report,
                sub_job_id=job_id,
                status_reason=COLLECTION_FAILED_REASON if status == "failed" else None,
                started_at=started_at,
                completed_at=datetime.now(timezone.utc),
                duration_seconds=perf_counter() - clock,
            )
        if self._on_target_complete is not None:
            self._on_target_complete(spec, outcome)
        return outcome

    # -- parent job persistence ------------------------------------------------------------------

    async def _persist(
        self, report: Report, repository: JobRepository, job_root: Path, *, owned: bool,
    ) -> None:
        """Store the merged report as the parent job's report (F01 §9.7).

        As for a single-target job: a terminal-analysis checkpoint (with every asset body in the
        parent's artifact store) first, then the findings and the report. A report whose terminal
        checkpoint cannot be stored is not stored either and is marked presentation-only, exactly
        as the single-target pipeline discloses it.
        """
        performance = self.config.performance
        isolated = performance.execution == "isolated"
        artifacts = ArtifactStore(job_root / "artifacts")
        finding_store = FindingStore(
            job_root,
            stream_reports=isolated,
            **({"report_package_max_bytes": performance.report_package_quota_mib * 1024 * 1024}
               if isolated and performance.report_package_enabled else {}),
        )
        try:
            bodies_stored = await self._store_bodies(report, repository, artifacts)
            if not bodies_stored:
                raise ValueError("a merged asset body is unavailable in every sub-job")
            terminal = capture_terminal_analysis(report)
            await finding_store.store_checkpoint(PipelineCheckpoint(
                schema_version=2,
                job_id=self.parent_job_id,
                seed_urls=list(report.seed_urls),
                stage="analyze",
                asset_hashes=list(dict.fromkeys(
                    asset.content_hash for asset in report.assets if asset.content_hash
                )),
                findings=list(terminal.findings),
                completeness=terminal.completeness.model_copy(deep=True),
                terminal_analysis_snapshot=terminal,
            ))
        except (AtomicCommitError, UnsafePathError):
            raise
        except Exception as error:
            logger.warning("multi_target_checkpoint_unstored", error=type(error).__name__)
            mark_report_presentation_only(report, reason="persistence_failed")
            return
        if not owned:
            mark_report_presentation_only(report, reason="mcp_publication_unavailable")
        try:
            for start in range(0, len(report.findings), _FINDING_BATCH):
                for _finding, failure in await store_finding_copies(
                    finding_store, report.findings[start : start + _FINDING_BATCH],
                ):
                    raise failure
            await finding_store.store_report(report)
        except (AtomicCommitError, UnsafePathError):
            raise
        except Exception as error:
            logger.warning("multi_target_report_unstored", error=type(error).__name__)
            if owned:
                mark_report_presentation_only(report, reason="persistence_failed")

    async def _store_bodies(
        self, report: Report, repository: JobRepository, artifacts: ArtifactStore,
    ) -> bool:
        """Put every asset body into the parent's artifact store; ``False`` if one is missing.

        A body missing from the merged report (a sub-job resumed from its stored report) is read
        from the artifact store of a sub-job that loaded the asset, and kept on the asset so the
        command's output shows it like any other.
        """
        readers: dict[str, ExistingArtifactReader | None] = {}
        complete = True
        for asset in report.assets:
            source_hash = asset.normalized_hash or asset.content_hash
            body: bytes | None = asset.content
            if not body or hashlib.sha256(body).hexdigest() != source_hash:
                body = await self._sub_job_body(asset, source_hash, repository, readers)
            if body is None:
                complete = False
                continue
            await artifacts.store_js(body, asset.url)
            asset.content = body
        return complete

    async def _sub_job_body(
        self,
        asset: JSAsset,
        source_hash: str,
        repository: JobRepository,
        readers: dict[str, ExistingArtifactReader | None],
    ) -> bytes | None:
        for target_id in asset.target_ids:
            job_id = sub_job_id(self.parent_job_id, target_id)
            if job_id not in readers:
                readers[job_id] = await asyncio.to_thread(_existing_reader, repository, job_id)
            reader = readers[job_id]
            if reader is None:
                continue
            body = await reader.get_js_exact(source_hash, asset.size)
            if body is not None and hashlib.sha256(body).hexdigest() == source_hash:
                return body
        return None


_FINDING_BATCH: Final = 16


def _resumes(prior: ManifestEntry | None, entry: ManifestEntry) -> bool:
    """Whether a target's sub-job runs with ``--resume`` (F01 §10).

    Only for the configuration and entries the previous run recorded; a new or changed target
    starts afresh. The sub-job's own unchanged resume path then decides what is reused: a stored
    report only when it is complete (``report_matches_resume_signature``), otherwise its
    checkpoint, from which the stages that did not finish run again.
    """
    return prior is not None and prior.config_signature == entry.config_signature


def _existing_reader(repository: JobRepository, job_id: str) -> ExistingArtifactReader | None:
    try:
        job_root, _owned = repository.prepare_job(job_id, "local", create=False, allow_legacy=True)
        if job_root is None:
            return None
        return ExistingArtifactReader(job_root / "artifacts", storage_root=repository.base_path)
    except (AtomicCommitError, UnsafePathError):
        raise
    except (OSError, ValueError) as error:
        logger.warning("multi_target_sub_job_artifacts_unavailable", error=type(error).__name__)
        return None


__all__ = [
    "MANIFEST_NAME",
    "MAX_PARENT_JOB_ID_CHARS",
    "MAX_TARGET_CONCURRENCY",
    "ManifestEntry",
    "MultiTargetRunner",
    "TargetManifest",
    "config_signature",
    "sub_job_config",
    "sub_job_entry_urls",
    "sub_job_id",
    "validate_parent_job_id",
]
