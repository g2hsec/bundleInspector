"""Read one authenticated committed report for a separate presentation retry.

This boundary does not recover a checkpoint, rerun analysis, refresh report
annotations, or provision storage metadata. It retains the exact authenticated
payload's identities and completeness, including older presentation markers.
"""

from __future__ import annotations

import asyncio
import errno
import os
import stat
from dataclasses import dataclass, field
from pathlib import Path

from bundleInspector.storage.atomic import UnsafePathError, _lock_path, safe_regular_file_stat
from bundleInspector.storage.finding_store import (
    MAX_STORED_REPORT_BYTES,
    materialize_report_snapshot,
    read_authenticated_report_snapshot,
    report_transaction_path,
)
from bundleInspector.storage.identifiers import is_reparse_path, validate_portable_component
from bundleInspector.storage.job_repository import JobAccessError, JobRepository
from bundleInspector.storage.models import Report
from bundleInspector.storage.source_redaction_authority import (
    decode_report_with_source_redaction_authority,
)


@dataclass(frozen=True, slots=True)
class StoredReportSnapshot:
    """A decoded report and revision from the same authenticated commit HEAD."""

    report: Report = field(repr=False)
    report_revision: str
    sequence: int


def _existing_cache_directory(cache_dir: Path) -> Path:
    """Validate an existing root before any create-capable repository constructor."""
    metadata = cache_dir.lstat()
    if is_reparse_path(cache_dir) or not stat.S_ISDIR(metadata.st_mode):
        raise UnsafePathError(
            errno.EINVAL, "cache directory must be an existing directory without links or junctions",
            str(cache_dir),
        )
    resolved = cache_dir.resolve(strict=True)
    current = resolved.lstat()
    if (
        is_reparse_path(cache_dir) or not stat.S_ISDIR(current.st_mode)
        or (metadata.st_dev, metadata.st_ino) != (current.st_dev, current.st_ino)
    ):
        raise UnsafePathError(errno.EINVAL, "cache directory changed during validation", str(cache_dir))
    return resolved


class _ExistingJobRepository(JobRepository):
    """Use native authorization without create-capable root initialization."""

    def __init__(self, base_path: Path):
        self.base_path = _existing_cache_directory(base_path)
        self._public_key_path = self.base_path / ".public-view-key"


def _existing_read_lock(path: Path) -> None:
    """Native writers provision lock shards; a presentation retry never does."""
    try:
        safe_regular_file_stat(_lock_path(path))
    except FileNotFoundError as exc:
        raise FileNotFoundError("stored report read-lock state is unavailable") from exc


def _authorized_job(
    repository: JobRepository, job_id: str, *, principal_id: str = "local",
) -> Path:
    # Preflight gives a specific missing-state error. The atomic existing-only
    # read also prevents reprovisioning if the lock disappears after this check.
    job_path = repository._job_path(job_id)
    if not job_path.is_dir():
        raise FileNotFoundError(f"job not found: {job_id}")
    owner_path = job_path / ".owner"
    repository._assert_plain_child(owner_path, parent=job_path, allow_missing=True)
    if not owner_path.is_file():
        raise JobAccessError("job ownership is unavailable")
    safe_regular_file_stat(owner_path)
    _existing_read_lock(owner_path)
    return repository.assert_access(job_id, principal_id, existing_only=True)


async def load_stored_report(
    cache_dir: Path,
    job_id: str,
    report_id: str | None = None,
    *,
    max_bytes: int = MAX_STORED_REPORT_BYTES,
) -> StoredReportSnapshot:
    """Load an exact/latest local-owned native commit without changing storage.

    Missing, unauthenticated, legacy, unsafe, or corrupt state fails closed.
    Native read locks must already exist. No public-view signing key is needed:
    the revision and sequence come directly from the pinned authenticated HEAD.
    A successful load does not imply that the persisted analysis was complete.
    ``max_bytes`` bounds the materialized payload (a package's authenticated
    logical size when the caller renders that package with the ordinary renderer).
    """
    validate_portable_component(job_id, label="job_id")
    if report_id is not None:
        validate_portable_component(report_id, label="report_id")
    repository = _ExistingJobRepository(cache_dir)
    job_path = _authorized_job(repository, job_id)
    reports_path = job_path / "reports"
    repository._assert_plain_child(reports_path, parent=job_path, allow_missing=True)
    if not reports_path.is_dir():
        raise FileNotFoundError("authenticated stored report is unavailable")
    _existing_read_lock(report_transaction_path(job_path))
    snapshot = await asyncio.to_thread(
        read_authenticated_report_snapshot,
        job_path,
        report_id,
        expected_job_id=job_id,
        existing_only=True,
    )
    if snapshot is None:
        raise FileNotFoundError("authenticated stored report is unavailable")
    parsed = decode_report_with_source_redaction_authority(
        materialize_report_snapshot(snapshot, job_path=job_path, max_bytes=max_bytes),
        report_head_key=snapshot.report_head_key,
        authenticated=True,
    )
    if (
        parsed.job_id != job_id or parsed.id != snapshot.head.report_id
        or snapshot.head.job_id != job_id
        or (report_id is not None and parsed.id != report_id)
    ):
        raise ValueError("stored report identity does not match its authenticated commit")
    # Authorization is checked again after the asynchronous read. Do not fetch
    # a second HEAD: the report, digest, and sequence must remain one snapshot.
    _authorized_job(repository, job_id)
    return StoredReportSnapshot(parsed, snapshot.head.content_sha256, snapshot.head.sequence)


def _within(path: Path, root: Path) -> bool:
    return path == root or root in path.parents


def validate_stored_output_target(cache_dir: Path, output_path: Path) -> Path:
    """Return an external resolved output path without creating directories.

    Check both lexical and resolved containment so an output cannot replace
    cache metadata through a directory alias or an outward link within the
    configured tree. Call again at the atomic writer's ``on_prepared`` boundary
    before replacing the destination; the writer retains its regular-file checks.
    """
    cache_root = _existing_cache_directory(cache_dir)
    configured_root = Path(os.path.abspath(cache_dir))
    candidate = Path(os.path.abspath(output_path))
    resolved = candidate.resolve(strict=False)
    if (
        _within(candidate, configured_root) or _within(candidate, cache_root)
        or _within(resolved, cache_root)
    ):
        raise ValueError("stored report output must be outside the configured cache directory")
    for path in (candidate, resolved):
        try:
            safe_regular_file_stat(path)
        except FileNotFoundError:
            pass
    return resolved
