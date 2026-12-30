"""
Finding storage.
"""

from __future__ import annotations

import asyncio
import errno
import hashlib
import hmac
import json
import os
from collections.abc import Callable, Mapping, Sequence
from contextlib import ExitStack, closing
from dataclasses import dataclass, field
from functools import partial
from pathlib import Path
from typing import TYPE_CHECKING, Literal, TypedDict, TypeGuard, TypeVar, cast

import structlog
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from bundleInspector.core.report_context import dashboard_join_references
from bundleInspector.reporter.redaction import (
    _REDACTION_PROFILE_FIELD,
    _REDACTION_PROFILE_VERSION,
    sanitize_finding_copy,
    snapshot_report_for_storage,
)
from bundleInspector.storage.atomic import (
    AtomicCommitError,
    AtomicFileTransaction,
    AtomicReadLimitError,
    UnsafePathError,
    atomic_file_transaction,
    atomic_publish_copy,
    atomic_read_bytes_bounded,
    atomic_read_text,
    atomic_write_bytes,
    atomic_write_text,
    ensure_safe_directory,
    load_or_create_key,
    safe_regular_file_stat,
)
from bundleInspector.storage.identifiers import (
    is_portable_component,
    validate_portable_component,
)
from bundleInspector.storage.models import (
    DashboardAnalysisJoinContext,
    DashboardFindingJoinContext,
    Finding,
    PipelineCheckpoint,
    Report,
    SourceRedactionAuthority,
    SourceRedactionAuthorityV2,
)
from bundleInspector.storage.report_encoding import (
    encode_json_with_limit,
    project_report_records,
    project_spooled_report_records,
)
from bundleInspector.storage.source_redaction_authority import (
    _prepare_owned_storage_authority,
    _prepare_spooled_storage_authority,
    _supports_owned_storage_preparation,
    decode_report_with_source_redaction_authority,
    prepare_sanitized_source_redaction_authority,
    sign_prepared_source_redaction_authority,
)
from bundleInspector.storage.staged_report_payload import (
    StagedPayloadSizeLimitError,
    StagedReportPayload,
)

if TYPE_CHECKING:
    from bundleInspector.reporter.prepared_snapshot import _Capture
    from bundleInspector.reporter.redaction import _FinalizedSpooledReport, _OwnedStorageSnapshot
    from bundleInspector.reporter.spooled_preparation import _StorageSpoolCapture
    from bundleInspector.storage.analysis_finding_journal import (
        AnalysisFindingAdmission,
        AnalysisFindingDegradation,
        AnalysisFindingDegradationLedger,
        AnalysisFindingJournal,
        JournalFindings,
    )
    from bundleInspector.storage.report_source_reader import ReportSourceReader
    from bundleInspector.storage.source_redaction_authority import (
        PreparedSourceRedactionAuthority,
        _PreparedSourceRedactionAuthorityV2,
    )

    _PreparedAuthority = PreparedSourceRedactionAuthority | _PreparedSourceRedactionAuthorityV2 | None


class _SourceReaderOptions(TypedDict, total=False):
    source_reader: ReportSourceReader


class _SpoolCaptureOptions(TypedDict, total=False):
    spool_capture: _StorageSpoolCapture


class _PrecommitOptions(TypedDict, total=False):
    precommit_check: Callable[[ReportCommitPlan], None]


class _RecordwiseOptions(TypedDict, total=False):
    recordwise_redaction: bool


_HandedOff = TypeVar("_HandedOff")


def _single_use(value: _HandedOff) -> Callable[[], _HandedOff]:
    """Return a getter that hands ``value`` out once and keeps no reference afterwards."""
    holder = [value]
    return holder.pop


logger = structlog.get_logger()

_CHECKPOINT_MAGIC = b"BICP1"
_CHECKPOINT_KEY_BYTES = 32
_CHECKPOINT_ENVELOPE_OVERHEAD = len(_CHECKPOINT_MAGIC) + 12 + 16
# Checkpoints contain bounded crawl frontiers, metadata, findings and occasionally authenticated
# browser-captured script bodies. 64 MiB covers normal configured state while preventing an
# unauthenticated cache file from forcing an unbounded pre-authentication allocation.
_MAX_CHECKPOINT_BYTES = 64 * 1024 * 1024

MAX_STORED_REPORT_BYTES = 64 * 1024 * 1024
MAX_REPORT_HEAD_BYTES = 4 * 1024
REPORT_HEAD_KEY_NAME = ".report-head-key"
REPORT_TRANSACTION_NAME = ".report-transaction-v1"
LATEST_REPORT_HEAD_NAME = ".latest-report-head"
REPORT_HEAD_PREFIX = ".report-head."
_REPORT_HEAD_KEY_BYTES = 32
MAX_REPORT_KEY_STATE_BYTES = 4 * 1024
MAX_REPORT_DIRECTORY_ENTRIES = 16_384
MAX_REPORT_DIRECTORY_ELIGIBLE_ENTRIES = 4096
MAX_PENDING_LEGACY_REPORTS = MAX_REPORT_DIRECTORY_ELIGIBLE_ENTRIES
MAX_PENDING_LEGACY_BYTES = MAX_STORED_REPORT_BYTES
MAX_PENDING_MANIFEST_CANONICAL_BYTES = 1024 * 1024
_REPORT_KEY_STATE_SCHEMA = "bundleinspector.report-key-state/v2"
_REPORT_KEY_STATE_DOMAIN = b"bundleinspector.report-key-state.v2\0"
_REPORT_STAGE_PREFIX = ".report-stage-"
_REPORT_STAGE_SUFFIX = ".payload"
_REPORT_HEAD_SCHEMA = "bundleinspector.report-head/v1"
_LATEST_REPORT_HEAD_SCHEMA = "bundleinspector.latest-report-head/v1"
_REPORT_HEAD_MAC_DOMAIN = b"bundleinspector.report-head.v1\0"
_LATEST_REPORT_HEAD_MAC_DOMAIN = b"bundleinspector.latest-report-head.v1\0"
_MAX_REPORT_SEQUENCE = (1 << 63) - 1
_HEX_DIGITS = frozenset("0123456789abcdef")
_ATOMIC_TEMP_TOKEN_CHARS = frozenset("abcdefghijklmnopqrstuvwxyz0123456789_")


class ReportHeadIntegrityError(ValueError):
    """Authenticated report commit state is missing, malformed, or inconsistent."""


class ReportSizeLimitError(ValueError):
    """A persisted report exceeds the fixed allocation and parsing ceiling."""

    def __init__(self, *, size_bytes: int, max_bytes: int) -> None:
        super().__init__(f"report exceeds the {max_bytes}-byte storage limit")
        self.size_bytes = size_bytes
        self.max_bytes = max_bytes


@dataclass(frozen=True, slots=True)
class ReportCommitHead:
    job_id: str
    report_id: str
    sequence: int
    commit_nonce: str
    size_bytes: int
    content_sha256: str
    authentication: str


@dataclass(frozen=True, slots=True)
class ReportCommitPlan:
    """Native lock-held precommit facts; the candidate is not yet committed.

    A pending key-state candidate is deliberately not a previous visible HEAD.
    Publication recovery uses this boundary to durably bind its prospective
    commit before any cleanup, repair, key-state, or report mutation occurs.
    """

    head: ReportCommitHead
    previous_head: ReportCommitHead | None
    existing_report: bool


@dataclass(frozen=True, slots=True)
class AuthenticatedReportSnapshot:
    head: ReportCommitHead
    payload: bytes
    report_head_key: bytes = field(repr=False)


@dataclass(frozen=True, slots=True)
class AuthenticatedDecodedReportSnapshot:
    """One decoded report bound to the exact authenticated commit that supplied its key."""

    head: ReportCommitHead
    report: Report = field(repr=False)
    report_head_key: bytes = field(repr=False)

    @property
    def report_revision(self) -> str:
        """Stable content revision authenticated by this exact commit HEAD."""

        return self.head.content_sha256

    @property
    def issuance_revision(self) -> int:
        """Monotonic identity-authority revision for this exact stored generation."""

        return self.head.sequence


@dataclass(frozen=True, slots=True)
class VisibleReportSnapshot:
    report_id: str
    payload: bytes
    head: ReportCommitHead | None = None
    report_head_key: bytes | None = field(default=None, repr=False)


def materialize_report_snapshot(
    snapshot: AuthenticatedReportSnapshot | VisibleReportSnapshot,
    *, job_path: Path, max_bytes: int = MAX_STORED_REPORT_BYTES,
) -> bytes:
    """Explicit bounded compatibility adapter for consumers requiring a Report.

    Raw snapshot readers return the exact HEAD payload, which can be a package
    manifest. A package is never interpreted without its authenticated HEAD and
    never falls back to an older single-file report after a validation failure.
    """
    from bundleInspector.storage.report_package import (
        is_report_package_payload,
        open_report_package_v2,
    )

    if type(max_bytes) is not int or max_bytes < 0:
        raise ValueError("report materialization limit must be a non-negative integer")
    if not is_report_package_payload(snapshot.payload):
        if len(snapshot.payload) > max_bytes:
            raise ReportSizeLimitError(size_bytes=len(snapshot.payload), max_bytes=max_bytes)
        return snapshot.payload
    head = snapshot.head
    if head is None or snapshot.report_head_key is None:
        raise ReportHeadIntegrityError("a report package requires an authenticated HEAD")
    package = open_report_package_v2(
        snapshot.payload, job_path=job_path, job_id=head.job_id, report_id=head.report_id,
        sequence=head.sequence, commit_nonce=head.commit_nonce,
    )
    return package.reconstruct_payload(max_bytes=max_bytes)


@dataclass(frozen=True, slots=True)
class _PendingReportPackage:
    projection: dict = field(repr=False)
    logical_size_bytes: int


def _validate_existing_package(
    payload: bytes | StagedReportPayload, *, job_path: Path, head: ReportCommitHead,
) -> None:
    """Check an active package without materializing an ordinary report payload."""
    from bundleInspector.storage.report_package import (
        MAX_REPORT_MANIFEST_BYTES,
        ReportPackageIntegrityError,
        is_report_package_payload,
        open_report_package_v2,
    )

    if type(payload) is StagedReportPayload:
        with closing(payload.iter_bytes()) as chunks:
            first = next(chunks, b"")
            if not is_report_package_payload(first):
                return
            if payload.size_bytes > MAX_REPORT_MANIFEST_BYTES:
                raise ReportPackageIntegrityError("report package manifest exceeds its limit")
            descriptor = first + b"".join(chunks)
    else:
        descriptor = cast(bytes, payload)
        if not is_report_package_payload(descriptor):
            return
    package = open_report_package_v2(
        descriptor, job_path=job_path, job_id=head.job_id, report_id=head.report_id,
        sequence=head.sequence, commit_nonce=head.commit_nonce,
    )
    package.validate_pages()


@dataclass(frozen=True, slots=True)
class _ReportHeadKeyState:
    key: bytes
    phase: Literal["historical_active", "pending", "active"]
    head: ReportCommitHead | None = None
    manifest_count: int = 0
    manifest_bytes: int = 0
    manifest_root: str | None = None


@dataclass(frozen=True, slots=True)
class _LegacyReportEntry:
    report_id: str
    size_bytes: int
    content_sha256: str
    mtime_ns: int


@dataclass(frozen=True, slots=True)
class _LegacyManifest:
    entries: tuple[_LegacyReportEntry, ...]
    total_bytes: int
    root: str


@dataclass(frozen=True, slots=True)
class _ReportHeadInventory:
    exact: Mapping[str, ReportCommitHead]
    exact_temps: tuple[Path, ...]
    latest: ReportCommitHead | None


def report_transaction_path(job_path: Path) -> Path:
    return job_path / "reports" / REPORT_TRANSACTION_NAME


def report_commit_head_path(job_path: Path, report_id: str) -> Path:
    validate_portable_component(report_id, label="report id")
    return job_path / "reports" / f"{REPORT_HEAD_PREFIX}{report_id}"


def latest_report_head_path(job_path: Path) -> Path:
    return job_path / "reports" / LATEST_REPORT_HEAD_NAME


def report_head_key_path(job_path: Path) -> Path:
    return job_path / REPORT_HEAD_KEY_NAME


def _canonical_record(record: dict[str, object]) -> bytes:
    return json.dumps(
        record,
        ensure_ascii=True,
        allow_nan=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("ascii")


def _authentication(
    key: bytes,
    *,
    domain: bytes,
    record: dict[str, object],
) -> str:
    return hmac.new(key, domain + _canonical_record(record), hashlib.sha256).hexdigest()


def _head_record(
    head: ReportCommitHead,
    *,
    schema: str,
) -> dict[str, object]:
    return {
        "schema_version": schema,
        "job_id": head.job_id,
        "report_id": head.report_id,
        "sequence": head.sequence,
        "commit_nonce": head.commit_nonce,
        "size_bytes": head.size_bytes,
        "content_sha256": head.content_sha256,
    }


def _encode_head(
    head: ReportCommitHead,
    *,
    key: bytes,
    schema: str,
    domain: bytes,
) -> bytes:
    record = _head_record(head, schema=schema)
    record["authentication"] = _authentication(key, domain=domain, record=record)
    return _canonical_record(record)


def encode_report_commit_head(head: ReportCommitHead, *, key: bytes) -> bytes:
    return _encode_head(
        head,
        key=key,
        schema=_REPORT_HEAD_SCHEMA,
        domain=_REPORT_HEAD_MAC_DOMAIN,
    )


def encode_latest_report_head(head: ReportCommitHead, *, key: bytes) -> bytes:
    return _encode_head(
        head,
        key=key,
        schema=_LATEST_REPORT_HEAD_SCHEMA,
        domain=_LATEST_REPORT_HEAD_MAC_DOMAIN,
    )


def _closed_json_object(payload: bytes) -> dict[str, object]:
    def reject_duplicates(pairs: list[tuple[str, object]]) -> dict[str, object]:
        result: dict[str, object] = {}
        for name, value in pairs:
            if name in result:
                raise ReportHeadIntegrityError("report HEAD contains duplicate fields")
            result[name] = value
        return result

    def reject_non_integer_number(_value: str) -> object:
        raise ReportHeadIntegrityError("report HEAD JSON contains a non-integer numeric value")

    try:
        decoded = json.loads(
            payload,
            object_pairs_hook=reject_duplicates,
            parse_float=reject_non_integer_number,
            parse_constant=reject_non_integer_number,
        )
    except ReportHeadIntegrityError:
        raise
    except (UnicodeDecodeError, ValueError, RecursionError) as exc:
        raise ReportHeadIntegrityError("report HEAD is not valid canonical JSON") from exc
    if not isinstance(decoded, dict):
        raise ReportHeadIntegrityError("report HEAD must be a JSON object")
    return decoded


def _is_lower_hex(value: object, *, length: int) -> bool:
    return (
        isinstance(value, str)
        and len(value) == length
        and all(character in _HEX_DIGITS for character in value)
    )


def decode_report_head(
    payload: bytes,
    *,
    key: bytes,
    expected_job_id: str | None,
    expected_report_id: str | None,
    latest: bool,
) -> ReportCommitHead:
    if len(payload) > MAX_REPORT_HEAD_BYTES:
        raise ReportHeadIntegrityError("report HEAD exceeds its byte limit")
    record = _closed_json_object(payload)
    expected_fields = {
        "schema_version",
        "job_id",
        "report_id",
        "sequence",
        "commit_nonce",
        "size_bytes",
        "content_sha256",
        "authentication",
    }
    if set(record) != expected_fields:
        raise ReportHeadIntegrityError("report HEAD fields are malformed")
    expected_schema = _LATEST_REPORT_HEAD_SCHEMA if latest else _REPORT_HEAD_SCHEMA
    domain = _LATEST_REPORT_HEAD_MAC_DOMAIN if latest else _REPORT_HEAD_MAC_DOMAIN
    job_id = record["job_id"]
    report_id = record["report_id"]
    sequence = record["sequence"]
    commit_nonce = record["commit_nonce"]
    size_bytes = record["size_bytes"]
    content_sha256 = record["content_sha256"]
    authentication = record["authentication"]
    if (
        record["schema_version"] != expected_schema
        or not isinstance(job_id, str)
        or not isinstance(report_id, str)
        or (expected_job_id is not None and job_id != expected_job_id)
        or (expected_report_id is not None and report_id != expected_report_id)
        or (job_id != "" and not is_portable_component(job_id))
        or not is_portable_component(report_id)
        or isinstance(sequence, bool)
        or not isinstance(sequence, int)
        or not 1 <= sequence <= _MAX_REPORT_SEQUENCE
        or isinstance(size_bytes, bool)
        or not isinstance(size_bytes, int)
        or not 0 <= size_bytes <= MAX_STORED_REPORT_BYTES
        or not isinstance(commit_nonce, str)
        or not _is_lower_hex(commit_nonce, length=64)
        or not isinstance(content_sha256, str)
        or not _is_lower_hex(content_sha256, length=64)
        or not isinstance(authentication, str)
        or not _is_lower_hex(authentication, length=64)
    ):
        raise ReportHeadIntegrityError("report HEAD values are malformed")
    unsigned = dict(record)
    unsigned.pop("authentication")
    expected = _authentication(key, domain=domain, record=unsigned)
    if not hmac.compare_digest(expected, authentication):
        raise ReportHeadIntegrityError("report HEAD authentication failed")
    return ReportCommitHead(
        job_id=job_id,
        report_id=report_id,
        sequence=sequence,
        commit_nonce=commit_nonce,
        size_bytes=size_bytes,
        content_sha256=content_sha256,
        authentication=authentication,
    )


def _state_head_record(head: ReportCommitHead, key: bytes) -> dict[str, object]:
    return _closed_json_object(encode_report_commit_head(head, key=key))


def _encode_report_key_state(state: _ReportHeadKeyState) -> bytes:
    if state.head is None or state.phase == "historical_active":
        raise ValueError("historical report keys cannot be encoded as v2 state")
    record: dict[str, object] = {
        "schema_version": _REPORT_KEY_STATE_SCHEMA,
        "phase": state.phase,
        "key": state.key.hex(),
        "head": _state_head_record(state.head, state.key),
        "manifest_count": state.manifest_count,
        "manifest_bytes": state.manifest_bytes,
        "manifest_root": state.manifest_root,
    }
    record["authentication"] = _authentication(
        state.key,
        domain=_REPORT_KEY_STATE_DOMAIN,
        record=record,
    )
    payload = _canonical_record(record)
    if len(payload) > MAX_REPORT_KEY_STATE_BYTES:
        raise ReportHeadIntegrityError("report key state exceeds its byte limit")
    return payload


def _decode_report_head_key_state(
    payload: bytes,
    *,
    expected_job_id: str | None = None,
) -> _ReportHeadKeyState:
    if len(payload) == _REPORT_HEAD_KEY_BYTES:
        return _ReportHeadKeyState(key=payload, phase="historical_active")
    if len(payload) > MAX_REPORT_KEY_STATE_BYTES:
        raise ReportHeadIntegrityError("report key state exceeds its byte limit")
    record = _closed_json_object(payload)
    if set(record) != {
        "schema_version",
        "phase",
        "key",
        "head",
        "manifest_count",
        "manifest_bytes",
        "manifest_root",
        "authentication",
    }:
        raise ReportHeadIntegrityError("report key state fields are malformed")
    phase = record["phase"]
    key_hex = record["key"]
    manifest_count = record["manifest_count"]
    manifest_bytes = record["manifest_bytes"]
    manifest_root = record["manifest_root"]
    authentication = record["authentication"]
    if (
        record["schema_version"] != _REPORT_KEY_STATE_SCHEMA
        or not isinstance(phase, str)
        or phase not in {"pending", "active"}
        or not isinstance(key_hex, str)
        or not _is_lower_hex(key_hex, length=64)
        or isinstance(manifest_count, bool)
        or not isinstance(manifest_count, int)
        or not 0 <= manifest_count <= MAX_PENDING_LEGACY_REPORTS
        or isinstance(manifest_bytes, bool)
        or not isinstance(manifest_bytes, int)
        or not 0 <= manifest_bytes <= MAX_PENDING_LEGACY_BYTES
        or not isinstance(authentication, str)
        or not _is_lower_hex(authentication, length=64)
    ):
        raise ReportHeadIntegrityError("report key state values are malformed")
    validated_phase: Literal["pending", "active"]
    if phase == "pending":
        validated_phase = "pending"
    else:
        validated_phase = "active"
    key = bytes.fromhex(key_hex)
    unsigned = dict(record)
    unsigned.pop("authentication")
    expected = _authentication(key, domain=_REPORT_KEY_STATE_DOMAIN, record=unsigned)
    if not hmac.compare_digest(expected, authentication):
        raise ReportHeadIntegrityError("report key state authentication failed")
    head_value = record["head"]
    if not isinstance(head_value, dict):
        raise ReportHeadIntegrityError("report key state HEAD is malformed")
    head = decode_report_head(
        _canonical_record(head_value),
        key=key,
        expected_job_id=expected_job_id,
        expected_report_id=None,
        latest=False,
    )
    validated_manifest_root: str | None
    if validated_phase == "pending":
        if not isinstance(manifest_root, str) or not _is_lower_hex(
            manifest_root,
            length=64,
        ):
            raise ReportHeadIntegrityError("pending legacy manifest is malformed")
        validated_manifest_root = manifest_root
    elif manifest_count != 0 or manifest_bytes != 0 or manifest_root is not None:
        raise ReportHeadIntegrityError("active report state retains pending manifest data")
    else:
        validated_manifest_root = None
    return _ReportHeadKeyState(
        key=key,
        phase=validated_phase,
        head=head,
        manifest_count=manifest_count,
        manifest_bytes=manifest_bytes,
        manifest_root=validated_manifest_root,
    )


def _has_report_head_files(job_path: Path) -> bool:
    reports_path = job_path / "reports"
    try:
        with os.scandir(reports_path) as entries:
            for count, entry in enumerate(entries, start=1):
                if count > MAX_REPORT_DIRECTORY_ENTRIES:
                    raise ReportHeadIntegrityError("report directory exceeds its entry limit")
                if (
                    entry.name == LATEST_REPORT_HEAD_NAME
                    or entry.name.startswith(REPORT_HEAD_PREFIX)
                    or entry.name.startswith(_REPORT_STAGE_PREFIX)
                ):
                    return True
            return False
    except FileNotFoundError:
        return False


def _bounded_report_paths(
    reports_path: Path,
    *,
    eligible: Callable[[Path], bool],
    label: str,
) -> list[Path]:
    selected: list[Path] = []
    try:
        paths = reports_path.iterdir()
        for entry_count, path in enumerate(paths, start=1):
            if entry_count > MAX_REPORT_DIRECTORY_ENTRIES:
                raise ReportHeadIntegrityError("report directory exceeds its entry limit")
            if not eligible(path):
                continue
            if len(selected) >= MAX_REPORT_DIRECTORY_ELIGIBLE_ENTRIES:
                raise ReportHeadIntegrityError(f"{label} exceeds its eligible entry limit")
            selected.append(path)
    except FileNotFoundError:
        return []
    return selected


def _legacy_report_paths(job_path: Path) -> list[Path]:
    paths = _bounded_report_paths(
        job_path / "reports",
        eligible=lambda path: path.suffix == ".json" and is_portable_component(path.stem),
        label="legacy report scan",
    )
    paths.sort(key=lambda path: path.name)
    for path in paths:
        safe_regular_file_stat(path)
    return paths


def _atomic_temp_target_name(name: str) -> str | None:
    if not name.endswith(".tmp"):
        return None
    without_suffix = name.removesuffix(".tmp")
    target_name, separator, token = without_suffix.rpartition(".")
    if (
        not separator
        or len(token) != 8
        or any(character not in _ATOMIC_TEMP_TOKEN_CHARS for character in token)
    ):
        return None
    return target_name


def _is_atomic_temp_for(name: str, target_name: str) -> bool:
    return _atomic_temp_target_name(name) == target_name


def _stage_nonce(name: str) -> str | None:
    if not name.startswith(_REPORT_STAGE_PREFIX):
        return None
    nonce = name.removeprefix(_REPORT_STAGE_PREFIX)
    if not nonce.endswith(_REPORT_STAGE_SUFFIX):
        raise ReportHeadIntegrityError("report stage name is malformed")
    nonce = nonce.removesuffix(_REPORT_STAGE_SUFFIX)
    if not _is_lower_hex(nonce, length=64):
        raise ReportHeadIntegrityError("report stage name is malformed")
    return nonce


def _read_report_key_state_locked(
    transaction: AtomicFileTransaction,
    job_path: Path,
    *,
    expected_job_id: str | None = None,
) -> _ReportHeadKeyState | None:
    try:
        payload = transaction.read_bytes(
            report_head_key_path(job_path),
            max_bytes=MAX_REPORT_KEY_STATE_BYTES,
        )
    except FileNotFoundError:
        if _has_report_head_files(job_path):
            raise ReportHeadIntegrityError("report HEAD key is missing") from None
        return None
    except AtomicReadLimitError as exc:
        raise ReportHeadIntegrityError("report key state exceeds its byte limit") from exc
    return _decode_report_head_key_state(payload, expected_job_id=expected_job_id)


def load_existing_report_head_key(job_path: Path) -> bytes | None:
    with atomic_file_transaction(
        report_transaction_path(job_path),
        read_only_fallback=True,
        include_parent_directory=True,
    ) as transaction:
        state = _read_report_key_state_locked(transaction, job_path)
    if state is None:
        return None
    if state.phase == "pending":
        raise ReportHeadIntegrityError("report HEAD key is pending an interrupted commit")
    return state.key


def _legacy_manifest_locked(
    transaction: AtomicFileTransaction,
    job_path: Path,
) -> _LegacyManifest:
    paths = _legacy_report_paths(job_path)
    entries: list[_LegacyReportEntry] = []
    encoded_entries: list[bytes] = []
    encoded_entries_size = 0
    total_bytes = 0
    for path in paths:
        before = safe_regular_file_stat(path)
        if before.st_size > MAX_STORED_REPORT_BYTES:
            raise ReportSizeLimitError(
                size_bytes=before.st_size,
                max_bytes=MAX_STORED_REPORT_BYTES,
            )
        if before.st_size > MAX_PENDING_LEGACY_BYTES - total_bytes:
            raise ReportHeadIntegrityError("legacy report manifest exceeds its byte limit")
        try:
            payload = transaction.read_bytes(path, max_bytes=MAX_STORED_REPORT_BYTES)
        except AtomicReadLimitError as exc:
            raise ReportSizeLimitError(
                size_bytes=MAX_STORED_REPORT_BYTES + 1,
                max_bytes=MAX_STORED_REPORT_BYTES,
            ) from exc
        after = safe_regular_file_stat(path)
        if (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns) != (
            after.st_dev,
            after.st_ino,
            after.st_size,
            after.st_mtime_ns,
        ) or len(payload) != before.st_size:
            raise ReportHeadIntegrityError("legacy report changed during manifest capture")
        total_bytes += len(payload)
        entry = _LegacyReportEntry(
            report_id=path.stem,
            size_bytes=len(payload),
            content_sha256=hashlib.sha256(payload).hexdigest(),
            mtime_ns=before.st_mtime_ns,
        )
        encoded_entry = _canonical_record(
            {
                "report_id": entry.report_id,
                "size_bytes": entry.size_bytes,
                "content_sha256": entry.content_sha256,
                "mtime_ns": entry.mtime_ns,
            }
        )
        candidate_size = (
            len(b'{"entries":[')
            + encoded_entries_size
            + len(encoded_entry)
            + len(encoded_entries)
            + len(b"]}")
        )
        if candidate_size > MAX_PENDING_MANIFEST_CANONICAL_BYTES:
            raise ReportHeadIntegrityError(
                "legacy report manifest exceeds its canonical byte limit"
            )
        entries.append(entry)
        encoded_entries.append(encoded_entry)
        encoded_entries_size += len(encoded_entry)
    encoded_manifest = b'{"entries":[' + b",".join(encoded_entries) + b"]}"
    return _LegacyManifest(
        entries=tuple(entries),
        total_bytes=total_bytes,
        root=hashlib.sha256(b"bundleinspector.legacy-manifest.v2\0" + encoded_manifest).hexdigest(),
    )


def _validate_pending_manifest_locked(
    transaction: AtomicFileTransaction,
    job_path: Path,
    state: _ReportHeadKeyState,
) -> _LegacyManifest:
    if state.phase != "pending" or state.manifest_root is None:
        raise ReportHeadIntegrityError("report key state is not pending")
    manifest = _legacy_manifest_locked(transaction, job_path)
    if (
        len(manifest.entries) != state.manifest_count
        or manifest.total_bytes != state.manifest_bytes
        or not hmac.compare_digest(manifest.root, state.manifest_root)
    ):
        raise ReportHeadIntegrityError("pending legacy manifest changed")
    return manifest


def _report_stage_path(job_path: Path, head: ReportCommitHead) -> Path:
    if not _is_lower_hex(head.commit_nonce, length=64):
        raise ReportHeadIntegrityError("report stage nonce is malformed")
    return (
        job_path / "reports" / (f"{_REPORT_STAGE_PREFIX}{head.commit_nonce}{_REPORT_STAGE_SUFFIX}")
    )


def _payload_matches_head(payload: bytes, head: ReportCommitHead) -> bool:
    return len(payload) == head.size_bytes and hmac.compare_digest(
        hashlib.sha256(payload).hexdigest(),
        head.content_sha256,
    )


def _read_stage_payload_locked(
    transaction: AtomicFileTransaction,
    job_path: Path,
    head: ReportCommitHead,
) -> bytes:
    try:
        payload = transaction.read_bytes(
            _report_stage_path(job_path, head),
            max_bytes=MAX_STORED_REPORT_BYTES,
        )
    except FileNotFoundError as exc:
        raise ReportHeadIntegrityError(
            "canonical report payload integrity stage is missing"
        ) from exc
    except AtomicReadLimitError as exc:
        raise ReportSizeLimitError(
            size_bytes=MAX_STORED_REPORT_BYTES + 1,
            max_bytes=MAX_STORED_REPORT_BYTES,
        ) from exc
    if not _payload_matches_head(payload, head):
        raise ReportHeadIntegrityError("canonical report stage does not match its HEAD")
    return payload


def _read_active_payload_locked(
    transaction: AtomicFileTransaction,
    job_path: Path,
    head: ReportCommitHead,
) -> bytes:
    stable_path = job_path / "reports" / f"{head.report_id}.json"
    try:
        stable = transaction.read_bytes(stable_path, max_bytes=MAX_STORED_REPORT_BYTES)
    except FileNotFoundError:
        stable = None
    except AtomicReadLimitError:
        stable = None
    if stable is not None and _payload_matches_head(stable, head):
        return stable
    return _read_stage_payload_locked(transaction, job_path, head)


def _read_committed_payload_locked(
    transaction: AtomicFileTransaction,
    job_path: Path,
    head: ReportCommitHead,
) -> bytes:
    report_path = job_path / "reports" / f"{head.report_id}.json"
    try:
        payload = transaction.read_bytes(report_path, max_bytes=MAX_STORED_REPORT_BYTES)
    except FileNotFoundError as exc:
        raise ReportHeadIntegrityError("authenticated report payload is missing") from exc
    except AtomicReadLimitError as exc:
        raise ReportSizeLimitError(
            size_bytes=MAX_STORED_REPORT_BYTES + 1,
            max_bytes=MAX_STORED_REPORT_BYTES,
        ) from exc
    if not _payload_matches_head(payload, head):
        raise ReportHeadIntegrityError("report payload does not match its commit HEAD")
    return payload


def _read_head_bytes_locked(
    transaction: AtomicFileTransaction,
    path: Path,
) -> bytes:
    try:
        return transaction.read_bytes(path, max_bytes=MAX_REPORT_HEAD_BYTES)
    except AtomicReadLimitError as exc:
        raise ReportHeadIntegrityError("report HEAD exceeds its byte limit") from exc


def _read_report_head_inventory_locked(
    transaction: AtomicFileTransaction,
    *,
    job_path: Path,
    expected_job_id: str | None,
    key: bytes,
) -> _ReportHeadInventory:
    reserved_paths = _bounded_report_paths(
        job_path / "reports",
        eligible=lambda path: path.name.startswith(REPORT_HEAD_PREFIX),
        label="exact report HEAD scan",
    )
    reserved_paths.sort(key=lambda path: path.name)
    exact: dict[str, ReportCommitHead] = {}
    exact_temps: list[Path] = []
    for path in reserved_paths:
        suffix = path.name.removeprefix(REPORT_HEAD_PREFIX)
        payload = _read_head_bytes_locked(transaction, path)
        if is_portable_component(suffix):
            try:
                candidate = decode_report_head(
                    payload,
                    key=key,
                    expected_job_id=expected_job_id,
                    expected_report_id=suffix,
                    latest=False,
                )
            except ReportHeadIntegrityError:
                candidate = None
            if candidate is not None:
                exact[suffix] = candidate
                continue

        temp_target = _atomic_temp_target_name(path.name)
        if temp_target is not None and temp_target.startswith(REPORT_HEAD_PREFIX):
            original_id = temp_target.removeprefix(REPORT_HEAD_PREFIX)
            if is_portable_component(original_id):
                try:
                    decode_report_head(
                        payload,
                        key=key,
                        expected_job_id=expected_job_id,
                        expected_report_id=original_id,
                        latest=False,
                    )
                except ReportHeadIntegrityError as exc:
                    raise ReportHeadIntegrityError(
                        "temporary exact report HEAD is incomplete or ambiguous"
                    ) from exc
                exact_temps.append(path)
                continue
        raise ReportHeadIntegrityError("reserved exact report HEAD name is malformed")

    latest = _read_latest_head_locked(
        transaction,
        job_path=job_path,
        expected_job_id=expected_job_id,
        key=key,
    )
    return _ReportHeadInventory(
        exact=exact,
        exact_temps=tuple(exact_temps),
        latest=latest,
    )


def _highest_exact_head(inventory: _ReportHeadInventory) -> ReportCommitHead | None:
    newest: ReportCommitHead | None = None
    for candidate in inventory.exact.values():
        if newest is None or candidate.sequence > newest.sequence:
            newest = candidate
        elif candidate.sequence == newest.sequence:
            raise ReportHeadIntegrityError("report HEAD commit sequence is ambiguous")
    return newest


def _validate_pending_projection_inventory(
    inventory: _ReportHeadInventory,
) -> None:
    if inventory.exact or inventory.latest is not None:
        raise ReportHeadIntegrityError(
            "pending report state has an authenticated semantic projection"
        )


def _read_latest_head_locked(
    transaction: AtomicFileTransaction,
    *,
    job_path: Path,
    expected_job_id: str | None,
    key: bytes,
) -> ReportCommitHead | None:
    try:
        payload = _read_head_bytes_locked(transaction, latest_report_head_path(job_path))
    except FileNotFoundError:
        return None
    return decode_report_head(
        payload,
        key=key,
        expected_job_id=expected_job_id,
        expected_report_id=None,
        latest=True,
    )


def _same_commit(left: ReportCommitHead, right: ReportCommitHead) -> bool:
    return (
        left.job_id,
        left.report_id,
        left.sequence,
        left.commit_nonce,
        left.size_bytes,
        left.content_sha256,
    ) == (
        right.job_id,
        right.report_id,
        right.sequence,
        right.commit_nonce,
        right.size_bytes,
        right.content_sha256,
    )


def _resolve_report_head_locked(
    transaction: AtomicFileTransaction,
    *,
    job_path: Path,
    expected_job_id: str | None,
    report_id: str | None,
    state: _ReportHeadKeyState,
    inventory: _ReportHeadInventory | None = None,
) -> ReportCommitHead | None:
    key = state.key
    if inventory is None:
        inventory = _read_report_head_inventory_locked(
            transaction,
            job_path=job_path,
            expected_job_id=expected_job_id,
            key=key,
        )
    if state.phase == "pending":
        _validate_pending_projection_inventory(inventory)
        _validate_pending_manifest_locked(transaction, job_path, state)
        if state.head is None:
            raise ReportHeadIntegrityError("pending report state has no candidate HEAD")
        return None
    if state.phase == "active":
        canonical = state.head
        if canonical is None:
            raise ReportHeadIntegrityError("active report state has no canonical HEAD")
        for exact_id, exact in inventory.exact.items():
            if exact.sequence < canonical.sequence:
                continue
            if exact_id != canonical.report_id or not _same_commit(exact, canonical):
                raise ReportHeadIntegrityError(
                    "exact report HEAD conflicts with canonical active state"
                )
        latest = inventory.latest
        if latest is not None:
            if _same_commit(latest, canonical):
                pass
            elif latest.sequence >= canonical.sequence:
                raise ReportHeadIntegrityError(
                    "derived report HEAD conflicts with canonical active state"
                )
        if report_id is None or report_id == canonical.report_id:
            return canonical
        selected = inventory.exact.get(report_id)
        if selected is not None and selected.sequence >= canonical.sequence:
            raise ReportHeadIntegrityError(
                "exact report HEAD conflicts with canonical active state"
            )
        return selected

    highest_exact = _highest_exact_head(inventory)
    if highest_exact is None:
        raise ReportHeadIntegrityError("historical active report key has no authenticated HEAD")
    if report_id is not None:
        return inventory.exact.get(report_id)
    latest = inventory.latest
    if latest is not None:
        companion = inventory.exact.get(latest.report_id)
        if companion is None or not _same_commit(latest, companion):
            raise ReportHeadIntegrityError("latest report HEAD has no matching exact commit")
    return highest_exact


def read_authenticated_report_head(
    job_path: Path,
    report_id: str | None,
    *,
    expected_job_id: str | None = None,
) -> ReportCommitHead | None:
    with atomic_file_transaction(
        report_transaction_path(job_path),
        read_only_fallback=True,
        include_parent_directory=True,
    ) as transaction:
        state = _read_report_key_state_locked(
            transaction,
            job_path,
            expected_job_id=expected_job_id,
        )
        if state is None:
            return None
        return _resolve_report_head_locked(
            transaction,
            job_path=job_path,
            expected_job_id=expected_job_id,
            report_id=report_id,
            state=state,
        )


def read_authenticated_report_snapshot(
    job_path: Path,
    report_id: str | None,
    *,
    expected_job_id: str | None = None,
    existing_only: bool = False,
) -> AuthenticatedReportSnapshot | None:
    with atomic_file_transaction(
        report_transaction_path(job_path),
        read_only_fallback=True,
        include_parent_directory=True,
        existing_only=existing_only,
    ) as transaction:
        state = _read_report_key_state_locked(
            transaction,
            job_path,
            expected_job_id=expected_job_id,
        )
        if state is None:
            return None
        head = _resolve_report_head_locked(
            transaction,
            job_path=job_path,
            expected_job_id=expected_job_id,
            report_id=report_id,
            state=state,
        )
        if head is None:
            return None
        payload = (
            _read_active_payload_locked(transaction, job_path, head)
            if state.phase == "active" and state.head is not None and _same_commit(head, state.head)
            else _read_committed_payload_locked(transaction, job_path, head)
        )
        return AuthenticatedReportSnapshot(
            head=head,
            payload=payload,
            report_head_key=state.key,
        )


def _read_visible_legacy_report_locked(
    transaction: AtomicFileTransaction,
    job_path: Path,
    report_id: str | None,
    *,
    state: _ReportHeadKeyState | None,
) -> tuple[str, bytes] | None:
    if state is not None and state.phase != "pending":
        return None
    if state is None:
        paths = _legacy_report_paths(job_path)
        if report_id is not None:
            selected = next((path for path in paths if path.stem == report_id), None)
        else:
            selected = max(
                paths,
                key=lambda path: (path.lstat().st_mtime_ns, path.stem),
                default=None,
            )
        if selected is None:
            return None
        try:
            payload = transaction.read_bytes(selected, max_bytes=MAX_STORED_REPORT_BYTES)
        except AtomicReadLimitError as exc:
            raise ReportSizeLimitError(
                size_bytes=MAX_STORED_REPORT_BYTES + 1,
                max_bytes=MAX_STORED_REPORT_BYTES,
            ) from exc
        return selected.stem, payload

    manifest = _validate_pending_manifest_locked(transaction, job_path, state)
    if state.head is None:
        raise ReportHeadIntegrityError("pending report state has no candidate HEAD")
    if report_id is None:
        selected_entry = max(
            manifest.entries,
            key=lambda entry: (entry.mtime_ns, entry.report_id),
            default=None,
        )
    else:
        selected_entry = next(
            (entry for entry in manifest.entries if entry.report_id == report_id),
            None,
        )
    if selected_entry is None:
        return None
    selected_path = job_path / "reports" / f"{selected_entry.report_id}.json"
    payload = transaction.read_bytes(selected_path, max_bytes=MAX_STORED_REPORT_BYTES)
    if len(payload) != selected_entry.size_bytes or not hmac.compare_digest(
        hashlib.sha256(payload).hexdigest(),
        selected_entry.content_sha256,
    ):
        raise ReportHeadIntegrityError("pending legacy report changed after manifest validation")
    return selected_entry.report_id, payload


def read_visible_report_snapshot(
    job_path: Path,
    report_id: str | None,
    *,
    expected_job_id: str | None = None,
) -> VisibleReportSnapshot | None:
    """Read authenticated or verified-legacy visibility in one transaction."""
    with atomic_file_transaction(
        report_transaction_path(job_path),
        read_only_fallback=True,
        include_parent_directory=True,
    ) as transaction:
        state = _read_report_key_state_locked(
            transaction,
            job_path,
            expected_job_id=expected_job_id,
        )
        if state is None or state.phase == "pending":
            if state is not None:
                inventory = _read_report_head_inventory_locked(
                    transaction,
                    job_path=job_path,
                    expected_job_id=expected_job_id,
                    key=state.key,
                )
                _validate_pending_projection_inventory(inventory)
            legacy = _read_visible_legacy_report_locked(
                transaction,
                job_path,
                report_id,
                state=state,
            )
            if legacy is None:
                return None
            selected_id, payload = legacy
            return VisibleReportSnapshot(report_id=selected_id, payload=payload)

        inventory = _read_report_head_inventory_locked(
            transaction,
            job_path=job_path,
            expected_job_id=expected_job_id,
            key=state.key,
        )
        head = _resolve_report_head_locked(
            transaction,
            job_path=job_path,
            expected_job_id=expected_job_id,
            report_id=report_id,
            state=state,
            inventory=inventory,
        )
        if head is None:
            return None
        payload = (
            _read_active_payload_locked(transaction, job_path, head)
            if state.phase == "active" and state.head is not None and _same_commit(head, state.head)
            else _read_committed_payload_locked(transaction, job_path, head)
        )
        return VisibleReportSnapshot(
            report_id=head.report_id,
            payload=payload,
            head=head,
            report_head_key=state.key,
        )


def list_visible_report_ids(
    job_path: Path,
    *,
    expected_job_id: str | None = None,
) -> list[str]:
    """List report IDs through the same key-state and pending-manifest authority."""
    with atomic_file_transaction(
        report_transaction_path(job_path),
        read_only_fallback=True,
        include_parent_directory=True,
    ) as transaction:
        state = _read_report_key_state_locked(
            transaction,
            job_path,
            expected_job_id=expected_job_id,
        )
        if state is None:
            return sorted(path.stem for path in _legacy_report_paths(job_path))
        inventory = _read_report_head_inventory_locked(
            transaction,
            job_path=job_path,
            expected_job_id=expected_job_id,
            key=state.key,
        )
        if state.phase == "pending":
            _validate_pending_projection_inventory(inventory)
            manifest = _validate_pending_manifest_locked(transaction, job_path, state)
            if state.head is None:
                raise ReportHeadIntegrityError("pending report state has no candidate HEAD")
            return [entry.report_id for entry in manifest.entries]

        canonical = _resolve_report_head_locked(
            transaction,
            job_path=job_path,
            expected_job_id=expected_job_id,
            report_id=None,
            state=state,
            inventory=inventory,
        )
        if canonical is None:
            return []
        identifiers = {canonical.report_id}
        for report_id, head in inventory.exact.items():
            if head.sequence > canonical.sequence or (
                head.sequence == canonical.sequence and not _same_commit(head, canonical)
            ):
                raise ReportHeadIntegrityError(
                    "exact report HEAD conflicts with canonical active state"
                )
            identifiers.add(report_id)
        return sorted(identifiers)


def _authenticated_commit_head(head: ReportCommitHead, key: bytes) -> ReportCommitHead:
    return decode_report_head(
        encode_report_commit_head(head, key=key),
        key=key,
        expected_job_id=head.job_id,
        expected_report_id=head.report_id,
        latest=False,
    )


def _write_verified_locked(
    transaction: AtomicFileTransaction,
    path: Path,
    payload: bytes | StagedReportPayload,
    *,
    max_bytes: int,
) -> None:
    if type(payload) is StagedReportPayload:
        try:
            transaction.write_chunks(path, payload.iter_bytes())
        except AtomicCommitError as commit_error:
            try:
                matches = transaction.matches_chunks(
                    path, payload.iter_bytes(), max_bytes=max_bytes,
                )
            except (FileNotFoundError, AtomicReadLimitError):
                raise commit_error from None
            if not matches:
                raise commit_error from None
        return
    try:
        transaction.write_bytes(path, cast(bytes, payload))
    except AtomicCommitError as commit_error:
        try:
            observed = transaction.read_bytes(path, max_bytes=max_bytes)
        except (FileNotFoundError, AtomicReadLimitError):
            raise commit_error from None
        if observed != payload:
            raise commit_error from None


def _unlink_verified_locked(transaction: AtomicFileTransaction, path: Path) -> None:
    try:
        transaction.unlink(path)
    except AtomicCommitError:
        try:
            transaction.read_bytes(path, max_bytes=MAX_STORED_REPORT_BYTES)
        except FileNotFoundError:
            return
        raise


def _read_writer_state_locked(
    transaction: AtomicFileTransaction,
    job_path: Path,
    *,
    expected_job_id: str,
) -> _ReportHeadKeyState | None:
    try:
        payload = transaction.read_bytes(
            report_head_key_path(job_path),
            max_bytes=MAX_REPORT_KEY_STATE_BYTES,
        )
    except FileNotFoundError:
        pass
    except AtomicReadLimitError as exc:
        raise ReportHeadIntegrityError("report key state exceeds its byte limit") from exc
    else:
        return _decode_report_head_key_state(
            payload,
            expected_job_id=expected_job_id,
        )

    def keyless_stage(path: Path) -> bool:
        if path.name == LATEST_REPORT_HEAD_NAME or path.name.startswith(REPORT_HEAD_PREFIX):
            raise ReportHeadIntegrityError("report HEAD key is missing")
        temp_target = _atomic_temp_target_name(path.name)
        if temp_target is not None and _stage_nonce(temp_target) is not None:
            return True
        return _stage_nonce(path.name) is not None

    _bounded_report_paths(
        job_path / "reports",
        eligible=keyless_stage,
        label="keyless report marker scan",
    )
    return None


def _collect_state_atomic_temps(job_path: Path) -> tuple[Path, ...]:
    paths = _bounded_report_paths(
        job_path,
        eligible=lambda path: _is_atomic_temp_for(path.name, REPORT_HEAD_KEY_NAME),
        label="report state temporary scan",
    )
    paths.sort(key=lambda path: path.name)
    return tuple(paths)


def _recognized_report_atomic_temp_target(target_name: str) -> bool:
    if target_name == LATEST_REPORT_HEAD_NAME:
        return True
    if target_name.startswith(REPORT_HEAD_PREFIX):
        return True
    if target_name.endswith(".json") and is_portable_component(target_name.removesuffix(".json")):
        return True
    return _stage_nonce(target_name) is not None


def _collect_report_cleanup_candidates(
    job_path: Path,
    *,
    referenced_stages: frozenset[Path],
    exact_temps: tuple[Path, ...],
) -> tuple[Path, ...]:
    exact_temp_set = frozenset(exact_temps)
    selected: list[Path] = []
    eligible_count = 0
    try:
        paths = (job_path / "reports").iterdir()
        for entry_count, path in enumerate(paths, start=1):
            if entry_count > MAX_REPORT_DIRECTORY_ENTRIES:
                raise ReportHeadIntegrityError("report cleanup scan exceeds its entry limit")
            recognized = False
            cleanup = False
            if path in exact_temp_set:
                recognized = True
                cleanup = True
            elif path.name.startswith(REPORT_HEAD_PREFIX):
                continue
            else:
                temp_target = _atomic_temp_target_name(path.name)
                if temp_target is not None and _recognized_report_atomic_temp_target(temp_target):
                    recognized = True
                    cleanup = True
                elif _stage_nonce(path.name) is not None:
                    recognized = True
                    cleanup = path not in referenced_stages
            if not recognized:
                continue
            eligible_count += 1
            if eligible_count > MAX_REPORT_DIRECTORY_ELIGIBLE_ENTRIES:
                raise ReportHeadIntegrityError(
                    "report cleanup scan exceeds its eligible entry limit"
                )
            if cleanup:
                selected.append(path)
    except FileNotFoundError:
        return ()
    selected.sort(key=lambda path: path.name)
    return tuple(selected)


def _preflight_regular_paths(paths: tuple[Path, ...]) -> None:
    for path in paths:
        safe_regular_file_stat(path)


def _preflight_replace_target(path: Path) -> None:
    try:
        safe_regular_file_stat(path)
    except FileNotFoundError:
        return


def _read_optional_stage_payload_locked(
    transaction: AtomicFileTransaction,
    job_path: Path,
    head: ReportCommitHead,
) -> bytes | None:
    try:
        payload = transaction.read_bytes(
            _report_stage_path(job_path, head),
            max_bytes=MAX_STORED_REPORT_BYTES,
        )
    except FileNotFoundError:
        return None
    except AtomicReadLimitError as exc:
        raise ReportHeadIntegrityError("referenced report stage exceeds its byte limit") from exc
    if not _payload_matches_head(payload, head):
        raise ReportHeadIntegrityError(
            "referenced report stage does not match its authenticated HEAD"
        )
    return payload


def _streamed_payload_matches_head(
    transaction: AtomicFileTransaction, path: Path, head: ReportCommitHead,
) -> bool:
    digest = hashlib.sha256()
    size = 0
    with closing(transaction.iter_bytes(path, max_bytes=MAX_STORED_REPORT_BYTES)) as chunks:
        for chunk in chunks:
            size += len(chunk)
            digest.update(chunk)
    return size == head.size_bytes and hmac.compare_digest(
        digest.hexdigest(), head.content_sha256,
    )


def _validate_optional_stage_stream_locked(
    transaction: AtomicFileTransaction, job_path: Path, head: ReportCommitHead,
) -> None:
    try:
        matches = _streamed_payload_matches_head(
            transaction, _report_stage_path(job_path, head), head,
        )
    except FileNotFoundError:
        return
    except AtomicReadLimitError as exc:
        raise ReportHeadIntegrityError("referenced report stage exceeds its byte limit") from exc
    if not matches:
        raise ReportHeadIntegrityError(
            "referenced report stage does not match its authenticated HEAD"
        )


def _stage_active_recovery_locked(
    transaction: AtomicFileTransaction, job_path: Path, head: ReportCommitHead,
    directory: Path,
) -> StagedReportPayload:
    def copy(path: Path) -> StagedReportPayload:
        with closing(transaction.iter_bytes(path, max_bytes=MAX_STORED_REPORT_BYTES)) as chunks:
            return StagedReportPayload.prepare_bytes(
                directory, chunks, max_bytes=MAX_STORED_REPORT_BYTES,
            )

    def matches(candidate: StagedReportPayload) -> bool:
        return candidate.size_bytes == head.size_bytes and hmac.compare_digest(
            candidate.content_sha256, head.content_sha256,
        )

    try:
        candidate = copy(job_path / "reports" / f"{head.report_id}.json")
    except (FileNotFoundError, AtomicReadLimitError):
        candidate = None
    if candidate is not None:
        if matches(candidate):
            return candidate
        candidate.close()
    try:
        candidate = copy(_report_stage_path(job_path, head))
    except FileNotFoundError as exc:
        raise ReportHeadIntegrityError(
            "canonical report payload integrity stage is missing"
        ) from exc
    except AtomicReadLimitError as exc:
        raise ReportSizeLimitError(
            size_bytes=MAX_STORED_REPORT_BYTES + 1,
            max_bytes=MAX_STORED_REPORT_BYTES,
        ) from exc
    if not matches(candidate):
        candidate.close()
        raise ReportHeadIntegrityError("canonical report stage does not match its HEAD")
    return candidate


def _validate_historical_payloads_locked(
    transaction: AtomicFileTransaction,
    job_path: Path,
    inventory: _ReportHeadInventory,
    *,
    recovery_buffers: ExitStack | None = None,
    directory: Path | None = None,
) -> tuple[tuple[Path, bytes | StagedReportPayload], ...]:
    total_bytes = 0
    ordered = sorted(inventory.exact.items())
    for _report_id, head in ordered:
        if head.size_bytes > MAX_STORED_REPORT_BYTES - total_bytes:
            raise ReportHeadIntegrityError(
                "historical exact payload aggregate exceeds its byte limit"
            )
        total_bytes += head.size_bytes

    repairs: list[tuple[Path, bytes | StagedReportPayload]] = []
    for report_id, head in ordered:
        stable_path = job_path / "reports" / f"{report_id}.json"
        try:
            stable = transaction.read_bytes(
                stable_path,
                max_bytes=MAX_STORED_REPORT_BYTES,
            )
        except (FileNotFoundError, AtomicReadLimitError):
            stable = None
        stage = None
        if recovery_buffers is None:
            stage = _read_optional_stage_payload_locked(transaction, job_path, head)
        else:
            _validate_optional_stage_stream_locked(transaction, job_path, head)
        stable_matches = stable is not None and _payload_matches_head(stable, head)
        if not stable_matches and recovery_buffers is not None:
            stable = None
            stage = _read_optional_stage_payload_locked(transaction, job_path, head)
        payload = stable if stable_matches else stage
        if payload is None:
            raise ReportHeadIntegrityError(
                "historical report payload does not match its authenticated HEAD"
            )
        from bundleInspector.storage.report_package import (
            is_report_package_payload,
            open_report_package_v2,
        )

        parsed = None
        try:
            if is_report_package_payload(payload):
                package = open_report_package_v2(
                    payload, job_path=job_path, job_id=head.job_id, report_id=report_id,
                    sequence=head.sequence, commit_nonce=head.commit_nonce,
                )
                package.validate_pages()
            else:
                parsed = Report.model_validate_json(payload)
        except (TypeError, ValueError) as exc:
            raise ReportHeadIntegrityError(
                "historical report payload is not a valid report"
            ) from exc
        if parsed is not None and (parsed.id != report_id or parsed.job_id != head.job_id):
            raise ReportHeadIntegrityError(
                "historical report payload identity does not match its HEAD"
            )
        if not stable_matches:
            if recovery_buffers is None:
                repairs.append((stable_path, payload))
            else:
                assert directory is not None
                candidate = StagedReportPayload.prepare_bytes(
                    directory, (payload,), max_bytes=MAX_STORED_REPORT_BYTES,
                )
                recovery_buffers.callback(candidate.close)
                repairs.append((stable_path, candidate))
        # Schema validation still owns one complete report. Never retain it or
        # its bytes while validating the next historical entry.
        del parsed, stable, stage, payload
    return tuple(repairs)


def _repair_active_projections_locked(
    transaction: AtomicFileTransaction,
    job_path: Path,
    state: _ReportHeadKeyState,
    *,
    inventory: _ReportHeadInventory,
    payload: bytes | StagedReportPayload,
) -> None:
    if state.phase != "active" or state.head is None:
        raise ReportHeadIntegrityError("report state is not active")
    head = state.head
    stable_path = job_path / "reports" / f"{head.report_id}.json"
    try:
        if type(payload) is StagedReportPayload:
            stable_matches = _streamed_payload_matches_head(transaction, stable_path, head)
        else:
            stable = transaction.read_bytes(stable_path, max_bytes=MAX_STORED_REPORT_BYTES)
            stable_matches = _payload_matches_head(stable, head)
    except (FileNotFoundError, AtomicReadLimitError):
        stable_matches = False
    if not stable_matches:
        _write_verified_locked(
            transaction,
            stable_path,
            payload,
            max_bytes=MAX_STORED_REPORT_BYTES,
        )

    exact = inventory.exact.get(head.report_id)
    if exact is None or exact.sequence < head.sequence:
        _write_verified_locked(
            transaction,
            report_commit_head_path(job_path, head.report_id),
            encode_report_commit_head(head, key=state.key),
            max_bytes=MAX_REPORT_HEAD_BYTES,
        )
    latest = inventory.latest
    if latest is None or latest.sequence < head.sequence:
        _write_verified_locked(
            transaction,
            latest_report_head_path(job_path),
            encode_latest_report_head(head, key=state.key),
            max_bytes=MAX_REPORT_HEAD_BYTES,
        )


class CheckpointSizeLimitError(ValueError):
    """A checkpoint plaintext cannot fit inside the authenticated envelope limit."""

    def __init__(self, *, envelope_bytes: int, max_bytes: int) -> None:
        super().__init__(
            f"checkpoint envelope exceeds {max_bytes} bytes ({envelope_bytes} bytes required)"
        )
        self.envelope_bytes = envelope_bytes
        self.max_bytes = max_bytes


class FindingStore:
    """
    Store for findings and reports.
    """

    def __init__(
        self, base_path: Path, *, stream_reports: bool = False,
        report_package_max_bytes: int | None = None,
    ):
        if report_package_max_bytes is not None and (
            type(report_package_max_bytes) is not int or report_package_max_bytes <= 0
        ):
            raise ValueError("report package byte quota must be a positive integer")
        if report_package_max_bytes is not None and not stream_reports:
            raise ValueError("report packages require native streamed publication")
        self.base_path = ensure_safe_directory(base_path)
        self.stream_reports = stream_reports
        self.report_package_max_bytes = report_package_max_bytes
        self._findings_path = self.base_path / "findings"
        self._reports_path = self.base_path / "reports"
        self._checkpoint_path = self.base_path / "checkpoint.json"
        self._checkpoint_key_path = self.base_path / ".checkpoint-key"
        self._report_head_key_path = report_head_key_path(self.base_path)
        # Serialize concurrent checkpoint writers (overlapping background progress
        # tasks) so they can't interleave into a torn/corrupt file.
        self._checkpoint_lock = asyncio.Lock()
        # Shared by every analysis finding journal this store opens (record-limit and quota
        # degradations; the room a run's analysis findings may take, `AnalysisFindingAdmission`).
        self._journal_degradation: AnalysisFindingDegradationLedger | None = None
        self._journal_admission: AnalysisFindingAdmission | None = None

        resolved_base = self.base_path
        for path in [self._findings_path, self._reports_path]:
            resolved_child = ensure_safe_directory(path)
            if resolved_child.parent != resolved_base:
                raise UnsafePathError(
                    errno.EINVAL,
                    "storage directory escaped the finding-store base path",
                    str(path),
                )

    async def store_finding(self, finding: Finding) -> None:
        """Store a finding."""
        file_path, payload = self._encode_finding(finding)
        await asyncio.to_thread(atomic_write_text, file_path, payload)

    def _encode_finding(self, finding: Finding) -> tuple[Path, str]:
        """The path and the redacted JSON text of a finding's own file."""
        validate_portable_component(finding.id, label="finding id")
        file_path = self._findings_path / f"{finding.id}.json"
        sanitized = sanitize_finding_copy(finding)
        payload = sanitized.model_dump(mode="json")
        self._inject_trusted_finding_join_context(sanitized, payload)
        return file_path, json.dumps(payload, indent=2, ensure_ascii=True)

    def _store_finding_copies(self, findings: Sequence[Finding]) -> list[tuple[Finding, Exception]]:
        failures: list[tuple[Finding, Exception]] = []
        for finding in findings:
            try:
                file_path, payload = self._encode_finding(finding)
                atomic_publish_copy(file_path, payload.encode("utf-8"))
            except Exception as error:
                failures.append((finding, error))
        return failures

    async def get_finding(self, finding_id: str) -> Finding | None:
        """Get a finding by ID."""
        if not is_portable_component(finding_id):
            return None
        file_path = self._findings_path / f"{finding_id}.json"

        try:
            payload = await asyncio.to_thread(atomic_read_text, file_path)
        except FileNotFoundError:
            return None
        finding = Finding.model_validate_json(payload)
        if finding.id != finding_id:
            raise ValueError("stored finding identity does not match its path")
        return finding

    async def store_report(
        self, report: Report, *, source_reader: ReportSourceReader | None = None,
        precommit_check: Callable[[ReportCommitPlan], None] | None = None,
    ) -> Path:
        """
        Store a report.

        Returns:
            Path to stored report
        """
        report_id = report.id
        if precommit_check is not None and type(self) is not FindingStore:
            raise TypeError("publication precommit checks require the native finding store")
        validate_portable_component(report_id, label="report id")
        owned_snapshot = None
        if (
            _supports_staged_report_payload(self)
            and _supports_owned_storage_preparation(prepare_sanitized_source_redaction_authority)
            and snapshot_report_for_storage is _NATIVE_STORAGE_SNAPSHOT
        ):
            from bundleInspector.reporter import redaction

            if redaction.snapshot_report_for_storage is _NATIVE_STORAGE_SNAPSHOT:
                owned_snapshot = redaction._capture_owned_storage_snapshot(report)
        report_snapshot = (
            owned_snapshot.report if owned_snapshot is not None
            else snapshot_report_for_storage(report)
        )
        if report_snapshot.id != report_id:
            raise ValueError("report identity changed while taking its storage snapshot")
        file_path = self._reports_path / f"{report_id}.json"
        source_options: _SourceReaderOptions = {"source_reader": source_reader} if source_reader is not None else {}
        commit_options: _PrecommitOptions = {"precommit_check": precommit_check} if precommit_check is not None else {}
        command_spool = False
        spool_capture = None
        if owned_snapshot is not None and self.report_package_max_bytes is None:
            from bundleInspector.reporter.spooled_preparation import (
                capture_storage_spool,
                storage_spool_session_active,
            )

            command_spool = storage_spool_session_active()
            if command_spool:
                spool_capture = capture_storage_spool(report, report_snapshot)
        if owned_snapshot is not None and (
            self.report_package_max_bytes is not None or command_spool
        ):
            # Command-scoped V1 preparation can retain finalized records for
            # renderer reuse. Package opt-in keeps its existing worker lifetime.
            # Neither awaiting path retains the extra raw snapshot through
            # signing and publication; the worker alone owns its resources.
            del report_snapshot
            spool_options: _SpoolCaptureOptions = {"spool_capture": spool_capture} if spool_capture is not None else {}
            fallback_snapshot = await asyncio.to_thread(
                self._try_store_spooled_report, file_path, owned_snapshot,
                **source_options, **spool_options, **commit_options,
            )
            if fallback_snapshot is None:
                return file_path
            report_snapshot = fallback_snapshot
            owned_snapshot = None
        preparation = None
        share_preparation = (
            self.stream_reports and supports_report_source_reader(self) and type(report) is Report
            and not any(name in vars(self) for name in (
                "_encode_report_payload", "_commit_report", "_inject_trusted_report_join_context",
            ))
        )
        if share_preparation:
            from bundleInspector.reporter.prepared_snapshot import capture_storage_sanitization

            def prepare_with_capture() -> tuple[Report, _PreparedAuthority, _Capture]:
                with capture_storage_sanitization(report_snapshot) as capture:
                    if owned_snapshot is not None:
                        prepared = _prepare_owned_storage_authority(owned_snapshot, **source_options)
                    else:
                        prepared = prepare_sanitized_source_redaction_authority(
                            report_snapshot, recordwise_redaction=True, **source_options,
                        )
                return *prepared, capture

            sanitized, prepared_authority, preparation = await asyncio.to_thread(prepare_with_capture)
        else:
            if owned_snapshot is not None:
                sanitized, prepared_authority = await asyncio.to_thread(
                    _prepare_owned_storage_authority, owned_snapshot, **source_options,
                )
            else:
                recordwise_options: _RecordwiseOptions = {"recordwise_redaction": True} if self.stream_reports else {}
                # `asyncio.to_thread` keeps its positional arguments in the executor's work item
                # until the worker thread drops that item, which can happen after this coroutine
                # resumed and started encoding. Like an owned snapshot (spent on consumption), the
                # raw graph is handed over once, so its lifetime never depends on that scheduling.
                take_snapshot = _single_use(report_snapshot)

                def prepare_snapshot() -> tuple[Report, _PreparedAuthority]:
                    return prepare_sanitized_source_redaction_authority(
                        take_snapshot(), **recordwise_options, **source_options,
                    )

                sanitized, prepared_authority = await asyncio.to_thread(prepare_snapshot)
        if self.stream_reports:
            # Authority derivation is complete. The immutable prepared material
            # suffices for re-signing; do not retain this extra raw model graph
            # through payload encoding and the authenticated commit transaction.
            del report_snapshot
            owned_snapshot = None

        def prepare_payload(authority_key: bytes) -> bytes:
            authority = sign_prepared_source_redaction_authority(
                prepared_authority,
                authority_key,
            )
            sanitized.source_redaction_authority = authority
            return self._encode_report_payload(sanitized)

        proposed_key = os.urandom(_REPORT_HEAD_KEY_BYTES)
        if _supports_staged_report_payload(self):
            # The worker owns every temporary handle until commit or failure.
            # Cancelling this await cannot close a handle still used by its thread.
            await asyncio.to_thread(
                self._commit_staged_report, file_path, sanitized, prepared_authority, proposed_key,
                **commit_options,
            )
        else:
            proposed_payload = await asyncio.to_thread(prepare_payload, proposed_key)
            await asyncio.to_thread(
                self._commit_report,
                file_path,
                sanitized.job_id,
                sanitized.id,
                proposed_key,
                proposed_payload,
                prepare_payload,
                **commit_options,
            )

        if preparation is not None:
            from bundleInspector.reporter.prepared_snapshot import publish_storage_preparation

            publish_storage_preparation(report, preparation)

        return file_path

    async def store_journal_report(
        self, header: Report, findings: JournalFindings, *, source_reader: ReportSourceReader | None = None,
        precommit_check: Callable[[ReportCommitPlan], None] | None = None,
    ) -> Path:
        """Publish native journal rows before constructing a public findings list."""
        from bundleInspector.storage.analysis_finding_journal import JournalFindings

        if not supports_journal_report_storage(self):
            raise TypeError("journal report publication requires the native streaming store")
        if type(header) is not Report or header.findings or type(findings) is not JournalFindings:
            raise TypeError("journal report publication requires a native header and journal")
        validate_portable_component(header.id, label="report id")
        snapshot = snapshot_report_for_storage(header)
        frozen = JournalFindings(findings.journal, findings.blocks)
        spool_capture = None
        if self.report_package_max_bytes is None:
            from bundleInspector.reporter.spooled_preparation import capture_journal_storage_spool

            spool_capture = capture_journal_storage_spool(header, snapshot, findings)
            if spool_capture is not None and (
                spool_capture.journal is None or not spool_capture.journal.matches(frozen)
            ):
                # The source may change while its raw grouping is captured.
                # Reuse must refer to the exact rows this worker will commit.
                spool_capture = None
        file_path = self._reports_path / f"{snapshot.id}.json"
        published = await asyncio.to_thread(
            self._try_store_journal_report, file_path, snapshot, frozen,
            source_reader=source_reader, precommit_check=precommit_check,
            **({"spool_capture": spool_capture} if spool_capture is not None else {}),
        )
        if not published:
            # Preserve the existing aggregate behavior for unsupported native
            # representations and spool quotas. Storage failures never enter it.
            snapshot.findings = list(frozen)
            return await self.store_report(
                snapshot, source_reader=source_reader, precommit_check=precommit_check,
            )
        return file_path

    def _try_store_journal_report(
        self, file_path: Path, header: Report, findings: JournalFindings,
        *, source_reader: ReportSourceReader | None = None,
        precommit_check: Callable[[ReportCommitPlan], None] | None = None,
        spool_capture: _StorageSpoolCapture | None = None,
    ) -> bool:
        from bundleInspector.reporter.journal_input import capture_journal_report
        from bundleInspector.reporter.journal_redaction import (
            JournalSanitizationUnsupported,
            sanitize_journal_report,
        )
        from bundleInspector.reporter.redaction import SpooledSanitizationUnsupported
        from bundleInspector.storage.report_package import MAX_REPORT_PACKAGE_BYTES
        from bundleInspector.storage.report_record_spool import (
            MAX_SPOOL_BYTES,
            ReportRecordSpool,
            SpoolLimitError,
            SpoolUnsupported,
        )
        from bundleInspector.storage.source_redaction_authority import (
            _prepare_journal_storage_authority,
        )

        limit = (
            min(self.report_package_max_bytes, MAX_REPORT_PACKAGE_BYTES)
            if self.report_package_max_bytes is not None else MAX_SPOOL_BYTES
        )
        with ExitStack() as resources:
            spools: list[ReportRecordSpool] = []

            def make_spool() -> ReportRecordSpool:
                retained = sum(spool.size_bytes for spool in spools if not spool.closed)
                spool = resources.enter_context(ReportRecordSpool(
                    self._findings_path, max_bytes=max(0, limit - retained),
                ))
                spools.append(spool)
                return spool

            try:
                raw_spool = make_spool()
                source = capture_journal_report(header, findings, raw_spool)
                finalized, prepared = _prepare_journal_storage_authority(
                    source,
                    partial(sanitize_journal_report, source, make_spool, source_reader=source_reader),
                    source_reader=source_reader,
                )
            except (SpoolUnsupported, SpoolLimitError, JournalSanitizationUnsupported,
                    SpooledSanitizationUnsupported):
                return False
            raw_spool.close()
            del source
            self._commit_finalized_report(
                file_path, finalized, prepared, precommit_check=precommit_check,
            )
            if spool_capture is not None:
                from bundleInspector.reporter.spooled_preparation import publish_storage_spool

                # Transfer ownership synchronously after commit, while the
                # worker's stack still owns cleanup if adoption is rejected.
                publish_storage_spool(spool_capture, finalized, resources)
        return True

    def _project_stream_report_payload(self, sanitized: Report) -> dict:
        has_join_context = dashboard_join_references(sanitized) is not None
        payload = project_report_records(
            sanitized,
            prepare_finding=(
                self._inject_trusted_finding_join_context if has_join_context else None
            ),
        )
        payload[_REDACTION_PROFILE_FIELD] = _REDACTION_PROFILE_VERSION
        if has_join_context:
            context = sanitized.dashboard_join_context
            if not isinstance(context, DashboardAnalysisJoinContext):
                raise ValueError("trusted report join context is inconsistent")
            payload["dashboard_join_context"] = context.model_dump(mode="json")
        self._inject_trusted_source_redaction_authority(sanitized, payload)
        return payload

    def _stage_report_payload(
        self, sanitized: Report,
    ) -> StagedReportPayload | _PendingReportPackage:
        payload = self._project_stream_report_payload(sanitized)
        return self._stage_projected_report_payload(payload)

    def _stage_projected_report_payload(self, payload: dict) -> StagedReportPayload | _PendingReportPackage:
        from bundleInspector.reporter.streaming import iter_json_chunks

        try:
            return StagedReportPayload.prepare(
                # Keep transient candidates outside both report and job-root
                # inventories so their closed directory-entry limits are unchanged.
                self._findings_path,
                iter_json_chunks(payload, indent=2, ensure_ascii=True),
                max_bytes=MAX_STORED_REPORT_BYTES,
            )
        except StagedPayloadSizeLimitError as exc:
            if self.report_package_max_bytes is not None and _supports_staged_report_payload(self):
                # Reuse the completed sanitizer and its repeatable projection.
                # The transaction chooses the sequence/key/nonce before pages
                # are written; no full JSON payload is parsed or retained here.
                return _PendingReportPackage(payload, exc.size_bytes)
            raise ReportSizeLimitError(size_bytes=exc.size_bytes, max_bytes=exc.max_bytes) from exc

    def _try_store_spooled_report(
        self, file_path: Path, owned_snapshot: _OwnedStorageSnapshot,
        *, source_reader: ReportSourceReader | None = None,
        spool_capture: _StorageSpoolCapture | None = None,
        precommit_check: Callable[[ReportCommitPlan], None] | None = None,
    ) -> Report | None:
        """Publish finalized records after releasing the captured raw snapshot.

        Unsupported inert shapes and combined spool limits use the existing
        aggregate path. Authentication, ownership, disk and commit failures do
        not select a fallback. The return value is never a sanitized authority.
        """
        from bundleInspector.reporter.redaction import (
            SpooledSanitizationUnsupported,
            _finalize_spooled_report,
        )
        from bundleInspector.storage.report_package import MAX_REPORT_PACKAGE_BYTES
        from bundleInspector.storage.report_record_spool import MAX_SPOOL_BYTES, ReportRecordSpool

        spool_limit = (
            min(self.report_package_max_bytes, MAX_REPORT_PACKAGE_BYTES)
            if self.report_package_max_bytes is not None else MAX_SPOOL_BYTES
        )
        with ExitStack() as resources:
            spool = resources.enter_context(ReportRecordSpool(
                self._findings_path,
                max_bytes=spool_limit,
            ))
            try:
                projected, prepared_authority = _prepare_spooled_storage_authority(
                    owned_snapshot, spool, source_reader=source_reader,
                )
                # The sealed provisional generation has a fixed byte charge.
                # Keep both live encrypted generations within the original cap;
                # a destination that cannot fit selects restored-input fallback.
                final_spool = resources.enter_context(ReportRecordSpool(
                    self._findings_path,
                    max_bytes=max(0, spool.max_bytes - spool.size_bytes),
                    max_record_bytes=spool.max_record_bytes,
                ))
                finalized = _finalize_spooled_report(projected, final_spool)
            except SpooledSanitizationUnsupported as exc:
                return exc.source_report
            # Final replay no longer needs ordinal source handoffs, the global
            # replacement index or the captured raw Report. Finish temporary
            # cleanup before entering any output staging or commit operation.
            spool.close()
            del projected
            self._commit_finalized_report(
                file_path, finalized, prepared_authority, precommit_check=precommit_check,
            )
            if spool_capture is not None:
                from bundleInspector.reporter.spooled_preparation import publish_storage_spool

                # A cancelled await may discard the worker's return value. Give
                # the still-open command session ownership synchronously here;
                # rejected adoption leaves cleanup with this worker's stack.
                publish_storage_spool(spool_capture, finalized, resources)
        return None

    def _commit_finalized_report(
        self, file_path: Path, finalized: _FinalizedSpooledReport, prepared_authority: _PreparedAuthority,
        *, precommit_check: Callable[[ReportCommitPlan], None] | None = None,
    ) -> None:
        """Sign and publish a completed native record generation."""
        finalized.validate_completed()
        header = finalized.header
        context = header.dashboard_join_context
        has_join_context = type(context) is DashboardAnalysisJoinContext
        candidate: StagedReportPayload | _PendingReportPackage | None = None

        def prepare_payload(authority_key: bytes) -> StagedReportPayload | _PendingReportPackage:
            nonlocal candidate
            if type(candidate) is StagedReportPayload:
                candidate.close()
            candidate = None
            header.source_redaction_authority = sign_prepared_source_redaction_authority(
                prepared_authority, authority_key,
            )
            payload = project_spooled_report_records(
                header, finalized,
                prepare_finding=(
                    self._inject_trusted_finding_join_context if has_join_context else None
                ),
            )
            payload[_REDACTION_PROFILE_FIELD] = _REDACTION_PROFILE_VERSION
            if has_join_context:
                assert context is not None
                payload["dashboard_join_context"] = context.model_dump(mode="json")
            self._inject_trusted_source_redaction_authority(header, payload)
            candidate = self._stage_projected_report_payload(payload)
            return candidate

        proposed_key = os.urandom(_REPORT_HEAD_KEY_BYTES)
        try:
            proposed_payload = prepare_payload(proposed_key)
            self._commit_report(
                file_path, header.job_id, header.id, proposed_key,
                proposed_payload, prepare_payload,
                **({"precommit_check": precommit_check} if precommit_check is not None else {}),
            )
        finally:
            if type(candidate) is StagedReportPayload:
                candidate.close()

    def _commit_staged_report(
        self, file_path: Path, sanitized: Report, prepared_authority: _PreparedAuthority, proposed_key: bytes,
        *, precommit_check: Callable[[ReportCommitPlan], None] | None = None,
    ) -> None:
        candidate: StagedReportPayload | _PendingReportPackage | None = None

        def prepare_payload(authority_key: bytes) -> StagedReportPayload | _PendingReportPackage:
            nonlocal candidate
            # A rejected proposed key has no published authority. Release its
            # disk buffer before re-encoding with the transaction-selected key.
            if candidate is not None:
                if type(candidate) is StagedReportPayload:
                    candidate.close()
                candidate = None
            sanitized.source_redaction_authority = sign_prepared_source_redaction_authority(
                prepared_authority, authority_key,
            )
            candidate = self._stage_report_payload(sanitized)
            return candidate

        try:
            proposed_payload = prepare_payload(proposed_key)
            self._commit_report(
                file_path, sanitized.job_id, sanitized.id, proposed_key,
                proposed_payload, prepare_payload,
                **({"precommit_check": precommit_check} if precommit_check is not None else {}),
            )
        finally:
            if type(candidate) is StagedReportPayload:
                candidate.close()

    def _encode_report_payload(self, sanitized: Report) -> bytes:
        # Preserve custom store/context hooks on the legacy path. Stock stores
        # receive an exact, privately prepared core Report from the sanitizer.
        stream = (
            self.stream_reports
            and type(self) is FindingStore
            and type(sanitized) is Report
            and "_inject_trusted_report_join_context" not in vars(self)
        )
        if stream:
            payload = self._project_stream_report_payload(sanitized)
            encoded_payload, size = encode_json_with_limit(
                payload, max_bytes=MAX_STORED_REPORT_BYTES,
            )
        else:
            payload = sanitized.model_dump(
                mode="json",
                exclude={"assets": {"__all__": {"content", "sourcemap_content"}}},
            )
            payload[_REDACTION_PROFILE_FIELD] = _REDACTION_PROFILE_VERSION
            self._inject_trusted_report_join_context(sanitized, payload)
            self._inject_trusted_source_redaction_authority(sanitized, payload)
            encoded_payload = json.dumps(payload, indent=2, ensure_ascii=True).encode("utf-8")
            size = len(encoded_payload)
        if size > MAX_STORED_REPORT_BYTES:
            raise ReportSizeLimitError(size_bytes=size, max_bytes=MAX_STORED_REPORT_BYTES)
        assert encoded_payload is not None
        return encoded_payload

    async def get_report(self, report_id: str) -> Report | None:
        """Get a report by ID."""
        if not is_portable_component(report_id):
            return None
        snapshot = await asyncio.to_thread(
            read_visible_report_snapshot,
            self.base_path,
            report_id,
        )
        if snapshot is None:
            return None
        committed_job_id = snapshot.head.job_id if snapshot.head is not None else None
        report = decode_report_with_source_redaction_authority(
            materialize_report_snapshot(snapshot, job_path=self.base_path),
            report_head_key=snapshot.report_head_key,
            authenticated=committed_job_id is not None,
        )
        if (
            report.id != report_id
            or report.id != snapshot.report_id
            or (committed_job_id is not None and report.job_id != committed_job_id)
        ):
            raise ValueError("stored report identity does not match its path")
        return report

    async def get_authenticated_decoded_report_snapshot(
        self,
        report_id: str,
        *,
        expected_job_id: str,
    ) -> AuthenticatedDecodedReportSnapshot | None:
        """Decode one exact authenticated report/key/HEAD generation in a single read."""

        if not is_portable_component(report_id):
            return None
        validate_portable_component(expected_job_id, label="expected job id")
        snapshot = await asyncio.to_thread(
            read_authenticated_report_snapshot,
            self.base_path,
            report_id,
            expected_job_id=expected_job_id,
        )
        if snapshot is None:
            return None
        report = decode_report_with_source_redaction_authority(
            materialize_report_snapshot(snapshot, job_path=self.base_path),
            report_head_key=snapshot.report_head_key,
            authenticated=True,
        )
        if (
            report.id != report_id
            or report.id != snapshot.head.report_id
            or report.job_id != expected_job_id
            or report.job_id != snapshot.head.job_id
        ):
            raise ValueError("stored report identity does not match its authenticated commit")
        return AuthenticatedDecodedReportSnapshot(
            head=snapshot.head,
            report=report,
            report_head_key=snapshot.report_head_key,
        )

    async def list_reports(self) -> list[str]:
        """List all report IDs."""
        return await asyncio.to_thread(list_visible_report_ids, self.base_path)

    async def get_latest_report(self) -> Report | None:
        """Get the most recently written report for this job."""
        snapshot = await asyncio.to_thread(
            read_visible_report_snapshot,
            self.base_path,
            None,
        )
        if snapshot is None:
            return None
        report = decode_report_with_source_redaction_authority(
            materialize_report_snapshot(snapshot, job_path=self.base_path),
            report_head_key=snapshot.report_head_key,
            authenticated=snapshot.head is not None,
        )
        if report.id != snapshot.report_id or (
            snapshot.head is not None and report.job_id != snapshot.head.job_id
        ):
            raise ValueError("stored report identity does not match its path")
        return report

    def _commit_report(
        self,
        file_path: Path,
        job_id: str,
        report_id: str,
        proposed_key: bytes,
        proposed_payload: bytes | StagedReportPayload | _PendingReportPackage,
        prepare_payload: Callable[[bytes], bytes | StagedReportPayload | _PendingReportPackage],
        *, precommit_check: Callable[[ReportCommitPlan], None] | None = None,
    ) -> None:
        transaction_path = report_transaction_path(self.base_path)
        with ExitStack() as recovery_buffers, atomic_file_transaction(
            transaction_path,
            include_parent_directory=True,
        ) as transaction:
            state = _read_writer_state_locked(
                transaction,
                self.base_path,
                expected_job_id=job_id,
            )
            key = state.key if state is not None else proposed_key
            payload = (
                proposed_payload if hmac.compare_digest(key, proposed_key) else prepare_payload(key)
            )
            streamed = type(payload) in (StagedReportPayload, _PendingReportPackage)
            payload_size = (
                payload.size_bytes if type(payload) is StagedReportPayload
                else 0 if type(payload) is _PendingReportPackage else len(cast(bytes, payload))
            )
            if payload_size > MAX_STORED_REPORT_BYTES:
                raise ReportSizeLimitError(
                    size_bytes=payload_size,
                    max_bytes=MAX_STORED_REPORT_BYTES,
                )

            manifest: _LegacyManifest | None = None
            prior_head: ReportCommitHead | None = None
            inventory: _ReportHeadInventory | None = None
            active_payload: bytes | StagedReportPayload | None = None
            historical_repairs: tuple[tuple[Path, bytes | StagedReportPayload], ...] = ()
            referenced_stages: frozenset[Path] = frozenset()
            if state is None:
                manifest = _legacy_manifest_locked(transaction, self.base_path)
                previous_sequence = 0
            else:
                inventory = _read_report_head_inventory_locked(
                    transaction,
                    job_path=self.base_path,
                    expected_job_id=job_id,
                    key=key,
                )
                if state.phase == "pending":
                    _validate_pending_projection_inventory(inventory)
                    manifest = _validate_pending_manifest_locked(
                        transaction,
                        self.base_path,
                        state,
                    )
                    if state.head is None:
                        raise ReportHeadIntegrityError("pending report state has no candidate HEAD")
                    prior_head = state.head
                    validate_stage = (
                        _validate_optional_stage_stream_locked
                        if streamed
                        else _read_optional_stage_payload_locked
                    )
                    validate_stage(
                        transaction,
                        self.base_path,
                        prior_head,
                    )
                    previous_sequence = 0
                    referenced_stages = frozenset({_report_stage_path(self.base_path, prior_head)})
                elif state.phase == "active":
                    if state.head is None:
                        raise ReportHeadIntegrityError("active report state has no canonical HEAD")
                    _resolve_report_head_locked(
                        transaction,
                        job_path=self.base_path,
                        expected_job_id=job_id,
                        report_id=None,
                        state=state,
                        inventory=inventory,
                    )
                    prior_head = state.head
                    validate_stage = (
                        _validate_optional_stage_stream_locked
                        if streamed
                        else _read_optional_stage_payload_locked
                    )
                    validate_stage(
                        transaction,
                        self.base_path,
                        prior_head,
                    )
                    if streamed:
                        active_payload = _stage_active_recovery_locked(
                            transaction, self.base_path, prior_head, self._findings_path,
                        )
                        recovery_buffers.callback(active_payload.close)
                    else:
                        active_payload = _read_active_payload_locked(
                            transaction, self.base_path, prior_head,
                        )
                    _validate_existing_package(active_payload, job_path=self.base_path, head=prior_head)
                    previous_sequence = prior_head.sequence
                    referenced_stages = frozenset({_report_stage_path(self.base_path, prior_head)})
                else:
                    prior_head = _resolve_report_head_locked(
                        transaction,
                        job_path=self.base_path,
                        expected_job_id=job_id,
                        report_id=None,
                        state=state,
                        inventory=inventory,
                    )
                    if prior_head is None:
                        raise ReportHeadIntegrityError(
                            "historical active report key has no authenticated HEAD"
                        )
                    historical_repairs = _validate_historical_payloads_locked(
                        transaction,
                        self.base_path,
                        inventory,
                        recovery_buffers=(
                            recovery_buffers if streamed else None
                        ),
                        directory=self._findings_path,
                    )
                    previous_sequence = prior_head.sequence
                    referenced_stages = frozenset(
                        _report_stage_path(self.base_path, exact_head)
                        for exact_head in inventory.exact.values()
                    )

            if previous_sequence >= _MAX_REPORT_SEQUENCE:
                raise OverflowError("report commit sequence is exhausted")
            commit_nonce = os.urandom(32).hex()
            package_activation_started = False
            package = None
            if type(payload) is _PendingReportPackage:
                from bundleInspector.storage.report_package import prepare_report_package_v2

                if self.report_package_max_bytes is None:
                    raise ValueError("report package publication is not enabled")
                package = prepare_report_package_v2(
                    payload.projection, job_path=self.base_path, job_id=job_id, report_id=report_id,
                    sequence=previous_sequence + 1, commit_nonce=commit_nonce,
                    logical_size_bytes=payload.logical_size_bytes,
                    max_total_bytes=self.report_package_max_bytes,
                )

                def cleanup_package() -> None:
                    # Once activation has started an I/O exception may mean the
                    # new HEAD committed. Preserve its pages in every ambiguous
                    # case; retained orphan generations count against quota.
                    if not package_activation_started:
                        package.cleanup_uncommitted()

                recovery_buffers.callback(cleanup_package)
                package.validate_pages()
                payload = package.manifest_payload
                payload_size = len(payload)
                if payload_size > MAX_STORED_REPORT_BYTES:
                    raise ReportSizeLimitError(
                        size_bytes=payload_size, max_bytes=MAX_STORED_REPORT_BYTES,
                    )
            # Pending packages have been replaced by their manifest bytes above.
            committed_payload = cast("bytes | StagedReportPayload", payload)
            head = _authenticated_commit_head(
                ReportCommitHead(
                    job_id=job_id,
                    report_id=report_id,
                    sequence=previous_sequence + 1,
                    commit_nonce=commit_nonce,
                    size_bytes=payload_size,
                    content_sha256=(
                        payload.content_sha256 if type(payload) is StagedReportPayload
                        else hashlib.sha256(cast(bytes, committed_payload)).hexdigest()
                    ),
                    authentication="",
                ),
                key,
            )
            stage_path = _report_stage_path(self.base_path, head)
            exact_temps = inventory.exact_temps if inventory is not None else ()
            cleanup_candidates = (
                *_collect_state_atomic_temps(self.base_path),
                *_collect_report_cleanup_candidates(
                    self.base_path,
                    referenced_stages=referenced_stages,
                    exact_temps=exact_temps,
                ),
            )
            _preflight_regular_paths(cleanup_candidates)

            preflight_targets = {
                report_head_key_path(self.base_path),
                file_path,
                report_commit_head_path(self.base_path, report_id),
                latest_report_head_path(self.base_path),
                stage_path,
            }
            if state is not None and state.phase == "active" and state.head is not None:
                preflight_targets.update(
                    {
                        self.base_path / "reports" / f"{state.head.report_id}.json",
                        report_commit_head_path(self.base_path, state.head.report_id),
                    }
                )
            preflight_targets.update(path for path, _payload in historical_repairs)
            for target in sorted(preflight_targets, key=lambda path: str(path)):
                _preflight_replace_target(target)

            if precommit_check is not None:
                existing_head = (
                    _resolve_report_head_locked(
                        transaction, job_path=self.base_path, expected_job_id=job_id,
                        report_id=report_id, state=state, inventory=inventory,
                    ) if state is not None else None
                )
                precommit_check(ReportCommitPlan(
                    head=head,
                    previous_head=(
                        prior_head if state is not None and state.phase != "pending" else None
                    ),
                    existing_report=(
                        existing_head is not None
                        or (manifest is not None and any(
                            entry.report_id == report_id for entry in manifest.entries
                        ))
                    ),
                ))

            for candidate in cleanup_candidates:
                _unlink_verified_locked(transaction, candidate)
            for stable_path, historical_payload in historical_repairs:
                _write_verified_locked(
                    transaction,
                    stable_path,
                    historical_payload,
                    max_bytes=MAX_STORED_REPORT_BYTES,
                )
            if (
                state is not None
                and state.phase == "active"
                and inventory is not None
                and active_payload is not None
            ):
                _repair_active_projections_locked(
                    transaction,
                    self.base_path,
                    state,
                    inventory=inventory,
                    payload=active_payload,
                )

            if state is None or state.phase == "pending":
                if manifest is None:
                    raise ReportHeadIntegrityError("pending transition has no legacy manifest")
                pending = _ReportHeadKeyState(
                    key=key,
                    phase="pending",
                    head=head,
                    manifest_count=len(manifest.entries),
                    manifest_bytes=manifest.total_bytes,
                    manifest_root=manifest.root,
                )
                _write_verified_locked(
                    transaction,
                    report_head_key_path(self.base_path),
                    _encode_report_key_state(pending),
                    max_bytes=MAX_REPORT_KEY_STATE_BYTES,
                )

            _write_verified_locked(
                transaction,
                stage_path,
                committed_payload,
                max_bytes=MAX_STORED_REPORT_BYTES,
            )

            active = _ReportHeadKeyState(key=key, phase="active", head=head)
            if package is not None:
                package.validate_pages()
            package_activation_started = True
            try:
                _write_verified_locked(
                    transaction,
                    report_head_key_path(self.base_path),
                    _encode_report_key_state(active),
                    max_bytes=MAX_REPORT_KEY_STATE_BYTES,
                )
            except AtomicCommitError:
                raise
            except Exception:
                if state is not None and state.phase == "active":
                    _unlink_verified_locked(transaction, stage_path)
                raise
            _write_verified_locked(
                transaction,
                file_path,
                committed_payload,
                max_bytes=MAX_STORED_REPORT_BYTES,
            )
            _write_verified_locked(
                transaction,
                report_commit_head_path(self.base_path, report_id),
                encode_report_commit_head(head, key=key),
                max_bytes=MAX_REPORT_HEAD_BYTES,
            )
            _write_verified_locked(
                transaction,
                latest_report_head_path(self.base_path),
                encode_latest_report_head(head, key=key),
                max_bytes=MAX_REPORT_HEAD_BYTES,
            )
            if prior_head is not None and prior_head.commit_nonce != head.commit_nonce:
                for prior_stage in sorted(
                    referenced_stages,
                    key=lambda path: path.name,
                ):
                    _unlink_verified_locked(transaction, prior_stage)
            _unlink_verified_locked(
                transaction,
                stage_path,
            )

    def _write_checkpoint_transaction(self, payload: bytes) -> None:
        sealed = self._seal_checkpoint(payload)
        atomic_write_bytes(self._checkpoint_path, sealed)

    async def store_checkpoint(self, checkpoint: PipelineCheckpoint) -> Path:
        """Store a pipeline checkpoint for stage resume.

        Writes to a temp file then atomically renames it into place, so a reader
        (or a `--resume` on the next run) never observes a half-written file, and
        the lock orders writers until sealing and publication have both settled.
        Cancellation waits for the owned I/O thread before releasing the lock,
        then propagates without acknowledging the write. This is not an I/O deadline.
        """
        payload = checkpoint.model_dump_json(indent=2).encode("utf-8")
        envelope_bytes = len(payload) + _CHECKPOINT_ENVELOPE_OVERHEAD
        if envelope_bytes > _MAX_CHECKPOINT_BYTES:
            raise CheckpointSizeLimitError(
                envelope_bytes=envelope_bytes,
                max_bytes=_MAX_CHECKPOINT_BYTES,
            )
        async with self._checkpoint_lock:
            writer = asyncio.create_task(
                asyncio.to_thread(self._write_checkpoint_transaction, payload)
            )
            cancellation: asyncio.CancelledError | None = None
            while not writer.done():
                try:
                    await asyncio.shield(writer)
                except asyncio.CancelledError as exc:
                    if cancellation is None:
                        cancellation = exc
                except BaseException:
                    # Retrieve the original writer failure below, after settlement.
                    break
            try:
                writer.result()
            finally:
                if cancellation is not None:
                    raise cancellation
        return self._checkpoint_path

    async def create_analysis_finding_journal(self, job_id: str) -> AnalysisFindingJournal:
        """Open the native raw analysis journal using the checkpoint key lifecycle."""
        from bundleInspector.core.resource_admission import settled_io
        from bundleInspector.storage.analysis_finding_journal import AnalysisFindingJournal

        validate_portable_component(job_id, label="job_id")

        def create() -> AnalysisFindingJournal:
            directory = self.base_path / "analysis-findings"
            # Existing records must never become associated with a newly minted key.
            cipher = (
                self._existing_checkpoint_cipher() if directory.exists()
                else self._checkpoint_cipher()
            )
            return AnalysisFindingJournal(
                directory, job_id=job_id, cipher=cipher,
                degradation_ledger=self._journal_degradation_ledger(),
                admission=self._analysis_finding_admission(),
            )

        return await settled_io(create)

    def _analysis_finding_admission(self) -> AnalysisFindingAdmission:
        from bundleInspector.storage.analysis_finding_journal import AnalysisFindingAdmission

        if self._journal_admission is None:
            self._journal_admission = AnalysisFindingAdmission()
        return self._journal_admission

    def open_analysis_finding_admission(
        self, *, later_copies: int, base: JournalFindings | None = None,
    ) -> None:
        """Start the run's analysis admission (`AnalysisFindingAdmission.open`): the journals of this
        store keep room for ``later_copies`` full copies of the analysis findings, ``base`` the
        findings the run resumes from."""
        self._analysis_finding_admission().open(later_copies, base)

    def _journal_degradation_ledger(self) -> AnalysisFindingDegradationLedger:
        from bundleInspector.storage.analysis_finding_journal import (
            AnalysisFindingDegradationLedger,
        )

        if self._journal_degradation is None:
            self._journal_degradation = AnalysisFindingDegradationLedger()
        return self._journal_degradation

    def drain_analysis_finding_degradation(self) -> AnalysisFindingDegradation | None:
        """Findings the journals of this store stored differently since the last drain (R2-01b at
        the journal layer: `AnalysisFindingDegradation`); ``None`` when there are none."""
        ledger = self._journal_degradation
        return None if ledger is None else ledger.drain()

    async def get_checkpoint_findings(self, checkpoint: PipelineCheckpoint) -> list[Finding] | JournalFindings:
        """Validate every referenced page, retaining only checkpoint descriptors."""
        from bundleInspector.core.resource_admission import settled_io
        from bundleInspector.storage.analysis_finding_journal import (
            AnalysisFindingJournal,
            JournalFindings,
        )

        if checkpoint.schema_version not in (3, 4):
            return checkpoint.findings
        checkpoint.validate_checkpoint()

        def restore() -> JournalFindings:
            journal = AnalysisFindingJournal(
                self.base_path / "analysis-findings", job_id=checkpoint.job_id,
                cipher=self._existing_checkpoint_cipher(), existing_only=True,
                degradation_ledger=self._journal_degradation_ledger(),
                admission=self._analysis_finding_admission(),
            )
            journal.validate(checkpoint.finding_blocks)
            return JournalFindings(journal, checkpoint.finding_blocks)

        return await settled_io(restore)

    async def get_checkpoint(
        self, *, referenced_findings: bool = False,
    ) -> PipelineCheckpoint | None:
        """Load an authenticated bounded checkpoint, rejecting legacy plaintext."""
        try:
            payload = await asyncio.to_thread(
                atomic_read_bytes_bounded,
                self._checkpoint_path,
                max_bytes=_MAX_CHECKPOINT_BYTES,
            )
        except FileNotFoundError:
            return None
        except AtomicReadLimitError:
            logger.warning(
                "checkpoint_size_limit_exceeded",
                path=str(self._checkpoint_path),
                max_bytes=_MAX_CHECKPOINT_BYTES,
            )
            return None
        if not payload.startswith(_CHECKPOINT_MAGIC):
            logger.warning(
                "checkpoint_untrusted_plaintext_rejected",
                path=str(self._checkpoint_path),
            )
            return None

        try:
            cipher = await asyncio.to_thread(self._existing_checkpoint_cipher)
        except FileNotFoundError:
            logger.warning(
                "checkpoint_key_missing",
                path=str(self._checkpoint_key_path),
            )
            return None
        decoded = await asyncio.to_thread(self._open_checkpoint_with_cipher, payload, cipher)
        checkpoint = PipelineCheckpoint.model_validate_json(decoded)
        if checkpoint.schema_version in (3, 4) and not referenced_findings:
            from bundleInspector.core.resource_admission import settled_io

            findings = await self.get_checkpoint_findings(checkpoint)
            if checkpoint.schema_version == 4:
                from bundleInspector.core.terminal_analysis import hydrate_terminal_checkpoint
                from bundleInspector.storage.analysis_finding_journal import JournalFindings

                if type(findings) is not JournalFindings:
                    raise ValueError("terminal checkpoint requires authenticated journal findings")
                checkpoint = await settled_io(hydrate_terminal_checkpoint, checkpoint, findings)
            else:
                checkpoint = checkpoint.model_copy(update={
                    "schema_version": 2,
                    "findings": await settled_io(list, findings),
                    "finding_blocks": [],
                })
        return checkpoint

    @staticmethod
    def _validate_checkpoint_key(key: bytes) -> bytes:
        if len(key) != _CHECKPOINT_KEY_BYTES:
            raise ValueError("invalid checkpoint encryption key")
        return key

    def _load_or_create_checkpoint_key(self) -> bytes:
        try:
            return self._validate_checkpoint_key(
                load_or_create_key(
                    self._checkpoint_key_path,
                    length=_CHECKPOINT_KEY_BYTES,
                )
            )
        except ValueError as exc:
            raise ValueError("invalid checkpoint encryption key") from exc

    def _load_existing_checkpoint_key(self) -> bytes:
        try:
            return self._validate_checkpoint_key(
                atomic_read_bytes_bounded(
                    self._checkpoint_key_path,
                    max_bytes=_CHECKPOINT_KEY_BYTES,
                )
            )
        except ValueError as exc:
            raise ValueError("invalid checkpoint encryption key") from exc

    def _checkpoint_cipher(self) -> AESGCM:
        return AESGCM(self._load_or_create_checkpoint_key())

    def _existing_checkpoint_cipher(self) -> AESGCM:
        return AESGCM(self._load_existing_checkpoint_key())

    def _seal_checkpoint(self, payload: bytes) -> bytes:
        return self._seal_checkpoint_with_cipher(payload, self._checkpoint_cipher())

    def _seal_checkpoint_with_cipher(self, payload: bytes, cipher: AESGCM) -> bytes:
        nonce = os.urandom(12)
        ciphertext = cipher.encrypt(nonce, payload, self._checkpoint_path.name.encode("ascii"))
        return _CHECKPOINT_MAGIC + nonce + ciphertext

    def _open_checkpoint(self, payload: bytes) -> bytes:
        return self._open_checkpoint_with_cipher(
            payload,
            self._existing_checkpoint_cipher(),
        )

    @staticmethod
    def _inject_trusted_finding_join_context(
        finding: Finding,
        payload: dict[str, object],
    ) -> None:
        context = finding.dashboard_join_context
        if isinstance(context, DashboardFindingJoinContext):
            payload["dashboard_join_context"] = context.model_dump(mode="json")

    @classmethod
    def _inject_trusted_report_join_context(
        cls,
        report: Report,
        payload: dict[str, object],
    ) -> None:
        if dashboard_join_references(report) is None:
            return
        context = report.dashboard_join_context
        findings_payload = payload.get("findings")
        if (
            not isinstance(context, DashboardAnalysisJoinContext)
            or not isinstance(findings_payload, list)
            or len(findings_payload) != len(report.findings)
        ):
            raise ValueError("trusted report join context is inconsistent")
        payload["dashboard_join_context"] = context.model_dump(mode="json")
        for finding, finding_payload in zip(
            report.findings,
            findings_payload,
            strict=True,
        ):
            if not isinstance(finding_payload, dict):
                raise ValueError("trusted finding payload is inconsistent")
            cls._inject_trusted_finding_join_context(finding, finding_payload)

    @staticmethod
    def _inject_trusted_source_redaction_authority(
        report: Report,
        payload: dict[str, object],
    ) -> None:
        authority = report.source_redaction_authority
        if type(authority) in {
            SourceRedactionAuthority,
            SourceRedactionAuthorityV2,
        }:
            assert authority is not None
            authority_payload = authority.model_dump(mode="json")
            if type(authority) is SourceRedactionAuthorityV2 and not authority.protected_intervals:
                authority_payload.pop("protected_intervals", None)
            payload["source_redaction_authority"] = authority_payload

    def _open_checkpoint_with_cipher(self, payload: bytes, cipher: AESGCM) -> bytes:
        minimum_size = len(_CHECKPOINT_MAGIC) + 12 + 16
        if len(payload) < minimum_size:
            raise ValueError("invalid sealed checkpoint")
        nonce_start = len(_CHECKPOINT_MAGIC)
        nonce = payload[nonce_start : nonce_start + 12]
        ciphertext = payload[nonce_start + 12 :]
        return cipher.decrypt(nonce, ciphertext, self._checkpoint_path.name.encode("ascii"))


_NATIVE_STORE_REPORT = FindingStore.store_report
_NATIVE_STORE_FINDING = FindingStore.store_finding
_NATIVE_STORAGE_SNAPSHOT = snapshot_report_for_storage

_NATIVE_ANALYSIS_JOURNAL_METHODS = {
    name: getattr(FindingStore, name)
    for name in (
        "store_checkpoint", "get_checkpoint", "create_analysis_finding_journal",
        "get_checkpoint_findings", "_write_checkpoint_transaction",
        "_seal_checkpoint", "_seal_checkpoint_with_cipher", "_open_checkpoint_with_cipher",
        "_checkpoint_cipher", "_existing_checkpoint_cipher",
    )
}


def supports_analysis_finding_journal(store: object) -> TypeGuard[FindingStore]:
    """Keep injected storage hooks on their existing native-list interface."""
    return type(store) is FindingStore and all(
        name not in vars(store)
        and getattr(getattr(store, name), "__func__", None) is native
        for name, native in _NATIVE_ANALYSIS_JOURNAL_METHODS.items()
    )

_NATIVE_STAGING_METHODS = {
    name: getattr(getattr(FindingStore, name), "__func__", getattr(FindingStore, name))
    for name in (
        "_encode_report_payload", "_commit_report", "_commit_staged_report", "_stage_report_payload",
        "_project_stream_report_payload", "_inject_trusted_report_join_context",
        "_inject_trusted_finding_join_context", "_inject_trusted_source_redaction_authority",
        "_try_store_spooled_report", "_stage_projected_report_payload", "_commit_finalized_report",
    )
}

_NATIVE_JOURNAL_STORE_METHODS = {
    name: getattr(FindingStore, name)
    for name in ("store_journal_report", "_try_store_journal_report")
}


def supports_journal_report_storage(store: object) -> bool:
    from bundleInspector.reporter import redaction

    return (
        _supports_staged_report_payload(store)
        and _supports_owned_storage_preparation(prepare_sanitized_source_redaction_authority)
        and snapshot_report_for_storage is _NATIVE_STORAGE_SNAPSHOT
        and redaction.snapshot_report_for_storage is _NATIVE_STORAGE_SNAPSHOT
        and all(
            name not in vars(store)
            and getattr(getattr(store, name), "__func__", None) is native
            for name, native in _NATIVE_JOURNAL_STORE_METHODS.items()
        )
    )


def _supports_staged_report_payload(store: object) -> bool:
    if not supports_report_source_reader(store) or not store.stream_reports:
        return False
    return all(
        name not in vars(store)
        and getattr(getattr(store, name), "__func__", getattr(store, name)) is native
        for name, native in _NATIVE_STAGING_METHODS.items()
    )


def supports_report_source_reader(store: object) -> TypeGuard[FindingStore]:
    """Custom store call signatures retain their existing body-owning contract."""
    return (
        type(store) is FindingStore
        and "store_report" not in vars(store)
        and getattr(store.store_report, "__func__", None) is _NATIVE_STORE_REPORT
    )


async def store_finding_copies(
    store: FindingStore, findings: Sequence[Finding],
) -> list[tuple[Finding, Exception]]:
    """Write the findings of a report that is about to be stored as files of their own.

    Returns the findings that could not be written, in order, each with its error. The files repeat
    what the report holds, so they are not synced one by one. A store with a `store_finding` of its
    own gets every finding through that method.
    """
    if (
        type(store) is FindingStore
        and FindingStore.store_finding is _NATIVE_STORE_FINDING
        and "store_finding" not in vars(store)
    ):
        return await asyncio.to_thread(store._store_finding_copies, findings)

    async def stored(finding: Finding) -> Exception | None:
        try:
            await store.store_finding(finding)
        except Exception as error:
            return error
        return None

    errors = await asyncio.gather(*map(stored, findings))
    return [
        (finding, error) for finding, error in zip(findings, errors, strict=True) if error is not None
    ]
