"""Closed, bounded schemas and readers for authenticated chunked report packages."""

from __future__ import annotations

import hashlib
import json
import os
import stat
from collections.abc import Callable, Iterator, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

from bundleInspector.storage.atomic import AtomicReadLimitError, atomic_read_bytes_bounded
from bundleInspector.storage.identifiers import is_portable_component, is_reparse_path

REPORT_MANIFEST_SCHEMA_REVISION = "bundleinspector.report-manifest/v2"
REPORT_CHUNK_SCHEMA_REVISION = "bundleinspector.report-chunk/v2"
REPORT_PACKAGE_DIRECTORY_PREFIX = ".report-package-"
REPORT_PACKAGE_STAGE_DIRECTORY_PREFIX = ".report-package-stage-"
REPORT_PACKAGE_MANIFEST_NAME = "manifest.json"
REPORT_PACKAGE_CHUNKS_DIRECTORY_NAME = "chunks"
REPORT_PACKAGE_INDEX_NAME = "index.html"

MAX_REPORT_MANIFEST_BYTES = 1024 * 1024
MAX_REPORT_CHUNK_BYTES = 8 * 1024 * 1024
TARGET_REPORT_CHUNK_BYTES = 4 * 1024 * 1024
MAX_REPORT_CHUNK_RECORDS = 8192
MAX_REPORT_PACKAGE_CHUNKS = 4096
MAX_REPORT_PACKAGE_BYTES = MAX_REPORT_CHUNK_BYTES * MAX_REPORT_PACKAGE_CHUNKS
MAX_REPORT_PACKAGE_INDEX_BYTES = 8 * 1024 * 1024
MAX_REPORT_PACKAGE_DIRECTORIES = 4096

ReportChunkKind = Literal["metadata", "assets", "findings", "correlations", "clusters"]
_REPORT_SECTION_KINDS: tuple[ReportChunkKind, ...] = (
    "assets",
    "findings",
    "correlations",
    "clusters",
)
_REPORT_CHUNK_KIND_ORDER: tuple[ReportChunkKind, ...] = ("metadata", *_REPORT_SECTION_KINDS)
_LOWER_HEX = frozenset("0123456789abcdef")


class ReportPackageIntegrityError(ValueError):
    """An authenticated package is malformed, incomplete, or inconsistent."""


class ReportPackageLimitError(ValueError):
    """A package component exceeds a closed storage limit."""


class _ClosedPackageModel(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, strict=True)


class ReportPackageSummaryV2(_ClosedPackageModel):
    total_js_files: int = Field(ge=0)
    total_findings: int = Field(ge=0)
    findings_by_severity: dict[str, int] = Field(default_factory=dict)
    findings_by_category: dict[str, int] = Field(default_factory=dict)
    findings_by_tier: dict[str, int] = Field(default_factory=dict)
    total_correlations: int = Field(ge=0)
    total_clusters: int = Field(ge=0)

    @model_validator(mode="after")
    def _validate_bucket_counts(self) -> ReportPackageSummaryV2:
        for bucket in (
            self.findings_by_severity,
            self.findings_by_category,
            self.findings_by_tier,
        ):
            if any(not key or isinstance(value, bool) or value < 0 for key, value in bucket.items()):
                raise ValueError("report package summary buckets are malformed")
        return self


class ReportPackageRecordCountsV2(_ClosedPackageModel):
    metadata: int = Field(default=1, ge=1, le=1)
    assets: int = Field(ge=0)
    findings: int = Field(ge=0)
    correlations: int = Field(ge=0)
    clusters: int = Field(ge=0)


class ReportChunkDescriptorV2(_ClosedPackageModel):
    kind: ReportChunkKind
    ordinal_start: int = Field(ge=0)
    ordinal_end: int = Field(gt=0)
    record_count: int = Field(gt=0, le=MAX_REPORT_CHUNK_RECORDS)
    byte_length: int = Field(gt=0, le=MAX_REPORT_CHUNK_BYTES)
    sha256: str
    schema_revision: Literal["bundleinspector.report-chunk/v2"] = REPORT_CHUNK_SCHEMA_REVISION
    commit_nonce: str

    @model_validator(mode="after")
    def _validate_identity(self) -> ReportChunkDescriptorV2:
        if self.ordinal_end - self.ordinal_start != self.record_count:
            raise ValueError("report chunk ordinal range does not match record count")
        _require_lower_hex(self.sha256, label="report chunk digest")
        _require_lower_hex(self.commit_nonce, label="report chunk commit nonce")
        return self


class ReportChunkPageV2(_ClosedPackageModel):
    kind: ReportChunkKind
    ordinal_start: int = Field(ge=0)
    ordinal_end: int = Field(gt=0)
    record_count: int = Field(gt=0, le=MAX_REPORT_CHUNK_RECORDS)
    schema_revision: Literal["bundleinspector.report-chunk/v2"] = REPORT_CHUNK_SCHEMA_REVISION
    commit_nonce: str
    records: tuple[object, ...] = Field(max_length=MAX_REPORT_CHUNK_RECORDS)

    @model_validator(mode="after")
    def _validate_page(self) -> ReportChunkPageV2:
        if (
            self.ordinal_end - self.ordinal_start != self.record_count
            or len(self.records) != self.record_count
        ):
            raise ValueError("report chunk page range does not match its records")
        _require_lower_hex(self.commit_nonce, label="report chunk commit nonce")
        return self


class ReportManifestV2(_ClosedPackageModel):
    schema_revision: Literal["bundleinspector.report-manifest/v2"] = (
        REPORT_MANIFEST_SCHEMA_REVISION
    )
    job_id: str
    report_id: str
    generation_sequence: int = Field(ge=1, le=(1 << 63) - 1)
    commit_nonce: str
    logical_byte_length: int = Field(gt=0, le=MAX_REPORT_PACKAGE_BYTES)
    logical_sha256: str
    total_chunk_bytes: int = Field(gt=0, le=MAX_REPORT_PACKAGE_BYTES)
    summary: ReportPackageSummaryV2
    record_counts: ReportPackageRecordCountsV2
    chunks: tuple[ReportChunkDescriptorV2, ...] = Field(
        min_length=1,
        max_length=MAX_REPORT_PACKAGE_CHUNKS,
    )

    @model_validator(mode="after")
    def _validate_manifest(self) -> ReportManifestV2:
        if not is_portable_component(self.job_id):
            raise ValueError("report package job identity is malformed")
        if not is_portable_component(self.report_id):
            raise ValueError("report package report identity is malformed")
        _require_lower_hex(self.commit_nonce, label="report package commit nonce")
        _require_lower_hex(self.logical_sha256, label="report package logical digest")

        expected_ordinals: dict[ReportChunkKind, int] = dict.fromkeys(
            _REPORT_CHUNK_KIND_ORDER,
            0,
        )
        previous_kind_index = -1
        total_chunk_bytes = 0
        for descriptor in self.chunks:
            kind_index = _REPORT_CHUNK_KIND_ORDER.index(descriptor.kind)
            if kind_index < previous_kind_index:
                raise ValueError("report chunk descriptors are not canonically ordered")
            previous_kind_index = kind_index
            if descriptor.commit_nonce != self.commit_nonce:
                raise ValueError("report chunk commit nonce does not match manifest")
            if descriptor.ordinal_start != expected_ordinals[descriptor.kind]:
                raise ValueError("report chunk ordinal coverage is not contiguous")
            expected_ordinals[descriptor.kind] = descriptor.ordinal_end
            total_chunk_bytes += descriptor.byte_length
            if total_chunk_bytes > MAX_REPORT_PACKAGE_BYTES:
                raise ValueError("report chunk aggregate exceeds its byte limit")

        expected_counts = self.record_counts.model_dump()
        if expected_ordinals != expected_counts:
            raise ValueError("report chunk coverage does not match manifest record counts")
        if total_chunk_bytes != self.total_chunk_bytes:
            raise ValueError("report chunk byte total does not match manifest")
        metadata_chunks = [chunk for chunk in self.chunks if chunk.kind == "metadata"]
        if len(metadata_chunks) != 1:
            raise ValueError("report package requires exactly one metadata chunk")
        return self


@dataclass(frozen=True, slots=True)
class PreparedReportChunkV2:
    descriptor: ReportChunkDescriptorV2
    payload: bytes = field(repr=False)


@dataclass(frozen=True, slots=True)
class PreparedReportPackageV2:
    manifest: ReportManifestV2
    manifest_payload: bytes = field(repr=False)
    chunks: tuple[PreparedReportChunkV2, ...] = field(repr=False)
    # The optional shell is deliberately excluded from canonical package authority. Consumers
    # must treat it only as presentation material, never as report or finding authority.
    index_html: bytes | None = field(default=None, repr=False)


@dataclass(frozen=True, slots=True)
class AuthenticatedReportPackageV2:
    """Authenticated manifest plus a one-bounded-read-at-a-time page reader."""

    manifest: ReportManifestV2
    _package_root: Path = field(repr=False)
    _read_bytes: Callable[..., bytes] = field(
        default=atomic_read_bytes_bounded,
        repr=False,
        compare=False,
    )

    def iter_descriptors(
        self,
        kind: str | None = None,
    ) -> Iterator[ReportChunkDescriptorV2]:
        if kind is not None and kind not in _REPORT_CHUNK_KIND_ORDER:
            raise ValueError("unsupported report chunk kind")
        return (
            descriptor
            for descriptor in self.manifest.chunks
            if kind is None or descriptor.kind == kind
        )

    def read_page(self, descriptor: ReportChunkDescriptorV2) -> ReportChunkPageV2:
        if descriptor not in self.manifest.chunks:
            raise ReportPackageIntegrityError("chunk descriptor is not in the manifest")
        _validate_package_directories(self._package_root)
        path = report_chunk_path(self._package_root, descriptor)
        try:
            payload = self._read_bytes(path, max_bytes=descriptor.byte_length)
        except (FileNotFoundError, AtomicReadLimitError, OSError) as exc:
            raise ReportPackageIntegrityError("authenticated report chunk is unavailable") from exc
        if len(payload) != descriptor.byte_length or not _digest_matches(
            payload,
            descriptor.sha256,
        ):
            raise ReportPackageIntegrityError("authenticated report chunk digest is invalid")
        page = decode_report_chunk_page_v2(payload)
        if (
            page.kind != descriptor.kind
            or page.ordinal_start != descriptor.ordinal_start
            or page.ordinal_end != descriptor.ordinal_end
            or page.record_count != descriptor.record_count
            or page.schema_revision != descriptor.schema_revision
            or page.commit_nonce != descriptor.commit_nonce
        ):
            raise ReportPackageIntegrityError("report chunk does not match its descriptor")
        return page

    def reconstruct_payload(self) -> bytes:
        metadata: dict[str, object] | None = None
        sections: dict[str, list[object]] = {kind: [] for kind in _REPORT_SECTION_KINDS}
        for descriptor in self.manifest.chunks:
            page = self.read_page(descriptor)
            if descriptor.kind == "metadata":
                candidate = page.records[0]
                if not isinstance(candidate, dict):
                    raise ReportPackageIntegrityError("report metadata chunk is malformed")
                metadata = dict(candidate)
            else:
                sections[descriptor.kind].extend(page.records)
        if metadata is None or any(kind in metadata for kind in _REPORT_SECTION_KINDS):
            raise ReportPackageIntegrityError("report metadata projection is malformed")
        reconstructed = dict(metadata)
        reconstructed.update(sections)
        if reconstructed.get("id") != self.manifest.report_id:
            raise ReportPackageIntegrityError("report package report identity is inconsistent")
        if reconstructed.get("job_id") != self.manifest.job_id:
            raise ReportPackageIntegrityError("report package job identity is inconsistent")
        payload = canonical_json_bytes(reconstructed)
        if len(payload) != self.manifest.logical_byte_length or not _digest_matches(
            payload,
            self.manifest.logical_sha256,
        ):
            raise ReportPackageIntegrityError("reconstructed report digest is invalid")
        return payload

    def validate_pages(self) -> None:
        """Authenticate every bounded page without materializing the logical report."""
        for descriptor in self.manifest.chunks:
            self.read_page(descriptor)


def canonical_json_bytes(value: object) -> bytes:
    try:
        return json.dumps(
            value,
            ensure_ascii=True,
            allow_nan=False,
            sort_keys=True,
            separators=(",", ":"),
        ).encode("ascii")
    except (TypeError, ValueError, RecursionError) as exc:
        raise ReportPackageIntegrityError("report package JSON value is not canonicalizable") from exc


def prepare_report_package_v2(
    report_payload: bytes,
    *,
    job_id: str,
    report_id: str,
    generation_sequence: int,
    commit_nonce: str,
    index_html: bytes | None = None,
) -> PreparedReportPackageV2:
    """Split one sanitized report into independently bounded canonical record pages."""
    if index_html is not None and len(index_html) > MAX_REPORT_PACKAGE_INDEX_BYTES:
        raise ReportPackageLimitError("report package HTML shell exceeds its byte limit")
    decoded = _decode_closed_json_object(report_payload, label="report payload")
    if decoded.get("id") != report_id or decoded.get("job_id") != job_id:
        raise ReportPackageIntegrityError("report payload identity does not match package identity")
    _require_lower_hex(commit_nonce, label="report package commit nonce")

    section_records: dict[ReportChunkKind, list[object]] = {}
    for kind in _REPORT_SECTION_KINDS:
        value = decoded.get(kind)
        if not isinstance(value, list):
            raise ReportPackageIntegrityError(f"report section is not a list: {kind}")
        section_records[kind] = value
    metadata = {key: value for key, value in decoded.items() if key not in _REPORT_SECTION_KINDS}
    summary_value = metadata.get("summary")
    try:
        summary = ReportPackageSummaryV2.model_validate(summary_value)
    except (TypeError, ValueError) as exc:
        raise ReportPackageIntegrityError("report summary is malformed") from exc

    prepared_chunks: list[PreparedReportChunkV2] = _prepare_pages(
        "metadata",
        [metadata],
        commit_nonce=commit_nonce,
        max_pages=MAX_REPORT_PACKAGE_CHUNKS,
    )
    for kind in _REPORT_SECTION_KINDS:
        records = section_records[kind]
        if records:
            prepared_chunks.extend(
                _prepare_pages(
                    kind,
                    records,
                    commit_nonce=commit_nonce,
                    max_pages=MAX_REPORT_PACKAGE_CHUNKS - len(prepared_chunks),
                )
            )

    record_counts = ReportPackageRecordCountsV2(
        assets=len(section_records["assets"]),
        findings=len(section_records["findings"]),
        correlations=len(section_records["correlations"]),
        clusters=len(section_records["clusters"]),
    )
    logical_payload = canonical_json_bytes(decoded)
    manifest = ReportManifestV2(
        job_id=job_id,
        report_id=report_id,
        generation_sequence=generation_sequence,
        commit_nonce=commit_nonce,
        logical_byte_length=len(logical_payload),
        logical_sha256=hashlib.sha256(logical_payload).hexdigest(),
        total_chunk_bytes=sum(len(chunk.payload) for chunk in prepared_chunks),
        summary=summary,
        record_counts=record_counts,
        chunks=tuple(chunk.descriptor for chunk in prepared_chunks),
    )
    manifest_payload = canonical_json_bytes(manifest.model_dump(mode="json"))
    if len(manifest_payload) > MAX_REPORT_MANIFEST_BYTES:
        raise ReportPackageLimitError("report package manifest exceeds its byte limit")
    return PreparedReportPackageV2(
        manifest=manifest,
        manifest_payload=manifest_payload,
        chunks=tuple(prepared_chunks),
        index_html=index_html,
    )


def decode_report_manifest_v2(payload: bytes) -> ReportManifestV2:
    if len(payload) > MAX_REPORT_MANIFEST_BYTES:
        raise ReportPackageLimitError("report package manifest exceeds its byte limit")
    _decode_closed_json_object(payload, label="report package manifest")
    try:
        manifest = ReportManifestV2.model_validate_json(payload)
    except (TypeError, ValueError) as exc:
        raise ReportPackageIntegrityError("report package manifest is malformed") from exc
    if canonical_json_bytes(manifest.model_dump(mode="json")) != payload:
        raise ReportPackageIntegrityError("report package manifest is not canonical JSON")
    return manifest


def decode_report_chunk_page_v2(payload: bytes) -> ReportChunkPageV2:
    if len(payload) > MAX_REPORT_CHUNK_BYTES:
        raise ReportPackageLimitError("report chunk exceeds its byte limit")
    _decode_closed_json_object(payload, label="report chunk")
    try:
        page = ReportChunkPageV2.model_validate_json(payload)
    except (TypeError, ValueError) as exc:
        raise ReportPackageIntegrityError("report chunk is malformed") from exc
    if canonical_json_bytes(page.model_dump(mode="json")) != payload:
        raise ReportPackageIntegrityError("report chunk is not canonical JSON")
    return page


def report_package_root(job_path: Path, commit_nonce: str) -> Path:
    _require_lower_hex(commit_nonce, label="report package commit nonce")
    return job_path / "reports" / f"{REPORT_PACKAGE_DIRECTORY_PREFIX}{commit_nonce}"


def report_package_stage_root(job_path: Path, commit_nonce: str) -> Path:
    _require_lower_hex(commit_nonce, label="report package commit nonce")
    return job_path / "reports" / f"{REPORT_PACKAGE_STAGE_DIRECTORY_PREFIX}{commit_nonce}"


def report_package_chunks_path(package_root: Path) -> Path:
    return package_root / REPORT_PACKAGE_CHUNKS_DIRECTORY_NAME


def report_chunk_path(
    package_root: Path,
    descriptor: ReportChunkDescriptorV2,
) -> Path:
    return report_package_chunks_path(package_root) / (
        f"{descriptor.kind}-{descriptor.ordinal_start:016x}-{descriptor.ordinal_end:016x}.json"
    )


def open_authenticated_report_package_v2(
    job_path: Path,
    *,
    expected_job_id: str,
    expected_report_id: str,
    generation_sequence: int,
    commit_nonce: str,
    manifest_byte_length: int,
    manifest_sha256: str,
    logical_byte_length: int,
    logical_sha256: str,
    chunk_count: int,
    total_chunk_bytes: int,
    read_bytes: Callable[..., bytes] = atomic_read_bytes_bounded,
) -> AuthenticatedReportPackageV2:
    if not 0 < manifest_byte_length <= MAX_REPORT_MANIFEST_BYTES:
        raise ReportPackageIntegrityError("report package manifest length is invalid")
    package_root = report_package_root(job_path, commit_nonce)
    _validate_package_directories(package_root)
    manifest_path = package_root / REPORT_PACKAGE_MANIFEST_NAME
    try:
        payload = read_bytes(manifest_path, max_bytes=manifest_byte_length)
    except (FileNotFoundError, AtomicReadLimitError, OSError) as exc:
        raise ReportPackageIntegrityError("authenticated report manifest is unavailable") from exc
    if len(payload) != manifest_byte_length or not _digest_matches(payload, manifest_sha256):
        raise ReportPackageIntegrityError("authenticated report manifest digest is invalid")
    manifest = decode_report_manifest_v2(payload)
    if (
        manifest.job_id != expected_job_id
        or manifest.report_id != expected_report_id
        or manifest.generation_sequence != generation_sequence
        or manifest.commit_nonce != commit_nonce
        or manifest.logical_byte_length != logical_byte_length
        or manifest.logical_sha256 != logical_sha256
        or len(manifest.chunks) != chunk_count
        or manifest.total_chunk_bytes != total_chunk_bytes
    ):
        raise ReportPackageIntegrityError("report manifest does not match authenticated HEAD")
    return AuthenticatedReportPackageV2(
        manifest=manifest,
        _package_root=package_root,
        _read_bytes=read_bytes,
    )


def _prepare_pages(
    kind: ReportChunkKind,
    records: Sequence[object],
    *,
    commit_nonce: str,
    max_pages: int,
) -> list[PreparedReportChunkV2]:
    if max_pages <= 0:
        raise ReportPackageLimitError("report package exceeds its chunk-count limit")
    pages: list[PreparedReportChunkV2] = []
    ordinal = 0
    batch: list[object] = []
    estimated_bytes = 256
    for record in records:
        record_bytes = canonical_json_bytes(record)
        if len(record_bytes) + 512 > MAX_REPORT_CHUNK_BYTES:
            raise ReportPackageLimitError("one report record exceeds the chunk byte limit")
        if batch and (
            len(batch) >= MAX_REPORT_CHUNK_RECORDS
            or estimated_bytes + len(record_bytes) + 1 > TARGET_REPORT_CHUNK_BYTES
        ):
            if len(pages) >= max_pages:
                raise ReportPackageLimitError("report package exceeds its chunk-count limit")
            pages.append(_prepare_page(kind, ordinal, batch, commit_nonce=commit_nonce))
            ordinal += len(batch)
            batch = []
            estimated_bytes = 256
        batch.append(record)
        estimated_bytes += len(record_bytes) + 1
    if batch:
        if len(pages) >= max_pages:
            raise ReportPackageLimitError("report package exceeds its chunk-count limit")
        pages.append(_prepare_page(kind, ordinal, batch, commit_nonce=commit_nonce))
    return pages


def _prepare_page(
    kind: ReportChunkKind,
    ordinal_start: int,
    records: Sequence[object],
    *,
    commit_nonce: str,
) -> PreparedReportChunkV2:
    ordinal_end = ordinal_start + len(records)
    page = ReportChunkPageV2(
        kind=kind,
        ordinal_start=ordinal_start,
        ordinal_end=ordinal_end,
        record_count=len(records),
        commit_nonce=commit_nonce,
        records=tuple(records),
    )
    payload = canonical_json_bytes(page.model_dump(mode="json"))
    if len(payload) > MAX_REPORT_CHUNK_BYTES:
        raise ReportPackageLimitError("report chunk exceeds its byte limit")
    descriptor = ReportChunkDescriptorV2(
        kind=kind,
        ordinal_start=ordinal_start,
        ordinal_end=ordinal_end,
        record_count=len(records),
        byte_length=len(payload),
        sha256=hashlib.sha256(payload).hexdigest(),
        commit_nonce=commit_nonce,
    )
    return PreparedReportChunkV2(descriptor=descriptor, payload=payload)


def _decode_closed_json_object(payload: bytes, *, label: str) -> dict[str, object]:
    def reject_duplicates(pairs: list[tuple[str, object]]) -> dict[str, object]:
        decoded: dict[str, object] = {}
        for key, value in pairs:
            if key in decoded:
                raise ReportPackageIntegrityError(f"{label} contains duplicate fields")
            decoded[key] = value
        return decoded

    def reject_constant(_value: str) -> object:
        raise ReportPackageIntegrityError(f"{label} contains a non-finite number")

    try:
        decoded = json.loads(
            payload,
            object_pairs_hook=reject_duplicates,
            parse_constant=reject_constant,
        )
    except ReportPackageIntegrityError:
        raise
    except (UnicodeDecodeError, ValueError, RecursionError) as exc:
        raise ReportPackageIntegrityError(f"{label} is not valid JSON") from exc
    if not isinstance(decoded, dict):
        raise ReportPackageIntegrityError(f"{label} must be a JSON object")
    return decoded


def _validate_package_directories(package_root: Path) -> None:
    chunks_root = report_package_chunks_path(package_root)
    try:
        expected_reports_root = package_root.parent.resolve(strict=True)
        expected_package_root = package_root.resolve(strict=True)
    except OSError as exc:
        raise ReportPackageIntegrityError("report package directory is unavailable") from exc
    for path, expected_parent in (
        (package_root, expected_reports_root),
        (chunks_root, expected_package_root),
    ):
        try:
            metadata = os.lstat(path)
        except OSError as exc:
            raise ReportPackageIntegrityError("report package directory is unavailable") from exc
        if (
            stat.S_ISLNK(metadata.st_mode)
            or bool(getattr(metadata, "st_file_attributes", 0) & 0x400)
            or not stat.S_ISDIR(metadata.st_mode)
            or path.resolve(strict=True).parent != expected_parent
        ):
            raise ReportPackageIntegrityError("report package directory is unsafe")


def _require_lower_hex(value: str, *, label: str) -> None:
    if not isinstance(value, str) or len(value) != 64 or any(char not in _LOWER_HEX for char in value):
        raise ValueError(f"{label} must be lowercase 64-hex")


def _digest_matches(payload: bytes, expected: str) -> bool:
    import hmac

    return hmac.compare_digest(hashlib.sha256(payload).hexdigest(), expected)


def is_report_package_directory(path: Path) -> bool:
    name = path.name
    if not name.startswith(REPORT_PACKAGE_DIRECTORY_PREFIX):
        return False
    nonce = name.removeprefix(REPORT_PACKAGE_DIRECTORY_PREFIX)
    return len(nonce) == 64 and all(character in _LOWER_HEX for character in nonce)


def validate_report_package_root(path: Path) -> None:
    if not is_report_package_directory(path) or is_reparse_path(path):
        raise ReportPackageIntegrityError("report package root is malformed")


def list_report_package_directories(reports_path: Path) -> tuple[Path, ...]:
    """Return bounded existing package roots and chunk directories for one transaction."""
    selected: list[Path] = []
    try:
        entries = reports_path.iterdir()
        for path in entries:
            if not is_report_package_directory(path):
                continue
            if len(selected) >= MAX_REPORT_PACKAGE_DIRECTORIES:
                raise ReportPackageLimitError("report package directory count exceeds its limit")
            validate_report_package_root(path)
            try:
                metadata = os.lstat(path)
            except OSError as exc:
                raise ReportPackageIntegrityError("report package root is unavailable") from exc
            if not stat.S_ISDIR(metadata.st_mode):
                raise ReportPackageIntegrityError("report package root is not a directory")
            chunks_path = report_package_chunks_path(path)
            if not chunks_path.exists() and not is_reparse_path(chunks_path):
                # A crash before chunk staging leaves a non-authoritative root. Readers never
                # enumerate it, and a later bounded cleanup may remove it.
                continue
            _validate_package_directories(path)
            selected.append(path.resolve(strict=True))
    except FileNotFoundError:
        return ()
    selected.sort(key=lambda path: path.name)
    return tuple(
        directory
        for package_root in selected
        for directory in (package_root, report_package_chunks_path(package_root))
    )
