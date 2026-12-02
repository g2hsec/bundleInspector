"""Bounded record packages referenced by the native authenticated report HEAD.

This module grants no authority. Its caller authenticates the descriptor with
the report HEAD and holds the native report lock while preparing a generation.
Package files are immutable, and old generations are never collected here.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import stat
from collections.abc import Generator, Iterable, Iterator, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from types import MappingProxyType
from typing import Any, NoReturn, cast

from bundleInspector.reporter.streaming import ProjectedArray, iter_json_chunks
from bundleInspector.storage.atomic import (
    _fsync_parent_directory,
    _open_existing_regular_handle,
    _set_private_mode,
    _verify_regular_identity,
    safe_regular_file_stat,
)
from bundleInspector.storage.identifiers import is_portable_component

REPORT_MANIFEST_SCHEMA_REVISION = "bundleinspector.report-manifest/v2"
REPORT_CHUNK_SCHEMA_REVISION = "bundleinspector.report-chunk/v2"
MAX_REPORT_MANIFEST_BYTES = 1024 * 1024
TARGET_REPORT_CHUNK_BYTES = 4 * 1024 * 1024
MAX_REPORT_CHUNK_BYTES = 8 * 1024 * 1024
MAX_REPORT_CHUNK_RECORDS = 8192
MAX_REPORT_PACKAGE_CHUNKS = 4096
MAX_REPORT_PACKAGE_BYTES = MAX_REPORT_CHUNK_BYTES * MAX_REPORT_PACKAGE_CHUNKS
MAX_RETAINED_PACKAGE_BYTES = 1024 * 1024 * 1024 * 1024
MAX_REPORT_PACKAGE_DIRECTORIES = 4096
MAX_RETAINED_PACKAGE_FILES = 16_384
_KINDS = ("metadata", "assets", "findings", "correlations", "clusters")
_ARRAY_KINDS = _KINDS[1:]
_HEX = re.compile(r"[0-9a-f]{64}\Z")
_PAGE_NAME = re.compile(r"(?:metadata|assets|findings|correlations|clusters)-[0-9a-f]{16}-[0-9a-f]{16}\.json\Z")
_MARKER = b'"_report_package"'
_DirectoryPins = tuple[tuple[Path, tuple[int, int]], ...]
_OwnedFiles = list[tuple[Path, tuple[int, int]]]


class ReportPackageIntegrityError(ValueError):
    """A package is malformed, unavailable, or inconsistent with its descriptor."""


class ReportPackageLimitError(ValueError):
    """A bounded package component or retained storage quota was exceeded."""


def _integer(value: object, minimum: int, maximum: int) -> bool:
    return type(value) is int and minimum <= value <= maximum


def _hex(value: object) -> bool:
    return type(value) is str and _HEX.fullmatch(value) is not None


def is_report_package_payload(payload: bytes) -> bool:
    """Recognize the reserved first field, including malformed/future versions.

    Native package descriptors are canonical and always put this field first.
    Do not parse an entire legacy Report merely to select the storage format.
    """
    value = payload[:256].lstrip()
    return value.startswith(b"{") and value[1:].lstrip().startswith(_MARKER)


def _encode_bounded(value: object, maximum: int, *, indent: int | None = None) -> bytearray:
    result = bytearray()
    try:
        for part in iter_json_chunks(
            value, ensure_ascii=True, indent=indent,
            separators=None if indent is not None else (",", ":"), allow_nan=False,
        ):
            encoded = part.encode("ascii")
            if len(result) + len(encoded) > maximum:
                raise ReportPackageLimitError("report package JSON exceeds its byte limit")
            result.extend(encoded)
    except ReportPackageLimitError:
        raise
    except (TypeError, ValueError, RecursionError) as exc:
        raise ReportPackageIntegrityError("report package JSON is malformed") from exc
    return result


def _decode(payload: bytes, maximum: int) -> dict[str, Any]:
    if len(payload) > maximum:
        raise ReportPackageLimitError("report package JSON exceeds its byte limit")

    def pairs(items: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in items:
            if key in result:
                raise ReportPackageIntegrityError("report package JSON has duplicate fields")
            result[key] = value
        return result

    def constant(_value: str) -> NoReturn:
        raise ReportPackageIntegrityError("report package JSON has a non-finite value")

    try:
        value = json.loads(payload, object_pairs_hook=pairs, parse_constant=constant)
    except (ValueError, UnicodeDecodeError, RecursionError) as exc:
        raise ReportPackageIntegrityError("report package JSON is malformed") from exc
    if type(value) is not dict or _encode_bounded(value, maximum) != payload:
        raise ReportPackageIntegrityError("report package JSON is not canonical")
    return value


@dataclass(frozen=True, slots=True)
class ReportChunkDescriptorV2:
    kind: str
    ordinal_start: int
    ordinal_end: int
    record_count: int
    byte_length: int
    sha256: str
    schema_revision: str
    commit_nonce: str

    def record(self) -> dict[str, object]:
        return {name: getattr(self, name) for name in self.__dataclass_fields__}


@dataclass(frozen=True, slots=True)
class ReportManifestV2:
    job_id: str
    report_id: str
    sequence: int
    commit_nonce: str
    logical_size_bytes: int
    total_chunk_bytes: int
    field_order: tuple[str, ...]
    record_counts: Mapping[str, int]
    chunks: tuple[ReportChunkDescriptorV2, ...]

    def record(self) -> dict[str, object]:
        return {
            "_report_package": REPORT_MANIFEST_SCHEMA_REVISION,
            "job_id": self.job_id, "report_id": self.report_id,
            "sequence": self.sequence, "commit_nonce": self.commit_nonce,
            "logical_size_bytes": self.logical_size_bytes,
            "total_chunk_bytes": self.total_chunk_bytes,
            "field_order": list(self.field_order), "record_counts": dict(self.record_counts),
            "chunks": [chunk.record() for chunk in self.chunks],
        }


def _manifest(payload: bytes) -> ReportManifestV2:
    value = _decode(payload, MAX_REPORT_MANIFEST_BYTES)
    expected = {
        "_report_package", "job_id", "report_id", "sequence", "commit_nonce",
        "logical_size_bytes", "total_chunk_bytes", "field_order", "record_counts", "chunks",
    }
    if set(value) != expected or value["_report_package"] != REPORT_MANIFEST_SCHEMA_REVISION:
        raise ReportPackageIntegrityError("report package descriptor schema is invalid")
    if (
        not is_portable_component(value["job_id"])
        or not is_portable_component(value["report_id"])
        or not _integer(value["sequence"], 1, (1 << 63) - 1)
        or not _hex(value["commit_nonce"])
        or not _integer(value["logical_size_bytes"], 1, MAX_REPORT_PACKAGE_BYTES)
        or not _integer(value["total_chunk_bytes"], 1, MAX_REPORT_PACKAGE_BYTES)
    ):
        raise ReportPackageIntegrityError("report package descriptor identity is invalid")
    order = value["field_order"]
    counts = value["record_counts"]
    chunks = value["chunks"]
    if (
        type(order) is not list or not order or len(order) > 1024
        or any(type(name) is not str or not name for name in order)
        or len(set(order)) != len(order) or not set(_ARRAY_KINDS).issubset(order)
        or "_report_package" in order
        or type(counts) is not dict or set(counts) != set(_KINDS)
        or counts.get("metadata") != 1
        or any(not _integer(count, 0, MAX_REPORT_PACKAGE_CHUNKS * MAX_REPORT_CHUNK_RECORDS)
               for count in counts.values())
        or type(chunks) is not list or not 1 <= len(chunks) <= MAX_REPORT_PACKAGE_CHUNKS
    ):
        raise ReportPackageIntegrityError("report package descriptor coverage is invalid")
    descriptors = []
    next_ordinals = dict.fromkeys(_KINDS, 0)
    previous_kind = -1
    total = 0
    for chunk in chunks:
        if type(chunk) is not dict or set(chunk) != set(ReportChunkDescriptorV2.__dataclass_fields__):
            raise ReportPackageIntegrityError("report chunk descriptor schema is invalid")
        kind = chunk["kind"]
        if (
            type(kind) is not str or kind not in _KINDS
            or not _integer(chunk["ordinal_start"], 0, MAX_REPORT_PACKAGE_CHUNKS * MAX_REPORT_CHUNK_RECORDS)
            or not _integer(chunk["ordinal_end"], 1, MAX_REPORT_PACKAGE_CHUNKS * MAX_REPORT_CHUNK_RECORDS)
            or not _integer(chunk["record_count"], 1, MAX_REPORT_CHUNK_RECORDS)
            or chunk["ordinal_end"] - chunk["ordinal_start"] != chunk["record_count"]
            or not _integer(chunk["byte_length"], 1, MAX_REPORT_CHUNK_BYTES)
            or not _hex(chunk["sha256"])
            or chunk["schema_revision"] != REPORT_CHUNK_SCHEMA_REVISION
            or chunk["commit_nonce"] != value["commit_nonce"]
        ):
            raise ReportPackageIntegrityError("report chunk descriptor values are invalid")
        index = _KINDS.index(kind)
        if index < previous_kind or chunk["ordinal_start"] != next_ordinals[kind]:
            raise ReportPackageIntegrityError("report chunk order or coverage is invalid")
        previous_kind = index
        next_ordinals[kind] = chunk["ordinal_end"]
        total += chunk["byte_length"]
        descriptors.append(ReportChunkDescriptorV2(**chunk))
    if next_ordinals != counts or total != value["total_chunk_bytes"]:
        raise ReportPackageIntegrityError("report package aggregate is invalid")
    if sum(chunk.kind == "metadata" for chunk in descriptors) != 1:
        raise ReportPackageIntegrityError("report package metadata coverage is invalid")
    manifest = ReportManifestV2(
        value["job_id"], value["report_id"], value["sequence"], value["commit_nonce"],
        value["logical_size_bytes"], total, tuple(order), MappingProxyType(counts), tuple(descriptors),
    )
    if _encode_bounded(manifest.record(), MAX_REPORT_MANIFEST_BYTES) != payload:
        raise ReportPackageIntegrityError("report package descriptor field order is invalid")
    return manifest


def _directory_identity(path: Path) -> tuple[int, int]:
    metadata = path.lstat()
    if (
        not stat.S_ISDIR(metadata.st_mode) or stat.S_ISLNK(metadata.st_mode)
        or getattr(metadata, "st_file_attributes", 0) & 0x400
        or path.resolve(strict=True) != path.absolute()
    ):
        raise ReportPackageIntegrityError("report package directory is unsafe")
    return metadata.st_dev, metadata.st_ino


def _validate_pins(pins: tuple[tuple[Path, tuple[int, int]], ...]) -> None:
    try:
        for path, expected in pins:
            if _directory_identity(path) != expected:
                raise ReportPackageIntegrityError("report package directory identity changed")
    except OSError as exc:
        raise ReportPackageIntegrityError("report package directory is unavailable") from exc


def _page_name(descriptor: ReportChunkDescriptorV2) -> str:
    return f"{descriptor.kind}-{descriptor.ordinal_start:016x}-{descriptor.ordinal_end:016x}.json"


def _read_file(path: Path, maximum: int, pins: _DirectoryPins, identity: tuple[int, int]) -> bytes:
    _validate_pins(pins)
    try:
        with _open_existing_regular_handle(path) as handle:
            metadata = os.fstat(handle.fileno())
            if (metadata.st_dev, metadata.st_ino) != identity:
                raise ReportPackageIntegrityError("report package file identity changed")
            if metadata.st_size > maximum:
                raise ReportPackageIntegrityError("report package file exceeds its declared size")
            payload = handle.read(maximum + 1)
            _verify_regular_identity(path, handle.fileno())
            if len(payload) > maximum:
                raise ReportPackageIntegrityError("report package file exceeds its declared size")
    except OSError as exc:
        raise ReportPackageIntegrityError("report package file is unavailable") from exc
    _validate_pins(pins)
    return payload


@dataclass(frozen=True, slots=True)
class AuthenticatedReportPackageV2:
    """A reader whose descriptor authority must be supplied by its native caller."""

    manifest: ReportManifestV2
    _root: Path = field(repr=False)
    _pins: tuple[tuple[Path, tuple[int, int]], ...] = field(repr=False)
    _manifest_payload: bytes = field(repr=False)
    _file_identities: Mapping[str, tuple[int, int]] = field(repr=False)

    def _validate_descriptor_file(self) -> None:
        observed = _read_file(
            self._root / "manifest.json", len(self._manifest_payload), self._pins,
            self._file_identities["manifest.json"],
        )
        if observed != self._manifest_payload:
            raise ReportPackageIntegrityError("report package manifest changed")

    def _read_page(self, descriptor: ReportChunkDescriptorV2) -> list[dict[str, object]]:
        name = _page_name(descriptor)
        payload = _read_file(
            self._root / name, descriptor.byte_length, self._pins, self._file_identities[name],
        )
        if len(payload) != descriptor.byte_length or not hmac.compare_digest(
            hashlib.sha256(payload).hexdigest(), descriptor.sha256,
        ):
            raise ReportPackageIntegrityError("report package page digest is invalid")
        value = _decode(payload, MAX_REPORT_CHUNK_BYTES)
        fields = {"kind", "ordinal_start", "ordinal_end", "record_count", "schema_revision", "commit_nonce", "records"}
        if set(value) != fields or any(
            value[name] != getattr(descriptor, name)
            or type(value[name]) is not type(getattr(descriptor, name))
            for name in fields - {"records"}
        ):
            raise ReportPackageIntegrityError("report package page identity is invalid")
        records = value["records"]
        if type(records) is not list or len(records) != descriptor.record_count or any(
            type(record) is not dict for record in records
        ):
            raise ReportPackageIntegrityError("report package page records are invalid")
        return records

    def metadata(self) -> dict[str, object]:
        self._validate_descriptor_file()
        value = self._read_page(self.manifest.chunks[0])[0]
        if (
            value.get("id") != self.manifest.report_id or value.get("job_id") != self.manifest.job_id
            or any(kind in value for kind in _ARRAY_KINDS)
            or tuple(value) != tuple(name for name in self.manifest.field_order if name not in _ARRAY_KINDS)
        ):
            raise ReportPackageIntegrityError("report package metadata is inconsistent")
        self._validate_descriptor_file()
        return value

    def iter_records(self, kind: str) -> Generator[dict[str, object], None, None]:
        if kind not in _ARRAY_KINDS:
            raise ValueError("unsupported report record kind")
        self._validate_descriptor_file()
        for descriptor in self.manifest.chunks:
            if descriptor.kind == kind:
                records = self._read_page(descriptor)
                yield from records
                del records
        self._validate_descriptor_file()

    def validate_pages(self) -> None:
        self.metadata()
        for descriptor in self.manifest.chunks[1:]:
            self._read_page(descriptor)
        self._validate_descriptor_file()

    def reconstruct_payload(self, max_bytes: int) -> bytes:
        if not _integer(max_bytes, 0, MAX_REPORT_PACKAGE_BYTES):
            raise ValueError("max_bytes must be a bounded non-negative integer")
        if self.manifest.logical_size_bytes > max_bytes:
            raise ReportPackageLimitError("report package exceeds the materialization limit")
        metadata = self.metadata()
        sections = {
            kind: ProjectedArray(_RecordSequence(self, kind), lambda record: record)
            for kind in _ARRAY_KINDS
        }
        projection = {name: sections[name] if name in sections else metadata[name]
                      for name in self.manifest.field_order}
        result = _encode_bounded(projection, max_bytes, indent=2)
        if len(result) != self.manifest.logical_size_bytes:
            raise ReportPackageIntegrityError("report package logical size is inconsistent")
        return bytes(result)


class _RecordSequence:
    def __init__(self, reader: AuthenticatedReportPackageV2, kind: str) -> None:
        self.reader = reader
        self.kind = kind

    def __len__(self) -> int:
        return self.reader.manifest.record_counts[self.kind]

    def __iter__(self) -> Iterator[dict[str, object]]:
        return self.reader.iter_records(self.kind)


@dataclass(slots=True)
class PreparedReportPackageV2:
    manifest_payload: bytes
    _reader: AuthenticatedReportPackageV2 = field(repr=False)
    _owned_files: list[tuple[Path, tuple[int, int]]] = field(repr=False)

    @property
    def manifest(self) -> ReportManifestV2:
        return self._reader.manifest

    def validate_pages(self) -> None:
        self._reader.validate_pages()

    def cleanup_uncommitted(self) -> None:
        """Remove only this unpublished generation's still-identical owned files."""
        _cleanup_owned(self._reader._root, self._reader._pins, self._owned_files)


def _cleanup_owned(root: Path, pins: _DirectoryPins, files: _OwnedFiles) -> None:
    _validate_pins(pins)
    for path, identity in reversed(files):
        try:
            metadata = safe_regular_file_stat(path)
        except FileNotFoundError:
            continue
        if (metadata.st_dev, metadata.st_ino) != identity:
            raise ReportPackageIntegrityError("report package cleanup file identity changed")
        _validate_pins(pins)
        path.unlink()
    _validate_pins(pins)
    root.rmdir()
    _fsync_parent_directory(root.parent)


def _retained_bytes(root: Path, pins: _DirectoryPins) -> tuple[int, int, int]:
    """Count safe metadata, including validly named orphan files, under the caller lock."""
    total = generations = files = 0
    _validate_pins(pins)
    for directory in root.iterdir():
        generations += 1
        if generations > MAX_REPORT_PACKAGE_DIRECTORIES:
            raise ReportPackageLimitError("report package directory limit exceeded")
        if not _hex(directory.name):
            raise ReportPackageIntegrityError("unknown retained package entry")
        generation_pins = (*pins, (directory, _directory_identity(directory)))
        local_files = 0
        for path in directory.iterdir():
            files += 1
            local_files += 1
            if files > MAX_RETAINED_PACKAGE_FILES or local_files > MAX_REPORT_PACKAGE_CHUNKS + 1:
                raise ReportPackageLimitError("retained report package file limit exceeded")
            if path.name != "manifest.json" and _PAGE_NAME.fullmatch(path.name) is None:
                raise ReportPackageIntegrityError("unknown retained package file")
            metadata = safe_regular_file_stat(path)
            maximum = MAX_REPORT_MANIFEST_BYTES if path.name == "manifest.json" else MAX_REPORT_CHUNK_BYTES
            if metadata.st_size > maximum:
                raise ReportPackageLimitError("retained report package file exceeds its limit")
            total += metadata.st_size
            _validate_pins(generation_pins)
        _validate_pins(generation_pins)
    _validate_pins(pins)
    return total, generations, files


def _write_new(path: Path, parts: Iterable[bytes | bytearray], pins: _DirectoryPins, files: _OwnedFiles) -> tuple[int, str]:
    _validate_pins(pins)
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
    flags |= getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NOINHERIT", 0)
    descriptor = os.open(path, flags, 0o600)
    unowned_descriptor: int | None = descriptor
    size = 0
    digest = hashlib.sha256()
    try:
        metadata = os.fstat(descriptor)
        files.append((path, (metadata.st_dev, metadata.st_ino)))
        handle = os.fdopen(descriptor, "wb")
        unowned_descriptor = None
        with handle:
            _set_private_mode(handle.fileno(), path)
            for part in parts:
                view = memoryview(part)
                for offset in range(0, len(view), 64 * 1024):
                    piece = view[offset:offset + 64 * 1024]
                    handle.write(piece)
                    digest.update(piece)
                    size += len(piece)
            handle.flush()
            os.fsync(handle.fileno())
            _verify_regular_identity(path, handle.fileno())
    finally:
        try:
            if unowned_descriptor is not None:
                os.close(unowned_descriptor)
        finally:
            _validate_pins(pins)
    _fsync_parent_directory(path.parent)
    return size, digest.hexdigest()


def _generation_files(root: Path, manifest: ReportManifestV2, pins: _DirectoryPins) -> Mapping[str, tuple[int, int]]:
    expected = {"manifest.json", *(_page_name(chunk) for chunk in manifest.chunks)}
    identities = {}
    for index, path in enumerate(root.iterdir(), start=1):
        if index > MAX_REPORT_PACKAGE_CHUNKS + 1 or path.name not in expected:
            raise ReportPackageIntegrityError("report package contains an unknown file")
        metadata = safe_regular_file_stat(path)
        identities[path.name] = metadata.st_dev, metadata.st_ino
    _validate_pins(pins)
    if set(identities) != expected:
        raise ReportPackageIntegrityError("report package file inventory is incomplete")
    return MappingProxyType(identities)


def open_report_package_v2(
    payload: bytes, *, job_path: Path, job_id: str, report_id: str,
    sequence: int, commit_nonce: str,
) -> AuthenticatedReportPackageV2:
    """Open using descriptor bytes already authenticated by the caller's exact HEAD."""
    manifest = _manifest(payload)
    if (manifest.job_id, manifest.report_id, manifest.sequence, manifest.commit_nonce) != (
        job_id, report_id, sequence, commit_nonce,
    ):
        raise ReportPackageIntegrityError("report package descriptor does not match its HEAD")
    job = Path(job_path).absolute()
    parent = job / "report-packages"
    root = parent / commit_nonce
    try:
        pins = tuple((path, _directory_identity(path)) for path in (job, parent, root))
    except OSError as exc:
        raise ReportPackageIntegrityError("report package generation is unavailable") from exc
    reader = AuthenticatedReportPackageV2(
        manifest, root, pins, payload, _generation_files(root, manifest, pins),
    )
    reader._validate_descriptor_file()
    return reader


def prepare_report_package_v2(
    projection: dict[str, object], *, job_path: Path, job_id: str, report_id: str,
    sequence: int, commit_nonce: str, logical_size_bytes: int, max_total_bytes: int,
) -> PreparedReportPackageV2:
    """Write bounded pages from a native sanitized record projection under its report lock."""
    if (
        type(projection) is not dict or projection.get("id") != report_id
        or projection.get("job_id") != job_id or "_report_package" in projection
        or any(type(name) is not str or not name for name in projection)
        or not is_portable_component(job_id) or not is_portable_component(report_id)
        or not _integer(sequence, 1, (1 << 63) - 1) or not _hex(commit_nonce)
        or not _integer(logical_size_bytes, 1, MAX_REPORT_PACKAGE_BYTES)
        or not _integer(max_total_bytes, 1, MAX_RETAINED_PACKAGE_BYTES)
        or any(type(projection.get(kind)) is not ProjectedArray for kind in _ARRAY_KINDS)
    ):
        raise ReportPackageIntegrityError("report package preparation input is invalid")
    job = Path(job_path).absolute()
    job_pin = (job, _directory_identity(job))
    parent = job / "report-packages"
    try:
        parent.mkdir(mode=0o700)
        _fsync_parent_directory(job)
    except FileExistsError:
        pass
    parent_pins = (job_pin, (parent, _directory_identity(parent)))
    retained, generations, file_count = _retained_bytes(parent, parent_pins)
    if generations >= MAX_REPORT_PACKAGE_DIRECTORIES or retained >= max_total_bytes:
        raise ReportPackageLimitError("retained report package quota exceeded")
    root = parent / commit_nonce
    _validate_pins(parent_pins)
    root.mkdir(mode=0o700)
    pins = (*parent_pins, (root, _directory_identity(root)))
    files: list[tuple[Path, tuple[int, int]]] = []
    descriptors: list[ReportChunkDescriptorV2] = []
    counts = dict.fromkeys(_KINDS, 0)
    total = 0

    def write_page(kind: str, start: int, count: int, records: bytearray) -> None:
        nonlocal total, file_count
        if len(descriptors) >= MAX_REPORT_PACKAGE_CHUNKS:
            raise ReportPackageLimitError("report package chunk-count limit exceeded")
        header = {
            "kind": kind, "ordinal_start": start, "ordinal_end": start + count,
            "record_count": count, "schema_revision": REPORT_CHUNK_SCHEMA_REVISION,
            "commit_nonce": commit_nonce,
        }
        prefix = _encode_bounded(header, MAX_REPORT_CHUNK_BYTES)[:-1] + b',"records":['
        size = len(prefix) + len(records) + 2
        if size > MAX_REPORT_CHUNK_BYTES:
            raise ReportPackageLimitError("one report record exceeds the chunk byte limit")
        if retained + total + size > max_total_bytes or file_count + 1 >= MAX_RETAINED_PACKAGE_FILES:
            raise ReportPackageLimitError("retained report package quota exceeded")
        name = f"{kind}-{start:016x}-{start + count:016x}.json"
        actual, digest = _write_new(root / name, (prefix, records, b"]}"), pins, files)
        descriptors.append(ReportChunkDescriptorV2(
            kind, start, start + count, count, actual, digest, REPORT_CHUNK_SCHEMA_REVISION, commit_nonce,
        ))
        total += actual
        file_count += 1

    try:
        metadata = {name: value for name, value in projection.items() if name not in _ARRAY_KINDS}
        encoded_metadata = _encode_bounded(metadata, MAX_REPORT_CHUNK_BYTES)
        write_page("metadata", 0, 1, encoded_metadata)
        del encoded_metadata, metadata
        counts["metadata"] = 1
        for kind in _ARRAY_KINDS:
            buffer = bytearray()
            start = count = 0
            for record in cast(ProjectedArray[Any], projection[kind]):
                if type(record) is not dict:
                    raise ReportPackageIntegrityError("report package record is not an object")
                encoded = _encode_bounded(record, MAX_REPORT_CHUNK_BYTES)
                if buffer and (count >= MAX_REPORT_CHUNK_RECORDS or len(buffer) + len(encoded) + 513 > TARGET_REPORT_CHUNK_BYTES):
                    write_page(kind, start, count, buffer)
                    start += count
                    buffer = bytearray()
                    count = 0
                if buffer:
                    buffer.extend(b",")
                buffer.extend(encoded)
                count += 1
                del encoded, record
            if count:
                write_page(kind, start, count, buffer)
            counts[kind] = start + count
            del buffer
        manifest = ReportManifestV2(
            job_id, report_id, sequence, commit_nonce, logical_size_bytes, total,
            tuple(projection), MappingProxyType(counts), tuple(descriptors),
        )
        payload = bytes(_encode_bounded(manifest.record(), MAX_REPORT_MANIFEST_BYTES))
        if retained + total + len(payload) > max_total_bytes:
            raise ReportPackageLimitError("retained report package quota exceeded")
        _manifest(payload)
        _write_new(root / "manifest.json", (payload,), pins, files)
        _fsync_parent_directory(parent)
        reader = AuthenticatedReportPackageV2(
            manifest, root, pins, payload, _generation_files(root, manifest, pins),
        )
        prepared = PreparedReportPackageV2(payload, reader, files)
        prepared.validate_pages()
        return prepared
    except BaseException:
        _cleanup_owned(root, pins, files)
        raise
