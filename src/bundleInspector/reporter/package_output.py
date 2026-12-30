"""Bounded native JSON presentation of an authenticated stored report package.

This consumes the existing fixed-policy sanitized storage projection. It does
not reconstruct a Report with result arrays, rerun redaction, or grant source
access. The bounded header and one decoded page/record remain resident.
"""

from __future__ import annotations

import asyncio
import json
import threading
import weakref
from collections.abc import Generator, Iterator
from dataclasses import dataclass, field, replace
from pathlib import Path
from types import MappingProxyType
from typing import Any, cast

from pydantic import TypeAdapter, ValidationError

from bundleInspector.core.report_finalizer import normalize_report_completeness
from bundleInspector.reporter.json_reporter import _NATIVE_PREFER_ORIGINAL_EVIDENCE
from bundleInspector.reporter.record_source import _PackageRecordSource, _RecordSource
from bundleInspector.reporter.stored_output import (
    _authorized_job,
    _existing_read_lock,
    _ExistingJobRepository,
)
from bundleInspector.reporter.streaming import iter_json_chunks
from bundleInspector.storage.finding_store import (
    ReportCommitHead,
    read_authenticated_report_snapshot,
    report_transaction_path,
)
from bundleInspector.storage.identifiers import validate_portable_component
from bundleInspector.storage.models import (
    Category,
    Cluster,
    Correlation,
    Finding,
    JSAsset,
    Report,
    ReportSummary,
    RiskTier,
    Severity,
    report_field_type,
)
from bundleInspector.storage.report_package import (
    AuthenticatedReportPackageV2,
    ReportManifestV2,
    is_report_package_payload,
    open_report_package_v2,
)

_ARRAY_MODELS = {
    "assets": JSAsset,
    "findings": Finding,
    "correlations": Correlation,
    "clusters": Cluster,
}
_RECORD_ADAPTERS: dict[str, TypeAdapter[Any]] = {name: TypeAdapter(model) for name, model in _ARRAY_MODELS.items()}
_ARRAY_SERIALIZERS = {
    name: TypeAdapter(report_field_type(name)).serializer.to_python
    for name in _ARRAY_MODELS
}
_PRIVATE_HEADER_FIELDS = frozenset({
    "dashboard_join_context", "source_redaction_authority", "_redaction_profile_version",
    "_redaction_profile",
})
_SNAPSHOT_LOCK = threading.RLock()
_SNAPSHOTS: weakref.WeakKeyDictionary[
    StoredPackageSnapshot,
    tuple[AuthenticatedReportPackageV2, tuple[object, ...], str, int, AuthenticatedReportPackageV2],
] = weakref.WeakKeyDictionary()


@dataclass(frozen=True, eq=False)
class StoredPackageSnapshot:
    """A package reader pinned to one local-owned authenticated native HEAD."""

    package: AuthenticatedReportPackageV2 = field(repr=False)
    report_revision: str
    sequence: int


def _package_binding(package: AuthenticatedReportPackageV2) -> tuple:
    """Copy generation contents rather than trusting frozen object identities."""
    if type(package) is not AuthenticatedReportPackageV2 or type(package.manifest) is not ReportManifestV2:
        raise ValueError("stored report package snapshot is unavailable")
    return (
        json.dumps(package.manifest.record(), sort_keys=True, separators=(",", ":")),
        package._manifest_payload,
        str(package._root),
        tuple((str(path), tuple(identity)) for path, identity in package._pins),
        tuple(sorted((name, tuple(identity)) for name, identity in package._file_identities.items())),
    )


def _private_reader(package: AuthenticatedReportPackageV2) -> AuthenticatedReportPackageV2:
    """Give lazy output an independent reader with no caller-mutable fields."""
    manifest = replace(
        package.manifest,
        record_counts=MappingProxyType(dict(package.manifest.record_counts)),
        chunks=tuple(replace(chunk) for chunk in package.manifest.chunks),
    )
    return replace(
        package, manifest=manifest, _root=Path(str(package._root)),
        _pins=tuple((Path(str(path)), cast(tuple[int, int], tuple(identity))) for path, identity in package._pins),
        _file_identities=MappingProxyType(dict(package._file_identities)),
    )


def _admit_snapshot(snapshot: StoredPackageSnapshot) -> AuthenticatedReportPackageV2:
    with _SNAPSHOT_LOCK:
        issued = _SNAPSHOTS.get(snapshot) if type(snapshot) is StoredPackageSnapshot else None
    if issued is None:
        raise ValueError("stored report package snapshot is unavailable")
    package, binding, revision, sequence, private = issued
    try:
        valid = (
            snapshot.package is package and type(snapshot.report_revision) is str
            and type(snapshot.sequence) is int
            and (snapshot.report_revision, snapshot.sequence) == (revision, sequence)
            and _package_binding(package) == binding
        )
    except (AttributeError, TypeError, ValueError):
        valid = False
    if not valid:
        raise ValueError("stored report package snapshot changed after admission")
    return private


def package_report_bounds(snapshot: StoredPackageSnapshot) -> tuple[str, int]:
    """The report ID and the authenticated logical payload size of an issued package snapshot."""
    package = _admit_snapshot(snapshot)
    return package.manifest.report_id, package.manifest.logical_size_bytes


async def load_stored_package(
    cache_dir: Path,
    job_id: str,
    report_id: str | None = None,
    *,
    expected_head: ReportCommitHead | None = None,
    principal_id: str = "local",
) -> StoredPackageSnapshot | None:
    """Read existing authority; return None only for an authenticated V1 payload.

    The caller may then use its unchanged V1 presentation path. Missing or
    damaged authority, a malformed package, and an ownership change propagate
    as failures rather than falling back to another report generation. A caller
    supplying expected_head must also select that exact report ID. All fields
    of the reauthenticated HEAD must match before a capability is issued.

    Authorization also uses native file locks. Keep the entire read off the
    caller's thread, which may already own a publication-attempt lease.
    """
    return await asyncio.to_thread(
        _load_stored_package_sync, cache_dir, job_id, report_id,
        expected_head=expected_head, principal_id=principal_id,
    )


def _load_stored_package_sync(
    cache_dir: Path,
    job_id: str,
    report_id: str | None,
    *,
    expected_head: ReportCommitHead | None,
    principal_id: str,
) -> StoredPackageSnapshot | None:
    validate_portable_component(job_id, label="job_id")
    if report_id is not None:
        validate_portable_component(report_id, label="report_id")
    if expected_head is not None and (
        type(expected_head) is not ReportCommitHead or report_id is None
        or expected_head.report_id != report_id or expected_head.job_id != job_id
    ):
        raise ValueError("stored report expected commit does not match its requested identity")
    repository = _ExistingJobRepository(cache_dir)
    job_path = _authorized_job(repository, job_id, principal_id=principal_id)
    reports_path = job_path / "reports"
    repository._assert_plain_child(reports_path, parent=job_path, allow_missing=True)
    if not reports_path.is_dir():
        raise FileNotFoundError("authenticated stored report is unavailable")
    _existing_read_lock(report_transaction_path(job_path))
    snapshot = read_authenticated_report_snapshot(
        job_path,
        report_id,
        expected_job_id=job_id,
        existing_only=True,
    )
    if snapshot is None:
        raise FileNotFoundError("authenticated stored report is unavailable")
    head = snapshot.head
    if head.job_id != job_id or (report_id is not None and head.report_id != report_id):
        raise ValueError("stored report identity does not match its authenticated commit")
    if expected_head is not None and head != expected_head:
        raise ValueError("stored report commit changed before package admission")
    # Recheck access after the authenticated read, without selecting another HEAD.
    _authorized_job(repository, job_id, principal_id=principal_id)
    if not is_report_package_payload(snapshot.payload):
        return None
    package = open_report_package_v2(
        snapshot.payload,
        job_path=job_path,
        job_id=head.job_id,
        report_id=head.report_id,
        sequence=head.sequence,
        commit_nonce=head.commit_nonce,
    )
    result = StoredPackageSnapshot(package, head.content_sha256, head.sequence)
    with _SNAPSHOT_LOCK:
        _SNAPSHOTS[result] = (
            package, _package_binding(package), head.content_sha256, head.sequence,
            _private_reader(package),
        )
    return result


def _record_model(kind: str, record: dict[str, object]) -> Any:
    try:
        return _RECORD_ADAPTERS[kind].validate_python(record)
    except (TypeError, ValueError, ValidationError):
        raise ValueError("stored report package record is invalid") from None


def _summary(source: _RecordSource) -> ReportSummary:
    severity = {item.value: 0 for item in Severity}
    category = {item.value: 0 for item in Category}
    tier = {item.value: 0 for item in RiskTier}
    finding_count = 0
    for finding in source.records("findings"):
        severity[finding.severity.value] += 1
        category[finding.category.value] += 1
        if finding.risk_tier is not None:
            tier[finding.risk_tier.value] += 1
        finding_count += 1
        del finding
    counts = source.counts
    if finding_count != counts["findings"]:
        raise ValueError("stored report package finding count is inconsistent")
    return ReportSummary(
        total_js_files=counts["assets"], total_findings=finding_count,
        findings_by_severity=severity, findings_by_category=category, findings_by_tier=tier,
        total_correlations=counts["correlations"], total_clusters=counts["clusters"],
    )


class _PackageArray(list):
    """Expose the current fresh record to the Python streaming JSON encoder."""

    def __init__(self, source: _RecordSource, kind: str) -> None:
        super().__init__()
        self._source = source
        self._kind = kind

    def __len__(self) -> int:
        return self._source.counts[self._kind]

    def __iter__(self) -> Iterator[dict[str, Any]]:
        kind = self._kind
        serialize = _ARRAY_SERIALIZERS[kind]
        for model in self._source.records(kind):
            value = serialize(
                [model], mode="json", exclude_none=True,
                exclude={"__all__": {"content", "sourcemap_content"}}
                if kind == "assets" else None,
            )[0]
            if kind == "findings":
                _NATIVE_PREFER_ORIGINAL_EVIDENCE(None, value)
            del model
            yield value
            del value


def _package_header(package: AuthenticatedReportPackageV2) -> Report:
    """Validate the fixed stored policy and return only the bounded header."""
    metadata = package.metadata()
    if type(metadata.get("_redaction_profile_version")) is not int or (
        metadata["_redaction_profile_version"] not in {2, 3}
    ):
        raise ValueError("stored report package redaction profile is unavailable")
    for name in _PRIVATE_HEADER_FIELDS:
        metadata.pop(name, None)
    for name in _ARRAY_MODELS:
        metadata[name] = []
    try:
        header = Report.model_validate(metadata)
    except (TypeError, ValueError, ValidationError):
        raise ValueError("stored report package header is invalid") from None
    if header.id != package.manifest.report_id or header.job_id != package.manifest.job_id:
        raise ValueError("stored report package header identity is inconsistent")
    del metadata
    normalize_report_completeness(header)
    return header


def iter_package_json(
    snapshot: StoredPackageSnapshot,
    indent: int | str | None = 2,
) -> Generator[str, None, None]:
    """Emit the native JSON projection without materializing complete arrays."""
    package = _admit_snapshot(snapshot)
    if not (indent is None or type(indent) is int or (type(indent) is str and len(indent) <= 64)):
        raise ValueError("stored report package JSON indentation is invalid")
    package.validate_pages()
    header = _package_header(package)
    return iter_record_json(
        _PackageRecordSource(package, header, lambda: _admit_snapshot(snapshot)), indent=indent,
    )


def iter_record_json(source: _RecordSource, indent: int | str | None = 2) -> Generator[str, None, None]:
    """Project private completed native records; the caller owns source lifetime."""
    if not (indent is None or type(indent) is int or (type(indent) is str and len(indent) <= 64)):
        raise ValueError("native report JSON indentation is invalid")
    source.validate()
    header = source.header()
    normalize_report_completeness(header)
    header.summary = _summary(source)
    projected = header.model_dump(mode="json", exclude_none=True, exclude=set(_ARRAY_MODELS))
    del header
    data = {}
    for name in Report.model_fields:
        if name in _ARRAY_MODELS:
            data[name] = _PackageArray(source, name)
        elif name in projected:
            data[name] = projected.pop(name)
    data.update(projected)
    def checked_chunks() -> Generator[str, None, None]:
        yield from iter_json_chunks(data, indent=indent, ensure_ascii=False)
        # The private reader protects every lazy read from caller mutation;
        # reject an altered exposed snapshot before an atomic writer commits.
        source.validate()

    return checked_chunks()
