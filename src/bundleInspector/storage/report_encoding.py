"""Recordwise projection for the existing authenticated report wire format.

This does not sanitize, authorize, sign, or publish reports. FindingStore passes
its already prepared private Report and remains the only persistence authority.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable, Iterator
from functools import partial
from typing import TYPE_CHECKING, Any

from pydantic import TypeAdapter

from bundleInspector.reporter.streaming import ProjectedArray, iter_json_chunks
from bundleInspector.storage.models import Finding, Report, report_field_type

if TYPE_CHECKING:
    from bundleInspector.reporter.redaction import _FinalizedSpooledReport, _SpooledSanitizedReport

_ARRAY_ADAPTERS: dict[str, TypeAdapter[Any]] = {
    name: TypeAdapter(report_field_type(name))
    for name in ("assets", "findings", "correlations", "clusters")
}


class _ReplayedRecords:
    """Finite replay source for ProjectedArray; no backing result list."""

    def __init__(self, count: int, records: Callable[[], Iterable[Any]]) -> None:
        self._count = count
        self._records = records

    def __len__(self) -> int:
        return self._count

    def __iter__(self) -> Iterator[Any]:
        yield from self._records()


def project_spooled_report_records(
    header: Report,
    records: _SpooledSanitizedReport | _FinalizedSpooledReport,
    *,
    prepare_finding: Callable[[Finding, dict[str, Any]], None] | None = None,
) -> dict[str, Any]:
    """Project an internally completed spool through the native wire adapters.

    The caller owns sanitization, source authority and spool lifetime. This
    function neither validates nor grants any completed-generation capability.
    """
    if type(header) is not Report or any(getattr(header, name) for name in _ARRAY_ADAPTERS):
        raise TypeError("spooled storage projection requires an empty core Report header")
    projected_header = header.model_dump(mode="json", exclude=set(_ARRAY_ADAPTERS))

    def project(kind: str, record: Any) -> Any:
        value = _ARRAY_ADAPTERS[kind].dump_python(
            [record], mode="json",
            exclude={"__all__": {"content", "sourcemap_content"}} if kind == "assets" else None,
        )[0]
        if kind == "findings" and prepare_finding is not None:
            prepare_finding(record, value)
        return value

    data: dict[str, Any] = {}
    for name in Report.model_fields:
        if name in _ARRAY_ADAPTERS:
            data[name] = ProjectedArray(
                _ReplayedRecords(records.count(name), partial(records.iter_records, name)),
                partial(project, name),
            )
        elif name in projected_header:
            data[name] = projected_header.pop(name)
    data.update(projected_header)
    return data


def project_report_records(
    report: Report,
    *,
    prepare_finding: Callable[[Finding, dict[str, Any]], None] | None = None,
) -> dict[str, Any]:
    """Project the stock declared schema, retaining only current array records.

    Report/header/largest-record allocations remain whole. Private fields stay
    excluded; the caller must explicitly inject its trusted at-rest context.
    """
    if type(report) is not Report:
        raise TypeError("recordwise storage projection requires a core Report")
    header = report.model_dump(mode="json", exclude=set(_ARRAY_ADAPTERS))

    def project(field: str, record: Any) -> Any:
        value = _ARRAY_ADAPTERS[field].dump_python(
            [record], mode="json",
            exclude={"__all__": {"content", "sourcemap_content"}} if field == "assets" else None,
        )[0]
        if field == "findings" and prepare_finding is not None:
            prepare_finding(record, value)
        return value

    data: dict[str, Any] = {}
    for field in Report.model_fields:
        if field in _ARRAY_ADAPTERS:
            data[field] = ProjectedArray(
                getattr(report, field), partial(project, field),
            )
        elif field in header:
            data[field] = header.pop(field)
    data.update(header)
    return data


def encode_json_with_limit(data: dict[str, Any], *, max_bytes: int) -> tuple[bytes | None, int]:
    """Encode the legacy JSON bytes without retaining an over-limit payload.

    Continue counting after overflow so the existing exact size/error contract
    and later serialization failures are preserved. This is an output-buffer
    bound, not an early work cutoff or a bound on an individual encoder token.
    """
    retained = bytearray()
    size = 0
    for piece in iter_json_chunks(data, indent=2, ensure_ascii=True):
        encoded = piece.encode("utf-8")
        size += len(encoded)
        if size <= max_bytes:
            retained.extend(encoded)
        elif retained:
            retained.clear()
    return (bytes(retained) if size <= max_bytes else None), size
