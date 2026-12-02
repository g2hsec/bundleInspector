"""Private, bounded storage captures of journal-backed raw finding rows."""

from __future__ import annotations

import threading
import weakref
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from typing import TYPE_CHECKING

from bundleInspector.reporter.redaction import (
    _FINDING_REDACTION_PROOF_FIELD,
    _has_finding_redaction_proof,
    _mark_finding_redaction_proof,
    _storage_core_model_snapshot,
    _stored_field_value,
    _TraversalBudget,
    _UnsafeModelProjection,
)
from bundleInspector.storage.analysis_finding_journal import JournalFindings
from bundleInspector.storage.models import Finding, Report
from bundleInspector.storage.report_record_spool import (
    ReportRecordSpool,
    SpoolIntegrityError,
    _Decoder,
    _Encoder,
)

if TYPE_CHECKING:
    from bundleInspector.reporter.output_policy import _OutputPolicy

_KINDS = ("assets", "findings", "correlations", "clusters")
_ROWS_LOCK = threading.RLock()
_ROWS: dict[
    int, tuple[weakref.ReferenceType[CapturedFindingRows], ReportRecordSpool, bytes],
] = {}


def _empty_spool(spool: ReportRecordSpool) -> None:
    if type(spool) is not ReportRecordSpool:
        raise TypeError("finding capture requires a native report record spool")
    if object.__getattribute__(spool, "_sealed") is not False or any(
        spool.count(kind) for kind in _KINDS
    ):
        raise SpoolIntegrityError("finding capture requires an empty unsealed spool")


def _bound_spool(spool: ReportRecordSpool, count: int) -> None:
    if object.__getattribute__(spool, "_sealed") is not True or any(
        spool.count(kind) != (count if kind == "findings" else 0) for kind in _KINDS
    ):
        raise SpoolIntegrityError("captured finding row count changed")


class CapturedFindingRows:
    """Replay authenticated native rows without retaining decoded finding graphs."""

    __slots__ = ("__weakref__",)

    def __len__(self) -> int:
        spool, flags = _row_state(self)
        _bound_spool(spool, len(flags))
        return len(flags)

    def __iter__(self) -> Iterator[Finding]:
        spool, flags = _row_state(self)
        expected = len(flags)
        _bound_spool(spool, expected)
        observed = 0
        for finding in spool.iter_records("findings"):
            if type(finding) is not Finding or observed >= expected:
                raise SpoolIntegrityError("captured finding row is invalid")
            if flags[observed]:
                # The spool codec omits process-local proofs. Its authenticated
                # row can recover only the trust verified during this capture.
                _mark_finding_redaction_proof(finding)
            observed += 1
            yield finding
            del finding
        if observed != expected:
            raise SpoolIntegrityError("captured finding row count changed")
        _bound_spool(spool, expected)


def _row_state(rows: CapturedFindingRows) -> tuple[ReportRecordSpool, bytes]:
    if type(rows) is not CapturedFindingRows:
        raise SpoolIntegrityError("captured finding rows have an invalid type")
    with _ROWS_LOCK:
        entry = _ROWS.get(id(rows))
        if entry is None or entry[0]() is not rows:
            raise SpoolIntegrityError("captured finding rows were not issued by capture")
        return entry[1], entry[2]


class _FindingRowsBuilder:
    def __init__(self, spool: ReportRecordSpool) -> None:
        _empty_spool(spool)
        self.spool = spool
        self.flags = bytearray()

    def append(self, finding: Finding) -> None:
        if type(finding) is not Finding:
            raise _UnsafeModelProjection("finding capture requires native findings")
        proof = dict.get(
            object.__getattribute__(finding, "__dict__"), _FINDING_REDACTION_PROOF_FIELD,
        )
        verified = False
        if type(proof) is bytes:
            # Bind the flag to the encoded fields, even if a caller still owns
            # the original graph. Only this bounded private row receives the
            # captured, still-unverified proof before the actual spool write.
            encoder = _Encoder(self.spool.max_record_bytes)
            encoder.value(finding)
            encoded = bytes(encoder.data)
            del encoder
            decoder = _Decoder(encoded)
            decoded = decoder.value()
            if type(decoded) is not Finding or decoder.offset != len(encoded):
                raise SpoolIntegrityError("captured finding snapshot is invalid")
            finding = decoded
            del decoder, encoded
            dict.__setitem__(
                object.__getattribute__(finding, "__dict__"), _FINDING_REDACTION_PROOF_FIELD,
                proof,
            )
            verified = _has_finding_redaction_proof(finding)
        self.spool.append("findings", finding)
        self.flags.append(verified)

    def finish(self) -> CapturedFindingRows:
        self.spool.seal()
        flags = bytes(self.flags)
        _bound_spool(self.spool, len(flags))
        rows = CapturedFindingRows()
        identity = id(rows)

        def expired(reference: weakref.ReferenceType[CapturedFindingRows]) -> None:
            with _ROWS_LOCK:
                entry = _ROWS.get(identity)
                if entry is not None and entry[0] is reference:
                    _ROWS.pop(identity, None)

        with _ROWS_LOCK:
            _ROWS[identity] = (weakref.ref(rows, expired), self.spool, flags)
        return rows


@dataclass(frozen=True, slots=True)
class CapturedJournalReport:
    """An inert native report header and its separately captured findings."""

    header: Report
    findings: CapturedFindingRows


def capture_finding_rows(
    spool: ReportRecordSpool,
    findings: Iterable[Finding],
) -> CapturedFindingRows:
    """Capture an owned native row stream, including each verified proof state."""
    builder = _FindingRowsBuilder(spool)
    for finding in findings:
        builder.append(finding)
        del finding
    return builder.finish()


def capture_journal_report(
    header: Report,
    findings: JournalFindings,
    spool: ReportRecordSpool,
    *,
    _command_output_policy: _OutputPolicy | None = None,
    _sanitizer: bool = False,
) -> CapturedJournalReport:
    """Snapshot a native header and frozen journal in one storage traversal."""
    if type(header) is not Report or type(findings) is not JournalFindings:
        raise _UnsafeModelProjection("journal capture requires a native report and journal")
    header_findings = _stored_field_value(header, "findings")
    if type(header_findings) is not list or header_findings:
        raise _UnsafeModelProjection("journal capture report must have empty findings")
    frozen = JournalFindings(findings.journal, findings.blocks)
    expected = len(frozen)
    builder = _FindingRowsBuilder(spool)
    snapshot = _storage_core_model_snapshot(
        header,
        Report,
        _TraversalBudget(),
        set(),
        max_depth=12,
        close_unknown=not _sanitizer,
        omit_report_source_authority=_sanitizer,
        _command_output_policy=_command_output_policy,
        _report_findings=frozen,
        _finding_consumer=builder.append,
    )
    if type(snapshot) is not Report:
        raise _UnsafeModelProjection("journal storage snapshot is not a Report")
    if _command_output_policy is not None and not _command_output_policy.passthrough:
        expected = snapshot.summary.total_findings
    if len(builder.flags) != expected:
        raise SpoolIntegrityError("captured journal finding count changed")
    rows = builder.finish()
    if _sanitizer:
        from bundleInspector.reporter.prepared_snapshot import _fingerprint
        from bundleInspector.reporter.redaction import SpooledSanitizationUnsupported

        if _fingerprint(snapshot) is None:
            raise SpooledSanitizationUnsupported(header)
        row_view = Report.model_construct()
        for finding in rows:
            row_view.findings = [finding]
            if _fingerprint(row_view) is None:
                raise SpooledSanitizationUnsupported(header)
        del row_view
    return CapturedJournalReport(snapshot, rows)
