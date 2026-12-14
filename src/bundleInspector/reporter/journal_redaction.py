"""Native report sanitization over captured, replayable finding records."""

from __future__ import annotations

import tempfile
from collections.abc import Callable, Iterator
from contextlib import ExitStack
from dataclasses import dataclass
from pathlib import Path
from types import MappingProxyType
from typing import cast

from bundleInspector.reporter import journal_input, redaction
from bundleInspector.reporter.journal_input import (
    CapturedFindingRows,
    CapturedJournalReport,
    capture_finding_rows,
)
from bundleInspector.reporter.output_policy import _OutputPolicy
from bundleInspector.reporter.prepared_snapshot import secret_group_refs
from bundleInspector.storage.analysis_finding_journal import JournalFindings
from bundleInspector.storage.atomic import UnsafePathError
from bundleInspector.storage.models import Finding, Report
from bundleInspector.storage.private_spool import spool_parent
from bundleInspector.storage.report_record_spool import (
    MAX_SPOOL_BYTES,
    ReportRecordSpool,
    SpoolLimitError,
    SpoolUnsupported,
    _directory_identity,
)
from bundleInspector.storage.report_source_reader import ReportSourceReader


class JournalSanitizationUnsupported(ValueError):
    """The caller must use its existing aggregate compatibility path."""


def sanitize_journal_report(
    source: CapturedJournalReport,
    make_spool: Callable[[], ReportRecordSpool],
    *,
    source_reader: ReportSourceReader | None = None,
    visible_chars: int = 4,
    honor_existing_mask: bool = True,
) -> redaction._FinalizedSpooledReport:
    """Keep one report-wide policy while projecting one native finding at a time."""
    if type(source) is not CapturedJournalReport or type(source.header) is not Report:
        raise TypeError("journal sanitization requires captured native inputs")
    if not redaction._supports_spooled_model_validation():
        raise JournalSanitizationUnsupported()
    if source_reader is not None and (
        type(source_reader) is not ReportSourceReader
        or not source_reader.matches_report(source.header)
    ):
        source_reader = None

    def clean_rows() -> Iterator[Finding]:
        for finding in source.findings:
            if redaction.replayable_http_request_contract(finding) is None:
                finding.metadata.pop("request_contract", None)
                finding.metadata.pop("request_reconstruction", None)
            yield finding

    replacements = redaction._secret_replacements(
        (), visible_chars, honor_existing_mask=honor_existing_mask, _replay_findings=clean_rows,
    )
    # Model copies share immutable body bytes. Only scratch model fields change;
    # source-authority admission still sees the untouched captured header/rows.
    scratch_header = source.header.model_copy(deep=True)
    scratch_header.source_redaction_authority = None
    redaction.normalize_report_completeness(scratch_header)
    process_provenance: Callable[[Finding], None] | None = redaction._secret_evidence_provenance_processor(
        scratch_header, replacements, source_reader=source_reader,
    )

    def processed_rows() -> Iterator[Finding]:
        for finding in clean_rows():
            redaction._normalize_explicit_masks(finding, replacements, visible_chars)
            cast(Callable[[Finding], None], process_provenance)(finding)
            yield finding

    scratch_spool = make_spool()
    try:
        scratch_rows = capture_finding_rows(scratch_spool, processed_rows())
    finally:
        if source_reader is not None:
            source_reader.clear_cache()
    for asset in scratch_header.assets:
        asset.content = b""
        asset.sourcemap_content = None
    provisional = make_spool()
    sink = redaction._ReportProjectionSink(provisional)
    data = redaction._redact_model_data(
        scratch_header, replacements, recordwise_report=True,
        _record_sink=sink, _finding_records=scratch_rows,
    )
    if sink.invalid_record or sink.unsupported:
        raise JournalSanitizationUnsupported()
    try:
        header = Report.model_validate(data)
    except redaction.ValidationError as exc:
        raise JournalSanitizationUnsupported() from exc
    provisional.seal()
    projected = redaction._finish_spooled_report(
        scratch_header, header, replacements, provisional,
        _finding_records=scratch_rows,
    )
    # The ordinary owned path restores its raw scratch state at this boundary.
    # Replay the untouched captured rows for exactly those final handoffs.
    projected._source_report = source.header
    projected._source_findings = source.findings
    scratch_spool.close()
    del scratch_rows, scratch_header, data
    process_provenance = None
    final_spool = make_spool()
    finalized = redaction._finalize_spooled_report(projected, final_spool)
    provisional.close()
    return finalized


@dataclass(frozen=True, slots=True)
class _SecretGroupRows:
    """Expose only replayable captured rows to the existing grouping helper."""

    findings: CapturedFindingRows


def prepare_journal_command_report(
    header: Report,
    findings: JournalFindings,
    policy: _OutputPolicy,
    resources: ExitStack,
    *,
    visible_chars: int,
    source_reader: ReportSourceReader | None = None,
) -> redaction._PreparedCommandSpool:
    """Prepare journal-backed command output without a complete findings graph."""
    try:
        if (
            type(header) is not Report or type(findings) is not JournalFindings
            or type(policy) is not _OutputPolicy
            or redaction._command_copy_hook_shadowed(header)
            or type(visible_chars) is not int
            or not 0 <= visible_chars <= redaction._MAX_CANONICAL_VISIBLE_CHARS
            or type(policy.severity_floor) is not int or type(policy.tier_ceiling) is not int
            or type(policy.include_snippets) is not bool or type(policy.include_ast) is not bool
            or type(policy.snippet_context_lines) is not int
            or not redaction._supports_spooled_model_validation()
        ):
            raise redaction.SpooledSanitizationUnsupported(header)
        header_findings = redaction._stored_field_value(header, "findings")
        if type(header_findings) is not list or header_findings:
            raise redaction.SpooledSanitizationUnsupported(header)

        directory = Path(tempfile.mkdtemp(prefix="bundleinspector-command-", dir=spool_parent()))
        identity = _directory_identity(directory)

        def remove_directory() -> None:
            if _directory_identity(directory) != identity:
                raise UnsafePathError("command report spool directory changed")
            # Each spool removes its own files first; never traverse other files.
            directory.rmdir()

        resources.callback(remove_directory)
        spools: list[ReportRecordSpool] = []

        def make_spool() -> ReportRecordSpool:
            retained = sum(spool.size_bytes for spool in spools if not spool.closed)
            spool = resources.enter_context(ReportRecordSpool(
                directory, max_bytes=max(0, MAX_SPOOL_BYTES - retained),
            ))
            spools.append(spool)
            return spool

        raw_spool = make_spool()
        source = journal_input.capture_journal_report(
            header, findings, raw_spool, _command_output_policy=policy, _sanitizer=True,
        )
        groups = secret_group_refs(cast(Report, _SecretGroupRows(source.findings)))
        finalized = sanitize_journal_report(
            source, make_spool, source_reader=source_reader,
            visible_chars=visible_chars, honor_existing_mask=False,
        )
        raw_spool.close()
        return redaction._PreparedCommandSpool(finalized, MappingProxyType(groups))
    except (
        SpoolUnsupported, SpoolLimitError, JournalSanitizationUnsupported,
        redaction.SpooledSanitizationUnsupported,
    ):
        raise redaction.SpooledSanitizationUnsupported(header) from None
    finally:
        if type(source_reader) is ReportSourceReader:
            source_reader.clear_cache()
