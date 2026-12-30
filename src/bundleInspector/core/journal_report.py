"""Canonical report annotations over durable finding rows without an aggregate list."""

from __future__ import annotations

from collections.abc import Iterator

from bundleInspector.core.report_budget import FileMetadataSharing
from bundleInspector.core.report_context import DashboardJoinProvisioner
from bundleInspector.core.report_finalizer import (
    ReportFinalizationResult,
    _finalize_finding_annotations,
    _mark_report_finalized,
    apply_legacy_masking_warning,
    ensure_correlation_quality_marker,
    normalize_report_completeness,
    supports_journal_report_finalization,
)
from bundleInspector.storage.analysis_finding_journal import JournalFindings
from bundleInspector.storage.models import (
    Category,
    Finding,
    Report,
    ReportSummary,
    RiskTier,
    Severity,
)

__all__ = ["finalize_journal_report", "supports_journal_report_finalization"]


def finalize_journal_report(
    header: Report,
    findings: JournalFindings,
    *,
    provision_join_context: bool = True,
) -> tuple[ReportFinalizationResult, JournalFindings]:
    """Finalize one ordered stream and update its empty native report header.

    Only the current finding, the global occupied opaque-reference set and one id
    per file are needed for annotation, join repair and the stored form (a file's
    metadata on its first finding, `report_budget.FileMetadataSharing`). The source journal stays unchanged;
    summary and the finalization marker commit after the new rows are durable.
    """
    if type(header) is not Report or header.findings:
        raise ValueError("journal finalization requires an empty native report header")
    if type(findings) is not JournalFindings:
        raise TypeError("journal finalization requires native journal findings")

    ensure_correlation_quality_marker(header)
    normalize_report_completeness(header)
    # OUT-01, as in `finalize_report`: the persisted header (store/MCP copy) carries the single
    # legacy-masking warning. Rows are read only for a custom-rules report (field-mask evidence);
    # finalization never changes that evidence, so the source rows answer for the finalized ones.
    apply_legacy_masking_warning(header, findings)
    provisioner = DashboardJoinProvisioner(header) if provision_join_context else None
    if provisioner is None:
        header.dashboard_join_context = None
    summary = ReportSummary(
        total_js_files=len(header.assets),
        findings_by_severity={severity.value: 0 for severity in Severity},
        findings_by_category={category.value: 0 for category in Category},
        findings_by_tier={tier.value: 0 for tier in RiskTier},
        total_correlations=len(header.correlations),
        total_clusters=len(header.clusters),
    )
    totals = [0, 0, 0, 0]
    sharing = FileMetadataSharing()
    finalized = JournalFindings(findings.journal, derived=True)
    # The last yielded finding's contribution, counted once the journal stored it: R2-01b's record
    # limit or a journal quota may leave it out (`JournalFindings.accepted`).
    pending: list[tuple[tuple[int, ...], Finding, int]] = []

    def settle() -> None:
        while pending:
            annotations, finding, accepted = pending.pop()
            if finalized.accepted == accepted:
                continue
            sharing.stored()
            for index, count in enumerate(annotations):
                totals[index] += count
            summary.total_findings += 1
            # Match Report.compute_summary's comparisons, including zero keys
            # and findings without a risk tier, in this single ordered pass.
            for severity in Severity:
                summary.findings_by_severity[severity.value] += finding.severity == severity
            for category in Category:
                summary.findings_by_category[category.value] += finding.category == category
            for tier in RiskTier:
                summary.findings_by_tier[tier.value] += finding.risk_tier == tier

    def finalized_rows() -> Iterator[Finding]:
        for finding in findings:
            settle()
            annotations = _finalize_finding_annotations(finding)
            if provisioner is not None:
                provisioner.provision(finding)
            else:
                finding.dashboard_join_context = None
            sharing.share(finding)
            pending.append((annotations, finding, finalized.accepted))
            yield finding
        settle()

    finalized.extend(finalized_rows())
    header.summary = summary
    _mark_report_finalized(header, canonical=provisioner is not None)
    return ReportFinalizationResult(
        vendor_findings=totals[0],
        likely_false_positives=totals[1],
        download_surfaces=totals[2],
        effective_adjustments=totals[3],
    ), finalized
