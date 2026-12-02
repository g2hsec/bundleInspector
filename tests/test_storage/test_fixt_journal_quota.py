"""FIX-R4T3 item 2: the analysis journal's quotas (retained bytes, directory entries, pages) never end
a run.

A finding whose page would take its finding set over a quota is not stored, nor is any later finding
of that set; the degradation ledger counts each one by quota and the report discloses it
(`report_findings_dropped`, coverage loss, `details.reason`). A set that must hold exact copies
(strict) raises `AnalysisFindingLimitError` with that reason instead. While a run's analysis
admission is open, analysis findings keep room for the full copies the later stages write.
These tests lower the quotas; `wp/FIX-R4T3_quota_*.json` reproduces them end to end.
"""

from __future__ import annotations

from datetime import datetime, timezone

import pytest
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from bundleInspector.core.completeness_semantics import coverage_class
from bundleInspector.core.journal_report import finalize_journal_report
from bundleInspector.core.report_budget import FINDINGS_DROPPED_CODE, journal_degradation_issues
from bundleInspector.storage import analysis_finding_journal as journal_module
from bundleInspector.storage.analysis_finding_journal import (
    QUOTA_BLOCKS,
    QUOTA_BYTES,
    QUOTA_ENTRIES,
    AnalysisFindingAdmission,
    AnalysisFindingDegradation,
    AnalysisFindingJournal,
    AnalysisFindingLimitError,
    JournalFindings,
)
from bundleInspector.storage.models import (
    Category,
    CompletenessIssue,
    Confidence,
    Evidence,
    Finding,
    Report,
    Severity,
)

_JOB_ID = "quota-job"
_KEY = bytes(range(32))


def _finding(index: int, *, size: int = 200) -> Finding:
    return Finding(
        id=f"finding-{index:04d}", rule_id="quota", category=Category.ENDPOINT, severity=Severity.LOW,
        confidence=Confidence.HIGH, title=f"finding {index}", extracted_value=f"/api/{index}",
        evidence=Evidence(file_url="https://example.test/app.js", file_hash="a" * 64, line=1, snippet="s" * size),
        created_at=datetime(2026, 12, 1, tzinfo=timezone.utc),
    )


def _journal(tmp_path, admission=None) -> AnalysisFindingJournal:
    tmp_path.mkdir(parents=True, exist_ok=True)
    return AnalysisFindingJournal(
        tmp_path / "journal", job_id=_JOB_ID, cipher=AESGCM(_KEY), admission=admission,
    )


def _page_bytes(tmp_path, count: int) -> int:
    """The size of one page holding the first `count` fixture findings."""
    probe = _journal(tmp_path / "probe")
    (block,) = probe.append([_finding(index) for index in range(count)])
    return block.size_bytes


def _ids(rows) -> list[str]:
    return [finding.id for finding in rows]


def test_the_byte_quota_stops_the_set_and_counts_every_finding_it_leaves_out(tmp_path, monkeypatch):
    one = _page_bytes(tmp_path, 1)
    # Three single-finding pages fit; the fourth would take the directory over the quota.
    monkeypatch.setattr(journal_module, "MAX_JOURNAL_BYTES", 3 * one + one // 2)
    journal = _journal(tmp_path)
    rows = JournalFindings(journal)
    for index in range(3):
        rows.extend([_finding(index)])
    rows.extend([_finding(index) for index in range(3, 7)])
    assert _ids(rows) == ["finding-0000", "finding-0001", "finding-0002"]
    assert journal.degradation_ledger.drain() == AnalysisFindingDegradation(quota_dropped={QUOTA_BYTES: 4})
    # The refusal is sticky: nothing later is stored, every finding is still counted.
    rows.extend([_finding(7)])
    assert len(rows) == 3 and rows.accepted == 3
    assert journal.degradation_ledger.drain() == AnalysisFindingDegradation(quota_dropped={QUOTA_BYTES: 1})


def test_findings_before_the_refused_one_in_the_same_append_are_published(tmp_path, monkeypatch):
    two = _page_bytes(tmp_path, 2)
    monkeypatch.setattr(journal_module, "MAX_JOURNAL_BYTES", two + 10)
    journal = _journal(tmp_path)
    rows = JournalFindings(journal)
    rows.extend([_finding(index) for index in range(5)])
    assert _ids(rows) == ["finding-0000", "finding-0001"]
    assert journal.degradation_ledger.drain() == AnalysisFindingDegradation(quota_dropped={QUOTA_BYTES: 3})


def test_the_entry_quota_and_the_page_quota_of_a_set(tmp_path, monkeypatch):
    # The writer lock, the generation marker and every page are directory entries, and a page is
    # published only with room for one more entry: five entries hold two pages.
    monkeypatch.setattr(journal_module, "MAX_DIRECTORY_ENTRIES", 5)
    journal = _journal(tmp_path / "entries")
    rows = JournalFindings(journal)
    for index in range(5):
        rows.extend([_finding(index)])
    assert len(rows) == 2
    assert journal.degradation_ledger.drain() == AnalysisFindingDegradation(quota_dropped={QUOTA_ENTRIES: 3})

    monkeypatch.setattr(journal_module, "MAX_DIRECTORY_ENTRIES", 1000)
    monkeypatch.setattr(journal_module, "ANALYSIS_FINDING_JOURNAL_MAX_BLOCKS", 3)
    journal = _journal(tmp_path / "pages")
    rows = JournalFindings(journal)
    for index in range(5):
        rows.extend([_finding(index)])
    assert len(rows.blocks) == 3 and len(rows) == 3
    assert journal.degradation_ledger.drain() == AnalysisFindingDegradation(quota_dropped={QUOTA_BLOCKS: 2})
    # The set stays within its page quota: it can be reopened from its descriptors.
    assert _ids(JournalFindings(journal, rows.blocks)) == _ids(rows)


def test_a_strict_set_raises_with_the_quota_instead(tmp_path, monkeypatch):
    one = _page_bytes(tmp_path, 1)
    monkeypatch.setattr(journal_module, "MAX_JOURNAL_BYTES", one + 10)
    journal = _journal(tmp_path)
    JournalFindings(journal).extend([_finding(0)])
    strict = JournalFindings(journal, record_limit_rule=False)
    with pytest.raises(AnalysisFindingLimitError) as raised:
        strict.extend([_finding(1)])
    assert raised.value.reason == QUOTA_BYTES
    assert len(strict) == 0
    assert journal.degradation_ledger.drain() is None


def test_quota_issues_are_coverage_loss_with_the_exact_count_and_reason():
    issues = journal_degradation_issues(
        AnalysisFindingDegradation(quota_dropped={QUOTA_BYTES: 7, QUOTA_ENTRIES: 2, QUOTA_BLOCKS: 1}),
    )
    assert [(issue["code"], issue["affected_count"], issue["details"]) for issue in issues] == [
        (FINDINGS_DROPPED_CODE, 1, {"reason": QUOTA_BLOCKS, "quota_pages": journal_module.ANALYSIS_FINDING_JOURNAL_MAX_BLOCKS}),
        (FINDINGS_DROPPED_CODE, 7, {"reason": QUOTA_BYTES, "quota_bytes": journal_module.MAX_JOURNAL_BYTES}),
        (FINDINGS_DROPPED_CODE, 2, {"reason": QUOTA_ENTRIES, "quota_entries": journal_module.MAX_DIRECTORY_ENTRIES}),
    ]
    assert {coverage_class(CompletenessIssue(**issue)) for issue in issues} == {"coverage_loss"}


def test_analysis_admission_keeps_room_for_the_later_copies(tmp_path, monkeypatch):
    one = _page_bytes(tmp_path, 1)
    # Room for four single-finding pages: one analysis finding and its three later copies.
    monkeypatch.setattr(journal_module, "MAX_JOURNAL_BYTES", 4 * one + one // 2)
    admission = AnalysisFindingAdmission()
    journal = _journal(tmp_path, admission)
    admission.open(3)
    analysis = JournalFindings(journal)
    analysis.extend([_finding(0)])
    analysis.extend([_finding(1)])
    analysis.extend([_finding(2)])
    assert _ids(analysis) == ["finding-0000"]
    assert admission.refused == QUOTA_BYTES and admission.bytes == one
    assert journal.degradation_ledger.drain() == AnalysisFindingDegradation(quota_dropped={QUOTA_BYTES: 2})
    # Each derived copy takes one of the reserved copies, and all three fit.
    source = analysis
    for remaining in (2, 1, 0):
        copy = JournalFindings(journal, derived=True)
        copy.extend(iter(source))
        assert _ids(copy) == ["finding-0000"] and admission.later_copies == remaining
        source = copy
    assert journal.degradation_ledger.drain() is None


def test_a_run_that_fits_with_its_copies_is_admitted_unchanged(tmp_path, monkeypatch):
    """Zero regression: when the analysis findings and their three copies fit under the quota, the
    admission refuses nothing (each copy is at least as large as the analysis findings)."""
    one = _page_bytes(tmp_path, 1)
    monkeypatch.setattr(journal_module, "MAX_JOURNAL_BYTES", 8 * one)
    admission = AnalysisFindingAdmission()
    journal = _journal(tmp_path, admission)
    admission.open(3)
    analysis = JournalFindings(journal)
    analysis.extend([_finding(0)])
    analysis.extend([_finding(1)])
    assert len(analysis) == 2 and admission.refused is None
    source = analysis
    for _copy in range(3):
        copy = JournalFindings(journal, derived=True)
        copy.extend(iter(source))
        assert len(copy) == 2
        source = copy
    assert journal.degradation_ledger.drain() is None


def test_admission_base_counts_the_findings_a_run_resumes_from(tmp_path, monkeypatch):
    one = _page_bytes(tmp_path, 1)
    monkeypatch.setattr(journal_module, "MAX_JOURNAL_BYTES", 8 * one + one // 2)
    admission = AnalysisFindingAdmission()
    journal = _journal(tmp_path, admission)
    restored = JournalFindings(journal)
    restored.extend([_finding(0)])
    admission.open(3, restored)
    assert (admission.bytes, admission.blocks, admission.records) == (one, 1, 1)
    resumed = JournalFindings(journal, restored.blocks)
    resumed.extend([_finding(1)])
    resumed.extend([_finding(2)])
    # One restored and one new finding (two pages) leave room for their three copies; a third
    # analysis finding would not.
    assert _ids(resumed) == ["finding-0000", "finding-0001"]
    assert journal.degradation_ledger.drain() == AnalysisFindingDegradation(quota_dropped={QUOTA_BYTES: 1})


def test_has_room(tmp_path, monkeypatch):
    one = _page_bytes(tmp_path, 1)
    monkeypatch.setattr(journal_module, "MAX_JOURNAL_BYTES", 2 * one)
    journal = _journal(tmp_path)
    rows = JournalFindings(journal)
    rows.extend([_finding(0)])
    assert journal.has_room(one, 1)
    assert not journal.has_room(one + 1, 1)


def test_a_finalized_copy_counts_only_the_findings_it_stored(tmp_path, monkeypatch):
    one = _page_bytes(tmp_path, 1)
    journal = _journal(tmp_path)
    source = JournalFindings(journal)
    for index in range(4):
        source.extend([_finding(index)])
    retained = sum(path.stat().st_size for path in (tmp_path / "journal").glob("*.block"))
    # Room for two more finalized records (a little larger than the analysis ones), not four.
    monkeypatch.setattr(journal_module, "MAX_JOURNAL_BYTES", retained + 3 * one)
    header = Report(id="report", job_id=_JOB_ID)
    _result, finalized = finalize_journal_report(header, source)
    stored = len(finalized)
    assert 0 < stored < 4
    assert header.summary.total_findings == stored
    assert sum(header.summary.findings_by_category.values()) == stored
    assert journal.degradation_ledger.drain() == AnalysisFindingDegradation(quota_dropped={QUOTA_BYTES: 4 - stored})
