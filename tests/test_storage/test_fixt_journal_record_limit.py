"""FIX-R4T2 item 2: a finding over the analysis record limit never ends the run.

The journal applies R2-01b's rule (`core.report_budget`) at its own layer: a record over the limit is
stored without its file's file-level metadata (a note when another finding of that file in the same
set keeps it, a loss otherwise) or, still over the limit, left out (a loss). These tests lower the
limit to 16 KiB; `tests/test_cli/test_fixt_journal_record_limit_pipeline.py` reproduces the real
8 MiB limit with a dense bundle.
"""

from __future__ import annotations

from datetime import datetime, timezone

import pytest
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from bundleInspector.core.completeness_semantics import coverage_class
from bundleInspector.core.report_budget import (
    ANALYSIS_FILE_METADATA_DROPPED_CODE,
    FILE_METADATA_ELIDED_CODE,
    FILE_METADATA_REF_KEY,
    FINDINGS_DROPPED_CODE,
    journal_degradation_issues,
)
from bundleInspector.reporter.redaction import (
    _has_finding_redaction_proof,
    _mark_finding_redaction_proof,
)
from bundleInspector.storage import analysis_finding_journal as journal_module
from bundleInspector.storage.analysis_finding_journal import (
    AnalysisFindingDegradation,
    AnalysisFindingJournal,
    JournalFindings,
)
from bundleInspector.storage.finding_store import FindingStore
from bundleInspector.storage.models import (
    Category,
    CompletenessIssue,
    Confidence,
    Evidence,
    Finding,
    Severity,
)
from bundleInspector.storage.report_record_spool import SpoolLimitError, SpoolUnsupported

_JOB_ID = "record-limit-job"
_KEY = bytes(range(32))
_LIMIT = 16 * 1024


@pytest.fixture(autouse=True)
def lowered_limit(monkeypatch):
    monkeypatch.setattr(journal_module, "MAX_RECORD_BYTES", _LIMIT)


def _finding(name, *, file="app", graph=0, own=0, category=Category.ENDPOINT):
    """A finding of `file` whose file-level metadata (`call_graph`) and own data (`snippet`) have the
    given sizes in bytes."""
    metadata: dict = {"rule_note": f"note-{name}"}
    if graph:
        metadata["call_graph"] = {"fn_" + "g" * graph: ["callee"]}
        metadata["imports"] = ["./shared"]
    return Finding(
        id=f"finding-{name}", rule_id="record-limit", category=category, severity=Severity.LOW,
        confidence=Confidence.HIGH, title=f"finding {name}", extracted_value=f"/api/{name}",
        evidence=Evidence(
            file_url=f"https://example.test/{file}.js", file_hash=file[0] * 64, line=1,
            snippet="s" * own,
        ),
        metadata=metadata, created_at=datetime(2026, 12, 1, tzinfo=timezone.utc),
    )


def _journal(tmp_path, **options):
    return AnalysisFindingJournal(
        tmp_path / "analysis-findings", job_id=_JOB_ID, cipher=AESGCM(_KEY), **options,
    )


def _ids(rows):
    return [finding.id for finding in rows]


def _codes(degradation):
    return [(issue["code"], issue["affected_count"], coverage_class(issue))
            for issue in journal_degradation_issues(degradation)]


def test_a_finding_over_the_limit_keeps_its_file_metadata_on_an_earlier_finding(tmp_path):
    journal = _journal(tmp_path)
    rows = JournalFindings(journal)
    carrier = _finding("carrier", graph=4096)
    large = _finding("large", graph=4096, own=14 * 1024)
    rows.extend([carrier, large])

    stored = list(rows)
    assert _ids(stored) == ["finding-carrier", "finding-large"]
    assert stored[0].model_dump(mode="json") == carrier.model_dump(mode="json")
    expected = {"rule_note": "note-large", FILE_METADATA_REF_KEY: "finding-carrier"}
    assert stored[1].metadata == expected
    assert stored[1].model_dump(mode="json", exclude={"metadata"}) == large.model_dump(
        mode="json", exclude={"metadata"},
    )
    degradation = journal.degradation_ledger.drain()
    assert degradation == AnalysisFindingDegradation(elided_findings=1)
    assert _codes(degradation) == [(FILE_METADATA_ELIDED_CODE, 1, "analysis_note")]
    assert journal.degradation_ledger.drain() is None


def test_a_later_carrier_still_makes_it_a_note_without_a_reference(tmp_path):
    journal = _journal(tmp_path)
    rows = JournalFindings(journal)
    rows.extend([_finding("large", graph=4096, own=14 * 1024), _finding("carrier", graph=4096)])

    stored = list(rows)
    assert stored[0].metadata == {"rule_note": "note-large"}
    assert "call_graph" in stored[1].metadata
    assert journal.degradation_ledger.drain() == AnalysisFindingDegradation(elided_findings=1)


def test_carriers_belong_to_one_finding_set(tmp_path):
    journal = _journal(tmp_path)
    first = JournalFindings(journal)
    first.extend([_finding("carrier", graph=4096)])
    first.extend([_finding("large", graph=4096, own=14 * 1024)])
    assert first[1].metadata[FILE_METADATA_REF_KEY] == "finding-carrier"
    assert journal.degradation_ledger.drain() == AnalysisFindingDegradation(elided_findings=1)

    # Another set (a later rewrite of the findings) cannot rely on the first set's carrier.
    other = JournalFindings(journal)
    other.extend([_finding("large", graph=4096, own=14 * 1024)])
    assert other[0].metadata == {"rule_note": "note-large"}
    degradation = journal.degradation_ledger.drain()
    assert degradation == AnalysisFindingDegradation(metadata_dropped_findings=1)
    assert _codes(degradation) == [(ANALYSIS_FILE_METADATA_DROPPED_CODE, 1, "coverage_loss")]


def test_file_metadata_over_the_limit_is_a_disclosed_loss(tmp_path):
    journal = _journal(tmp_path)
    rows = JournalFindings(journal)
    findings = [_finding(f"dense-{index}", graph=_LIMIT + 1024) for index in range(3)]
    findings.append(_finding("other-file", file="lib", graph=1024))
    rows.extend(findings)

    stored = list(rows)
    assert _ids(stored) == [finding.id for finding in findings]
    assert [finding.metadata for finding in stored[:3]] == [
        {"rule_note": f"note-dense-{index}"} for index in range(3)
    ]
    assert stored[3].model_dump(mode="json") == findings[3].model_dump(mode="json")
    degradation = journal.degradation_ledger.drain()
    assert degradation == AnalysisFindingDegradation(metadata_dropped_findings=3)
    assert _codes(degradation) == [(ANALYSIS_FILE_METADATA_DROPPED_CODE, 3, "coverage_loss")]


def test_a_finding_still_over_the_limit_is_left_out_and_the_order_is_kept(tmp_path):
    journal = _journal(tmp_path)
    rows = JournalFindings(journal)
    findings = [
        _finding("before", graph=1024),
        _finding("huge-secret", own=_LIMIT + 1, category=Category.SECRET),
        _finding("huge-with-metadata", graph=1024, own=_LIMIT + 1),
        _finding("after", graph=1024),
    ]
    rows.extend(findings)

    assert _ids(rows) == ["finding-before", "finding-after"]
    assert len(rows) == 2
    assert [finding.model_dump(mode="json") for finding in rows] == [
        findings[0].model_dump(mode="json"), findings[3].model_dump(mode="json"),
    ]
    degradation = journal.degradation_ledger.drain()
    assert degradation == AnalysisFindingDegradation(
        dropped_findings={Category.SECRET.value: 1, Category.ENDPOINT.value: 1},
    )
    issues = journal_degradation_issues(degradation)
    assert [(issue["code"], issue["affected_count"], coverage_class(issue)) for issue in issues] == [
        (FINDINGS_DROPPED_CODE, 2, "coverage_loss"),
    ]
    assert issues[0]["details"] == {"reason": "journal_record_limit", "record_limit_bytes": 8 * 1024 * 1024}
    CompletenessIssue.model_validate(issues[0])


def test_the_strict_form_raises_and_records_nothing(tmp_path):
    journal = _journal(tmp_path)
    strict = JournalFindings(journal, record_limit_rule=False)
    with pytest.raises(SpoolLimitError) as raised:
        strict.extend([_finding("carrier", graph=4096), _finding("large", graph=4096, own=14 * 1024)])
    assert raised.value.scope == "record"
    assert len(strict) == 0 and strict.blocks == ()
    assert journal.degradation_ledger.drain() is None
    # The failed append kept no carrier for its set.
    assert strict._file_metadata_carriers == {}
    # A carrier belongs to its set only.
    strict.extend([_finding("carrier", graph=4096)])
    rows = JournalFindings(journal)
    rows.extend([_finding("large", graph=4096, own=14 * 1024)])
    assert journal.degradation_ledger.drain() == AnalysisFindingDegradation(metadata_dropped_findings=1)
    assert strict._file_metadata_carriers and not rows._file_metadata_carriers


def test_other_encoding_failures_still_end_the_append(tmp_path):
    journal = _journal(tmp_path)
    rows = JournalFindings(journal)
    unsupported = _finding("unsupported")
    unsupported.metadata["value"] = {1, 2}
    with pytest.raises(SpoolUnsupported):
        rows.extend([_finding("large", graph=4096, own=14 * 1024), unsupported])
    assert len(rows) == 0
    assert journal.degradation_ledger.drain() is None


def test_a_degraded_record_is_trusted_only_when_its_proof_verifies_against_it(tmp_path):
    journal = _journal(tmp_path)
    rows = JournalFindings(journal)
    carrier = _finding("carrier", graph=4096)
    large = _finding("large", graph=4096, own=14 * 1024)
    stale = _finding("stale", graph=4096, own=14 * 1024)
    for finding in (carrier, large, stale):
        _mark_finding_redaction_proof(finding)
        assert _has_finding_redaction_proof(finding)
    # A proof captured for another redaction profile never verifies the stored record.
    stale.extracted_value = "/api/changed-after-the-proof"
    assert not _has_finding_redaction_proof(stale)
    rows.extend([carrier, large, stale])

    stored = list(rows)
    assert [finding.metadata.get(FILE_METADATA_REF_KEY) for finding in stored] == [
        None, "finding-carrier", "finding-carrier",
    ]
    # The rule removes only file-level keys, never part of a redaction profile: the journal
    # re-verifies the captured proof against the reduced record (`append`).
    assert [_has_finding_redaction_proof(finding) for finding in stored] == [True, True, False]
    assert journal.degradation_ledger.drain() == AnalysisFindingDegradation(elided_findings=2)


async def test_a_store_discloses_the_degradations_of_all_its_journals_once(tmp_path):
    store = FindingStore(tmp_path / "job")
    assert store.drain_analysis_finding_degradation() is None
    first = JournalFindings(await store.create_analysis_finding_journal(_JOB_ID))
    second = JournalFindings(await store.create_analysis_finding_journal(_JOB_ID))
    assert first.journal.degradation_ledger is second.journal.degradation_ledger
    first.extend([_finding("dense", graph=_LIMIT + 1)])
    second.extend([_finding("huge", own=_LIMIT + 1)])

    degradation = store.drain_analysis_finding_degradation()
    assert degradation == AnalysisFindingDegradation(
        metadata_dropped_findings=1, dropped_findings={Category.ENDPOINT.value: 1},
    )
    assert store.drain_analysis_finding_degradation() is None
