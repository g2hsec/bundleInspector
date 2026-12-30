"""FIX-T R2-01b: a finalized report gets its stored form, within the projection budget, before any
capture.

Every report keeps the file-level metadata of a file once (nothing is lost); a report the
projections would still refuse (one traversal budget for the whole report) loses its lowest-value
findings. The redaction budget and
its fail-closed backstop are unchanged; the estimate is never below the real consumption.
"""

from __future__ import annotations

import json
from collections.abc import Iterator
from contextlib import contextmanager
from itertools import count
from typing import Any

import pytest
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from bundleInspector.core import report_budget
from bundleInspector.core.asset_analyzer import _FILE_METADATA_KEYS
from bundleInspector.core.completeness_semantics import (
    COVERAGE_LOSS,
    coverage_class,
)
from bundleInspector.core.journal_report import finalize_journal_report
from bundleInspector.core.report_budget import (
    FILE_METADATA_REF_KEY,
    fit_journal_report_to_projection_budget,
    fit_report_for_projection,
    fit_report_to_projection_budget,
    projection_units,
)
from bundleInspector.core.report_finalizer import finalize_report
from bundleInspector.reporter import redaction
from bundleInspector.storage.analysis_finding_journal import AnalysisFindingJournal, JournalFindings
from bundleInspector.storage.models import (
    Category,
    Confidence,
    Evidence,
    Finding,
    Report,
    RiskTier,
    Severity,
)


def _file_metadata(file_index: int, width: int) -> dict[str, Any]:
    """Shared file-level metadata of one file (the same objects on every finding of it)."""
    bindings = [
        {"source": f"./m{file_index}_{n}", "imported": "default", "local": f"v{n}", "scope": "global"}
        for n in range(width)
    ]
    return {
        "imports": [f"./m{file_index}_{n}" for n in range(width)],
        "dynamic_imports": [],
        "import_bindings": bindings,
        "re_export_bindings": [],
        "exports": [f"e{n}" for n in range(width)],
        "export_scopes": {f"e{n}": ["global"] for n in range(width)},
        "default_object_exports": [],
        "named_object_exports": {},
        "call_names": [f"call{n}" for n in range(min(width, 50))],
        "scoped_calls": {"global": [f"call{n}" for n in range(width)]},
        "call_graph": {f"f{n}": [f"f{n + 1}"] for n in range(width)},
        "scope_parents": {f"f{n}": ["global"] for n in range(width)},
    }


_SEVERITIES = [Severity.HIGH, Severity.LOW, Severity.MEDIUM, Severity.INFO, Severity.CRITICAL]
_CATEGORIES = [Category.DOMAIN, Category.SECRET, Category.ENDPOINT, Category.DEBUG, Category.SINK]


def _report(files: int, per_file: int, width: int) -> Report:
    findings = []
    for file_index in range(files):
        shared = _file_metadata(file_index, width)
        for n in range(per_file):
            index = file_index * per_file + n
            findings.append(Finding(
                rule_id="domain-detector",
                category=_CATEGORIES[index % len(_CATEGORIES)],
                severity=_SEVERITIES[index % len(_SEVERITIES)],
                confidence=Confidence.HIGH if index % 3 else Confidence.LOW,
                title=f"finding {index}",
                evidence=Evidence(
                    file_url=f"https://example.test/app{file_index}.js",
                    file_hash=f"{file_index:064x}",
                    line=n + 1,
                    snippet=f"const v{n} = 'internal{n}.corp.example';",
                ),
                extracted_value=f"internal{index}.corp.example",
                value_type="internal_domain",
                risk_tier=[RiskTier.P0, RiskTier.P1, RiskTier.P2, RiskTier.P3][index % 4],
                metadata={**shared, "per_finding": n, "enclosing_scope": "global"},
            ))
    report = Report(job_id="fit", seed_urls=["https://example.test/"], findings=findings)
    finalize_report(report)
    report.compute_summary()
    return report


@contextmanager
def _limit(monkeypatch: pytest.MonkeyPatch, value: int) -> Iterator[None]:
    original = redaction._MODEL_PROJECTION_FIELD_LIMIT
    monkeypatch.setattr(redaction, "_MODEL_PROJECTION_FIELD_LIMIT", value)
    try:
        yield
    finally:
        monkeypatch.setattr(redaction, "_MODEL_PROJECTION_FIELD_LIMIT", original)


def _consumption(monkeypatch: pytest.MonkeyPatch, project: Any) -> int:
    """Largest total any single traversal budget consumed while `project()` ran.

    Each budget is counted under the serial number it receives when it is created. Keying the
    totals by `id(budget)` merged two budgets whenever CPython reused the id of a freed one (about
    1 projection in 10), which made this test fail at random (FIX-R4T2).
    """
    totals: dict[int, int] = {}
    serial_of: dict[int, int] = {}
    serials = count(1)
    native_init = redaction._TraversalBudget.__init__
    native = redaction._TraversalBudget.consume

    def creating(self: Any) -> None:
        native_init(self)
        # A reused id gets a new serial: a new budget never adds to a freed one's total.
        serial_of[id(self)] = next(serials)

    def counting(self: Any, count: int) -> bool:
        serial = serial_of[id(self)]
        totals[serial] = totals.get(serial, 0) + max(count, 0)
        return native(self, count)

    monkeypatch.setattr(redaction._TraversalBudget, "__init__", creating)
    monkeypatch.setattr(redaction._TraversalBudget, "consume", counting)
    project()
    monkeypatch.setattr(redaction._TraversalBudget, "consume", native)
    monkeypatch.setattr(redaction._TraversalBudget, "__init__", native_init)
    return max(totals.values(), default=0)


@pytest.mark.parametrize(("files", "per_file", "width"), [(1, 1, 3), (2, 5, 40), (4, 12, 120), (3, 30, 8)])
def test_estimate_is_never_below_the_real_consumption(monkeypatch, files: int, per_file: int, width: int) -> None:
    report = _report(files, per_file, width)
    estimate = projection_units(report)
    storage = _consumption(monkeypatch, lambda: redaction.snapshot_report_for_storage(report))
    rendered = _consumption(monkeypatch, lambda: redaction.sanitize_report_copy(report))
    assert estimate >= storage
    assert estimate >= rendered
    # Close to the real count: the estimate exists to decide, not to over-shrink.
    assert estimate <= storage * 1.05 + 200


def test_a_report_without_repeated_file_metadata_is_untouched() -> None:
    report = _report(3, 1, 30)
    before = report.model_dump_json()
    findings = report.findings
    fit = fit_report_to_projection_budget(report)
    assert not fit.changed and fit.issues() == []
    assert report.findings is findings
    assert report.model_dump_json() == before


def _expanded(findings: list[Finding]) -> list[dict[str, Any]]:
    """The findings with every file's metadata written back from its carrier."""
    by_id = {finding.id: finding for finding in findings}
    rows = []
    for finding in findings:
        row = finding.model_dump(mode="json")
        reference = row["metadata"].pop(FILE_METADATA_REF_KEY, None)
        if reference is not None:
            carrier = by_id[reference].metadata
            row["metadata"].update({key: carrier[key] for key in _FILE_METADATA_KEYS if key in carrier})
        rows.append(row)
    return rows


@pytest.mark.parametrize("limited", [False, True])
def test_a_report_keeps_every_finding_and_the_metadata_once_per_file(monkeypatch, limited: bool) -> None:
    report = _report(3, 10, 60)
    before = [f.model_dump(mode="json") for f in report.findings]
    first_ids = {f.evidence.file_hash: f.id for f in reversed(report.findings)}
    original_ids = [f.id for f in report.findings]
    # The form does not depend on the budget: the limited report would exceed it with the metadata
    # on every finding.
    units = projection_units(report)
    limit = units + report_budget.FIT_TRIGGER_HEADROOM - 1 if limited else redaction._MODEL_PROJECTION_FIELD_LIMIT
    with _limit(monkeypatch, limit):
        fit = fit_report_to_projection_budget(report)
        assert fit.changed and fit.dropped == 0 and fit.elided_findings == 27
        assert fit.units_after == projection_units(report) < units / 5
        assert _expanded(report.findings) == before
        assert [f.id for f in report.findings] == original_ids
        for finding in report.findings:
            carrier = first_ids[finding.evidence.file_hash]
            if finding.id == carrier:
                assert all(key in finding.metadata for key in _FILE_METADATA_KEYS)
                assert FILE_METADATA_REF_KEY not in finding.metadata
            else:
                assert not any(key in finding.metadata for key in _FILE_METADATA_KEYS)
                assert finding.metadata[FILE_METADATA_REF_KEY] == carrier
                assert finding.metadata["per_finding"] is not None
        assert fit.issues() == []  # nothing is missing from the report
        redaction.snapshot_report_for_storage(report)
        redaction.sanitize_report_copy(report)


def test_values_of_its_own_stay_on_a_finding() -> None:
    report = _report(1, 4, 20)
    own = {"custom": ["written by a rule"]}
    report.findings[2].metadata["call_graph"] = own
    first, second, third, fourth = report.findings
    fit_report_to_projection_budget(report)
    assert report.findings[2] is third and third.metadata["call_graph"] is own
    assert FILE_METADATA_REF_KEY not in third.metadata and "imports" in third.metadata
    assert second.metadata[FILE_METADATA_REF_KEY] == fourth.metadata[FILE_METADATA_REF_KEY] == first.id


def test_equal_values_are_shared_without_being_one_object() -> None:
    report = _report(1, 3, 20)
    report.findings = [finding.model_copy(deep=True) for finding in report.findings]
    before = [f.model_dump(mode="json") for f in report.findings]
    assert fit_report_to_projection_budget(report).elided_findings == 2
    assert _expanded(report.findings) == before


def test_a_second_fit_changes_nothing() -> None:
    report = _report(2, 5, 20)
    fit_report_to_projection_budget(report)
    findings, before = report.findings, report.model_dump_json()
    fit = fit_report_to_projection_budget(report)
    assert not fit.changed and report.findings is findings and report.model_dump_json() == before


@pytest.mark.parametrize("journal", [False, True])
def test_the_metadata_moves_on_when_its_finding_is_left_out(monkeypatch, tmp_path, journal: bool) -> None:
    report = _report(1, 6, 30)
    # The lowest-value finding (P3, INFO) comes first, so it carries the values and the others name it.
    report.findings.insert(0, report.findings.pop(3))
    values = {key: report.findings[0].metadata[key] for key in _FILE_METADATA_KEYS}
    fit_report_to_projection_budget(report)
    header = report.model_copy(deep=True, update={"findings": []})
    rows = JournalFindings(
        AnalysisFindingJournal(tmp_path / "rows", job_id="moved", cipher=AESGCM(bytes(range(32)))),
    )
    rows.extend(report.findings)
    dropped = report.findings[0].id
    monkeypatch.setattr(report_budget, "FIT_TRIGGER_HEADROOM", 0)
    monkeypatch.setattr(report_budget, "FIT_TARGET_RATIO", 0.999)
    with _limit(monkeypatch, projection_units(report) - 1):
        if journal:
            fitted, fit = fit_journal_report_to_projection_budget(header, rows)
            kept = list(fitted)
        else:
            fit = fit_report_to_projection_budget(report)
            kept = report.findings
    assert fit.dropped == 1 and dropped not in {f.id for f in kept}
    assert {key: kept[0].metadata[key] for key in _FILE_METADATA_KEYS} == values
    assert FILE_METADATA_REF_KEY not in kept[0].metadata
    assert {f.metadata[FILE_METADATA_REF_KEY] for f in kept[1:]} == {kept[0].id}


def test_stage_one_drops_the_lowest_value_findings_in_canonical_order(monkeypatch) -> None:
    report = _report(2, 40, 30)
    original_ids = [f.id for f in report.findings]
    with _limit(monkeypatch, 4_000):
        fit = fit_report_to_projection_budget(report)
        assert fit.dropped > 0
        kept_ids = [f.id for f in report.findings]
        assert kept_ids == [i for i in original_ids if i in set(kept_ids)]
        assert projection_units(report) <= int(4_000 * report_budget.FIT_TARGET_RATIO)
        issues = {issue["code"]: issue for issue in fit.issues()}
        dropped = issues["report_findings_dropped"]
        assert dropped["details"]["findings_dropped"] == fit.dropped
        assert dropped["details"]["findings_kept"] == len(report.findings)
        assert sum(dropped["details"]["dropped_by_category"].values()) == fit.dropped
        assert sum(dropped["details"]["dropped_by_effective_tier"].values()) == fit.dropped
        assert coverage_class({"code": "report_findings_dropped", "details": dropped["details"]}) == COVERAGE_LOSS
        # Every metadata reference points at a kept finding that carries the metadata.
        carriers = {f.id for f in report.findings if FILE_METADATA_REF_KEY not in f.metadata}
        assert all(
            f.metadata[FILE_METADATA_REF_KEY] in carriers
            for f in report.findings if FILE_METADATA_REF_KEY in f.metadata
        )
        redaction.snapshot_report_for_storage(report)


def test_the_fit_is_deterministic(monkeypatch) -> None:
    results = []
    for _ in range(2):
        report = _report(2, 40, 30)
        with _limit(monkeypatch, 4_000):
            fit_report_to_projection_budget(report)
        results.append([(f.evidence.file_hash, f.evidence.line, f.extracted_value) for f in report.findings])
    assert results[0] == results[1]


def test_the_shared_helper_records_issues_and_recounts_the_summary(monkeypatch) -> None:
    report = _report(2, 40, 30)
    recorded: list[dict[str, Any]] = []
    with _limit(monkeypatch, 4_000):
        findings, fit = fit_report_for_projection(report, report.findings, lambda **issue: recorded.append(issue))
    assert findings is report.findings
    assert [issue["code"] for issue in recorded] == ["report_findings_dropped"]
    assert report.summary.total_findings == len(report.findings)
    assert all(issue["message"] in report.warnings for issue in recorded)


def test_journal_reports_are_fitted_into_new_rows(tmp_path, monkeypatch) -> None:
    native = _report(2, 40, 30)
    header = native.model_copy(deep=True, update={"findings": []})
    journal = AnalysisFindingJournal(tmp_path / "rows", job_id="fit-job", cipher=AESGCM(bytes(range(32))))
    rows = JournalFindings(journal)
    rows.extend(native.findings)
    with _limit(monkeypatch, 4_000):
        fitted_rows, fit = fit_journal_report_to_projection_budget(header, rows)
        expected = native.model_copy(deep=True)
        expected_fit = fit_report_to_projection_budget(expected)
    assert fit.dropped == expected_fit.dropped and fit.elided_findings == expected_fit.elided_findings
    assert fitted_rows is not rows and len(fitted_rows) == len(expected.findings)
    assert [
        (f.id, json.dumps(f.metadata, sort_keys=True, default=str)) for f in fitted_rows
    ] == [(f.id, json.dumps(f.metadata, sort_keys=True, default=str)) for f in expected.findings]
    assert header.summary.total_findings == len(expected.findings)
    unchanged, nothing = fit_journal_report_to_projection_budget(header, fitted_rows)
    assert unchanged is fitted_rows and not nothing.changed


def test_finalized_journal_rows_have_the_stored_form(tmp_path) -> None:
    native = _report(3, 6, 25)
    rows = JournalFindings(
        AnalysisFindingJournal(tmp_path / "rows", job_id="shared", cipher=AESGCM(bytes(range(32)))),
    )
    rows.extend(native.findings)
    header = native.model_copy(deep=True, update={"findings": []})
    _result, finalized = finalize_journal_report(header, rows)
    fit_report_to_projection_budget(native)
    assert [f.metadata for f in finalized] == [f.metadata for f in native.findings]
    # Nothing is left to do for the fit: it writes no further journal rows.
    fitted, fit = fit_journal_report_to_projection_budget(header, finalized)
    assert fitted is finalized and not fit.changed and fit.issues() == []
