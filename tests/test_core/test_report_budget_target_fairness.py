"""F01 §9.6: fitting a multi-target report to the projection budget keeps every target visible.

Stage 2 drops the lowest-value findings run-wide; without protection one target with many
high-value findings would push every finding of a quieter target out of the report.
"""

from __future__ import annotations

import pytest

from bundleInspector.core import report_budget
from bundleInspector.core.report_budget import fit_report_to_projection_budget
from bundleInspector.core.report_finalizer import finalize_report
from bundleInspector.storage.models import Confidence, Report, RiskTier, Severity
from tests.test_core.test_fixt_report_budget import _limit, _report

_LOUD = "t-aaaaaaaaaaaa"
_QUIET = "t-bbbbbbbbbbbb"


def _two_target_report() -> Report:
    report = _report(2, 40, 30)
    for finding in report.findings:
        loud = finding.evidence.file_url.endswith("/app0.js")
        finding.target_ids = [_LOUD if loud else _QUIET]
        if not loud:
            # The quiet target's findings are all lower-value than every loud one.
            finding.severity = Severity.INFO
            finding.confidence = Confidence.LOW
            finding.risk_tier = RiskTier.P3
    finalize_report(report)
    report.compute_summary()
    return report


def _kept(report: Report, target: str) -> int:
    return sum(1 for finding in report.findings if target in finding.target_ids)


def test_without_targets_nothing_is_protected(monkeypatch: pytest.MonkeyPatch) -> None:
    report = _two_target_report()
    for finding in report.findings:
        finding.target_ids = []
    with _limit(monkeypatch, 4_000):
        fit = fit_report_to_projection_budget(report)
    assert fit.dropped > 0
    assert fit.dropped_by_target == {}
    (dropped,) = [issue for issue in fit.issues() if issue["code"] == "report_findings_dropped"]
    assert "dropped_by_target" not in dropped["details"]


def test_each_target_keeps_its_protected_findings(monkeypatch: pytest.MonkeyPatch) -> None:
    unprotected = _two_target_report()
    with _limit(monkeypatch, 4_000):
        monkeypatch.setattr(report_budget, "TARGET_PROTECTED_FINDINGS", 0)
        fit_report_to_projection_budget(unprotected)
    # The premise: run-wide value order alone leaves the quiet target out entirely.
    assert _kept(unprotected, _QUIET) == 0

    report = _two_target_report()
    with _limit(monkeypatch, 4_000):
        monkeypatch.setattr(report_budget, "TARGET_PROTECTED_FINDINGS", 3)
        fit = fit_report_to_projection_budget(report)
    assert _kept(report, _QUIET) == 3
    assert _kept(report, _LOUD) >= 3
    assert fit.dropped_by_target == {
        _LOUD: 40 - _kept(report, _LOUD), _QUIET: 40 - _kept(report, _QUIET),
    }
    (dropped,) = [issue for issue in fit.issues() if issue["code"] == "report_findings_dropped"]
    assert dropped["details"]["dropped_by_target"] == dict(sorted(fit.dropped_by_target.items()))
    assert sum(fit.dropped_by_target.values()) == fit.dropped
    assert list(dropped["details"]["dropped_by_target"]) == [_LOUD, _QUIET]
