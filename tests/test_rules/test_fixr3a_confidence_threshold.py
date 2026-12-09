"""FIX-R3A R3-06: `rules.min_confidence` stays authoritative, but what it removes never vanishes silently.

Every shipped `min_confidence: medium` profile hides Lane-B request sites (they are LOW). The rule
engine now counts every finding the threshold removes, per rule, per category and per lane, and
records one `analysis_incomplete` event per file. The event is an analysis note (not coverage loss;
it carries no `coverage_preserved` key and leaves every other event as it is) and is visible in the
JSON report's completeness issues, the CLI summary ("Threshold" row) and the dashboard's coverage
section (`coverage.confidence_threshold`).
"""

from __future__ import annotations

import asyncio
import io
from pathlib import Path
from typing import Any

import pytest
from rich.console import Console

import bundleInspector.cli as cli_module
from bundleInspector.config import Config, RuleConfig
from bundleInspector.core import completeness_semantics as semantics
from bundleInspector.core.completeness_semantics import (
    ANALYSIS_NOTE,
    coverage_class,
    coverage_signal,
)
from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.reporter.dashboard_viewmodel import build_view_model
from bundleInspector.rules.base import AnalysisContext
from bundleInspector.rules.engine import RuleEngine
from bundleInspector.storage.models import (
    AnalysisCompleteness,
    CompletenessIssue,
    CompletenessStatus,
    Report,
)

# The event's identity is part of the report contract.
CONFIDENCE_THRESHOLD_COMPONENT = "rule_engine"
CONFIDENCE_THRESHOLD_REASON = "confidence_threshold_filtered"

# Two Lane-B sites (an Angular-style client and a renamed axios export), one Lane-A request.
_SOURCE = "\n".join([
    'export class S{constructor(h){this.http=h}save(){return this.http.post("/api/ng/save",{})}}',
    '(self.webpackChunkapp=self.webpackChunkapp||[]).push([[1],{1:function(e,t,n){',
    'var r=n(4569);t.s=function(){return r.Z.get("/orders")}}}]);',
    'export const remove=()=>fetch("/api/v1/items/1",{method:"DELETE"});',
])


def _engine_run(source: str, min_confidence: str) -> tuple[list[Any], list[dict[str, Any]]]:
    parsed = parse_js(source)
    assert parsed.success and parsed.ast is not None
    context = AnalysisContext(file_url="bundle.js", file_hash="h", source_content=source, is_first_party=True)
    engine = RuleEngine(RuleConfig(min_confidence=min_confidence))
    engine.register_defaults()
    findings = engine.analyze(build_ir(parsed.ast, context.file_url, context.file_hash), context)
    events = [event for event in context.metadata.get("analysis_incomplete", []) if isinstance(event, dict)]
    return findings, events


def _threshold_events(events: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [event for event in events if event.get("reason") == CONFIDENCE_THRESHOLD_REASON]


def test_the_default_threshold_removes_nothing_and_records_nothing() -> None:
    _, events = _engine_run(_SOURCE, "low")
    assert _threshold_events(events) == []


def test_every_removed_finding_is_counted_per_rule_category_and_lane() -> None:
    low_findings, low_events = _engine_run(_SOURCE, "low")
    findings, events = _engine_run(_SOURCE, "medium")
    removed = [finding for finding in low_findings if finding.confidence.value == "low"]
    assert removed and {finding.value_type for finding in removed} >= {"request_site_candidate"}
    # Everything above the threshold is still reported (and a filtered candidate's literal keeps
    # its own clue: FIX-A, R1-06).
    assert {
        (finding.value_type, finding.extracted_value) for finding in low_findings if finding.confidence.value != "low"
    } <= {(finding.value_type, finding.extracted_value) for finding in findings}
    assert ("api_path", "/api/ng/save") in {(finding.value_type, finding.extracted_value) for finding in findings}
    (event,) = _threshold_events(events)
    by_lane: dict[str, int] = {}
    by_category: dict[str, int] = {}
    by_rule: dict[str, int] = {}
    for finding in removed:
        lane = {"request_site_candidate": "lane_b", "api_endpoint": "lane_a"}.get(finding.value_type, "")
        lane = lane or ("lane_c" if finding.value_type in {"api_path", "full_url"} else "other")
        by_lane[lane] = by_lane.get(lane, 0) + 1
        by_category[finding.category.value] = by_category.get(finding.category.value, 0) + 1
        by_rule[finding.rule_id] = by_rule.get(finding.rule_id, 0) + 1
    assert event == {
        "component": CONFIDENCE_THRESHOLD_COMPONENT,
        "phase": "post_process",
        "reason": CONFIDENCE_THRESHOLD_REASON,
        "min_confidence": "medium",
        "filtered_count": len(removed),
        "filtered_by_lane": dict(sorted(by_lane.items())),
        "filtered_by_category": dict(sorted(by_category.items())),
        "filtered_by_rule": dict(sorted(by_rule.items())),
    }
    # The note adds itself and changes no other event (coverage_preserved semantics unchanged).
    assert [item for item in events if item is not event] == low_events
    assert "coverage_preserved" not in event


def test_the_threshold_event_is_an_analysis_note() -> None:
    issue = {"code": "rule_analysis_incomplete", "details": {
        "component": CONFIDENCE_THRESHOLD_COMPONENT, "reason": CONFIDENCE_THRESHOLD_REASON, "filtered_count": 3,
    }}
    assert coverage_class(issue) == ANALYSIS_NOTE
    assert coverage_signal({"status": "partial", "issues": [issue]}).state == "complete"


def _threshold_issue(count: int, lanes: dict[str, int], threshold: str = "medium") -> CompletenessIssue:
    return CompletenessIssue(
        code="rule_analysis_incomplete", stage="analyze",
        message=f"Rule analysis was incomplete ({CONFIDENCE_THRESHOLD_COMPONENT}: {CONFIDENCE_THRESHOLD_REASON})",
        affected_count=1,
        details={
            "component": CONFIDENCE_THRESHOLD_COMPONENT, "phase": "post_process",
            "reason": CONFIDENCE_THRESHOLD_REASON, "min_confidence": threshold, "filtered_count": count,
            "filtered_by_lane": lanes, "filtered_by_category": {"endpoint": count},
            "filtered_by_rule": {"endpoint-detector": count},
        },
    )


def test_the_summary_adds_up_every_file_and_ignores_other_issues() -> None:
    completeness = AnalysisCompleteness(status=CompletenessStatus.PARTIAL, issues=[
        _threshold_issue(3, {"lane_b": 2, "lane_c": 1}),
        _threshold_issue(2, {"lane_b": 1, "other": 1}),
        CompletenessIssue(code="rule_analysis_incomplete", stage="analyze", message="x", affected_count=1,
                          details={"component": "debug_detector", "reason": "fixture", "coverage_preserved": True}),
    ])
    summary = semantics.confidence_threshold_summary(completeness)
    assert summary is not None
    assert summary.to_dict() == {
        "min_confidence": ["medium"], "filtered_count": 5, "issue_count": 2,
        "by_lane": {"lane_b": 3, "lane_c": 1, "other": 1}, "by_category": {"endpoint": 5},
        "by_rule": {"endpoint-detector": 5},
    }
    assert summary.summary_text() == (
        "5 results below rules.min_confidence=medium not reported (lane b 3 · lane c 1 · other 1)"
    )
    assert semantics.confidence_threshold_summary(AnalysisCompleteness()) is None
    cache_note = CompletenessIssue(
        code="ast_persistence_skipped_large", stage="parse", message="AST cache limit",
        details={"filtered_count": 11},
    )
    assert not semantics.is_confidence_threshold_issue(cache_note)
    assert semantics.confidence_threshold_summary(AnalysisCompleteness(issues=[cache_note])) is None


def _summary(report: Report, monkeypatch: pytest.MonkeyPatch) -> str:
    buffer = io.StringIO()
    monkeypatch.setattr(cli_module, "console", Console(file=buffer, width=240, color_system=None))
    cli_module._print_summary(report)
    return buffer.getvalue()


def test_cli_summary_shows_the_threshold_row_and_keeps_coverage_complete(monkeypatch: pytest.MonkeyPatch) -> None:
    report = Report(job_id="threshold", completeness=AnalysisCompleteness(
        status=CompletenessStatus.PARTIAL, issues=[_threshold_issue(4, {"lane_b": 4})],
    ))
    text = _summary(report, monkeypatch)
    assert "Threshold" in text
    assert "4 results below rules.min_confidence=medium not reported (lane b 4)" in text
    coverage_line = next(line for line in text.splitlines() if "Coverage" in line)
    # The removed findings are not counted as notes whose items are "still reported".
    assert "complete" in coverage_line and "analysis note" not in coverage_line


def test_dashboard_coverage_carries_the_threshold_summary() -> None:
    report = Report(job_id="threshold", completeness=AnalysisCompleteness(
        status=CompletenessStatus.PARTIAL, issues=[_threshold_issue(2, {"lane_b": 2})],
    ))
    coverage = build_view_model(report)["coverage"]
    assert coverage["confidence_threshold"]["filtered_count"] == 2
    assert coverage["confidence_threshold"]["by_lane"] == {"lane_b": 2}
    assert "confidence_threshold" not in build_view_model(Report())["coverage"]


def test_a_medium_profile_report_carries_the_note_end_to_end(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    path = tmp_path / "bundle.js"
    path.write_text(_SOURCE, encoding="utf-8")
    config = Config(cache_dir=tmp_path / "cache", job_id="r3a-threshold")
    config.parser.beautify = False
    config.parser.resolve_sourcemaps = False
    config.rules.min_confidence = "medium"
    report = asyncio.run(cli_module._run_local_analysis(
        paths=[str(path)], recursive=False, include_json=False, verbose=False, quiet=True, config=config,
    ))
    assert isinstance(report, Report)
    assert not [finding for finding in report.findings if finding.value_type == "request_site_candidate"]
    notes = [issue for issue in report.completeness.issues
             if (issue.details or {}).get("reason") == CONFIDENCE_THRESHOLD_REASON]
    assert len(notes) == 1 and notes[0].details["filtered_by_lane"].get("lane_b", 0) >= 2
    assert coverage_signal(report.completeness).state == "complete"
    assert "Threshold" in _summary(report, monkeypatch)
