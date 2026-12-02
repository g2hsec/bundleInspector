"""FIX-R3A2 item 2: the dashboard of a run whose only issue is the threshold note (browser lane).

The confidence-threshold note (`rule_engine` / `confidence_threshold_filtered`) informs: the status chip
and the coverage banner read `complete`, and the note keeps its own banner with the removed counts.
Next to a coverage-loss issue the verdict stays a loss.
"""

from __future__ import annotations

import os
from collections.abc import Iterator
from pathlib import Path

import pytest
from playwright.sync_api import Browser, Page, expect, sync_playwright

from bundleInspector.config import Config
from bundleInspector.core.orchestrator import Orchestrator
from bundleInspector.reporter.dashboard_reporter import DashboardReporter
from bundleInspector.storage.models import (
    AnalysisCompleteness,
    CompletenessIssue,
    Report,
)

pytestmark = pytest.mark.skipif(
    os.environ.get("BUNDLEINSPECTOR_DASHBOARD_BROWSER") != "1",
    reason="the dedicated dashboard-browser lane installs Chromium and enables this module",
)

_NOTE = CompletenessIssue(
    code="rule_analysis_incomplete", stage="analyze", affected_count=1,
    message="Rule analysis was incomplete (rule_engine: confidence_threshold_filtered)",
    details={
        "component": "rule_engine", "phase": "post_process", "reason": "confidence_threshold_filtered",
        "min_confidence": "medium", "filtered_count": 3, "filtered_by_lane": {"lane_b": 2, "other": 1},
        "filtered_by_category": {"endpoint": 2, "secret": 1},
        "filtered_by_rule": {"endpoint-detector": 2, "secret-detector": 1},
    },
)
_LOSS = CompletenessIssue(
    code="rule_analysis_incomplete", stage="analyze", affected_count=1,
    message="Rule analysis was incomplete (public_config_detector: ast_node_cap)",
    details={"component": "public_config_detector", "reason": "ast_node_cap", "partial_results": True},
)


@pytest.fixture(scope="module")
def browser() -> Iterator[Browser]:
    with sync_playwright() as playwright:
        instance = playwright.chromium.launch(headless=True)
        yield instance
        instance.close()


def _open(browser: Browser, tmp_path: Path, name: str, completeness: AnalysisCompleteness) -> tuple[Page, list[str]]:
    path = tmp_path / f"{name}.html"
    path.write_text(DashboardReporter().generate(Report(job_id=name, completeness=completeness)), encoding="utf-8")
    page = browser.new_page()
    errors: list[str] = []
    page.on("pageerror", lambda error: errors.append(str(error)))
    page.on("console", lambda message: errors.append(message.text) if message.type == "error" else None)
    page.goto(path.as_uri(), wait_until="load")
    return page, errors


def _produced(*issues: CompletenessIssue) -> AnalysisCompleteness:
    # The status the report producer computes for these issues.
    orchestrator = Orchestrator(Config())
    orchestrator._completeness_issues = list(issues)
    return orchestrator._build_completeness()


def test_a_run_whose_only_issue_is_the_note_reads_complete(browser: Browser, tmp_path: Path) -> None:
    page, errors = _open(browser, tmp_path, "note-only", _produced(_NOTE))
    expect(page.locator(".bi-chip[data-status]").first).to_have_attribute("data-status", "complete")
    banner = page.locator(".bi-banner[data-coverage]").first
    expect(banner).to_have_attribute("data-coverage", "complete")
    expect(banner).to_contain_text("no coverage-loss issues recorded")
    threshold = page.locator(".bi-banner[data-threshold]").first
    expect(threshold).to_contain_text("3 finding(s) below the configured minimum confidence (medium)")
    assert not errors


def test_the_note_next_to_coverage_loss_keeps_the_loss_verdict(browser: Browser, tmp_path: Path) -> None:
    page, errors = _open(browser, tmp_path, "note-and-loss", _produced(_NOTE, _LOSS))
    expect(page.locator(".bi-chip[data-status]").first).to_have_attribute("data-status", "partial")
    expect(page.locator(".bi-banner[data-coverage]").first).to_have_attribute("data-coverage", "loss")
    expect(page.locator(".bi-banner[data-threshold]").first).to_be_visible()
    assert not errors
