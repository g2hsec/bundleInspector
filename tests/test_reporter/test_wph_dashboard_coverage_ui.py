"""WP-H CMP-03: the dashboard separates coverage loss from analysis notes (browser lane)."""

from __future__ import annotations

import os
from collections.abc import Iterator
from pathlib import Path

import pytest
from playwright.sync_api import Browser, expect, sync_playwright

from bundleInspector.reporter.dashboard_reporter import DashboardReporter
from bundleInspector.storage.models import (
    AnalysisCompleteness,
    CompletenessIssue,
    CompletenessStatus,
    Report,
)

pytestmark = pytest.mark.skipif(
    os.environ.get("BUNDLEINSPECTOR_DASHBOARD_BROWSER") != "1",
    reason="the dedicated dashboard-browser lane installs Chromium and enables this module",
)


@pytest.fixture(scope="module")
def browser() -> Iterator[Browser]:
    with sync_playwright() as playwright:
        instance = playwright.chromium.launch(headless=True)
        yield instance
        instance.close()


def _issue(component: str, reason: str, **extra: object) -> CompletenessIssue:
    return CompletenessIssue(
        code="rule_analysis_incomplete",
        stage="analyze",
        message=f"Rule analysis was incomplete ({component}: {reason})",
        affected_count=1,
        details={"component": component, "reason": reason, "partial_results": True, **extra},
    )


def _render(tmp_path: Path, name: str, *issues: CompletenessIssue, locale: str = "en") -> str:
    report = Report(
        job_id=name,
        completeness=AnalysisCompleteness(status=CompletenessStatus.PARTIAL, issues=list(issues)),
    )
    path = tmp_path / f"{name}.html"
    path.write_text(DashboardReporter(locale=locale).generate(report), encoding="utf-8")
    return path.as_uri()


def _open(browser: Browser, uri: str) -> tuple[object, list[str], list[str]]:
    page = browser.new_page()
    errors: list[str] = []
    requests: list[str] = []
    page.on("pageerror", lambda error: errors.append(str(error)))
    page.on("console", lambda message: errors.append(message.text) if message.type == "error" else None)
    page.on("request", lambda request: requests.append(request.url))
    page.goto(uri, wait_until="load")
    return page, errors, requests


def test_notes_only_report_shows_coverage_complete_with_note_count(
    browser: Browser, tmp_path: Path,
) -> None:
    uri = _render(tmp_path, "notes",
                  _issue("endpoint_detector", "provenance_budget_exhausted", coverage_preserved=True),
                  _issue("debug_detector", "fixture", coverage_preserved=True))
    page, errors, requests = _open(browser, uri)

    banner = page.locator(".bi-banner[data-coverage]").first
    expect(banner).to_have_attribute("data-coverage", "complete")
    expect(banner).to_contain_text("Coverage: complete - 2 analysis note(s) recorded")
    table = page.get_by_role("table", name="Coverage issues")
    expect(table).to_contain_text("Coverage effect")
    expect(table).to_contain_text("Analysis note")
    assert not errors
    assert all(url == uri for url in requests)


def test_real_loss_shows_coverage_loss_and_marks_each_issue(
    browser: Browser, tmp_path: Path,
) -> None:
    uri = _render(tmp_path, "loss",
                  _issue("public_config_detector", "ast_node_cap"),
                  _issue("endpoint_detector", "provenance_budget_exhausted", coverage_preserved=True))
    page, errors, _requests = _open(browser, uri)

    banner = page.locator(".bi-banner[data-coverage]").first
    expect(banner).to_have_attribute("data-coverage", "loss")
    expect(banner).to_contain_text("Coverage loss: 1 issue(s) may have dropped findings")
    table = page.get_by_role("table", name="Coverage issues")
    expect(table).to_contain_text("Coverage loss")
    expect(table).to_contain_text("Analysis note")
    assert not errors


def test_korean_locale_renders_the_translated_signal(browser: Browser, tmp_path: Path) -> None:
    uri = _render(tmp_path, "ko",
                  _issue("debug_detector", "fixture", coverage_preserved=True), locale="ko")
    page, errors, _requests = _open(browser, uri)

    banner = page.locator(".bi-banner[data-coverage]").first
    expect(banner).to_have_attribute("data-coverage", "complete")
    expect(banner).to_contain_text("커버리지: 완료")
    assert not errors
