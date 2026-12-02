"""WP-L TNT-08: the offline dashboard shows both files of a flow linked across two ES modules.

Runs in the dedicated dashboard-browser lane (see `test_dashboard_ui.py`); the report under test
is produced by the real per-asset analysis and the cross-module link step.
"""

from __future__ import annotations

import os
from pathlib import Path

import pytest
from playwright.sync_api import Browser, expect, sync_playwright

from bundleInspector.reporter.dashboard_reporter import DashboardReporter
from bundleInspector.reporter.json_reporter import JSONReporter
from bundleInspector.storage.models import Report
from tests.test_reporter.test_wpl_cross_module_reporting import (
    _ORIGIN_URL,
    _PAIR,
    _VIEW_URL,
    _report,
)

pytestmark = pytest.mark.skipif(
    os.environ.get("BUNDLEINSPECTOR_DASHBOARD_BROWSER") != "1",
    reason="the dedicated dashboard-browser lane installs Chromium and enables this module",
)


@pytest.fixture(scope="module")
def browser() -> Browser:
    with sync_playwright() as playwright:
        instance = playwright.chromium.launch(headless=True)
        yield instance
        instance.close()


@pytest.mark.parametrize("exported_json", [False, True])
def test_flow_card_shows_the_source_and_the_sink_file(
    browser: Browser,
    tmp_path: Path,
    exported_json: bool,
) -> None:
    report = _report(_PAIR)
    if exported_json:
        report = Report.model_validate_json(JSONReporter().generate(report))
    artifact = tmp_path / "cross-module.html"
    artifact.write_text(DashboardReporter(locale="en").generate(report), encoding="utf-8")
    page = browser.new_page()
    errors: list[str] = []
    requests: list[str] = []
    page.on("console", lambda message: errors.append(message.text) if message.type == "error" else None)
    page.on("pageerror", lambda error: errors.append(str(error)))
    page.on("request", lambda request: requests.append(request.url))

    page.goto(artifact.as_uri(), wait_until="load")
    page.locator(".bi-nav[data-section='client']").click()

    card = page.locator(".bi-flow-card")
    expect(card).to_have_count(1)
    expect(card).to_contain_text(f"{_ORIGIN_URL}:1:25")
    expect(card).to_contain_text(f"{_VIEW_URL}:2:1")
    for asset, label in ((_ORIGIN_URL, f"{_ORIGIN_URL}:1:25"), (_VIEW_URL, f"{_VIEW_URL}:2:1")):
        card.click()
        dialog = page.get_by_role("dialog")
        button = dialog.get_by_role("button", name="Open asset " + asset)
        expect(button).to_have_text(label)
        page.keyboard.press("Escape")
    assert not errors
    assert all(url == artifact.as_uri() for url in requests)
    page.close()
