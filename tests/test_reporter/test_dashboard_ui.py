"""Live browser contracts for the generated offline dashboard.

The normal Python matrix does not download a Playwright browser. The dedicated CI job installs
Chromium and sets ``BUNDLEINSPECTOR_DASHBOARD_BROWSER=1`` so these tests are an enforced lane rather
than source-string assertions pretending to execute the dashboard.
"""

from __future__ import annotations

import csv
import io
import json
import os
import re
import time
from pathlib import Path

import pytest
from playwright.sync_api import Browser, Locator, Page, expect, sync_playwright

from bundleInspector.core.report_finalizer import finalize_report
from bundleInspector.core.runtime_observation import mark_runtime_observation
from bundleInspector.reporter import dashboard_viewmodel
from bundleInspector.reporter.dashboard_reporter import DashboardReporter
from bundleInspector.reporter.json_reporter import JSONReporter
from bundleInspector.storage.models import (
    AnalysisCompleteness,
    Category,
    CompletenessIssue,
    CompletenessStatus,
    Confidence,
    Correlation,
    EdgeType,
    Evidence,
    Finding,
    JSAsset,
    Report,
    RiskTier,
    ScanTarget,
    Severity,
)
from tests.fixtures.server_info import HOSTILE, panel_domains, panel_server_info

pytestmark = pytest.mark.skipif(
    os.environ.get("BUNDLEINSPECTOR_DASHBOARD_BROWSER") != "1",
    reason="the dedicated dashboard-browser lane installs Chromium and enables this module",
)

_REPORT_MARKER = '<script id="bundleInspector-report-data" type="application/json">'
_MODEL_MARKER = '<script id="bundleInspector-dashboard-model" type="application/json">'


@pytest.fixture(scope="module")
def browser() -> Browser:
    with sync_playwright() as playwright:
        instance = playwright.chromium.launch(headless=True)
        yield instance
        instance.close()


@pytest.fixture(autouse=True)
def close_browser_contexts(browser: Browser) -> None:
    """Do not let one failed browser assertion contaminate later timing or network checks."""
    yield
    for context in list(browser.contexts):
        context.close()


def _finding(
    title: str,
    *,
    category: Category = Category.ENDPOINT,
    severity: Severity = Severity.MEDIUM,
    value_type: str = "api_endpoint",
    value: str | None = None,
    file_url: str = "https://target.example/static/app.js",
    file_hash: str = "fixture-hash",
    metadata: dict | None = None,
    tags: list[str] | None = None,
) -> Finding:
    return Finding(
        rule_id="dashboard-browser-fixture",
        category=category,
        severity=severity,
        confidence=Confidence.HIGH,
        risk_tier=RiskTier.P1 if severity in {Severity.CRITICAL, Severity.HIGH} else RiskTier.P2,
        risk_score=0.82,
        title=title,
        value_type=value_type,
        extracted_value=value or title,
        tags=tags or [],
        metadata=metadata or {},
        evidence=Evidence(
            file_url=file_url,
            file_hash=file_hash,
            line=12,
            column=2,
            snippet=f'const observed = "{value or title}";',
            snippet_lines=(12, 12),
        ),
    )


def _rich_report() -> Report:
    endpoint = _finding(
        "Create user endpoint",
        severity=Severity.HIGH,
        value="https://target.example/api/users/{id}",
        metadata={
            "method": "POST",
            "request_contract": {
                "method": "POST",
                "url": "https://target.example/api/users/{id}",
                "headers": {"Content-Type": "application/json"},
                "body": {"kind": "json", "shape": {"name": "string"}},
            },
            "idor_params": [{"segment": "id", "type": "integer"}],
        },
        tags=["idor_candidate"],
    )
    secret = _finding(
        "AWS credential",
        category=Category.SECRET,
        severity=Severity.CRITICAL,
        value_type="aws_access_key",
        value="AKIAIOSFODNN7EXAMPLE",
        metadata={"provider": "aws", "entropy": 4.1, "normalized_entropy": 0.86},
    )
    generic_secret = _finding(
        "Contextual credential",
        category=Category.SECRET,
        severity=Severity.MEDIUM,
        value_type="generic_secret",
        value="contextual-secret-value",
    )
    vendor_noise = _finding(
        "vendor-only-hidden",
        value="https://vendor.example/noise",
        file_url="https://cdn.vendor.example/vendor.js",
        metadata={"third_party_file": "https://cdn.vendor.example/vendor.js", "likely_fp": True},
    )
    confirmed_vendor = _finding(
        "Confirmed vendor taint",
        category=Category.SINK,
        severity=Severity.HIGH,
        value_type="taint_flow",
        value="location.hash -> innerHTML",
        file_url="https://cdn.vendor.example/widget.js",
        metadata={
            "third_party_file": "https://cdn.vendor.example/widget.js",
            "confirmed": True,
            "evidence": "confirmed",
            "source_kind": "url",
            "source_line": 4,
            "sink": "element.innerHTML",
            "sink_line": 12,
            "sink_source": "location.hash",
        },
    )
    internal = _finding(
        "Private service",
        category=Category.DOMAIN,
        severity=Severity.HIGH,
        value_type="internal_domain",
        value="admin.service.internal",
    )
    private_address = _finding(
        "Private address",
        category=Category.DOMAIN,
        severity=Severity.MEDIUM,
        value_type="private_ip",
        value="10.0.0.4",
    )
    config_endpoint = _finding(
        "Client config endpoint",
        category=Category.FLAG,
        severity=Severity.MEDIUM,
        value_type="config_endpoint",
        value="https://config.target.example/client",
    )
    route = _finding(
        "Admin route",
        value_type="client_route",
        value="/admin/settings",
        metadata={"framework": "react-router", "parent_path": "/admin", "chunk": "admin.js"},
        tags=["hidden-candidate"],
    )
    findings = [
        endpoint,
        secret,
        generic_secret,
        vendor_noise,
        confirmed_vendor,
        internal,
        private_address,
        config_endpoint,
        route,
    ]
    return Report(
        id="dashboard-browser-report",
        job_id="dashboard-browser-job",
        seed_urls=["https://target.example", "https://target.example/app"],
        duration_seconds=12.5,
        findings=findings,
        assets=[
            JSAsset(
                url="https://target.example/static/app.js",
                content_hash="asset-a",
                size=2048,
                parse_success=True,
                load_context="/app",
            ),
            JSAsset(
                url="https://cdn.vendor.example/vendor.js",
                content_hash="asset-b",
                size=4096,
                parse_success=False,
                parse_errors=["synthetic parse issue"],
                is_first_party=False,
            ),
        ],
        correlations=[
            Correlation(
                edge_type=EdgeType.IMPORT,
                source_finding_id=endpoint.id,
                target_finding_id=route.id,
                confidence=Confidence.HIGH,
                reasoning="app imports admin route",
                metadata={"import_source": "./admin.js"},
            ),
            Correlation(
                edge_type=EdgeType.RUNTIME,
                source_finding_id=endpoint.id,
                target_finding_id=confirmed_vendor.id,
                confidence=Confidence.MEDIUM,
                reasoning="runtime chain",
                metadata={"context": "observed execution"},
            ),
        ],
        completeness=AnalysisCompleteness(
            status=CompletenessStatus.PARTIAL,
            issues=[
                CompletenessIssue(
                    code="BROWSER_FIXTURE_PARTIAL",
                    stage="collect",
                    message="One optional runtime path was unavailable.",
                    retryable=True,
                    affected_count=1,
                )
            ],
        ),
    )


_MAIN, _ADMIN, _DOCS = "t-0000000000a1", "t-0000000000a2", "t-0000000000a3"


def _multi_target_report() -> Report:
    """The rich two-seed fixture split across three recorded targets; two share the "Acme" group."""
    report = _rich_report()
    report.targets = [
        ScanTarget(id=_MAIN, key="https://target.example", label="Main app", group="Acme",
                   status="complete", origin="https://target.example",
                   entry_urls=["https://target.example"], final_urls=["https://target.example/home"],
                   duration_seconds=8.0),
        ScanTarget(id=_ADMIN, key="https://admin.target.example", label="Admin app", group="Acme",
                   status="partial", status_reason="page budget reached",
                   origin="https://admin.target.example", entry_urls=["https://admin.target.example/app"],
                   duration_seconds=3.5),
        ScanTarget(id=_DOCS, key="https://docs.example", label="Docs", status="failed",
                   origin="https://docs.example", entry_urls=["https://docs.example/"], duration_seconds=1.0),
    ]
    # endpoint (shared), secret, generic secret, vendor noise, confirmed vendor, internal, private,
    # config endpoint, route
    owners = [[_MAIN, _ADMIN], [_MAIN], [_ADMIN], [_MAIN], [_MAIN], [_DOCS], [_DOCS], [_ADMIN], [_MAIN]]
    for finding, target_ids in zip(report.findings, owners, strict=True):
        finding.target_ids = target_ids
    report.assets[0].target_ids = [_MAIN, _ADMIN]
    report.assets[0].first_party_target_ids = [_MAIN, _ADMIN]
    report.assets[1].target_ids = [_MAIN]
    report.completeness.issues[0].details = {"target_id": _ADMIN}
    report.completeness.issues.append(CompletenessIssue(
        code="RUN_WIDE_FIXTURE", stage="report", message="Run-wide fixture issue.", affected_count=0,
    ))
    return report


def _write_dashboard(path: Path, report: Report, *, locale: str = "en") -> Path:
    path.write_text(DashboardReporter(locale=locale).generate(report), encoding="utf-8")
    return path


def _island(html: str, marker: str) -> str:
    start = html.index(marker) + len(marker)
    end = html.index("</script>", start)
    return html[start:end]


def _replace_island(html: str, marker: str, replacement: str) -> str:
    start = html.index(marker) + len(marker)
    end = html.index("</script>", start)
    return html[:start] + replacement + html[end:]


def _observe_page(page: Page) -> tuple[list[str], list[str]]:
    errors: list[str] = []
    requests: list[str] = []
    page.on("console", lambda message: errors.append(message.text) if message.type == "error" else None)
    page.on("pageerror", lambda error: errors.append(str(error)))
    page.on("request", lambda request: requests.append(request.url))
    return errors, requests


@pytest.mark.parametrize(("exported_json", "stale"), [
    (False, None), (False, "source_hash"), (True, None), (True, "normalized_column"),
])
def test_archived_flow_uses_each_endpoints_own_file(
    browser: Browser, tmp_path: Path, exported_json: bool, stale: str | None,
) -> None:
    from tests.test_reporter.test_semantic_report_contract import _recorded_flow_report

    original = _recorded_flow_report()
    payload = JSONReporter().generate(original) if exported_json else original.model_dump_json()
    report = Report.model_validate_json(payload)
    flow = report.findings[0]
    # The ordinary sink shares the primary location and occurs first in the report.
    other = flow.model_copy(update={"id": "other", "title": "Sink only", "value_type": "dom_html_sink", "metadata": {}})
    report.findings.insert(0, other)
    if stale == "source_hash":
        flow.metadata["flow_locations"]["source"]["file_hash"] = "obsolete"
    elif stale == "normalized_column":
        flow.metadata["normalized_evidence"]["column"] += 1
    artifact = _write_dashboard(tmp_path / "saved-flow.html", report)
    page = browser.new_page()
    errors, requests = _observe_page(page)
    page.goto(artifact.as_uri(), wait_until="load")
    page.locator(".bi-nav[data-section='client']").click()
    card = page.locator(".bi-flow-card")
    if stale:
        expect(card).to_have_count(0)
        expect(page.get_by_text("Recorded flow locations are unavailable.")).to_be_visible()
    else:
        expect(card).to_contain_text("file:///src/label.js:4:6")
        expect(card).to_contain_text("view.ts:25:4")
        for asset, label in (("file:///src/label.js", "file:///src/label.js:4:6"),
                             ("file:///dist/view.js", "view.ts:25:4")):
            card.click()
            dialog = page.get_by_role("dialog")
            button = dialog.get_by_role("button", name="Open asset " + asset)
            expect(button).to_have_text(label)
            button.click()
            expect(dialog).to_contain_text(asset)
            page.keyboard.press("Escape")
    assert not errors
    assert all(url == artifact.as_uri() for url in requests)


def test_target_group_opens_shared_findings_once_offline(browser: Browser, tmp_path: Path) -> None:
    from tests.test_reporter.test_target_rollups import report_with_targets

    report = report_with_targets()
    artifact = _write_dashboard(tmp_path / "targets.html", report, locale="ko")
    page = browser.new_page()
    errors, requests = _observe_page(page)
    page.goto(artifact.as_uri(), wait_until="load")
    # F01 §12.3 item 2: the Targets page replaced the Overview target/group tables. The group header
    # row carries the group rollup, which counts the finding both members share once.
    group = page.get_by_test_id("targets-table").locator(".bi-vt-row[data-target-row='group']")
    expect(group).to_contain_text("Docs")
    expect(group.locator(".bi-vt-cell").nth(9)).to_have_text("1")
    page.get_by_role("combobox", name="범위").click()
    page.get_by_role("option", name="그룹: Docs (2)").click()
    page.locator(".bi-nav[data-section='findings']").click()
    page.get_by_test_id("first-party-toggle").click()
    expect(page.locator('button[data-dimension="target"]')).to_have_count(2)
    expect(page.locator(".bi-result-count")).to_have_text("총 2건 중 2건 표시")
    assert not errors and requests == [artifact.as_uri()]


def test_multi_target_scope_rescopes_rail_kpis_and_tables(browser: Browser, tmp_path: Path) -> None:
    artifact = _write_dashboard(tmp_path / "multi-target.html", _multi_target_report())
    page = browser.new_page(viewport={"width": 1440, "height": 1000})
    errors, requests = _observe_page(page)
    page.goto(artifact.as_uri(), wait_until="load")

    # Two or more targets open on the Targets page, first in the rail.
    expect(page.locator(".bi-nav").first).to_have_attribute("data-section", "targets")
    expect(page.locator(".bi-nav[data-section='targets']")).to_have_attribute("aria-current", "page")
    expect(page.locator(".bi-nav[data-section='targets'] .bi-nav-count")).to_have_text("3")
    expect(page.locator(".bi-nav[data-section='overview'] .bi-nav-count")).to_have_text("9")
    expect(page.locator(".bi-target")).to_have_count(0)
    combo = page.get_by_role("combobox", name="Scope")
    expect(combo).to_have_text("All targets (3)v")
    expect(combo).to_have_attribute("aria-expanded", "false")
    rows = page.get_by_test_id("targets-table").locator(".bi-vt-row")
    expect(rows).to_have_count(5)
    assert rows.evaluate_all("rows => rows.map(row => row.dataset.targetRow)") == [
        "group", _MAIN, _ADMIN, "group", _DOCS,
    ]
    expect(rows.nth(1)).to_contain_text("https://target.example")
    expect(rows.nth(2)).to_contain_text("Partial")
    expect(rows.nth(4)).to_contain_text("Failed")
    expect(page.get_by_test_id("targets-shared-note")).to_contain_text("shared by several targets")

    # Group headers fold their targets; sorting keeps each target inside its group.
    rows.nth(0).click()
    expect(rows).to_have_count(3)
    expect(rows.nth(0)).to_have_attribute("aria-expanded", "false")
    rows.nth(0).press("Enter")
    expect(rows).to_have_count(5)
    page.get_by_role("columnheader", name="Target / URL").click()
    assert rows.evaluate_all("rows => rows.map(row => row.dataset.targetRow)") == [
        "group", _ADMIN, _MAIN, "group", _DOCS,
    ]

    # A target row scopes the dashboard to that target and opens its Overview.
    page.get_by_test_id("targets-table").locator(f".bi-vt-row[data-target-row='{_DOCS}']").click()
    expect(page.locator(".bi-nav[data-section='overview']")).to_have_attribute("aria-current", "page")
    expect(combo).to_have_text("Docsv")
    assert page.evaluate("location.hash") == f"#scope={_DOCS}&view=overview"
    expect(page.get_by_test_id("scope-info")).to_contain_text("https://docs.example/")
    expect(page.get_by_test_id("scope-info")).to_contain_text("Failed")
    for section, count in (("targets", "1"), ("overview", "2"), ("findings", "2"), ("infra", "2"),
                           ("attack", "0"), ("secrets", "0"), ("correlation", "0")):
        expect(page.locator(f".bi-nav[data-section='{section}'] .bi-nav-count")).to_have_text(count)
    expect(page.get_by_role("button", name="Review needed: 2")).to_be_visible()
    expect(page.get_by_text("No JS files were collected.")).to_be_visible()
    expect(page.get_by_text("No issues were recorded for this scope.")).to_be_visible()
    expect(page.get_by_role("table", name="Run-wide issues")).to_contain_text("RUN_WIDE_FIXTURE")

    page.locator(".bi-nav[data-section='findings']").click()
    expect(page.get_by_test_id("result-count")).to_have_text("Showing 2 of 2 (First-party focus)")
    expect(page.get_by_role("columnheader", name="Targets")).to_have_count(0)

    # The combobox works from the keyboard: arrows open it, Home/Enter pick "All targets".
    combo.focus()
    page.keyboard.press("ArrowDown")
    expect(combo).to_have_attribute("aria-expanded", "true")
    expect(page.get_by_role("listbox", name="Scope").get_by_role("option")).to_have_count(5)
    expect(page.get_by_test_id("scope-search")).to_have_count(0)
    page.keyboard.press("Home")
    page.keyboard.press("Enter")
    expect(combo).to_have_attribute("aria-expanded", "false")
    expect(combo).to_have_text("All targets (3)v")
    expect(page.get_by_test_id("result-count")).to_have_text("Showing 8 of 9 (First-party focus)")
    expect(page.get_by_role("columnheader", name="Targets")).to_have_count(1)
    shared_row = page.locator(".bi-vt-row").filter(has_text="Create user endpoint")
    expect(shared_row.locator(".bi-target-chip")).to_have_count(2)
    expect(page.locator('button[data-dimension="target"]')).to_have_count(3)
    page.locator(f'button[data-dimension="target"][data-value="{_DOCS}"]').click()
    expect(page.get_by_test_id("result-count")).to_have_text("Showing 2 of 9 (First-party focus)")

    # A group scope narrows the correlation graph to edges with both ends in the group.
    page.get_by_role("combobox", name="Scope").click()
    page.get_by_role("option", name="Group: Acme (2)").click()
    expect(page.locator(".bi-nav[data-section='overview'] .bi-nav-count")).to_have_text("7")
    expect(page.locator(".bi-nav[data-section='correlation'] .bi-nav-count")).to_have_text("2")
    assert not errors
    assert all(url == artifact.as_uri() for url in requests)


def test_multi_target_drawer_lists_targets_and_shared_badge(browser: Browser, tmp_path: Path) -> None:
    artifact = _write_dashboard(tmp_path / "multi-target-ko.html", _multi_target_report(), locale="ko")
    page = browser.new_page(viewport={"width": 1440, "height": 1000})
    errors, requests = _observe_page(page)
    page.goto(artifact.as_uri() + "#scope=all&view=findings", wait_until="load")
    page.locator(".bi-vt-row").filter(has_text="Create user endpoint").click()
    dialog = page.get_by_role("dialog")
    targets = dialog.get_by_test_id("drawer-targets")
    expect(targets).to_contain_text("대상")
    expect(targets.locator(".bi-target-chip")).to_have_text(["Main app", "Admin app"])
    expect(dialog.get_by_test_id("drawer-shared-badge")).to_have_text("공유됨 (2)")
    page.keyboard.press("Escape")
    page.locator(".bi-vt-row").filter(has_text="AWS credential").click()
    expect(dialog.get_by_test_id("drawer-targets").locator(".bi-target-chip")).to_have_text(["Main app"])
    expect(dialog.get_by_test_id("drawer-shared-badge")).to_have_count(0)
    assert not errors
    assert all(url == artifact.as_uri() for url in requests)


def test_multi_target_hash_state_and_scope_accessor(browser: Browser, tmp_path: Path) -> None:
    artifact = _write_dashboard(tmp_path / "multi-target-hash.html", _multi_target_report())
    page = browser.new_page(viewport={"width": 1440, "height": 1000})
    errors, requests = _observe_page(page)
    page.goto(artifact.as_uri() + f"#scope={_ADMIN}&view=findings", wait_until="load")
    combo = page.get_by_role("combobox", name="Scope")
    expect(page.locator(".bi-nav[data-section='findings']")).to_have_attribute("aria-current", "page")
    expect(combo).to_have_text("Admin appv")
    expect(page.get_by_test_id("result-count")).to_have_text("Showing 3 of 3 (First-party focus)")
    assert page.evaluate("BI.scope.targetIds()") == [_ADMIN]
    page.evaluate("""() => {
      window.__scopes = [];
      document.addEventListener("bundleinspector:scopechange", (event) => window.__scopes.push(event.detail));
    }""")
    combo.click()
    page.get_by_role("option", name="Group: Acme (2)").click()
    assert page.evaluate("location.hash") == "#scope=group%3AAcme&view=findings"
    assert page.evaluate("window.__scopes") == [{"kind": "group", "id": "Acme"}]
    assert sorted(page.evaluate("BI.scope.targetIds()")) == sorted([_MAIN, _ADMIN])
    expect(page.get_by_test_id("result-count")).to_have_text("Showing 6 of 7 (First-party focus)")

    # Editing the hash in place moves the open dashboard; an unknown scope falls back to all.
    page.evaluate(f"location.hash = '#scope={_DOCS}&view=overview'")
    expect(page.locator(".bi-nav[data-section='overview']")).to_have_attribute("aria-current", "page")
    expect(combo).to_have_text("Docsv")
    page.evaluate("location.hash = '#scope=t-ffffffffffff&view=unknown'")
    expect(combo).to_have_text("All targets (3)v")
    expect(page.locator(".bi-nav[data-section='overview']")).to_have_attribute("aria-current", "page")
    assert page.evaluate("BI.scope.targetIds()") == []
    assert not errors
    assert all(url == artifact.as_uri() for url in requests)


def test_legacy_report_opens_the_single_target_dashboard(browser: Browser, tmp_path: Path) -> None:
    artifact = _write_dashboard(tmp_path / "legacy.html", _rich_report())
    page = browser.new_page(viewport={"width": 1440, "height": 1000})
    errors, requests = _observe_page(page)
    page.goto(artifact.as_uri(), wait_until="load")
    expect(page.locator(".bi-nav[data-section='overview']")).to_have_attribute("aria-current", "page")
    expect(page.locator(".bi-nav[data-section='targets']")).to_have_count(0)
    expect(page.get_by_test_id("scope-selector")).to_have_count(0)
    expect(page.locator(".bi-target")).to_have_text("target.example")
    page.locator(".bi-nav[data-section='findings']").click()
    expect(page.get_by_role("columnheader", name="Targets")).to_have_count(0)
    expect(page.locator('button[data-dimension="target"]')).to_have_count(0)
    assert page.evaluate("location.hash") == ""
    assert page.evaluate("BI.scope.targetIds()") == []
    assert not errors and requests == [artifact.as_uri()]


def test_large_runs_search_the_scope_list_and_virtualize_the_targets_page(
    browser: Browser, tmp_path: Path,
) -> None:
    count = 205
    targets = [
        ScanTarget(id=f"t-{index:012x}", key=f"https://s{index}.example", label=f"Site {index:03d}",
                   status="complete", origin=f"https://s{index}.example",
                   entry_urls=[f"https://s{index}.example/"])
        for index in range(count)
    ]
    finding = _finding("Large run endpoint", value="https://s0.example/api/one")
    finding.target_ids = [targets[0].id]
    report = Report(id="large-targets", job_id="job", targets=targets, findings=[finding])
    artifact = _write_dashboard(tmp_path / "many-targets.html", report)
    page = browser.new_page(viewport={"width": 1440, "height": 1000})
    errors, requests = _observe_page(page)
    page.goto(artifact.as_uri(), wait_until="load")
    grid = page.get_by_test_id("targets-table")
    expect(grid).to_have_attribute("aria-rowcount", str(count + 1))
    rendered = grid.locator(".bi-vt-row").count()
    assert 0 < rendered < count
    combo = page.get_by_role("combobox", name="Scope")
    combo.click()
    search = page.get_by_test_id("scope-search")
    expect(search).to_be_focused()
    search.fill("site 204")
    expect(page.get_by_role("listbox", name="Scope").get_by_role("option")).to_have_count(1)
    page.keyboard.press("Enter")
    expect(combo).to_have_text("Site 204v")
    expect(grid.locator(".bi-vt-row")).to_have_count(1)
    combo.click()
    search.fill("no such target")
    expect(page.get_by_role("listbox", name="Scope").get_by_role("option")).to_have_count(0)
    expect(page.get_by_role("banner").get_by_text("No targets match.")).to_be_visible()
    page.keyboard.press("Escape")
    expect(combo).to_have_attribute("aria-expanded", "false")
    assert not errors and requests == [artifact.as_uri()]


def test_file_dashboard_live_interactions_accessibility_and_offline_contract(
    browser: Browser,
    tmp_path: Path,
) -> None:
    report = _rich_report()
    mark_runtime_observation(
        report,
        state="not_collected",
        observed_request_count=0,
        reason_code="analysis_mode_local",
    )
    artifact = _write_dashboard(tmp_path / "rich-dashboard.html", report)
    page = browser.new_page(viewport={"width": 1440, "height": 1000})
    errors, requests = _observe_page(page)
    page.goto(artifact.as_uri(), wait_until="load")

    expect(page.get_by_test_id("dashboard-main")).to_be_visible()
    expect(page.locator(".bi-chip")).to_contain_text("partial")
    expect(page.get_by_test_id("global-search")).to_be_visible()
    first_party = page.get_by_test_id("first-party-toggle")
    expect(first_party).to_have_attribute("aria-pressed", "true")
    expect(page.locator("nav[aria-label] button[aria-current='page']")).to_have_count(1)
    expect(page.locator(".bi-nav[data-section='overview'] .bi-nav-count")).to_have_text("9")
    expect(page.locator(".bi-nav[data-section='findings'] .bi-nav-count")).to_have_text("8")
    expect(page.locator(".bi-meta > div", has_text="Raw detector inventory")).to_contain_text("9")
    expect(page.locator(".bi-kpi", has_text="Review needed")).to_contain_text("7")
    expect(page.locator(".bi-kpi", has_text="Static flow")).to_contain_text("1")
    expect(page.locator(".bi-kpi", has_text="Confirmed")).to_have_count(0)
    expect(page.locator(".bi-kpi", has_text="Demoted, not dropped")).to_contain_text("1")

    page.get_by_role("button", name="Findings", exact=True).click()
    expect(page.get_by_test_id("result-count")).to_have_attribute("aria-live", "polite")
    expect(page.locator(".bi-noise-note")).to_contain_text(
        "not all listed findings are confirmed vulnerabilities"
    )
    expect(page.locator(".bi-vt-row")).to_have_count(8)
    expect(page.locator(".bi-vt-row", has_text="Confirmed vendor taint")).to_have_count(1)
    expect(page.locator(".bi-vt-row", has_text="vendor-only-hidden")).to_have_count(0)

    page.get_by_test_id("global-search").fill("vendor-only-hidden")
    expect(page.get_by_test_id("findings-empty")).to_be_visible()
    first_party.click()
    expect(first_party).to_have_attribute("aria-pressed", "false")
    expect(page.locator(".bi-vt-row", has_text="vendor-only-hidden")).to_have_count(1)
    page.get_by_test_id("global-search").fill("")

    page.get_by_role("button", name="Secrets", exact=True).click()
    expect(page.get_by_text("4.1", exact=True)).to_have_count(1)
    generic_block = page.locator(".bi-data-block", has_text="Generic & contextual")
    expect(generic_block).to_contain_text("generic_secret")
    page.get_by_role("button", name="Infrastructure", exact=True).click()
    expect(page.get_by_text("10.0.0.4", exact=True)).to_have_count(1)
    expect(page.get_by_text("https://config.target.example/client", exact=True)).to_have_count(1)
    page.get_by_role("button", name="Attack Surface", exact=True).click()
    expect(
        page.get_by_text(
            "Runtime observation was not collected for this scan.",
            exact=True,
        )
    ).to_be_visible()
    expect(page.get_by_text("not measured", exact=True)).not_to_have_count(0)
    page.get_by_role("button", name="Findings", exact=True).click()

    facet = page.locator(".bi-facet-chip").first
    expect(facet).to_have_attribute("aria-pressed", "false")
    facet.click()
    expect(facet).to_have_attribute("aria-pressed", "true")

    sortable = page.locator("[role='columnheader'].sortable").first
    sortable.focus()
    expect(sortable).to_be_focused()
    sortable.press("Enter")
    expect(sortable).to_have_attribute("aria-sort", "ascending")

    trigger = page.locator(".bi-vt-row").first
    trigger.focus()
    trigger.press("Enter")
    expect(page.get_by_role("dialog")).to_be_visible()
    page.keyboard.press("Escape")
    expect(page.get_by_role("dialog")).to_have_count(0)
    assert page.evaluate("document.activeElement.classList.contains('bi-vt-row')")

    page.get_by_role("button", name="Correlation & Graph", exact=True).click()
    expect(page.get_by_role("tablist")).to_be_visible()
    expect(page.get_by_role("tab")).to_have_count(2)
    expect(page.get_by_role("tab").first).to_have_attribute("aria-selected", "true")
    expect(page.get_by_test_id("graph-panel")).to_be_visible()

    first_tab = page.get_by_role("tab").first
    first_tab.focus()
    first_tab.press("ArrowRight")
    expect(page.get_by_role("tab").nth(1)).to_be_focused()
    expect(page.get_by_role("tab").nth(1)).to_have_attribute("aria-selected", "true")
    page.get_by_role("tab").nth(1).press("Home")
    expect(first_tab).to_be_focused()

    first_party.click()
    page.get_by_role("button", name="Findings", exact=True).click()
    expect(page.locator(".bi-vt-row")).to_have_count(8)
    page.evaluate("window.dispatchEvent(new Event('beforeprint'))")
    expect(page.locator(".bi-vt-row")).to_have_count(9)
    page.emulate_media(media="print")
    assert page.locator(".bi-rail").evaluate("el => getComputedStyle(el).display") == "none"
    assert page.locator(".bi-topbar").evaluate("el => getComputedStyle(el).display") == "none"
    page.evaluate("window.dispatchEvent(new Event('afterprint'))")
    expect(page.locator(".bi-vt-row")).to_have_count(8)

    assert errors == []
    assert requests == [artifact.as_uri()]
    page.close()


def test_file_dashboard_locale_switch_preserves_live_state(
    browser: Browser,
    tmp_path: Path,
) -> None:
    artifact = _write_dashboard(tmp_path / "locale-state-dashboard.html", _rich_report())
    page = browser.new_page(viewport={"width": 760, "height": 900})
    errors, requests = _observe_page(page)
    page.goto(artifact.as_uri(), wait_until="load")

    locale = page.get_by_test_id("locale-selector")
    expect(locale).to_have_value("en")
    expect(page.locator("html")).to_have_attribute("lang", "en")
    page.get_by_role("button", name="Findings", exact=True).click()
    page.get_by_test_id("global-search").fill("target.example")
    facet = page.locator(".bi-facet-chip").first
    facet.click()
    expect(facet).to_have_attribute("aria-pressed", "true")
    expect(page.locator(".bi-vt-x")).to_be_visible()
    page.locator(".bi-vt-x").evaluate("node => { node.scrollLeft = node.scrollWidth; }")
    assert page.locator(".bi-vt-x").evaluate("node => node.scrollLeft") > 0

    locale.focus()
    locale.select_option("ko")

    expect(page.locator("html")).to_have_attribute("lang", "ko")
    assert page.title() == "BundleInspector 대시보드"
    expect(locale).to_be_focused()
    expect(page.get_by_test_id("global-search")).to_have_value("target.example")
    expect(facet).to_have_attribute("aria-pressed", "true")
    expect(page.locator("nav button[aria-current='page']")).to_have_attribute(
        "data-section", "findings"
    )
    assert page.locator(".bi-vt-x").evaluate("node => node.scrollLeft") > 0
    expect(page.get_by_role("columnheader", name="심각도")).to_be_visible()
    expect(page.locator("nav[aria-label='보고서 섹션']")).to_be_visible()

    page.get_by_test_id("global-search").fill("")
    facet.click()
    row = page.locator(".bi-vt-row").first
    row.click()
    close = page.get_by_role("button", name="세부 정보 닫기")
    expect(close).to_be_focused()
    page.evaluate("window.BI.i18n.setLocale('en')")
    expect(page.get_by_role("dialog")).to_be_visible()
    close = page.get_by_role("button", name="Close details")
    expect(close).to_be_focused()
    expect(locale).to_have_value("en")
    close.click()

    locale.select_option("ko")
    page.get_by_role("button", name="상관관계 및 그래프", exact=True).click()
    expect(page.get_by_test_id("graph-first-party-toggle")).to_have_text("자사 항목만")
    expect(page.locator("canvas[role='application']")).to_have_attribute(
        "aria-label", re.compile("대화형 발견 항목 그래프")
    )

    assert errors == []
    assert requests == [artifact.as_uri()]
    page.close()


def test_file_dashboard_builtin_explanations_and_search_aliases_are_bilingual(
    browser: Browser,
    tmp_path: Path,
) -> None:
    report = _rich_report()
    assert report.completeness is not None
    report.completeness.issues.append(
        CompletenessIssue(
            code="rule_analysis_incomplete",
            stage="rules",
            message="Known issue raw fallback must not be displayed.",
            retryable=True,
            affected_count=1,
        )
    )
    artifact = _write_dashboard(tmp_path / "builtin-i18n-dashboard.html", report)
    page = browser.new_page(viewport={"width": 900, "height": 900})
    errors, requests = _observe_page(page)
    page.goto(artifact.as_uri(), wait_until="load")

    custom_issue = "One optional runtime path was unavailable."
    expect(
        page.get_by_text("Rule analysis did not complete for one or more assets.", exact=True)
    ).to_have_count(1)
    expect(page.get_by_text(custom_issue, exact=True)).to_have_count(1)

    page.get_by_role("button", name="Findings", exact=True).click()
    search = page.get_by_test_id("global-search")
    rows = page.locator(".bi-vt-row")
    english_title = "Static source-to-sink data flow"
    korean_title = "정적 소스-싱크 데이터 흐름"

    for query in ("taint_flow", english_title, korean_title):
        search.fill(query)
        expect(rows).to_have_count(1)
        expect(rows.first).to_contain_text("Confirmed vendor taint")
        expect(rows.first).to_contain_text(english_title)

    rows.first.click()
    dialog = page.get_by_role("dialog")
    expect(dialog.locator(".bi-dr-title")).to_have_text("Confirmed vendor taint")

    def explanation_body(heading: str):
        heading_node = dialog.locator(".bi-dr-h").filter(
            has_text=re.compile(rf"^{re.escape(heading)}$")
        )
        return heading_node.locator("xpath=..").locator(".bi-dr-p")

    english_bodies = {
        heading: explanation_body(heading).inner_text()
        for heading in ("Why it matters", "Impact", "Fix")
    }
    expect(dialog.locator(".bi-flow-pill.bi-flow-source")).to_contain_text("URL / location")

    page.evaluate("window.BI.i18n.setLocale('ko')")
    expect(page.get_by_test_id("locale-selector")).to_have_value("ko")
    expect(dialog.locator(".bi-dr-title")).to_have_text("Confirmed vendor taint")
    korean_bodies = {
        "중요한 이유": "정적 분석에서 입력과 사용 지점 사이의 흐름을 찾았습니다. 정확한 흐름과 "
        "근사 흐름을 구분하며, 런타임 실행은 확인하지 않았습니다.",
        "영향": "공격자 제어 가능성, 사용 문맥, 정화 처리와 도달 가능성을 확인해야 보안 영향을 "
        "판단할 수 있습니다.",
        "해결 방법": "입력부터 사용 지점까지 추적하고 해당 문맥의 방어 처리를 검증하세요.",
    }
    for (english_heading, english_body), (korean_heading, korean_body) in zip(
        english_bodies.items(), korean_bodies.items(), strict=True
    ):
        localized = explanation_body(korean_heading)
        expect(localized).to_have_text(korean_body)
        assert localized.inner_text() != english_body, english_heading
    expect(dialog.locator(".bi-flow-pill.bi-flow-source")).to_contain_text("URL / 위치")

    page.get_by_role("button", name="세부 정보 닫기").click()
    for query in ("taint_flow", english_title, korean_title):
        search.fill(query)
        expect(rows).to_have_count(1)
        expect(rows.first).to_contain_text("Confirmed vendor taint")
        expect(rows.first).to_contain_text(korean_title)

    page.get_by_role("button", name="개요", exact=True).click()
    expect(
        page.get_by_text("하나 이상의 자산에서 규칙 분석이 완료되지 않았습니다.", exact=True)
    ).to_have_count(1)
    expect(page.get_by_text(custom_issue, exact=True)).to_have_count(1)

    assert errors == []
    assert requests == [artifact.as_uri()]
    page.close()


def test_file_dashboard_blocked_storage_falls_back_to_english(
    browser: Browser,
    tmp_path: Path,
) -> None:
    artifact = _write_dashboard(
        tmp_path / "blocked-storage-dashboard.html",
        _rich_report(),
        locale="auto",
    )
    context = browser.new_context(locale="fr-FR")
    page = context.new_page()
    page.add_init_script(
        """
        for (const method of ["getItem", "setItem"]) {
          Object.defineProperty(Storage.prototype, method, {
            configurable: true,
            value() { throw new DOMException("blocked", "SecurityError"); },
          });
        }
        """
    )
    errors, requests = _observe_page(page)
    page.goto(artifact.as_uri(), wait_until="load")

    locale = page.get_by_test_id("locale-selector")
    expect(locale).to_have_value("auto")
    expect(page.locator("html")).to_have_attribute("lang", "en")
    locale.select_option("ko")
    expect(page.locator("html")).to_have_attribute("lang", "ko")
    expect(page.get_by_role("button", name="발견 항목", exact=True)).to_be_visible()

    page.reload(wait_until="load")
    expect(page.get_by_test_id("locale-selector")).to_have_value("auto")
    expect(page.locator("html")).to_have_attribute("lang", "en")
    expect(page.get_by_role("button", name="Findings", exact=True)).to_be_visible()

    assert errors == []
    assert requests == [artifact.as_uri(), artifact.as_uri()]
    context.close()


def test_file_graph_click_opens_exact_same_url_content_variant(
    browser: Browser,
    tmp_path: Path,
) -> None:
    url = "https://target.example/static/app.js"
    hash_a = "a" * 64
    hash_b = "b" * 64
    finding_a = _finding("Body A", file_url=url, file_hash=hash_a)
    finding_b = _finding("Body B", file_url=url, file_hash=hash_b)
    report = Report(
        findings=[finding_b, finding_a],
        assets=[
            JSAsset(url=url, content_hash=hash_b, size=22),
            JSAsset(url=url, content_hash=hash_a, size=11),
        ],
        correlations=[
            Correlation(
                edge_type=EdgeType.IMPORT,
                source_finding_id=finding_a.id,
                target_finding_id=finding_b.id,
                confidence=Confidence.HIGH,
                reasoning="variant dependency",
                metadata={"import_source": "./app.js"},
            )
        ],
    )
    artifact = _write_dashboard(tmp_path / "variant-dashboard.html", report)
    page = browser.new_page(viewport={"width": 1280, "height": 900})
    errors, requests = _observe_page(page)
    page.goto(artifact.as_uri(), wait_until="load")
    page.get_by_role("button", name="Correlation & Graph", exact=True).click()
    page.get_by_role("tab", name="File dependencies", exact=True).click()
    canvas = page.locator("canvas.bi-graph-canvas")
    expect(canvas).to_be_visible()

    canvas.focus()
    canvas.press("Home")
    canvas.press("Enter")
    dialog = page.get_by_role("dialog")
    expect(dialog).to_be_visible()
    expect(dialog.locator("pre.bi-code")).to_contain_text(hash_a)
    page.keyboard.press("Escape")

    canvas.focus()
    canvas.press("End")
    canvas.press("Enter")
    dialog = page.get_by_role("dialog")
    expect(dialog).to_be_visible()
    expect(dialog.locator("pre.bi-code")).to_contain_text(hash_b)

    assert errors == []
    assert requests == [artifact.as_uri()]
    page.close()


def test_dashboard_fails_closed_when_an_island_is_invalid(browser: Browser, tmp_path: Path) -> None:
    html = DashboardReporter().generate(_rich_report())
    start = html.index(_MODEL_MARKER) + len(_MODEL_MARKER)
    end = html.index("</script>", start)
    broken = html[:start] + "{not-valid-json" + html[end:]
    artifact = tmp_path / "broken-dashboard.html"
    artifact.write_text(broken, encoding="utf-8")

    page = browser.new_page()
    errors, _ = _observe_page(page)
    page.goto(artifact.as_uri(), wait_until="load")
    expect(page.get_by_test_id("dashboard-error")).to_be_visible()
    expect(page.get_by_test_id("dashboard-error")).to_have_attribute("role", "alert")
    expect(page.locator(".bi-chip")).to_have_count(0)
    expect(page.locator("nav, main, [role='grid']")).to_have_count(0)
    expect(page.get_by_text("AWS credential", exact=True)).to_have_count(0)
    assert not any("SyntaxError" in error for error in errors)
    page.close()


def test_dashboard_fails_closed_for_mixed_report_and_model_snapshots(
    browser: Browser,
    tmp_path: Path,
) -> None:
    report_a = _rich_report()
    report_a.id = "report-a"
    report_a.job_id = "job-a"
    report_b = _rich_report()
    report_b.id = "report-b"
    report_b.job_id = "job-b"
    report_b.findings[0].title = "Report B only title"
    html_a = DashboardReporter().generate(report_a)
    html_b = DashboardReporter().generate(report_b)
    mixed = _replace_island(html_a, _MODEL_MARKER, _island(html_b, _MODEL_MARKER))
    artifact = tmp_path / "mixed-dashboard.html"
    artifact.write_text(mixed, encoding="utf-8")

    page = browser.new_page()
    errors, requests = _observe_page(page)
    page.goto(artifact.as_uri(), wait_until="load")
    expect(page.get_by_test_id("dashboard-error")).to_be_visible()
    expect(page.get_by_test_id("dashboard-main")).to_have_count(0)
    expect(page.get_by_text("Create user endpoint", exact=True)).to_have_count(0)
    expect(page.get_by_text("Report B only title", exact=True)).to_have_count(0)
    assert errors == []
    assert requests == [artifact.as_uri()]
    page.close()


def test_dashboard_fails_closed_for_mixed_join_context_snapshots(
    browser: Browser,
    tmp_path: Path,
) -> None:
    report_a = _rich_report()
    finalize_report(report_a)
    report_b = Report.model_validate(report_a.model_dump(mode="json"))
    finalize_report(report_b)
    html_a = DashboardReporter().generate(report_a)
    html_b = DashboardReporter().generate(report_b)
    binding_a = json.loads(_island(html_a, _MODEL_MARKER))["dashboard_binding"]
    binding_b = json.loads(_island(html_b, _MODEL_MARKER))["dashboard_binding"]
    assert binding_a["report_id"] == binding_b["report_id"]
    assert binding_a["job_id"] == binding_b["job_id"]
    assert binding_a["report_revision"] == binding_b["report_revision"]
    assert binding_a["join_context_revision"] != binding_b["join_context_revision"]
    mixed = _replace_island(html_a, _MODEL_MARKER, _island(html_b, _MODEL_MARKER))
    artifact = tmp_path / "mixed-join-context-dashboard.html"
    artifact.write_text(mixed, encoding="utf-8")

    page = browser.new_page()
    errors, _ = _observe_page(page)
    page.goto(artifact.as_uri(), wait_until="load")
    expect(page.get_by_test_id("dashboard-error")).to_be_visible()
    expect(page.get_by_test_id("dashboard-main")).to_have_count(0)
    expect(page.get_by_text("Create user endpoint", exact=True)).to_have_count(0)
    assert errors == []
    page.close()


@pytest.mark.parametrize(
    "tamper_kind",
    ["report-payload", "model-payload", "binding", "binding-missing"],
)
def test_dashboard_fails_closed_for_one_sided_snapshot_tampering(
    browser: Browser,
    tmp_path: Path,
    tamper_kind: str,
) -> None:
    html = DashboardReporter().generate(_rich_report())
    if tamper_kind == "report-payload":
        payload = json.loads(_island(html, _REPORT_MARKER))
        payload["findings"][0]["title"] = "TAMPERED REPORT TITLE"
        html = _replace_island(html, _REPORT_MARKER, json.dumps(payload))
    elif tamper_kind == "model-payload":
        payload = json.loads(_island(html, _MODEL_MARKER))
        payload["meta"]["target"] = "tampered.example"
        html = _replace_island(html, _MODEL_MARKER, json.dumps(payload))
    elif tamper_kind == "binding":
        payload = json.loads(_island(html, _MODEL_MARKER))
        payload["dashboard_binding"]["finding_count"] += 1
        html = _replace_island(html, _MODEL_MARKER, json.dumps(payload))
    else:
        payload = json.loads(_island(html, _MODEL_MARKER))
        payload.pop("dashboard_binding")
        html = _replace_island(html, _MODEL_MARKER, json.dumps(payload))
    artifact = tmp_path / f"tampered-{tamper_kind}.html"
    artifact.write_text(html, encoding="utf-8")

    page = browser.new_page()
    errors, _ = _observe_page(page)
    page.goto(artifact.as_uri(), wait_until="load")
    expect(page.get_by_test_id("dashboard-error")).to_be_visible()
    expect(page.get_by_test_id("dashboard-main")).to_have_count(0)
    expect(page.get_by_text("TAMPERED REPORT TITLE", exact=True)).to_have_count(0)
    assert errors == []
    page.close()


def test_dashboard_snapshot_verification_runs_under_offline_csp(
    browser: Browser,
    tmp_path: Path,
) -> None:
    report = _rich_report()
    report.id = "report-\u2028-non-ascii-\ud55c"
    report.job_id = "job-\ud800-surrogate"
    html = DashboardReporter(mask_secrets=False).generate(report)
    csp = (
        '<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; '
        "script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src data: blob:; "
        "connect-src 'none'; font-src 'none'; object-src 'none'; base-uri 'none'; "
        "form-action 'none'\">\n"
    )
    html = html.replace("<head>\n", "<head>\n" + csp, 1)
    artifact = tmp_path / "csp-dashboard.html"
    artifact.write_text(html, encoding="utf-8")

    page = browser.new_page()
    errors, requests = _observe_page(page)
    page.goto(artifact.as_uri(), wait_until="load")
    expect(page.get_by_test_id("dashboard-main")).to_be_visible()
    expect(page.get_by_test_id("dashboard-error")).to_have_count(0)
    assert page.evaluate("window.BI.report.id") == "report-\u2028-non-ascii-\ud55c"
    assert page.evaluate("window.BI.report.job_id") == "job-?-surrogate"
    assert errors == []
    assert requests == [artifact.as_uri()]
    page.close()


def test_dashboard_mobile_and_reduced_motion_contract(browser: Browser, tmp_path: Path) -> None:
    artifact = _write_dashboard(tmp_path / "mobile-dashboard.html", _rich_report())
    context = browser.new_context(
        viewport={"width": 390, "height": 844},
        device_scale_factor=2,
        reduced_motion="reduce",
    )
    page = context.new_page()
    page.add_init_script(
        """
        window.__dashboardRafCount = 0;
        const originalRaf = window.requestAnimationFrame.bind(window);
        window.requestAnimationFrame = function (callback) {
          window.__dashboardRafCount += 1;
          return originalRaf(callback);
        };
        """
    )
    errors, _ = _observe_page(page)
    page.goto(artifact.as_uri(), wait_until="load")
    assert page.evaluate("document.documentElement.scrollWidth <= document.documentElement.clientWidth + 1")

    page.get_by_role("button", name="Findings", exact=True).click()
    table = page.locator(".bi-vt-x").first
    assert table.evaluate("el => ['auto', 'scroll'].includes(getComputedStyle(el).overflowX)")
    assert table.evaluate("el => el.scrollWidth > el.clientWidth")
    table.evaluate("el => { el.scrollLeft = el.scrollWidth; }")
    assert table.evaluate("el => el.scrollLeft > 0")

    before = page.evaluate("window.__dashboardRafCount")
    page.get_by_role("button", name="Correlation & Graph", exact=True).click()
    page.wait_for_timeout(500)
    after = page.evaluate("window.__dashboardRafCount")
    assert after - before <= 5

    canvas = page.locator("canvas.bi-graph-canvas").first
    expect(canvas).to_be_visible()
    sizes = canvas.evaluate(
        "el => ({width: el.width, height: el.height, cssWidth: el.clientWidth, cssHeight: el.clientHeight})"
    )
    assert sizes["cssWidth"] > 0 and sizes["cssHeight"] > 0
    assert abs(sizes["width"] / sizes["cssWidth"] - 2) <= 0.05
    assert abs(sizes["height"] / sizes["cssHeight"] - 2) <= 0.05
    expect(page.get_by_test_id("graph-status")).to_have_attribute("data-settled", "true")
    assert errors == []
    context.close()


def test_drawer_uses_canonical_meaning(
    browser: Browser, tmp_path: Path,
) -> None:
    report = Report(findings=[_finding(
        "Conditional request candidate", value_type="request_site_candidate",
        value="/api/items", metadata={"evidence_basis": "conditional_table_projection"},
    )])
    artifact = _write_dashboard(tmp_path / "canonical-meaning.html", report)
    html = artifact.read_text(encoding="utf-8")
    embedded = json.loads(html.split(_REPORT_MARKER, 1)[1].split("</script>", 1)[0])
    model = json.loads(html.split(_MODEL_MARKER, 1)[1].split("</script>", 1)[0])
    assert "meaning" not in model["fragments"]["0"]
    assert "conditional_projection_unverified" in embedded["findings"][0]["meaning"]["limitations"]
    page = browser.new_page()
    errors, requests = _observe_page(page)
    page.goto(artifact.as_uri(), wait_until="load")
    page.get_by_role("button", name="Findings", exact=True).click()
    page.locator(".bi-vt-row").first.click()
    expect(page.get_by_role("dialog")).to_be_visible()
    expect(page.locator(".bi-dr-meta", has_text="Evidence kind")).to_contain_text("Request site in code")
    expect(page.locator(".bi-dr-meta", has_text="Execution evidence")).to_contain_text("Runtime execution unverified")
    expect(page.locator(".bi-dr-meta", has_text="Security impact")).to_contain_text("Not assessed")
    assert errors == [] and requests == [artifact.as_uri()]
    page.close()


def test_drawer_lists_evidence_limits_and_source_contexts_as_labels(
    browser: Browser, tmp_path: Path,
) -> None:
    # Each label of a list row is its own translated element: joining the message objects printed
    # "[object Object]", and a locale switch re-renders every item.
    report = Report(findings=[_finding(
        "Session token", category=Category.SECRET, severity=Severity.HIGH,
        value_type="generic_secret", value="token-value",
        metadata={"source_context": [
            {"basis": "syntax", "role": "session"}, {"basis": "syntax", "role": "csrf"},
        ]},
    )])
    artifact = _write_dashboard(tmp_path / "meaning-lists.html", report)
    html = artifact.read_text(encoding="utf-8")
    embedded = json.loads(html.split(_REPORT_MARKER, 1)[1].split("</script>", 1)[0])
    meaning = embedded["findings"][0]["meaning"]
    assert meaning["source_context_roles"] == ["csrf", "session"]
    assert meaning["limitations"] == ["credential_validity_unverified", "exploitability_unverified"]
    page = browser.new_page()
    errors, requests = _observe_page(page)
    page.goto(artifact.as_uri(), wait_until="load")
    page.get_by_role("button", name="Findings", exact=True).click()
    page.locator(".bi-vt-row").first.click()
    expect(page.get_by_role("dialog")).to_be_visible()
    limits = page.locator(".bi-dr-meta", has_text="Evidence limits").locator(".v")
    contexts = page.locator(".bi-dr-meta", has_text="Declared source context").locator(".v")
    expect(limits).to_have_text(
        "Credential validity has not been checked; Exploitability has not been verified",
    )
    expect(contexts).to_have_text("CSRF field, Session field")
    page.evaluate("window.BI.i18n.setLocale('ko')")
    expect(page.locator(".bi-dr-meta", has_text="근거의 한계").locator(".v")).to_have_text(
        "자격증명 유효성을 확인하지 않았습니다; 악용 가능성을 확인하지 않았습니다",
    )
    expect(page.locator(".bi-dr-meta", has_text="소스에 나타난 사용 문맥").locator(".v")).to_have_text(
        "CSRF 필드, 세션 필드",
    )
    assert "[object Object]" not in page.get_by_role("dialog").inner_text()
    assert errors == [] and requests == [artifact.as_uri()]
    page.close()


def test_large_dashboard_budget_and_virtualized_dom(browser: Browser, tmp_path: Path) -> None:
    findings = [
        _finding(
            f"Endpoint {index}",
            value=f"https://target.example/api/items/{index}?view=summary",
            metadata={"method": "GET", "parameter_names": ["view"]},
        )
        for index in range(10_000)
    ]
    report = Report(seed_urls=["https://target.example"], findings=findings)
    started = time.perf_counter()
    html = DashboardReporter().generate(report)
    generated_seconds = time.perf_counter() - started
    artifact_bytes = len(html.encode("utf-8"))
    assert artifact_bytes <= 25 * 1024 * 1024, artifact_bytes
    assert generated_seconds <= 10.0, generated_seconds

    artifact = tmp_path / "large-dashboard.html"
    artifact.write_text(html, encoding="utf-8")
    page = browser.new_page(viewport={"width": 1440, "height": 900})
    errors, requests = _observe_page(page)
    opened = time.perf_counter()
    page.goto(artifact.as_uri(), wait_until="load", timeout=15_000)
    expect(page.get_by_test_id("dashboard-main")).to_be_visible(timeout=5_000)
    assert time.perf_counter() - opened <= 5.0
    page.get_by_role("button", name="Findings", exact=True).click()
    row_count = page.locator(".bi-vt-row").count()
    assert 1 <= row_count <= 50
    expect(page.get_by_test_id("result-count")).to_contain_text("Showing 10,000 of 10,000")
    table = page.locator(".bi-vt").first
    table.evaluate("el => { el.scrollTop = el.scrollHeight; }")
    expect(page.locator(".bi-vt-row", has_text="Endpoint 9999")).to_have_count(1)
    assert page.locator(".bi-vt-row").count() <= 50
    assert errors == []
    assert requests == [artifact.as_uri()]
    page.close()


def test_supported_graph_envelope_has_no_raw_force_gate(browser: Browser, tmp_path: Path) -> None:
    findings = [
        _finding(
            f"Connected endpoint {index}",
            value=f"https://target.example/api/graph/{index}",
            file_url=f"https://target.example/static/chunk-{index // 40}.js",
        )
        for index in range(1_200)
    ]
    correlations = [
        Correlation(
            edge_type=EdgeType.RUNTIME,
            source_finding_id=findings[index].id,
            target_finding_id=findings[(index + 1) % len(findings)].id,
            confidence=Confidence.MEDIUM,
            reasoning="synthetic sparse runtime ring",
            metadata={"context": "browser performance fixture"},
        )
        for index in range(len(findings))
    ]
    artifact = _write_dashboard(
        tmp_path / "graph-dashboard.html",
        Report(seed_urls=["https://target.example"], findings=findings, correlations=correlations),
    )
    page = browser.new_page(viewport={"width": 1440, "height": 900})
    page.add_init_script(
        """
        window.__dashboardLongTasks = [];
        if (window.PerformanceObserver) {
          try {
            const observer = new PerformanceObserver(function (list) {
              list.getEntries().forEach(function (entry) {
                window.__dashboardLongTasks.push(entry.duration);
              });
            });
            observer.observe({entryTypes: ["longtask"]});
          } catch (ignore) {}
        }
        """
    )
    errors, _ = _observe_page(page)
    page.goto(artifact.as_uri(), wait_until="load", timeout=15_000)
    assert page.evaluate(
        "typeof PerformanceObserver === 'function' && "
        "PerformanceObserver.supportedEntryTypes.indexOf('longtask') >= 0"
    )
    page.evaluate("window.__dashboardLongTasks = []")
    page.get_by_role("button", name="Correlation & Graph", exact=True).click()
    expect(page.get_by_test_id("graph-panel")).to_be_visible()
    expect(page.locator("canvas.bi-graph-canvas")).to_be_visible()
    expect(page.get_by_role("button", name="Render graph", exact=False)).to_have_count(0)
    status = page.get_by_test_id("graph-status")
    expect(status).to_have_attribute("data-node-count", "1200")
    expect(status).to_have_attribute("data-edge-count", "1200")
    edge_filters = page.locator(".bi-edge-filter")
    expect(edge_filters).not_to_have_count(0)
    expect(edge_filters.first).to_have_attribute("aria-pressed", "true")
    expect(page.locator("canvas.bi-graph-canvas")).to_have_attribute("tabindex", "0")
    before_status = status.text_content()
    edge_filters.first.click()
    expect(edge_filters.first).to_have_attribute("aria-pressed", "false")
    expect(status).not_to_have_text(before_status or "")
    expect(status).to_have_attribute("data-settled", "true", timeout=5_000)
    canvas = page.locator("canvas.bi-graph-canvas")
    nonblank = canvas.evaluate(
        """el => {
          const data = el.getContext('2d').getImageData(0, 0, el.width, el.height).data;
          for (let i = 3; i < data.length; i += 64) { if (data[i] !== 0) return true; }
          return false;
        }"""
    )
    assert nonblank is True
    canvas.focus()
    canvas.press("ArrowRight")
    canvas.press("Enter")
    expect(page.get_by_role("dialog")).to_be_visible()
    long_tasks = page.evaluate("window.__dashboardLongTasks || []")
    assert max(long_tasks, default=0) <= 55
    assert errors == []
    page.close()



@pytest.mark.parametrize("locale", ["en", "ko"])
def test_original_secret_is_visible_as_text_in_table_and_drawer(
    browser: Browser, tmp_path: Path, locale: str,
) -> None:
    original = 'unmasked-canary-</script><img src=x onerror="window.__rawExecuted=1">'
    report = _rich_report()
    secret = next(finding for finding in report.findings if finding.title == "AWS credential")
    secret.extracted_value = original
    secret.masked_value = "LEGACY-MASK-MUST-NOT-BE-DISPLAYED"
    artifact = tmp_path / f"unmasked-{locale}.html"
    artifact.write_text(
        DashboardReporter(
            locale=locale, mask_secrets=True, secret_visible_chars=0,
        ).generate(report),
        encoding="utf-8",
    )
    page = browser.new_page(viewport={"width": 1440, "height": 1000})
    errors, requests = _observe_page(page)
    page.goto(artifact.as_uri(), wait_until="load")
    page.locator(".bi-nav[data-section='secrets']").click()
    expect(page.get_by_text(original, exact=True)).to_be_visible()
    expect(page.get_by_text("LEGACY-MASK-MUST-NOT-BE-DISPLAYED", exact=True)).to_have_count(0)
    page.locator(".bi-nav[data-section='findings']").click()
    page.get_by_test_id("global-search").fill("AWS credential")
    page.locator(".bi-vt-row", has_text="AWS credential").click()
    expect(page.get_by_role("dialog")).to_contain_text(original)
    expect(page.locator("img[onerror]")).to_have_count(0)
    assert page.evaluate("window.__rawExecuted === undefined")
    assert errors == []
    assert requests == [artifact.as_uri()]
    page.close()


# --- F02 §15.6 / F03 §12 / F04 §11: the request views, copy and export ---------------------------


def _request_page(
    browser: Browser,
    tmp_path: Path,
    name: str,
    *,
    locale: str = "en",
    report: Report | None = None,
    init_script: str | None = None,
    clipboard: bool = True,
) -> tuple[Report, Path, Page, list[str], list[str]]:
    from tests.test_reporter.test_dashboard_reporter import request_surface_report

    report = report or request_surface_report()
    artifact = _write_dashboard(tmp_path / name, report, locale=locale)
    context = browser.new_context(
        viewport={"width": 1440, "height": 1000},
        permissions=["clipboard-read", "clipboard-write"] if clipboard else [],
        accept_downloads=True,
    )
    # Record every text handed to the Clipboard API: the operating system may rewrite line breaks
    # on the way back (Windows reads CRLF), so the exact copied bytes are asserted from here.
    context.add_init_script(
        "window.__biCopied = []; if (navigator.clipboard) { const write = navigator.clipboard.writeText"
        ".bind(navigator.clipboard); navigator.clipboard.writeText = (text) => "
        "{ window.__biCopied.push(text); return write(text); }; }"
    )
    if init_script:
        context.add_init_script(init_script)
    page = context.new_page()
    errors, requests = _observe_page(page)
    page.goto(artifact.as_uri(), wait_until="load")
    return report, artifact, page, errors, requests


def _clipboard_text(page: Page, ready=lambda text: True) -> str:
    """The system clipboard once ``ready`` accepts it, with the platform's CRLF read back as LF."""
    deadline = time.monotonic() + 5
    while True:
        text = page.evaluate("navigator.clipboard.readText()").replace("\r\n", "\n")
        if ready(text) or time.monotonic() > deadline:
            return text
        page.wait_for_timeout(50)


def _wait_for_clipboard(page: Page, expected: str) -> None:
    assert _clipboard_text(page, lambda text: text == expected) == expected


def _open_finding(page: Page, title: str) -> None:
    page.get_by_role("button", name="Findings", exact=True).click()
    page.locator(".bi-vt-row", has_text=title).click()
    expect(page.get_by_role("dialog")).to_be_visible()


def test_request_drawer_shows_the_request_and_copies_each_format(browser: Browser, tmp_path: Path) -> None:
    from bundleInspector.reporter.dashboard_viewmodel import build_view_model
    from bundleInspector.reporter.poc import restyle_rendered

    report, artifact, page, errors, requests = _request_page(browser, tmp_path, "request-drawer.html")
    fragment = build_view_model(report)["fragments"]["0"]["request"]
    tokens = [item["token"] for item in fragment["placeholders"]]
    _open_finding(page, "Request 0")
    dialog = page.get_by_role("dialog")
    section = dialog.get_by_test_id("request-section")
    expect(section.get_by_test_id("request-method")).to_have_text("POST")
    expect(section.get_by_test_id("request-url")).to_have_text("https://api.example.test/v1/prompt001A03")
    expect(section.get_by_test_id("request-basis")).to_contain_text("Static binding")
    expect(section.get_by_test_id("request-basis")).to_contain_text("1:10234")
    expect(section.get_by_test_id("request-template")).to_have_text("{{ue}}/prompt001A03")
    expect(section.get_by_test_id("request-confidence")).to_contain_text("Body Medium")
    expect(section.get_by_role("table", name="Headers")).to_contain_text("Group-Seq")
    expect(section.get_by_role("table", name="Headers")).to_contain_text("group-7")
    expect(section.get_by_test_id("request-body")).to_have_text('{"page":1,"title":["{{e}}"]}')
    expect(section).to_contain_text("Parameter 1 of Oe (the caller supplies it)")

    # Body variants are tabs that name their caller location.
    section.get_by_role("tab", name="Caller 9:2").click()
    expect(section.get_by_test_id("request-body")).to_have_text('{"page":2}')
    section.get_by_role("tab", name="Analyzed body").click()

    # Each format tab shows its pre-rendered text, and Copy copies exactly that text.
    status = dialog.get_by_test_id("live-status")
    formats = fragment["urls"][0]["formats"]
    for label, fmt in (("HTTP", "http"), ("curl", "curl"), ("fetch", "fetch"), ("PowerShell", "powershell")):
        tab = section.get_by_role("tab", name=label, exact=True)
        tab.click()
        expect(tab).to_have_attribute("aria-selected", "true")
        expect(section.get_by_test_id("request-text")).to_have_text(formats[fmt])
        section.get_by_test_id("request-copy").click()
        _wait_for_clipboard(page, formats[fmt])
        assert page.evaluate("window.__biCopied[window.__biCopied.length - 1]") == formats[fmt]
        expect(status).to_have_text("Copied to the clipboard.")
    section.get_by_role("tab", name="PowerShell", exact=True).press("Home")
    expect(section.get_by_role("tab", name="HTTP", exact=True)).to_be_focused()
    expect(section.get_by_role("tab", name="HTTP", exact=True)).to_have_attribute("aria-selected", "true")

    # The placeholder style applies to the shown and the copied text alike.
    for style in ("fuzz", "angle"):
        section.get_by_test_id("request-style").select_option(style)
        for label, fmt in (("curl", "curl"), ("fetch", "fetch")):
            section.get_by_role("tab", name=label, exact=True).click()
            styled = restyle_rendered(formats[fmt], fmt, tokens, style)
            expect(section.get_by_test_id("request-text")).to_have_text(styled)
            section.get_by_test_id("request-copy").click()
            _wait_for_clipboard(page, styled)
    expect(section.get_by_test_id("request-body")).to_have_text('{"page":1,"title":["<e>"]}')
    section.get_by_test_id("request-style").select_option("braces")

    # The estimated candidate is selectable, labelled, and copies its own URL.
    section.get_by_test_id("request-url-choice").select_option("1")
    expect(section.get_by_test_id("request-url")).to_have_text("https://www.example.test/prompt001A03")
    expect(section.get_by_test_id("request-basis")).to_contain_text("Estimated, not established")
    section.get_by_test_id("request-copy-url").click()
    _wait_for_clipboard(page, "https://www.example.test/prompt001A03")
    section.get_by_test_id("request-url-choice").select_option("-1")
    section.get_by_role("tab", name="curl", exact=True).click()
    expect(section.get_by_test_id("request-text")).to_have_text(fragment["formats_template"]["curl"])
    for button in section.get_by_role("button").all():
        assert button.get_attribute("aria-label")
    assert errors == []
    assert requests == [artifact.as_uri()]


def test_oversized_and_unresolved_requests_explain_what_the_drawer_holds(
    browser: Browser, tmp_path: Path,
) -> None:
    _, artifact, page, errors, requests = _request_page(browser, tmp_path, "request-limits.html")
    _open_finding(page, "Request 2")
    section = page.get_by_role("dialog").get_by_test_id("request-section")
    expect(section).to_contain_text("over the dashboard size limit; the report JSON holds the complete request")
    expect(section.get_by_test_id("request-text")).to_be_hidden()
    expect(section.get_by_test_id("request-copy")).to_be_disabled()
    page.keyboard.press("Escape")
    _open_finding(page, "Request 1")
    section = page.get_by_role("dialog").get_by_test_id("request-section")
    expect(section.get_by_test_id("request-url")).to_have_text("https://api.example.test/v1/users/{{id}}?page={{page}}")
    expect(section).to_contain_text("A dynamic URL segment")
    assert errors == []
    assert requests == [artifact.as_uri()]


def test_copy_falls_back_to_exec_command_then_to_a_selected_text(browser: Browser, tmp_path: Path) -> None:
    from bundleInspector.reporter.dashboard_viewmodel import build_view_model

    reject = "navigator.clipboard.writeText = () => Promise.reject(new Error('blocked'));"
    report, artifact, page, errors, requests = _request_page(
        browser, tmp_path, "copy-command.html", init_script=reject,
    )
    expected = build_view_model(report)["fragments"]["0"]["request"]["urls"][0]["formats"]["curl"]
    _open_finding(page, "Request 0")
    section = page.get_by_role("dialog").get_by_test_id("request-section")
    section.get_by_role("tab", name="curl", exact=True).click()
    section.get_by_test_id("request-copy").click()
    _wait_for_clipboard(page, expected)
    expect(page.get_by_role("dialog").get_by_test_id("live-status")).to_have_text("Copied to the clipboard.")
    expect(page.get_by_test_id("manual-copy")).to_have_count(0)
    expect(section.get_by_test_id("request-copy")).to_be_focused()
    assert errors == []
    assert requests == [artifact.as_uri()]

    blocked = reject + " document.execCommand = () => false;"
    _, artifact, page, errors, requests = _request_page(
        browser, tmp_path, "copy-manual.html", init_script=blocked, clipboard=False,
    )
    _open_finding(page, "Request 0")
    dialog = page.get_by_role("dialog")
    section = dialog.get_by_test_id("request-section")
    section.get_by_role("tab", name="curl", exact=True).click()
    section.get_by_test_id("request-copy").click()
    manual = dialog.get_by_test_id("manual-copy")
    expect(manual).to_be_visible()
    area = manual.get_by_role("textbox", name="Text to copy")
    expect(area).to_have_value(expected)
    expect(area).to_be_focused()
    assert area.evaluate("node => [node.selectionStart, node.selectionEnd]") == [0, len(expected)]
    expect(dialog.get_by_test_id("live-status")).to_have_text(
        "Copying failed. The text is shown selected for a manual copy."
    )
    manual.get_by_role("button", name="Close the text to copy").click()
    expect(dialog.get_by_test_id("manual-copy")).to_have_count(0)
    assert errors == []
    assert requests == [artifact.as_uri()]


def test_endpoint_table_lists_requests_and_exports_the_visible_ones(browser: Browser, tmp_path: Path) -> None:
    from bundleInspector.reporter.dashboard_viewmodel import build_view_model

    report, artifact, page, errors, requests = _request_page(browser, tmp_path, "request-table.html")
    model = build_view_model(report)
    page.get_by_role("button", name="Attack Surface", exact=True).click()
    block = page.get_by_test_id("request-table")
    table = block.get_by_role("table", name="Reconstructed requests")
    expect(table.locator("tbody tr")).to_have_count(3)
    first = table.locator("tbody tr").nth(0)
    expect(first).to_contain_text("POST")
    expect(first).to_contain_text("https://api.example.test/v1/prompt001A03")
    expect(first).to_contain_text("JSON")
    expect(first).to_contain_text("Medium")
    expect(first).to_contain_text("t-aaaaaaaaaaaa")
    expect(block.get_by_test_id("request-count")).to_have_text("3 requests")

    first.get_by_role("button", name="Copy curl for Request 0").click()
    _wait_for_clipboard(page, model["fragments"]["0"]["request"]["urls"][0]["formats"]["curl"])
    expect(page.locator("body > .bi-live")).to_have_text("Copied to the clipboard.")

    block.get_by_test_id("request-filter").fill("users")
    expect(table.locator("tbody tr")).to_have_count(1)
    expect(block.get_by_test_id("request-count")).to_have_text("1 request")
    block.get_by_test_id("request-export-format").select_option("json")
    block.get_by_test_id("request-export-copy").click()
    exported = json.loads(_clipboard_text(page, lambda text: text.startswith("[")))
    assert [(item["method"], item["url"]) for item in exported] == [
        ("GET", "https://api.example.test/v1/users/{{id}}?page={{page}}"),
    ]
    assert exported[0]["headers"] == [{"name": "Authorization", "value": "Bearer {{token}}"}]
    with page.expect_download() as download_info:
        block.get_by_test_id("request-export-save").click()
    download = download_info.value
    assert download.suggested_filename == "bundleinspector-requests.json"
    assert json.loads(Path(download.path()).read_text(encoding="utf-8")) == exported

    block.get_by_test_id("request-filter").fill("")
    block.get_by_test_id("request-export-format").select_option("curl")
    block.get_by_test_id("request-table-style").select_option("fuzz")
    expect(table.locator("tbody tr").nth(1)).to_contain_text("https://api.example.test/v1/users/FUZZ?page=FUZZ")
    with page.expect_download() as download_info:
        block.get_by_test_id("request-export-save").click()
    download = download_info.value
    assert download.suggested_filename == "bundleinspector-requests.sh"
    script = Path(download.path()).read_text(encoding="utf-8")
    assert script.startswith("#!/bin/sh\n# BundleInspector reconstructed requests: 3\n")
    assert "curl -H 'Authorization: Bearer FUZZ' --globoff 'https://api.example.test/v1/users/FUZZ?page=FUZZ'" in script
    assert "# request text omitted: over the dashboard size limit; the report JSON holds it" in script
    block.get_by_test_id("request-export-format").select_option("http")
    block.get_by_test_id("request-table-style").select_option("braces")
    block.get_by_test_id("request-export-copy").click()
    http = _clipboard_text(page, lambda text: text.startswith("# BundleInspector"))
    assert http == page.evaluate("window.__biCopied[window.__biCopied.length - 1]")
    assert "### [1] Request 0\n" in http
    assert model["fragments"]["0"]["request"]["urls"][0]["formats"]["http"] in http

    first.get_by_role("button", name="Open details for Request 0").click()
    expect(page.get_by_role("dialog").get_by_test_id("request-section")).to_be_visible()
    assert errors == []
    assert requests == [artifact.as_uri()]


def test_base_url_drawer_lists_variants_page_urls_and_readers(browser: Browser, tmp_path: Path) -> None:
    _, artifact, page, errors, requests = _request_page(browser, tmp_path, "base-url.html")
    page.get_by_role("button", name="Attack Surface", exact=True).click()
    base_table = page.get_by_test_id("base-url-table")
    expect(base_table).to_contain_text("NX.direct.api.PROVIDER_BASE_URL")
    expect(base_table).to_contain_text("https://example.test/nexus/service/extdirect (2 total)")
    base_table.locator("tbody tr").first.click()
    dialog = page.get_by_role("dialog")
    section = dialog.get_by_test_id("base-url-section")
    expect(section).to_contain_text("NX.direct.api.PROVIDER_BASE_URL")
    variants = section.get_by_role("table", name="URL variants")
    expect(variants.locator("tbody tr")).to_have_count(2)
    expect(variants).to_contain_text("pathname has a context path")
    pages = section.get_by_role("table", name="URL per page")
    expect(pages.locator("tbody tr")).to_have_count(2)
    expect(pages.locator("tbody tr").nth(0)).to_contain_text("https://example.test/nexus/")
    expect(pages.locator("tbody tr").nth(0)).to_contain_text("V1")
    expect(pages.locator("tbody tr").nth(1)).to_contain_text("https://repo.example.test/service/extdirect")
    expect(pages.locator("tbody tr").nth(1)).to_contain_text("V2")
    pages.get_by_role("button", name="Copy the URL https://repo.example.test/service/extdirect").click()
    _wait_for_clipboard(page, "https://repo.example.test/service/extdirect")
    expect(dialog.get_by_test_id("request-section")).to_have_count(0)
    section.get_by_role("button", name="Open the finding at 3:4").click()
    expect(page.get_by_role("dialog")).to_contain_text("Request 2")
    assert errors == []
    assert requests == [artifact.as_uri()]


def test_decoded_finding_highlights_its_match_and_is_filterable(browser: Browser, tmp_path: Path) -> None:
    from tests.test_reporter.test_dashboard_reporter import request_surface_report

    report = request_surface_report()
    report.findings[4].tags = ["decoded-base64"]
    report.findings[4].metadata["decoded_payload"]["decoded_snippet"] = "x=1;/api/hidden/path;y"
    report.findings[4].metadata["decoded_payload"].update({"match_start": 40, "match_end": 56})
    _, artifact, page, errors, requests = _request_page(browser, tmp_path, "decoded.html", report=report)
    page.get_by_role("button", name="Findings", exact=True).click()
    chip = page.locator(".bi-facet-chip", has_text="Found in decoded text")
    chip.click()
    expect(page.locator(".bi-vt-row")).to_have_count(1)
    page.locator(".bi-vt-row").first.click()
    section = page.get_by_role("dialog").get_by_test_id("decoded-section")
    expect(section).to_contain_text("Base64 source")
    expect(section).to_contain_text("4:2")
    expect(section.locator("mark")).to_have_text("/api/hidden/path")
    expect(section.get_by_test_id("decoded-snippet")).to_have_text("x=1;/api/hidden/path;y")
    assert errors == []
    assert requests == [artifact.as_uri()]


def test_request_views_follow_the_korean_locale(browser: Browser, tmp_path: Path) -> None:
    _, artifact, page, errors, requests = _request_page(browser, tmp_path, "request-ko.html", locale="ko")
    page.locator(".bi-nav[data-section='attack']").click()
    block = page.get_by_test_id("request-table")
    expect(block.get_by_role("table", name="재구성한 요청")).to_be_visible()
    expect(block.get_by_test_id("request-count")).to_have_text("요청 3개")
    block.locator("tbody tr").first.get_by_role("button", name="열기").click()
    section = page.get_by_role("dialog").get_by_test_id("request-section")
    expect(section.locator(".bi-dr-h").first).to_have_text("요청")
    section.get_by_test_id("request-copy").click()
    expect(page.get_by_role("dialog").get_by_test_id("live-status")).to_have_text("클립보드에 복사했습니다.")
    assert errors == []
    assert requests == [artifact.as_uri()]


@pytest.mark.parametrize(("locale", "expected"), [
    ("en", ("Not sent when null, undefined", "An array or object becomes several parameters",
            "The form of an array or object is not known", "Not sent when null, undefined, false",
            "A value another script or the page provides")),
    ("ko", ("null, undefined이면 보내지 않음", "배열이나 객체는 여러 매개변수로 나뉨",
            "배열이나 객체를 쓰는 형식은 알 수 없음", "null, undefined, false이면 보내지 않음",
            "다른 스크립트나 페이지가 제공하는 값")),
])
def test_the_drawer_says_what_the_client_does_with_an_unknown_value(
    browser: Browser, tmp_path: Path, locale: str, expected: tuple[str, ...],
) -> None:
    from tests.test_reporter.test_dashboard_reporter import (
        request_metadata,
        request_reconstruction,
        request_surface_report,
    )

    report = request_surface_report()
    reconstruction = request_reconstruction()
    entry = {"value": "{{e}}", "source": "unresolved", "expr": "e"}
    reconstruction["query"] = [
        {"name": "id", **entry, "omitted_if": ["null", "undefined"], "params_serializer": "axios"},
        {"name": "q", **entry, "params_serializer": "opaque"},
    ]
    reconstruction["headers"] = [{"name": "X-A", **entry, "omitted_if": ["null", "undefined", "false"]}]
    reconstruction["placeholders"][0]["reason"] = "external_value"
    report.findings[0].metadata = request_metadata(reconstruction)
    _, artifact, page, errors, requests = _request_page(
        browser, tmp_path, f"request-notes-{locale}.html", locale=locale, report=report,
    )
    page.locator(".bi-nav[data-section='attack']").click()
    page.get_by_test_id("request-table").locator("tbody tr").first.get_by_role("button").last.click()
    section = page.get_by_role("dialog").get_by_test_id("request-section")
    assert section.locator(".bi-req-note").all_text_contents() == list(expected[:4])
    expect(section).to_contain_text(expected[4])
    assert errors == []
    assert requests == [artifact.as_uri()]


def test_ext_direct_action_choice_fills_the_rpc_body(browser: Browser, tmp_path: Path) -> None:
    from tests.test_reporter.test_dashboard_reporter import (
        request_metadata,
        request_reconstruction,
        request_surface_report,
    )

    report = request_surface_report()
    reconstruction = request_reconstruction('{"action":"{{action}}","method":"{{method}}","data":[],"tid":1}')
    reconstruction["placeholders"] = [
        {"token": "{{action}}", "expr": "action", "reason": "unresolved", "candidates": []},
        {"token": "{{method}}", "expr": "method", "reason": "unresolved", "candidates": []},
    ]
    reconstruction["body"]["variants"] = []
    report.findings[0].metadata = {
        **request_metadata(reconstruction),
        "rpc_actions": [{"action": "coreui_Repository", "method": "readReferences"}],
    }
    _, artifact, page, errors, requests = _request_page(browser, tmp_path, "rpc.html", report=report)
    _open_finding(page, "Request 0")
    section = page.get_by_role("dialog").get_by_test_id("request-section")
    body = section.get_by_test_id("request-body")
    expect(body).to_have_text('{"action":"{{action}}","method":"{{method}}","data":[],"tid":1}')
    section.get_by_test_id("request-rpc-action").select_option("0")
    filled = '{"action":"coreui_Repository","method":"readReferences","data":[],"tid":1}'
    expect(body).to_have_text(filled)
    section.get_by_role("tab", name="fetch", exact=True).click()
    expect(section.get_by_test_id("request-text")).to_contain_text(json.dumps(filled))
    section.get_by_test_id("request-style").select_option("fuzz")
    expect(body).to_have_text(filled)
    section.get_by_test_id("request-rpc-action").select_option("-1")
    expect(body).to_have_text('{"action":"FUZZ","method":"FUZZ","data":[],"tid":1}')
    assert errors == []
    assert requests == [artifact.as_uri()]


def test_export_comments_keep_report_values_on_one_line(browser: Browser, tmp_path: Path) -> None:
    from tests.test_reporter.test_dashboard_reporter import request_surface_report

    report = request_surface_report()
    report.findings[1].title = "users\nrm -rf ~" + chr(0x2028) + "echo pwned"
    _, artifact, page, errors, requests = _request_page(browser, tmp_path, "export-lines.html", report=report)
    page.get_by_role("button", name="Attack Surface", exact=True).click()
    block = page.get_by_test_id("request-table")
    block.get_by_test_id("request-filter").fill("users")
    block.get_by_test_id("request-export-format").select_option("curl")
    with page.expect_download() as download_info:
        block.get_by_test_id("request-export-save").click()
    script = Path(download_info.value.path()).read_text(encoding="utf-8")
    lines = script.split("\n")
    assert "# [1] users rm -rf ~ echo pwned" in lines
    assert not [line for line in lines if line.startswith(("rm ", "echo "))]
    assert [line for line in lines if line and not line.startswith("#")] == [
        "curl -H 'Authorization: Bearer {{token}}' --globoff 'https://api.example.test/v1/users/{{id}}?page={{page}}'",
    ]
    assert errors == []
    assert requests == [artifact.as_uri()]


# --- F09: the server information panel ------------------------------------------------------------


def _server_report(**changes: object) -> Report:
    report = _rich_report()
    report.seed_urls = ["https://a.example/"]
    report.server_info = panel_server_info(**changes)
    return report


def _open_server(page: Page) -> Locator:
    page.locator(".bi-nav[data-section='server']").click()
    panel = page.get_by_test_id("server-panel")
    expect(panel).to_be_visible()
    return panel


def _hosts(page: Page) -> list[str]:
    return page.locator("[data-testid='server-hosts'] .bi-server-origin").all_text_contents()


def test_server_panel_lists_hosts_and_filters_one_product(browser: Browser, tmp_path: Path) -> None:
    artifact = _write_dashboard(tmp_path / "server.html", _server_report())
    page = browser.new_page(viewport={"width": 1440, "height": 1000})
    errors, requests = _observe_page(page)
    page.goto(artifact.as_uri(), wait_until="load")
    badge = page.locator(".bi-nav[data-section='server'] .bi-nav-count")
    expect(badge).to_have_text("4")

    # The Overview names the seed's host, one product per layer, and leads to the panel.
    line = page.get_by_test_id("server-overview")
    expect(line).to_have_text("Serverhttps://a.exampleCloudflare ■■■■Strong evidence→nginx ■■■□High→Laravel ■■■□High+3 hosts")
    line.click()
    expect(page.locator(".bi-nav[data-section='server']")).to_have_attribute("aria-current", "page")
    panel = page.get_by_test_id("server-panel")
    expect(panel.get_by_test_id("server-status")).to_have_text(
        "Collected · 3 extra requests sent (icon, missing page) · Catalog 2026.12.0")
    assert panel.locator(".bi-kpi").all_text_contents() == [
        "Hosts with identified products4", "Identified products10", "Products with strong evidence1", "Hosts with conflicts1"]
    expect(panel.get_by_test_id("server-legend").locator("dt")).to_have_count(4)

    default = ["https://b.example:8443", "https://a.example", "https://c.example", "https://d.example", "http://e.example"]
    assert _hosts(page) == default
    table = panel.get_by_role("table", name="Server Info")
    assert table.get_by_role("columnheader").all_text_contents() == [
        "Host", "Edge", "Front", "Origin", "Application", "Evidence"]
    contradicted, first = table.locator("tbody tr").nth(0), table.locator("tbody tr").nth(1)
    expect(contradicted.locator("td").nth(3)).to_contain_text("Contradicted by behaviour")
    expect(first.locator("td").nth(3)).to_contain_text("nginx 1.21.1 or later")
    expect(first.locator("td").nth(4)).to_contain_text("PHP 8.2.1")
    expect(first.locator("td").nth(4)).to_contain_text("+1")
    expect(first.locator("td").nth(2)).to_contain_text("Not identified")
    expect(table.locator("tbody tr").nth(3).locator("td").nth(3)).to_contain_text("Hidden behind the CDN")

    # Every selected value must hold for one product: a low WAF next to a high server does not count.
    category, product, level = (panel.get_by_test_id(f"server-filter-{name}") for name in ("category", "product", "level"))
    category.select_option("waf")
    assert _hosts(page) == ["https://a.example", "https://c.example"]
    level.select_option("high")
    assert _hosts(page) == []
    expect(panel.get_by_test_id("server-count")).to_have_text("Showing 0 of 5 hosts")
    expect(panel).to_contain_text("No host matches the current search and filters.")
    for name in ("server-copy", "server-save-csv", "server-save-json"):
        expect(panel.get_by_test_id(name)).to_be_disabled()
    category.select_option("")
    level.select_option("")
    product.select_option("nginx")
    assert _hosts(page) == ["https://a.example", "https://c.example"]
    product.select_option("")
    conflicts = panel.get_by_test_id("server-filter-conflicts")
    conflicts.click()
    expect(conflicts).to_have_attribute("aria-pressed", "true")
    assert _hosts(page) == ["https://b.example:8443"]
    conflicts.click()
    panel.get_by_test_id("server-sort").select_option("host")
    assert _hosts(page) == ["http://e.example", "https://a.example", "https://b.example:8443", "https://c.example", "https://d.example"]

    # Typing in the search box stays on this view and keeps the filters; the counters do not move.
    category.select_option("web_server")
    page.get_by_test_id("global-search").fill("NGINX")
    expect(page.locator(".bi-nav[data-section='server']")).to_have_attribute("aria-current", "page")
    expect(panel.get_by_test_id("server-count")).to_have_text("Showing 2 of 5 hosts")
    expect(panel.get_by_test_id("server-filter-category")).to_have_value("web_server")
    assert panel.locator(".bi-kpi").first.text_content() == "Hosts with identified products4"
    category.select_option("")
    for query, expected in (("x-own-header", ["https://a.example"]), ("vendor 5", ["https://a.example"]),
                            ("http.header.tomcat", ["https://b.example:8443"]), ("nothing-like-this", [])):
        page.get_by_test_id("global-search").fill(query)
        expect(panel.get_by_test_id("server-count")).to_have_text(f"Showing {len(expected)} of 5 hosts")
        assert _hosts(page) == expected
    assert not errors and requests == [artifact.as_uri()]


def test_server_details_show_the_evidence_and_return_the_focus(browser: Browser, tmp_path: Path) -> None:
    report = _server_report()
    assert report.server_info is not None
    report.server_info.hosts[0].origin = "https://target.example:443"
    # A source map names the original file; the finding still belongs to the server of the script.
    mapped = next(finding for finding in report.findings if finding.value_type == "internal_domain")
    mapped.evidence.original_file_url, mapped.evidence.original_line = "webpack:///src/config.ts", 3
    artifact = _write_dashboard(tmp_path / "server-details.html", report)
    page = browser.new_page(viewport={"width": 1440, "height": 1000})
    errors, requests = _observe_page(page)
    page.goto(artifact.as_uri() + "#view=server", wait_until="load")
    panel = page.get_by_test_id("server-panel")
    expect(panel).to_be_visible()
    opener = panel.get_by_role("button", name="Open server details for https://target.example")
    expect(opener).to_have_text("View 12")
    opener.focus()
    page.keyboard.press("Enter")
    drawer = page.get_by_test_id("server-drawer")
    expect(drawer).to_have_attribute("role", "dialog")
    expect(page.get_by_role("dialog", name="https://target.example")).to_be_visible()
    expect(drawer.get_by_role("button", name="Close details")).to_be_focused()
    expect(drawer.get_by_test_id("server-path")).to_contain_text("EdgeCloudflare→FrontNot identified→Originnginx→ApplicationLaravel +2")
    card = drawer.locator("[data-product='nginx']")
    for text in ("Version 1.21.1 or later (behaviour)", "2 independent evidence families", "Web server · Vendor 1",
                 "Score 940 / 1000. An internal ranking value, not a probability."):
        expect(card).to_contain_text(text)
    evidence = card.locator(".bi-server-evidence")
    expect(evidence).to_have_count(5)
    expect(evidence.first).to_contain_text("Signature http.header.nginx-0 · weight 900")
    expect(evidence.nth(1)).to_contain_text("page, browser · HTTP 200 · seen 2 times")
    card.get_by_role("button", name="2 more evidence items").click()
    expect(evidence).to_have_count(7)
    expect(card.locator("h5")).to_be_focused()
    seen = drawer.get_by_test_id("server-observations")
    for text in ("200 × 3", "HTTP/1.1, HTTP/2", "192.0.2.1 (Cloudflare)", "Example CA", "SAN names (2)"):
        expect(seen).to_contain_text(text)
    expect(drawer).to_contain_text("x-own-header")
    expect(drawer.get_by_test_id("server-probes")).to_contain_text("missing page · 1 request · stopped · a CDN, a WAF or the server refused further probes")

    # A related finding replaces the details; closing it leads back to the button of the table.
    related = drawer.get_by_test_id("server-related").get_by_role("button")
    assert related.filter(has_text=mapped.title).count() == 1
    title = related.first.text_content()
    related.first.click()
    expect(page.get_by_test_id("server-drawer")).to_have_count(0)
    expect(page.get_by_role("dialog")).to_contain_text(str(title))
    page.keyboard.press("Escape")
    expect(page.get_by_role("dialog")).to_have_count(0)
    expect(opener).to_be_focused()

    # A click on the row opens the same details; a host without products explains itself.
    panel.locator("tbody tr").nth(4).locator("td").first.click()
    expect(drawer).to_contain_text("Nothing in the responses identifies this server.")
    expect(drawer.get_by_test_id("server-probes")).to_contain_text("No extra requests were sent to this host.")
    page.keyboard.press("Escape")
    expect(drawer).to_have_count(0)
    assert not errors and all(url.startswith(artifact.as_uri()) for url in requests)


def test_server_panel_follows_the_target_scope(browser: Browser, tmp_path: Path) -> None:
    report = _multi_target_report()
    domains = panel_domains(_MAIN)
    report.server_info = panel_server_info((_MAIN, _ADMIN), **domains)
    report.findings[-1].target_ids = []  # the scope list names "Unattributed" only when something is
    artifact = _write_dashboard(tmp_path / "server-scope.html", report)
    page = browser.new_page(viewport={"width": 1440, "height": 1000})
    errors, _ = _observe_page(page)
    page.goto(artifact.as_uri() + "#scope=all&view=server", wait_until="load")
    panel, badge = page.get_by_test_id("server-panel"), page.locator(".bi-nav[data-section='server'] .bi-nav-count")
    expect(badge).to_have_text("4")
    expect(panel.locator(".bi-target-chip").first).to_be_visible()
    expect(panel.get_by_test_id("server-domains")).to_contain_text("www.a.example")
    expect(panel.get_by_test_id("server-origins").locator("tbody tr")).to_have_count(2)
    panel.get_by_test_id("server-filter-product").select_option("tomcat")

    def scope(option: str) -> None:
        page.get_by_role("combobox", name="Scope").click()
        page.get_by_role("option", name=option).click()

    scope("Main app")
    expect(badge).to_have_text("1")
    assert _hosts(page) == ["https://a.example", "http://e.example"], "a product of another target is no longer selected"
    expect(panel.get_by_test_id("server-filter-product")).to_have_value("")
    expect(panel.get_by_test_id("server-status")).to_contain_text("3 extra requests sent")
    expect(panel.get_by_test_id("server-domains")).to_be_visible()
    expect(panel.get_by_test_id("server-origins").locator("tbody tr")).to_have_count(1)
    scope("Admin app")
    expect(badge).to_have_text("2")
    assert _hosts(page) == ["https://b.example:8443", "https://c.example"]
    expect(panel.get_by_test_id("server-status")).to_contain_text("No extra requests were sent")
    expect(panel.get_by_test_id("server-domains")).to_have_count(0)
    expect(panel.get_by_test_id("server-origins")).to_have_count(0)
    scope("Docs")
    expect(badge).to_have_text("0")
    expect(panel.get_by_test_id("server-notice")).to_have_text("Nothing identifies a server in this scope.")
    scope("Unattributed")
    assert _hosts(page) == ["https://d.example"]
    page.locator(".bi-nav[data-section='overview']").click()
    expect(page.get_by_test_id("server-overview")).to_contain_text("https://d.example")
    assert not errors


def test_server_panel_changes_every_text_with_the_language(browser: Browser, tmp_path: Path) -> None:
    domains = panel_domains()
    artifact = _write_dashboard(tmp_path / "server-ko.html", _server_report(state="partial", reason_code="evidence_limit", **domains))
    page = browser.new_page(viewport={"width": 1440, "height": 1000})
    errors, _ = _observe_page(page)
    page.goto(artifact.as_uri(), wait_until="load")
    panel = _open_server(page)
    for text in ("NXDOMAIN", "wildcard", "over the limit of 10", "old tag pct", "Service 9, and 2 more",
                 "A public list says that such a name can be claimed", "Not contacted. Only addresses written in the scope"):
        expect(panel).to_contain_text(text)
    panel.locator(".bi-server-open").nth(1).click()
    # Reads every text and label below `selector` that still has an English word of the catalog.
    leftovers = """selector => {
      const root = document.querySelector(selector), texts = [];
      root.querySelectorAll("*").forEach(node => {
        if (node.children.length === 0) { texts.push(node.textContent); }
        for (const name of ["aria-label", "title", "placeholder"]) { if (node.hasAttribute(name)) { texts.push(node.getAttribute(name)); } }
      });
      return texts.filter(text => !/[\uac00-\ud7a3]/.test(text) && /[a-z]{4,}/.test(text));
    }"""
    page.evaluate("BI.i18n.setLocale('ko')")
    expect(page.locator(".bi-nav[data-section='server']")).to_contain_text("서버 정보")
    expect(panel.get_by_test_id("server-notice")).to_have_text("일부만 수집했습니다: 증거 상한에 도달했습니다")
    data = {"nginx", "Cloudflare", "Laravel", "Livewire", "React", "Tomcat", "Microsoft", "Fastly", "CloudFront", "Vendor",
            "example", "header", "Service", "NoSuchBucket", "aws-s3", "DMARC", "Example CA"}
    for selector in ("[data-testid='server-panel']", "[data-testid='server-drawer']"):
        left = [text for text in page.evaluate(leftovers, selector) if not any(word in text for word in data)]
        assert left == [], selector
    assert not errors


def test_server_values_are_text_only_under_a_strict_policy(browser: Browser, tmp_path: Path) -> None:
    html = DashboardReporter().generate(_server_report(**panel_domains()))
    csp = (
        '<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; '
        "script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src data: blob:; connect-src 'none'; "
        "font-src 'none'; object-src 'none'; base-uri 'none'; form-action 'none'\">\n"
    )
    artifact = tmp_path / "server-hostile.html"
    artifact.write_text(html.replace("<head>\n", "<head>\n" + csp, 1), encoding="utf-8")
    page = browser.new_page(viewport={"width": 1440, "height": 1000})
    errors, requests = _observe_page(page)
    page.goto(artifact.as_uri(), wait_until="load")
    panel = _open_server(page)
    panel.get_by_role("button", name="Open server details for https://c.example").click()
    drawer = page.get_by_test_id("server-drawer")
    expect(drawer).to_contain_text(f"header:{HOSTILE}: {HOSTILE}")
    expect(drawer).to_contain_text("cut to 256 characters")
    expect(drawer).to_contain_text("x-{count}")
    copy = drawer.locator("[data-product='nginx'] button").first
    assert copy.get_attribute("aria-label") == f"Copy the value of header:{HOSTILE}"
    page.evaluate("BI.i18n.setLocale('ko')")
    expect(drawer).to_contain_text(f"{HOSTILE}: {HOSTILE}")
    assert drawer.locator("img").count() == 0 and page.locator("[data-testid='server-panel'] img").count() == 0
    assert page.evaluate("typeof window.pwned") == "undefined"
    assert drawer.locator("a").count() == 0, "an address a server sent is never a link"
    assert errors == [] and requests == [artifact.as_uri()]


def test_server_summary_and_files_hold_the_shown_hosts(browser: Browser, tmp_path: Path) -> None:
    report = _server_report(**panel_domains())
    assert report.server_info is not None
    report.server_info.hosts[1].products[1].name = "=cmd()"
    _, _, page, errors, _ = _request_page(browser, tmp_path, "server-export.html", report=report)
    panel = _open_server(page)
    panel.get_by_test_id("server-copy").click()
    copied = _clipboard_text(page, lambda text: text.startswith("https://")).splitlines()
    assert copied[1] == ("https://a.example | edge: Cloudflare (strong) | origin: nginx (high)"
                         " | app: Laravel (high), PHP (medium), Livewire (medium)")
    assert len(copied) == 5

    def save(kind: str) -> str:
        with page.expect_download() as download_info:
            panel.get_by_test_id(f"server-save-{kind}").click()
        assert download_info.value.suggested_filename == f"bundleinspector-server-info.{kind}"
        return Path(download_info.value.path()).read_bytes().decode("utf-8")

    text = save("csv")
    assert text.startswith("\ufeff")
    rows = list(csv.reader(io.StringIO(text[1:])))
    assert rows[0] == ["origin", "layer", "category", "product", "vendor", "level", "score_per_mille", "version",
                       "families", "notes", "evidence"]
    found = {(row[0], row[1], row[3]): row for row in rows[1:]}
    assert len(rows) == 12 and len(found) == 11
    nginx = found["https://a.example", "origin", "nginx"]
    assert nginx[7] == ">=1.21.1" and nginx[10].startswith("header:server=nginx/0 | header:server=nginx/1")
    assert ("https://b.example:8443", "origin", "'=cmd()") in found, "a spreadsheet must not run a product name"
    page.get_by_test_id("global-search").fill("laravel")
    expect(panel.get_by_test_id("server-count")).to_have_text("Showing 1 of 5 hosts")
    saved = json.loads(save("json"))
    assert [host["origin"] for host in saved["hosts"]] == ["https://a.example:443"] and len(saved["domains"]) == 1
    assert saved["catalog_version"] == "2026.12.0" and saved["counts"]["products"] == 11
    assert errors == []


@pytest.mark.parametrize(("case", "expected"), [
    ("absent", "This report has no server information."), ("local", "Local file analysis has no server responses."),
    ("not_collected", "Server information was not collected: turned off in the settings"),
    ("error", "Server information could not be shown."),
    ("nothing", "4 responses were checked, but nothing in them identifies the server."),
    ("partial", "Collected in part: the evidence limit was reached"),
    ("unanswered", "Collected in part: some extra requests got no answer"),
])
def test_server_panel_explains_missing_information(
    browser: Browser, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, case: str, expected: str,
) -> None:
    changes: dict[str, dict[str, object]] = {
        "not_collected": {"state": "not_collected", "reason_code": "disabled", "hosts": [], "counts": {}},
        "nothing": {"hosts": [], "counts": {"responses": 4}},
        "partial": {"state": "partial", "reason_code": "evidence_limit", "dropped": {"hosts": 3, "evidence": 12}},
        "unanswered": {"state": "partial", "reason_code": None}}
    report = _server_report(**changes.get(case, {}))
    if case in {"absent", "local"}:
        report.server_info = None
        report.config = {"mode": "local_analysis"} if case == "local" else {}
    if case == "error":
        # A section that cannot be built is the error state of this panel, not of the dashboard.
        monkeypatch.setattr(dashboard_viewmodel, "_build_server_info", lambda report, errors: {"state": "error"})
    artifact = _write_dashboard(tmp_path / "server-state.html", report)
    page = browser.new_page(viewport={"width": 1440, "height": 1000})
    errors, _ = _observe_page(page)
    page.goto(artifact.as_uri(), wait_until="load")
    panel, badge = _open_server(page), page.locator(".bi-nav[data-section='server'] .bi-nav-count")
    expect(panel.get_by_test_id("server-notice")).to_contain_text(expected)
    shown = case in {"partial", "unanswered"}
    expect(badge).to_have_count(1 if shown or case == "nothing" else 0)
    expect(panel.get_by_test_id("server-hosts")).to_have_count(1 if shown else 0)
    if case == "partial":
        expect(panel).to_contain_text("Left out because a limit was reached: hosts 3, evidence 12")
    page.locator(".bi-nav[data-section='overview']").click()
    expect(page.get_by_test_id("server-overview")).to_have_count(1 if shown else 0)
    assert not errors


@pytest.mark.parametrize("locale", ["en", "ko"])
def test_server_panel_fits_every_width_and_paper(browser: Browser, tmp_path: Path, locale: str) -> None:
    report = _server_report(**panel_domains())
    assert report.server_info is not None
    report.server_info.hosts[1].origin = "https://" + "long-name-" * 9 + "x.example:8443"
    artifact = _write_dashboard(tmp_path / "server-widths.html", report, locale=locale)
    page = browser.new_page(viewport={"width": 1440, "height": 1000})
    errors, _ = _observe_page(page)
    page.goto(artifact.as_uri() + "#view=server", wait_until="load")
    # Every box of the panel stays inside its container and no text is cut off.
    overflow = """root => [...document.querySelectorAll(root + " *")].filter(node => {
      const box = node.getBoundingClientRect(), outer = document.querySelector(root).getBoundingClientRect();
      if (!box.width || getComputedStyle(node).position === "absolute" || node.closest("thead")) { return false; }
      return box.right > outer.right + 1 || (node.matches("td,span,button") && node.scrollWidth > node.clientWidth + 1
        && getComputedStyle(node).display !== "inline");
    }).map(node => node.className + ": " + node.textContent.slice(0, 60))"""
    for width in (320, 390, 768, 821, 1024, 1100, 1101, 1440):
        page.set_viewport_size({"width": width, "height": 900})
        assert page.evaluate("document.documentElement.scrollWidth <= document.documentElement.clientWidth + 1"), width
        assert page.evaluate(overflow, "[data-testid='server-panel']") == [], width
        cards = page.locator(".bi-server-table tbody tr").first.evaluate("node => getComputedStyle(node).display")
        assert cards == ("block" if width <= 1100 else "table-row"), width
        page.locator(".bi-server-open").nth(1).click()
        assert page.evaluate(overflow, "[data-testid='server-drawer']") == [], width
        page.keyboard.press("Escape")

    # Paper: every host with its five best pieces of evidence, each with the name of its product.
    page.set_viewport_size({"width": 718, "height": 1000})
    page.emulate_media(media="print")
    page.evaluate("window.dispatchEvent(new Event('beforeprint'))")
    printed = page.locator(".bi-server-print")
    expect(printed).to_have_count(5)
    first = printed.nth(1)
    expect(first.locator(".bi-server-evidence")).to_have_count(5)
    assert all(first.locator(".bi-server-evidence-product").all_text_contents())
    assert first.locator("button").count() == 0
    expect(page.locator(".bi-server-controls")).to_be_hidden()
    assert page.locator(".bi-server-table tbody tr").first.evaluate("node => getComputedStyle(node).display") == "table-row"
    assert page.evaluate(overflow, "[data-testid='server-panel']") == []
    page.evaluate("window.dispatchEvent(new Event('afterprint'))")
    expect(printed).to_have_count(0)
    assert not errors


def test_server_panel_at_the_limits_stays_quick(browser: Browser, tmp_path: Path) -> None:
    report = _server_report()
    assert report.server_info is not None
    template = report.server_info.hosts[0]
    evidence = [template.evidence[0].model_copy(update={"id": f"e-{index:012x}"}) for index in range(128)]
    products = [template.products[0].model_copy(update={
        "product_id": f"product-{index}", "name": f"Product {index}", "evidence_ids": [item.id for item in evidence[index:index + 8]],
        "layer": ("edge", "front", "origin", "app")[index % 4]}) for index in range(48)]
    report.server_info.hosts = [template.model_copy(update={
        "origin": f"https://host-{index}.example:443", "host": f"host-{index}.example", "products": products, "evidence": evidence})
        for index in range(64)]
    artifact = _write_dashboard(tmp_path / "server-large.html", report)
    page = browser.new_page(viewport={"width": 1440, "height": 1000})
    page.goto(artifact.as_uri(), wait_until="load")
    timed = """action => { const start = performance.now(); action(); document.body.getBoundingClientRect(); return performance.now() - start; }"""
    opened = page.evaluate(f"({timed})(() => document.querySelector(\".bi-nav[data-section='server']\").click())")
    details = page.evaluate(f"({timed})(() => document.querySelector('.bi-server-open').click())")
    expect(page.get_by_test_id("server-count")).to_have_text("Showing 64 of 64 hosts")
    expect(page.get_by_test_id("server-drawer").locator("[data-product]")).to_have_count(48)
    # Measured at about 40 ms and 25 ms; the limits leave room for a loaded test machine.
    assert opened < 1500 and details < 1500, (opened, details)
    page.keyboard.press("Escape")
    assert page.locator("[data-testid='server-panel'] *").count() < 9000
