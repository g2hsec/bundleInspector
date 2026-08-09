"""Cross-reporter contracts for static client-route inventory findings."""

from __future__ import annotations

import json
import os
from pathlib import Path

import pytest
from playwright.sync_api import Browser, expect, sync_playwright

from bundleInspector.reporter.dashboard_reporter import DashboardReporter
from bundleInspector.reporter.dashboard_viewmodel import build_view_model
from bundleInspector.reporter.public_view import (
    PUBLIC_PROJECTION_SCHEMA_VERSION,
    PublicReportProjector,
)
from bundleInspector.reporter.sarif_reporter import SARIFReporter
from bundleInspector.reporter.wordlist_reporter import WordlistReporter
from bundleInspector.storage.models import (
    AnalysisCompleteness,
    Category,
    CompletenessIssue,
    CompletenessStatus,
    Confidence,
    Evidence,
    Finding,
    Report,
    Severity,
)


def _endpoint_finding(
    title: str,
    *,
    value: str,
    value_type: str,
    rule_id: str,
    snippet: str,
    category: Category = Category.ENDPOINT,
    metadata: dict[str, object] | None = None,
) -> Finding:
    return Finding(
        rule_id=rule_id,
        category=category,
        severity=Severity.MEDIUM,
        confidence=Confidence.HIGH,
        title=title,
        extracted_value=value,
        value_type=value_type,
        evidence=Evidence(
            file_url="file:///bundle.js",
            file_hash=f"hash-{title}",
            line=1,
            column=0,
            snippet=snippet,
        ),
        metadata=metadata or {},
    )


def _route_inventory_report() -> Report:
    return Report(
        id="route-report",
        job_id="route-job",
        findings=[
            _endpoint_finding(
                "Hash route",
                value="#/admin",
                value_type="client_route",
                rule_id="route-detector",
                snippet='const ROUTES = { Admin: "#/admin" };',
                metadata={
                    "kind": "static_catalog",
                    "declaration_name": "ROUTES",
                    "member_name": "Admin",
                    "raw_path": "#/admin",
                },
            ),
            _endpoint_finding(
                "Query route",
                value="/settings?tab=profile",
                value_type="client_route",
                rule_id="route-detector",
                snippet='const ROUTES = { Settings: "/settings?tab=profile" };',
                metadata={
                    "kind": "static_catalog",
                    "declaration_name": "ROUTES",
                    "member_name": "Settings",
                    "raw_path": "/settings?tab=profile",
                },
            ),
            _endpoint_finding(
                "HTTP endpoint control",
                value="/api/users?teamId=1#result",
                value_type="api_endpoint",
                rule_id="endpoint-detector",
                snippet='fetch("/api/users?teamId=1", { body: { userId: 1 } });',
            ),
        ],
    )


def _dashboard_selection_report() -> Report:
    return Report(
        findings=[
            _endpoint_finding(
                "Client route with normalized API path",
                value="/api/users/{id}",
                value_type="client_route",
                rule_id="route-detector",
                snippet='const ROUTES = { User: "/api/users/{id}" };',
            ),
            _endpoint_finding(
                "Concrete HTTP user endpoint",
                value="/api/users/42",
                value_type="api_endpoint",
                rule_id="endpoint-detector",
                snippet='fetch("/api/users/42");',
            ),
            _endpoint_finding(
                "Longer HTTP collision",
                value="/api/users/42/audit",
                value_type="api_endpoint",
                rule_id="endpoint-detector",
                snippet='fetch("/api/users/42/audit");',
            ),
        ]
    )


def _dynamic_route_mutation_report() -> Report:
    return Report(
        id="route-dynamic-report",
        job_id="route-dynamic-job",
        completeness=AnalysisCompleteness(
            status=CompletenessStatus.PARTIAL,
            issues=[
                CompletenessIssue(
                    code="rule_analysis_incomplete",
                    stage="analyze",
                    message="Route catalog final state is incomplete",
                    retryable=False,
                    affected_count=1,
                    details={
                        "component": "route_detector",
                        "reason": "route_catalog_dynamic_mutation",
                        "partial_results": True,
                        "declaration_name": "PRIVATE_ADMIN_ROUTES",
                        "mutation_kind": "computed_member",
                        "line": 41,
                    },
                )
            ],
        ),
    )


def test_wordlists_retain_route_identity_without_catalog_keys_as_parameters() -> None:
    report = _route_inventory_report()

    endpoints = set(WordlistReporter(mode="endpoints").generate(report).splitlines())
    params = set(WordlistReporter(mode="params").generate(report).splitlines())

    assert "#/admin" in endpoints
    assert "/settings?tab=profile" in endpoints
    assert {"tab", "teamId", "userId"} <= params
    assert {"Admin", "Settings", "ROUTES"}.isdisjoint(params)


def test_wordlists_keep_ordinary_http_query_and_body_parameters() -> None:
    params = set(
        WordlistReporter(mode="params")
        .generate(_route_inventory_report())
        .splitlines()
    )

    assert {"teamId", "userId"} <= params


def test_route_identity_change_requires_public_projection_v4() -> None:
    page = PublicReportProjector(b"k" * 32).project(
        _route_inventory_report(),
        limit=100,
    )

    assert PUBLIC_PROJECTION_SCHEMA_VERSION == 4
    assert page.schema_version == 4


def test_public_projection_preserves_route_identity_but_not_http_query_values() -> None:
    page = PublicReportProjector(b"k" * 32).project(
        _route_inventory_report(),
        limit=100,
    )
    by_title = {finding.title: finding for finding in page.findings}

    assert by_title["Hash route"].masked_value == "#/admin"
    assert by_title["Query route"].masked_value == "/settings?tab=profile"
    assert by_title["HTTP endpoint control"].masked_value == "/api/users"


def test_public_projection_still_removes_http_query_and_fragment() -> None:
    page = PublicReportProjector(b"k" * 32).project(
        _route_inventory_report(),
        limit=100,
    )
    by_title = {finding.title: finding for finding in page.findings}

    assert by_title["HTTP endpoint control"].masked_value == "/api/users"


def test_public_projection_preserves_dynamic_route_loss_without_private_details() -> None:
    page = PublicReportProjector(b"k" * 32).project(
        _dynamic_route_mutation_report(),
        limit=100,
    )
    issue = page.completeness.issues[0]
    payload = issue.model_dump_json()

    assert issue.code == "route_catalog_dynamic_mutation"
    assert issue.details == {"partial_results": True}
    assert "PRIVATE_ADMIN_ROUTES" not in payload
    assert "computed_member" not in payload
    assert '"line"' not in payload


@pytest.mark.parametrize(
    ("rule_id", "value_type"),
    (
        ("route-detector", "client_route"),
        ("chunk-analyzer", "chunk_route"),
    ),
)
def test_builtin_route_producers_use_the_stable_route_inventory_sarif_rule(
    rule_id: str,
    value_type: str,
) -> None:
    finding = _endpoint_finding(
        "Route inventory",
        value="/admin",
        value_type=value_type,
        rule_id=rule_id,
        snippet='const route = "/admin";',
    )

    run = json.loads(SARIFReporter(mask_secrets=False).generate(Report(findings=[finding])))[
        "runs"
    ][0]

    assert [result["ruleId"] for result in run["results"]] == ["JSFINDER009"]
    assert not any(
        rule["id"].startswith("BUNDLEINSPECTOR-")
        for rule in run["tool"]["driver"]["rules"]
    )
    route_rule = next(
        rule for rule in run["tool"]["driver"]["rules"] if rule["id"] == "JSFINDER009"
    )
    assert route_rule["name"] == "ClientRouteInventory"
    assert route_rule["properties"]["tags"] == ["route", "client-inventory"]


@pytest.mark.parametrize(
    ("rule_id", "category", "value_type", "expected_rule_id"),
    (
        (
            "runtime_observed_endpoint",
            Category.ENDPOINT,
            "api_endpoint",
            "JSFINDER002",
        ),
        (
            "taint-flow-detector",
            Category.SINK,
            "taint_flow",
            "JSFINDER006",
        ),
    ),
)
def test_internal_producers_use_existing_builtin_sarif_rules(
    rule_id: str,
    category: Category,
    value_type: str,
    expected_rule_id: str,
) -> None:
    finding = _endpoint_finding(
        "Internal producer",
        value="/api/internal",
        value_type=value_type,
        rule_id=rule_id,
        snippet='const value = "/api/internal";',
        category=category,
    )

    run = json.loads(
        SARIFReporter(mask_secrets=False).generate(Report(findings=[finding]))
    )["runs"][0]

    assert [result["ruleId"] for result in run["results"]] == [expected_rule_id]
    assert not any(
        rule["id"].startswith("BUNDLEINSPECTOR-")
        for rule in run["tool"]["driver"]["rules"]
    )


def test_custom_sarif_rule_keeps_its_distinct_dynamic_identity() -> None:
    finding = _endpoint_finding(
        "Custom route-like result",
        value="/custom",
        value_type="custom_endpoint",
        rule_id="user-route-audit",
        snippet='const route = "/custom";',
    )

    run = json.loads(SARIFReporter(mask_secrets=False).generate(Report(findings=[finding])))[
        "runs"
    ][0]
    dynamic_rule = next(
        rule
        for rule in run["tool"]["driver"]["rules"]
        if rule["id"] == "BUNDLEINSPECTOR-USER-ROUTE-AUDIT"
    )

    assert [result["ruleId"] for result in run["results"]] == [
        "BUNDLEINSPECTOR-USER-ROUTE-AUDIT"
    ]
    assert dynamic_rule["properties"]["tags"] == ["custom-rule", "endpoint"]


def test_dashboard_api_leaf_carries_only_exact_http_finding_indexes() -> None:
    model = build_view_model(_dashboard_selection_report())
    user_route = model["api_map"]["(relative)"]["routes"]["api"]["children"]["users"][
        "children"
    ]["{id}"]

    assert user_route["finding_indexes"] == [1]


def test_dashboard_route_catalog_retains_identity_and_stays_out_of_api_map() -> None:
    model = build_view_model(_route_inventory_report())

    assert [
        (route["path"], route["raw_path"], route["finding_index"])
        for route in model["catalogs"]["routes"]
    ] == [
        ("#/admin", "#/admin", 0),
        ("/settings?tab=profile", "/settings?tab=profile", 1),
    ]
    assert model["api_map"]["(relative)"]["total_endpoints"] == 1


@pytest.fixture
def browser() -> Browser:
    with sync_playwright() as playwright:
        instance = playwright.chromium.launch(headless=True)
        yield instance
        instance.close()


@pytest.mark.skipif(
    os.environ.get("BUNDLEINSPECTOR_DASHBOARD_BROWSER") != "1",
    reason="the dedicated dashboard-browser lane installs Chromium and enables this test",
)
def test_dashboard_api_tree_opens_the_exact_http_finding(
    browser: Browser,
    tmp_path: Path,
) -> None:
    artifact = tmp_path / "route-selection-dashboard.html"
    artifact.write_text(
        DashboardReporter(mask_secrets=False).generate(_dashboard_selection_report()),
        encoding="utf-8",
    )
    page = browser.new_page(viewport={"width": 1280, "height": 900})
    errors: list[str] = []
    requests: list[str] = []
    page.on(
        "console",
        lambda message: errors.append(message.text) if message.type == "error" else None,
    )
    page.on("pageerror", lambda error: errors.append(str(error)))
    page.on("request", lambda request: requests.append(request.url))

    page.goto(artifact.as_uri(), wait_until="load")
    page.get_by_role("button", name="Attack Surface", exact=True).click()
    page.get_by_role("button", name="Open endpoint /api/users/{id}", exact=True).click()

    dialog = page.get_by_role("dialog")
    expect(dialog).to_be_visible()
    expect(dialog.get_by_text("Concrete HTTP user endpoint", exact=True)).to_have_count(1)
    expect(
        dialog.get_by_text("Client route with normalized API path", exact=True)
    ).to_have_count(0)
    assert errors == []
    assert requests == [artifact.as_uri()]
    page.close()
