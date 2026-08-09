"""Literal query and fragment identity in unused route catalogs."""

from __future__ import annotations

import json

import pytest

from bundleInspector.config import Config
from bundleInspector.mcp_server.contract import AnalysisKind, FindingQuery
from bundleInspector.mcp_server.privileged import PrivilegedAnalysisProjector
from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.reporter.dashboard_reporter import DashboardReporter
from bundleInspector.reporter.public_view import PublicReportProjector
from bundleInspector.rules.base import AnalysisContext
from bundleInspector.rules.engine import RuleEngine
from bundleInspector.storage.models import Category, Finding, Report

_PROJECTION_KEY = b"q" * 32
_STRIPE_SECRET = "sk_live_0123456789abcdefghij0123"


def _analyze(source: str, *, file_url: str = "query-routes.js") -> list[Finding]:
    parsed = parse_js(source)
    assert parsed.success
    assert not parsed.partial
    assert parsed.ast is not None
    ir = build_ir(parsed.ast, file_url, "query-route-hash")
    engine = RuleEngine(Config().rules)
    engine.register_defaults()
    return engine.analyze(
        ir,
        AnalysisContext(
            file_url=file_url,
            file_hash="query-route-hash",
            source_content=source,
        ),
    )


def _routes(findings: list[Finding]) -> set[str]:
    return {finding.extracted_value for finding in findings if finding.value_type == "client_route"}


@pytest.mark.parametrize(
    ("source", "file_url"),
    (
        (
            """
            enum Pages {
                Admin = "/admin?tab=users",
                Settings = "/settings?tab=profile#details",
            }
            """,
            "query-routes.ts",
        ),
        (
            """
            var Pages;
            (function(Pages) {
                Pages["Admin"] = "/admin?tab=users";
                Pages["Settings"] = "/settings?tab=profile#details";
            })(Pages || (Pages = {}));
            """,
            "query-routes.js",
        ),
        (
            """
            const ROUTES = {
                Admin: "/admin?tab=users",
                Settings: "/settings?tab=profile#details",
            };
            """,
            "query-routes.js",
        ),
    ),
    ids=("typescript-enum", "tsc-enum", "static-object"),
)
def test_unused_route_catalogs_preserve_literal_query_and_fragment_identity(
    source: str,
    file_url: str,
) -> None:
    assert _routes(_analyze(source, file_url=file_url)) == {
        "/admin?tab=users",
        "/settings?tab=profile#details",
    }


@pytest.mark.parametrize(
    "value",
    (
        "?tab=users",
        "tab=users",
        "https://example.test/admin?tab=users",
        "//example.test/admin?tab=users",
        "/assets/app.js?v=1",
        "/sprites.svg#icon",
        "/app.js?v=1#chunk",
        "/admin ?tab=users",
        "/admin?\tmode=full",
        "application/json?profile=admin",
        "#fff",
        "rgb(0, 0, 0)",
    ),
)
def test_query_lookalikes_and_asset_variants_remain_non_routes(value: str) -> None:
    source = f"const ROUTES={{First:{json.dumps(value)},Second:{json.dumps(value)}}};"

    assert _routes(_analyze(source)) == set()


def test_hash_and_query_route_controls_remain_supported() -> None:
    findings = _analyze(
        """
        const ROUTES = {
            Hash: "#/hash-route",
            Fragment: "/admin#panel",
            QueryFragment: "/admin?tab=users#panel",
            Redirect: "/login?redirect=https://example.test/after",
        };
        """
    )

    assert _routes(findings) == {
        "#/hash-route",
        "/admin#panel",
        "/admin?tab=users#panel",
        "/login?redirect=https://example.test/after",
    }


def test_credential_query_route_retains_secret_and_all_projections_mask_value() -> None:
    findings = _analyze(
        f"""
        const ROUTES = {{
            Callback: "/oauth/callback?client_secret={_STRIPE_SECRET}",
            Complete: "/oauth/complete",
        }};
        """
    )
    raw_route = f"/oauth/callback?client_secret={_STRIPE_SECRET}"

    assert raw_route in _routes(findings)
    assert any(
        finding.category is Category.SECRET and finding.extracted_value == _STRIPE_SECRET
        for finding in findings
    )

    report = Report(
        id="query-route-report",
        job_id="query-route-job",
        findings=findings,
    )
    report.compute_summary()
    public_payload = (
        PublicReportProjector(_PROJECTION_KEY)
        .project(
            report,
            limit=100,
        )
        .model_dump_json()
    )
    privileged_payload = (
        PrivilegedAnalysisProjector(_PROJECTION_KEY)
        .query_findings(
            report,
            analysis_kind=AnalysisKind.LOCAL,
            raw_analysis_key=report.id,
            principal_id="principal",
            query=FindingQuery(),
            limit=100,
        )
        .model_dump_json()
    )
    dashboard_payload = DashboardReporter().generate(report)

    for payload in (dashboard_payload, public_payload, privileged_payload):
        assert _STRIPE_SECRET not in payload
        assert "/oauth/callback?client_secret=" in payload
