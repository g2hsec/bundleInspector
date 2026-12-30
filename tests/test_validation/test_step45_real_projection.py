"""Real detector-to-dashboard/MCP certification for Step-45 semantics."""

from __future__ import annotations

import base64
import hashlib
import json

from bundleInspector.config import Config
from bundleInspector.core.download_surface import annotate_download_surfaces
from bundleInspector.core.finding_semantics import (
    is_route_inventory_finding,
    replayable_http_request_contract,
)
from bundleInspector.core.orchestrator import Orchestrator
from bundleInspector.mcp_server.privileged import PrivilegedAnalysisProjector
from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.reporter.chain_view import build_chains
from bundleInspector.reporter.dashboard_viewmodel import build_view_model
from bundleInspector.reporter.public_view import PublicReportProjector
from bundleInspector.reporter.redaction import sanitize_report_copy
from bundleInspector.rules.base import AnalysisContext
from bundleInspector.rules.engine import RuleEngine
from bundleInspector.storage.models import Category, JSAsset, Report

_ENDPOINT = "/api/projection/encoded"
_ENCODED_ENDPOINT = base64.b64encode(_ENDPOINT.encode("ascii")).decode("ascii")
_AWS = "AKIAABCDEFGHIJKLMNOP"
_ROUTE_AWS = "AKIAQRSTUVWXYZABCDEF"
_GITHUB = "ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghij"
_DECODED_CREDENTIAL = f"{_AWS}:{_GITHUB}"
_ENCODED_CREDENTIAL = base64.b64encode(_DECODED_CREDENTIAL.encode("latin-1")).decode("ascii")
_ROUTES = {
    "/projection/routes/admin",
    "/projection/routes/settings",
    f"/projection/routes/callback?access_token={_ROUTE_AWS}",
}
_PLAIN_ROUTES = {
    "/projection/routes/admin",
    "/projection/routes/settings",
}
_CREDENTIAL_ROUTE_PREFIX = "/projection/routes/callback"
_CREDENTIAL_QUERY_KEY = "?access_token="
_FLAG_KEY = "U3RlcDQ1UHJvamVjdGlvbkZsYWdLZXk"
_KEY = b"step45-real-projection-key-material"
_GENERIC_QUERY_TOKEN = "QWxwaGE5eFZhcmlhbnQ3S2V5MjlQ"
_GENERIC_QUERY_DECODED = f"/api/projection/export?access_token={_GENERIC_QUERY_TOKEN}"
_GENERIC_QUERY_ENCODED = base64.b64encode(_GENERIC_QUERY_DECODED.encode("ascii")).decode("ascii")


def _actual_report(*, capture_decoder: bool = True) -> Report:
    source = "\n".join(
        (
            "const decode=atob;" if capture_decoder else "",
            (
                "enum Pages {"
                'Admin="/projection/routes/admin",'
                'Settings="/projection/routes/settings",'
                f'Credential="/projection/routes/callback?access_token={_ROUTE_AWS}"'
                "}"
            ),
            f'const encodedEndpoints={{export:"{_ENCODED_ENDPOINT}"}};',
            'fetch(atob(encodedEndpoints.export),{method:"GET"});',
            'import * as LDClient from "launchdarkly-js-client-sdk";',
            'const projectionFlags=LDClient.initialize("synthetic-step45-client-id");',
            f'projectionFlags.variation("{_FLAG_KEY}",false);',
            f'const providerCredential={"decode" if capture_decoder else "atob"}("{_ENCODED_CREDENTIAL}");',
            "function renderProjection(){target.innerHTML=location.hash;}",
        )
    )
    content = source.encode("utf-8")
    file_hash = hashlib.sha256(content).hexdigest()
    file_url = "https://projection.example.test/app.ts"
    parsed = parse_js(source, language_hint="typescript")
    assert parsed.success
    assert not parsed.partial
    assert parsed.ast is not None
    ir = build_ir(parsed.ast, file_url, file_hash)
    engine = RuleEngine(Config().rules)
    engine.register_defaults()
    findings = engine.analyze(
        ir,
        AnalysisContext(
            file_url=file_url,
            file_hash=file_hash,
            source_content=source,
        ),
    )
    report = Report(
        id="step45-real-projection-report",
        job_id="step45-real-projection-job",
        seed_urls=["https://projection.example.test"],
        findings=findings,
        assets=[
            JSAsset(
                url=file_url,
                content_hash=file_hash,
                normalized_hash=file_hash,
                size=len(content),
                content=content,
                parse_success=True,
                parser_used=parsed.parser_used,
            )
        ],
    )
    report.compute_summary()
    return report


def _actual_dynamic_route_report() -> Report:
    source = "\n".join(
        (
            (
                "var AppNavigation;(function(AppNavigation){"
                'AppNavigation["Admin"]="/projection/dynamic/admin-v1";'
                'AppNavigation["Settings"]="/projection/dynamic/settings";'
                "})(AppNavigation||(AppNavigation={}));"
            ),
            'AppNavigation[dynamicRouteMember]="/projection/dynamic/admin-v2";',
        )
    )
    content = source.encode("utf-8")
    file_hash = hashlib.sha256(content).hexdigest()
    file_url = "https://projection.example.test/dynamic.js"
    parsed = parse_js(source, language_hint="javascript")
    assert parsed.success
    assert not parsed.partial
    assert parsed.ast is not None
    ir = build_ir(parsed.ast, file_url, file_hash)
    engine = RuleEngine(Config().rules)
    engine.register_defaults()
    context = AnalysisContext(
        file_url=file_url,
        file_hash=file_hash,
        source_content=source,
    )
    findings = engine.analyze(ir, context)
    orchestrator = Orchestrator(Config())
    orchestrator._promote_analysis_events(context.metadata.get("analysis_incomplete", []))
    report = Report(
        id="step45-real-dynamic-report",
        job_id="step45-real-dynamic-job",
        seed_urls=["https://projection.example.test"],
        findings=findings,
        assets=[
            JSAsset(
                url=file_url,
                content_hash=file_hash,
                normalized_hash=file_hash,
                size=len(content),
                content=content,
                parse_success=True,
                parser_used=parsed.parser_used,
            )
        ],
        completeness=orchestrator._build_completeness(),
    )
    report.compute_summary()
    return report


def _actual_generic_credential_report() -> Report:
    source = (
        f'const decode=atob.bind(null);fetch(decode("{_GENERIC_QUERY_ENCODED}"),{{method:"GET"}});'
    )
    content = source.encode("utf-8")
    file_hash = hashlib.sha256(content).hexdigest()
    file_url = "https://projection.example.test/generic-credential.js"
    parsed = parse_js(source, language_hint="javascript")
    assert parsed.success
    assert not parsed.partial
    assert parsed.ast is not None
    ir = build_ir(parsed.ast, file_url, file_hash)
    engine = RuleEngine(Config().rules)
    engine.register_defaults()
    findings = engine.analyze(
        ir,
        AnalysisContext(
            file_url=file_url,
            file_hash=file_hash,
            source_content=source,
        ),
    )
    report = Report(
        id="step45-generic-credential-report",
        job_id="step45-generic-credential-job",
        seed_urls=["https://projection.example.test"],
        findings=findings,
        assets=[
            JSAsset(
                url=file_url,
                content_hash=file_hash,
                normalized_hash=file_hash,
                size=len(content),
                content=content,
                parse_success=True,
                parser_used=parsed.parser_used,
            )
        ],
    )
    report.compute_summary()
    return report


def test_opaque_sdk_call_cannot_authorize_later_global_credential_decode() -> None:
    report = _actual_report(capture_decoder=False)
    providers = [finding for finding in report.findings
                 if finding.value_type in {"aws_access_key", "github_pat"}]
    assert [finding.extracted_value for finding in providers
            if "static-transform-authority-assumed" not in finding.tags] == [_ROUTE_AWS]
    # SEC-06 (00_WORKPLAN 2.1 P3): the opaque SDK call is external code. It cannot authorize a
    # qualified decode, but the direct-literal provider credentials are reported under the explicit
    # decoder assumption (never HIGH), with the encoded literal as their only subject.
    assumed = [finding for finding in providers if "static-transform-authority-assumed" in finding.tags]
    assert sorted(finding.value_type for finding in assumed) == ["aws_access_key", "github_pat"]
    assert all(finding.extracted_value == _ENCODED_CREDENTIAL
               and finding.confidence.value != "high"
               and finding.metadata["static_transform_authority"] == "assumed"
               for finding in assumed)


def test_actual_rule_engine_semantics_survive_safe_dashboard_and_privileged_projection() -> None:
    report = _actual_report()
    routes = [finding for finding in report.findings if is_route_inventory_finding(finding)]
    endpoint = next(
        finding
        for finding in report.findings
        if finding.value_type == "api_endpoint" and finding.extracted_value == _ENDPOINT
    )
    provider_secrets = [
        finding
        for finding in report.findings
        if finding.category is Category.SECRET
        and finding.value_type in {"aws_access_key", "github_pat"}
    ]
    flag = next(
        finding
        for finding in report.findings
        if finding.category is Category.FLAG
        and finding.value_type == "flag_sdk"
        and finding.extracted_value == _FLAG_KEY
    )

    assert {finding.extracted_value for finding in routes} == _ROUTES
    assert len(provider_secrets) == 3
    assert {(finding.value_type, finding.extracted_value) for finding in provider_secrets} == {
        ("aws_access_key", _ENCODED_CREDENTIAL),
        ("aws_access_key", _ROUTE_AWS),
        ("github_pat", _ENCODED_CREDENTIAL),
    }
    assert any(
        finding.value_type == "aws_access_key" and finding.extracted_value == _ROUTE_AWS
        for finding in provider_secrets
    )
    assert not any(
        finding.category is Category.FLAG
        and finding.value_type == "config_endpoint"
        and finding.extracted_value in _ROUTES
        for finding in report.findings
    )
    assert not any(
        finding.category is Category.SECRET
        and finding.value_type == "potential_secret"
        and finding.extracted_value in {_ENCODED_ENDPOINT, _FLAG_KEY}
        for finding in report.findings
    )
    assert replayable_http_request_contract(endpoint) is not None
    assert all(replayable_http_request_contract(route) is None for route in routes)

    assert annotate_download_surfaces(report) == 0
    chains = build_chains(report)
    confirmed = next(chain for chain in chains if chain["kind"] == "confirmed")
    assert confirmed["endpoints"] == [_ENDPOINT]
    assert not (_ROUTES & set(confirmed["endpoints"]))

    committed = sanitize_report_copy(
        report,
        visible_chars=0,
        honor_existing_mask=False,
    )
    dashboard = build_view_model(committed)
    dashboard_route_paths = {item["path"] for item in dashboard["catalogs"]["routes"]}
    dashboard_endpoint_values = {item["value"] for item in dashboard["catalogs"]["endpoints"]}
    committed_endpoint_index = next(
        index
        for index, finding in enumerate(committed.findings)
        if finding.value_type == "api_endpoint" and finding.extracted_value == _ENDPOINT
    )
    api_domain = dashboard["api_map"]["(relative)"]
    api_leaf = api_domain["routes"]["api"]["children"]["projection"]["children"]["encoded"]
    api_map_blob = json.dumps(dashboard["api_map"], allow_nan=False, sort_keys=True)

    assert _PLAIN_ROUTES <= dashboard_route_paths
    assert len(dashboard_route_paths) == len(_ROUTES)
    dashboard_credential_routes = {
        path for path in dashboard_route_paths if path.startswith(_CREDENTIAL_ROUTE_PREFIX)
    }
    assert len(dashboard_credential_routes) == 1
    dashboard_credential_route = next(iter(dashboard_credential_routes))
    assert _CREDENTIAL_QUERY_KEY in dashboard_credential_route
    assert _ROUTE_AWS in dashboard_credential_route
    assert _ENDPOINT in dashboard_endpoint_values
    assert any(
        item["value_type"] == "flag_sdk" and item["value"] == _FLAG_KEY
        for item in dashboard["infrastructure"]["config"]
    )
    assert not any(
        value.startswith(_CREDENTIAL_ROUTE_PREFIX) for value in dashboard_endpoint_values
    )
    assert api_domain["total_endpoints"] == 1
    assert api_leaf["finding_indexes"] == [committed_endpoint_index]
    assert api_leaf["methods"] == ["GET"]
    assert all(route not in api_map_blob for route in _ROUTES)
    assert _CREDENTIAL_ROUTE_PREFIX not in api_map_blob
    for route_item in dashboard["catalogs"]["routes"]:
        fragment = dashboard["fragments"][str(route_item["finding_index"])]
        assert fragment.get("request") is None
        assert fragment.get("download") is None

    projector = PrivilegedAnalysisProjector(_KEY)
    replacements = projector.replacements(report)
    route_summaries = [
        projector.project_finding_summary(
            report,
            route,
            replacements,
            scope=report.id,
        )
        for route in routes
    ]
    endpoint_summary = projector.project_finding_summary(
        report,
        endpoint,
        replacements,
        scope=report.id,
    )
    flag_summary = projector.project_finding_summary(
        report,
        flag,
        replacements,
        scope=report.id,
    )
    endpoint_contract = projector.request_contract(
        report,
        endpoint,
        raw_analysis_key=report.id,
    )

    privileged_route_paths = {
        summary.route_inventory.path
        for summary in route_summaries
        if summary.route_inventory is not None
    }
    assert _PLAIN_ROUTES <= privileged_route_paths
    assert len(privileged_route_paths) == len(_ROUTES)
    privileged_credential_routes = {
        path for path in privileged_route_paths if path.startswith(_CREDENTIAL_ROUTE_PREFIX)
    }
    assert len(privileged_credential_routes) == 1
    privileged_credential_route = next(iter(privileged_credential_routes))
    assert _CREDENTIAL_QUERY_KEY in privileged_credential_route
    assert _ROUTE_AWS in privileged_credential_route
    assert all(
        projector.request_contract(
            report,
            route,
            raw_analysis_key=report.id,
        )
        is None
        for route in routes
    )
    assert endpoint_summary.route_inventory is None
    assert flag_summary.category == "flag"
    assert flag_summary.value_type == "flag_sdk"
    assert flag_summary.route_inventory is None
    assert endpoint_contract is not None
    assert endpoint_contract.url_template == _ENDPOINT

    public = PublicReportProjector(_KEY).project(report)
    public_route_values = {
        finding.masked_value for finding in public.findings if finding.value_type == "client_route"
    }
    public_flag = next(
        finding
        for finding in public.findings
        if finding.category == "flag" and finding.value_type == "flag_sdk"
    )
    assert public_flag.masked_value == _FLAG_KEY
    assert _PLAIN_ROUTES <= public_route_values
    assert len(public_route_values) == len(_ROUTES)
    public_credential_routes = {
        value for value in public_route_values if value.startswith(_CREDENTIAL_ROUTE_PREFIX)
    }
    assert len(public_credential_routes) == 1
    public_credential_route = next(iter(public_credential_routes))
    assert _CREDENTIAL_QUERY_KEY in public_credential_route
    assert _ROUTE_AWS in public_credential_route
    privileged_blob = json.dumps(
        {
            "routes": [summary.model_dump(mode="json") for summary in route_summaries],
            "endpoint": endpoint_summary.model_dump(mode="json"),
            "flag": flag_summary.model_dump(mode="json"),
            "contract": endpoint_contract.model_dump(mode="json"),
            "secrets": [
                projector.project_finding_summary(
                    report, finding, replacements, scope=report.id,
                ).model_dump(mode="json")
                for finding in provider_secrets
            ],
        },
        allow_nan=False,
        sort_keys=True,
    )
    committed_blob = committed.model_dump_json()
    projection_blobs = (
        json.dumps(dashboard, allow_nan=False, sort_keys=True),
        public.model_dump_json(),
        privileged_blob,
    )
    all_blobs = (committed_blob, *projection_blobs)
    original_material = (_ROUTE_AWS, _ENCODED_CREDENTIAL)
    # Storage retains source provenance; external DTOs still select only declared fields.
    retained_storage_provenance = (
        "decoded_match_sha256",
        "decoded_value_sha256",
        "decoded_value_length",
        "source_start",
        "source_end",
        "static_transform",
    )
    ephemeral_storage_fields = (
        "semantic_evidence",
        "subject_digest",
        "producer_range",
        "consumer_range",
    )
    forbidden_projection_fields = (
        "decoded_match_sha256",
        "decoded_value_sha256",
        "decoded_value_length",
        "semantic_evidence",
        "subject_digest",
        "producer_range",
        "consumer_range",
        "source_start",
        "source_end",
        "static_transform",
        "transform_recipe",
        "reconstruction_recipe",
    )
    for blob in all_blobs:
        assert all(material in blob for material in original_material)
    assert all(field in committed_blob for field in retained_storage_provenance)
    assert all(field not in committed_blob for field in ephemeral_storage_fields)
    for blob in projection_blobs:
        assert all(field not in blob for field in forbidden_projection_fields)


def test_actual_generic_atob_credential_is_original_in_every_projection() -> None:
    report = _actual_generic_credential_report()
    endpoint = [finding for finding in report.findings if finding.value_type == "api_endpoint"]
    secrets = [finding for finding in report.findings if finding.category is Category.SECRET]

    assert [finding.extracted_value for finding in endpoint] == [_GENERIC_QUERY_DECODED]
    assert len(secrets) == 1
    transformed = secrets[0]
    assert transformed.value_type == "potential_secret"
    assert transformed.extracted_value == _GENERIC_QUERY_ENCODED
    assert transformed.metadata.get("static_transform") == "atob"

    committed = sanitize_report_copy(
        report,
        visible_chars=0,
        honor_existing_mask=False,
    )
    dashboard_blob = json.dumps(
        build_view_model(committed),
        allow_nan=False,
        sort_keys=True,
    )
    public_blob = PublicReportProjector(_KEY).project(report).model_dump_json()
    projector = PrivilegedAnalysisProjector(_KEY)
    replacements = projector.replacements(report)
    privileged_blob = json.dumps(
        [
            projector.project_finding_summary(
                report,
                finding,
                replacements,
                scope=report.id,
            ).model_dump(mode="json")
            for finding in report.findings
        ],
        allow_nan=False,
        sort_keys=True,
    )

    decoded_hash = hashlib.sha256(_GENERIC_QUERY_DECODED.encode("utf-8")).hexdigest()
    match_hash = hashlib.sha256(_GENERIC_QUERY_TOKEN.encode("utf-8")).hexdigest()
    original_material = (
        _GENERIC_QUERY_DECODED, _GENERIC_QUERY_TOKEN, _GENERIC_QUERY_ENCODED,
    )
    forbidden_fields = (
        "decoded_match_sha256",
        "decoded_value_sha256",
        "decoded_value_length",
        "decoded_source_provenance",
        "source_start",
        "source_end",
        "static_transform",
        "transform_recipe",
        "reconstruction_recipe",
    )
    for blob in (dashboard_blob, public_blob, privileged_blob):
        assert all(material in blob for material in original_material)
        assert all(field not in blob for field in forbidden_fields)
        assert decoded_hash not in blob and match_hash not in blob


def test_actual_dynamic_route_loss_reaches_safe_dashboard_and_mcp_completeness() -> None:
    report = _actual_dynamic_route_report()
    assert not any(is_route_inventory_finding(finding) for finding in report.findings)
    assert report.completeness.status.value == "partial"
    assert len(report.completeness.issues) == 2
    expected_http_details = {
        "component": "endpoint_detector", "rule_id": "endpoint-detector",
        "phase": "http_provenance", "reason": "member_update_semantics_unresolved",
        "partial_results": True, "limit": 0,
        "coverage_preserved": True,
    }
    expected_details = {
        "component": "route_detector",
        "reason": "route_catalog_dynamic_mutation",
        "partial_results": True,
        "declaration_name": "AppNavigation",
        "mutation_kind": "computed_member_assignment",
        "line": 2,
    }
    assert [issue.details for issue in report.completeness.issues] == [expected_http_details, expected_details]

    dashboard = build_view_model(report)
    assert [issue["details"] for issue in dashboard["coverage"]["issues"]] == [expected_http_details, expected_details]
    dashboard_issue = dashboard["coverage"]["issues"][1]
    assert dashboard_issue["code"] == "rule_analysis_incomplete"
    assert dashboard_issue["details"] == expected_details

    public_issues = PublicReportProjector(_KEY).project(report).completeness.issues
    assert [issue.code for issue in public_issues] == ["rule_analysis_incomplete", "route_catalog_dynamic_mutation"]
    assert public_issues[0].details == {}
    public_issue = public_issues[1]
    public_payload = public_issue.model_dump_json()
    assert public_issue.code == "route_catalog_dynamic_mutation"
    assert public_issue.details == {"partial_results": True}

    privileged_issues = PrivilegedAnalysisProjector(_KEY).completeness(report).issues
    assert [issue.code for issue in privileged_issues] == ["rule_analysis_incomplete", "route_catalog_dynamic_mutation"]
    assert privileged_issues[0].telemetry is None
    privileged_issue = privileged_issues[1]
    privileged_payload = privileged_issue.model_dump_json()
    projected_code = (
        privileged_issue.code.value
        if hasattr(privileged_issue.code, "value")
        else str(privileged_issue.code)
    )
    assert projected_code == "route_catalog_dynamic_mutation"
    assert privileged_issue.telemetry is not None
    assert privileged_issue.telemetry.model_dump(
        mode="json",
        exclude_defaults=True,
        exclude_none=True,
    ) == {"partial_results": True}

    for payload in (public_payload, privileged_payload):
        assert "AppNavigation" not in payload
        assert "computed_member_assignment" not in payload
        assert '"line"' not in payload
