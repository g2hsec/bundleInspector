"""Meaning must survive storage and every report without acquiring new claims."""

import json
import pickle
import re

import pytest

from bundleInspector.reporter.dashboard_reporter import DashboardReporter
from bundleInspector.reporter.json_reporter import JSONReporter
from bundleInspector.reporter.public_view import PublicReportProjector
from bundleInspector.reporter.redaction import sanitize_report_copy
from bundleInspector.reporter.sarif_reporter import SARIFReporter
from bundleInspector.storage.models import Category, Confidence, Evidence, Finding, Report, Severity


def assert_dashboard_meaning(report, expected):
    html = DashboardReporter().generate(report)
    report_json = re.search(
        r'<script id="bundleInspector-report-data" type="application/json">(.*?)</script>',
        html, re.DOTALL,
    )
    model_json = re.search(
        r'<script id="bundleInspector-dashboard-model" type="application/json">(.*?)</script>',
        html, re.DOTALL,
    )
    assert report_json is not None and model_json is not None
    data, model = json.loads(report_json[1]), json.loads(model_json[1])
    assert data["dashboard_binding"] == model["dashboard_binding"]
    assert model["dashboard_binding"]["finding_count"] == 1
    assert set(model["fragments"]) == {"0"}
    assert data["findings"][0]["meaning"] == expected


def make_finding(category="endpoint", value_type="api_path", **metadata):
    return Finding(
        rule_id="fixture", category=Category(category), severity=Severity.HIGH,
        confidence=Confidence.HIGH, title="Evidence", extracted_value="/api/items",
        value_type=value_type, evidence=Evidence(file_url="fixture.js", file_hash="source", line=1),
        metadata=metadata,
    )


@pytest.mark.parametrize(("category", "value_type", "kind"), [
    ("endpoint", "api_path", "string_clue"),
    ("endpoint", "full_url", "string_clue"),
    ("endpoint", "api_endpoint", "request_site"),
    ("endpoint", "client_route", "route_definition"),
    ("endpoint", "dynamic_import", "module_reference"),
    ("endpoint", "vite_map_deps", "code_usage"),
    ("endpoint", "vite_preload", "code_usage"),
    ("endpoint", "webpack_chunk_loader", "code_usage"),
    ("endpoint", "webpack_require_ensure", "module_reference"),
    ("endpoint", "webpack_public_path", "string_clue"),
    ("endpoint", "graphql_operation", "code_usage"),
    ("secret", "potential_secret", "credential_candidate"),
    ("secret", "api_key", "credential_candidate"),
    ("config", "public_config", "configuration"),
    ("flag", "feature_flag", "configuration"),
    ("domain", "internal_domain", "string_clue"),
    ("debug", "source_map_reference", "resource_reference"),
    ("debug", "hidden_endpoint", "string_clue"),
    ("debug", "debug_logging", "code_usage"),
    ("sink", "innerHTML", "code_usage"),
    ("sink", "taint_flow", "data_flow"),
    ("upload", "file_input", "code_usage"),
    ("endpoint", "custom_unknown", "unclassified"),
])
def test_observation_classes_do_not_inherit_security_proof(category, value_type, kind):
    item = make_finding(category, value_type, confirmed=True)
    assert item.meaning.kind == kind
    assert item.meaning.security_impact != "confirmed"
    assert item.meaning.execution != "observed"


def test_runtime_observation_does_not_confirm_security_impact():
    item = make_finding(value_type="api_endpoint", observed_at_runtime=True)
    assert item.meaning.execution == "unverified"
    item.rule_id = "runtime_observed_endpoint"
    assert item.meaning.execution == "observed"
    assert item.meaning.kind == "runtime_request"
    assert item.meaning.security_impact == "not_assessed"


def test_legacy_and_supplied_meaning_are_recomputed_conservatively():
    item = make_finding()
    payload = item.model_dump(mode="json")
    payload["meaning"] = {"kind": "runtime_request", "security_impact": "confirmed"}
    assert Finding.model_validate(payload).meaning == item.meaning
    del payload["meaning"]
    assert Finding.model_validate(payload).meaning == item.meaning


@pytest.mark.parametrize(("value_type", "conditional"), [
    ("api_path", False), ("api_endpoint", False), ("client_route", False),
    ("source_map_reference", False), ("api_endpoint", True),
])
def test_meaning_survives_json_pickle_redaction_and_report_projection(value_type, conditional):
    item = make_finding(value_type=value_type, request_target_conditional=conditional)
    assert ("conditional_projection_unverified" in item.meaning.limitations) is conditional
    expected = item.meaning.model_dump(mode="json")
    report = Report(findings=[item])
    assert Finding.model_validate_json(item.model_dump_json()).meaning == item.meaning
    assert pickle.loads(pickle.dumps(item)).meaning == item.meaning
    assert sanitize_report_copy(report).findings[0].meaning == item.meaning
    assert json.loads(JSONReporter().generate(report))["findings"][0]["meaning"] == expected
    sarif = json.loads(SARIFReporter().generate(report))
    assert sarif["runs"][0]["results"][0]["properties"]["meaning"] == expected
    assert PublicReportProjector(b"m" * 32).project(report).findings[0].meaning == item.meaning
    assert_dashboard_meaning(report, expected)


def test_http_clue_public_projection_keeps_the_original_url_and_meaning():
    # CONFIG_REFERENCE (public projection): URLs retain userinfo, paths, query values and
    # fragments; masked_value is the legacy alias of the original value.
    value = "https://example.test/api?session=private-fixture-value#fragment"
    item = make_finding(value_type="full_url")
    item.extracted_value = value
    page = PublicReportProjector(b"m" * 32).project(Report(findings=[item]))
    row = page.findings[0]
    assert row.extracted_value == row.masked_value == value
    assert row.value_truncated is False
    assert row.meaning.kind == "string_clue"


@pytest.mark.parametrize("value_type", ["api_path", "request_site_candidate", "api_endpoint", "client_route", "potential_secret", "taint_flow"])
def test_privileged_summary_preserves_the_same_closed_meaning(value_type):
    from bundleInspector.mcp_server.contract import AnalysisKind
    from bundleInspector.mcp_server.privileged import PrivilegedAnalysisProjector

    category = "secret" if value_type == "potential_secret" else "sink" if value_type == "taint_flow" else "endpoint"
    item = make_finding(category=category, value_type=value_type)
    report = Report(findings=[item])
    view = PrivilegedAnalysisProjector(b"p" * 32).finding_context(
        report, item, analysis_kind=AnalysisKind.LOCAL, raw_analysis_key="local-fixture",
    )
    assert view.schema_version == "mcp-ai-analysis-9"
    assert view.summary.meaning == item.meaning


def test_credential_roles_are_raw_free_and_survive_every_projection():
    item = make_finding(category="secret", value_type="potential_secret", source_context=[
        {"role": "csrf", "basis": "conditional_table_projection", "validity": "unverified"},
    ])
    report = Report(findings=[item])
    expected = item.meaning.model_dump(mode="json")
    assert expected["source_context_roles"] == ["csrf"]
    assert expected["source_context_basis"] == "conditional_table_projection"
    assert sanitize_report_copy(report).findings[0].meaning == item.meaning
    assert PublicReportProjector(b"m" * 32).project(report).findings[0].meaning == item.meaning
    assert_dashboard_meaning(report, expected)
    assert json.loads(JSONReporter().generate(report))["findings"][0]["meaning"] == expected
    result = json.loads(SARIFReporter().generate(report))["runs"][0]["results"][0]
    assert result["properties"]["meaning"] == expected


def test_privileged_conditional_target_keeps_its_limit():
    from bundleInspector.mcp_server.contract import AnalysisKind
    from bundleInspector.mcp_server.privileged import PrivilegedAnalysisProjector

    item = make_finding(value_type="api_endpoint", request_target_conditional=True)
    view = PrivilegedAnalysisProjector(b"p" * 32).finding_context(
        Report(findings=[item]), item, analysis_kind=AnalysisKind.LOCAL, raw_analysis_key="local-fixture",
    )
    assert "conditional_projection_unverified" in view.summary.meaning.limitations
