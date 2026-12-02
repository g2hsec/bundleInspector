"""Reporting must preserve evidence strength without manufacturing execution."""

import json

import pytest

from bundleInspector.reporter.json_reporter import JSONReporter
from bundleInspector.reporter.sarif_reporter import SARIFReporter
from bundleInspector.storage.models import (
    Category,
    Confidence,
    Evidence,
    Finding,
    JSAsset,
    Report,
    Severity,
)


def _finding(value_type, category=Category.ENDPOINT, *, metadata=None, rule_id="endpoint-detector"):
    return Finding(
        rule_id=rule_id, category=category, severity=Severity.HIGH, confidence=Confidence.HIGH,
        title="Evidence", extracted_value="/api/example", value_type=value_type,
        evidence=Evidence(
            file_url="https://example.test/bundle.js", file_hash="h", line=9,
            snippet="unrelated();\nconst input = location.hash;\nuse(input);",
            snippet_lines=(7, 9), original_file_url="src/original.ts", original_line=40,
        ), metadata=metadata or {},
    )


def _result(finding):
    payload = json.loads(SARIFReporter().generate(Report(findings=[finding])))
    return payload["runs"][0]["results"][0]


@pytest.mark.parametrize("value_type", ["api_path", "api_endpoint", "request_site_candidate", "client_route"])
def test_inventory_is_informational_and_keeps_its_triage_properties(value_type):
    result = _result(_finding(value_type))
    assert result["kind"] == "informational"
    assert result["level"] == "none"
    assert result["properties"]["effectiveSeverity"] == "high"
    assert result["properties"]["rawSeverity"] == "high"
    assert "codeFlows" not in result


@pytest.mark.parametrize(("category", "value_type", "rule_id"), [
    (Category.SECRET, "potential_secret", "secret-detector"),
    (Category.SINK, "taint_flow", "taint"),
    (Category.SINK, "dom_xss_sink", "sink-detector"),
])
def test_security_candidates_require_review(category, value_type, rule_id):
    result = _result(_finding(value_type, category, rule_id=rule_id))
    assert result["kind"] == "review"
    assert result["level"] == "none"
    assert result["properties"]["meaning"]["security_impact"] == "unverified"
    assert "codeFlows" not in result


def test_flow_uses_recorded_coordinates_without_inventing_snippet_steps():
    finding = _finding("taint_flow", Category.SINK, rule_id="taint", metadata={
        "source_kind": "url", "source_line": 7, "sink_line": 9,
        "sink": "innerHTML=", "proof_scope": "static_dataflow", "confirmed": False,
        "original_snippet": "unrelated_original();\nother_original();",
    })
    result = _result(finding)
    flow = result["codeFlows"][0]
    locations = flow["threadFlows"][0]["locations"]
    physical = [item["location"]["physicalLocation"] for item in locations]
    assert [item["region"]["startLine"] for item in physical] == [7, 9]
    assert all(item["artifactLocation"]["uri"] == finding.evidence.file_url for item in physical)
    assert all("snippet" not in item["region"] for item in physical)
    assert flow["properties"]["execution"] == "unverified"
    assert flow["properties"]["approximate"] is True


def _recorded_flow_report():
    source = {"file_url": "file:///src/label.js", "file_hash": "a" * 64,
              "line": 4, "column": 5, "coordinate_space": "analyzed"}
    sink = {"file_url": "file:///dist/view.js", "file_hash": "b" * 64,
            "line": 9, "column": 2, "coordinate_space": "analyzed",
            "original": {"file_url": "view.ts", "line": 25, "column": 3}}
    finding = _finding("taint_flow", Category.SINK, metadata={
        "source_line": 4, "sink_line": 9, "proof_scope": "static_dataflow",
        "flow_locations": {"source": source, "sink": sink},
    })
    finding.evidence = Evidence(file_url=sink["file_url"], file_hash=sink["file_hash"],
                                line=9, column=2, original_file_url="view.ts",
                                original_line=25, original_column=3)
    assets = [JSAsset(url=item["file_url"], content_hash=item["file_hash"]) for item in (source, sink)]
    return Report(findings=[finding], assets=assets)


@pytest.mark.parametrize("exported_json", [False, True])
def test_saved_flow_renders_each_recorded_asset_and_its_own_source_map(exported_json):
    original = _recorded_flow_report()
    payload = JSONReporter().generate(original) if exported_json else original.model_dump_json()
    report = Report.model_validate_json(payload)
    result = json.loads(SARIFReporter().generate(report))["runs"][0]["results"][0]
    steps = result["codeFlows"][0]["threadFlows"][0]["locations"]
    assert [step["location"]["physicalLocation"] for step in steps] == [
        {"artifactLocation": {"uri": "file:///src/label.js", "index": 0},
         "region": {"startLine": 4, "startColumn": 6}},
        {"artifactLocation": {"uri": "view.ts"}, "region": {"startLine": 25, "startColumn": 4}},
    ]


@pytest.mark.parametrize(("record", "field", "value"), [
    ("normalized_evidence", "file_url", "unrelated.js"),
    ("normalized_evidence", "line", 8),
    ("normalized_evidence", "column", 2.5),
    ("evidence", "file_hash", "stale"),
    ("evidence", "original_line", 9),
    ("sink_original", "column", 0),
])
def test_exported_flow_with_conflicting_positions_keeps_only_primary_finding(record, field, value):
    payload = json.loads(JSONReporter().generate(_recorded_flow_report()))
    finding = payload["findings"][0]
    records = {
        "normalized_evidence": finding["metadata"]["normalized_evidence"],
        "evidence": finding["evidence"],
        "sink_original": finding["metadata"]["flow_locations"]["sink"]["original"],
    }
    records[record][field] = value
    result = json.loads(SARIFReporter().generate(Report.model_validate(payload)))["runs"][0]["results"][0]
    assert "codeFlows" not in result and result["locations"]


def test_legacy_flow_maps_only_the_endpoint_with_a_complete_recorded_location():
    finding = _finding("taint_flow", Category.SINK, metadata={
        "source_line": 7, "sink_line": 9, "proof_scope": "static_dataflow",
    })
    finding.evidence.original_column = 4
    flow = _result(finding)["codeFlows"][0]
    source, sink = [step["location"]["physicalLocation"] for step in flow["threadFlows"][0]["locations"]]
    assert source == {"artifactLocation": {"uri": finding.evidence.file_url}, "region": {"startLine": 7}}
    assert sink == {"artifactLocation": {"uri": "src/original.ts"}, "region": {"startLine": 40, "startColumn": 5}}


@pytest.mark.parametrize(("role", "field", "value"), [
    ("source", "file_hash", "stale"), ("source", "coordinate_space", "unknown"),
    ("source", "line", True), ("source", "column", -1), ("source", "column", 2**53 - 1),
    ("sink", "column", 0), ("sink", "line", 8), ("sink", "original", {"line": 1}),
])
def test_inconsistent_flow_location_preserves_finding_without_a_spurious_trace(role, field, value):
    report = _recorded_flow_report()
    report.findings[0].metadata["flow_locations"][role][field] = value
    result = json.loads(SARIFReporter().generate(report))["runs"][0]["results"][0]
    assert "codeFlows" not in result and result["locations"]


def test_ambiguous_asset_identity_cannot_supply_a_flow_location():
    report = _recorded_flow_report()
    report = report.model_copy(update={"assets": [*report.assets, report.assets[0]]})
    result = json.loads(SARIFReporter().generate(report))["runs"][0]["results"][0]
    assert "codeFlows" not in result


@pytest.mark.parametrize("source_line", [0, -1, True, "7", None])
def test_invalid_flow_coordinates_do_not_become_execution_steps(source_line):
    result = _result(_finding("taint_flow", Category.SINK, rule_id="taint", metadata={
        "source_line": source_line, "sink_line": 9, "sink": "innerHTML=",
        "proof_scope": "static_dataflow",
    }))
    assert "codeFlows" not in result


def test_custom_rule_policy_is_preserved():
    result = _result(_finding("custom_policy", rule_id="custom-policy"))
    assert result["kind"] == "fail"
    assert result["level"] == "error"


def test_download_signals_do_not_claim_a_runtime_file_or_vulnerability():
    from bundleInspector.core.download_surface import classify_download_surface

    finding = _finding("api_endpoint")
    finding.extracted_value = "/download/data.csv"
    descriptor = classify_download_surface(finding)
    assert descriptor is not None
    assert descriptor["certainty"] == "strong_signal"
    assert descriptor["proof_scope"] == "static_download_signals"
    assert descriptor["execution"] == descriptor["security_impact"] == "unverified"
    assert "Runtime file delivery and security impact are unverified" in descriptor["note"]


def test_current_document_flow_remains_navigation_in_chain_output():
    from bundleInspector.reporter.chain_view import build_chains, render_chains

    finding = _finding("taint_flow", Category.SINK, rule_id="taint", metadata={
        "source_kind": "url", "source_line": 7, "sink_line": 9,
        "sink": "location.href=", "sink_source": "self.location.href",
        "navigation_target": "current_document_url", "proof_scope": "static_dataflow",
        "confirmed": True,
    })
    chains = build_chains(Report(findings=[finding]))
    text = render_chains(chains)
    assert "STATIC FLOW  location.href=" in text
    assert "open-redirect" not in text and "XSS" not in text
    assert chains[0]["meaning"] == finding.meaning.model_dump(mode="json")
    assert chains[0]["execution"] == chains[0]["security_impact"] == "unverified"


@pytest.mark.parametrize("value_type", ["route_path", "chunk_route", "nextjs_page"])
def test_legacy_route_heuristics_do_not_get_route_definition_projections(value_type):
    from bundleInspector.mcp_server.privileged import PrivilegedAnalysisProjector

    finding = _finding(value_type, rule_id="chunk-analyzer")
    report = Report(findings=[finding])
    projector = PrivilegedAnalysisProjector(b"k" * 32)
    summary = projector.project_finding_summary(report, finding, projector.replacements(report), scope=report.id)
    result = _result(finding)
    assert summary.route_inventory is None
    assert summary.meaning == finding.meaning
    assert result["ruleId"] != "JSFINDER009"
    assert result["kind"] == "informational"


@pytest.mark.parametrize("alteration", ["missing_meaning", "previous_version"])
def test_privileged_finding_contract_requires_current_meaning(alteration):
    from pydantic import ValidationError

    from bundleInspector.mcp_server.contract import FindingSummary
    from bundleInspector.mcp_server.privileged import PrivilegedAnalysisProjector

    finding = _finding("api_path")
    report = Report(findings=[finding])
    projector = PrivilegedAnalysisProjector(b"k" * 32)
    summary = projector.project_finding_summary(report, finding, projector.replacements(report), scope=report.id)
    payload = summary.model_dump(mode="json")
    if alteration == "missing_meaning":
        payload.pop("meaning")
    else:
        payload["schema_version"] = "mcp-ai-analysis-7"
    with pytest.raises(ValidationError):
        FindingSummary.model_validate(payload)
