"""RED contract for the replayable-HTTP request-contract boundary."""

from __future__ import annotations

import json

import pytest

import bundleInspector.core.finding_semantics as finding_semantics
from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.reporter.dashboard_reporter import DashboardReporter
from bundleInspector.reporter.dashboard_viewmodel import build_view_model
from bundleInspector.reporter.poc import iter_endpoint_contracts
from bundleInspector.reporter.redaction import (
    sanitize_finding_copy,
    sanitize_report_copy,
)
from bundleInspector.rules.base import AnalysisContext
from bundleInspector.rules.detectors.endpoints import EndpointDetector
from bundleInspector.storage.models import (
    Category,
    Confidence,
    Evidence,
    Finding,
    Report,
    Severity,
)

_FORGED_REPLAY_CANARY = "FORGED_NON_HTTP_REPLAY_CANARY"
_REPORT_ISLAND_MARKER = '<script id="bundleInspector-report-data" type="application/json">'
_MODEL_ISLAND_MARKER = '<script id="bundleInspector-dashboard-model" type="application/json">'


def _curl_texts(dashboard: dict) -> list[str]:
    request = dashboard["fragments"]["0"]["request"]
    return [
        formats["curl"]
        for formats in (*(entry["formats"] for entry in request["urls"]), request["formats_template"])
    ]


def _finding(value_type: str) -> Finding:
    return Finding(
        id=f"finding-{value_type}",
        rule_id="route-detector" if value_type == "client_route" else "endpoints",
        category=Category.ENDPOINT,
        severity=Severity.MEDIUM,
        confidence=Confidence.HIGH,
        title=f"Finding {value_type}",
        evidence=Evidence(
            file_url="https://example.test/app.js",
            file_hash="a" * 64,
            line=1,
        ),
        extracted_value=(
            "/catalog/admin"
            if value_type == "client_route"
            else "wss://example.test/socket"
            if value_type == "websocket_url"
            else "/api/items"
        ),
        value_type=value_type,
        tags=["route"] if value_type == "client_route" else ["http"],
        metadata={
            "kind": "route_catalog" if value_type == "client_route" else "request",
            "request_contract": {
                "method": "POST",
                "url": f"/{_FORGED_REPLAY_CANARY}",
                "headers": {"Content-Type": "application/json"},
                "query_params": {"page": "1"},
                "body": {"kind": "json", "shape": {"name": "string"}},
                "confidence": "high",
                "notes": [],
            },
        },
    )


def _report(value_type: str) -> Report:
    report = Report(
        id=f"report-{value_type}",
        job_id=f"job-{value_type}",
        findings=[_finding(value_type)],
    )
    report.compute_summary()
    return report


def _island(html: str, marker: str) -> dict[str, object]:
    return json.loads(html.split(marker, 1)[1].split("</script>", 1)[0])


def test_positive_helper_requires_replayable_http_and_an_exact_dict() -> None:
    helper = getattr(
        finding_semantics,
        "replayable_http_request_contract",
        None,
    )
    assert helper is not None

    http = _finding("api_endpoint")
    assert helper(http) is http.metadata["request_contract"]
    assert helper(_finding("client_route")) is None
    assert helper(_finding("websocket_url")) is None

    http.metadata["request_contract"] = ["not", "a", "dict"]
    assert helper(http) is None


@pytest.mark.parametrize("value_type", ("client_route", "websocket_url"))
def test_sanitized_non_http_findings_remove_forged_request_contract(
    value_type: str,
) -> None:
    finding = _finding(value_type)
    report = _report(value_type)

    sanitized_finding = sanitize_finding_copy(finding)
    sanitized_report = sanitize_report_copy(report)

    assert "request_contract" not in sanitized_finding.metadata
    assert "request_contract" not in sanitized_report.findings[0].metadata
    assert "request_contract" in finding.metadata
    assert "request_contract" in report.findings[0].metadata


@pytest.mark.parametrize("value_type", ("client_route", "websocket_url"))
def test_dashboard_and_poc_iterator_exclude_non_http_contracts(
    value_type: str,
) -> None:
    report = _report(value_type)

    contracts = list(iter_endpoint_contracts(report))
    dashboard = build_view_model(report)
    encoded = json.dumps(dashboard, sort_keys=True)

    assert contracts == []
    assert "request" not in dashboard["fragments"]["0"]
    assert dashboard["catalogs"]["endpoints"] == []
    assert _FORGED_REPLAY_CANARY not in encoded


def test_ordinary_http_request_contract_remains_replayable() -> None:
    finding = _finding("api_endpoint")
    report = _report("api_endpoint")

    sanitized_finding = sanitize_finding_copy(finding)
    sanitized_report = sanitize_report_copy(report)
    contracts = list(iter_endpoint_contracts(report))
    dashboard = build_view_model(report)

    assert isinstance(sanitized_finding.metadata.get("request_contract"), dict)
    assert isinstance(
        sanitized_report.findings[0].metadata.get("request_contract"),
        dict,
    )
    assert contracts == [(report.findings[0], report.findings[0].metadata["request_contract"])]
    assert _curl_texts(dashboard)
    assert all(text.startswith("curl -X POST") for text in _curl_texts(dashboard))
    assert len(dashboard["catalogs"]["endpoints"]) == 1
    assert dashboard["catalogs"]["endpoints"][0]["request_contract"]["method"] == "POST"


def test_detector_note_union_survives_both_dashboard_islands() -> None:
    encoded = "L2FwaS9hZG1pbi1leHBvcnQ="
    source = (
        f'const endpoint=atob("{encoded}");\n'
        "const a=[endpoint];\n"
        "let useArray=true;\n"
        "function send(){fetch(useArray?a[0]:endpoint);}\n"
        "globalThis.outer?(globalThis.inner?(a[0]=globalThis.safe):0):0;\n"
        "send();"
    )
    def detect(text):
        parsed = parse_js(text)
        assert parsed.success and not parsed.partial and parsed.ast is not None
        context = AnalysisContext(
            file_url="https://example.test/app.js",
            file_hash="detected-dashboard-note-union",
            source_content=text,
        )
        ir = build_ir(parsed.ast, context.file_url, context.file_hash)
        detector = EndpointDetector()
        results = [result for result in detector.match(ir, context)
                   if result.value_type == "api_endpoint"]
        return results, detector, context

    original, _, original_context = detect(source)
    assert original == []
    assert original_context.metadata["analysis_incomplete"] == [{
        "component": "endpoint_detector", "rule_id": "endpoint-detector",
        "phase": "http_provenance", "reason": reason, "partial_results": True, "limit": 0,
        "coverage_preserved": True,
    } for reason in [
        "ambient_property_read_unresolved", "escaped_callback_graph_unresolved",
        "exposed_array_state_unresolved",
    ]]
    # The original global getters can replace fetch before send is called.
    # Preserve a concrete transport before those reads for the rendering test.
    captured = "const request=fetch;" + source.replace("fetch(useArray", "request(useArray")
    results, detector, context = detect(captured)
    assert len(results) == 1
    finding = detector.to_finding(results[0], context)
    report = Report(id="detected-dashboard-report", job_id="detected-job", findings=[finding])
    report.compute_summary()
    expected_notes = [
        "URL remained dynamic after bounded static resolution",
        "URL remained dynamic after source-ordered lexical resolution",
    ]

    html = DashboardReporter().generate(report)
    report_data = _island(html, _REPORT_ISLAND_MARKER)
    dashboard = _island(html, _MODEL_ISLAND_MARKER)

    assert "request_contract_variants" not in report_data["findings"][0]["metadata"]
    assert report_data["findings"][0]["metadata"]["request_contract"]["notes"] == expected_notes
    assert dashboard["catalogs"]["endpoints"][0]["request_contract"]["notes"] == expected_notes


@pytest.mark.parametrize("mask_secrets", (True, False))
def test_dashboard_report_islands_exclude_non_http_contracts_in_every_mask_mode(
    mask_secrets: bool,
) -> None:
    report = _report("client_route")
    before = report.model_dump()

    html = DashboardReporter(mask_secrets=mask_secrets).generate(report)
    report_data = _island(html, _REPORT_ISLAND_MARKER)
    dashboard = _island(html, _MODEL_ISLAND_MARKER)

    finding = report_data["findings"][0]
    assert "request_contract" not in finding["metadata"]
    assert "request" not in dashboard["fragments"]["0"]
    assert _FORGED_REPLAY_CANARY not in html
    assert report.model_dump() == before


@pytest.mark.parametrize("mask_secrets", (True, False))
def test_dashboard_report_islands_preserve_http_contracts_in_every_mask_mode(
    mask_secrets: bool,
) -> None:
    report = _report("api_endpoint")

    html = DashboardReporter(mask_secrets=mask_secrets).generate(report)
    report_data = _island(html, _REPORT_ISLAND_MARKER)
    dashboard = _island(html, _MODEL_ISLAND_MARKER)

    finding = report_data["findings"][0]
    assert finding["metadata"]["request_contract"]["method"] == "POST"
    assert _curl_texts(dashboard)
    assert all(text.startswith("curl -X POST") for text in _curl_texts(dashboard))
    assert _FORGED_REPLAY_CANARY in html


# --- modify_plan F02 §14.1: `request_reconstruction` follows the `request_contract` policy ------

_FORGED_RECONSTRUCTION_CANARY = "FORGED_NON_HTTP_RECONSTRUCTION_CANARY"


def _reconstruction() -> dict[str, object]:
    return {
        "version": 1,
        "method": {"value": "POST", "source": "literal"},
        "url": {
            "template": "/api/items",
            "parts": [{"kind": "literal", "text": "/api/items"}],
            "resolution": "page_relative",
            "variants": [],
            "variants_truncated": False,
            "absolute": [],
            "absolute_total": 0,
        },
        "query": [],
        "headers": [
            {"name": "X-Recon", "value": _FORGED_RECONSTRUCTION_CANARY, "source": "literal"},
        ],
        "body": {"kind": "none", "text": None, "source": "literal", "variants": [], "truncated": False},
        "placeholders": [],
        "options": {"credentials": None, "mode": None, "cache": None, "redirect": None},
        "confidence": {"method": "high", "url": "high", "headers": "high", "body": "high"},
        "analysis_assumptions": [],
        "limits": {
            "query_truncated": False, "headers_truncated": False, "placeholders_truncated": False,
        },
    }


def _reconstructed_report(value_type: str) -> Report:
    report = _report(value_type)
    report.findings[0].metadata["request_reconstruction"] = _reconstruction()
    return report


def test_reconstruction_helper_requires_replayable_http_and_version_one() -> None:
    helper = finding_semantics.replayable_http_request_reconstruction

    http = _reconstructed_report("api_endpoint").findings[0]
    assert helper(http) is http.metadata["request_reconstruction"]
    for value_type in ("client_route", "websocket_url"):
        assert helper(_reconstructed_report(value_type).findings[0]) is None

    http.metadata["request_reconstruction"] = {**_reconstruction(), "version": 2}
    assert helper(http) is None
    http.metadata["request_reconstruction"] = ["not", "a", "dict"]
    assert helper(http) is None
    http.metadata["request_reconstruction"] = _reconstruction()
    http.metadata["request_contract"] = ["not", "a", "dict"]
    assert helper(http) is None


@pytest.mark.parametrize("value_type", ("client_route", "websocket_url"))
def test_sanitized_non_http_findings_remove_forged_request_reconstruction(
    value_type: str,
) -> None:
    report = _reconstructed_report(value_type)
    finding = report.findings[0]

    sanitized_finding = sanitize_finding_copy(finding)
    sanitized_report = sanitize_report_copy(report)

    assert "request_reconstruction" not in sanitized_finding.metadata
    assert "request_reconstruction" not in sanitized_report.findings[0].metadata
    assert "request_reconstruction" in finding.metadata


def test_sanitized_http_findings_keep_request_reconstruction_values() -> None:
    report = _reconstructed_report("api_endpoint")

    sanitized_finding = sanitize_finding_copy(report.findings[0])
    sanitized_report = sanitize_report_copy(report)

    for metadata in (sanitized_finding.metadata, sanitized_report.findings[0].metadata):
        assert metadata["request_reconstruction"] == _reconstruction()


@pytest.mark.parametrize("mask_secrets", (True, False))
def test_dashboard_report_islands_follow_the_contract_policy_for_reconstruction(
    mask_secrets: bool,
) -> None:
    excluded = _reconstructed_report("client_route")
    before = excluded.model_dump()
    html = DashboardReporter(mask_secrets=mask_secrets).generate(excluded)
    assert "request_reconstruction" not in _island(html, _REPORT_ISLAND_MARKER)["findings"][0]["metadata"]
    assert _FORGED_RECONSTRUCTION_CANARY not in html
    assert excluded.model_dump() == before

    kept = _reconstructed_report("api_endpoint")
    html = DashboardReporter(mask_secrets=mask_secrets).generate(kept)
    metadata = _island(html, _REPORT_ISLAND_MARKER)["findings"][0]["metadata"]
    assert metadata["request_reconstruction"]["headers"][0]["value"] == _FORGED_RECONSTRUCTION_CANARY
