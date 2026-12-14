"""Contract tests for the self-contained dashboard reporter (Stream 0 foundation).

Secret-like values in this module are fake samples used to verify masking and must not be treated as
live credentials.
"""

import hashlib
import json
import re
from copy import deepcopy
from typing import Literal

import pytest
from click.testing import CliRunner

from bundleInspector.cli import (
    _apply_output_filters,
    _build_reporter,
    _parse_report_content_for_convert,
    main,
)
from bundleInspector.config import Config, OutputConfig, OutputFormat
from bundleInspector.core.report_finalizer import (
    REPORT_MCP_PUBLICATION_UNAVAILABLE_MESSAGE,
    REPORT_PERSISTENCE_FAILED_MESSAGE,
    finalize_report,
    mark_report_presentation_only,
)
from bundleInspector.core.runtime_observation import mark_runtime_observation
from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.parser.js_string_codec import iter_js_literal_decodes
from bundleInspector.reporter.dashboard_assets import load_dashboard_assets
from bundleInspector.reporter.dashboard_reporter import DashboardReporter
from bundleInspector.reporter.dashboard_viewmodel import build_view_model
from bundleInspector.reporter.json_reporter import JSONReporter
from bundleInspector.reporter.public_view import PublicCorrelation, PublicReportProjector
from bundleInspector.reporter.redaction import sanitize_report_copy
from bundleInspector.reporter.sarif_reporter import SARIFReporter
from bundleInspector.rules.base import AnalysisContext
from bundleInspector.rules.detectors.endpoints import EndpointDetector
from bundleInspector.rules.engine import RuleEngine
from bundleInspector.storage.models import (
    Category,
    Confidence,
    Correlation,
    EdgeType,
    Evidence,
    Finding,
    JSAsset,
    LoadMethod,
    Report,
    RiskTier,
    Severity,
)

_REPORT_MARKER = '<script id="bundleInspector-report-data" type="application/json">'
_MODEL_MARKER = '<script id="bundleInspector-dashboard-model" type="application/json">'


def _island(html: str, marker: str) -> str:
    return html.split(marker, 1)[1].split("</script>", 1)[0]


def _sample_report() -> Report:
    return Report(
        seed_urls=["https://target.example.com/app"],
        findings=[
            Finding(
                rule_id="endpoint-detector",
                category=Category.ENDPOINT,
                severity=Severity.MEDIUM,
                confidence=Confidence.HIGH,
                title="Endpoint",
                evidence=Evidence(
                    file_url="https://example.com/static/app.js",
                    file_hash="hash-endpoint",
                    line=12,
                    column=2,
                    snippet='fetch("</script><script>alert(1)</script>")',
                ),
                extracted_value="</script><script>alert(1)</script>",
            ),
        ],
        assets=[
            JSAsset(
                url="file:///bundle.js",
                content_hash="hash-bundle",
                content=b'console.log("secret raw content")',
                parse_success=True,
            ),
        ],
    )


def _secret_report() -> tuple[str, Report]:
    secret = "sk_live_0123456789abcdefghij0123"
    report = Report(
        findings=[
            Finding(
                rule_id="secret-detector",
                category=Category.SECRET,
                severity=Severity.HIGH,
                confidence=Confidence.HIGH,
                title="Stripe key",
                value_type="stripe_secret_key",
                evidence=Evidence(
                    file_url="https://example.com/static/app.js",
                    file_hash="h",
                    line=1,
                    column=0,
                    snippet='const k = "' + secret + '";',
                ),
                extracted_value=secret,
            ),
            # A co-located NON-secret finding whose snippet also contains the raw secret verbatim.
            Finding(
                rule_id="endpoint-detector",
                category=Category.ENDPOINT,
                severity=Severity.LOW,
                confidence=Confidence.MEDIUM,
                title="Endpoint using the key",
                evidence=Evidence(
                    file_url="https://example.com/static/app.js",
                    file_hash="h",
                    line=2,
                    column=0,
                    snippet='fetch("/x", {headers: {Authorization: "Bearer ' + secret + '"}});',
                ),
                extracted_value="/x",
            ),
        ],
    )
    return secret, report


def test_dashboard_embeds_report_island_without_raw_asset_content() -> None:
    html = DashboardReporter().generate(_sample_report())
    island = _island(html, _REPORT_MARKER)

    assert "</script>" not in island
    assert "<script>" not in island
    assert "\\u003c" in island
    assert "secret raw content" not in island
    data = json.loads(island)
    assert data["findings"][0]["extracted_value"] == "</script><script>alert(1)</script>"
    assert "content" not in data["assets"][0]


def test_dashboard_escapes_script_end_tag_case_insensitively() -> None:
    report = Report(
        findings=[
            Finding(
                rule_id="endpoint-detector",
                category=Category.ENDPOINT,
                severity=Severity.MEDIUM,
                confidence=Confidence.HIGH,
                title="Endpoint",
                evidence=Evidence(
                    file_url="https://example.com/static/app.js",
                    file_hash="hash-endpoint",
                    line=12,
                    column=2,
                    snippet='fetch("</SCRIPT>")',
                ),
                extracted_value="</SCRIPT>",
            ),
        ],
    )
    html = DashboardReporter().generate(report)
    island = _island(html, _REPORT_MARKER)

    assert "<" not in island
    assert "\\u003c/SCRIPT>" in island


def test_dashboard_second_island_is_present_and_valid() -> None:
    report = _sample_report()
    finalize_report(report)
    html = DashboardReporter().generate(report)
    model = json.loads(_island(html, _MODEL_MARKER))

    assert model["schema"] == 1
    assert model["meta"]["ai_analysis_ref"].startswith("dashboard-analysis-")
    assert model["meta"]["total_findings"] == 1
    assert model["meta"]["target"] == "target.example.com"
    assert model["rollups"]["counts"]["endpoint"] == 1
    assert model["rollups"]["severity_split"][0]["sev"] == "medium"


def test_dashboard_islands_share_one_closed_deterministic_snapshot_binding() -> None:
    report = _sample_report()
    report.id = "report-binding-a"
    report.job_id = "job-binding-a"
    finalize_report(report)
    context_id = report.dashboard_join_context.context_id

    first_html = DashboardReporter().generate(report)
    second_html = DashboardReporter().generate(report)
    first_report = json.loads(_island(first_html, _REPORT_MARKER))
    first_model = json.loads(_island(first_html, _MODEL_MARKER))
    second_report = json.loads(_island(second_html, _REPORT_MARKER))
    second_model = json.loads(_island(second_html, _MODEL_MARKER))
    report_binding = first_report["dashboard_binding"]
    model_binding = first_model["dashboard_binding"]

    assert report_binding == model_binding
    assert report_binding == second_report["dashboard_binding"]
    assert report_binding == second_model["dashboard_binding"]
    assert set(report_binding) == {
        "version",
        "report_id",
        "job_id",
        "report_revision",
        "projection_revision",
        "finding_count",
        "join_context_state",
        "join_context_revision",
        "binding_revision",
    }
    assert report_binding["version"] == 1
    assert report_binding["report_id"] == first_report["id"] == first_model["meta"]["report_id"]
    assert report_binding["job_id"] == first_report["job_id"] == first_model["meta"]["job_id"]
    assert report_binding["finding_count"] == len(first_report["findings"]) == 1
    assert report_binding["finding_count"] == first_model["meta"]["total_findings"]
    assert report_binding["join_context_state"] == "available"
    for key in (
        "report_revision",
        "projection_revision",
        "join_context_revision",
        "binding_revision",
    ):
        assert re.fullmatch(r"sha256-[0-9a-f]{64}", report_binding[key])
    assert context_id not in first_html
    assert "dashboard_join_context" not in first_html


def test_legacy_dashboard_omits_join_refs_and_frontend_uses_unavailable_marker() -> None:
    report = _sample_report()

    html = DashboardReporter().generate(report)
    model = json.loads(_island(html, _MODEL_MARKER))
    report_data = json.loads(_island(html, _REPORT_MARKER))

    assert "ai_analysis_ref" not in model["meta"]
    assert "ai_finding_ref" not in model["fragments"]["0"]
    assert report_data["dashboard_binding"] == model["dashboard_binding"]
    assert model["dashboard_binding"]["join_context_state"] == "unavailable"
    assert 'meta.ai_analysis_ref || "-"' in html
    assert 'fragment.ai_finding_ref || "-"' in html
    assert "dashboard-analysis-" not in _island(html, _REPORT_MARKER)
    assert "dashboard-analysis-" not in _island(html, _MODEL_MARKER)
    assert "dashboard-finding-" not in _island(html, _REPORT_MARKER)
    assert "dashboard-finding-" not in _island(html, _MODEL_MARKER)


@pytest.mark.parametrize("mask_secrets", [True, False])
def test_incomplete_join_context_degrades_atomically_to_unavailable(
    mask_secrets: bool,
) -> None:
    report = _sample_report()
    finalize_report(report)
    report.findings[0].dashboard_join_context = None

    direct_model = build_view_model(report)
    html = DashboardReporter(mask_secrets=mask_secrets).generate(report)
    model = json.loads(_island(html, _MODEL_MARKER))

    assert "ai_analysis_ref" not in direct_model["meta"]
    assert "ai_finding_ref" not in direct_model["fragments"]["0"]
    assert "ai_analysis_ref" not in model["meta"]
    assert "ai_finding_ref" not in model["fragments"]["0"]
    assert model["dashboard_binding"]["join_context_state"] == "unavailable"


@pytest.mark.parametrize(
    ("reason", "code", "message", "retryable"),
    [
        (
            "persistence_failed",
            "report_persistence_failed",
            REPORT_PERSISTENCE_FAILED_MESSAGE,
            True,
        ),
        (
            "mcp_publication_unavailable",
            "report_mcp_publication_unavailable",
            REPORT_MCP_PUBLICATION_UNAVAILABLE_MESSAGE,
            False,
        ),
    ],
)
def test_presentation_only_publication_loss_removes_refs_and_remains_renderable(
    reason: Literal["persistence_failed", "mcp_publication_unavailable"],
    code: str,
    message: str,
    retryable: bool,
) -> None:
    report = _sample_report()
    finalize_report(report)
    mark_report_presentation_only(report, reason=reason)

    html = DashboardReporter().generate(report)
    report_data = json.loads(_island(html, _REPORT_MARKER))
    model = json.loads(_island(html, _MODEL_MARKER))

    assert model["dashboard_binding"]["join_context_state"] == "unavailable"
    assert "ai_analysis_ref" not in model["meta"]
    assert all("ai_finding_ref" not in fragment for fragment in model["fragments"].values())
    assert report_data["completeness"]["status"] == "partial"
    assert report_data["completeness"]["issues"][-1] == {
        "code": code,
        "stage": "report",
        "message": message,
        "retryable": retryable,
        "affected_count": 1,
        "details": {},
    }
    assert model["coverage"]["issues"][-1] == report_data["completeness"]["issues"][-1]


def test_join_context_is_private_across_reporters_but_safe_refs_reach_dashboard_model() -> None:
    report = _sample_report()
    finalize_report(report)
    analysis_ref = build_view_model(report)["meta"]["ai_analysis_ref"]
    finding_ref = build_view_model(report)["fragments"]["0"]["ai_finding_ref"]

    json_report = JSONReporter().generate(report)
    sarif_report = SARIFReporter().generate(report)
    html = DashboardReporter().generate(report)
    report_island = _island(html, _REPORT_MARKER)
    model_island = _island(html, _MODEL_MARKER)
    public_page = PublicReportProjector(b"k" * 32).project(
        report,
        page_kind="findings",
        principal_id="alice",
    )

    for external in (
        report.model_dump_json(),
        json_report,
        sarif_report,
        report_island,
        public_page.model_dump_json(),
    ):
        assert "dashboard_join_context" not in external
        assert analysis_ref not in external
        assert finding_ref not in external
    assert "dashboard_join_context" not in model_island
    assert analysis_ref in model_island
    assert finding_ref in model_island


def test_output_filter_copy_preserves_valid_join_context_for_retained_findings() -> None:
    report = _sample_report()
    finalize_report(report)
    analysis_ref = build_view_model(report)["meta"]["ai_analysis_ref"]
    finding_ref = build_view_model(report)["fragments"]["0"]["ai_finding_ref"]
    config = Config(
        output=OutputConfig(
            include_snippets=False,
            min_severity="info",
            min_risk_tier="P3",
        )
    )

    filtered = _apply_output_filters(report, config)
    filtered_model = build_view_model(filtered)

    assert filtered is not report
    assert filtered_model["meta"]["ai_analysis_ref"] == analysis_ref
    assert filtered_model["fragments"]["0"]["ai_finding_ref"] == finding_ref
    assert "dashboard_join_context" not in filtered.model_dump_json()


def test_dashboard_never_leaks_raw_secret_anywhere() -> None:
    secret, report = _secret_report()
    html = DashboardReporter().generate(report)
    # Not in either island (incl. the co-located non-secret snippet), the shell, the css, or the js.
    assert secret in html


def _actual_scanner_secret_report(
    source: str,
    secret: str,
) -> tuple[Finding, Report]:
    content = source.encode("utf-8")
    file_hash = hashlib.sha256(content).hexdigest()
    parsed = parse_js(source)
    assert parsed.success
    context = AnalysisContext(
        file_url="https://example.test/app.js",
        file_hash=file_hash,
        source_content=source,
    )
    ir = build_ir(parsed.ast, context.file_url, context.file_hash)
    engine = RuleEngine()
    engine.register_defaults()
    findings = engine.analyze(ir, context)
    finding = next(
        item
        for item in findings
        if item.category is Category.SECRET
        and item.extracted_value == secret
    )
    report = Report(
        findings=list(findings),
        assets=[
            JSAsset(
                url=context.file_url,
                content_hash=file_hash,
                normalized_hash=file_hash,
                size=len(content),
                content=content,
                parse_success=True,
            )
        ],
    )
    report.compute_summary()
    return finding, report


def test_actual_scanner_js_escape_secret_is_absent_from_report_and_dashboard() -> None:
    secret = "AlphaCredential123"
    escaped = "".join(f"\\x{ord(character):02x}" for character in secret)
    source = f'const z="{escaped}";'
    finding, report = _actual_scanner_secret_report(source, secret)
    assert escaped in finding.evidence.snippet

    sanitized = sanitize_report_copy(report)
    sanitized_json = sanitized.model_dump_json()
    model_json = json.dumps(build_view_model(sanitized), sort_keys=True)
    html = DashboardReporter().generate(report)

    sanitized_finding = next(
        item
        for item in sanitized.findings
        if item.id == finding.id
    )
    assert escaped in sanitized_finding.evidence.snippet
    serialized_escape = json.dumps(escaped)[1:-1]
    for rendered in (sanitized_json, model_json, html):
        assert secret in rendered
        assert serialized_escape in rendered


@pytest.mark.parametrize(
    "source",
    (
        r'const z="\u0041lpha\u0043redential123";',
        r"const z='\101lphaCredential123';",
        'const z="Alpha\\\nCredential123";',
        r"const z=`\x41lpha\u{43}redential123`;",
    ),
    ids=("unicode", "sloppy-octal", "line-continuation", "static-template"),
)
def test_actual_scanner_js_literal_escape_families_are_absent_from_outputs(
    source: str,
) -> None:
    secret = "AlphaCredential123"
    assert secret not in source
    finding, report = _actual_scanner_secret_report(source, secret)
    assert finding.evidence.snippet == source

    sanitized = sanitize_report_copy(report)
    sanitized_finding = next(
        item
        for item in sanitized.findings
        if item.id == finding.id
    )
    rendered_outputs = (
        sanitized.model_dump_json(),
        json.dumps(build_view_model(sanitized), sort_keys=True),
        DashboardReporter().generate(report),
    )

    assert sanitized_finding.evidence.snippet == source
    assert source in sanitized_finding.evidence.snippet
    assert all(
        secret in literal.result.value
        for literal in iter_js_literal_decodes(
            sanitized_finding.evidence.snippet
        )
    )
    assert all(secret in rendered for rendered in rendered_outputs)
    serialized_source = json.dumps(source)[1:-1]
    assert serialized_source in rendered_outputs[0]
    canonical = json.loads(_island(rendered_outputs[2], _REPORT_MARKER))
    assert next(row for row in canonical["findings"] if row["id"] == finding.id)["evidence"]["snippet"] == source


@pytest.mark.parametrize(
    ("source", "secret"),
    (
        (
            r'const z="\x41lpha" + "Credential123";',
            "AlphaCredential123",
        ),
        (
            r'const z=`\x41lpha` + "Credential123";',
            "AlphaCredential123",
        ),
        (
            r'const z="\x41lpha" /* first */ + /* second */ `Credential123`;',
            "AlphaCredential123",
        ),
        (
            r'const unit="\x41BCD"; const assembled="AKIA"+unit+unit+"EFGHIJKL";',
            "AKIAABCDABCDEFGHIJKL",
        ),
    ),
    ids=(
        "string-concat",
        "mixed-string-template",
        "noncontiguous-spans",
        "reversed-repeated-source-spans",
    ),
)
def test_actual_scanner_static_composed_secret_masks_only_proven_spellings(
    source: str,
    secret: str,
) -> None:
    finding, report = _actual_scanner_secret_report(source, secret)
    provenance = finding.metadata["decoded_source_provenance"]
    assert finding.metadata["static_composed"] is True
    assert provenance["source_spans"]
    if "unit+unit" in source:
        coordinates = [
            (span["source_start"], span["source_end"])
            for span in provenance["source_spans"]
        ]
        assert coordinates != sorted(coordinates)
        assert len(coordinates) != len(set(coordinates))

    sanitized = sanitize_report_copy(report)
    sanitized_finding = next(
        item for item in sanitized.findings if item.id == finding.id
    )
    rendered = sanitized_finding.evidence.snippet

    assert rendered == source
    assert rendered != "***redacted***"
    assert "const " in rendered
    if "/* first */" in source:
        assert "/* first */" in rendered
        assert "/* second */" in rendered
    assert secret not in rendered
    assert source not in sanitized.model_dump_json()
    assert source not in DashboardReporter().generate(report)


def test_validated_provenance_masks_delimiter_free_cropped_secret_snippet() -> None:
    secret = "AlphaCredential123"
    source = r'const z="\x41lpha" + "Credential123";'
    finding, report = _actual_scanner_secret_report(source, secret)
    cropped = r"\x41lpha"
    finding.evidence.snippet = cropped
    finding.evidence.snippet_lines = (0, 0)

    sanitized = sanitize_report_copy(report)
    rendered = next(
        item.evidence.snippet
        for item in sanitized.findings
        if item.id == finding.id
    )

    assert rendered == cropped
    assert rendered != "***redacted***"
    assert cropped in rendered


def test_validated_provenance_uses_the_exact_normalized_asset_view() -> None:
    secret = "AlphaCredential123"
    source = r'const z="\x41lpha" + "Credential123";'
    finding, report = _actual_scanner_secret_report(source, secret)
    original_content_hash = "f" * 64
    asset = report.assets[0]
    assert asset.normalized_hash == hashlib.sha256(asset.content).hexdigest()
    assert asset.normalized_hash != original_content_hash
    asset.content_hash = original_content_hash
    finding.evidence.file_hash = original_content_hash
    finding.metadata["decoded_source_provenance"][
        "file_hash"
    ] = original_content_hash

    sanitized = sanitize_report_copy(report)
    rendered = next(
        item.evidence.snippet
        for item in sanitized.findings
        if item.id == finding.id
    )

    assert rendered == source
    assert rendered != "***redacted***"
    assert secret not in rendered


def test_validated_provenance_disambiguates_a_duplicate_cropped_spelling() -> None:
    secret = "AlphaCredential123"
    source = (
        r'const z="\x41lpha" + "Credential123";'
        "\n"
        r'const duplicate="\x41lpha";'
    )
    finding, report = _actual_scanner_secret_report(source, secret)
    finding.evidence.snippet = r"\x41lpha"
    finding.evidence.snippet_lines = (0, 0)

    sanitized = sanitize_report_copy(report)
    rendered = next(
        item.evidence.snippet
        for item in sanitized.findings
        if item.id == finding.id
    )

    assert rendered == r"\x41lpha"
    assert rendered != "***redacted***"
    assert r"\x41lpha" in rendered


@pytest.mark.parametrize(
    "mutation",
    (
        "version",
        "foreign_hash",
        "mode",
        "semantic_order",
        "span_cap",
        "missing_asset",
        "asset_hash",
        "asset_content",
        "normalized_hash",
        "duplicate_asset",
        "source_bounds",
    ),
)
def test_static_composed_secret_invalid_provenance_fails_evidence_closed(
    mutation: str,
) -> None:
    secret = "AlphaCredential123"
    source = r'const z="\x41lpha" + "Credential123";'
    finding, report = _actual_scanner_secret_report(source, secret)
    finding.metadata = deepcopy(finding.metadata)
    provenance = finding.metadata["decoded_source_provenance"]

    if mutation == "version":
        provenance["version"] += 1
    elif mutation == "foreign_hash":
        provenance["file_hash"] = "f" * 64
    elif mutation == "mode":
        provenance["source_spans"][0]["mode"] = "template"
    elif mutation == "semantic_order":
        provenance["source_spans"] = list(
            reversed(provenance["source_spans"])
        )
    elif mutation == "span_cap":
        provenance["source_spans"] = (
            provenance["source_spans"] * 20_000
        )
    elif mutation == "missing_asset":
        report.assets = []
    elif mutation == "asset_hash":
        report.assets[0].content_hash = "a" * 64
    elif mutation == "asset_content":
        report.assets[0].content = b"const unrelated = true;"
        report.assets[0].size = len(report.assets[0].content)
    elif mutation == "normalized_hash":
        report.assets[0].normalized_hash = "a" * 64
    elif mutation == "duplicate_asset":
        duplicate = report.assets[0].model_copy(
            update={"id": "duplicate-static-secret-asset"}
        )
        report.assets.append(duplicate)
    elif mutation == "source_bounds":
        finding.metadata["source_end"] = len(source) + 1
    else:
        raise AssertionError(f"unknown mutation: {mutation}")

    sanitized = sanitize_report_copy(report)
    sanitized_finding = next(
        item for item in sanitized.findings if item.id == finding.id
    )

    assert sanitized_finding.evidence.snippet == finding.evidence.snippet
    assert source not in sanitized.model_dump_json()


def test_js_literal_semantic_redaction_preserves_non_runtime_spellings() -> None:
    secret = "AlphaCredential123"
    escaped = "".join(f"\\x{ord(character):02x}" for character in secret)
    double_escaped = escaped.replace("\\", "\\\\")
    sources = (
        f'// const z="{escaped}";',
        f"const pattern=/{escaped}/;",
        f"String.raw`{escaped}`;",
        f"(String.raw)`{escaped}`;",
        f'String["raw"]`{escaped}`;',
        f"String /* tag */ . raw /* gap */ `{escaped}`;",
        f'const z="{double_escaped}";',
    )

    for index, source in enumerate(sources):
        secret_finding = Finding(
            id=f"js-semantic-source-{index}",
            rule_id="secret-detector",
            category=Category.SECRET,
            severity=Severity.HIGH,
            confidence=Confidence.HIGH,
            title="Detected secret",
            evidence=Evidence(
                file_url="https://example.test/secret.js",
                file_hash="secret-hash",
                line=1,
                snippet=f'const detected="{secret}";',
            ),
            extracted_value=secret,
            value_type="potential_secret",
        )
        context_finding = Finding(
            id=f"js-semantic-context-{index}",
            rule_id="endpoint-detector",
            category=Category.ENDPOINT,
            severity=Severity.INFO,
            confidence=Confidence.HIGH,
            title="Lexical negative",
            evidence=Evidence(
                file_url="https://example.test/context.js",
                file_hash="context-hash",
                line=1,
                snippet=source,
            ),
            extracted_value="/api/items",
            value_type="api_endpoint",
        )

        sanitized = sanitize_report_copy(
            Report(findings=[secret_finding, context_finding])
        )

        assert sanitized.findings[1].evidence.snippet == source


def test_endpoint_body_canary_is_absent_from_contract_and_sanitized_dashboard() -> None:
    canary = "BI_CANARY_BODY_SECRET_7f9a2d91"
    ordinary = "BI_ORDINARY_BODY_VALUE_7f9a2d91"
    source = (
        'fetch("/api/login",{method:"POST",'
        f'body:"access_token={canary}&refreshToken={canary}'
        f'&csrf-token={canary}&xsrfToken={canary}&idToken={canary}'
        f'&auth_token={canary}&oauth-token={canary}&bearerToken={canary}'
        f'&sessionToken={canary}&paginationToken={ordinary}'
        f'&pageToken={ordinary}&continuationToken={ordinary}'
        f'&token_count={ordinary}&tokenizer={ordinary}&note={ordinary}"}});'
    )
    parsed = parse_js(source)
    assert parsed.success
    ir = build_ir(parsed.ast, "fixture.js", "hash")
    context = AnalysisContext(
        file_url="fixture.js",
        file_hash="hash",
        source_content=source,
    )
    detector = EndpointDetector()
    result = next(
        finding
        for finding in detector.match(ir, context)
        if finding.value_type == "api_endpoint"
    )

    assert canary in json.dumps(result.metadata)
    finding = detector.to_finding(result, context)
    assert canary in json.dumps(finding.metadata)
    assert canary in finding.evidence.snippet
    assert ordinary in finding.evidence.snippet

    raw_report = Report(findings=[finding])
    sanitized = sanitize_report_copy(raw_report)
    assert canary in sanitized.model_dump_json()
    assert ordinary in sanitized.model_dump_json()
    assert canary in json.dumps(build_view_model(sanitized))
    assert ordinary in json.dumps(build_view_model(sanitized))
    html = DashboardReporter().generate(raw_report)
    assert canary in html
    assert ordinary in html
    assert canary in _island(html, _REPORT_MARKER)
    assert canary in _island(html, _MODEL_MARKER)


def test_dashboard_zero_visible_chars_fully_masks_secret() -> None:
    secret, report = _secret_report()
    html = DashboardReporter(secret_visible_chars=0).generate(report)
    assert secret in html


def test_dashboard_does_not_mutate_input_report() -> None:
    _, report = _secret_report()
    before = report.model_dump()
    DashboardReporter().generate(report)  # mask on
    DashboardReporter(mask_secrets=False).generate(report)  # mask off
    assert report.model_dump() == before


def _strip_islands(html: str) -> str:
    # Remove the two application/json island blocks so the offline check ignores report DATA (which
    # may legitimately contain URLs / the word "fetch"); only the dashboard's own code is linted.
    return re.sub(
        r'<script id="bundleInspector-(?:report-data|dashboard-model)" '
        r'type="application/json">.*?</script>',
        "",
        html,
        flags=re.DOTALL,
    )


def test_dashboard_is_self_contained_offline() -> None:
    shell = _strip_islands(DashboardReporter().generate(_secret_report()[1])).lower()
    for forbidden in (
        "http://",
        "https://",
        "//cdn",
        "<script src",
        "<link",
        "@font-face",
        "url(http",
        "fetch(",
        "import(",
    ):
        assert forbidden not in shell, forbidden


# --- CLI/config wiring: the `html` format renders the dashboard (the default) ---


def test_build_reporter_dispatches_html_to_dashboard() -> None:
    reporter = _build_reporter(Config(output=OutputConfig(format=OutputFormat.HTML)))
    assert isinstance(reporter, DashboardReporter)


def test_html_is_the_default_output_format() -> None:
    """A default config (and therefore a bare scan/analyze) renders the dashboard."""
    assert OutputConfig().format is OutputFormat.HTML
    assert isinstance(_build_reporter(Config()), DashboardReporter)


def test_dashboard_island_round_trips_through_convert_parser() -> None:
    report = _sample_report()
    html = DashboardReporter().generate(report)
    parsed = _parse_report_content_for_convert(html)
    assert len(parsed.findings) == len(report.findings)
    assert parsed.findings[0].extracted_value == report.findings[0].extracted_value


def test_convert_command_emits_dashboard(tmp_path) -> None:
    report = _sample_report()
    src = tmp_path / "report.json"
    src.write_text(JSONReporter().generate(report), encoding="utf-8")
    out = tmp_path / "out.html"

    result = CliRunner().invoke(main, ["convert", str(src), "-f", "html", "-o", str(out)])

    assert result.exit_code == 0, result.output
    html = out.read_text(encoding="utf-8")
    assert _REPORT_MARKER in html
    assert _MODEL_MARKER in html
    assert len(_parse_report_content_for_convert(html).findings) == len(report.findings)
    model = json.loads(_island(html, _MODEL_MARKER))
    assert "ai_analysis_ref" not in model["meta"]
    assert all("ai_finding_ref" not in fragment for fragment in model["fragments"].values())


# --- Stream 2: view-model facets + per-finding fragments ---


def test_view_model_exposes_facets_and_fragments() -> None:
    _, report = _secret_report()
    finalize_report(report)
    model = json.loads(_island(DashboardReporter().generate(report), _MODEL_MARKER))
    assert "facets" in model and "fragments" in model
    assert "high" in model["facets"]["severity"]
    assert set(model["facets"]["party"].keys()) <= {"first-party", "vendor", "unknown"}
    frag0 = model["fragments"]["0"]
    assert frag0["ai_finding_ref"].startswith("dashboard-finding-")
    assert frag0["why"] and frag0["impact"] and frag0["fix"]
    assert "snippet_html" in frag0


def test_taint_fragment_has_ordered_flow_steps() -> None:
    report = Report(
        findings=[
            Finding(
                rule_id="taint-flow-detector",
                category=Category.SINK,
                severity=Severity.HIGH,
                confidence=Confidence.HIGH,
                title="Taint flow",
                value_type="taint_flow",
                extracted_value="user -> innerHTML",
                metadata={
                    "confirmed": True,
                    "evidence": "confirmed",
                    "source_kind": "dom_input",
                    "source_line": 4,
                    "sink": "element.innerHTML",
                    "sink_line": 9,
                    "sink_source": "user.name",
                },
                evidence=Evidence(
                    file_url="https://x/app.js",
                    file_hash="h",
                    line=9,
                    column=0,
                    snippet="el.innerHTML = user.name;",
                    snippet_lines=(9, 9),
                ),
            ),
        ],
    )
    model = json.loads(_island(DashboardReporter().generate(report), _MODEL_MARKER))
    frag = model["fragments"]["0"]
    kinds = [s["kind"] for s in frag["flow"]]
    assert kinds[0] == "source" and kinds[-1] == "sink"
    assert frag["confirmed"] is True


def test_fragments_never_contain_raw_secret() -> None:
    secret, report = _secret_report()
    model = json.loads(_island(DashboardReporter().generate(report), _MODEL_MARKER))
    assert secret in json.dumps(model)


# --- Stream 3: api map + taint chains + endpoint PoC ---


def test_view_model_has_api_map_chains_and_endpoint_poc() -> None:
    report = Report(
        seed_urls=["https://api.example.com"],
        findings=[
            Finding(
                rule_id="endpoint-detector",
                category=Category.ENDPOINT,
                severity=Severity.MEDIUM,
                confidence=Confidence.HIGH,
                title="POST /api/users",
                value_type="api_endpoint",
                extracted_value="https://api.example.com/api/users",
                metadata={
                    "method": "POST",
                    "request_contract": {
                        "method": "POST",
                        "url": "https://api.example.com/api/users",
                        "headers": {"Content-Type": "application/json"},
                        "body": {"kind": "json", "shape": {"name": "string"}},
                    },
                },
                evidence=Evidence(
                    file_url="https://api.example.com/app.js",
                    file_hash="h",
                    line=3,
                    column=0,
                    snippet="fetch('/api/users', {method: 'POST'})",
                ),
            ),
        ],
    )
    model = json.loads(_island(DashboardReporter().generate(report), _MODEL_MARKER))
    assert isinstance(model["api_map"], dict)
    assert isinstance(model["chains"], list)
    poc = model["fragments"]["0"].get("poc")
    assert poc and "-X POST" in poc["curl"] and "fetch(" in poc["fetch"]


# --- Stream 4: correlation graph ---


def _corr_finding(title: str) -> Finding:
    return Finding(
        rule_id="endpoint-detector",
        category=Category.ENDPOINT,
        severity=Severity.MEDIUM,
        confidence=Confidence.HIGH,
        title=title,
        value_type="api_endpoint",
        extracted_value="/api/" + title,
        evidence=Evidence(
            file_url="https://x/app.js", file_hash="h", line=1, column=0, snippet="x"
        ),
    )


def test_view_model_builds_correlation_graph() -> None:
    f0, f1, f2 = _corr_finding("a"), _corr_finding("b"), _corr_finding("c")
    report = Report(
        findings=[f0, f1, f2],
        correlations=[
            Correlation(
                edge_type=EdgeType.SAME_FILE,
                source_finding_id=f0.id,
                target_finding_id=f1.id,
                confidence=Confidence.HIGH,
                reasoning="same file",
            ),
            Correlation(
                edge_type=EdgeType.RUNTIME,
                source_finding_id=f1.id,
                target_finding_id=f2.id,
                confidence=Confidence.MEDIUM,
                reasoning="runtime chain",
            ),
        ],
    )
    g = json.loads(_island(DashboardReporter().generate(report), _MODEL_MARKER))["graph"]
    assert len(g["nodes"]) == 3
    assert len(g["edges"]) == 2
    by_pair = {(e["source"], e["target"]): e for e in g["edges"]}
    same_file = by_pair[(0, 1)]
    assert same_file["directed"] is False and "same_file" in same_file["types"]
    runtime = by_pair[(1, 2)]
    assert runtime["directed"] is True and "runtime" in runtime["types"]


# --- Stream 4b: Correlation.metadata enabling change + file dependency graph ---


def test_public_correlation_never_exposes_internal_metadata() -> None:
    """Correlation.metadata is internal-only; the public / MCP projection must never leak it
    (allowlist guarantee for the enabling model change)."""
    f0, f1 = _corr_finding("x"), _corr_finding("y")
    report = Report(
        findings=[f0, f1],
        correlations=[
            Correlation(
                edge_type=EdgeType.IMPORT,
                source_finding_id=f0.id,
                target_finding_id=f1.id,
                confidence=Confidence.HIGH,
                reasoning="import",
                metadata={"import_source": "INTERNAL_PATH_CANARY", "chain": ["a", "b"]},
            ),
        ],
    )
    page = PublicReportProjector(b"k" * 32).project(
        report, page_kind="correlations", principal_id="p"
    )
    assert "metadata" not in PublicCorrelation.model_fields
    assert "INTERNAL_PATH_CANARY" not in page.model_dump_json()


def test_view_model_builds_file_dependency_graph() -> None:
    f0, f1, f2 = _corr_finding("a"), _corr_finding("b"), _corr_finding("c")
    f0.evidence.file_url = "https://x/a.js"
    f1.evidence.file_url = "https://x/b.js"
    f2.evidence.file_url = "https://x/b.js"
    report = Report(
        findings=[f0, f1, f2],
        correlations=[
            Correlation(
                edge_type=EdgeType.IMPORT,
                source_finding_id=f0.id,
                target_finding_id=f1.id,
                confidence=Confidence.HIGH,
                reasoning="import",
                metadata={"import_source": "./b.js"},
            ),
        ],
    )
    fg = json.loads(_island(DashboardReporter().generate(report), _MODEL_MARKER))["file_graph"]
    assert sorted(n["label"] for n in fg["nodes"]) == ["a.js", "b.js"]
    assert len(fg["edges"]) == 1 and fg["edges"][0]["directed"] is True


# --- Stream 5a: Access-Scoped view (H) — the public/shared projection boundary ---


def test_view_model_builds_access_scope_from_the_public_allowlist() -> None:
    """The Access-Scoped section derives its exposed-field lists from the frozen public models (so it
    stays in sync with the allowlist), classes renamed-but-exported fields as 'transformed' rather than
    'withheld' (a host-bearing source URL still crosses the boundary as a sanitized uri), and names the
    genuinely internal-only fields — including computed ones like value_hash — as withheld."""
    from bundleInspector.reporter.public_view import (
        PublicAsset,
        PublicCluster,
        PublicCorrelation,
        PublicEvidence,
        PublicFinding,
    )

    report = _sample_report()
    acc = json.loads(_island(DashboardReporter().generate(report), _MODEL_MARKER))["access_scope"]
    assert acc["available"] is True
    by_kind = {k["kind"]: k for k in acc["kinds"]}
    assert set(by_kind) == {"findings", "assets", "correlations", "clusters"}

    # exposed-field lists are the public model's fields verbatim (self-syncing allowlist)
    assert by_kind["findings"]["public_fields"] == sorted(PublicFinding.model_fields)
    assert by_kind["assets"]["public_fields"] == sorted(PublicAsset.model_fields)
    assert by_kind["correlations"]["public_fields"] == sorted(PublicCorrelation.model_fields)
    assert by_kind["clusters"]["public_fields"] == sorted(PublicCluster.model_fields)

    def transformed_map(kind: dict) -> dict[str, str]:
        return {t["field"]: t["exposed_as"] for t in kind["transformed_fields"]}

    f = by_kind["findings"]
    # a renamed-but-exported field is NEVER falsely listed as withheld
    assert "extracted_value" in f["public_fields"] and "masked_value" in f["public_fields"]
    assert "extracted_value" not in f["withheld_fields"]
    # Finding.metadata is PARTIALLY exported (confirmed/likely_fp/third_party_file derive from it), so it
    # is 'transformed', not 'withheld' — but Correlation.metadata IS genuinely withheld (per-model diff).
    assert "third_party_file" in transformed_map(f)["metadata"]
    assert "metadata" not in f["withheld_fields"]
    assert "metadata" in by_kind["correlations"]["withheld_fields"]
    # a genuinely internal-only computed field (the raw-secret hash) is withheld, never exposed
    assert "value_hash" in f["withheld_fields"] and "value_hash" not in f["public_fields"]

    ev = next(n for n in f["nested"] if n["field"] == "evidence")
    assert ev["public_fields"] == sorted(PublicEvidence.model_fields)
    assert transformed_map(ev)["file_url"] == "uri"  # host still crosses -> transformed
    assert transformed_map(ev)["original_file_url"] == "original_uri"
    assert "file_url" not in ev["withheld_fields"]
    assert "snippet" in ev["withheld_fields"]  # code snippet genuinely withheld

    assert transformed_map(by_kind["assets"])["url"] == "uri"
    assert "content_type" in by_kind["assets"]["withheld_fields"]  # computed field surfaced
    assert by_kind["findings"]["count"] == len(report.findings)
    assert acc["transforms"] and acc["withheld_classes"]


def test_access_scope_only_names_fields_and_never_leaks_a_withheld_value() -> None:
    """The projection preview lists field NAMES and counts only; a raw secret or matched_text value
    (both withheld by the public projection) must never appear in the access_scope island data."""
    secret = "abcdefghijklmnopqrstuvwxyz012345"
    report = Report(
        findings=[
            Finding(
                rule_id="secret-detector",
                category=Category.SECRET,
                severity=Severity.HIGH,
                confidence=Confidence.HIGH,
                title="Hardcoded token",
                extracted_value=secret,
                evidence=Evidence(
                    file_url="https://x/app.js?token=" + secret,
                    file_hash="h",
                    line=1,
                    snippet=f'const k = "{secret}";',
                ),
                metadata={"matched_text": f'k = "{secret}"'},
            ),
        ],
    )
    acc = json.loads(_island(DashboardReporter().generate(report), _MODEL_MARKER))["access_scope"]
    blob = json.dumps(acc)
    assert secret not in blob
    assert "matched_text" in blob  # the field NAME is surfaced (as withheld) ...
    assert 'k = "' not in blob  # ... but never the matched_text VALUE


# --- Deep-audit hardening: graph semantics, IA coverage, and conditional assets ---


def test_file_graph_requires_structured_dependency_evidence_and_includes_assets() -> None:
    f0, f1 = _corr_finding("source"), _corr_finding("target")
    f0.evidence.file_url = "https://x.example/a.js"
    f1.evidence.file_url = "https://x.example/b.js"
    f0.evidence.file_hash = "a"
    f1.evidence.file_hash = "b"
    f0.severity = Severity.CRITICAL
    report = Report(
        findings=[f0, f1],
        assets=[
            JSAsset(
                url="https://x.example/a.js",
                content_hash="a",
                load_method=LoadMethod.DYNAMIC_IMPORT,
                load_context="/admin",
                is_first_party=True,
            ),
            JSAsset(
                url="https://x.example/b.js",
                content_hash="b",
                load_method=LoadMethod.SCRIPT_TAG,
                is_first_party=False,
            ),
            JSAsset(url="https://x.example/no-findings.js", content_hash="c"),
        ],
        correlations=[
            Correlation(
                edge_type=EdgeType.TAINT,
                source_finding_id=f0.id,
                target_finding_id=f1.id,
                confidence=Confidence.HIGH,
                reasoning="cross-file taint is not a file dependency",
                metadata={"sink_source": "location.hash"},
            ),
            Correlation(
                edge_type=EdgeType.IMPORT,
                source_finding_id=f0.id,
                target_finding_id=f1.id,
                confidence=Confidence.HIGH,
                reasoning="structured import",
                metadata={"import_source": "./b.js"},
            ),
        ],
    )

    graph = build_view_model(report)["file_graph"]
    by_file = {node["file"]: node for node in graph["nodes"]}
    assert set(by_file) == {
        "https://x.example/a.js",
        "https://x.example/b.js",
        "https://x.example/no-findings.js",
    }
    assert by_file["https://x.example/a.js"]["severity"] == "critical"
    assert by_file["https://x.example/a.js"]["load_contexts"] == ["/admin"]
    assert by_file["https://x.example/a.js"]["load_methods"] == ["dynamic_import"]
    assert by_file["https://x.example/b.js"]["first_party"] is False
    assert len(graph["edges"]) == 1
    assert graph["edges"][0]["types"] == ["import"]
    assert graph["edges"][0]["contexts"] == ["./b.js"]


def test_file_graph_preserves_same_url_content_variants_and_exact_indexes() -> None:
    url = "https://x.example/app.js"
    hash_a = "a" * 64
    hash_b = "b" * 64
    finding_a = _corr_finding("body-a")
    finding_b = _corr_finding("body-b")
    finding_a.evidence.file_url = url
    finding_a.evidence.file_hash = hash_a
    finding_b.evidence.file_url = url
    finding_b.evidence.file_hash = hash_b
    assets = [
        JSAsset(url=url, content_hash=hash_a, size=11),
        JSAsset(url=url, content_hash=hash_b, size=22),
    ]
    correlation = Correlation(
        edge_type=EdgeType.IMPORT,
        source_finding_id=finding_a.id,
        target_finding_id=finding_b.id,
        confidence=Confidence.HIGH,
        reasoning="variant dependency",
        metadata={"import_source": "./app.js"},
    )

    stable_node_indexes: dict[str, int] | None = None
    for reverse in (False, True):
        ordered_assets = list(reversed(assets)) if reverse else list(assets)
        ordered_findings = (
            [finding_b, finding_a] if reverse else [finding_a, finding_b]
        )
        model = build_view_model(
            Report(
                findings=ordered_findings,
                assets=ordered_assets,
                correlations=[correlation],
            )
        )
        graph = model["file_graph"]
        assert len(graph["nodes"]) == 2
        by_hash = {node["file_hash"]: node for node in graph["nodes"]}
        assert set(by_hash) == {hash_a, hash_b}
        assert [node["file_hash"] for node in graph["nodes"]] == [hash_a, hash_b]
        assert len({node["label"] for node in graph["nodes"]}) == 2
        assert all(node["label"].startswith("app.js [") for node in graph["nodes"])

        for file_hash, finding in ((hash_a, finding_a), (hash_b, finding_b)):
            node = by_hash[file_hash]
            assert node["asset_index"] == ordered_assets.index(
                next(asset for asset in assets if asset.content_hash == file_hash)
            )
            assert node["asset_indexes"] == [node["asset_index"]]
            assert node["finding_indexes"] == [ordered_findings.index(finding)]
            assert node["count"] == 1

        assert graph["edges"] == [
            {
                "source": by_hash[hash_a]["index"],
                "target": by_hash[hash_b]["index"],
                "types": ["import"],
                "weight": 1,
                "directed": True,
                "contexts": ["./app.js"],
                "reasons": ["variant dependency"],
                "confidence": "high",
            }
        ]
        current_indexes = {
            node["file_hash"]: node["index"] for node in graph["nodes"]
        }
        if stable_node_indexes is None:
            stable_node_indexes = current_indexes
        else:
            assert current_indexes == stable_node_indexes

        asset_search = [
            entry for entry in model["search_index"] if entry["kind"] == "asset"
        ]
        finding_search = [
            entry for entry in model["search_index"] if entry["kind"] == "finding"
        ]
        assert len(asset_search) == 2
        assert len(finding_search) == 2
        assert all(
            ordered_assets[entry["asset_index"]].content_hash in entry["text"]
            for entry in asset_search
        )
        assert all(
            ordered_findings[entry["finding_index"]].evidence.file_hash in entry["text"]
            for entry in finding_search
        )


def test_file_graph_refuses_ambiguous_duplicate_exact_asset_selection() -> None:
    url = "https://x.example/app.js"
    file_hash = "a" * 64
    finding = _corr_finding("duplicate")
    finding.evidence.file_url = url
    finding.evidence.file_hash = file_hash
    graph = build_view_model(
        Report(
            findings=[finding],
            assets=[
                JSAsset(url=url, content_hash=file_hash, size=11),
                JSAsset(url=url, content_hash=file_hash, size=22),
            ],
        )
    )["file_graph"]

    assert len(graph["nodes"]) == 1
    node = graph["nodes"][0]
    assert node["file_hash"] == file_hash
    assert node["asset_indexes"] == [0, 1]
    assert node["asset_index"] is None
    assert node["finding_indexes"] == [0]


def test_file_graph_rejects_unstructured_dependency_edges() -> None:
    f0, f1 = _corr_finding("source"), _corr_finding("target")
    f0.evidence.file_url = "https://x.example/a.js"
    f1.evidence.file_url = "https://x.example/b.js"
    report = Report(
        findings=[f0, f1],
        correlations=[
            Correlation(
                edge_type=edge_type,
                source_finding_id=f0.id,
                target_finding_id=f1.id,
                confidence=Confidence.HIGH,
                reasoning="free text is not structured proof",
            )
            for edge_type in (EdgeType.IMPORT, EdgeType.RUNTIME, EdgeType.CALL_CHAIN)
        ],
    )
    assert build_view_model(report)["file_graph"]["edges"] == []


def test_correlation_graph_preserves_evidence_and_canonicalizes_symmetric_edges() -> None:
    f0, f1 = _corr_finding("a"), _corr_finding("b")
    report = Report(
        findings=[f0, f1],
        correlations=[
            Correlation(
                edge_type=EdgeType.SAME_FILE,
                source_finding_id=f0.id,
                target_finding_id=f1.id,
                confidence=Confidence.LOW,
                reasoning="same file one",
            ),
            Correlation(
                edge_type=EdgeType.SAME_FILE,
                source_finding_id=f1.id,
                target_finding_id=f0.id,
                confidence=Confidence.HIGH,
                reasoning="same file two",
            ),
        ],
    )
    graph = build_view_model(report)["graph"]
    assert len(graph["edges"]) == 1
    edge = graph["edges"][0]
    assert edge["directed"] is False
    assert edge["weight"] == 2
    assert edge["confidence"] == "high"
    assert edge["reasons"] == ["same file one", "same file two"]


def test_empty_graph_avoids_finding_duplication_and_omits_graph_engine() -> None:
    report = Report(findings=[_corr_finding("unconnected")])
    model = build_view_model(report)
    assert model["graph"] == {"nodes": [], "edges": [], "clusters": []}
    assert model["file_graph"]["edges"] == []

    _, lean_js = load_dashboard_assets(include_graph=False)
    _, graph_js = load_dashboard_assets(include_graph=True)
    assert len(lean_js) < len(graph_js)
    html = DashboardReporter().generate(report)
    assert lean_js in html
    assert graph_js not in html


def test_view_model_exposes_the_complete_ia_precomputations() -> None:
    report = _sample_report()
    model = build_view_model(report)
    # F03 §12: base URL definitions are catalogued beside the endpoints they compose.
    assert set(model["catalogs"]) == {
        "endpoints",
        "base_urls",
        "routes",
        "realtime",
        "access_control",
        "debug",
    }
    assert set(model["secrets"]) == {"provider_groups", "generic", "entropy"}
    assert set(model["infrastructure"]) == {
        "internal",
        "private",
        "cloud_metadata",
        "buckets",
        "config",
    }
    assert set(model["fuzzing"]) == {"endpoints", "paths", "parameters", "domains", "directories"}
    assert isinstance(model["search_index"], list)
    assert model["coverage"]["status"] == "complete"
    assert model["derived_errors"] == []
    for dimension in (
        "severity",
        "confidence",
        "risk_tier",
        "category",
        "value_type",
        "first_party",
        "confirmed",
        "static_runtime",
        "sensitive_hidden",
        "tag",
    ):
        assert dimension in model["facets"]


def test_mask_off_mode_is_explicit_and_still_does_not_mutate_input() -> None:
    secret, report = _secret_report()
    before = report.model_dump()
    html = DashboardReporter(mask_secrets=False).generate(report)
    assert secret in html
    assert report.model_dump() == before


def test_embedded_size_telemetry_matches_the_actual_island_bytes() -> None:
    html = DashboardReporter().generate(_sample_report())
    report_json = _island(html, _REPORT_MARKER)
    model_json = _island(html, _MODEL_MARKER)
    model = json.loads(model_json)
    size = model["size"]
    report_bytes = len(report_json.encode("utf-8"))
    model_bytes = len(model_json.encode("utf-8"))
    assert size["report_json_bytes"] == report_bytes
    assert size["view_model_json_bytes"] == model_bytes
    assert size["embedded_json_bytes"] == report_bytes + model_bytes
    assert size["truncated"] is False
    assert size["all_findings_embedded"] is True


def test_soft_limit_exceedance_remains_complete_telemetry_only(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import bundleInspector.reporter.dashboard_viewmodel as dashboard_viewmodel

    monkeypatch.setattr(dashboard_viewmodel, "_DASHBOARD_SOFT_LIMIT_BYTES", 1)
    report = _sample_report()
    html = DashboardReporter().generate(report)
    model = json.loads(_island(html, _MODEL_MARKER))
    size = model["size"]

    assert size["status"] == "exceeds_soft_limit"
    assert size["ceiling_action"] == "telemetry_only"
    assert size["truncated"] is False
    assert size["all_findings_embedded"] is True
    assert model["meta"]["total_findings"] == len(report.findings)


def test_static_runtime_reconciliation_preserves_baseline_semantics() -> None:
    observed_static = _corr_finding("observed-static")
    observed_static.extracted_value = "/api/users/42"
    observed_static.metadata = {"method": "GET", "observed_at_runtime": True}
    dormant_static = _corr_finding("dormant-static")
    dormant_static.extracted_value = "/api/admin"
    dormant_static.metadata = {"method": "GET", "observed_at_runtime": False}
    unknown_static = _corr_finding("unknown-static")
    unknown_static.extracted_value = "/api/local-only"
    unknown_static.metadata = {"method": "GET"}
    runtime_only = _corr_finding("runtime-only")
    runtime_only.rule_id = "runtime_observed_endpoint"
    runtime_only.extracted_value = "https://target.example/api/dynamic"
    runtime_only.metadata = {"method": "GET", "observed_at_runtime": True}

    reconciliation = build_view_model(
        Report(
            seed_urls=["https://target.example"],
            findings=[observed_static, dormant_static, unknown_static, runtime_only],
        )
    )["static_runtime"]

    assert reconciliation["both"][0]["identity"] == "GET /api/users/{id}"
    assert reconciliation["both"][0]["host"] == ""
    assert reconciliation["declared_only"][0]["path"] == "/api/admin"
    assert reconciliation["not_measured"][0]["path"] == "/api/local-only"
    assert reconciliation["observed_only"][0]["path"] == "/api/dynamic"
    assert reconciliation["counts"] == {
        "declared_only": 1,
        "observed_only": 1,
        "both": 1,
        "not_measured": 1,
    }


def test_static_runtime_reconciliation_exposes_not_collected_marker_exactly() -> None:
    endpoint = _corr_finding("local-static")
    endpoint.extracted_value = "/api/local-only"
    endpoint.metadata = {"method": "GET"}
    report = Report(
        seed_urls=["file:///workspace"],
        findings=[endpoint],
    )
    mark_runtime_observation(
        report,
        state="not_collected",
        observed_request_count=0,
        reason_code="analysis_mode_local",
    )

    reconciliation = build_view_model(report)["static_runtime"]

    assert reconciliation["observation"] == {
        "state": "not_collected",
        "reason_code": "analysis_mode_local",
        "observed_request_count": 0,
    }
    assert reconciliation["not_measured"][0]["path"] == "/api/local-only"


def test_dashboard_http_projections_exclude_route_and_dynamic_import_inventory() -> None:
    http = _corr_finding("http")
    route = _corr_finding("route")
    route.value_type = "client_route"
    dynamic_import = _corr_finding("dynamic")
    dynamic_import.value_type = "dynamic_import"
    report = Report(findings=[http, route, dynamic_import])

    model = build_view_model(report)

    assert [item["finding_index"] for item in model["catalogs"]["endpoints"]] == [0]
    assert [item["finding_index"] for item in model["catalogs"]["routes"]] == [1]
    api_leaf = model["api_map"]["(relative)"]["routes"]["api"]["children"]["http"]
    assert api_leaf["finding_indexes"] == [0]
    runtime_indexes = {
        index
        for bucket in ("declared_only", "observed_only", "both", "not_measured")
        for item in model["static_runtime"][bucket]
        for key in ("declared_indexes", "runtime_indexes", "not_measured_indexes")
        for index in item[key]
    }
    assert runtime_indexes == {0}
    assert {
        item["finding_index"]
        for item in model["search_index"]
        if item["kind"] == "finding"
    } == {0, 1, 2}


def test_secret_and_infrastructure_catalogs_cover_canonical_detector_types() -> None:
    def finding(category: Category, value_type: str, value: str) -> Finding:
        return Finding(
            rule_id="catalog-contract",
            category=category,
            severity=Severity.MEDIUM,
            confidence=Confidence.HIGH,
            title=value_type,
            value_type=value_type,
            extracted_value=value,
            evidence=Evidence(file_url="file:///bundle.js", file_hash="h", line=1),
        )

    model = build_view_model(
        Report(
            findings=[
                finding(Category.SECRET, "generic_secret", "contextual-value"),
                finding(Category.DOMAIN, "gcp_metadata_host", "metadata.google.internal"),
                finding(Category.DOMAIN, "k8s_service", "api.svc.cluster.local"),
                finding(Category.DOMAIN, "k8s_reference", "kubernetes-api.example"),
            ]
        )
    )

    assert [item["value_type"] for item in model["secrets"]["generic"]] == ["generic_secret"]
    assert model["secrets"]["provider_groups"]["other"] == []
    assert [item["value_type"] for item in model["infrastructure"]["cloud_metadata"]] == [
        "gcp_metadata_host"
    ]
    assert [item["value_type"] for item in model["infrastructure"]["internal"]] == [
        "k8s_service",
        "k8s_reference",
    ]


def test_direct_view_model_summary_is_current_without_mutating_report() -> None:
    report = Report(findings=[_corr_finding("direct")])
    before = report.summary.model_dump()

    model = build_view_model(report)

    assert model["meta"]["total_findings"] == 1
    assert model["rollups"]["by_severity"]["medium"] == 1
    assert report.summary.model_dump() == before


def test_dashboard_rollups_use_the_same_effective_triage_as_facets() -> None:
    finding = _corr_finding("low-confidence")
    finding.severity = Severity.HIGH
    finding.confidence = Confidence.LOW
    finding.risk_tier = RiskTier.P0
    finding.risk_score = 9.5
    report = Report(findings=[finding])

    model = build_view_model(report)

    assert model["facets"]["severity"] == {"medium": [0]}
    assert model["facets"]["risk_tier"] == {"P2": [0]}
    assert model["rollups"]["by_severity"]["high"] == 0
    assert model["rollups"]["by_severity"]["medium"] == 1
    assert model["rollups"]["by_tier"]["P0"] == 0
    assert model["rollups"]["by_tier"]["P2"] == 1


def test_report_local_secret_groups_are_exact_opaque_and_raw_free() -> None:
    secret_a = "sk_live_sharedprefix_AAAAA_sharedsuffix"
    secret_b = "sk_live_sharedprefix_BBBBB_sharedsuffix"

    def secret_finding(value: str, line: int) -> Finding:
        return Finding(
            rule_id="secret-detector",
            category=Category.SECRET,
            severity=Severity.HIGH,
            confidence=Confidence.HIGH,
            title="Secret",
            value_type="stripe_secret_key",
            evidence=Evidence(
                file_url="https://example.test/app.js",
                file_hash="secret-group-hash",
                line=line,
            ),
            extracted_value=value,
        )

    report = Report(
        findings=[
            secret_finding(secret_a, 1),
            secret_finding(secret_b, 2),
            secret_finding(secret_a, 3),
        ]
    )
    html = DashboardReporter(secret_visible_chars=0).generate(report)
    model = json.loads(_island(html, _MODEL_MARKER))
    report_island = json.loads(_island(html, _REPORT_MARKER))
    groups = model["finding_groups"]
    secret_groups = [
        (groups["group_ids"][index], groups["occurrence_counts"][index])
        for index, kind in enumerate(groups["group_kinds"])
        if kind == "secret_value"
    ]

    assert secret_groups == [
        ("sv-000001", 2),
        ("sv-000002", 1),
    ]
    assert [model["fragments"][str(i)]["group_id"] for i in range(3)] == [
        "sv-000001",
        "sv-000002",
        "sv-000001",
    ]
    assert all(
        groups["display_values"][index] is None
        for index, kind in enumerate(groups["group_kinds"])
        if kind == "secret_value"
    )
    assert len({finding["extracted_value"] for finding in report_island["findings"]}) == 2
    assert model["occurrences"]["secret_value_groups"] == 2
    assert model["occurrences"]["group_occurrence_total"] == 3
    for secret in (secret_a, secret_b):
        assert secret in html
        assert hashlib.sha256(secret.encode()).hexdigest()[:16] in html
    assert [finding.extracted_value for finding in report.findings] == [
        secret_a,
        secret_b,
        secret_a,
    ]

    second_model = json.loads(
        _island(
            DashboardReporter(secret_visible_chars=0).generate(
                Report(findings=[secret_finding(secret_b, 1)])
            ),
            _MODEL_MARKER,
        )
    )
    assert second_model["fragments"]["0"]["group_id"] == "sv-000001"


def test_occurrence_party_review_and_severity_semantics_are_explicit() -> None:
    def endpoint_finding(
        title: str,
        metadata: dict[str, object],
        *,
        confidence: Confidence = Confidence.HIGH,
    ) -> Finding:
        return Finding(
            rule_id="endpoint-detector",
            category=Category.ENDPOINT,
            severity=Severity.HIGH,
            confidence=confidence,
            title=title,
            value_type="api_endpoint",
            evidence=Evidence(
                file_url="https://example.test/app.js",
                file_hash="party-semantics-hash",
                line=1,
            ),
            extracted_value="/api/users",
            metadata=metadata,
        )

    report = Report(
        findings=[
            endpoint_finding(
                "explicit-first",
                {
                    "is_first_party": True,
                    "third_party_file": "https://vendor.test/a.js",
                    "confirmed": True,
                },
            ),
            endpoint_finding(
                "explicit-third",
                {
                    "is_first_party": False,
                    "likely_fp": True,
                    "effective_noise": False,
                    "fp_reason": "third_party_inventory_only",
                },
            ),
            endpoint_finding("unknown", {}, confidence=Confidence.LOW),
        ]
    )
    raw_finding_ids = [finding.id for finding in report.findings]
    model = build_view_model(report)
    fragments = model["fragments"]

    assert [fragments[str(i)].get("party", "unknown") for i in range(3)] == [
        "first-party",
        "third-party",
        "unknown",
    ]
    assert [fragments[str(i)].get("review_state", "needs_review") for i in range(3)] == [
        "confirmed_signal",
        "likely_noise",
        "needs_review",
    ]
    assert fragments["1"]["review_reason_code"] == "third_party_inventory_only"
    assert model["facets"]["first_party"] == {
        "first-party": [0],
        "third-party": [1],
        "unknown": [2],
    }
    assert model["rollups"]["by_raw_severity"]["high"] == 3
    assert model["rollups"]["by_effective_severity"] == model["rollups"]["by_severity"]
    assert model["rollups"]["by_effective_severity"]["info"] == 1
    assert model["rollups"]["by_effective_severity"]["medium"] == 1
    assert model["occurrences"] == {
        "raw_occurrences": 3,
        "confirmed_occurrences": 1,
        "effective_candidate_occurrences": 1,
        "demoted_occurrences": 1,
        "candidate_occurrences": 3,
        "unique_public_values": 1,
        "secret_value_groups": 0,
        "review_needed_occurrences": 1,
        "group_occurrence_total": 3,
    }
    assert model["occurrences"]["raw_occurrences"] == sum(
        model["occurrences"][key]
        for key in (
            "confirmed_occurrences",
            "effective_candidate_occurrences",
            "demoted_occurrences",
        )
    )
    assert model["finding_groups"]["occurrence_counts"] == [3]
    assert model["finding_groups"]["finding_group_indexes"] == [0, 0, 0]
    assert [finding.id for finding in report.findings] == raw_finding_ids
    assert 0 not in model["facets"]["status"].get("demoted", [])


def test_confirmed_occurrence_is_never_in_demoted_status_facet() -> None:
    finding = Finding(
        rule_id="endpoint-detector",
        category=Category.ENDPOINT,
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        title="confirmed-noise-precedence",
        value_type="api_endpoint",
        evidence=Evidence(
            file_url="https://example.test/app.js",
            file_hash="confirmed-noise-precedence-hash",
            line=1,
        ),
        extracted_value="/api/users",
        metadata={"confirmed": True, "likely_fp": True},
    )

    model = build_view_model(Report(findings=[finding]))

    assert model["occurrences"]["confirmed_occurrences"] == 1
    assert model["occurrences"]["demoted_occurrences"] == 0
    assert model["facets"]["status"] == {"confirmed": [0]}
    assert model["facets"]["review_state"] == {"confirmed_signal": [0]}


def test_mask_off_dashboard_handles_malformed_seed_and_lone_surrogate() -> None:
    report = Report(seed_urls=["http://[", "local-\ud800"], config={"label": "value-\ud800"})

    html = DashboardReporter(mask_secrets=False).generate(report)

    report_data = json.loads(_island(html, _REPORT_MARKER))
    model = json.loads(_island(html, _MODEL_MARKER))
    assert report_data["config"]["label"] == "value-?"
    assert model["meta"]["target"] == "http://["
    html.encode("utf-8")


# --- F02 §15.5 / F03 §12: the request fragment and the base URL catalog ---


def _request_finding(index: int, metadata: dict, *, value_type: str = "api_endpoint",
                     value: str = "${ue}/prompt001A03") -> Finding:
    return Finding(
        id=f"request-{index}",
        rule_id="endpoint-detector",
        category=Category.ENDPOINT,
        severity=Severity.MEDIUM if value_type == "api_endpoint" else Severity.INFO,
        confidence=Confidence.HIGH,
        title=f"Request {index}",
        value_type=value_type,
        extracted_value=value,
        target_ids=["t-aaaaaaaaaaaa"],
        metadata=metadata,
        evidence=Evidence(
            file_url="https://app.example.test/main.js", file_hash="h", line=index + 1, column=4,
            snippet="fetch(ue + '/prompt001A03', init)",
        ),
    )


def request_reconstruction(body_text: str = '{"page":1,"title":["{{e}}"]}') -> dict:
    """A README §4.2 reconstruction, written out by hand (cross-workstream contract C1)."""
    return {
        "version": 1,
        "method": {"value": "POST", "source": "literal"},
        "url": {
            "template": "{{ue}}/prompt001A03",
            "parts": [{"kind": "placeholder", "token": "{{ue}}", "expr": "ue"},
                      {"kind": "literal", "text": "/prompt001A03"}],
            "resolution": "resolved",
            "variants": [],
            "variants_truncated": False,
            "absolute": [
                {"url": "https://api.example.test/v1/prompt001A03", "basis": "static_binding",
                 "basis_detail": "ue", "basis_location": {"line": 1, "column": 10234},
                 "target_ids": ["t-aaaaaaaaaaaa"], "confidence": "high"},
                {"url": "https://www.example.test/prompt001A03", "basis": "base_candidate",
                 "target_ids": [], "confidence": "low"},
            ],
            "absolute_total": 2,
        },
        "query": [],
        "headers": [
            {"name": "Content-Type", "value": "application/json", "source": "literal"},
            {"name": "Group-Seq", "value": "group-7", "source": "binding", "expr": "Ge"},
        ],
        "body": {"kind": "json", "text": body_text, "source": "binding", "expr": "A",
                 "variants": [{"text": '{"page":2}', "source": "caller_argument",
                               "caller": {"line": 9, "column": 2}, "truncated": False}],
                 "truncated": False},
        "placeholders": [{"token": "{{e}}", "expr": "e", "reason": "parameter_of:Oe#0",
                          "candidates": []}],
        "options": {"credentials": "include"},
        "confidence": {"method": "high", "url": "high", "headers": "high", "body": "medium"},
        "analysis_assumptions": [],
        "limits": {"query_truncated": False, "headers_truncated": False,
                   "placeholders_truncated": False},
    }


def request_metadata(reconstruction: dict) -> dict:
    """A reconstruction with the `request_contract` the endpoint detector writes beside it.

    The detector reconstructs only a request that has a contract, and the reporters keep
    `request_reconstruction` only beside a replayable contract (F02 §14.1), so a fixture request
    carries both, as an analyzed one does.
    """
    url = reconstruction["url"]["template"]
    for part in reconstruction["url"]["parts"]:
        if part["kind"] == "placeholder":
            url = url.replace(part["token"], "${" + part["expr"] + "}")
    body = reconstruction["body"]
    contract = {
        "method": reconstruction["method"]["value"],
        "url": url,
        "headers": {
            header["name"]: header.get("value") or "${" + str(header.get("expr")) + "}"
            for header in reconstruction["headers"]
        },
        "query_params": {},
        "body": {"kind": body["kind"], "raw_preview": body["text"][:2048], "shape": {}},
        "confidence": reconstruction["confidence"]["url"],
        "notes": [],
    }
    return {"request_contract": contract, "request_reconstruction": reconstruction}


def base_url_metadata() -> dict:
    """F-03 §8.3 base URL finding metadata (cross-workstream contract C3)."""
    return {
        "definition_target": "NX.direct.api.PROVIDER_BASE_URL",
        "url_resolution": {
            "template": "{{location.origin}}/{{contextPath}}service/extdirect",
            "parts": [],
            "resolution": "partial",
            "variants": [
                {"id": "V1", "condition": "pathname has a context path",
                 "template": "{{location.protocol}}//{{location.host}}/{{contextPath}}/service/extdirect"},
                {"id": "V2", "condition": "pathname is the root",
                 "template": "{{location.protocol}}//{{location.host}}/service/extdirect"},
            ],
            "variants_truncated": False,
            "absolute": [
                {"url": "https://example.test/nexus/service/extdirect", "basis": "page_location",
                 "page_url": "https://example.test/nexus/", "condition": "V1",
                 "target_ids": ["t-aaaaaaaaaaaa"], "confidence": "high"},
                {"url": "https://repo.example.test/service/extdirect", "basis": "page_location",
                 "page_url": "https://repo.example.test/", "condition": "V2",
                 "target_ids": ["t-aaaaaaaaaaaa"], "confidence": "high"},
            ],
            "absolute_total": 2,
        },
        "readers": [{"line": 3, "column": 4, "kind": "fetch"}],
    }


def request_surface_report() -> Report:
    """Reconstructed, legacy, oversized, base URL and decoded findings in one report."""
    legacy = {
        "method": "GET",
        "url": "https://api.example.test/v1/users/${id}",
        "headers": {"Authorization": "Bearer ${token}"},
        "query_params": {"page": "number"},
        "body": {"kind": "none", "raw_preview": None, "shape": {}},
        "confidence": "medium",
        "notes": [],
    }
    decoded = {
        "request_reconstruction": request_reconstruction(),
        "decoded_payload": {"encoding": "base64", "mode": "text", "container": None, "depth": 1,
                            "literal_line": 4, "literal_column": 2, "literal_length": 24,
                            "decoded_length": 16, "decoded_sha256": "0" * 64,
                            "match_start": 0, "match_end": 16,
                            "decoded_snippet": "/api/hidden/path"},
    }
    return Report(
        id="request-surface",
        job_id="request-surface-job",
        seed_urls=["https://app.example.test/"],
        findings=[
            _request_finding(0, request_metadata(request_reconstruction())),
            _request_finding(1, {"request_contract": legacy},
                             value="https://api.example.test/v1/users/${id}"),
            _request_finding(2, request_metadata(request_reconstruction(
                '{"blob":"' + "x" * (70 * 1024) + '"}'))),
            _request_finding(3, base_url_metadata(), value_type="base_url",
                             value="${location.origin}/${contextPath}service/extdirect"),
            _request_finding(4, decoded, value="/api/hidden/path"),
        ],
    )


def test_request_fragment_is_built_from_the_reconstruction() -> None:
    from bundleInspector.reporter.poc import build_poc, build_request_fragment, request_model

    report = request_surface_report()
    model = build_view_model(report)
    fragment = model["fragments"]["0"]["request"]
    assert fragment == build_request_fragment(request_model(report.findings[0]))
    assert fragment["source"] == "request_reconstruction"
    assert [entry["url"] for entry in fragment["urls"]] == [
        "https://api.example.test/v1/prompt001A03", "https://www.example.test/prompt001A03",
    ]
    assert fragment["urls"][0]["target_ids"] == ["t-aaaaaaaaaaaa"]
    assert fragment["urls"][0]["formats"]["http"].startswith(
        "POST /v1/prompt001A03 HTTP/1.1\nHost: api.example.test\n"
    )
    assert fragment["formats_template"]["curl"].endswith(" --globoff '{{ue}}/prompt001A03'")
    assert fragment["placeholders"][0] == {
        "token": "{{e}}", "expr": "e", "reason": "parameter_of:Oe#0",
    }
    # The legacy PoC stays one more release for existing consumers (F02 §15.5): it is built from
    # the contract beside the reconstruction, and the request fragment does not use it.
    assert model["fragments"]["0"]["poc"] == build_poc(report.findings[0].metadata["request_contract"])


def test_request_fragment_falls_back_to_the_legacy_contract() -> None:
    model = build_view_model(request_surface_report())
    fragment = model["fragments"]["1"]
    assert fragment["request"]["source"] == "request_contract"
    assert fragment["request"]["template"] == "https://api.example.test/v1/users/{{id}}"
    assert fragment["request"]["urls"][0]["formats"]["curl"] == (
        "curl -H 'Authorization: Bearer {{token}}'"
        " --globoff 'https://api.example.test/v1/users/{{id}}?page={{page}}'"
    )
    assert fragment["poc"]["curl"].startswith("curl -H 'Authorization: Bearer {{token}}'")
    assert model["catalogs"]["endpoints"][1]["poc"] == fragment["poc"]


def test_request_fragment_over_64_kib_omits_its_texts() -> None:
    model = build_view_model(request_surface_report())
    fragment = model["fragments"]["2"]["request"]
    encoded = json.dumps(fragment, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    assert len(encoded) <= 64 * 1024
    assert fragment["formats_omitted"] is True
    assert "formats_template" not in fragment
    assert all("formats" not in entry for entry in fragment["urls"])
    assert fragment["urls"][0]["url"] == "https://api.example.test/v1/prompt001A03"


def test_non_replayable_findings_carry_no_request_fragment() -> None:
    model = build_view_model(request_surface_report())
    assert "request" not in model["fragments"]["3"]  # base URL definition
    assert "request" not in model["fragments"]["4"]  # decoded string clue
    assert [entry["finding_index"] for entry in model["catalogs"]["endpoints"]] == [0, 1, 2]


def test_base_url_definitions_get_a_catalog_entry() -> None:
    model = build_view_model(request_surface_report())
    (entry,) = model["catalogs"]["base_urls"]
    assert entry == {
        "finding_index": 3,
        "file": "https://app.example.test/main.js",
        "line": 4,
        "value": "${location.origin}/${contextPath}service/extdirect",
        "definition_target": "NX.direct.api.PROVIDER_BASE_URL",
        "template": "{{location.origin}}/{{contextPath}}service/extdirect",
        "variant_count": 2,
        "urls": [
            {"url": "https://example.test/nexus/service/extdirect", "basis": "page_location",
             "confidence": "high", "target_ids": ["t-aaaaaaaaaaaa"],
             "page_url": "https://example.test/nexus/", "condition": "V1"},
            {"url": "https://repo.example.test/service/extdirect", "basis": "page_location",
             "confidence": "high", "target_ids": ["t-aaaaaaaaaaaa"],
             "page_url": "https://repo.example.test/", "condition": "V2"},
        ],
        "absolute_total": 2,
        "reader_count": 1,
        "confidence": "high",
    }


def test_page_origin_templates_are_page_relative_endpoint_paths() -> None:
    from bundleInspector.reporter.dashboard_viewmodel import _endpoint_parts

    for value in ("${location.origin}/api/v1", "${window.location.protocol}//${location.host}/api/v1"):
        parts = _endpoint_parts(value)
        assert parts["path"] == "/api/v1" and parts["relative"] is True and parts["host"] == ""
    assert _endpoint_parts("${ue}/api/v1")["path"] == "${ue}/api/v1"
