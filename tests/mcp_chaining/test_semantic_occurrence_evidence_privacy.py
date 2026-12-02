"""Occurrence-only suppression survives dashboard and MCP projection privately."""

from __future__ import annotations

import base64
import json

from bundleInspector.config import Config
from bundleInspector.mcp_server.contract import AnalysisKind, FindingQuery
from bundleInspector.mcp_server.privileged import PrivilegedAnalysisProjector
from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.reporter.dashboard_viewmodel import build_view_model
from bundleInspector.reporter.public_view import PublicReportProjector
from bundleInspector.reporter.redaction import sanitize_report_copy
from bundleInspector.rules.base import AnalysisContext
from bundleInspector.rules.engine import RuleEngine
from bundleInspector.storage.models import Category, Report

_ENDPOINT = "/api/admin-export"
_ENCODED_ENDPOINT = base64.b64encode(_ENDPOINT.encode("ascii")).decode("ascii")
_FLAG_KEY = "QWxwaGE5eFZhcmlhbnQ3S2V5MjlQ"
_AWS_KEY = "AKIAABCDEFGHIJKLMNOP"
_ENCODED_AWS_KEY = base64.b64encode(_AWS_KEY.encode("ascii")).decode("ascii")
_OAUTH_CODE = "AuthorizationCode9xVariant7Key29"
_OAUTH_ENDPOINT = f"/api/oauth/callback?authorization_code={_OAUTH_CODE}"
_ENCODED_OAUTH_ENDPOINT = base64.b64encode(_OAUTH_ENDPOINT.encode("ascii")).decode("ascii")
_KEY = b"m" * 32
_PRIVATE_FIELD_NAMES = (
    "semantic_evidence",
    "subject_sha256",
    "producer_range",
    "consumer_range",
)


def _raw_report() -> Report:
    # Keep the decoder identity independent of the opaque SDK calls below.
    source = (
        "const nativeAtob=atob;\n"
        "function decode(value){return atob(value)}\n"
        f'fetch(decode("{_ENCODED_ENDPOINT}"));\n'
        f'fetch(decode("{_ENCODED_OAUTH_ENDPOINT}"));\n'
        'import * as LDClient from "launchdarkly-js-client-sdk";\n'
        'const client=LDClient.initialize("client-id");\n'
        f'client.variation("{_FLAG_KEY}",false);\n'
        f'const credential=nativeAtob("{_ENCODED_AWS_KEY}");'
    )
    parsed = parse_js(source)
    assert parsed.success
    assert not parsed.partial
    assert parsed.ast is not None
    ir = build_ir(parsed.ast, "semantic-evidence.js", "semantic-evidence-hash")
    context = AnalysisContext(
        file_url="semantic-evidence.js",
        file_hash="semantic-evidence-hash",
        source_content=source,
    )
    engine = RuleEngine(Config().rules)
    engine.register_defaults()
    findings = engine.analyze(ir, context)
    potentials = [
        finding
        for finding in findings
        if finding.category is Category.SECRET and finding.value_type == "potential_secret"
    ]
    assert [finding.extracted_value for finding in potentials] == [_ENCODED_OAUTH_ENDPOINT]
    assert any(
        _OAUTH_CODE in finding.extracted_value
        for finding in findings
        if finding.category is Category.ENDPOINT
    )
    assert not any(
        finding.category is Category.SECRET
        and finding.value_type == "potential_secret"
        and finding.extracted_value != _ENCODED_OAUTH_ENDPOINT
        for finding in findings
    )
    assert any(finding.value_type == "aws_access_key" for finding in findings)
    report = Report(
        id="semantic-evidence-projection-report",
        job_id="semantic-evidence-projection-job",
        findings=findings,
    )
    report.compute_summary()
    return report


def test_semantic_occurrence_evidence_never_reaches_dashboard_or_mcp() -> None:
    raw = _raw_report()
    committed = sanitize_report_copy(raw)
    dashboard = build_view_model(committed)
    public_page = PublicReportProjector(_KEY).project(raw)
    projector = PrivilegedAnalysisProjector(_KEY)
    privileged_page = projector.query_findings(
        raw,
        analysis_kind=AnalysisKind.LOCAL,
        raw_analysis_key=raw.id,
        principal_id="principal",
        query=FindingQuery(),
        limit=100,
    )
    contexts = [
        projector.finding_context(
            raw,
            finding,
            analysis_kind=AnalysisKind.LOCAL,
            raw_analysis_key=raw.id,
        )
        for finding in raw.findings
    ]

    assert privileged_page.returned == len(raw.findings)
    blobs = (
        json.dumps(dashboard, allow_nan=False, sort_keys=True),
        public_page.model_dump_json(),
        privileged_page.model_dump_json(),
        *(context.model_dump_json() for context in contexts),
    )
    for blob in blobs:
        for field_name in _PRIVATE_FIELD_NAMES:
            assert field_name not in blob

    assert [finding.extracted_value for finding in public_page.findings] == [finding.extracted_value for finding in raw.findings]
    assert {finding.extracted_value for finding in privileged_page.findings} == {finding.extracted_value for finding in raw.findings}
