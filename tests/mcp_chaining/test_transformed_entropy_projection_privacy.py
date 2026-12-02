"""MCP projections expose transformed-secret semantics without secret material."""

from __future__ import annotations

import base64
import hashlib

from bundleInspector.config import Config
from bundleInspector.mcp_server.contract import AnalysisKind, FindingQuery
from bundleInspector.mcp_server.privileged import PrivilegedAnalysisProjector
from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.reporter.public_view import PublicReportProjector
from bundleInspector.rules.base import AnalysisContext
from bundleInspector.rules.engine import RuleEngine
from bundleInspector.storage.models import Finding, Report

_DECODED = "aX9bY2cZmN4pQ7rT8sV1wU3x00000"
_ENCODED = base64.b64encode(_DECODED.encode("latin-1")).decode("ascii")
_KEY = b"p" * 32
_TAG = "static-transform-atob"


def _transformed_finding() -> Finding:
    source = f'const credentialMaterial=atob("{_ENCODED}");'
    parsed = parse_js(source)
    assert parsed.success
    assert not parsed.partial
    assert parsed.ast is not None
    ir = build_ir(parsed.ast, "fixture.js", "fixture-hash")
    context = AnalysisContext(
        file_url="fixture.js",
        file_hash="fixture-hash",
        source_content=source,
    )
    engine = RuleEngine(Config().rules)
    engine.register_defaults()
    findings = engine.analyze(ir, context)
    transformed = [
        finding
        for finding in findings
        if finding.value_type == "potential_secret"
        and finding.metadata.get("static_transform") == "atob"
    ]
    assert len(transformed) == 1
    return transformed[0]


def test_transformed_entropy_mcp_values_remain_filterable_and_original() -> None:
    finding = _transformed_finding()
    decoded_digest = hashlib.sha256(_DECODED.encode("latin-1")).hexdigest()
    report = Report(
        id="transformed-entropy-projection-report",
        job_id="transformed-entropy-projection-job",
        findings=[finding],
    )
    report.compute_summary()

    public_page = PublicReportProjector(_KEY).project(report)
    projector = PrivilegedAnalysisProjector(_KEY)
    privileged_page = projector.query_findings(
        report,
        analysis_kind=AnalysisKind.LOCAL,
        raw_analysis_key=report.id,
        principal_id="principal",
        query=FindingQuery(tag=_TAG),
        limit=10,
    )
    context = projector.finding_context(
        report,
        finding,
        analysis_kind=AnalysisKind.LOCAL,
        raw_analysis_key=report.id,
    )

    assert _TAG in finding.tags
    assert _TAG in public_page.findings[0].tags
    assert privileged_page.returned == 1
    assert _TAG in privileged_page.findings[0].tags
    assert _TAG in context.summary.tags

    for blob in (
        public_page.model_dump_json(),
        privileged_page.model_dump_json(),
        context.model_dump_json(),
    ):
        assert _DECODED not in blob
        assert finding.extracted_value in blob
        assert decoded_digest not in blob
        assert "decoded_value_sha256" not in blob
        assert "decoded_value_length" not in blob
        assert "static_transform" not in blob
