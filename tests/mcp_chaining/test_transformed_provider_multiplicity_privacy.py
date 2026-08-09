"""Dashboard and MCP views preserve transformed provider multiplicity privately."""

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
from bundleInspector.storage.models import Report

_AWS = "AKIAABCDEFGHIJKLMNOP"
_GITHUB = "ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghij"
_DECODED = f"{_AWS}:{_GITHUB}"
_ENCODED = base64.b64encode(_DECODED.encode("latin-1")).decode("ascii")
_KEY = b"v" * 32


def _raw_report() -> Report:
    source = f'const credential=atob("{_ENCODED}");'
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
    findings = [
        finding
        for finding in engine.analyze(ir, context)
        if finding.value_type in {"aws_access_key", "github_pat"}
        and finding.metadata.get("static_transform") == "atob"
    ]
    assert len(findings) == 2
    report = Report(
        id="transformed-provider-projection-report",
        job_id="transformed-provider-projection-job",
        findings=findings,
    )
    report.compute_summary()
    return report


def test_dashboard_and_mcp_views_are_multi_match_and_non_disclosing() -> None:
    raw = _raw_report()
    committed = sanitize_report_copy(raw)
    public_page = PublicReportProjector(_KEY).project(raw)
    projector = PrivilegedAnalysisProjector(_KEY)
    privileged_page = projector.query_findings(
        raw,
        analysis_kind=AnalysisKind.LOCAL,
        raw_analysis_key=raw.id,
        principal_id="principal",
        query=FindingQuery(tag="static-transform-atob"),
        limit=10,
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
    dashboard = build_view_model(committed)

    assert len(committed.findings) == 2
    assert len(public_page.findings) == 2
    assert privileged_page.returned == 2
    assert len(contexts) == 2
    assert dashboard["facets"]["value_type"] == {
        "aws_access_key": [0],
        "github_pat": [1],
    }
    assert len(dashboard["secrets"]["provider_groups"]["cloud"]) == 1
    assert len(dashboard["secrets"]["provider_groups"]["vcs_ci"]) == 1

    blobs = [
        json.dumps(dashboard, allow_nan=False, sort_keys=True),
        public_page.model_dump_json(),
        privileged_page.model_dump_json(),
        *(context.model_dump_json() for context in contexts),
    ]
    for blob in blobs:
        for material in (_DECODED, _AWS, _GITHUB, _ENCODED):
            assert material not in blob
        assert "decoded_match_sha256" not in blob
        assert "decoded_value_sha256" not in blob
