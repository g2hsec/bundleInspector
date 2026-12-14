"""F02 §6.2: a syntax index that has no root always says why.

`syntax_index()` used to return None silently whenever `ir.partial` was set. It now looks
only at the raw AST's own partiality and records `syntax_index_unavailable:<cause>` for every
None answer. The public report projects these fixed reasons; source text never travels.
"""

from __future__ import annotations

from typing import Any

from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.reporter import public_view
from bundleInspector.rules.base import AnalysisContext
from bundleInspector.rules.source_syntax import (
    SYNTAX_INDEX_UNAVAILABLE_REASONS,
    syntax_index,
)
from bundleInspector.storage.models import CompletenessIssue

_SOURCE = 'const ue="https://api.example.com/v1";fetch("".concat(ue,"/lan001A05"));'


def _ir_and_context() -> tuple[Any, AnalysisContext]:
    parsed = parse_js(_SOURCE)
    assert parsed.success
    ir = build_ir(parsed.ast, "f.js", "h")
    return ir, AnalysisContext(file_url="f.js", file_hash="h", source_content=_SOURCE)


def _reasons(context: AnalysisContext) -> list[str]:
    return [
        str(event.get("reason"))
        for event in context.metadata.get("analysis_incomplete", [])
        if isinstance(event, dict) and event.get("component") == "source_syntax"
    ]


def test_ir_partiality_alone_keeps_the_syntax_index() -> None:
    ir, context = _ir_and_context()
    ir.partial = True

    assert syntax_index(ir, context) is not None
    assert _reasons(context) == []


def test_partial_raw_ast_records_why_the_index_is_unavailable() -> None:
    ir, context = _ir_and_context()
    assert isinstance(ir.raw_ast, dict)
    ir.raw_ast["partial"] = True

    assert syntax_index(ir, context) is None
    assert _reasons(context) == ["syntax_index_unavailable:partial_ast"]


def test_regex_fallback_and_missing_tree_record_their_causes() -> None:
    ir, context = _ir_and_context()
    assert isinstance(ir.raw_ast, dict)
    ir.raw_ast["regex_fallback"] = True
    assert syntax_index(ir, context) is None

    missing, missing_context = _ir_and_context()
    missing.raw_ast = None
    assert syntax_index(missing, missing_context) is None

    assert _reasons(context) == ["syntax_index_unavailable:regex_fallback"]
    assert _reasons(missing_context) == ["syntax_index_unavailable:raw_ast_missing"]


def test_public_report_projects_only_the_registered_reasons() -> None:
    registered = public_view._PUBLIC_REQUEST_COVERAGE_REASONS[("source_syntax", "syntax_inventory")]
    assert registered == SYNTAX_INDEX_UNAVAILABLE_REASONS

    def project(details: dict[str, object]) -> dict[str, object]:
        issue = CompletenessIssue(
            code="rule_analysis_incomplete", stage="analyze",
            message="Rule analysis was incomplete", affected_count=1, details=details,
        )
        payload = public_view.PublicReportProjector._public_issue_payload(issue)
        details_out = payload["details"]
        assert isinstance(details_out, dict)
        return details_out

    event = {
        "component": "source_syntax", "phase": "syntax_inventory",
        "reason": "syntax_index_unavailable:partial_ast", "partial_results": True,
    }
    assert project(event) == {
        "component": "source_syntax", "phase": "syntax_inventory",
        "reason": "syntax_index_unavailable:partial_ast", "partial_results": True,
    }
    assert "reason" not in project({**event, "reason": "syntax_index_unavailable:/admin"})
    recovery = {
        "component": "endpoint_detector", "phase": "request_site_recovery",
        "reason": "request_sites_unpublished", "partial_results": True,
        "affected_count": 3, "sample_locations": [{"line": 1, "column": 9}],
    }
    projected = project(recovery)
    assert projected["reason"] == "request_sites_unpublished"
    assert "sample_locations" not in projected
