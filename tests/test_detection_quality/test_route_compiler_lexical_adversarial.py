"""Adversarial route-compiler and lexical browser-global regressions."""

from __future__ import annotations

from bundleInspector.config import Config
from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.rules.base import AnalysisContext
from bundleInspector.rules.engine import RuleEngine
from bundleInspector.storage.models import Confidence, Finding


def _analyze(source: str) -> list[Finding]:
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
    return engine.analyze(ir, context)


def _route_findings(findings: list[Finding]) -> list[Finding]:
    return [
        finding
        for finding in findings
        if finding.value_type == "client_route"
        and finding.metadata.get("kind") == "route_enum"
    ]


def _taint_findings(findings: list[Finding]) -> list[Finding]:
    return [
        finding
        for finding in findings
        if finding.value_type == "taint_flow"
    ]


def test_esbuild_typescript_route_enum_wrapper_is_recovered() -> None:
    findings = _analyze(
        """
        var Routes = ((Routes2) => {
            Routes2["Admin"] = "/admin";
            Routes2.Settings = "/settings";
            return Routes2;
        })(Routes || {});
        """
    )

    routes = _route_findings(findings)
    assert {finding.extracted_value for finding in routes} == {
        "/admin",
        "/settings",
    }
    assert all(finding.confidence == Confidence.MEDIUM for finding in routes)
    assert all(
        finding.metadata.get("framework") == "transpiled-enum"
        for finding in routes
    )


def test_exact_minified_tsc_route_enum_is_recovered_at_low_confidence() -> None:
    findings = _analyze(
        """
        var e;
        (function(e) {
            e["Admin"] = "/admin";
            e.Settings = "/settings";
        })(e || (e = {}));
        """
    )

    routes = _route_findings(findings)
    assert {finding.extracted_value for finding in routes} == {
        "/admin",
        "/settings",
    }
    assert all(finding.confidence == Confidence.LOW for finding in routes)


def test_semantically_named_non_route_esbuild_enum_remains_silent() -> None:
    findings = _analyze(
        """
        var Status = ((Status2) => {
            Status2["Admin"] = "/admin";
            Status2.Ready = "/ready";
            return Status2;
        })(Status || {});
        """
    )

    assert _route_findings(findings) == []


def test_single_member_minified_enum_remains_silent() -> None:
    findings = _analyze(
        """
        var e;
        (function(e) {
            e["Admin"] = "/admin";
        })(e || (e = {}));
        """
    )

    assert _route_findings(findings) == []


def test_mixed_value_minified_enum_remains_silent() -> None:
    findings = _analyze(
        """
        var e;
        (function(e) {
            e["Admin"] = "/admin";
            e.Ready = "ready";
        })(e || (e = {}));
        """
    )

    assert _route_findings(findings) == []


def test_non_compiler_iife_lookalike_remains_silent() -> None:
    findings = _analyze(
        """
        var e = {};
        (function(e) {
            e["Admin"] = "/admin";
            e.Settings = "/settings";
        })(e);
        """
    )

    assert _route_findings(findings) == []


def test_with_object_environment_blocks_unqualified_browser_global_claims() -> None:
    findings = _analyze(
        """
        with ({location: {hash: "safe"}}) {
            document.body.innerHTML = location.hash;
        }
        """
    )

    assert _taint_findings(findings) == []


def test_with_dynamic_barrier_does_not_escape_its_statement() -> None:
    findings = _analyze(
        """
        with ({location: {hash: "safe"}}) {
            document.body.innerHTML = location.hash;
        }
        document.body.innerHTML = location.hash;
        """
    )

    assert len(_taint_findings(findings)) == 1


def test_named_function_expression_name_does_not_shadow_outer_location() -> None:
    findings = _analyze(
        """
        const fn = function location() {};
        document.body.innerHTML = location.hash;
        """
    )

    assert len(_taint_findings(findings)) == 1


def test_named_function_expression_name_remains_local_to_its_body() -> None:
    findings = _analyze(
        """
        const fn = function location() {
            document.body.innerHTML = location.hash;
        };
        """
    )

    assert _taint_findings(findings) == []


def test_function_declaration_still_shadows_outer_location() -> None:
    findings = _analyze(
        """
        function location() {}
        document.body.innerHTML = location.hash;
        """
    )

    assert _taint_findings(findings) == []


def test_named_class_expression_name_does_not_shadow_outer_location() -> None:
    findings = _analyze(
        """
        const C = class location {};
        document.body.innerHTML = location.hash;
        """
    )

    assert len(_taint_findings(findings)) == 1


def test_named_class_expression_name_is_visible_inside_class_body() -> None:
    findings = _analyze(
        """
        const C = class location {
            method() {
                document.body.innerHTML = location.hash;
            }
        };
        """
    )

    assert _taint_findings(findings) == []


def test_class_declaration_still_shadows_outer_location() -> None:
    findings = _analyze(
        """
        class location {}
        document.body.innerHTML = location.hash;
        """
    )

    assert _taint_findings(findings) == []
