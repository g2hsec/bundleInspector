"""DebugDetector must not flag ordinary user-facing routes ("/profile") or framework build assets
("/_next/...") as debug/hidden endpoints -- both were common MEDIUM false positives."""

from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.rules.base import AnalysisContext
from bundleInspector.rules.detectors.debug import DebugDetector


def _debug_findings(src):
    ir = build_ir(parse_js(src).ast, "f.js", "h")
    ctx = AnalysisContext(file_url="f.js", file_hash="h", source_content=src)
    return list(DebugDetector().match(ir, ctx))


def test_directives_are_read_from_real_comment_tokens():
    source = (
        "// unmatched ` in build note\r\n"
        "//# sourceMappingURL=first.map\r\n"
        "const re=/[`'\\/]/; /* unmatched ` */\n"
        "const text=`example\n//# sourceMappingURL=decoy.map\n`;\n"
        "const label='inline'; /*@ sourceURL=label.js */\n"
        "const v=`value ${(1 /*# sourceMappingURL=nested.map */)}`;\n"
        "/* documentation\n//# sourceMappingURL=also-decoy.map\n*/\n"
        "// last note\u2028//# sourceMappingURL=last.map"
    )
    refs = [(r.extracted_value, r.line) for r in _debug_findings(source) if "source-reference" in r.tags]
    assert refs == [("first.map", 2), ("label.js", 7), ("nested.map", 8), ("last.map", 13)]


def test_jsx_prose_cannot_open_a_js_string_or_a_directive():
    source = "const v=<span>don't\n//# sourceMappingURL=prose.map\n</span>;\n//# sourceMappingURL=ui.map"
    assert [r.extracted_value for r in _debug_findings(source) if "source-reference" in r.tags] == ["ui.map"]


def test_profile_route_not_flagged_as_profiler_endpoint():
    assert _debug_findings('var r = "/profile"; var s = "/user/profile";') == []
    # a genuine profiler/profiling route is STILL flagged
    assert any("profil" in f.extracted_value for f in _debug_findings('var r = "/profiler";'))


def test_framework_static_assets_not_flagged_hidden_endpoint():
    assert (
        _debug_findings('var a = "/_next/static/chunks/main.js"; var b = "/_nuxt/entry.js";') == []
    )
    # a genuine underscore-prefixed internal path is STILL flagged
    assert _debug_findings('var a = "/_internal/config";')


def test_admin_and_internal_routes_are_not_mislabeled_as_debug_artifacts():
    assert _debug_findings('var a = "/admin/orders"; var b = "/internal/catalog";') == []
    assert _debug_findings('var a = "/debug/config";')


def test_alert_and_keyword_substrings_are_not_debug_logging():
    assert _debug_findings('alert("Saved"); console.log("keyboard shortcuts");') == []


def test_sensitive_console_tokens_still_report():
    findings = _debug_findings(
        'console.log("api key", apiKey); console.info("authorization", bearerToken);'
    )
    assert len([finding for finding in findings if finding.value_type == "debug_logging"]) == 2
