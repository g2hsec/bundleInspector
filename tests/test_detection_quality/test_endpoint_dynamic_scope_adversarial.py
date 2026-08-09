"""Endpoint global-native scope regressions for dynamic and inner-only names."""

from __future__ import annotations

from bundleInspector.config import Config
from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.rules.base import AnalysisContext
from bundleInspector.rules.engine import RuleEngine
from bundleInspector.storage.models import Finding

_ENCODED_ENDPOINT = "L2FwaS9hZG1pbi1leHBvcnQ="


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


def _values(findings: list[Finding], value_type: str) -> list[str]:
    return [
        finding.extracted_value
        for finding in findings
        if finding.value_type == value_type
    ]


def test_named_function_expression_fetch_is_inner_shadow() -> None:
    findings = _analyze(
        'const fn=function fetch(){fetch("/api/not-http")};'
    )
    assert "/api/not-http" not in _values(findings, "api_endpoint")


def test_named_function_expression_websocket_is_inner_shadow() -> None:
    findings = _analyze(
        'const fn=function WebSocket(){new WebSocket("wss://evil.example/ws")};'
    )
    assert "wss://evil.example/ws" not in _values(findings, "websocket_url")


def test_named_function_expression_atob_is_inner_shadow() -> None:
    findings = _analyze(
        "const fn=function atob(){"
        f'fetch(atob("{_ENCODED_ENDPOINT}"))'
        "};"
    )
    assert "/api/admin-export" not in _values(findings, "api_endpoint")


def test_named_class_expression_fetch_is_class_body_shadow() -> None:
    findings = _analyze(
        'const C=class fetch{method(){fetch("/api/not-http")}};'
    )
    assert "/api/not-http" not in _values(findings, "api_endpoint")


def test_named_class_expression_websocket_is_class_body_shadow() -> None:
    findings = _analyze(
        'const C=class WebSocket{method(){new WebSocket("wss://evil.example/ws")}};'
    )
    assert "wss://evil.example/ws" not in _values(findings, "websocket_url")


def test_named_class_expression_atob_is_class_body_shadow() -> None:
    findings = _analyze(
        "const C=class atob{method(){"
        f'fetch(atob("{_ENCODED_ENDPOINT}"))'
        "}};"
    )
    assert "/api/admin-export" not in _values(findings, "api_endpoint")


def test_with_body_blocks_unqualified_fetch_websocket_and_atob() -> None:
    findings = _analyze(
        """
        with ({
            fetch() {},
            WebSocket: function() {},
            atob(value) { return value; }
        }) {
            fetch("/api/not-http");
            new WebSocket("wss://evil.example/ws");
            fetch(atob("L2FwaS9hZG1pbi1leHBvcnQ="));
        }
        """
    )
    assert "/api/not-http" not in _values(findings, "api_endpoint")
    assert "/api/admin-export" not in _values(findings, "api_endpoint")
    assert "wss://evil.example/ws" not in _values(findings, "websocket_url")


def test_dynamic_barriers_do_not_escape_function_class_or_with_body() -> None:
    findings = _analyze(
        """
        const fn = function fetch() {};
        const C = class WebSocket {};
        with ({atob(value) { return value; }}) {}
        fetch("/api/real");
        new WebSocket("wss://example.test/real");
        fetch(atob("L2FwaS9yZWFsLWVuY29kZWQ="));
        """
    )
    assert {
        "/api/real",
        "/api/real-encoded",
    } <= set(_values(findings, "api_endpoint"))
    assert "wss://example.test/real" in _values(findings, "websocket_url")


def test_function_and_class_declarations_keep_enclosing_shadow_semantics() -> None:
    findings = _analyze(
        """
        function fetch() {}
        class WebSocket {}
        fetch("/api/not-http");
        new WebSocket("wss://evil.example/ws");
        """
    )
    assert "/api/not-http" not in _values(findings, "api_endpoint")
    assert "wss://evil.example/ws" not in _values(findings, "websocket_url")


def test_anonymous_function_and_class_do_not_create_native_name_shadows() -> None:
    findings = _analyze(
        """
        const fn = function() { fetch("/api/function-real"); };
        const C = class { method() { fetch("/api/class-real"); } };
        """
    )
    assert {
        "/api/function-real",
        "/api/class-real",
    } <= set(_values(findings, "api_endpoint"))
