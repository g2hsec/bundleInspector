"""FIX-RX (cross-WP endpoints patch): numeric path segments of any length keep the endpoint detector.

Before: `_is_calendar_path_param` converted every all-digit path segment with int(); a segment with
more digits than `sys.get_int_max_str_digits()` (4300) raised ValueError out of `_apply_idor`, so
the endpoint detector lost every endpoint of the file after that request (`rule_execution_error`).
"""

from __future__ import annotations

from bundleInspector.config import Config
from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.rules.base import AnalysisContext
from bundleInspector.rules.detectors.endpoints import EndpointDetector
from bundleInspector.rules.engine import RuleEngine
from bundleInspector.storage.models import Category

_DIGITS = "9" * 5000


def _analyze(source: str) -> tuple[list, list[dict]]:
    parsed = parse_js(source)
    ir = build_ir(parsed.ast, "f.js", "h")
    context = AnalysisContext(file_url="f.js", file_hash="h", source_content=source)
    engine = RuleEngine(Config().rules)
    engine.register_defaults()
    findings = [item for item in engine.analyze(ir, context) if item.category == Category.ENDPOINT]
    events = [e for e in context.metadata.get("analysis_incomplete", []) if isinstance(e, dict)]
    return findings, events


def test_huge_numeric_segment_keeps_every_endpoint() -> None:
    source = (
        f"fetch('/api/users/{_DIGITS}');\n"
        f"fetch('/api/reports/2024/{_DIGITS}');\n"
        "fetch('/api/users/123');\n"
        "fetch('/api/after');\n"
    )

    findings, events = _analyze(source)

    values = {item.extracted_value for item in findings}
    assert f"/api/users/{_DIGITS}" in values
    assert "/api/users/123" in values
    assert "/api/after" in values
    assert not any(event.get("reason") == "rule_execution_error" for event in events)


def test_calendar_segments_keep_their_meaning() -> None:
    detector = EndpointDetector(Config().rules)
    assert detector._is_calendar_path_param(["", "api", "2024", "05"], 3)
    assert detector._is_calendar_path_param(["", "api", "2024", "05"], 2)
    assert detector._is_calendar_path_param(["", "api", "2024", "0007"], 3)
    assert not detector._is_calendar_path_param(["", "api", "users", "123"], 3)
    assert not detector._is_calendar_path_param(["", "api", "2024", _DIGITS], 3)
    assert not detector._is_calendar_path_param(["", "api", _DIGITS, "05"], 2)
    assert detector._path_segment_number(_DIGITS) is None
    assert detector._path_segment_number("0042") == 42
