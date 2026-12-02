"""Proven effect prefixes are reusable without skipping later writes or restorations."""

from __future__ import annotations

import pytest

from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.rules.base import AnalysisContext
from bundleInspector.rules.detectors.public_config import public_static_analysis

_ENCODED = "L2FwaS9hZG1pbi1leHBvcnQ="
_CALL = f'atob("{_ENCODED}");'


@pytest.mark.parametrize("middle,expected", [
    ("", 320),
    ("globalThis.effect();", 160),
    ("window.atob=value=>value;", 160),
    ("globalThis.effect();window.atob=original;", 320),
])
def test_reused_prefix_preserves_intervening_effects(middle: str, expected: int) -> None:
    source = "const original=atob;" + _CALL * 160 + middle + _CALL * 160
    parsed = parse_js(source)
    assert parsed.success and parsed.ast is not None
    ir = build_ir(parsed.ast, "prefix.js", "prefix")
    context = AnalysisContext(ir.file_url, ir.file_hash, source)
    analysis = public_static_analysis(ir, context)
    assert len(analysis.atob_candidates) == expected
    assert all(candidate.decoded_value == "/api/admin-export" for candidate in analysis.atob_candidates)
    if expected == 320:
        assert not context.metadata.get("analysis_incomplete")
