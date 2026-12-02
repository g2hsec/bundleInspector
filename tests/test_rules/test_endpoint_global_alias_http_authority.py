"""Global object aliases must not restore a replaced native fetch's authority."""

from __future__ import annotations

import hashlib

import pytest

from bundleInspector.core.finding_semantics import is_replayable_http_finding
from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.rules.base import AnalysisContext
from bundleInspector.rules.detectors.endpoints import EndpointDetector
from bundleInspector.rules.engine import RuleEngine
from tests.fixtures.wpa_lane_support import authenticated

_REPLACED = {
    "globalThis_alias": 'const host=globalThis;opaque(host);host.fetch("/audit/request");',
    "window_alias": 'const host=window;opaque(host);host.fetch("/audit/request");',
    "self_alias": 'const host=self;opaque(host);host.fetch("/audit/request");',
    "fresh_alias": 'opaque(globalThis);const host=globalThis;host.fetch("/audit/request");',
    "global_write": 'const host=window;window.fetch=custom;host.fetch("/audit/request");',
    "alias_write": 'const host=window;host.fetch=custom;host.fetch("/audit/request");',
    "bare_after_exposure": 'const host=globalThis;opaque(host);fetch("/audit/request");',
    "qualified_after_exposure": 'const host=window;opaque(host);window.fetch("/audit/request");',
    "later_function_read": 'const host=window;opaque(host);const later=host.fetch;later("/audit/request");',
}
_NATIVE = {
    "saved_function": 'const saved=fetch;opaque(globalThis);saved("/audit/request");',
    "unexposed_global_alias": 'const host=window;host.fetch("/audit/request");',
}


def _findings(source: str, whole_engine: bool):
    parsed = parse_js(source)
    assert parsed.success and not parsed.partial and parsed.ast is not None
    context = AnalysisContext("alias-authority.js", hashlib.sha256(source.encode()).hexdigest(), source)
    ir = build_ir(parsed.ast, context.file_url, context.file_hash)
    if whole_engine:
        engine = RuleEngine()
        engine.register_defaults()
        return authenticated(engine.analyze(ir, context), context.source_content)
    detector = EndpointDetector()
    return [
        detector.to_finding(result, context)
        for result in authenticated(detector.match(ir, context), context.source_content)
    ]


@pytest.mark.parametrize("whole_engine", [False, True])
@pytest.mark.parametrize("source", _REPLACED.values(), ids=_REPLACED)
def test_replaced_or_exposed_global_fetch_is_not_replayable(source, whole_engine):
    findings = _findings(source, whole_engine)
    assert not [f for f in findings if f.value_type == "api_endpoint"]
    assert not [f for f in findings if is_replayable_http_finding(f)]


@pytest.mark.parametrize("whole_engine", [False, True])
@pytest.mark.parametrize("source", _NATIVE.values(), ids=_NATIVE)
def test_saved_function_and_unexposed_global_alias_keep_native_authority(source, whole_engine):
    finding, = [f for f in _findings(source, whole_engine) if f.value_type == "api_endpoint"]
    assert finding.extracted_value == "/audit/request"
    assert finding.confidence.value == "high"
    assert finding.metadata["request_contract"]["method"] == "GET"
    assert is_replayable_http_finding(finding)
