"""Native endpoint iterators release input graphs without invalidating their results."""

from __future__ import annotations

import base64
import gc
import hashlib
import weakref

import pytest

from bundleInspector.config import RuleConfig
from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.rules.base import AnalysisContext
from bundleInspector.rules.detectors import endpoints as module
from bundleInspector.rules.engine import RuleEngine

_GRAPH_ROOTS = (
    "_qualified_eval_ir",
    "_qualified_eval_snapshot",
    "_analysis_context",
    "_node_cache",
    "_named_object_nodes",
    "_http_call_info",
    "_flow_xhr_occurrence_records",
)


def _inputs(source: str):
    parsed = parse_js(source)
    assert parsed.success and parsed.ast is not None
    context = AnalysisContext(
        file_url="https://example.test/lifecycle.js",
        file_hash=hashlib.sha256(source.encode()).hexdigest(),
        source_content=source,
    )
    return build_ir(parsed.ast, context.file_url, context.file_hash), context


def _assert_detached(detector):
    assert not set(_GRAPH_ROOTS) & vars(detector).keys()


def test_persistent_engine_releases_completed_asset_inputs():
    detector = module.EndpointDetector()
    engine = RuleEngine(RuleConfig(enabled_categories=["endpoint"]))
    engine.register(detector)

    def analyze(source):
        ir, context = _inputs(source)
        references = weakref.ref(ir), weakref.ref(context)
        findings = engine.analyze(ir, context)
        assert any(finding.extracted_value == "/api/lifecycle" for finding in findings)
        _assert_detached(detector)
        return references, findings

    for source in (
        'fetch("/api/lifecycle");',
        'const request = {url: "/api/lifecycle"}; fetch(request.url);',
    ):
        references, findings = analyze(source)
        gc.collect()
        assert all(reference() is None for reference in references)
        assert findings
    assert engine.rules == [detector]


def test_exhausted_results_keep_source_protection_and_diagnostics():
    encoded = base64.b64encode(b"https://example.test/api?token=top-secret").decode()
    ir, context = _inputs(f'fetch(atob("{encoded}")); fetch("/api/public");')
    detector = module.EndpointDetector()

    results = list(detector.match(ir, context))

    _assert_detached(detector)
    assert detector._last_http_flow_stats["function_index_size"] == 0
    assert detector._accepted_static_atob_source_protection_ranges
    result = next(result for result in results if result.extracted_value == "/api/public")
    finding = detector.to_finding(result, context)
    assert finding.extracted_value == "/api/public"
    assert finding.evidence.snippet == f'fetch(atob("{encoded}")); fetch("/api/public");'


def test_partial_iterator_close_detaches_without_clearing_shared_containers():
    ir, context = _inputs('fetch("/api/first"); fetch("/api/second");')
    detector = module.EndpointDetector()
    iterator = detector.match(ir, context)
    result = next(iterator)
    cache = detector._node_cache
    http_info = detector._http_call_info
    saved_cache = dict(cache)
    saved_http_info = dict(http_info)
    assert cache and http_info

    iterator.close()

    _assert_detached(detector)
    assert cache == saved_cache and http_info == saved_http_info
    assert detector.to_finding(result, context).extracted_value == result.extracted_value


@pytest.mark.parametrize("error_type", [ValueError, KeyboardInterrupt])
def test_match_failure_detaches_roots_and_preserves_original_error(monkeypatch, error_type):
    ir, context = _inputs('fetch("/api/failure");')
    detector = module.EndpointDetector()
    retained = {"retained": True}
    for name in _GRAPH_ROOTS:
        setattr(detector, name, retained)
    failure = error_type("match failure")

    def fail(*args, **kwargs):
        raise failure

    monkeypatch.setattr(detector, "_flow_visit", fail)
    with pytest.raises(error_type, match="match failure") as caught:
        list(detector.match(ir, context))

    _assert_detached(detector)
    assert caught.value is failure
    assert retained == {"retained": True}


def test_rejected_source_early_return_detaches_previous_roots():
    ir, context = _inputs('fetch("/api/original");')
    context.source_content = 'fetch("/api/replaced");'
    assert not module.public_static_analysis(ir, context).source_binding_valid
    detector = module.EndpointDetector()
    retained = {"retained": True}
    for name in _GRAPH_ROOTS:
        setattr(detector, name, retained)

    assert list(detector.match(ir, context)) == []

    _assert_detached(detector)
    assert retained == {"retained": True}


def test_closing_older_iterator_preserves_newer_invocation_roots():
    first_ir, first_context = _inputs('fetch("/api/first"); fetch("/api/first-next");')
    second_ir, second_context = _inputs('fetch("/api/second"); fetch("/api/second-next");')
    detector = module.EndpointDetector()
    first = detector.match(first_ir, first_context)
    second = detector.match(second_ir, second_context)
    try:
        next(first)
        next(second)
        newer_roots = {name: vars(detector)[name] for name in _GRAPH_ROOTS}

        first.close()

        assert all(vars(detector)[name] is value for name, value in newer_roots.items())
        assert detector._qualified_eval_ir is second_ir
        assert detector._analysis_context is second_context
    finally:
        first.close()
        second.close()
    _assert_detached(detector)


@pytest.mark.parametrize("finish", ["exhaust", "close"])
def test_subclass_retains_existing_post_match_helper_state(finish):
    class CustomDetector(module.EndpointDetector):
        pass

    ir, context = _inputs('fetch("/api/custom"); fetch("/api/custom-next");')
    detector = CustomDetector()
    iterator = detector.match(ir, context)
    if finish == "exhaust":
        assert list(iterator)
    else:
        next(iterator)
        iterator.close()

    assert detector._qualified_eval_ir is ir
    assert detector._analysis_context is context
    assert detector._node_cache and detector._http_call_info


def test_custom_instance_dictionary_uses_existing_match_behavior():
    class CustomState(dict):
        def get(self, *args, **kwargs):
            raise AssertionError("custom dictionary get hook")

        def pop(self, *args, **kwargs):
            raise AssertionError("custom dictionary pop hook")

    ir, context = _inputs('fetch("/api/custom-state");')
    detector = module.EndpointDetector()
    detector.__dict__ = CustomState(vars(detector))

    assert list(detector.match(ir, context))

    assert detector._qualified_eval_ir is ir
    assert detector._analysis_context is context
