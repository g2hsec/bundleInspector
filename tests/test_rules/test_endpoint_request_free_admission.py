"""Source-bound request absence avoids unrelated HTTP path execution."""

from __future__ import annotations

import hashlib
from dataclasses import asdict

import pytest

from bundleInspector.config import Config
from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.rules.base import AnalysisContext
from bundleInspector.rules.detectors import endpoints as module
from bundleInspector.rules.engine import RuleEngine
from bundleInspector.validation.pipeline_metrics import _finding_signature


def _parsed(source, *, hint="javascript"):
    result = parse_js(source, language_hint=hint)
    assert result.success and result.ast is not None and not result.partial
    return result.ast


def _admit(source, *, hint="javascript", **kwargs):
    return module.EndpointDetector()._http_provenance_has_no_request_syntax(
        _parsed(source, hint=hint), (), (),
        authority_valid=kwargs.get("authority_valid", True),
        source_bound_partial=kwargs.get("source_bound_partial", False),
    )


@pytest.mark.parametrize("hint", [None, "javascript"])
def test_numeric_host_dataflow_has_no_http_work_but_keeps_sink_evidence(monkeypatch, hint):
    source = "\n".join(
        f"function renderMaybe{n}(limit){{let value;for(let i=0;i<limit;i++)"
        "{value=location.hash;}target.innerHTML=value;}"
        for n in range(3)
    )
    ast = _parsed(source, hint=hint)
    digest = hashlib.sha256(source.encode()).hexdigest()
    file_url = "file:///request-free-dataflow.js"

    def analyze():
        context = AnalysisContext(file_url, digest, source)
        engine = RuleEngine(Config().rules)
        engine.register_defaults()
        findings = engine.analyze(build_ir(ast, file_url, digest), context)
        return findings, context

    optimized, context = analyze()
    assert len(optimized) == 6
    assert {finding.value_type for finding in optimized} == {"taint_flow", "dom_html_sink"}
    assert not context.metadata.get("analysis_incomplete")
    detector = module.EndpointDetector()
    assert list(detector.match(build_ir(ast, file_url, digest), AnalysisContext(file_url, digest, source))) == []
    assert detector._last_http_flow_stats == {
        "function_index_size": 0, "helper_evaluations": 0,
        "summary_hits": 0, "max_summary_depth": 0,
    }
    monkeypatch.setattr(
        module.EndpointDetector, "_http_provenance_has_no_request_syntax",
        lambda *_args, **_kwargs: False,
    )
    ordinary, ordinary_context = analyze()
    assert [_finding_signature(f) for f in optimized] == [_finding_signature(f) for f in ordinary]
    ordinary_reasons = {event["reason"] for event in ordinary_context.metadata["analysis_incomplete"]}
    assert "provenance_budget_exhausted" in ordinary_reasons
    # F03 §5: an unshadowed `location.hash` read is a known page-location value, so the
    # ordinary walk no longer reports it as an unresolved ambient property read.
    assert "ambient_property_read_unresolved" not in ordinary_reasons


@pytest.mark.parametrize(
    "source",
    [
        "fetch(input);",
        "function unused(){ fetch(input); }",
        "const f=fetch;",
        "o.valueOf=fetch; +o;",
        "o.valueOf=window.fetch; +o;",
        "const f=window['fetch'];",
        r"const f=\u0066etch;",
        "const f=$fetch;",
        "const f=ofetch;",
        "const f=navigator.sendBeacon;",
        "new XMLHttpRequest;",
        "new CustomClient;",
        "gql`query{x}`;",
        "`${value}`;",
        "const path='/api/literal';",
        r"const pattern=/api\/example/;",
        "const o={valueOf(){return callback;}}; +o;",
        "const o={get value(){return callback;}}; o.value;",
        "const o={set value(v){}}; o.value=input;",
        "const fn=()=>value;",
        "async function fn(){return value;}",
        "function* fn(){yield value;}",
        "function fn(value=callback){}",
        "const [value]=input;",
        "class C { static { input.value=1; } }",
        "with(input){ value=1; }",
    ],
)
def test_invocation_literal_transport_and_implicit_hook_syntax_keeps_full_path(source):
    assert not _admit(source)


@pytest.mark.parametrize("kwargs", [{"authority_valid": False}, {"source_bound_partial": True}])
def test_unproved_source_keeps_existing_analysis(kwargs):
    assert not _admit("let value=0; value++;", **kwargs)


@pytest.mark.parametrize("damage", ["partial", "regex", "unknown", "cycle", "custom", "budget"])
def test_structural_or_budget_uncertainty_falls_back(monkeypatch, damage):
    ast = _parsed("let value=0; value++;")
    if damage == "partial":
        ast["partial"] = True
    elif damage == "regex":
        ast["regex_fallback"] = True
    elif damage == "unknown":
        ast["body"].append({"type": "FutureRuntimeNode"})
    elif damage == "cycle":
        ast["body"].append(ast)
    elif damage == "custom":
        ast["body"].append(object())
    else:
        monkeypatch.setattr(module, "_MAX_CALLABLE_SUMMARY_STEPS", 1)
    assert not module.EndpointDetector()._http_provenance_has_no_request_syntax(
        ast, (), (), authority_valid=True, source_bound_partial=False,
    )


@pytest.mark.parametrize("source", [
    "fetch('/api/direct');",
    "const send=fetch;function f(n){for(let i=0;i<n;i++){send('/api/loop')}send('/api/after')}",
    "const x=new XMLHttpRequest;x.open('POST','/api/xhr');x.send('a=1');",
])
def test_request_outputs_and_completeness_match_ordinary_analysis(monkeypatch, source):
    ast = _parsed(source)
    digest = hashlib.sha256(source.encode()).hexdigest()
    file_url = "file:///request-present.js"

    def snapshot():
        context = AnalysisContext(file_url, digest, source)
        rows = list(module.EndpointDetector().match(build_ir(ast, file_url, digest), context))
        return [asdict(row) for row in rows], context.metadata

    optimized = snapshot()
    assert optimized[0]
    monkeypatch.setattr(
        module.EndpointDetector, "_http_provenance_has_no_request_syntax",
        lambda *_args, **_kwargs: False,
    )
    assert snapshot() == optimized
