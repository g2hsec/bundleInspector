"""Recursive speculative discovery terminates without merging concrete closures."""

from __future__ import annotations

import pytest

from bundleInspector.config import Config
from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.rules.base import AnalysisContext
from bundleInspector.rules.detectors.endpoints import EndpointDetector
from bundleInspector.rules.engine import RuleEngine

_REASON = "dormant_discovery_cycle_unresolved"
_CYCLES = {
    "self": "function make(){void 0;return ()=>{make();}}make();",
    "mutual": (
        "function left(){void 0;return ()=>{right();}}"
        "function right(){void 0;return ()=>{left();}}left();"
    ),
    "changed-capture": (
        "function make(n){void 0;return ()=>{make(n+1);}}make(0);"
    ),
    "class-method": (
        "function make(){void 0;return ()=>{make();}}"
        "class Client{unused(){make();}}"
    ),
}


class _UnboundedDormantDiscovery(BaseException):
    """Keep a broken regression from hanging the test worker."""


@pytest.fixture(autouse=True)
def bounded_regression(monkeypatch):
    original = EndpointDetector._flow_register_inline_function
    registrations = 0

    def register(self, *args, **kwargs):
        nonlocal registrations
        registrations += 1
        if registrations > 12:
            raise _UnboundedDormantDiscovery("dormant discovery kept regenerating closures")
        return original(self, *args, **kwargs)

    monkeypatch.setattr(EndpointDetector, "_flow_register_inline_function", register)


def _scan(source, whole_engine):
    parsed = parse_js(source)
    assert parsed.success and not parsed.partial and parsed.ast is not None
    ir = build_ir(parsed.ast, "dormant-discovery.js", "dormant-discovery")
    context = AnalysisContext(ir.file_url, ir.file_hash, source)
    if whole_engine:
        engine = RuleEngine(Config().rules)
        engine.register_defaults()
        findings = engine.analyze(ir, context)
    else:
        findings = list(EndpointDetector().match(ir, context))
    return [row for row in findings if row.value_type == "api_endpoint"], context


@pytest.mark.parametrize("whole_engine", [False, True])
@pytest.mark.parametrize("name", _CYCLES)
def test_regenerated_dormant_lineage_is_partial_and_keeps_live_request(name, whole_engine):
    source = _CYCLES[name] + "fetch('/api/control');"
    findings, context = _scan(source, whole_engine)
    assert [(row.extracted_value, row.confidence.value) for row in findings] == [("/api/control", "high")]
    events = [event for event in context.metadata.get("analysis_incomplete", []) if event["reason"] == _REASON]
    assert events and all(event["partial_results"] for event in events)
    for event in events:
        assert event["phase"] == "http_provenance"
        assert event["location"]["line"] == 1
        assert type(event["location"]["column"]) is int
        start, end = event["location"]["range"]
        assert 0 <= start < end <= len(source)
        assert "function_name" not in event and "source" not in event


@pytest.mark.parametrize("whole_engine", [False, True])
@pytest.mark.parametrize(("source", "expected"), [
    pytest.param(
        "function outer(){void 0;return ()=>{return ()=>fetch('/api/nested')}}outer();",
        {"/api/nested"},
        id="nested-discovery",
    ),
    pytest.param(
        "function make(v){const a=[v];return ()=>a[0]}"
        "const a=make('/api/a'),b=make('/api/b');fetch(a());fetch(b());",
        {"/api/a", "/api/b"},
        id="distinct-concrete-captures",
    ),
    pytest.param(
        "const a=()=>fetch('/api/a');const b=()=>fetch('/api/b');",
        {"/api/a", "/api/b"},
        id="unrelated-siblings",
    ),
])
def test_distinct_discovery_and_concrete_closures_keep_coverage(source, expected, whole_engine):
    findings, context = _scan(source, whole_engine)
    assert {(row.extracted_value, row.confidence.value) for row in findings} == {(value, "high") for value in expected}
    assert not any(event["reason"] == _REASON for event in context.metadata.get("analysis_incomplete", []))


@pytest.mark.parametrize("whole_engine", [False, True])
def test_cycle_does_not_skip_unrelated_sibling_or_its_nested_callback(whole_engine):
    source = (
        _CYCLES["self"]
        + "function sibling(){void 0;return ()=>fetch('/api/sibling')}"
        + "fetch('/api/control');"
    )
    findings, context = _scan(source, whole_engine)
    assert {row.extracted_value for row in findings} == {"/api/sibling", "/api/control"}
    assert any(event["reason"] == _REASON for event in context.metadata.get("analysis_incomplete", []))


@pytest.mark.parametrize("whole_engine", [False, True])
def test_newly_attempted_same_batch_function_does_not_receive_dormant_fallback(whole_engine):
    source = (
        "function aEntry(){zSend(explode())}"
        "function explode(){throw 0}"
        "function zSend(url){fetch(url)}fetch('/api/control');"
    )
    findings, context = _scan(source, whole_engine)
    assert {row.extracted_value for row in findings} == {"/api/control"}
    assert not any(event["reason"] == _REASON for event in context.metadata.get("analysis_incomplete", []))


def test_active_lineage_is_restored_when_dormant_body_aborts(monkeypatch):
    original = EndpointDetector._flow_visit_function
    observed = []

    class StopBody(BaseException):
        pass

    def visit(self, node, env, flow, **kwargs):
        if (node.get("id") or {}).get("name") == "unused":
            observed.append(flow)
            assert flow["active_dormant_discovery_ancestry"] == (id(node),)
            raise StopBody()
        return original(self, node, env, flow, **kwargs)

    monkeypatch.setattr(EndpointDetector, "_flow_visit_function", visit)
    with pytest.raises(StopBody):
        _scan("function unused(){fetch('/api/dormant')}", False)
    assert observed and observed[0]["active_dormant_discovery_ancestry"] == ()


@pytest.mark.parametrize("abort_body", [False, True])
@pytest.mark.parametrize("previous_location_present", [False, True])
def test_eval_origin_location_survives_regeneration_and_restores_parent(
    monkeypatch, abort_body, previous_location_present,
):
    source = _CYCLES["self"] + "fetch('/api/control');"
    offset = source.index("fetch('/api/control')")
    owner = {"loc": {"start": {"line": 1, "column": offset}}, "range": [offset, len(source) - 1]}
    previous = {"loc": {"start": {"line": 1, "column": 0}}, "range": [0, 1]}
    key = "dormant_discovery_location_node"
    captured = []
    original_register = EndpointDetector._flow_register_inline_function
    original_visit = EndpointDetector._flow_visit_function

    class StopBody(BaseException):
        pass

    def register(self, node, env, flow, **kwargs):
        binding = original_register(self, node, env, flow, **kwargs)
        if not captured:
            # Model the context merged from a successful qualified eval. Later
            # regeneration uses the real fallback and registration paths.
            name = binding["state"]["function_name"]
            flow["function_contexts"][name][key] = owner
            if previous_location_present:
                flow[key] = previous
            captured.append(flow)
        return binding

    def visit(self, node, env, flow, **kwargs):
        assert flow[key] is owner
        if abort_body:
            raise StopBody()
        return original_visit(self, node, env, flow, **kwargs)

    monkeypatch.setattr(EndpointDetector, "_flow_register_inline_function", register)
    monkeypatch.setattr(EndpointDetector, "_flow_visit_function", visit)
    if abort_body:
        with pytest.raises(StopBody):
            _scan(source, False)
    else:
        findings, context = _scan(source, False)
        assert {row.extracted_value for row in findings} == {"/api/control"}
        events = [event for event in context.metadata["analysis_incomplete"] if event["reason"] == _REASON]
        assert len(events) == 1 and events[0]["location"] == {
            "line": 1, "column": offset, "range": owner["range"],
        }
    assert captured[0]["active_dormant_discovery_ancestry"] == ()
    if previous_location_present:
        assert captured[0][key] is previous
    else:
        assert key not in captured[0]
