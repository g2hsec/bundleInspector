"""Avoid discarded snapshots without weakening completion-local ownership."""

from __future__ import annotations

import hashlib
import importlib.util
from dataclasses import asdict
from pathlib import Path

import pytest

from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.rules.base import AnalysisContext
from bundleInspector.rules.detectors import endpoints as module


def _graph():
    state = {"value": "original"}
    state["self"] = state
    binding = {"kind": "static_object", "state": state, "declared": True}
    return [{"left": binding, "right": binding}], binding


@pytest.mark.parametrize("outcomes", [(), (module._FLOW_NORMAL,), (
    module._FLOW_NORMAL, module._FLOW_THROW,
)])
def test_fallback_statement_copies_once_per_completion(monkeypatch, outcomes):
    detector = module.EndpointDetector()
    env, _ = _graph()
    flow = {"statement_result_frames": ["outer"]}
    copies = []
    native_clone = detector._flow_clone_env

    def clone(source):
        copies.append(source)
        return native_clone(source)

    def visit(node, source, current_flow, **kwargs):
        source[0]["left"]["state"]["value"] = "visited"
        source.append({"inner": {"kind": "unknown", "declared": True}})
        return frozenset(outcomes)

    monkeypatch.setattr(detector, "_flow_clone_env", clone)
    monkeypatch.setattr(detector, "_flow_visit", visit)
    result = detector._flow_visit_result({}, env, flow, depth=0)
    assert flow["statement_result_frames"] == ["outer"]
    assert len(copies) == len(outcomes)
    assert {exit.completion for exit in result.exits} == set(outcomes)
    for exit in result.exits:
        assert len(exit.env) == 1
        assert exit.value is None
        assert exit.env[0]["left"] is exit.env[0]["right"]
        state = exit.env[0]["left"]["state"]
        assert state["self"] is state
        assert state["value"] == "visited"
        state["value"] = "changed"
        assert env[0]["left"]["state"]["value"] == "visited"
    if len(result.exits) == 2:
        assert result.exits[0].env[0]["left"] is not result.exits[1].env[0]["left"]


def test_fallback_statement_still_normalizes_global_aliases(monkeypatch):
    detector = module.EndpointDetector()
    authoritative = {"kind": "global_object", "state": {"value": 1}}
    stale_alias = {"kind": "global_object", "state": {"value": 2}}
    env = [{detector._FLOW_BROWSER_GLOBAL_SLOT: authoritative, "windowAlias": stale_alias}]
    monkeypatch.setattr(detector, "_flow_visit", lambda *args, **kwargs: frozenset({module._FLOW_NORMAL}))
    result = detector._flow_visit_result({}, env, {}, depth=0)
    scope = result.exits[0].env[0]
    assert scope["windowAlias"]["state"] is scope[detector._FLOW_BROWSER_GLOBAL_SLOT]["state"]
    assert scope["windowAlias"]["state"] == {"value": 1}
    assert stale_alias["state"] == {"value": 2}


def test_explicit_statement_value_keeps_aliases_and_isolation(monkeypatch):
    detector = module.EndpointDetector()
    env, binding = _graph()

    def visit(node, source, flow, **kwargs):
        flow["statement_result_frames"][-1] = (
            module._FlowStatementExit(module._FLOW_THROW, env, binding),
        )
        return frozenset({module._FLOW_THROW})

    monkeypatch.setattr(detector, "_flow_visit", visit)
    result = detector._flow_visit_result({}, env, {}, depth=0)
    exit = result.exits[0]
    assert exit.value is exit.env[0]["left"] is exit.env[0]["right"]
    assert exit.value is not binding
    assert exit.value["state"]["self"] is exit.value["state"]


def _expression_fixture(monkeypatch, outcomes):
    detector = module.EndpointDetector()
    env, binding = _graph()
    flow = {}
    visits, copies = [], []
    native_clone = detector._flow_clone_env_with_binding

    def clone(source, value):
        copies.append((source, value))
        return native_clone(source, value)

    def evaluate(node, source, current_flow, **kwargs):
        visits.append(node)
        binding["state"]["value"] = "visited"
        return binding

    monkeypatch.setattr(detector, "_flow_expression_completions", lambda *args: frozenset(outcomes))
    monkeypatch.setattr(detector, "_flow_clone_env_with_binding", clone)
    monkeypatch.setattr(detector, "_flow_eval_expr", evaluate)
    return detector, env, binding, flow, visits, copies


@pytest.mark.parametrize("outcomes", [(), ("normal",), ("throw",), ("normal", "throw")])
def test_ordered_child_does_not_copy_unused_fallback_exits(monkeypatch, outcomes):
    detector, env, binding, flow, visits, copies = _expression_fixture(monkeypatch, outcomes)
    value, actual_outcomes = detector._flow_eval_ordered_child({}, env, flow, depth=0)
    assert value is binding
    assert actual_outcomes == frozenset(outcomes)
    assert len(visits) == 1 and copies == []
    assert binding["state"]["value"] == "visited"
    assert all(not stack for stack in flow.values())


def test_default_expression_result_retains_owned_fallback_exits(monkeypatch):
    detector, env, binding, flow, visits, copies = _expression_fixture(monkeypatch, ("normal", "throw"))
    result = detector._flow_eval_expr_result({}, env, flow, depth=0)
    assert len(visits) == 1 and len(copies) == 2
    assert result.binding is binding
    assert result.outcomes == frozenset({"normal", "throw"})
    for exit in result.exits:
        assert exit.binding is exit.env[0]["left"] is exit.env[0]["right"]
        assert exit.binding is not binding
        assert exit.binding["state"]["self"] is exit.binding["state"]
    assert result.exits[0].binding is not result.exits[1].binding


@pytest.mark.parametrize("mode", ["prefix", "explicit"])
def test_ordered_child_preserves_explicit_and_prefix_outcomes(monkeypatch, mode):
    detector, env, binding, flow, visits, copies = _expression_fixture(monkeypatch, ("normal",))
    native_eval = detector._flow_eval_expr
    abrupt = module._FlowExpressionExit("throw", {"kind": "unknown"}, [])

    def evaluate(node, source, current_flow, **kwargs):
        result = native_eval(node, source, current_flow, **kwargs)
        if mode == "prefix":
            current_flow["expression_prefix_exit_frames"][-1].append(abrupt)
        else:
            current_flow["expression_exit_frames"][-1] = (abrupt,)
        return result

    monkeypatch.setattr(detector, "_flow_eval_expr", evaluate)
    value, outcomes = detector._flow_eval_ordered_child({}, env, flow, depth=0)
    assert value is binding and len(visits) == 1
    assert outcomes == (frozenset({"normal", "throw"}) if mode == "prefix" else frozenset({"throw"}))
    assert len(copies) == (1 if mode == "prefix" else 0)
    assert all(not stack for stack in flow.values())


def test_ordered_child_does_not_skip_path_cap(monkeypatch):
    detector, env, _, flow, _, copies = _expression_fixture(monkeypatch, ("normal", "throw"))
    incomplete = []
    monkeypatch.setattr(module, "_MAX_HTTP_FLOW_PATHS", 1)
    monkeypatch.setattr(detector, "_record_endpoint_incomplete", lambda **kwargs: incomplete.append(kwargs))
    _, outcomes = detector._flow_eval_ordered_child({}, env, flow, depth=0)
    assert outcomes == frozenset({"normal", "throw"})
    assert len(copies) == 2
    assert incomplete == [{"phase": "http_provenance", "reason": "provenance_budget_exhausted", "limit": 1}]


def test_ordered_child_restores_frames_on_exception(monkeypatch):
    detector, env, _, flow, _, copies = _expression_fixture(monkeypatch, ("normal",))

    def fail(*args, **kwargs):
        raise ValueError("native evaluation")

    monkeypatch.setattr(detector, "_flow_eval_expr", fail)
    with pytest.raises(ValueError, match="native evaluation"):
        detector._flow_eval_ordered_child({}, env, flow, depth=0)
    assert copies == []
    assert all(not stack for stack in flow.values())


@pytest.mark.parametrize("override_kind", ["subclass", "instance"])
def test_ordered_child_keeps_original_override_keyword_contract(monkeypatch, override_kind):
    calls = []
    binding = {"kind": "unknown"}

    def result(node, env, flow, *, depth):
        calls.append(depth)
        return module._FlowExpressionEvaluation(binding, frozenset({"normal"}))

    if override_kind == "subclass":
        class Detector(module.EndpointDetector):
            def _flow_eval_expr_result(self, node, env, flow, *, depth):
                return result(node, env, flow, depth=depth)

        detector = Detector()
    else:
        detector = module.EndpointDetector()
        monkeypatch.setattr(detector, "_flow_eval_expr_result", result)
    value, outcomes = detector._flow_eval_ordered_child({}, [], {}, depth=7)
    assert value is binding and outcomes == frozenset({"normal"})
    assert calls == [7]


def _fixture_result():
    root = Path(__file__).resolve().parents[2]
    path = root / "tests/fixtures/c0_contract_inputs/build_inputs.py"
    spec = importlib.util.spec_from_file_location("flow_copy_fixture", path)
    builder = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(builder)
    builder.SIZE = 4096
    payload = builder.build("js")
    source = payload.decode("utf-8")
    parsed = parse_js(source)
    assert parsed.success and parsed.ast is not None
    file_hash = hashlib.sha256(payload).hexdigest()
    ir = build_ir(parsed.ast, "file:///flow-copy-fixture.js", file_hash)
    context = AnalysisContext("file:///flow-copy-fixture.js", file_hash, source)
    rows = [asdict(row) for row in module.EndpointDetector().match(ir, context)]
    return {"rows": rows, "metadata": context.metadata}


def test_complete_fixture_matches_materialized_copy(monkeypatch):
    optimized = _fixture_result()
    native = module.EndpointDetector._flow_eval_expr_result

    def materialize(self, node, env, flow, *, depth, retain_fallback_exits=True):
        return native(self, node, env, flow, depth=depth, retain_fallback_exits=True)

    monkeypatch.setattr(module.EndpointDetector, "_flow_eval_expr_result", materialize)
    assert optimized == _fixture_result()
    assert len(optimized["rows"]) == 1
    assert optimized["rows"][0]["value_type"] == "api_endpoint"
    assert not optimized["metadata"].get("analysis_incomplete")
