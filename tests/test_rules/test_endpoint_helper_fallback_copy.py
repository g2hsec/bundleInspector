"""Helper body evaluation must not allocate an immediately discarded fallback graph."""

from __future__ import annotations

import pytest

from bundleInspector.rules.detectors import endpoints as module


def _helper_fixture(monkeypatch, body, *, is_async=False):
    detector = module.EndpointDetector()
    state = {"value": "original"}
    state["self"] = state
    binding = {"kind": "static_object", "state": state, "declared": True}
    env = [{"left": binding, "right": binding}]
    activation = object()
    flow = {
        "function_returns": {"helper": {"body": body, "params": [], "async": is_async}},
        "function_nodes": {},
        "function_contexts": {},
        "invoked_functions": set(),
        "stats": {"helper_evaluations": 0},
        "constants": {},
        "bool_constants": {},
        "http_call_activation_token": activation,
        "legacy_call_result_frames": [None],
        "legacy_call_exit_frames": [None],
    }
    native_clone = detector._flow_clone_env
    observations = {"body_started": False, "prebody_clones": [], "blocked": []}

    def clone(source):
        result = native_clone(source)
        if flow.get("legacy_call_stack") and not observations["body_started"]:
            observations["prebody_clones"].append((source, result))
        return result

    monkeypatch.setattr(detector, "_flow_clone_env", clone)
    monkeypatch.setattr(detector, "_resolve_object_expr", lambda *args, **kwargs: None)
    monkeypatch.setattr(detector, "_resolve_string_expr", lambda *args, **kwargs: None)
    # The fail-closed marker of an async body is tentative: an evaluated call restores
    # itself, and a walk abandoned for uncertainty releases the rest instead of proving
    # it unreachable. A proven-unreachable block is never used for it.
    monkeypatch.setattr(
        detector, "_flow_tentatively_block_subtree_http_calls",
        lambda node, current_flow: observations["blocked"].append(node),
    )
    monkeypatch.setattr(
        detector, "_flow_block_subtree_http_calls",
        lambda node, current_flow: pytest.fail("an async body must not be proven unreachable"),
    )
    callee = {"kind": "legacy_function", "state": {"function_name": "helper"}}
    return detector, env, flow, observations, callee, activation, binding


@pytest.mark.parametrize("body_kind", ["block", "expression"])
@pytest.mark.parametrize("is_async", [False, True])
def test_real_helper_body_starts_without_discarded_fallback(monkeypatch, body_kind, is_async):
    body = {"type": "BlockStatement", "body": []} if body_kind == "block" else {
        "type": "Identifier", "name": "left",
    }
    detector, env, flow, observed, callee, activation, original = _helper_fixture(
        monkeypatch, body, is_async=is_async,
    )
    retained = []

    def evaluate(node, helper_env, current_flow, **kwargs):
        observed["body_started"] = True
        assert observed["prebody_clones"] == []
        assert current_flow["legacy_call_stack"] == [("helper", ())]
        left = helper_env[0]["left"]
        assert left is helper_env[0]["right"] and left is not original
        assert left["state"]["self"] is left["state"]
        left["state"]["value"] = "visited"
        assert original["state"]["value"] == "original"
        snapshot, value = detector._flow_clone_env_with_binding(helper_env, left)
        retained.append(snapshot)
        if body_kind == "block":
            return module._FlowStatementEvaluation((
                module._FlowStatementExit(module._FLOW_RETURN, snapshot, value),
            ))
        return module._FlowExpressionEvaluation(value, frozenset({"normal"}), (
            module._FlowExpressionExit("normal", value, snapshot),
        ))

    monkeypatch.setattr(detector, (
        "_flow_visit_statements_result" if body_kind == "block" else "_flow_eval_expr_result"
    ), evaluate)
    result = detector._flow_eval_legacy_function_call(callee, [], [], env, flow, depth=0)

    assert result["kind"] == ("async_promise" if is_async else "static_object")
    assert env[0]["left"] is env[0]["right"]
    assert env[0]["left"]["state"]["self"] is env[0]["left"]["state"]
    assert env[0]["left"]["state"]["value"] == "visited"
    retained[0][0]["left"]["state"]["value"] = "changed after return"
    assert env[0]["left"]["state"]["value"] == "visited"
    assert flow["http_call_activation_token"] is activation
    assert flow["legacy_call_stack"] == []
    assert observed["blocked"] == ([body] if is_async else [])
    assert flow["legacy_call_result_frames"] == [frozenset({"normal"})]


@pytest.mark.parametrize("body", [None, [], "malformed"])
def test_missing_or_malformed_helper_body_keeps_owned_fallback(monkeypatch, body):
    detector, env, flow, observed, callee, activation, original = _helper_fixture(monkeypatch, body)
    detector._flow_eval_legacy_function_call(callee, [], [], env, flow, depth=0)

    assert len(observed["prebody_clones"]) == 1
    source, snapshot = observed["prebody_clones"][0]
    assert source is not snapshot
    assert snapshot[0]["left"] is snapshot[0]["right"]
    assert snapshot[0]["left"] is not source[0]["left"]
    assert snapshot[0]["left"]["state"]["self"] is snapshot[0]["left"]["state"]
    snapshot[0]["left"]["state"]["value"] = "changed fallback"
    assert original["state"]["value"] == env[0]["left"]["state"]["value"] == "original"
    assert flow["http_call_activation_token"] is activation and flow["legacy_call_stack"] == []


@pytest.mark.parametrize("error_type", [ValueError, KeyboardInterrupt])
@pytest.mark.parametrize("body_kind", ["block", "expression"])
def test_helper_body_failure_restores_activation_without_fallback(monkeypatch, body_kind, error_type):
    body = {"type": "BlockStatement", "body": []} if body_kind == "block" else {
        "type": "Identifier", "name": "left",
    }
    detector, env, flow, observed, callee, activation, _ = _helper_fixture(
        monkeypatch, body, is_async=True,
    )

    def fail(*args, **kwargs):
        raise error_type("body failure")

    monkeypatch.setattr(detector, (
        "_flow_visit_statements_result" if body_kind == "block" else "_flow_eval_expr_result"
    ), fail)
    with pytest.raises(error_type, match="body failure"):
        detector._flow_eval_legacy_function_call(callee, [], [], env, flow, depth=0)
    assert observed["prebody_clones"] == []
    assert observed["blocked"] == [body]
    assert flow["http_call_activation_token"] is activation and flow["legacy_call_stack"] == []
