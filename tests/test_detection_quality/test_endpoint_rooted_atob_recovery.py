"""Accepted caller returns stay separate from rejected uses of the same atob body."""

from __future__ import annotations

import pytest

from bundleInspector.rules.detectors import endpoints as endpoint_module
from tests.test_detection_quality import test_static_atob_execution_authority_v2 as fixtures


@pytest.mark.parametrize("assignment", [
    "const good=run(null);",
    "let good;good=run(null);",
], ids=["declaration", "assignment"])
@pytest.mark.parametrize("valid_first", [True, False], ids=["valid-first", "invalid-first"])
def test_accepted_root_preserves_exact_returns_and_rejected_root_abrupt_exits(monkeypatch, assignment, valid_first):
    rejected = "try{fetch(run({}))}catch(error){}"
    source = (
        "function run(receiver){let d=atob;d=atob.bind(receiver);"
        f'return d("{fixtures._ENCODED}")}}'
        + (assignment + rejected if valid_first else rejected + assignment)
        + 'globalThis.atob=()=>"/api/replaced";fetch(good);'
    )
    calls = {}
    argument_ranges = {}
    for label in ("run(null)", "run({})"):
        start = source.index(label)
        calls[(start, start + len(label))] = label
        argument_ranges[(start + len("run("), start + len(label) - 1)] = label
    original_legacy = endpoint_module.EndpointDetector._flow_eval_legacy_function_call_result
    original_expression = endpoint_module.EndpointDetector._flow_eval_expr_result
    legacy_results, expression_results = {}, {}

    def observe_legacy(self, callee, arguments, bindings, env, flow, **kwargs):
        result = original_legacy(self, callee, arguments, bindings, env, flow, **kwargs)
        label = argument_ranges.get(tuple(arguments[0].get("range", ()))) if arguments else None
        if label:
            legacy_results[label] = result
        return result

    def observe_expression(self, node, env, flow, **kwargs):
        result = original_expression(self, node, env, flow, **kwargs)
        label = calls.get(tuple(node.get("range", ()))) if isinstance(node, dict) else None
        if label:
            expression_results[label] = result
        return result

    monkeypatch.setattr(
        endpoint_module.EndpointDetector, "_flow_eval_legacy_function_call_result", observe_legacy,
    )
    monkeypatch.setattr(endpoint_module.EndpointDetector, "_flow_eval_expr_result", observe_expression)
    analysis, endpoints, events = fixtures._scalar_atob_cfg_analysis_snapshot(source)

    assert endpoints == [fixtures._DECODED]
    assert events == []
    assert len(analysis.atob_candidates) == 1
    accepted_range = next(call_range for call_range, label in calls.items() if label == "run(null)")
    candidate = analysis.atob_candidates[0]
    assert candidate.result_expression_ranges == (accepted_range,)
    assert candidate.expression_range in analysis.blocked_atob_expression_ranges
    assert legacy_results.keys() == expression_results.keys() == {"run(null)", "run({})"}
    for label in legacy_results:
        before, after = legacy_results[label], expression_results[label]
        expected_outcomes = {"normal", "throw"} if label == "run(null)" else {"throw"}
        assert before.outcomes == after.outcomes == frozenset(expected_outcomes)
        assert len(before.exits) == len(after.exits)
        for previous, recovered in zip(before.exits, after.exits, strict=True):
            assert previous.outcome == recovered.outcome
            assert recovered.env is previous.env and recovered.receiver is previous.receiver
            assert recovered is previous
            if label == "run(null)" and previous.outcome == "normal":
                # Live native dispatch now proves this return before the public
                # recovery bridge. Recovery must preserve the existing witness.
                assert previous.binding["kind"] == "static_string"
                assert recovered.binding["kind"] == "static_string"
                assert recovered.binding["state"]["value"] == fixtures._DECODED
        if label == "run({})":
            assert after.binding["kind"] == "unknown"
            assert not any(exit.outcome == "normal" for exit in after.exits)
        else:
            assert after.binding["state"]["value"] == fixtures._DECODED
