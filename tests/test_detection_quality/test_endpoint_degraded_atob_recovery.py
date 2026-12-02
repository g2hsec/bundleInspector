"""Exact degraded helper returns must reach normal consumers without changing abrupt paths."""

from __future__ import annotations

import pytest

from bundleInspector.rules.detectors import endpoints as endpoint_module
from bundleInspector.rules.detectors import public_config as public_module
from tests.test_detection_quality import test_static_atob_execution_authority_v2 as fixtures


def _with_saved_fetch(source):
    return "const observedFetch=fetch;" + source.replace("fetch(", "observedFetch(")


@pytest.mark.parametrize("saved_fetch", [False, True], ids=["global-transport", "captured-transport"])
@pytest.mark.parametrize("assignment", [
    'const target=decode("{E}");',
    'let target;target=decode("{E}");',
], ids=["declaration", "assignment"])
def test_degraded_helper_normal_exits_reach_assignment_before_later_mutation(monkeypatch, assignment, saved_fetch):
    monkeypatch.setattr(public_module, "_MAX_STATIC_ATOB_TRACE_WORK", 4)
    prefix = "function decode(v){return atob(v)}" + fixtures._call_graph_fallback_noise(4)
    source = (
        prefix + assignment.replace("{E}", fixtures._ENCODED)
        + "globalThis.atob=function(){return globalThis.runtimeValue};fetch(target);"
        + f'fetch(decode("{fixtures._ENCODED}"));fetch(globalThis.other);'
    )
    if saved_fetch:
        source = _with_saved_fetch(source)
    call_text = f'decode("{fixtures._ENCODED}")'
    call_start = source.index(call_text, len(prefix))
    call_range = (call_start, call_start + len(call_text))
    argument_range = (call_start + len("decode("), call_range[1] - 1)
    original_legacy = endpoint_module.EndpointDetector._flow_eval_legacy_function_call_result
    original_expression = endpoint_module.EndpointDetector._flow_eval_expr_result
    legacy_results, expression_results = [], []

    def observe_legacy(self, callee, arguments, bindings, env, flow, **kwargs):
        result = original_legacy(self, callee, arguments, bindings, env, flow, **kwargs)
        if arguments and tuple(arguments[0].get("range", ())) == argument_range:
            legacy_results.append(result)
        return result

    def observe_expression(self, node, env, flow, **kwargs):
        result = original_expression(self, node, env, flow, **kwargs)
        if isinstance(node, dict) and tuple(node.get("range", ())) == call_range:
            expression_results.append(result)
        return result

    monkeypatch.setattr(
        endpoint_module.EndpointDetector, "_flow_eval_legacy_function_call_result", observe_legacy,
    )
    monkeypatch.setattr(endpoint_module.EndpointDetector, "_flow_eval_expr_result", observe_expression)
    analysis, endpoints, events = fixtures._scalar_atob_cfg_analysis_snapshot(source)

    assert fixtures._d5a14_node_fetch_oracle(
        fixtures._call_graph_fallback_runtime_source(source), mode="none",
    ) == [fixtures._DECODED, fixtures._CALL_GRAPH_FALLBACK_RUNTIME, fixtures._CALL_GRAPH_FALLBACK_OTHER]
    assert endpoints == [fixtures._DECODED, "${dynamic}"] + (["${dynamic}"] if saved_fetch else [])
    assert events == [fixtures._call_graph_fallback_event(4), *fixtures._http_partial_events(
        "ambient_property_read_unresolved", "implicit_coercion_unresolved",
    )]
    fixtures._assert_call_graph_fallback_degraded_candidate(analysis, call_range)
    assert len(legacy_results) == len(expression_results) == 1
    before, after = legacy_results[0], expression_results[0]
    assert before.binding[endpoint_module.EndpointDetector._FLOW_STATIC_ATOB_UNPUBLISHED_RESULT] is True
    assert after.binding["kind"] == "static_string"
    assert after.binding["state"]["value"] == fixtures._DECODED
    assert before.outcomes == after.outcomes == frozenset({"normal", "throw"})
    assert len(before.exits) == len(after.exits)
    for previous, recovered in zip(before.exits, after.exits, strict=True):
        assert previous.outcome == recovered.outcome
        assert recovered.env is previous.env and recovered.receiver is previous.receiver
        if previous.outcome == "normal":
            assert previous.binding["kind"] == "unknown"
            assert recovered.binding["kind"] == "static_string"
            assert recovered.binding["state"]["value"] == fixtures._DECODED
            assert recovered.binding is not after.binding
        else:
            assert recovered is previous and recovered.binding["kind"] == "unknown"


def test_degraded_helper_with_no_normal_return_preserves_prior_assignment(monkeypatch):
    monkeypatch.setattr(public_module, "_MAX_STATIC_ATOB_TRACE_WORK", 4)
    source = (
        "function decode(v){const value=atob(v);throw 0;return value}"
        + fixtures._call_graph_fallback_noise(4)
        + f'let target="/api/prior";try{{target=decode("{fixtures._ENCODED}")}}'
        + "catch(error){fetch(target)}fetch(globalThis.other);"
    )
    analysis, endpoints, events = fixtures._scalar_atob_cfg_analysis_snapshot(source)

    assert fixtures._d5a14_node_fetch_oracle(
        fixtures._call_graph_fallback_runtime_source(source), mode="none",
    ) == ["/api/prior", fixtures._CALL_GRAPH_FALLBACK_OTHER]
    assert endpoints == ["/api/prior", "${dynamic}"]
    call_text = f'decode("{fixtures._ENCODED}")'
    call_start = source.index(call_text)
    call_range = (call_start, call_start + len(call_text))
    assert all(call_range not in candidate.result_expression_ranges
               for candidate in analysis._degraded_atob_candidates)
    assert events == [fixtures._call_graph_fallback_event(4), *fixtures._http_partial_events(
        "ambient_property_read_unresolved", "implicit_coercion_unresolved",
    )]


@pytest.mark.parametrize("saved_fetch", [False, True], ids=["global-transport", "captured-transport"])
def test_helper_after_unknown_await_does_not_gain_degraded_native_authority(monkeypatch, saved_fetch):
    monkeypatch.setattr(public_module, "_MAX_STATIC_ATOB_TRACE_WORK", 4)
    source = (
        "function decode(v){return atob(v)}"
        "async function run(v){await globalThis.dynamicPromise;fetch(decode(v))}"
        + fixtures._call_graph_fallback_noise(4)
        + f'run("{fixtures._ENCODED}");fetch("/api/after");'
    )
    if saved_fetch:
        source = _with_saved_fetch(source)
    analysis, endpoints, events = fixtures._scalar_atob_cfg_analysis_snapshot(source)

    assert fixtures._d5a14_node_fetch_oracle(source, mode="resolve") == [
        "/api/after", fixtures._DECODED,
    ]
    assert fixtures._d5a14_node_fetch_oracle(source, mode="reject") == ["/api/after"]
    assert fixtures._d5a14_node_fetch_oracle(source, mode="pending") == ["/api/after"]
    assert fixtures._DECODED not in endpoints
    assert endpoints == (["${dynamic}", "/api/after"] if saved_fetch else [])
    call_start = source.index("decode(v)", source.index("async function"))
    call_range = (call_start, call_start + len("decode(v)"))
    assert all(call_range not in candidate.result_expression_ranges
               for candidate in analysis._degraded_atob_candidates)
    assert events == [fixtures._call_graph_fallback_event(4), *fixtures._http_partial_events(
        "ambient_property_read_unresolved", "escaped_callback_graph_unresolved",
        *(("implicit_coercion_unresolved",) if saved_fetch else ()),
    )]


@pytest.mark.parametrize("saved_fetch", [False, True], ids=["global-transport", "captured-transport"])
@pytest.mark.parametrize("helper_projection", [False, True], ids=["primary", "replay"])
def test_unknown_projection_key_getter_cannot_authorize_later_degraded_helper(
    monkeypatch, helper_projection, saved_fetch,
):
    monkeypatch.setattr(public_module, "_MAX_STATIC_ATOB_TRACE_WORK", 4)
    decode = "function decode(v){return atob(v)}"
    noise = fixtures._call_graph_fallback_noise(4)
    if helper_projection:
        source = (
            "function ambiguous(v){const values=[atob(v)];"
            'values[globalThis.index]="/safe";return values[0]}'
            + decode + noise + f'fetch(ambiguous("{fixtures._ENCODED}"));'
        )
    else:
        source = (
            f'const values=[atob("{fixtures._ENCODED}")];'
            'values[globalThis.index]="/safe";fetch(values[0]);' + decode + noise
        )
    source += f'fetch(decode("{fixtures._ENCODED}"));'
    if saved_fetch:
        source = _with_saved_fetch(source)
    analysis, endpoints, events = fixtures._scalar_atob_cfg_analysis_snapshot(source)

    call_text = f'decode("{fixtures._ENCODED}")'
    call_start = source.index(call_text)
    call_range = (call_start, call_start + len(call_text))
    rooted_candidates = [
        candidate for candidate in analysis._degraded_atob_candidates
        if call_range in candidate.result_expression_ranges
    ]
    assert len(rooted_candidates) == 1
    assert rooted_candidates[0].decoded_value == fixtures._DECODED
    assert "_degraded_atob_candidates" not in repr(analysis)
    # The replay may also retain the earlier private array-initializer decode;
    # it has no authority over this distinct invocation's result range.
    # The plain-value and atob-only getter examples below execute both calls.
    # An unknown getter may also replace global fetch; only the captured
    # transport proves both invocations under all admitted effects.
    assert endpoints == (["${dynamic}", "${dynamic}"] if saved_fetch else
                         ["${dynamic}"] if helper_projection else [])
    if helper_projection:
        expected_events = fixtures._http_partial_events(
            "callable_summary_semantics_unresolved", "scalar_write_value_unresolved",
            "ambient_property_read_unresolved", "member_update_semantics_unresolved",
            "escaped_callback_graph_unresolved", "implicit_coercion_unresolved",
        )
    else:
        expected_events = [{
            "component": "public_config_detector", "rule_id": "public-config-detector",
            "phase": "static_atob_execution", "reason": "static_atob_origin_ambiguous",
            "partial_results": True, "limit": public_module._MAX_STATIC_RESOLVE_NODES,
        }, *fixtures._http_partial_events(
            "ambient_property_read_unresolved", "member_update_semantics_unresolved",
            *(("implicit_coercion_unresolved",) if saved_fetch else ()),
            "escaped_callback_graph_unresolved",
        )]
    assert events == [fixtures._call_graph_fallback_event(4), *expected_events]
    assert fixtures._d5a14_node_fetch_oracle(
        "globalThis.index=0;" + source, mode="none",
    ) == ["/safe", fixtures._DECODED]
    assert fixtures._d5a14_node_fetch_oracle(
        'Object.defineProperty(globalThis,"index",{get(){'
        'globalThis.atob=()=>"/runtime-changed";return 0}});' + source,
        mode="none",
    ) == ["/safe", "/runtime-changed"]


@pytest.mark.parametrize("saved_fetch", [False, True], ids=["global-transport", "captured-transport"])
@pytest.mark.parametrize("candidate_first", [False, True], ids=["getter-before", "getter-after"])
def test_degraded_call_graph_fallback_keeps_observable_runtime_getter_order(monkeypatch, candidate_first, saved_fetch):
    monkeypatch.setattr(public_module, "_MAX_STATIC_ATOB_TRACE_WORK", 4)
    candidate = f'function decode(v){{return atob(v)}}fetch(decode("{fixtures._ENCODED}"));'
    noise = fixtures._call_graph_fallback_noise(3)
    runtime = "function runtime(){return globalThis.runtimeValue}fetch(runtime());"
    source = candidate + noise + runtime if candidate_first else noise + runtime + candidate
    if saved_fetch:
        source = _with_saved_fetch(source)
    _analysis, endpoints, events = fixtures._scalar_atob_cfg_analysis_snapshot(source)
    assert endpoints == (
        [fixtures._DECODED, "${dynamic}"] if candidate_first else
        ["${dynamic}", "${dynamic}"] if saved_fetch else ["${dynamic}"]
    )
    assert events == [fixtures._call_graph_fallback_event(4), *fixtures._http_partial_events(
        "ambient_property_read_unresolved", "implicit_coercion_unresolved",
        *(("escaped_callback_graph_unresolved",) if not candidate_first else ()),
    )]
    oracle = fixtures._d5a14_node_fetch_oracle(
        'Object.defineProperty(globalThis,"runtimeValue",{get(){'
        'globalThis.atob=()=>"/api/mutated";return "/api/runtime"}});' + source,
        mode="none",
    )
    assert oracle == ([fixtures._DECODED, "/api/runtime"] if candidate_first else ["/api/runtime", "/api/mutated"])
