"""Endpoint parameter evidence must preserve bind-time argument origins."""

from __future__ import annotations

from collections import Counter
from dataclasses import replace

import pytest

from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.rules import semantic_evidence
from bundleInspector.storage.models import Category
from tests.test_detection_quality import test_static_atob_execution_authority_v2 as fixtures

_ENCODED = fixtures._ENCODED
_DECODED = fixtures._DECODED
_OTHER_ENCODED = "L2FwaS9zZWNvbmQtZXhwb3J0"


def _prepared(source):
    parsed = parse_js(source)
    assert parsed.success and not parsed.partial and parsed.ast is not None
    ir = build_ir(parsed.ast, "bound-context.js", "bound-context-hash")
    metadata = {}
    analyzer = semantic_evidence._SemanticEvidenceAnalyzer(
        findings=[], ir=ir, source_content=source,
        analysis_file_hash=ir.file_hash, analysis_metadata=metadata,
    )
    assert analyzer.prepare()
    endpoint = next(
        node for node in analyzer.nodes
        if node.get("type") == "CallExpression"
        and node.get("callee", {}).get("type") == "Identifier"
        and node["callee"].get("name") == "fetch"
        and analyzer._enclosing_function(node) is not None
    )
    return analyzer, endpoint, metadata


def _text(source, node):
    return source[slice(*node["range"])]


@pytest.mark.parametrize("source,expected", [
    (
        'function maker(v,w){fetch(v)}maker.bind(null,"bound")("supplied");',
        {
            "v": ('"bound"', 'maker.bind(null,"bound")'),
            "w": ('"supplied"', 'maker.bind(null,"bound")("supplied")'),
        },
    ),
    (
        'function maker(v,w,x){fetch(v)}'
        'maker.bind(null,"first").bind(null,"second")("third");',
        {
            "v": ('"first"', 'maker.bind(null,"first")'),
            "w": ('"second"', 'maker.bind(null,"first").bind(null,"second")'),
            "x": ('"third"', 'maker.bind(null,"first").bind(null,"second")("third")'),
        },
    ),
], ids=["bound-and-supplied", "nested-bind-origins"])
def test_bound_parameter_contexts_use_each_original_bind_site(source, expected):
    analyzer, endpoint, metadata = _prepared(source)

    contexts = analyzer._endpoint_parameter_contexts(endpoint)

    assert len(contexts) == 1
    assert {
        name: (_text(source, value.expression), _text(source, value.use_node))
        for name, value in contexts[0].items()
    } == expected
    assert all(value.caller_parameters == {} for value in contexts[0].values())
    assert metadata == {}
    work_after_first = analyzer.relation_work
    assert analyzer._endpoint_parameter_contexts(endpoint) is contexts
    assert analyzer.relation_work == work_after_first


@pytest.mark.parametrize("body,invocation,expected_endpoints,raw_use", [
    (
        "fetch(atob(v))", f'maker.bind(null,"{_ENCODED}")();fetch("/after");',
        [_DECODED, "/after"], False,
    ),
    (
        "fetch(atob(v));fetch(w)", f'maker.bind(null,"{_ENCODED}")("/supplied");',
        [_DECODED, "/supplied"], False,
    ),
    (
        "fetch(atob(v));console.log(v)", f'maker.bind(null,"{_ENCODED}")();',
        [_DECODED], True,
    ),
], ids=["async-e06", "mixed-arguments", "raw-second-use"])
def test_exact_literal_bind_does_not_emit_false_context_ambiguity(
    body, invocation, expected_endpoints, raw_use,
):
    parameters = "v,w" if "fetch(w)" in body else "v"
    source = f"async function maker({parameters}){{{body}}}" + invocation

    findings, metadata = fixtures._engine_snapshot(source, target_type="api_endpoint")

    assert Counter(row.extracted_value for row in findings if row.value_type == "api_endpoint") == Counter(expected_endpoints)
    assert [row.extracted_value for row in findings if row.category is Category.SECRET] == (
        [_ENCODED] if raw_use else []
    )
    assert metadata.get("analysis_incomplete", []) == ([{
        "component": "endpoint_detector", "rule_id": "endpoint-detector",
        "phase": "http_provenance", "reason": "ambient_property_read_unresolved",
        "partial_results": True, "limit": 0,
        "coverage_preserved": True,
    }] if raw_use else [])


@pytest.mark.parametrize("invocation", [
    f'let value="{_ENCODED}";const bound=maker.bind(null,value);'
    f'value="{_OTHER_ENCODED}";bound();',
    f'maker.bind(null,"{_ENCODED}")?.();',
    f'if(globalThis.flag){{maker.bind(null,"{_ENCODED}")()}}',
    f'maker.bind(null,"{_ENCODED}")(...[]);',
    f'maker.bind(null,"{_ENCODED}")("extra");',
], ids=["mutable-bound-identifier", "optional", "conditional", "supplied-spread", "extra-argument"])
def test_uncertain_or_inexact_bound_calls_do_not_gain_parameter_contexts(invocation):
    source = "async function maker(v){fetch(atob(v))}" + invocation
    analyzer, endpoint, metadata = _prepared(source)

    assert analyzer._endpoint_parameter_contexts(endpoint) == ({},)
    assert [row["reason"] for row in metadata["analysis_incomplete"]] == ["call_context_ambiguous"]


@pytest.mark.parametrize("invocation", [
    f'maker.bind(null,...["{_ENCODED}"])();',
    f'const bound=maker.bind(null,"{_ENCODED}");fetch("/after");',
], ids=["bound-spread", "uninvoked"])
def test_unresolved_bound_argument_occurrences_remain_raw_candidates(invocation):
    source = "async function maker(v){fetch(atob(v))}" + invocation
    analyzer, endpoint, _metadata = _prepared(source)
    assert analyzer._endpoint_parameter_contexts(endpoint) == ({},)

    findings, _metadata = fixtures._engine_snapshot(source, target_type="api_endpoint")
    assert [row.extracted_value for row in findings if row.category is Category.SECRET] == [_ENCODED]


def test_mutable_bound_identifier_is_not_reinterpreted_at_later_call():
    source = (
        "async function maker(v){fetch(atob(v))}"
        f'let value="{_ENCODED}";const bound=maker.bind(null,value);'
        f'value="{_OTHER_ENCODED}";bound();'
    )
    findings, metadata = fixtures._engine_snapshot(source, target_type="api_endpoint")

    assert [row.extracted_value for row in findings if row.value_type == "api_endpoint"] == [_DECODED]
    assert Counter(row.extracted_value for row in findings if row.category is Category.SECRET) == Counter([_ENCODED, _OTHER_ENCODED])
    assert [row["reason"] for row in metadata["analysis_incomplete"]] == ["call_context_ambiguous"]


@pytest.mark.parametrize("invocation", [
    'maker("one","two","three");',
    'maker.bind(null,"one","two")("three");',
    'maker.bind(null,"one").bind(null,"two","three")();',
], ids=["direct", "mixed", "nested-all-bound"])
@pytest.mark.parametrize("remaining_work", [8, 9], ids=["one-short", "exact-boundary"])
def test_all_effective_arguments_count_toward_the_existing_relation_work_limit(
    monkeypatch, invocation, remaining_work,
):
    source = "function maker(v,w,x){fetch(v)}" + invocation
    analyzer, endpoint, metadata = _prepared(source)
    function = analyzer._enclosing_function(endpoint)
    calls = analyzer.invocations_by_function[id(function)]
    assert len(calls) == 1 and not analyzer._is_conditional(calls[0])
    before = analyzer.relation_work
    monkeypatch.setattr(semantic_evidence, "MAX_SEMANTIC_RELATION_WORK", before + remaining_work)

    contexts = analyzer._endpoint_parameter_contexts(endpoint)

    if remaining_work == 9:
        assert len(contexts) == 1 and set(contexts[0]) == {"v", "w", "x"}
        assert analyzer.relation_work - before == 9
        assert not analyzer.work_exhausted and metadata == {}
    else:
        assert contexts == () and analyzer.work_exhausted
        assert [row["reason"] for row in metadata["analysis_incomplete"]] == ["semantic_relation_work_cap"]


@pytest.mark.parametrize("tamper", ["target-function", "missing-target", "this-argument", "missing-parent"])
def test_bound_context_requires_the_cached_exact_target_and_original_argument_edge(tamper):
    source = 'function maker(v){fetch(v)}function other(v){}maker.bind(null,"bound")();'
    analyzer, endpoint, metadata = _prepared(source)
    function = analyzer._enclosing_function(endpoint)
    invocation = analyzer.invocations_by_function[id(function)][0]
    target = analyzer.callable_target_by_invocation[id(invocation)]
    argument = target.bound_arguments[0]
    if tamper == "target-function":
        other = next(node for node in analyzer.nodes if node.get("type") == "FunctionDeclaration" and node["id"]["name"] == "other")
        analyzer.callable_target_by_invocation[id(invocation)] = replace(target, function=other)
    elif tamper == "missing-target":
        del analyzer.callable_target_by_invocation[id(invocation)]
    elif tamper == "this-argument":
        analyzer.parent_edges[id(argument)] = replace(analyzer.parent_edges[id(argument)], index=0)
    else:
        del analyzer.parent_edges[id(argument)]

    assert analyzer._endpoint_parameter_contexts(endpoint) == ({},)
    assert [row["reason"] for row in metadata["analysis_incomplete"]] == ["call_context_ambiguous"]


def test_nested_bind_keeps_existing_conservative_raw_proof_limitation():
    source = (
        "async function maker(v,w){fetch(atob(v));fetch(atob(w))}"
        f'maker.bind(null,"{_ENCODED}").bind(null,"{_OTHER_ENCODED}")();'
    )
    findings, metadata = fixtures._engine_snapshot(source, target_type="api_endpoint")

    assert [row.extracted_value for row in findings if row.value_type == "api_endpoint"] == [
        _DECODED, "/api/second-export",
    ]
    # The context is exact; the separate nested callable-use proof remains conservative.
    assert [row.extracted_value for row in findings if row.category is Category.SECRET] == [_OTHER_ENCODED]
    assert metadata.get("analysis_incomplete", []) == []
