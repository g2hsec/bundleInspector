"""Native static-analysis subtotals, never inferred whole-pipeline coverage."""

from __future__ import annotations

import asyncio
import json

import pytest

from bundleInspector.core import performance_metrics as metrics
from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.rules.base import AnalysisContext
from bundleInspector.rules.detectors import public_config as static


def _input():
    source = 'const route="/api/PRIVATE_COUNTER_ROUTE"; fetch(route);'
    parsed = parse_js(source)
    assert parsed.success and parsed.ast is not None
    ir = build_ir(parsed.ast, "PRIVATE_COUNTER_FILE.js", "counter-fixture")
    return ir, AnalysisContext(
        file_url="PRIVATE_COUNTER_FILE.js", file_hash=ir.file_hash, source_content=source,
    )


def _observations(receipt):
    return {row["scope"]: row["values"] for row in receipt["counter_observations"]}


def test_native_miss_then_hit_matches_build_work_and_preserves_unknowns(monkeypatch):
    ir, context = _input()
    builds = []
    original = static._StaticStringAnalyzer.analyze

    def observed_build(analyzer):
        result = original(analyzer)
        builds.append(analyzer.node_count)
        return result

    monkeypatch.setattr(static._StaticStringAnalyzer, "analyze", observed_build)
    collector = metrics.PerformanceCollector(mode="diagnostic")
    with metrics.activate_collector(collector):
        first = static.public_static_analysis(ir, context)
        second = static.public_static_analysis(ir, context)
    receipt = collector.finish()
    assert first is second and first.authority_valid
    assert len(builds) == 1 and builds[0] > 0
    assert _observations(receipt) == {
        "public_static_analysis.context_inventory": {"entries": 1},
        "public_static_analysis.cache": {"hits": 1, "misses": 1, "bypasses": 0, "reuses": 1},
        "public_static_analysis.ast_nodes": {
            "work": builds[0], "limit": static._MAX_STATIC_AST_NODES, "exhausted": 0,
        },
    }
    assert receipt["cache"] == {
        "hits": 1, "misses": 1, "bypasses": 0, "reuses": 1, "evictions": None, "entries": 1,
    }
    assert receipt["budget"]["work"] == builds[0]
    assert receipt["budget"]["checks"] is None
    assert receipt["budget"]["rejections"] is None
    assert all(value is None for value in receipt["retries"].values())
    assert "counter_unobserved" in receipt["invalid_reasons"]
    assert "PRIVATE_" not in json.dumps(receipt)


def test_warm_cache_does_not_recount_builds_performed_outside_observation():
    ir, context = _input()
    first = static.public_static_analysis(ir, context)
    collector = metrics.PerformanceCollector()
    with metrics.activate_collector(collector):
        assert static.public_static_analysis(ir, context) is first
    receipt = collector.finish()
    assert _observations(receipt) == {
        "public_static_analysis.context_inventory": {"entries": 1},
        "public_static_analysis.cache": {"hits": 1, "misses": 0, "bypasses": 0, "reuses": 1},
    }
    assert all(value is None for value in receipt["budget"].values())


def test_no_context_bypasses_cache_and_counts_only_actual_builds(monkeypatch):
    ir, _ = _input()
    builds = []
    original = static._StaticStringAnalyzer.analyze

    def observed_build(analyzer):
        result = original(analyzer)
        builds.append(analyzer.node_count)
        return result

    monkeypatch.setattr(static._StaticStringAnalyzer, "analyze", observed_build)
    collector = metrics.PerformanceCollector()
    with metrics.activate_collector(collector):
        first = static.public_static_analysis(ir)
        second = static.public_static_analysis(ir)
    receipt = collector.finish()
    assert first is not second
    assert first.authority_valid and second.authority_valid
    assert len(builds) == 2
    assert _observations(receipt) == {
        "public_static_analysis.cache": {"hits": 0, "misses": 0, "bypasses": 2, "reuses": 0},
        "public_static_analysis.ast_nodes": {
            "work": sum(builds), "limit": 2 * static._MAX_STATIC_AST_NODES, "exhausted": 0,
        },
    }


def test_native_node_cap_records_real_work_limit_and_exhaustion(monkeypatch):
    ir, context = _input()
    original = static._StaticStringAnalyzer.__init__

    def limited_init(analyzer, *args, **kwargs):
        original(analyzer, *args, **kwargs)
        # Exercise the primary analyzer cap after the separate authority checks passed.
        monkeypatch.setattr(static, "_MAX_STATIC_AST_NODES", 2)

    monkeypatch.setattr(static._StaticStringAnalyzer, "__init__", limited_init)
    collector = metrics.PerformanceCollector()
    with metrics.activate_collector(collector):
        result = static.public_static_analysis(ir, context)
    receipt = collector.finish()
    assert not result.authority_valid
    assert any(event["reason"] == "ast_node_cap" for event in context.metadata["analysis_incomplete"])
    assert _observations(receipt)["public_static_analysis.ast_nodes"] == {
        "work": 2, "limit": 2, "exhausted": 1,
    }


@pytest.mark.parametrize("error", [RuntimeError("PRIVATE_NATIVE"), asyncio.CancelledError()])
def test_native_build_failure_keeps_observed_work_and_exception_identity(monkeypatch, error):
    ir, context = _input()
    original = static._StaticStringAnalyzer.analyze
    work = []

    def fail_after_work(analyzer):
        original(analyzer)
        work.append(analyzer.node_count)
        raise error

    monkeypatch.setattr(static._StaticStringAnalyzer, "analyze", fail_after_work)
    collector = metrics.PerformanceCollector()
    with metrics.activate_collector(collector), pytest.raises(type(error)) as caught:
        static.public_static_analysis(ir, context)
    assert caught.value is error
    receipt = collector.finish()
    assert receipt["budget"]["work"] == work[0] > 0
    assert receipt["cache"]["misses"] == 1
    assert context.__dict__.get("_public_static_analysis_cache") is None
    assert "PRIVATE_" not in json.dumps(receipt)


def test_source_mutation_is_observed_as_miss_not_false_reuse():
    ir, context = _input()
    collector = metrics.PerformanceCollector()
    with metrics.activate_collector(collector):
        first = static.public_static_analysis(ir, context)
        context.source_content += "PRIVATE_SOURCE_CHANGED"
        changed = static.public_static_analysis(ir, context)
    receipt = collector.finish()
    assert changed is not first
    assert not changed.source_binding_valid
    assert receipt["cache"]["hits"] == 0
    assert receipt["cache"]["misses"] == 2
    assert "PRIVATE_" not in json.dumps(receipt)


def test_scoped_counts_accumulate_across_contexts_without_recounting_warm_work():
    cases = [_input(), _input()]
    collector = metrics.PerformanceCollector()
    with metrics.activate_collector(collector):
        for ir, context in cases:
            first = static.public_static_analysis(ir, context)
            assert static.public_static_analysis(ir, context) is first
    receipt = collector.finish()
    assert receipt["cache"]["misses"] == 2
    assert receipt["cache"]["hits"] == 2
    assert receipt["budget"]["limit"] == 2 * static._MAX_STATIC_AST_NODES
    assert len(receipt["counter_observations"]) == 3


def test_off_does_not_call_collector_or_change_native_result(monkeypatch):
    def unexpected(*args, **kwargs):
        pytest.fail("collector called while telemetry is off")

    monkeypatch.setattr(metrics.PerformanceCollector, "counter_observation", unexpected)
    ir, context = _input()
    baseline = static.public_static_analysis(ir, context)
    assert baseline.authority_valid
    assert static.public_static_analysis(ir, context) is baseline
    # Disabled observation does not validate values or labels.
    metrics.record_counter_observation(object(), private=object())


@pytest.mark.parametrize("native_failure", [False, True])
def test_telemetry_failure_never_replaces_native_result_or_exception(monkeypatch, native_failure):
    ir, context = _input()
    collector = metrics.PerformanceCollector()
    error = RuntimeError("PRIVATE_NATIVE")
    original = static._StaticStringAnalyzer.analyze

    def telemetry_failure(*args, **kwargs):
        raise KeyboardInterrupt("PRIVATE_TELEMETRY")

    def build(analyzer):
        result = original(analyzer)
        if native_failure:
            raise error
        return result

    monkeypatch.setattr(collector, "counter_observation", telemetry_failure)
    monkeypatch.setattr(static._StaticStringAnalyzer, "analyze", build)
    with metrics.activate_collector(collector):
        if native_failure:
            with pytest.raises(RuntimeError) as caught:
                static.public_static_analysis(ir, context)
            assert caught.value is error
        else:
            assert static.public_static_analysis(ir, context).authority_valid
    receipt = collector.finish()
    assert "incomplete_instrumentation" in receipt["invalid_reasons"]
    assert "PRIVATE_" not in json.dumps(receipt)


@pytest.mark.parametrize(
    "scope,values",
    [
        ("PRIVATE_SCOPE", {"hits": 1}),
        ("public_static_analysis.cache", {"PRIVATE_KEY": 1}),
        ("public_static_analysis.ast_nodes", {"work": True, "limit": 10, "exhausted": 0}),
        ("public_static_analysis.ast_nodes", {"work": -1, "limit": 10, "exhausted": 0}),
        ("public_static_analysis.ast_nodes", {"work": "PRIVATE_VALUE", "limit": 10, "exhausted": 0}),
    ],
)
def test_counter_scope_contract_rejects_unknown_labels_or_invalid_values(scope, values):
    collector = metrics.PerformanceCollector(mode="diagnostic")
    collector.counter_observation(scope, values)
    receipt = collector.finish()
    assert receipt["counter_observations"] == []
    assert all(value is None for value in receipt["cache"].values())
    assert all(value is None for value in receipt["budget"].values())
    assert {"invalid_label", "invalid_value"} & set(receipt["invalid_reasons"])
    assert "PRIVATE_" not in json.dumps(receipt)
