"""Bounded source-free attribution joins actual detector spans to analyzed inputs."""
from __future__ import annotations

import asyncio
import json
from types import SimpleNamespace

import pytest

from bundleInspector.config import RuleConfig
from bundleInspector.core import performance_metrics as metrics
from bundleInspector.rules.base import AnalysisContext, BaseRule
from bundleInspector.rules.engine import RuleEngine
from bundleInspector.storage.models import Category, IntermediateRepresentation


class _EmptyRule(BaseRule):
    id = "private-detector"
    category = Category.ENDPOINT

    def match(self, ir, context):
        yield from ()


def _analyze(url, digest="private-hash", *, rules=1):
    engine = RuleEngine(RuleConfig(enabled_categories=["endpoint"]))
    for index in range(rules):
        rule = _EmptyRule()
        rule.id += str(index)
        engine.register(rule)
    return engine.analyze(
        IntermediateRepresentation(file_url=url, file_hash=digest),
        AnalysisContext(file_url=url, file_hash=digest, source_content="private source"),
    )


@pytest.mark.parametrize("mode", ["summary", "diagnostic"])
def test_asset_detector_costs_and_passes_join_without_raw_identity(mode):
    collector = metrics.PerformanceCollector(mode=mode)
    with metrics.activate_collector(collector):
        for url, digest in (("private-a", "private-hash"), ("private-b", "private-hash"),
                            ("private-a", "private-revision")):
            assert _analyze(url, digest) == []
    receipt = collector.finish()
    attribution = receipt["asset_attribution"]
    assets = {row["reference"]: row for row in attribution["assets"]}
    assert len(assets) == len(attribution["components"]) == 3
    assert {row["asset_reference"] for row in attribution["components"]} == assets.keys()
    assert sum(row["count"] for row in attribution["components"]) == receipt["phases"]["detector"]["count"] == 6
    assert all(row["passes"]["admitted"]["count"] == 1 for row in assets.values())
    assert all(row["passes"]["completed"]["count"] == 1 for row in assets.values())
    assert sum(row["wall_ns"] for row in attribution["components"]) == receipt["phases"]["detector"]["wall_ns"]
    assert sum(row["cpu_ns"] for row in attribution["components"]) == receipt["phases"]["detector"]["cpu_ns"]
    if mode == "diagnostic":
        spans = [row for row in receipt["events"] if row["event"] == "span_end"]
        passes = [row for row in receipt["events"] if row["event"] == "work"]
        assert {row["asset_reference"] for row in spans} == assets.keys()
        assert {row["asset_reference"] for row in passes} == assets.keys()
    assert "private" not in json.dumps(receipt)
    other = metrics.PerformanceCollector()
    assert collector._analysis_asset_reference("a", "b") != other._analysis_asset_reference("a", "b")


@pytest.mark.parametrize("limit", ["MAX_ANALYSIS_ASSETS", "MAX_ASSET_COMPONENTS"])
def test_attribution_limits_preserve_native_results_and_known_totals(monkeypatch, limit):
    monkeypatch.setattr(metrics, limit, 1)
    collector = metrics.PerformanceCollector(mode="diagnostic", event_limit=1)
    with metrics.activate_collector(collector):
        assert _analyze("private-a", rules=2) == []
        assert _analyze("private-b", rules=2) == []
    receipt = collector.finish()
    attribution = receipt["asset_attribution"]
    assert receipt["phases"]["detector"]["count"] == 8
    assert len(attribution["assets"]) <= metrics.MAX_ANALYSIS_ASSETS
    assert len(attribution["components"]) <= metrics.MAX_ASSET_COMPONENTS
    assert attribution["dropped_scopes"] or attribution["unretained_spans"]
    assert "asset_attribution_limit" in receipt["invalid_reasons"]


@pytest.mark.parametrize("enabled", [False, True])
def test_disabled_and_worker_summary_scopes_do_not_inspect_context(enabled):
    class Uninspectable:
        def __getattribute__(self, name):
            raise AssertionError("identity inspected")

    collector = metrics.PerformanceCollector(details=False)
    with metrics.activate_collector(collector if enabled else None):
        with metrics.observe_analysis_asset(Uninspectable()):
            pass
    assert collector.finish()["asset_attribution"]["assets"] == []


@pytest.mark.parametrize("fault", ["identity", "set_after", "reset"])
@pytest.mark.parametrize("cancelled", [False, True])
def test_asset_scope_fault_preserves_native_exception_and_enclosing_reference(monkeypatch, fault, cancelled):
    collector = metrics.PerformanceCollector()
    scope = collector._analysis_asset
    parent = "hmac:" + "a" * 64
    outer = scope.set(parent)
    error = asyncio.CancelledError("native") if cancelled else ValueError("native")
    calls = []

    class Context:
        failed = False

        def get(self):
            return scope.get()

        def set(self, value):
            token = scope.set(value)
            if fault == "set_after" and not self.failed:
                self.failed = True
                raise MemoryError("optional set")
            return token

        def reset(self, token):
            if fault == "reset":
                raise MemoryError("optional reset")
            scope.reset(token)

    def failed_identity(*args):
        raise MemoryError("optional identity")

    monkeypatch.setattr(collector, "_analysis_asset", Context())
    if fault == "identity":
        monkeypatch.setattr(collector, "_analysis_asset_reference", failed_identity)
    try:
        with metrics.activate_collector(collector), pytest.raises(type(error)) as caught:
            with metrics.observe_analysis_asset(SimpleNamespace(file_url="private", file_hash="hash")):
                calls.append("native")
                if fault != "reset":
                    assert scope.get() is None
                raise error
        assert caught.value is error and error.__context__ is None
        assert scope.get() == parent and calls == ["native"]
    finally:
        scope.reset(outer)
    assert "incomplete_instrumentation" in collector.finish()["invalid_reasons"]
