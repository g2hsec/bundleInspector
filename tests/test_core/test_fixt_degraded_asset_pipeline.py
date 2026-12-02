"""FIX-T D6/D10: a deadline-degraded worker result completes its asset with per-rule issues.

The worker returns the findings of the rules that ran and names every rule that did not. The
asset is analyzed (resume does not repeat it), each rule that did not complete becomes one
non-retryable `rule_analysis_incomplete` issue counted per asset, and the per-asset aggregate is
coverage loss. A hard stop (nothing returned) keeps its own retryable timeout semantics.
"""

from __future__ import annotations

from typing import Any

import pytest

from bundleInspector.config import Config, CrawlerConfig, ParserConfig
from bundleInspector.core.completeness_semantics import (
    COVERAGE_LOSS,
    coverage_class,
    coverage_signal,
)
from bundleInspector.core.orchestrator import Orchestrator
from bundleInspector.storage.models import JSAsset

_SOURCE = (
    'const awsKey = "AKIAIOSFODNN7EXAMPLA";\n'
    'fetch("/api/orders/{index}", {{method: "POST"}});\n'
)
_CHEAP_TIER = 6


def cheap_tier_only(payload: Any) -> Any:
    """Worker task (runs in the pool child): the soft instant passes after the cheap tier.

    The real task runs under the parent's real window; only the engine's view of the soft
    instant is replaced, so exactly the six cheap-tier rules start.
    """
    from bundleInspector.core.asset_analysis import analyze_asset_task_with_telemetry
    from bundleInspector.rules import engine

    reads = {"count": 0}
    native = engine.soft_deadline_passed

    def soft_passed() -> bool:
        reads["count"] += 1
        return reads["count"] > _CHEAP_TIER

    engine.soft_deadline_passed = soft_passed
    try:
        return analyze_asset_task_with_telemetry(payload)
    finally:
        engine.soft_deadline_passed = native


async def _noop(*_args: Any, **_kwargs: Any) -> None:
    return None


@pytest.mark.asyncio
async def test_degraded_worker_results_complete_the_assets_with_per_rule_issues(tmp_path, monkeypatch) -> None:
    import bundleInspector.core.orchestrator as orchestrator_module

    config = Config(
        cache_dir=tmp_path,
        job_id="fixt-degraded",
        crawler=CrawlerConfig(max_retries=0, rate_limit=0, use_headless=False),
        parser=ParserConfig(beautify=False, resolve_sourcemaps=False),
    )
    orchestrator = Orchestrator(config)
    orchestrator._seed_urls = ["https://example.com/"]
    monkeypatch.setenv("BUNDLEINSPECTOR_PARALLEL", "2")
    monkeypatch.setattr(orchestrator_module, "analyze_asset_task_with_telemetry", cheap_tier_only)
    monkeypatch.setattr(orchestrator, "_store_checkpoint", _noop)
    assets = []
    for index in range(2):
        asset = JSAsset(
            url=f"https://example.com/app{index}.js", content=_SOURCE.format(index=index).encode()
        )
        asset.compute_hash()
        assets.append(asset)

    findings = await orchestrator._stage_analyze(assets)

    rule_ids = {finding.rule_id for finding in findings}
    assert "secret-detector" in rule_ids
    assert "endpoint-detector" not in rule_ids
    completeness = orchestrator._build_completeness()
    deadline_issues = [
        issue for issue in completeness.issues
        if issue.code == "rule_analysis_incomplete" and issue.details.get("reason") == "analysis_deadline"
    ]
    named = sorted(issue.message for issue in deadline_issues)
    assert named == sorted(
        f"Rule analysis was incomplete ({rule}: analysis_deadline)"
        for rule in (
            "endpoint-detector", "route-detector", "sink-detector", "upload-detector",
            "taint-flow-detector",
        )
    )
    assert all(issue.affected_count == 2 and not issue.retryable for issue in deadline_issues)
    assert all(coverage_class(issue) == COVERAGE_LOSS for issue in deadline_issues)
    aggregate = [issue for issue in completeness.issues if issue.code == "asset_analysis_incomplete"]
    assert aggregate and all(coverage_class(issue) == COVERAGE_LOSS for issue in aggregate)
    assert coverage_signal(completeness).state == "loss"
    assert not any(issue.code in {"asset_analysis_timeout", "parallel_worker_timeout"} for issue in completeness.issues)
    for asset in assets:
        assert asset.parse_success is True
        assert asset.content_hash in orchestrator._analyze_stage_state["analyze_complete_hashes"]
        assert any(error.startswith("analysis deadline reached (") for error in asset.parse_errors)
