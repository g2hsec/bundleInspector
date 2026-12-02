"""Real isolated slots return cache subtotals without retaining source context."""

import hashlib
import json

from bundleInspector.config import Config
from bundleInspector.core.asset_executor import run_configured_asset_slots
from bundleInspector.core.local_asset_execution import (
    LocalAssetResult,
    analyze_local_asset_task,
    initialize_local_asset_worker,
)
from bundleInspector.core.performance_metrics import PerformanceCollector, activate_collector
from bundleInspector.storage.models import JSAsset


async def test_spawned_native_worker_reports_cold_then_warm_parse_ir_and_static(tmp_path, monkeypatch):
    monkeypatch.delenv("BUNDLEINSPECTOR_NATIVE_PARSER", raising=False)
    config = Config(
        cache_dir=tmp_path,
        performance={
            "execution": "isolated", "workers": 1,
            "parse_cache_enabled": True, "ir_cache_enabled": True,
            "static_cache_enabled": True,
        },
    )
    body = b'fetch("/api/PRIVATE_WORKER_CACHE_SOURCE");'
    assets = [
        JSAsset(
            id=f"asset-{index}", url=f"https://site{index}.test/PRIVATE_WORKER_CACHE_URL.js",
            content=body, content_hash=hashlib.sha256(body).hexdigest(), size=len(body),
        )
        for index in range(2)
    ]
    collector = PerformanceCollector()
    with activate_collector(collector):
        results = await run_configured_asset_slots(
            analyze_local_asset_task,
            [(index, asset, None, None) for index, asset in enumerate(assets)],
            config=config, initializer=initialize_local_asset_worker,
            initargs=(config, tmp_path / "artifacts"),
        )
    assert len(results) == 2
    for index, result in enumerate(results):
        assert type(result) is LocalAssetResult
        assert result.analyzed and result.ast_persisted and result.parse_success
        assert result.findings
        assert all(finding.evidence.file_url == assets[index].url for finding in result.findings)
    receipt = collector.finish()
    observations = {row["scope"]: row["values"] for row in receipt["counter_observations"]}
    for scope in (
        "protected_parse_cache.cache", "protected_ir_cache.cache", "protected_static_cache.cache",
    ):
        assert observations[scope] == {
            "hits": 1, "misses": 1, "bypasses": 0, "reuses": 1, "evictions": 0,
        }
    assert receipt["worker_observations"]["received"] == 2
    # The third cold write samples the two earlier retained cache entries.
    # This is a sampled per-cache maximum, not the final global cache size.
    assert observations["protected_cache.inventory"] == {"entries": 2}
    assert receipt["cache"]["entries"] == 2
    assert observations["public_static_analysis.cache"]["misses"] > 0
    assert observations["public_static_analysis.ast_nodes"]["work"] > 0
    assert observations["isolated_slots.admission"] == {"checks": 6, "rejections": 0}
    assert receipt["budget"]["checks"] == 6
    assert "PRIVATE_WORKER_CACHE_" not in json.dumps(receipt)
    assert str(tmp_path) not in json.dumps(receipt)
