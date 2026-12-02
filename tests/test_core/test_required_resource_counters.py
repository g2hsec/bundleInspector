"""Required receipt fields come from real decisions and scoped inventories."""

import pytest

from bundleInspector.core import performance_metrics as metrics
from bundleInspector.core.resource_admission import AdmissionPolicy, SlotResources
from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.rules.base import AnalysisContext
from bundleInspector.rules.detectors.public_config import public_static_analysis
from bundleInspector.storage.worker_transport import TransportPolicy, WorkerResourceError


def test_declared_producer_scopes_can_supply_every_required_counter():
    collector = metrics.PerformanceCollector()
    for scope, (_family, names) in metrics.COUNTER_SCOPES.items():
        collector.counter_observation(scope, dict.fromkeys(names, 0))
    receipt = collector.finish()
    assert "counter_unobserved" not in receipt["invalid_reasons"]


def test_native_context_cache_inventory_is_observed_without_counting_hits_as_entries():
    source = 'fetch("/api/inventory");'
    parsed = parse_js(source)
    ir = build_ir(parsed.ast, "inventory.js", "a" * 64)
    context = AnalysisContext(file_url=ir.file_url, file_hash=ir.file_hash, source_content=source)
    collector = metrics.PerformanceCollector()
    with metrics.activate_collector(collector):
        first = public_static_analysis(ir, context)
        assert public_static_analysis(ir, context) is first
        assert public_static_analysis(ir, context) is first
    receipt = collector.finish()
    assert receipt["cache"]["entries"] == 1
    assert receipt["cache"]["hits"] == 2
    assert receipt["budget"]["checks"] is None  # No admission comparison ran here.


async def test_admission_counters_count_actual_hard_cap_comparisons(tmp_path):
    policy = AdmissionPolicy(
        job_bytes=1_000_000, controller_bytes=1000, worker_bytes=1000,
        queue_bytes=20000, spill_bytes=500000,
    )
    transport = TransportPolicy(
        ipc_bytes=32768, payload_bytes=65536, chunk_bytes=8192,
        free_reserve_bytes=0, free_reserve_fraction=0,
    )
    collector = metrics.PerformanceCollector()
    with metrics.activate_collector(collector):
        empty = SlotResources(workers=0, policy=policy, transport_policy=transport, parent=tmp_path / "none")
        with pytest.raises(WorkerResourceError, match="asset_memory_admission_limit"):
            await empty.acquire(b"x")
        resources = SlotResources(workers=1, policy=policy, transport_policy=transport, parent=tmp_path / "one")
        lease = await resources.acquire(b"x")
        await resources.release(lease)
        await resources.close()
    receipt = collector.finish()
    assert receipt["budget"]["checks"] == 4
    assert receipt["budget"]["rejections"] == 1
    assert receipt["budget"]["work"] is None  # No AST analysis was performed.


@pytest.mark.parametrize("captured", [False, True])
def test_entry_gauge_keeps_peak_inventory_across_repeated_snapshots(captured):
    collector = metrics.PerformanceCollector()
    with metrics.activate_collector(collector):
        if captured:
            with metrics.capture_counter_observations() as capture:
                for value in (2, 1, 3, 0):
                    metrics.record_counter_observation("protected_cache.inventory", entries=value)
            for scope, values in capture.snapshot().items():
                collector.counter_observation(scope, values)
        else:
            for value in (2, 1, 3, 0):
                metrics.record_counter_observation("protected_cache.inventory", entries=value)
    assert collector.finish()["cache"]["entries"] == 3
