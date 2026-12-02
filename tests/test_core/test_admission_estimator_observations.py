"""Controlled admission samples distinguish measurements, reservations and unknowns."""

import asyncio
import json
from dataclasses import replace

import pytest

from bundleInspector.config import PerformanceConfig
from bundleInspector.core import performance_metrics as metrics
from bundleInspector.core.resource_admission import (
    AdmissionPolicy,
    MemoryBucket,
    ReferencedPayload,
    SlotResources,
)
from bundleInspector.storage.worker_transport import TransportPolicy


def _policy(**values):
    return AdmissionPolicy(
        job_bytes=1000000, controller_bytes=1000, worker_bytes=1000,
        input_multiplier=2, queue_bytes=20000, spill_bytes=500000, **values,
    )


def _resources(tmp_path, policy=None):
    return SlotResources(
        workers=2, policy=policy or _policy(), parent=tmp_path,
        transport_policy=TransportPolicy(
            ipc_bytes=32768, payload_bytes=65536, chunk_bytes=8192,
            free_reserve_bytes=0, free_reserve_fraction=0,
        ),
    )


def test_bucket_formula_rounds_up_and_unknown_dimensions_fall_back():
    policy = _policy(
        buckets=(MemoryBucket(100, 81, 3, ast_nodes_max=12, virtual_sources_max=2),),
        fixed_worker_overhead_bytes=7, evidence_sha256="a" * 64,
    )
    calibrated = policy.estimate(100, ast_nodes=12, virtual_sources=2)
    assert (calibrated.bytes, calibrated.basis, calibrated.bucket) == (109, "measured_bucket", 0)
    for options in ({}, {"ast_nodes": 13, "virtual_sources": 2}, {"ast_nodes": 12, "virtual_sources": True}):
        fallback = policy.estimate(100, **options)
        assert (fallback.bytes, fallback.basis, fallback.bucket) == (200, "multiplier_fallback", None)
    assert policy.estimate(101, ast_nodes=12, virtual_sources=2).basis == "multiplier_fallback"
    assert _policy().estimate(100).bytes == 200


@pytest.mark.parametrize("bad", [
    {"buckets": []},
    {"evidence_sha256": "PRIVATE_PATH"},
    {"fixed_worker_overhead_bytes": True},
    {"buckets": [{"input_max_bytes": 100, "observed_peak_bytes": 80, "samples": 0}]},
    {"buckets": [
        {"input_max_bytes": 100, "observed_peak_bytes": 80, "samples": 1},
        {"input_max_bytes": 100, "observed_peak_bytes": 90, "samples": 1},
    ]},
])
def test_profile_requires_finite_ordered_measurements_and_provenance(bad):
    profile = {
        "evidence_sha256": "a" * 64, "fixed_worker_overhead_bytes": 10,
        "buckets": [{"input_max_bytes": 100, "observed_peak_bytes": 80, "samples": 1}],
        **bad,
    }
    with pytest.raises(ValueError):
        PerformanceConfig(admission_profile=profile)


async def test_measured_profile_reserves_formula_and_receipt_only_compares_actual_samples(tmp_path):
    policy = _policy(
        buckets=(MemoryBucket(10000, 8000, 4),),
        fixed_worker_overhead_bytes=100, evidence_sha256="b" * 64,
    )
    resources = _resources(tmp_path, policy)
    collector = metrics.PerformanceCollector()
    with metrics.activate_collector(collector):
        lease = await resources.acquire(ReferencedPayload("metadata", 500))
        assert lease.memory == 10100 and lease.estimate.basis == "measured_bucket"
        resources.observe_estimate(lease, {"samples": 2, "sampled_peak_bytes": 10101})
        resources.observe_estimate(lease, {"samples": 1, "sampled_peak_bytes": 9000})
        resources.observe_estimate(lease, None)
        await resources.release(lease)
        corrected = await resources.acquire(ReferencedPayload("metadata", 500))
        assert corrected.memory == (10101 * 5 + 3) // 4 + 100
        await resources.release(corrected)
        await resources.close()
    (row,) = collector.finish()["estimation_observations"]["rows"]
    assert row["attempts"] == 3 and row["observed_attempts"] == 2 and row["unobserved_attempts"] == 1
    assert row["sampled_exceedances"] == 1 and row["sampled_peak_rss_bytes"] == 10101
    assert (row["coefficient_numerator"], row["coefficient_denominator"]) == (5, 4)
    assert row["calibration_samples"] == 4 and row["fixed_worker_overhead_bytes"] == 100
    assert row["profile_reference"].startswith("hmac:") and "b" * 64 not in json.dumps(row)


async def test_missing_child_samples_stay_unknown_and_default_policy_is_explicit(tmp_path):
    resources = _resources(tmp_path)
    collector = metrics.PerformanceCollector()
    with metrics.activate_collector(collector):
        lease = await resources.acquire(b"PRIVATE_PAYLOAD")
        resources.observe_estimate(lease, None)
        resources.observe_estimate(lease, {"samples": 0, "sampled_peak_bytes": None})
        await resources.release(lease)
        await resources.close()
    (row,) = collector.finish()["estimation_observations"]["rows"]
    assert row["basis"] == "multiplier_fallback" and row["fallback_multiplier"] == 2
    assert row["observed_attempts"] == 0 and row["unobserved_attempts"] == 2
    assert row["sampled_exceedances"] is row["sampled_peak_rss_bytes"] is None
    assert row["measured_bucket_peak_bytes"] is row["profile_reference"] is None


async def test_live_inline_and_spill_peaks_are_simultaneous_not_cumulative(tmp_path):
    resources = _resources(tmp_path, replace(_policy(), queue_bytes=100000))
    collector = metrics.PerformanceCollector()
    with metrics.activate_collector(collector):
        first = await resources.acquire(b"a" * 1000)
        second = await resources.acquire(b"b" * 2000)
        concurrent = first.body + second.body
        await resources.release(first)
        await resources.release(second)
        third = await resources.acquire(b"c" * 18000)
        encrypted = resources.transport.retained_bytes()
        assert encrypted == third.body + third.call.transfer.count * 28
        await resources.release(third)
        await resources.close()
    receipt = collector.finish()
    assert receipt["resources"]["max_ipc_bytes"] == concurrent
    assert receipt["resources"]["max_spill_bytes"] == encrypted < resources.peak_spill
    assert receipt["resources"]["max_workers"] is None
    assert receipt["memory"]["peak_process_tree_rss_bytes"] is None


async def test_queue_depth_counts_waiting_requests_and_returns_after_cancellation(tmp_path):
    resources = _resources(tmp_path)
    collector = metrics.PerformanceCollector()
    with metrics.activate_collector(collector):
        first = await resources.acquire(b"a" * 18000)
        waiters = [asyncio.create_task(resources.acquire(b"b" * 18000)) for _ in range(2)]
        await asyncio.sleep(0.05)
        assert resources._queued == 2
        for task in waiters:
            task.cancel()
        await asyncio.gather(*waiters, return_exceptions=True)
        assert resources._queued == 0
        await resources.release(first)
        await resources.close()
    assert collector.finish()["resources"]["max_queue_depth"] == 2


def test_attempt_rows_have_distinct_identity_and_bounded_details_without_losing_counts():
    collector = metrics.PerformanceCollector(component_limit=1)
    reference = collector.reference("PRIVATE_ASSET")
    collector.worker_attempt(reference, 1, "work", "crashed")
    first = dict(collector._worker_attempt_rows[0])
    collector.worker_attempt(reference, 2, "decode", "result_received")
    collector.worker_attempt("PRIVATE_ASSET", 2, "work", "failed")
    receipt = collector.finish()
    rows = receipt["worker_attempts"]
    assert len(rows["rows"]) == rows["dropped_rows"] == 1
    assert rows["rows"][0]["reference"] == first["reference"]
    assert rows["rows"][0]["attempt_reference"] != first["attempt_reference"]
    assert sum(row["count"] for row in rows["counts"]) == 2
    assert "PRIVATE_ASSET" not in json.dumps(receipt)
    collector.worker_attempt(reference, 2, "work", "failed")
    assert collector.finish() == receipt
