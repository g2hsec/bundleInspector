"""Admission feedback is policy-owned, with the same worker samples off/on."""

from contextlib import nullcontext

import pytest

from bundleInspector.config import Config
from bundleInspector.core import performance_metrics as metrics
from bundleInspector.core import performance_worker as worker
from bundleInspector.core.asset_executor import run_configured_asset_slots
from bundleInspector.core.resource_admission import ReferencedPayload
from bundleInspector.storage.worker_transport import WorkerResourceError, bounded_size


def _fixed_rss():
    return 1536 * 1024


def _missing_rss():
    return None


def _broken_wrapper(*_args):
    raise MemoryError("optional wrapper failure")


def _initialize(sample_missing=False, broken_wrapper=False):
    worker._safe_rss_sample = _missing_rss if sample_missing else _fixed_rss
    if broken_wrapper:
        worker.observe_prepared_input = _broken_wrapper


def _task(value):
    return value + 1


def _failed_task(value):
    if value == 1:
        raise ValueError("native failure")
    return value + 1


def _failed_serialization(value):
    return (lambda: 1) if value == 1 else value + 1


async def _run(tmp_path, enabled, *, missing=False, task=_task, broken_wrapper=False):
    config = Config(
        performance={
            "execution": "isolated", "workers": 1,
            "job_memory_mib": 3, "controller_reserve_mib": 1, "worker_reserve_mib": 1,
            "admission_profile": {
                "evidence_sha256": "a" * 64, "fixed_worker_overhead_bytes": 0,
                "buckets": [{"input_max_bytes": 1024 * 1024,
                             "observed_peak_bytes": 100 * 1024, "samples": 1}],
            },
        },
        cache_dir=tmp_path / "cache", temp_dir=tmp_path / "temp",
    )
    collector = metrics.PerformanceCollector(details=False) if enabled else None
    with metrics.activate_collector(collector) if enabled else nullcontext():
        results = await run_configured_asset_slots(
            task, [1, 2], config=config, initializer=_initialize,
            initargs=(missing, broken_wrapper), referenced_input_bytes=lambda _payload: 0,
        )
    if enabled and broken_wrapper:
        receipt = collector.finish()
        first, rejected = receipt["worker_attempts"]["rows"]
        assert first["reference"] != rejected["reference"]
        assert first["attempt"] == 1
        assert first["terminal"] == ("failed" if task is _failed_task else "result_received")
        assert (rejected["attempt"], rejected["stage"], rejected["terminal"]) == (0, "admission", "failed")
        # One native call lost its optional wrapper; the other was never
        # dispatched after the policy-owned RSS feedback rejected admission.
        assert receipt["worker_observations"]["received"] == 0
        assert receipt["worker_observations"]["missing"] == 2
        assert "unobserved_worker_telemetry" in receipt["invalid_reasons"]
    return [
        item.code if isinstance(item, WorkerResourceError) else
        (type(item).__name__, str(item)) if isinstance(item, BaseException) else item
        for item in results
    ]


@pytest.mark.parametrize("missing, expected", [
    (False, [2, "asset_memory_admission_limit"]),
    (True, [2, 3]),
])
async def test_measured_profile_feedback_and_sample_failure_are_telemetry_independent(
    tmp_path, missing, expected,
):
    off = await _run(tmp_path / "off", False, missing=missing)
    on = await _run(tmp_path / "on", True, missing=missing)
    assert off == on == expected


@pytest.mark.parametrize("task", [_failed_task, _failed_serialization])
async def test_native_failure_and_serialization_failure_retain_admission_feedback(tmp_path, task):
    off = await _run(tmp_path / "off", False, task=task)
    on = await _run(tmp_path / "on", True, task=task)
    assert off == on
    assert off[0] != 2 and off[1] == "asset_memory_admission_limit"


@pytest.mark.parametrize("task", [_task, _failed_task])
async def test_hydrated_observer_wrapper_failure_preserves_native_result_or_failure(tmp_path, task):
    off = await _run(tmp_path / "off", False, task=task)
    broken = await _run(tmp_path / "broken", True, task=task, broken_wrapper=True)
    assert broken == off


class _CountReducers:
    def __init__(self):
        self.calls = 0

    def __reduce__(self):
        self.calls += 1
        return int, (1,)


@pytest.mark.parametrize("custom", [False, True])
@pytest.mark.parametrize("profile", [False, True])
async def test_observer_control_metadata_does_not_change_native_input_size_or_reducer_passes(
    tmp_path, monkeypatch, custom, profile,
):
    from bundleInspector.core import asset_executor as executor

    limit = bounded_size(ReferencedPayload((int, 1), 0), 10000) + 10
    config = Config(cache_dir=tmp_path, performance={"admission_profile": {
        "evidence_sha256": "a" * 64, "fixed_worker_overhead_bytes": 0,
        "buckets": [{"input_max_bytes": limit, "observed_peak_bytes": 1024, "samples": 1}],
    } if profile else None})
    seen = []

    async def slots(_task, payloads, *, resources, **_kwargs):
        for payload in payloads:
            lease = await resources.acquire(payload)
            seen.append((lease.body, lease.estimate))
            await resources.release(lease)
        await resources.close()
        return []

    monkeypatch.setattr(executor, "run_isolated_slots", slots)
    for enabled in (False, True):
        payload = _CountReducers() if custom else 1
        collector = metrics.PerformanceCollector() if enabled else None
        with metrics.activate_collector(collector) if enabled else nullcontext():
            await executor.run_configured_asset_slots(
                int, [payload], config=config, initializer=int, initargs=(),
                referenced_input_bytes=lambda _payload: 0,
            )
        if custom:
            assert payload.calls == 2  # Existing count + encode, with no telemetry-only pass.
    assert seen[0] == seen[1]
    if not custom:
        assert seen[0][1].basis == ("measured_bucket" if profile else "multiplier_fallback")
