"""Focused contracts for optional executor telemetry, without worker processes."""

import asyncio
import json

import pytest

from bundleInspector.core import asset_executor
from bundleInspector.core import performance_metrics as metrics
from bundleInspector.core.resource_admission import AdmissionPolicy, SlotResources
from bundleInspector.storage.worker_transport import TransportPolicy


def test_reservations_are_bounded_validated_and_frozen(tmp_path):
    resources = SlotResources(
        workers=1,
        policy=AdmissionPolicy(),
        transport_policy=TransportPolicy(),
        parent=tmp_path,
    )
    collector = metrics.PerformanceCollector(component_limit=1)
    policy, peaks, retained = resources.reservation_snapshot()
    collector.reservation_observation(policy, peaks, retained)
    collector.reservation_observation({**policy, "source": "PRIVATE_SOURCE"}, peaks, retained)
    collector.reservation_observation({**policy, "input_multiplier": 7}, peaks, retained)
    receipt = collector.finish()
    assert len(receipt["resource_reservations"]) == 1
    assert {"invalid_value", "component_limit"} <= set(receipt["invalid_reasons"])
    assert all(value is None for value in receipt["resources"].values())
    assert "PRIVATE_SOURCE" not in json.dumps(receipt)
    collector.reservation_observation(policy, peaks, retained)
    assert collector.finish() == receipt


@pytest.mark.parametrize("failure", ["start", "end"])
async def test_telemetry_failure_preserves_cancellation_and_releases_only_owned_lock(failure):
    class BrokenCollector:
        def start_span(self, *_args, **_kwargs):
            if failure == "start":
                raise RuntimeError("PRIVATE_OBSERVER")
            return 1

        def end_span(self, *_args, **_kwargs):
            raise RuntimeError("PRIVATE_OBSERVER")

        def invalidate(self, *_args):
            raise RuntimeError("PRIVATE_OBSERVER")

    lock = asyncio.Lock()
    error = asyncio.CancelledError("PRIVATE_NATIVE")
    with (
        metrics.activate_collector(BrokenCollector()),
        pytest.raises(asyncio.CancelledError) as caught,
    ):
        async with metrics.observed_lock(lock, "wait", component="fixture"):
            assert lock.locked()
            with metrics.observed_span("commit", component="fixture"):
                raise error
    assert caught.value is error
    assert not lock.locked()


async def test_cancelled_waiter_preserves_foreign_lock_and_disabled_span_avoids_clock(monkeypatch):
    collector = metrics.PerformanceCollector()
    lock = asyncio.Lock()
    await lock.acquire()

    async def wait():
        async with metrics.observed_lock(lock, "wait", component="fixture"):
            pytest.fail("cancelled waiter acquired lock")

    with metrics.activate_collector(collector):
        waiting = asyncio.create_task(wait())
        await asyncio.sleep(0)
        waiting.cancel()
        with pytest.raises(asyncio.CancelledError):
            await waiting
    assert lock.locked()
    lock.release()
    receipt = collector.finish()
    assert receipt["phases"]["wait"]["cancelled"] == 1
    assert receipt["active_span_count"] == 0

    def unexpected_clock():
        pytest.fail("disabled telemetry read the clock")

    monkeypatch.setattr(metrics.time, "perf_counter_ns", unexpected_clock)
    with metrics.observed_span("wait", component="fixture"):
        pass
    metrics.record_reservation_observation(object())
    metrics.record_transport_observation(object())


def test_transport_accounting_rejects_unknown_labels_and_inconsistent_sizes():
    collector = metrics.PerformanceCollector()
    collector.transport_observation("input", 100, 100, 0, 0)
    collector.transport_observation("PRIVATE_SOURCE", 100, 100, 0, 0)
    collector.transport_observation("output", 100, 0, 100, 1)
    collector.transport_observation("output", 100, 0, 128, True)
    receipt = collector.finish()
    (row,) = receipt["transport_observations"]
    assert row["direction"] == "input"
    assert row["transfers"] == 1
    assert row["payload_bytes"] == row["inline_payload_bytes"] == 100
    assert row["spill_file_bytes"] == row["spill_chunks"] == 0
    assert "invalid_value" in receipt["invalid_reasons"]
    assert "PRIVATE_SOURCE" not in json.dumps(receipt)
    collector.transport_observation("input", 100, 100, 0, 0)
    assert collector.finish() == receipt


def test_transport_observer_failure_does_not_escape():
    from bundleInspector.storage.worker_transport import Transfer

    class BrokenCollector:
        def transport_observation(self, *_args):
            raise RuntimeError("observer failed")

        def invalidate(self, *_args):
            raise RuntimeError("observer failed")

    with metrics.activate_collector(BrokenCollector()):
        metrics.record_transport_observation(Transfer("a" * 32, "input", 1, 0, "b" * 64, b"x" * 32, b"x"))


@pytest.mark.parametrize("error_type", [RuntimeError, asyncio.CancelledError])
async def test_async_iterator_close_error_preserves_final_reservation_snapshot(
    tmp_path, monkeypatch, error_type,
):
    error = error_type("PRIVATE_ITERATOR_FAILURE")
    events = []
    resources = SlotResources(
        workers=1,
        policy=AdmissionPolicy(),
        transport_policy=TransportPolicy(),
        parent=tmp_path,
    )
    collector = metrics.PerformanceCollector()
    close_resources = resources.close
    record_reservation = collector.reservation_observation

    async def observed_close():
        await close_resources()
        events.append("resources_closed")

    def observed_reservation(policy, peaks, retained):
        events.append("reservation_recorded")
        record_reservation(policy, peaks, retained)

    def unexpected_spawn(*_args, **_kwargs):
        pytest.fail("empty iterator attempted worker or native job creation")

    class EmptyInput:
        def __aiter__(self):
            return self

        async def __anext__(self):
            raise StopAsyncIteration

        async def aclose(self):
            events.append("iterator_close_failed")
            raise error

    monkeypatch.setattr(resources, "close", observed_close)
    monkeypatch.setattr(collector, "reservation_observation", observed_reservation)
    monkeypatch.setattr(asset_executor, "ProcessPoolExecutor", unexpected_spawn)
    monkeypatch.setattr(asset_executor, "create_memory_job", unexpected_spawn)
    with metrics.activate_collector(collector), pytest.raises(error_type) as caught:
        await asset_executor.run_isolated_slots(
            tuple, EmptyInput(), policy=asset_executor.SlotPolicy(),
            initializer=tuple, initargs=(), resources=resources,
        )

    assert caught.value is error
    assert events == ["resources_closed", "iterator_close_failed", "reservation_recorded"]
    receipt = collector.finish()
    (row,) = receipt["resource_reservations"]
    policy, peaks, retained = resources.reservation_snapshot()
    assert row["runs"] == 1
    assert row["policy"] == policy and row["peaks"] == peaks and row["retained"] == retained
    assert all(value == 0 for value in peaks.values())
    assert all(value == 0 for value in retained.values())
    assert all(value is None for value in receipt["resources"].values())
    assert receipt["memory"]["peak_process_tree_rss_bytes"] is None
    assert receipt["memory"]["last_process_tree_rss_bytes"] is None
    assert receipt["memory"]["sample_count"] == 0
    assert "PRIVATE_ITERATOR_FAILURE" not in json.dumps(receipt)
