"""Ordered callback backpressure owns pending results until consumption settles."""

from __future__ import annotations

import asyncio
import multiprocessing
import os
import time
from dataclasses import replace
from pathlib import Path

import pytest

from bundleInspector.config import Config
from bundleInspector.core import asset_executor as executor
from bundleInspector.core.asset_executor import SlotOutcome, SlotPolicy, WorkerDeadlineExceeded
from bundleInspector.core.performance_metrics import PerformanceCollector, activate_collector
from bundleInspector.core.resource_admission import AdmissionPolicy, SlotResources
from bundleInspector.storage.worker_transport import TransportPolicy, WorkerResourceError

_gate = None


def _initialize(gate=None):
    global _gate
    _gate = Path(gate) if gate is not None else None


def _task(payload):
    index, mode = payload
    if mode == "wait":
        deadline = time.monotonic() + 15
        while not _gate.exists():
            if time.monotonic() >= deadline:
                raise RuntimeError("local test gate was not released")
            time.sleep(0.005)
    elif mode == "timeout":
        time.sleep(10)
    return index, b"result" * 7000, os.getpid()


def _resources(tmp_path, *, queue_bytes=50000):
    return SlotResources(
        workers=2,
        policy=AdmissionPolicy(
            job_bytes=1000000, controller_bytes=1000, worker_bytes=1000,
            input_multiplier=1, queue_bytes=queue_bytes, spill_bytes=300000,
        ),
        transport_policy=TransportPolicy(
            ipc_bytes=32768, payload_bytes=65536, chunk_bytes=8192,
            free_reserve_bytes=0, free_reserve_fraction=0,
        ),
        parent=tmp_path / "transport",
    )


def _policy(**changes):
    return replace(
        SlotPolicy(workers=2, startup_timeout=20, work_timeout=10, commit_timeout=0.05),
        **changes,
    )


async def _settle(job, gate):
    gate.touch()
    if not job.done():
        job.cancel()
    await asyncio.gather(job, return_exceptions=True)


@pytest.mark.parametrize("async_inputs", [False, True])
async def test_slow_head_keeps_pending_result_and_lease_in_its_slot(tmp_path, async_inputs):
    gate = tmp_path / "release"
    resources = _resources(tmp_path)
    later_finished = asyncio.Event()
    pulled, delivered = [], []
    collector = PerformanceCollector()

    def payloads():
        for index in range(4):
            pulled.append(index)
            yield index, "wait" if index == 0 else "ok"

    async def async_payloads():
        for payload in payloads():
            await asyncio.sleep(0)
            yield payload

    async def consume(outcome):
        delivered.append(outcome.index)
        assert outcome.value[0] == outcome.index
        return True

    with activate_collector(collector):
        job = asyncio.create_task(executor.run_isolated_slots(
            _task, async_payloads() if async_inputs else payloads(),
            policy=_policy(), initializer=_initialize, initargs=(str(gate),),
            resources=resources, on_result=consume, retain_values=False, ordered_delivery=True,
            on_transition=lambda index, state: (
                later_finished.set() if index == 1 and state == "result_received" else None
            ),
        ))
    try:
        await asyncio.wait_for(later_finished.wait(), 20)
        # Waiting for an earlier input is backpressure, not callback execution.
        await asyncio.sleep(0.1)
        assert not job.done()
        assert pulled == [0, 1] and delivered == []
        assert resources.active == 2 and resources.spill > 0
        assert any(path.is_file() for path in (tmp_path / "transport").rglob("*"))
        gate.touch()
        outcomes = await asyncio.wait_for(job, 20)
    finally:
        await _settle(job, gate)
    assert pulled == delivered == [0, 1, 2, 3]
    assert all(row.state == "committed" and row.value is None for row in outcomes)
    assert resources.active == resources.memory == resources.spill == 0
    assert not list((tmp_path / "transport").iterdir())
    receipt = collector.finish()
    assert receipt["active_span_count"] == 0
    assert receipt["phases"]["wait"]["completed"] > 0


@pytest.mark.parametrize("reject_head", [False, True])
async def test_ordered_admission_prevents_a_later_lease_from_starving_head(tmp_path, monkeypatch, reject_head):
    resources = _resources(tmp_path, queue_bytes=1)  # Only one payload may be admitted at once.
    original_acquire = resources.acquire
    started = asyncio.Event()
    later_queued = asyncio.Event()
    release = asyncio.Event()
    entered, delivered = [], []

    async def delayed_acquire(payload):
        entered.append(payload[0])
        if payload[0] == 0:
            started.set()
            await release.wait()
            if reject_head:
                raise WorkerResourceError("asset_memory_admission_limit")
        return await original_acquire(payload)

    monkeypatch.setattr(resources, "acquire", delayed_acquire)

    async def consume(outcome):
        delivered.append(outcome.index)

    job = asyncio.create_task(executor.run_isolated_slots(
        _task, [(0, "ok"), (1, "ok")], policy=_policy(), initializer=_initialize, initargs=(),
        resources=resources, on_result=consume, ordered_delivery=True,
        on_transition=lambda index, state: later_queued.set() if index == 1 and state == "queued" else None,
    ))
    try:
        await asyncio.wait_for(started.wait(), 10)
        await asyncio.wait_for(later_queued.wait(), 10)
        assert entered == [0] and resources.active == 0
        release.set()
        outcomes = await asyncio.wait_for(job, 20)
    finally:
        release.set()
        await _settle(job, tmp_path / "unused-gate")
    assert entered == delivered == [0, 1]
    assert outcomes[1].error is None
    if reject_head:
        assert outcomes[0].attempts == 0
        assert outcomes[0].error.code == "asset_memory_admission_limit"
    else:
        assert outcomes[0].error is None
    assert resources.active == resources.memory == resources.spill == 0


@pytest.mark.parametrize("cancel", [False, True])
async def test_ordered_waiters_drain_on_cancellation_or_callback_failure(tmp_path, cancel):
    gate = tmp_path / "release"
    resources = _resources(tmp_path)
    later_finished = asyncio.Event()
    children = {child.pid for child in multiprocessing.active_children()}
    original = RuntimeError("callback failed")
    pulled, delivered = [], []

    def payloads():
        for index in range(5):
            pulled.append(index)
            yield index, "wait" if index == 0 else "ok"

    async def consume(outcome):
        delivered.append(outcome.index)
        raise original

    job = asyncio.create_task(executor.run_isolated_slots(
        _task, payloads(), policy=_policy(), initializer=_initialize, initargs=(str(gate),),
        resources=resources, on_result=consume, retain_values=False, ordered_delivery=True,
        on_transition=lambda index, state: (
            later_finished.set() if index == 1 and state == "result_received" else None
        ),
    ))
    try:
        await asyncio.wait_for(later_finished.wait(), 20)
        assert resources.active == 2
        if cancel:
            job.cancel()
            with pytest.raises(asyncio.CancelledError):
                await job
        else:
            gate.touch()
            with pytest.raises(RuntimeError) as caught:
                await asyncio.wait_for(job, 20)
            assert caught.value is original
    finally:
        await _settle(job, gate)
    assert pulled == [0, 1]
    assert delivered == ([] if cancel else [0])
    assert resources.active == resources.memory == resources.spill == 0
    assert not list((tmp_path / "transport").iterdir())
    assert {child.pid for child in multiprocessing.active_children()} <= children


async def test_timed_out_head_is_delivered_before_its_successful_sibling(tmp_path):
    resources = _resources(tmp_path)
    delivered = []

    async def consume(outcome):
        delivered.append(outcome.index)
        return True

    outcomes = await executor.run_isolated_slots(
        _task, [(0, "timeout"), (1, "ok")], policy=_policy(work_timeout=0.2),
        initializer=_initialize, initargs=(), resources=resources, on_result=consume,
        ordered_delivery=True,
    )
    assert delivered == [0, 1]
    assert isinstance(outcomes[0].error, WorkerDeadlineExceeded)
    assert outcomes[0].state == "timed_out" and outcomes[0].attempts == 1
    assert outcomes[1].error is None and outcomes[1].state == "committed"
    assert resources.active == resources.memory == resources.spill == 0


@pytest.mark.parametrize("ordered", [False, True])
async def test_configured_adapter_forwards_only_enabled_ordered_delivery(tmp_path, monkeypatch, ordered):
    captured = {}

    async def run(_task, payloads, **kwargs):
        captured.update(kwargs)
        assert list(payloads)
        await kwargs["on_result"](SlotOutcome(0, value="native"))
        return [SlotOutcome(0)]

    monkeypatch.setattr(executor, "run_isolated_slots", run)
    result = await executor.run_configured_asset_slots(
        _task, [(0, "ok")], config=Config(cache_dir=tmp_path), initializer=_initialize, initargs=(),
        ordered_delivery=ordered,
    )
    assert result == ["native"]
    assert captured.get("ordered_delivery", False) is ordered
    assert ("ordered_delivery" in captured) is ordered
