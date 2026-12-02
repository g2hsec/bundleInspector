import asyncio
import threading
from dataclasses import replace

import pytest

from bundleInspector.core import resource_admission as admission
from bundleInspector.core.resource_admission import (
    AdmissionPolicy,
    ReferencedPayload,
    SlotResources,
)
from bundleInspector.storage.worker_transport import (
    Transport,
    TransportCleanupError,
    TransportPolicy,
    WorkerResourceError,
)


def _resources(tmp_path, **overrides):
    return SlotResources(
        workers=3,
        policy=replace(
            AdmissionPolicy(
                job_bytes=1000000,
                controller_bytes=1000,
                worker_bytes=1000,
                input_multiplier=1,
                queue_bytes=50000,
                spill_bytes=300000,
            ),
            **overrides,
        ),
        transport_policy=TransportPolicy(
            ipc_bytes=32768,
            payload_bytes=65536,
            chunk_bytes=8192,
            free_reserve_bytes=0,
            free_reserve_fraction=0,
        ),
        parent=tmp_path,
    )


@pytest.mark.asyncio
async def test_body_backpressure_has_one_waiting_serialization_candidate(tmp_path, monkeypatch):
    resources = _resources(tmp_path)
    calls = []
    sized_second = threading.Event()
    original = admission.bounded_size
    original_dumps = admission.bounded_dumps
    serialized = []

    def observed(payload, limit):
        calls.append(payload[:1])
        value = original(payload, limit)
        if payload[:1] == b"b":
            sized_second.set()
        return value

    def serialize(payload, limit):
        serialized.append(payload[:1])
        return original_dumps(payload, limit)

    monkeypatch.setattr(admission, "bounded_size", observed)
    monkeypatch.setattr(admission, "bounded_dumps", serialize)
    first = await resources.acquire(b"a" * 30000)
    second = asyncio.create_task(resources.acquire(b"b" * 30000))
    assert await asyncio.to_thread(sized_second.wait, 5)
    third = asyncio.create_task(resources.acquire(b"c" * 30000))
    await asyncio.sleep(0)
    assert not second.done() and not third.done()
    assert calls == [b"a", b"b"]
    assert serialized == [b"a"]
    await resources.release(first)
    second_lease = await asyncio.wait_for(second, 5)
    assert not third.done()
    await resources.release(second_lease)
    third_lease = await asyncio.wait_for(third, 5)
    await resources.release(third_lease)
    assert resources.peak_active == 1
    assert resources.peak_body <= resources.policy.queue_bytes
    assert (resources.active, resources.body, resources.memory, resources.spill) == (0, 0, 0, 0)
    await resources.close()
    assert list(tmp_path.iterdir()) == []


@pytest.mark.asyncio
@pytest.mark.parametrize("restriction", ["memory", "spill"])
async def test_estimated_memory_and_spill_reservations_limit_concurrency(tmp_path, restriction):
    overrides = {"queue_bytes": 1000000}
    if restriction == "memory":
        overrides["job_bytes"] = 54000  # 3 fixed workers + controller, 50k remaining.
    else:
        overrides["spill_bytes"] = 110000  # One worst-case output reservation.
    resources = _resources(tmp_path, **overrides)
    first = await resources.acquire(b"a" * 30000)
    pending = asyncio.create_task(resources.acquire(b"b" * 30000))
    await asyncio.sleep(0.03)
    assert not pending.done()
    await resources.release(first)
    second = await asyncio.wait_for(pending, 5)
    await resources.release(second)
    assert resources.peak_active == 1
    assert resources.peak_spill <= resources.policy.spill_bytes
    await resources.close()


@pytest.mark.asyncio
async def test_one_large_input_lane_is_exclusive(tmp_path):
    resources = _resources(tmp_path, queue_bytes=10000)
    first = await resources.acquire(b"a" * 20000)
    pending = asyncio.create_task(resources.acquire(b"b"))
    await asyncio.sleep(0.03)
    assert not pending.done()
    await resources.release(first)
    second = await asyncio.wait_for(pending, 5)
    await resources.release(second)
    assert resources.peak_active == 1
    await resources.close()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "overrides,payload,code",
    [
        ({"job_bytes": 1000}, b"a", "asset_memory_admission_limit"),
        ({"job_bytes": 5000}, b"a" * 3000, "asset_memory_admission_limit"),
        ({"spill_bytes": 10}, b"a", "asset_spill_limit"),
        ({}, b"a" * 65536, "asset_payload_limit"),
    ],
    ids=["fixed-memory", "input-memory", "spill", "payload"],
)
async def test_unadmittable_input_has_typed_failure_and_no_spill(
    tmp_path, overrides, payload, code
):
    resources = _resources(tmp_path, **overrides)
    with pytest.raises(WorkerResourceError, match=f"^{code}$"):
        await resources.acquire(payload)
    assert resources.active == 0 and resources.transport is None
    await resources.close()


@pytest.mark.asyncio
async def test_cancel_waiter_does_not_take_reservation(tmp_path):
    resources = _resources(tmp_path)
    first = await resources.acquire(b"a" * 30000)
    pending = asyncio.create_task(resources.acquire(b"b" * 30000))
    await asyncio.sleep(0.03)
    pending.cancel()
    with pytest.raises(asyncio.CancelledError):
        await pending
    assert resources.active == 1
    await resources.release(first)
    next_lease = await resources.acquire(b"c")
    await resources.release(next_lease)
    await resources.close()


@pytest.mark.asyncio
async def test_cancel_pack_waits_for_io_then_removes_only_owned_files(tmp_path, monkeypatch):
    resources = _resources(tmp_path)
    entered, release = threading.Event(), threading.Event()
    original = Transport.pack

    def paused(self, *args):
        result = original(self, *args)
        entered.set()
        assert release.wait(5)
        return result

    monkeypatch.setattr(Transport, "pack", paused)
    pending = asyncio.create_task(resources.acquire(b"a" * 20000))
    assert await asyncio.to_thread(entered.wait, 5)
    pending.cancel()
    await asyncio.sleep(0)
    assert not pending.done()
    release.set()
    with pytest.raises(asyncio.CancelledError):
        await pending
    assert resources.active == 0
    assert list(resources.transport.root.iterdir()) == []
    await resources.close()


@pytest.mark.asyncio
async def test_size_change_cannot_exceed_acquired_reservation(tmp_path, monkeypatch):
    resources = _resources(tmp_path)
    monkeypatch.setattr(admission, "bounded_size", lambda *_args: 1)
    with pytest.raises(WorkerResourceError, match="asset_transport_serialization_failed"):
        await resources.acquire(b"a" * 20000)
    assert resources.active == resources.memory == resources.spill == 0
    assert resources.transport is None
    await resources.close()


def test_slot_count_reserves_controller_and_idle_workers():
    policy = AdmissionPolicy(job_bytes=1000, controller_bytes=200, worker_bytes=300)
    assert policy.slot_count(64) == 2
    assert policy.slot_count(1) == 1


async def test_referenced_bytes_reserve_memory_but_not_transport_body(tmp_path):
    resources = _resources(tmp_path, input_multiplier=3)
    lease = await resources.acquire(ReferencedPayload("metadata", 100000))
    assert lease.body < 1024
    assert lease.memory == (lease.body + 100000) * 3
    await resources.release(lease)
    await resources.close()


@pytest.mark.parametrize("size", [-1, True, 1.5, 2000000])
async def test_invalid_or_unadmittable_referenced_bytes_cannot_bypass_budget(tmp_path, size):
    resources = _resources(tmp_path)
    with pytest.raises(WorkerResourceError, match="^asset_memory_admission_limit$"):
        await resources.acquire(ReferencedPayload("metadata", size))
    assert resources.active == 0 and resources.transport is None


async def test_referenced_bytes_limit_concurrency_even_with_tiny_messages(tmp_path):
    resources = _resources(tmp_path, job_bytes=54000)
    first = await resources.acquire(ReferencedPayload("a", 30000))
    pending = asyncio.create_task(resources.acquire(ReferencedPayload("b", 30000)))
    await asyncio.sleep(0.03)
    assert not pending.done()
    await resources.release(first)
    second = await asyncio.wait_for(pending, 5)
    await resources.release(second)
    assert resources.peak_active == 1
    await resources.close()


@pytest.mark.parametrize(
    "field",
    [
        "job_bytes",
        "controller_bytes",
        "worker_bytes",
        "input_multiplier",
        "queue_bytes",
        "spill_bytes",
    ],
)
@pytest.mark.parametrize("value", [0, -1, True, 1.5])
def test_reservations_require_positive_integers(field, value):
    with pytest.raises(ValueError):
        AdmissionPolicy(**{field: value})


@pytest.mark.asyncio
async def test_failed_transport_cleanup_retains_reservation_and_rejects_waiter(
    tmp_path, monkeypatch
):
    resources = _resources(tmp_path)
    lease = await resources.acquire(b"a" * 30000)
    pending = asyncio.create_task(resources.acquire(b"b" * 30000))
    await asyncio.sleep(0.03)
    assert not pending.done()
    expected = (resources.active, resources.body, resources.memory, resources.spill)
    original = Transport.cleanup

    def failed(self, owner=None):
        raise TransportCleanupError()

    monkeypatch.setattr(Transport, "cleanup", failed)
    with pytest.raises(TransportCleanupError):
        await resources.release(lease)
    with pytest.raises(WorkerResourceError, match="asset_transport_unavailable"):
        await asyncio.wait_for(pending, 5)
    assert (resources.active, resources.body, resources.memory, resources.spill) == expected
    with pytest.raises(TransportCleanupError):
        await resources.close()
    assert (resources.active, resources.body, resources.memory, resources.spill) == expected
    assert list(resources.transport.root.iterdir())
    assert resources.reservation_snapshot()[2]["retained_leases"] == 1
    monkeypatch.setattr(Transport, "cleanup", original)
    await resources.close()
    assert (resources.active, resources.body, resources.memory, resources.spill) == (0, 0, 0, 0)
    assert resources.reservation_snapshot()[2]["admission_blocked_runs"] == 1


@pytest.mark.asyncio
async def test_failed_pack_cleanup_retains_unreturned_lease(tmp_path, monkeypatch):
    resources = _resources(tmp_path)
    original_pack, original_cleanup = Transport.pack, Transport.cleanup

    def failed_pack(self, *args):
        original_pack(self, *args)
        raise WorkerResourceError("asset_transport_unavailable")

    def failed_cleanup(self, owner=None):
        raise TransportCleanupError()

    monkeypatch.setattr(Transport, "pack", failed_pack)
    monkeypatch.setattr(Transport, "cleanup", failed_cleanup)
    with pytest.raises(TransportCleanupError):
        await resources.acquire(b"a" * 30000)
    assert resources.active == 1
    assert resources.body > 0 and resources.memory > 0 and resources.spill > 0
    assert list(resources.transport.root.iterdir())
    with pytest.raises(WorkerResourceError, match="asset_transport_unavailable"):
        await resources.acquire(b"b")
    monkeypatch.setattr(Transport, "cleanup", original_cleanup)
    await resources.close()
    assert resources.active == resources.body == resources.memory == resources.spill == 0


@pytest.mark.asyncio
@pytest.mark.parametrize("cleanup_fails", [False, True])
async def test_cancelled_release_settles_cleanup_and_preserves_failure(
    tmp_path, monkeypatch, cleanup_fails
):
    resources = _resources(tmp_path)
    lease = await resources.acquire(b"a" * 30000)
    entered, finish = threading.Event(), threading.Event()
    original = Transport.cleanup

    def paused(self, owner=None):
        entered.set()
        assert finish.wait(5)
        if cleanup_fails:
            raise TransportCleanupError()
        original(self, owner)

    monkeypatch.setattr(Transport, "cleanup", paused)
    pending = asyncio.create_task(resources.release(lease))
    try:
        assert await asyncio.to_thread(entered.wait, 5)
        pending.cancel()
        await asyncio.sleep(0)
        assert not pending.done()
        finish.set()
        error = TransportCleanupError if cleanup_fails else asyncio.CancelledError
        with pytest.raises(error):
            await pending
        assert resources.active == 1 and resources._poisoned
        assert bool(list(resources.transport.root.iterdir())) is cleanup_fails
    finally:
        finish.set()
        await asyncio.gather(pending, return_exceptions=True)
        monkeypatch.setattr(Transport, "cleanup", original)
        await resources.close()
    assert resources.active == resources.body == resources.memory == resources.spill == 0
