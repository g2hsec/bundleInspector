"""Checkpoint cancellation must not let an older live writer overtake a newer one."""

import asyncio
import json
import threading

import pytest

from bundleInspector.storage import finding_store
from bundleInspector.storage.finding_store import FindingStore
from bundleInspector.storage.models import PipelineCheckpoint
from tests.fixtures.runtime_traits import originally_raised


@pytest.mark.parametrize("blocked_boundary", ["seal", "write"])
async def test_cancelled_checkpoint_settles_before_next_writer(
    tmp_path, monkeypatch, blocked_boundary
):
    store = FindingStore(tmp_path)
    entered, release = threading.Event(), threading.Event()
    original_seal = store._seal_checkpoint
    original_write = finding_store.atomic_write_bytes
    observations = []

    def observe(boundary, generation):
        observations.append((boundary, generation))
        if boundary == blocked_boundary and generation == 1:
            entered.set()
            assert release.wait(5), "fixture writer was not released"

    def seal(payload):
        generation = json.loads(payload)["stage_state"]["generation"]
        observe("seal", generation)
        return original_seal(payload)

    def write(path, payload):
        generation = json.loads(store._open_checkpoint(payload))["stage_state"]["generation"]
        observe("write", generation)
        original_write(path, payload)
        observations.append(("published", generation))

    monkeypatch.setattr(store, "_seal_checkpoint", seal)
    monkeypatch.setattr(finding_store, "atomic_write_bytes", write)

    def checkpoint(generation):
        return PipelineCheckpoint(job_id="ordered", stage_state={"generation": generation})

    first = asyncio.create_task(store.store_checkpoint(checkpoint(1)))
    second = None
    try:
        assert await asyncio.to_thread(entered.wait, 5)
        first.cancel("original cancellation")
        await asyncio.sleep(0)
        first.cancel("later cancellation")
        await asyncio.sleep(0)
        second = asyncio.create_task(store.store_checkpoint(checkpoint(2)))
        await asyncio.sleep(0)
        assert not first.done() and not second.done()
        assert store._checkpoint_lock.locked()
        assert all(generation == 1 for _, generation in observations)

        release.set()
        with pytest.raises(asyncio.CancelledError) as caught:
            await first
        assert originally_raised(caught.value).args == ("original cancellation",)
        assert await second == store._checkpoint_path
        assert [generation for boundary, generation in observations if boundary == "published"] == [
            1,
            2,
        ]
        assert not store._checkpoint_lock.locked()
        restored = await store.get_checkpoint()
        assert restored is not None and restored.stage_state == {"generation": 2}
    finally:
        release.set()
        await asyncio.gather(
            first, *([second] if second is not None else []), return_exceptions=True
        )
