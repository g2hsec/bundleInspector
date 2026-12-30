"""A run keeps its idle workers between its stages (core.worker_reserve)."""

from __future__ import annotations

import asyncio
import os
import time

import pytest

from bundleInspector.config import Config
from bundleInspector.core import asset_executor as executor
from bundleInspector.core.asset_executor import WorkerFailure, run_configured_asset_slots
from bundleInspector.core.worker_reserve import (
    REUSED_WORKER_INPUT_BYTES,
    WorkerReserve,
    current_worker_reserve,
    shares_workers,
    worker_reserve,
)

_stage = ""


def _first_stage():
    global _stage
    _stage = "first"


def _second_stage():
    global _stage
    _stage += "+second"


def _fails_in_a_used_worker():
    if _stage:
        raise ValueError("left over from the first stage")
    _second_stage()


def _task(payload):
    if payload == "crash":
        os._exit(9)
    if payload == "fail":
        raise ValueError("private task text")
    if payload == "slow":
        time.sleep(30)
    return os.getpid(), _stage


async def _run(tmp_path, payloads, initializer=_first_stage, *, size=0, **settings):
    config = Config(cache_dir=tmp_path, performance={"execution": "isolated", "workers": 1, **settings})
    return await run_configured_asset_slots(
        _task, payloads, config=config, initializer=initializer, initargs=(),
        referenced_input_bytes=lambda _payload: size,
    )


def _alive(process_id):
    """Whether one of this process's children still runs under ``process_id``."""
    import multiprocessing

    return any(child.pid == process_id for child in multiprocessing.active_children())


@pytest.mark.asyncio
async def test_the_next_stage_runs_in_the_same_process_with_its_own_initializer(tmp_path):
    async with worker_reserve() as reserve:
        ((first, stage),) = await _run(tmp_path, ["a"])
        assert stage == "first" and _alive(first)
        second, third = await _run(tmp_path, ["b", "c"], _second_stage)
        assert second == third == (first, "first+second")
        await reserve.close()
        assert not _alive(first)
        # A stage after the end of the sharing starts and stops its own worker.
        ((own, _stage_name),) = await _run(tmp_path, ["d"])
        assert own != first and not _alive(own)
    assert current_worker_reserve() is None


@pytest.mark.asyncio
async def test_without_a_reserve_every_stage_stops_its_worker(tmp_path):
    ((first, _),) = await _run(tmp_path, ["a"])
    assert not _alive(first)
    ((second, stage),) = await _run(tmp_path, ["b"], _second_stage)
    assert second != first and stage == "+second" and not _alive(second)


@pytest.mark.asyncio
@pytest.mark.parametrize("bad", ["fail", "crash"])
async def test_a_failed_worker_is_not_kept(tmp_path, bad):
    async with worker_reserve() as reserve:
        ((first, _),) = await _run(tmp_path, ["a"])
        (failure,) = await _run(tmp_path, [bad])
        assert isinstance(failure, WorkerFailure)
        assert not reserve._idle and not _alive(first)
        ((after, stage),) = await _run(tmp_path, ["b"])
        assert after != first and stage == "first"


@pytest.mark.asyncio
async def test_a_worker_that_cannot_change_its_stage_is_replaced(tmp_path):
    async with worker_reserve():
        ((first, _),) = await _run(tmp_path, ["a"])
        ((second, stage),) = await _run(tmp_path, ["b"], _fails_in_a_used_worker)
        assert second != first and stage == "+second"
        assert not _alive(first)


@pytest.mark.asyncio
async def test_a_worker_that_ended_while_idle_is_replaced(tmp_path):
    async with worker_reserve() as reserve:
        ((first, _),) = await _run(tmp_path, ["a"])
        for process in reserve._idle[0].pool._processes.values():
            process.kill()
            process.join(10)
        ((second, stage),) = await _run(tmp_path, ["b"])
        assert second != first and stage == "first"


@pytest.mark.asyncio
async def test_a_large_input_or_a_limit_of_the_user_ends_the_worker_with_its_stage(tmp_path):
    async with worker_reserve() as reserve:
        ((small, _),) = await _run(tmp_path, ["a"], size=REUSED_WORKER_INPUT_BYTES // 2)
        assert _alive(small) and len(reserve._idle) == 1
        ((large, _),) = await _run(tmp_path, ["a"], size=REUSED_WORKER_INPUT_BYTES + 1)
        assert large == small and not _alive(large) and not reserve._idle


@pytest.mark.asyncio
async def test_a_memory_limit_of_the_user_is_never_shared_between_stages(tmp_path, monkeypatch):
    seen = {}

    async def slots(task, payloads, **options):
        seen.update(options)
        return []

    monkeypatch.setattr(executor, "run_isolated_slots", slots)
    async with worker_reserve() as reserve:
        await _run(tmp_path, [])
        assert seen["reserve"] is reserve
    policy = executor.SlotPolicy(worker_memory_bytes=512 * 1024 * 1024)
    assert policy.watched_memory_bytes is None
    monkeypatch.undo()
    taken = []
    monkeypatch.setattr(WorkerReserve, "take", lambda self, kind: taken.append(kind))
    async with worker_reserve() as reserve:
        await executor.run_isolated_slots(
            _task, [], policy=policy, initializer=_first_stage, initargs=(), reserve=reserve,
        )
    assert taken == []


@pytest.mark.asyncio
async def test_cancelling_a_run_ends_its_idle_and_busy_workers(tmp_path):
    started = []

    @shares_workers
    async def run():
        started.append((await _run(tmp_path, ["a"]))[0][0])
        started.append(current_worker_reserve())
        await _run(tmp_path, ["slow"])

    running = asyncio.create_task(run())
    while len(started) < 2:
        await asyncio.sleep(0.01)
    await asyncio.sleep(0.2)
    running.cancel()
    with pytest.raises(asyncio.CancelledError):
        await running
    assert not _alive(started[0]) and not started[1]._idle


@pytest.mark.asyncio
async def test_an_error_of_the_run_stops_the_idle_workers(tmp_path):
    process_ids = []

    @shares_workers
    async def run():
        process_ids.append((await _run(tmp_path, ["a"]))[0][0])
        assert _alive(process_ids[0])
        raise RuntimeError("later stage")

    with pytest.raises(RuntimeError, match="later stage"):
        await run()
    assert not _alive(process_ids[0])


@pytest.mark.asyncio
async def test_a_failed_stop_is_reported_after_every_worker_was_told():
    stopped = []

    class Idle:
        kind = None

        def __init__(self, error):
            self.error = error

        async def stop(self):
            stopped.append(self.error)
            if self.error:
                raise self.error

    reserve = WorkerReserve()
    for error in (WorkerFailure("asset_worker_cleanup_failed"), None):
        assert reserve.keep(Idle(error))
    with pytest.raises(WorkerFailure, match="cleanup_failed"):
        await reserve.close()
    assert len(stopped) == 2
    assert reserve.keep(Idle(None)) is False
    await reserve.close()


@pytest.mark.parametrize("source_bytes, workers", [
    (0, 1), (64 * 1024 - 1, 1), (64 * 1024, 2), (200 * 1024, 4), (10 * 1024 * 1024, 4),
])
def test_the_number_of_workers_follows_the_source(source_bytes, workers):
    reserve = WorkerReserve()
    assert reserve.worker_count(4) == 4
    reserve.expect(source_bytes)
    assert reserve.worker_count(4) == workers
    assert reserve.worker_count(1) == 1


@pytest.mark.asyncio
async def test_a_number_of_workers_the_user_chose_stays(tmp_path, monkeypatch):
    seen = []

    async def slots(task, payloads, **options):
        seen.append(options["resources"].workers)
        return []

    monkeypatch.setattr(executor, "run_isolated_slots", slots)
    monkeypatch.setattr("bundleInspector.core.execution_policy.effective_cpu_count", lambda: 4)
    async with worker_reserve() as reserve:
        reserve.expect(1000)
        await _run(tmp_path, [], workers=3)
        await _run(tmp_path, [], workers="auto")
    assert seen == [3, 1]
