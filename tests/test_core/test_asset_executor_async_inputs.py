"""Async acquisition stays lazy and cancellation closes the owned iterator."""

import asyncio
import os

import pytest

from bundleInspector.config import Config
from bundleInspector.core.asset_executor import (
    SlotPolicy,
    run_configured_asset_slots,
    run_isolated_slots,
)


def _initialize():
    pass


def _task(value):
    return value, os.getpid()


async def test_async_inputs_fill_only_idle_slots_and_keep_order():
    admitted = []
    completed = []
    closed = []

    async def inputs():
        try:
            for value in range(4):
                assert len(admitted) - len(completed) < 2
                await asyncio.sleep(0)
                admitted.append(value)
                yield value
        finally:
            closed.append(True)

    async def accept(outcome):
        completed.append(outcome.index)
        return True

    outcomes = await run_isolated_slots(
        _task, inputs(), policy=SlotPolicy(workers=2, startup_timeout=30),
        initializer=_initialize, initargs=(), on_result=accept,
    )
    assert [item.value[0] for item in outcomes] == list(range(4))
    assert all(item.state == "committed" for item in outcomes)
    assert len({item.value[1] for item in outcomes}) <= 2
    assert admitted == list(range(4)) and closed == [True]


async def test_async_acquisition_cancellation_closes_iterator_without_next_admission():
    entered = asyncio.Event()
    closed = []
    admitted = []

    async def inputs():
        try:
            yield "first"
            entered.set()
            await asyncio.Event().wait()
            admitted.append("forbidden")
            yield "never"
        finally:
            closed.append(True)

    task = asyncio.create_task(run_isolated_slots(
        _task, inputs(), policy=SlotPolicy(workers=1, startup_timeout=30),
        initializer=_initialize, initargs=(),
    ))
    await asyncio.wait_for(entered.wait(), 30)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    assert closed == [True] and admitted == []


async def test_configured_async_adapter_closes_source_after_callback_failure(tmp_path):
    closed = []
    admitted = []

    async def inputs():
        try:
            for value in range(5):
                admitted.append(value)
                yield value
        finally:
            closed.append(True)

    async def failed(_outcome):
        raise RuntimeError("commit failure")

    with pytest.raises(RuntimeError, match="commit failure"):
        await run_configured_asset_slots(
            _task, inputs(),
            config=Config(cache_dir=tmp_path, performance={"execution": "isolated", "workers": 1}),
            initializer=_initialize, initargs=(), on_result=failed, retain_values=False,
            referenced_input_bytes=lambda _value: 0,
        )
    assert closed == [True] and admitted == [0]
