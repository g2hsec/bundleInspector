"""An input whose full analysis fails for its size is analyzed as text in the same place (F10-f)."""

from __future__ import annotations

import os
import time

import pytest

from bundleInspector.config import Config
from bundleInspector.core import asset_executor, execution_policy
from bundleInspector.core.asset_executor import (
    SlotPolicy,
    run_configured_asset_slots,
    run_isolated_slots,
)
from bundleInspector.parser import text_mode

_MIB = 1024 * 1024
_attempts: dict[str, int] = {}


def _initialize():
    pass


def _task(payload):
    """What a full analysis does with an input, and what is left of it in a text analysis."""
    reason = text_mode.active_text_analysis()
    if payload.startswith("always") or reason is None:
        kind = payload.split(":")[1]
        if kind == "memory":
            held = []
            while True:
                held.append(bytearray(b"x") * (16 * _MIB))
                time.sleep(0.01)
        if kind == "exhausted":
            raise MemoryError
        if kind == "crash":
            os._exit(9)
        if kind == "time":
            time.sleep(60)
        if kind == "bug":
            raise ValueError("a defect is no reason to try again")
    return payload, reason, os.getpid(), text_mode._process_memory_limit


def _config(tmp_path, **performance):
    return Config(
        cache_dir=tmp_path / "cache",
        parser={"analysis_worker_timeout": performance.pop("timeout", 30), "analysis_worker_timeout_per_mib": 0},
        performance={"execution": "isolated", "workers": 1, "cancel_grace_s": 2, **performance},
    )


async def _run(config, payloads, **options):
    results = {}

    async def receive(outcome):
        results[outcome.index] = outcome
        return True

    options.setdefault("text_fallback", True)
    await run_configured_asset_slots(
        _task, payloads, config=config, initializer=_initialize, initargs=(), on_result=receive, **options,
    )
    return [results[index] for index in range(len(payloads))]


@pytest.fixture
def limit(monkeypatch):
    monkeypatch.setattr(execution_policy, "automatic_worker_memory_limit", lambda: 256 * _MIB)


@pytest.mark.asyncio
async def test_the_memory_limit_replaces_one_file_and_leaves_the_others_alone(tmp_path, limit):
    outcomes = await _run(_config(tmp_path), ["a:small", "b:memory", "c:small"])
    assert [outcome.error for outcome in outcomes] == [None] * 3
    assert [outcome.value[:2] for outcome in outcomes] == [
        ("a:small", None), ("b:memory", "memory_limit"), ("c:small", None),
    ]
    assert [outcome.attempts for outcome in outcomes] == [1, 2, 1]
    # The replacement started in a new process, which then served the next file.
    assert outcomes[0].value[2] != outcomes[1].value[2] == outcomes[2].value[2]
    # The worker knows its limit, so that a source which cannot fit is read as text at once.
    assert {outcome.value[3] for outcome in outcomes} == {256 * _MIB}


@pytest.mark.asyncio
@pytest.mark.parametrize("payload, reason, attempts", [
    ("a:exhausted", "memory_limit", 2), ("a:time", "time_limit", 2),
    # A lost worker is first tried again in full, as before.
    ("a:crash", "worker_lost", 3),
])
async def test_every_failure_of_size_has_its_reason(tmp_path, payload, reason, attempts):
    config = _config(tmp_path, timeout=2 if payload == "a:time" else 30)
    [outcome] = await _run(config, [payload])
    assert (outcome.error, outcome.value[1], outcome.attempts) == (None, reason, attempts)


@pytest.mark.asyncio
async def test_a_replacement_is_tried_once_and_its_failure_is_the_result(tmp_path, limit):
    [lost, next_one] = await _run(_config(tmp_path, infrastructure_retries=0), ["always:crash", "b:small"])
    assert (str(lost.error), lost.attempts) == ("asset_worker_crashed", 2)
    assert next_one.error is None and next_one.value[:2] == ("b:small", None)


@pytest.mark.asyncio
async def test_a_defect_and_an_unmarked_task_are_not_replaced(tmp_path, limit):
    [defect] = await _run(_config(tmp_path), ["a:bug"])
    assert defect.error is not None and defect.attempts == 1
    [unmarked] = await _run(_config(tmp_path), ["a:memory"], text_fallback=False)
    assert (str(unmarked.error), unmarked.attempts) == ("asset_os_memory_limit", 1)
    # A task that cannot do with less is not told a limit.
    [plain] = await _run(_config(tmp_path), ["a:small"], text_fallback=False)
    assert plain.value[3] is None


@pytest.mark.asyncio
async def test_a_switched_off_limit_watches_nothing(tmp_path, monkeypatch):
    monkeypatch.setattr(asset_executor, "WatchedMemoryLimit", lambda _limit: pytest.fail("watched"))
    [outcome] = await _run(_config(tmp_path, worker_memory_limit_mib=None), ["a:small"])
    assert outcome.value == ("a:small", None, outcome.value[2], None)


@pytest.mark.asyncio
async def test_both_limits_together_are_a_contradiction():
    with pytest.raises(ValueError, match="worker_memory_bytes_ambiguous"):
        await run_isolated_slots(
            _task, ["a:small"], initializer=_initialize,
            policy=SlotPolicy(worker_memory_bytes=_MIB, watched_memory_bytes=_MIB),
        )


@pytest.mark.parametrize("message, replaced", [
    ("asset_os_memory_limit", True), ("asset_worker_crashed_under_memory_limit", True),
    ("asset_worker_startup_timeout", False), ("asset_input_exceeds_admission_budget", False), ("", False),
])
def test_only_failures_of_the_analysis_itself_are_replaced(message, replaced):
    assert (asset_executor._text_only_task(RuntimeError(message)) is not None) is replaced
