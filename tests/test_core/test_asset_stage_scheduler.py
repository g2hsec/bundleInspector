from __future__ import annotations

import asyncio
import json
import multiprocessing
import os
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

import pytest
from pydantic import ValidationError

from bundleInspector.core.asset_stage_scheduler import (
    DEFAULT_MEASURED_DEADLINE_PROFILE_V1,
    AssetStageCostClassV2,
    AssetStageFailureKindV2,
    AssetStageTerminalKindV2,
    AssetStageV2,
    DeadlineBenchmarkDimensionV1,
    MeasuredDeadlineProfileV1,
    build_asset_stage_work_item_v2,
    derive_asset_stage_deadlines,
    run_isolated_asset_stage_work,
)


def _sleep_and_return(payload: tuple[int, float]) -> int:
    value, delay = payload
    time.sleep(delay)
    return value


def _pid_task(payload: tuple[str, float, int]) -> tuple[int, int]:
    marker, delay, value = payload
    Path(marker).write_text(str(os.getpid()), encoding="ascii")
    time.sleep(delay)
    return value, os.getpid()


def _crash_once(payload: tuple[str, int]) -> tuple[int, int]:
    marker, value = payload
    path = Path(marker)
    if not path.exists():
        path.write_text(str(os.getpid()), encoding="ascii")
        os._exit(91)
    return value, os.getpid()


def _raise_remote_os_error(payload: tuple[str, str]) -> None:
    counter_path, message = payload
    path = Path(counter_path)
    count = int(path.read_text(encoding="ascii")) if path.exists() else 0
    path.write_text(str(count + 1), encoding="ascii")
    raise OSError(message)


def _print_both_streams(payload: tuple[str, int]) -> tuple[int, int]:
    marker, value = payload
    print(marker, flush=True)
    print(marker, file=sys.stderr, flush=True)
    os.write(1, f"{marker}\n".encode("ascii"))
    os.write(2, f"{marker}\n".encode("ascii"))
    return value, os.getpid()


def _thread_supervisor_factory(**kwargs: Any) -> ThreadPoolExecutor:
    # The fake concurrency probe runs threads in pytest's process, where invoking the real
    # process-only initializer would intentionally redirect pytest's own streams.
    return ThreadPoolExecutor(max_workers=kwargs["max_workers"])


def _item(
    index: int,
    *,
    stage: AssetStageV2 = AssetStageV2.PARSE,
    soft: float | None = None,
    hard: float | None = None,
):
    item = build_asset_stage_work_item_v2(
        job_id="job-wp-lsr-05",
        asset_ref=f"asset-{index:032x}",
        content_ref=f"content-{index:064x}",
        stage=stage,
        attempt=1,
        input_bytes=1024 + index,
        complexity_estimate=index,
        required_passes=("parse",) if stage is AssetStageV2.PARSE else ("analyze", "rules"),
        checkpoint_generation=7,
    )
    updates: dict[str, float] = {}
    if soft is not None:
        updates["soft_deadline"] = soft
    if hard is not None:
        updates["hard_deadline"] = hard
    return item.model_copy(update=updates) if updates else item


async def _wait_for_marker(path: Path, timeout: float = 5.0) -> None:
    deadline = asyncio.get_running_loop().time() + timeout
    while not path.exists():
        if asyncio.get_running_loop().time() >= deadline:
            raise AssertionError("worker marker was not created")
        await asyncio.sleep(0.01)


async def _assert_direct_children_gone(pids: set[int], timeout: float = 5.0) -> None:
    deadline = asyncio.get_running_loop().time() + timeout
    while True:
        alive = {child.pid for child in multiprocessing.active_children() if child.pid is not None}
        if not (pids & alive):
            return
        if asyncio.get_running_loop().time() >= deadline:
            raise AssertionError(f"direct worker processes survived: {sorted(pids & alive)}")
        await asyncio.sleep(0.02)


def test_committed_profile_coefficients_are_derived_and_fingerprint_is_closed() -> None:
    profile = DEFAULT_MEASURED_DEADLINE_PROFILE_V1
    baseline = json.loads(
        (Path(__file__).parents[2] / "benchmarks" / "baselines" / "detection.json").read_text(
            encoding="utf-8"
        )
    )
    byte_rate = max(
        item.p95_seconds / item.magnitude
        for item in profile.observations
        if item.dimension is DeadlineBenchmarkDimensionV1.INPUT_BYTES
    )
    complexity_rate = max(
        item.p95_seconds / item.magnitude
        for item in profile.observations
        if item.dimension is DeadlineBenchmarkDimensionV1.COMPLEXITY
    )
    assert profile.bytes_seconds_per_byte == byte_rate
    assert profile.complexity_seconds_per_unit == complexity_rate
    assert profile.benchmark_result_sha256 == baseline["result_sha256"]
    observations = {item.observation_id: item for item in profile.observations}
    modern = baseline["scenarios"]["modern_parse"]
    assert observations["modern-parse.p95"].magnitude == modern["source_bytes"]
    assert observations["modern-parse.p95"].p95_seconds == pytest.approx(
        modern["timings_ms"]["p95"] / 1000.0
    )
    scaling = baseline["scenarios"]["detector_scaling"]
    for size in (160, 320, 640, 1280):
        observation = observations[f"taint-work-{size}.p95"]
        assert observation.magnitude == scaling["expected_taint_work_by_size"][str(size)]
        assert observation.p95_seconds == pytest.approx(
            scaling["detector_timings_ms"]["taint"][str(size)]["p95"] / 1000.0
        )
        assert observation.source_scenario_sha256 == scaling["source_sha256_by_size"][str(size)]

    payload = profile.model_dump(mode="python", round_trip=True)
    payload["bytes_seconds_per_byte"] *= 2
    with pytest.raises(ValidationError, match="coefficient_not_measured"):
        MeasuredDeadlineProfileV1.model_validate(payload)

    payload = profile.model_dump(mode="python", round_trip=True)
    payload["fingerprint"] = "0" * 64
    with pytest.raises(ValidationError, match="fingerprint_mismatch"):
        MeasuredDeadlineProfileV1.model_validate(payload)

    payload = profile.model_dump(mode="python", round_trip=True)
    payload["profile_revision"] = "INVALID REVISION"
    with pytest.raises(ValidationError):
        MeasuredDeadlineProfileV1.model_validate(payload)


def test_deadline_formula_clamps_cost_classes_and_caller_hard_cap() -> None:
    profile = DEFAULT_MEASURED_DEADLINE_PROFILE_V1
    deadlines = derive_asset_stage_deadlines(
        profile,
        input_bytes=1_048_576,
        complexity_estimate=10_241,
    )
    expected_soft = max(
        profile.soft_min_seconds,
        min(
            profile.base_seconds
            + 1_048_576 * profile.bytes_seconds_per_byte
            + 10_241 * profile.complexity_seconds_per_unit,
            profile.soft_max_seconds,
        ),
    )
    assert deadlines.soft_deadline == expected_soft
    assert deadlines.hard_deadline == min(
        expected_soft * profile.hard_multiplier,
        profile.profile_hard_max_seconds,
    )
    assert deadlines.cost_class is AssetStageCostClassV2.NORMAL

    tiny = derive_asset_stage_deadlines(profile, input_bytes=0, complexity_estimate=0)
    assert tiny.soft_deadline == profile.soft_min_seconds
    assert tiny.cost_class is AssetStageCostClassV2.TINY

    capped = derive_asset_stage_deadlines(
        profile,
        input_bytes=2**30,
        complexity_estimate=10**7,
        caller_hard_max_seconds=1.0,
    )
    assert capped.soft_deadline == 1.0
    assert capped.hard_deadline == 1.0
    assert capped.cost_class is AssetStageCostClassV2.EXTREME
    with pytest.raises(ValueError, match="below_profile_minimum"):
        derive_asset_stage_deadlines(
            profile,
            input_bytes=1,
            complexity_estimate=1,
            caller_hard_max_seconds=0.01,
        )


@pytest.mark.asyncio
async def test_one_of_one_hundred_timeouts_preserves_siblings_and_queue() -> None:
    timed_out_index = 17
    terminal_order: list[int] = []
    soft_events: list[int] = []

    async def terminal_callback(outcome: Any) -> None:
        terminal_order.append(int(outcome.item.asset_ref.removeprefix("asset-"), 16))

    def soft_callback(item: Any) -> None:
        soft_events.append(int(item.asset_ref.removeprefix("asset-"), 16))

    work = [
        (
            _item(index, soft=0.02, hard=0.2),
            (index, 0.35 if index == timed_out_index else 0.0),
        )
        for index in range(100)
    ]
    outcomes = await run_isolated_asset_stage_work(
        _sleep_and_return,
        work,
        max_concurrency=8,
        supervisor_startup_timeout=2.0,
        on_soft_deadline=soft_callback,
        on_terminal=terminal_callback,
        _supervisor_factory=_thread_supervisor_factory,
    )

    assert len(outcomes) == 100
    assert [outcome.result for outcome in outcomes if outcome.result is not None] == [
        index for index in range(100) if index != timed_out_index
    ]
    assert sum(
        outcome.terminal_kind is AssetStageTerminalKindV2.COMPLETED for outcome in outcomes
    ) == 99
    timeout = outcomes[timed_out_index]
    assert timeout.terminal_kind is AssetStageTerminalKindV2.HARD_TIMEOUT
    assert timeout.failure_kind is AssetStageFailureKindV2.HARD_TIMEOUT
    assert timeout.checkpoint.retryable is False
    assert timeout.checkpoint.completed_passes == ()
    assert timeout.checkpoint.pending_passes == timeout.item.required_passes
    assert timeout.checkpoint.retry_count == 0
    assert timed_out_index in soft_events
    assert terminal_order[-1] == timed_out_index
    assert sorted(terminal_order) == list(range(100))
    await asyncio.sleep(0.2)


@pytest.mark.asyncio
async def test_real_hard_timeout_kills_only_affected_supervisor(tmp_path: Path) -> None:
    slow_marker = tmp_path / "slow.pid"
    fast_marker = tmp_path / "fast.pid"
    outcomes = await run_isolated_asset_stage_work(
        _pid_task,
        [
            (_item(1, soft=0.2, hard=1.5), (str(slow_marker), 10.0, 1)),
            (_item(2, soft=2.0, hard=5.0), (str(fast_marker), 0.0, 2)),
        ],
        max_concurrency=2,
        supervisor_startup_timeout=10.0,
    )

    assert outcomes[0].terminal_kind is AssetStageTerminalKindV2.HARD_TIMEOUT
    assert outcomes[0].checkpoint.retry_count == 0
    assert outcomes[1].terminal_kind is AssetStageTerminalKindV2.COMPLETED
    assert outcomes[1].result is not None and outcomes[1].result[0] == 2
    slow_pid = int(slow_marker.read_text(encoding="ascii"))
    fast_pid = int(fast_marker.read_text(encoding="ascii"))
    assert slow_pid != fast_pid
    await _assert_direct_children_gone({slow_pid, fast_pid})


@pytest.mark.asyncio
async def test_broken_worker_retries_once_in_fresh_supervisor(tmp_path: Path) -> None:
    marker = tmp_path / "crashed.pid"
    outcome = (
        await run_isolated_asset_stage_work(
            _crash_once,
            [(_item(3, soft=2.0, hard=5.0), (str(marker), 3))],
            max_concurrency=1,
            supervisor_startup_timeout=10.0,
        )
    )[0]

    assert outcome.terminal_kind is AssetStageTerminalKindV2.COMPLETED
    assert outcome.result is not None and outcome.result[0] == 3
    assert outcome.checkpoint.retry_count == 1
    crashed_pid = int(marker.read_text(encoding="ascii"))
    assert outcome.result[1] != crashed_pid
    await _assert_direct_children_gone({crashed_pid, outcome.result[1]})


@pytest.mark.asyncio
async def test_remote_task_exception_is_not_retried_or_exposed(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    secret = "SYNTHETIC-DO-NOT-LEAK-7f1e"
    counter = tmp_path / "calls.txt"
    outcome = (
        await run_isolated_asset_stage_work(
            _raise_remote_os_error,
            [(_item(4, soft=2.0, hard=5.0), (str(counter), secret))],
            max_concurrency=1,
            supervisor_startup_timeout=10.0,
        )
    )[0]

    assert outcome.terminal_kind is AssetStageTerminalKindV2.TASK_FAILED
    assert outcome.failure_kind is AssetStageFailureKindV2.TASK_EXCEPTION
    assert outcome.checkpoint.retry_count == 0
    assert counter.read_text(encoding="ascii") == "1"
    serialized = outcome.checkpoint.model_dump_json()
    captured = capsys.readouterr()
    assert secret not in repr(outcome)
    assert secret not in serialized
    assert secret not in captured.out
    assert secret not in captured.err


@pytest.mark.asyncio
async def test_real_worker_stdout_and_stderr_are_discarded(
    capfd: pytest.CaptureFixture[str],
) -> None:
    marker = "SYNTHETIC-WORKER-STREAM-MARKER-91ad"
    outcome = (
        await run_isolated_asset_stage_work(
            _print_both_streams,
            [(_item(6, soft=2.0, hard=5.0), (marker, 6))],
            max_concurrency=1,
            supervisor_startup_timeout=10.0,
        )
    )[0]

    captured = capfd.readouterr()
    assert outcome.terminal_kind is AssetStageTerminalKindV2.COMPLETED
    assert outcome.result is not None and outcome.result[0] == 6
    assert marker not in captured.out
    assert marker not in captured.err
    await _assert_direct_children_gone({outcome.result[1]})


@pytest.mark.asyncio
async def test_caller_cancellation_cleans_direct_worker(tmp_path: Path) -> None:
    marker = tmp_path / "cancelled.pid"
    scheduled = asyncio.create_task(
        run_isolated_asset_stage_work(
            _pid_task,
            [(_item(5, soft=5.0, hard=10.0), (str(marker), 10.0, 5))],
            max_concurrency=1,
            supervisor_startup_timeout=10.0,
        )
    )
    await _wait_for_marker(marker)
    worker_pid = int(marker.read_text(encoding="ascii"))
    scheduled.cancel()
    with pytest.raises(asyncio.CancelledError):
        await scheduled
    await _assert_direct_children_gone({worker_pid})
