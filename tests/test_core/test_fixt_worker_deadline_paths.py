"""FIX-T: executors hand each work item the deadline the parent enforces (R2-03, D1/D8)."""

from __future__ import annotations

import multiprocessing
import time
from pathlib import Path

import pytest

from bundleInspector.config import Config
from bundleInspector.core.analysis_deadline import current_deadline, effective_work_timeout
from bundleInspector.core.asset_executor import (
    SlotPolicy,
    WorkerDeadlineExceeded,
    run_configured_asset_slots,
    run_isolated_slots,
)
from bundleInspector.core.execution_policy import resolve_execution_plan
from bundleInspector.core.orchestrator import _asset_work_timeout, _run_bounded_process_batches


def _noop_initializer(*_args: object) -> None:
    return None


def _report_deadline(payload: object) -> tuple[object, float | None, int | None, int]:
    """Cooperative task: report the deadline it runs under and the child's current instant."""
    deadline = current_deadline()
    now = time.monotonic_ns()
    return payload, (deadline.timeout_s if deadline else None), (deadline.hard_ns if deadline else None), now


def _sleep_forever(payload: object) -> object:
    """Non-cooperative task: ignores the deadline, so only the parent's stop can end it."""
    time.sleep(60)
    return payload


def _wait_for_soft_instant(payload: object) -> tuple[object, bool, int, int, int]:
    """Cooperative task: polls the soft instant and returns as soon as it has passed, with the
    instant of its return and the soft and stop instants of its deadline."""
    from bundleInspector.core.analysis_deadline import soft_deadline_passed

    deadline = current_deadline()
    assert deadline is not None
    started = time.monotonic()
    passed = False
    while not passed and time.monotonic() - started < 30:
        passed = soft_deadline_passed()
        if not passed:
            time.sleep(0.01)
    return payload, passed, time.monotonic_ns(), deadline.soft_ns, deadline.hard_ns


@pytest.mark.asyncio
async def test_legacy_pool_child_sees_the_parents_window_per_payload() -> None:
    windows = {"a": 7.5, "b": 12.25}
    started = time.monotonic_ns()
    results = await _run_bounded_process_batches(
        _report_deadline,
        ["a", "b"],
        workers=1,
        timeout=3.0,
        initializer=_noop_initializer,
        initargs=(),
        timeout_for=lambda payload: windows[payload],
    )
    for payload, (echo, seconds, hard_ns, child_now) in zip(["a", "b"], results, strict=True):
        assert echo == payload
        assert seconds == windows[payload]
        # The stop instant is the parent's submission instant + the window, so the child sees a
        # remainder no longer than the window (spawn and import already used part of it).
        assert hard_ns is not None and hard_ns - child_now <= int(windows[payload] * 1e9)
        assert hard_ns >= started + int(windows[payload] * 1e9)


@pytest.mark.asyncio
async def test_legacy_pool_cooperative_task_returns_before_the_stop() -> None:
    begin = time.monotonic_ns()
    results = await _run_bounded_process_batches(
        _wait_for_soft_instant,
        ["x"],
        workers=1,
        timeout=8.0,
        initializer=_noop_initializer,
        initargs=(),
    )
    finished = time.monotonic_ns()
    [(payload, passed, returned, soft, stop)] = results
    assert (payload, passed) == ("x", True)
    # The window starts when the worker begins the item, so starting the process is not part of it.
    # Soft instant = 5 s into the window (75 % of 8 s, reserve clamped to 3 s).
    assert stop - soft == 3_000_000_000
    assert begin + 8_000_000_000 <= stop
    # Both the task and the pool that waited for it were done before the stop.
    assert soft <= returned < stop
    assert finished < stop


@pytest.mark.asyncio
async def test_legacy_pool_still_stops_a_non_cooperative_task_at_its_own_window() -> None:
    before = {child.pid for child in multiprocessing.active_children()}
    begin = time.monotonic()
    results = await _run_bounded_process_batches(
        _sleep_forever,
        ["slow"],
        workers=1,
        timeout=30.0,
        initializer=_noop_initializer,
        initargs=(),
        timeout_for=lambda _payload: 1.5,
    )
    assert time.monotonic() - begin < 15
    assert isinstance(results[0], TimeoutError)
    assert "1.500s" in str(results[0])
    assert {
        child.pid for child in multiprocessing.active_children() if child.pid not in before
    } == set()


def _policy(**overrides: object) -> SlotPolicy:
    values: dict[str, object] = {"workers": 1, "startup_timeout": 30, "work_timeout": 10.0}
    values.update(overrides)
    return SlotPolicy(**values)  # type: ignore[arg-type]


@pytest.mark.asyncio
async def test_isolated_slot_child_deadline_matches_the_parents_running_window() -> None:
    outcomes = await run_isolated_slots(
        _report_deadline,
        ["first", "second"],
        policy=_policy(),
        initializer=_noop_initializer,
        initargs=(),
        work_timeout_for=lambda index: 4.0 if index == 0 else 9.0,
    )
    assert [outcome.error for outcome in outcomes] == [None, None]
    (first, first_seconds, first_hard, first_now), (second, second_seconds, _hard, _now) = (
        outcome.value for outcome in outcomes
    )
    assert (first, second) == ("first", "second")
    assert (first_seconds, second_seconds) == (4.0, 9.0)
    assert first_hard is not None and 0 < first_hard - first_now <= int(4.0 * 1e9)


@pytest.mark.asyncio
async def test_isolated_slot_stops_a_non_cooperative_task_at_its_per_call_window() -> None:
    begin = time.monotonic()
    outcomes = await run_isolated_slots(
        _sleep_forever,
        ["slow"],
        policy=_policy(work_timeout=30.0),
        initializer=_noop_initializer,
        initargs=(),
        work_timeout_for=lambda _index: 1.0,
    )
    assert time.monotonic() - begin < 20
    assert isinstance(outcomes[0].error, WorkerDeadlineExceeded)
    assert outcomes[0].state == "timed_out"


@pytest.mark.asyncio
async def test_isolated_slots_reject_an_invalid_per_input_window() -> None:
    with pytest.raises(ValueError, match="work_timeout_must_be_finite_positive"):
        await run_isolated_slots(
            _report_deadline,
            ["x"],
            policy=_policy(),
            initializer=_noop_initializer,
            initargs=(),
            work_timeout_for=lambda _index: float("nan"),
        )


@pytest.mark.asyncio
async def test_configured_slots_derive_windows_from_work_bytes(tmp_path: Path) -> None:
    config = Config.model_validate({
        "cache_dir": str(tmp_path / "cache"),
        "parser": {"analysis_worker_timeout": 20.0, "analysis_worker_timeout_per_mib": 30.0},
    })
    sizes = {"small": 1024, "large": 3 * 1024 * 1024}
    values = await run_configured_asset_slots(
        _report_deadline,
        ["small", "large"],
        config=config,
        initializer=_noop_initializer,
        initargs=(),
        work_bytes=lambda payload: sizes[payload],
    )
    assert [value[1] for value in values] == [
        pytest.approx(20.0 + 30.0 * 1024 / 1_048_576),
        80.0,  # 20 + 90 = 110 is capped at 4 x 20
    ]


def test_asset_work_timeout_uses_the_content_size() -> None:
    config = Config()
    assert _asset_work_timeout(config, b"") == 150.0
    assert _asset_work_timeout(config, b"x" * 643_042) == pytest.approx(
        effective_work_timeout(150.0, 600.0, 643_042)
    )
    assert _asset_work_timeout(config, None) == 150.0
    flat = Config.model_validate({"parser": {"analysis_worker_timeout_per_mib": 0}})
    assert _asset_work_timeout(flat, b"x" * 10_000_000) == 150.0


def test_size_allowance_option_is_sparse_and_validated() -> None:
    default = Config()
    assert default.parser.analysis_worker_timeout_per_mib == 600.0
    assert "analysis_worker_timeout_per_mib" not in default.to_dict()["parser"]
    changed = Config.model_validate({"parser": {"analysis_worker_timeout_per_mib": 15}})
    assert changed.to_dict()["parser"]["analysis_worker_timeout_per_mib"] == 15.0
    for invalid in (-1, 601, float("nan"), float("inf")):
        with pytest.raises(ValueError):
            Config.model_validate({"parser": {"analysis_worker_timeout_per_mib": invalid}})


def test_release_evidence_accepts_the_optional_parser_key() -> None:
    from bundleInspector.validation import release_evidence

    assert "analysis_worker_timeout_per_mib" in release_evidence._OPTIONAL_RESOLVED_KEYS["parser"]


def test_execution_plan_reports_the_size_allowance_only_where_a_window_applies() -> None:
    config = Config()
    assert resolve_execution_plan(config, remote=True).per_asset_timeout_per_mib == 600.0
    assert resolve_execution_plan(config).per_asset_timeout_per_mib is None
    flat = Config.model_validate({"parser": {"analysis_worker_timeout_per_mib": 0}})
    assert resolve_execution_plan(flat, remote=True).per_asset_timeout_per_mib is None
    isolated = Config.model_validate({"performance": {"execution": "isolated"}})
    assert resolve_execution_plan(isolated).per_asset_timeout_per_mib == 600.0
