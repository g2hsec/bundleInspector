"""The machine speed that makes benchmark times of two processors comparable."""

from __future__ import annotations

import ast
import sys
from pathlib import Path

import pytest

from scripts import machine_speed


def test_the_workload_is_the_one_of_the_committed_reference() -> None:
    assert machine_speed._workload() == machine_speed.WORKLOAD_SHA256


def test_no_change_of_the_product_can_change_the_workload() -> None:
    tree = ast.parse(Path(machine_speed.__file__).read_text(encoding="utf-8"))
    imported = {
        name.split(".")[0]
        for node in ast.walk(tree) if isinstance(node, (ast.Import, ast.ImportFrom))
        for name in ([alias.name for alias in node.names] if isinstance(node, ast.Import) else [str(node.module)])
    }

    assert imported <= set(sys.stdlib_module_names)


def test_the_speed_is_the_median_after_the_warmups(monkeypatch: pytest.MonkeyPatch) -> None:
    durations = [9.0] * machine_speed.SPEED_WARMUPS + [0.02] * (machine_speed.SPEED_RUNS - 1) + [5.0]
    clock = iter([value for duration in durations for value in (100.0, 100.0 + duration)])
    monkeypatch.setattr(machine_speed, "_workload", lambda: machine_speed.WORKLOAD_SHA256)
    monkeypatch.setattr(machine_speed.time, "perf_counter", lambda: next(clock))

    assert machine_speed.reference_speed_ms() == 20.0


def test_another_workload_is_refused(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(machine_speed, "_workload", lambda: "0" * 64)
    with pytest.raises(RuntimeError, match="not the one the reference used"):
        machine_speed.reference_speed_ms()


def test_the_speed_during_a_benchmark_is_the_mean_of_both_ends() -> None:
    assert machine_speed.mean_speed(20.0, 31.0) == 25.5


def test_slowdown_is_the_ratio_and_never_below_one() -> None:
    assert machine_speed.slowdown(30.0, 20.0) == 1.5
    assert machine_speed.slowdown(10.0, 20.0) == 1.0


@pytest.mark.parametrize("value", [None, True, "20", 0, -1.0, float("nan"), float("inf")])
def test_a_malformed_speed_is_refused(value: object) -> None:
    with pytest.raises(ValueError, match="reference speed is malformed"):
        machine_speed.slowdown(value, 20.0)
    with pytest.raises(ValueError, match="reference speed is malformed"):
        machine_speed.slowdown(20.0, value)
    with pytest.raises(ValueError, match="reference speed is malformed"):
        machine_speed.mean_speed(20.0, value)
