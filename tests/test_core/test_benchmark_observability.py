"""Off/on evidence must not select successes, hide warmup failure or claim G-O1."""

from __future__ import annotations

import copy
import json
import subprocess
from pathlib import Path
from types import SimpleNamespace

import pytest

from scripts import benchmark_observability as diagnostic


def record(mode, *, time_ns=100, peak=100):
    return {
        "schema": "LocalCliBenchmarkObservation/v3",
        "scope": {"telemetry": mode, "memory_observer": "isolated",
                  "comparison_memory_window": "cli_command_observer_lifetime"},
        "cli": {"exit_code": 0}, "elapsed_cli_wall_ns": time_ns,
        "native_output": {"status": "present", "analysis_complete": True, "counts": {"assets": 1}},
        "observer_cleanup": {"complete": True},
        "assessment": {"comparison_sampling": {"status": "PASS"}},
        "comparison_memory": {"peak_process_tree_rss_bytes": peak},
        "runner_codes": [], "cli_receipt": {"status": "disabled" if mode == "off" else "present"},
    }


def rows_for(plan):
    return [
        {**attempt, "state": "completed", "identity_matches": True,
         "record": record(attempt["telemetry"], time_ns=102 if attempt["telemetry"] == "summary" else 100,
                          peak=104 if attempt["telemetry"] == "summary" else 100)}
        for attempt in plan["attempts"]
    ]


def test_plan_freezes_seed_order_pairs_and_two_warmups_per_mode():
    plan = diagnostic.make_plan(pairs=3, seed=11)
    assert diagnostic.make_plan(pairs=3, seed=11) == plan
    assert len(plan["attempts"]) == 10
    for mode in ("off", "summary"):
        assert sum(a["phase"] == "warmup" and a["telemetry"] == mode for a in plan["attempts"]) == 2
    assert plan["reference_gate_eligible"] is False


@pytest.mark.parametrize("pairs", [0, 4, 30, True, None])
def test_unapproved_reference_matrix_cannot_be_launched(pairs):
    with pytest.raises(ValueError):
        diagnostic.make_plan(pairs=pairs, seed=1)


def test_descriptive_paired_ratios_are_not_gate_approval():
    plan = diagnostic.make_plan(pairs=3, seed=11)
    rows = rows_for(plan)
    before = copy.deepcopy(rows)
    result = diagnostic.summarize(plan, rows)
    assert result["descriptive"]["median_time_increase_percent"] == pytest.approx(2)
    assert result["descriptive"]["median_memory_increase_percent"] == pytest.approx(4)
    assert result["descriptive"]["cv"] == {"off": 0, "on": 0}
    assert result["overhead_gate"]["status"] == "NOT_ESTABLISHED"
    assert "semantic_parity_not_established" in result["overhead_gate"]["reasons"]
    assert rows == before


@pytest.mark.parametrize("case", ["timeout", "partial", "sampling", "identity", "cleanup", "wrong_mode", "missing", "reorder"])
def test_any_bad_attempt_invalidates_aggregate_without_success_selection(case):
    plan = diagnostic.make_plan(pairs=3, seed=11)
    rows = rows_for(plan)
    row = rows[0]  # A warmup is not silently discarded just because it is not measured.
    if case == "timeout":
        row["state"] = "timeout"
    elif case == "partial":
        row["record"]["native_output"]["analysis_complete"] = False
    elif case == "sampling":
        row["record"]["assessment"]["comparison_sampling"]["status"] = "FAIL"
    elif case == "identity":
        row["identity_matches"] = False
    elif case == "cleanup":
        row["record"]["observer_cleanup"]["complete"] = False
    elif case == "wrong_mode":
        row["record"]["scope"]["telemetry"] = "OTHER"
    elif case == "missing":
        rows.pop()
    elif case == "reorder":
        rows.reverse()
    result = diagnostic.summarize(plan, rows)
    assert result["descriptive"] is None
    assert "invalid_or_missing_attempts" in result["overhead_gate"]["reasons"]
    assert result["attempts"] == rows


def test_counts_mismatch_is_not_equal_quality_and_single_pair_has_no_cv_claim():
    plan = diagnostic.make_plan(pairs=1, seed=11)
    rows = rows_for(plan)
    result = diagnostic.summarize(plan, rows)
    assert result["descriptive"]["cv"] == {"off": None, "on": None}
    assert result["descriptive"]["cv_observed"] is False
    rows[-1]["record"]["native_output"]["counts"]["assets"] = 2
    result = diagnostic.summarize(plan, rows)
    assert result["descriptive"] is None
    assert "output_counts_differ" in result["overhead_gate"]["reasons"]


def test_high_cv_is_retained_as_invalid_environment():
    plan = diagnostic.make_plan(pairs=3, seed=11)
    rows = rows_for(plan)
    for row in rows:
        if row["phase"] == "measured" and row["pair"] == 2 and row["telemetry"] == "summary":
            row["record"]["elapsed_cli_wall_ns"] = 900
    result = diagnostic.summarize(plan, rows)
    assert "invalid_environment_cv" in result["overhead_gate"]["reasons"]
    assert len(result["descriptive"]["pairs"]) == 3


@pytest.fixture
def runner_inputs(tmp_path, monkeypatch):
    source, config = tmp_path / "PRIVATE_INPUT.js", tmp_path / "PRIVATE_CONFIG.json"
    source.write_text("const PRIVATE_SOURCE=1;", encoding="utf-8")
    config.write_text('{"cache_dir":"PRIVATE_OLD_CACHE","temp_dir":"PRIVATE_OLD_TEMP"}', encoding="utf-8")
    monkeypatch.setattr(diagnostic, "_identity", lambda *_args: {"candidate_sha256": "a" * 64})
    return source, config


def test_runner_freezes_plan_and_isolates_caches_before_every_child(tmp_path, monkeypatch, runner_inputs):
    source, config = runner_inputs
    output = tmp_path / "diagnostic"
    seen = []

    def run(arguments, **kwargs):
        assert (output / "plan.json").is_file()
        assert kwargs["stdout"] == subprocess.DEVNULL and kwargs["stderr"] == subprocess.DEVNULL
        scratch_config = Path(arguments[arguments.index("--config") + 1])
        effective = json.loads(scratch_config.read_text(encoding="utf-8"))
        assert "PRIVATE_OLD" not in json.dumps(effective)
        seen.append(effective["cache_dir"])
        child_output = Path(arguments[arguments.index("--output-dir") + 1])
        child_output.mkdir()
        mode = arguments[arguments.index("--telemetry") + 1]
        (child_output / "benchmark.json").write_text(json.dumps(record(mode)), encoding="utf-8")
        return SimpleNamespace(returncode=0)

    monkeypatch.setattr(diagnostic.subprocess, "run", run)
    result = diagnostic.run_diagnostic([source], config_file=config, output_dir=output)
    assert len(set(seen)) == len(seen) == 6
    assert all(not Path(path).parent.exists() for path in seen)
    assert result["overhead_gate"]["status"] == "NOT_ESTABLISHED"
    assert "PRIVATE_" not in (output / "summary.json").read_text(encoding="utf-8")
    assert "PRIVATE_OLD_CACHE" in config.read_text(encoding="utf-8")
    with pytest.raises(FileExistsError):
        diagnostic.run_diagnostic([source], config_file=config, output_dir=output)


@pytest.mark.parametrize("interrupted", [False, True])
def test_timeout_or_cancel_preserves_attempts_and_does_not_launch_more(
    tmp_path, monkeypatch, runner_inputs, interrupted,
):
    source, config = runner_inputs
    output = tmp_path / "interrupted"
    calls = []
    error = KeyboardInterrupt("PRIVATE_INTERRUPT") if interrupted else subprocess.TimeoutExpired("PRIVATE_ARG", 1)

    def run(*args, **kwargs):
        calls.append(1)
        raise error

    monkeypatch.setattr(diagnostic.subprocess, "run", run)
    if interrupted:
        with pytest.raises(KeyboardInterrupt) as caught:
            diagnostic.run_diagnostic([source], config_file=config, output_dir=output)
        assert caught.value is error
    else:
        diagnostic.run_diagnostic([source], config_file=config, output_dir=output)
    payload = (output / "summary.json").read_text(encoding="utf-8")
    result = json.loads(payload)
    assert calls == [1]
    assert result["attempts"][0]["state"] == ("cancelled" if interrupted else "timeout")
    assert all(row["state"] == "not_started" for row in result["attempts"][1:])
    assert result["descriptive"] is None
    assert "PRIVATE_" not in payload
