"""Bounded contracts for the real local-CLI benchmark entry point."""

from __future__ import annotations

import hashlib
import json
import subprocess
import sys
from pathlib import Path

import pytest

from bundleInspector.core.performance_cli import performance_receipt_options
from bundleInspector.core.performance_metrics import PerformanceCollector
from scripts import benchmark_pipeline as benchmark


class _Sampler:
    def __init__(self, collector, *args, **kwargs):
        self.collector = collector

    def start(self):
        return self

    def stop(self):
        return {"sample_count": 0, "complete": False, "stopped": True}


@pytest.fixture(autouse=True)
def prepared_observer_double(monkeypatch):
    # Unit cases exercise runner outcomes, not native preparation. The fresh
    # subprocess cases below use the real isolated helper and native backend.
    class Prepared:
        def attach(self, collector):
            return benchmark.ProcessTreeSampler(collector)

        def close(self):
            return {"complete": True, "observer_process_stopped": True}

    monkeypatch.setattr(benchmark, "_prepare_memory_observer", Prepared)


@pytest.fixture
def local_inputs(tmp_path):
    source = tmp_path / "PRIVATE_BENCHMARK_INPUT.js"
    source.write_text("const PRIVATE_BENCHMARK_SOURCE = 1;", encoding="utf-8")
    config = tmp_path / "config.json"
    config.write_text(
        json.dumps({
            "cache_dir": str(tmp_path / "cache"),
            "temp_dir": str(tmp_path / "temp"),
            "parser": {"resolve_sourcemaps": True},
        }),
        encoding="utf-8",
    )
    return source, config


@pytest.fixture
def fake_sampler(monkeypatch):
    monkeypatch.setattr(benchmark, "ProcessTreeSampler", _Sampler)


def _option(arguments, name):
    return arguments[arguments.index(name) + 1]


def _saved(output_dir):
    return json.loads((output_dir / "benchmark.json").read_text(encoding="utf-8"))


def test_invalid_inputs_are_rejected_before_output_creation(tmp_path, local_inputs, monkeypatch):
    source, config = local_inputs
    monkeypatch.setattr(benchmark, "_invoke_cli", lambda _args: pytest.fail("CLI must not run"))
    cases = [
        ([], config, "summary", "benchmark_no_inputs"),
        ([tmp_path / "absent.js"], config, "summary", "benchmark_input_not_local"),
        ([source], tmp_path / "absent.json", "summary", "benchmark_config_missing"),
        ([source], config, "unknown", "benchmark_invalid_telemetry"),
    ]
    for index, (paths, config_file, telemetry, code) in enumerate(cases):
        output_dir = tmp_path / f"rejected-{index}"
        with pytest.raises(ValueError, match=f"^{code}$"):
            benchmark.run_local_cli_benchmark(
                paths, config_file=config_file, output_dir=output_dir, telemetry=telemetry
            )
        assert not output_dir.exists()


def test_existing_output_directory_is_not_overwritten(tmp_path, local_inputs, monkeypatch):
    source, config = local_inputs
    output_dir = tmp_path / "existing"
    output_dir.mkdir()
    sentinel = output_dir / "benchmark.json"
    sentinel.write_bytes(b"existing-user-artifact")
    monkeypatch.setattr(benchmark, "_invoke_cli", lambda _args: pytest.fail("CLI must not run"))
    with pytest.raises(ValueError, match="^benchmark_output_exists$"):
        benchmark.run_local_cli_benchmark([source], config_file=config, output_dir=output_dir)
    assert sentinel.read_bytes() == b"existing-user-artifact"
    assert list(output_dir.iterdir()) == [sentinel]


def test_missing_receipt_does_not_infer_native_terminals(
    tmp_path, local_inputs, monkeypatch, fake_sampler
):
    source, config = local_inputs
    output_dir = tmp_path / "missing-receipt"
    monkeypatch.setattr(benchmark, "_invoke_cli", lambda _args: object())
    result = benchmark.run_local_cli_benchmark([source], config_file=config, output_dir=output_dir)
    assert result["schema"] == "LocalCliBenchmarkObservation/v3"
    assert result["cli"] == {"state": "returned", "exit_code": 0}
    assert result["cli_receipt"]["status"] == "missing"
    assert result["cli_receipt"]["terminal"] is None
    assert result["cli_receipt"]["valid"] is None
    assert result["cli_receipt"]["sha256"] is None
    assert result["assessment"]["sampling"]["status"] == "UNOBSERVED"
    assert result["assessment"]["overhead"]["status"] == "NOT_MEASURED"
    assert _saved(output_dir) == result


def test_invalid_receipt_does_not_copy_raw_data_into_benchmark(
    tmp_path, local_inputs, monkeypatch, fake_sampler
):
    source, config = local_inputs
    output_dir = tmp_path / "invalid-receipt"
    private = "PRIVATE_RECEIPT_RAW_CANARY_6791"

    def invoke(arguments):
        Path(_option(arguments, "--performance-receipt")).write_text(
            "not-json:" + private + str(source), encoding="utf-8"
        )

    monkeypatch.setattr(benchmark, "_invoke_cli", invoke)
    result = benchmark.run_local_cli_benchmark([source], config_file=config, output_dir=output_dir)
    assert result["cli_receipt"]["status"] == "invalid"
    assert result["cli_receipt"]["terminal"] is None
    assert result["cli_receipt"]["valid"] is None
    stored = (output_dir / "benchmark.json").read_text(encoding="utf-8")
    assert private not in stored and str(source) not in stored
    assert _saved(output_dir) == result


def test_receipt_projection_preserves_native_axes_and_cleans_temporary_report(
    tmp_path, local_inputs, monkeypatch, fake_sampler
):
    source, config = local_inputs
    output_dir = tmp_path / "projected-receipt"
    collector = PerformanceCollector()
    collector.terminal("analysis", "completed")
    collector.terminal("output", "failed")
    receipt = collector.finish()
    receipt["private_extra"] = "PRIVATE_UNSELECTED_RECEIPT_FIELD"
    wire = json.dumps(receipt).encode("utf-8")
    observed_arguments = []

    def invoke(arguments):
        observed_arguments.extend(arguments)
        Path(_option(arguments, "--performance-receipt")).write_bytes(wire)
        Path(_option(arguments, "--output")).write_text("PRIVATE_NATIVE_REPORT", encoding="utf-8")

    monkeypatch.setattr(benchmark, "_invoke_cli", invoke)
    result = benchmark.run_local_cli_benchmark(
        [source], config_file=config, output_dir=output_dir, telemetry="diagnostic"
    )
    assert _option(observed_arguments, "--config") == str(config)
    assert _option(observed_arguments, "--performance-telemetry") == "diagnostic"
    assert str(source) in observed_arguments
    assert not Path(_option(observed_arguments, "--output")).exists()
    projected = result["cli_receipt"]
    assert projected["status"] == "present"
    assert projected["terminal"] == receipt["terminal"]
    assert projected["valid"] is receipt["valid"]
    assert projected["sha256"] == hashlib.sha256(wire).hexdigest()
    assert projected["terminal"]["analysis"] == "completed"
    assert projected["terminal"]["output"] == "failed"
    stored = (output_dir / "benchmark.json").read_text(encoding="utf-8")
    assert "PRIVATE_" not in stored and str(source) not in stored and str(config) not in stored


@pytest.mark.parametrize("exit_code", [0, 2])
def test_native_system_exit_code_is_recorded_unchanged(
    tmp_path, local_inputs, monkeypatch, fake_sampler, exit_code
):
    source, config = local_inputs
    output_dir = tmp_path / "system-exit"

    def invoke(_arguments):
        raise SystemExit(exit_code)

    monkeypatch.setattr(benchmark, "_invoke_cli", invoke)
    result = benchmark.run_local_cli_benchmark([source], config_file=config, output_dir=output_dir)
    assert result["cli"] == {"state": "system_exit", "exit_code": exit_code}
    assert result["cli_receipt"]["terminal"] is None
    assert _saved(output_dir) == result


@pytest.mark.parametrize("failure_stage", ["constructor", "start", "stop"])
def test_sampler_failure_never_replaces_original_native_exception(
    tmp_path, local_inputs, monkeypatch, failure_stage
):
    source, config = local_inputs
    output_dir = tmp_path / "native-failure"
    native_error = RuntimeError("PRIVATE_NATIVE_EXCEPTION_CANARY")
    calls = []

    class FailingSampler(_Sampler):
        def __init__(self, *args, **kwargs):
            if failure_stage == "constructor":
                raise RuntimeError("PRIVATE_SAMPLER_CONSTRUCTOR")
            super().__init__(*args, **kwargs)

        def start(self):
            if failure_stage == "start":
                raise KeyboardInterrupt("PRIVATE_SAMPLER_START")
            return super().start()

        def stop(self):
            if failure_stage == "stop":
                raise KeyboardInterrupt("PRIVATE_SAMPLER_STOP")
            return super().stop()

    @performance_receipt_options
    def native_command():
        calls.append("native")
        raise native_error

    def invoke(arguments):
        native_command(performance_receipt=Path(_option(arguments, "--performance-receipt")))

    monkeypatch.setattr(benchmark, "ProcessTreeSampler", FailingSampler)
    monkeypatch.setattr(benchmark, "_invoke_cli", invoke)
    with pytest.raises(RuntimeError) as caught:
        benchmark.run_local_cli_benchmark([source], config_file=config, output_dir=output_dir)
    assert caught.value is native_error
    assert calls == ["native"]
    saved = _saved(output_dir)
    assert saved["cli"] == {"state": "failed", "exit_code": None}
    assert saved["runner_codes"]
    assert "PRIVATE_" not in json.dumps(saved)


@pytest.mark.parametrize("native_failure", [False, True])
def test_assessment_failure_preserves_native_outcome_and_marks_invalid(
    tmp_path, local_inputs, monkeypatch, native_failure,
):
    source, config = local_inputs
    output_dir = tmp_path / "assessment-fault"
    native_error = RuntimeError("PRIVATE_NATIVE_CANARY")

    def invoke(_arguments):
        if native_failure:
            raise native_error

    def fail_assessment(*_args):
        raise KeyboardInterrupt("PRIVATE_ASSESSMENT_CANARY")

    monkeypatch.setattr(benchmark, "_invoke_cli", invoke)
    monkeypatch.setattr(benchmark, "_sampling_assessment", fail_assessment)
    if native_failure:
        with pytest.raises(RuntimeError) as caught:
            benchmark.run_local_cli_benchmark([source], config_file=config, output_dir=output_dir)
        assert caught.value is native_error
    else:
        result = benchmark.run_local_cli_benchmark(
            [source], config_file=config, output_dir=output_dir,
        )
        assert result["cli"] == {"state": "returned", "exit_code": 0}
    saved = _saved(output_dir)
    assert saved["assessment"]["sampling"]["status"] == "INVALID"
    assert saved["assessment"]["overhead"]["status"] == "NOT_MEASURED"
    assert "sampling_assessment_failed" in saved["runner_codes"]
    assert "PRIVATE_" not in json.dumps(saved)


@pytest.mark.parametrize("missing_sourcemap", [False, True], ids=["complete", "partial"])
def test_fresh_real_cli_memory_is_bound_to_receipt_lifetime(tmp_path, local_inputs, missing_sourcemap):
    source, config = local_inputs
    if missing_sourcemap:
        source.write_text(
            "const PRIVATE_BENCHMARK_SOURCE = 1;\n//# sourceMappingURL=missing-local-fixture.map\n",
            encoding="utf-8",
        )
    output_dir = tmp_path / "fresh-benchmark"
    process = subprocess.run(
        [
            sys.executable, "-m", "scripts.benchmark_pipeline", "--config", str(config),
            "--output-dir", str(output_dir), "--telemetry", "summary", str(source),
        ],
        cwd=Path(__file__).resolve().parents[2],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        check=False,
        timeout=120,
    )
    assert process.returncode == 0
    result = _saved(output_dir)
    assert result["schema"] == "LocalCliBenchmarkObservation/v3"
    assert result["cli"]["exit_code"] == 0
    assert type(result["elapsed_cli_wall_ns"]) is int and result["elapsed_cli_wall_ns"] >= 0
    assert result["cli_receipt"]["status"] == "present"
    assert result["cli_receipt"]["terminal"]["analysis"] == (
        "partial" if missing_sourcemap else "completed"
    )
    assert result["cli_receipt"]["terminal"]["output"] == "completed"
    # Native analysis success does not certify a complete performance receipt.
    assert result["cli_receipt"]["valid"] is False
    receipt_bytes = (output_dir / "cli-receipt.json").read_bytes()
    receipt = json.loads(receipt_bytes)
    assert result["cli_receipt"]["sha256"] == hashlib.sha256(receipt_bytes).hexdigest()
    assert result["cli_receipt"]["terminal"] == receipt["terminal"]
    pass_work = receipt["work"]["pass"]
    for row in pass_work.values():
        assert type(row["count"]) is int and row["count"] >= 0
        assert type(row["bytes"]) is int and row["bytes"] >= 0
    assert pass_work["admitted"]["count"] > 0
    assert pass_work["admitted"]["bytes"] > 0
    terminals = ("completed", "partial", "failed", "cancelled", "not_started")
    for field in ("count", "bytes"):
        assert pass_work["admitted"][field] == sum(pass_work[status][field] for status in terminals)
    sampler = result["memory"]["sampler"]
    measurement = result["memory"]["measurement"]
    assert sampler["sample_count"] >= 1 and sampler["stopped"] is True
    assert type(sampler["complete"]) is bool
    assert "root_unobserved" not in sampler["incomplete_codes"]
    assert measurement["sample_count"] >= 1
    assert measurement["peak_process_tree_rss_bytes"] > 0
    assert receipt["memory"]["sample_count"] >= 1
    assert receipt["memory"] == measurement
    assert receipt["started_monotonic_ns"] <= measurement["first_sample_ns"]
    assert measurement["last_sample_ns"] <= receipt["ended_monotonic_ns"]
    assert "memory_unobserved" not in receipt["invalid_reasons"]
    assert "memory_cap_unobserved" in receipt["invalid_reasons"]
    assert receipt["memory"]["cap_bytes"] is None
    assert sampler["thread_stopped"] is True
    assert sampler["execution"] == "isolated_process"
    assert sampler["observer_process_excluded"] is True
    assert sampler["receiver_thread_stopped"] is True
    assert result["observer_cleanup"]["complete"] is True
    assert result["observer_cleanup"]["observer_process_stopped"] is True
    assert result["scope"]["observer_process_in_memory_tree"] is False
    assert result["native_output"]["status"] == "present"
    assert result["native_output"]["analysis_complete"] is (not missing_sourcemap)
    assert result["native_output"]["semantic_parity"] == "NOT_ESTABLISHED"
    assert result["comparison_memory"]["sample_count"] == measurement["sample_count"]
    assert result["comparison_memory"]["peak_process_tree_rss_bytes"] == measurement["peak_process_tree_rss_bytes"]
    assert result["scope"]["memory_window"] == "cli_receipt_lifetime"
    assert result["scope"]["cli_import_in_memory_window"] is False
    assert result["assessment"]["sampling"] == benchmark._sampling_assessment(sampler, measurement)
    assert result["assessment"]["sampling"]["status"] == (
        "PASS" if sampler["complete"] and measurement["complete"] else "FAIL"
    )
    assert result["assessment"]["overhead"]["status"] == "NOT_MEASURED"
    assert result["scope"]["overhead_gate_measured"] is False
    assert {path.name for path in output_dir.iterdir()} == {"benchmark.json", "cli-receipt.json"}
    for artifact in ("benchmark.json", "cli-receipt.json"):
        payload = (output_dir / artifact).read_text(encoding="utf-8")
        assert "PRIVATE_BENCHMARK_SOURCE" not in payload and str(source) not in payload
    receipt = json.loads((output_dir / "cli-receipt.json").read_text(encoding="utf-8"))
    assert type(receipt["checkpoint_generation"]) is int
    assert receipt["checkpoint_generation"] > 0
    assert receipt["phases"]["checkpoint"]["completed"] == receipt["checkpoint_generation"]
    assert "checkpoint_unobserved" not in receipt["invalid_reasons"]
    counters = {row["scope"]: row["values"] for row in receipt["counter_observations"]}
    cache = counters["public_static_analysis.cache"]
    assert cache["misses"] > 0 and cache["hits"] > 0
    assert cache["reuses"] == cache["hits"]
    assert counters["public_static_analysis.ast_nodes"]["work"] > 0
    # Only these producer subtotals are observed; whole-pipeline coverage is still incomplete.
    assert receipt["cache"]["entries"] == counters["public_static_analysis.context_inventory"]["entries"] == 1
    assert receipt["cache"]["evictions"] is None
    assert receipt["budget"]["checks"] is None
    assert receipt["budget"]["rejections"] is None
    assert "counter_unobserved" in receipt["invalid_reasons"]


@pytest.mark.parametrize("missing_sourcemap", [False, True])
def test_fresh_off_run_has_same_memory_observer_without_application_receipt(
    tmp_path, local_inputs, missing_sourcemap,
):
    source, config = local_inputs
    if missing_sourcemap:
        source.write_text("const PRIVATE_OFF = 1;\n//# sourceMappingURL=missing.map\n", encoding="utf-8")
    output_dir = tmp_path / "off-benchmark"
    process = subprocess.run(
        [sys.executable, "-m", "scripts.benchmark_pipeline", "--config", str(config),
         "--output-dir", str(output_dir), "--telemetry", "off", str(source)],
        cwd=Path(__file__).resolve().parents[2], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        check=False, timeout=120,
    )
    assert process.returncode == 0
    result = _saved(output_dir)
    assert result["schema"] == "LocalCliBenchmarkObservation/v3"
    assert result["cli_receipt"] == {
        "status": "disabled", "sha256": None, "terminal": None,
        "valid": None, "invalid_reasons": [],
    }
    assert not (output_dir / "cli-receipt.json").exists()
    assert result["memory"]["measurement"] is None
    assert result["comparison_memory"]["sample_count"] > 0
    assert result["memory"]["sampler"]["execution"] == "isolated_process"
    assert result["memory"]["sampler"]["sample_count"] == result["comparison_memory"]["sample_count"]
    assert result["scope"]["receipt_enabled"] is False
    assert result["scope"]["comparison_memory_window"] == "cli_command_observer_lifetime"
    assert result["scope"]["full_process_lifetime_measured"] is False
    assert result["observer_cleanup"]["complete"] is True
    assert result["native_output"]["analysis_complete"] is (not missing_sourcemap)
    assert result["assessment"]["sampling"]["status"] == "UNOBSERVED"
    assert result["assessment"]["comparison_sampling"]["status"] in {"PASS", "FAIL"}
    assert result["assessment"]["overhead"]["status"] == "NOT_MEASURED"
    assert result["runner_codes"] == []
    assert "PRIVATE_" not in json.dumps(result)


@pytest.mark.parametrize("stage", ["prepare", "close"])
@pytest.mark.parametrize("native_fails", [False, True])
def test_isolated_lifecycle_fault_preserves_native_outcome(
    tmp_path, local_inputs, monkeypatch, stage, native_fails,
):
    source, config = local_inputs
    output = tmp_path / "lifecycle-fault"
    native_error = RuntimeError("PRIVATE_NATIVE_FAILURE")

    class Prepared:
        def __init__(self):
            if stage == "prepare":
                raise RuntimeError("PRIVATE_PREPARATION")

        def close(self):
            raise RuntimeError("PRIVATE_CLOSE")

    def invoke(_args):
        if native_fails:
            raise native_error

    monkeypatch.setattr(benchmark, "_prepare_memory_observer", Prepared)
    monkeypatch.setattr(benchmark, "_invoke_cli", invoke)
    if native_fails:
        with pytest.raises(RuntimeError) as caught:
            benchmark.run_local_cli_benchmark([source], config_file=config, output_dir=output)
        assert caught.value is native_error
    else:
        result = benchmark.run_local_cli_benchmark([source], config_file=config, output_dir=output)
        assert result["cli"]["exit_code"] == 0
    saved = _saved(output)
    assert ("memory_observer_prepare_failed" if stage == "prepare" else "memory_observer_cleanup_failed") in saved["runner_codes"]
    assert "PRIVATE_" not in json.dumps(saved)


@pytest.mark.parametrize("case", ["missing", "malformed", "inconsistent", "partial", "complete", "oversized"])
def test_native_output_projection_is_bounded_and_does_not_copy_report_fields(tmp_path, monkeypatch, case):
    output = tmp_path / "report.json"
    payload = {
        "completeness": {"status": "complete", "issues": [], "is_complete": True},
        **{key: [] for key in ("assets", "findings", "correlations", "clusters", "errors", "warnings")},
        "private_extra": "PRIVATE_REPORT_SECRET",
    }
    if case == "partial":
        payload["completeness"] = {"status": "partial", "issues": [{"detail": "PRIVATE_ISSUE"}], "is_complete": False}
    elif case == "inconsistent":
        payload["completeness"]["is_complete"] = False
    if case != "missing":
        output.write_text("PRIVATE_NOT_JSON" if case == "malformed" else json.dumps(payload), encoding="utf-8")
    if case == "oversized":
        monkeypatch.setattr(benchmark, "_MAX_RECEIPT_BYTES", 10)
    result = benchmark._native_output_observation(output)
    assert "PRIVATE_" not in json.dumps(result)
    assert result["status"] == (
        "present" if case in {"complete", "partial"} else "invalid" if case in {"malformed", "inconsistent"} else case
    )
    assert result["analysis_complete"] is (case == "complete" if case in {"partial", "complete"} else None)
    assert result["semantic_parity"] == "NOT_ESTABLISHED"
