"""Pilot bookkeeping and private logs, with no real CLI or network execution."""

import copy
import hashlib
import io
import json
import subprocess
from pathlib import Path

import pytest

from scripts import benchmark_real_corpus as pilot


@pytest.fixture
def corpus(tmp_path, monkeypatch):
    root = tmp_path / "corpus"
    root.mkdir()
    source = root / "input.js"
    source.write_bytes(b'fetch("/PRIVATE_SOURCE_CANARY");')
    manifest = root / "manifest.json"
    manifest.write_text(json.dumps({
        "provenance": {"private_url": "https://PRIVATE_SOURCE_CANARY.invalid/"},
        "files": [{"path": "input.js", "sha256": hashlib.sha256(source.read_bytes()).hexdigest(),
                   "bytes": source.stat().st_size, "private_extra": "source-provenance"}],
    }), encoding="utf-8")
    config = tmp_path / "config.json"
    config.write_text(json.dumps({"performance": {}, "auth": {"headers": {"X-Test": "PRIVATE_CONFIG_CANARY"}}}), encoding="utf-8")
    monkeypatch.setattr(pilot, "_identity", lambda paths, config: {
        "candidate_sha256": "a" * 64, "runtime_sha256": "b" * 64,
        "inputs": [{"sha256": pilot._file_digest(path), "bytes": path.stat().st_size} for path in paths],
        "effective_policy_sha256": pilot._digest(config),
    })
    return manifest, config, tmp_path / "results", source


def _observation():
    return {
        "elapsed_cli_wall_ns": 1000,
        "terminal": dict.fromkeys(("collection", "analysis", "publication", "output"), "completed"),
        "native_analysis_complete": True, "counts": dict.fromkeys(pilot._COUNTS, 0),
        "semantic_parity": "NOT_ESTABLISHED", "peak_sampled_tree_bytes": 2048,
        "memory_sampling_status": "PASS", "observer_cleanup_confirmed": True,
        "runner_code_count": 0, "receipt_valid": False,
        "parent_phases": {name: {"count": 1, "wall_ns": value, "cpu_ns": value,
                                  "completed": 1, "failed": 0, "cancelled": 0}
                          for name, value in (("parse", 800), ("ir", 400), ("report", 100))},
        "worker_phases": {}, "worker_timing_missing": 0,
    }


def _completed():
    return {"state": "completed", "exit_code": 0, "censored": False, "reason": None,
            "descendant_cleanup": "UNVERIFIED",
            "private_log": {"drain_complete": True, "retained_bytes": 0, "truncated": False}}


def test_plan_configs_and_environment_are_frozen_before_all_three_children(corpus, monkeypatch):
    manifest, config, output, _source = corpus
    calls = []

    def run(argv, *, environment, timeout, log_path):
        plan = json.loads((output / "plan.json").read_bytes())
        assert len(plan["attempts"]) == 3 and plan["deadline_seconds"] == 120
        assert all((output / "private" / f"attempt-{index:03d}" / "config.json").is_file()
                   for index in range(1, 4))
        attempt = log_path.parent
        effective = json.loads((attempt / "config.json").read_bytes())
        assert Path(effective["cache_dir"]).parent == attempt
        assert Path(effective["temp_dir"]) == attempt / "temp"
        assert environment["TEMP"] == environment["TMP"] == environment["TMPDIR"] == str(attempt / "temp")
        assert timeout <= 120 and argv[argv.index("--telemetry") + 1] == "diagnostic"
        assert argv[argv.index("--memory-observer") + 1] == "isolated"
        calls.append(argv)
        return _completed()

    monkeypatch.setattr(pilot, "_run_attempt", run)
    monkeypatch.setattr(pilot, "_observation", lambda _path: _observation())
    result = pilot.run_pilot(manifest, config_file=config, output_dir=output)
    assert len(calls) == 3 and result["three_runs_complete"]
    assert result["aggregate"]["median_cli_wall_ns"] == 1000
    assert [item["phase"] for item in result["hotspot_candidates"]] == ["parse", "ir"]
    assert result["semantic_parity"] == "NOT_ESTABLISHED" and not result["quality_claim"]
    for path in output.glob("*.json"):
        assert "PRIVATE_" not in path.read_text() and str(manifest) not in path.read_text()


@pytest.mark.parametrize("state", ["timeout", "failed", "cancelled"])
def test_first_uncertain_failure_retains_all_planned_rows_without_replacement(corpus, monkeypatch, state):
    manifest, config, output, _source = corpus
    calls = []

    def fail(*_args, **_kwargs):
        calls.append(1)
        return {**_completed(), "state": state, "exit_code": None,
                "censored": state in {"timeout", "cancelled"}, "reason": "deadline_exceeded"}

    monkeypatch.setattr(pilot, "_run_attempt", fail)
    monkeypatch.setattr(pilot, "_observation", lambda _path: None)
    result = pilot.run_pilot(manifest, config_file=config, output_dir=output)
    assert len(calls) == 1
    assert [row["state"] for row in result["attempts"]] == [state, "not_started", "not_started"]
    assert result["aggregate"] is None and result["hotspot_candidates"] == []
    assert not result["three_runs_complete"]
    assert len(list(output.glob("attempt-*.json"))) == 3


def test_candidate_drift_after_first_run_aborts_and_invalidates_observation(corpus, monkeypatch):
    manifest, config, output, _source = corpus
    original = pilot._identity
    changed, calls = [False], []

    def identity(paths, policy):
        result = original(paths, policy)
        if changed[0]:
            result["candidate_sha256"] = "c" * 64
        return result

    def run(*_args, **_kwargs):
        calls.append(1)
        changed[0] = True
        return _completed()

    monkeypatch.setattr(pilot, "_identity", identity)
    monkeypatch.setattr(pilot, "_run_attempt", run)
    monkeypatch.setattr(pilot, "_observation", lambda _path: _observation())
    result = pilot.run_pilot(manifest, config_file=config, output_dir=output)
    assert len(calls) == 1 and result["attempts"][0]["identity_matches"] is False
    assert result["aggregate"] is None and len(result["attempts"]) == 3


def test_partial_native_output_is_not_a_complete_pilot_even_with_exit_zero(corpus, monkeypatch):
    manifest, config, output, _source = corpus
    monkeypatch.setattr(pilot, "_run_attempt", lambda *_args, **_kwargs: _completed())
    observed = _observation()
    observed["native_analysis_complete"] = False
    observed["terminal"]["analysis"] = "partial"
    monkeypatch.setattr(pilot, "_observation", lambda _path: copy.deepcopy(observed))
    result = pilot.run_pilot(manifest, config_file=config, output_dir=output)
    assert len(result["attempts"]) == 3 and all(row["state"] == "completed" for row in result["attempts"])
    assert not result["three_runs_complete"] and result["aggregate"] is None


def test_subprocess_timeout_owns_only_exact_child_and_retains_bounded_private_log(tmp_path, monkeypatch):
    class Process:
        stdout = io.BytesIO(b"PRIVATE_CANARY" * 10000)
        killed = False

        def wait(self, timeout):
            if not self.killed:
                raise subprocess.TimeoutExpired("private-command", timeout)
            return -9

        def poll(self):
            return -9 if self.killed else None

        def kill(self):
            self.killed = True

    process = Process()
    monkeypatch.setattr(pilot.subprocess, "Popen", lambda *_args, **_kwargs: process)
    log = tmp_path / "child.log"
    result = pilot._run_attempt(["private-command"], environment={}, timeout=0.01, log_path=log)
    assert process.killed and result["state"] == "timeout" and result["censored"]
    assert result["descendant_cleanup"] == "UNVERIFIED"
    assert log.stat().st_size == pilot._MAX_LOG_BYTES and result["private_log"]["truncated"]
    assert "PRIVATE_CANARY" not in json.dumps(result) and "private-command" not in json.dumps(result)


@pytest.mark.parametrize("fault", ["hash", "path", "budget"])
def test_invalid_frozen_input_or_budget_never_creates_output_or_launches(corpus, monkeypatch, fault):
    manifest, config, output, source = corpus
    monkeypatch.setattr(pilot, "_run_attempt", lambda *_args, **_kwargs: pytest.fail("launched"))
    options = {}
    if fault == "hash":
        source.write_bytes(b"changed")
    elif fault == "path":
        data = json.loads(manifest.read_bytes())
        data["files"][0]["path"] = "../config.json"
        manifest.write_text(json.dumps(data))
    else:
        options["total_seconds"] = 601
    with pytest.raises(ValueError):
        pilot.run_pilot(manifest, config_file=config, output_dir=output, **options)
    assert not output.exists()


def test_observation_publishes_only_fixed_labels_and_numeric_diagnostics(tmp_path):
    benchmark = tmp_path / "benchmark"
    benchmark.mkdir()
    observed = _observation()
    pilot._save(benchmark / "benchmark.json", {
        "schema": "LocalCliBenchmarkObservation/v3", "scope": {"telemetry": "diagnostic", "memory_observer": "isolated"},
        "elapsed_cli_wall_ns": 123,
        "native_output": {"status": "present", "analysis_complete": False, "counts": observed["counts"],
                          "private_field": "PRIVATE_SOURCE_CANARY"},
        "assessment": {"comparison_sampling": {"status": "FAIL"}},
        "comparison_memory": {"peak_process_tree_rss_bytes": 1234},
        "observer_cleanup": {"complete": True}, "runner_codes": [],
    })
    pilot._save(benchmark / "cli-receipt.json", {
        "schema": "RunPerformanceReceipt/v1", "terminal": observed["terminal"],
        "phases": {**observed["parent_phases"], "PRIVATE_SOURCE_CANARY": {"wall_ns": 1}},
        "worker_execution_observations": {"missing": 0, "phases": {}},
        "valid": False, "raw_config": "PRIVATE_CONFIG_CANARY",
    })
    result = pilot._observation(tmp_path)
    assert result["elapsed_cli_wall_ns"] == 123 and result["peak_sampled_tree_bytes"] == 1234
    assert result["memory_sampling_status"] == "FAIL" and not result["native_analysis_complete"]
    assert "PRIVATE_" not in json.dumps(result)


def test_cli_validation_error_does_not_publish_local_paths(tmp_path, capsys):
    result = pilot.main([
        "--corpus-manifest", str(tmp_path / "PRIVATE_SOURCE_CANARY.json"),
        "--config", str(tmp_path / "config.json"), "--output-dir", str(tmp_path / "out"),
    ])
    captured = capsys.readouterr()
    assert result == 2 and captured.err.strip() == "real_corpus_pilot_rejected"
    assert captured.out == "" and not (tmp_path / "out").exists()
