"""Bounded offline off/on diagnostics, never a reference G-O1 approval.

Each predeclared attempt uses a fresh CLI process and fresh application cache.
Two warmups per mode and up to three measured pairs are retained, including
failures. No successful-run replacement or post-result sample selection occurs.
This command deliberately cannot launch the unfrozen 30-pair reference matrix.
"""

from __future__ import annotations

import argparse
import hashlib
import importlib.metadata
import json
import math
import platform
import random
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path

_ROOT = Path(__file__).resolve().parents[1]
_MAX_ARTIFACT_BYTES = 16 * 1024 * 1024


def _digest(value):
    encoded = json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()
    return hashlib.sha256(encoded).hexdigest()


def _file_digest(path):
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def _identity(paths, config):
    sources = sorted([*(_ROOT / "src").rglob("*.py"), *(_ROOT / "scripts").glob("*.py")])
    dependencies = sorted(
        (distribution.metadata.get("Name", ""), distribution.version)
        for distribution in importlib.metadata.distributions()
    )
    # Path strings and configuration values never leave this function.
    return {
        "candidate_sha256": _digest([
            (path.relative_to(_ROOT).as_posix(), _file_digest(path)) for path in sources
        ]),
        "runtime_sha256": _digest([sys.version, sys.platform, platform.machine(), dependencies]),
        "inputs": [{"sha256": _file_digest(path), "bytes": path.stat().st_size} for path in paths],
        "effective_policy_sha256": _digest({
            key: value for key, value in config.items() if key not in {"cache_dir", "temp_dir"}
        }),
    }


def make_plan(*, pairs, seed, on_mode="summary"):
    if type(pairs) is not int or not 1 <= pairs <= 3 or type(seed) is not int:
        raise ValueError("diagnostic_plan_invalid")
    if on_mode not in {"summary", "diagnostic"}:
        raise ValueError("diagnostic_mode_invalid")
    rng = random.Random(seed)
    attempts = []
    for phase, count in (("warmup", 2), ("measured", pairs)):
        for pair in range(count):
            modes = ["off", on_mode]
            if rng.getrandbits(1):
                modes.reverse()
            for mode in modes:
                attempts.append({"phase": phase, "pair": pair, "telemetry": mode})
    return {
        "schema": "LocalObservabilityPlan/v1", "seed": seed, "pairs": pairs,
        "on_mode": on_mode, "warmups_per_mode": 2, "attempts": attempts,
        "profile": "fresh_process_fresh_application_cache_not_cold_os_cache",
        "time_metric": "elapsed_cli_wall_ns_excludes_python_bootstrap_and_observer_preparation",
        "memory_metric": "cli_command_window_sampled_tree_excludes_observer_process",
        "reference_gate_eligible": False,
    }


def _usable(row):
    record = row.get("record")
    if row.get("state") != "completed" or row.get("identity_matches") is not True or type(record) is not dict:
        return False
    try:
        return (
            record["schema"] == "LocalCliBenchmarkObservation/v3"
            and record["scope"]["telemetry"] == row["telemetry"]
            and record["scope"]["memory_observer"] == "isolated"
            and record["scope"]["comparison_memory_window"] == "cli_command_observer_lifetime"
            and type(record["cli"]["exit_code"]) is int and record["cli"]["exit_code"] == 0
            and type(record["elapsed_cli_wall_ns"]) is int and record["elapsed_cli_wall_ns"] > 0
            and record["native_output"]["status"] == "present"
            and record["native_output"]["analysis_complete"] is True
            and record["observer_cleanup"]["complete"] is True
            and record["assessment"]["comparison_sampling"]["status"] == "PASS"
            and type(record["comparison_memory"]["peak_process_tree_rss_bytes"]) is int
            and record["comparison_memory"]["peak_process_tree_rss_bytes"] > 0
            and record["runner_codes"] == []
            and record["cli_receipt"]["status"] == ("disabled" if row["telemetry"] == "off" else "present")
        )
    except (KeyError, TypeError):
        return False


def summarize(plan, rows):
    reasons = [
        "insufficient_reference_pairs", "reference_environment_unapproved",
        "full_process_window_unobserved", "semantic_parity_not_established",
    ]
    expected = plan["attempts"]
    aligned = len(rows) == len(expected) and all(
        all(row.get(key) == attempt[key] for key in ("phase", "pair", "telemetry"))
        for row, attempt in zip(rows, expected, strict=False)
    )
    eligible = aligned and all(_usable(row) for row in rows)
    if not eligible:
        reasons.append("invalid_or_missing_attempts")
    pair_values = []
    if eligible:
        for pair in range(plan["pairs"]):
            selected = {
                row["telemetry"]: row["record"] for row in rows
                if row["phase"] == "measured" and row["pair"] == pair
            }
            off, on = selected["off"], selected[plan["on_mode"]]
            if off["native_output"]["counts"] != on["native_output"]["counts"]:
                eligible = False
                reasons.append("output_counts_differ")
            pair_values.append({
                "off_wall_ns": off["elapsed_cli_wall_ns"], "on_wall_ns": on["elapsed_cli_wall_ns"],
                "time_ratio": on["elapsed_cli_wall_ns"] / off["elapsed_cli_wall_ns"],
                "memory_ratio": on["comparison_memory"]["peak_process_tree_rss_bytes"]
                / off["comparison_memory"]["peak_process_tree_rss_bytes"],
            })
    descriptive = None
    if eligible:
        off_times = [pair["off_wall_ns"] for pair in pair_values]
        on_times = [pair["on_wall_ns"] for pair in pair_values]
        cvs = {
            mode: statistics.pstdev(values) / statistics.mean(values) if len(values) >= 2 else None
            for mode, values in (("off", off_times), ("on", on_times))
        }
        if any(value is not None and value > 0.25 for value in cvs.values()):
            reasons.append("invalid_environment_cv")
        descriptive = {
            "scope": "local_diagnostic_only", "pairs": pair_values,
            "median_time_increase_percent": (statistics.median(p["time_ratio"] for p in pair_values) - 1) * 100,
            "median_memory_increase_percent": (statistics.median(p["memory_ratio"] for p in pair_values) - 1) * 100,
            "off_p95_wall_ns": sorted(off_times)[math.ceil(len(off_times) * 0.95) - 1],
            "on_p95_wall_ns": sorted(on_times)[math.ceil(len(on_times) * 0.95) - 1],
            "cv": cvs, "cv_observed": len(pair_values) >= 2,
        }
    return {
        "schema": "LocalObservabilityDiagnostic/v1", "plan": plan, "attempts": rows,
        "descriptive": descriptive,
        "overhead_gate": {"status": "NOT_ESTABLISHED", "reasons": sorted(set(reasons))},
        "thresholds": {"median_time_increase_percent": 3, "median_memory_increase_percent": 5},
        "success_selection_or_replacement": False,
    }


def _save(path, value):
    with path.open("x", encoding="utf-8") as stream:
        json.dump(value, stream, indent=2, ensure_ascii=True, allow_nan=False)
        stream.write("\n")


def _load_record(path):
    try:
        with path.open("rb") as stream:
            raw = stream.read(_MAX_ARTIFACT_BYTES + 1)
        if len(raw) <= _MAX_ARTIFACT_BYTES:
            value = json.loads(raw)
            if type(value) is dict:
                return value
    except (OSError, ValueError):
        pass
    return None


def _identity_matches(paths, config, expected):
    try:
        return _identity(paths, config) == expected
    except (OSError, ValueError):
        return False


def run_diagnostic(paths, *, config_file, output_dir, pairs=1, seed=261011, deadline=30, total_seconds=120):
    plan = make_plan(pairs=pairs, seed=seed)
    if not (type(deadline) is int and 1 <= deadline <= 120
            and type(total_seconds) is int and 1 <= total_seconds <= 900):
        raise ValueError("diagnostic_budget_invalid")
    paths = tuple(Path(path).resolve(strict=True) for path in paths)
    if not paths or len(paths) > 32 or any(not path.is_file() for path in paths):
        raise ValueError("diagnostic_local_files_required")
    if sum(path.stat().st_size for path in paths) > 32 * 1024 * 1024:
        raise ValueError("diagnostic_input_budget_exceeded")
    config = json.loads(Path(config_file).read_text(encoding="utf-8"))
    if type(config) is not dict:
        raise ValueError("diagnostic_config_invalid")
    identity = _identity(paths, config)
    plan.update(identity=identity, deadline_seconds=deadline, total_seconds=total_seconds)
    output = Path(output_dir).resolve()
    output.mkdir(parents=True, exist_ok=False)
    _save(output / "plan.json", plan)  # Frozen before any child is launched.
    rows, aborted, deferred_error = [], False, None
    began = time.monotonic()
    for index, attempt in enumerate(plan["attempts"]):
        row = {**attempt, "state": "not_started", "identity_matches": None, "record": None}
        rows.append(row)
        remaining = total_seconds - (time.monotonic() - began)
        if aborted or remaining <= 0:
            row["reason"] = "prior_failure_or_budget_exhausted"
            continue
        if not _identity_matches(paths, config, identity):
            row.update(state="invalid", identity_matches=False, reason="identity_changed")
            aborted = True
            continue
        attempt_dir = output / f"attempt-{index:03d}"
        # Config/cache/temp are disposable and unique. Existing user cache,
        # config and baseline artifacts are never modified or reclassified.
        try:
            with tempfile.TemporaryDirectory(prefix="bi-offon-") as scratch:
                scratch_path = Path(scratch)
                effective = {**config, "cache_dir": str(scratch_path / "cache"), "temp_dir": str(scratch_path / "temp")}
                scratch_config = scratch_path / "config.json"
                _save(scratch_config, effective)
                process = subprocess.run(
                    [sys.executable, "-m", "scripts.benchmark_pipeline", "--config", str(scratch_config),
                     "--output-dir", str(attempt_dir), "--telemetry", attempt["telemetry"],
                     "--memory-observer", "isolated", "--", *(str(path) for path in paths)],
                    cwd=_ROOT, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                    timeout=min(deadline, remaining), check=False,
                    creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
                )
                row["state"] = "completed" if process.returncode == 0 else "failed"
                row["exit_code"] = process.returncode
        except subprocess.TimeoutExpired:
            row.update(state="timeout", reason="deadline_exceeded", descendant_cleanup="UNVERIFIED")
            aborted = True  # Do not launch more work after uncertain cleanup.
        except (OSError, ValueError):
            row.update(state="failed", reason="diagnostic_execution_failed")
            aborted = True
        except BaseException as error:
            row.update(
                state="cancelled" if isinstance(error, (KeyboardInterrupt, SystemExit)) else "failed",
                reason="diagnostic_interrupted", descendant_cleanup="UNVERIFIED",
            )
            aborted, deferred_error = True, error
        row["record"] = _load_record(attempt_dir / "benchmark.json")
        row["identity_matches"] = _identity_matches(paths, config, identity)
        if not row["identity_matches"]:
            aborted = True
        _save(output / f"attempt-{index:03d}.json", row)
    result = summarize(plan, rows)
    _save(output / "summary.json", result)
    if deferred_error is not None:
        raise deferred_error
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("paths", nargs="+", type=Path)
    parser.add_argument("--config", required=True, type=Path)
    parser.add_argument("--output-dir", required=True, type=Path)
    parser.add_argument("--pairs", type=int, choices=(1, 2, 3), default=1)
    parser.add_argument("--seed", type=int, default=261011)
    parser.add_argument("--deadline", type=int, default=30)
    parser.add_argument("--total-seconds", type=int, required=True)
    options = parser.parse_args()
    run_diagnostic(
        options.paths, config_file=options.config, output_dir=options.output_dir,
        pairs=options.pairs, seed=options.seed, deadline=options.deadline, total_seconds=options.total_seconds,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
