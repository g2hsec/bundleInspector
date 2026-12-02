"""Three frozen local diagnostic runs; no network, vendor tool or quality claim.

Every planned attempt remains in the ledger. Timeout cleanup owns only the exact
child process, so uncertain descendant cleanup stops the rest of the pilot.
"""

from __future__ import annotations

import argparse
import copy
import json
import os
import re
import statistics
import subprocess
import sys
import threading
import time
from pathlib import Path

from scripts.benchmark_observability import _digest, _file_digest, _identity

_ROOT = Path(__file__).resolve().parents[1]
_MAX_DOCUMENT = 16 * 1024 * 1024
_MAX_FILES = 64
_MAX_CORPUS_BYTES = 64 * 1024 * 1024
_MAX_LOG_BYTES = 64 * 1024
_STAGES = ("init", "collect", "normalize", "parse", "ir", "ast_serialize", "rules",
           "annotate", "map", "correlate", "classify", "report", "output")
_COUNTS = ("assets", "findings", "correlations", "clusters", "errors", "warnings")
_TERMINALS = {"not_started", "completed", "partial", "failed", "cancelled"}


def _read_json(path, maximum=_MAX_DOCUMENT):
    with Path(path).open("rb") as stream:
        data = stream.read(maximum + 1)
    if len(data) > maximum:
        raise ValueError("pilot_document_too_large")
    value = json.loads(data)
    if type(value) is not dict:
        raise ValueError("pilot_document_invalid")
    return value


def _save(path, value):
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(descriptor, "w", encoding="utf-8", newline="\n") as stream:
        json.dump(value, stream, sort_keys=True, indent=2, ensure_ascii=True, allow_nan=False)
        stream.write("\n")


def _corpus(manifest_path, corpus_root=None):
    manifest_path = Path(manifest_path).resolve(strict=True)
    root = manifest_path.parent if corpus_root is None else Path(corpus_root).resolve(strict=True)
    manifest = _read_json(manifest_path)
    files = manifest.get("files")
    if type(files) is not list or not 1 <= len(files) <= _MAX_FILES:
        raise ValueError("pilot_corpus_file_count_invalid")
    paths, total = [], 0
    for row in files:
        if type(row) is not dict or not {"path", "sha256", "bytes"} <= row.keys():
            raise ValueError("pilot_corpus_file_invalid")
        name, digest, size = row["path"], row["sha256"], row["bytes"]
        if (type(name) is not str or not name or "\\" in name or ":" in name
                or any(part in ("", ".", "..") for part in name.split("/"))
                or type(digest) is not str or not re.fullmatch(r"[0-9a-f]{64}", digest)
                or type(size) is not int or not 0 <= size <= _MAX_CORPUS_BYTES):
            raise ValueError("pilot_corpus_file_invalid")
        source = root / name
        path = source.resolve(strict=True)
        if (source.is_symlink() or not path.is_relative_to(root) or not path.is_file()
                or path in paths or path.stat().st_size != size or _file_digest(path) != digest):
            raise ValueError("pilot_corpus_identity_mismatch")
        paths.append(path)
        total += size
        if total > _MAX_CORPUS_BYTES:
            raise ValueError("pilot_corpus_byte_limit")
    return tuple(paths), _file_digest(manifest_path)


def _environment(temp):
    environment = dict(os.environ)
    for name in tuple(environment):
        if name.upper().startswith("BUNDLEINSPECTOR_") or name.upper() in {"PYTHONHOME", "PYTHONPATH"}:
            environment.pop(name)
    environment.update(
        PYTHONPATH=os.pathsep.join((str(_ROOT / "src"), str(_ROOT))), PYTHONDONTWRITEBYTECODE="1",
        TEMP=str(temp), TMP=str(temp), TMPDIR=str(temp),
    )
    return environment


def _run_attempt(argv, *, environment, timeout, log_path):
    """Drain but retain at most 64 KiB; never publish child output or errors."""
    log_state = {"retained_bytes": 0, "truncated": False, "drain_complete": False}
    process = None
    reader = None

    def drain(stream):
        try:
            descriptor = os.open(log_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(descriptor, "wb") as log:
                while block := stream.read(8192):
                    retained = block[:max(0, _MAX_LOG_BYTES - log_state["retained_bytes"])]
                    log.write(retained)
                    log_state["retained_bytes"] += len(retained)
                    log_state["truncated"] |= len(retained) != len(block)
            log_state["drain_complete"] = True
        except (OSError, ValueError):
            pass

    result = {"state": "failed", "exit_code": None, "censored": False,
              "reason": "pilot_execution_failed", "descendant_cleanup": "UNVERIFIED"}
    try:
        process = subprocess.Popen(
            argv, cwd=_ROOT, env=environment, stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        reader = threading.Thread(target=drain, args=(process.stdout,), daemon=True)
        reader.start()
        result["exit_code"] = process.wait(timeout=timeout)
        result.update(state="completed" if result["exit_code"] == 0 else "failed",
                      reason=None if result["exit_code"] == 0 else "child_exit_nonzero")
    except subprocess.TimeoutExpired:
        result.update(state="timeout", censored=True, reason="deadline_exceeded")
    except (OSError, ValueError):
        pass
    except KeyboardInterrupt:
        result.update(state="cancelled", censored=True, reason="pilot_interrupted")
    finally:
        if process is not None and process.poll() is None:
            try:
                process.kill()  # Exact Popen-owned child only; never a scanned PID.
                process.wait(timeout=2)
            except (OSError, subprocess.TimeoutExpired):
                result["reason"] = "direct_child_cleanup_unconfirmed"
        if reader is not None:
            reader.join(timeout=1)
        if process is not None and log_state["drain_complete"]:
            process.stdout.close()
        result["private_log"] = dict(log_state)
    return result


def _number(value):
    return value if type(value) is int and 0 <= value <= 2**63 - 1 else None


def _phase_rows(value):
    if type(value) is not dict:
        return {}
    result = {}
    for name in _STAGES:
        row = value.get(name)
        if type(row) is dict and all(_number(row.get(key)) is not None for key in
                                     ("count", "wall_ns", "completed", "failed", "cancelled")):
            result[name] = {key: row[key] for key in ("count", "wall_ns", "completed", "failed", "cancelled")}
            result[name]["cpu_ns"] = _number(row.get("cpu_ns"))
    return result


def _observation(attempt_dir):
    try:
        record = _read_json(attempt_dir / "benchmark" / "benchmark.json")
        receipt = _read_json(attempt_dir / "benchmark" / "cli-receipt.json")
        if (record.get("schema") != "LocalCliBenchmarkObservation/v3"
                or receipt.get("schema") != "RunPerformanceReceipt/v1"
                or record["scope"]["telemetry"] != "diagnostic"
                or record["scope"]["memory_observer"] != "isolated"):
            return None
        terminal = receipt["terminal"]
        if not all(terminal.get(axis) is None or terminal.get(axis) in _TERMINALS
                   for axis in ("collection", "analysis", "publication", "output")):
            return None
        native = record["native_output"]
        counts = native.get("counts")
        counts = ({name: _number(counts.get(name)) for name in _COUNTS} if type(counts) is dict else None)
        sampling = record["assessment"]["comparison_sampling"]["status"]
        if sampling not in {"PASS", "FAIL", "INVALID"}:
            sampling = "INVALID"
        return {
            "elapsed_cli_wall_ns": _number(record.get("elapsed_cli_wall_ns")),
            "terminal": {axis: terminal.get(axis) for axis in ("collection", "analysis", "publication", "output")},
            "native_analysis_complete": native.get("analysis_complete") is True and native.get("status") == "present",
            "counts": counts, "semantic_parity": "NOT_ESTABLISHED",
            "peak_sampled_tree_bytes": _number((record.get("comparison_memory") or {}).get("peak_process_tree_rss_bytes")),
            "memory_sampling_status": sampling,
            "observer_cleanup_confirmed": record["observer_cleanup"].get("complete") is True,
            "runner_code_count": len(record["runner_codes"]),
            "receipt_valid": receipt.get("valid") is True,
            "parent_phases": _phase_rows(receipt.get("phases")),
            "worker_phases": _phase_rows((receipt.get("worker_execution_observations") or {}).get("phases")),
            "worker_timing_missing": _number((receipt.get("worker_execution_observations") or {}).get("missing")),
        }
    except (OSError, ValueError, TypeError, KeyError):
        return None


def _complete(row):
    observed = row.get("observation")
    return (row["state"] == "completed" and row.get("identity_matches") is True
            and observed is not None and observed["native_analysis_complete"]
            and all(value == "completed" for value in observed["terminal"].values())
            and observed["elapsed_cli_wall_ns"] is not None
            and observed["observer_cleanup_confirmed"] and observed["runner_code_count"] == 0
            and row.get("private_log", {}).get("drain_complete") is True)


def summarize(plan, rows):
    complete = len(rows) == 3 and all(_complete(row) for row in rows)
    aggregate, hotspots = None, []
    if complete:
        times = [row["observation"]["elapsed_cli_wall_ns"] for row in rows]
        aggregate = {"median_cli_wall_ns": statistics.median(times),
                     "wall_cv": statistics.pstdev(times) / statistics.mean(times) if all(times) else None,
                     "median_sampled_tree_bytes": None}
        if all(row["observation"]["memory_sampling_status"] == "PASS"
               and row["observation"]["peak_sampled_tree_bytes"] is not None for row in rows):
            aggregate["median_sampled_tree_bytes"] = statistics.median(
                row["observation"]["peak_sampled_tree_bytes"] for row in rows)
        if all(row["observation"]["counts"] == rows[0]["observation"]["counts"] for row in rows):
            for scope in ("parent_phases", "worker_phases"):
                if scope == "worker_phases" and any(row["observation"]["worker_timing_missing"] != 0 for row in rows):
                    continue
                for phase in _STAGES:
                    observed = [row["observation"][scope].get(phase) for row in rows]
                    if all(item and item["count"] > 0 and item["completed"] == item["count"]
                           and item["failed"] == item["cancelled"] == 0 for item in observed):
                        hotspots.append({"scope": scope, "phase": phase,
                                         "median_inclusive_wall_ns": statistics.median(item["wall_ns"] for item in observed)})
            hotspots = sorted(hotspots, key=lambda item: (-item["median_inclusive_wall_ns"], item["scope"], item["phase"]))[:2]
    return {
        "schema": "LocalRealCorpusPilot/v1", "plan_sha256": _digest(plan), "attempts": rows,
        "three_runs_complete": complete, "aggregate": aggregate, "hotspot_candidates": hotspots,
        "hotspot_semantics": "inclusive phase durations may overlap; worker totals are not parent critical-path time",
        "semantic_parity": "NOT_ESTABLISHED", "quality_claim": False, "reference_gate_evaluated": False,
        "success_selection_or_replacement": False,
    }


def run_pilot(manifest_path, *, config_file, output_dir, corpus_root=None,
              execution="legacy", workers=1, deadline=120, total_seconds=600):
    if (execution not in {"legacy", "isolated"} or type(workers) is not int or workers not in {1, 2, 4}
            or (execution == "legacy" and workers != 1)
            or type(deadline) is not int or not 1 <= deadline <= 120
            or type(total_seconds) is not int or not 1 <= total_seconds <= 600):
        raise ValueError("pilot_policy_invalid")
    paths, manifest_digest = _corpus(manifest_path, corpus_root)
    config = _read_json(config_file, 1024 * 1024)
    config = copy.deepcopy(config)
    performance = config.setdefault("performance", {})
    if type(performance) is not dict:
        raise ValueError("pilot_config_invalid")
    performance.update(execution=execution, workers=workers)
    config["resume"] = False
    identity = _identity(paths, config)
    output = Path(output_dir).resolve()
    output.mkdir(parents=True, exist_ok=False)
    private = output / "private"
    private.mkdir(mode=0o700)
    attempts, environments = [], []
    for index in range(3):
        attempt = private / f"attempt-{index + 1:03d}"
        attempt.mkdir(mode=0o700)
        temp = attempt / "temp"
        temp.mkdir(mode=0o700)
        effective = {**config, "cache_dir": str(attempt / "cache"), "temp_dir": str(temp),
                     "job_id": f"real-corpus-pilot-{index + 1:03d}"}
        _save(attempt / "config.json", effective)
        environments.append(_environment(temp))
        attempts.append({"attempt": index + 1, "phase": "diagnostic", "telemetry": "diagnostic",
                         "execution": execution, "workers": workers,
                         "config_sha256": _file_digest(attempt / "config.json"),
                         "environment_sha256": _digest(environments[-1])})
    plan = {"schema": "LocalRealCorpusPilotPlan/v1", "identity": identity,
            "corpus_manifest_sha256": manifest_digest, "attempts": attempts,
            "deadline_seconds": deadline, "total_seconds": total_seconds,
            "profile": "fresh_process_fresh_application_cache_not_cold_os_cache",
            "memory_window": "sampled_cli_command_lifetime_excludes_observer_bootstrap_and_process_exit",
            "semantic_parity": "NOT_ESTABLISHED", "reference_gate_eligible": False}
    _save(output / "plan.json", plan)  # All identities/order/configs exist before the first launch.
    rows, abort, began = [], False, time.monotonic()
    for index, frozen in enumerate(attempts):
        row = {**frozen, "state": "not_started", "censored": False, "identity_matches": None,
               "observation": None}
        rows.append(row)
        attempt = private / f"attempt-{index + 1:03d}"

        def unchanged(attempt=attempt, frozen=frozen, environment=environments[index]):
            try:
                return (_file_digest(manifest_path) == manifest_digest and _identity(paths, config) == identity
                        and _file_digest(attempt / "config.json") == frozen["config_sha256"]
                        and _digest(environment) == frozen["environment_sha256"])
            except (OSError, ValueError):
                return False

        remaining = total_seconds - (time.monotonic() - began)
        if abort or remaining <= 0:
            row["reason"] = "prior_failure_or_budget_exhausted"
        elif not unchanged():
            row.update(state="invalid", identity_matches=False, reason="frozen_identity_changed")
            abort = True
        else:
            argv = [sys.executable, "-B", "-m", "scripts.benchmark_pipeline",
                    "--config", str(attempt / "config.json"), "--output-dir", str(attempt / "benchmark"),
                    "--telemetry", "diagnostic", "--memory-observer", "isolated", "--", *(str(path) for path in paths)]
            row.update(_run_attempt(argv, environment=environments[index], timeout=min(deadline, remaining),
                                    log_path=attempt / "child.log"))
            row["identity_matches"] = unchanged()
            row["observation"] = _observation(attempt)
            if row["state"] != "completed" or not row["identity_matches"]:
                abort = True
            if row.get("private_log", {}).get("drain_complete") is not True:
                abort = True
            if row["observation"] is None or not row["observation"]["observer_cleanup_confirmed"]:
                abort = True
        _save(output / f"attempt-{index + 1:03d}.json", row)
    summary = summarize(plan, rows)
    _save(output / "summary.json", summary)
    return summary


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--corpus-manifest", required=True, type=Path)
    parser.add_argument("--corpus-root", type=Path)
    parser.add_argument("--config", required=True, type=Path)
    parser.add_argument("--output-dir", required=True, type=Path)
    parser.add_argument("--execution", choices=("legacy", "isolated"), default="legacy")
    parser.add_argument("--workers", type=int, choices=(1, 2, 4), default=1)
    parser.add_argument("--deadline", type=int, default=120)
    parser.add_argument("--total-seconds", type=int, default=600)
    args = parser.parse_args(argv)
    try:
        result = run_pilot(args.corpus_manifest, corpus_root=args.corpus_root, config_file=args.config,
                           output_dir=args.output_dir, execution=args.execution, workers=args.workers,
                           deadline=args.deadline, total_seconds=args.total_seconds)
    except (OSError, ValueError, TypeError):
        print("real_corpus_pilot_rejected", file=sys.stderr)
        return 2
    print(json.dumps({"three_runs_complete": result["three_runs_complete"],
                      "aggregate": result["aggregate"], "hotspot_candidates": result["hotspot_candidates"],
                      "quality_claim": False}, sort_keys=True))
    return 0 if result["three_runs_complete"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
