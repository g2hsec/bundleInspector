"""Benchmark-only, sampled process-tree memory observation (not a memory limit).

Working sets/RSS can double-count shared pages. OS reads are not atomic; the
reported read windows expose that skew. Polling cannot observe every short-lived
child, and ``alive_at_stop`` means alive at the last observation, not a guarantee
about the instant stop returns. No process names, commands, or environment are
retained or emitted. This helper never terminates an observed process.
"""

from __future__ import annotations

import copy
import hashlib
import json
import os
import tempfile
import time
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from bundleInspector.core.performance_cli import observe_cli_command
from bundleInspector.core.performance_metrics import (
    AXES,
    FIXED_CODES,
    MAX_MEMORY_SAMPLE_GAP_NS,
    MEMORY_SAMPLE_INTERVAL_NS,
    PerformanceCollector,
)
from bundleInspector.core.process_tree_observer import (
    NativeProcessBackend as NativeProcessBackend,
)
from bundleInspector.core.process_tree_observer import (
    ProcessPoint as ProcessPoint,
)
from bundleInspector.core.process_tree_observer import (
    ProcessSnapshot as ProcessSnapshot,
)
from bundleInspector.core.process_tree_observer import (
    ProcessTreeSampler as ProcessTreeSampler,
)
from bundleInspector.core.process_tree_observer import (
    _integer,
)

_MAX_RECEIPT_BYTES = 32 * 1024 * 1024
_TERMINALS = frozenset({"completed", "partial", "failed", "cancelled", "not_started"})


def _benchmark_clock():
    try:
        value = time.perf_counter_ns()
        return value if _integer(value) else None
    except BaseException:
        return None


def _cli_receipt_observation(path):
    """Validate only a bounded, source-free projection, not a full receipt proof."""
    observation = {
        "status": "missing",
        "sha256": None,
        "terminal": None,
        "valid": None,
        "invalid_reasons": [],
    }
    try:
        with path.open("rb") as stream:
            raw = stream.read(_MAX_RECEIPT_BYTES + 1)
    except FileNotFoundError:
        return observation
    except BaseException:
        observation["status"] = "invalid"
        return observation
    if len(raw) > _MAX_RECEIPT_BYTES:
        observation["status"] = "oversized"
        return observation
    observation["sha256"] = hashlib.sha256(raw).hexdigest()
    observation["status"] = "invalid"
    try:
        receipt = json.loads(raw)
        if type(receipt) is not dict or receipt.get("schema") != "RunPerformanceReceipt/v1":
            return observation
        terminal = receipt.get("terminal")
        reasons = receipt.get("invalid_reasons")
        if not (
            type(terminal) is dict
            and terminal.keys() == set(AXES)
            and all(value is None or type(value) is str and value in _TERMINALS for value in terminal.values())
            and type(receipt.get("valid")) is bool
            and type(reasons) is list
            and len(reasons) <= len(FIXED_CODES)
            and all(type(code) is str and code in FIXED_CODES for code in reasons)
        ):
            return observation
        observation.update(
            status="present",
            terminal={axis: terminal[axis] for axis in AXES},
            valid=receipt["valid"],
            invalid_reasons=sorted(set(reasons)),
        )
    except BaseException:
        pass
    return observation


def _invoke_cli(arguments):
    # Import inside the measured interval; retain the existing public Click entry.
    from bundleInspector.cli import main

    main(args=arguments, prog_name="bundleInspector")


def _native_output_observation(path):
    """Read back the rendered JSON without retaining findings/source/config.

    Counts and a completeness marker are not a semantic parity oracle. Keep
    that limitation explicit even when every count matches between two runs.
    """
    result = {
        "status": "missing", "sha256": None, "analysis_complete": None,
        "counts": None, "semantic_parity": "NOT_ESTABLISHED",
    }
    try:
        with path.open("rb") as stream:
            raw = stream.read(_MAX_RECEIPT_BYTES + 1)
        if len(raw) > _MAX_RECEIPT_BYTES:
            result["status"] = "oversized"
            return result
        result["sha256"] = hashlib.sha256(raw).hexdigest()
        result["status"] = "invalid"
        report = json.loads(raw)
        if type(report) is not dict or type(report.get("completeness")) is not dict:
            return result
        completeness = report["completeness"]
        fields = ("assets", "findings", "correlations", "clusters", "errors", "warnings")
        if not (
            completeness.get("status") in ("complete", "partial")
            and type(completeness.get("issues")) is list
            and type(completeness.get("is_complete")) is bool
            and all(type(report.get(field)) is list for field in fields)
        ):
            return result
        complete = completeness["status"] == "complete" and not completeness["issues"]
        if complete != completeness["is_complete"]:
            return result
        result.update(
            status="present", analysis_complete=complete,
            counts={field: len(report[field]) for field in fields},
        )
    except FileNotFoundError:
        pass
    except BaseException:
        result["status"] = "invalid"
    return result


class _ReceiptMemorySampler:
    """Keep sampler failure codes alongside the native receipt lifecycle."""

    def __init__(self, collector, record, *, prepared=None):
        self._record = record
        # This inactive memory-only ledger defines the exact same comparison
        # window for off/on. It is never installed as the application collector.
        try:
            self._comparison = PerformanceCollector()
            sink = _MemoryFanout(self._comparison, collector)
            self._sampler = (
                ProcessTreeSampler(sink, root_pid=os.getpid())
                if prepared is None else prepared.attach(sink)
            )
        except BaseException:
            record["runner_codes"].append("memory_sampler_failed")
            raise

    def start(self):
        try:
            self._sampler.start()
        except BaseException:
            self._record["runner_codes"].append("memory_sampler_failed")
            raise

    def stop(self):
        try:
            self._record["memory"]["sampler"] = self._sampler.stop()
        except BaseException:
            self._record["runner_codes"].append("memory_sampler_stop_failed")
            raise
        finally:
            receipt = self._comparison.finish()
            self._record["comparison_memory"] = receipt["memory"]
            self._record["comparison_window"] = {
                "started_monotonic_ns": receipt["started_monotonic_ns"],
                "ended_monotonic_ns": receipt["ended_monotonic_ns"],
            }


class _MemoryFanout:
    """Publish the same timestamped samples; never copy a final peak/ledger."""

    def __init__(self, comparison, receipt):
        self._collectors = [c for c in (comparison, receipt) if c is not None]

    def _write(self, method, *args, **kwargs):
        failed = False
        for collector in self._collectors:
            try:
                getattr(collector, method)(*args, **kwargs)
            except BaseException:
                failed = True
        if failed:
            raise RuntimeError("memory_collector_write_failed")

    def memory_sample(self, *args, **kwargs):
        self._write("memory_sample", *args, **kwargs)

    def incomplete(self, code):
        self._write("incomplete", code)


def _sampling_assessment(sampler, memory):
    """Assess trusted frozen observations, not G-M0/G-O1 or arbitrary artifacts.

    A successful sampler read alone cannot certify coverage of the receipt's
    lifetime. Slot counts and boundary gaps come from that same receipt. Never
    infer instrumentation overhead from time spent inside snapshot reads.
    """
    def result(status, *reasons):
        return {
            "status": status,
            "reasons": list(reasons),
            "scope": "receipt_window_sampling_only",
        }

    if sampler is None or memory is None:
        return result("UNOBSERVED", "sampling_unobserved")
    if type(sampler) is not dict or type(memory) is not dict:
        return result("INVALID", "inconsistent_sampling_evidence")
    count = memory.get("sample_count")
    if not _integer(count) or not _integer(sampler.get("sample_count")):
        return result("INVALID", "inconsistent_sampling_evidence")
    if count != sampler["sample_count"]:
        return result("INVALID", "inconsistent_sampling_evidence")
    if count == 0:
        return result("UNOBSERVED", "sampling_unobserved")
    memory_numbers = (
        "observed_sample_slots", "expected_sample_slots", "missing_sample_slots",
        "max_sample_gap_ns",
    )
    sampler_numbers = (
        "complete_sample_count", "incomplete_sample_count", "snapshot_window_count",
        "max_snapshot_window_ns", "slow_snapshot_count",
    )
    if not (
        all(_integer(memory.get(key)) for key in memory_numbers)
        and all(_integer(sampler.get(key)) for key in sampler_numbers)
        and type(memory.get("complete")) is bool
        and all(type(sampler.get(key)) is bool for key in ("complete", "stopped", "thread_stopped"))
        and type(sampler.get("incomplete_codes")) is list
        and memory.get("sample_interval_ns") == MEMORY_SAMPLE_INTERVAL_NS
        and sampler.get("sample_interval_ns") == MEMORY_SAMPLE_INTERVAL_NS
    ):
        return result("INVALID", "inconsistent_sampling_evidence")
    expected, observed = memory["expected_sample_slots"], memory["observed_sample_slots"]
    if not (
        0 < observed <= min(count, expected)
        and memory["missing_sample_slots"] == expected - observed
        and sampler["complete_sample_count"] + sampler["incomplete_sample_count"] == count
        and sampler["snapshot_window_count"] == count
        and sampler["slow_snapshot_count"] <= count
    ):
        return result("INVALID", "inconsistent_sampling_evidence")
    checks = {
        "unsupported_metric": sampler.get("metric") not in (
            "windows_working_set_bytes", "linux_rss_bytes",
        ),
        "sampler_not_stopped": not sampler["stopped"] or not sampler["thread_stopped"],
        "sampler_incomplete": not sampler["complete"] or bool(sampler["incomplete_codes"])
        or sampler["incomplete_sample_count"] > 0,
        "receipt_memory_incomplete": not memory["complete"],
        "snapshot_window_exceeded": sampler["slow_snapshot_count"] > 0
        or sampler["max_snapshot_window_ns"] > MEMORY_SAMPLE_INTERVAL_NS,
        "sample_gap_exceeded": memory["max_sample_gap_ns"] > MAX_MEMORY_SAMPLE_GAP_NS,
        "missing_slots_exceeded": memory["missing_sample_slots"] * 100 > expected,
    }
    reasons = sorted(code for code, failed in checks.items() if failed)
    return result("FAIL" if reasons else "PASS", *reasons)


def _prepare_memory_observer():
    # Lazy import keeps the native sampler reusable in the child service without
    # a circular import or a production dependency on benchmark helpers.
    from scripts.isolated_memory_observer import PreparedProcessSampler

    return PreparedProcessSampler()


def run_local_cli_benchmark(
    paths, *, config_file, output_dir, telemetry="summary", memory_observer="isolated",
):
    """Observe the real CLI once in a fresh benchmark process.

    The sampler writes to the actual CLI receipt collector, from collector
    creation until observer shutdown before receipt finalization. Memory includes
    the resident wrapper/observer, but not CLI import or post-sampling receipt
    serialization. Python bootstrap and the final OS process exit are unobserved.
    Callers must isolate native cache/temp paths in their explicit configuration
    and redirect subprocess stdout/stderr when they need a hard output boundary.
    """
    paths = tuple(Path(path) for path in paths)
    config_file, output_dir = Path(config_file), Path(output_dir)
    if not paths:
        raise ValueError("benchmark_no_inputs")
    if any(not path.exists() for path in paths):
        raise ValueError("benchmark_input_not_local")
    if not config_file.is_file():
        raise ValueError("benchmark_config_missing")
    if telemetry not in ("off", "summary", "diagnostic"):
        raise ValueError("benchmark_invalid_telemetry")
    if memory_observer not in ("isolated", "thread"):
        raise ValueError("benchmark_invalid_memory_observer")
    try:
        output_dir.mkdir(parents=True, exist_ok=False)
    except FileExistsError:
        raise ValueError("benchmark_output_exists") from None

    temporary = tempfile.TemporaryDirectory(prefix="bundleinspector-benchmark-")
    receipt_path = output_dir / "cli-receipt.json"
    receipt_enabled = telemetry != "off"
    arguments = [
        "analyze", "--config", str(config_file), "--quiet", "--format", "json",
        "--output", str(Path(temporary.name) / "report.json"),
        *(["--performance-receipt", str(receipt_path), "--performance-telemetry", telemetry]
          if receipt_enabled else []),
        "--", *(str(path) for path in paths),
    ]
    record = {
        "schema": "LocalCliBenchmarkObservation/v3",
        "cli": {"state": "not_started", "exit_code": None},
        "elapsed_cli_wall_ns": None,
        "cli_receipt": None,
        "native_output": None,
        "memory": {"sampler": None, "measurement": None},
        "comparison_memory": None,
        "comparison_window": None,
        "runner_codes": [],
        "observer_preparation_ns": None,
        "observer_cleanup": None,
        "scope": {
            "workload": "local_paths",
            "memory_root": "current_cli_and_benchmark_process",
            "memory_window": "cli_receipt_lifetime" if receipt_enabled else None,
            "cli_import_in_memory_window": False,
            "includes_in_process_observer_overhead": True,
            "cli_import_in_measured_interval": True,
            "python_bootstrap_observed": False,
            "os_process_exit_observed": False,
            "overhead_gate_measured": False,
            "memory_observer": memory_observer,
            "observer_process_in_memory_tree": False if memory_observer == "isolated" else None,
            "observer_setup_and_process_cleanup_in_cli_wall": False,
            "telemetry": telemetry,
            "receipt_enabled": receipt_enabled,
            "comparison_memory_window": "cli_command_observer_lifetime",
            "full_process_lifetime_measured": False,
        },
    }
    collector = None
    prepared = None
    if memory_observer == "isolated":
        preparation_started = _benchmark_clock()
        try:
            prepared = _prepare_memory_observer()
        except BaseException:
            record["runner_codes"].append("memory_observer_prepare_failed")
        preparation_ended = _benchmark_clock()
        if preparation_started is not None and preparation_ended is not None:
            record["observer_preparation_ns"] = preparation_ended - preparation_started

    def attach_memory_observer(active_collector):
        nonlocal collector
        collector = active_collector
        if memory_observer == "isolated" and prepared is None:
            raise RuntimeError("memory_observer_unavailable")
        return _ReceiptMemorySampler(collector, record, prepared=prepared)

    started = _benchmark_clock()
    try:
        # This avoids Python stream output in the normal path. The subprocess
        # caller's DEVNULL redirection also covers pre-bound handlers/native IO.
        try:
            quiet = open(os.devnull, "w", encoding="utf-8")
        except BaseException:
            quiet = None
            record["runner_codes"].append("stream_redirection_failed")
        try:
            with observe_cli_command(attach_memory_observer):
                if quiet is None:
                    _invoke_cli(arguments)
                else:
                    with redirect_stdout(quiet), redirect_stderr(quiet):
                        _invoke_cli(arguments)
            record["cli"] = {"state": "returned", "exit_code": 0}
        finally:
            if quiet is not None:
                try:
                    quiet.close()
                except BaseException:
                    record["runner_codes"].append("stream_close_failed")
    except SystemExit as error:
        code = error.code
        record["cli"] = {
            "state": "system_exit",
            "exit_code": 0 if code is None else int(code) if isinstance(code, int) else 1,
        }
    except BaseException as error:
        import asyncio

        record["cli"]["state"] = (
            "cancelled" if isinstance(error, (KeyboardInterrupt, asyncio.CancelledError)) else "failed"
        )
        raise
    finally:
        ended = _benchmark_clock()
        if started is not None and ended is not None and ended >= started:
            record["elapsed_cli_wall_ns"] = ended - started
        else:
            record["runner_codes"].append("clock_unobserved")
        if prepared is not None:
            try:
                record["observer_cleanup"] = prepared.close()
                if not record["observer_cleanup"]["complete"]:
                    record["runner_codes"].append("memory_observer_cleanup_incomplete")
            except BaseException:
                record["runner_codes"].append("memory_observer_cleanup_failed")
        if collector is not None:
            try:
                # finish() returns the frozen native receipt, not a second ledger.
                record["memory"]["measurement"] = collector.finish()["memory"]
            except BaseException:
                record["runner_codes"].append("memory_collector_failed")
        elif receipt_enabled:
            record["runner_codes"].append("memory_receipt_unobserved")
        record["native_output"] = _native_output_observation(Path(temporary.name) / "report.json")
        if record["native_output"]["status"] != "present":
            record["runner_codes"].append("native_output_" + record["native_output"]["status"])
        try:
            temporary.cleanup()
        except BaseException:
            record["runner_codes"].append("temporary_report_cleanup_failed")
        try:
            record["cli_receipt"] = _cli_receipt_observation(receipt_path) if receipt_enabled else {
                "status": "disabled", "sha256": None, "terminal": None,
                "valid": None, "invalid_reasons": [],
            }
        except BaseException:
            record["cli_receipt"] = {
                "status": "invalid", "sha256": None, "terminal": None,
                "valid": None, "invalid_reasons": [],
            }
        if record["cli_receipt"]["status"] not in {"present", "disabled"}:
            record["runner_codes"].append("cli_receipt_" + record["cli_receipt"]["status"])
        try:
            sampling = _sampling_assessment(
                record["memory"]["sampler"], record["memory"]["measurement"],
            )
            comparison_sampling = _sampling_assessment(
                record["memory"]["sampler"], record["comparison_memory"],
            )
        except BaseException:
            sampling = {
                "status": "INVALID", "reasons": ["assessment_failed"],
                "scope": "receipt_window_sampling_only",
            }
            comparison_sampling = copy.deepcopy(sampling)
            record["runner_codes"].append("sampling_assessment_failed")
        # Evidence only: neither verdict changes the native CLI result
        # or authorizes a memory cap, reference run, or release gate.
        record["assessment"] = {
            "sampling": sampling,
            "comparison_sampling": comparison_sampling,
            "overhead": {
                "status": "NOT_MEASURED", "reason": "paired_off_on_evidence_required",
            },
        }
        record["assessment"]["comparison_sampling"]["scope"] = "cli_command_window_sampling_only"
        try:
            with (output_dir / "benchmark.json").open("x", encoding="utf-8") as stream:
                json.dump(record, stream, ensure_ascii=True, indent=2)
                stream.write("\n")
        except BaseException:
            record["runner_codes"].append("benchmark_record_write_failed")
    return record


def main(argv=None):
    import argparse

    parser = argparse.ArgumentParser(description="Observe one explicitly configured offline CLI run.")
    parser.add_argument("paths", nargs="+", type=Path)
    parser.add_argument("--config", dest="config_file", required=True, type=Path)
    parser.add_argument("--output-dir", required=True, type=Path)
    parser.add_argument("--telemetry", choices=("off", "summary", "diagnostic"), default="summary")
    parser.add_argument("--memory-observer", choices=("isolated", "thread"), default="isolated")
    options = parser.parse_args(argv)
    result = run_local_cli_benchmark(
        options.paths,
        config_file=options.config_file,
        output_dir=options.output_dir,
        telemetry=options.telemetry,
        memory_observer=options.memory_observer,
    )
    return result["cli"]["exit_code"]


if __name__ == "__main__":
    raise SystemExit(main())
