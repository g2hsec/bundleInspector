"""Benchmark-only native sampler in an owned, hidden helper process.

Only bounded, source-free numeric samples cross private anonymous pipes. They
are delivered to the actual receipt collector, not to a second receipt whose
final totals get copied. The helper excludes itself from the measured tree.
Python >= 3.10 shares perf_counter's origin across processes on Windows/Linux.
No target process is ever terminated; cleanup owns only the spawned observer.
"""

from __future__ import annotations

import copy
import json
import os
import subprocess
import sys
import threading
import time
from pathlib import Path

from bundleInspector.core.process_tree_observer import (
    NativeProcessBackend,
    ProcessSnapshot,
    ProcessTreeSampler,
    _descendants,
    _integer,
)

_SCHEMA = "IsolatedMemoryObserver/v1"
_MAX_FRAME_BYTES = 2 * 1024 * 1024
_MAX_LIFETIMES = 4096
_METRICS = {"windows_working_set_bytes", "linux_rss_bytes", "unsupported"}
_SAMPLER_CODES = {
    "overlapping_sample", "clock_failed", "snapshot_failed", "clock_invalid",
    "slow_snapshot", "invalid_snapshot", "snapshot_incomplete", "invalid_process_identity",
    "conflicting_process_identity", "root_unobserved", "root_identity_changed",
    "lifecycle_reappeared", "lifecycle_limit", "aggregate_overflow", "collector_write_failed",
    "sampler_thread_failed", "sampler_stop_timeout", "memory_unobserved", "unsupported_backend",
}
_SUMMARY_NUMBERS = {
    "sample_interval_ns", "sample_count", "complete_sample_count", "incomplete_sample_count",
    "snapshot_window_count", "max_snapshot_window_ns", "total_snapshot_window_ns",
    "slow_snapshot_count", "omitted_process_observations", "lifecycle_limit",
}
_SUMMARY_FLAGS = {
    "complete", "stopped", "thread_stopped", "shared_pages_may_be_double_counted",
    "atomic_snapshot", "sampled_lifetimes_only",
}


def _encode(message):
    payload = json.dumps(message, ensure_ascii=True, allow_nan=False, separators=(",", ":")).encode()
    if len(payload) + 1 > _MAX_FRAME_BYTES:
        raise ValueError("observer_frame_oversized")
    return payload + b"\n"


def _read_message(stream):
    raw = stream.readline(_MAX_FRAME_BYTES + 1)
    if not raw:
        return None
    if len(raw) > _MAX_FRAME_BYTES or not raw.endswith(b"\n"):
        raise ValueError("observer_frame_invalid")
    value = json.loads(raw)
    if type(value) is not dict:
        raise ValueError("observer_frame_invalid")
    return value


def _validated_summary(value):
    """Do not relay arbitrary strings/fields from a broken helper into evidence."""
    keys = _SUMMARY_NUMBERS | _SUMMARY_FLAGS | {
        "metric", "last_sample_ns", "lifetimes", "incomplete_codes",
    }
    if not (
        type(value) is dict and value.keys() == keys
        and type(value["metric"]) is str and value["metric"] in _METRICS
        and all(_integer(value[key]) for key in _SUMMARY_NUMBERS)
        and all(type(value[key]) is bool for key in _SUMMARY_FLAGS)
        and (value["last_sample_ns"] is None or _integer(value["last_sample_ns"]))
        and type(value["incomplete_codes"]) is list
        and len(value["incomplete_codes"]) <= len(_SAMPLER_CODES)
        and all(type(code) is str and code in _SAMPLER_CODES for code in value["incomplete_codes"])
        and type(value["lifetimes"]) is list and len(value["lifetimes"]) <= _MAX_LIFETIMES
    ):
        raise ValueError("observer_summary_invalid")
    for index, row in enumerate(value["lifetimes"], 1):
        if not (
            type(row) is dict
            and row.keys() == {
                "process_ref", "first_seen_ns", "last_seen_ns", "exited_observed_ns",
                "alive_at_stop", "censored",
            }
            and row["process_ref"] == f"process-{index:06d}"
            and _integer(row["first_seen_ns"]) and _integer(row["last_seen_ns"])
            and row["first_seen_ns"] <= row["last_seen_ns"]
            and (row["exited_observed_ns"] is None or _integer(row["exited_observed_ns"]))
            and type(row["alive_at_stop"]) is bool and type(row["censored"]) is bool
        ):
            raise ValueError("observer_summary_invalid")
    return copy.deepcopy(value)


class _ExcludingObserverBackend:
    def __init__(self, backend=None, *, observer_pid=None, observer_root_pid=None):
        self._backend = NativeProcessBackend() if backend is None else backend
        self.metric = self._backend.metric
        self._observer_pid = os.getpid() if observer_pid is None else observer_pid
        self._observer_root_pid = (
            self._observer_pid if observer_root_pid is None else observer_root_pid
        )
        self._observer_root_birth = None

    def snapshot(self, root_pid, tracked):
        snapshot = self._backend.snapshot(root_pid, tracked)
        parents = {point.pid: point.parent_pid for point in snapshot.processes}
        excluded = _descendants(parents, {self._observer_root_pid})
        anchor = next((p for p in snapshot.processes if p.pid == self._observer_root_pid), None)
        verified = (
            anchor is not None and self._observer_pid in excluded and root_pid not in excluded
            and self._observer_root_birth in (None, anchor.birth_id)
        )
        if verified:
            self._observer_root_birth = anchor.birth_id
        else:
            # A missing/reused launcher identity must not hide another workload
            # process. Exclude only the currently executing helper, and fail shut.
            excluded = _descendants(parents, {self._observer_pid})
        # Windows venv launchers can be ancestors of the real Python helper.
        # Exclude the verified owned branch, not just that final Python PID.
        return ProcessSnapshot(
            tuple(point for point in snapshot.processes if point.pid not in excluded),
            snapshot.complete and verified,
        )


class _PipeSink:
    def __init__(self, output):
        self.output = output
        self.sequence = 0

    def send(self, message):
        self.output.write(_encode(message))
        self.output.flush()

    def memory_sample(self, rss_bytes, *, timestamp_ns, process_count, complete):
        self.sequence += 1
        self.send({
            "kind": "sample", "sequence": self.sequence, "rss_bytes": rss_bytes,
            "timestamp_ns": timestamp_ns, "process_count": process_count, "complete": complete,
        })

    def incomplete(self, _code):
        self.send({"kind": "incomplete"})


def _serve(input_stream, output_stream):
    sink = _PipeSink(output_stream)
    native = NativeProcessBackend()
    sink.send({"kind": "ready", "schema": _SCHEMA, "metric": native.metric})
    message = _read_message(input_stream)
    if message is None or message == {"kind": "close"}:
        return
    if not (
        message.keys() == {"kind", "root_pid", "observer_root_pid"}
        and message["kind"] == "start" and _integer(message["root_pid"], 1)
        and _integer(message["observer_root_pid"], 1)
        and message["root_pid"] != os.getpid()
        and message["root_pid"] != message["observer_root_pid"]
    ):
        raise ValueError("observer_command_invalid")
    backend = _ExcludingObserverBackend(native, observer_root_pid=message["observer_root_pid"])
    sampler = ProcessTreeSampler(sink, root_pid=message["root_pid"], backend=backend)
    try:
        sampler.start()
        message = _read_message(input_stream)
        if message not in (None, {"kind": "stop"}):
            raise ValueError("observer_command_invalid")
    finally:
        summary = sampler.stop()
    sink.send({"kind": "summary", "value": summary})


class PreparedProcessSampler:
    """Prepare before a receipt starts; attach/start exactly once inside it."""

    def __init__(self, *, startup_timeout=5.0, stop_timeout=1.5):
        if not (0 < startup_timeout <= 10 and 0 < stop_timeout <= 2):
            raise ValueError("invalid_observer_deadline")
        self._stop_timeout = stop_timeout
        self._lock, self._stop_lock = threading.RLock(), threading.Lock()
        self._ready, self._done = threading.Event(), threading.Event()
        self._collector = self._summary = self._remote_summary = self._cleanup = None
        self._codes = set()
        self._active = self._started = self._closed = False
        self._start_ns = self._last_sample_ns = None
        self._received = 0
        self._metric = "unsupported"
        self._process = subprocess.Popen(
            [sys.executable, "-m", "scripts.isolated_memory_observer"],
            cwd=Path(__file__).resolve().parents[1], stdin=subprocess.PIPE,
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        self._reader = threading.Thread(target=self._receive, daemon=True)
        try:
            self._reader.start()
            if not self._ready.wait(startup_timeout) or self._codes or self._metric == "unsupported":
                raise RuntimeError("observer_startup_failed")
        except BaseException:
            self.close()
            raise

    def attach(self, collector):
        with self._lock:
            if self._collector is not None or self._closed:
                raise RuntimeError("observer_already_attached")
            self._collector = collector
        return self

    def _send(self, message):
        self._process.stdin.write(_encode(message))
        self._process.stdin.flush()

    def _fail(self, code):
        self._codes.add(code)
        if self._collector is not None:
            try:
                self._collector.incomplete("incomplete_instrumentation")
            except BaseException:
                self._codes.add("observer_collector_failed")

    def _consume(self, message):
        """Called under the state lock; no writes after the stop boundary."""
        if self._closed:
            return
        kind = message.get("kind")
        if not self._ready.is_set():
            if not (
                message.keys() == {"kind", "schema", "metric"} and kind == "ready"
                and message["schema"] == _SCHEMA and type(message["metric"]) is str
                and message["metric"] in _METRICS
            ):
                raise ValueError("observer_protocol_invalid")
            self._metric = message["metric"]
            self._ready.set()
            return
        if not self._active or self._remote_summary is not None:
            raise ValueError("observer_protocol_invalid")
        if kind == "sample":
            if not (
                message.keys() == {
                    "kind", "sequence", "rss_bytes", "timestamp_ns", "process_count", "complete",
                }
                and _integer(message["sequence"], 1) and message["sequence"] == self._received + 1
                and _integer(message["rss_bytes"]) and _integer(message["timestamp_ns"])
                and _integer(message["process_count"], 1) and type(message["complete"]) is bool
                and self._start_ns <= message["timestamp_ns"] <= time.perf_counter_ns()
                and (self._last_sample_ns is None or message["timestamp_ns"] >= self._last_sample_ns)
            ):
                raise ValueError("observer_sample_invalid")
            self._collector.memory_sample(
                message["rss_bytes"], timestamp_ns=message["timestamp_ns"],
                process_count=message["process_count"], complete=message["complete"],
            )
            self._received += 1
            self._last_sample_ns = message["timestamp_ns"]
        elif message == {"kind": "incomplete"}:
            self._fail("observer_sample_incomplete")
        elif kind == "summary" and message.keys() == {"kind", "value"}:
            self._remote_summary = _validated_summary(message["value"])
            if self._remote_summary["sample_count"] != self._received:
                self._fail("observer_sample_count_mismatch")
            if self._remote_summary["last_sample_ns"] != self._last_sample_ns:
                self._fail("observer_sample_time_mismatch")
            self._done.set()
        else:
            raise ValueError("observer_protocol_invalid")

    def _receive(self):
        try:
            while (message := _read_message(self._process.stdout)) is not None:
                with self._lock:
                    self._consume(message)
                    if self._remote_summary is not None:
                        return  # Sampling ended; interpreter teardown is not a sample window.
            with self._lock:
                if self._active and self._remote_summary is None and not self._closed:
                    self._fail("observer_early_exit")
        except BaseException:
            with self._lock:
                if not self._closed:
                    self._fail("observer_transport_failed")
        finally:
            self._ready.set()
            self._done.set()

    def start(self):
        with self._lock:
            if self._collector is None or self._started or self._closed or self._codes:
                raise RuntimeError("observer_not_ready")
            self._started = self._active = True
            self._start_ns = time.perf_counter_ns()
            self._send({
                "kind": "start", "root_pid": os.getpid(), "observer_root_pid": self._process.pid,
            })
        return self

    def stop(self):
        with self._stop_lock:
            with self._lock:
                if self._summary is not None:
                    return copy.deepcopy(self._summary)
                try:
                    self._send({"kind": "stop" if self._started else "close"})
                except BaseException:
                    self._fail("observer_stop_send_failed")
            if not self._done.wait(self._stop_timeout):
                with self._lock:
                    self._fail("observer_stop_timeout")
            with self._lock:
                self._closed, self._active = True, False
            if self._remote_summary is None and self._started:
                # On transport/stop failure, unblock a receiver before the
                # receipt freezes. This owns only the observation helper.
                self._reap()
            if self._reader.ident is not None and self._reader is not threading.current_thread():
                self._reader.join(timeout=0.25)
            reader_stopped = not self._reader.is_alive()
            if not reader_stopped:
                self._fail("observer_receiver_not_stopped")
            with self._lock:
                summary = copy.deepcopy(self._remote_summary) if self._remote_summary else {
                    **dict.fromkeys(_SUMMARY_NUMBERS, 0),
                    **dict.fromkeys(_SUMMARY_FLAGS, False),
                    "metric": self._metric, "sample_interval_ns": 100_000_000,
                    "sample_count": self._received, "incomplete_sample_count": self._received,
                    "last_sample_ns": self._last_sample_ns, "lifetimes": [],
                    "incomplete_codes": ["memory_unobserved"], "stopped": True,
                    "shared_pages_may_be_double_counted": True, "sampled_lifetimes_only": True,
                }
                summary["incomplete_codes"] = sorted(set(summary["incomplete_codes"]) | self._codes)
                summary["complete"] = summary["complete"] and not self._codes
                summary["thread_stopped"] = summary["thread_stopped"] and reader_stopped
                summary["execution"] = "isolated_process"
                summary["observer_process_excluded"] = True
                summary["observer_process_stopped_at_sampling_stop"] = self._process.poll() is not None
                summary["receiver_thread_stopped"] = reader_stopped
                summary["received_sample_count"] = self._received
                self._summary = summary
                return copy.deepcopy(summary)

    def _reap(self):
        """Bounded process teardown, separate from the sampled receipt window."""
        if self._cleanup is not None:
            return copy.deepcopy(self._cleanup)
        codes = []
        began = time.perf_counter_ns()
        try:
            self._process.wait(timeout=0.25)
        except subprocess.TimeoutExpired:
            codes.append("observer_forced_cleanup")
            try:
                self._process.kill()
                self._process.wait(timeout=0.25)
            except BaseException:
                codes.append("observer_cleanup_failed")
        except BaseException:
            codes.append("observer_cleanup_failed")
        if self._reader.ident is not None and self._reader is not threading.current_thread():
            self._reader.join(timeout=0.25)
        reader_stopped = not self._reader.is_alive()
        for stream in (self._process.stdin, self._process.stdout if reader_stopped else None):
            if stream is not None:
                try:
                    stream.close()
                except BaseException:
                    codes.append("observer_pipe_close_failed")
        stopped = self._process.poll() is not None
        if self._process.returncode not in (None, 0):
            codes.append("observer_exit_failed")
        self._cleanup = {
            "complete": stopped and reader_stopped and not codes,
            "observer_process_stopped": stopped, "receiver_thread_stopped": reader_stopped,
            "elapsed_ns": time.perf_counter_ns() - began, "codes": sorted(set(codes)),
        }
        return copy.deepcopy(self._cleanup)

    def close(self):
        self.stop()
        return self._reap()


def main():
    try:
        _serve(sys.stdin.buffer, sys.stdout.buffer)
        return 0
    except BaseException:
        # Fixed exit status only: never print native exception/path/command data.
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
