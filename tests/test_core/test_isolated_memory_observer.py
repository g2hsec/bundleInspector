"""Owned observer isolation must preserve raw sample and stop boundaries."""

from __future__ import annotations

import io
import json
import os
import subprocess
import sys
import threading
import time
from types import SimpleNamespace

import pytest

from bundleInspector.core.performance_metrics import PerformanceCollector
from scripts import benchmark_pipeline as benchmark
from scripts import isolated_memory_observer as isolated
from tests.fixtures.helper_processes import running_resource_trackers
from tests.fixtures.wpbf_condition_wait import GENEROUS_WAIT_SECONDS, wait_until


def receiver(collector=None):
    observer = isolated.PreparedProcessSampler.__new__(isolated.PreparedProcessSampler)
    observer._ready, observer._done = threading.Event(), threading.Event()
    observer._ready.set()
    observer._closed = False
    observer._active = True
    observer._collector = collector or PerformanceCollector()
    observer._remote_summary = observer._last_sample_ns = None
    observer._start_ns = time.perf_counter_ns()
    observer._codes = set()
    observer._received = 0
    return observer


def sample():
    return {
        "kind": "sample", "sequence": 1, "rss_bytes": 123,
        "timestamp_ns": time.perf_counter_ns(), "process_count": 1, "complete": True,
    }


def test_exclusion_removes_only_observer_tree_and_keeps_native_incomplete():
    points = tuple(benchmark.ProcessPoint(pid, parent, 1, 10) for pid, parent in [
        (10, 0), (20, 10), (30, 10), (40, 20), (50, 30),
    ])
    calls = []

    def snapshot(root, tracked):
        calls.append((root, tracked))
        return benchmark.ProcessSnapshot(points, False)

    backend = SimpleNamespace(metric="windows_working_set_bytes", snapshot=snapshot)
    filtered = isolated._ExcludingObserverBackend(backend, observer_pid=40, observer_root_pid=20)
    tracked = {30: 1}
    result = filtered.snapshot(10, tracked)
    assert calls == [(10, tracked)]
    assert {p.pid for p in result.processes} == {10, 30, 50}
    assert result.complete is False


def test_reused_observer_launcher_is_not_hidden_as_the_old_identity():
    points = [benchmark.ProcessPoint(pid, parent, 1, 10) for pid, parent in [
        (10, 0), (20, 10), (40, 20),
    ]]
    backend = SimpleNamespace(
        metric="windows_working_set_bytes",
        snapshot=lambda *_args: benchmark.ProcessSnapshot(tuple(points)),
    )
    filtered = isolated._ExcludingObserverBackend(backend, observer_pid=40, observer_root_pid=20)
    assert filtered.snapshot(10, {}).complete is True
    points[1] = benchmark.ProcessPoint(20, 10, 2, 10)
    result = filtered.snapshot(10, {})
    assert result.complete is False
    assert {p.pid for p in result.processes} == {10, 20}


def test_received_sample_keeps_original_timestamp_and_goes_to_real_collector():
    collector = PerformanceCollector()
    observer = receiver(collector)
    message = sample()
    observer._consume(message)
    memory = collector.finish()["memory"]
    assert memory["first_sample_ns"] == message["timestamp_ns"]
    assert memory["peak_process_tree_rss_bytes"] == 123
    assert observer._received == 1


@pytest.mark.parametrize("change", [
    {"sequence": 2}, {"sequence": True}, {"rss_bytes": -1}, {"process_count": 0},
    {"timestamp_ns": 0}, {"timestamp_ns": 2**63 - 1}, {"complete": "PRIVATE_BAD_BOOLEAN"},
    {"private_extra": "PRIVATE_SAMPLE_CANARY"},
])
def test_invalid_sample_is_not_written(change):
    observer = receiver()
    message = sample()
    message.update(change)
    with pytest.raises(ValueError, match="^observer_sample_invalid$"):
        observer._consume(message)
    assert observer._collector.finish()["memory"]["sample_count"] == 0


def test_duplicate_or_backwards_samples_are_rejected():
    observer = receiver()
    message = sample()
    observer._consume(message)
    with pytest.raises(ValueError):
        observer._consume(message)
    message.update(sequence=2, timestamp_ns=message["timestamp_ns"] - 1)
    with pytest.raises(ValueError):
        observer._consume(message)
    assert observer._collector.finish()["memory"]["sample_count"] == 1


def test_closed_receiver_never_writes_late_samples_or_errors():
    observer = receiver()
    observer._closed = True
    observer._consume(sample())
    observer._consume({"kind": "incomplete"})
    assert observer._collector.finish()["memory"]["sample_count"] == 0
    assert observer._codes == set()


@pytest.mark.parametrize("payload", [b"[]\n", b"PRIVATE_NOT_JSON\n", b'{}', b"x" * 101])
def test_protocol_frames_are_bounded_dicts(monkeypatch, payload):
    monkeypatch.setattr(isolated, "_MAX_FRAME_BYTES", 100)
    with pytest.raises((ValueError, json.JSONDecodeError)):
        isolated._read_message(io.BytesIO(payload))


def test_incomplete_message_is_fixed_and_does_not_copy_private_reason():
    observer = receiver()
    observer._consume({"kind": "incomplete"})
    assert "incomplete_instrumentation" in observer._collector.finish()["invalid_reasons"]
    with pytest.raises(ValueError):
        observer._consume({"kind": "incomplete", "reason": "PRIVATE_ERROR"})


def test_summary_rejects_unknown_codes_fields_and_process_identity():
    collector = PerformanceCollector()
    sampler = benchmark.ProcessTreeSampler(collector)
    summary = sampler.stop()
    assert isolated._validated_summary(summary) == summary
    for changed in (
        {**summary, "extra": "PRIVATE"},
        {**summary, "incomplete_codes": ["PRIVATE_CODE"]},
        {**summary, "lifetimes": [{"pid": os.getpid()}]},
    ):
        with pytest.raises(ValueError, match="^observer_summary_invalid$"):
            isolated._validated_summary(changed)


def test_collector_write_failure_stays_unaccepted():
    def write(*_args, **_kwargs):
        raise RuntimeError("PRIVATE_WRITE_ERROR")

    observer = receiver(SimpleNamespace(memory_sample=write))
    with pytest.raises(RuntimeError):
        observer._consume(sample())
    assert observer._received == 0


@pytest.mark.skipif(sys.platform not in {"win32", "linux"}, reason="native backend unavailable")
def test_prepared_unused_observer_closes_without_memory_or_thread_leak():
    observer = isolated.PreparedProcessSampler()
    cleanup = observer.close()
    summary = observer.stop()
    assert cleanup["observer_process_stopped"] is True
    assert cleanup["receiver_thread_stopped"] is True
    assert summary["sample_count"] == 0
    assert summary["complete"] is False
    assert observer.close() == cleanup
    with pytest.raises(RuntimeError):
        observer.attach(PerformanceCollector())


@pytest.mark.skipif(sys.platform not in {"win32", "linux"}, reason="native backend unavailable")
def test_native_cpu_load_keeps_sampling_and_excludes_observer(record_testsuite_property):
    trackers = running_resource_trackers()
    observer = isolated.PreparedProcessSampler()
    collector = PerformanceCollector()
    started = time.perf_counter_ns()
    try:
        observer.attach(collector).start()
        deadline = time.perf_counter_ns() + 1_200_000_000
        while time.perf_counter_ns() < deadline:
            sum(range(256))
    finally:
        summary = observer.stop()
        receipt = collector.finish()
        cleanup = observer.close()
    memory = receipt["memory"]
    assert cleanup["observer_process_stopped"] is True
    assert cleanup["complete"] is True
    assert summary["receiver_thread_stopped"] is True
    assert summary["thread_stopped"] is True
    assert summary["observer_process_excluded"] is True
    assert summary["sample_count"] == summary["received_sample_count"] == memory["sample_count"]
    assert memory["sample_count"] >= 5
    assert memory["process_count"] == 1 + trackers
    assert started <= memory["first_sample_ns"] <= memory["last_sample_ns"]
    assert memory["last_sample_ns"] <= receipt["ended_monotonic_ns"]
    assert "PRIVATE_" not in json.dumps(summary)
    before = collector.finish()
    observer._consume(sample())
    assert collector.finish() == before
    # Record strict coverage rather than turning a functional test into an
    # environment-dependent global performance approval.
    record_testsuite_property("isolated_cpu_memory", json.dumps(memory, sort_keys=True))
    record_testsuite_property("isolated_cpu_sampler", json.dumps(summary, sort_keys=True))
    record_testsuite_property("isolated_cpu_cleanup", json.dumps(cleanup, sort_keys=True))
    record_testsuite_property("isolated_cpu_window", json.dumps({
        "start_ns": receipt["started_monotonic_ns"], "end_ns": receipt["ended_monotonic_ns"],
    }))


@pytest.mark.skipif(sys.platform not in {"win32", "linux"}, reason="native backend unavailable")
def test_native_owned_workload_child_is_counted_but_helper_is_not():
    without_child = 1 + running_resource_trackers()
    observer = isolated.PreparedProcessSampler()
    saw_child = threading.Event()
    samples = []

    class Collector(PerformanceCollector):
        def memory_sample(self, rss_bytes, **kwargs):
            super().memory_sample(rss_bytes, **kwargs)
            samples.append((kwargs["process_count"], kwargs["complete"]))
            if kwargs["process_count"] > without_child:
                saw_child.set()

    collector, child = Collector(), None
    try:
        observer.attach(collector).start()
        child = subprocess.Popen(
            [sys.executable, "-c", "import sys; block=bytearray(4*1024*1024); sys.stdin.readline()"],
            stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        # D6: wait for the observations the test asserts, never for a fixed time.
        assert saw_child.wait(GENEROUS_WAIT_SECONDS)
        child.communicate(b"stop\n", timeout=GENEROUS_WAIT_SECONDS)
        assert child.returncode == 0
        # The helper records the exit only with a complete native sample (snapshot window within
        # the 100 ms interval) taken after it; wait until it has delivered one.
        after_exit = len(samples)
        wait_until(
            lambda: (without_child, True) in samples[after_exit:],
            "the helper never delivered a complete sample showing the child's real absence",
        )
        summary = observer.stop()
        receipt = collector.finish()
    finally:
        if child is not None and child.poll() is None:
            child.kill()
            child.wait(timeout=3)
        cleanup = observer.close()
    assert cleanup["complete"] is True
    assert receipt["memory"]["process_count"] == without_child
    assert any(row["exited_observed_ns"] is not None for row in summary["lifetimes"])


@pytest.mark.skipif(sys.platform not in {"win32", "linux"}, reason="native backend unavailable")
def test_unexpected_pipe_close_marks_incomplete_and_cleans_owned_helper():
    observer = isolated.PreparedProcessSampler()
    collector = PerformanceCollector()
    observer.attach(collector).start()
    observer._process.stdin.close()
    try:
        assert observer._done.wait(3)
        summary = observer.stop()
        receipt = collector.finish()
    finally:
        cleanup = observer.close()
    assert summary["complete"] is False
    assert "observer_stop_send_failed" in summary["incomplete_codes"]
    assert "incomplete_instrumentation" in receipt["invalid_reasons"]
    assert cleanup["observer_process_stopped"] is True
    assert cleanup["receiver_thread_stopped"] is True
