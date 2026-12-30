"""Benchmark-only live memory sampling must not invent complete observations."""

from __future__ import annotations

import asyncio
import json
import os
import subprocess
import sys
import threading
import time
from types import SimpleNamespace

import pytest

from bundleInspector.core import performance_metrics as metrics
from scripts import benchmark_pipeline as benchmark
from tests.fixtures.helper_processes import running_resource_trackers
from tests.fixtures.wpbf_condition_wait import GENEROUS_WAIT_SECONDS, wait_until


class SequenceBackend:
    metric = "windows_working_set_bytes"

    def __init__(self, snapshots, *, clock=None, duration_ns=0):
        self.snapshots = iter(snapshots)
        self.calls = []
        self.clock = clock
        self.duration_ns = duration_ns

    def snapshot(self, root_pid, tracked):
        self.calls.append((root_pid, dict(tracked)))
        if self.clock is not None:
            self.clock.now += self.duration_ns
        value = next(self.snapshots)
        if isinstance(value, BaseException):
            raise value
        return value


@pytest.fixture
def observation_clock(monkeypatch):
    clock = SimpleNamespace(now=1_000_000_000)
    monkeypatch.setattr(metrics.time, "perf_counter_ns", lambda: clock.now)
    return clock


def point(pid=10, parent_pid=0, birth_id=100, rss_bytes=40):
    return benchmark.ProcessPoint(pid, parent_pid, birth_id, rss_bytes)


def sampler_for(clock, snapshots, **kwargs):
    collector = metrics.PerformanceCollector()
    backend = SequenceBackend(snapshots)
    sampler = benchmark.ProcessTreeSampler(
        collector, root_pid=10, backend=backend, clock=lambda: clock.now, **kwargs
    )
    return collector, sampler, backend


def test_current_cycle_sum_is_not_sum_of_process_lifetime_peaks(observation_clock):
    collector, sampler, _ = sampler_for(
        observation_clock,
        [
            benchmark.ProcessSnapshot((point(), point(20, 10, 200, 60))),
            benchmark.ProcessSnapshot((point(rss_bytes=90), point(20, 10, 200, 5))),
        ],
    )
    sampler.sample_once()
    observation_clock.now += metrics.MEMORY_SAMPLE_INTERVAL_NS
    sampler.sample_once()
    summary = sampler.stop()
    memory = collector.finish()["memory"]
    assert memory["peak_process_tree_rss_bytes"] == 100
    assert memory["last_process_tree_rss_bytes"] == 95
    assert memory["process_count"] == 2
    assert summary["metric"] == "windows_working_set_bytes"
    assert summary["shared_pages_may_be_double_counted"] is True
    assert summary["atomic_snapshot"] is False
    assert summary["sampled_lifetimes_only"] is True


def test_duplicate_points_do_not_double_count(observation_clock):
    collector, sampler, _ = sampler_for(
        observation_clock, [benchmark.ProcessSnapshot((point(), point()))]
    )
    sampler.sample_once()
    sampler.stop()
    memory = collector.finish()["memory"]
    assert memory["peak_process_tree_rss_bytes"] == 40
    assert memory["process_count"] == 1


def test_child_pid_reuse_and_reparenting_keep_distinct_observed_lifetimes(observation_clock):
    collector, sampler, backend = sampler_for(
        observation_clock,
        [
            benchmark.ProcessSnapshot((point(), point(20, 10, 200, 60))),
            benchmark.ProcessSnapshot((point(), point(20, 999, 200, 55))),
            benchmark.ProcessSnapshot((point(), point(20, 10, 300, 50))),
            benchmark.ProcessSnapshot((point(),)),
        ],
    )
    for _ in range(4):
        sampler.sample_once()
        observation_clock.now += metrics.MEMORY_SAMPLE_INTERVAL_NS
    summary = sampler.stop()
    assert backend.calls[1][1][20] == 200
    assert backend.calls[2][1][20] == 200
    assert backend.calls[3][1][20] == 300
    lifetimes = summary["lifetimes"]
    assert len(lifetimes) == 3
    assert len({row["process_ref"] for row in lifetimes}) == 3
    assert sum(row["exited_observed_ns"] is not None for row in lifetimes) == 2
    assert sum(row["alive_at_stop"] for row in lifetimes) == 1
    assert sum(row["censored"] for row in lifetimes) == 1
    assert all("pid" not in row and "birth_id" not in row for row in lifetimes)
    assert collector.finish()["memory"]["peak_process_tree_rss_bytes"] == 100


@pytest.mark.parametrize(
    "snapshot",
    [
        lambda: benchmark.ProcessSnapshot((), complete=False),
        lambda: benchmark.ProcessSnapshot((point(),), complete=False),
        lambda: benchmark.ProcessSnapshot((point(rss_bytes=-1),)),
        lambda: benchmark.ProcessSnapshot((point(), point(birth_id=101))),
    ],
)
def test_missing_unreadable_or_conflicting_snapshot_never_claims_complete(
    observation_clock, snapshot
):
    collector, sampler, _ = sampler_for(observation_clock, [snapshot()])
    sampler.sample_once()
    summary = sampler.stop()
    receipt = collector.finish()
    assert summary["complete"] is False
    assert summary["incomplete_codes"]
    assert receipt["memory"]["complete"] is not True
    assert receipt["valid"] is False


def test_root_pid_reuse_does_not_switch_observed_job(observation_clock):
    collector, sampler, _ = sampler_for(
        observation_clock,
        [
            benchmark.ProcessSnapshot((point(),)),
            benchmark.ProcessSnapshot((point(birth_id=101, rss_bytes=999),)),
        ],
    )
    sampler.sample_once()
    observation_clock.now += metrics.MEMORY_SAMPLE_INTERVAL_NS
    sampler.sample_once()
    summary = sampler.stop()
    receipt = collector.finish()
    assert summary["complete"] is False
    assert receipt["memory"]["peak_process_tree_rss_bytes"] == 40


def test_backend_failure_is_private_and_does_not_invent_zero_sample(observation_clock):
    collector, sampler, _ = sampler_for(
        observation_clock, [OSError("PRIVATE_PROCESS_BACKEND_CANARY")]
    )
    sampler.sample_once()
    summary = sampler.stop()
    receipt = collector.finish()
    assert receipt["memory"]["sample_count"] == 0
    assert receipt["memory"]["peak_process_tree_rss_bytes"] is None
    assert summary["complete"] is False
    assert "PRIVATE_PROCESS_BACKEND_CANARY" not in json.dumps([summary, receipt])


def test_slow_snapshot_window_invalidates_the_memory_observation(observation_clock):
    collector = metrics.PerformanceCollector()
    backend = SequenceBackend(
        [benchmark.ProcessSnapshot((point(),))],
        clock=observation_clock,
        duration_ns=metrics.MEMORY_SAMPLE_INTERVAL_NS + 1,
    )
    sampler = benchmark.ProcessTreeSampler(
        collector, root_pid=10, backend=backend, clock=lambda: observation_clock.now
    )
    sampler.sample_once()
    summary = sampler.stop()
    assert summary["slow_snapshot_count"] == 1
    assert summary["max_snapshot_window_ns"] == metrics.MEMORY_SAMPLE_INTERVAL_NS + 1
    assert summary["complete"] is False
    assert collector.finish()["memory"]["complete"] is False


def test_lifecycle_bound_does_not_truncate_current_memory_sum(observation_clock):
    collector, sampler, _ = sampler_for(
        observation_clock,
        [benchmark.ProcessSnapshot((point(), point(20, 10, 200, 60)))],
        max_processes=1,
    )
    sampler.sample_once()
    summary = sampler.stop()
    assert len(summary["lifetimes"]) == 1
    assert summary["omitted_process_observations"] > 0
    assert summary["complete"] is False
    assert collector.finish()["memory"]["peak_process_tree_rss_bytes"] == 100


def test_stop_is_idempotent_and_prevents_later_collector_writes(observation_clock):
    collector, sampler, backend = sampler_for(
        observation_clock,
        [benchmark.ProcessSnapshot((point(),)), benchmark.ProcessSnapshot((point(),))],
    )
    sampler.sample_once()
    first = sampler.stop()
    sampler.sample_once()
    second = sampler.stop()
    assert first == second
    assert len(backend.calls) == 1
    assert collector.finish()["memory"]["sample_count"] == 1


@pytest.mark.parametrize("interval_ns", [0, True, 99_000_000, 200_000_000])
def test_sampler_rejects_a_different_sampling_contract(interval_ns):
    with pytest.raises((TypeError, ValueError)):
        benchmark.ProcessTreeSampler(metrics.PerformanceCollector(), interval_ns=interval_ns)


@pytest.mark.parametrize(
    "error", [RuntimeError("PRIVATE_BODY_CANARY"), asyncio.CancelledError("PRIVATE_BODY_CANARY")]
)
def test_context_cleanup_preserves_original_body_exception(error):
    class Backend:
        metric = "windows_working_set_bytes"

        def snapshot(self, root_pid, tracked):
            return benchmark.ProcessSnapshot((point(),))

    collector = metrics.PerformanceCollector()
    sampler = benchmark.ProcessTreeSampler(collector, root_pid=10, backend=Backend())
    with pytest.raises(type(error)) as observed:
        with sampler:
            raise error
    assert observed.value is error
    summary = sampler.stop()
    assert summary["thread_stopped"] is True
    assert "PRIVATE_BODY_CANARY" not in json.dumps([summary, collector.finish()])


def test_slow_backend_stop_is_bounded_and_late_return_cannot_publish(monkeypatch):
    entered, release, returned = threading.Event(), threading.Event(), threading.Event()

    class Backend:
        metric = "windows_working_set_bytes"

        def snapshot(self, root_pid, tracked):
            entered.set()
            release.wait(timeout=5)
            returned.set()
            return benchmark.ProcessSnapshot((point(),))

    collector = metrics.PerformanceCollector()
    writes = []
    original_sample = collector.memory_sample

    def record_sample(*args, **kwargs):
        writes.append((args, kwargs))
        return original_sample(*args, **kwargs)

    monkeypatch.setattr(collector, "memory_sample", record_sample)
    sampler = benchmark.ProcessTreeSampler(collector, root_pid=10, backend=Backend())
    sampler.start()
    try:
        assert entered.wait(timeout=2)
        began = time.monotonic()
        summary = sampler.stop()
        assert time.monotonic() - began < 3
        assert summary["thread_stopped"] is False
        assert "sampler_stop_timeout" in summary["incomplete_codes"]
        assert "incomplete_instrumentation" in collector.finish()["invalid_reasons"]
    finally:
        release.set()
        assert returned.wait(timeout=2)
        sampler._thread.join(timeout=2)
    assert not sampler._thread.is_alive()
    assert writes == []
    assert collector.finish()["memory"]["sample_count"] == 0


@pytest.mark.skipif(
    sys.platform not in {"win32", "linux"}, reason="native backend supports Windows/Linux"
)
def test_native_backend_rejects_mismatched_root_birth():
    backend = benchmark.NativeProcessBackend()
    root_pid = os.getpid()
    initial = backend.snapshot(root_pid, {})
    root = next(row for row in initial.processes if row.pid == root_pid)
    rejected = backend.snapshot(root_pid, {root_pid: root.birth_id + 1})
    assert rejected.complete is False
    assert rejected.processes == ()


@pytest.mark.skipif(
    sys.platform not in {"win32", "linux"}, reason="native backend supports Windows/Linux"
)
def test_native_sampler_observes_owned_child_and_grandchild_and_releases_thread(
    tmp_path, record_testsuite_property
):
    class CapturingBackend:
        def __init__(self):
            self.native = benchmark.NativeProcessBackend()
            self.metric = self.native.metric
            self.counts = []

        def snapshot(self, root_pid, tracked):
            result = self.native.snapshot(root_pid, tracked)
            self.counts.append(len(result.processes))
            return result

    class CapturingCollector(metrics.PerformanceCollector):
        def __init__(self):
            super().__init__()
            self.samples = []

        def memory_sample(self, rss_bytes, **kwargs):
            super().memory_sample(rss_bytes, **kwargs)
            self.samples.append((kwargs["process_count"], kwargs["complete"]))

    ready = tmp_path / "PRIVATE_PROCESS_PATH_CANARY.ready"
    leaf = (
        "import sys; from pathlib import Path; "
        "block=bytearray(8*1024*1024); "
        "Path(sys.argv[1]).write_text('ready'); sys.stdin.readline()"
    )
    child_code = (
        "import subprocess,sys; block=bytearray(4*1024*1024); "
        "child=subprocess.Popen([sys.executable,'-c',sys.argv[2],sys.argv[1]], "
        "stdin=subprocess.PIPE,text=True, "
        "creationflags=getattr(subprocess,'CREATE_NO_WINDOW',0)); "
        f"sys.stdin.readline(); child.communicate('stop\\n',timeout={GENEROUS_WAIT_SECONDS})"
    )
    without_children = 1 + running_resource_trackers()
    backend = CapturingBackend()
    collector = CapturingCollector()
    sampler = benchmark.ProcessTreeSampler(collector, backend=backend)
    child = None
    try:
        with sampler:
            child = subprocess.Popen(
                [sys.executable, "-c", child_code, str(ready), leaf],
                stdin=subprocess.PIPE,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                text=True,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
            # D6: every wait below is for the observation the test asserts, never a fixed time.
            wait_until(
                lambda: ready.exists() or child.poll() is not None,
                "owned grandchild did not become ready",
            )
            assert child.poll() is None, "owned child exited before readiness"
            wait_until(
                lambda: max(backend.counts, default=0) >= without_children + 2,
                "the native backend never observed the owned child and grandchild",
            )
            assert max(backend.counts) >= without_children + 2
            child.communicate("stop\n", timeout=GENEROUS_WAIT_SECONDS)
            assert child.returncode == 0
            # An exit is recorded only by a complete sample (snapshot window within the 100 ms
            # interval) taken after it; under load most windows are longer, so wait for such a
            # sample instead of sleeping for a fixed time.
            after_exit = len(collector.samples)
            wait_until(
                lambda: (without_children, True) in collector.samples[after_exit:],
                "no complete sample recorded the exits of the owned processes",
            )
    finally:
        if child is not None and child.poll() is None:
            try:
                child.communicate("stop\n", timeout=GENEROUS_WAIT_SECONDS)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait(timeout=10)
        sampler.stop()
    summary = sampler.stop()
    receipt = collector.finish()
    assert summary["thread_stopped"] is True
    assert summary["metric"] == (
        "windows_working_set_bytes" if os.name == "nt" else "linux_rss_bytes"
    )
    assert receipt["memory"]["sample_count"] >= 2
    assert receipt["memory"]["peak_process_tree_rss_bytes"] > 0
    assert sum(row["exited_observed_ns"] is not None for row in summary["lifetimes"]) >= 2
    assert sum(row["alive_at_stop"] for row in summary["lifetimes"]) == without_children
    assert "memory_cap_unobserved" in receipt["invalid_reasons"]
    serialized = json.dumps([summary, receipt])
    assert "PRIVATE_PROCESS_PATH_CANARY" not in serialized
    assert str(tmp_path) not in serialized
    assert leaf not in serialized
    record_testsuite_property("native_metric", summary["metric"])
    record_testsuite_property("observed_process_count_max", max(backend.counts))
    record_testsuite_property("memory_sample_count", receipt["memory"]["sample_count"])
    record_testsuite_property(
        "sampled_tree_peak_bytes", receipt["memory"]["peak_process_tree_rss_bytes"]
    )
    record_testsuite_property(
        "observed_child_exits",
        sum(row["exited_observed_ns"] is not None for row in summary["lifetimes"]),
    )
