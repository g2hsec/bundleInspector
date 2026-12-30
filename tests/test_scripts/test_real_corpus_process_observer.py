"""Observation never installs workload caps or replaces a successful exit."""

import ctypes as ct
import json
import os
import sys
from types import SimpleNamespace

import pytest

from scripts import real_corpus_process_observer as observer
from scripts.benchmark_pipeline import ProcessPoint, ProcessSnapshot


class Owner:
    pid = 123

    def __init__(self):
        self.events = []
        self.waits = 0

    def setup(self):
        self.events.append("setup")

    def launch(self, argv, *, environment, cwd):
        self.events.append("launch")

    def resume(self):
        self.events.append("resume")

    def wait(self, milliseconds):
        assert 0 <= milliseconds <= 100
        if milliseconds == 0:
            return None
        self.waits += 1
        return 0 if self.waits == 3 else None

    def check(self):
        self.events.append("check")

    def close(self, grace):
        assert grace == 2
        self.events.append("close")

    def active_count(self):
        return 0


class Backend:
    metric = "windows_working_set_bytes"

    def snapshot(self, root_pid, tracked):
        return ProcessSnapshot((ProcessPoint(root_pid, 1, 99, 4096),))


def run(tmp_path, *, owner=None, backend=Backend, clock=None):
    owner = Owner() if owner is None else owner
    ticks = iter(range(1_000_000, 10_000_000, 1000))
    return observer.observe_process(
        (sys.executable, "-c", "pass"), environment={"TEST": "value"}, cwd=tmp_path,
        owner_factory=lambda: owner, backend_factory=backend,
        clock=clock or (lambda: next(ticks)),
    )


def test_valid_sampled_run_keeps_explicit_scope_and_exit(tmp_path):
    owner = Owner()
    result = run(tmp_path, owner=owner)
    assert result["status"] == "process_exited" and result["exit_code"] == 0
    assert result["observation_valid"] and result["cleanup_confirmed"]
    assert result["peak_sampled_tree_rss_bytes"] == 4096
    assert result["sampling"]["sample_count"] == 3
    assert result["memory_limit_bytes"] is result["cpu_limit_seconds"] is result["workload_deadline_seconds"] is None
    assert not result["os_memory_accounting"] and not result["complete_lifetime_peak_claim"]
    assert owner.events[:3] == ["setup", "launch", "resume"]
    assert owner.events[-1] == "close"


@pytest.mark.parametrize("fault", ["backend", "clock", "check", "cleanup", "one_sample", "gap"])
def test_observation_failure_does_not_replace_child_exit(tmp_path, fault):
    owner = Owner()
    backend = Backend
    clock = None
    if fault == "backend":
        class Broken(Backend):
            def snapshot(self, *_args):
                raise OSError("PRIVATE_NATIVE_DETAIL")

        backend = Broken
    elif fault == "clock":
        def clock():
            raise OSError("PRIVATE_CLOCK_DETAIL")
    elif fault == "check":
        owner.check = lambda: (_ for _ in ()).throw(OSError("PRIVATE_CHECK_DETAIL"))
    elif fault == "cleanup":
        owner.close = lambda _grace: (_ for _ in ()).throw(OSError("PRIVATE_CLEANUP_DETAIL"))
    elif fault == "one_sample":
        owner.wait = lambda _ms: 0
    elif fault == "gap":
        ticks = iter(range(0, 50_000_000_000, 2_000_000_000))

        def clock():
            return next(ticks)
    result = run(tmp_path, owner=owner, backend=backend, clock=clock)
    assert result["status"] == "process_exited" and result["exit_code"] == 0
    assert not result["observation_valid"]
    assert "PRIVATE_" not in repr(result)


def test_nonzero_child_and_cancellation_remain_separate_from_observer(tmp_path):
    owner = Owner()
    owner.wait = lambda _ms: 7
    result = run(tmp_path, owner=owner)
    assert result["exit_code"] == 7 and result["status"] == "process_exited"
    owner = Owner()
    owner.wait = lambda _ms: (_ for _ in ()).throw(KeyboardInterrupt())
    result = run(tmp_path, owner=owner)
    assert result["status"] == "cancelled" and result["exit_code"] is None
    assert result["cleanup_confirmed"] and owner.events[-1] == "close"


def test_uncapped_job_sets_only_kill_on_close(monkeypatch):
    limits = []

    class API:
        ResumeThread = type("Function", (), {})()

        def CreateJobObjectW(self, security, name):
            assert security is name is None
            return 17

    api = API()
    monkeypatch.setattr(observer.memory, "_api", lambda: api)
    monkeypatch.setattr(observer.envelope, "_launch_api", lambda value: value)
    monkeypatch.setattr(observer.memory, "_set", lambda _api, job, kind, value: limits.append(value))
    monkeypatch.setattr(observer.memory, "_query", lambda *_args: limits[-1])
    job = observer._ObservationJob()
    assert job.job == 17 and len(limits) == 1
    limit = limits[0]
    assert limit.basic.flags == 0x2000
    assert not any((limit.basic.process_time, limit.basic.job_time, limit.basic.active_limit,
                    limit.process_memory, limit.job_memory))


def test_failed_constructor_retained_job_cannot_claim_cleanup(tmp_path, monkeypatch):
    class API:
        ResumeThread = type("Function", (), {})()

        def CreateJobObjectW(self, security, name):
            return 17

        def TerminateJobObject(self, job, code):
            assert job == 17
            return False

    # The native calls are replaced, so the Windows path runs on every platform.
    monkeypatch.setattr(observer, "os", SimpleNamespace(name="nt"))
    monkeypatch.setattr(observer, "_UNREAPED", [])
    monkeypatch.setattr(observer.envelope, "_unreaped_commands", [])
    monkeypatch.setattr(observer.memory, "_api", API)
    monkeypatch.setattr(observer.envelope, "_launch_api", lambda value: value)
    monkeypatch.setattr(observer.memory, "_set", lambda *_args: (_ for _ in ()).throw(OSError("set failed")))
    result = observer.observe_process((sys.executable, "-c", "pass"), environment={}, cwd=tmp_path)
    assert result["status"] == "start_failed" and result["exit_code"] is None
    assert len(observer._UNREAPED) == 1 and not result["cleanup_confirmed"]
    assert "observation_cleanup_failed" in result["codes"]


@pytest.mark.parametrize("phase", ["resume", "exit"])
def test_outer_clock_reversal_invalidates_without_replacing_exit(tmp_path, phase):
    values = [1000, 1100, 1200, 1300, 1400, 1500, 1600, 1700, 1800]
    values[3 if phase == "resume" else 8] = 100
    clock = iter(values)
    result = run(tmp_path, clock=lambda: next(clock))
    assert result["exit_code"] == 0 and result["status"] == "process_exited"
    assert not result["observation_valid"] and "observation_clock_order_invalid" in result["codes"]


@pytest.mark.parametrize("fault", [None, "earlier_missing_root", "native_throw", "clock_failure"])
def test_exact_exit_race_is_retained_as_censored_terminal_probe(tmp_path, fault):
    owner = Owner()
    probes = 0

    def wait(milliseconds):
        nonlocal probes
        if milliseconds == 0:
            probes += 1
            return 0 if probes == 4 else None
        return None

    owner.wait = wait

    class ExitingBackend(Backend):
        calls = 0

        def snapshot(self, root, tracked):
            self.calls += 1
            if self.calls == 4:
                if fault == "native_throw":
                    raise OSError("native read failure")
                return ProcessSnapshot((), False)
            if self.calls == 2 and fault == "earlier_missing_root":
                return ProcessSnapshot((), False)
            return super().snapshot(root, tracked)

    ticks = 0

    def clock():
        nonlocal ticks
        ticks += 1
        if fault == "clock_failure" and ticks == 9:
            raise OSError("clock failure")
        return ticks * 1000

    result = run(tmp_path, owner=owner, backend=ExitingBackend, clock=clock)
    assert result["exit_code"] == 0 and result["cleanup_confirmed"]
    assert result["terminal_probe"]["omitted_from_live_samples"]
    assert result["terminal_probe"]["reason"] == "exact_root_exit_confirmed_after_read"
    assert result["terminal_probe"]["snapshot_complete"] is False
    assert result["sampling"]["sample_count"] == 3
    assert result["observation_valid"] is (fault is None)
    if fault in {"native_throw", "clock_failure"}:
        assert "observation_terminal_probe_failed" in result["codes"]


def test_missing_root_while_alive_remains_invalid(tmp_path):
    class Missing(Backend):
        calls = 0

        def snapshot(self, root, tracked):
            self.calls += 1
            return ProcessSnapshot((), False) if self.calls == 2 else super().snapshot(root, tracked)

    result = run(tmp_path, backend=Missing)
    assert result["exit_code"] == 0 and not result["observation_valid"]
    assert result["terminal_probe"] is None
    assert "root_unobserved" in result["sampling"]["incomplete_codes"]


def test_natural_root_exit_with_residual_tree_is_invalid_even_after_cleanup(tmp_path):
    owner = Owner()
    owner.active_count = lambda: 2
    result = run(tmp_path, owner=owner)
    assert result["exit_code"] == 0 and result["cleanup_confirmed"]
    assert result["active_processes_at_root_exit"] == 2 and result["residual_tree_at_root_exit"]
    assert not result["observation_valid"]
    assert "observation_residual_tree_at_root_exit" in result["codes"]


def test_atomic_creation_has_job_and_handle_list_without_cap_flags(tmp_path):
    calls = []

    class API:
        def InitializeProcThreadAttributeList(self, buffer, count, flags, required):
            ct.cast(required, ct.POINTER(observer.envelope._SIZE))[0] = 64
            return bool(buffer)

        def UpdateProcThreadAttribute(self, _attrs, _flags, kind, *_args):
            calls.append(kind)
            return True

        def CreateProcessW(self, _exe, _cmd, _ps, _ts, inherit, flags, _env, cwd, _si, result):
            assert inherit and cwd == str(tmp_path)
            assert flags & observer._CREATE_SUSPENDED
            assert flags & observer._DETACHED_PROCESS
            assert not flags & observer.envelope._CREATE_NO_WINDOW
            assert flags & observer.envelope._EXTENDED_STARTUPINFO_PRESENT
            assert not flags & 0x01000000  # no breakaway
            value = ct.cast(result, ct.POINTER(observer.envelope._ProcessInformation)).contents
            value.process, value.thread, value.pid = 10, 11, 123
            return True

        def IsProcessInJob(self, _process, job, result):
            assert job == 9
            ct.cast(result, ct.POINTER(ct.c_int32))[0] = 1
            return True

        def DeleteProcThreadAttributeList(self, _attrs):
            calls.append("deleted")

    owner = observer._Owner()
    owner.api = API()
    owner.job = type("Job", (), {"job": 9})()
    owner._duplicate_stdio = lambda: setattr(owner, "duplicates", [2, 3, 4])
    owner._close_duplicates = lambda: calls.append("duplicates_closed")
    owner.launch((sys.executable, "-c", "pass"), environment={"X": "Y"}, cwd=tmp_path)
    assert calls == [observer.envelope._JOB_LIST, observer.envelope._HANDLE_LIST,
                     "deleted", "duplicates_closed"]
    assert (owner.process, owner.thread, owner.pid) == (10, 11, 123)


@pytest.mark.skipif(os.name != "nt", reason="Windows atomic Job ownership smoke")
def test_native_child_grandchild_uncapped_cleanup(tmp_path):
    pid_path = tmp_path / "grandchild.pid"
    script = tmp_path / "tiny_child.py"
    script.write_text(
        "import pathlib,subprocess,sys,time\n"
        "child=subprocess.Popen([sys.executable,'-c','import time; time.sleep(30)'])\n"
        f"pathlib.Path({str(pid_path)!r}).write_text(str(child.pid))\n"
        "time.sleep(0.7)\n", encoding="utf-8",
    )
    result = observer.observe_process((sys.executable, "-I", str(script)),
                                      environment=dict(os.environ), cwd=tmp_path)
    (tmp_path / "observation.json").write_text(json.dumps(result, indent=2), encoding="utf-8")
    assert result["exit_code"] == 0 and result["cleanup_confirmed"]
    assert result["memory_limit_bytes"] is result["workload_deadline_seconds"] is None
    assert result["peak_sampled_tree_rss_bytes"] > 0
    assert pid_path.is_file()
    assert result["residual_tree_at_root_exit"] and not result["observation_valid"]
    # The exact Job's active count reached zero before its handle was closed;
    # never kill or inspect a possibly reused PID to establish cleanup.
    assert not observer._UNREAPED and not observer.envelope._unreaped_commands
