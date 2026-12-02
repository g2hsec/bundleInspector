"""Uncapped Windows process ownership and external sampled RSS diagnostics.

The Job Object supplies creation-time ownership and cleanup, never a resource
budget. RSS is sampled, non-atomic and may count shared pages more than once.
The observer is outside the measured tree. Linux ownership is unsupported here.
"""

from __future__ import annotations

import ctypes as ct
import math
import os
import subprocess
import threading
import time
from pathlib import Path

from bundleInspector.core import command_envelope as envelope
from bundleInspector.core import worker_memory as memory
from bundleInspector.core.process_tree_observer import _OwnedWindowsJobBackend
from scripts.benchmark_pipeline import (
    NativeProcessBackend,
    ProcessPoint,
    ProcessSnapshot,
    ProcessTreeSampler,
)

_KILL_ON_CLOSE = 0x2000
_CREATE_SUSPENDED = 0x4
_DETACHED_PROCESS = 0x8
_CREATE_UNICODE_ENVIRONMENT = 0x400
_INTERVAL_NS = 100_000_000
_MAX_GAP_NS = 1_000_000_000
_UNREAPED = []


class ObservationError(RuntimeError):
    """A fixed, source-free failure code."""


class _ObservationJob:
    def __init__(self):
        self.api = envelope._launch_api(memory._api())
        self.job = None
        self.api.ResumeThread.argtypes = [ct.c_void_p]
        self.api.ResumeThread.restype = ct.c_uint32
        try:
            self.job = self.api.CreateJobObjectW(None, None)
            if not self.job:
                raise ObservationError("observation_job_create_failed")
            limits = memory._ExtendedLimit()
            limits.basic.flags = _KILL_ON_CLOSE
            memory._set(self.api, self.job, 9, limits)
            self.check()
        except BaseException:
            self.close(2.0)
            raise

    def check(self):
        info = memory._query(self.api, self.job, 9, memory._ExtendedLimit)
        if (info.basic.flags != _KILL_ON_CLOSE or info.job_memory or info.process_memory
                or info.basic.job_time or info.basic.process_time or info.basic.active_limit):
            raise ObservationError("observation_job_policy_changed")

    def close(self, grace):
        if not self.job:
            return
        try:
            if not self.api.TerminateJobObject(self.job, 1):
                raise ObservationError("observation_cleanup_failed")
            deadline = time.monotonic() + grace
            while memory._query(self.api, self.job, 1, memory._Accounting).active:
                if time.monotonic() >= deadline:
                    raise ObservationError("observation_cleanup_failed")
                time.sleep(0.01)
            if not self.api.CloseHandle(self.job):
                raise ObservationError("observation_cleanup_failed")
            self.job = None
        except BaseException:
            if self not in _UNREAPED:
                _UNREAPED.append(self)
            raise
        if self in _UNREAPED:
            _UNREAPED.remove(self)


class _Owner(envelope._OwnedCommand):
    def __init__(self):
        super().__init__()
        self._observation_lock = threading.RLock()
        self._observer_backend = None
        self._observation_closed = False

    def _observation_backend(self):
        with self._observation_lock:
            if self._observation_closed:
                raise ObservationError("observation_owner_closed")
            if self._observer_backend is None:
                self._observer_backend = _OwnedWindowsJobBackend(
                    job_handle=self.job.job, root_process_handle=self.process,
                    root_pid=self.pid, lifetime_lock=self._observation_lock,
                )
            return self._observer_backend

    def close(self, grace):
        failed = False
        with self._observation_lock:
            self._observation_closed = True
            backend = self._observer_backend
            if backend is not None:
                try:
                    backend.revoke()
                except BaseException:
                    failed = True
        # Always attempt exact Job termination even when observer cleanup fails.
        try:
            super().close(grace)
        except BaseException:
            failed = True
        if backend is not None:
            try:
                failed = not backend.close() or failed
            except BaseException:
                failed = True
        if failed:
            if self not in envelope._unreaped_commands:
                envelope._unreaped_commands.append(self)
            raise ObservationError("observation_cleanup_failed")

    def setup(self):
        if os.name != "nt" or _UNREAPED or envelope._unreaped_commands:
            raise ObservationError("observation_ownership_unavailable")
        self.job = _ObservationJob()
        self.api = self.job.api

    def launch(self, argv, *, environment, cwd):
        """Atomic job assignment; retain the suspended primary thread for sampling."""
        self._duplicate_stdio()
        size = envelope._SIZE()
        self.api.InitializeProcThreadAttributeList(None, 2, 0, ct.byref(size))
        if not 1 <= size.value <= 65536:
            raise ObservationError("observation_creation_failed")
        attributes = ct.create_string_buffer(size.value)
        initialized = False
        try:
            if not self.api.InitializeProcThreadAttributeList(attributes, 2, 0, ct.byref(size)):
                raise ObservationError("observation_creation_failed")
            initialized = True
            jobs = (envelope._HANDLE * 1)(self.job.job)
            handles = (envelope._HANDLE * len(self.duplicates))(*self.duplicates)
            for kind, value in ((envelope._JOB_LIST, jobs), (envelope._HANDLE_LIST, handles)):
                if not self.api.UpdateProcThreadAttribute(
                    attributes, 0, kind, value, ct.sizeof(value), None, None,
                ):
                    raise ObservationError("observation_creation_failed")
            startup = envelope._StartupInfoEx()
            startup.startup.cb = ct.sizeof(startup)
            startup.startup.flags = 0x100 | 0x1
            startup.startup.stdin, startup.startup.stdout, startup.startup.stderr = self.duplicates
            startup.attributes = ct.cast(attributes, envelope._HANDLE)
            process = envelope._ProcessInformation()
            command = ct.create_unicode_buffer(subprocess.list2cmdline(argv))
            block = ct.create_unicode_buffer("\0".join(
                f"{key}={value}" for key, value in sorted(environment.items(), key=lambda x: x[0].upper())
            ) + "\0\0")
            flags = (envelope._EXTENDED_STARTUPINFO_PRESENT | _DETACHED_PROCESS
                     | _CREATE_SUSPENDED | _CREATE_UNICODE_ENVIRONMENT)
            try:
                created = self.api.CreateProcessW(
                    argv[0], command, None, None, True, flags,
                    block, str(cwd), ct.byref(startup), ct.byref(process),
                )
            finally:
                self.process, self.thread = process.process, process.thread
                self.pid = process.pid or None
            if not created or not self.process or not self.thread or self.pid is None:
                raise ObservationError("observation_creation_failed")
            member = ct.c_int32()
            if not self.api.IsProcessInJob(self.process, self.job.job, ct.byref(member)) or not member.value:
                raise ObservationError("observation_ownership_unverified")
        finally:
            if initialized:
                self.api.DeleteProcThreadAttributeList(attributes)
            self._close_duplicates()

    def resume(self):
        if self.api.ResumeThread(self.thread) != 1:
            raise ObservationError("observation_resume_failed")
        if not self.api.CloseHandle(self.thread):
            raise ObservationError("observation_thread_close_failed")
        self.thread = None

    def check(self):
        self.job.check()


    def active_count(self):
        return int(memory._query(self.api, self.job.job, 1, memory._Accounting).active)


class _RunningTreeSampler(ProcessTreeSampler):
    """Keep a process-exit race as a separate, explicitly censored read."""

    def __init__(self, *args, owner, **kwargs):
        super().__init__(*args, **kwargs)
        self.owner = owner
        self.terminal_probe = None
        self.terminal_exit_code = None
        self.terminal_fault = False

    def _record(self, snapshot, began, ended, codes):
        code = self.owner.wait(0)
        if code is None:
            return super()._record(snapshot, began, ended, codes)
        valid_clock = (type(began) is int and type(ended) is int and 0 <= began <= ended
                       and (self._last_sample is None or ended >= self._last_sample))
        valid_shape = (isinstance(snapshot, ProcessSnapshot) and type(snapshot.processes) is tuple
                       and type(snapshot.complete) is bool
                       and all(isinstance(point, ProcessPoint) and all(
                           type(value) is int and minimum <= value <= 2**63 - 1
                           for value, minimum in ((point.pid, 1), (point.parent_pid, 0),
                                                  (point.birth_id, 0), (point.rss_bytes, 0)))
                               for point in snapshot.processes))
        self.terminal_fault = bool(codes) or not valid_clock or not valid_shape
        self.terminal_exit_code = code
        self.terminal_probe = {
            "reason": "exact_root_exit_confirmed_after_read", "omitted_from_live_samples": True,
            "read_started_ns": began, "read_ended_ns": ended,
            "read_window_ns": ended - began if valid_clock else None,
            "snapshot_complete": snapshot.complete if valid_shape else None,
            "observed_process_count": len(snapshot.processes) if valid_shape else None,
            "root_observed": any(point.pid == self._root_pid for point in snapshot.processes) if valid_shape else None,
            "codes": sorted(codes), "clock_valid": valid_clock, "shape_valid": valid_shape,
        }


class _Samples:
    def __init__(self):
        self.count = 0
        self.peak = self.first = self.last = None
        self.max_gap = 0
        self.incomplete_seen = False

    def incomplete(self, _code):
        self.incomplete_seen = True

    def memory_sample(self, rss_bytes, *, timestamp_ns, process_count, complete):
        if self.last is not None:
            self.max_gap = max(self.max_gap, timestamp_ns - self.last)
        self.first = timestamp_ns if self.first is None else self.first
        self.last = timestamp_ns
        self.peak = max(self.peak or 0, rss_bytes)
        self.count += 1
        self.incomplete_seen |= not complete


def observe_process(argv, *, environment, cwd, owner_factory=_Owner,
                    backend_factory=NativeProcessBackend, clock=time.perf_counter_ns):
    """Run one owned child without a workload deadline or memory/CPU cap.

    The child exit code remains authoritative even when observation fails.
    Cancellation and uncertain process-wait failures still clean the exact job.
    Cleanup has a finite grace; this is not a deadline on the workload.
    """
    envelope._validate_argv(argv)
    cwd = Path(cwd).resolve(strict=True)
    if (type(environment) is not dict or any(
        type(k) is not str or not k or "=" in k or "\0" in k
        or type(v) is not str or "\0" in v for k, v in environment.items()
    ) or len({k.upper() for k in environment}) != len(environment)):
        raise ValueError("observation_environment_invalid")
    owner, sampler, samples = owner_factory(), None, _Samples()
    codes = set()
    launched = resumed = exited = None
    status, exit_code, cleanup = "start_failed", None, False
    sampling = None
    active_at_exit = None

    def observed_time():
        try:
            value = clock()
            if type(value) is int and value >= 0:
                return value
        except Exception:
            pass
        codes.add("observation_clock_failed")
        return None

    try:
        owner.setup()
        launched = observed_time()
        owner.launch(argv, environment=environment, cwd=cwd)
        try:
            backend = (owner._observation_backend()
                       if owner_factory is _Owner and type(owner) is _Owner
                       and backend_factory is NativeProcessBackend else backend_factory())
            sampler = _RunningTreeSampler(samples, root_pid=owner.pid, backend=backend, clock=clock, owner=owner)
            sampler.sample_once()
        except Exception:
            codes.add("observation_sampler_failed")
        resumed = observed_time()
        owner.resume()
        status = "running"
        next_sample = time.monotonic() + _INTERVAL_NS / 1_000_000_000
        while True:
            wait_ms = max(1, min(100, math.ceil((next_sample - time.monotonic()) * 1000)))
            exit_code = owner.wait(wait_ms)
            if exit_code is not None:
                exited = observed_time()
                status = "process_exited"
                break
            try:
                owner.check()
            except Exception:
                codes.add("observation_ownership_check_failed")
            if sampler is not None:
                try:
                    sampler.sample_once()
                    if sampler.terminal_exit_code is not None:
                        exit_code = sampler.terminal_exit_code
                        exited = observed_time()
                        status = "process_exited"
                        break
                except Exception:
                    codes.add("observation_sampler_failed")
            next_sample += _INTERVAL_NS / 1_000_000_000
            if next_sample <= time.monotonic():
                next_sample = time.monotonic()
        try:
            active_at_exit = owner.active_count()
            if type(active_at_exit) is not int or active_at_exit < 0:
                raise ValueError("invalid_active_count")
            if active_at_exit:
                codes.add("observation_residual_tree_at_root_exit")
        except Exception:
            codes.add("observation_terminal_tree_unverified")
    except KeyboardInterrupt:
        status = "cancelled"
        codes.add("observation_cancelled")
    except Exception:
        codes.add("observation_process_failed")
        status = "start_failed" if status == "start_failed" else "wait_failed"
    finally:
        if sampler is not None:
            try:
                sampling = sampler.stop()
                if sampler.terminal_fault:
                    codes.add("observation_terminal_probe_failed")
            except Exception:
                codes.add("observation_sampler_failed")
        try:
            owner.close(2.0)
            cleanup = not _UNREAPED and not envelope._unreaped_commands
            if not cleanup:
                codes.add("observation_cleanup_failed")
        except BaseException:
            codes.add("observation_cleanup_failed")
    initial_gap = None if launched is None or samples.first is None else samples.first - launched
    terminal_gap = None if exited is None or samples.last is None else exited - samples.last
    gap = max((v for v in (initial_gap, terminal_gap, samples.max_gap) if v is not None), default=None)
    ordered_times = (launched, samples.first, resumed, samples.last, exited)
    if (any(value is None for value in ordered_times)
            or any(left > right for left, right in zip(ordered_times, ordered_times[1:], strict=False))):
        codes.add("observation_clock_order_invalid")
    if sampler is not None and sampler.terminal_probe is not None:
        terminal_times = (samples.last, sampler.terminal_probe["read_started_ns"],
                          sampler.terminal_probe["read_ended_ns"], exited)
        if (any(type(value) is not int for value in terminal_times)
                or any(left > right for left, right in zip(terminal_times, terminal_times[1:], strict=False))):
            codes.add("observation_clock_order_invalid")
    if samples.count < 2:
        codes.add("observation_insufficient_samples")
    if gap is None or any(value is None or not 0 <= value <= _MAX_GAP_NS
                          for value in (initial_gap, terminal_gap, samples.max_gap)):
        codes.add("observation_sample_gap")
    if sampling is None or not sampling["complete"] or samples.incomplete_seen:
        codes.add("observation_incomplete_samples")
    return {
        "schema": "RealCorpusProcessObservation/v1", "status": status, "exit_code": exit_code,
        "cleanup_confirmed": cleanup, "observation_valid": not codes and cleanup and status == "process_exited",
        "codes": sorted(codes), "launch_started_ns": launched, "resume_requested_ns": resumed,
        "exit_observed_ns": exited,
        "launch_to_exit_wall_ns": None if launched is None or exited is None or exited < launched else exited - launched,
        "suspended_setup_ns": None if launched is None or resumed is None or resumed < launched else resumed - launched,
        "initial_sample_gap_ns": initial_gap, "terminal_sample_gap_ns": terminal_gap,
        "max_sample_gap_ns": gap, "peak_sampled_tree_rss_bytes": samples.peak,
        "sampling": sampling, "ownership": "atomic_windows_job_list",
        "creation_mode": "detached_process_explicit_stdio",
        "terminal_probe": None if sampler is None else sampler.terminal_probe,
        "active_processes_at_root_exit": active_at_exit,
        "residual_tree_at_root_exit": None if active_at_exit is None else active_at_exit > 0,
        "memory_limit_bytes": None, "cpu_limit_seconds": None, "workload_deadline_seconds": None,
        "observer_in_measured_tree": False, "os_memory_accounting": False,
        "complete_lifetime_peak_claim": False,
        "terminal_coverage": "last_live_sample_to_exit_observation_gap_no_post_exit_tree_sample",
    }
