"""Opt-in OS worker-tree memory limits, not an RSS sandbox.

Each reusable slot owns a Windows Job Object or an explicitly delegated Linux
cgroup-v2 leaf. Only its worker joins, before the user initializer; descendants
inherit membership. Python bootstrap, the controller and browsers are outside
this boundary. Windows reports committed memory; Linux reports cgroup charges.
Windows hard-limit messages are best effort; an early-stop threshold and explicit
MemoryError handling add failure evidence.
"""

from __future__ import annotations

import ctypes as ct
import mmap
import os
import sys
import time
import uuid
from dataclasses import dataclass
from typing import TYPE_CHECKING, Protocol, TypeVar, cast

from bundleInspector.storage.worker_transport import WorkerResourceError

if TYPE_CHECKING:
    from bundleInspector.core.windows_platform_types import WindowsCTypes
    from bundleInspector.core.worker_memory_linux import LinuxMemoryJobSpec

_StructureT = TypeVar("_StructureT", bound=ct.Structure)

_DWORD = ct.c_uint32
_SIZE = ct.c_size_t
_HANDLE = ct.c_void_p
_JOB_MEMORY = 0x200
_KILL_ON_CLOSE = 0x2000
_LIMIT_FLAGS = _JOB_MEMORY | _KILL_ON_CLOSE
_MEMORY_MESSAGES = {9, 10, 11}  # process limit, job limit, notification limit


class _BasicLimit(ct.Structure):
    _fields_ = [
        ("process_time", ct.c_int64),
        ("job_time", ct.c_int64),
        ("flags", _DWORD),
        ("min_working_set", _SIZE),
        ("max_working_set", _SIZE),
        ("active_limit", _DWORD),
        ("affinity", _SIZE),
        ("priority", _DWORD),
        ("scheduling", _DWORD),
    ]


class _ExtendedLimit(ct.Structure):
    _fields_ = [
        ("basic", _BasicLimit),
        ("io", ct.c_uint64 * 6),
        ("process_memory", _SIZE),
        ("job_memory", _SIZE),
        ("peak_process", _SIZE),
        ("peak_job", _SIZE),
    ]


class _NotificationLimit(ct.Structure):
    _fields_ = [
        ("read", ct.c_uint64),
        ("write", ct.c_uint64),
        ("job_time", ct.c_int64),
        ("job_memory", ct.c_uint64),
        ("tolerance", _DWORD),
        ("interval", _DWORD),
        ("flags", _DWORD),
    ]


class _Accounting(ct.Structure):
    _fields_ = [
        ("times", ct.c_int64 * 4),
        ("page_faults", _DWORD),
        ("total", _DWORD),
        ("active", _DWORD),
        ("terminated", _DWORD),
    ]


class _ProcessIdList(ct.Structure):
    _fields_ = [("assigned", _DWORD), ("listed", _DWORD), ("ids", _SIZE * 2)]


class _PortAssociation(ct.Structure):
    _fields_ = [("key", _HANDLE), ("port", _HANDLE)]


def _api() -> ct.CDLL:
    if os.name != "nt":
        raise WorkerResourceError("asset_os_memory_limit_unavailable")
    api = cast("WindowsCTypes", ct).WinDLL("kernel32", use_last_error=True)
    signatures = {
        "CreateJobObjectW": ([_HANDLE, ct.c_wchar_p], _HANDLE),
        "OpenJobObjectW": ([_DWORD, ct.c_int32, ct.c_wchar_p], _HANDLE),
        "SetInformationJobObject": ([_HANDLE, ct.c_int, _HANDLE, _DWORD], ct.c_int32),
        "QueryInformationJobObject": (
            [_HANDLE, ct.c_int, _HANDLE, _DWORD, ct.POINTER(_DWORD)],
            ct.c_int32,
        ),
        "GetCurrentProcess": ([], _HANDLE),
        "AssignProcessToJobObject": ([_HANDLE, _HANDLE], ct.c_int32),
        "IsProcessInJob": ([_HANDLE, _HANDLE, ct.POINTER(ct.c_int32)], ct.c_int32),
        "TerminateJobObject": ([_HANDLE, _DWORD], ct.c_int32),
        "CloseHandle": ([_HANDLE], ct.c_int32),
        "CreateIoCompletionPort": ([_HANDLE, _HANDLE, _SIZE, _DWORD], _HANDLE),
        "GetQueuedCompletionStatus": (
            [_HANDLE, ct.POINTER(_DWORD), ct.POINTER(_SIZE), ct.POINTER(_HANDLE), _DWORD],
            ct.c_int32,
        ),
    }
    for name, (args, result) in signatures.items():
        function = getattr(api, name)
        function.argtypes, function.restype = args, result
    return api


def _set(api: ct.CDLL, job: int, information_class: int, value: ct.Structure) -> None:
    if not api.SetInformationJobObject(job, information_class, ct.byref(value), ct.sizeof(value)):
        raise WorkerResourceError("asset_os_memory_limit_unavailable")


def _query(
    api: ct.CDLL, job: int | None, information_class: int, structure: type[_StructureT],
) -> _StructureT:
    """One piece of information about a job; ``None`` is the job of this process."""
    value = structure()
    returned = _DWORD()
    if not api.QueryInformationJobObject(
        job, information_class, ct.byref(value), ct.sizeof(value), ct.byref(returned)
    ) or returned.value != ct.sizeof(value):
        raise WorkerResourceError("asset_os_memory_monitor_failed")
    return value


@dataclass(frozen=True)
class MemoryJobSpec:
    name: str
    limit_bytes: int


class MemoryJob(Protocol):
    @property
    def spec(self) -> MemoryJobSpec | LinuxMemoryJobSpec | None: ...

    def check(self) -> None: ...

    def bind_worker(self, pid: int) -> None: ...

    def ensure_quiescent(self) -> None: ...

    def close(self, grace: float) -> None: ...


def create_memory_job(
    limit_bytes: int, *, cgroup_parent: str | None = None, startup_timeout: float = 15.0
) -> MemoryJob:
    """Select an explicit native cap, never an unrestricted fallback."""
    if os.name == "nt":
        return WindowsMemoryJob(limit_bytes)
    if sys.platform == "linux":
        # An outer command leaf already owns controller/browser/worker charges.
        # Creating a separately delegated worker leaf could migrate work outside
        # that boundary, including after configuration changed post-preflight.
        if os.environ.get("BUNDLEINSPECTOR_COMMAND_CGROUP") == "1" or cgroup_parent is None:
            raise WorkerResourceError("asset_os_memory_limit_unavailable")
        from bundleInspector.core.worker_memory_linux import LinuxMemoryJob

        return LinuxMemoryJob(
            limit_bytes, cgroup_parent=cgroup_parent, startup_timeout=startup_timeout
        )
    raise WorkerResourceError("asset_os_memory_limit_unavailable")


def join_memory_job(spec: MemoryJobSpec | LinuxMemoryJobSpec) -> None:
    """Called only in a trusted worker. No parent/controller process is assigned."""
    if type(spec) is not MemoryJobSpec:
        from bundleInspector.core.worker_memory_linux import (
            LinuxMemoryJobSpec,
            join_linux_memory_job,
        )

        if type(spec) is not LinuxMemoryJobSpec:
            raise WorkerResourceError("asset_os_memory_limit_unavailable")
        join_linux_memory_job(spec)
        return
    api = _api()
    job = api.OpenJobObjectW(0x1 | 0x4, False, spec.name)  # assign + query, no mutation
    if not job:
        raise WorkerResourceError("asset_os_memory_limit_unavailable")
    try:
        info = _query(api, job, 9, _ExtendedLimit)
        if info.basic.flags != _LIMIT_FLAGS or info.job_memory != spec.limit_bytes:
            raise WorkerResourceError("asset_os_memory_limit_unavailable")
        process = api.GetCurrentProcess()
        member = ct.c_int32()
        if (
            not api.AssignProcessToJobObject(job, process)
            or not api.IsProcessInJob(process, job, ct.byref(member))
            or not member.value
        ):
            raise WorkerResourceError("asset_os_memory_limit_unavailable")
    finally:
        # Parent is sole long-lived owner: parent death closes the last handle.
        if not api.CloseHandle(job):
            raise WorkerResourceError("asset_os_memory_limit_unavailable")


class MemoryJobCleanupError(RuntimeError):
    def __init__(self) -> None:
        super().__init__("asset_os_memory_cleanup_failed")


_unreaped_jobs: list[WindowsMemoryJob] = []


class WindowsMemoryJob:
    """Parent-owned, per-slot job and completion port. Never kill by bare PID."""

    def __init__(self, limit_bytes: int) -> None:
        if type(limit_bytes) is not int or not 1 <= limit_bytes <= 65536 * 1024 * 1024:
            raise ValueError("worker_memory_limit_bytes_invalid")
        self.api = _api()
        self.spec = MemoryJobSpec(f"Local\\BundleInspector-{uuid.uuid4().hex}", limit_bytes)
        self.job = self.port = None
        self.worker_pid: int | None = None
        self.breached = False
        # Guaranteed notification is an early-stop policy at 90%, not another
        # hard limit. The full specified limit still constrains native commits.
        self.notification_bytes = max(
            mmap.PAGESIZE, (limit_bytes * 9 // 10) // mmap.PAGESIZE * mmap.PAGESIZE
        )
        try:
            cast("WindowsCTypes", ct).set_last_error(0)
            self.job = self.api.CreateJobObjectW(None, self.spec.name)
            if not self.job or cast("WindowsCTypes", ct).get_last_error() == 183:  # never reuse an existing object
                raise WorkerResourceError("asset_os_memory_limit_unavailable")
            self.port = self.api.CreateIoCompletionPort(_HANDLE(-1), None, 0, 1)
            if not self.port:
                raise WorkerResourceError("asset_os_memory_limit_unavailable")
            _set(self.api, self.job, 7, _PortAssociation(1, self.port))
            limits = _ExtendedLimit()
            limits.basic.flags = _LIMIT_FLAGS
            limits.job_memory = limit_bytes
            _set(self.api, self.job, 9, limits)
            notification = _NotificationLimit()
            notification.flags = _JOB_MEMORY
            notification.job_memory = self.notification_bytes
            _set(self.api, self.job, 12, notification)
            confirmed = _query(self.api, self.job, 9, _ExtendedLimit)
            if confirmed.basic.flags != _LIMIT_FLAGS or confirmed.job_memory != limit_bytes:
                raise WorkerResourceError("asset_os_memory_limit_unavailable")
        except BaseException:
            # No child has received this job name yet; no process can be owned.
            try:
                self._close_handles()
            except MemoryJobCleanupError:
                _unreaped_jobs.append(self)
                raise
            raise

    def _close_handles(self) -> None:
        failed = False
        for name in ("job", "port"):
            handle = getattr(self, name)
            if handle:
                if self.api.CloseHandle(handle):
                    setattr(self, name, None)
                else:
                    failed = True
        if failed:
            raise MemoryJobCleanupError()

    def check(self) -> None:
        if self.breached:
            raise WorkerResourceError("asset_os_memory_limit")
        if not self.job or not self.port:
            raise WorkerResourceError("asset_os_memory_monitor_failed")
        for _ in range(1024):
            message, key, overlapped = _DWORD(), _SIZE(), _HANDLE()
            if not self.api.GetQueuedCompletionStatus(
                self.port, ct.byref(message), ct.byref(key), ct.byref(overlapped), 0
            ):
                if cast("WindowsCTypes", ct).get_last_error() == 258:  # nonblocking empty queue
                    break
                raise WorkerResourceError("asset_os_memory_monitor_failed")
            if key.value != 1:
                raise WorkerResourceError("asset_os_memory_monitor_failed")
            if message.value in _MEMORY_MESSAGES:
                self.breached = True
                raise WorkerResourceError("asset_os_memory_limit")
        else:
            raise WorkerResourceError("asset_os_memory_monitor_failed")
        # Also catch threshold use even if a message has not arrived yet. This
        # native lifetime peak is not sampled RSS and is not a performance claim.
        info = _query(self.api, self.job, 9, _ExtendedLimit)
        if info.basic.flags != _LIMIT_FLAGS or info.job_memory != self.spec.limit_bytes:
            raise WorkerResourceError("asset_os_memory_monitor_failed")
        if info.peak_job > self.notification_bytes:
            self.breached = True
            raise WorkerResourceError("asset_os_memory_limit")

    def bind_worker(self, pid: int) -> None:
        if type(pid) is not int or pid <= 0 or self.worker_pid not in (None, pid):
            raise WorkerResourceError("asset_os_memory_monitor_failed")
        self.worker_pid = pid
        self.ensure_quiescent()

    def ensure_quiescent(self) -> None:
        self.check()
        if self.job is None:
            raise WorkerResourceError("asset_os_memory_monitor_failed")
        # A successful call must not leave descendants doing unacknowledged work
        # while this reusable slot admits another asset.
        if _query(self.api, self.job, 1, _Accounting).active != 1:
            raise WorkerResourceError("asset_worker_descendants_remaining")
        if self.worker_pid is None:
            raise WorkerResourceError("asset_os_memory_monitor_failed")
        members, returned = _ProcessIdList(), _DWORD()
        if not self.api.QueryInformationJobObject(
            self.job, 3, ct.byref(members), ct.sizeof(members), ct.byref(returned)
        ):
            code = (
                "asset_worker_descendants_remaining"
                if cast("WindowsCTypes", ct).get_last_error() == 234
                else "asset_os_memory_monitor_failed"
            )
            raise WorkerResourceError(code)
        if not _ProcessIdList.ids.offset + ct.sizeof(_SIZE) <= returned.value <= ct.sizeof(members):
            raise WorkerResourceError("asset_os_memory_monitor_failed")
        if members.assigned != 1 or members.listed != 1 or members.ids[0] != self.worker_pid:
            raise WorkerResourceError("asset_worker_descendants_remaining")

    def close(self, grace: float) -> None:
        if not self.job:
            self._close_handles()
            return
        try:
            if not self.api.TerminateJobObject(self.job, 1):
                raise MemoryJobCleanupError()
            deadline = time.monotonic() + grace
            while _query(self.api, self.job, 1, _Accounting).active:
                if time.monotonic() >= deadline:
                    raise MemoryJobCleanupError()
                time.sleep(0.01)
            self._close_handles()
        except BaseException as exc:
            # Retain ownership after uncertain cleanup; caller prevents further
            # admission and must not unlink files a remaining descendant may own.
            if self not in _unreaped_jobs:
                _unreaped_jobs.append(self)
            raise MemoryJobCleanupError() from exc
