"""Opt-in command-tree memory ownership with platform-specific accounting.

The supervisor stays outside the owned child boundary. On Windows the child
interpreter, controller, browsers and workers enter one Job Object atomically
at creation. Linux delegates to a verified pre-exec cgroup leaf and optionally
checks a pre-existing outer service boundary. These account for committed
memory or cgroup charges respectively, not RSS, and are not a sandbox.
"""

from __future__ import annotations

import ctypes as ct
import math
import os
import subprocess
import sys
import time
from collections.abc import Callable
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, TypedDict, cast

from bundleInspector.core import worker_memory as memory
from bundleInspector.core.command_startup import (
    StartupChannel,
    StartupCleanupError,
    StartupError,
    validate_timeout,
)

if TYPE_CHECKING:
    from bundleInspector.core.command_host_boundary import HostBoundary
    from bundleInspector.core.command_host_windows import WindowsHostBoundary
    from bundleInspector.core.windows_platform_types import WindowsCRT, WindowsCTypes


class _LinuxCommandOptions(TypedDict, total=False):
    on_started: Callable[[int], None] | None
    on_preflight: Callable[[int, bytes], None]
    startup_timeout: float
    stop_grace: float
    host_boundary: HostBoundary
    timeout_s: float

COMMAND_OUTCOME_STATUSES = (
    "process_exited", "start_failed", "resource_limit", "monitor_failed",
    "cancelled", "cleanup_failed", "status_failed", "timed_out",
)
COMMAND_OUTCOME_CODES = (
    "command_memory_limit_unavailable", "command_start_failed", "command_memory_limit",
    "command_memory_monitor_failed", "command_cancelled", "command_cleanup_failed",
    "command_status_failed", "command_arguments_invalid", "command_timeout",
)

_DWORD = ct.c_uint32
_HANDLE = ct.c_void_p
_SIZE = ct.c_size_t
_WAIT_OBJECT_0 = 0
_WAIT_TIMEOUT = 258
_JOB_LIST = 0x0002000D
_HANDLE_LIST = 0x00020002
_EXTENDED_STARTUPINFO_PRESENT = 0x00080000
_CREATE_NO_WINDOW = 0x08000000
_CREATE_NEW_PROCESS_GROUP = 0x00000200


@dataclass(frozen=True, slots=True)
class CommandOutcome:
    status: str
    exit_code: int | None
    child_pid: int | None
    peak_committed_bytes: int | None
    cleanup_confirmed: bool
    code: str | None = None
    backend: str = "windows-job-object"
    memory_metric: str = "committed_bytes"
    peak_memory_bytes: int | None = None
    host_boundary_backend: str | None = None
    host_memory_metric: str | None = None
    host_memory_limit_bytes: int | None = None
    host_peak_memory_bytes: int | None = None


class _CommandFailure(RuntimeError):
    def __init__(self, status: str, code: str) -> None:
        self.status, self.code = status, code
        super().__init__(code)


def _validate_command_timeout(timeout_s: float | None) -> float | None:
    if timeout_s is None:
        return None
    if type(timeout_s) not in (int, float) or not math.isfinite(timeout_s) or not 0 < timeout_s <= 3600:
        raise ValueError("command_timeout_invalid")
    return float(timeout_s)


class _CommandDeadline:
    """Wall deadline for execution; exact-owner cleanup has its own grace period."""

    def __init__(self, timeout_s: float | None) -> None:
        self.expires = None if timeout_s is None else time.monotonic() + timeout_s

    def check(self) -> None:
        if self.expires is not None and time.monotonic() >= self.expires:
            raise _CommandFailure("timed_out", "command_timeout")


class _StartupInfo(ct.Structure):
    _fields_ = [
        ("cb", _DWORD), ("reserved", ct.c_wchar_p), ("desktop", ct.c_wchar_p),
        ("title", ct.c_wchar_p), ("x", _DWORD), ("y", _DWORD),
        ("x_size", _DWORD), ("y_size", _DWORD), ("x_chars", _DWORD),
        ("y_chars", _DWORD), ("fill", _DWORD), ("flags", _DWORD),
        ("show", ct.c_uint16), ("reserved_size", ct.c_uint16),
        ("reserved_bytes", _HANDLE), ("stdin", _HANDLE),
        ("stdout", _HANDLE), ("stderr", _HANDLE),
    ]


class _StartupInfoEx(ct.Structure):
    _fields_ = [("startup", _StartupInfo), ("attributes", _HANDLE)]


class _ProcessInformation(ct.Structure):
    _fields_ = [
        ("process", _HANDLE), ("thread", _HANDLE),
        ("pid", _DWORD), ("tid", _DWORD),
    ]


def _launch_api(api: Any) -> Any:
    signatures = {
        "InitializeProcThreadAttributeList": ([_HANDLE, _DWORD, _DWORD, ct.POINTER(_SIZE)], ct.c_int32),
        "UpdateProcThreadAttribute": (
            [_HANDLE, _DWORD, _SIZE, _HANDLE, _SIZE, _HANDLE, ct.POINTER(_SIZE)], ct.c_int32,
        ),
        "DeleteProcThreadAttributeList": ([_HANDLE], None),
        "CreateProcessW": (
            [ct.c_wchar_p, ct.c_wchar_p, _HANDLE, _HANDLE, ct.c_int32,
             _DWORD, _HANDLE, ct.c_wchar_p, ct.POINTER(_StartupInfoEx),
             ct.POINTER(_ProcessInformation)], ct.c_int32,
        ),
        "GetStdHandle": ([_DWORD], _HANDLE),
        "GetConsoleCP": ([], _DWORD),
        "DuplicateHandle": (
            [_HANDLE, _HANDLE, _HANDLE, ct.POINTER(_HANDLE), _DWORD, ct.c_int32, _DWORD], ct.c_int32,
        ),
        "WaitForSingleObject": ([_HANDLE, _DWORD], _DWORD),
        "GetExitCodeProcess": ([_HANDLE, ct.POINTER(_DWORD)], ct.c_int32),
    }
    for name, (arguments, result) in signatures.items():
        function = getattr(api, name)
        function.argtypes, function.restype = arguments, result
    return api


_unreaped_commands: list[_OwnedCommand] = []


class _OwnedCommand:
    """Own the exact native job/process handles, including incomplete cleanup."""

    def __init__(self, *, host_boundary: WindowsHostBoundary | None = None) -> None:
        self.host_boundary = host_boundary
        self.job: memory.WindowsMemoryJob | None = None
        self.api: Any = None
        self.process: int | None = None
        self.thread: int | None = None
        self.pid: int | None = None
        self.peak: int | None = None
        self.duplicates: list[int | None] = []

    def setup(self, limit_bytes: int) -> None:
        if os.name != "nt":
            raise _CommandFailure("start_failed", "command_memory_limit_unavailable")
        try:
            self.job = memory.WindowsMemoryJob(limit_bytes)
            self.api = _launch_api(self.job.api)
        except memory.MemoryJobCleanupError:
            # The worker backend retains its failed-constructor ownership.
            raise _CommandFailure("cleanup_failed", "command_cleanup_failed") from None
        except BaseException as error:
            if isinstance(error, KeyboardInterrupt):
                raise
            raise _CommandFailure("start_failed", "command_memory_limit_unavailable") from None

    def _duplicate_stdio(self) -> None:
        import msvcrt

        current = self.api.GetCurrentProcess()
        for standard, mode in ((-10, os.O_RDONLY), (-11, os.O_WRONLY), (-12, os.O_WRONLY)):
            source = self.api.GetStdHandle(standard)
            fallback = None
            try:
                if source in (None, 0, _HANDLE(-1).value):
                    fallback = os.open(os.devnull, mode)
                    source = cast("WindowsCRT", msvcrt).get_osfhandle(fallback)
                duplicate = _HANDLE()
                index = len(self.duplicates)
                self.duplicates.append(None)  # allocate ownership before creating a handle
                try:
                    duplicated = self.api.DuplicateHandle(
                        current, source, current, ct.byref(duplicate), 0, True, 2,
                    )
                finally:
                    self.duplicates[index] = duplicate.value
                if not duplicated or not duplicate.value:
                    raise _CommandFailure("start_failed", "command_start_failed")
            finally:
                if fallback is not None:
                    os.close(fallback)

    def _close_duplicates(self) -> None:
        failed: list[int | None] = []
        for handle in self.duplicates:
            if handle and not self.api.CloseHandle(handle):
                failed.append(handle)
        self.duplicates = failed
        if failed:
            raise _CommandFailure("cleanup_failed", "command_cleanup_failed")

    def launch(self, argv: tuple[str, ...], *, inherited_handles: tuple[int, ...] = ()) -> None:
        assert self.job is not None and self.job.job is not None
        self._duplicate_stdio()
        required = _SIZE()
        # The first call fails by contract and supplies the allocation size.
        self.api.InitializeProcThreadAttributeList(None, 2, 0, ct.byref(required))
        if not 1 <= required.value <= 64 * 1024:
            raise _CommandFailure("start_failed", "command_memory_limit_unavailable")
        attributes = ct.create_string_buffer(required.value)
        initialized = False
        try:
            if not self.api.InitializeProcThreadAttributeList(attributes, 2, 0, ct.byref(required)):
                raise _CommandFailure("start_failed", "command_memory_limit_unavailable")
            initialized = True
            jobs = (_HANDLE * 1)(self.job.job)
            handles = (*self.duplicates, *inherited_handles)
            inherited = (_HANDLE * len(handles))(*handles)
            for kind, value in ((_JOB_LIST, jobs), (_HANDLE_LIST, inherited)):
                if not self.api.UpdateProcThreadAttribute(
                    attributes, 0, kind, value, ct.sizeof(value), None, None,
                ):
                    raise _CommandFailure("start_failed", "command_memory_limit_unavailable")
            startup = _StartupInfoEx()
            startup.startup.cb = ct.sizeof(startup)
            startup.startup.flags = 0x100 | 0x1  # explicit standard streams + hidden window
            startup.startup.stdin, startup.startup.stdout, startup.startup.stderr = self.duplicates
            startup.attributes = ct.cast(attributes, _HANDLE)
            process = _ProcessInformation()
            command = ct.create_unicode_buffer(subprocess.list2cmdline(argv))
            # A console process must share the existing console for its inherited
            # console stream handles to work. With no console, suppress creation
            # of a new window. The supervisor alone handles Ctrl+C for its group.
            presentation = (
                _CREATE_NEW_PROCESS_GROUP if self.api.GetConsoleCP() else _CREATE_NO_WINDOW
            )
            try:
                created = self.api.CreateProcessW(
                    argv[0], command, None, None, True,
                    _EXTENDED_STARTUPINFO_PRESENT | presentation,
                    None, None, ct.byref(startup), ct.byref(process),
                )
            finally:
                # ctypes can populate out-parameters before a pending interrupt
                # is raised. Adopt them even when the call itself does not return.
                self.process, self.thread = process.process, process.thread
                self.pid = process.pid or None
            if not created or not self.process or not self.thread or self.pid is None:
                raise _CommandFailure("start_failed", "command_start_failed")
            member = ct.c_int32()
            if not self.api.IsProcessInJob(self.process, self.job.job, ct.byref(member)) or not member.value:
                raise _CommandFailure("monitor_failed", "command_memory_monitor_failed")
        finally:
            if initialized:
                self.api.DeleteProcThreadAttributeList(attributes)
            self._close_duplicates()
        if not self.api.CloseHandle(self.thread):
            raise _CommandFailure("cleanup_failed", "command_cleanup_failed")
        self.thread = None

    def check(self) -> None:
        if self.host_boundary is not None:
            self.host_boundary.check()
        assert self.job is not None
        try:
            if self.job.job is None:
                raise _CommandFailure("monitor_failed", "command_memory_monitor_failed")
            info = memory._query(self.job.api, self.job.job, 9, memory._ExtendedLimit)
            if (
                info.basic.flags != memory._LIMIT_FLAGS
                or info.job_memory != self.job.spec.limit_bytes
                or (self.peak is not None and info.peak_job < self.peak)
            ):
                raise _CommandFailure("monitor_failed", "command_memory_monitor_failed")
            self.peak = int(info.peak_job)
            # Nested worker jobs forward their memory messages to ancestor ports.
            # Their failures must not terminate the whole command. Only this
            # outer job's aggregate lifetime peak establishes this early stop.
            if self.peak > self.job.notification_bytes:
                raise _CommandFailure("resource_limit", "command_memory_limit")
            # Drain a bounded batch to avoid accumulating ordinary process events;
            # neither event content nor a busy port establishes a cap violation.
            for _ in range(1024):
                message, key, overlap = _DWORD(), _SIZE(), _HANDLE()
                if not self.api.GetQueuedCompletionStatus(
                    self.job.port, ct.byref(message), ct.byref(key), ct.byref(overlap), 0,
                ):
                    if cast("WindowsCTypes", ct).get_last_error() == _WAIT_TIMEOUT:
                        break
                    raise _CommandFailure("monitor_failed", "command_memory_monitor_failed")
        except _CommandFailure:
            raise
        except BaseException as error:
            if isinstance(error, KeyboardInterrupt):
                raise
            raise _CommandFailure("monitor_failed", "command_memory_monitor_failed") from None

    def wait(self, milliseconds: int) -> int | None:
        result = self.api.WaitForSingleObject(self.process, milliseconds)
        if result == _WAIT_TIMEOUT:
            return None
        if result != _WAIT_OBJECT_0:
            raise _CommandFailure("monitor_failed", "command_memory_monitor_failed")
        code = _DWORD()
        if not self.api.GetExitCodeProcess(self.process, ct.byref(code)):
            raise _CommandFailure("monitor_failed", "command_memory_monitor_failed")
        return int(code.value)

    def close(self, grace: float) -> None:
        failed = False
        try:
            if self.job is not None:
                self.job.close(grace)
            if self.process:
                if self.api.WaitForSingleObject(self.process, max(1, int(grace * 1000))) != _WAIT_OBJECT_0:
                    failed = True
                elif self.api.CloseHandle(self.process):
                    self.process = None
                else:
                    failed = True
            if self.thread:
                if self.api.CloseHandle(self.thread):
                    self.thread = None
                else:
                    failed = True
            self._close_duplicates()
        except BaseException:
            failed = True
        if failed:
            if self not in _unreaped_commands:
                _unreaped_commands.append(self)
            raise _CommandFailure("cleanup_failed", "command_cleanup_failed")
        if self in _unreaped_commands:
            _unreaped_commands.remove(self)


def _validate_argv(argv: tuple[str, ...]) -> None:
    if (
        type(argv) is not tuple or not argv
        or any(type(argument) is not str or "\0" in argument for argument in argv)
        or not argv[0] or len(subprocess.list2cmdline(argv)) > 32766
    ):
        raise ValueError("command_arguments_invalid")


def _validate_host_boundary(boundary: HostBoundary | WindowsHostBoundary | None) -> None:
    if boundary is None:
        return
    from bundleInspector.core.command_host_boundary import HostBoundary, _ServiceIdentity

    if type(boundary) is HostBoundary and type(boundary._identity) is _ServiceIdentity:
        return
    from bundleInspector.core.command_host_windows import _is_verified_windows_boundary

    if not _is_verified_windows_boundary(boundary):
        raise ValueError("command_host_boundary_invalid")


def _run_preflight(
    owner: Any, channel: StartupChannel, callback: Callable[[int, bytes], None], timeout: float,
    *, command_deadline: _CommandDeadline | None = None,
) -> None:
    """Drain only bounded IPC while the native owner continues checking its cap."""
    deadline = time.monotonic() + timeout

    def require_time() -> None:
        if command_deadline is not None:
            command_deadline.check()
        if time.monotonic() >= deadline:
            raise StartupError()

    try:
        while True:
            require_time()
            owner.check()
            payload = channel.poll()
            if payload is not None:
                break
            if owner.wait(10) is not None:
                raise StartupError()
        if owner.wait(0) is not None:
            raise StartupError()
        require_time()
        try:
            callback(owner.pid, payload)
        except (KeyboardInterrupt, _CommandFailure):
            raise
        except BaseException:
            raise _CommandFailure("status_failed", "command_status_failed") from None
        require_time()
        owner.check()
        if owner.wait(0) is not None:
            raise StartupError()
        require_time()
        channel.acknowledge()
    except (OSError, StartupError):
        raise _CommandFailure("start_failed", "command_start_failed") from None


def run_command(
    argv: tuple[str, ...],
    limit_bytes: int,
    *,
    on_started: Callable[[int], None] | None = None,
    on_preflight: Callable[[int, bytes], None] | None = None,
    startup_timeout: float = 30.0,
    stop_grace: float = 5.0,
    cgroup_parent: str | None = None,
    host_boundary: HostBoundary | WindowsHostBoundary | None = None,
    timeout_s: float | None = None,
) -> CommandOutcome:
    """Run an owned native child, then settle its entire job before returning.

    ``process_exited`` reports only the process exit status, never analysis or
    publication completeness. No arguments, paths or exception text enter the
    outcome. Unsupported platforms do not fall back to an unrestricted child.
    An optional wall deadline includes setup and startup; blocking native calls
    are checked when they return. Tree cleanup retains its separate grace.
    """
    from bundleInspector.core.command_host_boundary import HostBoundary, HostBoundaryError

    _validate_argv(argv)
    _validate_host_boundary(host_boundary)
    if type(limit_bytes) is not int or not 1 <= limit_bytes <= 65536 * 1024 * 1024:
        raise ValueError("command_memory_limit_bytes_invalid")
    if type(stop_grace) not in (int, float) or not math.isfinite(stop_grace) or not 0 < stop_grace <= 10:
        raise ValueError("command_stop_grace_invalid")
    if on_started is not None and not callable(on_started):
        raise ValueError("command_started_callback_invalid")
    if on_preflight is not None and (not callable(on_preflight) or on_started is not None):
        raise ValueError("command_preflight_callback_invalid")
    startup_timeout = validate_timeout(startup_timeout)
    timeout_s = _validate_command_timeout(timeout_s)
    if cgroup_parent is not None and (
        type(cgroup_parent) is not str or not cgroup_parent.startswith("/")
        or cgroup_parent == "/" or "\0" in cgroup_parent or "\\" in cgroup_parent
        or any(part in ("", ".", "..") for part in cgroup_parent.split("/")[1:])
    ):
        raise ValueError("command_cgroup_parent_invalid")
    if sys.platform == "linux":
        from bundleInspector.core.command_envelope_linux import run_linux_command

        if host_boundary is not None and type(host_boundary) is not HostBoundary:
            raise ValueError("command_host_boundary_invalid")
        options: _LinuxCommandOptions = {"on_started": on_started, "stop_grace": float(stop_grace)}
        if on_preflight is not None:
            options["on_preflight"] = on_preflight
            options["startup_timeout"] = startup_timeout
        if host_boundary is not None:
            options["host_boundary"] = host_boundary
        if timeout_s is not None:
            options["timeout_s"] = timeout_s
        return run_linux_command(argv, limit_bytes, cgroup_parent=cgroup_parent, **options)
    if cgroup_parent is not None or (
        host_boundary is not None and (sys.platform != "win32" or type(host_boundary) is HostBoundary)
    ):
        return CommandOutcome(
            "start_failed", None, None, None, True, "command_memory_limit_unavailable",
        )
    if host_boundary is not None and host_boundary.limit_bytes != limit_bytes:
        raise ValueError("command_host_boundary_invalid")
    deadline = _CommandDeadline(timeout_s)
    owner = _OwnedCommand() if host_boundary is None else _OwnedCommand(
        host_boundary=cast("WindowsHostBoundary", host_boundary),
    )
    status = "start_failed"
    code: str | None = "command_start_failed"
    exit_code: int | None = None
    cleanup_confirmed = False
    constructor_cleanup_failed = False
    startup = None
    try:
        deadline.check()
        if host_boundary is not None:
            host_boundary.check()
        deadline.check()
        try:
            owner.setup(limit_bytes)
        except _CommandFailure as error:
            constructor_cleanup_failed = error.status == "cleanup_failed" and owner.job is None
            raise
        deadline.check()
        if host_boundary is not None:
            host_boundary.check()
        deadline.check()
        if on_preflight is not None:
            startup = StartupChannel()
            expanded = (*argv, *startup.child_tokens())
            _validate_argv(expanded)
            owner.launch(expanded, inherited_handles=startup.inherited_handles())
            deadline.check()
            startup.close_child_ends()
            _run_preflight(owner, startup, on_preflight, startup_timeout, command_deadline=deadline)
            startup.close()
            startup = None
        else:
            owner.launch(argv)
        deadline.check()
        if on_started is not None:
            try:
                on_started(cast(int, owner.pid))
            except KeyboardInterrupt:
                raise
            except BaseException:
                raise _CommandFailure("status_failed", "command_status_failed") from None
        deadline.check()
        while True:
            deadline.check()
            owner.check()
            deadline.check()
            exit_code = owner.wait(50)
            deadline.check()
            if exit_code is not None:
                owner.check()
                deadline.check()
                status, code = "process_exited", None
                break
    except KeyboardInterrupt:
        status, code, exit_code = "cancelled", "command_cancelled", None
    except StartupCleanupError:
        status, code, exit_code = "cleanup_failed", "command_cleanup_failed", None
        constructor_cleanup_failed = True
    except (_CommandFailure, HostBoundaryError) as error:
        status, code, exit_code = error.status, error.code, None
    except BaseException:
        status, code, exit_code = "start_failed", "command_start_failed", None
    finally:
        startup_cleanup_failed = False
        if startup is not None:
            try:
                startup.close()
            except BaseException:
                startup_cleanup_failed = True
        try:
            owner.close(float(stop_grace))
            cleanup_confirmed = not constructor_cleanup_failed and not startup_cleanup_failed
        except BaseException:
            startup_cleanup_failed = True
        if startup_cleanup_failed:
            status, code, exit_code = "cleanup_failed", "command_cleanup_failed", None
        if host_boundary is not None:
            try:
                host_boundary.check()
            except KeyboardInterrupt:
                if status != "cleanup_failed":
                    status, code, exit_code = "cancelled", "command_cancelled", None
            except HostBoundaryError as error:
                if status != "cleanup_failed":
                    status, code, exit_code = error.status, error.code, None
            except BaseException:
                if status != "cleanup_failed":
                    status, code, exit_code = "monitor_failed", "command_memory_monitor_failed", None
    return CommandOutcome(
        status, exit_code, owner.pid, owner.peak, cleanup_confirmed, code,
        host_boundary_backend=host_boundary.backend if host_boundary is not None else None,
        host_memory_metric=host_boundary.memory_metric if host_boundary is not None else None,
        host_memory_limit_bytes=host_boundary.limit_bytes if host_boundary is not None else None,
        host_peak_memory_bytes=host_boundary.observed_peak_bytes() if host_boundary is not None else None,
    )
