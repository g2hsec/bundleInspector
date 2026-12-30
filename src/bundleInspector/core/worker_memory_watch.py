"""The automatic memory limit of a worker process, kept by watching it (F10-f).

An ordinary system lets every process take all of its memory, and one large bundle can need more than
the machine has. The parent reads how much memory a worker holds while it waits for the result, and
stops the worker above the limit. That needs no privilege, no Windows job and no Linux cgroup, unlike
the exact limit of `core.worker_memory`. The memory can pass the limit between two readings; the
limit leaves room for that. Helper processes of the worker are not counted.
"""

from __future__ import annotations

import ctypes as ct
import re
import subprocess
import sys
import time
from typing import TYPE_CHECKING, Final, cast

from bundleInspector.storage.worker_transport import WorkerResourceError

if TYPE_CHECKING:
    from bundleInspector.core.windows_platform_types import WindowsCTypes

_READ_INTERVAL: Final = 0.05
# Without a file or a call that tells it, a process has to be started to read the memory.
_PS_INTERVAL: Final = 1.0
_PROCESS_QUERY_LIMITED_INFORMATION: Final = 0x1000
_PROCESS_VM_READ: Final = 0x10


class _MemoryCounters(ct.Structure):
    _fields_ = [("size", ct.c_uint32), ("page_faults", ct.c_uint32)] + [
        (name, ct.c_size_t) for name in (
            "peak_working_set", "working_set", "peak_paged_pool", "paged_pool",
            "peak_nonpaged_pool", "nonpaged_pool", "pagefile", "peak_pagefile", "private",
        )
    ]


class _WindowsReader:
    """Committed private bytes of one process, through a handle that keeps its identity."""

    def __init__(self, pid: int) -> None:
        api = cast("WindowsCTypes", ct).WinDLL("kernel32", use_last_error=True)
        api.OpenProcess.argtypes = (ct.c_uint32, ct.c_int32, ct.c_uint32)
        api.OpenProcess.restype = ct.c_void_p
        api.K32GetProcessMemoryInfo.argtypes = (ct.c_void_p, ct.POINTER(_MemoryCounters), ct.c_uint32)
        api.K32GetProcessMemoryInfo.restype = ct.c_int32
        api.CloseHandle.argtypes, api.CloseHandle.restype = (ct.c_void_p,), ct.c_int32
        self._api = api
        self._handle = api.OpenProcess(_PROCESS_QUERY_LIMITED_INFORMATION | _PROCESS_VM_READ, False, pid)

    def read(self) -> int | None:
        counters = _MemoryCounters(size=ct.sizeof(_MemoryCounters))
        if not self._handle or not self._api.K32GetProcessMemoryInfo(
            self._handle, ct.byref(counters), ct.sizeof(counters)
        ):
            return None
        return int(counters.private)

    def close(self) -> None:
        handle, self._handle = self._handle, None
        if handle:
            self._api.CloseHandle(handle)


class _LinuxReader:
    """Resident and swapped-out bytes of one process."""

    def __init__(self, pid: int) -> None:
        self._path = f"/proc/{pid}/status"

    def read(self) -> int | None:
        try:
            with open(self._path, encoding="ascii", errors="replace") as stream:
                rows = re.findall(r"^Vm(?:RSS|Swap):\s+(\d+) kB$", stream.read(65536), re.MULTILINE)
        except OSError:
            return None
        return sum(map(int, rows)) * 1024 if rows else None

    def close(self) -> None:
        pass


class _PsReader:
    """Resident bytes as POSIX `ps` reports them (macOS and the BSDs)."""

    def __init__(self, pid: int) -> None:
        self._command = ("ps", "-o", "rss=", "-p", str(pid))

    def read(self) -> int | None:
        try:
            shown = subprocess.run(self._command, capture_output=True, timeout=5, check=False).stdout
        except (OSError, subprocess.SubprocessError):
            return None
        text = shown.decode("ascii", "replace").strip()
        return int(text) * 1024 if text.isdecimal() else None

    def close(self) -> None:
        pass


class WatchedMemoryLimit:
    """A `MemoryJob` (`core.worker_memory`) that owns no process group and never blocks a worker."""

    # Nothing for the worker to join.
    spec = None

    def __init__(self, limit_bytes: int) -> None:
        if type(limit_bytes) is not int or limit_bytes < 1:
            raise ValueError("worker_memory_limit_bytes_invalid")
        self.limit_bytes = limit_bytes
        self.breached = False
        self._reader: _WindowsReader | _LinuxReader | _PsReader | None = None
        self._interval = _READ_INTERVAL
        self._next_reading = 0.0

    def bind_worker(self, pid: int) -> None:
        if sys.platform == "win32":
            self._reader = _WindowsReader(pid)
        elif sys.platform.startswith("linux"):
            self._reader = _LinuxReader(pid)
        else:
            self._reader, self._interval = _PsReader(pid), _PS_INTERVAL

    def check(self) -> None:
        """Raise once the worker holds more than the limit; unreadable memory is no failure."""
        now = time.monotonic()
        if not self.breached and self._reader is not None and now >= self._next_reading:
            self._next_reading = now + self._interval
            used = self._reader.read()
            self.breached = used is not None and used > self.limit_bytes
        if self.breached:
            raise WorkerResourceError("asset_os_memory_limit")

    def ensure_quiescent(self) -> None:
        """A finished call is accepted: its result is there, and its memory is free again."""

    def close(self, grace: float) -> None:
        reader, self._reader = self._reader, None
        if reader is not None:
            reader.close()
