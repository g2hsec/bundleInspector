"""Sample the current command's process tree without changing process ownership.

RSS/working sets can double-count shared pages. Reads are non-atomic, and polling
can miss short-lived children. PID plus creation identity pins observed members;
no names, command lines, environment, or source material are retained. This is
an observer, not a memory limit, and never terminates observed processes.
"""

from __future__ import annotations

import copy
import ctypes
import os
import sys
import threading
import time
from collections.abc import Callable, Mapping, Sequence, Set
from ctypes import wintypes
from dataclasses import dataclass
from pathlib import Path
from types import TracebackType
from typing import TYPE_CHECKING, Any, Literal, Protocol, TypedDict, TypeGuard, cast

if TYPE_CHECKING:
    from _ctypes import CFuncPtr

    from bundleInspector.core.windows_platform_types import WindowsCTypes

from bundleInspector.core.performance_metrics import MEMORY_SAMPLE_INTERVAL_NS


class _WindowsProcessEntry(ctypes.Structure):
    _fields_ = [
        ("dwSize", wintypes.DWORD),
        ("cntUsage", wintypes.DWORD),
        ("th32ProcessID", wintypes.DWORD),
        ("th32DefaultHeapID", ctypes.c_size_t),
        ("th32ModuleID", wintypes.DWORD),
        ("cntThreads", wintypes.DWORD),
        ("th32ParentProcessID", wintypes.DWORD),
        ("pcPriClassBase", wintypes.LONG),
        ("dwFlags", wintypes.DWORD),
        ("szExeFile", wintypes.WCHAR * 260),
    ]


class _WindowsMemoryCounters(ctypes.Structure):
    _fields_ = [
        ("cb", wintypes.DWORD),
        ("PageFaultCount", wintypes.DWORD),
        ("PeakWorkingSetSize", ctypes.c_size_t),
        ("WorkingSetSize", ctypes.c_size_t),
        ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
        ("QuotaPagedPoolUsage", ctypes.c_size_t),
        ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
        ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
        ("PagefileUsage", ctypes.c_size_t),
        ("PeakPagefileUsage", ctypes.c_size_t),
    ]


def _bind_windows_process_api() -> tuple[ctypes.CDLL, ctypes.CDLL]:
    """Bind one backend's APIs without retaining any sampled handles or data."""
    kernel = cast("WindowsCTypes", ctypes).WinDLL("kernel32", use_last_error=True)
    psapi = cast("WindowsCTypes", ctypes).WinDLL("psapi", use_last_error=True)
    signatures: tuple[tuple[CFuncPtr, list[type], type], ...] = (
        (kernel.CreateToolhelp32Snapshot, [wintypes.DWORD, wintypes.DWORD], wintypes.HANDLE),
        (
            kernel.Process32FirstW,
            [wintypes.HANDLE, ctypes.POINTER(_WindowsProcessEntry)],
            wintypes.BOOL,
        ),
        (
            kernel.Process32NextW,
            [wintypes.HANDLE, ctypes.POINTER(_WindowsProcessEntry)],
            wintypes.BOOL,
        ),
        (kernel.OpenProcess, [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD], wintypes.HANDLE),
        (kernel.CloseHandle, [wintypes.HANDLE], wintypes.BOOL),
        (
            kernel.GetProcessTimes,
            [wintypes.HANDLE] + [ctypes.POINTER(wintypes.FILETIME)] * 4,
            wintypes.BOOL,
        ),
        (
            kernel.GetExitCodeProcess,
            [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)],
            wintypes.BOOL,
        ),
        (kernel.WaitForSingleObject, [wintypes.HANDLE, wintypes.DWORD], wintypes.DWORD),
        (
            psapi.GetProcessMemoryInfo,
            [wintypes.HANDLE, ctypes.POINTER(_WindowsMemoryCounters), wintypes.DWORD],
            wintypes.BOOL,
        ),
    )
    for function, arguments, result in signatures:
        function.argtypes = arguments
        function.restype = result
    return kernel, psapi


@dataclass(frozen=True)
class ProcessPoint:
    pid: int
    parent_pid: int
    birth_id: int
    rss_bytes: int


@dataclass(frozen=True)
class ProcessSnapshot:
    processes: tuple[ProcessPoint, ...]
    complete: bool = True


def _integer(value: object, minimum: int = 0) -> TypeGuard[int]:
    return type(value) is int and minimum <= value <= 2**63 - 1


def _descendants(parents: Mapping[int, int], seeds: Set[int]) -> set[int]:
    children: dict[int, list[int]] = {}
    for pid, parent in parents.items():
        children.setdefault(parent, []).append(pid)
    selected = set(seeds)
    pending = list(seeds)
    while pending:
        for pid in children.get(pending.pop(), ()):
            if pid not in selected:
                selected.add(pid)
                pending.append(pid)
    return selected


def _connected_points(points: Sequence[ProcessPoint], anchors: set[int]) -> tuple[ProcessPoint, ...]:
    parents = {point.pid: point.parent_pid for point in points}
    connected = _descendants(parents, anchors.intersection(parents))
    return tuple(point for point in points if point.pid in connected)


class NativeProcessBackend:
    """Stdlib-only current WorkingSetSize (Windows) or /proc RSS (Linux).

    PID and creation time/start ticks jointly identify a process. Previously
    observed identities remain anchors even after reparenting. An unreadable or
    raced enumeration is conservative: it cannot be a complete observation.
    """

    def __init__(self) -> None:
        self._windows_api: tuple[Any, Any] | None = None
        self._windows_api_lock = threading.Lock()
        self.metric = (
            "windows_working_set_bytes"
            if os.name == "nt"
            else "linux_rss_bytes"
            if sys.platform.startswith("linux")
            else "unsupported"
        )

    def snapshot(self, root_pid: int, tracked: dict[int, int]) -> ProcessSnapshot:
        if not _integer(root_pid, 1):
            return ProcessSnapshot((), False)
        try:
            if self.metric == "windows_working_set_bytes":
                return self._windows_snapshot(root_pid, tracked)
            if self.metric == "linux_rss_bytes":
                return self._linux_snapshot(root_pid, tracked)
        except Exception:
            # Never expose native exceptions, which may contain paths or names.
            pass
        return ProcessSnapshot((), False)

    @staticmethod
    def _linux_point(pid: int, page_size: int) -> ProcessPoint:
        # stat's comm field can contain spaces and ')'; fields after the final
        # ')' have fixed positions. Neither comm nor the raw line is retained.
        raw = Path(f"/proc/{pid}/stat").read_text(encoding="utf-8", errors="replace")
        prefix, separator, suffix = raw.rpartition(")")
        fields = suffix.split()
        if not separator or int(prefix.split("(", 1)[0]) != pid or len(fields) < 22:
            raise ValueError("invalid_process_stat")
        return ProcessPoint(pid, int(fields[1]), int(fields[19]), int(fields[21]) * page_size)

    def _linux_snapshot(self, root_pid: int, tracked: dict[int, int]) -> ProcessSnapshot:
        native_sysconf = getattr(os, "sysconf", None)
        if not callable(native_sysconf):
            raise OSError("native_page_size_unavailable")
        sysconf = cast(Callable[[str], int], native_sysconf)
        page_size = sysconf("SC_PAGE_SIZE")
        pids = {int(item.name) for item in Path("/proc").iterdir() if item.name.isdecimal()}
        points = {}
        complete = True
        for pid in pids:
            try:
                points[pid] = self._linux_point(pid, page_size)
            except (OSError, ValueError, IndexError):
                complete = False
        anchors = {root_pid} if root_pid in points else set()
        if root_pid in tracked and (
            root_pid not in points or points[root_pid].birth_id != tracked[root_pid]
        ):
            anchors.discard(root_pid)
            complete = False
        anchors.update(
            pid for pid, birth in tracked.items() if pid in points and points[pid].birth_id == birth
        )
        selected = _descendants({pid: point.parent_pid for pid, point in points.items()}, anchors)
        result = []
        for pid in sorted(selected):
            before = points[pid]
            try:
                after = self._linux_point(pid, page_size)
            except (OSError, ValueError, IndexError):
                complete = False
                continue
            if (before.birth_id, before.parent_pid) != (after.birth_id, after.parent_pid):
                complete = False
                continue
            parent = points.get(after.parent_pid)
            if pid not in anchors and (parent is None or parent.birth_id > after.birth_id):
                complete = False
                continue
            result.append(after)
        final_pids = {int(item.name) for item in Path("/proc").iterdir() if item.name.isdecimal()}
        connected = _connected_points(result, anchors)
        complete = (
            complete
            and pids == final_pids
            and len(connected) == len(result)
            and any(p.pid == root_pid for p in connected)
        )
        return ProcessSnapshot(connected, complete)

    def _windows_api_for_snapshot(self) -> tuple[Any, Any]:
        with self._windows_api_lock:
            if self._windows_api is None:
                # Publish only a fully configured bundle. A failed binding
                # remains an incomplete snapshot and may retry on a later read.
                self._windows_api = _bind_windows_process_api()
            return self._windows_api

    def _windows_snapshot(self, root_pid: int, tracked: dict[int, int]) -> ProcessSnapshot:
        kernel, psapi = self._windows_api_for_snapshot()

        def close(handle: int) -> None:
            if not kernel.CloseHandle(handle):
                raise OSError("native_handle_close_failed")

        def enumerate_parents() -> dict[int, int]:
            handle = kernel.CreateToolhelp32Snapshot(0x00000002, 0)
            if handle in (None, ctypes.c_void_p(-1).value):
                raise OSError("native_enumeration_failed")
            try:
                entry = _WindowsProcessEntry()
                entry.dwSize = ctypes.sizeof(entry)
                parents = {}
                available = kernel.Process32FirstW(handle, ctypes.byref(entry))
                while available:
                    parents[int(entry.th32ProcessID)] = int(entry.th32ParentProcessID)
                    available = kernel.Process32NextW(handle, ctypes.byref(entry))
                if cast("WindowsCTypes", ctypes).get_last_error() != 18:  # ERROR_NO_MORE_FILES
                    raise OSError("native_enumeration_failed")
                return parents
            finally:
                close(handle)

        def read_point(pid: int, parent: int) -> ProcessPoint:
            # Query information + VM read + synchronize, never mutation rights.
            handle = kernel.OpenProcess(0x0400 | 0x0010 | 0x00100000, False, pid)
            if not handle:
                raise OSError("native_process_unreadable")
            try:
                creation, exit_time, kernel_time, user_time = (
                    wintypes.FILETIME() for _ in range(4)
                )
                if not kernel.GetProcessTimes(
                    handle,
                    ctypes.byref(creation),
                    ctypes.byref(exit_time),
                    ctypes.byref(kernel_time),
                    ctypes.byref(user_time),
                ):
                    raise OSError("native_identity_unreadable")
                memory = _WindowsMemoryCounters()
                memory.cb = ctypes.sizeof(memory)
                if not psapi.GetProcessMemoryInfo(handle, ctypes.byref(memory), memory.cb):
                    raise OSError("native_memory_unreadable")
                exit_code = wintypes.DWORD()
                if (
                    not kernel.GetExitCodeProcess(handle, ctypes.byref(exit_code))
                    or exit_code.value != 259
                ):
                    raise OSError("native_process_exited")
                if kernel.WaitForSingleObject(handle, 0) != 258:  # WAIT_TIMEOUT = still alive
                    raise OSError("native_process_exited")
                birth = (int(creation.dwHighDateTime) << 32) | int(creation.dwLowDateTime)
                return ProcessPoint(pid, parent, birth, int(memory.WorkingSetSize))
            finally:
                close(handle)

        parents = enumerate_parents()
        complete = root_pid in parents
        known = {}
        anchors = {root_pid} if root_pid in parents else set()
        for pid, birth in tracked.items():
            if pid not in parents:
                continue
            try:
                point = read_point(pid, parents[pid])
                known[pid] = point
                if point.birth_id == birth:
                    anchors.add(pid)
            except OSError:
                complete = False
        if root_pid in tracked and (
            root_pid not in known or known[root_pid].birth_id != tracked[root_pid]
        ):
            anchors.discard(root_pid)
            complete = False
        selected = _descendants(parents, anchors)
        for pid in selected:
            if pid not in known:
                try:
                    known[pid] = read_point(pid, parents[pid])
                except OSError:
                    complete = False
        final_parents = enumerate_parents()
        final_selected = _descendants(final_parents, anchors.intersection(final_parents))
        if selected != final_selected:
            complete = False
        verified = {}
        for pid in selected:
            before = known.get(pid)
            if before is None or final_parents.get(pid) != before.parent_pid:
                complete = False
                continue
            try:
                after = read_point(pid, final_parents[pid])
            except OSError:
                complete = False
                continue
            if before.birth_id != after.birth_id:
                complete = False
                continue
            verified[pid] = after
        result = []
        for pid in sorted(selected):
            verified_point = verified.get(pid)
            if verified_point is None or final_parents.get(pid) != verified_point.parent_pid:
                complete = False
                continue
            parent = verified.get(verified_point.parent_pid)
            if pid not in anchors and (parent is None or parent.birth_id > verified_point.birth_id):
                complete = False
                continue
            result.append(verified_point)
        connected = _connected_points(result, anchors)
        complete = (
            complete and len(connected) == len(result) and any(p.pid == root_pid for p in connected)
        )
        return ProcessSnapshot(connected, complete)


_OWNED_JOB_MAX_MEMBERS = 4096
_OWNED_JOB_PARENT_CACHE = 4096
_OWNED_JOB_QUERY = 0x0004
_OWNED_PROCESS_READ = 0x0400 | 0x0010 | 0x00100000


class _OwnedWindowsJobAPI:
    """Fixed native layouts; no workload policy or retained owner handles."""

    def __init__(self, release: Callable[[int], bool]) -> None:
        self.kernel, self.psapi = _bind_windows_process_api()
        self.release = release
        signatures: tuple[tuple[CFuncPtr, list[type], type], ...] = (
            (self.kernel.GetCurrentProcess, [], wintypes.HANDLE),
            (self.kernel.GetProcessId, [wintypes.HANDLE], wintypes.DWORD),
            (self.kernel.DuplicateHandle, [wintypes.HANDLE, wintypes.HANDLE,
                wintypes.HANDLE, ctypes.POINTER(wintypes.HANDLE), wintypes.DWORD,
                wintypes.BOOL, wintypes.DWORD], wintypes.BOOL),
            (self.kernel.QueryInformationJobObject, [wintypes.HANDLE, ctypes.c_int,
                ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD)], wintypes.BOOL),
            (self.kernel.IsProcessInJob, [wintypes.HANDLE, wintypes.HANDLE,
                ctypes.POINTER(wintypes.BOOL)], wintypes.BOOL),
        )
        for function, arguments, result in signatures:
            function.argtypes, function.restype = arguments, result

    def close(self, handle: int) -> bool:
        return bool(self.kernel.CloseHandle(handle))

    def duplicate(self, handle: int, access: int) -> int:
        duplicate = wintypes.HANDLE()
        accepted = False
        try:
            current = self.kernel.GetCurrentProcess()
            if not self.kernel.DuplicateHandle(
                current, handle, current, ctypes.byref(duplicate), access, False, 0,
            ) or not duplicate.value:
                raise OSError("owned_observation_duplicate_failed")
            accepted = True
            return duplicate.value
        finally:
            # Adopt even a populated out parameter from a raised native call.
            if not accepted and duplicate.value:
                self.release(duplicate.value)

    def job_pids(self, job: int) -> frozenset[int]:
        capacity = 64
        width = ctypes.sizeof(ctypes.c_size_t)
        for _ in range(3):
            size = 8 + capacity * width
            if size > 1024 * 1024:
                raise OSError("owned_observation_member_limit")
            buffer = ctypes.create_string_buffer(size)
            returned = wintypes.DWORD()
            success = self.kernel.QueryInformationJobObject(
                job, 3, buffer, size, ctypes.byref(returned),
            )
            assigned = int.from_bytes(buffer.raw[:4], "little")
            listed = int.from_bytes(buffer.raw[4:8], "little")
            if assigned > _OWNED_JOB_MAX_MEMBERS or listed > _OWNED_JOB_MAX_MEMBERS:
                raise OSError("owned_observation_member_limit")
            if not success:
                if cast("WindowsCTypes", ctypes).get_last_error() != 234 or assigned <= capacity:
                    raise OSError("owned_observation_members_unreadable")
                capacity = max(capacity * 2, assigned)
                continue
            if not (assigned == listed <= capacity and 8 + listed * width <= returned.value <= size):
                raise OSError("owned_observation_members_invalid")
            pids = tuple(int.from_bytes(buffer.raw[8 + i * width:8 + (i + 1) * width], "little")
                         for i in range(listed))
            if len(set(pids)) != len(pids) or any(not _integer(pid, 1) for pid in pids):
                raise OSError("owned_observation_members_invalid")
            return frozenset(pids)
        raise OSError("owned_observation_members_unstable")

    def open_process(self, pid: int) -> int:
        handle = self.kernel.OpenProcess(_OWNED_PROCESS_READ, False, pid)
        if not handle:
            raise OSError("owned_observation_process_unreadable")
        return int(handle)

    def identity(self, handle: int, job: int, pid: int) -> int | None:
        if self.kernel.GetProcessId(handle) != pid:
            raise OSError("owned_observation_identity_invalid")
        creation, exited, kernel, user = (wintypes.FILETIME() for _ in range(4))
        if not self.kernel.GetProcessTimes(handle, ctypes.byref(creation), ctypes.byref(exited),
                                           ctypes.byref(kernel), ctypes.byref(user)):
            raise OSError("owned_observation_identity_unreadable")
        member = wintypes.BOOL()
        if not self.kernel.IsProcessInJob(handle, job, ctypes.byref(member)) or not member.value:
            raise OSError("owned_observation_membership_unverified")
        state = self.kernel.WaitForSingleObject(handle, 0)
        if state == 0:
            return None
        if state != 258:
            raise OSError("owned_observation_liveness_unreadable")
        return (int(creation.dwHighDateTime) << 32) | int(creation.dwLowDateTime)

    def rss(self, handle: int) -> int:
        memory = _WindowsMemoryCounters()
        memory.cb = ctypes.sizeof(memory)
        if not self.psapi.GetProcessMemoryInfo(handle, ctypes.byref(memory), memory.cb):
            raise OSError("owned_observation_memory_unreadable")
        return int(memory.WorkingSetSize)

    def enumerate_parents(self, needed: set[int]) -> dict[int, int]:
        handle = self.kernel.CreateToolhelp32Snapshot(0x00000002, 0)
        if handle in (None, ctypes.c_void_p(-1).value):
            raise OSError("owned_observation_parents_unreadable")
        try:
            entry = _WindowsProcessEntry()
            entry.dwSize = ctypes.sizeof(entry)
            parents = {}
            available = self.kernel.Process32FirstW(handle, ctypes.byref(entry))
            while available:
                pid = int(entry.th32ProcessID)
                if pid in needed:
                    parents[pid] = int(entry.th32ParentProcessID)
                available = self.kernel.Process32NextW(handle, ctypes.byref(entry))
            if cast("WindowsCTypes", ctypes).get_last_error() != 18:
                raise OSError("owned_observation_parents_unreadable")
            return parents
        finally:
            if not self.release(handle):
                raise OSError("owned_observation_handle_close_failed")


class _OwnedWindowsJobBackend:
    """Observe only an explicit native owner's Job, using leased handles.

    Membership authorizes a point; cached PPID is truthful creation metadata,
    not an invented ancestry edge. The generic backend keeps its old contract.
    """

    metric = "windows_working_set_bytes"

    def __init__(self, *, job_handle: int, root_process_handle: int, root_pid: int,
                 lifetime_lock: Any = None) -> None:
        if not job_handle or not root_process_handle or not _integer(root_pid, 1):
            raise ValueError("owned_observation_owner_invalid")
        self._lock = threading.RLock() if lifetime_lock is None else lifetime_lock
        self._job = job_handle
        self._root_process = root_process_handle
        self._root_pid = root_pid
        self._active = True
        self._generation = 0
        self._leases = 0
        self._failed_handles: list[int] = []
        self._parents: dict[tuple[int, int], int] = {}
        self._api = _OwnedWindowsJobAPI(self._release_handle)
        self._root_birth = self._api.identity(root_process_handle, job_handle, root_pid)
        if self._root_birth is None:
            raise OSError("owned_observation_root_exited")

    def _release_handle(self, handle: int) -> bool:
        try:
            closed = self._api.close(handle)
        except BaseException:
            closed = False
        if not closed:
            with self._lock:
                self._failed_handles.append(handle)
        return closed

    def revoke(self) -> None:
        with self._lock:
            self._active = False
            self._generation += 1

    def close(self) -> bool:
        with self._lock:
            pending, self._failed_handles = self._failed_handles, []
            if pending:
                self._leases += 1
        try:
            for handle in pending:
                self._release_handle(handle)
        finally:
            if pending:
                with self._lock:
                    self._leases -= 1
        with self._lock:
            return not self._leases and not self._failed_handles

    def snapshot(self, root_pid: int, tracked: dict[int, int]) -> ProcessSnapshot:
        if root_pid != self._root_pid or tracked.get(root_pid, self._root_birth) != self._root_birth:
            return ProcessSnapshot((), False)
        handles = []
        leased = False
        try:
            with self._lock:
                if not self._active:
                    return ProcessSnapshot((), False)
                if self._failed_handles:
                    raise OSError("owned_observation_lifetime_invalid")
                generation = self._generation
                # Partial acquisition is also an in-flight lease: cleanup must
                # not report success before its finally has released handles.
                self._leases += 1
                leased = True
                job = self._api.duplicate(self._job, _OWNED_JOB_QUERY)
                handles.append(job)
                root = self._api.duplicate(self._root_process, _OWNED_PROCESS_READ)
                handles.append(root)
            before = self._api.job_pids(job)
            if len(before) > _OWNED_JOB_MAX_MEMBERS:
                raise OSError("owned_observation_member_limit")
            complete = root_pid in before
            identities = {}
            for pid in sorted(before):
                handle = root if pid == root_pid else self._api.open_process(pid)
                if pid != root_pid:
                    handles.append(handle)
                birth = self._api.identity(handle, job, pid)
                if birth is None or (pid == root_pid and birth != self._root_birth):
                    complete = False
                    continue
                identities[pid] = (handle, birth)
            missing = {pid for pid, (_, birth) in identities.items() if (pid, birth) not in self._parents}
            parents = self._api.enumerate_parents(missing) if missing else {}
            points = []
            additions = {}
            for pid, (handle, birth) in identities.items():
                parent = self._parents.get((pid, birth)) if pid not in missing else parents.get(pid)
                # Held process handles bracket both parent admission and memory.
                if parent is None or self._api.identity(handle, job, pid) != birth:
                    complete = False
                    continue
                rss = self._api.rss(handle)
                if self._api.identity(handle, job, pid) != birth:
                    complete = False
                    continue
                points.append(ProcessPoint(pid, parent, birth, rss))
                if pid in missing:
                    additions[(pid, birth)] = parent
            after = self._api.job_pids(job)
            complete = complete and before == after and len(points) == len(before)
            with self._lock:
                if not self._active or generation != self._generation:
                    raise OSError("owned_observation_lifetime_invalid")
                for identity, parent in additions.items():
                    if len(self._parents) < _OWNED_JOB_PARENT_CACHE:
                        self._parents[identity] = parent
            result = ProcessSnapshot(tuple(points), complete)
        finally:
            released = True
            for handle in reversed(handles):
                released = self._release_handle(handle) and released
            with self._lock:
                if leased:
                    self._leases -= 1
            if not released:
                raise OSError("owned_observation_handle_close_failed")
        with self._lock:
            if not self._active or generation != self._generation:
                raise OSError("owned_observation_lifetime_invalid")
            return result


class ProcessBackend(Protocol):
    def snapshot(self, root_pid: int, tracked: dict[int, int]) -> ProcessSnapshot: ...


class MemoryCollector(Protocol):
    def memory_sample(
        self, rss_bytes: int, *, timestamp_ns: int | None = None,
        process_count: int | None = None, complete: bool = True,
    ) -> None: ...

    def incomplete(self, code: str) -> None: ...


class ProcessLifetime(TypedDict):
    process_ref: str
    first_seen_ns: int
    last_seen_ns: int
    exited_observed_ns: int | None
    alive_at_stop: bool
    censored: bool


class ProcessTreeSummary(TypedDict):
    metric: str
    sample_interval_ns: int
    sample_count: int
    complete_sample_count: int
    incomplete_sample_count: int
    last_sample_ns: int | None
    snapshot_window_count: int
    max_snapshot_window_ns: int
    total_snapshot_window_ns: int
    slow_snapshot_count: int
    omitted_process_observations: int
    lifecycle_limit: int
    lifetimes: list[ProcessLifetime]
    incomplete_codes: list[str]
    complete: bool
    stopped: bool
    thread_stopped: bool
    shared_pages_may_be_double_counted: bool
    atomic_snapshot: bool
    sampled_lifetimes_only: bool


class ProcessTreeSampler:
    """Feed sampled current tree totals to a collector without changing outcomes."""

    def __init__(
        self,
        collector: MemoryCollector,
        *,
        root_pid: int | None = None,
        backend: ProcessBackend | None = None,
        interval_ns: int = 100_000_000,
        max_processes: int = 4096,
        clock: Callable[[], int] = time.perf_counter_ns,
    ) -> None:
        root_pid = os.getpid() if root_pid is None else root_pid
        if type(interval_ns) is not int or interval_ns != MEMORY_SAMPLE_INTERVAL_NS:
            raise ValueError("unsupported_sample_interval")
        if not _integer(root_pid, 1) or not _integer(max_processes, 1):
            raise ValueError("invalid_sampler_limit")
        self._collector = collector
        self._root_pid = root_pid
        self._backend = NativeProcessBackend() if backend is None else backend
        self._clock = clock
        self._interval_ns = interval_ns
        self._max_processes = max_processes
        self._lock = threading.RLock()
        self._sample_lock = threading.Lock()
        self._stop_lock = threading.Lock()
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None
        self._stopped = False
        self._summary: ProcessTreeSummary | None = None
        self._root_birth: int | None = None
        self._tracked: dict[int, int] = {}
        self._rows: dict[tuple[int, int], ProcessLifetime] = {}
        self._codes: set[str] = set()
        self._sample_count = self._complete_count = self._window_count = 0
        self._max_window = self._total_window = self._slow_count = self._omitted = 0
        self._last_sample: int | None = None

    def sample_once(self) -> None:
        if not self._sample_lock.acquire(blocking=False):
            with self._lock:
                if not self._stopped:
                    self._codes.add("overlapping_sample")
                    self._mark_incomplete()
            return
        try:
            with self._lock:
                if self._stopped:
                    return
                tracked = dict(self._tracked)
            snapshot = ProcessSnapshot((), False)
            codes = set()
            began: int | None
            ended: int | None
            try:
                began = self._clock()
            except BaseException:
                began = None
                codes.add("clock_failed")
            try:
                snapshot = self._backend.snapshot(self._root_pid, tracked)
            except BaseException:
                codes.add("snapshot_failed")
            try:
                ended = self._clock()
            except BaseException:
                ended = None
                codes.add("clock_failed")
            with self._lock:
                if self._stopped:
                    return  # A timed-out native read must never publish late.
                self._record(snapshot, began, ended, codes)
        finally:
            self._sample_lock.release()

    def _record(
        self, snapshot: object, began: int | None, ended: int | None, codes: set[str],
    ) -> None:
        self._sample_count += 1
        valid_clock = (
            _integer(began)
            and _integer(ended)
            and ended >= began
            and (self._last_sample is None or ended >= self._last_sample)
        )
        if valid_clock and began is not None and ended is not None:
            window = ended - began
            self._window_count += 1
            self._total_window += window
            self._max_window = max(self._max_window, window)
            if window > self._interval_ns:
                self._slow_count += 1
                codes.add("slow_snapshot")
        else:
            codes.add("clock_invalid")
        unique: dict[int, ProcessPoint] = {}
        if not isinstance(snapshot, ProcessSnapshot) or type(snapshot.complete) is not bool:
            codes.add("invalid_snapshot")
        elif not isinstance(snapshot.processes, tuple):
            codes.add("invalid_snapshot")
        else:
            if not snapshot.complete:
                codes.add("snapshot_incomplete")
            for point in snapshot.processes:
                if not isinstance(point, ProcessPoint) or not (
                    _integer(point.pid, 1)
                    and _integer(point.parent_pid)
                    and _integer(point.birth_id)
                    and _integer(point.rss_bytes)
                ):
                    codes.add("invalid_process_identity")
                    continue
                previous = unique.get(point.pid)
                if previous is not None and previous != point:
                    codes.add("conflicting_process_identity")
                else:
                    unique[point.pid] = point
        root = unique.get(self._root_pid)
        if root is None:
            codes.add("root_unobserved")
        elif self._root_birth is not None and root.birth_id != self._root_birth:
            codes.add("root_identity_changed")
            unique.clear()
        elif "conflicting_process_identity" not in codes:
            self._root_birth = root.birth_id
        if "conflicting_process_identity" in codes:
            unique.clear()
        if valid_clock and ended is not None:
            if self._lifetimes(unique, ended, not codes):
                codes.add("lifecycle_reappeared")
            if self._omitted:
                codes.add("lifecycle_limit")
            rss_bytes = sum(point.rss_bytes for point in unique.values())
            if not _integer(rss_bytes):
                codes.add("aggregate_overflow")
            complete = not codes and bool(unique)
            if unique and "aggregate_overflow" not in codes:
                try:
                    self._collector.memory_sample(
                        rss_bytes,
                        timestamp_ns=ended,
                        process_count=len(unique),
                        complete=complete,
                    )
                except BaseException:
                    codes.add("collector_write_failed")
                    complete = False
            self._last_sample = ended
            self._complete_count += int(complete)
        self._codes.update(codes)
        if codes:
            self._mark_incomplete()

    def _mark_incomplete(self) -> None:
        try:
            self._collector.incomplete("incomplete_instrumentation")
        except BaseException:
            self._codes.add("collector_write_failed")

    def _lifetimes(self, unique: dict[int, ProcessPoint], ended: int, complete: bool) -> bool:
        reappeared = False
        observed = {(point.pid, point.birth_id) for point in unique.values()}
        if complete:
            for identity, row in self._rows.items():
                if identity not in observed and row["exited_observed_ns"] is None:
                    row["exited_observed_ns"] = ended
                    row["alive_at_stop"] = False
                    row["censored"] = False
                    if self._tracked.get(identity[0]) == identity[1]:
                        self._tracked.pop(identity[0], None)
        # Always reserve the first available lifecycle row for the root.
        for point in sorted(unique.values(), key=lambda p: (p.pid != self._root_pid, p.pid)):
            identity = (point.pid, point.birth_id)
            if identity not in self._rows:
                if len(self._rows) >= self._max_processes:
                    self._omitted += 1
                    continue
                self._rows[identity] = {
                    "process_ref": f"process-{len(self._rows) + 1:06d}",
                    "first_seen_ns": ended,
                    "last_seen_ns": ended,
                    "exited_observed_ns": None,
                    "alive_at_stop": True,
                    "censored": True,
                }
            row = self._rows[identity]
            row["last_seen_ns"] = ended
            if row["exited_observed_ns"] is not None:
                reappeared = True
            row["exited_observed_ns"] = None
            row["alive_at_stop"] = True
            row["censored"] = True
            self._tracked[point.pid] = point.birth_id
        return reappeared

    def _loop(self) -> None:
        deadline = time.monotonic()
        try:
            while not self._stop_event.is_set():
                self.sample_once()
                deadline += self._interval_ns / 1_000_000_000
                now = time.monotonic()
                if deadline <= now:
                    deadline = now + self._interval_ns / 1_000_000_000
                if self._stop_event.wait(deadline - now):
                    break
            self.sample_once()  # Final observation, still bounded by stop's join.
        except BaseException:
            with self._lock:
                if not self._stopped:
                    self._codes.add("sampler_thread_failed")
                    self._mark_incomplete()

    def start(self) -> ProcessTreeSampler:
        with self._lock:
            if self._stopped:
                raise RuntimeError("sampler_stopped")
            if self._thread is None:
                self._thread = threading.Thread(target=self._loop, daemon=True)
                self._thread.start()
        return self

    def stop(self) -> ProcessTreeSummary:
        with self._stop_lock:
            with self._lock:
                if self._summary is not None:
                    return copy.deepcopy(self._summary)
                self._stop_event.set()
                thread = self._thread
            if thread is not None and thread is not threading.current_thread():
                thread.join(timeout=1.0)
            with self._lock:
                self._stopped = True
                thread_stopped = thread is None or not thread.is_alive()
                if not thread_stopped:
                    self._codes.add("sampler_stop_timeout")
                if not self._sample_count:
                    self._codes.add("memory_unobserved")
                try:
                    metric = getattr(self._backend, "metric", "unsupported")
                except BaseException:
                    metric = "unsupported"
                if type(metric) is not str or metric not in {
                    "windows_working_set_bytes",
                    "linux_rss_bytes",
                }:
                    metric = "unsupported"
                    self._codes.add("unsupported_backend")
                if self._codes:
                    self._mark_incomplete()
                self._summary = {
                    "metric": metric,
                    "sample_interval_ns": self._interval_ns,
                    "sample_count": self._sample_count,
                    "complete_sample_count": self._complete_count,
                    "incomplete_sample_count": self._sample_count - self._complete_count,
                    "last_sample_ns": self._last_sample,
                    "snapshot_window_count": self._window_count,
                    "max_snapshot_window_ns": self._max_window,
                    "total_snapshot_window_ns": self._total_window,
                    "slow_snapshot_count": self._slow_count,
                    "omitted_process_observations": self._omitted,
                    "lifecycle_limit": self._max_processes,
                    "lifetimes": list(self._rows.values()),
                    "incomplete_codes": sorted(self._codes),
                    "complete": not self._codes,
                    "stopped": True,
                    "thread_stopped": thread_stopped,
                    "shared_pages_may_be_double_counted": True,
                    "atomic_snapshot": False,
                    "sampled_lifetimes_only": True,
                }
                return copy.deepcopy(self._summary)

    def __enter__(self) -> ProcessTreeSampler:
        return self.start()

    def __exit__(
        self, exc_type: type[BaseException] | None, exc: BaseException | None,
        traceback: TracebackType | None,
    ) -> Literal[False]:
        try:
            self.stop()
        except BaseException:
            # The observer must not replace the native workload's outcome.
            pass
        return False


