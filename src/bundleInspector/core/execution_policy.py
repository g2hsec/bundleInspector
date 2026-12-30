"""Resolve how a command executes: worker processes, their number and their memory budget."""

from __future__ import annotations

import os
import re
import sys
from collections.abc import Iterable, Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import TYPE_CHECKING, Literal, cast

if TYPE_CHECKING:
    from bundleInspector.config import Config, PerformanceConfig
    from bundleInspector.core.windows_platform_types import WindowsCTypes

_MIB = 1024 * 1024
_GIB = 1024 * _MIB
# Peak memory of one analysis per byte of source: 800 to 1,420 bytes in the measured bundles
# (minified code of 25 KB to 450 KB, 2026-12).
AUTOMATIC_INPUT_MULTIPLIER = 1_536
# The largest limit a worker can have (config.performance.worker_memory_limit_mib).
_MAX_WORKER_LIMIT = 64 * _GIB
# The multiplier that goes with an explicit `job_memory_mib`: that budget is the user's own policy.
CONFIGURED_INPUT_MULTIPLIER = 32
# The budget where the machine's memory cannot be read.
_UNKNOWN_MACHINE_BUDGET = 4 * _GIB
# Worker processes pay for their start (about a second each) once this much source can run beside
# the largest file.
_PARALLEL_INPUT_BYTES = 64 * 1024
# More workers need more memory than an ordinary machine has: one takes up to 0.5 GB for 450 KB of code.
_AUTOMATIC_WORKERS = 4
# How many scans run at the same time and divide what is taken automatically.
_CONCURRENT_SCANS: ContextVar[int] = ContextVar("bundleinspector_concurrent_scans", default=1)


@contextmanager
def concurrent_scans(count: int) -> Iterator[None]:
    """Scans started in this block divide the automatic workers and memory budget by ``count``."""
    token = _CONCURRENT_SCANS.set(max(1, count))
    try:
        yield
    finally:
        _CONCURRENT_SCANS.reset(token)


def _read_text(path: Path, limit: int = 65536) -> str:
    try:
        with path.open("r", encoding="utf-8") as stream:
            value = stream.read(limit + 1)
        return value if len(value) <= limit else ""
    except (OSError, UnicodeError):
        return ""


def _mount_path(value: str) -> PurePosixPath | None:
    value = re.sub(r"\\([0-7]{3})", lambda match: chr(int(match[1], 8)), value)
    if not value.startswith("/") or "\x00" in value or ".." in value.split("/"):
        return None
    return PurePosixPath(value)


def _linux_cgroup_directories(controller: str) -> Iterator[tuple[bool, Path]]:
    """``(is cgroup v2, directory)`` of the process cgroup and its visible ancestors.

    Mount roots matter in containers: /proc membership paths need not be paths
    relative to /sys/fs/cgroup.
    """
    memberships = []
    for row in _read_text(Path("/proc/self/cgroup")).splitlines():
        fields = row.split(":", 2)
        if len(fields) == 3 and (not fields[1] or controller in fields[1].split(",")):
            path = _mount_path(fields[2])
            if path is not None:
                memberships.append((not fields[1], path))
    visited: set[tuple[bool, str]] = set()
    for row in _read_text(Path("/proc/self/mountinfo"), 262144).splitlines():
        before, separator, after = row.partition(" - ")
        fields, filesystem = before.split(), after.split()
        if not separator or len(fields) < 6 or len(filesystem) < 3:
            continue
        unified = filesystem[0] == "cgroup2"
        if not unified and not (
            filesystem[0] == "cgroup" and controller in filesystem[2].split(",")
        ):
            continue
        root, mount = _mount_path(fields[3]), _mount_path(fields[4])
        if root is None or mount is None:
            continue
        for is_unified, membership in memberships:
            if is_unified != unified or not membership.is_relative_to(root):
                continue
            current = mount / membership.relative_to(root)
            for _depth in range(256):
                key = unified, str(current)
                if key not in visited:
                    visited.add(key)
                    yield unified, Path(str(current))
                if current == mount:
                    break
                current = current.parent


def _linux_quota_cpu_count() -> int | None:
    """Read CPU bandwidth ceilings at the process cgroup and visible ancestors.

    Fractional CPU quotas round up to one runnable worker; this is a concurrency
    policy, not a CPU usage enforcement mechanism.
    """
    limits = []
    for unified, directory in _linux_cgroup_directories("cpu"):
        if unified:
            quota = _read_text(directory / "cpu.max", 128).split()
        else:
            quota = [
                _read_text(directory / name, 128).strip()
                for name in ("cpu.cfs_quota_us", "cpu.cfs_period_us")
            ]
        if len(quota) == 2:
            try:
                maximum, period = map(int, quota)
                if maximum > 0 and period > 0:
                    limits.append((maximum + period - 1) // period)
            except ValueError:
                pass
    return min(limits) if limits else None


def _linux_cgroup_memory() -> Iterator[tuple[int, int]]:
    """``(limit, used)`` bytes of each cgroup of the process that has a memory limit."""
    for unified, directory in _linux_cgroup_directories("memory"):
        names = (
            ("memory.max", "memory.current") if unified
            else ("memory.limit_in_bytes", "memory.usage_in_bytes")
        )
        limit, used = (_read_text(directory / name, 128).strip() for name in names)
        if limit.isdecimal() and int(limit) > 0:
            yield int(limit), int(used) if used.isdecimal() else 0


def _windows_memory() -> tuple[int, int] | None:
    import ctypes
    from ctypes import wintypes

    class MemoryStatus(ctypes.Structure):
        _fields_ = [("length", wintypes.DWORD), ("load", wintypes.DWORD)] + [
            (name, ctypes.c_uint64) for name in (
                "total_physical", "available_physical", "total_page_file", "available_page_file",
                "total_virtual", "available_virtual", "available_extended",
            )
        ]

    kernel = cast("WindowsCTypes", ctypes).WinDLL("kernel32", use_last_error=True)
    kernel.GlobalMemoryStatusEx.argtypes = (ctypes.POINTER(MemoryStatus),)
    kernel.GlobalMemoryStatusEx.restype = wintypes.BOOL
    status = MemoryStatus(length=ctypes.sizeof(MemoryStatus))
    if not kernel.GlobalMemoryStatusEx(ctypes.byref(status)):
        return None
    total, available = int(status.total_physical), int(status.available_physical)
    # `bundleInspector bounded` and some terminals and services run the process in a job with its
    # own memory limit.
    limit = _windows_job_memory()
    return (total, available) if limit is None else (min(total, limit), min(available, limit))


def _windows_job_memory() -> int | None:
    """The memory limit of the job that this process runs in, if there is one."""
    from bundleInspector.core.worker_memory import _JOB_MEMORY, _api, _ExtendedLimit, _query
    from bundleInspector.storage.worker_transport import WorkerResourceError

    api = _api()
    try:
        limits = _query(api, None, 9, _ExtendedLimit)
    except WorkerResourceError:
        return None
    return int(limits.job_memory) if limits.basic.flags & _JOB_MEMORY and limits.job_memory else None


def machine_memory() -> tuple[int | None, int | None]:
    """Total and currently available bytes for this process; ``None`` where the system does not say.

    A container's limit counts as the machine's memory.
    """
    total: int | None = None
    available: int | None = None
    try:
        if sys.platform == "win32":
            memory = _windows_memory()
            if memory is not None:
                total, available = memory
        else:
            pages, size = os.sysconf("SC_PHYS_PAGES"), os.sysconf("SC_PAGE_SIZE")
            total = pages * size if pages > 0 and size > 0 else None
    except (AttributeError, OSError, ValueError):
        total = available = None
    if sys.platform.startswith("linux"):
        found = re.search(r"^MemAvailable:\s+(\d+) kB$", _read_text(Path("/proc/meminfo")), re.MULTILINE)
        available = int(found[1]) * 1024 if found is not None else None
        for limit, used in _linux_cgroup_memory():
            total = limit if total is None else min(total, limit)
            free = max(0, limit - used)
            available = free if available is None else min(available, free)
    return total, available


def automatic_worker_count() -> int:
    return max(1, min(_AUTOMATIC_WORKERS, effective_cpu_count()) // _CONCURRENT_SCANS.get())


def _machine_share(total: int) -> int:
    return max(total // 2, min(total * 3 // 4, total - 4 * _GIB))


def automatic_worker_memory_limit() -> int | None:
    """The most memory one worker may take when the user set no limit: a machine-dependent value that
    is computed for each run and never stored. ``None`` where the machine's memory is unknown."""
    total, _available = machine_memory()
    return None if total is None else min(_machine_share(total), _MAX_WORKER_LIMIT)


def _automatic_job_memory(settings: PerformanceConfig) -> int:
    """Budget in bytes: what the machine can give without swapping, never less than one worker.

    Three quarters of the memory, leaving at least 4 GiB to the rest of the system (half the
    memory on a machine with less than 8 GiB), and no more than is available now.
    """
    total, available = machine_memory()
    budget = _UNKNOWN_MACHINE_BUDGET if total is None else _machine_share(total)
    if available is not None:
        budget = min(budget, available * 9 // 10)
    budget //= _CONCURRENT_SCANS.get()
    limit = settings.worker_memory_limit_mib
    worker = max(settings.worker_reserve_mib, limit if isinstance(limit, int) else 0)
    smallest = (settings.controller_reserve_mib + worker + settings.worker_reserve_mib) * _MIB
    return max(budget, smallest)


def _windows_affinity_cpu_count() -> int | None:
    import ctypes
    from ctypes import wintypes

    kernel = cast("WindowsCTypes", ctypes).WinDLL("kernel32", use_last_error=True)
    kernel.GetCurrentProcess.restype = wintypes.HANDLE
    kernel.GetProcessAffinityMask.argtypes = (
        wintypes.HANDLE, ctypes.POINTER(ctypes.c_size_t), ctypes.POINTER(ctypes.c_size_t),
    )
    kernel.GetProcessAffinityMask.restype = wintypes.BOOL
    process_mask, system_mask = ctypes.c_size_t(), ctypes.c_size_t()
    if kernel.GetProcessAffinityMask(
        kernel.GetCurrentProcess(), ctypes.byref(process_mask), ctypes.byref(system_mask),
    ) and process_mask.value:
        return process_mask.value.bit_count()
    return None


def effective_cpu_count() -> int:
    """Use every available ceiling, including Python 3.12 affinity fallback."""
    counts = []
    for provider in (os.cpu_count, getattr(os, "process_cpu_count", None)):
        if callable(provider):
            try:
                value = provider()
                if type(value) is int and value > 0:
                    counts.append(value)
            except (OSError, NotImplementedError):
                pass
    try:
        affinity = getattr(os, "sched_getaffinity", None)
        available = len(affinity(0)) if callable(affinity) else (
            _windows_affinity_cpu_count() if sys.platform == "win32" else None
        )
        if type(available) is int and available > 0:
            counts.append(available)
    except (OSError, NotImplementedError):
        pass
    if sys.platform.startswith("linux"):
        quota = _linux_quota_cpu_count()
        if quota is not None:
            counts.append(quota)
    return min(counts) if counts else 1


def legacy_worker_count() -> int:
    """Preserve the legacy explicit setting; auto now respects process limits."""
    raw = os.environ.get("BUNDLEINSPECTOR_PARALLEL", "").strip().lower()
    if raw == "auto":
        return effective_cpu_count()
    try:
        return max(1, int(raw))
    except ValueError:
        return 1


@dataclass(frozen=True)
class ExecutionPlan:
    execution_mode: str
    requested_workers: int | str
    effective_workers: int
    effective_cpu_count: int
    per_asset_timeout_seconds: float | None
    worker_memory_limit_bytes: int | None
    parse_cache_enabled: bool
    ir_cache_enabled: bool
    static_cache_enabled: bool
    # Seconds added to the per-asset window per MiB of input (bounded, see
    # core.analysis_deadline.effective_work_timeout); None when no window applies or it is flat.
    per_asset_timeout_per_mib: float | None = None
    # The admission budget of isolated workers and the estimated memory per byte of input.
    job_memory_bytes: int = 0
    input_memory_multiplier: int = 0


def automatic_execution(
    config: Config, *, input_sizes: Iterable[int] | None = None,
) -> Literal["legacy", "isolated"]:
    """The execution mode of a command: the configured one, or the choice ``auto`` leaves open.

    A remote scan (``input_sizes`` is None) analyzes in isolated workers: they release each
    script's syntax tree when it is done. A local analysis does so when other files can run beside
    its largest one, or when the largest one may need more memory than a worker is allowed; any
    other single file is analyzed in this process, without the start of a worker.
    Settings that only isolated execution honors select it.
    """
    settings = config.performance
    if settings.execution != "auto":
        return settings.execution
    if (
        isinstance(settings.worker_memory_limit_mib, int) or settings.admission_profile is not None
        or settings.checkpoint_interval_s is not None or settings.report_package_enabled
        or settings.parse_cache_enabled or settings.ir_cache_enabled or settings.static_cache_enabled
    ):
        return "isolated"
    if input_sizes is None:
        # An explicit worker pool of the former remote setting stays in force.
        return "legacy" if os.environ.get("BUNDLEINSPECTOR_PARALLEL", "").strip() else "isolated"
    sizes = list(input_sizes)
    limit = automatic_worker_memory_limit() if settings.worker_memory_limit_mib == "auto" else None
    if limit is not None and max(sizes, default=0) * AUTOMATIC_INPUT_MULTIPLIER > limit:
        return "isolated"
    if settings.workers == 1 or effective_cpu_count() == 1:
        return "legacy"
    return "isolated" if sum(sizes) - max(sizes, default=0) >= _PARALLEL_INPUT_BYTES else "legacy"


def resolve_execution_plan(config: Config, *, remote: bool = False) -> ExecutionPlan:
    settings = config.performance
    cpus = effective_cpu_count()
    isolated = settings.execution == "isolated"
    job_memory = (
        _automatic_job_memory(settings) if settings.job_memory_mib == "auto"
        else settings.job_memory_mib * _MIB
    )
    multiplier = settings.input_memory_multiplier
    if multiplier == "auto":
        multiplier = (
            AUTOMATIC_INPUT_MULTIPLIER if settings.job_memory_mib == "auto" else CONFIGURED_INPUT_MULTIPLIER
        )
    requested: int | str = settings.workers if isolated else (
        os.environ.get("BUNDLEINSPECTOR_PARALLEL", "1") if remote else 1
    )
    workers = automatic_worker_count() if settings.workers == "auto" else settings.workers
    configured = settings.worker_memory_limit_mib
    limit = (
        automatic_worker_memory_limit() if configured == "auto"
        else configured * _MIB if configured is not None else None
    )
    if isolated:
        for_workers = job_memory // _MIB - settings.controller_reserve_mib
        workers = max(0, min(workers, cpus, for_workers // settings.worker_reserve_mib))
        if isinstance(configured, int):
            workers = max(0, min(workers, for_workers // configured))
    else:
        workers = legacy_worker_count() if remote else 1
    allowance = config.parser.analysis_worker_timeout_per_mib
    return ExecutionPlan(
        "isolated" if isolated else "legacy", requested, workers, cpus,
        config.parser.analysis_worker_timeout if isolated or remote else None,
        limit if isolated else None,
        isolated and settings.parse_cache_enabled, isolated and settings.ir_cache_enabled,
        isolated and settings.static_cache_enabled,
        allowance if (isolated or remote) and allowance > 0 else None,
        job_memory, multiplier,
    )
