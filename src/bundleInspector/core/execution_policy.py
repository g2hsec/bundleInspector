"""Resolve the actual worker ceiling for execution and its startup display."""

from __future__ import annotations

import os
import re
import sys
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import TYPE_CHECKING, cast

if TYPE_CHECKING:
    from bundleInspector.config import Config
    from bundleInspector.core.windows_platform_types import WindowsCTypes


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


def _linux_quota_cpu_count() -> int | None:
    """Read CPU bandwidth ceilings at the process cgroup and visible ancestors.

    Mount roots matter in containers: /proc membership paths need not be paths
    relative to /sys/fs/cgroup. Fractional CPU quotas round up to one runnable
    worker; this is a concurrency policy, not a CPU usage enforcement mechanism.
    """
    memberships = []
    for row in _read_text(Path("/proc/self/cgroup")).splitlines():
        fields = row.split(":", 2)
        if len(fields) == 3 and (not fields[1] or "cpu" in fields[1].split(",")):
            path = _mount_path(fields[2])
            if path is not None:
                memberships.append((not fields[1], path))
    limits = []
    visited: set[tuple[bool, str]] = set()
    for row in _read_text(Path("/proc/self/mountinfo"), 262144).splitlines():
        before, separator, after = row.partition(" - ")
        fields, filesystem = before.split(), after.split()
        if not separator or len(fields) < 6 or len(filesystem) < 3:
            continue
        unified = filesystem[0] == "cgroup2"
        if not unified and not (
            filesystem[0] == "cgroup" and "cpu" in filesystem[2].split(",")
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
                    if unified:
                        quota = _read_text(Path(str(current / "cpu.max")), 128).split()
                    else:
                        quota = [
                            _read_text(Path(str(current / name)), 128).strip()
                            for name in ("cpu.cfs_quota_us", "cpu.cfs_period_us")
                        ]
                    if len(quota) == 2:
                        try:
                            maximum, period = map(int, quota)
                            if maximum > 0 and period > 0:
                                limits.append((maximum + period - 1) // period)
                        except ValueError:
                            pass
                if current == mount:
                    break
                current = current.parent
    return min(limits) if limits else None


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


def resolve_execution_plan(config: Config, *, remote: bool = False) -> ExecutionPlan:
    settings = config.performance
    cpus = effective_cpu_count()
    isolated = settings.execution == "isolated"
    requested: int | str = settings.workers if isolated else (
        os.environ.get("BUNDLEINSPECTOR_PARALLEL", "1") if remote else 1
    )
    workers = min(4, cpus) if settings.workers == "auto" else settings.workers
    memory = settings.worker_memory_limit_mib
    if isolated:
        workers = max(0, min(
            workers, cpus,
            (settings.job_memory_mib - settings.controller_reserve_mib) // settings.worker_reserve_mib,
        ))
        if memory is not None:
            workers = max(0, min(workers, (settings.job_memory_mib - settings.controller_reserve_mib) // memory))
    else:
        workers = legacy_worker_count() if remote else 1
    allowance = config.parser.analysis_worker_timeout_per_mib
    return ExecutionPlan(
        settings.execution, requested, workers, cpus,
        config.parser.analysis_worker_timeout if isolated or remote else None,
        memory * 1024 * 1024 if isolated and memory is not None else None,
        isolated and settings.parse_cache_enabled, isolated and settings.ir_cache_enabled,
        isolated and settings.static_cache_enabled,
        allowance if (isolated or remote) and allowance > 0 else None,
    )
