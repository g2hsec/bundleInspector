#!/usr/bin/env python3
"""Deterministic offline publication-scale acceptance for WP-LSR-10.

The harness uses synthetic, non-credential inputs only.  Each cohort runs in an
isolated process, exercises the production spill-backed redaction index and V2
report package reader, and emits only allowlisted numeric/boolean evidence.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

REPOSITORY_ROOT = Path(__file__).resolve().parents[1]
SOURCE_ROOT = REPOSITORY_ROOT / "src"
if str(SOURCE_ROOT) not in sys.path:
    sys.path.insert(0, str(SOURCE_ROOT))

from bundleInspector.reporter.dashboard_package import (  # noqa: E402
    MAX_DASHBOARD_CACHE_BYTES_V2,
    MAX_DASHBOARD_CACHE_PAGES_V2,
    MAX_DASHBOARD_PAGE_BYTES_V2,
    MAX_DASHBOARD_PAGE_RECORDS_V2,
    MAX_DASHBOARD_SHELL_BYTES_V2,
    BoundedDashboardPackageReaderV2,
    render_dashboard_package_shell_v2,
)
from bundleInspector.reporter.redaction import (  # noqa: E402
    build_scalable_semantic_secret_index,
)
from bundleInspector.reporter.redaction_spill import (  # noqa: E402
    redaction_resource_envelope_for_profile,
)
from bundleInspector.storage.atomic import atomic_publish_bytes  # noqa: E402
from bundleInspector.storage.report_package import (  # noqa: E402
    MAX_REPORT_CHUNK_BYTES,
    MAX_REPORT_CHUNK_RECORDS,
    MAX_REPORT_MANIFEST_BYTES,
    REPORT_PACKAGE_INDEX_NAME,
    REPORT_PACKAGE_MANIFEST_NAME,
    canonical_json_bytes,
    open_authenticated_report_package_v2,
    prepare_report_package_v2,
    report_chunk_path,
    report_package_chunks_path,
    report_package_root,
    report_package_stage_root,
)

_SCHEMA = "bundleinspector.publication-scale-acceptance/v1"
_SPILL_PREFIX = "bundleinspector-redaction-"
_MASK = "***redacted***"
_COMMIT_NONCE = "a" * 64
_MAX_LINEAR_WORK_RATIO = 2.0
_MAX_NORMALIZED_RESOURCE_RATIO = 1.10


class AcceptanceFailure(RuntimeError):
    """Closed harness failure whose message never contains a synthetic subject."""


@dataclass(frozen=True, slots=True)
class CohortSpec:
    name: str
    asset_count: int
    finding_count: int
    raw_pattern_length: int
    capacity_profile: str
    faulted_asset_count: int = 0

    @property
    def raw_pattern_bytes(self) -> int:
        return self.finding_count * self.raw_pattern_length

    @property
    def published_finding_count(self) -> int:
        if not self.faulted_asset_count:
            return self.finding_count
        findings_per_asset = self.finding_count // self.asset_count
        return self.finding_count - self.faulted_asset_count * findings_per_asset


FULL_COHORTS: tuple[CohortSpec, ...] = (
    CohortSpec("medium", 1_000, 10_000, 105, "desktop"),
    CohortSpec("large", 10_000, 100_000, 168, "large"),
    CohortSpec("faulted-large", 10_000, 100_000, 168, "large", 500),
)
SMOKE_COHORT = CohortSpec("smoke", 8, 32, 64, "desktop", 1)


@dataclass(frozen=True, slots=True)
class ResourceObservation:
    wall_seconds: float
    baseline_rss_bytes: int
    peak_rss_bytes: int
    peak_rss_delta_bytes: int
    peak_spill_bytes: int
    peak_spill_files: int
    new_spill_residue_count: int


def _require(condition: bool, code: str) -> None:
    if not condition:
        raise AcceptanceFailure(code)


def _process_rss_bytes() -> int:
    if os.name == "nt":
        try:
            import ctypes
            from ctypes import wintypes

            class ProcessMemoryCounters(ctypes.Structure):
                _fields_ = [
                    ("cb", wintypes.DWORD),
                    ("page_fault_count", wintypes.DWORD),
                    ("peak_working_set_size", ctypes.c_size_t),
                    ("working_set_size", ctypes.c_size_t),
                    ("quota_peak_paged_pool_usage", ctypes.c_size_t),
                    ("quota_paged_pool_usage", ctypes.c_size_t),
                    ("quota_peak_non_paged_pool_usage", ctypes.c_size_t),
                    ("quota_non_paged_pool_usage", ctypes.c_size_t),
                    ("pagefile_usage", ctypes.c_size_t),
                    ("peak_pagefile_usage", ctypes.c_size_t),
                ]

            kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
            psapi = ctypes.WinDLL("psapi", use_last_error=True)
            kernel32.GetCurrentProcess.restype = wintypes.HANDLE
            psapi.GetProcessMemoryInfo.argtypes = [
                wintypes.HANDLE,
                ctypes.POINTER(ProcessMemoryCounters),
                wintypes.DWORD,
            ]
            psapi.GetProcessMemoryInfo.restype = wintypes.BOOL
            counters = ProcessMemoryCounters()
            counters.cb = ctypes.sizeof(counters)
            succeeded = psapi.GetProcessMemoryInfo(
                kernel32.GetCurrentProcess(),
                ctypes.byref(counters),
                counters.cb,
            )
            return int(counters.working_set_size) if succeeded else 0
        except (AttributeError, OSError, ValueError):
            return 0
    try:
        page_size = os.sysconf("SC_PAGE_SIZE")
        resident_pages = int(Path("/proc/self/statm").read_text().split()[1])
        return int(page_size) * resident_pages
    except (AttributeError, FileNotFoundError, IndexError, OSError, ValueError):
        return 0


def _is_reparse(path: Path) -> bool:
    try:
        return bool(getattr(path.lstat(), "st_file_attributes", 0) & 0x400)
    except OSError:
        return True


def _spill_roots() -> dict[str, Path]:
    roots: dict[str, Path] = {}
    try:
        candidates = Path(tempfile.gettempdir()).glob(_SPILL_PREFIX + "*")
        for path in candidates:
            if path.is_dir() and not path.is_symlink() and not _is_reparse(path):
                roots[path.name] = path
    except OSError:
        return {}
    return roots


def _spill_state(baseline_names: frozenset[str]) -> tuple[int, int, frozenset[str]]:
    total_bytes = 0
    total_files = 0
    roots = _spill_roots()
    new_names = frozenset(roots).difference(baseline_names)
    for name in new_names:
        root = roots[name]
        try:
            for child in root.rglob("*"):
                if child.is_file() and not child.is_symlink() and not _is_reparse(child):
                    total_files += 1
                    total_bytes += child.stat().st_size
        except (FileNotFoundError, OSError):
            continue
    return total_bytes, total_files, new_names


class _ResourceSampler:
    def __init__(self) -> None:
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._sample, daemon=True)
        self._baseline_rss = _process_rss_bytes()
        self._peak_rss = self._baseline_rss
        self.baseline_spill_names = frozenset(_spill_roots())
        self._peak_spill_bytes = 0
        self._peak_spill_files = 0
        self._started = 0.0

    def _sample(self) -> None:
        next_spill_sample = 0.0
        while not self._stop.wait(0.05):
            self._peak_rss = max(self._peak_rss, _process_rss_bytes())
            now = time.monotonic()
            if now < next_spill_sample:
                continue
            spill_bytes, spill_files, _ = _spill_state(self.baseline_spill_names)
            self._peak_spill_bytes = max(self._peak_spill_bytes, spill_bytes)
            self._peak_spill_files = max(self._peak_spill_files, spill_files)
            # Recursive spill inventory is deliberately lower-frequency than RSS
            # sampling.  Polling thousands of encrypted chunks every 50 ms would
            # become the dominant I/O workload and invalidate the timing gate.
            next_spill_sample = now + 1.0

    def start(self) -> None:
        self._started = time.perf_counter()
        self._thread.start()

    def stop(self) -> ResourceObservation:
        self._stop.set()
        self._thread.join(timeout=2.0)
        self._peak_rss = max(self._peak_rss, _process_rss_bytes())
        spill_bytes, spill_files, spill_names = _spill_state(self.baseline_spill_names)
        self._peak_spill_bytes = max(self._peak_spill_bytes, spill_bytes)
        self._peak_spill_files = max(self._peak_spill_files, spill_files)
        return ResourceObservation(
            wall_seconds=round(time.perf_counter() - self._started, 6),
            baseline_rss_bytes=self._baseline_rss,
            peak_rss_bytes=self._peak_rss,
            peak_rss_delta_bytes=max(0, self._peak_rss - self._baseline_rss),
            peak_spill_bytes=self._peak_spill_bytes,
            peak_spill_files=self._peak_spill_files,
            new_spill_residue_count=len(spill_names),
        )


def _raw_pattern(spec: CohortSpec, ordinal: int) -> str:
    prefix = f"{_pattern_sentinel(spec)}{ordinal:06d}_"
    _require(len(prefix) <= spec.raw_pattern_length, "synthetic_pattern_shape")
    return prefix + "x" * (spec.raw_pattern_length - len(prefix))


def _pattern_sentinel(spec: CohortSpec) -> str:
    label = spec.name.upper().replace("-", "_")
    return f"SYNTHETIC_{label}_"


def _representative_patterns(spec: CohortSpec) -> tuple[str, ...]:
    return tuple(
        _raw_pattern(spec, ordinal)
        for ordinal in (0, spec.finding_count // 2, spec.finding_count - 1)
    )


def _pattern_entries(spec: CohortSpec):
    for ordinal in range(spec.finding_count):
        yield _raw_pattern(spec, ordinal), _MASK


def _cohort_token(spec: CohortSpec) -> str:
    return {
        "medium": "m",
        "large": "l",
        "faulted-large": "f",
        "smoke": "s",
    }.get(spec.name, "x")


def _job_id(spec: CohortSpec) -> str:
    return f"scale-{_cohort_token(spec)}-job"


def _report_id(spec: CohortSpec) -> str:
    return f"scale-{_cohort_token(spec)}-report"


def _contains_any(payload: bytes, needles: tuple[bytes, ...]) -> bool:
    return any(needle in payload for needle in needles)


def _scan_new_spill_for_patterns(
    baseline_names: frozenset[str],
    patterns: tuple[str, ...],
) -> int:
    needles = tuple(pattern.encode("ascii") for pattern in patterns)
    leak_count = 0
    roots = _spill_roots()
    for name in frozenset(roots).difference(baseline_names):
        try:
            for path in roots[name].rglob("*"):
                if path.is_file() and not path.is_symlink() and not _is_reparse(path):
                    if _contains_any(path.read_bytes(), needles):
                        leak_count += 1
        except (FileNotFoundError, OSError):
            continue
    return leak_count


def _report_payload(spec: CohortSpec) -> tuple[bytes, int]:
    assets = [
        {
            "id": f"asset-{ordinal:05d}",
            "status": "faulted" if ordinal < spec.faulted_asset_count else "complete",
        }
        for ordinal in range(spec.asset_count)
    ]
    findings: list[dict[str, object]] = []
    for ordinal in range(spec.finding_count):
        asset_ordinal = ordinal % spec.asset_count
        if asset_ordinal < spec.faulted_asset_count:
            continue
        findings.append(
            {
                "id": f"finding-{ordinal:06d}",
                "asset_id": f"asset-{asset_ordinal:05d}",
                "severity": "info",
                "category": "synthetic-scale",
                "message": "synthetic masked finding",
                "evidence": {"value": _MASK, "ordinal": ordinal},
            }
        )
    published_count = len(findings)
    payload = {
        "id": _report_id(spec),
        "job_id": _job_id(spec),
        "assets": assets,
        "findings": findings,
        "correlations": [],
        "clusters": [],
        "summary": {
            "total_js_files": spec.asset_count,
            "total_findings": published_count,
            "findings_by_severity": {"info": published_count},
            "findings_by_category": {"synthetic-scale": published_count},
            "findings_by_tier": {"synthetic": published_count},
            "total_correlations": 0,
            "total_clusters": 0,
        },
        "completeness": {
            "status": "partial" if spec.faulted_asset_count else "complete",
            "faulted_asset_count": spec.faulted_asset_count,
            "fault_rate_basis_points": (
                spec.faulted_asset_count * 10_000 // spec.asset_count
            ),
        },
    }
    return canonical_json_bytes(payload), published_count


def _persist_package(output_dir: Path, spec: CohortSpec, report_payload: bytes):
    job_id = _job_id(spec)
    report_id = _report_id(spec)
    prepared = prepare_report_package_v2(
        report_payload,
        job_id=job_id,
        report_id=report_id,
        generation_sequence=1,
        commit_nonce=_COMMIT_NONCE,
    )
    shell = render_dashboard_package_shell_v2(prepared.manifest).encode("utf-8")
    # The cohort directory itself is the isolated synthetic job root.  Keeping the
    # path shallow leaves room for authenticated 64-hex package names on Windows.
    job_path = output_dir
    reports_path = job_path / "reports"
    reports_path.mkdir(parents=True, exist_ok=False)
    stage_root = report_package_stage_root(job_path, _COMMIT_NONCE)
    report_package_chunks_path(stage_root).mkdir(parents=True, exist_ok=False)
    for chunk in prepared.chunks:
        atomic_publish_bytes(report_chunk_path(stage_root, chunk.descriptor), chunk.payload)
    atomic_publish_bytes(stage_root / REPORT_PACKAGE_INDEX_NAME, shell)
    atomic_publish_bytes(
        stage_root / REPORT_PACKAGE_MANIFEST_NAME,
        prepared.manifest_payload,
    )
    package_root = report_package_root(job_path, _COMMIT_NONCE)
    os.replace(stage_root, package_root)
    return prepared, shell, job_path, package_root


def _open_package(job_path: Path, prepared):
    manifest = prepared.manifest
    return open_authenticated_report_package_v2(
        job_path,
        expected_job_id=manifest.job_id,
        expected_report_id=manifest.report_id,
        generation_sequence=manifest.generation_sequence,
        commit_nonce=manifest.commit_nonce,
        manifest_byte_length=len(prepared.manifest_payload),
        manifest_sha256=hashlib.sha256(prepared.manifest_payload).hexdigest(),
        logical_byte_length=manifest.logical_byte_length,
        logical_sha256=manifest.logical_sha256,
        chunk_count=len(manifest.chunks),
        total_chunk_bytes=manifest.total_chunk_bytes,
    )


def _run_cohort(spec: CohortSpec, output_dir: Path) -> dict[str, Any]:
    _require(not output_dir.exists(), "cohort_output_exists")
    output_dir.mkdir(parents=True, exist_ok=False)
    envelope = redaction_resource_envelope_for_profile(spec.capacity_profile)
    sampler = _ResourceSampler()
    sampler.start()
    index = None
    try:
        redaction_started = time.perf_counter()
        index = build_scalable_semantic_secret_index(
            _pattern_entries(spec),
            envelope=envelope,
        )
        redaction_wall_seconds = round(time.perf_counter() - redaction_started, 6)
        _require(bool(index), "redaction_index_empty")
        patterns = _representative_patterns(spec)
        semantic_exact = all(index.mask_for_exact(pattern) == _MASK for pattern in patterns)
        semantic_replace = all(index.replace(f"before {pattern} after") == f"before {_MASK} after" for pattern in patterns)
        spill_ciphertext_leak_count = _scan_new_spill_for_patterns(
            sampler.baseline_spill_names,
            (_pattern_sentinel(spec),),
        )
        pattern_bytes = index.pattern_bytes
        shard_count = index.shard_count
        exact_peak_spill_bytes = index.peak_spill_bytes
        exact_peak_spill_files = index.peak_spill_files
        index.close()
        index = None

        report_payload, published_count = _report_payload(spec)
        prepared, shell, job_path, package_root = _persist_package(
            output_dir,
            spec,
            report_payload,
        )
        opened = _open_package(job_path, prepared)
        opened.validate_pages()
        restarted = _open_package(job_path, prepared)
        finding_descriptors = tuple(restarted.iter_descriptors("findings"))
        _require(bool(finding_descriptors), "finding_pages_absent")
        restarted.read_page(finding_descriptors[0])

        dashboard = BoundedDashboardPackageReaderV2(restarted)
        dashboard_descriptors = dashboard.descriptors("findings")
        selected = dashboard_descriptors[:1]
        if len(dashboard_descriptors) > 2:
            selected += (dashboard_descriptors[len(dashboard_descriptors) // 2],)
        if len(dashboard_descriptors) > 1:
            selected += (dashboard_descriptors[-1],)
        for descriptor in selected:
            dashboard.read_page("findings", descriptor.ordinal_start)
        cache_info = dashboard.cache_info()
        dashboard.close()

        authority_names = {
            "HEAD",
            ".latest-report-head",
            ".report-head-key",
            "checkpoint.json",
            "mcp.json",
        }
        authority_file_count = sum(
            1
            for path in output_dir.rglob("*")
            if path.is_file() and path.name in authority_names
        )
        stage_residue_count = sum(
            1
            for path in output_dir.rglob(".report-package-stage-*")
            if path.exists()
        )
    finally:
        if index is not None:
            index.close()
        observation = sampler.stop()

    manifest = prepared.manifest
    max_chunk_bytes = max(chunk.descriptor.byte_length for chunk in prepared.chunks)
    max_chunk_records = max(chunk.descriptor.record_count for chunk in prepared.chunks)
    result: dict[str, Any] = {
        "schema": _SCHEMA,
        "cohort": spec.name,
        "capacity_profile": spec.capacity_profile,
        "asset_count": spec.asset_count,
        "finding_count_requested": spec.finding_count,
        "finding_count_published": published_count,
        "faulted_asset_count": spec.faulted_asset_count,
        "fault_rate_basis_points": spec.faulted_asset_count * 10_000 // spec.asset_count,
        "raw_pattern_bytes": spec.raw_pattern_bytes,
        "indexed_pattern_bytes": pattern_bytes,
        "shard_count": shard_count,
        "redaction_wall_seconds": redaction_wall_seconds,
        "wall_seconds": observation.wall_seconds,
        "baseline_rss_bytes": observation.baseline_rss_bytes,
        "peak_rss_bytes": observation.peak_rss_bytes,
        "peak_rss_delta_bytes": observation.peak_rss_delta_bytes,
        "peak_spill_bytes": exact_peak_spill_bytes,
        "peak_spill_files": exact_peak_spill_files,
        "sampled_peak_spill_bytes": observation.peak_spill_bytes,
        "sampled_peak_spill_files": observation.peak_spill_files,
        "spill_limit_bytes": envelope.max_spill_bytes,
        "wall_limit_seconds": envelope.max_publication_wall_seconds,
        "new_spill_residue_count": observation.new_spill_residue_count,
        "spill_ciphertext_leak_count": spill_ciphertext_leak_count,
        "semantic_exact": semantic_exact,
        "semantic_replace": semantic_replace,
        "manifest_bytes": len(prepared.manifest_payload),
        "logical_report_bytes": manifest.logical_byte_length,
        "package_chunk_count": len(prepared.chunks),
        "package_total_chunk_bytes": manifest.total_chunk_bytes,
        "max_chunk_bytes": max_chunk_bytes,
        "max_chunk_records": max_chunk_records,
        "dashboard_shell_bytes": len(shell),
        "dashboard_cache_pages": cache_info.page_count,
        "dashboard_cache_bytes": cache_info.encoded_byte_length,
        "package_page_validation": True,
        "package_restart_read": True,
        "package_root_exists": package_root.is_dir(),
        "package_stage_residue_count": stage_residue_count,
        "authority_file_count": authority_file_count,
    }
    result["passed"] = all(_cohort_checks(result).values())
    return result


def _cohort_checks(result: dict[str, Any]) -> dict[str, bool]:
    return {
        "shape": (
            result.get("asset_count", 0) > 0
            and result.get("finding_count_requested", 0) > 0
            and result.get("raw_pattern_bytes", 0) > 0
        ),
        "semantic_exact": result.get("semantic_exact") is True,
        "semantic_replace": result.get("semantic_replace") is True,
        "wall_limit": result.get("wall_seconds", float("inf"))
        <= result.get("wall_limit_seconds", 0),
        "spill_limit": result.get("peak_spill_bytes", float("inf"))
        <= result.get("spill_limit_bytes", 0),
        "spill_cleanup": result.get("new_spill_residue_count") == 0,
        "spill_ciphertext_raw_free": result.get("spill_ciphertext_leak_count") == 0,
        "package_valid": (
            result.get("package_page_validation") is True
            and result.get("package_restart_read") is True
            and result.get("package_root_exists") is True
        ),
        "package_bounds": (
            result.get("manifest_bytes", float("inf")) <= MAX_REPORT_MANIFEST_BYTES
            and result.get("max_chunk_bytes", float("inf")) <= MAX_REPORT_CHUNK_BYTES
            and result.get("max_chunk_records", float("inf")) <= MAX_REPORT_CHUNK_RECORDS
        ),
        "dashboard_bounds": (
            result.get("dashboard_shell_bytes", float("inf"))
            <= MAX_DASHBOARD_SHELL_BYTES_V2
            and result.get("dashboard_cache_pages", float("inf"))
            <= MAX_DASHBOARD_CACHE_PAGES_V2
            and result.get("dashboard_cache_bytes", float("inf"))
            <= MAX_DASHBOARD_CACHE_BYTES_V2
            and result.get("max_chunk_bytes", float("inf"))
            <= MAX_DASHBOARD_PAGE_BYTES_V2
            and result.get("max_chunk_records", float("inf"))
            <= MAX_DASHBOARD_PAGE_RECORDS_V2
        ),
        "atomic_stage_cleanup": result.get("package_stage_residue_count") == 0,
        "no_canonical_or_checkpoint_authority": result.get("authority_file_count") == 0,
    }


def _normalized_ratio(
    large_value: float,
    large_units: int,
    medium_value: float,
    medium_units: int,
) -> float:
    if large_units <= 0 or medium_units <= 0 or medium_value <= 0:
        return float("inf")
    return (large_value / large_units) / (medium_value / medium_units)


def evaluate_full_results(results: dict[str, dict[str, Any]]) -> dict[str, Any]:
    _require(set(results) == {spec.name for spec in FULL_COHORTS}, "cohort_set")
    medium = results["medium"]
    large = results["large"]
    faulted = results["faulted-large"]
    wall_ratio = _normalized_ratio(
        float(large["wall_seconds"]),
        int(large["raw_pattern_bytes"]),
        float(medium["wall_seconds"]),
        int(medium["raw_pattern_bytes"]),
    )
    rss_ratio = _normalized_ratio(
        float(large["peak_rss_delta_bytes"]),
        int(large["finding_count_requested"]),
        float(medium["peak_rss_delta_bytes"]),
        int(medium["finding_count_requested"]),
    )
    spill_ratio = _normalized_ratio(
        float(large["peak_spill_bytes"]),
        int(large["raw_pattern_bytes"]),
        float(medium["peak_spill_bytes"]),
        int(medium["raw_pattern_bytes"]),
    )
    checks: dict[str, bool] = {
        **{
            f"{name}:{check}": passed
            for name, result in results.items()
            for check, passed in _cohort_checks(result).items()
        },
        "medium_contract": (
            medium["asset_count"] == 1_000
            and medium["finding_count_requested"] == 10_000
            and medium["raw_pattern_bytes"] >= 1_000_000
            and medium["capacity_profile"] == "desktop"
        ),
        "large_contract": (
            large["asset_count"] == 10_000
            and large["finding_count_requested"] == 100_000
            and large["raw_pattern_bytes"] >= 16_000_000
            and large["capacity_profile"] == "large"
        ),
        "faulted_large_contract": (
            faulted["asset_count"] == 10_000
            and faulted["finding_count_requested"] == 100_000
            and faulted["faulted_asset_count"] == 500
            and faulted["fault_rate_basis_points"] == 500
            and faulted["finding_count_published"] == 95_000
            and faulted["capacity_profile"] == "large"
        ),
        "non_quadratic_work": wall_ratio <= _MAX_LINEAR_WORK_RATIO,
        "bounded_rss_slope": rss_ratio <= _MAX_NORMALIZED_RESOURCE_RATIO,
        "bounded_spill_slope": spill_ratio <= _MAX_NORMALIZED_RESOURCE_RATIO,
    }
    return {
        "checks": checks,
        "ratios": {
            "large_to_medium_normalized_wall": round(wall_ratio, 6),
            "large_to_medium_normalized_rss": round(rss_ratio, 6),
            "large_to_medium_normalized_spill": round(spill_ratio, 6),
            "max_linear_work_ratio": _MAX_LINEAR_WORK_RATIO,
            "max_normalized_resource_ratio": _MAX_NORMALIZED_RESOURCE_RATIO,
        },
        "passed": all(checks.values()),
    }


def _artifact_leak_count(output_dir: Path, specs: tuple[CohortSpec, ...]) -> int:
    needles = tuple(
        _pattern_sentinel(spec).encode("ascii") for spec in specs
    )
    leaks = 0
    for path in output_dir.rglob("*"):
        try:
            if path.is_file() and not path.is_symlink() and not _is_reparse(path):
                if _contains_any(path.read_bytes(), needles):
                    leaks += 1
        except OSError:
            continue
    return leaks


def _run_parent(output_dir: Path, *, smoke: bool) -> int:
    _require(not output_dir.exists(), "output_exists")
    output_dir.mkdir(parents=True, exist_ok=False)
    specs = (SMOKE_COHORT,) if smoke else FULL_COHORTS
    results: dict[str, dict[str, Any]] = {}
    stream_leak_count = 0
    for spec in specs:
        command = [
            sys.executable,
            str(Path(__file__).resolve()),
            "--worker-cohort",
            spec.name,
            "--output-dir",
            str(output_dir / spec.name),
        ]
        completed = subprocess.run(
            command,
            cwd=REPOSITORY_ROOT,
            capture_output=True,
            check=False,
            timeout=240,
        )
        needles = (_pattern_sentinel(spec).encode("ascii"),)
        stream_leak_count += int(_contains_any(completed.stdout, needles))
        stream_leak_count += int(_contains_any(completed.stderr, needles))
        _require(completed.returncode == 0, f"worker_{spec.name}_exit")
        _require(not completed.stderr, f"worker_{spec.name}_stderr")
        try:
            result = json.loads(completed.stdout)
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise AcceptanceFailure(f"worker_{spec.name}_result") from exc
        _require(isinstance(result, dict), f"worker_{spec.name}_shape")
        results[spec.name] = result
        atomic_publish_bytes(
            output_dir / f"{spec.name}-worker-result.json",
            canonical_json_bytes(result),
        )

    if smoke:
        checks = _cohort_checks(results[SMOKE_COHORT.name])
        evaluation: dict[str, Any] = {"checks": checks, "ratios": {}, "passed": all(checks.values())}
    else:
        evaluation = evaluate_full_results(results)
    artifact_leak_count = _artifact_leak_count(output_dir, specs)
    checks = dict(evaluation["checks"])
    checks["stdout_stderr_raw_free"] = stream_leak_count == 0
    checks["artifact_raw_free"] = artifact_leak_count == 0
    passed = all(checks.values())
    summary = {
        "schema": _SCHEMA,
        "mode": "smoke" if smoke else "full",
        "passed": passed,
        "checks": checks,
        "ratios": evaluation["ratios"],
        "stream_leak_count": stream_leak_count,
        "artifact_leak_count": artifact_leak_count,
        "cohorts": results,
    }
    summary_path = output_dir / "publication-scale-summary.json"
    atomic_publish_bytes(summary_path, canonical_json_bytes(summary))
    final_artifact_leaks = _artifact_leak_count(output_dir, specs)
    _require(final_artifact_leaks == 0, "summary_raw_leak")
    print(json.dumps({"schema": _SCHEMA, "passed": passed, "summary": str(summary_path)}))
    return 0 if passed else 1


def _worker_spec(name: str) -> CohortSpec:
    for spec in (*FULL_COHORTS, SMOKE_COHORT):
        if spec.name == name:
            return spec
    raise AcceptanceFailure("unknown_worker_cohort")


def _parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--execute", action="store_true", help="required for a parent run")
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--mode", choices=("full", "smoke"), default="full")
    parser.add_argument("--worker-cohort", help=argparse.SUPPRESS)
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = _parse_args(argv)
    try:
        if args.worker_cohort:
            result = _run_cohort(_worker_spec(args.worker_cohort), args.output_dir.resolve())
            print(json.dumps(result, ensure_ascii=True, sort_keys=True, separators=(",", ":")))
            return 0 if result["passed"] else 1
        _require(args.execute, "explicit_execute_required")
        return _run_parent(args.output_dir.resolve(), smoke=args.mode == "smoke")
    except AcceptanceFailure as exc:
        print(f"publication scale acceptance failed: {exc}", file=sys.stderr)
        return 2
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError):
        print("publication scale acceptance failed: closed_internal_error", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
