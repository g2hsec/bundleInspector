"""Run the guarded WP-LSR-10 publication-only recovery acceptance.

This script is intentionally explicit and incident-specific in its safety posture: it refuses
to run without ``--execute``, requires the checkpoint digest observed during the read-only
preflight, writes outside the job root, blocks live-pipeline/network/browser/subprocess entry,
and never emits secret subjects or persistence keys.
"""

from __future__ import annotations

import argparse
import asyncio
import hashlib
import io
import json
import logging
import os
import re
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request
import webbrowser
from collections.abc import Callable, Iterator, Sequence
from contextlib import ExitStack, contextmanager
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import TypeVar
from unittest import mock

from click.testing import CliRunner
from rich.console import Console

REPO_ROOT = Path(__file__).resolve().parents[1]
SRC_ROOT = REPO_ROOT / "src"
if str(SRC_ROOT) not in sys.path:
    sys.path.insert(0, str(SRC_ROOT))

import bundleInspector.cli as cli_module  # noqa: E402
import bundleInspector.reporter.redaction as redaction_module  # noqa: E402
from bundleInspector.storage.job_repository import JobRepository  # noqa: E402
from bundleInspector.storage.models import Category, PipelineCheckpoint, Report  # noqa: E402

_T = TypeVar("_T")
_SPILL_PREFIX = "bundleinspector-redaction-"
_READ_BLOCK_BYTES = 1024 * 1024


class AcceptanceSetupError(RuntimeError):
    """Raised for a leak-safe setup or structural acceptance error."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


@dataclass(slots=True)
class GuardCounts:
    network: int = 0
    browser: int = 0
    subprocess: int = 0
    pipeline: int = 0


@dataclass(frozen=True, slots=True)
class InvocationResult:
    exit_code: int
    stdout: str
    stderr: str
    exception_type: str | None


@dataclass(frozen=True, slots=True)
class ResourceObservation:
    wall_seconds: float
    baseline_rss_bytes: int
    peak_rss_bytes: int
    peak_rss_delta_bytes: int
    peak_spill_bytes: int
    peak_spill_files: int
    new_spill_residue_count: int


@dataclass(frozen=True, slots=True)
class FileState:
    size_bytes: int
    sha256: str


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cache-dir", type=Path, required=True)
    parser.add_argument("--job-id", required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--attempt-id", required=True)
    parser.add_argument(
        "--expected-checkpoint-sha256",
        required=True,
        help="Digest sealed during the read-only incident preflight",
    )
    parser.add_argument(
        "--execute",
        action="store_true",
        help="Acknowledge that canonical publication state and two requested outputs are written",
    )
    return parser


def _require(condition: bool, code: str) -> None:
    if not condition:
        raise AcceptanceSetupError(code)


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(_READ_BLOCK_BYTES), b""):
            digest.update(block)
    return digest.hexdigest()


def _is_reparse_point(path: Path) -> bool:
    attributes = getattr(path.lstat(), "st_file_attributes", 0)
    marker = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0)
    return bool(marker and attributes & marker)


def _tree_state(root: Path) -> dict[str, FileState]:
    state: dict[str, FileState] = {}
    for path in sorted(root.rglob("*"), key=lambda item: item.as_posix()):
        if path.is_symlink() or _is_reparse_point(path):
            raise AcceptanceSetupError("job_tree_contains_reparse_point")
        if not path.is_file():
            continue
        relative = path.relative_to(root).as_posix()
        state[relative] = FileState(path.stat().st_size, _sha256(path))
    return state


def _is_publication_mutable(relative: str) -> bool:
    first = relative.split("/", maxsplit=1)[0]
    return (
        first in {"reports", "publication-attempts"}
        or relative in {".publication-attempt-key", ".report-head-key"}
        or re.fullmatch(r"\.bundleinspector-lock-[0-9a-f]+", relative) is not None
    )


def _tree_digest(state: dict[str, FileState], *, prefix: str) -> str:
    digest = hashlib.sha256()
    for relative, item in sorted(state.items()):
        if relative == prefix or relative.startswith(prefix + "/"):
            digest.update(relative.encode("utf-8"))
            digest.update(b"\0")
            digest.update(str(item.size_bytes).encode("ascii"))
            digest.update(b"\0")
            digest.update(item.sha256.encode("ascii"))
            digest.update(b"\n")
    return digest.hexdigest()


def _tree_metrics(state: dict[str, FileState]) -> dict[str, int]:
    return {
        "file_count": len(state),
        "bytes": sum(item.size_bytes for item in state.values()),
    }


def _secret_subjects(checkpoint: PipelineCheckpoint) -> tuple[bytes, ...]:
    subjects = {
        finding.extracted_value.encode("utf-8")
        for finding in checkpoint.findings
        if (
            finding.category == Category.SECRET
            and type(finding.extracted_value) is str
            and finding.extracted_value
        )
    }
    return tuple(sorted(subjects, key=lambda item: (len(item), item)))


def _compile_secret_pattern(subjects: Sequence[bytes]) -> re.Pattern[bytes] | None:
    if not subjects:
        return None
    return re.compile(b"|".join(re.escape(subject) for subject in subjects))


def _bytes_contain_secret(payload: bytes, pattern: re.Pattern[bytes] | None) -> bool:
    return pattern is not None and pattern.search(payload) is not None


def _file_contains_secret(
    path: Path,
    pattern: re.Pattern[bytes] | None,
    *,
    max_subject_bytes: int,
) -> bool:
    if pattern is None:
        return False
    overlap = max(0, max_subject_bytes - 1)
    tail = b""
    with path.open("rb") as handle:
        while block := handle.read(_READ_BLOCK_BYTES):
            combined = tail + block
            if pattern.search(combined) is not None:
                return True
            tail = combined[-overlap:] if overlap else b""
    return False


def _observable_job_files(
    job_root: Path,
    before: dict[str, FileState],
    after: dict[str, FileState],
) -> list[Path]:
    return [
        job_root / Path(relative)
        for relative, item in after.items()
        if _is_publication_mutable(relative) or before.get(relative) != item
    ]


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
            process = kernel32.GetCurrentProcess()
            succeeded = psapi.GetProcessMemoryInfo(
                process,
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


def _spill_state() -> tuple[int, int, frozenset[str]]:
    total_bytes = 0
    total_files = 0
    names: set[str] = set()
    temporary_root = Path(tempfile.gettempdir())
    try:
        paths = list(temporary_root.glob(_SPILL_PREFIX + "*"))
    except OSError:
        return 0, 0, frozenset()
    for path in paths:
        try:
            if path.is_symlink() or _is_reparse_point(path):
                continue
            names.add(path.name)
            for child in path.rglob("*"):
                if child.is_file() and not child.is_symlink() and not _is_reparse_point(child):
                    total_files += 1
                    total_bytes += child.stat().st_size
        except (FileNotFoundError, OSError):
            continue
    return total_bytes, total_files, frozenset(names)


class _ResourceSampler:
    def __init__(self) -> None:
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._sample, daemon=True)
        self._baseline_rss = _process_rss_bytes()
        self._peak_rss = self._baseline_rss
        spill_bytes, spill_files, spill_names = _spill_state()
        self._baseline_spill_names = spill_names
        self._peak_spill_bytes = spill_bytes
        self._peak_spill_files = spill_files
        self._started = 0.0

    def _sample(self) -> None:
        while not self._stop.wait(0.02):
            self._peak_rss = max(self._peak_rss, _process_rss_bytes())
            spill_bytes, spill_files, _ = _spill_state()
            self._peak_spill_bytes = max(self._peak_spill_bytes, spill_bytes)
            self._peak_spill_files = max(self._peak_spill_files, spill_files)

    def start(self) -> None:
        self._started = time.perf_counter()
        self._thread.start()

    def stop(self) -> ResourceObservation:
        self._stop.set()
        self._thread.join(timeout=2.0)
        self._peak_rss = max(self._peak_rss, _process_rss_bytes())
        spill_bytes, spill_files, spill_names = _spill_state()
        self._peak_spill_bytes = max(self._peak_spill_bytes, spill_bytes)
        self._peak_spill_files = max(self._peak_spill_files, spill_files)
        return ResourceObservation(
            wall_seconds=round(time.perf_counter() - self._started, 6),
            baseline_rss_bytes=self._baseline_rss,
            peak_rss_bytes=self._peak_rss,
            peak_rss_delta_bytes=max(0, self._peak_rss - self._baseline_rss),
            peak_spill_bytes=self._peak_spill_bytes,
            peak_spill_files=self._peak_spill_files,
            new_spill_residue_count=len(spill_names - self._baseline_spill_names),
        )


def _measure(operation: Callable[[], _T]) -> tuple[_T, ResourceObservation]:
    sampler = _ResourceSampler()
    sampler.start()
    try:
        result = operation()
    finally:
        observation = sampler.stop()
    return result, observation


@contextmanager
def _publication_guards(counts: GuardCounts) -> Iterator[None]:
    original_socket = socket.socket
    original_socketpair = socket.socketpair

    class GuardedSocket(original_socket):  # type: ignore[misc, valid-type]
        def connect(self, *_args: object, **_kwargs: object) -> None:
            counts.network += 1
            raise AssertionError("WP-LSR-10 blocked a network connection")

        def connect_ex(self, *_args: object, **_kwargs: object) -> int:
            counts.network += 1
            raise AssertionError("WP-LSR-10 blocked a network connection")

        def sendto(self, *_args: object, **_kwargs: object) -> int:
            counts.network += 1
            raise AssertionError("WP-LSR-10 blocked a datagram")

    def blocked_network(*_args: object, **_kwargs: object) -> None:
        counts.network += 1
        raise AssertionError("WP-LSR-10 blocked network resolution")

    def blocked_browser(*_args: object, **_kwargs: object) -> None:
        counts.browser += 1
        raise AssertionError("WP-LSR-10 blocked browser launch")

    def blocked_subprocess(*_args: object, **_kwargs: object) -> None:
        counts.subprocess += 1
        raise AssertionError("WP-LSR-10 blocked subprocess launch")

    async def blocked_async_subprocess(*_args: object, **_kwargs: object) -> None:
        blocked_subprocess()

    def blocked_pipeline(*_args: object, **_kwargs: object) -> None:
        counts.pipeline += 1
        raise AssertionError("WP-LSR-10 blocked live pipeline entry")

    def local_socketpair(*args: object, **kwargs: object) -> tuple[socket.socket, socket.socket]:
        # Windows implements socketpair with one loopback connect. Keep asyncio's local wakeup
        # channel usable without exempting any application connection from GuardedSocket.
        with mock.patch.object(socket, "socket", original_socket):
            return original_socketpair(*args, **kwargs)

    with ExitStack() as stack:
        stack.enter_context(mock.patch.object(socket, "socket", GuardedSocket))
        stack.enter_context(mock.patch.object(socket, "socketpair", local_socketpair))
        stack.enter_context(mock.patch.object(socket, "create_connection", blocked_network))
        stack.enter_context(mock.patch.object(socket, "getaddrinfo", blocked_network))
        stack.enter_context(mock.patch.object(urllib.request, "urlopen", blocked_network))
        for name in ("open", "open_new", "open_new_tab"):
            stack.enter_context(mock.patch.object(webbrowser, name, blocked_browser))
        for name in ("Popen", "run", "call", "check_call", "check_output"):
            stack.enter_context(mock.patch.object(subprocess, name, blocked_subprocess))
        stack.enter_context(
            mock.patch.object(asyncio, "create_subprocess_exec", blocked_async_subprocess)
        )
        stack.enter_context(
            mock.patch.object(asyncio, "create_subprocess_shell", blocked_async_subprocess)
        )
        stack.enter_context(mock.patch.object(os, "system", blocked_subprocess))
        if hasattr(os, "startfile"):
            stack.enter_context(mock.patch.object(os, "startfile", blocked_browser))
        for name in (
            "_run_scan",
            "_run_local_analysis",
            "BundleInspector",
            "LocalCollector",
            "_build_analyzer",
        ):
            stack.enter_context(mock.patch.object(cli_module, name, blocked_pipeline))
        yield


def _publish_args(
    *,
    cache_dir: Path,
    job_id: str,
    output: Path,
    attempt_id: str,
    resume: bool,
) -> list[str]:
    args = [
        "publish",
        "--job-id",
        job_id,
        "--from-checkpoint",
        "latest-terminal-analysis",
        "--cache-dir",
        str(cache_dir),
        "--format",
        "html",
        "--output",
        str(output),
        "--attempt-id",
        attempt_id,
        "--allow-partial-analysis",
    ]
    if resume:
        args.append("--resume-attempt")
    return args


def _invoke(args: list[str]) -> InvocationResult:
    rich_output = io.StringIO()
    console = Console(file=rich_output, force_terminal=False, color_system=None, width=120)
    previous_logging_disable = logging.root.manager.disable
    logging.disable(logging.CRITICAL)
    try:
        with mock.patch.object(cli_module, "console", console):
            result = CliRunner().invoke(cli_module.main, args)
    finally:
        logging.disable(previous_logging_disable)
    stderr = getattr(result, "stderr", "")
    return InvocationResult(
        exit_code=result.exit_code,
        stdout=result.output,
        stderr=stderr + rich_output.getvalue(),
        exception_type=type(result.exception).__name__ if result.exception is not None else None,
    )


def _generation_equal(left: object | None, right: object | None) -> bool:
    return left is not None and right is not None and left == right


def _safe_issue_evidence(checkpoint: PipelineCheckpoint) -> list[dict[str, object]]:
    return [
        {
            "code": issue.code,
            "stage": issue.stage,
            "retryable": issue.retryable,
            "affected_count": issue.affected_count,
        }
        for issue in checkpoint.completeness.issues
    ]


def _run_acceptance(args: argparse.Namespace) -> dict[str, object]:
    _require(args.execute, "execute_flag_required")
    expected_digest = args.expected_checkpoint_sha256.lower()
    _require(bool(re.fullmatch(r"[0-9a-f]{64}", expected_digest)), "invalid_checkpoint_digest")

    cache_dir = args.cache_dir.resolve(strict=True)
    job_root = (cache_dir / args.job_id).resolve(strict=True)
    output_dir = args.output_dir.resolve(strict=False)
    _require(not output_dir.is_relative_to(job_root), "output_inside_job_root")
    _require(not output_dir.exists(), "output_directory_already_exists")

    repository = JobRepository(cache_dir)
    checkpoint_snapshot = asyncio.run(repository.get_checkpoint_snapshot(args.job_id, "local"))
    _require(checkpoint_snapshot is not None, "authenticated_checkpoint_unavailable")
    checkpoint, checkpoint_generation = checkpoint_snapshot
    checkpoint_path = job_root / "checkpoint.json"
    checkpoint_digest_before = _sha256(checkpoint_path)
    _require(checkpoint_digest_before == expected_digest, "checkpoint_digest_mismatch")
    _require(checkpoint_generation.size_bytes == checkpoint_path.stat().st_size, "checkpoint_size_mismatch")

    subjects = _secret_subjects(checkpoint)
    _require(bool(subjects), "secret_subject_set_empty")
    pattern = _compile_secret_pattern(subjects)
    max_subject_bytes = max(map(len, subjects), default=0)
    before_tree = _tree_state(job_root)
    before_metrics = _tree_metrics(before_tree)
    prior_report_ids = asyncio.run(repository.list_report_ids(args.job_id, "local"))
    prior_generations = {
        report_id: asyncio.run(repository.get_report_generation(args.job_id, "local", report_id))
        for report_id in prior_report_ids
    }
    attempt_manifest = job_root / "publication-attempts" / f"{args.attempt_id}.json"
    _require(not attempt_manifest.exists(), "attempt_id_already_exists")

    output_dir.mkdir(parents=True, exist_ok=False)
    first_output = output_dir / "recovered.html"
    retry_output = output_dir / "recovered-retry.html"
    first_invocation: InvocationResult
    retry_invocation: InvocationResult | None = None
    first_resources: ResourceObservation
    retry_resources: ResourceObservation | None = None
    guard_counts = GuardCounts()
    sanitizer_calls = 0
    first_generation: object | None = None
    retry_generation: object | None = None
    first_report: Report | None = None
    first_package_present = False
    retry_package_present = False
    prior_generations_preserved = True
    report_tree_after_first = ""
    report_tree_after_retry = ""

    with _publication_guards(guard_counts):
        first_invocation, first_resources = _measure(
            lambda: _invoke(
                _publish_args(
                    cache_dir=cache_dir,
                    job_id=args.job_id,
                    output=first_output,
                    attempt_id=args.attempt_id,
                    resume=False,
                )
            )
        )
        if first_invocation.exit_code == 0:
            first_snapshot = asyncio.run(repository.get_report_snapshot(args.job_id, "local"))
            first_package = asyncio.run(
                repository.get_report_package_snapshot(args.job_id, "local")
            )
            if first_snapshot is not None:
                first_report, first_generation = first_snapshot
            first_package_present = first_package is not None
            for report_id, generation in prior_generations.items():
                restored = asyncio.run(
                    repository.get_report_snapshot(args.job_id, "local", report_id)
                )
                if restored is None or restored[1] != generation:
                    prior_generations_preserved = False
            after_first_tree = _tree_state(job_root)
            report_tree_after_first = _tree_digest(after_first_tree, prefix="reports")

            def forbidden_sanitizer(*_args: object, **_kwargs: object) -> Report:
                nonlocal sanitizer_calls
                sanitizer_calls += 1
                raise AssertionError("committed retry attempted raw sanitization")

            with mock.patch.object(
                redaction_module,
                "sanitize_report_copy",
                forbidden_sanitizer,
            ):
                retry_invocation, retry_resources = _measure(
                    lambda: _invoke(
                        _publish_args(
                            cache_dir=cache_dir,
                            job_id=args.job_id,
                            output=retry_output,
                            attempt_id=args.attempt_id,
                            resume=True,
                        )
                    )
                )
            retry_snapshot = asyncio.run(repository.get_report_snapshot(args.job_id, "local"))
            retry_package = asyncio.run(
                repository.get_report_package_snapshot(args.job_id, "local")
            )
            if retry_snapshot is not None:
                retry_generation = retry_snapshot[1]
            retry_package_present = retry_package is not None
            after_retry_tree = _tree_state(job_root)
            report_tree_after_retry = _tree_digest(after_retry_tree, prefix="reports")

    after_tree = _tree_state(job_root)
    after_metrics = _tree_metrics(after_tree)
    checkpoint_digest_after = _sha256(checkpoint_path)
    immutable_unchanged = all(
        _is_publication_mutable(relative) or after_tree.get(relative) == state
        for relative, state in before_tree.items()
    )
    no_files_removed = all(relative in after_tree for relative in before_tree)
    new_paths_publication_only = all(
        relative in before_tree or _is_publication_mutable(relative) for relative in after_tree
    )

    observables = _observable_job_files(job_root, before_tree, after_tree)
    observables.extend(path for path in (first_output, retry_output) if path.is_file())
    leak_detected = any(
        _file_contains_secret(path, pattern, max_subject_bytes=max_subject_bytes)
        for path in observables
    )
    cli_observables = first_invocation.stdout.encode() + first_invocation.stderr.encode()
    if retry_invocation is not None:
        cli_observables += retry_invocation.stdout.encode() + retry_invocation.stderr.encode()
    leak_detected = leak_detected or _bytes_contain_secret(cli_observables, pattern)

    first_text = first_invocation.stdout + first_invocation.stderr
    retry_text = "" if retry_invocation is None else retry_invocation.stdout + retry_invocation.stderr
    report_ids_after = asyncio.run(repository.list_report_ids(args.job_id, "local"))
    timeout_affected = sum(
        issue.affected_count
        for issue in checkpoint.completeness.issues
        if issue.code == "asset_analysis_timeout"
    )
    checks = {
        "checkpoint_authenticated": checkpoint_snapshot is not None,
        "checkpoint_digest_matched_preflight": checkpoint_digest_before == expected_digest,
        "checkpoint_byte_identical": checkpoint_digest_after == checkpoint_digest_before,
        "preexisting_nonpublication_files_unchanged": immutable_unchanged,
        "no_preexisting_job_files_removed": no_files_removed,
        "new_job_paths_are_publication_only": new_paths_publication_only,
        "first_publication_exit_zero": first_invocation.exit_code == 0,
        "first_html_committed": first_output.is_file() and first_output.stat().st_size > 0,
        "first_html_semantics": first_output.is_file()
        and b"<!doctype html>" in first_output.read_bytes()[:4096].lower(),
        "authenticated_canonical_report_readable": first_report is not None,
        "authenticated_storage_generation_readable": first_report is not None,
        "analysis_remains_partial": first_report is not None
        and first_report.completeness.status.value == "partial",
        "finding_count_preserved": first_report is not None
        and len(first_report.findings) == len(checkpoint.findings),
        "previous_report_generations_preserved": prior_generations_preserved,
        "retry_ran": retry_invocation is not None,
        "retry_exit_zero": retry_invocation is not None and retry_invocation.exit_code == 0,
        "retry_authenticated_storage_generation_readable": retry_generation is not None,
        "retry_reused_exact_generation": _generation_equal(first_generation, retry_generation),
        "retry_did_not_change_report_tree": bool(report_tree_after_first)
        and report_tree_after_first == report_tree_after_retry,
        "retry_html_semantics": retry_output.is_file()
        and b"<!doctype html>" in retry_output.read_bytes()[:4096].lower(),
        "retry_raw_sanitizer_calls_zero": sanitizer_calls == 0,
        "pipeline_calls_zero": guard_counts.pipeline == 0,
        "network_calls_zero": guard_counts.network == 0,
        "browser_launches_zero": guard_counts.browser == 0,
        "subprocess_launches_zero": guard_counts.subprocess == 0,
        "cli_never_printed_capital_complete": "Complete" not in first_text + retry_text,
        "cli_reports_partial_output_completion": "Analysis partial" in first_text,
        "actual_value_leak_scan_zero": not leak_detected,
        "attempt_manifest_written": attempt_manifest.is_file(),
        "no_new_spill_residue": first_resources.new_spill_residue_count == 0
        and (retry_resources is None or retry_resources.new_spill_residue_count == 0),
    }
    payload: dict[str, object] = {
        "schema": "bundleinspector.wp_lsr_10_acceptance.v1",
        "passed": all(checks.values()),
        "job_id": args.job_id,
        "attempt_id": args.attempt_id,
        "checkpoint": {
            "sha256_before": checkpoint_digest_before,
            "sha256_after": checkpoint_digest_after,
            "size_bytes": checkpoint_path.stat().st_size,
        },
        "analysis": {
            "completeness": checkpoint.completeness.status.value,
            "finding_count": len(checkpoint.findings),
            "asset_hash_count": len(checkpoint.asset_hashes),
            "secret_subject_count": len(subjects),
            "secret_subject_bytes": sum(map(len, subjects)),
            "min_secret_subject_bytes": min(map(len, subjects), default=0),
            "max_secret_subject_bytes": max_subject_bytes,
            "asset_analysis_timeout_affected": timeout_affected,
            "losses": _safe_issue_evidence(checkpoint),
        },
        "publication": {
            "prior_report_count": len(prior_report_ids),
            "report_count_after": len(report_ids_after),
            "first_exit_code": first_invocation.exit_code,
            "first_exception_type": first_invocation.exception_type,
            "retry_exit_code": None if retry_invocation is None else retry_invocation.exit_code,
            "retry_exception_type": (
                None if retry_invocation is None else retry_invocation.exception_type
            ),
            "first_output_bytes": first_output.stat().st_size if first_output.is_file() else 0,
            "retry_output_bytes": retry_output.stat().st_size if retry_output.is_file() else 0,
            "first_storage_mode": (
                "authenticated_package_v2" if first_package_present else "authenticated_bounded_v1"
            ),
            "retry_storage_mode": (
                "authenticated_package_v2" if retry_package_present else "authenticated_bounded_v1"
            ),
            "outputs_byte_identical": first_output.is_file()
            and retry_output.is_file()
            and _sha256(first_output) == _sha256(retry_output),
            "report_tree_sha256_after_first": report_tree_after_first,
            "report_tree_sha256_after_retry": report_tree_after_retry,
            "retry_raw_sanitizer_calls": sanitizer_calls,
        },
        "isolation": asdict(guard_counts),
        "leak_scan": {
            "observable_file_count": len(observables),
            "actual_value_match_count": int(leak_detected),
        },
        "resources": {
            "job_before": before_metrics,
            "job_after": after_metrics,
            "job_delta_bytes": after_metrics["bytes"] - before_metrics["bytes"],
            "first_publication": asdict(first_resources),
            "retry_publication": None if retry_resources is None else asdict(retry_resources),
        },
        "fresh_authenticated_e2e": {
            "state": "not_proven",
            "reason_code": "not_part_of_offline_recovery_harness",
        },
        "checks": checks,
    }
    rendered = json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=True, allow_nan=False)
    _require(not _bytes_contain_secret(rendered.encode(), pattern), "summary_contains_secret_subject")
    summary_path = output_dir / "wp-lsr-10-summary.json"
    with summary_path.open("x", encoding="utf-8", newline="\n") as handle:
        handle.write(rendered + "\n")
    return payload


def _safe_failure(code: str, exception_type: str | None = None) -> dict[str, object]:
    return {
        "schema": "bundleinspector.wp_lsr_10_acceptance.v1",
        "passed": False,
        "error_code": code,
        "exception_type": exception_type,
    }


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    try:
        payload = _run_acceptance(args)
    except AcceptanceSetupError as exc:
        payload = _safe_failure(exc.code, type(exc).__name__)
    except Exception as exc:
        payload = _safe_failure("unexpected_acceptance_error", type(exc).__name__)
    print(json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=True, allow_nan=False))
    return 0 if payload.get("passed") is True else 1


if __name__ == "__main__":
    raise SystemExit(main())
