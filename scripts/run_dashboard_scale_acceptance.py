#!/usr/bin/env python3
"""Controlled localhost-only browser acceptance for authenticated V2 dashboards.

The harness uses masked synthetic findings only. Package creation and browser
measurement run in isolated child processes so their resident-memory readings do
not include report construction. The parent refuses an existing evidence root and
emits only closed numeric/boolean evidence.
"""

from __future__ import annotations

import argparse
import ctypes
import hashlib
import http.server
import importlib.util
import json
import math
import os
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any
from urllib.parse import unquote, urlsplit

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
)
from bundleInspector.storage.atomic import atomic_publish_bytes  # noqa: E402
from bundleInspector.storage.report_package import (  # noqa: E402
    MAX_REPORT_CHUNK_BYTES,
    MAX_REPORT_CHUNK_RECORDS,
    MAX_REPORT_MANIFEST_BYTES,
    open_authenticated_report_package_v2,
    report_package_root,
)

_PUBLICATION_SCRIPT = REPOSITORY_ROOT / "scripts" / "run_publication_scale_acceptance.py"
_PUBLICATION_SPEC = importlib.util.spec_from_file_location(
    "dashboard_scale_publication_support",
    _PUBLICATION_SCRIPT,
)
if _PUBLICATION_SPEC is None or _PUBLICATION_SPEC.loader is None:
    raise RuntimeError("publication_support_unavailable")
_PUBLICATION = importlib.util.module_from_spec(_PUBLICATION_SPEC)
sys.modules[_PUBLICATION_SPEC.name] = _PUBLICATION
_PUBLICATION_SPEC.loader.exec_module(_PUBLICATION)

_SCHEMA = "bundleinspector.dashboard-scale-acceptance/v1"
_COMMIT_NONCE = "a" * 64
_DOM_ROW_LIMIT = 50
_MAX_LINEAR_WALL_RATIO = 2.0
_MAX_NORMALIZED_RSS_RATIO = 1.10
_MAX_BROWSER_WALL_SECONDS = 60.0
_SEARCH_QUERY = "finding-000099"
_READY_STATUS = "Authenticated report ready."
_TIMING_KEYS = (
    "opening_wall_seconds",
    "first_usable_render_wall_seconds",
    "search_wall_seconds",
    "clear_search_wall_seconds",
    "next_page_wall_seconds",
    "previous_page_wall_seconds",
    "direct_page_wall_seconds",
)
_AUTHORITY_FILE_NAMES = frozenset(
    {
        "HEAD",
        ".latest-report-head",
        ".report-head-key",
        "checkpoint.json",
        "mcp.json",
    }
)
_AUTHORITY_DIRECTORY_NAMES = frozenset({"sources", "findings", "checkpoints", "mcp"})


class AcceptanceFailure(RuntimeError):
    """Closed harness failure that never embeds report or browser content."""


MEDIUM_SPEC = _PUBLICATION.CohortSpec("medium", 1_000, 10_000, 105, "desktop")
LARGE_SPEC = _PUBLICATION.CohortSpec("large", 10_000, 100_000, 168, "large")
SMOKE_SPEC = _PUBLICATION.CohortSpec("dashboard-smoke", 8, 320, 64, "desktop")
FULL_SPECS = (MEDIUM_SPEC, LARGE_SPEC)


def _require(condition: bool, code: str) -> None:
    if not condition:
        raise AcceptanceFailure(code)


def _contains_any(payload: bytes, needles: tuple[bytes, ...]) -> bool:
    return any(needle in payload for needle in needles)


def _is_reparse(path: Path) -> bool:
    try:
        return bool(getattr(path.lstat(), "st_file_attributes", 0) & 0x400)
    except OSError:
        return True


def _artifact_leak_count(output_dir: Path, specs: tuple[Any, ...]) -> int:
    needles = tuple(
        _PUBLICATION._pattern_sentinel(spec).encode("ascii") for spec in specs
    )
    leaks = 0
    for path in output_dir.rglob("*"):
        try:
            if path.is_file() and not path.is_symlink() and not _is_reparse(path):
                leaks += int(_contains_any(path.read_bytes(), needles))
        except OSError:
            continue
    return leaks


def _authority_entry_count(output_dir: Path) -> int:
    count = 0
    for path in output_dir.rglob("*"):
        try:
            if path.is_symlink() or _is_reparse(path):
                count += 1
            elif path.is_file() and path.name in _AUTHORITY_FILE_NAMES:
                count += 1
            elif path.is_dir() and path.name in _AUTHORITY_DIRECTORY_NAMES:
                count += 1
        except OSError:
            count += 1
    return count


def _spec_for_name(name: str) -> Any:
    for spec in (*FULL_SPECS, SMOKE_SPEC):
        if spec.name == name:
            return spec
    raise AcceptanceFailure("unknown_cohort")


def _generate_cohort(spec: Any, output_dir: Path) -> dict[str, Any]:
    _require(not output_dir.exists(), "cohort_output_exists")
    output_dir.mkdir(parents=True, exist_ok=False)
    report_payload, published_count = _PUBLICATION._report_payload(spec)
    prepared, shell, job_path, package_root = _PUBLICATION._persist_package(
        output_dir,
        spec,
        report_payload,
    )
    manifest = prepared.manifest
    max_chunk_bytes = max(chunk.descriptor.byte_length for chunk in prepared.chunks)
    max_chunk_records = max(chunk.descriptor.record_count for chunk in prepared.chunks)
    return {
        "schema": _SCHEMA,
        "cohort": spec.name,
        "asset_count": spec.asset_count,
        "finding_count": published_count,
        "job_id": manifest.job_id,
        "report_id": manifest.report_id,
        "generation_sequence": manifest.generation_sequence,
        "commit_nonce": manifest.commit_nonce,
        "manifest_byte_length": len(prepared.manifest_payload),
        "manifest_sha256": hashlib.sha256(prepared.manifest_payload).hexdigest(),
        "logical_byte_length": manifest.logical_byte_length,
        "logical_sha256": manifest.logical_sha256,
        "chunk_count": len(manifest.chunks),
        "finding_chunk_count": sum(
            chunk.descriptor.kind == "findings" for chunk in prepared.chunks
        ),
        "total_chunk_bytes": manifest.total_chunk_bytes,
        "max_chunk_bytes": max_chunk_bytes,
        "max_chunk_records": max_chunk_records,
        "dashboard_shell_bytes": len(shell),
        "package_root_exists": package_root.is_dir(),
        "job_path_exists": job_path.is_dir(),
        "authority_entry_count": _authority_entry_count(output_dir),
    }


def _open_from_authority(cohort_root: Path, result: dict[str, Any]):
    return open_authenticated_report_package_v2(
        cohort_root,
        expected_job_id=str(result["job_id"]),
        expected_report_id=str(result["report_id"]),
        generation_sequence=int(result["generation_sequence"]),
        commit_nonce=str(result["commit_nonce"]),
        manifest_byte_length=int(result["manifest_byte_length"]),
        manifest_sha256=str(result["manifest_sha256"]),
        logical_byte_length=int(result["logical_byte_length"]),
        logical_sha256=str(result["logical_sha256"]),
        chunk_count=int(result["chunk_count"]),
        total_chunk_bytes=int(result["total_chunk_bytes"]),
    )


def _fresh_package_validation(
    cohort_root: Path,
    result: dict[str, Any],
) -> dict[str, Any]:
    opened = _open_from_authority(cohort_root, result)
    opened.validate_pages()
    restarted = _open_from_authority(cohort_root, result)
    finding_descriptors = tuple(restarted.iter_descriptors("findings"))
    _require(bool(finding_descriptors), "finding_pages_absent")
    dashboard = BoundedDashboardPackageReaderV2(restarted)
    selected = finding_descriptors[:1]
    if len(finding_descriptors) > 2:
        selected += (finding_descriptors[len(finding_descriptors) // 2],)
    if len(finding_descriptors) > 1:
        selected += (finding_descriptors[-1],)
    for descriptor in selected:
        dashboard.read_page("findings", descriptor.ordinal_start)
    cache_info = dashboard.cache_info()
    dashboard.close()
    return {
        "fresh_package_valid": True,
        "fresh_authenticated_page_count": len(opened.manifest.chunks),
        "package_restart_read": bool(restarted.read_page(finding_descriptors[0])),
        "dashboard_cache_pages": cache_info.page_count,
        "dashboard_cache_bytes": cache_info.encoded_byte_length,
    }


def _windows_process_table() -> dict[int, int]:
    from ctypes import wintypes

    class ProcessEntry32(ctypes.Structure):
        _fields_ = [
            ("dwSize", wintypes.DWORD),
            ("cntUsage", wintypes.DWORD),
            ("th32ProcessID", wintypes.DWORD),
            ("th32DefaultHeapID", ctypes.POINTER(ctypes.c_ulong)),
            ("th32ModuleID", wintypes.DWORD),
            ("cntThreads", wintypes.DWORD),
            ("th32ParentProcessID", wintypes.DWORD),
            ("pcPriClassBase", wintypes.LONG),
            ("dwFlags", wintypes.DWORD),
            ("szExeFile", wintypes.WCHAR * 260),
        ]

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.CreateToolhelp32Snapshot.argtypes = [wintypes.DWORD, wintypes.DWORD]
    kernel32.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
    kernel32.Process32FirstW.argtypes = [wintypes.HANDLE, ctypes.POINTER(ProcessEntry32)]
    kernel32.Process32FirstW.restype = wintypes.BOOL
    kernel32.Process32NextW.argtypes = [wintypes.HANDLE, ctypes.POINTER(ProcessEntry32)]
    kernel32.Process32NextW.restype = wintypes.BOOL
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    snapshot = kernel32.CreateToolhelp32Snapshot(0x00000002, 0)
    if snapshot == wintypes.HANDLE(-1).value:
        return {}
    table: dict[int, int] = {}
    try:
        entry = ProcessEntry32()
        entry.dwSize = ctypes.sizeof(entry)
        available = bool(kernel32.Process32FirstW(snapshot, ctypes.byref(entry)))
        while available:
            table[int(entry.th32ProcessID)] = int(entry.th32ParentProcessID)
            available = bool(kernel32.Process32NextW(snapshot, ctypes.byref(entry)))
    finally:
        kernel32.CloseHandle(snapshot)
    return table


def _proc_process_table() -> dict[int, int]:
    table: dict[int, int] = {}
    for path in Path("/proc").glob("[0-9]*/stat"):
        try:
            payload = path.read_text(encoding="ascii")
            close = payload.rfind(")")
            fields = payload[close + 2 :].split()
            table[int(path.parent.name)] = int(fields[1])
        except (IndexError, OSError, ValueError):
            continue
    return table


def _process_table() -> dict[int, int]:
    return _windows_process_table() if os.name == "nt" else _proc_process_table()


def _descendant_pids(root_pid: int) -> set[int]:
    table = _process_table()
    descendants: set[int] = set()
    frontier = {root_pid}
    while frontier:
        next_frontier = {
            pid
            for pid, parent_pid in table.items()
            if parent_pid in frontier and pid not in descendants
        }
        descendants.update(next_frontier)
        frontier = next_frontier
    return descendants


def _windows_working_set(pid: int) -> int:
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
    kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    kernel32.OpenProcess.restype = wintypes.HANDLE
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    psapi.GetProcessMemoryInfo.argtypes = [
        wintypes.HANDLE,
        ctypes.POINTER(ProcessMemoryCounters),
        wintypes.DWORD,
    ]
    psapi.GetProcessMemoryInfo.restype = wintypes.BOOL
    handle = kernel32.OpenProcess(0x0410, False, pid)
    if not handle:
        return 0
    try:
        counters = ProcessMemoryCounters()
        counters.cb = ctypes.sizeof(counters)
        if not psapi.GetProcessMemoryInfo(
            handle,
            ctypes.byref(counters),
            counters.cb,
        ):
            return 0
        return int(counters.working_set_size)
    finally:
        kernel32.CloseHandle(handle)


def _proc_working_set(pid: int) -> int:
    try:
        page_size = int(os.sysconf("SC_PAGE_SIZE"))
        resident_pages = int(Path(f"/proc/{pid}/statm").read_text().split()[1])
        return page_size * resident_pages
    except (AttributeError, IndexError, OSError, ValueError):
        return 0


def _browser_process_tree_rss() -> int:
    working_set = _windows_working_set if os.name == "nt" else _proc_working_set
    return sum(working_set(pid) for pid in _descendant_pids(os.getpid()))


class _BrowserRssSampler:
    def __init__(self) -> None:
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._sample, daemon=True)
        self.baseline_bytes = _browser_process_tree_rss()
        self.peak_bytes = self.baseline_bytes

    def _sample(self) -> None:
        while not self._stop.wait(0.025):
            self.peak_bytes = max(self.peak_bytes, _browser_process_tree_rss())

    def start(self) -> None:
        self._thread.start()

    def stop(self) -> tuple[int, int, int]:
        self._stop.set()
        self._thread.join(timeout=2.0)
        self.peak_bytes = max(self.peak_bytes, _browser_process_tree_rss())
        return (
            self.baseline_bytes,
            self.peak_bytes,
            max(0, self.peak_bytes - self.baseline_bytes),
        )


class _LoopbackPackageServer(http.server.ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, package_root: Path) -> None:
        self.package_root = package_root.resolve(strict=True)
        self.allowed_chunks = frozenset(
            path.name
            for path in (self.package_root / "chunks").iterdir()
            if path.is_file() and not path.is_symlink() and not _is_reparse(path)
        )
        self.request_count = 0
        self.failed_request_count = 0
        self.successful_chunk_paths: set[str] = set()
        self._state_lock = threading.Lock()
        super().__init__(("127.0.0.1", 0), _PackageRequestHandler)

    @property
    def origin(self) -> str:
        return f"http://127.0.0.1:{self.server_port}"

    def record(self, *, chunk_name: str | None, succeeded: bool) -> None:
        with self._state_lock:
            self.request_count += 1
            if not succeeded:
                self.failed_request_count += 1
            elif chunk_name is not None:
                self.successful_chunk_paths.add(chunk_name)


class _PackageRequestHandler(http.server.BaseHTTPRequestHandler):
    server: _LoopbackPackageServer
    protocol_version = "HTTP/1.1"

    def log_message(self, _format: str, *args: object) -> None:
        del args

    def do_GET(self) -> None:  # noqa: N802
        split = urlsplit(self.path)
        requested = unquote(split.path)
        expected_host = f"127.0.0.1:{self.server.server_port}"
        if self.headers.get("Host") != expected_host or split.query or split.fragment:
            self.server.record(chunk_name=None, succeeded=False)
            self.send_error(421)
            return
        if requested == "/favicon.ico":
            self.send_response(204)
            self.send_header("Content-Length", "0")
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.flush()
            self.server.record(chunk_name=None, succeeded=True)
            return
        chunk_name: str | None = None
        if requested in {"/", "/index.html"}:
            path = self.server.package_root / "index.html"
            content_type = "text/html; charset=utf-8"
        elif requested.startswith("/chunks/"):
            chunk_name = requested.removeprefix("/chunks/")
            if "/" in chunk_name or chunk_name not in self.server.allowed_chunks:
                self.server.record(chunk_name=None, succeeded=False)
                self.send_error(404)
                return
            path = self.server.package_root / "chunks" / chunk_name
            content_type = "application/json; charset=utf-8"
        else:
            self.server.record(chunk_name=None, succeeded=False)
            self.send_error(404)
            return
        try:
            payload = path.read_bytes()
        except OSError:
            self.server.record(chunk_name=None, succeeded=False)
            self.send_error(404)
            return
        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        try:
            self.wfile.write(payload)
            self.wfile.flush()
        except OSError:
            self.server.record(chunk_name=None, succeeded=False)
            return
        self.server.record(chunk_name=chunk_name, succeeded=True)


def _browser_url_allowed(url: str, origin: str) -> bool:
    candidate = urlsplit(url)
    expected = urlsplit(origin)
    return (
        candidate.scheme == "http"
        and candidate.hostname == "127.0.0.1"
        and candidate.port == expected.port
        and candidate.username is None
        and candidate.password is None
    )


def _wait_for_idle(page: Any, *, count: int, page_number: int) -> None:
    page.wait_for_function(
        """expected => {
          const status = document.querySelector('#status');
          const records = document.querySelector('#records');
          const count = document.querySelector('#finding-count');
          return status && records && count
            && status.textContent === expected.status
            && records.getAttribute('aria-busy') !== 'true'
            && records.dataset.page === String(expected.page)
            && count.dataset.count === String(expected.count);
        }""",
        arg={"status": _READY_STATUS, "count": count, "page": page_number},
        timeout=30_000,
    )


def _rendered_ordinals(page: Any) -> list[int]:
    identities = page.locator("#records > pre").evaluate_all(
        """rows => rows.map(row => JSON.parse(row.textContent).id)"""
    )
    ordinals: list[int] = []
    for identity in identities:
        _require(
            isinstance(identity, str) and identity.startswith("finding-"),
            "browser_record_identity",
        )
        try:
            ordinals.append(int(identity.removeprefix("finding-")))
        except ValueError:
            raise AcceptanceFailure("browser_record_identity") from None
    return ordinals


def _sequence_digest(evidence: dict[str, list[int] | int]) -> str:
    payload = json.dumps(
        evidence,
        ensure_ascii=True,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("ascii")
    return hashlib.sha256(payload).hexdigest()


def _expected_last_ordinals(finding_count: int) -> list[int]:
    start = ((finding_count - 1) // _DOM_ROW_LIMIT) * _DOM_ROW_LIMIT
    return list(range(start, finding_count))


def _run_interaction_sequence(
    browser: Any,
    server: _LoopbackPackageServer,
    spec: Any,
    *,
    measure: bool,
) -> dict[str, Any]:
    context = browser.new_context(
        service_workers="block",
        viewport={"width": 1440, "height": 900},
    )
    external_request_count = 0
    console_error_count = 0
    page_error_count = 0
    request_failure_count = 0
    request_abort_event_count = 0
    non_abort_request_failure_event_count = 0
    failed_response_count = 0

    def route_request(route: Any) -> None:
        nonlocal external_request_count
        if _browser_url_allowed(route.request.url, server.origin):
            route.continue_()
        else:
            external_request_count += 1
            route.abort()

    context.route("**/*", route_request)
    page = context.new_page()
    page.add_init_script(
        """
        globalThis.__biUnhandledRejections = 0;
        globalThis.__biMaxFindingRows = 0;
        addEventListener('unhandledrejection', () => {
          globalThis.__biUnhandledRejections += 1;
        });
        addEventListener('DOMContentLoaded', () => {
          const target = document.querySelector('#records');
          if (!target) return;
          const sample = () => {
            globalThis.__biMaxFindingRows = Math.max(
              globalThis.__biMaxFindingRows,
              target.querySelectorAll(':scope > pre').length
            );
          };
          new MutationObserver(sample).observe(target, {childList: true});
          sample();
        });
        """
    )

    def on_console(message: Any) -> None:
        nonlocal console_error_count
        console_error_count += int(message.type == "error")

    def on_page_error(_error: Any) -> None:
        nonlocal page_error_count
        page_error_count += 1

    def on_request_failed(request: Any) -> None:
        nonlocal non_abort_request_failure_event_count
        nonlocal request_abort_event_count
        nonlocal request_failure_count
        request_failure_count += 1
        if request.failure == "net::ERR_ABORTED":
            request_abort_event_count += 1
        else:
            non_abort_request_failure_event_count += 1

    def on_response(response: Any) -> None:
        nonlocal failed_response_count
        failed_response_count += int(response.status >= 400)

    page.on("console", on_console)
    page.on("pageerror", on_page_error)
    page.on("requestfailed", on_request_failed)
    page.on("response", on_response)
    timings: dict[str, float] = {}
    visible_leak_count = 0
    sentinel = _PUBLICATION._pattern_sentinel(spec)
    last_page = math.ceil(spec.finding_count / _DOM_ROW_LIMIT)
    rss_sampler = _BrowserRssSampler() if measure else None
    if rss_sampler is not None:
        rss_sampler.start()
    sequence_started = time.perf_counter()
    try:
        navigation_started = time.perf_counter()
        response = page.goto(
            server.origin + "/index.html",
            wait_until="load",
            timeout=30_000,
        )
        _require(response is not None and response.ok, "browser_open_response")
        timings["opening_wall_seconds"] = round(
            time.perf_counter() - navigation_started,
            6,
        )
        _wait_for_idle(page, count=spec.finding_count, page_number=1)
        timings["first_usable_render_wall_seconds"] = round(
            time.perf_counter() - navigation_started,
            6,
        )
        initial = _rendered_ordinals(page)
        visible_leak_count += int(sentinel in page.locator("body").inner_text())

        started = time.perf_counter()
        page.locator("#finding-search").fill(_SEARCH_QUERY)
        page.locator("#finding-search").press("Enter")
        _wait_for_idle(page, count=1, page_number=1)
        timings["search_wall_seconds"] = round(time.perf_counter() - started, 6)
        searched = _rendered_ordinals(page)
        visible_leak_count += int(sentinel in page.locator("body").inner_text())

        started = time.perf_counter()
        page.locator("#search-clear").click()
        _wait_for_idle(page, count=spec.finding_count, page_number=1)
        timings["clear_search_wall_seconds"] = round(time.perf_counter() - started, 6)
        cleared = _rendered_ordinals(page)

        started = time.perf_counter()
        page.locator("#findings-next").click()
        _wait_for_idle(page, count=spec.finding_count, page_number=2)
        timings["next_page_wall_seconds"] = round(time.perf_counter() - started, 6)
        next_page = _rendered_ordinals(page)

        started = time.perf_counter()
        page.locator("#findings-previous").click()
        _wait_for_idle(page, count=spec.finding_count, page_number=1)
        timings["previous_page_wall_seconds"] = round(
            time.perf_counter() - started,
            6,
        )
        previous_page = _rendered_ordinals(page)

        started = time.perf_counter()
        page.locator("#findings-page").fill(str(last_page))
        page.locator("#findings-page").press("Enter")
        _wait_for_idle(page, count=spec.finding_count, page_number=last_page)
        timings["direct_page_wall_seconds"] = round(time.perf_counter() - started, 6)
        direct_page = _rendered_ordinals(page)
        visible_leak_count += int(sentinel in page.locator("body").inner_text())

        evidence: dict[str, list[int] | int] = {
            "initial": initial,
            "search": searched,
            "clear": cleared,
            "next": next_page,
            "previous": previous_page,
            "direct": direct_page,
            "search_count": int(
                page.locator("#finding-count").get_attribute("data-count") or -1
            ),
        }
        expected_initial = list(range(0, min(_DOM_ROW_LIMIT, spec.finding_count)))
        expected_next = list(
            range(
                _DOM_ROW_LIMIT,
                min(_DOM_ROW_LIMIT * 2, spec.finding_count),
            )
        )
        order_exact = (
            initial == expected_initial
            and searched == [99]
            and cleared == expected_initial
            and next_page == expected_next
            and previous_page == expected_initial
            and direct_page == _expected_last_ordinals(spec.finding_count)
        )
        max_dom_rows = int(page.evaluate("globalThis.__biMaxFindingRows || 0"))
        unhandled_rejection_count = int(
            page.evaluate("globalThis.__biUnhandledRejections || 0")
        )
    finally:
        total_wall_seconds = round(time.perf_counter() - sequence_started, 6)
        if rss_sampler is not None:
            baseline_rss, peak_rss, rss_delta = rss_sampler.stop()
        else:
            baseline_rss = peak_rss = rss_delta = 0
        context.close()
    return {
        "timings": timings,
        "total_browser_wall_seconds": total_wall_seconds,
        "browser_rss_baseline_bytes": baseline_rss,
        "browser_rss_peak_bytes": peak_rss,
        "browser_rss_delta_bytes": rss_delta,
        "max_dom_rows": max_dom_rows,
        "external_request_count": external_request_count,
        "console_error_count": console_error_count,
        "page_error_count": page_error_count,
        "unhandled_rejection_count": unhandled_rejection_count,
        "request_failure_count": request_failure_count,
        "chromium_request_abort_event_count": request_abort_event_count,
        "non_abort_request_failure_event_count": (
            non_abort_request_failure_event_count
        ),
        "failed_response_count": failed_response_count,
        "browser_visible_leak_count": visible_leak_count,
        "order_exact": order_exact,
        "sequence_digest": _sequence_digest(evidence),
    }


def _run_browser_cohort(spec: Any, cohort_root: Path) -> dict[str, Any]:
    from playwright.sync_api import Error as PlaywrightError
    from playwright.sync_api import sync_playwright

    package_root = report_package_root(cohort_root, _COMMIT_NONCE)
    _require(package_root.is_dir(), "browser_package_absent")
    server = _LoopbackPackageServer(package_root)
    server_thread = threading.Thread(target=server.serve_forever, daemon=True)
    server_thread.start()
    try:
        with sync_playwright() as playwright:
            first_browser = playwright.chromium.launch(headless=True)
            first = _run_interaction_sequence(
                first_browser,
                server,
                spec,
                measure=True,
            )
            first_browser.close()
            second_browser = playwright.chromium.launch(headless=True)
            second = _run_interaction_sequence(
                second_browser,
                server,
                spec,
                measure=False,
            )
            second_browser.close()
    except PlaywrightError:
        raise AcceptanceFailure("browser_runtime") from None
    finally:
        server.shutdown()
        server.server_close()
        server_thread.join(timeout=5.0)
    return {
        **first,
        "restart_deterministic": (
            first["sequence_digest"] == second["sequence_digest"]
            and first["order_exact"] is True
            and second["order_exact"] is True
        ),
        "restart_max_dom_rows": second["max_dom_rows"],
        "restart_external_request_count": second["external_request_count"],
        "restart_console_error_count": second["console_error_count"],
        "restart_page_error_count": second["page_error_count"],
        "restart_unhandled_rejection_count": second["unhandled_rejection_count"],
        "restart_request_failure_count": second["request_failure_count"],
        "restart_chromium_request_abort_event_count": second[
            "chromium_request_abort_event_count"
        ],
        "restart_non_abort_request_failure_event_count": second[
            "non_abort_request_failure_event_count"
        ],
        "restart_failed_response_count": second["failed_response_count"],
        "restart_browser_visible_leak_count": second["browser_visible_leak_count"],
        "localhost_request_count": server.request_count,
        "successful_finding_chunk_request_count": len(server.successful_chunk_paths),
        "server_failed_request_count": server.failed_request_count,
        "failed_authenticated_page_request_count": (
            server.failed_request_count
            + first["failed_response_count"]
            + second["failed_response_count"]
            + first["non_abort_request_failure_event_count"]
            + second["non_abort_request_failure_event_count"]
        ),
    }


def _cohort_checks(result: dict[str, Any]) -> dict[str, bool]:
    timings = result.get("timings", {})
    return {
        "shape": result.get("finding_count", 0) > 0 and result.get("asset_count", 0) > 0,
        "fresh_package_valid": (
            result.get("fresh_package_valid") is True
            and result.get("fresh_authenticated_page_count") == result.get("chunk_count")
            and result.get("package_restart_read") is True
        ),
        "browser_pages_authenticated": (
            result.get("successful_finding_chunk_request_count")
            == result.get("finding_chunk_count")
            and result.get("server_failed_request_count") == 0
        ),
        "authenticated_page_request_failures_absent": (
            result.get("failed_authenticated_page_request_count") == 0
        ),
        "operation_timings_present": (
            isinstance(timings, dict)
            and set(timings) == set(_TIMING_KEYS)
            and all(
                isinstance(timings[key], int | float)
                and math.isfinite(float(timings[key]))
                and float(timings[key]) > 0
                for key in _TIMING_KEYS
            )
        ),
        "browser_wall_limit": (
            0 < result.get("total_browser_wall_seconds", float("inf"))
            <= _MAX_BROWSER_WALL_SECONDS
        ),
        "browser_rss_measured": (
            result.get("browser_rss_baseline_bytes", 0) > 0
            and result.get("browser_rss_peak_bytes", 0)
            >= result.get("browser_rss_baseline_bytes", 0)
        ),
        "dom_bounded": (
            0 < result.get("max_dom_rows", float("inf")) <= _DOM_ROW_LIMIT
            and 0 < result.get("restart_max_dom_rows", float("inf")) <= _DOM_ROW_LIMIT
        ),
        "python_cache_bounded": (
            result.get("dashboard_cache_pages", float("inf"))
            <= MAX_DASHBOARD_CACHE_PAGES_V2
            and result.get("dashboard_cache_bytes", float("inf"))
            <= MAX_DASHBOARD_CACHE_BYTES_V2
        ),
        "package_bounded": (
            result.get("manifest_byte_length", float("inf"))
            <= MAX_REPORT_MANIFEST_BYTES
            and result.get("max_chunk_bytes", float("inf")) <= MAX_REPORT_CHUNK_BYTES
            and result.get("max_chunk_bytes", float("inf"))
            <= MAX_DASHBOARD_PAGE_BYTES_V2
            and result.get("max_chunk_records", float("inf"))
            <= MAX_REPORT_CHUNK_RECORDS
            and result.get("max_chunk_records", float("inf"))
            <= MAX_DASHBOARD_PAGE_RECORDS_V2
            and result.get("dashboard_shell_bytes", float("inf"))
            <= MAX_DASHBOARD_SHELL_BYTES_V2
        ),
        "browser_errors_absent": all(
            result.get(key) == 0
            for key in (
                "external_request_count",
                "console_error_count",
                "page_error_count",
                "unhandled_rejection_count",
                "non_abort_request_failure_event_count",
                "failed_response_count",
                "restart_external_request_count",
                "restart_console_error_count",
                "restart_page_error_count",
                "restart_unhandled_rejection_count",
                "restart_non_abort_request_failure_event_count",
                "restart_failed_response_count",
            )
        ),
        "browser_visible_raw_free": (
            result.get("browser_visible_leak_count") == 0
            and result.get("restart_browser_visible_leak_count") == 0
        ),
        "deterministic_after_restart": (
            result.get("order_exact") is True
            and result.get("restart_deterministic") is True
        ),
        "no_forbidden_authority": result.get("authority_entry_count") == 0,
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
    _require(set(results) == {"medium", "large"}, "cohort_set")
    medium = results["medium"]
    large = results["large"]
    timing_ratios = {
        key: _normalized_ratio(
            float(large["timings"][key]),
            int(large["finding_count"]),
            float(medium["timings"][key]),
            int(medium["finding_count"]),
        )
        for key in _TIMING_KEYS
    }
    rss_ratio = _normalized_ratio(
        float(large["browser_rss_peak_bytes"]),
        int(large["finding_count"]),
        float(medium["browser_rss_peak_bytes"]),
        int(medium["finding_count"]),
    )
    checks = {
        **{
            f"{name}:{check}": passed
            for name, result in results.items()
            for check, passed in _cohort_checks(result).items()
        },
        "medium_contract": (
            medium.get("asset_count") == 1_000
            and medium.get("finding_count") == 10_000
        ),
        "large_contract": (
            large.get("asset_count") == 10_000
            and large.get("finding_count") == 100_000
        ),
        "non_quadratic_wall_slope": all(
            ratio <= _MAX_LINEAR_WALL_RATIO for ratio in timing_ratios.values()
        ),
        "bounded_browser_rss_slope": rss_ratio <= _MAX_NORMALIZED_RSS_RATIO,
    }
    return {
        "checks": checks,
        "ratios": {
            "large_to_medium_normalized_wall": {
                key: round(value, 6) for key, value in timing_ratios.items()
            },
            "max_normalized_wall_ratio": _MAX_LINEAR_WALL_RATIO,
            "large_to_medium_normalized_browser_rss": round(rss_ratio, 6),
            "max_normalized_browser_rss_ratio": _MAX_NORMALIZED_RSS_RATIO,
        },
        "passed": all(checks.values()),
    }


def _run_child(command: list[str], spec: Any) -> tuple[dict[str, Any], int]:
    completed = subprocess.run(
        command,
        cwd=REPOSITORY_ROOT,
        capture_output=True,
        check=False,
        timeout=180,
    )
    sentinel = _PUBLICATION._pattern_sentinel(spec).encode("ascii")
    stream_leaks = int(sentinel in completed.stdout) + int(sentinel in completed.stderr)
    _require(completed.returncode == 0, f"worker_{spec.name}_exit")
    _require(not completed.stderr, f"worker_{spec.name}_stderr")
    try:
        result = json.loads(completed.stdout)
    except (UnicodeDecodeError, json.JSONDecodeError):
        raise AcceptanceFailure(f"worker_{spec.name}_result") from None
    _require(isinstance(result, dict), f"worker_{spec.name}_shape")
    return result, stream_leaks


def _run_parent(output_dir: Path, *, smoke: bool) -> int:
    _require(not output_dir.exists(), "output_exists")
    output_dir.mkdir(parents=True, exist_ok=False)
    specs = (SMOKE_SPEC,) if smoke else FULL_SPECS
    baseline_spill_names = frozenset(_PUBLICATION._spill_roots())
    results: dict[str, dict[str, Any]] = {}
    stream_leak_count = 0
    for spec in specs:
        cohort_root = output_dir / spec.name
        generated, leaks = _run_child(
            [
                sys.executable,
                str(Path(__file__).resolve()),
                "--generate-cohort",
                spec.name,
                "--output-dir",
                str(cohort_root),
            ],
            spec,
        )
        stream_leak_count += leaks
        generated.update(_fresh_package_validation(cohort_root, generated))
        browser, leaks = _run_child(
            [
                sys.executable,
                str(Path(__file__).resolve()),
                "--browser-cohort",
                spec.name,
                "--output-dir",
                str(cohort_root),
            ],
            spec,
        )
        stream_leak_count += leaks
        generated.update(browser)
        generated["authority_entry_count"] = _authority_entry_count(cohort_root)
        results[spec.name] = generated
        atomic_publish_bytes(
            output_dir / f"{spec.name}-dashboard-result.json",
            json.dumps(
                generated,
                ensure_ascii=True,
                sort_keys=True,
                separators=(",", ":"),
            ).encode("ascii"),
        )

    if smoke:
        checks = _cohort_checks(results[SMOKE_SPEC.name])
        evaluation: dict[str, Any] = {
            "checks": checks,
            "ratios": {},
            "passed": all(checks.values()),
        }
    else:
        evaluation = evaluate_full_results(results)
    new_spill_residue_count = len(
        frozenset(_PUBLICATION._spill_roots()).difference(baseline_spill_names)
    )
    artifact_leak_count = _artifact_leak_count(output_dir, specs)
    checks = dict(evaluation["checks"])
    checks["stdout_stderr_raw_free"] = stream_leak_count == 0
    checks["artifact_raw_free"] = artifact_leak_count == 0
    checks["spill_residue_absent"] = new_spill_residue_count == 0
    checks["acceptance_authority_absent"] = _authority_entry_count(output_dir) == 0
    passed = all(checks.values())
    summary = {
        "schema": _SCHEMA,
        "mode": "smoke" if smoke else "full",
        "passed": passed,
        "checks": checks,
        "thresholds": {
            "max_dom_rows": _DOM_ROW_LIMIT,
            "max_normalized_wall_ratio": _MAX_LINEAR_WALL_RATIO,
            "max_normalized_browser_rss_ratio": _MAX_NORMALIZED_RSS_RATIO,
            "max_browser_wall_seconds": _MAX_BROWSER_WALL_SECONDS,
            "max_dashboard_cache_pages": MAX_DASHBOARD_CACHE_PAGES_V2,
            "max_dashboard_cache_bytes": MAX_DASHBOARD_CACHE_BYTES_V2,
            "max_page_bytes": MAX_REPORT_CHUNK_BYTES,
            "max_page_records": MAX_REPORT_CHUNK_RECORDS,
            "max_shell_bytes": MAX_DASHBOARD_SHELL_BYTES_V2,
        },
        "ratios": evaluation["ratios"],
        "stream_leak_count": stream_leak_count,
        "artifact_leak_count": artifact_leak_count,
        "new_spill_residue_count": new_spill_residue_count,
        "authority_entry_count": _authority_entry_count(output_dir),
        "cohorts": results,
    }
    summary_path = output_dir / "dashboard-scale-summary.json"
    atomic_publish_bytes(
        summary_path,
        json.dumps(
            summary,
            ensure_ascii=True,
            sort_keys=True,
            separators=(",", ":"),
        ).encode("ascii"),
    )
    _require(_artifact_leak_count(output_dir, specs) == 0, "summary_raw_leak")
    print(
        json.dumps(
            {"schema": _SCHEMA, "passed": passed, "summary": str(summary_path)},
            ensure_ascii=True,
            sort_keys=True,
        )
    )
    return 0 if passed else 1


def _parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--execute", action="store_true", help="required for a parent run")
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--mode", choices=("full", "smoke"), default="full")
    parser.add_argument("--generate-cohort", help=argparse.SUPPRESS)
    parser.add_argument("--browser-cohort", help=argparse.SUPPRESS)
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = _parse_args(argv)
    try:
        output_dir = args.output_dir.resolve()
        if args.generate_cohort:
            result = _generate_cohort(_spec_for_name(args.generate_cohort), output_dir)
            print(json.dumps(result, ensure_ascii=True, sort_keys=True, separators=(",", ":")))
            return 0
        if args.browser_cohort:
            result = _run_browser_cohort(
                _spec_for_name(args.browser_cohort),
                output_dir,
            )
            print(json.dumps(result, ensure_ascii=True, sort_keys=True, separators=(",", ":")))
            return 0
        _require(args.execute, "explicit_execute_required")
        return _run_parent(output_dir, smoke=args.mode == "smoke")
    except AcceptanceFailure as exc:
        print(f"dashboard scale acceptance failed: {exc}", file=sys.stderr)
        return 2
    except (OSError, RuntimeError, ValueError, subprocess.SubprocessError):
        print("dashboard scale acceptance failed: closed_internal_error", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
