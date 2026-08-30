"""Bounded, raw-free dashboard consumption for authenticated V2 report packages.

This module is deliberately separate from the V1 dashboard renderer. Its shell
accepts only the closed authenticated manifest, and its Python reader accepts
only a bounded page-reader capability. Neither API accepts a raw ``Report``, a
sanitizer callback, or filesystem path authority.
"""

from __future__ import annotations

import json
import math
from collections import OrderedDict
from collections.abc import Mapping
from dataclasses import dataclass
from enum import Enum
from importlib import resources
from threading import RLock
from types import MappingProxyType
from typing import Protocol, TypeAlias, cast, runtime_checkable

from bundleInspector.storage.report_package import (
    MAX_REPORT_CHUNK_BYTES,
    MAX_REPORT_CHUNK_RECORDS,
    MAX_REPORT_MANIFEST_BYTES,
    REPORT_MANIFEST_SCHEMA_REVISION,
    ReportChunkDescriptorV2,
    ReportChunkKind,
    ReportChunkPageV2,
    ReportManifestV2,
)

MAX_DASHBOARD_PAGE_BYTES_V2 = MAX_REPORT_CHUNK_BYTES
MAX_DASHBOARD_PAGE_RECORDS_V2 = MAX_REPORT_CHUNK_RECORDS
MAX_DASHBOARD_CACHE_PAGES_V2 = 2
MAX_DASHBOARD_CACHE_BYTES_V2 = (
    MAX_DASHBOARD_CACHE_PAGES_V2 * MAX_DASHBOARD_PAGE_BYTES_V2
)
MAX_DASHBOARD_SHELL_BYTES_V2 = 1024 * 1024
MAX_DASHBOARD_FROZEN_NODES_V2 = 250_000
MAX_DASHBOARD_JSON_DEPTH_V2 = 64

_CHUNK_KINDS: tuple[ReportChunkKind, ...] = (
    "metadata",
    "assets",
    "findings",
    "correlations",
    "clusters",
)

JSONScalar: TypeAlias = None | bool | int | float | str
FrozenJSON: TypeAlias = (
    JSONScalar | tuple["FrozenJSON", ...] | Mapping[str, "FrozenJSON"]
)


class DashboardPackageFailureCodeV2(str, Enum):
    """Closed failure codes safe to expose to a dashboard caller."""

    MANIFEST_INVALID = "manifest_invalid"
    DESCRIPTOR_UNDECLARED = "descriptor_undeclared"
    PAGE_UNAVAILABLE = "page_unavailable"
    PAGE_INVALID = "page_invalid"
    PAGE_LIMIT_EXCEEDED = "page_limit_exceeded"
    READER_CLOSED = "reader_closed"
    SHELL_INVALID = "shell_invalid"


_FAILURE_MESSAGES: Mapping[DashboardPackageFailureCodeV2, str] = MappingProxyType(
    {
        DashboardPackageFailureCodeV2.MANIFEST_INVALID: (
            "The authenticated dashboard manifest is invalid."
        ),
        DashboardPackageFailureCodeV2.DESCRIPTOR_UNDECLARED: (
            "The requested dashboard page is not declared."
        ),
        DashboardPackageFailureCodeV2.PAGE_UNAVAILABLE: (
            "The authenticated dashboard page is unavailable."
        ),
        DashboardPackageFailureCodeV2.PAGE_INVALID: (
            "The authenticated dashboard page is invalid."
        ),
        DashboardPackageFailureCodeV2.PAGE_LIMIT_EXCEEDED: (
            "The dashboard page exceeds its fixed consumer limit."
        ),
        DashboardPackageFailureCodeV2.READER_CLOSED: (
            "The dashboard page reader is closed."
        ),
        DashboardPackageFailureCodeV2.SHELL_INVALID: (
            "The bounded dashboard shell could not be constructed."
        ),
    }
)


class DashboardPackageErrorV2(RuntimeError):
    """Raw-free error with a closed code and fixed public message."""

    def __init__(self, code: DashboardPackageFailureCodeV2) -> None:
        self.code = code
        super().__init__(_FAILURE_MESSAGES[code])


@runtime_checkable
class AuthenticatedDashboardPageSourceV2(Protocol):
    """Minimal capability required by the bounded dashboard reader.

    ``AuthenticatedReportPackageV2`` satisfies this protocol directly. The
    contract intentionally does not expose its backing package path.
    """

    manifest: ReportManifestV2

    def read_page(self, descriptor: ReportChunkDescriptorV2) -> ReportChunkPageV2:
        """Read and authenticate exactly one manifest-declared page."""


@dataclass(frozen=True, slots=True)
class DashboardChunkPageV2:
    """Immutable page returned to dashboard presentation code."""

    descriptor: ReportChunkDescriptorV2
    records: tuple[FrozenJSON, ...]
    encoded_byte_length: int


@dataclass(frozen=True, slots=True)
class DashboardPageCacheInfoV2:
    """Non-sensitive cache telemetry for tests and operational diagnostics."""

    page_count: int
    encoded_byte_length: int


@dataclass(slots=True)
class _FreezeBudget:
    remaining_nodes: int = MAX_DASHBOARD_FROZEN_NODES_V2


def _freeze_json(value: object, *, depth: int, budget: _FreezeBudget) -> FrozenJSON:
    if depth > MAX_DASHBOARD_JSON_DEPTH_V2 or budget.remaining_nodes <= 0:
        raise ValueError
    budget.remaining_nodes -= 1
    if value is None or type(value) in {bool, int, str}:
        return cast(JSONScalar, value)
    if type(value) is float:
        if not math.isfinite(cast(float, value)):
            raise ValueError
        return cast(float, value)
    if isinstance(value, list | tuple):
        return tuple(
            _freeze_json(item, depth=depth + 1, budget=budget) for item in value
        )
    if isinstance(value, Mapping):
        frozen: dict[str, FrozenJSON] = {}
        for key, item in value.items():
            if type(key) is not str:
                raise ValueError
            frozen[cast(str, key)] = _freeze_json(
                item,
                depth=depth + 1,
                budget=budget,
            )
        return MappingProxyType(frozen)
    raise ValueError


class BoundedDashboardPackageReaderV2:
    """Read one authenticated, manifest-declared dashboard page at a time."""

    def __init__(self, source: AuthenticatedDashboardPageSourceV2) -> None:
        try:
            manifest = source.manifest
            read_page = source.read_page
        except Exception:
            raise DashboardPackageErrorV2(
                DashboardPackageFailureCodeV2.MANIFEST_INVALID
            ) from None
        if type(manifest) is not ReportManifestV2 or not callable(read_page):
            raise DashboardPackageErrorV2(
                DashboardPackageFailureCodeV2.MANIFEST_INVALID
            )
        self.manifest = manifest
        self._source = source
        self._descriptors = {
            (descriptor.kind, descriptor.ordinal_start): descriptor
            for descriptor in manifest.chunks
        }
        if len(self._descriptors) != len(manifest.chunks):
            raise DashboardPackageErrorV2(
                DashboardPackageFailureCodeV2.MANIFEST_INVALID
            )
        self._cache: OrderedDict[
            tuple[ReportChunkKind, int], DashboardChunkPageV2
        ] = OrderedDict()
        self._cache_bytes = 0
        self._closed = False
        self._lock = RLock()

    def descriptors(
        self,
        kind: ReportChunkKind | None = None,
    ) -> tuple[ReportChunkDescriptorV2, ...]:
        """Return immutable, path-free descriptors in manifest order."""

        if kind is not None and kind not in _CHUNK_KINDS:
            raise DashboardPackageErrorV2(
                DashboardPackageFailureCodeV2.DESCRIPTOR_UNDECLARED
            )
        with self._lock:
            self._require_open()
            return tuple(
                descriptor
                for descriptor in self.manifest.chunks
                if kind is None or descriptor.kind == kind
            )

    def read_page(
        self,
        kind: ReportChunkKind,
        ordinal_start: int,
    ) -> DashboardChunkPageV2:
        """Resolve a declared coordinate and read at most that single page."""

        if (
            kind not in _CHUNK_KINDS
            or type(ordinal_start) is not int
            or ordinal_start < 0
        ):
            raise DashboardPackageErrorV2(
                DashboardPackageFailureCodeV2.DESCRIPTOR_UNDECLARED
            )
        key = (kind, ordinal_start)
        with self._lock:
            self._require_open()
            cached = self._cache.get(key)
            if cached is not None:
                self._cache.move_to_end(key)
                return cached
            descriptor = self._descriptors.get(key)
            if descriptor is None:
                raise DashboardPackageErrorV2(
                    DashboardPackageFailureCodeV2.DESCRIPTOR_UNDECLARED
                )
            if (
                descriptor.byte_length > MAX_DASHBOARD_PAGE_BYTES_V2
                or descriptor.record_count > MAX_DASHBOARD_PAGE_RECORDS_V2
            ):
                raise DashboardPackageErrorV2(
                    DashboardPackageFailureCodeV2.PAGE_LIMIT_EXCEEDED
                )
            try:
                source_page = self._source.read_page(descriptor)
            except Exception:
                raise DashboardPackageErrorV2(
                    DashboardPackageFailureCodeV2.PAGE_UNAVAILABLE
                ) from None
            page = self._validate_and_freeze_page(descriptor, source_page)
            self._cache[key] = page
            self._cache_bytes += page.encoded_byte_length
            self._evict_cache()
            return page

    def cache_info(self) -> DashboardPageCacheInfoV2:
        with self._lock:
            return DashboardPageCacheInfoV2(
                page_count=len(self._cache),
                encoded_byte_length=self._cache_bytes,
            )

    def close(self) -> None:
        with self._lock:
            self._cache.clear()
            self._cache_bytes = 0
            self._closed = True

    def _validate_and_freeze_page(
        self,
        descriptor: ReportChunkDescriptorV2,
        page: object,
    ) -> DashboardChunkPageV2:
        if type(page) is not ReportChunkPageV2:
            raise DashboardPackageErrorV2(
                DashboardPackageFailureCodeV2.PAGE_INVALID
            )
        typed_page = cast(ReportChunkPageV2, page)
        if (
            typed_page.kind != descriptor.kind
            or typed_page.ordinal_start != descriptor.ordinal_start
            or typed_page.ordinal_end != descriptor.ordinal_end
            or typed_page.record_count != descriptor.record_count
            or typed_page.schema_revision != descriptor.schema_revision
            or typed_page.commit_nonce != descriptor.commit_nonce
            or len(typed_page.records) != descriptor.record_count
        ):
            raise DashboardPackageErrorV2(
                DashboardPackageFailureCodeV2.PAGE_INVALID
            )
        try:
            budget = _FreezeBudget()
            records = tuple(
                _freeze_json(item, depth=0, budget=budget)
                for item in typed_page.records
            )
        except (RecursionError, ValueError):
            raise DashboardPackageErrorV2(
                DashboardPackageFailureCodeV2.PAGE_INVALID
            ) from None
        return DashboardChunkPageV2(
            descriptor=descriptor,
            records=records,
            encoded_byte_length=descriptor.byte_length,
        )

    def _evict_cache(self) -> None:
        while (
            len(self._cache) > MAX_DASHBOARD_CACHE_PAGES_V2
            or self._cache_bytes > MAX_DASHBOARD_CACHE_BYTES_V2
        ):
            _, evicted = self._cache.popitem(last=False)
            self._cache_bytes -= evicted.encoded_byte_length

    def _require_open(self) -> None:
        if self._closed:
            raise DashboardPackageErrorV2(
                DashboardPackageFailureCodeV2.READER_CLOSED
            )


def _load_shell_asset(name: str) -> str:
    try:
        asset = resources.files(
            "bundleInspector.reporter.dashboard_assets_v2"
        ).joinpath(name)
        payload = asset.read_bytes()
        text = payload.decode("utf-8", errors="strict")
    except (OSError, UnicodeError):
        raise DashboardPackageErrorV2(
            DashboardPackageFailureCodeV2.SHELL_INVALID
        ) from None
    if len(payload) > MAX_DASHBOARD_SHELL_BYTES_V2:
        raise DashboardPackageErrorV2(
            DashboardPackageFailureCodeV2.SHELL_INVALID
        )
    return text


def _html_safe_json(value: object) -> str:
    encoded = json.dumps(
        value,
        ensure_ascii=True,
        allow_nan=False,
        separators=(",", ":"),
    )
    return (
        encoded.replace("&", "\\u0026")
        .replace("<", "\\u003c")
        .replace(">", "\\u003e")
    )


def render_dashboard_package_shell_v2(manifest: ReportManifestV2) -> str:
    """Render a bounded shell containing only an authenticated V2 manifest.

    The returned UTF-8 document is presentation material only. It contains no
    report records and does not confer report, source, finding, or MCP authority.
    """

    if type(manifest) is not ReportManifestV2:
        raise DashboardPackageErrorV2(
            DashboardPackageFailureCodeV2.MANIFEST_INVALID
        )
    manifest_payload = manifest.model_dump(mode="json")
    manifest_json = _html_safe_json(manifest_payload)
    if (
        manifest.schema_revision != REPORT_MANIFEST_SCHEMA_REVISION
        or len(manifest_json.encode("utf-8")) > MAX_REPORT_MANIFEST_BYTES
    ):
        raise DashboardPackageErrorV2(
            DashboardPackageFailureCodeV2.MANIFEST_INVALID
        )
    css = _load_shell_asset("shell.css")
    script = _load_shell_asset("shell.js")
    nonce = manifest.commit_nonce
    shell = f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; connect-src 'self'; script-src 'nonce-{nonce}'; style-src 'nonce-{nonce}'; base-uri 'none'; form-action 'none'">
<title>BundleInspector report</title>
<style nonce="{nonce}">{css}</style>
</head>
<body>
<main>
  <header><p class="eyebrow">BundleInspector</p><h1>Authenticated report</h1></header>
  <section id="status" role="status" aria-live="polite">Validating report package</section>
  <section id="summary" hidden></section>
  <section class="bi-controls" aria-label="Finding search">
    <label for="finding-search">Search findings</label>
    <input id="finding-search" type="search" autocomplete="off" spellcheck="false">
    <button id="search-clear" type="button">Clear search</button>
  </section>
  <nav id="pages" class="bi-controls" aria-label="Finding pages" hidden>
    <button id="findings-previous" type="button">Previous page</button>
    <label for="findings-page">Page</label>
    <input id="findings-page" type="number" min="1" step="1" value="1">
    <button id="findings-next" type="button">Next page</button>
    <span id="finding-count" role="status" aria-live="polite" data-count="0"></span>
  </nav>
  <section id="records" aria-label="Findings" aria-busy="true" hidden></section>
</main>
<script id="bundleinspector-manifest-v2" type="application/json">{manifest_json}</script>
<script nonce="{nonce}">{script}</script>
</body>
</html>
"""
    if len(shell.encode("utf-8")) > MAX_DASHBOARD_SHELL_BYTES_V2:
        raise DashboardPackageErrorV2(
            DashboardPackageFailureCodeV2.SHELL_INVALID
        )
    return shell


__all__ = [
    "AuthenticatedDashboardPageSourceV2",
    "BoundedDashboardPackageReaderV2",
    "DashboardChunkPageV2",
    "DashboardPackageErrorV2",
    "DashboardPackageFailureCodeV2",
    "DashboardPageCacheInfoV2",
    "MAX_DASHBOARD_CACHE_BYTES_V2",
    "MAX_DASHBOARD_CACHE_PAGES_V2",
    "MAX_DASHBOARD_PAGE_BYTES_V2",
    "MAX_DASHBOARD_PAGE_RECORDS_V2",
    "MAX_DASHBOARD_SHELL_BYTES_V2",
    "render_dashboard_package_shell_v2",
]
