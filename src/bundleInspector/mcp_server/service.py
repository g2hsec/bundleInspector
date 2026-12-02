"""Protocol-neutral application service used by the MCP adapter."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import json
import os
import re
from collections import OrderedDict
from dataclasses import dataclass, field
from typing import Any, Protocol
from weakref import WeakValueDictionary

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from pydantic import ValidationError

from bundleInspector.core.job_queue import Job
from bundleInspector.mcp_server.snapshot_cache import (
    SnapshotBudgetExceeded,
    SnapshotCacheLimits,
    WeightedSnapshotCache,
)
from bundleInspector.reporter.public_view import (
    PUBLIC_PROJECTION_SCHEMA_VERSION,
    PreparedPublicReportSnapshot,
    PublicPageKind,
    PublicProjectionBudgetExceeded,
    PublicProjectionLimits,
    PublicReportProjector,
    opaque_public_id,
)
from bundleInspector.storage.job_repository import (
    JobAccessError,
    JobRepository,
    ReportStorageGeneration,
)
from bundleInspector.storage.models import CompletenessStatus

_PUBLIC_TOKEN = re.compile(r"[A-Za-z0-9_-]{24}\Z")
_MAX_CURSOR_LENGTH = 4096
_JOB_BINDING_NONCE_BYTES = 12
_MAX_PUBLIC_SECRET_PATTERNS = 4_096
_MAX_PUBLIC_SECRET_PATTERN_BYTES = 16 * 1024
_MAX_PUBLIC_RESOLUTION_CACHE_ENTRIES = 32
_MAX_PUBLIC_RESOLUTION_CACHE_BYTES = 64 * 1024
_JOB_CURSOR_MISMATCH = (
    "job cursor does not match this revision and request context; "
    "restart pagination without a cursor"
)


class PublicResourceUnavailable(LookupError):
    """Stable public error for missing, malformed, and unauthorized identifiers."""

    def __init__(self) -> None:
        super().__init__("resource unavailable")


class _QueueReadUnavailable(PublicResourceUnavailable):
    """Queue dependency failure that must not be treated as a missing row."""


class JobStatusReader(Protocol):
    """Read-only queue capability accepted by the public MCP service."""

    def get_job(self, job_id: str) -> Job | None: ...


@dataclass(frozen=True, slots=True)
class _PreparedPublicJobSnapshot:
    revision: str
    principal_binding: str
    descriptor_revision: str
    estimated_items: int
    estimated_bytes: int
    _sealed_job_ids: tuple[bytes, ...] = field(repr=False)
    _marker_commitments: tuple[bytes, ...] = field(repr=False)
    _rows: tuple[bytes, ...] = field(repr=False)


@dataclass(frozen=True, slots=True)
class _PublicJobProbe:
    raw_job_ids: tuple[str, ...] = field(repr=False)
    marker_commitments: tuple[bytes, ...] = field(repr=False)
    descriptor_revision: str
    queue_rows: tuple[tuple[str, bytes], ...] = field(repr=False)
    unavailable_job_ids: frozenset[str] = field(repr=False)
    cacheable: bool


@dataclass(frozen=True, slots=True)
class _PublicJobMarker:
    commitment: bytes = field(repr=False)
    queue_row: bytes | None = field(repr=False)
    unavailable: bool
    cacheable: bool


@dataclass(frozen=True, slots=True)
class _PublicResolutionBinding:
    _sealed_job_id: bytes = field(repr=False)
    _sealed_report_id: bytes | None = field(default=None, repr=False)


class MCPService:
    def __init__(
        self,
        repository: JobRepository,
        *,
        queue: JobStatusReader | None = None,
        principal_id: str = "local",
        snapshot_cache_limits: SnapshotCacheLimits | None = None,
    ):
        self.repository = repository
        self._status_reader = queue
        self.principal_id = principal_id
        self._key = repository.public_signing_key
        self.projector = PublicReportProjector(self._key)
        self._job_binding_aead = AESGCM(
            hmac.new(
                self._key,
                b"bundle-inspector-public-job-binding-key-v1\0",
                hashlib.sha256,
            ).digest()
        )
        self._job_marker_key = hmac.new(
            self._key,
            b"bundle-inspector-public-job-marker-key-v1\0",
            hashlib.sha256,
        ).digest()
        self._resolution_binding_aead = AESGCM(
            hmac.new(
                self._key,
                b"bundle-inspector-public-resolution-binding-key-v1\0",
                hashlib.sha256,
            ).digest()
        )
        self._resolution_index_key = hmac.new(
            self._key,
            b"bundle-inspector-public-resolution-index-key-v1\0",
            hashlib.sha256,
        ).digest()
        self._authenticated_snapshots = isinstance(repository, JobRepository)
        self._snapshot_cache_limits = (
            snapshot_cache_limits
            if snapshot_cache_limits is not None
            else SnapshotCacheLimits()
        )
        self._snapshot_cache: WeightedSnapshotCache[object] = WeightedSnapshotCache(
            self._snapshot_cache_limits
        )
        self._resolution_cache_limits = SnapshotCacheLimits(
            max_entries=min(
                self._snapshot_cache_limits.max_entries,
                _MAX_PUBLIC_RESOLUTION_CACHE_ENTRIES,
            ),
            max_items=min(
                self._snapshot_cache_limits.max_items,
                _MAX_PUBLIC_RESOLUTION_CACHE_ENTRIES,
            ),
            max_bytes=min(
                self._snapshot_cache_limits.max_bytes,
                _MAX_PUBLIC_RESOLUTION_CACHE_BYTES,
            ),
        )
        self._resolution_cache: WeightedSnapshotCache[_PublicResolutionBinding] = (
            WeightedSnapshotCache(self._resolution_cache_limits)
        )
        self._resolution_build_locks: WeakValueDictionary[str, asyncio.Lock] = (
            WeakValueDictionary()
        )
        self._public_projection_limits = PublicProjectionLimits(
            max_items=self._snapshot_cache_limits.max_items,
            max_bytes=self._snapshot_cache_limits.max_bytes,
            max_secret_patterns=min(
                self._snapshot_cache_limits.max_items,
                _MAX_PUBLIC_SECRET_PATTERNS,
            ),
            max_secret_pattern_bytes=min(
                self._snapshot_cache_limits.max_bytes,
                _MAX_PUBLIC_SECRET_PATTERN_BYTES,
            ),
        )
        self._snapshot_build_lock = asyncio.Lock()
        self._report_cache_index: OrderedDict[str, str] = OrderedDict()
        self._jobs_cache_key: str | None = None

    async def list_jobs(self, *, limit: int = 50, cursor: str | None = None) -> dict[str, Any]:
        if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 100:
            raise ValueError("limit must be in [1, 100]")
        offset = 0
        state: dict[str, object] | None = None
        if cursor is not None:
            state = self._decode_cursor(cursor)
            expected = {
                "schema_version": PUBLIC_PROJECTION_SCHEMA_VERSION,
                "kind": "jobs",
                "limit": limit,
                "principal": self._public_id("principal", self.principal_id),
            }
            revision = state.get("revision")
            if (
                any(state.get(key) != value for key, value in expected.items())
                or not self._valid_public_revision(revision)
            ):
                raise ValueError(_JOB_CURSOR_MISMATCH)
            raw_offset = state.get("offset")
            if isinstance(raw_offset, bool) or not isinstance(raw_offset, int) or raw_offset < 0:
                raise ValueError("job cursor offset is invalid")
            offset = raw_offset
        if not self._authenticated_snapshots:
            return await self._list_jobs_uncached(limit=limit, offset=offset, state=state)
        return await self._list_jobs_cached(limit=limit, offset=offset, state=state)

    async def get_report_page(
        self,
        job_id: str,
        *,
        report_id: str | None = None,
        page_kind: PublicPageKind = "findings",
        limit: int = 50,
        cursor: str | None = None,
    ) -> dict[str, Any]:
        if cursor is not None and (
            not isinstance(cursor, str) or len(cursor) > _MAX_CURSOR_LENGTH
        ):
            raise ValueError("cursor is malformed")
        self.projector.validate_cursor_request(
            cursor,
            page_kind=page_kind,
            limit=limit,
            principal_id=self.principal_id,
            report_id=report_id,
        )
        raw_job_id, raw_report_id = await self._resolve_report_selector(
            job_id,
            report_id,
        )
        if self._authenticated_snapshots:
            cached = await self._get_cached_report_page(
                raw_job_id=raw_job_id,
                raw_report_id=raw_report_id,
                public_job_id=job_id,
                public_report_id=report_id,
                page_kind=page_kind,
                limit=limit,
                cursor=cursor,
            )
            if cached is not None:
                return cached
        try:
            report = await self.repository.get_report(
                raw_job_id,
                self.principal_id,
                raw_report_id,
            )
        except (FileNotFoundError, JobAccessError, OSError, ValueError):
            raise PublicResourceUnavailable() from None
        if report is None:
            raise PublicResourceUnavailable()
        try:
            prepared = self.projector.prepare_report(
                report,
                principal_id=self.principal_id,
                limits=self._public_projection_limits,
            )
            view = self.projector.project_prepared(
                prepared,
                page_kind=page_kind,
                limit=limit,
                cursor=cursor,
            )
        except (PublicProjectionBudgetExceeded, ValidationError):
            raise PublicResourceUnavailable() from None
        return view.model_dump(mode="json")

    async def _get_cached_report_page(
        self,
        *,
        raw_job_id: str,
        raw_report_id: str | None,
        public_job_id: str,
        public_report_id: str | None,
        page_kind: PublicPageKind,
        limit: int,
        cursor: str | None,
    ) -> dict[str, Any] | None:
        selector_key = self._cache_commitment(
            b"bundle-inspector-public-report-selector-v1\0",
            self._public_id("principal", self.principal_id),
            public_job_id,
            public_report_id if public_report_id is not None else "latest",
        )
        for _attempt in range(2):
            generation = await self._report_generation(raw_job_id, raw_report_id)
            if generation is None:
                self._discard_report_selector(selector_key)
                return None
            cache_key = self._cache_commitment(
                b"bundle-inspector-public-report-cache-entry-v1\0",
                selector_key,
                generation.token,
                str(generation.size_bytes),
            )
            cached = self._snapshot_cache.get(cache_key)
            prepared = (
                cached if isinstance(cached, PreparedPublicReportSnapshot) else None
            )
            if prepared is None:
                async with self._snapshot_build_lock:
                    locked_generation = await self._report_generation(
                        raw_job_id,
                        raw_report_id,
                    )
                    if locked_generation is None:
                        self._discard_report_selector(selector_key)
                        return None
                    generation = locked_generation
                    cache_key = self._cache_commitment(
                        b"bundle-inspector-public-report-cache-entry-v1\0",
                        selector_key,
                        generation.token,
                        str(generation.size_bytes),
                    )
                    cached = self._snapshot_cache.get(cache_key)
                    prepared = (
                        cached
                        if isinstance(cached, PreparedPublicReportSnapshot)
                        else None
                    )
                    if prepared is None:
                        try:
                            snapshot = await self.repository.get_report_snapshot(
                                raw_job_id,
                                self.principal_id,
                                raw_report_id,
                            )
                        except (FileNotFoundError, JobAccessError, OSError, ValueError):
                            raise PublicResourceUnavailable() from None
                        if snapshot is None or snapshot[1] != generation:
                            continue
                        try:
                            prepared = self.projector.prepare_report(
                                snapshot[0],
                                principal_id=self.principal_id,
                                limits=self._public_projection_limits,
                            )
                            self._snapshot_cache.put(
                                cache_key,
                                prepared,
                                estimated_items=prepared.estimated_items,
                                estimated_bytes=prepared.estimated_bytes,
                            )
                        except (
                            PublicProjectionBudgetExceeded,
                            SnapshotBudgetExceeded,
                            ValidationError,
                        ):
                            raise PublicResourceUnavailable() from None
            self._replace_report_cache_key(selector_key, cache_key)
            try:
                view = self.projector.project_prepared(
                    prepared,
                    page_kind=page_kind,
                    limit=limit,
                    cursor=cursor,
                )
            except ValidationError:
                raise PublicResourceUnavailable() from None
            after = await self._report_generation(raw_job_id, raw_report_id)
            if after == generation:
                return view.model_dump(mode="json")
            self._discard_report_selector(selector_key, expected_cache_key=cache_key)
        raise PublicResourceUnavailable()

    async def _report_generation(
        self,
        raw_job_id: str,
        raw_report_id: str | None,
    ) -> ReportStorageGeneration | None:
        try:
            return await self.repository.get_report_generation(
                raw_job_id,
                self.principal_id,
                raw_report_id,
            )
        except (FileNotFoundError, JobAccessError, OSError, ValueError):
            raise PublicResourceUnavailable() from None

    def _replace_report_cache_key(self, selector_key: str, cache_key: str) -> None:
        previous = self._report_cache_index.get(selector_key)
        if previous is not None and previous != cache_key:
            self._snapshot_cache.discard(previous)
        self._report_cache_index[selector_key] = cache_key
        self._report_cache_index.move_to_end(selector_key)
        while len(self._report_cache_index) > self._snapshot_cache_limits.max_entries:
            _evicted_selector, evicted_cache_key = self._report_cache_index.popitem(
                last=False
            )
            self._snapshot_cache.discard(evicted_cache_key)

    def _discard_report_selector(
        self,
        selector_key: str,
        *,
        expected_cache_key: str | None = None,
    ) -> None:
        current = self._report_cache_index.get(selector_key)
        if expected_cache_key is not None:
            self._snapshot_cache.discard(expected_cache_key)
            if current != expected_cache_key:
                return
        cache_key = self._report_cache_index.pop(selector_key, None)
        if cache_key is not None:
            self._snapshot_cache.discard(cache_key)

    async def _list_jobs_cached(
        self,
        *,
        limit: int,
        offset: int,
        state: dict[str, object] | None,
    ) -> dict[str, Any]:
        if state is not None and self._jobs_cache_key is not None:
            cache_key = self._jobs_cache_key
            cached = self._snapshot_cache.get(cache_key)
            prepared = cached if isinstance(cached, _PreparedPublicJobSnapshot) else None
            if prepared is not None:
                page = self._project_public_job_snapshot(
                    prepared,
                    limit=limit,
                    offset=offset,
                    state=state,
                )
                if await self._revalidate_public_job_page(
                    prepared,
                    offset=offset,
                    limit=limit,
                ):
                    return page
                self._discard_job_snapshot(expected_cache_key=cache_key)
                raise ValueError(_JOB_CURSOR_MISMATCH)
            self._jobs_cache_key = None

        for _attempt in range(2):
            probe = await self._probe_public_jobs()
            if not probe.cacheable:
                self._discard_job_snapshot()
                return await self._list_jobs_uncached(
                    limit=limit,
                    offset=offset,
                    state=state,
                )
            cache_key = self._job_snapshot_cache_key(probe.descriptor_revision)
            cached = self._snapshot_cache.get(cache_key)
            prepared = cached if isinstance(cached, _PreparedPublicJobSnapshot) else None
            if prepared is None:
                async with self._snapshot_build_lock:
                    cached = self._snapshot_cache.get(cache_key)
                    prepared = (
                        cached if isinstance(cached, _PreparedPublicJobSnapshot) else None
                    )
                    if prepared is None:
                        descriptor_revision = probe.descriptor_revision
                        try:
                            prepared = await self._prepare_public_job_snapshot(probe)
                        except SnapshotBudgetExceeded:
                            raise PublicResourceUnavailable() from None
                        del probe
                        after_build = await self._probe_public_jobs(
                            capture_material=False
                        )
                        if (
                            not after_build.cacheable
                            or after_build.descriptor_revision != descriptor_revision
                        ):
                            continue
                        try:
                            self._snapshot_cache.put(
                                cache_key,
                                prepared,
                                estimated_items=prepared.estimated_items,
                                estimated_bytes=prepared.estimated_bytes,
                            )
                        except SnapshotBudgetExceeded:
                            raise PublicResourceUnavailable() from None
            self._replace_job_cache_key(cache_key)
            page = self._project_public_job_snapshot(
                prepared,
                limit=limit,
                offset=offset,
                state=state,
            )
            return page
        raise PublicResourceUnavailable()

    async def _probe_public_jobs(
        self,
        *,
        capture_material: bool = True,
    ) -> _PublicJobProbe:
        raw_job_ids = tuple(self._list_authorized_job_ids())
        if len(raw_job_ids) > self._snapshot_cache_limits.max_items:
            raise PublicResourceUnavailable()
        marker_commitments: list[bytes] = []
        queue_rows: list[tuple[str, bytes]] = []
        unavailable: set[str] = set()
        captured_bytes = 0
        cacheable = True
        descriptor_key = hmac.new(
            self._key,
            b"bundle-inspector-public-job-descriptor-key-v1\0",
            hashlib.sha256,
        ).digest()
        descriptor = hmac.new(
            descriptor_key,
            b"bundle-inspector-public-job-descriptor-v1\0",
            hashlib.sha256,
        )
        self._update_digest_record(
            descriptor,
            self._public_id("principal", self.principal_id).encode("utf-8"),
        )
        for raw_job_id in raw_job_ids:
            current = await self._public_job_marker(raw_job_id)
            if capture_material:
                captured_bytes += len(raw_job_id.encode("utf-8")) + len(
                    current.commitment
                )
                if current.queue_row is not None:
                    captured_bytes += len(current.queue_row)
                if captured_bytes > self._snapshot_cache_limits.max_bytes:
                    raise PublicResourceUnavailable()
                marker_commitments.append(current.commitment)
                if current.queue_row is not None:
                    queue_rows.append((raw_job_id, current.queue_row))
                if current.unavailable:
                    unavailable.add(raw_job_id)
            if not current.cacheable:
                cacheable = False
            self._update_digest_record(descriptor, current.commitment)
        return _PublicJobProbe(
            raw_job_ids=raw_job_ids if capture_material else (),
            marker_commitments=tuple(marker_commitments),
            descriptor_revision=descriptor.hexdigest(),
            queue_rows=tuple(queue_rows),
            unavailable_job_ids=frozenset(unavailable),
            cacheable=cacheable,
        )

    async def _public_job_marker(
        self,
        raw_job_id: str,
    ) -> _PublicJobMarker:
        public_job_id = self._public_id("job", raw_job_id)
        job = self._read_queue_job(raw_job_id)
        if job is not None:
            if not self._has_job_access(raw_job_id):
                return _PublicJobMarker(
                    commitment=self._public_job_marker_commitment(
                        public_job_id,
                        "unavailable",
                    ),
                    queue_row=None,
                    unavailable=True,
                    cacheable=True,
                )
            encoded_row = self._encode_public_row(
                self._queue_job_status(raw_job_id, job)
            )
            return _PublicJobMarker(
                commitment=self._public_job_marker_commitment(
                    public_job_id,
                    "queue",
                    encoded_row,
                ),
                queue_row=encoded_row,
                unavailable=False,
                cacheable=True,
            )
        try:
            generation = await self.repository.get_report_generation(
                raw_job_id,
                self.principal_id,
            )
        except (FileNotFoundError, JobAccessError, OSError, ValueError):
            return _PublicJobMarker(
                commitment=self._public_job_marker_commitment(
                    public_job_id,
                    "unavailable",
                ),
                queue_row=None,
                unavailable=True,
                cacheable=True,
            )
        if generation is not None:
            return _PublicJobMarker(
                commitment=self._public_job_marker_commitment(
                    public_job_id,
                    "report",
                    generation.token.encode("utf-8"),
                    str(generation.size_bytes).encode("ascii"),
                ),
                queue_row=None,
                unavailable=False,
                cacheable=True,
            )
        try:
            report_ids = await self.repository.list_report_ids(
                raw_job_id,
                self.principal_id,
            )
        except (FileNotFoundError, JobAccessError, OSError, ValueError):
            return _PublicJobMarker(
                commitment=self._public_job_marker_commitment(
                    public_job_id,
                    "unavailable",
                ),
                queue_row=None,
                unavailable=True,
                cacheable=True,
            )
        return _PublicJobMarker(
            commitment=self._public_job_marker_commitment(
                public_job_id,
                "legacy" if report_ids else "empty",
            ),
            queue_row=None,
            unavailable=False,
            cacheable=not report_ids,
        )

    async def _revalidate_public_job_page(
        self,
        prepared: _PreparedPublicJobSnapshot,
        *,
        offset: int,
        limit: int,
    ) -> bool:
        valid = True
        stop = min(offset + limit, len(prepared._rows))
        for sealed_job_id, expected_commitment in zip(
            prepared._sealed_job_ids[offset:stop],
            prepared._marker_commitments[offset:stop],
            strict=True,
        ):
            raw_job_id = self._open_job_id(
                sealed_job_id,
                principal_binding=prepared.principal_binding,
            )
            if raw_job_id is None:
                valid = False
                continue
            current = await self._public_job_marker(raw_job_id)
            if (
                current.unavailable
                or not current.cacheable
                or not hmac.compare_digest(current.commitment, expected_commitment)
            ):
                valid = False
        return valid

    async def _prepare_public_job_snapshot(
        self,
        probe: _PublicJobProbe,
    ) -> _PreparedPublicJobSnapshot:
        queued = dict(probe.queue_rows)
        encoded_rows: list[bytes] = []
        sealed_job_ids: list[bytes] = []
        marker_commitments: list[bytes] = []
        principal_binding = self._public_id("principal", self.principal_id)
        context_reservation = self._canonical_bytes({
            "principal": principal_binding,
            "descriptor_revision": probe.descriptor_revision,
            "revision": "0" * 64,
        })
        estimated_bytes = len(context_reservation)
        for raw_job_id, marker_commitment in zip(
            probe.raw_job_ids,
            probe.marker_commitments,
            strict=True,
        ):
            if raw_job_id in probe.unavailable_job_ids:
                continue
            encoded = queued.get(raw_job_id)
            if encoded is None:
                try:
                    row = await self._job_status(raw_job_id)
                except _QueueReadUnavailable:
                    raise
                except PublicResourceUnavailable:
                    continue
                encoded = self._encode_public_row(row)
            sealed_job_id = self._seal_job_id(
                raw_job_id,
                principal_binding=principal_binding,
            )
            row_bytes = len(sealed_job_id) + len(marker_commitment) + len(encoded)
            if (
                len(encoded_rows) + 1 > self._snapshot_cache_limits.max_items
                or estimated_bytes + row_bytes
                > self._snapshot_cache_limits.max_bytes
            ):
                raise SnapshotBudgetExceeded("snapshot exceeds the cache budget")
            estimated_bytes += row_bytes
            sealed_job_ids.append(sealed_job_id)
            marker_commitments.append(marker_commitment)
            encoded_rows.append(encoded)
        rows = tuple(encoded_rows)
        revision_key = hmac.new(
            self._key,
            b"bundle-inspector-public-jobs-revision-key-v5\0",
            hashlib.sha256,
        ).digest()
        digest = hmac.new(
            revision_key,
            b"bundle-inspector-public-jobs-snapshot-v5\0",
            hashlib.sha256,
        )
        self._update_digest_record(digest, principal_binding.encode("utf-8"))
        self._update_digest_record(digest, probe.descriptor_revision.encode("ascii"))
        for encoded_row in rows:
            self._update_digest_record(digest, encoded_row)
        revision = digest.hexdigest()
        context = self._canonical_bytes({
            "principal": principal_binding,
            "descriptor_revision": probe.descriptor_revision,
            "revision": revision,
        })
        estimated_bytes += len(context) - len(context_reservation)
        if estimated_bytes > self._snapshot_cache_limits.max_bytes:
            raise SnapshotBudgetExceeded("snapshot exceeds the cache budget")
        return _PreparedPublicJobSnapshot(
            revision=revision,
            principal_binding=principal_binding,
            descriptor_revision=probe.descriptor_revision,
            estimated_items=len(rows),
            estimated_bytes=estimated_bytes,
            _sealed_job_ids=tuple(sealed_job_ids),
            _marker_commitments=tuple(marker_commitments),
            _rows=rows,
        )

    def _seal_job_id(self, raw_job_id: str, *, principal_binding: str) -> bytes:
        nonce = os.urandom(_JOB_BINDING_NONCE_BYTES)
        return nonce + self._job_binding_aead.encrypt(
            nonce,
            raw_job_id.encode("utf-8"),
            self._job_binding_aad(principal_binding),
        )

    def _open_job_id(
        self,
        sealed_job_id: bytes,
        *,
        principal_binding: str,
    ) -> str | None:
        if len(sealed_job_id) <= _JOB_BINDING_NONCE_BYTES + 16:
            return None
        nonce = sealed_job_id[:_JOB_BINDING_NONCE_BYTES]
        ciphertext = sealed_job_id[_JOB_BINDING_NONCE_BYTES:]
        try:
            raw_job_id = self._job_binding_aead.decrypt(
                nonce,
                ciphertext,
                self._job_binding_aad(principal_binding),
            ).decode("utf-8")
        except (InvalidTag, UnicodeDecodeError):
            return None
        return raw_job_id

    @staticmethod
    def _job_binding_aad(principal_binding: str) -> bytes:
        return (
            b"bundle-inspector-public-job-binding-v1\0"
            + principal_binding.encode("utf-8")
        )

    def _public_job_marker_commitment(
        self,
        public_job_id: str,
        source: str,
        *records: bytes,
    ) -> bytes:
        digest = hmac.new(
            self._job_marker_key,
            b"bundle-inspector-public-job-marker-v1\0",
            hashlib.sha256,
        )
        self._update_digest_record(digest, public_job_id.encode("utf-8"))
        self._update_digest_record(digest, source.encode("ascii"))
        for record in records:
            self._update_digest_record(digest, record)
        return digest.digest()

    def _project_public_job_snapshot(
        self,
        prepared: _PreparedPublicJobSnapshot,
        *,
        limit: int,
        offset: int,
        state: dict[str, object] | None,
    ) -> dict[str, Any]:
        visible_count = len(prepared._rows)
        if offset > visible_count:
            raise ValueError("job cursor offset is invalid")
        if state is not None:
            expected = {
                "schema_version": PUBLIC_PROJECTION_SCHEMA_VERSION,
                "kind": "jobs",
                "revision": prepared.revision,
                "limit": limit,
                "principal": prepared.principal_binding,
            }
            if any(state.get(key) != value for key, value in expected.items()):
                raise ValueError(_JOB_CURSOR_MISMATCH)
        page = [
            self._decode_public_row(encoded)
            for encoded in prepared._rows[offset : offset + limit]
        ]
        next_offset = offset + len(page)
        next_cursor = None
        if next_offset < visible_count:
            next_cursor = self._encode_cursor({
                "schema_version": PUBLIC_PROJECTION_SCHEMA_VERSION,
                "kind": "jobs",
                "revision": prepared.revision,
                "limit": limit,
                "principal": prepared.principal_binding,
                "offset": next_offset,
            })
        return {
            "schema_version": PUBLIC_PROJECTION_SCHEMA_VERSION,
            "revision": prepared.revision,
            "page_total": visible_count,
            "page_offset": offset,
            "page_count": len(page),
            "page_truncated": next_offset < visible_count,
            "jobs": page,
            "next_cursor": next_cursor,
        }

    async def _list_jobs_uncached(
        self,
        *,
        limit: int,
        offset: int,
        state: dict[str, object] | None,
    ) -> dict[str, Any]:
        job_ids = self._list_authorized_job_ids()
        if len(job_ids) > self._snapshot_cache_limits.max_items:
            raise PublicResourceUnavailable()
        revision_key = hmac.new(
            self._key,
            b"bundle-inspector-public-jobs-revision-key-v5\0",
            hashlib.sha256,
        ).digest()
        digest = hmac.new(
            revision_key,
            b"bundle-inspector-public-jobs-snapshot-v5\0",
            hashlib.sha256,
        )
        principal_binding = self._public_id("principal", self.principal_id)
        self._update_digest_record(digest, principal_binding.encode("utf-8"))
        context_reservation = self._canonical_bytes({
            "principal": principal_binding,
            "revision": "0" * 64,
        })
        estimated_bytes = len(context_reservation)
        if estimated_bytes > self._snapshot_cache_limits.max_bytes:
            raise PublicResourceUnavailable()
        page: list[dict[str, Any]] = []
        visible_count = 0
        for raw_job_id in job_ids:
            try:
                raw_job_id_bytes = raw_job_id.encode("utf-8")
            except UnicodeEncodeError:
                raise PublicResourceUnavailable() from None
            if (
                len(raw_job_id_bytes)
                > self._snapshot_cache_limits.max_bytes - estimated_bytes
            ):
                raise PublicResourceUnavailable()
            estimated_bytes += len(raw_job_id_bytes)
            try:
                row = await self._job_status(raw_job_id)
            except _QueueReadUnavailable:
                raise
            except PublicResourceUnavailable:
                continue
            encoded = self._encode_public_row(row)
            if len(encoded) > self._snapshot_cache_limits.max_bytes - estimated_bytes:
                raise PublicResourceUnavailable()
            estimated_bytes += len(encoded)
            self._update_digest_record(digest, encoded)
            if offset <= visible_count < offset + limit:
                page.append(row)
            visible_count += 1
        revision = digest.hexdigest()
        if offset > visible_count:
            raise ValueError("job cursor offset is invalid")
        if state is not None:
            expected = {
                "kind": "jobs",
                "revision": revision,
                "limit": limit,
                "principal": principal_binding,
            }
            if any(state.get(key) != value for key, value in expected.items()):
                raise ValueError(_JOB_CURSOR_MISMATCH)
        next_offset = offset + len(page)
        next_cursor = None
        if next_offset < visible_count:
            next_cursor = self._encode_cursor({
                "schema_version": PUBLIC_PROJECTION_SCHEMA_VERSION,
                "kind": "jobs",
                "revision": revision,
                "limit": limit,
                "principal": principal_binding,
                "offset": next_offset,
            })
        return {
            "schema_version": PUBLIC_PROJECTION_SCHEMA_VERSION,
            "revision": revision,
            "page_total": visible_count,
            "page_offset": offset,
            "page_count": len(page),
            "page_truncated": next_offset < visible_count,
            "jobs": page,
            "next_cursor": next_cursor,
        }

    def _job_snapshot_cache_key(self, descriptor_revision: str) -> str:
        return self._cache_commitment(
            b"bundle-inspector-public-job-cache-entry-v1\0",
            self._public_id("principal", self.principal_id),
            descriptor_revision,
        )

    def _replace_job_cache_key(self, cache_key: str) -> None:
        previous = self._jobs_cache_key
        if previous is not None and previous != cache_key:
            self._snapshot_cache.discard(previous)
        self._jobs_cache_key = cache_key

    def _discard_job_snapshot(self, *, expected_cache_key: str | None = None) -> None:
        cache_key = self._jobs_cache_key
        if expected_cache_key is not None:
            self._snapshot_cache.discard(expected_cache_key)
            if cache_key != expected_cache_key:
                return
        self._jobs_cache_key = None
        if cache_key is not None:
            self._snapshot_cache.discard(cache_key)

    def _cache_commitment(self, domain: bytes, *values: str) -> str:
        cache_key = hmac.new(
            self._key,
            b"bundle-inspector-public-snapshot-cache-key-v1\0",
            hashlib.sha256,
        ).digest()
        digest = hmac.new(cache_key, domain, hashlib.sha256)
        for value in values:
            self._update_digest_record(digest, value.encode("utf-8"))
        return digest.hexdigest()

    @staticmethod
    def _update_digest_record(digest: Any, encoded: bytes) -> None:
        digest.update(len(encoded).to_bytes(8, "big"))
        digest.update(encoded)

    @staticmethod
    def _canonical_bytes(value: object) -> bytes:
        return json.dumps(value, sort_keys=True, separators=(",", ":")).encode("utf-8")

    @classmethod
    def _encode_public_row(cls, row: dict[str, Any]) -> bytes:
        return cls._canonical_bytes(row)

    @staticmethod
    def _decode_public_row(encoded: bytes) -> dict[str, Any]:
        try:
            decoded: object = json.loads(encoded)
        except (UnicodeDecodeError, json.JSONDecodeError):
            raise PublicResourceUnavailable() from None
        if not isinstance(decoded, dict) or any(
            not isinstance(key, str) for key in decoded
        ):
            raise PublicResourceUnavailable()
        return decoded

    async def get_job_status(self, job_id: str) -> dict[str, Any]:
        raw_job_id = self._resolve_job_id(job_id)
        return await self._job_status(raw_job_id)

    async def _job_status(self, raw_job_id: str) -> dict[str, Any]:
        job = self._read_queue_job(raw_job_id)
        public_job_id = self._public_id("job", raw_job_id)
        if job is not None:
            if not self._has_job_access(raw_job_id):
                raise PublicResourceUnavailable()
            return self._queue_job_status(raw_job_id, job)
        try:
            report = await self.repository.get_report(raw_job_id, self.principal_id)
        except (FileNotFoundError, JobAccessError, OSError, ValueError):
            raise PublicResourceUnavailable() from None
        return {
            "schema_version": PUBLIC_PROJECTION_SCHEMA_VERSION,
            "job_id": public_job_id,
            "status": (
                "completed"
                if report and report.completeness.status == CompletenessStatus.COMPLETE
                else ("partial" if report else "unknown")
            ),
            "status_source": "report" if report else "repository",
            "completeness_status": report.completeness.status.value if report else "unknown",
            "report_id": self._public_id("report", report.id) if report else None,
            "completed_at": report.completed_at.isoformat() if report and report.completed_at else None,
        }

    def _read_queue_job(self, raw_job_id: str) -> Job | None:
        if self._status_reader is None:
            return None
        try:
            return self._status_reader.get_job(raw_job_id)
        except (OSError, ValueError):
            raise _QueueReadUnavailable() from None

    def _has_job_access(
        self,
        raw_job_id: str,
        *,
        principal_id: str | None = None,
    ) -> bool:
        effective_principal = self.principal_id if principal_id is None else principal_id
        try:
            self.repository.assert_access(raw_job_id, effective_principal)
        except (FileNotFoundError, JobAccessError, OSError, ValueError):
            return False
        return True

    def _queue_job_status(self, raw_job_id: str, job: Job) -> dict[str, Any]:
        return {
            "schema_version": PUBLIC_PROJECTION_SCHEMA_VERSION,
            "job_id": self._public_id("job", raw_job_id),
            "status": job.status.value,
            "status_source": "queue",
            "completeness_status": None,
            "created_at": job.created_at.isoformat(),
            "started_at": job.started_at.isoformat() if job.started_at else None,
            "completed_at": job.completed_at.isoformat() if job.completed_at else None,
        }

    def _list_authorized_job_ids(self, principal_id: str | None = None) -> list[str]:
        effective_principal = self.principal_id if principal_id is None else principal_id
        try:
            return self.repository.list_job_ids(effective_principal)
        except (FileNotFoundError, JobAccessError, OSError, ValueError):
            raise PublicResourceUnavailable() from None

    def _resolve_job_id(
        self,
        supplied_id: str,
        *,
        principal_id: str | None = None,
        remember: bool = True,
    ) -> str:
        if not self._valid_public_id("job", supplied_id):
            raise PublicResourceUnavailable()
        effective_principal = self.principal_id if principal_id is None else principal_id
        if self._authenticated_snapshots:
            cached = self._open_resolution_binding(
                selector_kind="job",
                public_job_id=supplied_id,
                public_report_id=None,
                principal_id=effective_principal,
            )
            if cached is not None:
                raw_job_id, raw_report_id = cached
                if raw_report_id is not None:
                    self._discard_resolution_binding(
                        selector_kind="job",
                        public_job_id=supplied_id,
                        public_report_id=None,
                        principal_id=effective_principal,
                    )
                    raise PublicResourceUnavailable()
                return raw_job_id
        for raw_job_id in self._list_authorized_job_ids(effective_principal):
            if hmac.compare_digest(
                supplied_id,
                self._public_id("job", raw_job_id),
            ):
                if self._authenticated_snapshots:
                    if (
                        self.principal_id != effective_principal
                        or not self._has_job_access(
                            raw_job_id,
                            principal_id=effective_principal,
                        )
                    ):
                        raise PublicResourceUnavailable()
                    if remember:
                        self._remember_resolution_binding(
                            selector_kind="job",
                            public_job_id=supplied_id,
                            public_report_id=None,
                            raw_job_id=raw_job_id,
                            raw_report_id=None,
                            principal_id=effective_principal,
                        )
                return raw_job_id
        raise PublicResourceUnavailable()

    async def _resolve_report_selector(
        self,
        supplied_job_id: str,
        supplied_report_id: str | None,
    ) -> tuple[str, str | None]:
        principal_id = self.principal_id
        if supplied_report_id is None:
            return (
                self._resolve_job_id(
                    supplied_job_id,
                    principal_id=principal_id,
                ),
                None,
            )
        if (
            not self._valid_public_id("job", supplied_job_id)
            or not self._valid_public_id("report", supplied_report_id)
        ):
            raise PublicResourceUnavailable()
        if self._authenticated_snapshots:
            cached = self._open_resolution_binding(
                selector_kind="report",
                public_job_id=supplied_job_id,
                public_report_id=supplied_report_id,
                principal_id=principal_id,
            )
            if cached is not None:
                return self._require_report_resolution(
                    cached,
                    public_job_id=supplied_job_id,
                    public_report_id=supplied_report_id,
                    principal_id=principal_id,
                )
            cache_key = self._resolution_selector_key(
                selector_kind="report",
                public_job_id=supplied_job_id,
                public_report_id=supplied_report_id,
                principal_id=principal_id,
            )
            build_lock = self._resolution_build_locks.get(cache_key)
            if build_lock is None:
                build_lock = asyncio.Lock()
                self._resolution_build_locks[cache_key] = build_lock
            async with build_lock:
                cached = self._open_resolution_binding(
                    selector_kind="report",
                    public_job_id=supplied_job_id,
                    public_report_id=supplied_report_id,
                    principal_id=principal_id,
                )
                if cached is not None:
                    return self._require_report_resolution(
                        cached,
                        public_job_id=supplied_job_id,
                        public_report_id=supplied_report_id,
                        principal_id=principal_id,
                    )
                return await self._resolve_report_selector_miss(
                    supplied_job_id,
                    supplied_report_id,
                    principal_id=principal_id,
                )

        return await self._resolve_report_selector_miss(
            supplied_job_id,
            supplied_report_id,
            principal_id=principal_id,
        )

    async def _resolve_report_selector_miss(
        self,
        supplied_job_id: str,
        supplied_report_id: str,
        *,
        principal_id: str,
    ) -> tuple[str, str]:
        raw_job_id = self._resolve_job_id(
            supplied_job_id,
            principal_id=principal_id,
            remember=False,
        )
        try:
            report_ids = await self.repository.list_report_ids(raw_job_id, principal_id)
        except (FileNotFoundError, JobAccessError, OSError, ValueError):
            if self.principal_id != principal_id and self._authenticated_snapshots:
                self._discard_resolution_binding(
                    selector_kind="job",
                    public_job_id=supplied_job_id,
                    public_report_id=None,
                    principal_id=principal_id,
                )
            raise PublicResourceUnavailable() from None
        if self.principal_id != principal_id:
            if self._authenticated_snapshots:
                self._discard_resolution_binding(
                    selector_kind="job",
                    public_job_id=supplied_job_id,
                    public_report_id=None,
                    principal_id=principal_id,
                )
            raise PublicResourceUnavailable()
        for raw_report_id in report_ids:
            if hmac.compare_digest(
                supplied_report_id,
                self._public_id("report", raw_report_id),
            ):
                if self._authenticated_snapshots:
                    if (
                        not self._has_job_access(
                            raw_job_id,
                            principal_id=principal_id,
                        )
                    ):
                        raise PublicResourceUnavailable()
                    admitted = self._remember_resolution_binding(
                        selector_kind="report",
                        public_job_id=supplied_job_id,
                        public_report_id=supplied_report_id,
                        raw_job_id=raw_job_id,
                        raw_report_id=raw_report_id,
                        principal_id=principal_id,
                    )
                    if admitted:
                        self._discard_resolution_binding(
                            selector_kind="job",
                            public_job_id=supplied_job_id,
                            public_report_id=None,
                            principal_id=principal_id,
                        )
                return raw_job_id, raw_report_id
        raise PublicResourceUnavailable()

    def _require_report_resolution(
        self,
        cached: tuple[str, str | None],
        *,
        public_job_id: str,
        public_report_id: str,
        principal_id: str,
    ) -> tuple[str, str]:
        raw_job_id, raw_report_id = cached
        if raw_report_id is None:
            self._discard_resolution_binding(
                selector_kind="report",
                public_job_id=public_job_id,
                public_report_id=public_report_id,
                principal_id=principal_id,
            )
            raise PublicResourceUnavailable()
        return raw_job_id, raw_report_id

    def _remember_resolution_binding(
        self,
        *,
        selector_kind: str,
        public_job_id: str,
        public_report_id: str | None,
        raw_job_id: str,
        raw_report_id: str | None,
        principal_id: str,
    ) -> bool:
        cache_key = self._resolution_selector_key(
            selector_kind=selector_kind,
            public_job_id=public_job_id,
            public_report_id=public_report_id,
            principal_id=principal_id,
        )
        job_plaintext = raw_job_id.encode("utf-8")
        report_plaintext = (
            raw_report_id.encode("utf-8") if raw_report_id is not None else None
        )
        estimated_bytes = (
            len(cache_key.encode("ascii"))
            + _JOB_BINDING_NONCE_BYTES
            + 16
            + len(job_plaintext)
        )
        if report_plaintext is not None:
            estimated_bytes += _JOB_BINDING_NONCE_BYTES + 16 + len(report_plaintext)
        if estimated_bytes > self._resolution_cache_limits.max_bytes:
            return False
        try:
            sealed_job_id = self._seal_resolution_id(
                job_plaintext,
                raw_kind="job",
                selector_kind=selector_kind,
                public_job_id=public_job_id,
                public_report_id=public_report_id,
                principal_id=principal_id,
            )
            sealed_report_id = (
                self._seal_resolution_id(
                    report_plaintext,
                    raw_kind="report",
                    selector_kind=selector_kind,
                    public_job_id=public_job_id,
                    public_report_id=public_report_id,
                    principal_id=principal_id,
                )
                if report_plaintext is not None
                else None
            )
        except (OSError, ValueError):
            return False
        try:
            self._resolution_cache.put(
                cache_key,
                _PublicResolutionBinding(
                    _sealed_job_id=sealed_job_id,
                    _sealed_report_id=sealed_report_id,
                ),
                estimated_items=1,
                estimated_bytes=estimated_bytes,
            )
        except SnapshotBudgetExceeded:
            return False
        return True

    def _open_resolution_binding(
        self,
        *,
        selector_kind: str,
        public_job_id: str,
        public_report_id: str | None,
        principal_id: str,
    ) -> tuple[str, str | None] | None:
        cache_key = self._resolution_selector_key(
            selector_kind=selector_kind,
            public_job_id=public_job_id,
            public_report_id=public_report_id,
            principal_id=principal_id,
        )
        binding = self._resolution_cache.get(cache_key)
        if binding is None:
            return None
        if not isinstance(binding, _PublicResolutionBinding):
            self._resolution_cache.discard(cache_key)
            raise PublicResourceUnavailable()
        raw_job_id = self._open_resolution_id(
            binding._sealed_job_id,
            raw_kind="job",
            selector_kind=selector_kind,
            public_job_id=public_job_id,
            public_report_id=public_report_id,
            principal_id=principal_id,
        )
        raw_report_id = None
        if binding._sealed_report_id is not None:
            raw_report_id = self._open_resolution_id(
                binding._sealed_report_id,
                raw_kind="report",
                selector_kind=selector_kind,
                public_job_id=public_job_id,
                public_report_id=public_report_id,
                principal_id=principal_id,
            )
        if raw_job_id is None or not hmac.compare_digest(
            public_job_id,
            self._public_id("job", raw_job_id),
        ):
            self._resolution_cache.discard(cache_key)
            raise PublicResourceUnavailable()
        if public_report_id is None:
            report_binding_valid = raw_report_id is None
        else:
            report_binding_valid = raw_report_id is not None and hmac.compare_digest(
                public_report_id,
                self._public_id("report", raw_report_id),
            )
        if (
            not report_binding_valid
            or self.principal_id != principal_id
            or not self._has_job_access(raw_job_id, principal_id=principal_id)
        ):
            self._resolution_cache.discard(cache_key)
            raise PublicResourceUnavailable()
        return raw_job_id, raw_report_id

    def _discard_resolution_binding(
        self,
        *,
        selector_kind: str,
        public_job_id: str,
        public_report_id: str | None,
        principal_id: str,
    ) -> None:
        self._resolution_cache.discard(
            self._resolution_selector_key(
                selector_kind=selector_kind,
                public_job_id=public_job_id,
                public_report_id=public_report_id,
                principal_id=principal_id,
            )
        )

    def _seal_resolution_id(
        self,
        plaintext: bytes,
        *,
        raw_kind: str,
        selector_kind: str,
        public_job_id: str,
        public_report_id: str | None,
        principal_id: str,
    ) -> bytes:
        nonce = os.urandom(_JOB_BINDING_NONCE_BYTES)
        return nonce + self._resolution_binding_aead.encrypt(
            nonce,
            plaintext,
            self._resolution_binding_aad(
                raw_kind=raw_kind,
                selector_kind=selector_kind,
                public_job_id=public_job_id,
                public_report_id=public_report_id,
                principal_id=principal_id,
            ),
        )

    def _open_resolution_id(
        self,
        sealed_id: object,
        *,
        raw_kind: str,
        selector_kind: str,
        public_job_id: str,
        public_report_id: str | None,
        principal_id: str,
    ) -> str | None:
        if (
            not isinstance(sealed_id, bytes)
            or len(sealed_id) <= _JOB_BINDING_NONCE_BYTES + 16
        ):
            return None
        nonce = sealed_id[:_JOB_BINDING_NONCE_BYTES]
        ciphertext = sealed_id[_JOB_BINDING_NONCE_BYTES:]
        try:
            return self._resolution_binding_aead.decrypt(
                nonce,
                ciphertext,
                self._resolution_binding_aad(
                    raw_kind=raw_kind,
                    selector_kind=selector_kind,
                    public_job_id=public_job_id,
                    public_report_id=public_report_id,
                    principal_id=principal_id,
                ),
            ).decode("utf-8")
        except (InvalidTag, UnicodeDecodeError):
            return None

    def _resolution_selector_key(
        self,
        *,
        selector_kind: str,
        public_job_id: str,
        public_report_id: str | None,
        principal_id: str,
    ) -> str:
        digest = hmac.new(
            self._resolution_index_key,
            b"bundle-inspector-public-resolution-index-v1\0",
            hashlib.sha256,
        )
        for value in (
            selector_kind,
            self._public_id("principal", principal_id),
            public_job_id,
            public_report_id or "",
        ):
            self._update_digest_record(digest, value.encode("utf-8"))
        return digest.hexdigest()

    def _resolution_binding_aad(
        self,
        *,
        raw_kind: str,
        selector_kind: str,
        public_job_id: str,
        public_report_id: str | None,
        principal_id: str,
    ) -> bytes:
        return self._canonical_bytes({
            "domain": "bundle-inspector-public-resolution-binding-v1",
            "principal": self._public_id("principal", principal_id),
            "public_job_id": public_job_id,
            "public_report_id": public_report_id,
            "raw_kind": raw_kind,
            "selector_kind": selector_kind,
        })

    def _public_id(self, kind: str, raw_id: str) -> str:
        return opaque_public_id(self._key, kind, raw_id)

    @staticmethod
    def _valid_public_id(kind: str, supplied_id: object) -> bool:
        if not isinstance(supplied_id, str):
            return False
        prefix = f"{kind}-"
        return supplied_id.startswith(prefix) and bool(
            _PUBLIC_TOKEN.fullmatch(supplied_id[len(prefix) :])
        )

    @staticmethod
    def _valid_public_revision(value: object) -> bool:
        return (
            isinstance(value, str)
            and len(value) == 64
            and all(character in "0123456789abcdef" for character in value)
        )

    def _encode_cursor(self, state: dict[str, object]) -> str:
        payload = json.dumps(state, sort_keys=True, separators=(",", ":")).encode()
        signature = hmac.new(self._key, payload, hashlib.sha256).digest()
        return base64.urlsafe_b64encode(payload + signature).rstrip(b"=").decode("ascii")

    def _decode_cursor(self, cursor: str) -> dict[str, object]:
        if not isinstance(cursor, str) or len(cursor) > _MAX_CURSOR_LENGTH:
            raise ValueError("cursor is malformed")
        try:
            padded = cursor + "=" * (-len(cursor) % 4)
            packed = base64.urlsafe_b64decode(padded.encode("ascii"))
            canonical = base64.urlsafe_b64encode(packed).rstrip(b"=").decode("ascii")
            if not hmac.compare_digest(cursor, canonical):
                raise ValueError("cursor encoding is not canonical")
            payload, signature = packed[:-32], packed[-32:]
            expected = hmac.new(self._key, payload, hashlib.sha256).digest()
            if len(signature) != 32 or not hmac.compare_digest(signature, expected):
                raise ValueError("cursor signature is invalid")
            state = json.loads(payload)
            if not isinstance(state, dict):
                raise ValueError("cursor payload is invalid")
            return state
        except (UnicodeError, json.JSONDecodeError) as exc:
            raise ValueError("cursor is malformed") from exc
