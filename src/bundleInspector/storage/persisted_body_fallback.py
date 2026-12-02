"""Release already-persisted bodies after a later, recoverable write failure.

This is process-local lifetime bookkeeping, not a checkpoint or storage proof.
Call remember_* only after the corresponding artifact write has returned, with
the exact body and map namespace passed to that write. A failed metadata/snapshot
write must still return failure and retain its retry
barrier. No new storage, retry, deserialization, or publication happens here.
"""

from __future__ import annotations

from bundleInspector.storage.models import JSAsset
from bundleInspector.storage.source_reference import SourceReference, SourceUnavailable
from bundleInspector.storage.sourcemap_reference import SourceMapReference, SourceMapUnavailable


class PersistedBodyFallback:
    """One write attempt; retaining at most that attempt's existing body objects."""

    def __init__(self) -> None:
        self._source: tuple[tuple[str, str, str | None, int], bytes] | None = None
        self._map: tuple[tuple[str, str, str | None], bytes] | None = None

    def remember_source(self, asset: JSAsset, stored_body: bytes) -> None:
        self._source = (
            (asset.id, asset.content_hash, asset.normalized_hash, asset.size), stored_body,
        )

    def remember_map(self, asset: JSAsset, stored_body: bytes, js_hash: str) -> None:
        self._map = (asset.id, js_hash, asset.sourcemap_hash), stored_body

    def release(
        self,
        asset: JSAsset,
        sources: dict[str, SourceReference],
        maps: dict[str, SourceMapReference],
    ) -> None:
        # Validate only on failure, without I/O or extra full-body hashes on
        # successful writes. A later callback may have changed the asset; in
        # that case retain its new body. Invalid references never mask the
        # original persistence error or discard the only known body.
        if self._source is not None:
            source_binding, source_body = self._source
            if (
                asset.content is source_body
                and (asset.id, asset.content_hash, asset.normalized_hash, asset.size) == source_binding
            ):
                try:
                    source = SourceReference.from_asset(asset)
                except SourceUnavailable:
                    pass
                else:
                    sources[asset.id] = source
                    asset.content = b""
        if self._map is not None:
            map_binding, map_body = self._map
            if (
                asset.sourcemap_content is map_body
                and (asset.id, asset.content_hash, asset.sourcemap_hash) == map_binding
            ):
                try:
                    raw_map = SourceMapReference.from_asset(asset)
                except SourceMapUnavailable:
                    pass
                else:
                    maps[asset.id] = raw_map
                    asset.sourcemap_content = None
        # This helper must not become another owner of the released bodies.
        self._source = None
        self._map = None
