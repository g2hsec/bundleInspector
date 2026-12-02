"""Process-local source-map references; no public schema or network lookup."""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from typing import TYPE_CHECKING

from bundleInspector.core.source_limits import SOURCE_ARTIFACT_PLAINTEXT_BYTES_MAX
from bundleInspector.core.text_decode import decode_js_bytes
from bundleInspector.storage.artifact_store import ArtifactStore
from bundleInspector.storage.atomic import AtomicCommitError, UnsafePathError
from bundleInspector.storage.models import JSAsset

if TYPE_CHECKING:
    from bundleInspector.normalizer.sourcemap import SourceMapInfo


class SourceMapUnavailable(ValueError):
    def __init__(self) -> None:
        super().__init__("asset_sourcemap_unavailable")


@dataclass(frozen=True)
class _SourceMapIdentity:
    asset_id: str
    content_hash: str
    map_digest: str
    size: int

    def __post_init__(self) -> None:
        if (
            type(self.asset_id) is not str or not self.asset_id
            or type(self.size) is not int
            or not 0 <= self.size <= SOURCE_ARTIFACT_PLAINTEXT_BYTES_MAX
            or any(
                type(value) is not str or re.fullmatch(r"[0-9a-f]{64}", value) is None
                for value in (self.content_hash, self.map_digest)
            )
        ):
            raise SourceMapUnavailable()


@dataclass(frozen=True)
class SourceMapReference(_SourceMapIdentity):
    """Identity and loader for the original raw source-map bytes."""

    @classmethod
    def from_asset(cls, asset: JSAsset) -> SourceMapReference:
        if type(asset.sourcemap_content) is not bytes:
            raise SourceMapUnavailable()
        digest = hashlib.sha256(asset.sourcemap_content).hexdigest()
        if asset.sourcemap_hash != digest[:16]:
            raise SourceMapUnavailable()
        return cls(asset.id, asset.content_hash, digest, len(asset.sourcemap_content))

    async def load(self, store: ArtifactStore, asset: JSAsset) -> bytes:
        self.__post_init__()
        if (
            asset.sourcemap_content is not None
            or (asset.id, asset.content_hash, asset.sourcemap_hash)
            != (self.asset_id, self.content_hash, self.map_digest[:16])
        ):
            raise SourceMapUnavailable()
        try:
            content = await store.get_sourcemap_exact(
                self.content_hash, self.map_digest[:16], self.size,
            )
        except (AtomicCommitError, UnsafePathError, MemoryError):
            raise
        except Exception:
            raise SourceMapUnavailable() from None
        if (
            content is None or len(content) != self.size
            or hashlib.sha256(content).hexdigest() != self.map_digest
        ):
            raise SourceMapUnavailable()
        return content


@dataclass(frozen=True)
class ParsedSourceMapReference:
    source: SourceMapReference
    url: str | None
    is_inline: bool
    virtual_sources: int | None = None
    _virtual_source_identity: tuple[str, str, str, int, int, str | None, bool] | None = field(default=None, repr=False, compare=False)

    @classmethod
    def from_info(
        cls, source: SourceMapReference, info: SourceMapInfo,
    ) -> ParsedSourceMapReference | None:
        pending = [info]
        while pending:
            current = pending.pop()
            if current.supplemental_sources:
                # Supplemental sources are not reconstructible from raw JSON.
                # The local resolver does not add them; preserve custom callers.
                return None
            pending.extend(section.sourcemap for section in current.sections)
        from bundleInspector.core.admission_dimensions import known_virtual_source_count

        count = known_virtual_source_count(info)
        identity = (
            source.asset_id, source.content_hash, source.map_digest, source.size, count, info.url, info.is_inline,
        ) if count is not None else None
        return cls(source, info.url, info.is_inline, count, identity)

    async def load(self, store: ArtifactStore, asset: JSAsset) -> SourceMapInfo:
        from bundleInspector.normalizer.sourcemap import SourceMapResolver

        if (
            type(self.source) is not SourceMapReference
            or (self.url is not None and type(self.url) is not str)
            or type(self.is_inline) is not bool
        ):
            raise SourceMapUnavailable()
        content = await self.source.load(store, asset)
        result = SourceMapResolver().parse_content(
            decode_js_bytes(content), url=self.url, is_inline=self.is_inline,
        )
        if result is None:
            raise SourceMapUnavailable()
        return result
