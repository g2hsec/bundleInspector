"""Body-free references to authenticated, size-bounded JS artifacts.

References are process-local working state, not a new checkpoint schema or a
license to persist empty content. The caller may evict bytes only after storage
has succeeded, and must keep the original/normalized identity unchanged.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass

from bundleInspector.core.source_limits import CHUNKED_SOURCE_ARTIFACT_PLAINTEXT_BYTES_MAX
from bundleInspector.storage.artifact_store import ArtifactStore
from bundleInspector.storage.atomic import AtomicCommitError, UnsafePathError
from bundleInspector.storage.models import JSAsset


class SourceUnavailable(ValueError):
    def __init__(self) -> None:
        super().__init__("asset_source_unavailable")


@dataclass(frozen=True)
class SourceReference:
    asset_id: str
    content_hash: str
    normalized_hash: str | None
    size: int

    def __post_init__(self) -> None:
        if (
            type(self.asset_id) is not str
            or not self.asset_id
            or type(self.size) is not int
            # A body above 64 MiB is a chunked artifact (F-05 §8).
            or not 0 <= self.size <= CHUNKED_SOURCE_ARTIFACT_PLAINTEXT_BYTES_MAX
            or any(
                type(value) is not str or re.fullmatch(r"[0-9a-f]{64}", value) is None
                for value in (self.content_hash, self.source_hash)
            )
        ):
            raise SourceUnavailable()

    @property
    def source_hash(self) -> str:
        return self.content_hash if self.normalized_hash is None else self.normalized_hash

    @classmethod
    def from_asset(cls, asset: JSAsset) -> SourceReference:
        reference = cls(asset.id, asset.content_hash, asset.normalized_hash, asset.size)
        if (
            len(asset.content) != reference.size
            or hashlib.sha256(asset.content).hexdigest() != reference.source_hash
        ):
            raise SourceUnavailable()
        return reference

    async def load(self, store: ArtifactStore, asset: JSAsset) -> bytes:
        # Pickle reconstruction does not call __post_init__; validate again at
        # the child boundary before selecting an artifact or allocating a body.
        self.__post_init__()
        if (
            asset.content != b""
            or (asset.id, asset.content_hash, asset.normalized_hash, asset.size)
            != (self.asset_id, self.content_hash, self.normalized_hash, self.size)
        ):
            raise SourceUnavailable()
        try:
            content = await store.get_js_exact(self.source_hash, self.size)
        except (AtomicCommitError, UnsafePathError, MemoryError):
            raise
        except Exception:
            raise SourceUnavailable() from None
        if content is None:
            raise SourceUnavailable()
        return content
