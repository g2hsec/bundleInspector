"""Body lifetimes for opt-in remote execution, with no network operations.

Source-map snapshots preserve the complete existing offline mapping state,
including supplemental sources. They are separate encrypted map artifacts; the
public asset's raw map hash and bytes continue to refer to the original map.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import NamedTuple

from bundleInspector.config import Config
from bundleInspector.core.asset_analysis import analyze_asset_task_with_telemetry, init_worker
from bundleInspector.core.asset_analyzer import VirtualSourceOutcome
from bundleInspector.core.virtual_source_work import (
    SourceKey,
    VirtualSourceItem,
    VirtualSourceOutcomes,
    admitted_by_key,
    run_virtual_source,
)
from bundleInspector.normalizer.sourcemap import SourceMapInfo
from bundleInspector.storage.artifact_store import ArtifactStore
from bundleInspector.storage.atomic import AtomicCommitError, UnsafePathError
from bundleInspector.storage.models import JSAsset
from bundleInspector.storage.source_reference import SourceReference, SourceUnavailable
from bundleInspector.storage.sourcemap_reference import (
    SourceMapReference,
    SourceMapUnavailable,
    _SourceMapIdentity,
)


@dataclass(frozen=True)
class SourceMapSnapshotReference(_SourceMapIdentity):
    """Versioned checkpoint descriptor bound to one complete parsed map."""

    # Process-local admission hint; old durable descriptors remain unchanged and
    # restore this as unknown until a native parsed map has been observed.
    virtual_sources: int | None = field(default=None, repr=False, compare=False)
    _virtual_source_identity: tuple[str, str, str, int, int] | None = field(default=None, repr=False, compare=False)

    def to_dict(self) -> dict:
        values = asdict(self)
        values.pop("virtual_sources")
        values.pop("_virtual_source_identity")
        return {"bundleinspector_snapshot": 1, **values}

    @classmethod
    def from_dict(cls, data: dict) -> SourceMapSnapshotReference:
        if (
            set(data) != {
                "bundleinspector_snapshot", "asset_id", "content_hash", "map_digest", "size",
            }
            or type(data["bundleinspector_snapshot"]) is not int
            or data["bundleinspector_snapshot"] != 1
        ):
            raise SourceMapUnavailable()
        return cls(**{key: value for key, value in data.items() if key != "bundleinspector_snapshot"})

    @classmethod
    async def store(
        cls, store: ArtifactStore, asset: JSAsset, info: SourceMapInfo,
    ) -> SourceMapSnapshotReference:
        body = json.dumps({
            "schema": "remote_sourcemap_v1", "asset_id": asset.id,
            "content_hash": asset.content_hash, "value": info.to_dict(),
        }, ensure_ascii=True, sort_keys=True, separators=(",", ":")).encode("utf-8")
        from bundleInspector.core.admission_dimensions import known_virtual_source_count

        digest = hashlib.sha256(body).hexdigest()
        count = known_virtual_source_count(info)
        identity = (asset.id, asset.content_hash, digest, len(body), count) if count is not None else None
        reference = cls(asset.id, asset.content_hash, digest, len(body), count, identity)
        stored_hash = await store.store_sourcemap(body, asset.content_hash)
        if stored_hash != reference.map_digest[:16]:
            raise SourceMapUnavailable()
        return reference

    async def _verified_bytes(self, store: ArtifactStore, asset: JSAsset) -> bytes:
        self.__post_init__()
        if (asset.id, asset.content_hash) != (self.asset_id, self.content_hash):
            raise SourceMapUnavailable()
        try:
            body = await store.get_sourcemap_exact(self.content_hash, self.map_digest[:16], self.size)
            if (
                body is None or len(body) != self.size
                or hashlib.sha256(body).hexdigest() != self.map_digest
            ):
                raise SourceMapUnavailable()
            return body
        except (AtomicCommitError, UnsafePathError, MemoryError):
            raise
        except Exception:
            raise SourceMapUnavailable() from None

    async def verify_content(self, store: ArtifactStore, asset: JSAsset) -> None:
        """Check the current authenticated full bytes against this exact descriptor."""
        await self._verified_bytes(store, asset)

    async def load(self, store: ArtifactStore, asset: JSAsset) -> SourceMapInfo:
        try:
            body = await self._verified_bytes(store, asset)
            data = json.loads(body)
            if (
                type(data) is not dict
                or set(data) != {"schema", "asset_id", "content_hash", "value"}
                or data["schema"] != "remote_sourcemap_v1"
                or (data["asset_id"], data["content_hash"]) != (asset.id, asset.content_hash)
                or type(data["value"]) is not dict
            ):
                raise SourceMapUnavailable()
            result = SourceMapInfo.from_dict(data["value"])
            if result.to_dict() != data["value"]:
                raise SourceMapUnavailable()
            return result
        except (AtomicCommitError, UnsafePathError, MemoryError):
            raise
        except Exception:
            raise SourceMapUnavailable() from None


class RemoteAssetBodies:
    def __init__(self, enabled: bool) -> None:
        self.enabled = enabled
        self.sources: dict[str, SourceReference] = {}
        self.maps: dict[str, SourceMapReference] = {}
        self._snapshot_receipts: dict[str, tuple[str, str, str, int]] = {}
        self._rejected_snapshot_receipts: dict[str, tuple[str, str, str, int]] = {}

    @staticmethod
    def _snapshot_identity(reference: SourceMapSnapshotReference) -> tuple[str, str, str, int]:
        return (reference.asset_id, reference.content_hash, reference.map_digest, reference.size)

    def _remember_validated_snapshot(
        self, asset: JSAsset, reference: SourceMapSnapshotReference,
    ) -> None:
        # Issued only after a native worker's closed result is accepted. Store
        # immutable field values, not an alias of the caller's descriptor.
        if type(reference) is not SourceMapSnapshotReference:
            raise SourceMapUnavailable()
        reference.__post_init__()
        if (asset.id, asset.content_hash) != (reference.asset_id, reference.content_hash):
            raise SourceMapUnavailable()
        self._snapshot_receipts[asset.id] = self._snapshot_identity(reference)
        self._rejected_snapshot_receipts.pop(asset.id, None)

    def _remember_rejected_snapshot(
        self, asset: JSAsset, reference: SourceMapSnapshotReference,
    ) -> None:
        self._snapshot_receipts.pop(asset.id, None)
        self._rejected_snapshot_receipts[asset.id] = self._snapshot_identity(reference)

    async def release(self, asset: JSAsset, store: ArtifactStore, mappings: dict) -> None:
        if not self.enabled:
            return
        source = self.sources.get(asset.id) or SourceReference.from_asset(asset)
        raw_map = self.maps.get(asset.id)
        if asset.sourcemap_content is not None:
            raw_map = SourceMapReference.from_asset(asset)
        parsed = mappings.get(asset.content_hash)
        if isinstance(parsed, SourceMapInfo):
            parsed = await SourceMapSnapshotReference.store(store, asset, parsed)
        # Do not evict any body until all required persistence has succeeded.
        self.sources[asset.id] = source
        asset.content = b""
        if raw_map is not None:
            self.maps[asset.id] = raw_map
            asset.sourcemap_content = None
        if parsed is not None:
            mappings[asset.content_hash] = parsed

    async def metadata_asset(self, asset: JSAsset, store: ArtifactStore, mappings: dict) -> JSAsset:
        reference = self.sources.get(asset.id)
        stored_asset = asset
        if reference is not None:
            stored_asset = asset.model_copy(update={"content": await reference.load(store, asset)})
        raw_map = self.maps.get(asset.id)
        if raw_map is not None and asset.sourcemap_content is None:
            await raw_map.load(store, asset)
        parsed = mappings.get(asset.content_hash)
        if type(parsed) is SourceMapSnapshotReference:
            identity = self._snapshot_identity(parsed)
            if self._rejected_snapshot_receipts.get(asset.id) == identity:
                raise SourceMapUnavailable()
            if self._snapshot_receipts.get(asset.id) == identity:
                # The worker already validated this exact schema/value graph.
                # Recheck every current byte; a receipt never excuses a changed,
                # missing or unauthenticated artifact.
                await parsed.verify_content(store, asset)
            else:
                await parsed.load(store, asset)
        return stored_asset

    async def materialize_source(self, asset: JSAsset, store: ArtifactStore) -> None:
        reference = self.sources.get(asset.id)
        if reference is not None:
            asset.content = await reference.load(store, asset)
            del self.sources[asset.id]

    async def materialize_report(self, asset: JSAsset, store: ArtifactStore) -> None:
        await self.materialize_source(asset, store)
        reference = self.maps.get(asset.id)
        if reference is not None:
            asset.sourcemap_content = await reference.load(store, asset)
            del self.maps[asset.id]


@dataclass(frozen=True)
class RemoteAnalysisRequest:
    payload: tuple
    source: SourceReference | None = None
    # R4-04: the outcomes of the original sources that their own work items analyzed.
    virtual_source_outcomes: VirtualSourceOutcomes | None = None

    @property
    def referenced_bytes(self) -> int:
        parsed = self.payload[3]
        return (self.source.size if self.source else 0) + (
            parsed.size if type(parsed) is SourceMapSnapshotReference else 0
        )


class RemoteVirtualSourceRequest(NamedTuple):
    """R4-04: one original source of a script's map as its own work item (``position``: its position
    among the stage's source items, like the first element of every slot payload). Without content
    its worker loads the script's map artifact (`analyze_remote_virtual_source`)."""

    position: int
    item: VirtualSourceItem
    asset: JSAsset
    sourcemap: SourceMapSnapshotReference | None
    is_first_party: bool

    @property
    def referenced_bytes(self) -> int:
        return self.sourcemap.size if self.item.content is None and self.sourcemap is not None else 0


_artifacts: ArtifactStore | None = None
# The admitted sources of the map a worker loaded for the last source item: the items of one script
# run in a row, so each worker loads and plans a script's map once instead of once per source.
# Released before any script item.
_virtual_map: tuple[SourceMapSnapshotReference, dict[SourceKey, str]] | None = None


@dataclass(frozen=True)
class RemoteInputFailure:
    index: int
    code: str
    fatal: bool = False


def initialize_remote_analysis_worker(config: Config, artifact_path: Path | None) -> None:
    global _artifacts
    _artifacts = ArtifactStore.attach(artifact_path) if artifact_path is not None else None
    init_worker(config, _artifacts)


def analyze_remote_virtual_source(
    request: RemoteVirtualSourceRequest,
) -> VirtualSourceOutcome | RemoteInputFailure:
    """Worker task (R4-04): analyze one original source of a script's map in its own window."""
    global _virtual_map
    from bundleInspector.core import asset_analysis

    item = request.item
    try:
        analyzer = asset_analysis._ANALYZER
        if analyzer is None:  # pragma: no cover - the pool initializer builds it
            raise RuntimeError("remote analysis worker is not initialized")
        content = item.content
        if content is None:
            reference = request.sourcemap
            if type(reference) is not SourceMapSnapshotReference or _artifacts is None:
                raise SourceMapUnavailable()
            if _virtual_map is None or _virtual_map[0] != reference:
                _virtual_map = None
                _virtual_map = (
                    reference, admitted_by_key(
                        asyncio.run(reference.load(_artifacts, request.asset)),
                        # The planner's decision (F-05 §10), from the same first-party flag.
                        unbounded=analyzer.analysis_unbounded(request.is_first_party),
                    ),
                )
            content = _virtual_map[1].get(item.key)
            if content is None:
                raise SourceMapUnavailable()
        return run_virtual_source(analyzer, item.source_path, content, request.is_first_party)
    except (AtomicCommitError, UnsafePathError):
        return RemoteInputFailure(item.asset_index, "remote_analysis_storage_integrity_failed", True)
    except (SourceUnavailable, SourceMapUnavailable) as exc:
        return RemoteInputFailure(item.asset_index, str(exc))


def analyze_remote_referenced_asset(request: RemoteAnalysisRequest) -> tuple | RemoteInputFailure:
    global _virtual_map
    from bundleInspector.core import asset_analysis

    _virtual_map = None
    index, asset, mapper, parsed, config = request.payload
    try:
        if request.source is not None:
            if type(request.source) is not SourceReference or _artifacts is None:
                raise SourceUnavailable()
            asset.content = asyncio.run(request.source.load(_artifacts, asset))
        if type(parsed) is SourceMapSnapshotReference:
            if _artifacts is None:
                raise SourceMapUnavailable()
            parsed = asyncio.run(parsed.load(_artifacts, asset))
        if request.virtual_source_outcomes is not None:
            return analyze_asset_task_with_telemetry(
                (index, asset, mapper, parsed, config, request.virtual_source_outcomes),
            )
        return analyze_asset_task_with_telemetry((index, asset, mapper, parsed, config))
    except (AtomicCommitError, UnsafePathError):
        return RemoteInputFailure(index, "remote_analysis_storage_integrity_failed", True)
    except (SourceUnavailable, SourceMapUnavailable) as exc:
        return RemoteInputFailure(index, str(exc))
    finally:
        if request.source is not None:
            asset.content = b""
        if asset_analysis._ANALYZER is not None:
            asset_analysis._ANALYZER.ir_builder._current_ir = None
