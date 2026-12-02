import hashlib
import json
from dataclasses import replace

import pytest

from bundleInspector.normalizer.sourcemap import SourceMapResolver, SourceMapSection
from bundleInspector.storage.artifact_store import ArtifactStore
from bundleInspector.storage.atomic import UnsafePathError
from bundleInspector.storage.models import JSAsset
from bundleInspector.storage.sourcemap_reference import (
    ParsedSourceMapReference,
    SourceMapReference,
    SourceMapUnavailable,
)


def _map():
    return json.dumps({
        "version": 3, "sources": ["src/fixture.ts"],
        "sourcesContent": ["const value: number = 1;"], "names": [], "mappings": "AAAA",
    }).encode()


async def _stored(tmp_path, content=None):
    content = _map() if content is None else content
    store = ArtifactStore(tmp_path)
    asset = JSAsset(
        id="asset", url="file:///fixture.js", content_hash="a" * 64,
        sourcemap_content=content,
    )
    asset.sourcemap_hash = await store.store_sourcemap(content, asset.content_hash)
    reference = SourceMapReference.from_asset(asset)
    asset.sourcemap_content = None
    return store, asset, reference


@pytest.mark.parametrize("content", [b"", _map(), b"non-utf8: \xff\xfe"])
async def test_exact_raw_map_bytes_and_storage_boundary(tmp_path, monkeypatch, content):
    store, asset, reference = await _stored(tmp_path, content)
    original = store._read_current_generation
    bounds = []

    def read(path, *, max_bytes):
        bounds.append(max_bytes)
        return original(path, max_bytes=max_bytes)

    monkeypatch.setattr(store, "_read_current_generation", read)
    assert await reference.load(store, asset) == content
    assert bounds == [len(content) + 32]  # BIC1 + nonce + authenticated tag.
    assert asset.sourcemap_content is None
    sealed = next(store._sourcemap_path.glob("*.map")).read_bytes()
    assert sealed.startswith(b"BIC1")
    if content:
        assert content not in sealed


@pytest.mark.parametrize("change", [
    {"asset_id": ""}, {"content_hash": "../outside"}, {"map_digest": "F" * 64},
    {"size": True}, {"size": -1}, {"size": 64 * 1024 * 1024 + 1},
])
async def test_reference_rejects_invalid_fields(tmp_path, change):
    _, _, reference = await _stored(tmp_path)
    with pytest.raises(SourceMapUnavailable, match="^asset_sourcemap_unavailable$"):
        replace(reference, **change)


@pytest.mark.parametrize("change", [
    {"id": "foreign"}, {"content_hash": "b" * 64},
    {"sourcemap_hash": "b" * 16}, {"sourcemap_content": b"still-resident"},
])
async def test_reference_binds_asset_map_and_eviction_marker_before_io(tmp_path, change):
    _, asset, reference = await _stored(tmp_path)
    with pytest.raises(SourceMapUnavailable):
        await reference.load(None, asset.model_copy(update=change))


@pytest.mark.parametrize("fault", ["missing", "corrupt", "truncated", "oversized", "size"])
async def test_artifact_faults_are_not_empty_maps(tmp_path, fault):
    store, asset, reference = await _stored(tmp_path)
    path = next(store._sourcemap_path.glob("*.map"))
    sealed = path.read_bytes()
    if fault == "missing":
        path.rename(path.with_suffix(".held"))
    elif fault == "corrupt":
        path.write_bytes(sealed[:-1] + bytes([sealed[-1] ^ 1]))
    elif fault == "truncated":
        path.write_bytes(sealed[:-1])
    elif fault == "oversized":
        path.write_bytes(sealed + b"x")
    else:
        reference = replace(reference, size=reference.size - 1)
    with pytest.raises(SourceMapUnavailable, match="^asset_sourcemap_unavailable$"):
        await reference.load(store, asset)


async def test_full_digest_is_verified_beyond_existing_filename_prefix(tmp_path):
    store, asset, reference = await _stored(tmp_path)
    tail = "0" if reference.map_digest[-1] != "0" else "1"
    reference = replace(reference, map_digest=reference.map_digest[:-1] + tail)
    with pytest.raises(SourceMapUnavailable):
        await reference.load(store, asset)


@pytest.mark.parametrize("error", [UnsafePathError("private-map"), MemoryError("private-map")])
async def test_fatal_storage_and_memory_failures_preserve_identity(tmp_path, monkeypatch, error):
    store, asset, reference = await _stored(tmp_path)

    async def fail(*_args):
        raise error

    monkeypatch.setattr(store, "get_sourcemap_exact", fail)
    with pytest.raises(type(error)) as raised:
        await reference.load(store, asset)
    assert raised.value is error


@pytest.mark.parametrize("args", [
    ("../outside", "a" * 16, 0), ("a" * 64, "../map", 0),
    ("a" * 64, "b" * 16, True), ("a" * 64, "b" * 16, -1),
    ("a" * 64, "b" * 16, 64 * 1024 * 1024 + 1),
])
async def test_exact_store_api_rejects_invalid_request_before_io(tmp_path, monkeypatch, args):
    store = ArtifactStore(tmp_path)

    def forbidden(*_args, **_kwargs):
        raise AssertionError("invalid request reached disk")

    monkeypatch.setattr(store, "_read_current_generation", forbidden)
    assert await store.get_sourcemap_exact(*args) is None


@pytest.mark.parametrize("inline", [False, True])
async def test_parsed_map_reference_reconstructs_native_fields(tmp_path, inline):
    store, asset, reference = await _stored(tmp_path)
    url = None if inline else "file:///maps/fixture.js.map"
    baseline = SourceMapResolver().parse_content(_map().decode(), url=url, is_inline=inline)
    parsed_reference = ParsedSourceMapReference.from_info(reference, baseline)
    restored = await parsed_reference.load(store, asset)
    assert restored.to_dict() == baseline.to_dict()


async def test_map_references_do_not_drop_nested_supplemental_sources(tmp_path):
    _, _, reference = await _stored(tmp_path)
    parent = SourceMapResolver().parse_content(_map().decode())
    nested = SourceMapResolver().parse_content(_map().decode())
    nested.supplemental_sources["src/extra.ts"] = "const extra = 1;"
    parent.sections.append(SourceMapSection(0, 0, nested))
    assert ParsedSourceMapReference.from_info(reference, parent) is None


async def test_malformed_map_cannot_claim_parsed_success(tmp_path):
    store, asset, reference = await _stored(tmp_path, b"malformed-map")
    with pytest.raises(SourceMapUnavailable):
        await ParsedSourceMapReference(reference, None, False).load(store, asset)


async def test_unpickle_boundary_revalidates_raw_reference_size(tmp_path):
    _, asset, reference = await _stored(tmp_path)
    object.__setattr__(reference, "size", True)
    with pytest.raises(SourceMapUnavailable):
        await reference.load(None, asset)


def test_unstored_hash_cannot_be_used_to_evict_map():
    raw = _map()
    asset = JSAsset(
        url="file:///fixture.js", content_hash="a" * 64, sourcemap_content=raw,
        sourcemap_hash=hashlib.sha256(raw).hexdigest(),  # Collector, not store, hash.
    )
    with pytest.raises(SourceMapUnavailable):
        SourceMapReference.from_asset(asset)
