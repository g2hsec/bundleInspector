"""Lifetime and identity checks; the helper is not a persistence authority."""

import hashlib

import pytest

from bundleInspector.storage.artifact_store import ArtifactStore
from bundleInspector.storage.models import JSAsset
from bundleInspector.storage.persisted_body_fallback import PersistedBodyFallback
from bundleInspector.storage.source_reference import SourceReference
from bundleInspector.storage.sourcemap_reference import SourceMapReference


def _asset(normalized=False):
    body, raw_map = b"private-source-body", b"private-raw-map"
    digest = hashlib.sha256(body).hexdigest()
    return JSAsset(
        id="one", url="file:///fixture.js", content=body, size=len(body),
        content_hash="a" * 64 if normalized else digest,
        normalized_hash=digest if normalized else None,
        sourcemap_content=raw_map, sourcemap_hash=hashlib.sha256(raw_map).hexdigest()[:16],
    )


@pytest.mark.parametrize("normalized", [False, True])
@pytest.mark.parametrize("remember", ["neither", "source", "map", "both"])
async def test_only_successful_components_release_and_reload(tmp_path, normalized, remember):
    asset = _asset(normalized)
    body, raw_map = asset.content, asset.sourcemap_content
    fallback, sources, maps = PersistedBodyFallback(), {}, {}
    store = ArtifactStore(tmp_path / "artifacts")
    if remember in {"source", "both"}:
        await store.store_js(body, asset.url)
        fallback.remember_source(asset, body)
    if remember in {"map", "both"}:
        await store.store_sourcemap(raw_map, asset.content_hash)
        fallback.remember_map(asset, raw_map, asset.content_hash)
    fallback.release(asset, sources, maps)
    assert fallback._source is None and fallback._map is None
    assert len(sources) == (remember in {"source", "both"})
    assert len(maps) == (remember in {"map", "both"})
    if sources:
        assert asset.content == b""
        assert type(sources[asset.id]) is SourceReference
        assert await sources[asset.id].load(store, asset) == body
    else:
        assert asset.content is body
    if maps:
        assert asset.sourcemap_content is None
        assert type(maps[asset.id]) is SourceMapReference
        assert await maps[asset.id].load(store, asset) == raw_map
    else:
        assert asset.sourcemap_content is raw_map


@pytest.mark.parametrize("field,value,kept_source,kept_map", [
    ("id", "other", True, True),
    ("content_hash", "b" * 64, True, True),
    ("normalized_hash", "b" * 64, True, False),
    ("size", 999, True, False),
    ("content", b"changed-source", True, False),
    ("sourcemap_content", b"changed-map", False, True),
    ("sourcemap_hash", "b" * 16, False, True),
    ("url", "file:///other.js", False, False),
])
def test_changed_binding_or_body_is_retained(field, value, kept_source, kept_map):
    asset = _asset()
    fallback, sources, maps = PersistedBodyFallback(), {}, {}
    fallback.remember_source(asset, asset.content)
    fallback.remember_map(asset, asset.sourcemap_content, asset.content_hash)
    setattr(asset, field, value)
    current_source, current_map = asset.content, asset.sourcemap_content
    fallback.release(asset, sources, maps)
    assert asset.content == (current_source if kept_source else b"")
    assert asset.sourcemap_content == (current_map if kept_map else None)
    assert bool(sources) is not kept_source
    assert bool(maps) is not kept_map
    assert fallback._source is None and fallback._map is None


def test_release_is_one_shot_and_cannot_release_later_materialization():
    asset = _asset()
    body, raw_map = asset.content, asset.sourcemap_content
    fallback, sources, maps = PersistedBodyFallback(), {}, {}
    fallback.remember_source(asset, body)
    fallback.remember_map(asset, raw_map, asset.content_hash)
    fallback.release(asset, sources, maps)
    asset.content, asset.sourcemap_content = body, raw_map
    sources.clear()
    maps.clear()
    fallback.release(asset, sources, maps)
    assert not sources and not maps
    assert asset.content is body and asset.sourcemap_content is raw_map


@pytest.mark.parametrize("kind", ["source", "map"])
def test_invalid_body_is_not_released_or_used_to_mask_original_error(kind):
    asset = _asset()
    fallback = PersistedBodyFallback()
    if kind == "source":
        asset.content = b"changed"
    else:
        asset.sourcemap_hash = "f" * 16
    body, raw_map = asset.content, asset.sourcemap_content
    if kind == "source":
        fallback.remember_source(asset, body)
    else:
        fallback.remember_map(asset, raw_map, asset.content_hash)
    sources, maps = {}, {}
    fallback.release(asset, sources, maps)
    assert not sources and not maps
    assert asset.content is body and asset.sourcemap_content is raw_map
    assert fallback._source is None and fallback._map is None


def test_successful_attempt_bookkeeping_does_not_hash_bodies(monkeypatch):
    asset = _asset()

    def forbidden(*_args):
        raise AssertionError("full-body validation belongs to the failure path")

    monkeypatch.setattr(SourceReference, "from_asset", forbidden)
    monkeypatch.setattr(SourceMapReference, "from_asset", forbidden)
    fallback = PersistedBodyFallback()
    fallback.remember_source(asset, asset.content)
    fallback.remember_map(asset, asset.sourcemap_content, asset.content_hash)
    assert asset.content and asset.sourcemap_content


@pytest.mark.parametrize("mutation", ["source_body", "map_body", "map_namespace"])
def test_changes_during_write_cannot_release_a_different_body(mutation):
    asset = _asset()
    body, raw_map, namespace = asset.content, asset.sourcemap_content, asset.content_hash
    fallback, sources, maps = PersistedBodyFallback(), {}, {}
    # The asynchronous write used the old arguments, not the current asset.
    if mutation == "source_body":
        asset.content = b"new source body"
        asset.content_hash = hashlib.sha256(asset.content).hexdigest()
        asset.size = len(asset.content)
        fallback.remember_source(asset, body)
    else:
        if mutation == "map_body":
            asset.sourcemap_content = b"new map body"
            asset.sourcemap_hash = hashlib.sha256(asset.sourcemap_content).hexdigest()[:16]
        else:
            asset.content_hash = "b" * 64
        fallback.remember_map(asset, raw_map, namespace)
    current_body, current_map = asset.content, asset.sourcemap_content
    fallback.release(asset, sources, maps)
    assert not sources and not maps
    assert asset.content is current_body and asset.sourcemap_content is current_map
