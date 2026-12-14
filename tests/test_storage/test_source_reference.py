import hashlib
from dataclasses import replace

import pytest

from bundleInspector.storage.artifact_store import ArtifactStore
from bundleInspector.storage.atomic import UnsafePathError
from bundleInspector.storage.models import JSAsset
from bundleInspector.storage.source_reference import SourceReference, SourceUnavailable


def _asset(content=b"const original = 1;", **overrides):
    values = {
        "id": "asset", "url": "file:///source.js", "content": content,
        "content_hash": hashlib.sha256(content).hexdigest(), "size": len(content),
    }
    values.update(overrides)
    return JSAsset(**values)


@pytest.mark.parametrize("content", [b"", b"const n=1;", b"// \xff\xfe\nconst n=1;"])
async def test_reference_reads_exact_authenticated_bytes(tmp_path, content):
    store = ArtifactStore(tmp_path)
    asset = _asset(content)
    await store.store_js(content, asset.url)
    reference = SourceReference.from_asset(asset)
    asset.content = b""
    assert await reference.load(store, asset) == content
    assert asset.content == b""  # Loading does not mutate controller state.


async def test_normalized_reference_keeps_original_identity(tmp_path):
    store = ArtifactStore(tmp_path)
    asset = _asset()
    original_hash = asset.content_hash
    await store.store_js(asset.content, asset.url)
    asset.content = b"const original = 1;\n"
    asset.size = len(asset.content)
    asset.normalized_hash, _ = await store.store_js(asset.content, asset.url)
    reference = SourceReference.from_asset(asset)
    expected = asset.content
    asset.content = b""
    assert await reference.load(store, asset) == expected
    assert reference.content_hash == original_hash != reference.source_hash


@pytest.mark.parametrize("changes", [
    {"asset_id": ""}, {"size": -1}, {"size": True}, {"size": 1.5},
    # F-05 §8.2: a body above 64 MiB is a chunked artifact; the chunked limit bounds the reference.
    {"size": (1 << 30) + 1}, {"content_hash": "../source"},
    {"content_hash": "A" * 64}, {"normalized_hash": ""},
    {"normalized_hash": "../source"},
])
def test_invalid_references_rejected(changes):
    with pytest.raises(SourceUnavailable, match="^asset_source_unavailable$"):
        replace(SourceReference.from_asset(_asset()), **changes)


@pytest.mark.parametrize("changes", [
    {"size": 0}, {"content_hash": "a" * 64}, {"normalized_hash": "b" * 64},
])
def test_eviction_requires_actual_body_binding(changes):
    with pytest.raises(SourceUnavailable):
        SourceReference.from_asset(_asset(**changes))


@pytest.mark.parametrize("changes", [
    {"id": "other"}, {"size": 99}, {"content_hash": "a" * 64},
    {"normalized_hash": "b" * 64}, {"content": b"not-evicted"},
])
async def test_identity_mismatch_never_reads_store(changes):
    asset = _asset()
    reference = SourceReference.from_asset(asset)
    asset.content = b""
    with pytest.raises(SourceUnavailable):
        await reference.load(None, asset.model_copy(update=changes))


@pytest.mark.parametrize("fault", ["missing", "tampered", "wrong-size", "oversized"])
async def test_missing_or_corrupt_artifacts_do_not_become_empty_sources(tmp_path, fault):
    store = ArtifactStore(tmp_path)
    asset = _asset()
    reference = SourceReference.from_asset(asset)
    if fault != "missing":
        await store.store_js(asset.content, asset.url)
    path = store._js_path / f"{asset.content_hash}.js"
    if fault == "tampered":
        sealed = bytearray(path.read_bytes())
        sealed[-1] ^= 1
        path.write_bytes(sealed)
    elif fault == "oversized":
        path.write_bytes(path.read_bytes() + b"extra")
    elif fault == "wrong-size":
        reference = replace(reference, size=reference.size - 1)
        asset.size -= 1
    asset.content = b""
    with pytest.raises(SourceUnavailable, match="^asset_source_unavailable$"):
        await reference.load(store, asset)


@pytest.mark.parametrize("error", [UnsafePathError("private"), MemoryError("private")])
async def test_integrity_and_memory_failures_are_not_hidden(error):
    class Store:
        async def get_js_exact(self, *_args):
            raise error

    asset = _asset()
    reference = SourceReference.from_asset(asset)
    asset.content = b""
    with pytest.raises(type(error)) as raised:
        await reference.load(Store(), asset)
    assert raised.value is error


async def test_unpickled_invalid_size_is_revalidated_before_io():
    asset = _asset()
    reference = SourceReference.from_asset(asset)
    object.__setattr__(reference, "size", True)
    asset.content = b""
    with pytest.raises(SourceUnavailable):
        await reference.load(None, asset)
