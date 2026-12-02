"""Offline worker source-map preparation and parent reference acceptance."""

import asyncio
import base64
import hashlib
import json
import pickle
from dataclasses import replace
from urllib.parse import quote_from_bytes

import pytest

from bundleInspector.config import Config
from bundleInspector.core import isolated_sourcemap as preparation
from bundleInspector.core.asset_executor import SlotOutcome, WorkerFailure
from bundleInspector.normalizer.sourcemap import SourceMapResolver
from bundleInspector.storage.artifact_store import ArtifactStore
from bundleInspector.storage.models import JSAsset
from bundleInspector.storage.source_reference import SourceReference
from bundleInspector.storage.sourcemap_reference import ParsedSourceMapReference, SourceMapReference


def _asset(kind="external"):
    data = {
        "version": 3, "sources": ["source.ts"], "sourceRoot": "../original/",
        "sourcesContent": ['fetch("/PRIVATE-source-map-original");'], "mappings": "AAAA",
    }
    if kind == "sections":
        data = {"version": 3, "sections": [{"offset": {"line": 2, "column": 3}, "map": data}]}
    if kind == "truncated":
        data["mappings"] = "g" * 20 + "A"
    raw = json.dumps(data).encode()
    reference = "app.js.map"
    inline = kind in {"base64", "percent"}
    if kind == "base64":
        reference = "data:application/json;base64," + base64.b64encode(raw).decode()
    elif kind == "percent":
        reference = "data:application/json," + quote_from_bytes(raw, safe="")
    elif kind == "malformed":
        raw = b"broken map"
    body = ('fetch("/generated");\n//# sourceMappingURL=' + reference).encode()
    return JSAsset(
        id="map-asset", url="file:///fixture/app.js", content=body,
        content_hash=hashlib.sha256(body).hexdigest(), size=len(body),
        has_sourcemap=not inline, sourcemap_url=None if inline else "file:///fixture/app.js.map",
        sourcemap_content=None if inline else raw,
        sourcemap_hash=None if inline else hashlib.sha256(raw).hexdigest()[:16],
    ), raw


async def _stored(tmp_path, kind="external"):
    store = ArtifactStore(tmp_path / "artifacts")
    asset, raw = _asset(kind)
    await store.store_js(asset.content, asset.url)
    source = SourceReference.from_asset(asset)
    asset.content = b""
    raw_map = None
    if asset.sourcemap_content is not None:
        await store.store_sourcemap(raw, asset.content_hash)
        raw_map = SourceMapReference.from_asset(asset)
        asset.sourcemap_content = None
    return store, asset, source, raw_map, raw


@pytest.mark.parametrize("kind", ["external", "base64", "percent", "sections", "truncated", "malformed"])
async def test_worker_matches_native_map_and_returns_no_source_body(tmp_path, kind):
    store, asset, source, raw_map, raw = await _stored(tmp_path, kind)
    preparation.initialize_sourcemap_worker(store.base_path)
    request = preparation.LocalSourceMapRequest(0, asset, source, raw_map)
    result = await asyncio.to_thread(preparation.prepare_local_sourcemap_task, request)
    preparation._validate_result(SlotOutcome(0, value=result), asset)
    assert b"PRIVATE-source-map-original" not in pickle.dumps(result)
    assert asset.content == b"" and asset.sourcemap_content is None
    if kind == "malformed":
        assert result.status == "failed" and result.reason == "malformed_sourcemap"
        assert result.parsed is None
        return
    assert result.status == "resolved" and type(result.parsed) is ParsedSourceMapReference
    mapped = asset.model_copy(update={"sourcemap_hash": result.parsed.source.map_digest[:16]})
    info = await result.parsed.load(store, mapped)
    expected = SourceMapResolver().parse_content(
        raw.decode(), url=asset.sourcemap_url, is_inline=kind in {"base64", "percent"},
    )
    assert info.to_dict() == expected.to_dict()
    assert result.diagnostics == tuple(sorted(set(expected.diagnostics)))


@pytest.mark.parametrize("which", ["source", "raw_map"])
async def test_mismatched_input_is_source_free_failure(tmp_path, which):
    store, asset, source, raw_map, _raw = await _stored(tmp_path)
    if which == "source":
        source = replace(source, asset_id="wrong")
    else:
        raw_map = replace(raw_map, asset_id="wrong")
    preparation.initialize_sourcemap_worker(store.base_path)
    result = await asyncio.to_thread(
        preparation.prepare_local_sourcemap_task,
        preparation.LocalSourceMapRequest(0, asset, source, raw_map),
    )
    assert result.status == "input_failed"
    assert result.reason == ("asset_source_unavailable" if which == "source" else "asset_sourcemap_unavailable")
    assert result.parsed is None


async def test_inline_storage_failure_preserves_fallback_without_partial_descriptor(tmp_path, monkeypatch):
    store, asset, source, raw_map, _raw = await _stored(tmp_path, "base64")
    preparation.initialize_sourcemap_worker(store.base_path)

    async def failed(*args):
        raise OSError("PRIVATE-storage-error")

    monkeypatch.setattr(preparation._artifacts, "store_sourcemap", failed)
    result = await asyncio.to_thread(
        preparation.prepare_local_sourcemap_task,
        preparation.LocalSourceMapRequest(0, asset, source, raw_map),
    )
    assert result.status == "fallback" and result.parsed is None
    assert "PRIVATE" not in repr(result)


async def test_native_pool_reserves_source_and_map_without_retaining_results(tmp_path):
    store, asset, source, raw_map, _raw = await _stored(tmp_path)
    received = []

    async def accept(outcome):
        assert outcome.error is None
        received.append(outcome.value.status)
        return False

    result = await preparation.run_local_sourcemap_preparation(
        [asset], config=Config(cache_dir=tmp_path, performance={"execution": "isolated", "workers": 1}),
        artifact_path=store.base_path, source_references={asset.id: source},
        sourcemap_references={asset.id: raw_map}, on_result=accept,
    )
    assert result is None and received == ["resolved"]
    assert asset.content == b"" and asset.sourcemap_content is None


async def test_changed_reference_is_rejected_before_callback(tmp_path, monkeypatch):
    store, asset, source, raw_map, _raw = await _stored(tmp_path)
    accepted = []

    async def slots(_task, requests, **kwargs):
        request = next(iter(requests))
        assert request.referenced_bytes == source.size + raw_map.size
        reference = replace(raw_map, map_digest="0" * 64)
        result = preparation.LocalSourceMapResult(
            0, asset.id, asset.content_hash, asset.content_hash, "resolved",
            parsed=ParsedSourceMapReference(reference, asset.sourcemap_url, False),
        )
        await kwargs["on_result"](SlotOutcome(0, value=result))

    async def accept(outcome):
        accepted.append(outcome)

    monkeypatch.setattr(preparation, "run_configured_asset_slots", slots)
    with pytest.raises(WorkerFailure, match="sourcemap_result_reference_invalid"):
        await preparation.run_local_sourcemap_preparation(
            [asset], config=Config(cache_dir=tmp_path), artifact_path=store.base_path,
            source_references={asset.id: source}, sourcemap_references={asset.id: raw_map},
            on_result=accept,
        )
    assert accepted == []


@pytest.mark.parametrize("target", ["store", "resolver", "limit"])
def test_custom_hook_or_limit_retains_parent_contract(tmp_path, monkeypatch, target):
    store = ArtifactStore(tmp_path / "artifacts")
    assert preparation.supports_local_sourcemap_worker(store, SourceMapResolver)
    if target == "store":
        monkeypatch.setattr(store, "store_sourcemap", lambda *args: None)
    elif target == "resolver":
        monkeypatch.setattr(SourceMapResolver, "parse_content", lambda *args, **kwargs: None)
    else:
        monkeypatch.setattr(SourceMapResolver, "MAX_SOURCEMAP_BYTES", 1)
    assert not preparation.supports_local_sourcemap_worker(store, SourceMapResolver)
