"""Offline native source-map preparation, policy parity and commit validation."""

import ast
import asyncio
import base64
import hashlib
import inspect
import json
import pickle
import textwrap
from dataclasses import replace
from urllib.parse import quote_from_bytes

import httpx
import pytest

from bundleInspector.config import Config
from bundleInspector.core import remote_sourcemap_preparation as preparation
from bundleInspector.core.asset_executor import WorkerFailure
from bundleInspector.core.orchestrator import Orchestrator
from bundleInspector.core.progress import PipelineStage
from bundleInspector.core.remote_asset_lifetime import RemoteAssetBodies, SourceMapSnapshotReference
from bundleInspector.core.safe_http import RedirectChain
from bundleInspector.normalizer import sourcemap as sourcemap_module
from bundleInspector.normalizer.sourcemap import SourceMapInfo, SourceMapResolver
from bundleInspector.storage.artifact_store import ArtifactStore
from bundleInspector.storage.models import AssetProvenance, JSAsset
from bundleInspector.storage.source_reference import SourceReference
from bundleInspector.storage.sourcemap_reference import SourceMapUnavailable


def _map(label="primary", *, sections=False):
    value = {
        "version": 3, "sources": ["same.ts"], "sourceRoot": "../original/",
        "sourcesContent": [f'/* PRIVATE-{label} */fetch("/{label}");'],
        "mappings": "AAAA",
    }
    if sections:
        value = {"version": 3, "sections": [{"offset": {"line": 1, "column": 2}, "map": value}]}
    return json.dumps(value)


def _asset(kind="external", *, index=0):
    reference = "app.js.map"
    raw = _map(sections=kind == "sections").encode()
    if kind in {"base64", "sections", "malformed"}:
        reference = "data:application/json;base64," + (
            "invalid!" if kind == "malformed" else base64.b64encode(raw).decode()
        )
    elif kind == "percent":
        reference = "data:application/json," + quote_from_bytes(raw, safe="")
    body = f'fetch("/generated-{index}");\n//# sourceMappingURL={reference}'.encode()
    asset = JSAsset(
        id=f"remote-map-{index}", url=f"https://example.test/a{index}/app.js",
        content=body, size=len(body), content_hash=hashlib.sha256(body).hexdigest(),
        provenance=[AssetProvenance(url=f"https://example.test/b{index}/app.js")],
    )
    return asset, raw


def _config(tmp_path, name, *, isolated=True):
    return Config(
        cache_dir=tmp_path / "cache", job_id=name,
        scope={"allowed_domains": ["example.test"]},
        crawler={"use_headless": False, "rate_limit": 0, "max_retries": 0},
        parser={"beautify": False, "resolve_sourcemaps": True},
        performance={"execution": "isolated" if isolated else "legacy", "workers": 1},
    )


async def _stored(tmp_path, kind):
    store = ArtifactStore(tmp_path / "artifacts")
    asset, raw = _asset(kind)
    await store.store_js(asset.content, asset.url)
    source = SourceReference.from_asset(asset)
    asset.content = b""
    return store, asset, source, raw


@pytest.mark.parametrize("kind", ["base64", "percent", "sections", "malformed"])
async def test_inline_discovery_keeps_duplicate_provenance_semantics_in_child(tmp_path, kind):
    store, asset, source, raw = await _stored(tmp_path, kind)
    preparation.initialize_remote_sourcemap_worker(store.base_path)
    request = preparation.RemoteSourceMapRequest(0, asset, source, 2, 20 * 1024 * 1024)
    result = await asyncio.to_thread(preparation.discover_remote_sourcemap_task, request)
    preparation._validate_result(result, index=0, asset=asset, base_count=2, supplemental_limit=20 * 1024 * 1024)
    assert b"PRIVATE-primary" not in pickle.dumps(result)
    if kind == "malformed":
        assert result.status == "failed"
        assert [item.reason for item in result.failures] == ["inline_decode_or_parse_error"] * 2
        return
    assert result.status == "resolved"
    parsed = await result.snapshot.load(store, asset)
    expected = SourceMapResolver().parse_content(raw.decode(), is_inline=True)
    expected.supplemental_sources.update(SourceMapResolver().get_original_sources(expected))
    assert parsed.to_dict() == expected.to_dict()
    assert asset.content == b"" and asset.sourcemap_content is None


@pytest.mark.parametrize("kind", ["external", "base64", "malformed"])
async def test_native_normalize_matches_legacy_without_parent_map_graphs(tmp_path, monkeypatch, kind):
    original_client = httpx.AsyncClient
    calls = []

    def handler(request):
        calls.append(str(request.url))
        label = "primary" if "/a0/" in request.url.path else "supplemental"
        return httpx.Response(200, text=_map(label), request=request)

    def client(**kwargs):
        kwargs["transport"] = httpx.MockTransport(handler)
        return original_client(**kwargs)

    monkeypatch.setattr(httpx, "AsyncClient", client)
    records = []
    for isolated in (False, True):
        owner = Orchestrator(_config(tmp_path, f"native-{kind}-{int(isolated)}", isolated=isolated))
        asset, _raw = _asset(kind)
        assert await owner._persist_asset(asset)
        if isolated:
            original_persist = owner._persist_asset
            inspected = []

            async def persist(current, owner=owner, inspected=inspected, original_persist=original_persist):
                if kind != "malformed":
                    snapshot = owner._sourcemaps[current.content_hash]
                    assert type(snapshot) is SourceMapSnapshotReference
                    assert current.sourcemap_content is None
                    assert current.id in owner._asset_bodies._snapshot_receipts
                    inspected.append(True)
                    # A native proof avoids reparsing during this parent commit.
                    with monkeypatch.context() as scoped:
                        def forbidden(*args, **kwargs):
                            raise AssertionError("parent parsed a validated source-map snapshot")
                        scoped.setattr(SourceMapInfo, "from_dict", forbidden)
                        return await original_persist(current)
                return await original_persist(current)

            monkeypatch.setattr(owner, "_persist_asset", persist)
        await owner._stage_normalize([asset])
        parsed = owner._sourcemaps.get(asset.content_hash)
        if type(parsed) is SourceMapSnapshotReference:
            parsed = await parsed.load(owner._artifact_store, asset)
        checkpoint = await owner._finding_store.get_checkpoint()
        await owner._asset_bodies.materialize_report(asset, owner._artifact_store)
        records.append((
            asset.content, asset.normalized_hash, asset.sourcemap_content,
            parsed.to_dict() if parsed else None, owner._build_completeness(),
            checkpoint.stage_state["normalize_complete_hashes"],
        ))
        if isolated and kind != "malformed":
            assert inspected == [True]
    assert records[0] == records[1]
    assert len(calls) == (4 if kind == "external" else 0)


async def test_external_coordinator_keeps_policy_failures_and_supplemental_budget(tmp_path):
    store, asset, source, _raw = await _stored(tmp_path, "external")
    asset.provenance.append(AssetProvenance(url="https://example.test/c0/app.js"))
    requests = []

    def handler(request):
        requests.append(str(request.url))
        if "/c0/" in request.url.path:
            return httpx.Response(503, request=request)
        return httpx.Response(200, text=_map(request.url.path), request=request)

    resolver = SourceMapResolver(is_allowed=lambda url: url.startswith("https://example.test/"))
    resolver._client = httpx.AsyncClient(transport=httpx.MockTransport(handler))

    async def acquire(operation, _asset, _base):
        return await operation

    try:
        results = await preparation.prepare_remote_sourcemaps(
            [asset], config=_config(tmp_path, "external-direct"), store=store,
            sources={asset.id: source}, resolver=resolver,
            base_cap=64, supplemental_limit=1, acquire=acquire,
        )
    finally:
        await resolver.teardown()
    outcome = results[asset.id]
    assert outcome.error is None and outcome.value.status == "resolved"
    result = outcome.value
    assert result.url == "https://example.test/a0/app.js.map"
    assert result.supplemental_skipped == 1 and result.supplemental_bytes == 0
    # A 429 / 503 is reported as `server_throttled` rather than the generic `http_status`, matching
    # the download path (`orchestrator._download_js`) and the public projection. The response code
    # itself stays on the diagnostic, so the relabel adds meaning without losing detail.
    assert [failure.reason for failure in result.failures] == ["server_throttled"]
    assert [failure.http_status for failure in result.failures] == [503]
    assert requests == [
        "https://example.test/a0/app.js.map", "https://example.test/b0/app.js.map",
        "https://example.test/c0/app.js.map",
    ]


@pytest.mark.parametrize("fault", ["corrupt", "descriptor", "unproved"])
async def test_snapshot_receipt_never_excuses_changed_bytes_or_unproved_schema(tmp_path, monkeypatch, fault):
    store = ArtifactStore(tmp_path / "artifacts")
    asset, _raw = _asset("base64")
    info = SourceMapResolver().parse_content(_map(), is_inline=True)
    reference = await SourceMapSnapshotReference.store(store, asset, info)
    bodies = RemoteAssetBodies(True)
    if fault != "unproved":
        bodies._remember_validated_snapshot(asset, reference)
    if fault == "corrupt":
        path = store.base_path / "sourcemap" / f"{asset.content_hash}_{reference.map_digest[:16]}.map"
        sealed = bytearray(path.read_bytes())
        sealed[-1] ^= 1
        path.write_bytes(sealed)
    elif fault == "descriptor":
        reference = replace(reference, map_digest=reference.map_digest[:16] + "0" * 48)
    else:
        def rejected(*args, **kwargs):
            raise ValueError("invalid snapshot graph")
        monkeypatch.setattr(SourceMapInfo, "from_dict", rejected)
    with pytest.raises(SourceMapUnavailable):
        await bodies.metadata_asset(asset, store, {asset.content_hash: reference})


async def test_cancel_after_first_map_checkpoint_preserves_completed_prefix(tmp_path, monkeypatch):
    owner = Orchestrator(_config(tmp_path, "cancelled-native"))
    assets = [_asset("base64", index=index)[0] for index in range(3)]
    for asset in assets:
        assert await owner._persist_asset(asset)
    await owner._store_checkpoint(PipelineStage.DOWNLOAD, [], assets=assets)
    original = owner._store_checkpoint

    async def cancel(stage, *args, **kwargs):
        await original(stage, *args, **kwargs)
        if kwargs.get("stage_state", {}).get("normalize_complete_hashes"):
            raise asyncio.CancelledError

    monkeypatch.setattr(owner, "_store_checkpoint", cancel)
    with pytest.raises(asyncio.CancelledError):
        await owner._stage_normalize(assets)
    checkpoint = await owner._finding_store.get_checkpoint()
    assert checkpoint.stage_state["normalize_complete_hashes"] == [assets[0].content_hash]
    assert len(checkpoint.sourcemaps) == 1
    resumed = Orchestrator(_config(tmp_path, "cancelled-native"))
    restored = await resumed._restore_assets(
        checkpoint.asset_hashes, set(checkpoint.stage_state["normalize_complete_hashes"]),
    )
    await resumed._restore_checkpoint_mappings(checkpoint)
    assert assets[0].id in resumed._asset_bodies._snapshot_receipts
    await resumed._stage_normalize(
        restored, processed_hashes=set(checkpoint.stage_state["normalize_complete_hashes"]),
    )
    assert set(resumed._normalize_stage_state["normalize_complete_hashes"]) == {
        asset.content_hash for asset in assets
    }


def test_result_identity_rejects_unrelated_snapshot():
    asset, _raw = _asset()
    result = preparation.RemoteSourceMapResult(0, "unrelated", asset.content_hash, asset.content_hash, "not_found")
    with pytest.raises(WorkerFailure, match="sourcemap_result_identity_invalid"):
        preparation._validate_result(result, index=0, asset=asset, base_count=1, supplemental_limit=1)


def _reason_literals(node):
    """Reason strings a ``_record_failure`` / ``return`` expression can evaluate to."""
    if isinstance(node, ast.Constant):
        return {node.value} if isinstance(node.value, str) else set()
    if isinstance(node, ast.IfExp):
        return _reason_literals(node.body) | _reason_literals(node.orelse)
    return set()


def test_every_resolver_failure_reason_is_accepted_by_the_validator():
    """The resolver and the worker validator must not drift apart.

    ``_validate_result`` refuses a diagnostic whose reason is outside
    ``_RESOLUTION_REASONS``, so a reason the resolver can emit but the set omits turns a
    recorded policy failure into ``sourcemap_result_diagnostic_invalid``. The resolver both
    names reasons directly and forwards whatever ``RedirectChain.admit`` returns, so both
    sources are collected here instead of being restated by hand.
    """
    emitted = set()
    resolver_tree = ast.parse(inspect.getsource(sourcemap_module))
    for call in (node for node in ast.walk(resolver_tree) if isinstance(node, ast.Call)):
        target = call.func
        if isinstance(target, ast.Attribute) and target.attr == "_record_failure" and call.args:
            emitted |= _reason_literals(call.args[0])
    admit_tree = ast.parse(textwrap.dedent(inspect.getsource(RedirectChain.admit)))
    for returned in (node for node in ast.walk(admit_tree) if isinstance(node, ast.Return)):
        if returned.value is not None:
            emitted |= _reason_literals(returned.value)

    assert len(emitted) >= 8, f"reason extraction looks broken, found only {sorted(emitted)}"
    assert {"url_invalid", "redirect_loop", "redirect_ceiling", "server_throttled"} <= emitted
    assert emitted <= preparation._RESOLUTION_REASONS, (
        "resolver reasons missing from _RESOLUTION_REASONS: "
        f"{sorted(emitted - preparation._RESOLUTION_REASONS)}"
    )
