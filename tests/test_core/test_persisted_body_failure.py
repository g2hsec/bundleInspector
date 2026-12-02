"""Offline fault/retry paths; no benchmarks or live collection."""

import asyncio
from pathlib import Path

import httpx
import pytest

from bundleInspector.core import orchestrator as orchestration
from bundleInspector.core import remote_asset_lifetime as lifetime
from bundleInspector.core.progress import PipelineStage
from bundleInspector.normalizer.sourcemap import SourceMapResolver
from bundleInspector.storage.atomic import AtomicCommitError, UnsafePathError
from bundleInspector.storage.models import JSReference
from bundleInspector.storage.source_reference import SourceUnavailable
from bundleInspector.storage.sourcemap_reference import SourceMapUnavailable
from tests.test_core.test_remote_asset_lifetime import _asset, _config, _map, _resolver, _signature


@pytest.fixture(autouse=True)
def offline(monkeypatch):
    def forbidden(*_args, **_kwargs):
        raise AssertionError("fixture must not access network")

    monkeypatch.setattr(httpx.AsyncClient, "send", forbidden)


@pytest.mark.parametrize("isolated", [False, True])
@pytest.mark.parametrize("phase", ["source", "map", "metadata", "snapshot"])
async def test_component_failure_retry_preserves_raw_report_and_partial_state(
    tmp_path, monkeypatch, isolated, phase,
):
    owner = orchestration.Orchestrator(_config(tmp_path, "retry", isolated=isolated))
    asset, parsed = _asset(), _map("supplemental")
    body = asset.content
    raw_map = parsed.content.encode()
    asset.sourcemap_content = raw_map
    owner._sourcemaps[asset.content_hash] = parsed
    store = owner._artifact_store
    method = {"source": "store_js", "map": "store_sourcemap",
              "metadata": "store_asset_meta", "snapshot": "store_sourcemap"}[phase]
    original = getattr(store, method)
    writes = []

    async def fail(*args):
        if phase == "snapshot" and b'"schema":"remote_sourcemap_v1"' not in args[0]:
            return await original(*args)
        raise OSError("fixture component failure")

    monkeypatch.setattr(store, method, fail)
    owner.progress.start_stage(PipelineStage.NORMALIZE)
    result = await owner._persist_asset(asset)
    if phase == "snapshot" and not isolated:
        # Legacy never writes the opt-in parsed-map snapshot.
        assert result and not owner._completeness_issues
    else:
        assert result is False
        assert "download" in owner._retry_barriers
        assert [i.code for i in owner._completeness_issues] == ["asset_persistence_failed"]
    source_released = isolated and phase != "source"
    map_released = isolated and phase in {"metadata", "snapshot"}
    assert asset.content == (b"" if source_released else body)
    assert asset.sourcemap_content == (None if map_released else raw_map)
    assert owner._sourcemaps[asset.content_hash] is parsed
    assert bool(owner._asset_bodies.sources) is source_released
    assert bool(owner._asset_bodies.maps) is map_released

    monkeypatch.setattr(store, method, original)
    original_js, original_meta = store.store_js, store.store_asset_meta

    async def js(content, url):
        writes.append(content)
        assert content == body
        return await original_js(content, url)

    async def metadata(candidate):
        assert candidate.content == body
        return await original_meta(candidate)

    monkeypatch.setattr(store, "store_js", js)
    monkeypatch.setattr(store, "store_asset_meta", metadata)
    assert await owner._persist_asset(asset)
    assert len(writes) == (not source_released)
    if isolated:
        snapshot = owner._sourcemaps[asset.content_hash]
        assert type(snapshot) is lifetime.SourceMapSnapshotReference
        assert (await snapshot.load(store, asset)).to_dict() == parsed.to_dict()
    await owner._asset_bodies.materialize_report(asset, store)
    assert asset.content == body and asset.sourcemap_content == raw_map
    assert not owner._asset_bodies.sources and not owner._asset_bodies.maps
    # A low-level retry must not silently clear the stage's failure evidence.
    if result is False:
        assert "download" in owner._retry_barriers and owner._completeness_issues


@pytest.mark.parametrize("error", [
    OSError("recoverable"), MemoryError("memory"), asyncio.CancelledError("cancel"),
    KeyboardInterrupt("interrupt"), UnsafePathError("unsafe"),
    AtomicCommitError(Path("fixture"), operation="replace", cause=OSError("post-commit")),
])
async def test_only_ordinary_failure_uses_fallback(tmp_path, monkeypatch, error):
    owner = orchestration.Orchestrator(_config(tmp_path, "exceptions"))
    asset = _asset()
    body = asset.content

    async def fail(*_args):
        raise error

    monkeypatch.setattr(owner._artifact_store, "store_asset_meta", fail)
    if type(error) is OSError:
        assert await owner._persist_asset(asset) is False
        assert asset.content == b""
        assert await owner._asset_bodies.sources[asset.id].load(owner._artifact_store, asset) == body
    else:
        with pytest.raises(type(error)) as caught:
            await owner._persist_asset(asset)
        assert caught.value is error
        assert asset.content is body and not owner._asset_bodies.sources
        assert not owner._completeness_issues


@pytest.mark.parametrize("kind", ["source", "map"])
@pytest.mark.parametrize("fault", ["missing", "corrupt"])
async def test_failed_attempt_references_do_not_hide_later_artifact_loss(
    tmp_path, monkeypatch, kind, fault,
):
    owner = orchestration.Orchestrator(_config(tmp_path, "loss"))
    asset, parsed = _asset(), _map()
    asset.sourcemap_content = parsed.content.encode()

    async def fail(*_args):
        raise OSError("metadata unavailable")

    monkeypatch.setattr(owner._artifact_store, "store_asset_meta", fail)
    assert not await owner._persist_asset(asset)
    if kind == "source":
        reference = owner._asset_bodies.sources[asset.id]
        path = owner._artifact_store.base_path / "js" / f"{reference.source_hash}.js"
        error = SourceUnavailable
    else:
        reference = owner._asset_bodies.maps[asset.id]
        path = owner._artifact_store.base_path / "sourcemap" / (
            f"{reference.content_hash}_{reference.map_digest[:16]}.map"
        )
        error = SourceMapUnavailable
    if fault == "missing":
        path.rename(path.with_suffix(".held"))
    else:
        path.write_bytes(b"fixture invalid encrypted artifact")
    with pytest.raises(error):
        await reference.load(owner._artifact_store, asset)
    assert not owner._build_completeness().is_complete


async def test_preset_map_name_is_not_new_write_proof(tmp_path, monkeypatch):
    owner = orchestration.Orchestrator(_config(tmp_path, "named-map"))
    asset = _asset()
    asset.sourcemap_content = b"unpersisted map"
    asset.sourcemap_hash = "f" * 16

    async def fail(*_args):
        raise OSError("metadata unavailable")

    monkeypatch.setattr(owner._artifact_store, "store_asset_meta", fail)
    assert not await owner._persist_asset(asset)
    assert asset.content == b"" and owner._asset_bodies.sources
    assert asset.sourcemap_content == b"unpersisted map"
    assert not owner._asset_bodies.maps


@pytest.mark.parametrize("phase", ["metadata", "snapshot"])
async def test_native_pipeline_failure_checkpoint_and_fresh_owner_resume(
    tmp_path, monkeypatch, phase,
):
    _resolver(monkeypatch, "supplemental")

    async def noop(_self):
        pass

    monkeypatch.setattr(SourceMapResolver, "setup", noop)
    monkeypatch.setattr(SourceMapResolver, "teardown", noop)

    def prepare(owner):
        async def crawl(*_args):
            return [JSReference(url=_asset().url)]

        async def download(_ref):
            return _asset()

        monkeypatch.setattr(owner, "_stage_crawl", crawl)
        monkeypatch.setattr(owner, "_download_js", download)

    baseline_owner = orchestration.Orchestrator(_config(tmp_path, "baseline", isolated=False))
    prepare(baseline_owner)
    baseline = await baseline_owner.run(["https://example.test/"])
    owner = orchestration.Orchestrator(_config(tmp_path, "candidate"))
    prepare(owner)
    method = "store_asset_meta" if phase == "metadata" else "store_sourcemap"
    original = getattr(owner._artifact_store, method)
    original_parse = owner._stage_parse
    inspected = []

    async def fail(*args):
        if owner.progress.current_stage is PipelineStage.NORMALIZE and (
            phase == "metadata" or b'"schema":"remote_sourcemap_v1"' in args[0]
        ):
            raise OSError("fixture normalization persistence failure")
        return await original(*args)

    async def inspect(assets, *args, **kwargs):
        assert len(assets) == 1 and assets[0].content == b""
        assert assets[0].id in owner._asset_bodies.sources
        # This raw map was stored earlier by the normalizer, not by this write
        # attempt. A preexisting name alone is not enough for fallback eviction.
        assert assets[0].sourcemap_content == _map("supplemental").content.encode()
        assert not owner._asset_bodies.maps
        inspected.append(True)
        return await original_parse(assets, *args, **kwargs)

    monkeypatch.setattr(owner._artifact_store, method, fail)
    monkeypatch.setattr(owner, "_stage_parse", inspect)
    report = await owner.run(["https://example.test/"])
    assert inspected == [True]
    assert not report.completeness.is_complete
    assert "asset_persistence_failed" in {issue.code for issue in report.completeness.issues}
    assert _signature(report.findings) == _signature(baseline.findings)
    assert report.assets[0].content == baseline.assets[0].content
    assert report.assets[0].sourcemap_content == baseline.assets[0].sourcemap_content
    checkpoint = await owner._finding_store.get_checkpoint()
    assert checkpoint.stage == "download"
    assert checkpoint.stage_state["normalize_complete_hashes"] == []

    config = _config(tmp_path, "candidate")
    config.resume = True
    resumed_owner = orchestration.Orchestrator(config)
    prepare(resumed_owner)
    resumed = await resumed_owner.run(["https://example.test/"])
    assert resumed.completeness.is_complete
    assert _signature(resumed.findings) == _signature(baseline.findings)
    assert resumed.assets[0].content == baseline.assets[0].content
    assert resumed.assets[0].sourcemap_content == baseline.assets[0].sourcemap_content
