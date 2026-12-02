"""Remote normalization keeps network work and durable ACKs in the parent."""

import asyncio
import hashlib
import json

import httpx
import pytest

from bundleInspector.config import Config
from bundleInspector.core import isolated_normalization as normalization
from bundleInspector.core.asset_executor import SlotOutcome, WorkerDeadlineExceeded
from bundleInspector.core.orchestrator import Orchestrator
from bundleInspector.core.progress import PipelineStage
from bundleInspector.normalizer.sourcemap import SourceMapResolver
from bundleInspector.storage.models import JSAsset


def _asset(index=0, body=None):
    body = body if body is not None else f'const item={index};fetch("/keep-{index}");'.encode()
    return JSAsset(
        id=f"normalize-{index}", url=f"https://example.test/{index}.js", content=body,
        size=len(body), content_hash=hashlib.sha256(body).hexdigest(),
    )


def _config(tmp_path, name, *, isolated=True, beautify=True):
    return Config(
        cache_dir=tmp_path, job_id=name, scope={"allowed_domains": ["example.test"]},
        crawler={"use_headless": False, "rate_limit": 0},
        parser={"beautify": beautify, "resolve_sourcemaps": True},
        performance={"execution": "isolated" if isolated else "legacy", "workers": 1},
    )


@pytest.fixture(autouse=True)
def offline(monkeypatch):
    def forbidden(*_args, **_kwargs):
        raise AssertionError("offline normalization test attempted network access")

    async def noop(_self):
        pass

    monkeypatch.setattr(httpx.AsyncClient, "send", forbidden)
    monkeypatch.setattr(SourceMapResolver, "setup", noop)
    monkeypatch.setattr(SourceMapResolver, "teardown", noop)


@pytest.mark.parametrize("beautify", [True, False])
async def test_native_remote_normalization_matches_legacy_maps_and_checkpoint(
    tmp_path, monkeypatch, beautify,
):
    observed = []

    async def resolve(_self, content, url):
        observed.append((content, url))
        return SourceMapResolver().parse_content(json.dumps({
            "version": 3, "sources": ["original.ts"], "names": [], "mappings": "AAAA",
            "sourcesContent": ['fetch("/original");'],
        }), url=url + ".map")

    monkeypatch.setattr(SourceMapResolver, "resolve", resolve)
    snapshots = []
    for isolated in (False, True):
        owner = Orchestrator(_config(tmp_path, f"parity-{int(isolated)}", isolated=isolated, beautify=beautify))
        asset = _asset(body=b'const label="caf\xe9";fetch("/keep");')
        raw_hash = asset.content_hash
        assert await owner._persist_asset(asset)
        if isolated:
            def forbidden(*_args, **_kwargs):
                raise AssertionError("normalization escaped the worker")

            monkeypatch.setattr(owner.beautifier, "beautify", forbidden)
            monkeypatch.setattr(owner, "_identity_normalization_result", forbidden)
        await owner._stage_normalize([asset])
        checkpoint = await owner._finding_store.get_checkpoint()
        assert checkpoint.stage_state["normalize_complete_hashes"] == [raw_hash]
        stored = await owner._artifact_store.get_asset_meta(raw_hash)
        assert stored.normalized_hash == asset.normalized_hash
        await owner._asset_bodies.materialize_report(asset, owner._artifact_store)
        snapshots.append((
            asset.content, asset.content_hash, asset.normalized_hash,
            owner._line_mappers[raw_hash].to_dict(), asset.sourcemap_content,
        ))
    assert snapshots[0] == snapshots[1]
    assert observed[0] == observed[1]


async def test_cancelled_staging_keeps_parent_raw_metadata_and_prior_checkpoint(tmp_path, monkeypatch):
    owner = Orchestrator(_config(tmp_path, "cancelled"))
    assets = [_asset(0), _asset(1)]
    for asset in assets:
        assert await owner._persist_asset(asset)
    await owner._store_checkpoint(PipelineStage.DOWNLOAD, [], assets=assets)
    before = [asset.model_dump() for asset in assets]
    raw_references = dict(owner._asset_bodies.sources)

    async def interrupted(task, requests, **kwargs):
        kwargs["initializer"](*kwargs["initargs"])
        request = next(iter(requests))
        result = await asyncio.to_thread(task, request)
        assert await kwargs["on_result"](SlotOutcome(0, value=result)) is False
        assert [asset.model_dump() for asset in assets] == before
        raise asyncio.CancelledError

    monkeypatch.setattr(normalization, "run_configured_asset_slots", interrupted)
    with pytest.raises(asyncio.CancelledError):
        await owner._stage_normalize(assets)
    assert [asset.model_dump() for asset in assets] == before
    assert owner._asset_bodies.sources == raw_references
    checkpoint = await owner._finding_store.get_checkpoint()
    assert checkpoint.stage == "download"
    assert checkpoint.stage_state.get("normalize_complete_hashes", []) == []
    for asset in assets:
        stored = await owner._artifact_store.get_asset_meta(asset.content_hash)
        assert stored.normalized_hash is None


async def test_staging_commit_timeout_propagates_through_heartbeat(tmp_path, monkeypatch):
    owner = Orchestrator(_config(tmp_path, "commit-timeout"))
    asset = _asset()
    assert await owner._persist_asset(asset)
    before = asset.model_dump()

    async def fail(*_args, **_kwargs):
        raise WorkerDeadlineExceeded("commit")

    monkeypatch.setattr(normalization, "run_configured_asset_slots", fail)
    with pytest.raises(WorkerDeadlineExceeded, match="asset_worker_commit_timeout"):
        await owner._stage_normalize([asset])
    assert asset.model_dump() == before
    assert owner._normalize_stage_state == {}


@pytest.mark.parametrize("failure", ["timeout", "staging_write"])
async def test_failed_preparation_keeps_raw_asset_and_only_acknowledges_successful_sibling(
    tmp_path, monkeypatch, failure,
):
    owner = Orchestrator(_config(tmp_path, f"failed-{failure}"))
    owner.config.parser.resolve_sourcemaps = False
    assets = [_asset(0), _asset(1)]
    for asset in assets:
        assert await owner._persist_asset(asset)
    before_failed = assets[0].model_dump()
    reference = owner._asset_bodies.sources[assets[0].id]
    real_store = owner._artifact_store.store_js

    if failure == "staging_write":
        async def fail_staging(body, url):
            if url == assets[0].url:
                raise OSError("simulated unavailable storage")
            return await real_store(body, url)

        monkeypatch.setattr(owner._artifact_store, "store_js", fail_staging)

    async def execute(task, requests, **kwargs):
        kwargs["initializer"](*kwargs["initargs"])
        for request in requests:
            outcome = (
                SlotOutcome(request.index, error=TimeoutError("private source"))
                if request.index == 0 and failure == "timeout"
                else SlotOutcome(request.index, value=await asyncio.to_thread(task, request))
            )
            await kwargs["on_result"](outcome)

    monkeypatch.setattr(normalization, "run_configured_asset_slots", execute)
    await owner._stage_normalize(assets)
    assert assets[0].model_dump() == before_failed
    assert owner._asset_bodies.sources[assets[0].id] == reference
    assert assets[1].normalized_hash is not None
    checkpoint = await owner._finding_store.get_checkpoint()
    assert checkpoint.stage_state["normalize_complete_hashes"] == [assets[1].content_hash]
    expected_code = "normalization_worker_timeout" if failure == "timeout" else "normalization_persistence_failed"
    assert expected_code in {issue.code for issue in checkpoint.completeness.issues}
    assert "private source" not in checkpoint.model_dump_json()
