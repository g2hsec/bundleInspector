"""Offline local normalization completion, retry and resume boundaries."""

import asyncio

import httpx
import pytest

import bundleInspector.cli as cli
from bundleInspector.config import Config
from bundleInspector.core import isolated_normalization as normalization
from bundleInspector.core import local_asset_execution as execution
from bundleInspector.core.asset_executor import SlotOutcome, WorkerDeadlineExceeded
from bundleInspector.normalizer.beautify import Beautifier
from bundleInspector.storage.finding_store import FindingStore
from bundleInspector.storage.worker_transport import WorkerResourceError


def _config(tmp_path, job):
    return Config(
        cache_dir=tmp_path / "cache", job_id=job,
        parser={"resolve_sourcemaps": False},
        performance={"execution": "isolated", "worker_start_timeout_s": 30},
    )


async def _run(paths, config):
    return await cli._run_local_analysis(
        [str(path) for path in paths], recursive=False, include_json=False,
        verbose=False, quiet=True, config=config,
    )


def _sources(tmp_path, count=2):
    paths = [tmp_path / f"source-{index}.js" for index in range(count)]
    for index, path in enumerate(paths):
        path.write_text(f'function f(){{fetch("/normalized-{index}");}}', encoding="utf-8")
    return paths


def _signature(report):
    return sorted(
        (finding.rule_id, finding.extracted_value, finding.evidence.file_url,
         finding.evidence.line, finding.evidence.original_line, finding.evidence.column)
        for finding in report.findings
    )


@pytest.fixture(autouse=True)
def no_network(monkeypatch):
    def forbidden(*_args, **_kwargs):
        raise AssertionError("normalization fixtures must remain offline")

    monkeypatch.setattr(httpx.AsyncClient, "send", forbidden)


async def test_native_local_normalization_does_not_beautify_in_controller(tmp_path, monkeypatch):
    paths = _sources(tmp_path)

    def forbidden(*_args, **_kwargs):
        raise AssertionError("parent must not beautify")

    monkeypatch.setattr(Beautifier, "beautify", forbidden)
    report = await _run(paths, _config(tmp_path, "native"))
    assert report.completeness.is_complete
    assert len(report.findings) >= 2
    assert all(asset.normalized_hash and b"\n" in asset.content for asset in report.assets)


@pytest.mark.parametrize("fault", ["timeout", "resource", "source"])
async def test_normalization_failure_replays_only_affected_analysis(
    tmp_path, monkeypatch, fault,
):
    paths = _sources(tmp_path)
    config = _config(tmp_path, "retry")
    failed = True
    requests, acknowledgements = [], []

    async def injected(task, payloads, **kwargs):
        kwargs["initializer"](*kwargs["initargs"])
        for request in payloads:
            requests.append(request.asset.id)
            if failed and request.index == 0:
                if fault == "source":
                    result = normalization.NormalizedAssetResult(
                        request.index, request.asset.id, request.asset.content_hash,
                        request.asset.normalized_hash or request.asset.content_hash,
                        failure_code="normalization_source_identity_mismatch",
                    )
                    outcome = SlotOutcome(request.index, value=result)
                else:
                    error = (
                        WorkerDeadlineExceeded("work") if fault == "timeout"
                        else WorkerResourceError("asset_os_memory_limit")
                    )
                    outcome = SlotOutcome(request.index, error=error)
            else:
                outcome = SlotOutcome(request.index, value=await asyncio.to_thread(task, request))
            acknowledgements.append(await kwargs["on_result"](outcome))

    monkeypatch.setattr(normalization, "run_configured_asset_slots", injected)
    partial = await _run(paths, config)
    assert not partial.completeness.is_complete
    assert partial.assets[0].content == paths[0].read_bytes()
    assert partial.assets[0].normalized_hash is None
    assert partial.assets[1].normalized_hash is not None
    assert acknowledgements[0] is False
    store = FindingStore(config.cache_dir / config.job_id)
    checkpoint = await store.get_checkpoint()
    assert checkpoint.stage == "collect"
    assert checkpoint.stage_state["normalize_complete_assets"] == [partial.assets[1].id]
    assert set(checkpoint.stage_state["analyze_complete_assets"]) == {
        asset.id for asset in partial.assets
    }

    failed = False
    requests.clear()
    config.resume = True
    analyzed = []
    original_analysis = execution.run_configured_asset_slots

    async def capture(task, payloads, **kwargs):
        def observed():
            for payload in payloads:
                analyzed.append(payload[1].id)
                yield payload

        return await original_analysis(task, observed(), **kwargs)

    monkeypatch.setattr(execution, "run_configured_asset_slots", capture)
    if fault == "source":
        original_write = FindingStore.store_checkpoint

        async def interrupt_repaired_normalization(store, snapshot):
            await original_write(store, snapshot)
            if len(snapshot.stage_state.get("normalize_complete_assets", [])) == 2:
                raise asyncio.CancelledError("repaired normalization before analysis")

        monkeypatch.setattr(FindingStore, "store_checkpoint", interrupt_repaired_normalization)
        with pytest.raises(asyncio.CancelledError):
            await _run(paths, config)
        checkpoint = await store.get_checkpoint()
        assert checkpoint.stage_state["analyze_complete_assets"] == [partial.assets[1].id]
        assert not analyzed
        monkeypatch.setattr(FindingStore, "store_checkpoint", original_write)
    resumed = await _run(paths, config)
    assert requests == analyzed == [partial.assets[0].id]
    assert resumed.completeness.is_complete
    fresh = await _run(paths, _config(tmp_path, "fresh"))
    assert _signature(resumed) == _signature(fresh)
    assert [asset.content for asset in resumed.assets] == [asset.content for asset in fresh.assets]


async def test_durable_normalization_prefix_is_not_repeated_after_cancel(tmp_path, monkeypatch):
    paths = _sources(tmp_path, count=3)
    config = _config(tmp_path, "cancel")
    original_write = FindingStore.store_checkpoint

    async def interrupt(store, checkpoint):
        await original_write(store, checkpoint)
        if checkpoint.stage_state.get("normalize_complete_assets"):
            raise asyncio.CancelledError("after first normalized checkpoint")

    monkeypatch.setattr(FindingStore, "store_checkpoint", interrupt)
    with pytest.raises(asyncio.CancelledError):
        await _run(paths, config)
    monkeypatch.setattr(FindingStore, "store_checkpoint", original_write)
    checkpoint = await FindingStore(config.cache_dir / config.job_id).get_checkpoint()
    completed = checkpoint.stage_state["normalize_complete_assets"]
    assert checkpoint.stage == "collect" and len(completed) == 1
    original_normalize = normalization.run_isolated_normalization
    dispatched = []

    async def capture(assets, **kwargs):
        dispatched.extend(asset.id for asset in assets)
        return await original_normalize(assets, **kwargs)

    monkeypatch.setattr(normalization, "run_isolated_normalization", capture)
    config.resume = True
    resumed = await _run(paths, config)
    assert resumed.completeness.is_complete
    assert len(dispatched) == 2 and not set(dispatched).intersection(completed)
    fresh = await _run(paths, _config(tmp_path, "fresh"))
    assert _signature(resumed) == _signature(fresh)
