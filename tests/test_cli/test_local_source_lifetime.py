"""Offline source-lifetime contracts, not RSS or elapsed-time benchmarks."""

import asyncio
import hashlib
import pickle

import httpx
import pytest

import bundleInspector.cli as cli
from bundleInspector.config import Config
from bundleInspector.core import asset_executor
from bundleInspector.core import local_asset_execution as execution
from bundleInspector.core import performance_metrics as metrics
from bundleInspector.storage.artifact_store import ArtifactStore
from bundleInspector.storage.finding_store import FindingStore
from bundleInspector.storage.source_reference import SourceReference


def _config(tmp_path, name="source", **parser):
    return Config(
        cache_dir=tmp_path / "cache", job_id=name, parser=parser,
        performance={"execution": "isolated", "worker_start_timeout_s": 30.0},
    )


async def _run(paths, config):
    return await cli._run_local_analysis(
        [str(path) for path in paths], recursive=False, include_json=False,
        verbose=False, quiet=True, config=config,
    )


@pytest.fixture(autouse=True)
def no_network(monkeypatch):
    def forbidden(*_args, **_kwargs):
        raise AssertionError("offline fixture must not use network")

    monkeypatch.setattr(httpx.AsyncClient, "send", forbidden)


def _signature(report):
    return sorted(
        (finding.rule_id, finding.extracted_value, finding.evidence.line,
         finding.evidence.original_line, finding.evidence.file_hash)
        for finding in report.findings
    )


@pytest.mark.parametrize("beautify", [True, False])
async def test_sources_evicted_during_collection_and_analysis_but_report_preserved(
    tmp_path, monkeypatch, beautify,
):
    paths = [tmp_path / f"source-{index}.js" for index in range(3)]
    marker = "unique-source-body-marker-" * 500
    for index, path in enumerate(paths):
        path.write_text(f'/* {marker} */fetch("/local-{index}");', encoding="utf-8")
    admitted, checkpoints, dispatched, metadata = [], [], [], []
    original_record = cli.record_local_asset
    original_checkpoint = FindingStore.store_checkpoint
    original_runner = execution.run_configured_asset_slots
    original_metadata = ArtifactStore.store_asset_meta
    original_js = ArtifactStore.store_js

    def record(asset, status):
        if status == "admitted":
            assert asset.content
            admitted.append(asset)
        original_record(asset, status)

    async def checkpoint(store, snapshot):
        if admitted:
            assert all(asset.content == b"" for asset in admitted)
            checkpoints.append(snapshot.stage)
        return await original_checkpoint(store, snapshot)

    async def metadata_write(store, asset):
        assert hashlib.sha256(asset.content).hexdigest() == (
            asset.normalized_hash or asset.content_hash
        )
        assert asset.content and len(asset.content) == asset.size
        metadata.append(asset.id)
        return await original_metadata(store, asset)

    async def js_write(store, content, url):
        assert content  # No synthetic empty body ever reaches durable storage.
        return await original_js(store, content, url)

    async def runner(task, payloads, **kwargs):
        def capture():
            for payload in payloads:
                assert len(payload) == 5 and type(payload[4]) is SourceReference
                assert all(asset.content == b"" for asset in admitted)
                assert payload[1].content == b""
                assert payload[1].sourcemap_content is None
                assert marker.encode() not in pickle.dumps(payload)
                assert kwargs["referenced_input_bytes"](payload) == payload[1].size
                dispatched.append(payload[1].id)
                yield payload

        return await original_runner(task, capture(), **kwargs)

    monkeypatch.setattr(cli, "record_local_asset", record)
    monkeypatch.setattr(FindingStore, "store_checkpoint", checkpoint)
    monkeypatch.setattr(ArtifactStore, "store_asset_meta", metadata_write)
    monkeypatch.setattr(ArtifactStore, "store_js", js_write)
    monkeypatch.setattr(execution, "run_configured_asset_slots", runner)
    config = _config(tmp_path, beautify=beautify, resolve_sourcemaps=False)
    report = await _run(paths, config)
    assert report.completeness.is_complete and len(dispatched) == 3
    assert "collect" in checkpoints and "analyze" in checkpoints
    assert len(metadata) == 9
    store = ArtifactStore(config.cache_dir / config.job_id / "artifacts")
    for asset in report.assets:
        assert marker.encode() in asset.content
        assert await store.get_js(asset.normalized_hash or asset.content_hash) == asset.content
        assert await store.get_js(asset.content_hash) == paths[int(asset.url[-4])].read_bytes()


@pytest.mark.parametrize("fault", ["missing", "corrupt"])
async def test_worker_source_loss_is_partial_and_never_completed(tmp_path, monkeypatch, fault):
    paths = [tmp_path / f"asset-{index}.js" for index in range(2)]
    for index, path in enumerate(paths):
        path.write_text(f'fetch("/source-{index}");', encoding="utf-8")
    config = _config(tmp_path)
    original = execution.run_local_isolated_analysis

    async def damage(assets, **kwargs):
        reference = kwargs["source_references"][assets[0].id]
        path = kwargs["artifact_path"] / "js" / f"{reference.source_hash}.js"
        assert path.is_file()
        if fault == "missing":
            path.rename(path.with_suffix(".held"))
        else:
            sealed = bytearray(path.read_bytes())
            sealed[-1] ^= 1
            path.write_bytes(sealed)
        return await original(assets, **kwargs)

    monkeypatch.setattr(execution, "run_local_isolated_analysis", damage)
    report = await _run(paths, config)
    assert not report.completeness.is_complete
    assert "asset_source_unavailable" in {issue.code for issue in report.completeness.issues}
    assert {finding.extracted_value for finding in report.findings} == {"/source-1"}
    snapshot = await FindingStore(config.cache_dir / config.job_id).get_checkpoint()
    assert len(snapshot.stage_state["analyze_complete_assets"]) == 1
    assert report.assets[0].id not in snapshot.stage_state["analyze_complete_assets"]


async def test_failed_source_persistence_retains_real_body_and_retry_barrier(tmp_path, monkeypatch):
    source = tmp_path / "failed.js"
    source.write_text('fetch("/source-kept");', encoding="utf-8")
    config = _config(tmp_path, beautify=False, resolve_sourcemaps=False)

    async def failed(*_args, **_kwargs):
        raise OSError("fixture disk unavailable")

    original = execution.run_local_isolated_analysis

    async def inspect(assets, **kwargs):
        assert not kwargs["source_references"]
        assert assets[0].content == source.read_bytes()
        return await original(assets, **kwargs)

    monkeypatch.setattr(ArtifactStore, "store_js", failed)
    monkeypatch.setattr(execution, "run_local_isolated_analysis", inspect)
    report = await _run([source], config)
    assert report.findings and not report.completeness.is_complete
    assert report.assets[0].content == source.read_bytes()
    snapshot = await FindingStore(config.cache_dir / config.job_id).get_checkpoint()
    assert snapshot.stage == "collect" and not snapshot.stage_state["analyze_complete_assets"]


@pytest.mark.parametrize("observed", [False, True])
async def test_reference_reservation_survives_optional_worker_observation(
    tmp_path, monkeypatch, observed,
):
    source = tmp_path / "reserved.js"
    source.write_text("/*" + "r" * 40000 + "*/ const n=1;", encoding="utf-8")
    config = _config(tmp_path, beautify=False, resolve_sourcemaps=False)
    config.performance.job_memory_mib = 769  # 1 MiB after idle/controller reservation.
    collector = metrics.PerformanceCollector() if observed else None

    def forbidden(*_args, **_kwargs):
        raise AssertionError("unadmittable source must not spawn")

    monkeypatch.setattr(asset_executor, "ProcessPoolExecutor", forbidden)
    with metrics.activate_collector(collector):
        report = await _run([source], config)
    assert "asset_memory_admission_limit" in {issue.code for issue in report.completeness.issues}
    assert not report.assets[0].parse_success
    assert report.assets[0].content == source.read_bytes()


async def test_uncommitted_normalization_replays_original_source_and_observed_resume(
    tmp_path, monkeypatch,
):
    source = tmp_path / "resume.js"
    source.write_text('function n(){fetch("/resumed-source");}', encoding="utf-8")
    config = _config(tmp_path, resolve_sourcemaps=False)
    original = ArtifactStore.store_asset_meta
    normalized_seen = []

    async def interrupt(store, asset):
        await original(store, asset)
        if asset.normalized_hash is not None:
            normalized_seen.append(asset.normalized_hash)
            raise asyncio.CancelledError("uncommitted normalized source")

    monkeypatch.setattr(ArtifactStore, "store_asset_meta", interrupt)
    with pytest.raises(asyncio.CancelledError):
        await _run([source], config)
    monkeypatch.setattr(ArtifactStore, "store_asset_meta", original)
    snapshot = await FindingStore(config.cache_dir / config.job_id).get_checkpoint()
    assert snapshot.stage == "collect" and len(normalized_seen) == 1
    assert not snapshot.stage_state["local_asset_metadata"][0]["normalized_hash"]
    config.resume = True
    collector = metrics.PerformanceCollector()
    original_record = cli.record_local_asset
    admitted = []

    def record(asset, status):
        if status == "admitted":
            admitted.append(asset.content)
        original_record(asset, status)

    monkeypatch.setattr(cli, "record_local_asset", record)
    with metrics.activate_collector(collector):
        resumed = await _run([source], config)
    assert admitted == [source.read_bytes()]
    receipt = collector.finish()
    # Normalization and analysis now each execute in their own isolated pool.
    assert receipt["worker_observations"]["received"] == 2
    fresh = await _run([source], _config(tmp_path, "fresh", resolve_sourcemaps=False))
    assert _signature(resumed) == _signature(fresh)
    assert resumed.completeness == fresh.completeness
    assert resumed.assets[0].content == fresh.assets[0].content


async def test_duplicate_file_provenance_and_raw_report_stay_equivalent(tmp_path):
    paths = [tmp_path / "a.js", tmp_path / "b.js"]
    for path in paths:
        path.write_text('fetch("/same-source");', encoding="utf-8")
    config = _config(tmp_path)
    report = await _run(paths, config)
    assert report.completeness.is_complete
    assert len(report.assets) == 2
    assert {asset.url for asset in report.assets} == {path.as_uri() for path in paths}
    assert all(asset.content and asset.parse_success for asset in report.assets)
    assert len({asset.content for asset in report.assets}) == 1
