"""Offline ownership/compatibility tests, not performance measurements."""

import asyncio
import hashlib
import json
import pickle
from dataclasses import replace
from types import SimpleNamespace

import httpx
import pytest

from bundleInspector.config import Config
from bundleInspector.core import asset_analysis
from bundleInspector.core import orchestrator as orchestration
from bundleInspector.core import remote_asset_lifetime as lifetime
from bundleInspector.core import remote_asset_parse as parsing
from bundleInspector.core.asset_analyzer import VirtualSourceOutcome
from bundleInspector.core.performance_metrics import PerformanceCollector, activate_collector
from bundleInspector.core.progress import PipelineStage
from bundleInspector.normalizer.sourcemap import SourceMapResolver
from bundleInspector.storage.artifact_store import ArtifactStore
from bundleInspector.storage.atomic import UnsafePathError
from bundleInspector.storage.models import JSAsset, JSReference, PipelineCheckpoint
from bundleInspector.storage.source_reference import SourceReference, SourceUnavailable
from bundleInspector.storage.sourcemap_reference import SourceMapUnavailable
from tests.fixtures.report_rows import comparable_metadata


def _config(tmp_path, name, *, isolated=True, workers=1):
    return Config(
        cache_dir=tmp_path / "cache", job_id=name,
        scope={"allowed_domains": ["example.test"]},
        crawler={"use_headless": False, "rate_limit": 0, "max_concurrent": 2},
        parser={"beautify": True, "resolve_sourcemaps": True},
        performance={"execution": "isolated" if isolated else "legacy", "workers": workers},
    )


def _asset(index=0, *, content=None):
    content = content if content is not None else (
        f'/* PRIVATE-JS-BODY-{index} */const n={index};fetch("/generated-{index}");'.encode()
    )
    return JSAsset(
        id=f"fixture-{index}", url=f"https://example.test/app-{index}.js",
        content=content, content_hash=hashlib.sha256(content).hexdigest(), size=len(content),
    )


def _map(kind="plain"):
    data = {
        "version": 3, "sources": ["source.ts"], "names": [], "mappings": "AAAA",
        "sourcesContent": ['/* PRIVATE-MAP-BODY */fetch("/mapped");'],
    }
    if kind == "sections":
        data = {"version": 3, "sections": [{"offset": {"line": 0, "column": 0}, "map": data}]}
    info = SourceMapResolver().parse_content(json.dumps(data), url="https://example.test/app.js.map")
    assert info is not None
    if kind == "supplemental":
        info.supplemental_sources["extra.ts"] = '/* PRIVATE-SUPPLEMENT */fetch("/supplemental");'
    return info


@pytest.fixture(autouse=True)
def offline(monkeypatch):
    def forbidden(*_args, **_kwargs):
        raise AssertionError("this fixture must not access a network")

    monkeypatch.setattr(httpx.AsyncClient, "send", forbidden)

    async def noop(_self):
        pass

    monkeypatch.setattr(SourceMapResolver, "setup", noop)
    monkeypatch.setattr(SourceMapResolver, "teardown", noop)


def _resolver(monkeypatch, kind):
    async def resolve(_self, _content, _url):
        return _map(kind)

    monkeypatch.setattr(SourceMapResolver, "resolve", resolve)


async def _stored(owner, index=0, kind="supplemental"):
    asset = _asset(index)
    parsed = _map(kind)
    asset.has_sourcemap = True
    asset.sourcemap_content = parsed.content.encode()
    owner._sourcemaps[asset.content_hash] = parsed
    assert await owner._persist_asset(asset)
    return asset


def _signature(findings):
    return sorted(
        # Correlation edge IDs, like finding IDs, are new UUIDs on every run.
        # Preserve their count and compare all other public fields and values.
        [json.dumps({**finding.model_dump(
            mode="json", exclude={"id", "created_at", "correlation_ids"},
        ), "metadata": comparable_metadata(finding, findings),
            "correlation_count": len(finding.correlation_ids)}, sort_keys=True)
         for finding in findings],
    )


@pytest.mark.parametrize("kind", ["plain", "sections", "supplemental"])
async def test_snapshot_roundtrip_keeps_all_mapping_fields_and_is_encrypted(tmp_path, kind):
    store = ArtifactStore(tmp_path / "artifacts")
    asset, info = _asset(), _map(kind)
    reference = await lifetime.SourceMapSnapshotReference.store(store, asset, info)
    assert (await reference.load(store, asset)).to_dict() == info.to_dict()
    assert lifetime.SourceMapSnapshotReference.from_dict(reference.to_dict()) == reference
    assert b"PRIVATE-MAP-BODY" not in pickle.dumps(reference)
    path = store.base_path / "sourcemap" / f"{asset.content_hash}_{reference.map_digest[:16]}.map"
    assert path.read_bytes().startswith(b"BIC1")
    assert b"PRIVATE-MAP-BODY" not in path.read_bytes()
    assert reference.size > len(info.content.encode())


@pytest.mark.parametrize("mutation", ["id", "hash", "size", "digest", "missing", "corrupt"])
async def test_snapshot_rejects_wrong_binding_full_digest_and_artifact_loss(tmp_path, mutation):
    store = ArtifactStore(tmp_path / "artifacts")
    asset = _asset()
    reference = await lifetime.SourceMapSnapshotReference.store(store, asset, _map())
    path = store.base_path / "sourcemap" / f"{asset.content_hash}_{reference.map_digest[:16]}.map"
    if mutation == "id":
        asset.id = "other"
    elif mutation == "hash":
        asset.content_hash = "f" * 64
    elif mutation == "size":
        reference = replace(reference, size=reference.size + 1)
    elif mutation == "digest":
        reference = replace(reference, map_digest=reference.map_digest[:16] + "f" * 48)
    elif mutation == "missing":
        path.unlink()  # This fixture's own generated encrypted artifact only.
    else:
        path.write_bytes(b"invalid encrypted map")
    with pytest.raises(SourceMapUnavailable, match="asset_sourcemap_unavailable"):
        await reference.load(store, asset)


@pytest.mark.parametrize("data", [
    {}, {"bundleinspector_snapshot": 2}, {"bundleinspector_snapshot": True},
    {"bundleinspector_snapshot": 1, "asset_id": "x", "content_hash": "../x",
     "map_digest": "a" * 64, "size": 1},
])
def test_invalid_checkpoint_descriptor_is_not_an_empty_map(data):
    with pytest.raises(SourceMapUnavailable):
        lifetime.SourceMapSnapshotReference.from_dict(data)


@pytest.mark.parametrize("error", [MemoryError(), UnsafePathError("fixture")])
async def test_snapshot_does_not_hide_fatal_storage_or_memory_errors(tmp_path, monkeypatch, error):
    store = ArtifactStore(tmp_path / "artifacts")
    asset = _asset()
    reference = await lifetime.SourceMapSnapshotReference.store(store, asset, _map())

    async def fail(*_args):
        raise error

    monkeypatch.setattr(store, "get_sourcemap_exact", fail)
    with pytest.raises(type(error)):
        await reference.load(store, asset)


@pytest.mark.parametrize("kind", ["plain", "sections", "supplemental"])
@pytest.mark.parametrize("workers", [1, 2])
async def test_download_normalize_parse_analyze_report_parity(tmp_path, monkeypatch, kind, workers):
    _resolver(monkeypatch, kind)

    async def run(isolated):
        owner = orchestration.Orchestrator(_config(
            tmp_path, "candidate" if isolated else "baseline", isolated=isolated, workers=workers,
        ))
        originals = [_asset(0), _asset(1)]
        original_bytes = {asset.id: asset.content for asset in originals}

        async def download(ref):
            return next(asset for asset in originals if asset.url == ref.url)

        monkeypatch.setattr(owner, "_download_js", download)
        assets = await owner._stage_download([JSReference(url=a.url) for a in originals])
        if isolated:
            assert all(a.content == b"" for a in assets)
            assert len(owner._asset_bodies.sources) == 2
        await owner._stage_normalize(assets)
        if isolated:
            assert all(a.content == b"" and a.sourcemap_content is None for a in assets)
            assert all(type(info) is lifetime.SourceMapSnapshotReference
                       for info in owner._sourcemaps.values())
            checkpoint = await owner._finding_store.get_checkpoint()
            assert "PRIVATE-MAP-BODY" not in checkpoint.model_dump_json()
            assert "PRIVATE-SUPPLEMENT" not in checkpoint.model_dump_json()
            for asset in assets:
                assert await owner._artifact_store.get_js(asset.content_hash) == original_bytes[asset.id]
        await owner._stage_parse(assets)
        findings = await owner._stage_analyze(assets)
        assert all(a.parse_success for a in assets)
        if isolated:
            assert all(a.content == b"" and a.sourcemap_content is None for a in assets)
        graph = await owner._stage_correlate(findings)
        report = await owner._stage_report([], assets, findings, graph)
        return report

    baseline = await run(False)
    parse_runner, analysis_runner = parsing.run_configured_asset_slots, orchestration.run_configured_asset_slots
    checked = []

    async def inspect(task, payloads, **kwargs):
        payloads = list(payloads)
        for payload in payloads:
            # FIX-R4T2 (R4-04): a script's request also carries what its sources' own items found
            # (analysis results, which quote the sources like every result and report does). The
            # parent still ships no body: check the request without them, and that they are results.
            carried = payload
            if isinstance(payload, lifetime.RemoteAnalysisRequest) and payload.virtual_source_outcomes:
                assert all(
                    type(outcome) is VirtualSourceOutcome
                    for outcome in payload.virtual_source_outcomes.outcomes.values()
                )
                carried = replace(payload, virtual_source_outcomes=None)
            assert b"PRIVATE-JS-BODY" not in pickle.dumps(carried)
            assert b"PRIVATE-MAP-BODY" not in pickle.dumps(carried)
            assert b"PRIVATE-SUPPLEMENT" not in pickle.dumps(carried)
            if isinstance(payload, lifetime.RemoteVirtualSourceRequest):
                # FIX-R4T2 (R4-04): an original source's own item carries no body; its worker
                # loads the map snapshot it references.
                expected = payload.sourcemap.size
            else:
                expected = payload.source.size
                if isinstance(payload, lifetime.RemoteAnalysisRequest):
                    expected += payload.payload[3].size
            assert kwargs["referenced_input_bytes"](payload) == expected
            checked.append(task.__name__)
        runner = parse_runner if task is parsing.parse_remote_asset_task else analysis_runner
        return await runner(task, payloads, **kwargs)

    monkeypatch.setattr(parsing, "run_configured_asset_slots", inspect)
    monkeypatch.setattr(orchestration, "run_configured_asset_slots", inspect)
    candidate = await run(True)
    # Two scripts parsed and analyzed; each original source of their maps by its own item (R4-04).
    assert checked.count("parse_remote_asset_task") == 2
    assert checked.count("analyze_remote_referenced_asset") == 2
    assert checked.count("analyze_remote_virtual_source") == len(checked) - 4 > 0
    assert _signature(candidate.findings) == _signature(baseline.findings)
    assert candidate.completeness == baseline.completeness
    assert [(a.content, a.sourcemap_content, a.content_hash, a.normalized_hash) for a in candidate.assets] == [
        (a.content, a.sourcemap_content, a.content_hash, a.normalized_hash) for a in baseline.assets
    ]


async def test_metadata_updates_never_write_evicted_markers_as_empty_sources(tmp_path, monkeypatch):
    owner = orchestration.Orchestrator(_config(tmp_path, "metadata"))
    asset = await _stored(owner)

    async def no_rewrite(*_args):
        raise AssertionError("stored bodies must not be rewritten")

    monkeypatch.setattr(owner._artifact_store, "store_js", no_rewrite)
    monkeypatch.setattr(owner._artifact_store, "store_sourcemap", no_rewrite)
    assert await owner._persist_asset(asset)
    assert await owner._persist_asset_metadata(asset)
    assert asset.content == b"" and asset.sourcemap_content is None
    restored = await owner._artifact_store.get_asset_meta(asset.content_hash)
    assert restored.size == asset.size and restored.sourcemap_hash == asset.sourcemap_hash


@pytest.mark.parametrize("phase", ["source", "metadata", "snapshot"])
async def test_storage_failure_keeps_recoverable_bodies_and_retry_state(tmp_path, monkeypatch, phase):
    owner = orchestration.Orchestrator(_config(tmp_path, "failure"))
    asset = _asset()
    parsed = _map("supplemental")
    asset.sourcemap_content = parsed.content.encode()
    owner._sourcemaps[asset.content_hash] = parsed
    raw = asset.content
    original_map_writer = owner._artifact_store.store_sourcemap

    async def fail(*args):
        if phase == "snapshot" and b'"schema":"remote_sourcemap_v1"' not in args[0]:
            return await original_map_writer(*args)
        raise OSError("fixture storage failure")

    monkeypatch.setattr(owner._artifact_store, {
        "source": "store_js", "metadata": "store_asset_meta", "snapshot": "store_sourcemap",
    }[phase], fail)
    owner.progress.start_stage(PipelineStage.NORMALIZE)
    assert not await owner._persist_asset(asset)
    assert owner._sourcemaps[asset.content_hash] is parsed
    if phase == "source":
        assert asset.content == raw and asset.sourcemap_content == parsed.content.encode()
        assert not owner._asset_bodies.sources and not owner._asset_bodies.maps
    else:
        assert asset.content == b"" and asset.sourcemap_content is None
        assert set(owner._asset_bodies.sources) == {asset.id}
        assert set(owner._asset_bodies.maps) == {asset.id}
        await owner._asset_bodies.materialize_report(asset, owner._artifact_store)
        assert asset.content == raw and asset.sourcemap_content == parsed.content.encode()
    assert "download" in owner._retry_barriers


@pytest.mark.parametrize("phase", ["parse", "analyze"])
@pytest.mark.parametrize("kind", ["source", "snapshot", "raw_map"])
async def test_missing_artifact_is_partial_and_healthy_sibling_survives(tmp_path, phase, kind):
    owner = orchestration.Orchestrator(_config(tmp_path, "missing", workers=2))
    assets = [await _stored(owner, index) for index in range(2)]
    failed, healthy = assets
    if kind == "source":
        path = owner._artifact_store.base_path / "js" / f"{failed.content_hash}.js"
    else:
        reference = (owner._sourcemaps[failed.content_hash] if kind == "snapshot"
                     else owner._asset_bodies.maps[failed.id])
        path = owner._artifact_store.base_path / "sourcemap" / f"{failed.content_hash}_{reference.map_digest[:16]}.map"
    path.unlink()  # One fixture-owned encrypted artifact, not a workspace path.
    if phase == "parse":
        await owner._stage_parse(assets)
        completed = owner._parse_stage_state["parse_complete_hashes"]
    else:
        findings = await owner._stage_analyze(assets)
        assert any(f.extracted_value == "/generated-1" for f in findings)
        completed = owner._analyze_stage_state["analyze_complete_hashes"]
    assert completed == [healthy.content_hash]
    assert failed.content_hash not in completed
    assert owner._completeness_issues and "normalize" in owner._retry_barriers
    assert not owner._build_completeness().is_complete


async def test_checkpoint_interruption_restores_references_and_only_remaining_parse(tmp_path, monkeypatch):
    config = _config(tmp_path, "resume")
    first = orchestration.Orchestrator(config)
    assets = [await _stored(first, index) for index in range(3)]
    original_commit = first._store_checkpoint

    async def interrupt(*args, **kwargs):
        await original_commit(*args, **kwargs)
        raise asyncio.CancelledError()

    monkeypatch.setattr(first, "_store_checkpoint", interrupt)
    with pytest.raises(asyncio.CancelledError):
        await first._stage_parse(assets)
    checkpoint = await first._finding_store.get_checkpoint()
    completed = set(checkpoint.stage_state["parse_complete_hashes"])
    assert len(completed) == 1
    second = orchestration.Orchestrator(config)
    restored = await second._restore_assets(checkpoint.asset_hashes)
    await second._restore_checkpoint_mappings(checkpoint)
    assert all(a.content == b"" and a.sourcemap_content is None for a in restored)
    assert all(type(value) is lifetime.SourceMapSnapshotReference for value in second._sourcemaps.values())
    await second._restore_parse_results(restored, completed)
    original_runner = parsing.run_configured_asset_slots
    dispatched = []

    async def inspect(task, payloads, **kwargs):
        payloads = list(payloads)
        dispatched.extend(p.content_hash for p in payloads)
        assert all(p.content is None and p.source is not None for p in payloads)
        return await original_runner(task, payloads, **kwargs)

    monkeypatch.setattr(parsing, "run_configured_asset_slots", inspect)
    await second._stage_parse(restored, completed)
    assert set(dispatched) == {a.content_hash for a in assets} - completed
    assert set(second._parse_stage_state["parse_complete_hashes"]) == {a.content_hash for a in assets}
    assert (await second._sourcemaps[restored[0].content_hash].load(
        second._artifact_store, restored[0],
    )).supplemental_sources == _map("supplemental").supplemental_sources


async def test_old_full_map_checkpoint_remains_readable_and_is_offloaded(tmp_path):
    owner = orchestration.Orchestrator(_config(tmp_path, "old"))
    asset = await _stored(owner)
    owner._assets = [asset]
    info = _map("supplemental")
    checkpoint = PipelineCheckpoint(job_id=owner.job_id, sourcemaps={asset.content_hash: info.to_dict()})
    await owner._restore_checkpoint_mappings(checkpoint)
    reference = owner._sourcemaps[asset.content_hash]
    assert type(reference) is lifetime.SourceMapSnapshotReference
    assert (await reference.load(owner._artifact_store, asset)).to_dict() == info.to_dict()
    assert checkpoint.sourcemaps[asset.content_hash] == reference.to_dict()


@pytest.mark.parametrize("observed", [False, True])
async def test_referenced_bytes_are_admitted_even_with_observer_wrapper(tmp_path, observed):
    config = _config(tmp_path, "reservation")
    config.performance.controller_reserve_mib = 1
    config.performance.worker_reserve_mib = 1
    config.performance.job_memory_mib = 3
    config.performance.input_memory_multiplier = 32
    # F-05 §10: a first-party asset over the budget runs alone by default; this pins the refusal.
    config.crawler.first_party_unbounded = False
    owner = orchestration.Orchestrator(config)
    asset = _asset(content=b"/*" + b"x" * 100_000 + b"*/const value = 1;")
    assert await owner._persist_asset(asset)
    collector = PerformanceCollector() if observed else None
    with activate_collector(collector):
        await owner._stage_parse([asset])
        await owner._stage_analyze([asset])
    assert not asset.parse_success
    assert "asset_memory_admission_limit" in {issue.code for issue in owner._completeness_issues}
    assert owner._parse_stage_state["parse_complete_hashes"] == []
    assert owner._analyze_stage_state["analyze_complete_hashes"] == []


async def test_normalization_does_not_parse_empty_marker_after_source_loss(tmp_path, monkeypatch):
    _resolver(monkeypatch, "plain")
    owner = orchestration.Orchestrator(_config(tmp_path, "normalize-missing"))
    asset = await _stored(owner)
    (owner._artifact_store.base_path / "js" / f"{asset.content_hash}.js").unlink()
    await owner._stage_normalize([asset])
    assert owner._normalize_stage_state["normalize_complete_hashes"] == []
    assert "crawl" in owner._retry_barriers
    snapshot = await owner._finding_store.get_checkpoint()
    assert snapshot.stage == "crawl"
    assert snapshot.stage_state["normalize_complete_hashes"] == []
    with pytest.raises(SourceUnavailable):
        await owner._asset_bodies.materialize_source(asset, owner._artifact_store)


@pytest.mark.parametrize("phase", ["parse", "analyze"])
async def test_full_pipeline_map_checkpoint_resume(tmp_path, monkeypatch, phase):
    _resolver(monkeypatch, "supplemental")

    async def prepare(owner):
        async def crawl(*_args):
            return [JSReference(url=_asset().url)]

        async def download(_ref):
            return _asset()

        monkeypatch.setattr(owner, "_stage_crawl", crawl)
        monkeypatch.setattr(owner, "_download_js", download)

    baseline_owner = orchestration.Orchestrator(_config(tmp_path, "baseline", isolated=False))
    await prepare(baseline_owner)
    baseline = await baseline_owner.run(["https://example.test/"])
    first = orchestration.Orchestrator(_config(tmp_path, "resume"))
    await prepare(first)

    async def cancel(*_args, **_kwargs):
        raise asyncio.CancelledError()

    monkeypatch.setattr(first, "_stage_analyze" if phase == "parse" else "_stage_correlate", cancel)
    with pytest.raises(asyncio.CancelledError):
        await first.run(["https://example.test/"])
    checkpoint = await first._finding_store.get_checkpoint()
    assert checkpoint.stage == phase
    assert all("bundleinspector_snapshot" in data for data in checkpoint.sourcemaps.values())
    config = _config(tmp_path, "resume")
    config.resume = True
    second = orchestration.Orchestrator(config)

    def no_replay(*_args, **_kwargs):
        raise AssertionError("completed source/normalize work was replayed")

    monkeypatch.setattr(second, "_stage_download", no_replay)
    monkeypatch.setattr(second, "_stage_normalize", no_replay)
    if phase == "analyze":
        monkeypatch.setattr(second, "_stage_analyze", no_replay)
    report = await second.run(["https://example.test/"])
    assert _signature(report.findings) == _signature(baseline.findings)
    assert report.completeness == baseline.completeness
    assert report.assets[0].content == baseline.assets[0].content
    assert report.assets[0].sourcemap_content == baseline.assets[0].sourcemap_content


async def test_missing_raw_map_at_restart_requires_normalization_repair(tmp_path):
    config = _config(tmp_path, "resume-map-loss")
    first = orchestration.Orchestrator(config)
    asset = await _stored(first)
    path = first._artifact_store.base_path / "sourcemap" / f"{asset.content_hash}_{asset.sourcemap_hash}.map"
    path.unlink()
    second = orchestration.Orchestrator(config)
    restored = await second._restore_assets([asset.content_hash])
    assert restored and restored[0].content == b""
    assert asset.content_hash in second._resume_missing_normalized_hashes
    assert "download" in second._retry_barriers
    assert "asset_sourcemap_unavailable" in {issue.code for issue in second._completeness_issues}


@pytest.mark.parametrize("kind", ["source", "snapshot"])
@pytest.mark.parametrize("fault", ["missing", "memory", "unsafe"])
def test_child_input_failures_do_not_analyze_empty_input_or_retain_ir(monkeypatch, kind, fault):
    asset = _asset()
    source = SourceReference.from_asset(asset)
    asset.content = b""
    parsed = lifetime.SourceMapSnapshotReference(asset.id, asset.content_hash, "a" * 64, 10)

    async def read(*_args):
        if fault == "memory":
            raise MemoryError()
        if fault == "unsafe":
            raise UnsafePathError("fixture")
        return None

    def no_analysis(*_args):
        raise AssertionError("failed input must not reach the analyzer")

    analyzer = SimpleNamespace(ir_builder=SimpleNamespace(_current_ir=object()))
    monkeypatch.setattr(asset_analysis, "_ANALYZER", analyzer)
    monkeypatch.setattr(lifetime, "_artifacts", SimpleNamespace(get_js_exact=read, get_sourcemap_exact=read))
    monkeypatch.setattr(lifetime, "analyze_asset_task_with_telemetry", no_analysis)
    request = lifetime.RemoteAnalysisRequest(
        (0, asset, None, parsed if kind == "snapshot" else None, Config()),
        source if kind == "source" else None,
    )
    if fault == "memory":
        with pytest.raises(MemoryError):
            lifetime.analyze_remote_referenced_asset(request)
    else:
        result = lifetime.analyze_remote_referenced_asset(request)
        assert type(result) is lifetime.RemoteInputFailure
        assert result.fatal == (fault == "unsafe")
        if fault == "missing":
            assert result.code == ("asset_source_unavailable" if kind == "source"
                                   else "asset_sourcemap_unavailable")
    assert analyzer.ir_builder._current_ir is None and asset.content == b""
