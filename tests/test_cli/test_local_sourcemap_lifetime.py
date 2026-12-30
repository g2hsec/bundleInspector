"""Native offline map parity, ownership, resource reservation and restart."""

import asyncio
import base64
import json
import pickle
from urllib.parse import quote_from_bytes

import httpx
import pytest

import bundleInspector.cli as cli
from bundleInspector.config import Config
from bundleInspector.core import asset_executor
from bundleInspector.core import local_asset_execution as execution
from bundleInspector.core import performance_metrics as metrics
from bundleInspector.storage.artifact_store import ArtifactStore
from bundleInspector.storage.finding_store import FindingStore
from bundleInspector.storage.sourcemap_reference import ParsedSourceMapReference
from tests.fixtures.report_rows import comparable_metadata


def _config(tmp_path, name, *, isolated=True):
    return Config(
        cache_dir=tmp_path / "cache", job_id=name,
        performance={
            "execution": "isolated" if isolated else "legacy",
            "workers": 2, "worker_start_timeout_s": 30.0,
        },
    )


def _fixture(tmp_path, name="bundle", kind="external", padding=""):
    source = tmp_path / f"{name}.js"
    body = {
        "version": 3, "sources": [f"src/{name}.ts"], "sourceRoot": "../original/",
        "sourcesContent": [f'/*{padding}*/fetch("/mapped-{name}");'],
        "names": [], "mappings": "AAAA",
    }
    if kind == "sections":
        body = {"version": 3, "sections": [{"offset": {"line": 0, "column": 0}, "map": body}]}
    elif kind == "truncated":
        body["mappings"] = "g" * 20 + "A"
    elif kind == "latin1":
        body["sourcesContent"][0] = "// café\n" + body["sourcesContent"][0]
    raw = json.dumps(body).encode()
    if kind == "latin1":
        raw = json.dumps(body, ensure_ascii=False).encode("latin-1")
    if kind == "base64":
        reference = "data:application/json;base64," + base64.b64encode(raw).decode()
    elif kind == "percent":
        reference = "data:application/json," + quote_from_bytes(raw, safe="")
    else:
        reference = f"{name}.js.map"
        if kind == "malformed":
            raw = b"this-is-not-a-source-map"
        (tmp_path / reference).write_bytes(raw)
    source.write_text(f'fetch("/generated-{name}");\n//# sourceMappingURL={reference}', encoding="utf-8")
    return source, raw


async def _run(paths, config):
    return await cli._run_local_analysis(
        [str(path) for path in paths], recursive=False, include_json=False,
        verbose=False, quiet=True, config=config,
    )


def _signature(report):
    return sorted(
        [
            (finding.rule_id, finding.extracted_value,
             finding.evidence.model_dump(mode="json"),
             # Checkpoints use JSON: call_sites tuples restore as lists. Compare
             # the actual public JSON contract, preserving every field/value.
             comparable_metadata(finding, report.findings),
             finding.severity.value, finding.confidence.value)
            for finding in report.findings
        ],
        key=lambda row: json.dumps(row, sort_keys=True, default=str),
    )


def _differences(left, right, path=""):
    if isinstance(left, dict) and isinstance(right, dict):
        return [
            difference for key in left.keys() | right.keys()
            for difference in _differences(left.get(key), right.get(key), f"{path}.{key}")
        ]
    if isinstance(left, (list, tuple)) and isinstance(right, (list, tuple)) and len(left) == len(right):
        if type(left) is not type(right):
            return [(path, type(left).__name__, type(right).__name__)]
        return [
            difference for index, (first, second) in enumerate(zip(left, right, strict=True))
            for difference in _differences(first, second, f"{path}[{index}]")
        ]
    return [] if left == right else [(path, left, right)]


@pytest.fixture(autouse=True)
def offline(monkeypatch):
    def forbidden(*_args, **_kwargs):
        raise AssertionError("offline source-map test must not use network")

    monkeypatch.setattr(httpx.AsyncClient, "send", forbidden)


@pytest.mark.parametrize(
    "kind", ["external", "base64", "percent", "sections", "malformed", "truncated", "latin1"],
)
async def test_native_parity_parent_releases_raw_and_parsed_maps(tmp_path, monkeypatch, kind):
    marker = "unique-map-original-body-" * 500
    path, raw = _fixture(tmp_path, kind=kind, padding=marker)
    baseline = await _run([path], _config(tmp_path, "baseline", isolated=False))
    original = execution.run_local_isolated_analysis
    original_runner = execution.run_configured_asset_slots
    checked = []

    async def inspect(assets, **kwargs):
        assert all(asset.content == b"" and asset.sourcemap_content is None for asset in assets)
        maps = kwargs["sourcemaps"]
        assert bool(maps) == (kind != "malformed")
        assert all(type(value) is ParsedSourceMapReference for value in maps.values())
        checked.append(True)
        return await original(assets, **kwargs)

    async def runner(task, payloads, **kwargs):
        def captured():
            for payload in payloads:
                assert marker.encode() not in pickle.dumps(payload)
                if task is execution.analyze_local_virtual_source:
                    # FIX-R4T2 (R4-04): an original source's own item references the map artifact.
                    expected = len(raw)
                else:
                    expected = payload[4].size + (len(raw) if kind != "malformed" else 0)
                assert kwargs["referenced_input_bytes"](payload) == expected
                yield payload

        return await original_runner(task, captured(), **kwargs)

    monkeypatch.setattr(execution, "run_local_isolated_analysis", inspect)
    monkeypatch.setattr(execution, "run_configured_asset_slots", runner)
    config = _config(tmp_path, "candidate")
    report = await _run([path], config)
    assert checked == [True]
    assert _signature(report) == _signature(baseline)
    assert report.completeness == baseline.completeness
    assert report.assets[0].sourcemap_content == baseline.assets[0].sourcemap_content == raw
    assert report.assets[0].sourcemap_hash == baseline.assets[0].sourcemap_hash
    assert report.assets[0].content == baseline.assets[0].content
    if kind != "malformed":
        assert any(finding.metadata.get("virtual_source") for finding in report.findings)


async def test_collection_does_not_accumulate_map_bytes(tmp_path, monkeypatch):
    paths = [_fixture(tmp_path, name=f"bundle-{index}")[0] for index in range(3)]
    admitted = []
    original_record = cli.record_local_asset
    original_write = FindingStore.store_checkpoint

    def record(asset, status):
        if status == "admitted":
            assert asset.sourcemap_content
            admitted.append(asset)
        original_record(asset, status)

    async def checkpoint(store, snapshot):
        assert all(asset.sourcemap_content is None for asset in admitted)
        return await original_write(store, snapshot)

    monkeypatch.setattr(cli, "record_local_asset", record)
    monkeypatch.setattr(FindingStore, "store_checkpoint", checkpoint)
    report = await _run(paths, _config(tmp_path, "collection"))
    assert report.completeness.is_complete
    assert len(report.assets) == 3 and all(asset.sourcemap_content for asset in report.assets)


@pytest.mark.parametrize("fault", ["missing", "corrupt"])
async def test_lost_worker_map_is_partial_and_preserves_sibling_completion(tmp_path, monkeypatch, fault):
    mapped, _ = _fixture(tmp_path)
    sibling = tmp_path / "sibling.js"
    sibling.write_text('fetch("/healthy-sibling");', encoding="utf-8")
    original = execution.run_local_isolated_analysis

    async def damage(assets, **kwargs):
        reference = kwargs["sourcemaps"][assets[0].id].source
        path = kwargs["artifact_path"] / "sourcemap" / (
            f"{reference.content_hash}_{reference.map_digest[:16]}.map"
        )
        if fault == "missing":
            path.rename(path.with_suffix(".held"))
        else:
            sealed = bytearray(path.read_bytes())
            sealed[-1] ^= 1
            path.write_bytes(sealed)
        return await original(assets, **kwargs)

    monkeypatch.setattr(execution, "run_local_isolated_analysis", damage)
    config = _config(tmp_path, "lost")
    report = await _run([mapped, sibling], config)
    assert not report.completeness.is_complete
    assert "asset_sourcemap_unavailable" in {issue.code for issue in report.completeness.issues}
    assert {finding.extracted_value for finding in report.findings} == {"/healthy-sibling"}
    snapshot = await FindingStore(config.cache_dir / config.job_id).get_checkpoint()
    assert snapshot.stage_state["analyze_complete_assets"] == [report.assets[1].id]


async def test_failed_map_storage_preserves_raw_and_parsed_fallback(tmp_path, monkeypatch):
    path, raw = _fixture(tmp_path)
    original = execution.run_local_isolated_analysis

    async def failed(*_args, **_kwargs):
        raise OSError("fixture disk unavailable")

    async def inspect(assets, **kwargs):
        assert assets[0].sourcemap_content == raw
        assert type(kwargs["sourcemaps"][assets[0].id]) is not ParsedSourceMapReference
        return await original(assets, **kwargs)

    monkeypatch.setattr(ArtifactStore, "store_sourcemap", failed)
    monkeypatch.setattr(execution, "run_local_isolated_analysis", inspect)
    config = _config(tmp_path, "failed")
    report = await _run([path], config)
    assert not report.completeness.is_complete
    assert "/mapped-bundle" in {finding.extracted_value for finding in report.findings}
    assert report.assets[0].sourcemap_content == raw
    snapshot = await FindingStore(config.cache_dir / config.job_id).get_checkpoint()
    assert snapshot.stage == "collect" and snapshot.stage_state["analyze_complete_assets"] == []


@pytest.mark.parametrize("observed", [False, True])
async def test_map_size_is_reserved_with_and_without_observer(tmp_path, monkeypatch, observed):
    path, raw = _fixture(tmp_path, padding="m" * 40000)
    config = _config(tmp_path, "reserved")
    config.parser.beautify = False
    config.performance.workers = 1
    config.performance.job_memory_mib = 769  # 1 MiB after fixed reservation.
    collector = metrics.PerformanceCollector() if observed else None

    def forbidden(*_args, **_kwargs):
        raise AssertionError("unadmittable referenced map must not spawn")

    monkeypatch.setattr(asset_executor, "ProcessPoolExecutor", forbidden)
    with metrics.activate_collector(collector):
        report = await _run([path], config)
    assert "asset_memory_admission_limit" in {issue.code for issue in report.completeness.issues}
    assert report.assets[0].sourcemap_content == raw
    assert not report.assets[0].parse_success


async def test_interrupted_map_analysis_resumes_only_unfinished_assets(tmp_path, monkeypatch):
    paths = [_fixture(tmp_path, name=f"bundle-{index}", kind="base64")[0] for index in range(3)]
    config = _config(tmp_path, "resumed")
    config.performance.workers = 1
    original_write = FindingStore.store_checkpoint

    async def interrupt(store, snapshot):
        await original_write(store, snapshot)
        if snapshot.stage_state.get(execution._GROUPS_KEY):
            raise asyncio.CancelledError("after first durable map asset")

    monkeypatch.setattr(FindingStore, "store_checkpoint", interrupt)
    with pytest.raises(asyncio.CancelledError):
        await _run(paths, config)
    monkeypatch.setattr(FindingStore, "store_checkpoint", original_write)
    snapshot = await FindingStore(config.cache_dir / config.job_id).get_checkpoint()
    completed = snapshot.stage_state["analyze_complete_assets"]
    assert len(completed) == 1
    original_runner = execution.run_configured_asset_slots
    dispatched = []
    dispatched_sources = []

    async def runner(task, payloads, **kwargs):
        def recorded():
            for payload in payloads:
                if task is execution.analyze_local_virtual_source:
                    # FIX-R4T2 (R4-04): an original source's own item references the map, never
                    # its raw bytes.
                    assert type(payload.sourcemap) is ParsedSourceMapReference
                    assert payload.asset.sourcemap_content is None
                    dispatched_sources.append(payload.asset.id)
                else:
                    assert type(payload[3]) is ParsedSourceMapReference
                    assert payload[1].sourcemap_content is None
                    dispatched.append(payload[1].id)
                yield payload

        return await original_runner(task, recorded(), **kwargs)

    monkeypatch.setattr(execution, "run_configured_asset_slots", runner)
    config.resume = True
    resumed = await _run(paths, config)
    assert len(dispatched) == 2 and not set(dispatched).intersection(completed)
    # No source of a finished asset is analyzed again.
    assert set(dispatched_sources) <= set(dispatched)
    monkeypatch.setattr(execution, "run_configured_asset_slots", original_runner)
    fresh = await _run(paths, _config(tmp_path, "fresh"))
    assert _differences(_signature(resumed), _signature(fresh)) == []
    assert resumed.completeness == fresh.completeness
    assert [asset.sourcemap_content for asset in resumed.assets] == [
        asset.sourcemap_content for asset in fresh.assets
    ]
