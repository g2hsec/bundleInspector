"""Memory policy wiring into existing local/remote durable-result contracts."""

import hashlib
import os

import httpx
import pytest

import bundleInspector.cli as cli
from bundleInspector.config import Config
from bundleInspector.core import asset_executor as executor
from bundleInspector.core.orchestrator import Orchestrator
from bundleInspector.storage.finding_store import FindingStore
from bundleInspector.storage.models import JSAsset
from bundleInspector.storage.worker_transport import WorkerResourceError


def _initialize():
    pass


def _task(value):
    return value


def _config(tmp_path, name, limit=512):
    return Config(
        cache_dir=tmp_path / "cache",
        job_id=name,
        parser={"beautify": False, "resolve_sourcemaps": False},
        performance={"execution": "isolated", "worker_memory_limit_mib": limit},
    )


def _asset():
    source = b'fetch("/fixture-memory-endpoint");'
    return JSAsset(
        url="https://example.test/app.js",
        content=source,
        content_hash=hashlib.sha256(source).hexdigest(),
        size=len(source),
    )


def _no_network(*_args, **_kwargs):
    raise AssertionError("fixture network is forbidden")


async def _local(source, config):
    return await cli._run_local_analysis(
        [str(source)],
        recursive=False,
        include_json=False,
        verbose=False,
        quiet=True,
        config=config,
    )


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "budget,requested,limit,expected",
    [
        (2048, 4, 512, 3),
        (1024, 2, 512, 1),
        (512, 1, 512, 0),
    ],
)
async def test_slot_caps_fit_job_budget_after_controller_reserve(
    tmp_path, monkeypatch, budget, requested, limit, expected
):
    seen = []

    async def capture(_task, _payloads, **kwargs):
        seen.append((kwargs["resources"].workers, kwargs["policy"].worker_memory_bytes))
        return []

    monkeypatch.setattr(executor, "run_isolated_slots", capture)
    monkeypatch.setattr(executor.os, "process_cpu_count", lambda: 64, raising=False)
    config = _config(tmp_path, "budget", limit)
    config.performance.job_memory_mib = budget
    config.performance.workers = requested
    await executor.run_configured_asset_slots(
        _task,
        ["fixture"],
        config=config,
        initializer=_initialize,
        initargs=(),
    )
    assert seen == [(expected, limit * 1024 * 1024)]


@pytest.mark.skipif(os.name != "nt", reason="Windows Job Object backend")
@pytest.mark.asyncio
async def test_capped_remote_parse_and_analysis_publish_real_results(tmp_path, monkeypatch):
    monkeypatch.setattr(httpx.AsyncClient, "send", _no_network)
    owner = Orchestrator(_config(tmp_path, "remote"))
    asset = _asset()
    await owner._artifact_store.store_js(asset.content, asset.url)
    monkeypatch.setattr(owner.parser, "parse", _no_network)
    monkeypatch.setattr(owner.ir_builder, "build", _no_network)
    await owner._stage_parse([asset])
    snapshot = await owner._finding_store.get_checkpoint()
    assert snapshot.stage_state["parse_complete_hashes"] == [asset.content_hash]
    findings = await owner._stage_analyze([asset])
    assert "/fixture-memory-endpoint" in {finding.extracted_value for finding in findings}
    assert owner._build_completeness().is_complete
    snapshot = await owner._finding_store.get_checkpoint()
    assert snapshot.stage_state["analyze_complete_hashes"] == [asset.content_hash]


@pytest.mark.skipif(os.name != "nt", reason="Windows Job Object backend")
@pytest.mark.asyncio
async def test_capped_local_results_match_uncapped_isolated_path(tmp_path, monkeypatch):
    monkeypatch.setattr(httpx.AsyncClient, "send", _no_network)
    source = tmp_path / "fixture.js"
    source.write_bytes(_asset().content)
    uncapped = await _local(source, _config(tmp_path, "uncapped", None))
    capped = await _local(source, _config(tmp_path, "capped"))

    def signature(report):
        return sorted(
            (
                finding.rule_id,
                finding.extracted_value,
                finding.severity.value,
                finding.confidence.value,
                finding.evidence.file_hash,
                finding.evidence.line,
            )
            for finding in report.findings
        )

    assert capped.findings and signature(capped) == signature(uncapped)
    assert capped.completeness == uncapped.completeness
    assert all(asset.parse_success and asset.ast_hash for asset in capped.assets)


@pytest.mark.asyncio
@pytest.mark.parametrize("path", ["local", "remote"])
async def test_unavailable_cap_is_partial_and_never_durably_complete(tmp_path, monkeypatch, path):
    def unavailable(_limit, **_kwargs):
        raise WorkerResourceError("asset_os_memory_limit_unavailable")

    monkeypatch.setattr(executor, "create_memory_job", unavailable)
    monkeypatch.setattr(httpx.AsyncClient, "send", _no_network)
    config = _config(tmp_path, "unavailable")
    if path == "local":
        source = tmp_path / "fixture.js"
        source.write_bytes(_asset().content)
        report = await _local(source, config)
        assert not report.completeness.is_complete
        assert "asset_os_memory_limit_unavailable" in {
            issue.code for issue in report.completeness.issues
        }
        snapshot = await FindingStore(config.cache_dir / config.job_id).get_checkpoint()
        assert snapshot.stage_state["analyze_complete_assets"] == []
    else:
        owner = Orchestrator(config)
        asset = _asset()
        await owner._stage_parse([asset])
        assert not asset.parse_success and asset.ast_hash is None
        snapshot = await owner._finding_store.get_checkpoint()
        assert snapshot.stage_state["parse_complete_hashes"] == []
    assert not snapshot.completeness.is_complete
    assert "asset_os_memory_limit_unavailable" in {
        issue.code for issue in snapshot.completeness.issues
    }
