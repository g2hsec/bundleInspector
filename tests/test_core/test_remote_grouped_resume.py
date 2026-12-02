"""Authenticated run/load resume retains only unchanged successful asset groups."""
from __future__ import annotations

import asyncio
import base64
import json

import pytest

from bundleInspector.config import Config
from bundleInspector.core import orchestrator as orchestration
from bundleInspector.core import remote_asset_lifetime as lifetime
from bundleInspector.core.asset_analyzer import VirtualSourceOutcome
from bundleInspector.core.asset_executor import SlotOutcome
from bundleInspector.core.progress import PipelineStage
from bundleInspector.core.remote_asset_lifetime import SourceMapSnapshotReference
from bundleInspector.core.remote_finding_groups import GROUPS_KEY
from bundleInspector.normalizer.sourcemap import SourceMapInfo
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.storage.analysis_finding_journal import AnalysisFindingIntegrityError
from bundleInspector.storage.models import (
    Category,
    Confidence,
    Evidence,
    Finding,
    JSAsset,
    Severity,
)

SEEDS = ["https://example.test/"]


async def _prepared_owner(tmp_path, *, mapped=False):
    config = Config(cache_dir=tmp_path / "c", temp_dir=tmp_path / "t", job_id="grouped",
                    performance={"execution": "isolated", "workers": 1},
                    crawler={"use_headless": False, "max_retries": 0})
    owner = orchestration.Orchestrator(config)
    owner._seed_urls = SEEDS
    assets = []
    for name in ("retry", "kept"):
        body = f"fetch('/{name}');".encode()
        if mapped and name == "kept":
            raw_map = json.dumps({"version": 3, "sources": ["kept.ts"],
                                  "sourcesContent": ["fetch('/mapped-kept');"],
                                  "names": [], "mappings": "AAAA"}).encode()
            body += b"\n//# sourceMappingURL=data:application/json;base64," + base64.b64encode(raw_map)
        asset = JSAsset(id=name, url=f"https://example.test/{name}.js", content=body, size=len(body))
        asset.compute_hash()
        parsed = parse_js(body.decode())
        asset.parse_success, asset.parser_used = parsed.success, parsed.parser_used
        assert parsed.success and parsed.ast
        asset.ast_hash = await owner._artifact_store.store_ast(parsed.ast, asset.content_hash)
        await owner._artifact_store.store_js(body, asset.url)
        await owner._artifact_store.store_asset_meta(asset)
        assets.append(asset)
    owner._assets = assets
    if mapped:
        # Exercise the actual normalizer/map preparation representation and
        # authenticated parse storage used by native isolated remote scans.
        await owner._stage_normalize(assets)
        await owner._stage_parse(assets)
        assert type(owner._sourcemaps[assets[1].content_hash]) is SourceMapSnapshotReference
    await owner._store_checkpoint(PipelineStage.PARSE, SEEDS, assets=assets, stage_state={
        "normalize_complete_hashes": [asset.content_hash for asset in assets],
        "parse_complete_hashes": [asset.content_hash for asset in assets],
    })
    return owner, assets


def _result(payload, *, virtual=False):
    index, asset, *_ = payload
    finding = Finding(id=f"finding-{asset.id}", rule_id="endpoint-fixture", category=Category.ENDPOINT,
                      severity=Severity.LOW, confidence=Confidence.HIGH, title=asset.id,
                      extracted_value=f"/{asset.id}", value_type="api_endpoint",
                      evidence=Evidence(file_url=asset.url,
                                        file_hash="virtual-source" if virtual else asset.content_hash,
                                        line=1))
    return index, True, [], asset.ast_hash, asset.parser_used, [finding], [], {}, ()


async def _sources_found_nothing(task, requests, on_result):
    """FIX-R4T2 (R4-04): a map's original sources are their own requests, before the scripts'. These
    fixtures fabricate the scripts' results, so each source item completes having found nothing."""
    if task is not lifetime.analyze_remote_virtual_source:
        return False
    for request in requests:
        await on_result(SlotOutcome(request.position, VirtualSourceOutcome("completed")))
    return True


async def _failed_attempt(owner, assets, monkeypatch, *, terminal, empty=False):
    async def initial(task, requests, *, on_result, **_kwargs):
        if await _sources_found_nothing(task, requests, on_result):
            return []
        requests = list(requests)
        success = _result(requests[1].payload, virtual=True)
        if empty:
            success = (*success[:5], [], *success[6:])
        await on_result(SlotOutcome(1, success))
        await on_result(SlotOutcome(0, error=TimeoutError("fixture retry")))
        if not terminal:
            raise asyncio.CancelledError()
    monkeypatch.setattr(orchestration, "run_configured_asset_slots", initial)
    if terminal:
        findings = await owner._stage_analyze(assets)
        graph = await owner._stage_correlate(findings)
        await owner._stage_classify(owner._findings, graph)
        await owner._stage_report(SEEDS, assets, owner._findings, graph)
    else:
        with pytest.raises(asyncio.CancelledError):
            await owner._stage_analyze(assets)
    return await owner._finding_store.get_checkpoint(referenced_findings=True)


async def _resume(owner, monkeypatch):
    config = owner.config.model_copy(update={"resume": True})
    resumed = orchestration.Orchestrator(config)
    received = []

    async def retry(task, requests, *, on_result, **_kwargs):
        if await _sources_found_nothing(task, requests, on_result):
            return []
        for request in requests:
            received.append(request.payload[1].id)
            await on_result(SlotOutcome(request.payload[0], _result(request.payload)))

    async def unexpected(*_args, **_kwargs):
        raise AssertionError("resume must not recrawl or download intact sources")

    monkeypatch.setattr(orchestration, "run_configured_asset_slots", retry)
    monkeypatch.setattr(resumed, "_stage_crawl", unexpected)
    monkeypatch.setattr(resumed, "_stage_download", unexpected)
    report = await resumed.run(SEEDS)
    return resumed, report, received


@pytest.mark.parametrize("terminal,mapped", [(False, False), (True, False), (True, True)],
                         ids=["interrupted", "partial-report", "native-map-partial-report"])
async def test_run_retries_failed_asset_and_preserves_successful_virtual_group(tmp_path, monkeypatch, terminal, mapped):
    owner, assets = await _prepared_owner(tmp_path, mapped=mapped)
    checkpoint = await _failed_attempt(owner, assets, monkeypatch, terminal=terminal)
    assert checkpoint.stage_state["analyze_complete_hashes"] == [assets[1].content_hash]
    assert GROUPS_KEY in checkpoint.stage_state
    resumed, report, received = await _resume(owner, monkeypatch)
    assert received == ["retry"]
    findings = list(resumed._findings)
    assert [finding.id for finding in findings] == ["finding-retry", "finding-kept"]
    assert findings[1].evidence.file_hash == "virtual-source"
    assert report.summary.total_findings == 2
    assert not any(issue.retryable and issue.stage == "analyze" for issue in report.completeness.issues)
    if mapped:
        assert type(resumed._sourcemaps[assets[1].content_hash]) is SourceMapSnapshotReference
        assert resumed._sourcemaps[assets[1].content_hash].to_dict() == owner._sourcemaps[assets[1].content_hash].to_dict()


@pytest.mark.parametrize("changed", ["normalized", "sourcemap", "order", "unbound"])
async def test_changed_input_or_unbound_groups_replay_conservatively(tmp_path, monkeypatch, changed):
    owner, assets = await _prepared_owner(tmp_path)
    checkpoint = await _failed_attempt(owner, assets, monkeypatch, terminal=False)
    if changed == "normalized":
        changed_asset = await owner._artifact_store.get_asset_meta(assets[1].content_hash)
        content = b"fetch('/changed-input');"
        changed_asset.normalized_hash, _ = await owner._artifact_store.store_js(content, changed_asset.url)
        changed_asset.content, changed_asset.size = content, len(content)
        await owner._artifact_store.store_asset_meta(changed_asset)
    elif changed == "sourcemap":
        checkpoint.sourcemaps[assets[1].content_hash] = SourceMapInfo(
            url=None, content=None, is_inline=True, sources=["changed.ts"],
            sources_content=["fetch('/changed-map');"], mappings="AAAA",
        ).to_dict()
        await owner._finding_store.store_checkpoint(checkpoint)
    elif changed == "order":
        checkpoint.asset_hashes.reverse()
        await owner._finding_store.store_checkpoint(checkpoint)
    else:
        state = checkpoint.stage_state[GROUPS_KEY]
        for key in ("binding_schema", "inputs", "finding_blocks"):
            state.pop(key)
        await owner._finding_store.store_checkpoint(checkpoint)
    resumed, report, received = await _resume(owner, monkeypatch)
    assert received == (["kept", "retry"] if changed == "order" else ["retry", "kept"])
    findings = list(resumed._findings)
    assert len(findings) == report.summary.total_findings == 2
    assert not any(finding.evidence.file_hash == "virtual-source" for finding in findings)


async def test_resume_config_signature_mismatch_does_not_reuse_groups(tmp_path, monkeypatch):
    owner, assets = await _prepared_owner(tmp_path)
    await _failed_attempt(owner, assets, monkeypatch, terminal=False)
    config = owner.config.model_copy(deep=True, update={"resume": True})
    config.parser.analysis_worker_timeout += 1
    resumed = orchestration.Orchestrator(config)
    assert await resumed._load_checkpoint(SEEDS) is None
    assert resumed._checkpoint_snapshot is None


async def test_empty_successful_group_is_reused_without_finding_pages(tmp_path, monkeypatch):
    owner, assets = await _prepared_owner(tmp_path)
    checkpoint = await _failed_attempt(owner, assets, monkeypatch, terminal=False, empty=True)
    assert checkpoint.finding_blocks == []
    resumed, report, received = await _resume(owner, monkeypatch)
    assert received == ["retry"]
    assert report.summary.total_findings == 1
    assert [finding.id for finding in resumed._findings] == ["finding-retry"]


async def test_raw_descriptor_authentication_failure_stops_before_analysis(tmp_path, monkeypatch):
    owner, assets = await _prepared_owner(tmp_path)
    checkpoint = await _failed_attempt(owner, assets, monkeypatch, terminal=True)
    block = checkpoint.stage_state[GROUPS_KEY]["finding_blocks"][0]
    block["sha256"] = "0" * 64
    await owner._finding_store.store_checkpoint(checkpoint)
    with pytest.raises(AnalysisFindingIntegrityError):
        await _resume(owner, monkeypatch)
