"""Completion order releases slots without changing report/resume ownership."""

import asyncio
import time
import weakref

import pytest

from bundleInspector.core import orchestrator as orchestration
from bundleInspector.core.asset_executor import SlotOutcome, WorkerFailure
from bundleInspector.core.remote_finding_groups import GROUPS_KEY
from tests.test_core.test_remote_analysis_prefix import _owner, _result
from tests.test_core.test_remote_checkpoint_schedule import _assets


def _initialize_completion_probe(*_args):
    pass


def _completion_probe(request):
    index = request.payload[0]
    release = request.payload[4].temp_dir / "short-assets-committed"
    if index == 0:
        deadline = time.monotonic() + 8
        while not release.exists():
            if time.monotonic() > deadline:
                raise RuntimeError("worker was not recycled before the first input")
            time.sleep(0.01)
    return _result(request.payload)


async def test_real_slots_commit_short_assets_before_slow_first_input(tmp_path, monkeypatch):
    owner = _owner(tmp_path, monkeypatch)
    owner.config.temp_dir = tmp_path
    assets = _assets(4)
    monkeypatch.setattr(orchestration, "analyze_remote_referenced_asset", _completion_probe)
    monkeypatch.setattr(orchestration, "initialize_remote_analysis_worker", _initialize_completion_probe)
    from bundleInspector.core import execution_policy

    monkeypatch.setattr(execution_policy, "effective_cpu_count", lambda: 2)
    original = owner._persist_asset_metadata
    commits = []

    async def metadata(asset):
        result = await original(asset)
        commits.append(asset.id)
        if len(commits) == 3:
            (tmp_path / "short-assets-committed").write_text("ready", encoding="ascii")
        return result

    monkeypatch.setattr(owner, "_persist_asset_metadata", metadata)
    findings = await owner._stage_analyze(assets)
    assert commits == [asset.id for asset in assets[1:]] + [assets[0].id]
    assert [finding.evidence.file_url for finding in findings] == [asset.url for asset in assets]
    checkpoint = await owner._finding_store.get_checkpoint(referenced_findings=True)
    assert len(checkpoint.stage_state["analyze_complete_hashes"]) == 4


async def test_completed_suffix_is_durable_and_reordered_after_resume(tmp_path, monkeypatch):
    owner = _owner(tmp_path, monkeypatch)
    assets = _assets(3)

    async def interrupted(_task, requests, *, on_result, ordered_delivery, **_kwargs):
        assert ordered_delivery is False
        requests = list(requests)
        result = _result(requests[2].payload)
        # Virtual source identity differs from its originating asset. Resume
        # must use the authenticated group, never infer ownership from this hash.
        result[5][0].evidence.file_hash = "virtual-source-hash"
        reference = weakref.ref(result[5][0])
        assert await on_result(SlotOutcome(2, result)) is True
        del result
        assert reference() is None
        raise asyncio.CancelledError()

    monkeypatch.setattr(orchestration, "run_configured_asset_slots", interrupted)
    with pytest.raises(asyncio.CancelledError):
        await owner._stage_analyze(assets)
    checkpoint = await owner._finding_store.get_checkpoint(referenced_findings=True)
    assert checkpoint.stage_state["analyze_complete_hashes"] == [assets[2].content_hash]
    assert checkpoint.stage_state[GROUPS_KEY]["counts"] == {assets[2].id: 1}
    assert len(checkpoint.finding_blocks) == 1 and not checkpoint.findings

    second = _owner(tmp_path, monkeypatch)
    second._checkpoint_snapshot = checkpoint
    source = await second._finding_store.get_checkpoint_findings(checkpoint)
    received = []

    async def resumed(_task, requests, *, on_result, **_kwargs):
        requests = list(requests)
        for index in (1, 0):
            received.append(requests[index].payload[1].id)
            await on_result(SlotOutcome(index, _result(requests[index].payload)))

    monkeypatch.setattr(orchestration, "run_configured_asset_slots", resumed)
    findings = await second._stage_analyze(assets, source, {assets[2].content_hash})
    assert received == [assets[1].id, assets[0].id]
    assert [finding.evidence.file_url for finding in findings] == [asset.url for asset in assets]
    assert findings[2].evidence.file_hash == "virtual-source-hash"
    assert len(second._checkpoint_snapshot.finding_blocks) == 3


async def test_failed_group_is_replaced_without_duplicate_virtual_findings(tmp_path, monkeypatch):
    owner = _owner(tmp_path, monkeypatch)
    assets = _assets(2)

    async def first(_task, requests, *, on_result, **_kwargs):
        requests = list(requests)
        result = _result(requests[1].payload)
        failed = (result[0], False, ["parser failure"], *result[3:])
        await on_result(SlotOutcome(1, failed))
        raise asyncio.CancelledError()

    monkeypatch.setattr(orchestration, "run_configured_asset_slots", first)
    with pytest.raises(asyncio.CancelledError):
        await owner._stage_analyze(assets)
    checkpoint = await owner._finding_store.get_checkpoint(referenced_findings=True)
    assert checkpoint.stage_state["analyze_complete_hashes"] == []
    second = _owner(tmp_path, monkeypatch)
    second._checkpoint_snapshot = checkpoint
    source = await second._finding_store.get_checkpoint_findings(checkpoint)

    async def retry(_task, requests, *, on_result, **_kwargs):
        for request in requests:
            await on_result(SlotOutcome(request.payload[0], _result(request.payload)))

    monkeypatch.setattr(orchestration, "run_configured_asset_slots", retry)
    findings = await second._stage_analyze(assets, source, set())
    assert [finding.evidence.file_url for finding in findings] == [asset.url for asset in assets]


async def test_group_descriptor_mismatch_is_rejected_before_work(tmp_path, monkeypatch):
    owner = _owner(tmp_path, monkeypatch)
    assets = _assets(2)

    async def first(_task, requests, *, on_result, **_kwargs):
        request = next(iter(requests))
        await on_result(SlotOutcome(0, _result(request.payload)))
        raise asyncio.CancelledError()

    monkeypatch.setattr(orchestration, "run_configured_asset_slots", first)
    with pytest.raises(asyncio.CancelledError):
        await owner._stage_analyze(assets)
    checkpoint = await owner._finding_store.get_checkpoint(referenced_findings=True)
    source = await owner._finding_store.get_checkpoint_findings(checkpoint)
    checkpoint.stage_state[GROUPS_KEY]["counts"][assets[0].id] = 2
    owner._checkpoint_snapshot = checkpoint
    with pytest.raises(WorkerFailure, match="checkpoint_groups_invalid"):
        await owner._stage_analyze(assets, source, {assets[0].content_hash})
