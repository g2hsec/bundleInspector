"""Offline durable-prefix checks for isolated remote analysis."""

import asyncio
import weakref
from datetime import datetime, timezone

import pytest

from bundleInspector.config import Config
from bundleInspector.core import orchestrator as orchestration
from bundleInspector.core.asset_executor import SlotOutcome, WorkerFailure
from bundleInspector.storage.analysis_finding_journal import JournalFindings
from bundleInspector.storage.models import Category, Confidence, Evidence, Finding, Severity
from tests.test_core.test_remote_checkpoint_schedule import _assets, _finding


def _owner(tmp_path, monkeypatch, *, isolated=True):
    owner = orchestration.Orchestrator(Config(
        cache_dir=tmp_path, job_id="prefix-job",
        performance={"execution": "isolated" if isolated else "legacy", "workers": 2},
    ))
    monkeypatch.setattr(owner.rule_engine, "register_defaults", lambda: None)

    async def metadata(_asset):
        return True

    monkeypatch.setattr(owner, "_persist_asset_metadata", metadata)
    return owner


def _result(payload):
    index, asset, *_rest = payload
    finding = _finding(asset.url, asset.content_hash, asset.url)
    finding.created_at = datetime(2026, 1, 1, tzinfo=timezone.utc)
    return index, True, [], "a" * 16, "fixture", [finding], [], {}, ()


async def test_ordered_results_publish_each_durable_prefix(tmp_path, monkeypatch):
    owner = _owner(tmp_path, monkeypatch)
    assets = _assets(3)
    stored = []
    original = owner._finding_store.store_checkpoint

    async def store(checkpoint):
        result = await original(checkpoint)
        stored.append(checkpoint.model_copy(deep=True))
        return result

    async def slots(_task, requests, *, on_result, retain_values, ordered_delivery, **_kwargs):
        assert retain_values is False
        # The injected custom checkpoint writer retains the inline contract.
        assert ordered_delivery is True
        requests = list(requests)
        for index, request in enumerate(requests):
            assert await on_result(SlotOutcome(index, _result(request.payload))) is True
            assert len(stored) == index + 1
        return [None] * 3

    monkeypatch.setattr(owner._finding_store, "store_checkpoint", store)
    monkeypatch.setattr(orchestration, "run_configured_asset_slots", slots)
    findings = await owner._stage_analyze(assets)
    assert [item.evidence.file_hash for item in findings] == [a.content_hash for a in assets]
    assert [item.stage for item in stored] == ["parse", "parse", "analyze"]
    assert [len(item.findings) for item in stored] == [1, 2, 3]
    assert [len(item.stage_state["analyze_complete_hashes"]) for item in stored] == [1, 2, 3]


async def test_duplicate_callback_rejected_before_next_checkpoint(tmp_path, monkeypatch):
    owner = _owner(tmp_path, monkeypatch)
    assets = _assets(3)

    async def slots(_task, requests, *, on_result, ordered_delivery, **_kwargs):
        assert ordered_delivery is False
        requests = list(requests)
        await on_result(SlotOutcome(1, _result(requests[1].payload)))
        await on_result(SlotOutcome(1, _result(requests[1].payload)))

    monkeypatch.setattr(orchestration, "run_configured_asset_slots", slots)
    with pytest.raises(WorkerFailure, match="identity_invalid"):
        await owner._stage_analyze(assets)

    assert owner._checkpoint_snapshot.stage_state["analyze_complete_hashes"] == [assets[1].content_hash]
    assert owner._findings == []


async def test_interrupted_prefix_resumes_only_remaining_assets(tmp_path, monkeypatch):
    owner = _owner(tmp_path, monkeypatch)
    assets = _assets(3)

    async def interrupted(_task, requests, *, on_result, **_kwargs):
        first = next(iter(requests))
        result = _result(first.payload)
        original_finding = weakref.ref(result[5][0])
        assert await on_result(SlotOutcome(0, result)) is True
        del result
        assert original_finding() is None
        assert owner._checkpoint_snapshot.findings == []
        assert len(owner._checkpoint_snapshot.finding_blocks) == 1
        raise asyncio.CancelledError()

    monkeypatch.setattr(orchestration, "run_configured_asset_slots", interrupted)
    with pytest.raises(asyncio.CancelledError):
        await owner._stage_analyze(assets)
    checkpoint = await owner._finding_store.get_checkpoint(referenced_findings=True)
    assert checkpoint.stage == "parse" and checkpoint.findings == []
    assert checkpoint.schema_version == 3
    assert len((await owner._finding_store.get_checkpoint()).findings) == 1
    seen = []

    async def resumed(_task, requests, *, on_result, **_kwargs):
        for request in requests:
            seen.append(request.payload[1].content_hash)
            await on_result(SlotOutcome(request.payload[0], _result(request.payload)))
        return []

    monkeypatch.setattr(orchestration, "run_configured_asset_slots", resumed)
    second = _owner(tmp_path, monkeypatch)
    second._checkpoint_snapshot = checkpoint
    restored = await second._finding_store.get_checkpoint_findings(checkpoint)
    assert type(restored) is JournalFindings
    findings = await second._stage_analyze(
        assets, restored, set(checkpoint.stage_state["analyze_complete_hashes"]),
    )
    assert type(findings) is JournalFindings
    assert seen == [a.content_hash for a in assets[1:]]
    assert [f.evidence.file_hash for f in findings] == [a.content_hash for a in assets]


async def test_checkpoint_failure_is_never_a_commit_and_the_suffix_continues(tmp_path, monkeypatch):
    # FIX-R4T (R4-01): a checkpoint that cannot be stored no longer aborts the analysis. No
    # result is reported as committed to a durable snapshot, the suffix is still analyzed, and the
    # resumability loss is an issue; nothing durable was written.
    owner = _owner(tmp_path, monkeypatch)
    assets = _assets(2)
    commits = []
    failure = ValueError("fixture checkpoint failure")

    async def fail(_checkpoint):
        raise failure

    async def slots(_task, requests, *, on_result, **_kwargs):
        for request in requests:
            commits.append(await on_result(SlotOutcome(request.payload[0], _result(request.payload))))
        return []

    monkeypatch.setattr(owner._finding_store, "store_checkpoint", fail)
    monkeypatch.setattr(orchestration, "run_configured_asset_slots", slots)
    findings = await owner._stage_analyze(assets)

    assert commits == [False, False]
    assert [f.evidence.file_hash for f in findings] == [a.content_hash for a in assets]
    # One disclosed loss per stage whose checkpoint could not be stored.
    assert [(issue.code, issue.stage) for issue in owner._completeness_issues] == [
        ("checkpoint_persistence_failed", "parse"), ("checkpoint_persistence_failed", "analyze"),
    ]
    assert await owner._finding_store.get_checkpoint() is None


async def test_worker_failure_and_legacy_reduction_keep_same_results(tmp_path, monkeypatch):
    async def slots(_task, requests, *, on_result, **_kwargs):
        for request in requests:
            index = request.payload[0]
            await on_result(SlotOutcome(index, error=TimeoutError()) if index == 1 else
                            SlotOutcome(index, _result(request.payload)))
        return []

    async def batches(_task, payloads, **_kwargs):
        return [TimeoutError() if p[0] == 1 else _result(p) for p in payloads]

    monkeypatch.setattr(orchestration, "run_configured_asset_slots", slots)
    monkeypatch.setattr(orchestration, "_run_bounded_process_batches", batches)
    monkeypatch.setattr(orchestration, "_parallel_workers", lambda: 2)
    results = []
    for isolated in (False, True):
        owner = _owner(tmp_path / str(isolated), monkeypatch, isolated=isolated)
        assets = _assets(3)
        findings = await owner._stage_analyze(assets)
        results.append((
            [f.model_dump() for f in findings],
            [(a.parse_success, a.parse_errors, a.ast_hash, a.parser_used) for a in assets],
            sorted((i.code, i.affected_count) for i in owner._completeness_issues),
            owner._analyze_stage_state["analyze_complete_hashes"],
        ))
    assert results[0] == results[1]


async def test_result_identity_mismatch_fails_before_checkpoint(tmp_path, monkeypatch):
    owner = _owner(tmp_path, monkeypatch)

    async def slots(_task, requests, *, on_result, **_kwargs):
        first = next(iter(requests))
        result = _result(first.payload)
        await on_result(SlotOutcome(0, (1, *result[1:])))

    monkeypatch.setattr(orchestration, "run_configured_asset_slots", slots)
    with pytest.raises(WorkerFailure, match="identity_invalid"):
        await owner._stage_analyze(_assets(2))
    assert owner._checkpoint_snapshot is None


async def test_native_postprocessing_keeps_journal_and_runtime_mutations(tmp_path, monkeypatch):
    owner = _owner(tmp_path, monkeypatch)
    owner._seed_urls = ["https://example.test/"]
    owner._runtime_observation_state = "collected"
    owner._observed_requests = {
        ("GET", "https://example.test/api/live"),
        ("POST", "https://example.test/api/runtime"),
    }
    source = JournalFindings(await owner._finding_store.create_analysis_finding_journal(owner.job_id))
    source.extend(Finding(
        id=f"static-{name}", rule_id="endpoint-fixture", category=Category.ENDPOINT,
        severity=Severity.LOW, confidence=Confidence.HIGH, title=name,
        evidence=Evidence(file_url="https://example.test/app.js", file_hash="a", line=1),
        extracted_value=f"/api/{name}", value_type="api_endpoint", metadata={"method": "GET"},
    ) for name in ("live", "admin/delete"))
    original_blocks = source.blocks

    graph = await owner._stage_correlate(source)
    correlated = owner._findings
    assert type(correlated) is JournalFindings
    assert len(correlated) == 3 and len(source) == 2
    assert source.blocks == original_blocks
    assert all("observed_at_runtime" not in finding.metadata for finding in source)
    by_value = {finding.extracted_value: finding for finding in correlated}
    assert by_value["/api/live"].metadata["observed_at_runtime"] is True
    assert by_value["/api/admin/delete"].severity is Severity.MEDIUM
    assert "dormant_endpoint" in by_value["/api/admin/delete"].tags
    assert by_value["https://example.test/api/runtime"].metadata["method"] == "POST"

    await owner._stage_classify(correlated, graph)
    assert type(owner._findings) is JournalFindings
    assert owner._findings.blocks != correlated.blocks
    assert all(finding.risk_score is not None for finding in owner._findings)
    assert orchestration._supports_journal_collaborators(owner.correlator, owner.classifier)
    monkeypatch.setattr(owner.correlator, "correlate", lambda findings: None)
    assert not orchestration._supports_journal_collaborators(owner.correlator, owner.classifier)
