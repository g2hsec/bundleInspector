"""First publication and exact-attempt recovery use only authenticated local state."""

from __future__ import annotations

import asyncio
import hashlib
import json
import threading

import pytest

from bundleInspector.core import publication_resume
from bundleInspector.core.terminal_analysis import capture_terminal_analysis
from bundleInspector.storage import finding_store
from bundleInspector.storage.artifact_store import ArtifactStore, ExistingArtifactReader
from bundleInspector.storage.finding_store import FindingStore, read_authenticated_report_snapshot
from bundleInspector.storage.job_repository import JobRepository
from bundleInspector.storage.models import PipelineCheckpoint, Report
from bundleInspector.storage.publication_attempt import (
    PublicationAttemptError,
    PublicationAttemptLease,
    publication_attempt_lease,
)
from tests.fixtures.fake_secrets import FAKE_STRIPE_LIVE
from tests.test_core.test_terminal_analysis import _checkpoint, _terminal_report


async def seed_publication(tmp_path):
    cache = tmp_path / "cache"
    report = _terminal_report()
    body = report.assets[0].content
    content_hash = hashlib.sha256(body).hexdigest()
    for asset in report.assets:
        asset.content_hash = content_hash
        asset.normalized_hash = None
        asset.size = len(body)
    for finding in report.findings:
        finding.evidence.file_hash = content_hash
    JobRepository(cache).register_owner(report.job_id, "local")
    artifacts = ArtifactStore(cache / report.job_id / "artifacts")
    await artifacts.store_js(body, report.assets[0].url)
    checkpoint = _checkpoint(capture_terminal_analysis(report))
    store = FindingStore(cache / report.job_id, stream_reports=True)
    await store.store_checkpoint(checkpoint)
    return cache, report, checkpoint, store


def forbid_analysis(monkeypatch):
    import httpx

    from bundleInspector.classifier.risk_model import RiskClassifier
    from bundleInspector.collector.local import LocalCollector
    from bundleInspector.core import report_finalizer
    from bundleInspector.core.orchestrator import BundleInspector
    from bundleInspector.correlator.graph import Correlator
    from bundleInspector.parser.ir_builder import IRBuilder
    from bundleInspector.parser.js_parser import JSParser
    from bundleInspector.rules.engine import RuleEngine

    def forbidden(*_args, **_kwargs):
        pytest.fail("publication entered collection, analysis, artifact migration, or finalization")

    for cls in (RiskClassifier, LocalCollector, BundleInspector, Correlator, IRBuilder, JSParser, RuleEngine, ArtifactStore):
        monkeypatch.setattr(cls, "__init__", forbidden)
    monkeypatch.setattr(report_finalizer, "finalize_report", forbidden)
    monkeypatch.setattr(httpx.AsyncClient, "send", forbidden)


async def publish(cache, report, **kwargs):
    return await publication_resume.resume_publication_only(
        cache_dir=cache, job_id=report.job_id, attempt_id="attempt-one", **kwargs,
    )


def read_attempt(cache, report):
    with publication_attempt_lease(cache, report.job_id, "local", "attempt-one", create=False) as lease:
        return lease.read()


async def test_first_publication_preserves_frozen_values_and_creates_raw_free_attempt(tmp_path, monkeypatch):
    cache, report, checkpoint, store = await seed_publication(tmp_path)
    checkpoint_bytes = store._checkpoint_path.read_bytes()
    forbid_analysis(monkeypatch)
    result = await publish(cache, report)
    assert not result.reused_canonical
    assert result.report.id != report.id
    assert result.head.sequence == 1
    assert len(result.report.findings) == len(report.findings)
    assert [asset.url for asset in result.report.assets] == [asset.url for asset in report.assets]
    assert [asset.id for asset in result.report.assets] == [asset.id for asset in report.assets]
    assert result.report.correlations == report.correlations
    assert result.report.clusters == report.clusters
    assert result.report.completeness == report.completeness
    assert result.report.created_at == report.created_at
    assert all(asset.content == b"" for asset in result.report.assets)
    assert store._checkpoint_path.read_bytes() == checkpoint_bytes
    record = read_attempt(cache, report)
    assert record.phase == "committed"
    assert record.binding.original_report_id == report.id
    assert record.binding.analysis_revision == checkpoint.terminal_analysis_snapshot.analysis_revision
    assert record.candidate.matches(result.head)
    manifest = (cache / report.job_id / "publication-attempts" / "attempt-one.json").read_text()
    assert FAKE_STRIPE_LIVE not in manifest
    assert report.seed_urls[0] not in manifest
    # The attempt record above stays raw-free; the published report keeps original values.
    stored = json.loads((store._reports_path / f"{result.report.id}.json").read_text())
    assert [finding["evidence"]["snippet"] for finding in stored["findings"]] == [
        finding.evidence.snippet for finding in report.findings
    ]
    assert any(FAKE_STRIPE_LIVE in finding.evidence.snippet for finding in report.findings)
    assert not (cache / ".public-view-key").exists()


async def test_committed_retry_needs_neither_checkpoint_nor_sources_and_does_not_store(tmp_path, monkeypatch):
    cache, report, _checkpoint_value, store = await seed_publication(tmp_path)
    first = await publish(cache, report)
    store._checkpoint_path.unlink()
    before = finding_store.report_head_key_path(store.base_path).read_bytes()

    def forbidden(*_args, **_kwargs):
        pytest.fail("committed retry attempted raw reconstruction or sanitization")

    monkeypatch.setattr(FindingStore, "store_report", forbidden)
    monkeypatch.setattr(ExistingArtifactReader, "__init__", forbidden)
    monkeypatch.setattr(publication_resume, "read_authenticated_checkpoint_snapshot", forbidden)
    retried = await publish(cache, report, resume_attempt=True)
    assert retried.reused_canonical
    assert retried.head == first.head
    assert retried.report.model_dump() == first.report.model_dump()
    assert finding_store.report_head_key_path(store.base_path).read_bytes() == before


async def test_committed_stage_recovers_when_projection_write_fails(tmp_path, monkeypatch):
    cache, report, _checkpoint_value, _store = await seed_publication(tmp_path)
    original = finding_store._write_verified_locked
    failures = []

    def fail_projection(transaction, path, payload, **kwargs):
        if path.parent.name == "reports" and path.name.startswith("publication-") and not failures:
            failures.append(True)
            raise OSError("PRIVATE_COMMIT_ERROR")
        return original(transaction, path, payload, **kwargs)

    monkeypatch.setattr(finding_store, "_write_verified_locked", fail_projection)
    result = await publish(cache, report)
    assert failures == [True]
    assert read_attempt(cache, report).phase == "committed"
    retried = await publish(cache, report, resume_attempt=True)
    assert retried.head == result.head
    assert retried.reused_canonical


async def test_crash_after_commit_before_ack_reuses_exact_head(tmp_path, monkeypatch):
    cache, report, _checkpoint_value, _store = await seed_publication(tmp_path)
    original = PublicationAttemptLease.update
    failed = False

    def fail_ack(self, record, **changes):
        nonlocal failed
        if changes.get("phase") == "committed" and not failed:
            failed = True
            raise OSError("PRIVATE_ACK_ERROR")
        return original(self, record, **changes)

    monkeypatch.setattr(PublicationAttemptLease, "update", fail_ack)
    with pytest.raises(OSError):
        await publish(cache, report)
    pending = read_attempt(cache, report)
    assert pending.candidate is not None

    async def forbidden(*_args, **_kwargs):
        pytest.fail("crash recovery repeated sanitization")

    monkeypatch.setattr(FindingStore, "store_report", forbidden)
    retried = await publish(cache, report, resume_attempt=True)
    assert retried.reused_canonical
    assert pending.candidate.matches(retried.head)


async def test_uncommitted_pending_candidate_can_retry_without_losing_binding(tmp_path, monkeypatch):
    cache, report, _checkpoint_value, _store = await seed_publication(tmp_path)
    original = finding_store._write_verified_locked
    failed = False

    def fail_stage(transaction, path, payload, **kwargs):
        nonlocal failed
        if path.name.startswith(".report-stage-") and not failed:
            failed = True
            raise OSError("PRIVATE_STAGE_ERROR")
        return original(transaction, path, payload, **kwargs)

    monkeypatch.setattr(finding_store, "_write_verified_locked", fail_stage)
    with pytest.raises(OSError):
        await publish(cache, report)
    prior = read_attempt(cache, report)
    assert prior.candidate is not None and prior.previous is None
    result = await publish(cache, report, resume_attempt=True)
    assert result.head.sequence == 1
    assert read_attempt(cache, report).binding == prior.binding


async def test_missing_source_failure_preserves_prior_commit_and_can_retry(tmp_path):
    cache, report, _checkpoint_value, store = await seed_publication(tmp_path)
    await store.store_report(Report(id="prior", job_id=report.job_id))
    prior = read_authenticated_report_snapshot(store.base_path, None)
    source = store.base_path / "artifacts" / "js" / f"{report.assets[0].content_hash}.js"
    sealed = source.read_bytes()
    source.unlink()
    with pytest.raises(OSError):
        await publish(cache, report)
    assert read_attempt(cache, report).phase == "failed"
    assert read_authenticated_report_snapshot(store.base_path, None).head == prior.head
    source.write_bytes(sealed)
    result = await publish(cache, report, resume_attempt=True)
    assert result.head.sequence == prior.head.sequence + 1


async def test_changed_prior_commit_after_interrupted_candidate_fails_closed(tmp_path, monkeypatch):
    cache, report, _checkpoint_value, store = await seed_publication(tmp_path)
    original = finding_store._write_verified_locked

    def fail_stage(transaction, path, payload, **kwargs):
        if path.name.startswith(".report-stage-"):
            raise OSError("PRIVATE_STAGE_ERROR")
        return original(transaction, path, payload, **kwargs)

    with monkeypatch.context() as patch:
        patch.setattr(finding_store, "_write_verified_locked", fail_stage)
        with pytest.raises(OSError):
            await publish(cache, report)
    await store.store_report(Report(id="other-attempt", job_id=report.job_id))
    prior = read_authenticated_report_snapshot(store.base_path, None)
    with pytest.raises(PublicationAttemptError, match="baseline changed"):
        await publish(cache, report, resume_attempt=True)
    assert read_authenticated_report_snapshot(store.base_path, None).head == prior.head


@pytest.mark.parametrize("cancel", [False, True])
async def test_same_attempt_serializes_through_commit_and_cancellation(tmp_path, monkeypatch, cancel):
    cache, report, _checkpoint_value, _store = await seed_publication(tmp_path)
    entered, release = threading.Event(), threading.Event()
    original = FindingStore._commit_report
    calls = []

    def blocked_commit(self, *args, **kwargs):
        calls.append(True)
        entered.set()
        assert release.wait(10)
        return original(self, *args, **kwargs)

    monkeypatch.setattr(FindingStore, "_commit_report", blocked_commit)
    first = asyncio.create_task(publish(cache, report))
    second = None
    try:
        assert await asyncio.to_thread(entered.wait, 5)
        if cancel:
            first.cancel()
            await asyncio.sleep(0)
            assert not first.done()
        second = asyncio.create_task(publish(cache, report, resume_attempt=True))
        await asyncio.sleep(0.05)
        assert not second.done()
    finally:
        release.set()
    if cancel:
        with pytest.raises(asyncio.CancelledError):
            await first
        result = await second
    else:
        original_result, result = await asyncio.gather(first, second)
        assert original_result.head == result.head
    assert result.reused_canonical
    assert calls == [True]
    assert result.head.sequence == 1


async def test_partial_checkpoint_requires_acceptance_and_remains_partial(tmp_path):
    cache, report, checkpoint, store = await seed_publication(tmp_path)
    partial = PipelineCheckpoint(
        job_id=report.job_id, seed_urls=report.seed_urls, stage="analyze",
        asset_hashes=checkpoint.asset_hashes, findings=report.findings,
        stage_state={"local_asset_metadata": [asset.model_dump(
            mode="json", exclude={"content", "sourcemap_content"}, exclude_computed_fields=True,
        ) for asset in report.assets]},
    )
    await store.store_checkpoint(partial)
    with pytest.raises(PublicationAttemptError, match="partial acceptance"):
        await publish(cache, report)
    result = await publish(cache, report, allow_partial_analysis=True)
    assert result.report.completeness.status.value == "partial"
    assert len(result.report.findings) == len(report.findings)
    assert result.report.correlations == result.report.clusters == []


async def test_attempt_options_and_authentication_cannot_be_changed(tmp_path):
    cache, report, _checkpoint_value, store = await seed_publication(tmp_path)
    first = await publish(cache, report)
    with pytest.raises(PublicationAttemptError, match="options"):
        await publish(cache, report, resume_attempt=True, requested_format="json")
    path = store.base_path / "publication-attempts" / "attempt-one.json"
    encoded = path.read_bytes()
    path.write_bytes(encoded.replace(b'"committed"', b'"prepared"'))
    with pytest.raises(PublicationAttemptError, match="authentication"):
        await publish(cache, report, resume_attempt=True)
    assert read_authenticated_report_snapshot(store.base_path, first.report.id).head == first.head
