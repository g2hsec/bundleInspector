"""Publication-only package results stay pinned to their policy and native HEAD."""

from __future__ import annotations

import hashlib

import pytest

from bundleInspector.core import publication_resume
from bundleInspector.core.terminal_analysis import capture_terminal_analysis
from bundleInspector.reporter.package_output import iter_package_json
from bundleInspector.storage import finding_store
from bundleInspector.storage.artifact_store import ArtifactStore, ExistingArtifactReader
from bundleInspector.storage.finding_store import FindingStore, read_authenticated_report_snapshot
from bundleInspector.storage.job_repository import JobRepository
from bundleInspector.storage.models import Report
from bundleInspector.storage.publication_attempt import (
    PublicationAttemptError,
    PublicationAttemptLease,
    publication_attempt_lease,
)
from bundleInspector.storage.report_package import (
    AuthenticatedReportPackageV2,
    ReportPackageIntegrityError,
    ReportPackageLimitError,
    is_report_package_payload,
)
from tests.test_core.test_publication_resume import forbid_analysis
from tests.test_core.test_terminal_analysis import _checkpoint, _terminal_report
from tests.test_storage.test_report_package_integration import _force_package

_QUOTA = 2 * 1024 * 1024


async def _seed(tmp_path, *, principal="local", large=True):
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
    if large:
        report.warnings = ["ordinary package diagnostic " * 1000]
    JobRepository(cache).register_owner(report.job_id, principal)
    artifacts = ArtifactStore(cache / report.job_id / "artifacts")
    await artifacts.store_js(body, report.assets[0].url)
    checkpoint = _checkpoint(capture_terminal_analysis(report))
    store = FindingStore(cache / report.job_id, stream_reports=True)
    await store.store_checkpoint(checkpoint)
    return cache, report, store


async def _publish(cache, report, *, quota=_QUOTA, principal="local", **options):
    return await publication_resume.resume_publication_only(
        cache_dir=cache, job_id=report.job_id, principal_id=principal,
        attempt_id="package-attempt", requested_format="json",
        report_package_max_bytes=quota, **options,
    )


def _attempt(cache, report, *, principal="local"):
    with publication_attempt_lease(
        cache, report.job_id, principal, "package-attempt", create=False,
    ) as lease:
        return lease.read()


def _journal(store):
    return store.base_path / "publication-attempts" / "package-attempt.json"


def _forbid_reconstruction(monkeypatch):
    def forbidden(*_args, **_kwargs):
        pytest.fail("native package result attempted whole-report reconstruction")

    monkeypatch.setattr(publication_resume, "materialize_report_snapshot", forbidden)
    monkeypatch.setattr(AuthenticatedReportPackageV2, "reconstruct_payload", forbidden)


def _forbid_republication(monkeypatch):
    def forbidden(*_args, **_kwargs):
        pytest.fail("committed retry touched checkpoint, source inputs, or publication")

    monkeypatch.setattr(publication_resume, "read_authenticated_checkpoint_snapshot", forbidden)
    monkeypatch.setattr(FindingStore, "store_report", forbidden)
    monkeypatch.setattr(ExistingArtifactReader, "__init__", forbidden)


async def test_nonlocal_owner_package_result_and_checkpointless_retry_keep_exact_head(tmp_path, monkeypatch):
    principal = "fixture-owner"
    cache, report, store = await _seed(tmp_path, principal=principal)
    _force_package(monkeypatch)
    _forbid_reconstruction(monkeypatch)
    forbid_analysis(monkeypatch)
    first = await _publish(cache, report, principal=principal)
    assert first.report is None and first.package is not None and not first.reused_canonical
    assert first.head.sequence == 1
    assert first.package.report_revision == first.head.content_sha256
    assert first.package.sequence == first.head.sequence
    record = _attempt(cache, report, principal=principal)
    assert record.phase == "committed" and record.candidate.matches(first.head)
    assert record.binding.package_policy.model_dump() == {
        "revision": "report-package-v2", "max_bytes": _QUOTA,
    }
    assert first.package.package.metadata()["config"]["_publication_resume_v1"] == record.binding.record()
    key_before = finding_store.report_head_key_path(store.base_path).read_bytes()
    store._checkpoint_path.unlink()
    source = store.base_path / "artifacts" / "js" / f"{report.assets[0].content_hash}.js"
    source.unlink()
    _forbid_republication(monkeypatch)
    retried = await _publish(cache, report, principal=principal, resume_attempt=True)
    assert retried.report is None and retried.package is not None and retried.reused_canonical
    assert retried.head == first.head
    assert retried.package.report_revision == first.package.report_revision
    assert retried.package.sequence == first.package.sequence
    assert finding_store.report_head_key_path(store.base_path).read_bytes() == key_before


@pytest.mark.parametrize("initial, changed", [(_QUOTA, None), (None, _QUOTA), (_QUOTA, _QUOTA + 1)])
async def test_changed_package_policy_rejects_before_any_retry_input_read(tmp_path, monkeypatch, initial, changed):
    cache, report, store = await _seed(tmp_path, large=False)
    await _publish(cache, report, quota=initial)
    before = _journal(store).read_bytes()
    _forbid_republication(monkeypatch)

    async def forbidden(*_args, **_kwargs):
        pytest.fail("policy mismatch reached native report readback")

    monkeypatch.setattr(publication_resume, "_exact", forbidden)
    with pytest.raises(PublicationAttemptError, match="options"):
        await _publish(cache, report, quota=changed, resume_attempt=True)
    assert _journal(store).read_bytes() == before


@pytest.mark.parametrize("quota", [False, True, 0, -1, 1.0, "1", 1024**4 + 1])
async def test_invalid_package_quota_rejects_before_thread_or_storage(tmp_path, monkeypatch, quota):
    def forbidden(*_args, **_kwargs):
        pytest.fail("invalid package quota started a publication thread")

    monkeypatch.setattr(publication_resume, "_settled_thread", forbidden)
    with pytest.raises(ValueError, match="quota"):
        await publication_resume.resume_publication_only(
            cache_dir=tmp_path / "absent", job_id="job", requested_format="json",
            report_package_max_bytes=quota,
        )
    assert not list(tmp_path.iterdir())


async def test_package_unknown_format_rejects_before_thread_or_storage(tmp_path, monkeypatch):
    def forbidden(*_args, **_kwargs):
        pytest.fail("unsupported package format started a publication thread")

    monkeypatch.setattr(publication_resume, "_settled_thread", forbidden)
    with pytest.raises(ValueError, match="presentation options"):
        await publication_resume.resume_publication_only(
            cache_dir=tmp_path / "absent", job_id="job", requested_format="csv",
            report_package_max_bytes=_QUOTA,
        )
    assert not list(tmp_path.iterdir())


@pytest.mark.parametrize("enabled", [False, True])
async def test_default_and_enabled_small_publication_keep_v1_report_result(tmp_path, monkeypatch, enabled):
    cache, report, store = await _seed(tmp_path, large=False)
    original = FindingStore.__init__
    calls = []

    def observe(self, path, **options):
        calls.append(dict(options))
        original(self, path, **options)

    monkeypatch.setattr(FindingStore, "__init__", observe)
    result = await _publish(cache, report, quota=_QUOTA if enabled else None)
    assert result.report is not None and result.package is None
    assert calls == [{"stream_reports": True, **({"report_package_max_bytes": _QUOTA} if enabled else {})}]
    snapshot = read_authenticated_report_snapshot(store.base_path, result.head.report_id)
    assert not is_report_package_payload(snapshot.payload)
    binding = result.report.config["_publication_resume_v1"]
    assert ("package_policy" in binding) is enabled
    assert not (store.base_path / "report-packages").exists()


async def test_quota_failure_preserves_previous_native_head_and_package_files(tmp_path, monkeypatch):
    cache, report, store = await _seed(tmp_path)
    await store.store_report(Report(id="prior", job_id=report.job_id))
    prior = read_authenticated_report_snapshot(store.base_path, None)
    _force_package(monkeypatch)
    with pytest.raises(ReportPackageLimitError):
        await _publish(cache, report, quota=1)
    assert read_authenticated_report_snapshot(store.base_path, None).head == prior.head
    assert _attempt(cache, report).phase == "failed"
    package_root = store.base_path / "report-packages"
    assert not package_root.exists() or not any(path.is_file() for path in package_root.rglob("*"))


async def test_package_precommit_stage_failure_preserves_prior_then_retries(tmp_path, monkeypatch):
    cache, report, store = await _seed(tmp_path)
    await store.store_report(Report(id="prior", job_id=report.job_id))
    prior = read_authenticated_report_snapshot(store.base_path, None)
    _force_package(monkeypatch)
    original = finding_store._write_verified_locked

    def fail_stage(transaction, path, payload, **options):
        if path.name.startswith(".report-stage-"):
            raise OSError("fixture candidate stage failure")
        return original(transaction, path, payload, **options)

    with monkeypatch.context() as fault:
        fault.setattr(finding_store, "_write_verified_locked", fail_stage)
        with pytest.raises(OSError, match="stage failure"):
            await _publish(cache, report)
    pending = _attempt(cache, report)
    assert pending.candidate is not None and pending.previous.matches(prior.head)
    assert read_authenticated_report_snapshot(store.base_path, None).head == prior.head
    package_root = store.base_path / "report-packages"
    assert not package_root.exists() or not any(path.is_file() for path in package_root.rglob("*"))
    recovered = await _publish(cache, report, resume_attempt=True)
    assert recovered.package is not None and recovered.report is None
    assert recovered.head.sequence == prior.head.sequence + 1
    assert _attempt(cache, report).binding == pending.binding


async def test_package_projection_failure_after_activation_recovers_native_commit(tmp_path, monkeypatch):
    cache, report, store = await _seed(tmp_path)
    _force_package(monkeypatch)
    _forbid_reconstruction(monkeypatch)
    original = finding_store._write_verified_locked
    failed = False

    def fail_projection(transaction, path, payload, **options):
        nonlocal failed
        if path.parent.name == "reports" and path.name.startswith("publication-") and not failed:
            failed = True
            raise OSError("fixture stable projection failure")
        return original(transaction, path, payload, **options)

    monkeypatch.setattr(finding_store, "_write_verified_locked", fail_projection)
    result = await _publish(cache, report)
    assert failed and result.package is not None and result.report is None
    assert (store.base_path / "report-packages" / result.head.commit_nonce).is_dir()
    record = _attempt(cache, report)
    assert record.phase == "committed" and record.candidate.matches(result.head)


async def test_package_ack_failure_keeps_receipt_for_checkpointless_recovery(tmp_path, monkeypatch):
    cache, report, store = await _seed(tmp_path)
    _force_package(monkeypatch)
    _forbid_reconstruction(monkeypatch)
    original = PublicationAttemptLease.update
    failed = False

    def fail_ack(self, record, **changes):
        nonlocal failed
        if changes.get("phase") == "committed" and not failed:
            failed = True
            raise OSError("fixture acknowledgement failure")
        return original(self, record, **changes)

    monkeypatch.setattr(PublicationAttemptLease, "update", fail_ack)
    with pytest.raises(OSError, match="acknowledgement"):
        await _publish(cache, report)
    pending = _attempt(cache, report)
    assert pending.candidate is not None
    store._checkpoint_path.unlink()
    _forbid_republication(monkeypatch)
    result = await _publish(cache, report, resume_attempt=True)
    assert result.package is not None and result.reused_canonical
    assert pending.candidate.matches(result.head)
    assert _attempt(cache, report).phase == "committed"


async def test_corrupt_package_retry_never_reconstructs_or_republishes(tmp_path, monkeypatch):
    cache, report, store = await _seed(tmp_path)
    _force_package(monkeypatch)
    first = await _publish(cache, report)
    assert first.package is not None
    before = _attempt(cache, report)
    key_before = finding_store.report_head_key_path(store.base_path).read_bytes()
    directory = store.base_path / "report-packages" / first.head.commit_nonce
    next(directory.glob("metadata-*.json")).write_bytes(b"corrupt package page")
    store._checkpoint_path.unlink()
    _forbid_reconstruction(monkeypatch)
    _forbid_republication(monkeypatch)
    retried = await _publish(cache, report, resume_attempt=True)
    assert retried.report is None and retried.package is not None
    assert retried.head == first.head and retried.reused_canonical
    # Admission pins authenticated descriptor authority; the native consumer
    # validates every page before yielding output and must propagate damage.
    with pytest.raises(ReportPackageIntegrityError):
        list(iter_package_json(retried.package))
    after = _attempt(cache, report)
    assert (after.binding, after.candidate) == (before.binding, before.candidate)
    assert finding_store.report_head_key_path(store.base_path).read_bytes() == key_before


def test_result_keeps_four_positional_fields_and_requires_one_source():
    report = Report(id="fixture", job_id="job")
    head = finding_store.ReportCommitHead("job", "fixture", 1, "0" * 64, 1, "1" * 64, "2" * 64)
    result = publication_resume.PublicationResumeResult(report, head, "attempt", False)
    assert result.report is report and result.package is None
    with pytest.raises(ValueError, match="exactly one"):
        publication_resume.PublicationResumeResult(None, head, "attempt", False)
    with pytest.raises(ValueError, match="exactly one"):
        publication_resume.PublicationResumeResult(report, head, "attempt", False, object())
