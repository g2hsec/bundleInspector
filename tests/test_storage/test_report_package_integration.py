"""Additive package publication preserves native HEAD and compatibility rules."""

import json

import pytest

from bundleInspector.core.report_context import (
    dashboard_join_references,
    provision_dashboard_join_context,
)
from bundleInspector.storage import atomic
from bundleInspector.storage import finding_store as storage
from bundleInspector.storage.staged_report_payload import StagedReportPayload
from tests.test_storage.test_report_streaming import _fixture


def _force_package(monkeypatch):
    original = StagedReportPayload.prepare.__func__

    def prepare(cls, directory, chunks, *, max_bytes):
        return original(cls, directory, chunks, max_bytes=min(max_bytes, 8192))

    monkeypatch.setattr(StagedReportPayload, "prepare", classmethod(prepare))


def _large_report(kind="plain"):
    report = _fixture(kind)
    report.warnings = ["ordinary diagnostic text " * 1000]
    provision_dashboard_join_context(report)
    return report


def _snapshot(root, report):
    result = storage.read_authenticated_report_snapshot(
        root, report.id, expected_job_id=report.job_id,
    )
    assert result is not None
    return result


@pytest.mark.parametrize("kind", ["plain", "v2"])
async def test_enabled_small_report_keeps_exact_v1_bytes(tmp_path, kind):
    report = _fixture(kind)
    store = storage.FindingStore(tmp_path)
    path = await store.store_report(report)
    before = path.read_bytes()
    await storage.FindingStore(
        tmp_path, stream_reports=True, report_package_max_bytes=2 * 1024 * 1024,
    ).store_report(report)
    assert path.read_bytes() == before
    assert not (tmp_path / "report-packages").exists()


@pytest.mark.parametrize("kind", ["v1", "v2", "mixed"])
async def test_package_restart_reconstructs_exact_bytes_and_authority(tmp_path, monkeypatch, kind):
    from bundleInspector.storage.report_package import is_report_package_payload

    report = _large_report(kind)
    original = report.model_dump()
    path = await storage.FindingStore(tmp_path).store_report(report)
    expected = path.read_bytes()
    previous = _snapshot(tmp_path, report)
    _force_package(monkeypatch)
    store = storage.FindingStore(
        tmp_path, stream_reports=True, report_package_max_bytes=2 * 1024 * 1024,
    )
    await store.store_report(report)
    snapshot = _snapshot(tmp_path, report)
    assert snapshot.head.sequence == previous.head.sequence + 1
    assert is_report_package_payload(snapshot.payload)
    assert storage.materialize_report_snapshot(snapshot, job_path=tmp_path) == expected
    assert report.model_dump() == original
    restored = await storage.FindingStore(tmp_path).get_report(report.id)
    assert restored is not None
    assert dashboard_join_references(restored) == dashboard_join_references(report)
    assert restored.source_redaction_authority is None


async def test_precommit_rejection_preserves_previous_head_and_removes_only_new_pages(tmp_path, monkeypatch):
    from bundleInspector.storage.report_package import open_report_package_v2

    report = _large_report()
    report.id = "old"
    _force_package(monkeypatch)
    store = storage.FindingStore(tmp_path, stream_reports=True, report_package_max_bytes=2 * 1024 * 1024)
    await store.store_report(report)
    previous = _snapshot(tmp_path, report)
    original_files = {p.relative_to(tmp_path): p.read_bytes() for p in tmp_path.rglob("*") if p.is_file()}
    report.id = "candidate"

    def reject(plan):
        assert plan.previous_head == previous.head
        directory = tmp_path / "report-packages" / plan.head.commit_nonce
        assert directory.is_dir()
        package = open_report_package_v2(
            (directory / "manifest.json").read_bytes(), job_path=tmp_path,
            job_id=report.job_id, report_id=report.id,
            sequence=plan.head.sequence, commit_nonce=plan.head.commit_nonce,
        )
        package.validate_pages()
        raise RuntimeError("reject publication")

    with pytest.raises(RuntimeError, match="reject publication"):
        await store.store_report(report, precommit_check=reject)
    assert storage.read_authenticated_report_head(tmp_path, None, expected_job_id=report.job_id) == previous.head
    after = {p.relative_to(tmp_path): p.read_bytes() for p in tmp_path.rglob("*") if p.is_file()}
    assert after == original_files


async def test_postactivation_failure_retains_package_and_recovers_exact_commit(tmp_path, monkeypatch):
    _force_package(monkeypatch)
    report = _large_report()
    store = storage.FindingStore(tmp_path, stream_reports=True, report_package_max_bytes=2 * 1024 * 1024)
    path = tmp_path / "reports" / f"{report.id}.json"
    replace = atomic._replace_with_writer

    def fail_projection(target, writer):
        if target == path:
            raise OSError("projection failed after activation")
        return replace(target, writer)

    with monkeypatch.context() as fault:
        fault.setattr(atomic, "_replace_with_writer", fail_projection)
        with pytest.raises(OSError, match="projection failed"):
            await store.store_report(report)
    snapshot = _snapshot(tmp_path, report)
    assert (tmp_path / "report-packages" / snapshot.head.commit_nonce).is_dir()
    decoded = await storage.FindingStore(tmp_path).get_latest_report()
    assert decoded is not None and decoded.id == report.id
    report.id = "next"
    await store.store_report(report)
    assert path.exists()
    assert (tmp_path / "report-packages" / snapshot.head.commit_nonce).is_dir()


async def test_package_tamper_never_falls_back_to_previous_v1_and_cap_precedes_read(tmp_path, monkeypatch):
    from bundleInspector.storage.report_package import (
        ReportPackageIntegrityError,
        ReportPackageLimitError,
    )

    report = _large_report()
    await storage.FindingStore(tmp_path).store_report(report)
    # Force only this publication into a package. Later publication must reach
    # the integrity check without an unrelated fixture-size limit intercepting it.
    with monkeypatch.context() as force:
        _force_package(force)
        await storage.FindingStore(
            tmp_path, stream_reports=True, report_package_max_bytes=2 * 1024 * 1024,
        ).store_report(report)
    snapshot = _snapshot(tmp_path, report)
    directory = tmp_path / "report-packages" / snapshot.head.commit_nonce
    page = next(p for p in directory.iterdir() if p.name != "manifest.json")
    page.write_bytes(b"tampered page")
    with pytest.raises(ReportPackageLimitError):
        storage.materialize_report_snapshot(snapshot, job_path=tmp_path, max_bytes=1)
    with pytest.raises(ReportPackageIntegrityError):
        await storage.FindingStore(tmp_path).get_report(report.id)
    report.id = "next"
    report.warnings = []
    with pytest.raises(ReportPackageIntegrityError):
        await storage.FindingStore(tmp_path, stream_reports=True).store_report(report)
    assert storage.read_authenticated_report_head(tmp_path, None, expected_job_id=report.job_id) == snapshot.head


async def test_retained_generation_quota_failure_keeps_previous_canonical(tmp_path, monkeypatch):
    from bundleInspector.storage.report_package import ReportPackageLimitError

    _force_package(monkeypatch)
    report = _large_report()
    store = storage.FindingStore(tmp_path, stream_reports=True, report_package_max_bytes=2 * 1024 * 1024)
    await store.store_report(report)
    previous = _snapshot(tmp_path, report)
    retained = sum(p.stat().st_size for p in (tmp_path / "report-packages").rglob("*") if p.is_file())
    report.id = "next"
    restricted = storage.FindingStore(tmp_path, stream_reports=True, report_package_max_bytes=retained + 1)
    with pytest.raises(ReportPackageLimitError):
        await restricted.store_report(report)
    assert storage.read_authenticated_report_head(tmp_path, None, expected_job_id=report.job_id) == previous.head
    assert sum(p.stat().st_size for p in (tmp_path / "report-packages").rglob("*") if p.is_file()) == retained


async def test_unauthenticated_manifest_cannot_materialize(tmp_path):
    from bundleInspector.storage.report_package import is_report_package_payload

    payload = json.dumps({"_report_package": "bundleinspector.report-manifest/v2"}, separators=(",", ":")).encode()
    assert is_report_package_payload(payload)
    snapshot = storage.VisibleReportSnapshot("report", payload)
    with pytest.raises(storage.ReportHeadIntegrityError, match="authenticated HEAD"):
        storage.materialize_report_snapshot(snapshot, job_path=tmp_path)


@pytest.mark.parametrize("damaged", [False, True])
async def test_historical_key_transition_validates_package_without_reconstruction(tmp_path, monkeypatch, damaged):
    from bundleInspector.storage.report_package import (
        AuthenticatedReportPackageV2,
        ReportPackageIntegrityError,
    )

    _force_package(monkeypatch)
    previous = _large_report()
    store = storage.FindingStore(tmp_path, stream_reports=True, report_package_max_bytes=2 * 1024 * 1024)
    await store.store_report(previous)
    snapshot = _snapshot(tmp_path, previous)
    # The old raw-key representation is still an accepted historical writer
    # state; its exact HEAD authenticates the same additive descriptor.
    atomic.atomic_write_bytes(storage.report_head_key_path(tmp_path), snapshot.report_head_key)
    if damaged:
        directory = tmp_path / "report-packages" / snapshot.head.commit_nonce
        next(directory.glob("metadata-*.json")).write_bytes(b"invalid page")

    def forbidden(*_args, **_kwargs):
        pytest.fail("historical package validation reconstructed a complete Report")

    monkeypatch.setattr(AuthenticatedReportPackageV2, "reconstruct_payload", forbidden)
    candidate = _fixture("empty")
    candidate.job_id = previous.job_id
    if damaged:
        with pytest.raises(storage.ReportHeadIntegrityError) as caught:
            await store.store_report(candidate)
        assert isinstance(caught.value.__cause__, ReportPackageIntegrityError)
        assert storage.read_authenticated_report_head(tmp_path, None, expected_job_id=previous.job_id) == snapshot.head
    else:
        await store.store_report(candidate)
        current = _snapshot(tmp_path, candidate)
        assert current.head.sequence == snapshot.head.sequence + 1
        assert _snapshot(tmp_path, previous) == snapshot


async def test_repository_authorizes_before_package_materialization(tmp_path, monkeypatch):
    from bundleInspector.storage import job_repository

    report = _large_report("v2")
    repository = job_repository.JobRepository(tmp_path)
    repository.register_owner(report.job_id, "owner")
    root = tmp_path / report.job_id
    _force_package(monkeypatch)
    await storage.FindingStore(
        root, stream_reports=True, report_package_max_bytes=2 * 1024 * 1024,
    ).store_report(report)
    observed = []
    materialize = job_repository.materialize_report_snapshot

    def check(snapshot, *, job_path):
        observed.append(snapshot.head)
        assert job_path == root
        return materialize(snapshot, job_path=job_path)

    monkeypatch.setattr(job_repository, "materialize_report_snapshot", check)
    with pytest.raises(job_repository.JobAccessError):
        await repository.get_report(report.job_id, "unrelated-owner", report.id)
    assert observed == []
    restored = await repository.get_report(report.job_id, "owner", report.id)
    pair = await repository.get_report_snapshot(report.job_id, "owner", report.id)
    assert restored is not None and pair is not None
    assert restored.id == pair[0].id == report.id
    assert len(observed) == 2 and observed[0] == observed[1]
    assert restored.source_redaction_authority is None
