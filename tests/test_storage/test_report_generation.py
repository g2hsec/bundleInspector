from __future__ import annotations

import re

import pytest

import bundleInspector.storage.job_repository as repository_module
from bundleInspector.storage.finding_store import FindingStore
from bundleInspector.storage.job_repository import JobAccessError, JobRepository
from bundleInspector.storage.models import Report


async def _stored_report(tmp_path, *, job_id: str, report_id: str) -> tuple[JobRepository, Report]:
    repository = JobRepository(tmp_path / "cache")
    repository.register_owner(job_id, "local")
    report = Report(id=report_id, job_id=job_id, seed_urls=["https://example.test/"])
    await FindingStore(tmp_path / "cache" / job_id).store_report(report)
    return repository, report


@pytest.mark.asyncio
async def test_report_generation_is_stable_authenticated_and_content_read_free(
    monkeypatch,
    tmp_path,
) -> None:
    repository, report = await _stored_report(
        tmp_path,
        job_id="generation-job",
        report_id="generation-report",
    )
    snapshot = await repository.get_report_snapshot("generation-job", "local", report.id)
    assert snapshot is not None
    loaded, snapshot_generation = snapshot
    assert loaded.id == report.id
    original_read = repository_module.atomic_read_text

    def forbidden_content_read(path):
        if path.suffix == ".json":
            raise AssertionError(f"report content was read: {path}")
        return original_read(path)

    monkeypatch.setattr(repository_module, "atomic_read_text", forbidden_content_read)
    cheap_generation = await repository.get_report_generation(
        "generation-job",
        "local",
        report.id,
    )

    assert cheap_generation == snapshot_generation
    assert re.fullmatch(r"[0-9a-f]{64}", cheap_generation.token)
    assert cheap_generation.size_bytes > 0
    assert "generation-job" not in cheap_generation.token
    assert "generation-report" not in cheap_generation.token


@pytest.mark.asyncio
async def test_same_report_id_atomic_overwrite_changes_generation(tmp_path) -> None:
    repository, report = await _stored_report(
        tmp_path,
        job_id="overwrite-job",
        report_id="same-report",
    )
    before = await repository.get_report_generation("overwrite-job", "local", report.id)
    assert before is not None

    report.seed_urls = ["https://example.test/changed"]
    await FindingStore(tmp_path / "cache" / "overwrite-job").store_report(report)
    after = await repository.get_report_generation("overwrite-job", "local", report.id)

    assert after is not None
    assert after.token != before.token
    snapshot = await repository.get_report_snapshot("overwrite-job", "local", report.id)
    assert snapshot is not None
    assert snapshot[0].seed_urls == ["https://example.test/changed"]
    assert snapshot[1] == after


@pytest.mark.asyncio
async def test_latest_generation_changes_when_new_report_becomes_latest(tmp_path) -> None:
    repository, first = await _stored_report(
        tmp_path,
        job_id="latest-job",
        report_id="report-a",
    )
    before = await repository.get_report_generation("latest-job", "local")
    assert before is not None

    second = Report(id="report-z", job_id="latest-job")
    await FindingStore(tmp_path / "cache" / "latest-job").store_report(second)
    after = await repository.get_report_generation("latest-job", "local")
    snapshot = await repository.get_report_snapshot("latest-job", "local")

    assert first.id != second.id
    assert after is not None and after.token != before.token
    assert snapshot is not None
    assert snapshot[0].id == second.id
    assert snapshot[1] == after


@pytest.mark.asyncio
async def test_snapshot_remains_consistent_when_report_changes_after_locked_read(
    monkeypatch,
    tmp_path,
) -> None:
    repository, report = await _stored_report(
        tmp_path,
        job_id="racing-job",
        report_id="racing-report",
    )
    original_read = repository_module.read_authenticated_report_snapshot
    replacement = report.model_copy(deep=True)
    replacement.seed_urls = ["https://example.test/replaced"]
    replaced = False

    def replace_after_first_read(job_path, report_id, **kwargs):
        nonlocal replaced
        snapshot = original_read(job_path, report_id, **kwargs)
        if not replaced:
            replaced = True
            import asyncio

            asyncio.run(FindingStore(job_path).store_report(replacement))
        return snapshot

    monkeypatch.setattr(
        repository_module,
        "read_authenticated_report_snapshot",
        replace_after_first_read,
    )

    snapshot = await repository.get_report_snapshot("racing-job", "local", report.id)

    assert replaced
    assert snapshot is not None
    assert snapshot[0].seed_urls == ["https://example.test/"]
    assert snapshot[1] != await repository.get_report_generation(
        "racing-job",
        "local",
        report.id,
    )


@pytest.mark.asyncio
async def test_generation_preserves_repository_authorization_and_missing_semantics(tmp_path) -> None:
    repository, report = await _stored_report(
        tmp_path,
        job_id="authorization-job",
        report_id="authorization-report",
    )

    with pytest.raises(JobAccessError):
        await repository.get_report_generation("authorization-job", "mallory", report.id)
    with pytest.raises(JobAccessError):
        await repository.get_report_snapshot("authorization-job", "mallory", report.id)
    assert await repository.get_report_generation(
        "authorization-job",
        "local",
        "missing-report",
    ) is None
    assert await repository.get_report_snapshot(
        "authorization-job",
        "local",
        "missing-report",
    ) is None
