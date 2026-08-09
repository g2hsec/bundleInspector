from __future__ import annotations

import asyncio
import os
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

import bundleInspector.storage.atomic as atomic_module
from bundleInspector.storage.atomic import (
    UnsafePathError,
    atomic_write_bytes,
    atomic_write_text,
)
from bundleInspector.storage.finding_store import FindingStore, ReportHeadIntegrityError
from bundleInspector.storage.job_repository import JobAccessError, JobRepository
from bundleInspector.storage.models import Report

_MAX_REPORT_BYTES = 64 * 1024 * 1024
_PROCESS_WORKER = r"""
import asyncio
import sys
from pathlib import Path

from bundleInspector.storage.finding_store import FindingStore
from bundleInspector.storage.job_repository import JobRepository
from bundleInspector.storage.models import Report


async def main() -> None:
    cache = Path(sys.argv[1])
    role = sys.argv[2]
    if role == "writer":
        store = FindingStore(cache / "process-job")
        for index in range(30):
            await store.store_report(
                Report(
                    id="process-report",
                    job_id="process-job",
                    seed_urls=[f"https://writer-{index:03d}.example/"],
                )
            )
            await asyncio.sleep(0)
        return

    repository = JobRepository(cache)
    for _ in range(80):
        snapshot = await repository.get_report_snapshot(
            "process-job",
            "local",
            "process-report",
        )
        assert snapshot is not None
        assert snapshot[0].id == "process-report"
        assert await repository.get_report_generation(
            "process-job",
            "local",
            "process-report",
        ) is not None
        await asyncio.sleep(0)


asyncio.run(main())
"""


def _report_head(job_root: Path, report_id: str) -> Path:
    return job_root / "reports" / f".report-head.{report_id}"


def _latest_head(job_root: Path) -> Path:
    return job_root / "reports" / ".latest-report-head"


async def _owned_store(
    tmp_path: Path,
    *,
    job_id: str,
    report: Report,
) -> tuple[Path, JobRepository, FindingStore]:
    cache = tmp_path / "cache"
    repository = JobRepository(cache)
    repository.register_owner(job_id, "local")
    store = FindingStore(cache / job_id)
    await store.store_report(report)
    return cache, repository, store


@pytest.mark.asyncio
async def test_authenticated_head_rejects_same_size_mtime_restored_payload_mutation(
    tmp_path: Path,
) -> None:
    report = Report(
        id="same-size-report",
        job_id="same-size-job",
        seed_urls=["https://aaaa.example/"],
    )
    cache, repository, _store = await _owned_store(
        tmp_path,
        job_id=report.job_id,
        report=report,
    )
    job_root = cache / report.job_id
    report_path = job_root / "reports" / f"{report.id}.json"
    assert _report_head(job_root, report.id).is_file()
    assert _latest_head(job_root).is_file()

    before = await repository.get_report_generation(report.job_id, "local", report.id)
    assert before is not None
    before_stat = report_path.stat()
    payload = report_path.read_bytes()
    replacement = payload.replace(
        b"https://aaaa.example/",
        b"https://bbbb.example/",
    )
    assert replacement != payload
    assert len(replacement) == len(payload)
    with report_path.open("r+b") as handle:
        handle.write(replacement)
        handle.truncate()
        handle.flush()
        os.fsync(handle.fileno())
    os.utime(
        report_path,
        ns=(before_stat.st_atime_ns, before_stat.st_mtime_ns),
    )

    after = await repository.get_report_generation(report.job_id, "local", report.id)
    assert after == before
    with pytest.raises(ValueError, match="integrity|digest|commit"):
        await repository.get_report_snapshot(report.job_id, "local", report.id)


@pytest.mark.asyncio
async def test_true_concurrent_same_id_reads_never_break_writer_or_exhaust_snapshot(
    tmp_path: Path,
) -> None:
    report = Report(id="same-report", job_id="concurrent-job")
    _cache, repository, store = await _owned_store(
        tmp_path,
        job_id=report.job_id,
        report=report,
    )
    writer_errors: list[Exception] = []
    reader_errors: list[Exception] = []
    start = asyncio.Event()

    async def writer() -> None:
        await start.wait()
        for index in range(80):
            candidate = Report(
                id=report.id,
                job_id=report.job_id,
                seed_urls=[f"https://version-{index:03d}.example/"],
            )
            try:
                await store.store_report(candidate)
            except Exception as exc:
                writer_errors.append(exc)
            await asyncio.sleep(0)

    async def reader() -> None:
        await start.wait()
        for _ in range(120):
            try:
                snapshot = await repository.get_report_snapshot(
                    report.job_id,
                    "local",
                    report.id,
                )
                assert snapshot is not None
                assert snapshot[0].id == report.id
                assert await repository.get_report_generation(
                    report.job_id,
                    "local",
                    report.id,
                ) is not None
            except Exception as exc:
                reader_errors.append(exc)
            await asyncio.sleep(0)

    tasks = [asyncio.create_task(writer()), *(asyncio.create_task(reader()) for _ in range(4))]
    start.set()
    await asyncio.gather(*tasks)

    assert writer_errors == []
    assert reader_errors == []


@pytest.mark.asyncio
async def test_cross_process_same_id_writers_and_readers_share_one_transaction(
    tmp_path: Path,
) -> None:
    report = Report(id="process-report", job_id="process-job")
    cache, _repository, _store = await _owned_store(
        tmp_path,
        job_id=report.job_id,
        report=report,
    )
    roles = ("writer", "writer", "reader", "reader")
    processes = [
        await asyncio.create_subprocess_exec(
            sys.executable,
            "-c",
            _PROCESS_WORKER,
            str(cache),
            role,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        for role in roles
    ]
    try:
        results = await asyncio.wait_for(
            asyncio.gather(*(process.communicate() for process in processes)),
            timeout=120,
        )
    except TimeoutError:
        for process in processes:
            if process.returncode is None:
                process.kill()
        await asyncio.gather(*(process.wait() for process in processes))
        raise

    for process, (_stdout, stderr) in zip(processes, results, strict=True):
        assert process.returncode == 0, stderr.decode("utf-8", errors="replace")


@pytest.mark.asyncio
async def test_latest_uses_commit_order_and_ignores_timestamp_and_directory_noise(
    tmp_path: Path,
) -> None:
    first = Report(id="report-z", job_id="latest-order-job")
    cache, repository, store = await _owned_store(
        tmp_path,
        job_id=first.job_id,
        report=first,
    )
    second = Report(id="report-a", job_id=first.job_id)
    await store.store_report(second)
    reports_path = cache / first.job_id / "reports"
    same_timestamp = 1_900_000_000_000_000_000
    for report_id in (first.id, second.id):
        os.utime(
            reports_path / f"{report_id}.json",
            ns=(same_timestamp, same_timestamp),
        )

    selected = await repository.get_report_snapshot(first.job_id, "local")
    assert selected is not None
    assert selected[0].id == second.id
    generation_before = await repository.get_report_generation(first.job_id, "local")
    assert generation_before is not None

    (reports_path / "ignored.tmp").write_text("directory noise", encoding="utf-8")
    generation_after = await repository.get_report_generation(first.job_id, "local")
    assert generation_after == generation_before

    await store.store_report(first)
    os.utime(
        reports_path / f"{first.id}.json",
        ns=(same_timestamp - 10_000, same_timestamp - 10_000),
    )
    overwritten = await repository.get_report_snapshot(first.job_id, "local")
    assert overwritten is not None
    assert overwritten[0].id == first.id


@pytest.mark.asyncio
async def test_payload_first_head_failure_never_authenticates_uncommitted_bytes(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    report = Report(
        id="crash-report",
        job_id="crash-job",
        seed_urls=["https://before.example/"],
    )
    cache, repository, store = await _owned_store(
        tmp_path,
        job_id=report.job_id,
        report=report,
    )
    job_root = cache / report.job_id
    head_path = _report_head(job_root, report.id)
    head_before = head_path.read_bytes()
    generation_before = await repository.get_report_generation(report.job_id, "local", report.id)
    original_replace = atomic_module._replace_with_writer

    def fail_head_publish(path: Path, writer) -> None:
        if path == head_path:
            raise OSError("simulated crash before authenticated HEAD publish")
        original_replace(path, writer)

    monkeypatch.setattr(atomic_module, "_replace_with_writer", fail_head_publish)
    replacement = report.model_copy(deep=True)
    replacement.seed_urls = ["https://afterx.example/"]

    with pytest.raises(OSError, match="simulated crash"):
        await store.store_report(replacement)

    assert head_path.read_bytes() == head_before
    generation_after = await repository.get_report_generation(
        report.job_id,
        "local",
        report.id,
    )
    assert generation_after is not None and generation_after != generation_before
    committed = await repository.get_report_snapshot(report.job_id, "local", report.id)
    assert committed is not None
    assert committed[0].seed_urls == replacement.seed_urls


@pytest.mark.asyncio
async def test_writer_recovers_authenticated_exact_head_after_latest_publish_failure(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    report = Report(
        id="latest-crash-report",
        job_id="latest-crash-job",
        seed_urls=["https://before.example/"],
    )
    cache, repository, store = await _owned_store(
        tmp_path,
        job_id=report.job_id,
        report=report,
    )
    latest_head = _latest_head(cache / report.job_id)
    original_replace = atomic_module._replace_with_writer
    failed = False

    def fail_latest_publish_once(path: Path, writer) -> None:
        nonlocal failed
        if path == latest_head and not failed:
            failed = True
            raise OSError("simulated crash before latest HEAD publish")
        original_replace(path, writer)

    monkeypatch.setattr(
        atomic_module,
        "_replace_with_writer",
        fail_latest_publish_once,
    )
    interrupted = report.model_copy(deep=True)
    interrupted.seed_urls = ["https://interrupted.example/"]

    with pytest.raises(OSError, match="simulated crash"):
        await store.store_report(interrupted)

    exact = await repository.get_report_snapshot(
        report.job_id,
        "local",
        report.id,
    )
    assert exact is not None
    assert exact[0].seed_urls == interrupted.seed_urls
    latest_after_interruption = await repository.get_report_snapshot(
        report.job_id,
        "local",
    )
    assert latest_after_interruption is not None
    assert latest_after_interruption[0].seed_urls == interrupted.seed_urls

    recovered = report.model_copy(deep=True)
    recovered.seed_urls = ["https://recovered.example/"]
    await store.store_report(recovered)
    latest = await repository.get_report_snapshot(report.job_id, "local")
    assert latest is not None
    assert latest[0].seed_urls == recovered.seed_urls


@pytest.mark.asyncio
async def test_report_and_latest_heads_fail_closed_on_tamper_and_hardlink(
    tmp_path: Path,
) -> None:
    report = Report(id="tamper-report", job_id="tamper-job")
    cache, repository, store = await _owned_store(
        tmp_path,
        job_id=report.job_id,
        report=report,
    )
    job_root = cache / report.job_id
    report_head = _report_head(job_root, report.id)
    latest_head = _latest_head(job_root)

    valid_report_head = report_head.read_bytes()
    report_head.write_bytes(valid_report_head.replace(b"sha256", b"sha25x", 1))
    with pytest.raises(ValueError, match="integrity|authentication|HEAD"):
        await repository.get_report_generation(report.job_id, "local", report.id)
    with pytest.raises(ValueError, match="integrity|authentication|HEAD"):
        await store.store_report(report)

    atomic_write_bytes(report_head, valid_report_head)
    await store.store_report(report)
    outside = tmp_path / "outside-head"
    outside.write_bytes(latest_head.read_bytes())
    latest_head.unlink()
    os.link(outside, latest_head)
    with pytest.raises(UnsafePathError):
        await repository.get_report_generation(report.job_id, "local")


@pytest.mark.asyncio
async def test_report_head_symbolic_link_fails_closed(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    report = Report(id="reparse-report", job_id="reparse-job")
    cache, repository, _store = await _owned_store(
        tmp_path,
        job_id=report.job_id,
        report=report,
    )
    report_head = _report_head(cache / report.job_id, report.id)
    outside = tmp_path / "outside-reparse-head"
    outside.write_bytes(report_head.read_bytes())
    report_head.unlink()
    try:
        report_head.symlink_to(outside)
    except OSError as symlink_error:
        if (
            os.name != "nt"
            or getattr(symlink_error, "winerror", None) != 1314
        ):
            raise AssertionError("report-HEAD symlink creation failed") from symlink_error
        report_head.write_bytes(outside.read_bytes())
        original_lstat = atomic_module.os.lstat

        def mark_reparse(path: Path) -> os.stat_result | SimpleNamespace:
            metadata = original_lstat(path)
            if Path(path) == report_head:
                return SimpleNamespace(
                    st_mode=metadata.st_mode,
                    st_nlink=metadata.st_nlink,
                    st_file_attributes=(
                        getattr(metadata, "st_file_attributes", 0) | 0x400
                    ),
                )
            return metadata

        monkeypatch.setattr(atomic_module.os, "lstat", mark_reparse)

    with pytest.raises(UnsafePathError):
        await repository.get_report_generation(report.job_id, "local", report.id)


@pytest.mark.asyncio
async def test_report_snapshot_enforces_64mib_limit_before_unbounded_read(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    report = Report(id="oversized-report", job_id="oversized-job")
    cache, repository, _store = await _owned_store(
        tmp_path,
        job_id=report.job_id,
        report=report,
    )
    report_path = cache / report.job_id / "reports" / f"{report.id}.json"
    with report_path.open("r+b") as handle:
        handle.truncate(_MAX_REPORT_BYTES + 1)

    bounded_calls: list[tuple[Path, int]] = []
    original_bounded_read = atomic_module._read_existing_regular_bytes_bounded

    def observe_bounded_read(path: Path, *, max_bytes: int) -> bytes:
        bounded_calls.append((path, max_bytes))
        return original_bounded_read(path, max_bytes=max_bytes)

    monkeypatch.setattr(
        atomic_module,
        "_read_existing_regular_bytes_bounded",
        observe_bounded_read,
    )

    with pytest.raises(ValueError, match="limit|large|integrity"):
        await repository.get_report_snapshot(report.job_id, "local", report.id)
    assert (report_path, _MAX_REPORT_BYTES) in bounded_calls


@pytest.mark.asyncio
async def test_head_restart_key_rotation_owner_and_legacy_headless_semantics(
    tmp_path: Path,
) -> None:
    report = Report(id="restart-report", job_id="restart-job")
    cache, repository, _store = await _owned_store(
        tmp_path,
        job_id=report.job_id,
        report=report,
    )
    before = await repository.get_report_generation(report.job_id, "local", report.id)
    restarted = await JobRepository(cache).get_report_generation(
        report.job_id,
        "local",
        report.id,
    )
    assert before is not None
    assert restarted == before

    atomic_write_bytes(cache / ".public-view-key", b"R" * 32)
    rotated_repository = JobRepository(cache)
    rotated = await rotated_repository.get_report_generation(
        report.job_id,
        "local",
        report.id,
    )
    assert rotated is not None
    assert rotated.token != before.token
    snapshot = await rotated_repository.get_report_snapshot(
        report.job_id,
        "local",
        report.id,
    )
    assert snapshot is not None
    assert snapshot[0].id == report.id

    with pytest.raises(JobAccessError):
        await rotated_repository.get_report_generation(report.job_id, "mallory", report.id)

    legacy_job = "legacy-headless-job"
    rotated_repository.register_owner(legacy_job, "local")
    legacy_report = Report(id="legacy-report", job_id=legacy_job)
    legacy_path = cache / legacy_job / "reports" / f"{legacy_report.id}.json"
    legacy_path.parent.mkdir(parents=True)
    atomic_write_text(legacy_path, legacy_report.model_dump_json())

    assert await rotated_repository.get_report_generation(
        legacy_job,
        "local",
        legacy_report.id,
    ) is None
    assert await rotated_repository.get_report_snapshot(
        legacy_job,
        "local",
        legacy_report.id,
    ) is None
    legacy_loaded = await rotated_repository.get_report(
        legacy_job,
        "local",
        legacy_report.id,
    )
    assert legacy_loaded is not None
    assert legacy_loaded.id == legacy_report.id

    ownerless_job = "ownerless-head-job"
    ownerless_path = cache / ownerless_job / "reports" / "ownerless.json"
    ownerless_path.parent.mkdir(parents=True)
    atomic_write_text(
        ownerless_path,
        Report(id="ownerless", job_id=ownerless_job).model_dump_json(),
    )
    with pytest.raises(JobAccessError):
        await rotated_repository.get_report_generation(ownerless_job, "local", "ownerless")


@pytest.mark.asyncio
@pytest.mark.parametrize("remaining_authority", ["both", "exact", "latest"])
async def test_missing_head_key_never_downgrades_authenticated_report_to_legacy(
    tmp_path: Path,
    remaining_authority: str,
) -> None:
    report = Report(
        id="authenticated-report",
        job_id="authenticated-job",
        seed_urls=["https://original.example/"],
    )
    cache, repository, store = await _owned_store(
        tmp_path,
        job_id=report.job_id,
        report=report,
    )
    job_root = cache / report.job_id
    (job_root / ".report-head-key").unlink()
    if remaining_authority == "exact":
        _latest_head(job_root).unlink()
    elif remaining_authority == "latest":
        _report_head(job_root, report.id).unlink()
    payload_path = job_root / "reports" / f"{report.id}.json"
    modified = report.model_copy(deep=True)
    modified.seed_urls = ["https://modified.example/"]
    atomic_write_text(payload_path, modified.model_dump_json())

    for report_id in (report.id, None):
        with pytest.raises(ReportHeadIntegrityError, match="key is missing"):
            await repository.get_report_generation(
                report.job_id,
                "local",
                report_id,
            )
        with pytest.raises(ReportHeadIntegrityError, match="key is missing"):
            await repository.get_report_snapshot(
                report.job_id,
                "local",
                report_id,
            )
        with pytest.raises(ReportHeadIntegrityError, match="key is missing"):
            await repository.get_report(
                report.job_id,
                "local",
                report_id,
            )
    with pytest.raises(ReportHeadIntegrityError, match="key is missing"):
        await store.get_latest_report()
