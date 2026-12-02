"""Native writer recovery authenticates old payloads without whole-file reads."""

import hashlib
from contextlib import closing

import pytest

from bundleInspector.storage import atomic
from bundleInspector.storage import finding_store as storage
from bundleInspector.storage.models import Report
from bundleInspector.storage.staged_report_payload import StagedReportPayload


@pytest.mark.parametrize("stable_state", ["valid", "missing", "changed", "oversized"])
async def test_active_recovery_streams_and_restores_old_report(
    tmp_path, monkeypatch, stable_state,
):
    old = Report(id="old", job_id="job", warnings=["old record " * 12000])
    store = storage.FindingStore(tmp_path, stream_reports=True)
    stable = tmp_path / "reports" / "old.json"
    original_write = atomic.AtomicFileTransaction.write_chunks

    def crash(transaction, path, chunks):
        if path == stable:
            raise OSError("injected crash after active state")
        return original_write(transaction, path, chunks)

    with monkeypatch.context() as fault:
        fault.setattr(atomic.AtomicFileTransaction, "write_chunks", crash)
        with pytest.raises(OSError, match="injected crash"):
            await store.store_report(old)
    stage = next((tmp_path / "reports").glob(".report-stage-*.payload"))
    expected = stage.read_bytes()
    limit = len(expected) + 1
    if stable_state == "valid":
        stable.write_bytes(expected)
    elif stable_state == "changed":
        stable.write_bytes(b"!" + expected[1:])
    elif stable_state == "oversized":
        stable.write_bytes(b"!" * (limit + 1))
    seen = []
    copies = []
    original_read = atomic.AtomicFileTransaction.read_bytes
    original_iter = atomic.AtomicFileTransaction.iter_bytes
    original_prepare = StagedReportPayload.prepare_bytes

    def no_full_read(transaction, path, *, max_bytes):
        assert path not in (stable, stage), "recovery allocated a full old payload"
        return original_read(transaction, path, max_bytes=max_bytes)

    def chunks(transaction, path, *, max_bytes):
        with closing(original_iter(transaction, path, max_bytes=max_bytes)) as source:
            for chunk in source:
                assert len(chunk) <= 64 * 1024
                seen.append(path)
                yield chunk

    def prepare(cls, *args, **kwargs):
        result = original_prepare(*args, **kwargs)
        copies.append(result)
        return result

    with monkeypatch.context() as guard:
        guard.setattr(storage, "MAX_STORED_REPORT_BYTES", limit)
        guard.setattr(atomic.AtomicFileTransaction, "read_bytes", no_full_read)
        guard.setattr(atomic.AtomicFileTransaction, "iter_bytes", chunks)
        guard.setattr(StagedReportPayload, "prepare_bytes", classmethod(prepare))
        await store.store_report(Report(id="new", job_id="job"))
    assert stage in seen
    if stable_state != "missing":
        assert stable in seen
    assert copies and all(candidate.closed for candidate in copies)
    assert stable.read_bytes() == expected
    assert not list((tmp_path / "findings").iterdir())
    assert not list((tmp_path / "reports").glob(".report-stage-*.payload"))
    restored = await store.get_report("old")
    assert restored is not None and restored.warnings == old.warnings
    latest = await store.get_latest_report()
    assert latest is not None and latest.id == "new"


@pytest.mark.parametrize("bad_stage", ["changed", "oversized"])
async def test_referenced_bad_stage_rejects_new_commit_even_with_valid_stable(
    tmp_path, monkeypatch, bad_stage,
):
    store = storage.FindingStore(tmp_path, stream_reports=True)
    report = Report(id="old", job_id="job")
    stable = await store.store_report(report)
    state_path = storage.report_head_key_path(tmp_path)
    previous_state = state_path.read_bytes()
    snapshot = storage.read_authenticated_report_snapshot(
        tmp_path, "old", expected_job_id="job",
    )
    stage = storage._report_stage_path(tmp_path, snapshot.head)
    expected = stable.read_bytes()
    limit = len(expected)
    stage.write_bytes(b"!" + expected[1:] if bad_stage == "changed" else b"!" * (limit + 1))
    monkeypatch.setattr(storage, "MAX_STORED_REPORT_BYTES", limit)
    with pytest.raises(storage.ReportHeadIntegrityError, match="referenced report stage"):
        await store.store_report(report)
    assert stable.read_bytes() == expected and state_path.read_bytes() == previous_state
    assert not list((tmp_path / "findings").iterdir())


@pytest.mark.parametrize("late_invalid", [False, True])
async def test_historical_repairs_stage_only_after_validation_and_release_on_failure(
    tmp_path, monkeypatch, late_invalid,
):
    store = storage.FindingStore(tmp_path, stream_reports=True)
    records = {}
    for report_id in ("old-a", "old-b"):
        report = Report(id=report_id, job_id="job", warnings=[report_id * 16000])
        stable = await store.store_report(report)
        snapshot = storage.read_authenticated_report_snapshot(
            tmp_path, report_id, expected_job_id="job",
        )
        records[report_id] = (stable, stable.read_bytes(), snapshot.head)
    key = storage.load_existing_report_head_key(tmp_path)
    state_path = storage.report_head_key_path(tmp_path)
    state_path.write_bytes(key)  # Historical format predates the state envelope.
    for report_id, (stable, expected, head) in records.items():
        stage = storage._report_stage_path(tmp_path, head)
        stage.write_bytes(
            b"!" + expected[1:] if late_invalid and report_id == "old-b" else expected
        )
        stable.write_bytes(b"broken")
    copies = []
    original_prepare = StagedReportPayload.prepare_bytes

    def prepare(cls, *args, **kwargs):
        result = original_prepare(*args, **kwargs)
        copies.append(result)
        return result

    monkeypatch.setattr(StagedReportPayload, "prepare_bytes", classmethod(prepare))
    if late_invalid:
        with pytest.raises(storage.ReportHeadIntegrityError, match="referenced report stage"):
            await store.store_report(Report(id="new", job_id="job"))
        assert len(copies) == 1
        assert all(stable.read_bytes() == b"broken" for stable, _, _ in records.values())
        assert state_path.read_bytes() == key
        assert not (tmp_path / "reports" / "new.json").exists()
    else:
        await store.store_report(Report(id="new", job_id="job"))
        assert len(copies) == 2
        for stable, expected, _head in records.values():
            assert stable.read_bytes() == expected
            restored = await store.get_report(stable.stem)
            assert restored is not None and restored.id == stable.stem
    assert copies and all(candidate.closed for candidate in copies)
    assert not list((tmp_path / "findings").iterdir())


def test_chunk_reader_bounds_identity_and_consumer_failure_cleanup(tmp_path, monkeypatch):
    target = tmp_path / "payload"
    data = b"x" * (130 * 1024)
    target.write_bytes(data)
    scratch = tmp_path / "scratch"
    with atomic.atomic_file_transaction(tmp_path / "lock") as transaction:
        with closing(transaction.iter_bytes(target, max_bytes=len(data))) as chunks:
            candidate = StagedReportPayload.prepare_bytes(scratch, chunks, max_bytes=len(data))
        try:
            assert candidate.content_sha256 == hashlib.sha256(data).hexdigest()
            assert b"".join(candidate.iter_bytes()) == data
        finally:
            candidate.close()
        with pytest.raises(atomic.AtomicReadLimitError):
            with closing(transaction.iter_bytes(target, max_bytes=len(data) - 1)) as chunks:
                StagedReportPayload.prepare_bytes(scratch, chunks, max_bytes=len(data))
        original_verify = atomic._verify_regular_identity

        def reject_at_end(path, fd):
            if path == target:
                raise atomic.UnsafePathError("injected identity loss")
            return original_verify(path, fd)

        monkeypatch.setattr(atomic, "_verify_regular_identity", reject_at_end)
        with pytest.raises(atomic.UnsafePathError, match="identity loss"):
            with closing(transaction.iter_bytes(target, max_bytes=len(data))) as chunks:
                StagedReportPayload.prepare_bytes(scratch, chunks, max_bytes=len(data))
    assert not list(scratch.iterdir())
    target.unlink()  # No abandoned reader holds the file open on Windows.
