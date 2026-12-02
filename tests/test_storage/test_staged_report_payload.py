"""Candidate staging preserves the authenticated publication contract."""

import asyncio
import hashlib
import json
import threading

import pytest

from bundleInspector.core.report_context import provision_dashboard_join_context
from bundleInspector.reporter.redaction import sanitize_report_copy
from bundleInspector.reporter.streaming import iter_json_chunks
from bundleInspector.storage import atomic
from bundleInspector.storage import finding_store as storage
from bundleInspector.storage import report_encoding as encoding
from bundleInspector.storage.finding_store import FindingStore, ReportSizeLimitError
from bundleInspector.storage.staged_report_payload import (
    StagedPayloadSizeLimitError,
    StagedReportPayload,
)
from tests.test_storage.test_report_streaming import _fixture


def _track_candidates(monkeypatch):
    candidates = []
    original = StagedReportPayload.prepare

    def prepare(cls, *args, **kwargs):
        assert all(candidate.closed for candidate in candidates)
        candidate = original(*args, **kwargs)
        candidates.append(candidate)
        return candidate

    monkeypatch.setattr(StagedReportPayload, "prepare", classmethod(prepare))
    return candidates


@pytest.mark.parametrize("kind", ["plain", "v1", "v2", "interval", "mixed"])
@pytest.mark.parametrize("joined", [False, True])
async def test_native_candidate_rekey_matches_legacy_bytes(tmp_path, monkeypatch, kind, joined):
    report = _fixture(kind)
    if joined:
        provision_dashboard_join_context(report)
    before = report.model_dump()
    path = await FindingStore(tmp_path).store_report(report)
    expected = path.read_bytes()
    candidates = _track_candidates(monkeypatch)
    writes = []
    original_write = atomic.AtomicFileTransaction.write_chunks

    def write(transaction, destination, chunks):
        writes.append(destination)
        return original_write(transaction, destination, chunks)

    def no_full_payload(*_args, **_kwargs):
        raise AssertionError("native staging must not allocate the complete candidate bytes")

    monkeypatch.setattr(atomic.AtomicFileTransaction, "write_chunks", write)
    monkeypatch.setattr(storage, "encode_json_with_limit", no_full_payload)
    store = FindingStore(tmp_path, stream_reports=True)
    assert storage._supports_staged_report_payload(store)
    assert await store.store_report(report) == path
    assert len(candidates) == 2
    assert all(candidate.closed for candidate in candidates)
    assert len(writes) == 2 and writes[-1] == path
    assert candidates[-1].size_bytes == len(expected)
    assert candidates[-1].content_sha256 == hashlib.sha256(expected).hexdigest()
    assert path.read_bytes() == expected
    assert report.model_dump() == before
    assert not list((tmp_path / "findings").iterdir())
    restored = await FindingStore(tmp_path).get_report(report.id)
    assert restored is not None
    assert restored.id == report.id


@pytest.mark.parametrize("delta", [-1, 0, 1])
async def test_native_candidate_exact_limit_before_any_commit(tmp_path, monkeypatch, delta):
    report = _fixture("plain")
    expected = FindingStore(tmp_path)._encode_report_payload(sanitize_report_copy(report))
    limit = len(expected) + delta
    monkeypatch.setattr(storage, "MAX_STORED_REPORT_BYTES", limit)
    store = FindingStore(tmp_path, stream_reports=True)
    if delta < 0:
        with pytest.raises(ReportSizeLimitError) as caught:
            await store.store_report(report)
        assert caught.value.size_bytes == len(expected)
        assert caught.value.max_bytes == limit
        assert not list((tmp_path / "reports").iterdir())
        assert not (tmp_path / storage.REPORT_HEAD_KEY_NAME).exists()
    else:
        path = await store.store_report(report)
        assert path.read_bytes() == expected
    assert not list((tmp_path / "findings").iterdir())


async def test_later_projection_failure_wins_over_candidate_overflow(tmp_path, monkeypatch):
    failure = ValueError("later projection failure")

    def fail(*_args, **_kwargs):
        raise failure

    monkeypatch.setattr(storage, "MAX_STORED_REPORT_BYTES", 1)
    monkeypatch.setattr(encoding._ARRAY_ADAPTERS["findings"], "dump_python", fail)
    store = FindingStore(tmp_path, stream_reports=True)
    with pytest.raises(ValueError) as caught:
        await store.store_report(_fixture("plain"))
    assert caught.value is failure
    assert not list((tmp_path / "findings").iterdir())
    assert not list((tmp_path / "reports").iterdir())
    assert not (tmp_path / storage.REPORT_HEAD_KEY_NAME).exists()


@pytest.mark.parametrize("boundary", ["pending", "stage", "active", "stable", "exact", "latest"])
async def test_write_failure_keeps_recovery_and_releases_candidate(tmp_path, monkeypatch, boundary):
    report = _fixture("v2")
    store = FindingStore(tmp_path, stream_reports=True)
    stable = tmp_path / "reports" / f"{report.id}.json"
    state = storage.report_head_key_path(tmp_path)
    exact = storage.report_commit_head_path(tmp_path, report.id)
    latest = storage.latest_report_head_path(tmp_path)
    original_replace = atomic._replace_with_writer
    state_writes = 0
    failed = []
    failure = OSError("fixture publication failure")
    candidates = _track_candidates(monkeypatch)

    def replace(path, writer):
        nonlocal state_writes
        selected = False
        if path == state:
            state_writes += 1
            selected = boundary == ("pending" if state_writes == 1 else "active")
        elif boundary == "stage":
            selected = path.name.startswith(".report-stage-")
        elif boundary == "stable":
            selected = path == stable
        elif boundary == "exact":
            selected = path == exact
        elif boundary == "latest":
            selected = path == latest
        if selected and not failed:
            failed.append(path)
            raise failure
        return original_replace(path, writer)

    monkeypatch.setattr(atomic, "_replace_with_writer", replace)
    with pytest.raises(OSError) as caught:
        await store.store_report(report)
    assert caught.value is failure
    assert len(failed) == 1
    assert candidates and all(candidate.closed for candidate in candidates)
    assert not list((tmp_path / "findings").iterdir())
    monkeypatch.setattr(atomic, "_replace_with_writer", original_replace)
    await FindingStore(tmp_path, stream_reports=True).store_report(report)
    restored = await FindingStore(tmp_path).get_report(report.id)
    assert restored is not None and restored.id == report.id
    assert all(candidate.closed for candidate in candidates)
    assert not list((tmp_path / "findings").iterdir())
    assert not list((tmp_path / "reports").glob(".report-stage-*.payload"))


@pytest.mark.parametrize("boundary", ["stage", "stable"])
@pytest.mark.parametrize("same_bytes", [False, True])
async def test_postreplace_error_requires_exact_bounded_readback(
    tmp_path, monkeypatch, boundary, same_bytes,
):
    report = _fixture("plain")
    stable = tmp_path / "reports" / f"{report.id}.json"
    original_replace = atomic._replace_with_writer
    original_matches = atomic.AtomicFileTransaction.matches_chunks
    original_read = atomic.AtomicFileTransaction.read_bytes
    affected = []
    compared = []
    failures = []
    candidates = _track_candidates(monkeypatch)

    def replace(path, writer):
        result = original_replace(path, writer)
        selected = path.name.startswith(".report-stage-") if boundary == "stage" else path == stable
        if selected and not affected:
            affected.append(path)
            if not same_bytes:
                with path.open("r+b") as handle:
                    handle.write(b"!")
            failure = atomic.AtomicCommitError(path, operation="replace", cause=OSError("fixture postreplace"))
            failures.append(failure)
            raise failure
        return result

    def matches(transaction, path, chunks, *, max_bytes):
        compared.append(path)
        return original_matches(transaction, path, chunks, max_bytes=max_bytes)

    def read(transaction, path, *, max_bytes):
        assert path not in affected, "candidate readback must not allocate the whole file"
        return original_read(transaction, path, max_bytes=max_bytes)

    monkeypatch.setattr(atomic, "_replace_with_writer", replace)
    monkeypatch.setattr(atomic.AtomicFileTransaction, "matches_chunks", matches)
    monkeypatch.setattr(atomic.AtomicFileTransaction, "read_bytes", read)
    store = FindingStore(tmp_path, stream_reports=True)
    if same_bytes:
        assert await store.store_report(report) == stable
        assert json.loads(stable.read_bytes())["id"] == report.id
    else:
        with pytest.raises(atomic.AtomicCommitError) as caught:
            await store.store_report(report)
        assert caught.value is failures[0]
    assert compared == affected and len(compared) == 1
    assert candidates and all(candidate.closed for candidate in candidates)
    assert not list((tmp_path / "findings").iterdir())


@pytest.mark.parametrize("custom", ["subclass", "instance", "class"])
async def test_custom_commit_hook_receives_legacy_bytes(tmp_path, monkeypatch, custom):
    observed = []
    original = FindingStore._commit_report

    def commit(self, path, job_id, report_id, key, proposed_payload, prepare_payload):
        assert type(proposed_payload) is bytes
        assert type(prepare_payload(key)) is bytes
        observed.append(True)
        return original(self, path, job_id, report_id, key, proposed_payload, prepare_payload)

    class CustomStore(FindingStore):
        _commit_report = commit

    if custom == "class":
        monkeypatch.setattr(FindingStore, "_commit_report", commit)
    store = (CustomStore if custom == "subclass" else FindingStore)(tmp_path, stream_reports=True)
    if custom == "instance":
        monkeypatch.setattr(store, "_commit_report", commit.__get__(store))
    assert not storage._supports_staged_report_payload(store)
    await store.store_report(_fixture("plain"))
    assert observed == [True]
    assert not list((tmp_path / "findings").iterdir())


async def test_cancelled_awaiter_does_not_close_live_candidate(tmp_path, monkeypatch):
    entered = threading.Event()
    release = threading.Event()
    settled = threading.Event()
    original_write = atomic.AtomicFileTransaction.write_chunks
    original_close = StagedReportPayload.close
    candidates = _track_candidates(monkeypatch)
    writes = []

    def write(transaction, path, chunks):
        writes.append(path)
        if len(writes) == 1:
            entered.set()
            assert release.wait(10), "test did not release publication worker"
        return original_write(transaction, path, chunks)

    def close(candidate):
        original_close(candidate)
        settled.set()

    monkeypatch.setattr(atomic.AtomicFileTransaction, "write_chunks", write)
    monkeypatch.setattr(StagedReportPayload, "close", close)
    store = FindingStore(tmp_path, stream_reports=True)
    report = _fixture("plain")
    task = asyncio.create_task(store.store_report(report))
    try:
        assert await asyncio.to_thread(entered.wait, 10)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        assert len(candidates) == 1 and not candidates[0].closed
        assert candidates[0]._path.is_file()
    finally:
        release.set()
        assert await asyncio.to_thread(settled.wait, 10)
    assert candidates[0].closed
    assert not list((tmp_path / "findings").iterdir())
    restored = await FindingStore(tmp_path).get_report(report.id)
    assert restored is not None and restored.id == report.id


def test_candidate_replays_bounded_chunks_and_rejects_modified_contents(tmp_path):
    value = {"text": "\U0001f331\n\\\"" * 30_000}
    expected = json.dumps(value, indent=2, ensure_ascii=True).encode()
    candidate = StagedReportPayload.prepare(
        tmp_path, iter_json_chunks(value, indent=2, ensure_ascii=True), max_bytes=len(expected),
    )
    path = candidate._path
    try:
        for _ in range(2):
            chunks = list(candidate.iter_bytes())
            assert max(map(len, chunks)) <= 64 * 1024
            assert b"".join(chunks) == expected
        candidate._handle.seek(0)
        candidate._handle.write(b"!")
        candidate._handle.flush()
        with pytest.raises(ValueError, match="content changed"):
            list(candidate.iter_bytes())
    finally:
        candidate.close()
    assert not path.exists()


def test_candidate_overflow_reports_exact_size_and_removes_private_buffer(tmp_path):
    chunks = ["\U0001f331" * 20_000, "tail"]
    with pytest.raises(StagedPayloadSizeLimitError) as caught:
        StagedReportPayload.prepare(tmp_path, chunks, max_bytes=3)
    assert caught.value.size_bytes == len("".join(chunks).encode())
    assert caught.value.max_bytes == 3
    assert not list(tmp_path.iterdir())


@pytest.mark.parametrize("actual,expected,matches", [
    (b"abc", [b"a", b"bc"], True),
    (b"abd", [b"abc"], False),
    (b"abcd", [b"abc"], False),
    (b"ab", [b"abc"], False),
    (b"", [], True),
])
def test_transaction_comparison_is_exact(tmp_path, actual, expected, matches):
    target = tmp_path / "payload"
    target.write_bytes(actual)
    with atomic.atomic_file_transaction(tmp_path / "lock") as transaction:
        assert transaction.matches_chunks(target, expected, max_bytes=4) is matches


def test_transaction_comparison_limit_and_writer_failure(tmp_path):
    target = tmp_path / "payload"
    target.write_bytes(b"previous")
    failure = MemoryError("fixture producer failure")

    def chunks():
        yield b"new" * 50_000
        raise failure

    with atomic.atomic_file_transaction(tmp_path / "lock") as transaction:
        with pytest.raises(atomic.AtomicReadLimitError):
            transaction.matches_chunks(target, [b"previous"], max_bytes=3)
        with pytest.raises(MemoryError) as caught:
            transaction.write_chunks(target, chunks())
        assert caught.value is failure
    assert target.read_bytes() == b"previous"
    assert not list(tmp_path.glob("*.tmp"))
