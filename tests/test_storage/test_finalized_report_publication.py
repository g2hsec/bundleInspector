"""Final publication releases raw preparation state and owns encrypted replay."""

import asyncio
import gc
import threading
import weakref

import pytest

from bundleInspector.core.report_context import provision_dashboard_join_context
from bundleInspector.reporter import prepared_snapshot, redaction
from bundleInspector.storage import finding_store as storage
from bundleInspector.storage import source_redaction_authority as authority
from bundleInspector.storage.finding_store import FindingStore
from bundleInspector.storage.report_record_spool import ReportRecordSpool
from bundleInspector.storage.staged_report_payload import StagedReportPayload
from tests.test_storage.test_report_streaming import _fixture

_SPOOL_BUDGET = 2 * 1024 * 1024


def _native_store(root, *, max_bytes=_SPOOL_BUDGET):
    store = FindingStore(root, stream_reports=True, report_package_max_bytes=max_bytes)
    assert storage._supports_staged_report_payload(store)
    return store


def _track_owned_generations(monkeypatch):
    snapshots = []
    spools = []
    capture = redaction._capture_owned_storage_snapshot
    initialize = ReportRecordSpool.__init__

    def capture_snapshot(report):
        owned = capture(report)
        snapshots.append(weakref.ref(owned.report))
        return owned

    def initialize_spool(self, *args, **kwargs):
        initialize(self, *args, **kwargs)
        spools.append(self)

    monkeypatch.setattr(redaction, "_capture_owned_storage_snapshot", capture_snapshot)
    monkeypatch.setattr(ReportRecordSpool, "__init__", initialize_spool)
    return snapshots, spools


def _assert_final_generation_only(snapshots, spools):
    gc.collect()
    assert len(snapshots) == 1 and snapshots[0]() is None
    assert len(spools) == 2
    provisional, finalized = spools
    assert provisional.closed and provisional._cipher is None
    assert not finalized.closed and finalized._cipher is not None
    assert finalized.max_bytes == provisional.max_bytes - provisional.size_bytes
    assert finalized.size_bytes + provisional.size_bytes <= provisional.max_bytes


async def test_raw_snapshot_is_released_before_staging_rekey_and_commit(tmp_path, monkeypatch):
    report = _fixture("mixed")
    provision_dashboard_join_context(report)
    original = prepared_snapshot._fingerprint(report)
    path = await FindingStore(tmp_path).store_report(report)
    expected = path.read_bytes()
    snapshots, spools = _track_owned_generations(monkeypatch)
    prepare = StagedReportPayload.prepare
    stages = []
    commits = []

    def observe_stage(cls, *args, **kwargs):
        _assert_final_generation_only(snapshots, spools)
        candidate = prepare(*args, **kwargs)
        stages.append(candidate)
        return candidate

    def observe_commit(_plan):
        _assert_final_generation_only(snapshots, spools)
        commits.append(True)

    monkeypatch.setattr(StagedReportPayload, "prepare", classmethod(observe_stage))
    assert await _native_store(tmp_path).store_report(report, precommit_check=observe_commit) == path
    assert len(stages) == 2, "the existing key must re-encode the finalized generation"
    assert commits == [True]
    assert all(candidate.closed for candidate in stages)
    assert all(spool.closed for spool in spools)
    assert path.read_bytes() == expected
    assert prepared_snapshot._fingerprint(report) == original
    assert not list((tmp_path / "findings").iterdir())


async def test_combined_generation_quota_falls_back_and_cleans_both_spools(tmp_path, monkeypatch):
    report = _fixture("v2")
    path = await FindingStore(tmp_path).store_report(report)
    expected = path.read_bytes()
    original = prepared_snapshot._fingerprint(report)
    with ReportRecordSpool(tmp_path / "measure", max_bytes=_SPOOL_BUDGET) as measured:
        projected, _material = storage._prepare_spooled_storage_authority(
            redaction._capture_owned_storage_snapshot(report), measured,
        )
        limit = measured.size_bytes
        assert limit > 0
        del projected
    snapshots, spools = _track_owned_generations(monkeypatch)
    fallback = authority._prepare_sanitized_source_redaction_authority
    fallbacks = []

    def observe_fallback(source, *args, **kwargs):
        assert len(snapshots) == 1 and snapshots[0]() is source
        assert prepared_snapshot._fingerprint(source) == original
        assert len(spools) == 2 and all(spool.closed for spool in spools)
        fallbacks.append(True)
        return fallback(source, *args, **kwargs)

    monkeypatch.setattr(authority, "_prepare_sanitized_source_redaction_authority", observe_fallback)
    await _native_store(tmp_path, max_bytes=limit).store_report(report)
    assert fallbacks == [True]
    assert spools[0].size_bytes == limit and spools[1].max_bytes == 0
    assert spools[1].size_bytes == 0
    assert path.read_bytes() == expected
    assert prepared_snapshot._fingerprint(report) == original
    assert not list((tmp_path / "findings").iterdir())
    assert not list((tmp_path / "measure").iterdir())


async def test_final_generation_write_failure_preserves_prior_head_and_cleans(tmp_path, monkeypatch):
    report = _fixture("v2")
    path = await FindingStore(tmp_path).store_report(report)
    previous = storage.read_authenticated_report_snapshot(tmp_path, report.id)
    _snapshots, spools = _track_owned_generations(monkeypatch)
    write = ReportRecordSpool._write
    failure = OSError("fixture final generation write failure")
    failed = []

    def fail_final_write(handle, value):
        write(handle, value)
        if len(spools) == 2 and not failed:
            failed.append(True)
            raise failure

    def forbidden_fallback(*_args, **_kwargs):
        pytest.fail("final generation I/O failure must not select compatibility fallback")

    monkeypatch.setattr(ReportRecordSpool, "_write", staticmethod(fail_final_write))
    monkeypatch.setattr(authority, "_prepare_sanitized_source_redaction_authority", forbidden_fallback)
    with pytest.raises(OSError) as caught:
        await _native_store(tmp_path).store_report(report)
    assert caught.value is failure and failed == [True]
    assert len(spools) == 2 and all(spool.closed for spool in spools)
    assert all(spool._cipher is None for spool in spools)
    assert storage.read_authenticated_report_snapshot(tmp_path, report.id) == previous
    assert previous is not None and path.read_bytes() == previous.payload
    assert not list((tmp_path / "findings").iterdir())


async def test_cancelled_awaiter_leaves_final_generation_owned_by_commit_worker(tmp_path, monkeypatch):
    entered = threading.Event()
    release = threading.Event()
    settled = threading.Event()
    snapshots, spools = _track_owned_generations(monkeypatch)
    close = ReportRecordSpool.close
    report = _fixture("plain")

    def observe_close(spool):
        close(spool)
        if len(spools) == 2 and all(candidate.closed for candidate in spools):
            settled.set()

    def hold_commit(_plan):
        _assert_final_generation_only(snapshots, spools)
        entered.set()
        assert release.wait(10), "test did not release the publication worker"

    monkeypatch.setattr(ReportRecordSpool, "close", observe_close)
    task = asyncio.create_task(_native_store(tmp_path).store_report(report, precommit_check=hold_commit))
    try:
        assert await asyncio.to_thread(entered.wait, 10)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        _assert_final_generation_only(snapshots, spools)
        finalized = spools[1]
        assert all(owned.path.is_file() for owned in finalized._files.values())
        assert len(list(finalized.iter_records("findings"))) == len(report.findings)
    finally:
        release.set()
        assert await asyncio.to_thread(settled.wait, 10)
    assert all(spool.closed for spool in spools)
    assert not list((tmp_path / "findings").iterdir())
    restored = await FindingStore(tmp_path).get_report(report.id)
    assert restored is not None and restored.id == report.id
