"""Command-scoped V1 storage hands off finalized records only after commit."""

import asyncio
import gc
import threading
import weakref

import pytest

from bundleInspector.core.report_context import (
    dashboard_join_references,
    provision_dashboard_join_context,
)
from bundleInspector.reporter import prepared_snapshot, redaction, spooled_preparation
from bundleInspector.reporter.source_session import report_source_session
from bundleInspector.storage import finding_store as storage
from bundleInspector.storage import source_redaction_authority as authority
from bundleInspector.storage.finding_store import FindingStore, ReportSizeLimitError
from bundleInspector.storage.models import Category
from bundleInspector.storage.report_package import is_report_package_payload
from bundleInspector.storage.report_record_spool import MAX_SPOOL_BYTES, ReportRecordSpool
from bundleInspector.storage.staged_report_payload import StagedReportPayload
from tests.test_storage.test_report_streaming import _fixture

_KINDS = ("assets", "findings", "correlations", "clusters")


def _native_v1_store(root):
    store = FindingStore(root, stream_reports=True)
    assert store.report_package_max_bytes is None
    assert storage._supports_staged_report_payload(store)
    return store


def _track_preparation(monkeypatch):
    references = []
    spools = []
    capture = redaction._capture_owned_storage_snapshot
    initialize = ReportRecordSpool.__init__

    def capture_snapshot(report):
        owned = capture(report)
        source = owned.report
        references.append(weakref.ref(source))
        references.extend(weakref.ref(record) for kind in _KINDS for record in getattr(source, kind))
        references.extend(weakref.ref(finding.evidence) for finding in source.findings)
        return owned

    def initialize_spool(self, *args, **options):
        initialize(self, *args, **options)
        spools.append(self)

    monkeypatch.setattr(redaction, "_capture_owned_storage_snapshot", capture_snapshot)
    monkeypatch.setattr(ReportRecordSpool, "__init__", initialize_spool)
    return references, spools


def _assert_final_only(references, spools):
    gc.collect()
    assert references and all(reference() is None for reference in references)
    assert len(spools) == 2
    provisional, finalized = spools
    assert provisional.closed and provisional._cipher is None
    assert not finalized.closed and finalized._cipher is not None
    assert provisional.max_bytes == MAX_SPOOL_BYTES == 32 * 1024 * 1024 * 1024
    assert finalized.max_bytes == provisional.max_bytes - provisional.size_bytes
    assert finalized.size_bytes + provisional.size_bytes <= provisional.max_bytes


async def test_command_v1_preserves_bytes_and_head_without_retaining_full_graph(
    tmp_path, monkeypatch,
):
    report = _fixture("mixed")
    # The shared authority fixture uses an explicit non-native "[MASKED]"
    # policy. This case needs the compatible storage/renderer mask policy.
    report.findings[-1].masked_value = None
    provision_dashboard_join_context(report)
    before = prepared_snapshot._fingerprint(report)
    path = await FindingStore(tmp_path).store_report(report)
    previous = storage.read_authenticated_report_snapshot(tmp_path, report.id)
    assert previous is not None
    references, spools = _track_preparation(monkeypatch)
    stages, commits, adoptions = [], [], []
    prepare = StagedReportPayload.prepare
    publish = spooled_preparation.publish_storage_spool

    def no_full_graph(*_args, **_options):
        pytest.fail("command V1 storage must not prepare or register a full sanitized Report")

    def stage(cls, *args, **options):
        _assert_final_only(references, spools)
        candidate = prepare(*args, **options)
        stages.append(candidate)
        return candidate

    def precommit(plan):
        _assert_final_only(references, spools)
        assert plan.previous_head == previous.head
        commits.append(plan.head)

    def handoff(capture, finalized, resources):
        _assert_final_only(references, spools)
        assert stages and all(candidate.closed for candidate in stages)
        committed = storage.read_authenticated_report_snapshot(tmp_path, report.id)
        assert committed is not None and committed.head == commits[-1]
        assert committed.payload == previous.payload
        assert type(finalized) is redaction._FinalizedSpooledReport
        assert all(getattr(finalized.header, kind) == [] for kind in _KINDS)
        adopted = publish(capture, finalized, resources)
        adoptions.append(adopted)
        return adopted

    monkeypatch.setattr(prepared_snapshot, "capture_storage_sanitization", no_full_graph)
    monkeypatch.setattr(authority, "_prepare_sanitized_source_redaction_authority", no_full_graph)
    monkeypatch.setattr(StagedReportPayload, "prepare", classmethod(stage))
    monkeypatch.setattr(spooled_preparation, "publish_storage_spool", handoff)
    assert not spooled_preparation.storage_spool_session_active()
    with report_source_session():
        assert spooled_preparation.storage_spool_session_active()
        assert await _native_v1_store(tmp_path).store_report(report, precommit_check=precommit) == path
        _assert_final_only(references, spools)
        assert len(stages) == 2 and len(commits) == 1 and adoptions == [True]
        assert id(report) not in prepared_snapshot._GENERATIONS
        committed = storage.read_authenticated_report_snapshot(tmp_path, report.id)
        assert committed is not None
        assert committed.head.sequence == previous.head.sequence + 1
        assert committed.head.content_sha256 == previous.head.content_sha256
        assert committed.report_head_key == previous.report_head_key
        assert committed.payload == path.read_bytes() == previous.payload
        assert not is_report_package_payload(committed.payload)
    assert not spooled_preparation.storage_spool_session_active()
    assert all(spool.closed and spool._cipher is None for spool in spools)
    assert not list((tmp_path / "findings").iterdir())
    assert prepared_snapshot._fingerprint(report) == before
    restored = await FindingStore(tmp_path).get_report(report.id)
    assert restored is not None
    assert dashboard_join_references(restored) == dashboard_join_references(report)
    assert restored.source_redaction_authority is None


@pytest.mark.parametrize("failure_kind", ["size", "commit"])
async def test_command_v1_failure_preserves_prior_head_without_handoff(
    tmp_path, monkeypatch, failure_kind,
):
    report = _fixture("v2")
    for finding in report.findings:
        if finding.category == Category.SECRET:
            finding.masked_value = None
    before = prepared_snapshot._fingerprint(report)
    path = await FindingStore(tmp_path).store_report(report)
    previous = storage.read_authenticated_report_snapshot(tmp_path, report.id)
    assert previous is not None
    references, spools = _track_preparation(monkeypatch)
    failure = RuntimeError("command commit rejected")

    def no_handoff(*_args, **_options):
        pytest.fail("failed V1 storage must not hand off finalized records")

    def reject(_plan):
        _assert_final_only(references, spools)
        raise failure

    monkeypatch.setattr(spooled_preparation, "publish_storage_spool", no_handoff)
    expected_error = ReportSizeLimitError if failure_kind == "size" else RuntimeError
    with monkeypatch.context() as policy:
        if failure_kind == "size":
            policy.setattr(storage, "MAX_STORED_REPORT_BYTES", len(previous.payload) - 1)
        with report_source_session():
            assert spooled_preparation.capture_storage_spool(
                report, redaction.snapshot_report_for_storage(report),
            ) is not None
            with pytest.raises(expected_error) as caught:
                await _native_v1_store(tmp_path).store_report(
                    report, **({"precommit_check": reject} if failure_kind == "commit" else {}),
                )
            assert len(spools) == 2 and all(spool.closed for spool in spools)
            assert id(report) not in prepared_snapshot._GENERATIONS
        if failure_kind == "size":
            assert caught.value.size_bytes == len(previous.payload)
            assert caught.value.max_bytes == len(previous.payload) - 1
        else:
            assert caught.value is failure
    assert storage.MAX_STORED_REPORT_BYTES == 64 * 1024 * 1024
    assert storage.read_authenticated_report_snapshot(tmp_path, report.id) == previous
    assert path.read_bytes() == previous.payload
    assert not list((tmp_path / "findings").iterdir())
    assert prepared_snapshot._fingerprint(report) == before


async def test_cancelled_command_closes_session_before_late_worker_handoff(tmp_path, monkeypatch):
    entered, release, settled = threading.Event(), threading.Event(), threading.Event()
    report = _fixture("plain")
    references, spools = _track_preparation(monkeypatch)
    close = ReportRecordSpool.close
    publish = spooled_preparation.publish_storage_spool
    adoptions = []

    def hold_commit(_plan):
        _assert_final_only(references, spools)
        entered.set()
        assert release.wait(10), "test did not release the V1 commit worker"

    def observe_close(spool):
        close(spool)
        if len(spools) == 2 and all(candidate.closed for candidate in spools):
            settled.set()

    def late_handoff(capture, finalized, resources):
        assert capture.registry.closed
        assert storage.read_authenticated_report_snapshot(tmp_path, report.id) is not None
        adopted = publish(capture, finalized, resources)
        adoptions.append(adopted)
        return adopted

    monkeypatch.setattr(ReportRecordSpool, "close", observe_close)
    monkeypatch.setattr(spooled_preparation, "publish_storage_spool", late_handoff)
    try:
        with report_source_session():
            task = asyncio.create_task(
                _native_v1_store(tmp_path).store_report(report, precommit_check=hold_commit),
            )
            assert await asyncio.to_thread(entered.wait, 10)
            task.cancel()
            with pytest.raises(asyncio.CancelledError):
                await task
            _assert_final_only(references, spools)
        assert not spooled_preparation.storage_spool_session_active()
        _assert_final_only(references, spools)
        assert all(owned.path.is_file() for owned in spools[1]._files.values())
        assert adoptions == []
    finally:
        release.set()
        assert await asyncio.to_thread(settled.wait, 10)
    assert adoptions == [False]
    assert all(spool.closed and spool._cipher is None for spool in spools)
    assert not list((tmp_path / "findings").iterdir())
    assert id(report) not in prepared_snapshot._GENERATIONS
    restored = await FindingStore(tmp_path).get_report(report.id)
    assert restored is not None and restored.id == report.id
