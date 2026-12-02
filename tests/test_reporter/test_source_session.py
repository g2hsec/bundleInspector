"""Source evidence belongs to one command and never confers sanitized status."""

import asyncio
import gc
import hashlib
import weakref
from contextvars import copy_context

import pytest

from bundleInspector.reporter import source_session as sessions
from bundleInspector.storage.artifact_store import ArtifactStore
from bundleInspector.storage.models import JSAsset, Report
from bundleInspector.storage.report_source_reader import ReportSourceReader
from bundleInspector.storage.source_reference import SourceReference, SourceUnavailable


def _fixture(tmp_path):
    body = b"const example = 1;"
    asset = JSAsset(
        id="asset", url="file:///example.js", content=body, size=len(body),
        content_hash=hashlib.sha256(body).hexdigest(),
    )
    report = Report(id="report", job_id="job", assets=[asset])
    return report, ReportSourceReader(report, ArtifactStore(tmp_path))


async def _stored(tmp_path):
    report, _ = _fixture(tmp_path)
    store = ArtifactStore(tmp_path)
    asset = report.assets[0]
    await store.store_js(asset.content, asset.url)
    reference = SourceReference.from_asset(asset)
    asset.content = b""
    return report, ReportSourceReader(report, store, source_references=[reference])


def test_unscoped_registration_and_same_ids_do_not_grant_evidence(tmp_path):
    report, reader = _fixture(tmp_path)
    before = report.model_dump()
    assert not sessions.register_report_sources(report, reader)
    assert sessions.report_source_reader(report) is None
    with sessions.report_source_session():
        assert sessions.register_report_sources(report, reader)
        assert sessions.report_source_reader(report) is reader
        clone = report.model_copy(deep=True)
        assert sessions.report_source_reader(clone) is None
        assert report.model_dump() == before
    assert sessions.report_source_reader(report) is None


def test_filter_clone_can_share_evidence_without_sharing_sanitized_status(tmp_path):
    report, reader = _fixture(tmp_path)
    clone = report.model_copy(deep=True)
    clone.findings = []
    clone.warnings.append("filtered presentation")
    with sessions.report_source_session():
        assert sessions.register_report_sources(report, reader)
        assert sessions.share_report_sources(report, clone)
        assert sessions.report_source_reader(clone) is reader
        assert clone.source_redaction_authority is None


@pytest.mark.parametrize("mutation", ["id", "job", "asset", "body"])
def test_changed_binding_is_not_shared_and_checked_lookup_fails(tmp_path, mutation):
    report, reader = _fixture(tmp_path)
    with sessions.report_source_session():
        assert sessions.register_report_sources(report, reader)
        clone = report.model_copy(deep=True)
        if mutation == "id":
            report.id = clone.id = "changed"
        elif mutation == "job":
            report.job_id = clone.job_id = "changed"
        elif mutation == "asset":
            report.assets[0].url = clone.assets[0].url = "file:///changed.js"
        else:
            report.assets[0].content = clone.assets[0].content = b"changed"
        assert not sessions.register_report_sources(clone, reader)
        assert not sessions.share_report_sources(report, clone)
        assert sessions.report_source_reader(report) is None
        with pytest.raises(SourceUnavailable), sessions.checked_report_sources(report):
            pytest.fail("known invalid binding must fail before rendering")


def test_nested_sessions_isolate_restore_and_decorator_covers_sync_command(tmp_path):
    report, reader = _fixture(tmp_path)

    @sessions.report_source_session()
    def inner():
        assert sessions.report_source_reader(report) is None
        assert sessions.register_report_sources(report, reader)
        assert sessions.report_source_reader(report) is reader

    with sessions.report_source_session():
        assert sessions.register_report_sources(report, reader)
        inner()
        assert sessions.report_source_reader(report) is reader
    assert sessions.report_source_reader(report) is None


async def test_exit_clears_caches_and_closes_inherited_context_even_after_exception(tmp_path):
    report, reader = await _stored(tmp_path)
    with pytest.raises(RuntimeError, match="original"), sessions.report_source_session():
        assert sessions.register_report_sources(report, reader)
        inherited = copy_context()
        assert await asyncio.to_thread(sessions.report_source_reader, report) is reader
        reader[report.assets[0].content_hash]
        assert reader._cache is not None
        raise RuntimeError("original")
    assert reader._cache is None
    assert inherited.run(sessions.report_source_reader, report) is None
    assert not inherited.run(sessions.register_report_sources, report, reader)


async def test_weak_owner_release_keeps_live_alias_and_clears_last_reader(tmp_path):
    report, reader = await _stored(tmp_path)
    clone = report.model_copy(deep=True)
    with sessions.report_source_session():
        assert sessions.register_report_sources(report, reader)
        assert sessions.share_report_sources(report, clone)
        reader[report.assets[0].content_hash]
        source_ref = weakref.ref(report)
        del report
        gc.collect()
        assert source_ref() is None
        assert sessions.report_source_reader(clone) is reader
        assert reader._cache is not None
        del clone
        gc.collect()
        assert reader._cache is None


def test_capacity_refuses_new_reports_without_evicting_live_sources(tmp_path):
    report, reader = _fixture(tmp_path)
    reports = [report.model_copy(deep=True) for _ in range(17)]
    with sessions.report_source_session():
        for current in reports[:16]:
            assert sessions.register_report_sources(current, reader)
        assert not sessions.register_report_sources(reports[16], reader)
        assert all(sessions.report_source_reader(current) is reader for current in reports[:16])
        assert sessions.register_report_sources(reports[0], reader)
        del current
        reports.pop(0)
        gc.collect()
        assert sessions.register_report_sources(reports[-1], reader)


def test_unknown_reader_or_report_subclass_hooks_are_never_called(tmp_path):
    report, reader = _fixture(tmp_path)

    class Trap:
        def matches_report(self, _report):
            pytest.fail("external reader must not be called")

    class CustomReport(Report):
        pass

    with sessions.report_source_session():
        assert not sessions.register_report_sources(report, Trap())
        custom = CustomReport.model_validate(report.model_dump())
        assert not sessions.register_report_sources(custom, reader)
        assert not sessions.share_report_sources(report, custom)
        with sessions.checked_report_sources(custom) as result:
            assert result is None


async def test_swallowed_source_loss_is_reported_at_checked_render_boundary(tmp_path, monkeypatch):
    report, reader = await _stored(tmp_path)
    monkeypatch.setattr(reader._store, "get_js_exact_sync", lambda *_args: None)
    with sessions.report_source_session():
        assert sessions.register_report_sources(report, reader)
        with pytest.raises(SourceUnavailable), sessions.checked_report_sources(report) as selected:
            assert selected is reader
            with pytest.raises(SourceUnavailable):
                selected[report.assets[0].content_hash]
        assert reader.read_failure_count == 1
        with sessions.checked_report_sources(report):
            pass  # Historical failures are not counted again.
        with pytest.raises(RuntimeError, match="original"):
            with sessions.checked_report_sources(report):
                with pytest.raises(SourceUnavailable):
                    reader[report.assets[0].content_hash]
                raise RuntimeError("original")
        assert reader.read_failure_count == 2


async def test_fatal_read_error_preserves_exception_without_unavailable_counter(tmp_path, monkeypatch):
    report, reader = await _stored(tmp_path)

    def fail(*_args):
        raise MemoryError("fatal")

    monkeypatch.setattr(reader._store, "get_js_exact_sync", fail)
    with sessions.report_source_session():
        assert sessions.register_report_sources(report, reader)
        with pytest.raises(MemoryError), sessions.checked_report_sources(report):
            reader[report.assets[0].content_hash]
        assert reader.read_failure_count == 0
