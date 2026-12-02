"""Native encrypted record staging preserves report publication semantics."""

from datetime import datetime

import pytest

from bundleInspector.core.report_context import (
    dashboard_join_references,
    provision_dashboard_join_context,
)
from bundleInspector.reporter import prepared_snapshot
from bundleInspector.storage import finding_store as storage
from bundleInspector.storage import source_redaction_authority as authority
from bundleInspector.storage.artifact_store import ArtifactStore
from bundleInspector.storage.finding_store import FindingStore, load_existing_report_head_key
from tests.test_storage.test_report_source_reader import _defer
from tests.test_storage.test_report_streaming import _fixture


def _native_store(root):
    return FindingStore(root, stream_reports=True, report_package_max_bytes=2 * 1024 * 1024)


@pytest.mark.parametrize("kind", ["plain", "empty", "v1", "v2", "interval", "mixed"])
async def test_spooled_publication_preserves_exact_bytes_key_reselection_and_input(
    tmp_path, monkeypatch, kind,
):
    report = _fixture(kind)
    provision_dashboard_join_context(report)
    original = prepared_snapshot._fingerprint(report)
    assert original is not None
    path = await FindingStore(tmp_path).store_report(report)
    expected = path.read_bytes()
    key = load_existing_report_head_key(tmp_path)
    calls = []
    prepare = storage._prepare_spooled_storage_authority

    def observe(*args, **kwargs):
        projected, material = prepare(*args, **kwargs)
        assert not any(getattr(projected.header, name) for name in (
            "assets", "findings", "correlations", "clusters",
        ))
        calls.append(projected.count("findings"))
        return projected, material

    def no_capture(*_args, **_kwargs):
        pytest.fail("native spool must not retain a complete sanitized cache generation")

    monkeypatch.setattr(storage, "_prepare_spooled_storage_authority", observe)
    monkeypatch.setattr(prepared_snapshot, "capture_storage_sanitization", no_capture)
    assert await _native_store(tmp_path).store_report(report) == path
    assert calls == [len(report.findings)]
    assert path.read_bytes() == expected
    assert load_existing_report_head_key(tmp_path) == key
    assert prepared_snapshot._fingerprint(report) == original
    assert not list((tmp_path / "findings").iterdir())
    restored = await FindingStore(tmp_path).get_report(report.id)
    assert restored is not None
    assert dashboard_join_references(restored) == dashboard_join_references(report)
    if kind in {"v1", "v2", "interval", "mixed"}:
        assert restored.source_redaction_authority is None


@pytest.mark.parametrize("native_timestamps", [False, True])
async def test_spooled_sealed_authority_reuse_and_unsupported_fingerprint_fallback(
    tmp_path, native_timestamps,
):
    original = _fixture("mixed")
    provision_dashboard_join_context(original)
    path = await FindingStore(tmp_path).store_report(original)
    expected = path.read_bytes()
    report = await FindingStore(tmp_path).get_report(original.id)
    assert report is not None
    if native_timestamps:
        for source, restored in [
            (original, report),
            *zip(original.assets, report.assets, strict=True),
            *zip(original.findings, report.findings, strict=True),
        ]:
            for name in type(source).model_fields:
                value = getattr(source, name)
                if type(value) is datetime:
                    setattr(restored, name, value)
    before = prepared_snapshot._fingerprint(report)
    assert (before is not None) is native_timestamps
    assert [f.extracted_value for f in report.findings] == [f.extracted_value for f in original.findings]
    await _native_store(tmp_path).store_report(report)
    assert path.read_bytes() == expected
    assert prepared_snapshot._fingerprint(report) == before
    assert report.source_redaction_authority is None
    assert not list((tmp_path / "findings").iterdir())


async def test_failed_authority_admission_does_not_build_an_auxiliary_finding_report(
    tmp_path, monkeypatch,
):
    report = _fixture("mixed")
    assert len(report.findings) > 1
    monkeypatch.setattr(authority, "_MAX_SOURCE_AUTHORITY_FINDINGS", 1)
    path = await FindingStore(tmp_path).store_report(report)
    expected = path.read_bytes()

    def forbidden(*_args, **_kwargs):
        pytest.fail("failed authority admission must not materialize sanitized findings")

    monkeypatch.setattr(authority, "_prepare_from_sanitized_report", forbidden)
    monkeypatch.setattr(authority, "_prepare_v2_from_sanitized_report", forbidden)
    await _native_store(tmp_path).store_report(report)
    assert path.read_bytes() == expected
    restored = await FindingStore(tmp_path).get_report(report.id)
    assert restored is not None and restored.source_redaction_authority is None


async def test_spool_precommit_failure_keeps_previous_generation_and_closes_owned_files(tmp_path):
    report = _fixture("v2")
    path = await FindingStore(tmp_path).store_report(report)
    before = {
        file.relative_to(tmp_path): file.read_bytes()
        for file in tmp_path.rglob("*") if file.is_file()
    }
    failure = RuntimeError("publication rejected")

    def reject(_plan):
        raise failure

    with pytest.raises(RuntimeError) as caught:
        await _native_store(tmp_path).store_report(report, precommit_check=reject)
    assert caught.value is failure
    after = {
        file.relative_to(tmp_path): file.read_bytes()
        for file in tmp_path.rglob("*") if file.is_file()
    }
    assert after == before
    assert path.read_bytes() == before[path.relative_to(tmp_path)]


async def test_custom_storage_projection_retains_its_existing_path(tmp_path, monkeypatch):
    report = _fixture("v1")
    store = _native_store(tmp_path)
    encode = store._encode_report_payload
    calls = []

    def custom(candidate):
        calls.append(True)
        return encode(candidate)

    def forbidden(*_args, **_kwargs):
        pytest.fail("custom store must not use the native spool")

    monkeypatch.setattr(store, "_encode_report_payload", custom)
    monkeypatch.setattr(storage, "_prepare_spooled_storage_authority", forbidden)
    await store.store_report(report)
    assert calls


@pytest.mark.parametrize("kind", ["v2", "mixed"])
async def test_spooled_deferred_source_preserves_bytes_and_authority_without_hydration(tmp_path, kind):
    report = _fixture(kind)
    job = tmp_path / "job"
    path = await FindingStore(job).store_report(report)
    expected = path.read_bytes()
    reader = await _defer(report, ArtifactStore(tmp_path / "artifacts"))
    before = prepared_snapshot._fingerprint(report)
    await _native_store(job).store_report(report, source_reader=reader)
    assert path.read_bytes() == expected
    assert prepared_snapshot._fingerprint(report) == before
    assert all(asset.content == b"" for asset in report.assets)
    assert reader._cache is None
    restored = await FindingStore(job).get_report(report.id)
    assert restored is not None
    assert restored.source_redaction_authority is None


async def test_provisional_spool_limit_keeps_the_existing_small_v1_compatibility_path(tmp_path, monkeypatch):
    from bundleInspector.storage.report_record_spool import ReportRecordSpool, SpoolLimitError

    report = _fixture("v2")
    path = await FindingStore(tmp_path).store_report(report)
    expected = path.read_bytes()
    calls = []

    def limited(_self, _kind, _record):
        calls.append(True)
        raise SpoolLimitError(size_bytes=2, max_bytes=1, scope="record")

    monkeypatch.setattr(ReportRecordSpool, "append", limited)
    await _native_store(tmp_path).store_report(report)
    assert calls
    assert path.read_bytes() == expected
    assert not list((tmp_path / "findings").iterdir())


async def test_spool_integrity_failure_cannot_fallback_or_replace_the_previous_head(tmp_path, monkeypatch):
    from bundleInspector.storage.report_record_spool import ReportRecordSpool, SpoolIntegrityError

    report = _fixture("plain")
    path = await FindingStore(tmp_path).store_report(report)
    previous = storage.read_authenticated_report_snapshot(tmp_path, report.id)
    failure = SpoolIntegrityError("provisional record was changed")

    def broken(_self, _kind):
        raise failure

    def no_fallback(*_args, **_kwargs):
        pytest.fail("spool integrity failure must not select aggregate fallback")

    monkeypatch.setattr(ReportRecordSpool, "iter_records", broken)
    # Preserve the existing native-preparer identity guard: spy on its deeper
    # implementation instead of replacing the callable used for admission.
    monkeypatch.setattr(authority, "_prepare_sanitized_source_redaction_authority", no_fallback)
    with pytest.raises(SpoolIntegrityError) as caught:
        await _native_store(tmp_path).store_report(report)
    assert caught.value is failure
    assert storage.read_authenticated_report_snapshot(tmp_path, report.id) == previous
    assert previous is not None and path.read_bytes() == previous.payload
    assert not list((tmp_path / "findings").iterdir())
