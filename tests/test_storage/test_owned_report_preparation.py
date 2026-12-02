"""Owned native preparation removes a clone without changing storage authority."""

from datetime import datetime

import pytest

from bundleInspector.core.report_context import (
    dashboard_join_references,
    provision_dashboard_join_context,
)
from bundleInspector.reporter import prepared_snapshot as snapshots
from bundleInspector.reporter import redaction
from bundleInspector.reporter.json_reporter import JSONReporter
from bundleInspector.storage import finding_store as storage
from bundleInspector.storage import report_encoding as encoding
from bundleInspector.storage import source_redaction_authority as authority
from bundleInspector.storage.finding_store import FindingStore, load_existing_report_head_key
from bundleInspector.storage.models import Category, Report
from tests.test_storage.test_report_streaming import _fixture


def _observe_report_clones(monkeypatch):
    clones = []
    original = redaction._sanitizer_core_model_snapshot

    def snapshot(value, expected_type, *args, **kwargs):
        if expected_type is Report:
            clones.append(True)
        return original(value, expected_type, *args, **kwargs)

    monkeypatch.setattr(redaction, "_sanitizer_core_model_snapshot", snapshot)
    return clones


def _file_bytes(root):
    return {path.relative_to(root): path.read_bytes() for path in root.rglob("*") if path.is_file()}


@pytest.mark.parametrize("kind", ["plain", "empty", "v1", "v2", "interval", "mixed"])
async def test_owned_native_storage_matches_legacy_without_second_report_clone(
    tmp_path, monkeypatch, kind,
):
    report = _fixture(kind)
    provision_dashboard_join_context(report)
    before = report.model_dump()
    before_fingerprint = snapshots._fingerprint(report)
    before_join = dashboard_join_references(report)
    assert before_fingerprint is not None
    clones = _observe_report_clones(monkeypatch)

    path = await FindingStore(tmp_path).store_report(report)
    expected = path.read_bytes()
    key = load_existing_report_head_key(tmp_path)
    assert clones == [True]

    clones.clear()
    stream = FindingStore(tmp_path, stream_reports=True)
    assert storage._supports_staged_report_payload(stream)
    assert await stream.store_report(report) == path
    assert clones == []
    assert load_existing_report_head_key(tmp_path) == key
    assert path.read_bytes() == expected
    assert report.model_dump() == before
    assert snapshots._fingerprint(report) == before_fingerprint
    assert dashboard_join_references(report) == before_join

    restored = await FindingStore(tmp_path).get_report(report.id)
    assert restored is not None
    assert dashboard_join_references(restored) == before_join
    if kind in {"v1", "v2", "interval", "mixed"}:
        assert restored.source_redaction_authority is None
        assert restored.source_redaction_authority is None


@pytest.mark.parametrize("kind", ["v1", "v2", "mixed"])
@pytest.mark.parametrize("native_timestamps", [False, True])
async def test_owned_preparation_restores_sealed_masks_before_authority_reuse(
    tmp_path, monkeypatch, kind, native_timestamps,
):
    original = _fixture(kind)
    provision_dashboard_join_context(original)
    path = await FindingStore(tmp_path).store_report(original)
    expected = path.read_bytes()
    report = await FindingStore(tmp_path).get_report(original.id)
    assert report is not None
    if native_timestamps:
        # JSON decoding uses pydantic TzInfo, which deliberately bypasses the
        # strict fingerprint. The same original timestamps exercise owned
        # scratch restoration while keeping the authenticated bytes identical.
        pairs = [
            (original, report),
            *zip(original.assets, report.assets, strict=True),
            *zip(original.findings, report.findings, strict=True),
        ]
        for source, restored in pairs:
            for name in type(source).model_fields:
                value = getattr(source, name)
                if type(value) is datetime:
                    setattr(restored, name, value)
    assert load_existing_report_head_key(tmp_path) is not None
    assert report.source_redaction_authority is None
    secrets = [finding for finding in report.findings if finding.category == Category.SECRET]
    assert secrets and [f.extracted_value for f in report.findings] == [f.extracted_value for f in original.findings]
    before = report.model_dump()
    before_fingerprint = snapshots._fingerprint(report)
    assert (before_fingerprint is not None) is native_timestamps
    before_join = dashboard_join_references(report)
    clones = _observe_report_clones(monkeypatch)

    assert await FindingStore(tmp_path, stream_reports=True).store_report(report) == path
    assert clones == ([] if native_timestamps else [True])
    assert path.read_bytes() == expected
    assert report.model_dump() == before
    assert snapshots._fingerprint(report) == before_fingerprint
    assert dashboard_join_references(report) == before_join
    assert report.source_redaction_authority is None
    restored = await FindingStore(tmp_path).get_report(report.id)
    assert restored is not None
    assert restored.source_redaction_authority == report.source_redaction_authority
    assert restored.source_redaction_authority is None


@pytest.mark.parametrize("kind", ["v2", "mixed"])
async def test_owned_preparation_preserves_source_fingerprint_for_renderer_reuse(
    tmp_path, monkeypatch, kind,
):
    report = _fixture(kind)
    for finding in report.findings:
        if finding.category == Category.SECRET:
            finding.masked_value = redaction.mask_sensitive_value(
                finding.extracted_value, visible_start=4, visible_end=4,
            )
    provision_dashboard_join_context(report)
    reporter = JSONReporter(recordwise_redaction=True)
    expected = reporter.generate(report)
    before = snapshots._fingerprint(report)
    assert before is not None
    builds = []
    original = redaction._secret_replacements

    def build(*args, **kwargs):
        builds.append(True)
        return original(*args, **kwargs)

    monkeypatch.setattr(redaction, "_secret_replacements", build)
    clones = _observe_report_clones(monkeypatch)
    await FindingStore(tmp_path, stream_reports=True).store_report(report)
    assert clones == []
    assert builds == [True]
    assert snapshots._fingerprint(report) == before
    assert snapshots.has_prepared_generation(report)
    assert reporter.generate(report) == expected
    assert "".join(reporter.iter_generate(report)) == expected
    assert builds == [True]
    restored = await FindingStore(tmp_path).get_report(report.id)
    assert restored is not None
    assert restored.source_redaction_authority is None


async def test_owned_projection_failure_preserves_prior_generation_and_caller(tmp_path, monkeypatch):
    report = _fixture("mixed")
    provision_dashboard_join_context(report)
    store = FindingStore(tmp_path, stream_reports=True)
    await store.store_report(report)
    report.warnings.append("uncommitted candidate")
    assert not snapshots.has_prepared_generation(report)
    before = snapshots._fingerprint(report)
    files = _file_bytes(tmp_path)
    failure = MemoryError("fixture projection failure")
    project = encoding._ARRAY_ADAPTERS["findings"].dump_python

    def fail(values, **kwargs):
        project(values, **kwargs)
        raise failure

    monkeypatch.setattr(encoding._ARRAY_ADAPTERS["findings"], "dump_python", fail)
    clones = _observe_report_clones(monkeypatch)
    with pytest.raises(MemoryError) as caught:
        await store.store_report(report)
    assert caught.value is failure
    assert clones == []
    assert _file_bytes(tmp_path) == files
    assert snapshots._fingerprint(report) == before
    assert not snapshots.has_prepared_generation(report)
    restored = await FindingStore(tmp_path).get_report(report.id)
    assert restored is not None
    assert "uncommitted candidate" not in restored.warnings
    assert restored.source_redaction_authority is None


@pytest.mark.parametrize("hook", ["snapshot", "preparer", "sanitizer"])
async def test_custom_preparation_hooks_keep_copying_fallback(tmp_path, monkeypatch, hook):
    if hook == "snapshot":
        target, name = storage, "snapshot_report_for_storage"
    elif hook == "preparer":
        target, name = storage, "prepare_sanitized_source_redaction_authority"
    else:
        target, name = authority, "sanitize_report_copy"
    original = getattr(target, name)
    calls = []

    def customized(*args, **kwargs):
        calls.append(True)
        return original(*args, **kwargs)

    monkeypatch.setattr(target, name, customized)
    clones = _observe_report_clones(monkeypatch)
    report = _fixture("v2")
    before = snapshots._fingerprint(report)
    await FindingStore(tmp_path, stream_reports=True).store_report(report)
    assert calls == [True]
    assert clones == [True]
    assert snapshots._fingerprint(report) == before
    restored = await FindingStore(tmp_path).get_report(report.id)
    assert restored is not None
    assert restored.source_redaction_authority is None
