"""Bounded stored-report encoding keeps the existing authenticated wire bytes."""

import asyncio
import importlib
import inspect
import json
import weakref

import pytest
from pydantic import computed_field

from bundleInspector.core.report_context import (
    dashboard_join_references,
    provision_dashboard_join_context,
)
from bundleInspector.reporter import redaction
from bundleInspector.reporter.redaction import sanitize_report_copy
from bundleInspector.storage import finding_store as storage
from bundleInspector.storage import report_encoding as encoding
from bundleInspector.storage.finding_store import (
    FindingStore,
    ReportSizeLimitError,
)
from bundleInspector.storage.models import Finding, Report
from tests.fixtures.wpbf_executor_linger import lingering_work_items, roomy_default_executor
from tests.test_reporter.test_json_streaming import _report
from tests.test_storage.test_source_redaction_authority_v2_recipes import (
    _escaped_report,
    _legacy_report,
)
from tests.test_storage.test_transformed_source_interval_authority import _interval_report


def _fixture(kind):
    if kind == "v1":
        return _legacy_report()[2]
    if kind == "v2":
        return _escaped_report()[2]
    if kind == "interval":
        return _interval_report()[2]
    if kind == "mixed":
        return _interval_report(include_secret=True)[2]
    if kind == "empty":
        return Report(id="empty", job_id="job")
    return _report()


@pytest.mark.parametrize("stream", [False, True])
async def test_storage_redaction_uses_one_recordwise_projection_only_when_enabled(
    tmp_path, monkeypatch, stream,
):
    report = _fixture("v2")
    before = report.model_dump()
    original = redaction._redact_model_fields
    projections = []

    def observe(value, *args, **kwargs):
        data = original(value, *args, **kwargs)
        if kwargs["trusted_type"] is Report:
            projections.append(all(type(item) is Finding for item in data["findings"]))
        return data

    monkeypatch.setattr(redaction, "_redact_model_fields", observe)
    store = FindingStore(tmp_path, stream_reports=stream)
    await store.store_report(report)
    assert projections == [stream]
    assert report.model_dump() == before
    restored = await store.get_report(report.id)
    assert restored is not None
    assert restored.source_redaction_authority is None


@pytest.mark.parametrize("kind", ["plain", "empty", "v1", "v2", "interval", "mixed"])
@pytest.mark.parametrize("joined", [False, True])
async def test_legacy_stream_restart_and_resign_have_identical_bytes(tmp_path, monkeypatch, kind, joined):
    report = _fixture(kind)
    if joined:
        provision_dashboard_join_context(report)
    before = report.model_dump()
    before_join = dashboard_join_references(report)
    legacy = FindingStore(tmp_path)
    path = await legacy.store_report(report)
    expected = path.read_bytes()
    stream = FindingStore(tmp_path, stream_reports=True)
    encoded = []
    original = stream._encode_report_payload

    def encode(candidate):
        result = original(candidate)
        encoded.append(result)
        return result

    monkeypatch.setattr(stream, "_encode_report_payload", encode)
    assert await stream.store_report(report) == path
    assert len(encoded) == 2  # Proposed key, then the existing authenticated key.
    assert path.read_bytes() == expected == encoded[-1]
    assert report.model_dump() == before
    assert dashboard_join_references(report) == before_join
    restored = await FindingStore(tmp_path).get_report(report.id)
    assert restored is not None
    assert dashboard_join_references(restored) == before_join
    decoded = json.loads(expected)
    assert ("dashboard_join_context" in decoded) is joined
    assert all(("dashboard_join_context" in finding) is joined for finding in decoded["findings"])
    assert all("content" not in asset and "sourcemap_content" not in asset for asset in decoded["assets"])
    if kind in ("v1", "v2", "interval", "mixed"):
        assert restored.source_redaction_authority is None
        assert restored.source_redaction_authority is None
    if kind in ("v2", "interval", "mixed"):
        assert "source_redaction_authority" not in decoded


@pytest.mark.parametrize("stream", [False, True])
@pytest.mark.parametrize("delta", [-1, 0, 1])
async def test_exact_size_boundary_and_precommit_failure(tmp_path, monkeypatch, stream, delta):
    report = _fixture("plain")
    store = FindingStore(tmp_path, stream_reports=stream)
    expected = FindingStore(tmp_path)._encode_report_payload(sanitize_report_copy(report))
    limit = len(expected) + delta
    monkeypatch.setattr(storage, "MAX_STORED_REPORT_BYTES", limit)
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


@pytest.mark.parametrize("limit", [0, 1, 4096, 10_000, 100_000])
def test_encoder_retains_only_limit_and_counts_complete_ascii_output(monkeypatch, limit):
    value = {"large": "汉字🙂\n\\\"" * 3000, "last": "終"}
    expected = json.dumps(value, indent=2, ensure_ascii=True).encode()
    retained_sizes = []

    class TrackedBuffer(bytearray):
        def extend(self, other):
            assert len(other) <= 4096
            super().extend(other)
            retained_sizes.append(len(self))
            assert len(self) <= limit

    monkeypatch.setattr(encoding, "bytearray", TrackedBuffer, raising=False)
    payload, size = encoding.encode_json_with_limit(value, max_bytes=limit)
    assert size == len(expected)
    assert payload == (expected if size <= limit else None)
    assert max(retained_sizes, default=0) <= limit


def test_overflow_does_not_hide_later_serialization_error():
    with pytest.raises(TypeError, match="not JSON serializable"):
        encoding.encode_json_with_limit({"huge": "x" * 20_000, "invalid": object()}, max_bytes=1)


@pytest.mark.parametrize("field", ["assets", "findings", "correlations", "clusters"])
def test_record_projection_is_lazy_and_prior_dicts_are_released(tmp_path, monkeypatch, field):
    report = sanitize_report_copy(_report())
    items = getattr(report, field)
    setattr(report, field, items * 30)
    calls = []
    references = []
    adapter = encoding._ARRAY_ADAPTERS[field]
    original = adapter.dump_python
    original_dump = Report.model_dump

    class TrackedDict(dict):
        pass

    def project(values, **kwargs):
        assert len(values) == 1
        assert sum(reference() is not None for reference in references) <= 1
        value = TrackedDict(original(values, **kwargs)[0])
        references.append(weakref.ref(value))
        calls.append(True)
        return [value]

    def header(self, *args, **kwargs):
        assert set(encoding._ARRAY_ADAPTERS) <= kwargs["exclude"]
        return original_dump(self, *args, **kwargs)

    expected = FindingStore(tmp_path)._encode_report_payload(report)
    monkeypatch.setattr(adapter, "dump_python", project)
    monkeypatch.setattr(Report, "model_dump", header)
    lazy = encoding.project_report_records(report)
    assert calls == []
    del lazy
    assert FindingStore(tmp_path, stream_reports=True)._encode_report_payload(report) == expected
    assert len(calls) == len(getattr(report, field))
    assert all(reference() is None for reference in references)


@pytest.mark.parametrize("stream", [False, True])
async def test_raw_snapshot_copy_lifetime_ends_after_authority_preparation(tmp_path, monkeypatch, stream):
    # The raw copy must not outlive authority preparation in stream mode, and no mode may keep it
    # after the call. Every finished executor work item is held in its worker until the checks are
    # done, so the ordering that keeps a value alive longest occurs on every run (D6: it used to
    # need a loaded machine, and a regression then failed only sometimes).
    snapshots = []
    encodes = []
    original_snapshot = storage.snapshot_report_for_storage
    store = FindingStore(tmp_path, stream_reports=stream)
    original_encode = store._encode_report_payload

    def snapshot(report):
        value = original_snapshot(report)
        snapshots.append(weakref.ref(value))
        return value

    def encode(report):
        encodes.append((snapshots[0]() is not None, linger.currently_lingering()))
        return original_encode(report)

    monkeypatch.setattr(storage, "snapshot_report_for_storage", snapshot)
    monkeypatch.setattr(store, "_encode_report_payload", encode)
    async with roomy_default_executor():
        with lingering_work_items() as linger:
            await store.store_report(_fixture("v1"))

            assert encodes, "the store never encoded a payload"
            # Each encode ran while a finished preparation work item was still held.
            assert all(lingering >= 1 for _alive, lingering in encodes)
            assert [alive for alive, _lingering in encodes] == [not stream] * len(encodes)
            assert linger.currently_lingering() >= 1
            assert snapshots[0]() is None
    assert linger.held >= 1


@pytest.mark.parametrize("failure_type", [ValueError, MemoryError, asyncio.CancelledError, KeyboardInterrupt])
async def test_encoding_failure_leaves_authenticated_head_and_file_unchanged(tmp_path, monkeypatch, failure_type):
    report = _fixture("v1")
    store = FindingStore(tmp_path, stream_reports=True)
    path = await store.store_report(report)
    before = {item.relative_to(tmp_path): item.read_bytes() for item in tmp_path.rglob("*") if item.is_file()}
    original = encoding._ARRAY_ADAPTERS["findings"].dump_python
    failure = failure_type("PRIVATE_ENCODE_FAILURE")

    def fail(values, **kwargs):
        original(values, **kwargs)
        raise failure

    monkeypatch.setattr(encoding._ARRAY_ADAPTERS["findings"], "dump_python", fail)
    with pytest.raises(failure_type) as caught:
        await store.store_report(report)
    assert caught.value is failure
    assert path.read_bytes() == before[path.relative_to(tmp_path)]
    assert {item.relative_to(tmp_path): item.read_bytes() for item in tmp_path.rglob("*") if item.is_file()} == before


def test_declared_types_do_not_add_subclass_fields(tmp_path):
    class ExtendedFinding(Finding):
        private_extra: str = "PRIVATE_EXTRA"

        @computed_field
        @property
        def private_computed(self) -> str:
            return "PRIVATE_COMPUTED"

    report = sanitize_report_copy(_report())
    report.findings[0] = ExtendedFinding(**report.findings[0].model_dump())
    expected = FindingStore(tmp_path)._encode_report_payload(report)
    assert b"PRIVATE_" not in expected
    assert FindingStore(tmp_path, stream_reports=True)._encode_report_payload(report) == expected


@pytest.mark.parametrize("custom", ["subclass", "instance"])
def test_custom_report_context_hooks_keep_full_projection_fallback(tmp_path, custom):
    class CustomStore(FindingStore):
        @classmethod
        def _inject_trusted_report_join_context(cls, report, payload):
            super()._inject_trusted_report_join_context(report, payload)
            payload["fixture_custom"] = True

    store = CustomStore(tmp_path, stream_reports=True) if custom == "subclass" else FindingStore(tmp_path, stream_reports=True)
    if custom == "instance":
        store._inject_trusted_report_join_context = CustomStore._inject_trusted_report_join_context
    actual = store._encode_report_payload(sanitize_report_copy(_report()))
    assert json.loads(actual)["fixture_custom"] is True


@pytest.mark.parametrize("module,name,extra", [
    ("test_source_redaction_authority", "test_store_report_snapshots_caller_before_authority_await", {}),
    ("test_source_redaction_authority", "test_store_snapshot_strips_authority_subclass_copy_hooks", {}),
    ("test_source_redaction_authority", "test_store_snapshot_closes_exact_container_cycles_before_expansion", {}),
    ("test_source_redaction_authority", "test_store_snapshot_closes_top_level_config_cycle_to_valid_mapping", {}),
    ("test_source_redaction_authority", "test_authority_ineligible_store_uses_one_snapshot_and_worker_derivation", {}),
    ("test_source_redaction_authority", "test_mixed_empty_secret_fails_authority_closed_without_aborting_storage", {}),
    ("test_source_redaction_authority", "test_invalid_evidence_line_fails_authority_closed_without_aborting_storage", {"line": 0}),
    ("test_transformed_source_interval_authority", "test_store_restart_recovers_interval_only_authority_for_privileged_mcp", {}),
    ("test_report_authenticated_head", "test_authenticated_head_rejects_same_size_mtime_restored_payload_mutation", {}),
    ("test_report_authenticated_head", "test_latest_uses_commit_order_and_ignores_timestamp_and_directory_noise", {}),
    ("test_report_authenticated_head", "test_payload_first_head_failure_never_authenticates_uncommitted_bytes", {}),
    ("test_report_authenticated_head", "test_writer_recovers_authenticated_exact_head_after_latest_publish_failure", {}),
    ("test_report_authenticated_head", "test_head_restart_key_rotation_owner_and_legacy_headless_semantics", {}),
])
async def test_existing_independent_storage_contracts_with_streaming(tmp_path, monkeypatch, module, name, extra):
    original_init = FindingStore.__init__
    original_project = storage.project_report_records
    projected = []

    def init(self, base_path, **_kwargs):
        original_init(self, base_path, stream_reports=True)

    def project(*args, **kwargs):
        projected.append(True)
        return original_project(*args, **kwargs)

    monkeypatch.setattr(FindingStore, "__init__", init)
    monkeypatch.setattr(storage, "project_report_records", project)
    test = getattr(importlib.import_module(f"tests.test_storage.{module}"), name)
    available = {"tmp_path": tmp_path, "monkeypatch": monkeypatch, **extra}
    await test(**{key: available[key] for key in inspect.signature(test).parameters})
    assert projected, "the replay must actually exercise recordwise encoding"
