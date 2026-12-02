"""Native JSON consumes private generations without copying their record graphs."""

import gc
import json
import sys
import weakref
from contextlib import contextmanager

import pytest

from bundleInspector.core.report_context import provision_dashboard_join_context
from bundleInspector.reporter import json_reporter as reporting
from bundleInspector.reporter import prepared_snapshot as snapshots
from bundleInspector.reporter import redaction, source_session, spooled_preparation
from bundleInspector.reporter.json_reporter import JSONReporter
from bundleInspector.storage.artifact_store import ArtifactStore
from bundleInspector.storage.atomic import atomic_publish_text_chunks
from bundleInspector.storage.finding_store import FindingStore, load_existing_report_head_key
from bundleInspector.storage.models import Category, Finding, Report
from bundleInspector.storage.source_reference import SourceUnavailable
from tests.test_reporter.test_json_streaming import _report
from tests.test_reporter.test_source_session_rendering import _defer, _grouped_report
from tests.test_storage.test_report_streaming import _fixture


def _baseline(reporter, report):
    prepared = reporter._prepare_report(report)
    return json.dumps(reporter._dump_full_report(prepared), indent=reporter.indent, ensure_ascii=False)


def _prepare(report):
    return snapshots.prepare_renderer_report(
        report, sanitizer=redaction.sanitize_report_copy, renderer="json",
        visible_chars=4, recordwise_redaction=True,
    ).report


def _cached_report(report):
    stored = snapshots._GENERATIONS.get(id(report))
    if stored is not None and stored[0]() is report:
        return stored[1].sanitized
    return snapshots._RENDERERS.get().entries[(id(report), 4, True)][1].sanitized


@contextmanager
def _record_graph_copies():
    """Observe real deepcopy frames without changing any guarded method."""
    previous = sys.getprofile()
    deepcopy_code = Report.__deepcopy__.__code__
    copies = []

    def observe(frame, event, arg):
        if event == "call" and frame.f_code is deepcopy_code:
            instance = frame.f_locals.get("self")
            if type(instance) is Report:
                counts = tuple(len(getattr(instance, name)) for name in (
                    "assets", "findings", "correlations", "clusters",
                ))
                if any(counts):
                    copies.append(counts)
        if previous is not None:
            previous(frame, event, arg)

    sys.setprofile(observe)
    try:
        yield copies
    finally:
        sys.setprofile(previous)


@pytest.mark.parametrize("origin", ["stored", "command", "new"])
@pytest.mark.parametrize("indent", [None, 2])
async def test_native_generation_bytes_without_record_graph_copy(tmp_path, origin, indent):
    report = _report()
    reporter = JSONReporter(indent=indent, recordwise_redaction=True)
    expected = _baseline(reporter, report)
    expected_sanitized = redaction.sanitize_report_copy(report, recordwise_redaction=True).model_dump()
    before = snapshots._fingerprint(report)
    with source_session.report_source_session():
        if origin == "stored":
            await FindingStore(tmp_path, stream_reports=True).store_report(report)
        elif origin == "command":
            _prepare(report)
        else:
            assert not snapshots._RENDERERS.get().entries
        with _record_graph_copies() as copies:
            assert reporter.generate(report) == expected
            assert "".join(reporter.iter_generate(report)) == expected
        assert copies == []
        if origin == "stored":
            # Command storage keeps encrypted records, not a cached model
            # graph. Materialize only for this explicit equivalence assertion.
            assert id(report) not in snapshots._GENERATIONS
            with spooled_preparation.lease_storage_spool(report) as generation:
                assert generation is not None and not generation.report.header.findings
            cached = snapshots.prepared_report_copy(
                report, renderer="json", visible_chars=4,
            ).report
        else:
            cached = _cached_report(report)
        assert cached.model_dump() == expected_sanitized
        assert snapshots._fingerprint(report) == before
        # The original helper still promises a genuinely independent copy.
        with _record_graph_copies() as public_copies:
            independent = reporter._prepare_report(report)
        # Fresh spool decoding already creates independent record graphs.
        assert len(public_copies) == (0 if origin == "stored" else 1)
        independent.findings[0].metadata["private mutation"] = True
        assert "private mutation" not in cached.findings[0].metadata
        assert "private mutation" not in report.findings[0].metadata


@pytest.mark.parametrize("api", ["stored", "command", "reporter"])
async def test_public_preparation_keeps_independent_records(tmp_path, api):
    report = _report()
    await FindingStore(tmp_path, stream_reports=True).store_report(report)
    cached = _cached_report(report)
    before = snapshots._fingerprint(cached)
    with _record_graph_copies() as copies:
        if api == "stored":
            result = snapshots.prepared_report_copy(report, renderer="json", visible_chars=4).report
        elif api == "command":
            result = _prepare(report)
        else:
            result = JSONReporter(recordwise_redaction=True)._prepare_report(report)
    assert len(copies) == 1
    result.findings[0].metadata["caller mutation"] = True
    result.assets[0].url = "https://example.test/changed.js"
    assert snapshots._fingerprint(cached) == before
    assert "caller mutation" not in report.findings[0].metadata


@pytest.mark.parametrize("hook", ["adapter", "serializer", "normalizer", "model_dump", "summary"])
def test_custom_callbacks_receive_only_the_private_copy(monkeypatch, hook):
    report = _report()
    before = snapshots._fingerprint(report)
    reporter = JSONReporter(recordwise_redaction=True)
    with source_session.report_source_session():
        _prepare(report)
        cached = _cached_report(report)
        cached_before = snapshots._fingerprint(cached)
        calls = []

        def change(finding):
            assert finding is not cached.findings[0]
            assert finding.metadata is not cached.findings[0].metadata
            finding.title = "custom private projection"
            calls.append(True)

        adapter = reporting._ARRAY_ADAPTERS["findings"]
        if hook == "adapter":
            original = adapter.dump_python

            def dump(values, **kwargs):
                change(values[0])
                return original(values, **kwargs)

            monkeypatch.setitem(vars(adapter), "dump_python", dump)
        elif hook == "serializer":
            original = adapter.serializer

            class Serializer:
                def to_python(self, values, **kwargs):
                    change(values[0])
                    return original.to_python(values, **kwargs)

            monkeypatch.setattr(adapter, "serializer", Serializer())
        else:
            target, name = (
                (reporting, "normalize_report_completeness") if hook == "normalizer"
                else (Report, "model_dump" if hook == "model_dump" else "compute_summary")
            )
            original = getattr(target, name)

            def customize(candidate, *args, **kwargs):
                change(candidate.findings[0])
                return original(candidate, *args, **kwargs)

            monkeypatch.setattr(target, name, customize)
        with _record_graph_copies() as copies:
            output = "".join(reporter.iter_generate(report))
        assert calls and copies
        assert "custom private projection" in output
        assert snapshots._fingerprint(cached) == cached_before
        assert snapshots._fingerprint(report) == before


@pytest.mark.parametrize("hook", ["adapter", "serializer", "evidence"])
def test_late_hook_replacement_cannot_receive_shared_records(monkeypatch, hook):
    report = _report()
    reporter = JSONReporter(recordwise_redaction=True)
    expected = _baseline(reporter, report)
    with source_session.report_source_session():
        parts = reporter.iter_generate(report)
        first = next(parts)
        cached = _cached_report(report)
        before = snapshots._fingerprint(cached)
        calls = []
        adapter = reporting._ARRAY_ADAPTERS["findings"]
        if hook == "adapter":
            original = adapter.dump_python

            def custom(values, **kwargs):
                assert values[0] is not cached.findings[0]
                calls.append(True)
                return original(values, **kwargs)

            monkeypatch.setitem(vars(adapter), "dump_python", custom)
        elif hook == "serializer":
            original = adapter.serializer

            class Serializer:
                def to_python(self, values, **kwargs):
                    assert values[0] is not cached.findings[0]
                    calls.append(True)
                    return original.to_python(values, **kwargs)

            monkeypatch.setattr(adapter, "serializer", Serializer())
        else:
            original = JSONReporter._prefer_original_evidence

            def custom(self, value):
                calls.append(True)
                return original(self, value)

            monkeypatch.setattr(JSONReporter, "_prefer_original_evidence", custom)
        assert first + "".join(parts) == expected
        assert calls == []
        assert snapshots._fingerprint(cached) == before
        assert reporter.generate(report) == expected
        assert calls
        assert snapshots._fingerprint(cached) == before


async def test_deferred_source_loss_invalidates_projection_and_preserves_output(tmp_path, monkeypatch):
    report = _grouped_report()
    reporter = JSONReporter(recordwise_redaction=True)
    expected = _baseline(reporter, report)
    store = ArtifactStore(tmp_path / "sources")
    reader = await _defer(report, store)
    output = tmp_path / "report.json"
    output.write_text("previous output", encoding="utf-8")
    with source_session.report_source_session():
        assert source_session.register_report_sources(report, reader)
        with _record_graph_copies() as copies:
            assert reporter.generate(report) == expected
        assert copies == [] and reader._cache is None
        monkeypatch.setattr(store, "get_js_exact_sync", lambda *_args: None)
        with pytest.raises(SourceUnavailable):
            reader.content_for_asset(0)
        await reporter.write(report, output)
    assert output.read_text(encoding="utf-8") == expected
    assert reader._cache is None


def test_late_computed_property_failure_preserves_file_and_cached_records(tmp_path, monkeypatch):
    report = _report()
    before = snapshots._fingerprint(report)
    output = tmp_path / "report.json"
    output.write_bytes(b"previous output")
    calls = []
    with source_session.report_source_session():
        parts = JSONReporter(recordwise_redaction=True).iter_generate(report)
        first = next(parts)
        cached = _cached_report(report)
        cached_before = snapshots._fingerprint(cached)

        def custom(_finding):
            calls.append(True)
            raise AssertionError("custom descriptor received a cached finding")

        monkeypatch.setattr(Finding, "value_hash", property(custom))

        def remainder():
            yield first
            yield from parts

        with pytest.raises(ValueError, match="native JSON record projection changed"):
            atomic_publish_text_chunks(output, remainder())
        assert calls == []
        assert snapshots._fingerprint(cached) == cached_before
    assert output.read_bytes() == b"previous output"
    assert snapshots._fingerprint(report) == before


@pytest.mark.parametrize("finish", [False, True])
def test_active_projection_owns_only_records_and_releases_them_when_closed(finish):
    report = _report()
    reporter = JSONReporter(recordwise_redaction=True)
    expected = _baseline(reporter, report)
    with source_session.report_source_session():
        parts = reporter._iter_json(report)
        cached = _cached_report(report)
        report_reference = weakref.ref(cached)
        finding_reference = weakref.ref(cached.findings[0])
        del cached
        first = next(parts)
    gc.collect()
    assert report_reference() is None
    assert finding_reference() is not None
    if finish:
        assert first + "".join(parts) == expected
    else:
        parts.close()
    gc.collect()
    assert finding_reference() is None


async def test_stored_authority_and_bodies_remain_private_after_projection(tmp_path):
    report = _fixture("mixed")
    for finding in report.findings:
        if finding.category == Category.SECRET:
            finding.masked_value = None
    provision_dashboard_join_context(report)
    await FindingStore(tmp_path, stream_reports=True).store_report(report)
    cached = _cached_report(report)
    assert load_existing_report_head_key(tmp_path) is not None
    assert cached.source_redaction_authority is None
    before = snapshots._fingerprint(cached)
    output = JSONReporter(recordwise_redaction=True).generate(report)
    data = json.loads(output)
    assert "source_redaction_authority" not in data and "dashboard_join_context" not in data
    for finding in data["findings"]:
        assert "dashboard_join_context" not in finding
        assert "source_protection_intervals" not in finding
        assert snapshots._PROOF_FIELD not in finding
    assert all("content" not in asset and "sourcemap_content" not in asset for asset in data["assets"])
    assert snapshots._fingerprint(cached) == before
    assert cached.source_redaction_authority is None
