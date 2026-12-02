"""Command preparation reuses only a completed, unchanged native sanitization."""

import gc
import weakref
from contextvars import copy_context

import pytest

from bundleInspector.reporter import prepared_snapshot as preparations
from bundleInspector.reporter import redaction, source_session
from bundleInspector.storage.artifact_store import ArtifactStore
from bundleInspector.storage.models import Finding, Report
from bundleInspector.storage.report_source_reader import ReportSourceReader
from bundleInspector.storage.source_reference import SourceUnavailable
from tests.test_reporter.test_source_session_rendering import _defer, _grouped_report


def _prepare(report, *, visible=2, recordwise=True, renderer="json", **kwargs):
    return preparations.prepare_renderer_report(
        report, sanitizer=redaction.sanitize_report_copy, visible_chars=visible,
        recordwise_redaction=recordwise, renderer=renderer, **kwargs,
    )


def _key(report, *, visible=2, recordwise=True, renderer="json", **kwargs):
    return preparations.renderer_preparation_key(
        report, sanitizer=redaction.sanitize_report_copy, visible_chars=visible,
        recordwise_redaction=recordwise, renderer=renderer, **kwargs,
    )


def _observe(monkeypatch):
    calls = []
    original = redaction._secret_replacements

    def observed(*args, **kwargs):
        calls.append(True)
        return original(*args, **kwargs)

    monkeypatch.setattr(redaction, "_secret_replacements", observed)
    return calls


@pytest.mark.parametrize("visible", [0, 2, 4])
def test_native_formats_share_one_exact_policy_with_independent_copies(monkeypatch, visible):
    report = _grouped_report()
    before = report.model_dump()
    expected = redaction.sanitize_report_copy(
        report, visible_chars=visible, honor_existing_mask=False, recordwise_redaction=True,
    ).model_dump()
    calls = _observe(monkeypatch)
    with source_session.report_source_session():
        assert _key(report, visible=visible) is None
        first = _prepare(report, visible=visible)
        assert first.report.model_dump() == expected
        first.report.warnings.append("renderer-owned mutation")
        keys = [first.projection_key]
        for renderer, locale in [("sarif", ""), ("html", "en"), ("html", "ko")]:
            other = _prepare(report, visible=visible, renderer=renderer, locale=locale)
            assert other.report.model_dump() == expected
            assert other.secret_groups == preparations.secret_group_refs(report)
            assert other.projection_key == _key(report, visible=visible, renderer=renderer, locale=locale)
            keys.append(other.projection_key)
        assert len(set(keys)) == 4
        assert not preparations.has_prepared_generation(report)
    assert calls == [True]
    assert report.model_dump() == before


def test_visible_and_recordwise_policies_are_separate_and_strict(monkeypatch):
    report = _grouped_report()
    calls = _observe(monkeypatch)
    with source_session.report_source_session():
        keys = {
            _prepare(report, visible=2, recordwise=True).projection_key,
            _prepare(report, visible=3, recordwise=True).projection_key,
            _prepare(report, visible=2, recordwise=False).projection_key,
        }
        assert len(keys) == 3 and None not in keys
        assert len(calls) == 3
        assert _key(report, visible=True) is None
        with pytest.raises(TypeError, match="visible_chars"):
            _prepare(report, visible=True)
        assert _prepare(report, recordwise=1).projection_key is None
        assert _key(report, recordwise=1) is None


async def test_filtered_report_recomputes_replacements_and_group_indices(tmp_path, monkeypatch):
    raw = _grouped_report()
    projected_raw = raw.model_copy(deep=True)
    projected_raw.findings = [projected_raw.findings[0], projected_raw.findings[2]]
    expected = redaction.sanitize_report_copy(
        projected_raw, visible_chars=2, honor_existing_mask=False, recordwise_redaction=True,
    ).model_dump()
    reader = await _defer(raw, ArtifactStore(tmp_path))
    calls = _observe(monkeypatch)
    with source_session.report_source_session():
        assert source_session.register_report_sources(raw, reader)
        full = _prepare(raw)
        projected = raw.model_copy(deep=True)
        projected.findings = [projected.findings[0], projected.findings[2]]
        assert source_session.share_report_sources(raw, projected)
        assert _key(projected) is None
        filtered = _prepare(projected)
        assert filtered.report.model_dump() == expected
        assert filtered.secret_groups == {0: "sv-000001", 1: "sv-000001"}
        assert set(full.secret_groups) == {0, 1, 2}
        assert filtered.projection_key != full.projection_key
        assert _prepare(projected, renderer="html").report.model_dump() == expected
        assert calls == [True, True]
    assert reader._cache is None


def test_mutation_revision_and_unknown_graph_require_fresh_sanitization(monkeypatch):
    report = _grouped_report()
    calls = _observe(monkeypatch)
    with source_session.report_source_session():
        initial = _prepare(report).projection_key
        report.warnings.append("input changed")
        assert _key(report) is None
        changed = _prepare(report).projection_key
        assert changed != initial
        monkeypatch.setattr(redaction, "_REDACTION_PROFILE_VERSION", redaction._REDACTION_PROFILE_VERSION + 1)
        assert _key(report) is None
        revised = _prepare(report).projection_key
        assert revised != changed
        class CustomReport(Report):
            pass
        custom = CustomReport.model_validate(report.model_dump())
        assert _prepare(custom).projection_key is None
        assert _prepare(custom).projection_key is None
        assert calls == [True] * 5


def test_custom_sanitizer_wrapper_cannot_publish_native_result(monkeypatch):
    report = _grouped_report()
    original = redaction.sanitize_report_copy

    def custom(*args, **kwargs):
        result = original(*args, **kwargs)
        result.warnings.append("custom postprocessing")
        return result

    monkeypatch.setattr(redaction, "sanitize_report_copy", custom)
    with source_session.report_source_session():
        output = _prepare(report)
        assert output.report.warnings[-1] == "custom postprocessing"
        assert output.projection_key is None
        assert _key(report) is None
        assert not preparations._RENDERERS.get().entries


def test_unsupported_finding_graph_keeps_machine_sanitizer_fallback(monkeypatch):
    report = _grouped_report()

    class CustomFinding(Finding):
        def __getattribute__(self, name):
            if name == "extracted_value":
                pytest.fail("machine preparation inspected an unsupported finding hook")
            return super().__getattribute__(name)

    report.findings[0] = CustomFinding.model_validate(report.findings[0].model_dump())
    calls = _observe(monkeypatch)
    with source_session.report_source_session():
        assert _prepare(report).projection_key is None
        assert _prepare(report, renderer="sarif").projection_key is None
        assert _key(report) is None
        assert calls == [True, True]


def test_key_lookup_never_allocates_report_copy(monkeypatch):
    report = _grouped_report()
    with source_session.report_source_session():
        prepared = _prepare(report)

        def forbidden(*_args, **_kwargs):
            pytest.fail("key lookup copied a Report")

        monkeypatch.setattr(Report, "model_copy", forbidden)
        assert _key(report) == prepared.projection_key


async def test_swallowed_source_loss_never_publishes_preparation(tmp_path, monkeypatch):
    report = _grouped_report()
    store = ArtifactStore(tmp_path)
    reader = await _defer(report, store)
    monkeypatch.setattr(store, "get_js_exact_sync", lambda *_args: None)
    complete = preparations._complete_renderer_sanitization

    def consume_source(*args, **kwargs):
        try:
            reader.content_for_asset(0)
        except SourceUnavailable:
            pass
        return complete(*args, **kwargs)

    monkeypatch.setattr(preparations, "_complete_renderer_sanitization", consume_source)
    with source_session.report_source_session():
        assert source_session.register_report_sources(report, reader)
        with pytest.raises(SourceUnavailable):
            _prepare(report)
        assert reader.read_failure_count > 0
        assert _key(report) is None
        assert not preparations._RENDERERS.get().entries


async def test_completed_generation_does_not_reread_source_but_rejects_new_failure(tmp_path, monkeypatch):
    report = _grouped_report()
    store = ArtifactStore(tmp_path)
    reader = await _defer(report, store)
    with source_session.report_source_session():
        assert source_session.register_report_sources(report, reader)
        initial = _prepare(report)
        with monkeypatch.context() as patch:
            patch.setattr(store, "get_js_exact_sync", lambda *_args: None)
            assert _prepare(report).projection_key == initial.projection_key
            with pytest.raises(SourceUnavailable):
                reader.content_for_asset(0)
            assert _key(report) is None
        assert _prepare(report).projection_key != initial.projection_key
        report.assets[0].url += "?changed"
        with pytest.raises(SourceUnavailable):
            _key(report)


async def test_replacement_reader_invalidates_generation(tmp_path):
    report = _grouped_report()
    store = ArtifactStore(tmp_path)
    reader = ReportSourceReader(report, store)
    replacement = ReportSourceReader(report, store)
    with source_session.report_source_session():
        assert source_session.register_report_sources(report, reader)
        first = _prepare(report).projection_key
        assert source_session.register_report_sources(report, replacement)
        assert _key(report) is None
        assert _prepare(report).projection_key != first


@pytest.mark.parametrize("change", ["source", "revision", "reader", "failure"])
def test_changes_after_sanitizer_completion_prevent_publication(tmp_path, monkeypatch, change):
    report = _grouped_report()
    store = ArtifactStore(tmp_path)
    reader = ReportSourceReader(report, store)
    replacement = ReportSourceReader(report, store)
    original = preparations._complete_renderer_sanitization

    def changed(*args, **kwargs):
        original(*args, **kwargs)
        if change == "source":
            report.warnings.append("changed during preparation")
        elif change == "revision":
            monkeypatch.setattr(redaction, "_REDACTION_PROFILE_VERSION", redaction._REDACTION_PROFILE_VERSION + 1)
        elif change == "reader":
            assert source_session.register_report_sources(report, replacement)
        else:
            reader._unavailable()

    monkeypatch.setattr(preparations, "_complete_renderer_sanitization", changed)
    with source_session.report_source_session():
        assert source_session.register_report_sources(report, reader)
        if change == "failure":
            with pytest.raises(SourceUnavailable):
                _prepare(report)
        else:
            assert _prepare(report).projection_key is None
        assert not preparations._RENDERERS.get().entries


def test_no_session_nested_isolation_and_closed_inherited_context(monkeypatch):
    report = _grouped_report()
    calls = _observe(monkeypatch)
    assert _prepare(report).projection_key is None
    with source_session.report_source_session():
        first = _prepare(report).projection_key
        inherited = copy_context()
        with source_session.report_source_session():
            assert _key(report) is None
            assert _prepare(report).projection_key != first
        assert _key(report) == first
        registry = preparations._RENDERERS.get()
    assert registry.closed and not registry.entries
    assert inherited.run(_key, report) is None
    assert inherited.run(_prepare, report).projection_key is None
    assert calls == [True] * 4


def test_capacity_is_total_and_generations_do_not_retain_raw_report():
    reports = [_grouped_report() for _ in range(5)]
    with source_session.report_source_session():
        for report in reports:
            _prepare(report)
        del report
        registry = preparations._RENDERERS.get()
        assert len(registry.entries) == 4
        assert _key(reports[0]) is None
        reference = weakref.ref(reports[-1])
        reports.pop()
        gc.collect()
        assert reference() is None
        assert len(registry.entries) == 3
