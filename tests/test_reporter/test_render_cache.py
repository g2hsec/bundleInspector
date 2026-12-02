"""Encoded projection reuse is complete, command-local, and memory bounded."""

import gc
import sys
import weakref
from contextlib import contextmanager
from contextvars import copy_context

import pytest

from bundleInspector.reporter import dashboard_reporter as dashboard
from bundleInspector.reporter import render_cache as cache
from bundleInspector.reporter.source_session import report_source_session
from bundleInspector.storage.models import Report
from tests.test_reporter.test_renderer_streaming import _report


def _render_counter(parts=("first", "second")):
    calls = []

    def render():
        calls.append(True)
        yield from parts

    return calls, render


def _output(report, render, key=lambda: ("generation",)):
    return "".join(cache.reuse_renderer_output(report, key, render))


def test_complete_output_reuses_text_only_within_its_session():
    report = Report(id="fixture")
    calls, render = _render_counter()
    assert _output(report, render) == "firstsecond"
    with cache.renderer_projection_session():
        registry = cache._CACHE.get()
        assert _output(report, render) == _output(report, render) == "firstsecond"
        assert len(calls) == 2
        assert len(registry.entries) == 1
        entry = next(iter(registry.entries.values()))
        assert type(entry.chunks) is tuple
        assert entry.charge == sum(sys.getsizeof(text) + cache._POINTER_BYTES for text in entry.chunks)
        assert registry.resident_bytes == entry.charge
    assert registry.closed and not registry.entries and registry.resident_bytes == 0
    assert _output(report, render) == "firstsecond"
    assert len(calls) == 3


@pytest.mark.parametrize("failure", ["close", "error"])
def test_partial_and_failed_streams_never_publish_and_close_producer(failure):
    report = Report(id="fixture")
    calls, closed = [], []

    def render():
        calls.append(True)
        try:
            yield "first"
            if failure == "error":
                raise ValueError("fixture interruption")
            yield "last"
        finally:
            closed.append(True)

    with cache.renderer_projection_session():
        for _ in range(2):
            output = cache.reuse_renderer_output(report, lambda: ("generation",), render)
            assert next(output) == "first"
            if failure == "close":
                output.close()
            else:
                with pytest.raises(ValueError, match="interruption"):
                    next(output)
            registry = cache._CACHE.get()
            assert not registry.entries and not registry.collectors
            assert registry.resident_bytes == registry.fragments == 0
    assert len(calls) == len(closed) == 2


def test_initially_missing_preparation_key_can_cache_completed_unchanged_render():
    report = Report(id="fixture")
    current = [None]
    calls = []

    def render():
        calls.append(True)
        yield "first"
        current[0] = ("prepared-generation",)
        yield "second"

    with cache.renderer_projection_session():
        assert _output(report, render, lambda: current[0]) == "firstsecond"
        assert _output(report, render, lambda: current[0]) == "firstsecond"
    assert calls == [True]


@pytest.mark.parametrize("initial", [None, ("generation",)])
def test_mutation_during_render_cannot_bind_old_output_to_new_source(initial):
    report = Report(id="fixture")
    current = [initial]

    def render():
        yield "old output"
        report.warnings.append("changed during encoding")
        current[0] = ("generation",)

    with cache.renderer_projection_session():
        assert _output(report, render, lambda: current[0]) == "old output"
        assert not cache._CACHE.get().entries


def test_generation_change_during_render_prevents_publication():
    report = Report(id="fixture")
    generation = ["before"]

    def render():
        yield "output"
        generation[0] = "after"

    with cache.renderer_projection_session():
        assert _output(report, render, lambda: (generation[0],)) == "output"
        assert not cache._CACHE.get().entries


@pytest.mark.parametrize("unsupported", ["graph", "key", "chunk"])
def test_unsupported_inputs_stream_without_cache_or_unknown_hooks(unsupported):
    class Unknown:
        def __hash__(self):
            raise AssertionError("unknown hashing hook")

        def __eq__(self, other):
            raise AssertionError("unknown equality hook")

    class Text(str):
        pass

    report = Report(id="fixture")
    if unsupported == "graph":
        report.config["unknown"] = Unknown()
    key = (Unknown(),) if unsupported == "key" else ("generation",)
    calls, render = _render_counter((Text("output") if unsupported == "chunk" else "output",))
    with cache.renderer_projection_session():
        assert _output(report, render, lambda: key) == "output"
        assert _output(report, render, lambda: key) == "output"
        assert not cache._CACHE.get().entries
    assert len(calls) == 2


def test_mixed_unicode_width_merge_cannot_exceed_resident_budget(monkeypatch):
    monkeypatch.setattr(cache, "_MAX_RESIDENT_BYTES", 8192)
    report = Report(id="fixture")
    parts = ("a" * 4095, "\U0001f680")
    assert sum(cache._text_charge(part) for part in parts) < cache._MAX_RESIDENT_BYTES
    assert cache._text_charge("".join(parts)) > cache._MAX_RESIDENT_BYTES
    calls, render = _render_counter(parts)
    with cache.renderer_projection_session():
        assert _output(report, render) == _output(report, render) == "".join(parts)
        registry = cache._CACHE.get()
        assert not registry.entries and registry.resident_bytes == registry.fragments == 0
    assert len(calls) == 2


def test_tiny_tokens_coalesce_but_fragment_overflow_still_streams(monkeypatch):
    report = Report(id="fixture")
    calls, render = _render_counter(tuple("x" for _ in range(10_000)))
    with cache.renderer_projection_session():
        assert _output(report, render) == _output(report, render) == "x" * 10_000
        assert len(calls) == 1
        assert cache._CACHE.get().fragments == 3
    monkeypatch.setattr(cache, "_MAX_FRAGMENTS", 2)
    with cache.renderer_projection_session():
        assert _output(report, render) == "x" * 10_000
        assert not cache._CACHE.get().entries
        assert cache._CACHE.get().fragments == 0


def test_entries_evict_by_recency_and_share_one_resident_budget(monkeypatch):
    monkeypatch.setattr(cache, "_MAX_RESIDENT_BYTES", 450)
    reports = [Report(id=str(index)) for index in range(5)]
    calls, render = _render_counter(("x" * 100,))
    with cache.renderer_projection_session():
        for report in reports:
            assert _output(report, render) == "x" * 100
            registry = cache._CACHE.get()
            assert registry.resident_bytes <= 450 and registry.fragments <= 4096
            assert len(registry.entries) <= 4
        assert len(registry.entries) == 450 // cache._text_charge("x" * 100)
        assert _output(reports[-1], render) == "x" * 100
        assert len(calls) == 5
        assert _output(reports[0], render) == "x" * 100
        assert len(calls) == 6


def test_four_entry_limit_and_concurrent_collectors_share_budget(monkeypatch):
    reports = [Report(id=str(index)) for index in range(5)]
    calls, render = _render_counter(("text",))
    with cache.renderer_projection_session():
        for report in reports:
            _output(report, render)
        assert len(cache._CACHE.get().entries) == 4
    monkeypatch.setattr(cache, "_MAX_RESIDENT_BYTES", 250)
    calls, render = _render_counter(("x" * 100, "last"))
    with cache.renderer_projection_session():
        first = cache.reuse_renderer_output(reports[0], lambda: ("generation",), render)
        second = cache.reuse_renderer_output(reports[1], lambda: ("generation",), render)
        assert next(first) == next(second) == "x" * 100
        registry = cache._CACHE.get()
        assert registry.resident_bytes <= 250
        assert len(registry.collectors) == 1
        first.close()
        second.close()
        assert registry.resident_bytes == registry.fragments == 0


def test_nested_sessions_isolate_restore_and_closed_inherited_contexts_cannot_reuse():
    report = Report(id="fixture")
    calls, render = _render_counter()
    with cache.renderer_projection_session():
        assert _output(report, render) == "firstsecond"
        outer = cache._CACHE.get()
        inherited = copy_context()
        with cache.renderer_projection_session():
            assert _output(report, render) == "firstsecond"
            assert cache._CACHE.get() is not outer
        assert _output(report, render) == "firstsecond"
        assert len(calls) == 2
    assert inherited.run(_output, report, render) == "firstsecond"
    assert len(calls) == 3 and not outer.entries


def test_cache_owner_and_function_key_closures_do_not_keep_report_alive():
    report = Report(id="fixture")
    reference = weakref.ref(report)
    def callback(captured=report):
        return captured.id

    def key(callback=callback):
        return ("generation", callback)

    calls, render = _render_counter()
    with cache.renderer_projection_session():
        assert _output(report, render, key) == "firstsecond"
        assert cache._CACHE.get().entries
        del key, callback, report
        gc.collect()
        assert reference() is None
        assert not cache._CACHE.get().entries
        assert cache._CACHE.get().resident_bytes == 0


def test_closing_session_discards_inflight_buffers_before_stream_finishes():
    report = Report(id="fixture")
    calls, render = _render_counter()
    with cache.renderer_projection_session():
        output = cache.reuse_renderer_output(report, lambda: ("generation",), render)
        assert next(output) == "first"
        registry = cache._CACHE.get()
        assert registry.resident_bytes > 0
    assert registry.resident_bytes == registry.fragments == 0
    assert list(output) == ["second"]
    assert not registry.entries and not registry.collectors


@contextmanager
def _dashboard_calls():
    """Observe the native path without installing custom projection hooks."""
    codes = {
        Report.compute_summary.__code__: "summary",
        dashboard.build_view_model.__code__: "model",
        dashboard._build_spooled_view_model.__code__: "model",
        dashboard._iter_bound_snapshot.__code__: "island",
    }
    calls = {"summary": 0, "model": 0, "island": 0}
    previous = sys.getprofile()

    def observe(frame, event, arg):
        if event == "call" and frame.f_code in codes:
            calls[codes[frame.f_code]] += 1
        if previous is not None:
            previous(frame, event, arg)

    sys.setprofile(observe)
    try:
        yield calls
    finally:
        sys.setprofile(previous)


def test_dashboard_reuses_summary_view_model_and_island_encoding():
    report = _report()
    reporter = dashboard.DashboardReporter(recordwise_redaction=True)
    expected = reporter.generate(report)
    before = report.model_dump()
    with _dashboard_calls() as calls, report_source_session():
        assert reporter.generate(report) == expected
        first_counts = calls.copy()
        assert first_counts["summary"] >= 1
        assert first_counts["model"] == 1 and first_counts["island"] > 0
        assert "".join(reporter.iter_generate(report)) == expected
        assert reporter.generate(report) == expected
        assert calls == first_counts
    assert report.model_dump() == before


def test_dashboard_mutation_locale_and_projection_revision_invalidate(monkeypatch):
    report = _report()
    reporter = dashboard.DashboardReporter(recordwise_redaction=True)
    with _dashboard_calls() as calls, report_source_session():
        english = reporter.generate(report)
        assert reporter.generate(report) == english
        reporter.locale = "ko"
        korean = reporter.generate(report)
        assert reporter.generate(report) == korean
        assert english != korean and calls["model"] == 2
        report.warnings.append("new output warning")
        changed = reporter.generate(report)
        assert changed != korean and "new output warning" in changed
        assert calls["model"] == 3
        monkeypatch.setattr(dashboard, "_PROJECTION_REVISION", "changed-fixture")
        assert reporter.generate(report) == changed
        assert calls["model"] == 4


@pytest.mark.parametrize("mode", ["raw", "custom"])
def test_dashboard_raw_and_custom_reporters_keep_existing_render_path(monkeypatch, mode):
    class CustomDashboard(dashboard.DashboardReporter):
        pass

    reporter = (
        dashboard.DashboardReporter(mask_secrets=False) if mode == "raw" else CustomDashboard()
    )
    calls = []
    original = dashboard.build_view_model

    def observed(*args, **kwargs):
        calls.append(True)
        return original(*args, **kwargs)

    monkeypatch.setattr(dashboard, "build_view_model", observed)
    report = _report()
    with report_source_session():
        assert reporter.generate(report) == reporter.generate(report)
        assert len(calls) == 2
        assert not cache._CACHE.get().entries
