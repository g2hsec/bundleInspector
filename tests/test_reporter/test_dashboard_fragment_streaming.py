"""Disk fragment lifetime, compatibility fallback and atomic output contracts."""

import asyncio
import json
import sys

import pytest

from bundleInspector import cli
from bundleInspector.config import Config
from bundleInspector.reporter import base
from bundleInspector.reporter import dashboard_reporter as dashboard
from bundleInspector.reporter.fragment_spool import (
    FragmentSpool,
    FragmentSpoolIntegrityError,
    FragmentSpoolUnsupported,
)
from bundleInspector.reporter.source_session import report_source_session
from bundleInspector.reporter.streaming import ProjectedObject
from tests.fixtures.fake_secrets import FAKE_STRIPE_LIVE
from tests.test_reporter.test_dashboard_reporter import _MODEL_MARKER, _island
from tests.test_reporter.test_renderer_streaming import _report


@pytest.fixture
def spools():
    """Observe native instances without replacing eligibility-checked methods."""
    observed = []
    configure = []
    previous = sys.getprofile()

    def profile(frame, event, arg):
        if event == "return" and frame.f_code is FragmentSpool.__init__.__code__:
            spool = frame.f_locals["self"]
            observed.append(spool)
            for callback in configure:
                callback(spool)
        if previous is not None:
            previous(frame, event, arg)

    sys.setprofile(profile)
    try:
        yield observed, configure
    finally:
        sys.setprofile(previous)
        for spool in observed:
            FragmentSpool.close(spool)


def _closed(spool):
    assert spool.closed and spool._cipher is None
    assert spool._directory is not None and not spool._directory.exists()
    assert all(owned.handle.closed and not owned.path.exists() for owned in spool._files.values())


@pytest.mark.parametrize("locale", ["en", "ko"])
def test_native_stream_matches_aggregate_and_releases_fragment_files(spools, locale):
    observed, _ = spools
    report = _report(2)
    before = report.model_dump()
    expected = dashboard.DashboardReporter(locale=locale).generate(report)
    reporter = dashboard.DashboardReporter(locale=locale, recordwise_redaction=True)
    chunks = reporter.iter_generate(report)
    first = next(chunks)
    assert first == "<!DOCTYPE html>\n" and len(observed) == 1
    spool = observed[0]
    assert not spool.closed and spool._directory.is_dir()
    assert isinstance(spool.view, ProjectedObject) and len(spool.view) == len(report.findings)
    assert all(FAKE_STRIPE_LIVE.encode() not in owned.path.read_bytes()
               for owned in spool._files.values())
    actual = first + "".join(chunks)
    assert actual == expected and FAKE_STRIPE_LIVE in actual
    model = json.loads(_island(actual, _MODEL_MARKER))
    assert len(model["fragments"]) == len(report.findings)
    assert report.model_dump() == before
    _closed(spool)


def test_early_iterator_close_reaches_spool_even_with_render_cache(spools):
    observed, _ = spools
    with report_source_session():
        chunks = dashboard.DashboardReporter(recordwise_redaction=True).iter_generate(_report())
        assert next(chunks)
        assert len(observed) == 1 and not observed[0].closed
        chunks.close()
        _closed(observed[0])


@pytest.mark.parametrize("reason", ["limit", "unsupported"])
def test_admitted_fallback_closes_partial_spool_before_aggregate_rebuild(spools, reason):
    observed, configure = spools
    report = _report(2)
    expected = dashboard.DashboardReporter().generate(report)

    def setup(spool):
        append = spool.append
        count = 0

        def append_then_fail(fragment):
            nonlocal count
            if count:
                if reason == "unsupported":
                    raise FragmentSpoolUnsupported("fixture unsupported")
                spool.max_bytes = spool.size_bytes
            append(fragment)
            count += 1

        spool.append = append_then_fail

    configure.append(setup)
    chunks = dashboard.DashboardReporter(recordwise_redaction=True).iter_generate(report)
    first = next(chunks)
    assert len(observed) == 1
    _closed(observed[0])
    assert first + "".join(chunks) == expected


def test_fallback_cleanup_error_is_fatal_before_output(spools):
    observed, configure = spools

    def setup(spool):
        append = spool.append
        close = spool.close

        def limited(fragment):
            append(fragment)
            raise FragmentSpoolUnsupported("fixture unsupported")

        def failed_close():
            close()
            raise OSError("fixture cleanup failure")

        spool.append, spool.close = limited, failed_close

    configure.append(setup)
    chunks = dashboard.DashboardReporter(recordwise_redaction=True).iter_generate(_report())
    with pytest.raises(OSError, match="fixture cleanup failure"):
        next(chunks)
    _closed(observed[0])


def test_late_authenticated_fragment_damage_preserves_prior_atomic_output(tmp_path, monkeypatch, spools):
    observed, _ = spools
    output = tmp_path / "report.html"
    output.write_bytes(b"prior complete artifact")
    publish = base.atomic_publish_text_chunks

    def damage_after_preflight(path, chunks):
        def changed():
            yield next(chunks)
            payload = observed[0]._files["payload"].handle
            payload.seek(-1, 2)
            value = payload.read(1)
            payload.seek(-1, 2)
            payload.write(bytes([value[0] ^ 1]))
            yield from chunks

        publish(path, changed())

    monkeypatch.setattr(base, "atomic_publish_text_chunks", damage_after_preflight)
    reporter = dashboard.DashboardReporter(recordwise_redaction=True)
    with pytest.raises(FragmentSpoolIntegrityError):
        asyncio.run(reporter.write(_report(), output))
    assert output.read_bytes() == b"prior complete artifact"
    assert sorted(path.name for path in tmp_path.iterdir()) == ["report.html"]
    _closed(observed[0])


@pytest.mark.parametrize("entry", ["base", "cli"])
def test_writer_failure_explicitly_closes_retained_html_iterator(tmp_path, monkeypatch, spools, entry):
    observed, _ = spools
    output = tmp_path / "report.html"
    output.write_bytes(b"prior complete artifact")
    retained = []

    def failed_writer(_path, chunks, **_kwargs):
        retained.append(chunks)
        assert next(chunks)
        raise OSError("fixture writer failure")

    monkeypatch.setattr(base if entry == "base" else cli, "atomic_publish_text_chunks", failed_writer)
    reporter = dashboard.DashboardReporter(recordwise_redaction=True)
    report = _report()
    with pytest.raises(OSError, match="fixture writer failure"):
        if entry == "base":
            asyncio.run(reporter.write(report, output))
        else:
            cli._publish_streaming_output(reporter, report, output, Config(), apply_filters=False)
    assert len(retained) == len(observed) == 1
    assert list(retained[0]) == []
    assert output.read_bytes() == b"prior complete artifact"
    _closed(observed[0])


def test_instance_custom_consumer_bypasses_warmed_native_cache_and_spool(spools, monkeypatch):
    from bundleInspector.reporter import render_cache

    observed, _ = spools
    report = _report()
    reporter = dashboard.DashboardReporter(recordwise_redaction=True)
    original = reporter._render_built_parts
    calls = []

    def custom(report, data, model, **kwargs):
        assert type(model["fragments"]) is dict
        calls.append(True)
        yield "<!--custom-consumer-->"
        yield from original(report, data, model, **kwargs)

    with report_source_session():
        native = reporter.generate(report)
        assert len(observed) == 1 and render_cache._CACHE.get().entries
        assert reporter.generate(report) == native and len(observed) == 1
        monkeypatch.setattr(reporter, "_render_built_parts", custom)
        assert reporter.generate(report) == "<!--custom-consumer-->" + native
        assert calls == [True] and len(observed) == 1
        monkeypatch.delattr(reporter, "_render_built_parts")
        assert reporter.generate(report) == native and len(observed) == 1


def test_custom_public_builder_keeps_ordinary_fragment_dictionary(monkeypatch, spools):
    observed, _ = spools
    build = dashboard.build_view_model
    calls = []

    def custom(*args, **kwargs):
        model = build(*args, **kwargs)
        assert type(model["fragments"]) is dict
        calls.append(True)
        return model

    monkeypatch.setattr(dashboard, "build_view_model", custom)
    assert dashboard.DashboardReporter(recordwise_redaction=True).generate(_report())
    assert calls == [True] and observed == []
