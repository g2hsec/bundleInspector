"""CLI output policy precedes one native spool preparation and atomic publication."""

import asyncio
import json
import sys
from pathlib import Path

import pytest

import bundleInspector.cli as cli
from bundleInspector.core.performance_metrics import PerformanceCollector, activate_collector
from bundleInspector.reporter import command_output, dashboard_reporter, redaction, sarif_reporter
from bundleInspector.storage import report_record_spool
from tests.fixtures.fake_secrets import FAKE_STRIPE_LIVE
from tests.test_reporter.test_renderer_streaming import _report


def _config(kind="json", **output):
    return cli.Config(
        performance={"execution": "isolated"},
        output={"format": kind, **output},
    )


def _track_spools(monkeypatch):
    instances = []
    original = report_record_spool.ReportRecordSpool.__init__

    def create(self, *args, **kwargs):
        original(self, *args, **kwargs)
        instances.append(self)

    monkeypatch.setattr(report_record_spool.ReportRecordSpool, "__init__", create)
    return instances


@pytest.mark.parametrize("kind", ["json", "sarif", "html"])
@pytest.mark.parametrize("legacy_mask", [False, True])
def test_default_policy_streams_exact_bytes_without_filter_copy(tmp_path, monkeypatch, kind, legacy_mask):
    report = _report()
    for finding in report.findings:
        finding.evidence.ast_node_type = "Literal"
        finding.metadata["ast_path"] = ["Program", "Literal"]
    before = report.model_dump()
    config = _config(kind, locale="ko")
    config.rules.mask_secrets = legacy_mask
    reporter = cli._build_reporter(config)
    expected = reporter.generate(cli._apply_output_filters(report, config)).encode()
    spools = _track_spools(monkeypatch)
    filtered_calls = []
    filter_code = cli._apply_output_filters.__code__

    def observe(frame, event, _arg):
        if event == "call" and frame.f_code is filter_code:
            filtered_calls.append(True)

    collector = PerformanceCollector()
    old_profile = sys.getprofile()
    try:
        sys.setprofile(observe)
        with activate_collector(collector):
            cli._publish_streaming_output(reporter, report, tmp_path / "out", config)
    finally:
        sys.setprofile(old_profile)
    assert (tmp_path / "out").read_bytes() == expected
    assert FAKE_STRIPE_LIVE.encode() in expected
    assert report.model_dump() == before
    assert filtered_calls == []
    assert len(spools) == 2 and all(spool._closed for spool in spools)
    assert all(not spool._directory.exists() for spool in spools)
    receipt = collector.finish()
    for phase in ("output", "commit"):
        assert receipt["phases"][phase]["count"] == 1
        assert receipt["phases"][phase]["completed"] == 1


@pytest.mark.parametrize("kind", ["json", "sarif", "html"])
def test_threshold_and_removed_snippets_apply_before_redaction(tmp_path, monkeypatch, kind):
    report = _report()
    config = _config(kind, min_severity="high", include_snippets=False, include_ast=True)
    reporter = cli._build_reporter(config)
    expected = reporter.generate(cli._apply_output_filters(report, config))
    spools = _track_spools(monkeypatch)
    cli._publish_streaming_output(reporter, report, tmp_path / "out", config)
    actual = (tmp_path / "out").read_text(encoding="utf-8")
    assert actual == expected
    if kind == "json":
        data = json.loads(actual)
        assert data["summary"]["total_findings"] == 1
        assert data["findings"][0]["evidence"]["snippet"] == ""
    assert len(report.findings) == 4
    assert len(spools) == 2 and all(spool._closed for spool in spools)


@pytest.mark.parametrize("failure_type", [OSError, asyncio.CancelledError])
def test_retained_producer_closes_spools_on_writer_failure(tmp_path, monkeypatch, failure_type):
    config = _config()
    reporter = cli._build_reporter(config)
    output = tmp_path / "out"
    output.write_bytes(b"previous")
    spools = _track_spools(monkeypatch)
    retained = []
    failure = failure_type("private failure")

    def fail_writer(_path, chunks, **_kwargs):
        retained.append(chunks)
        next(chunks)
        assert any(not spool._closed for spool in spools)
        raise failure

    monkeypatch.setattr(cli, "atomic_publish_text_chunks", fail_writer)
    with pytest.raises(failure_type) as caught:
        cli._publish_streaming_output(reporter, _report(), output, config)
    assert caught.value is failure
    assert output.read_bytes() == b"previous"
    assert len(spools) == 2 and all(spool._closed for spool in spools)
    assert all(not spool._directory.exists() for spool in spools)
    assert list(retained[0]) == []


@pytest.mark.parametrize("fallback_kind", ["renderer", "plain_iterator"])
def test_spool_limit_closes_before_ordinary_fallback(tmp_path, monkeypatch, fallback_kind):
    config = _config()
    report = _report()
    reporter = cli._build_reporter(config)
    expected = reporter.generate(cli._apply_output_filters(report, config))
    spools = _track_spools(monkeypatch)
    original = report_record_spool.ReportRecordSpool.append
    hit = []

    def limited(self, kind, record):
        if not hit:
            hit.append(True)
            raise report_record_spool.SpoolLimitError(size_bytes=9, max_bytes=8, scope="record")
        return original(self, kind, record)

    def fallback():
        assert spools and all(spool._closed for spool in spools)
        assert all(not spool._directory.exists() for spool in spools)
        if fallback_kind == "plain_iterator":
            return iter((expected,))
        return reporter.iter_generate(cli._apply_output_filters(report, config))

    monkeypatch.setattr(report_record_spool.ReportRecordSpool, "append", limited)
    chunks = command_output.try_native_command_output(
        reporter, report, config.output, fallback=fallback,
    )
    assert chunks is not None and "".join(chunks) == expected
    assert hit == [True]


@pytest.mark.parametrize("custom", [
    "instance", "class", "raw", "semantic", "constant", "html_helper",
])
def test_custom_and_raw_policies_preserve_ordinary_dispatch(tmp_path, monkeypatch, custom):
    kind = "sarif" if custom in ("semantic", "constant") else "html" if custom == "html_helper" else "json"
    config = _config(kind)
    reporter = cli._build_reporter(config)
    report = _report()
    if custom == "instance":
        reporter.generate = lambda _report: "custom-instance"
    elif custom == "class":
        monkeypatch.setattr(type(reporter), "_prepare_report", lambda _self, value: value)
    elif custom == "raw":
        reporter.include_raw = True
    elif custom == "semantic":
        monkeypatch.setattr(sarif_reporter, "finding_effective_severity", lambda _finding: "critical")
    elif custom == "constant":
        monkeypatch.setattr(type(reporter), "TOOL_NAME", "custom-tool")
    elif custom == "html_helper":
        monkeypatch.setattr(dashboard_reporter, "_project_semantic_cap_completeness", lambda _report: None)
    expected = "".join(reporter.iter_generate(cli._apply_output_filters(report, config)))

    def forbidden(*_args, **_kwargs):
        pytest.fail("custom/raw presentation entered native spool preparation")

    monkeypatch.setattr(redaction, "_prepare_command_spooled_report", forbidden)
    cli._publish_streaming_output(reporter, report, tmp_path / "out", config)
    assert Path(tmp_path / "out").read_text(encoding="utf-8") == expected


def test_late_policy_change_prevents_atomic_commit(tmp_path, monkeypatch):
    config = _config()
    reporter = cli._build_reporter(config)
    spools = _track_spools(monkeypatch)
    chunks = command_output.try_native_command_output(
        reporter, _report(), config.output,
        fallback=lambda: pytest.fail("late mutation must not restart presentation"),
    )
    first = next(chunks)
    reporter.secret_visible_chars = 0
    output = tmp_path / "out"
    output.write_bytes(b"previous")

    def changed():
        try:
            yield first
            yield from chunks
        finally:
            chunks.close()

    with pytest.raises(ValueError, match="projection changed"):
        cli.atomic_publish_text_chunks(output, changed())
    assert output.read_bytes() == b"previous"
    assert len(spools) == 2 and all(spool._closed for spool in spools)
