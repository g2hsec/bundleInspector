"""Offline HTML/SARIF dispatch and the common output/commit failure boundary."""

import asyncio
import json

import httpx
import pytest
from click.testing import CliRunner

import bundleInspector.cli as cli
from bundleInspector.core.performance_metrics import (
    PerformanceCollector,
    activate_collector,
    current_collector,
)
from bundleInspector.reporter.dashboard_reporter import DashboardReporter
from bundleInspector.reporter.sarif_reporter import SARIFReporter
from bundleInspector.storage import atomic
from tests.fixtures.fake_secrets import FAKE_STRIPE_LIVE
from tests.test_reporter.test_renderer_streaming import _report

_REPORTERS = [SARIFReporter, DashboardReporter]


def _check_receipt(receipt, tmp_path):
    assert receipt["active_span_count"] == 0
    encoded = json.dumps(receipt)
    for private in (FAKE_STRIPE_LIVE, "PRIVATE_RENDER_ERROR", str(tmp_path), "example.test"):
        assert private not in encoded
    assert current_collector() is None


@pytest.mark.parametrize("reporter_type", _REPORTERS)
@pytest.mark.parametrize("observed", [False, True])
def test_output_bytes_and_phase_receipt(tmp_path, reporter_type, observed):
    report = _report()
    before = report.model_dump()
    reporter = reporter_type(recordwise_redaction=True)
    config = cli.Config.model_validate({"performance": {"execution": "isolated"}})
    expected = reporter.generate(cli._apply_output_filters(report, config)).encode()
    path = tmp_path / ("out" + reporter.extension)
    collector = PerformanceCollector() if observed else None
    with activate_collector(collector):
        cli._publish_streaming_output(reporter, report, path, config)
    assert path.read_bytes() == expected
    assert report.model_dump() == before
    if observed:
        receipt = collector.finish()
        _check_receipt(receipt, tmp_path)
        for name in ("output", "commit"):
            assert receipt["phases"][name]["count"] == 1
            assert receipt["phases"][name]["completed"] == 1


@pytest.mark.parametrize("reporter_type", _REPORTERS)
@pytest.mark.parametrize("stage", ["filter", "prepare", "iterate"])
@pytest.mark.parametrize("failure_type", [ValueError, MemoryError, asyncio.CancelledError, KeyboardInterrupt])
def test_precommit_failure_retains_output(tmp_path, monkeypatch, reporter_type, stage, failure_type):
    reporter = reporter_type()
    path = tmp_path / "out"
    path.write_bytes(b"previous")
    failure = failure_type("PRIVATE_RENDER_ERROR")

    def chunks():
        yield "x" * 100_000
        raise failure

    def generate(_report):
        if stage == "prepare":
            raise failure
        return chunks()

    if stage == "filter":
        def fail_filter(*_args):
            raise failure
        monkeypatch.setattr(cli, "_apply_output_filters", fail_filter)
    monkeypatch.setattr(reporter, "iter_generate", generate)
    collector = PerformanceCollector()
    with activate_collector(collector), pytest.raises(failure_type) as caught:
        cli._publish_streaming_output(reporter, _report(), path, cli.Config())
    assert caught.value is failure
    assert path.read_bytes() == b"previous"
    assert list(tmp_path.iterdir()) == [path]
    receipt = collector.finish()
    _check_receipt(receipt, tmp_path)
    status = "cancelled" if failure_type in (asyncio.CancelledError, KeyboardInterrupt) else "failed"
    assert receipt["phases"]["output"]["count"] == 1
    assert receipt["phases"]["output"][status] == 1
    assert receipt["phases"]["commit"] is None


@pytest.mark.parametrize("reporter_type", _REPORTERS)
@pytest.mark.parametrize("postcommit", [False, True])
def test_commit_failure_keeps_preparation_complete(tmp_path, monkeypatch, reporter_type, postcommit):
    report = _report()
    reporter = reporter_type()
    path = tmp_path / "out"
    path.write_bytes(b"previous")
    expected = reporter.generate(cli._apply_output_filters(report, cli.Config())).encode()
    failure = OSError("PRIVATE_RENDER_ERROR")

    def fail(*_args):
        raise failure

    monkeypatch.setattr(atomic, "_fsync_parent_directory" if postcommit else "_replace_path", fail)
    collector = PerformanceCollector()
    with activate_collector(collector), pytest.raises(OSError) as caught:
        cli._publish_streaming_output(reporter, report, path, cli.Config())
    if postcommit:
        assert isinstance(caught.value, atomic.AtomicCommitError)
        assert caught.value.cause is failure
    else:
        assert caught.value is failure
    assert path.read_bytes() == (expected if postcommit else b"previous")
    assert list(tmp_path.iterdir()) == [path]
    receipt = collector.finish()
    _check_receipt(receipt, tmp_path)
    assert receipt["phases"]["output"]["completed"] == 1
    assert receipt["phases"]["commit"]["failed"] == 1


@pytest.mark.parametrize("command", ["analyze", "scan"])
@pytest.mark.parametrize("execution", ["legacy", "isolated"])
@pytest.mark.parametrize("reporter_type", _REPORTERS)
@pytest.mark.parametrize("masked", [False, True])
def test_cli_streams_only_isolated_stock_reporters(tmp_path, monkeypatch, command, execution, reporter_type, masked):
    report = _report()

    async def run(*_args, **_kwargs):
        return report

    def no_network(*_args, **_kwargs):
        pytest.fail("offline output checks must not use a network")

    monkeypatch.setattr(cli, "_run_local_analysis", run)
    monkeypatch.setattr(cli, "_run_scan", run)
    monkeypatch.setattr(httpx.AsyncClient, "send", no_network)
    original = reporter_type.generate
    calls = []

    def generate(self, report):
        calls.append(True)
        assert execution == "legacy", "isolated CLI must not join the complete artifact"
        return original(self, report)

    monkeypatch.setattr(reporter_type, "generate", generate)
    config = {
        "performance": {"execution": execution},
        "output": {"format": reporter_type.name, "locale": "ko"},
        "rules": {"mask_secrets": masked},
    }
    config_path = tmp_path / "config.json"
    config_path.write_text(json.dumps(config), encoding="utf-8")
    output = tmp_path / ("out" + reporter_type.extension)
    result = CliRunner().invoke(cli.main, [
        command, str(tmp_path) if command == "analyze" else "https://example.test",
        "--quiet", "--config", str(config_path), "--output", str(output),
    ])
    # The fixture includes errors for invocation completeness, but the default
    # CLI still publishes its partial report successfully.
    assert result.exit_code == 0, result.output
    assert calls == ([True] if execution == "legacy" else [])
    effective = cli.Config.model_validate(config)
    reporter = cli._build_reporter(effective)
    assert output.read_bytes() == original(reporter, cli._apply_output_filters(report, effective)).encode()
    assert FAKE_STRIPE_LIVE in output.read_text(encoding="utf-8")


@pytest.mark.parametrize("reporter_type", _REPORTERS)
@pytest.mark.parametrize("observed", [False, True])
def test_native_local_isolated_stream_and_default_html(tmp_path, monkeypatch, reporter_type, observed):
    source = tmp_path / "fixture.js"
    source.write_text('const PRIVATE_STREAM_SOURCE = "fixture";', encoding="utf-8")
    config = {
        "performance": {"execution": "isolated"},
        "cache_dir": str(tmp_path / "cache"), "temp_dir": str(tmp_path / "temp"),
    }
    if reporter_type is SARIFReporter:
        config["output"] = {"format": "sarif"}
    config_path = tmp_path / "config.json"
    config_path.write_text(json.dumps(config), encoding="utf-8")

    def forbidden(*_args, **_kwargs):
        pytest.fail("whole-string rendering and local network access are forbidden")

    monkeypatch.setattr(reporter_type, "generate", forbidden)
    monkeypatch.setattr(httpx.AsyncClient, "send", forbidden)
    output = tmp_path / ("out" + reporter_type.extension)
    receipt_path = tmp_path / "receipt.json"
    args = ["analyze", str(source), "--config", str(config_path), "--output", str(output), "--quiet"]
    if observed:
        args.extend(["--performance-receipt", str(receipt_path)])
    result = CliRunner().invoke(cli.main, args)
    assert result.exit_code == 0, result.output
    if reporter_type is SARIFReporter:
        assert len(json.loads(output.read_bytes())["runs"][0]["artifacts"]) == 1
    else:
        from bs4 import BeautifulSoup
        page = BeautifulSoup(output.read_bytes(), "html.parser")
        assert json.loads(page.find(id="bundleInspector-report-data").string)["summary"]["total_js_files"] == 1
    assert receipt_path.exists() is observed
    if observed:
        receipt = json.loads(receipt_path.read_bytes())
        _check_receipt(receipt, tmp_path)
        assert "PRIVATE_STREAM_SOURCE" not in json.dumps(receipt)
        assert receipt["terminal"]["output"] == "completed"
        assert receipt["phases"]["output"]["count"] == 1
        # Result callbacks for isolated source-map preparation, normalization
        # and analysis, followed by the single atomic output publication.
        assert receipt["worker_observations"]["received"] == 3
        assert receipt["phases"]["commit"]["count"] == 4
