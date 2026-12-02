"""Offline CLI dispatch, atomic output failures and source-free phase receipts."""

import asyncio
import base64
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
from bundleInspector.reporter.json_reporter import JSONReporter
from bundleInspector.storage import atomic
from bundleInspector.storage.models import (
    Category,
    Confidence,
    Evidence,
    Finding,
    JSAsset,
    Report,
    Severity,
)
from tests.fixtures.fake_secrets import FAKE_STRIPE_LIVE


def _report():
    return Report(
        id="fixture", assets=[JSAsset(
            id="asset", url="https://example.test/app.js",
            content=FAKE_STRIPE_LIVE.encode(), content_hash="a" * 64,
        )], findings=[Finding(
            id="secret", rule_id="fixture", category=Category.SECRET,
            severity=Severity.HIGH, confidence=Confidence.HIGH,
            title="fixture secret", extracted_value=FAKE_STRIPE_LIVE,
            evidence=Evidence(
                file_url="https://example.test/app.js", file_hash="a" * 64,
                line=1, snippet=FAKE_STRIPE_LIVE,
            ),
        )],
    )


def _check_receipt(receipt, tmp_path):
    assert receipt["active_span_count"] == 0
    encoded = json.dumps(receipt)
    for private in (FAKE_STRIPE_LIVE, "PRIVATE_STREAM_ERROR", str(tmp_path), "example.test"):
        assert private not in encoded
    assert current_collector() is None


@pytest.mark.parametrize("observed", [False, True])
def test_stream_output_with_and_without_observation(tmp_path, observed):
    path = tmp_path / "output.json"
    report = _report()
    before = report.model_dump()
    reporter = JSONReporter()
    expected = reporter.generate(cli._apply_output_filters(report, cli.Config()))
    collector = PerformanceCollector() if observed else None
    with activate_collector(collector):
        cli._publish_json_output(reporter, report, path, cli.Config())
    assert path.read_bytes() == expected.encode()
    assert report.model_dump() == before
    if observed:
        receipt = collector.finish()
        _check_receipt(receipt, tmp_path)
        for name in ("output", "commit"):
            assert receipt["phases"][name]["count"] == 1
            assert receipt["phases"][name]["completed"] == 1


@pytest.mark.parametrize("stage", ["filter", "prepare", "iterate"])
@pytest.mark.parametrize("error_type", [ValueError, MemoryError, asyncio.CancelledError, KeyboardInterrupt])
def test_precommit_failure_preserves_output_and_closes_phase(tmp_path, monkeypatch, stage, error_type):
    path = tmp_path / "output.json"
    path.write_bytes(b"previous")
    reporter = JSONReporter()
    failure = error_type("PRIVATE_STREAM_ERROR")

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
    with activate_collector(collector), pytest.raises(error_type) as caught:
        cli._publish_json_output(reporter, _report(), path, cli.Config())
    assert caught.value is failure
    assert path.read_bytes() == b"previous"
    assert list(tmp_path.iterdir()) == [path]
    receipt = collector.finish()
    _check_receipt(receipt, tmp_path)
    status = "cancelled" if error_type in (asyncio.CancelledError, KeyboardInterrupt) else "failed"
    assert receipt["phases"]["output"]["count"] == 1
    assert receipt["phases"]["output"][status] == 1
    assert receipt["phases"]["commit"] is None


@pytest.mark.parametrize("postcommit", [False, True])
def test_commit_failure_does_not_reclassify_preparation(tmp_path, monkeypatch, postcommit):
    path = tmp_path / "output.json"
    path.write_bytes(b"previous")
    failure = OSError("PRIVATE_STREAM_ERROR")
    reporter = JSONReporter()
    report = _report()
    expected = reporter.generate(cli._apply_output_filters(report, cli.Config())).encode()

    def fail(*_args):
        raise failure

    monkeypatch.setattr(atomic, "_fsync_parent_directory" if postcommit else "_replace_path", fail)
    collector = PerformanceCollector()
    with activate_collector(collector), pytest.raises(OSError) as caught:
        cli._publish_json_output(reporter, report, path, cli.Config())
    if postcommit:
        assert isinstance(caught.value, atomic.AtomicCommitError)
        assert caught.value.cause is failure
    else:
        assert caught.value is failure
    assert path.read_bytes() == (expected if postcommit else b"previous")
    assert list(tmp_path.iterdir()) == [path]
    receipt = collector.finish()
    _check_receipt(receipt, tmp_path)
    assert receipt["phases"]["output"]["count"] == 1
    assert receipt["phases"]["output"]["completed"] == 1
    assert receipt["phases"]["commit"]["count"] == 1
    assert receipt["phases"]["commit"]["failed"] == 1


@pytest.mark.parametrize("command", ["analyze", "scan"])
@pytest.mark.parametrize("execution", ["legacy", "isolated"])
@pytest.mark.parametrize("raw", [False, True])
def test_cli_selects_streaming_only_for_opt_in_json(tmp_path, monkeypatch, command, execution, raw):
    report = _report()

    async def run(*_args, **_kwargs):
        return report

    def no_network(*_args, **_kwargs):
        pytest.fail("offline output tests must not use a network")

    monkeypatch.setattr(cli, "_run_local_analysis", run)
    monkeypatch.setattr(cli, "_run_scan", run)
    monkeypatch.setattr(httpx.AsyncClient, "send", no_network)
    original = JSONReporter.generate
    calls = []

    def generate(self, report):
        calls.append(True)
        assert execution == "legacy", "isolated CLI must not build the whole JSON string"
        return original(self, report)

    monkeypatch.setattr(JSONReporter, "generate", generate)
    config_path = tmp_path / "config.json"
    config_path.write_text(json.dumps({
        "performance": {"execution": execution},
        "output": {"format": "json", "include_raw_content": raw},
    }), encoding="utf-8")
    output_path = tmp_path / "output.json"
    result = CliRunner().invoke(cli.main, [
        command, str(tmp_path) if command == "analyze" else "https://example.test",
        "--quiet", "--config", str(config_path), "--output", str(output_path),
    ])
    assert result.exit_code == 0, result.output
    assert calls == ([True] if execution == "legacy" else [])
    payload = output_path.read_text(encoding="utf-8")
    assert FAKE_STRIPE_LIVE in payload
    decoded = json.loads(payload)
    assert decoded["summary"]["total_findings"] == 1
    assert ("content" in decoded["assets"][0]) is raw
    if raw:
        assert FAKE_STRIPE_LIVE.encode() in base64.b64decode(decoded["assets"][0]["content"])


@pytest.mark.parametrize("observed", [False, True])
def test_native_local_isolated_cli_streams_raw_report(tmp_path, monkeypatch, observed):
    source = tmp_path / "fixture.js"
    source.write_text('const PRIVATE_STREAM_SOURCE = "fixture";', encoding="utf-8")
    config_path = tmp_path / "config.json"
    config_path.write_text(json.dumps({
        "performance": {"execution": "isolated"},
        "cache_dir": str(tmp_path / "cache"), "temp_dir": str(tmp_path / "temp"),
        "output": {"format": "json", "include_raw_content": True},
        "rules": {"mask_secrets": False},
    }), encoding="utf-8")

    def forbidden(*_args, **_kwargs):
        pytest.fail("whole-string rendering and local network access are forbidden")

    monkeypatch.setattr(JSONReporter, "generate", forbidden)
    monkeypatch.setattr(httpx.AsyncClient, "send", forbidden)
    output = tmp_path / "output.json"
    receipt_path = tmp_path / "receipt.json"
    args = ["analyze", str(source), "--config", str(config_path), "--output", str(output), "--quiet"]
    if observed:
        args.extend(["--performance-receipt", str(receipt_path)])
    result = CliRunner().invoke(cli.main, args)
    assert result.exit_code == 0, result.output
    decoded = json.loads(output.read_bytes())
    assert decoded["summary"]["total_js_files"] == 1
    # The existing normalizer adds a final newline; include_raw exports that
    # normalized asset, not the original on-disk source.
    assert base64.b64decode(decoded["assets"][0]["content"]) == source.read_bytes() + b"\n"
    assert receipt_path.exists() is observed
    if observed:
        receipt = json.loads(receipt_path.read_bytes())
        _check_receipt(receipt, tmp_path)
        assert "PRIVATE_STREAM_SOURCE" not in json.dumps(receipt)
        assert receipt["terminal"]["output"] == "completed"
        assert receipt["phases"]["output"]["count"] == 1
        # Normalization, parse and analysis each acknowledge one worker result;
        # the separate JSON publication contributes the fourth commit span.
        worker_commits = [row for row in receipt["components"] if row["phase"] == "commit"]
        assert sum(row["count"] for row in worker_commits) == 3
        assert receipt["phases"]["commit"]["count"] == 1 + sum(row["count"] for row in worker_commits)
        assert receipt["phases"]["commit"]["completed"] == receipt["phases"]["commit"]["count"]
