"""The stored-report CLI retries presentation without entering the live pipeline."""

import asyncio
import json

import httpx
import pytest
from click.testing import CliRunner

import bundleInspector.cli as cli
from bundleInspector.classifier.risk_model import RiskClassifier
from bundleInspector.core import report_context, report_finalizer
from bundleInspector.correlator.graph import Correlator
from bundleInspector.parser.ir_builder import IRBuilder
from bundleInspector.parser.js_parser import JSParser
from bundleInspector.reporter import stored_output
from bundleInspector.reporter.dashboard_reporter import DashboardReporter
from bundleInspector.rules.engine import RuleEngine
from bundleInspector.storage.artifact_store import ArtifactStore
from bundleInspector.storage.finding_store import FindingStore
from bundleInspector.storage.job_repository import JobRepository
from tests.test_reporter.test_stored_output import _report, _tree


def _seed(tmp_path):
    cache = tmp_path / "cache"
    report = _report(partial=True)
    # Persisted scan options must not change the retry's original-value, complete
    # presentation selection. Only the explicitly allowed locale is inherited.
    report.config["output"] = {
        "locale": "ko", "include_raw_content": True, "min_severity": "critical",
    }
    report.config["rules"] = {"mask_secrets": False, "secret_visible_chars": 1024}
    repository = JobRepository(cache)
    repository.register_owner(report.job_id, "local")
    store = FindingStore(cache / report.job_id, stream_reports=True)
    asyncio.run(store.store_report(report))
    snapshot = asyncio.run(stored_output.load_stored_report(cache, report.job_id))
    return cache, report, snapshot, store


def _forbid_pipeline(monkeypatch):
    def forbidden(*_args, **_kwargs):
        pytest.fail("stored rendering entered collection, analysis, hydration, or publication")

    for component in (
        cli.LocalCollector, cli.BundleInspector, JSParser, IRBuilder, RuleEngine,
        Correlator, RiskClassifier, ArtifactStore, FindingStore,
    ):
        monkeypatch.setattr(component, "__init__", forbidden)
    for name in ("_run_scan", "_run_local_analysis", "finalize_report", "finalize_report_for_output"):
        monkeypatch.setattr(cli, name, forbidden)
    monkeypatch.setattr(report_finalizer, "finalize_report", forbidden)
    monkeypatch.setattr(report_context, "provision_dashboard_join_context", forbidden)
    monkeypatch.setattr(FindingStore, "store_report", forbidden)
    monkeypatch.setattr(httpx.AsyncClient, "send", forbidden)


@pytest.mark.parametrize("format", ["json", "sarif", "html"])
def test_native_cli_renders_all_stored_formats_without_pipeline_or_cache_writes(tmp_path, monkeypatch, format):
    cache, raw, snapshot, _store = _seed(tmp_path)
    config = cli.Config.model_validate({
        "performance": {"execution": "isolated"}, "output": {"format": format, "locale": "ko"},
    })
    expected = cli._build_reporter(config).generate(snapshot.report)
    before = _tree(cache)
    _forbid_pipeline(monkeypatch)
    output = tmp_path / ("rendered." + format)
    result = CliRunner().invoke(cli.main, [
        "render", "--cache-dir", str(cache), "--job-id", raw.job_id,
        "--report-id", raw.id, "--format", format, "--output", str(output), "--quiet",
    ])
    assert result.exit_code == 0, result.output
    assert result.output == ""
    assert output.read_text(encoding="utf-8") == expected
    if format != "sarif":
        assert raw.findings[0].extracted_value in expected
    else:
        first_result = json.loads(expected)["runs"][0]["results"][0]
        region = first_result["locations"][0]["physicalLocation"]["region"]
        assert region["snippet"]["text"] == raw.findings[0].evidence.snippet
    assert _tree(cache) == before
    assert not (cache / ".public-view-key").exists()
    if format in ("json", "html"):
        projected = cli._load_report_for_convert(str(output))
        assert projected.completeness.model_dump() == snapshot.report.completeness.model_dump()
        assert len(projected.findings) == len(raw.findings)
    else:
        assert json.loads(expected)["runs"][0]["invocations"][0]["executionSuccessful"] is False


def test_failed_html_output_can_retry_same_commit_without_analysis_or_private_errors(tmp_path, monkeypatch):
    cache, raw, _snapshot, _store = _seed(tmp_path)
    before = _tree(cache)
    _forbid_pipeline(monkeypatch)
    output = tmp_path / "retry.html"
    output.write_bytes(b"previous output")
    args = ["render", "--cache-dir", str(cache), "--job-id", raw.job_id, "-o", str(output)]
    original = DashboardReporter.iter_generate

    def fail_output(_self, _report):
        yield "<html>unfinished"
        raise ValueError("PRIVATE_RENDER_FAILURE:" + raw.findings[0].extracted_value)

    with monkeypatch.context() as patch:
        patch.setattr(DashboardReporter, "iter_generate", fail_output)
        failed = CliRunner().invoke(cli.main, args)
    assert failed.exit_code == 1
    assert "PRIVATE_RENDER_FAILURE" not in failed.output
    assert raw.findings[0].extracted_value not in failed.output
    assert output.read_bytes() == b"previous output"
    assert _tree(cache) == before
    assert DashboardReporter.iter_generate is original
    retried = CliRunner().invoke(cli.main, args)
    assert retried.exit_code == 0, retried.output
    assert "Stored report rendered to:" in retried.output
    assert output.read_bytes() != b"previous output"
    assert _tree(cache) == before


def test_target_is_checked_again_after_encoding_before_replacement(tmp_path, monkeypatch):
    cache, raw, _snapshot, _store = _seed(tmp_path)
    output = tmp_path / "old.json"
    output.write_bytes(b"previous output")
    before = _tree(cache)
    original = stored_output.validate_stored_output_target
    calls = []

    def target(cache_dir, destination):
        calls.append(True)
        if len(calls) == 2:
            raise ValueError("PRIVATE_TARGET_CHANGED")
        return original(cache_dir, destination)

    monkeypatch.setattr(stored_output, "validate_stored_output_target", target)
    result = CliRunner().invoke(cli.main, [
        "render", "--cache-dir", str(cache), "--job-id", raw.job_id,
        "--format", "json", "-o", str(output),
    ])
    assert result.exit_code == 1 and len(calls) == 2
    assert "PRIVATE_TARGET_CHANGED" not in result.output
    assert output.read_bytes() == b"previous output"
    assert _tree(cache) == before
    assert not list(tmp_path.glob("old.json.*.tmp"))


def test_cli_exact_selector_does_not_silently_choose_latest(tmp_path):
    cache, first, _snapshot, store = _seed(tmp_path)
    second = _report(report_id="newer-report", partial=True)
    asyncio.run(store.store_report(second))
    before = _tree(cache)
    for selected, expected_id in ((first.id, first.id), (None, second.id)):
        output = tmp_path / (expected_id + ".json")
        args = ["render", "--cache-dir", str(cache), "--job-id", first.job_id,
                "-f", "json", "-o", str(output)]
        if selected is not None:
            args.extend(["--report-id", selected])
        result = CliRunner().invoke(cli.main, args)
        assert result.exit_code == 0, result.output
        assert json.loads(output.read_bytes())["id"] == expected_id
    assert _tree(cache) == before
