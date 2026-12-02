"""The publication command independently retries canonical commit and file output."""

import asyncio

import pytest
from click.testing import CliRunner

import bundleInspector.cli as cli
from bundleInspector.reporter.dashboard_reporter import DashboardReporter
from bundleInspector.storage.finding_store import FindingStore, read_authenticated_report_snapshot
from tests.fixtures.fake_secrets import FAKE_STRIPE_LIVE
from tests.test_core.test_publication_resume import forbid_analysis, read_attempt, seed_publication


@pytest.mark.parametrize("format", ["json", "html", "sarif"])
def test_checkpoint_command_creates_first_original_output_without_analysis(tmp_path, monkeypatch, format):
    cache, report, _checkpoint, _store = asyncio.run(seed_publication(tmp_path))
    forbid_analysis(monkeypatch)
    output = tmp_path / ("first." + format)
    result = CliRunner().invoke(cli.main, [
        "publish", "--cache-dir", str(cache), "--job-id", report.job_id,
        "--from-checkpoint", "latest-terminal-analysis", "--attempt-id", "attempt-one",
        "--format", format, "--output", str(output), "--quiet",
    ])
    assert result.exit_code == 0, result.output
    assert result.output == ""
    assert FAKE_STRIPE_LIVE in output.read_text(encoding="utf-8")
    record = read_attempt(cache, report)
    assert record.phase == "committed" and record.output_state == "complete"
    assert record.candidate.sequence == 1


def test_failed_output_retry_preserves_prior_file_and_reuses_exact_commit(tmp_path, monkeypatch):
    cache, report, _checkpoint, store = asyncio.run(seed_publication(tmp_path))
    forbid_analysis(monkeypatch)
    output = tmp_path / "retry.html"
    output.write_bytes(b"previous complete output")
    args = [
        "publish", "--cache-dir", str(cache), "--job-id", report.job_id,
        "--attempt-id", "attempt-one", "--output", str(output),
    ]

    def fail_render(_self, _report):
        yield "<html>unfinished"
        raise RuntimeError("PRIVATE_RENDER_ERROR:" + FAKE_STRIPE_LIVE)

    with monkeypatch.context() as patch:
        patch.setattr(DashboardReporter, "iter_generate", fail_render)
        result = CliRunner().invoke(cli.main, args)
    assert result.exit_code == 1
    assert FAKE_STRIPE_LIVE not in result.output
    assert "PRIVATE_RENDER_ERROR" not in result.output
    assert output.read_bytes() == b"previous complete output"
    first = read_authenticated_report_snapshot(store.base_path, None)
    assert read_attempt(cache, report).output_state == "failed"

    async def forbidden(*_args, **_kwargs):
        pytest.fail("output retry repeated canonical sanitization or storage")

    monkeypatch.setattr(FindingStore, "store_report", forbidden)
    retried = CliRunner().invoke(cli.main, [*args, "--resume-attempt"])
    assert retried.exit_code == 0, retried.output
    assert output.read_bytes() != b"previous complete output"
    assert read_authenticated_report_snapshot(store.base_path, None).head == first.head
    assert read_attempt(cache, report).output_state == "complete"


def test_checkpoint_output_cannot_replace_job_inputs(tmp_path):
    cache, report, _checkpoint, store = asyncio.run(seed_publication(tmp_path))
    original = store._checkpoint_path.read_bytes()
    result = CliRunner().invoke(cli.main, [
        "publish", "--cache-dir", str(cache), "--job-id", report.job_id,
        "--attempt-id", "attempt-one", "--output", str(store._checkpoint_path),
    ])
    assert result.exit_code == 1
    assert store._checkpoint_path.read_bytes() == original
    assert not (store.base_path / "publication-attempts").exists()


def test_native_local_publication_failure_is_recovered_without_original_file(tmp_path, monkeypatch):
    source = tmp_path / "input.js"
    source.write_text("const apiKey = '" + FAKE_STRIPE_LIVE + "';", encoding="utf-8")
    config = cli.Config()
    config.cache_dir = tmp_path / "cache"
    config.job_id = "native-local"

    async def fail_store(*_args, **_kwargs):
        raise RuntimeError("PRIVATE_FIRST_PUBLICATION_FAILURE")

    with monkeypatch.context() as patch:
        patch.setattr(FindingStore, "store_report", fail_store)
        failed_report = asyncio.run(cli._run_local_analysis(
            paths=[str(source)], recursive=False, include_json=False,
            verbose=False, quiet=True, config=config,
        ))
    assert not cli.is_canonical_report(failed_report)
    source.unlink()
    forbid_analysis(monkeypatch)
    output = tmp_path / "recovered.json"
    result = CliRunner().invoke(cli.main, [
        "publish", "--cache-dir", str(config.cache_dir), "--job-id", config.job_id,
        "--attempt-id", "attempt-one", "--format", "json", "--output", str(output),
    ])
    assert result.exit_code == 0, result.output
    restored = cli._load_report_for_convert(str(output))
    assert len(restored.findings) == len(failed_report.findings)
    assert not any(issue.code == "report_persistence_failed" for issue in restored.completeness.issues)
    assert FAKE_STRIPE_LIVE in output.read_text(encoding="utf-8")
