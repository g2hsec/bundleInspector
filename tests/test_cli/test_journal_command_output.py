"""Native commands render committed rows without rebuilding the public findings list."""

import io

import pytest
from rich.console import Console

import bundleInspector.cli as cli
from bundleInspector.config import Config, OutputFormat
from bundleInspector.core.orchestrator import Orchestrator
from bundleInspector.reporter.journal_command import JournalCommandReport, journal_command_output
from bundleInspector.reporter.source_session import report_source_session
from bundleInspector.reporter.spooled_preparation import has_storage_spool
from bundleInspector.storage.analysis_finding_journal import JournalFindings
from bundleInspector.storage.finding_store import FindingStore
from bundleInspector.storage.models import Report
from tests.test_cli.test_local_isolated_execution import _config
from tests.test_core.test_terminal_analysis import _terminal_report
from tests.test_core.test_terminal_checkpoint_producer import _graph
from tests.test_reporter.test_renderer_streaming import _report


async def test_local_command_reuses_journal_for_all_outputs_summary_and_gate(tmp_path, monkeypatch):
    path = tmp_path / "input.js"
    path.write_text("\n".join(f'fetch("/items-{index}");' for index in range(25)), encoding="utf-8")
    config = _config(tmp_path, "journal-command")
    with report_source_session(), journal_command_output(True):
        report = await cli._run_local_analysis(
            [str(path)], recursive=False, include_json=False, verbose=False, quiet=True,
            config=config, retain_asset_bodies=False,
        )
        assert type(report) is JournalCommandReport
        assert report.header.findings == [] and len(report.findings) >= 25
        assert report.summary.total_findings == len(report.findings)
        assert has_storage_spool(report.header)
        outputs = {}
        for kind in ("json", "sarif", "html"):
            config.output.format = OutputFormat(kind)
            reporter = cli._build_reporter(config)
            assert cli._command_can_retain_journal(config, reporter)
            output = tmp_path / kind
            cli._publish_streaming_output(reporter, report, output, config)
            outputs[kind] = output.read_bytes()
            assert report.header.findings == [] and not report._materialized

        journal_console = io.StringIO()
        monkeypatch.setattr(cli, "console", Console(file=journal_console, width=120, color_system=None))
        cli._print_summary(report)
        with pytest.raises(SystemExit) as gate:
            cli._apply_fail_on_gate(report, "info")
        assert gate.value.code == 2 and report.header.findings == []

        ordinary = report.materialize()
        cli.finalize_report_for_output(ordinary)
        for kind, output in outputs.items():
            config.output.format = OutputFormat(kind)
            expected = cli._build_reporter(config).generate(cli._apply_output_filters(ordinary, config))
            assert output == expected.encode("utf-8")
        ordinary_console = io.StringIO()
        monkeypatch.setattr(cli, "console", Console(file=ordinary_console, width=120, color_system=None))
        cli._print_summary(ordinary)
        with pytest.raises(SystemExit):
            cli._apply_fail_on_gate(ordinary, "info")
        assert journal_console.getvalue() == ordinary_console.getvalue()

    # A custom renderer must receive the complete public Report, never the
    # deliberately empty header used by the native command.
    detached = JournalCommandReport(ordinary.model_copy(update={"findings": []}), report.rows)
    config.output.format = OutputFormat.JSON
    reporter = cli._build_reporter(config)

    def custom(report):
        assert type(report) is Report and len(report.findings) == len(detached.rows)
        yield "custom complete report"

    reporter.iter_generate = custom
    cli._publish_streaming_output(reporter, detached, tmp_path / "fallback", config)
    assert detached._materialized and len(detached.header.findings) == len(report.rows)


async def test_remote_report_stage_retains_only_inside_command_session(tmp_path, monkeypatch):
    config = Config(
        cache_dir=tmp_path / "cache", job_id="remote-journal-command",
        performance={"execution": "isolated"}, crawler={"use_headless": False},
    )
    owner = Orchestrator(config)
    owner._artifact_store = None
    fixture = _terminal_report()
    rows = JournalFindings(await owner._finding_store.create_analysis_finding_journal(owner.job_id))
    rows.extend(fixture.findings)
    with report_source_session(), journal_command_output(True):
        report = await owner._stage_report(
            fixture.seed_urls, fixture.assets, rows, _graph(monkeypatch, fixture),
        )
        assert type(report) is JournalCommandReport
        assert report.header.findings == [] and report.summary.total_findings == len(rows)
        assert type(owner._findings) is JournalFindings
        assert has_storage_spool(report.header)
    ordinary = await owner._stage_report(
        fixture.seed_urls, fixture.assets, rows, _graph(monkeypatch, fixture),
    )
    assert type(ordinary) is Report and type(ordinary.findings) is list
    assert len(ordinary.findings) == len(rows)


async def test_filtered_journal_secret_output_matches_public_report(tmp_path):
    ordinary = _report()
    config = Config(
        performance={"execution": "isolated"},
        output={"format": "json", "min_severity": "high", "include_snippets": False},
        rules={"secret_visible_chars": 2},
    )
    reporter = cli._build_reporter(config)
    expected = reporter.generate(cli._apply_output_filters(ordinary, config))
    store = FindingStore(tmp_path / "job", stream_reports=True)
    rows = JournalFindings(await store.create_analysis_finding_journal(ordinary.job_id))
    rows.extend(ordinary.findings)
    header = ordinary.model_copy(update={"findings": []})
    command = JournalCommandReport(header, rows)
    with report_source_session():
        cli._publish_streaming_output(reporter, command, tmp_path / "output", config)
    assert header.findings == [] and not command._materialized
    assert (tmp_path / "output").read_text(encoding="utf-8") == expected
