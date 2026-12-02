"""Failed native saves keep command rows replayable and release output resources."""

import asyncio

import pytest

import bundleInspector.cli as cli
from bundleInspector.config import OutputFormat
from bundleInspector.core.orchestrator import Orchestrator
from bundleInspector.core.report_context import dashboard_join_references
from bundleInspector.core.report_finalizer import REPORT_PERSISTENCE_FAILED_CODE
from bundleInspector.reporter.journal_command import JournalCommandReport, journal_command_output
from bundleInspector.reporter.source_session import report_source_session, share_report_sources
from bundleInspector.reporter.spooled_preparation import has_storage_spool
from bundleInspector.storage import finding_store as storage
from bundleInspector.storage.analysis_finding_journal import JournalFindings
from bundleInspector.storage.atomic import AtomicCommitError, UnsafePathError
from bundleInspector.storage.finding_store import FindingStore, supports_journal_report_storage
from bundleInspector.storage.models import Report
from bundleInspector.storage.report_record_spool import ReportRecordSpool
from tests.fixtures.fake_secrets import FAKE_STRIPE_LIVE
from tests.test_cli.test_local_isolated_execution import _config
from tests.test_core.test_terminal_analysis import _terminal_report
from tests.test_core.test_terminal_checkpoint_producer import _graph


def _fail_native_save(monkeypatch, failure):
    attempts = []

    def fail(*_args, **_kwargs):
        attempts.append(failure)
        raise failure

    # Replacing store_report or a pinned staging method disables native journal
    # storage. Fail inside its report transaction after real preparation instead.
    monkeypatch.setattr(storage, "_read_writer_state_locked", fail)
    return attempts


def _observe_spools(monkeypatch):
    spools = []
    native_init = ReportRecordSpool.__init__

    def observed(self, *args, **kwargs):
        native_init(self, *args, **kwargs)
        spools.append(self)

    monkeypatch.setattr(ReportRecordSpool, "__init__", observed)
    return spools


def _assert_spools_closed(spools):
    assert spools and all(spool.closed for spool in spools)
    assert all(
        not spool._directory.exists()
        for spool in spools
        if spool._directory.name.startswith("bundleinspector-command-")
    )


def _forbid_materialization(*_args, **_kwargs):
    raise AssertionError("native failed-save output must not materialize all findings")


async def _run(mode, tmp_path, monkeypatch):
    config = _config(tmp_path, f"{mode}-save-failure")
    config.rules.secret_visible_chars = 2
    if mode == "local":
        path = tmp_path / "input.js"
        path.write_text(
            f'const key = "{FAKE_STRIPE_LIVE}";\n'
            + "\n".join(f'fetch("/items-{index}");' for index in range(12)),
            encoding="utf-8",
        )
        result = await cli._run_local_analysis(
            [str(path)], recursive=False, include_json=False, verbose=False,
            quiet=True, config=config, retain_asset_bodies=False,
        )
        store = FindingStore(config.cache_dir / config.job_id, stream_reports=True)
    else:
        owner = Orchestrator(config)
        owner._artifact_store = None
        store = owner._finding_store
        fixture = _terminal_report()
        rows = JournalFindings(await store.create_analysis_finding_journal(owner.job_id))
        rows.extend(fixture.findings)
        result = await owner._stage_report(
            fixture.seed_urls, fixture.assets, rows, _graph(monkeypatch, fixture),
        )
        if type(result) is JournalCommandReport:
            assert type(owner._findings) is JournalFindings
    assert supports_journal_report_storage(store)
    return result, config, store


async def _assert_durable_checkpoint(store, count):
    checkpoint = await store.get_checkpoint(referenced_findings=True)
    assert checkpoint is not None and checkpoint.terminal_analysis_snapshot is not None
    assert REPORT_PERSISTENCE_FAILED_CODE not in {
        issue.code for issue in checkpoint.terminal_analysis_snapshot.completeness.issues
    }
    restored = await store.get_checkpoint_findings(checkpoint)
    assert type(restored) is JournalFindings and len(restored) == count
    assert sum(1 for _finding in restored) == count


def _assert_presentation_only(report):
    assert report.config["report_finalization"]["state"] == "presentation_only"
    assert dashboard_join_references(report) is None
    assert [issue.code for issue in report.completeness.issues].count(
        REPORT_PERSISTENCE_FAILED_CODE,
    ) == 1
    assert all(finding.dashboard_join_context is None for finding in report.findings)


@pytest.mark.parametrize("mode", ["local", "remote"])
async def test_failed_save_keeps_native_original_output_and_filter_parity(
    tmp_path, monkeypatch, mode,
):
    attempts = _fail_native_save(monkeypatch, OSError("fixture report save failure"))
    spools = _observe_spools(monkeypatch)
    monkeypatch.setattr(JournalCommandReport, "materialize", _forbid_materialization)
    with report_source_session(), journal_command_output(True):
        result, config, store = await _run(mode, tmp_path, monkeypatch)
        assert len(attempts) == 1
        assert type(result) is JournalCommandReport
        assert result.header.findings == [] and not result._materialized
        assert result.summary.total_findings == len(result.rows) > 1
        assert not has_storage_spool(result.header)
        _assert_presentation_only(result.header)
        assert all(finding.dashboard_join_context is None for finding in result.rows)
        _assert_spools_closed(spools)

        # Materialize only the independent test oracle. Production remains on
        # the journal path, enforced by the forbidden materialize method above.
        ordinary = result.header.model_copy(deep=True, update={"findings": list(result.rows)})
        share_report_sources(result.header, ordinary)
        cli.finalize_report_for_output(ordinary)
        for filtered in (False, True):
            config.output.min_severity = "high" if filtered else "info"
            config.output.include_snippets = not filtered
            for kind in ("json", "sarif", "html"):
                config.output.format = OutputFormat(kind)
                reporter = cli._build_reporter(config)
                assert cli._command_can_retain_journal(config, reporter)
                expected = reporter.generate(cli._apply_output_filters(ordinary, config))
                output = tmp_path / f"{kind}-{filtered}"
                cli._publish_streaming_output(reporter, result, output, config)
                actual = output.read_bytes()
                assert actual == expected.encode("utf-8")
                if not filtered or kind != "sarif":
                    assert FAKE_STRIPE_LIVE.encode() in actual
                assert result.header.findings == [] and not result._materialized
                _assert_spools_closed(spools)
        await _assert_durable_checkpoint(store, len(result.rows))
    _assert_spools_closed(spools)


@pytest.mark.parametrize("mode", ["local", "remote"])
async def test_failed_save_public_caller_still_receives_complete_report(tmp_path, monkeypatch, mode):
    attempts = _fail_native_save(monkeypatch, OSError("fixture report save failure"))
    spools = _observe_spools(monkeypatch)
    with report_source_session():
        report, _config_used, store = await _run(mode, tmp_path, monkeypatch)
        assert len(attempts) == 1
        assert type(report) is Report and type(report.findings) is list
        assert report.summary.total_findings == len(report.findings) > 1
        _assert_presentation_only(report)
        await _assert_durable_checkpoint(store, len(report.findings))
    _assert_spools_closed(spools)


@pytest.mark.parametrize("phase", ["preparation", "output"])
@pytest.mark.parametrize("failure_type", [OSError, asyncio.CancelledError])
async def test_failed_save_then_output_failure_preserves_destination_and_checkpoint(
    tmp_path, monkeypatch, phase, failure_type,
):
    from bundleInspector.reporter import journal_redaction, package_output

    _fail_native_save(monkeypatch, OSError("fixture report save failure"))
    spools = _observe_spools(monkeypatch)
    monkeypatch.setattr(JournalCommandReport, "materialize", _forbid_materialization)
    output = tmp_path / "output.json"
    output.write_bytes(b"previous complete output")
    failure = failure_type("fixture output failure")
    with report_source_session(), journal_command_output(True):
        result, config, store = await _run("remote", tmp_path, monkeypatch)
        assert type(result) is JournalCommandReport
        config.output.format = OutputFormat.JSON

        def fail_preparation(_source, make_spool, **_kwargs):
            make_spool()
            raise failure

        def fail_output(*_args, **_kwargs):
            yield '{"partial":'
            raise failure

        if phase == "preparation":
            monkeypatch.setattr(journal_redaction, "sanitize_journal_report", fail_preparation)
        else:
            monkeypatch.setattr(package_output, "iter_record_json", fail_output)
        before_output = len(spools)
        with pytest.raises(failure_type, match="fixture output failure") as caught:
            cli._publish_streaming_output(cli._build_reporter(config), result, output, config)
        assert caught.value is failure
        assert len(spools) > before_output
        assert output.read_bytes() == b"previous complete output"
        assert result.header.findings == [] and not result._materialized
        _assert_spools_closed(spools)
        await _assert_durable_checkpoint(store, len(result.rows))
    _assert_spools_closed(spools)


@pytest.mark.parametrize("mode", ["local", "remote"])
@pytest.mark.parametrize("kind", ["unsafe", "committed", "cancelled"])
async def test_fatal_save_errors_are_not_downgraded_to_presentation(
    tmp_path, monkeypatch, mode, kind,
):
    failure = {
        "unsafe": UnsafePathError("fixture unsafe report path"),
        "committed": AtomicCommitError(
            tmp_path / "report.json", operation="replace", cause=OSError("fixture commit failure"),
        ),
        "cancelled": asyncio.CancelledError("fixture cancelled publication"),
    }[kind]
    attempts = _fail_native_save(monkeypatch, failure)
    spools = _observe_spools(monkeypatch)
    with report_source_session(), journal_command_output(True):
        with pytest.raises(type(failure)) as caught:
            await _run(mode, tmp_path, monkeypatch)
        assert caught.value is failure and len(attempts) == 1
    _assert_spools_closed(spools)
