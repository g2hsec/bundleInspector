"""Committed encrypted records are reused only within their owning command."""

from __future__ import annotations

import gc
import threading
import weakref
from contextlib import closing

import pytest

from bundleInspector.cli import _apply_output_filters
from bundleInspector.config import Config
from bundleInspector.reporter import prepared_snapshot, redaction, spooled_preparation
from bundleInspector.reporter.command_output import try_native_command_output
from bundleInspector.reporter.dashboard_reporter import DashboardReporter
from bundleInspector.reporter.json_reporter import JSONReporter
from bundleInspector.reporter.output_policy import _OutputPolicy
from bundleInspector.reporter.sarif_reporter import SARIFReporter
from bundleInspector.reporter.source_session import report_source_session
from bundleInspector.storage.analysis_finding_journal import JournalFindings
from bundleInspector.storage.finding_store import FindingStore
from bundleInspector.storage.models import Category, Report, Severity
from bundleInspector.storage.report_record_spool import ReportRecordSpool
from tests.test_reporter.test_prepared_snapshot import _ready_report
from tests.test_storage.test_report_streaming import _fixture

_KINDS = ("assets", "findings", "correlations", "clusters")


@pytest.fixture
def observed_preparation(monkeypatch):
    snapshots = []
    spools = []
    replacements = []
    capture = redaction._capture_owned_storage_snapshot
    initialize = ReportRecordSpool.__init__
    replace = redaction._secret_replacements

    def capture_snapshot(report):
        owned = capture(report)
        snapshots.append(weakref.ref(owned.report))
        return owned

    def initialize_spool(self, *args, **kwargs):
        initialize(self, *args, **kwargs)
        spools.append(self)

    def replacement_pass(*args, **kwargs):
        replacements.append(True)
        return replace(*args, **kwargs)

    monkeypatch.setattr(redaction, "_capture_owned_storage_snapshot", capture_snapshot)
    monkeypatch.setattr(ReportRecordSpool, "__init__", initialize_spool)
    monkeypatch.setattr(redaction, "_secret_replacements", replacement_pass)
    yield snapshots, spools, replacements
    for spool in reversed(spools):
        spool.close()


def _config():
    config = Config()
    config.output.include_ast = True
    assert _OutputPolicy.from_output(config.output).passthrough
    return config


def _own_policy_config():
    """An output that needs records of its own: the default one reads the stored records."""
    config = Config()
    config.output.snippet_context_lines = 1
    return config


def _reporter(kind):
    if kind == "json":
        return JSONReporter(recordwise_redaction=True)
    if kind == "sarif":
        return SARIFReporter(recordwise_redaction=True)
    return DashboardReporter(locale="en", recordwise_redaction=True)


def _chunks(report, reporter, config, **options):
    def forbidden_fallback():
        pytest.fail("native records unexpectedly selected the legacy reporter fallback")

    chunks = try_native_command_output(
        reporter, report, config.output, fallback=forbidden_fallback, **options,
    )
    assert chunks is not None
    return chunks


async def test_ordinary_store_retains_only_final_records_in_command(tmp_path, observed_preparation):
    report = _ready_report()
    before = report.model_dump()
    snapshots, spools, replacements = observed_preparation
    store = FindingStore(tmp_path, stream_reports=True)
    assert store.report_package_max_bytes is None
    assert not spooled_preparation.storage_spool_session_active()

    with report_source_session():
        assert spooled_preparation.storage_spool_session_active()
        await store.store_report(report)
        report.compute_summary()
        gc.collect()
        assert len(snapshots) == 1 and snapshots[0]() is None
        assert len(spools) == 2 and spools[0].closed and not spools[1].closed
        assert spools[1]._cipher is not None
        assert replacements == [True]
        assert id(report) not in prepared_snapshot._GENERATIONS
        assert prepared_snapshot.has_prepared_generation(report)
        with spooled_preparation.lease_storage_spool(report) as generation:
            assert generation is not None
            assert type(generation.report) is redaction._FinalizedSpooledReport
            assert generation.report._spool is spools[1]
            assert type(generation.report.header) is Report
            assert all(getattr(generation.report.header, kind) == [] for kind in _KINDS)
            assert generation.report.count("findings") == len(report.findings)
            assert dict(generation.secret_groups) == prepared_snapshot.secret_group_refs(report)
        assert report.model_dump() == before

    assert not spooled_preparation.storage_spool_session_active()
    assert all(spool.closed and spool._cipher is None for spool in spools)
    assert not prepared_snapshot.has_prepared_generation(report)


@pytest.mark.parametrize("kind", ["json", "sarif", "html"])
async def test_command_renderers_reuse_committed_bytes_without_second_preparation(
    tmp_path, observed_preparation, kind,
):
    report = _ready_report()
    config = _config()
    reporter = _reporter(kind)
    expected = reporter.generate(report)
    _snapshots, spools, replacements = observed_preparation
    replacements.clear()
    before = report.model_dump()

    with report_source_session():
        await FindingStore(tmp_path, stream_reports=True).store_report(report)
        assert replacements == [True]
        assert len(spools) == 2
        with closing(_chunks(report, reporter, config)) as chunks:
            actual = "".join(chunks)
        assert actual == expected
        assert replacements == [True]
        assert len(spools) == 2 and not spools[1].closed
        assert report.model_dump() == before
    assert all(spool.closed for spool in spools)


async def test_prepared_copies_materialize_independent_models_without_sanitizing(
    tmp_path, observed_preparation,
):
    report = _ready_report()
    expected = redaction.sanitize_report_copy(
        report, honor_existing_mask=False, recordwise_redaction=True,
    ).model_dump()
    _snapshots, spools, replacements = observed_preparation
    replacements.clear()

    with report_source_session():
        await FindingStore(tmp_path, stream_reports=True).store_report(report)
        first = prepared_snapshot.prepared_report_copy(report, renderer="html", visible_chars=4)
        second = prepared_snapshot.prepared_report_copy(report, renderer="json", visible_chars=4)
        assert first is not None and second is not None
        assert first.report is not second.report and first.report is not report
        assert first.report.model_dump() == second.report.model_dump() == expected
        assert first.projection_key != second.projection_key
        first.report.findings[0].metadata["private mutation"] = ["changed"]
        first.report.warnings.append("changed")
        first.secret_groups.clear()
        assert second.report.model_dump() == expected
        again = prepared_snapshot.prepared_report_copy(report, renderer="json", visible_chars=4)
        assert again is not None and again.report.model_dump() == expected
        assert again.secret_groups == prepared_snapshot.secret_group_refs(report)
        assert again.report.source_redaction_authority is None
        assert replacements == [True] and len(spools) == 2


@pytest.mark.parametrize("change", ["source", "revision"])
async def test_stale_generation_retires_and_command_reprepares(
    tmp_path, monkeypatch, observed_preparation, change,
):
    report = _ready_report()
    expected_report = report.model_copy(deep=True)
    if change == "source":
        expected_report.warnings.append("changed after storage")
    reporter = _reporter("json")
    expected = reporter.generate(expected_report)
    _snapshots, spools, replacements = observed_preparation
    replacements.clear()

    with report_source_session():
        await FindingStore(tmp_path, stream_reports=True).store_report(report)
        if change == "source":
            report.warnings.append("changed after storage")
        else:
            monkeypatch.setattr(
                redaction, "_REDACTION_PROFILE_VERSION", redaction._REDACTION_PROFILE_VERSION + 1,
            )
        with spooled_preparation.lease_storage_spool(report) as generation:
            assert generation is None
        assert spools[1].closed
        assert not prepared_snapshot.has_prepared_generation(report)
        with closing(_chunks(report, reporter, _config())) as chunks:
            assert "".join(chunks) == expected
        assert replacements == [True, True]
        assert len(spools) == 4 and all(spool.closed for spool in spools)


async def test_filtered_output_reuses_its_own_completed_policy_generation(
    tmp_path, observed_preparation,
):
    report = _ready_report()
    config = _config()
    config.output.min_severity = "high"
    config.output.include_snippets = False
    reporter = _reporter("json")
    expected = reporter.generate(_apply_output_filters(report, config))
    _snapshots, spools, replacements = observed_preparation
    replacements.clear()

    with report_source_session():
        await FindingStore(tmp_path, stream_reports=True).store_report(report)
        assert prepared_snapshot.prepared_report_copy(
            report, renderer="json", visible_chars=2,
        ) is None
        assert prepared_snapshot.prepared_report_copy(
            report, renderer="json", visible_chars=4, include_raw_assets=True,
        ) is None
        for _ in range(2):
            with closing(_chunks(report, reporter, config)) as chunks:
                assert "".join(chunks) == expected
        assert replacements == [True, True] and len(spools) == 4
        assert not spools[1].closed and spools[2].closed and not spools[3].closed
        assert prepared_snapshot.has_prepared_generation(report)
    assert all(spool.closed for spool in spools)


async def test_nested_session_isolates_then_restores_outer_generation(
    tmp_path, observed_preparation,
):
    report = _ready_report()
    _snapshots, spools, _replacements = observed_preparation
    with report_source_session():
        await FindingStore(tmp_path, stream_reports=True).store_report(report)
        with spooled_preparation.lease_storage_spool(report) as outer:
            assert outer is not None
        with report_source_session():
            assert spooled_preparation.storage_spool_session_active()
            with spooled_preparation.lease_storage_spool(report) as missing:
                assert missing is None
            assert not prepared_snapshot.has_prepared_generation(report)
        with spooled_preparation.lease_storage_spool(report) as restored:
            assert restored is outer
        assert not spools[1].closed
    assert spools[1].closed


async def test_filtered_policy_records_are_shared_across_native_formats(
    tmp_path, observed_preparation,
):
    report = _ready_report()
    config = _config()
    config.output.include_ast = False
    config.output.snippet_context_lines = 1
    reporters = [_reporter(kind) for kind in ("json", "sarif", "html")]
    expected = [reporter.generate(_apply_output_filters(report, config)) for reporter in reporters]
    _snapshots, spools, replacements = observed_preparation
    replacements.clear()

    with report_source_session():
        await FindingStore(tmp_path, stream_reports=True).store_report(report)
        for reporter, output in zip(reporters, expected, strict=True):
            with closing(_chunks(report, reporter, config)) as chunks:
                assert "".join(chunks) == output
        assert replacements == [True, True]
        assert len(spools) == 4 and not spools[-1].closed
    assert all(spool.closed for spool in spools)


@pytest.mark.parametrize("field,value", [
    ("min_severity", "high"), ("min_risk_tier", "P1"),
    ("include_snippets", False), ("snippet_context_lines", 1),
    ("include_ast", True), ("visible_chars", 2),
])
async def test_each_policy_field_has_a_distinct_reusable_spool(
    tmp_path, observed_preparation, field, value,
):
    report = _ready_report()
    baseline = Config()
    assert _OutputPolicy.from_output(baseline.output).omits_only_ast
    changed = baseline.model_copy(deep=True)
    first, second = _reporter("json"), _reporter("json")
    if field == "visible_chars":
        second.secret_visible_chars = value
    else:
        setattr(changed.output, field, value)
    variants = [(baseline, first), (changed, second)]
    expected = [reporter.generate(_apply_output_filters(report, config)) for config, reporter in variants]
    _snapshots, spools, replacements = observed_preparation
    replacements.clear()

    with report_source_session():
        await FindingStore(tmp_path, stream_reports=True).store_report(report)
        for _ in range(2):
            for (config, reporter), output in zip(variants, expected, strict=True):
                with closing(_chunks(report, reporter, config)) as chunks:
                    assert "".join(chunks) == output
        # Both the default output and one with AST read the stored records.
        count = 1 if field == "include_ast" else 2
        assert len(replacements) == count and len(spools) == count * 2
    assert all(spool.closed for spool in spools)


async def test_filtered_generation_is_prepared_before_masking_dropped_secrets(
    tmp_path, observed_preparation,
):
    report = _ready_report()
    secret = "dropped-finding-private-value"
    for finding in report.findings:
        if finding.category == Category.SECRET:
            finding.severity = Severity.LOW
            finding.extracted_value = secret
            finding.masked_value = None
    report.warnings.append(secret)
    report.compute_summary()
    config = _config()
    config.output.min_severity = "critical"
    reporter = _reporter("json")
    expected = reporter.generate(_apply_output_filters(report, config))
    assert secret in expected
    _snapshots, spools, replacements = observed_preparation
    replacements.clear()

    with report_source_session():
        await FindingStore(tmp_path, stream_reports=True).store_report(report)
        for _ in range(2):
            with closing(_chunks(report, reporter, config)) as chunks:
                assert "".join(chunks) == expected
        assert len(replacements) == 2 and len(spools) == 4


@pytest.mark.parametrize("change", ["report", "source", "revision"])
async def test_stale_policy_spools_retire_with_their_storage_generation(
    tmp_path, monkeypatch, observed_preparation, change,
):
    report = _ready_report()
    config = _own_policy_config()
    reporter = _reporter("json")
    _snapshots, spools, replacements = observed_preparation
    with report_source_session():
        await FindingStore(tmp_path, stream_reports=True).store_report(report)
        with closing(_chunks(report, reporter, config)) as chunks:
            assert "".join(chunks)
        assert len(spools) == 4 and not spools[-1].closed
        if change == "report":
            report.warnings.append("changed after policy preparation")
        elif change == "source":
            report.assets[0].content += b" changed source"
        else:
            monkeypatch.setattr(
                redaction, "_REDACTION_PROFILE_VERSION", redaction._REDACTION_PROFILE_VERSION + 1,
            )
        with closing(_chunks(report, reporter, config)) as chunks:
            assert "".join(chunks)
        assert len(replacements) == 3 and len(spools) == 6
        assert all(spool.closed for spool in spools)


async def test_policy_lru_and_session_close_keep_active_output_leased(
    tmp_path, monkeypatch, observed_preparation,
):
    monkeypatch.setattr(spooled_preparation, "_MAX_POLICY_GENERATIONS", 1)
    report = _ready_report()
    config = _own_policy_config()
    _snapshots, spools, _replacements = observed_preparation
    active = None
    try:
        with report_source_session():
            await FindingStore(tmp_path, stream_reports=True).store_report(report)
            active = _chunks(report, _reporter("json"), config)
            assert next(active)
            first_policy = spools[-1]
            alternate = config.model_copy(deep=True)
            alternate.output.include_snippets = False
            with closing(_chunks(report, _reporter("json"), alternate)) as chunks:
                assert "".join(chunks)
            latest_policy = spools[-1]
            assert first_policy is not latest_policy
            assert not first_policy.closed and not latest_policy.closed
        assert not first_policy.closed and latest_policy.closed
        assert "".join(active)
    finally:
        if active is not None:
            active.close()
    assert all(spool.closed for spool in spools)


async def test_policy_preparations_without_a_successful_commit_remain_disposable(
    observed_preparation,
):
    report = _ready_report()
    _snapshots, spools, replacements = observed_preparation
    with report_source_session():
        for _ in range(2):
            with closing(_chunks(report, _reporter("json"), Config())) as chunks:
                assert "".join(chunks)
            assert all(spool.closed for spool in spools)
        assert len(replacements) == 2 and len(spools) == 4


async def test_journal_policy_cache_checks_raw_rows_and_does_not_cache_another_input(
    tmp_path, observed_preparation,
):
    report = _ready_report()
    config = _own_policy_config()
    reporter = _reporter("json")
    expected = reporter.generate(_apply_output_filters(report, config))
    store = FindingStore(tmp_path, stream_reports=True)
    findings = JournalFindings(await store.create_analysis_finding_journal(report.job_id))
    findings.extend(report.findings)
    other = JournalFindings(findings.journal)
    other.extend(report.findings[:1])
    alternative = report.model_copy(update={"findings": report.findings[:1]})
    alternative_expected = reporter.generate(_apply_output_filters(alternative, config))
    header = report.model_copy(update={"findings": []})
    _snapshots, spools, replacements = observed_preparation
    replacements.clear()

    with report_source_session():
        await store.store_journal_report(header, findings)
        for _ in range(2):
            with closing(_chunks(header, reporter, config, journal_findings=findings)) as chunks:
                assert "".join(chunks) == expected
        retained_count = len(spools)
        assert len(replacements) == 2
        stored_policy = spools[-1]
        assert not stored_policy.closed
        for _ in range(2):
            with closing(_chunks(header, reporter, config, journal_findings=other)) as chunks:
                assert "".join(chunks) == alternative_expected
            assert all(spool.closed for spool in spools[retained_count:])
        assert len(replacements) == 4
        with closing(_chunks(header, reporter, config, journal_findings=findings)) as chunks:
            assert "".join(chunks) == expected
        assert len(replacements) == 4 and not stored_policy.closed
    assert all(spool.closed for spool in spools)


async def test_raw_report_expiry_retires_idle_spool(tmp_path, observed_preparation):
    report = _ready_report()
    reference = weakref.ref(report)
    _snapshots, spools, _replacements = observed_preparation
    with report_source_session():
        await FindingStore(tmp_path, stream_reports=True).store_report(report)
        with closing(_chunks(report, _reporter("json"), _own_policy_config())) as chunks:
            assert "".join(chunks)
        assert len(spools) == 4 and not spools[1].closed and not spools[3].closed
        del report
        gc.collect()
        assert reference() is None
        assert all(spool.closed and spool._cipher is None for spool in spools)


async def test_active_output_lease_delays_session_cleanup_until_iterator_close(
    tmp_path, observed_preparation,
):
    report = _ready_report()
    _snapshots, spools, replacements = observed_preparation
    chunks = None
    try:
        with report_source_session():
            await FindingStore(tmp_path, stream_reports=True).store_report(report)
            chunks = _chunks(report, _reporter("json"), _config())
            assert next(chunks)
            assert not spools[1].closed
        assert not spooled_preparation.storage_spool_session_active()
        assert not spools[1].closed
        assert replacements == [True] and len(spools) == 2
    finally:
        if chunks is not None:
            chunks.close()
    assert all(spool.closed and spool._cipher is None for spool in spools)


async def test_source_change_during_active_lease_fails_completion(
    tmp_path, observed_preparation,
):
    report = _ready_report()
    _snapshots, spools, _replacements = observed_preparation
    with report_source_session():
        await FindingStore(tmp_path, stream_reports=True).store_report(report)
        with pytest.raises(ValueError):
            with spooled_preparation.lease_storage_spool(report) as generation:
                assert generation is not None
                report.warnings.append("changed during replay")
                assert not spools[1].closed
        assert spools[1].closed


async def test_source_change_during_active_policy_output_retires_all_generations(
    tmp_path, observed_preparation,
):
    report = _ready_report()
    _snapshots, spools, _replacements = observed_preparation
    with report_source_session():
        await FindingStore(tmp_path, stream_reports=True).store_report(report)
        with closing(_chunks(report, _reporter("json"), _own_policy_config())) as chunks:
            assert next(chunks)
            assert len(spools) == 4
            report.warnings.append("changed while rendering policy records")
            with pytest.raises(ValueError, match="stored presentation source changed"):
                list(chunks)
        assert all(spool.closed for spool in spools)


async def test_adoption_drops_storage_authority_and_prior_full_generation(tmp_path):
    report = _fixture("mixed")
    report.findings[-1].masked_value = None
    before = report.model_dump()
    store = FindingStore(tmp_path, stream_reports=True)
    path = await store.store_report(report)
    persisted = path.read_bytes()
    previous = weakref.ref(prepared_snapshot._GENERATIONS[id(report)][1].sanitized)
    restored = await store.get_report(report.id)
    assert restored is not None
    authority = restored.source_redaction_authority
    assert authority is None
    del restored, authority

    with report_source_session():
        assert await store.store_report(report) == path
        assert path.read_bytes() == persisted
        with spooled_preparation.lease_storage_spool(report) as generation:
            assert generation is not None
            assert generation.report.header.source_redaction_authority is None
        gc.collect()
        assert previous() is None
        assert id(report) not in prepared_snapshot._GENERATIONS
        copied = prepared_snapshot.prepared_report_copy(report, renderer="json", visible_chars=4)
        assert copied is not None and copied.report.source_redaction_authority is None
    assert report.model_dump() == before


async def test_session_close_waits_for_expiry_cleanup_error(
    tmp_path, monkeypatch, observed_preparation,
):
    report = _ready_report()
    reference = weakref.ref(report)
    holder = [report]
    entered = threading.Event()
    release = threading.Event()
    close_attempted = threading.Event()
    close_finished = threading.Event()
    close_lock_acquired = []
    close_errors = []
    failure = OSError("expired generation cleanup failed")
    _snapshots, spools, _replacements = observed_preparation

    with report_source_session():
        await FindingStore(tmp_path, stream_reports=True).store_report(report)
        registry = spooled_preparation._SPOOLS.get()
        assert registry is not None
        owner = registry.entries[id(report)][1]
        assert owner.resources is not None

        def fail_cleanup():
            entered.set()
            assert release.wait(10), "test did not release expiry cleanup"
            raise failure

        owner.resources.callback(fail_cleanup)
        original_lock = registry.lock

        class ObservedLock:
            def __enter__(self):
                if threading.current_thread() is closer:
                    acquired = original_lock.acquire(blocking=False)
                    close_lock_acquired.append(acquired)
                    close_attempted.set()
                    if not acquired:
                        original_lock.acquire()
                else:
                    original_lock.acquire()
                return self

            def __exit__(self, *_exc):
                original_lock.release()

        def close_registry():
            try:
                registry.close()
            except BaseException as exc:
                close_errors.append(exc)
            finally:
                close_finished.set()

        closer = threading.Thread(target=close_registry)
        expirer = threading.Thread(target=holder.clear)
        monkeypatch.setattr(registry, "lock", ObservedLock())
        del report
        expirer.start()
        try:
            assert entered.wait(10), "report expiry did not start cleanup"
            assert reference() is None
            closer.start()
            assert close_attempted.wait(10), "session close did not attempt to acquire ownership"
            # A nonblocking probe makes this ordering independent of sleeps or
            # thread scheduling: session close must wait for pending expiry.
            assert close_lock_acquired == [False]
            assert not close_finished.is_set()
        finally:
            release.set()
            expirer.join(10)
            if closer.ident is not None:
                closer.join(10)
        assert not expirer.is_alive() and not closer.is_alive()
        assert close_errors == [failure]
        assert close_finished.is_set() and registry.closed
        assert registry.expiry_error is None
        assert all(spool.closed and spool._cipher is None for spool in spools)
