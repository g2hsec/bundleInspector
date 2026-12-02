"""Command presentation filters precede the sole disposable sanitizer snapshot."""

from __future__ import annotations

import gc
import weakref
from contextlib import ExitStack
from dataclasses import dataclass

import pytest

from bundleInspector.cli import _apply_output_filters
from bundleInspector.config import Config
from bundleInspector.core.report_context import (
    dashboard_join_references,
    provision_dashboard_join_context,
)
from bundleInspector.reporter import prepared_snapshot, redaction
from bundleInspector.reporter.output_policy import _OutputPolicy
from bundleInspector.reporter.source_session import (
    checked_report_sources,
    register_report_sources,
    report_source_session,
)
from bundleInspector.storage.artifact_store import ArtifactStore
from bundleInspector.storage.finding_store import FindingStore
from bundleInspector.storage.models import Report, RiskTier, Severity
from bundleInspector.storage.report_record_spool import (
    ReportRecordSpool,
    SpoolIntegrityError,
    SpoolLimitError,
    SpoolUnsupported,
)
from bundleInspector.storage.report_source_reader import ReportSourceReader
from bundleInspector.storage.source_reference import SourceUnavailable
from tests.test_reporter.test_json_streaming import _report
from tests.test_reporter.test_spooled_redaction import _assert_same_report, _materialize
from tests.test_storage.test_source_redaction_authority_v2_recipes import _escaped_report

_KINDS = ("assets", "findings", "correlations", "clusters")


@dataclass
class _PublicDetail:
    label: str

    def __deepcopy__(self, _memo):
        pytest.fail("native preparation must not invoke a custom deepcopy hook")


class _PreparationCancelled(BaseException):
    pass


def _command_report():
    report = _report(2)
    report.findings[1].severity = Severity.HIGH
    report.findings[1].risk_tier = RiskTier.P0
    secret = report.findings[-1]
    secret.extracted_value = "ABCD" + "a" * 24 + "WXYZ"
    secret.masked_value = "stale-mask"
    secret.risk_tier = RiskTier.P1
    repeated = secret.model_copy(deep=True)
    repeated.id = "repeated-secret"
    distinct = secret.model_copy(deep=True)
    distinct.id = "distinct-secret"
    distinct.extracted_value = "ABCD" + "b" * 24 + "WXYZ"
    report.findings.extend((repeated, distinct))
    snippet = "\n".join(f"line {index}" for index in range(1, 12))
    for finding in report.findings:
        finding.evidence.line = finding.evidence.original_line = 6
        finding.evidence.snippet = snippet
        finding.evidence.snippet_lines = (1, 11)
        finding.evidence.ast_node_type = "CallExpression"
        finding.metadata.update({
            "original_snippet": snippet,
            "original_snippet_lines": [1, 11],
            "ast_path": ["Program", "CallExpression"],
        })
    report.summary.total_findings = 987
    provision_dashboard_join_context(report)
    return report


@pytest.fixture
def observed_spools(monkeypatch, tmp_path):
    """Keep native exact spool instances, with all owned files under this test."""
    created = []
    original = ReportRecordSpool.__init__

    def initialize(self, _directory, **options):
        original(self, tmp_path, **options)
        created.append(self)

    monkeypatch.setattr(ReportRecordSpool, "__init__", initialize)
    yield created
    for spool in reversed(created):
        spool.close()


def _prepare(report, config, resources, **options):
    return redaction._prepare_command_spooled_report(
        report, _OutputPolicy.from_output(config.output), resources,
        visible_chars=4, **options,
    )


@pytest.mark.parametrize("mode", ["default", "restrictive", "passthrough"])
def test_command_records_match_filter_then_sanitize_and_keep_raw_groups(
    tmp_path, mode, observed_spools,
):
    report = _command_report()
    config = Config()
    if mode == "restrictive":
        config.output.min_severity = "high"
        config.output.min_risk_tier = "P1"
        config.output.include_snippets = False
    elif mode == "passthrough":
        config.output.include_ast = True
    filtered = _apply_output_filters(report, config)
    expected_groups = prepared_snapshot.secret_group_refs(filtered)
    expected = redaction.sanitize_report_copy(filtered, honor_existing_mask=False)
    caller_before = report.model_dump()
    joins_before = dashboard_join_references(report)

    with ExitStack() as resources:
        prepared = _prepare(report, config, resources)
        assert type(prepared.report) is redaction._FinalizedSpooledReport
        actual = _materialize(prepared.report)
        _assert_same_report(actual, expected)
        encoder = FindingStore(tmp_path / "wire")
        assert encoder._encode_report_payload(actual) == encoder._encode_report_payload(expected)
        assert all(prepared.report.count(kind) > 0 for kind in _KINDS)
        assert dict(prepared.secret_groups) == expected_groups == (
            {1: "sv-000001", 2: "sv-000001", 3: "sv-000002"}
            if mode == "restrictive" else
            {2: "sv-000001", 3: "sv-000001", 4: "sv-000002"}
        )
        with pytest.raises(TypeError):
            prepared.secret_groups[0] = "sv-999999"
        assert actual.summary.total_findings == (987 if mode == "passthrough" else len(actual.findings))
        if mode == "default":
            assert actual.findings[0].evidence.snippet_lines == (3, 9)
            assert actual.findings[0].metadata["original_snippet_lines"] == [3, 9]
            assert "ast_path" not in actual.findings[0].metadata
        assert len(observed_spools) == 2
        assert observed_spools[0].closed and not observed_spools[1].closed
        assert prepared.report._spool is observed_spools[1]
    assert all(spool.closed for spool in observed_spools)
    assert report.model_dump() == caller_before
    assert dashboard_join_references(report) == joins_before


def test_dropped_malformed_finding_and_removed_ast_never_enter_snapshot(
    monkeypatch, observed_spools,
):
    report = _report(1)
    discarded = report.findings[0]
    invalid_evidence = object()
    discarded.evidence = invalid_evidence
    removed_ast = list(range(5001))
    report.findings[1].metadata["ast_path"] = removed_ast
    config = Config()
    config.output.min_severity = "high"
    expected = redaction.sanitize_report_copy(
        _apply_output_filters(report, config), honor_existing_mask=False,
    )
    original = redaction._storage_value_snapshot

    def value_snapshot(value, *args, **options):
        assert value is not removed_ast, "removed AST must not consume snapshot budget"
        assert value is not invalid_evidence, "discarded findings must not be traversed"
        return original(value, *args, **options)

    monkeypatch.setattr(redaction, "_MODEL_PROJECTION_FIELD_LIMIT", 5000)
    monkeypatch.setattr(redaction, "_storage_value_snapshot", value_snapshot)
    with ExitStack() as resources:
        actual = _materialize(_prepare(report, config, resources).report)
    _assert_same_report(actual, expected)
    assert report.findings[0] is discarded and discarded.evidence is invalid_evidence
    assert report.findings[1].metadata["ast_path"] is removed_ast


@pytest.mark.parametrize("owner", ["report", "finding", "evidence"])
def test_shadowed_instance_copy_hooks_fall_back_before_invocation_or_spooling(
    owner, observed_spools,
):
    report = _command_report()
    config = Config()
    config.output.min_severity = "high"
    retained = report.findings[-1]
    target = {"report": report, "finding": retained, "evidence": retained.evidence}[owner]

    def copy_hook(*_args, **_options):
        pytest.fail("native preparation must not invoke an instance copy hook")

    target.__dict__["model_copy"] = copy_hook
    with pytest.raises(redaction.SpooledSanitizationUnsupported) as caught:
        with ExitStack() as resources:
            _prepare(report, config, resources)
    assert caught.value.source_report is report
    assert target.__dict__["model_copy"] is copy_hook
    assert observed_spools == []


def test_later_crop_failure_precedes_earlier_invalid_snapshot_child(observed_spools):
    report = _command_report()
    report.findings[0].source_protection_intervals = "invalid-interval-container"
    report.findings[-1].metadata["original_snippet_lines"] = ["invalid-original-line", 11]
    config = Config()
    before = prepared_snapshot._fingerprint(report)
    assert before is not None, "the malformed fixture must still have an inert raw graph"

    with pytest.raises(ValueError) as legacy:
        _apply_output_filters(report, config)
    assert type(legacy.value) is ValueError
    assert "invalid-original-line" in str(legacy.value)
    with pytest.raises(type(legacy.value)) as native:
        with ExitStack() as resources:
            _prepare(report, config, resources)

    assert type(native.value) is type(legacy.value)
    assert native.value.args == legacy.value.args
    assert prepared_snapshot._fingerprint(report) == before
    assert observed_spools == []


def test_custom_deepcopy_value_falls_back_before_hook_invocation_or_spooling(observed_spools):
    report = _command_report()
    custom = _PublicDetail("retained")
    report.config["custom"] = custom
    with pytest.raises(redaction.SpooledSanitizationUnsupported) as caught:
        with ExitStack() as resources:
            _prepare(report, Config(), resources)
    assert caught.value.source_report is report
    assert report.config["custom"] is custom and custom.label == "retained"
    assert observed_spools == []


def test_preparation_releases_snapshot_records_before_return_and_reissues_final_proofs(
    monkeypatch, observed_spools,
):
    report = _command_report()
    before = report.model_dump()
    references = []
    observed = []
    original = redaction._project_report_snapshot

    def project(source, **options):
        assert source is not report
        assert options["honor_existing_mask"] is False
        assert options["recordwise_redaction"] is True
        references.append(weakref.ref(source))
        references.extend(weakref.ref(record) for kind in _KINDS for record in getattr(source, kind))
        references.extend(weakref.ref(finding.evidence) for finding in source.findings)
        observed.append(True)
        return original(source, **options)

    def forbidden_storage_capture(*_args, **_options):
        pytest.fail("command preparation must use sanitizer snapshot semantics")

    monkeypatch.setattr(redaction, "_project_report_snapshot", project)
    monkeypatch.setattr(redaction, "_capture_owned_storage_snapshot", forbidden_storage_capture)
    with ExitStack() as resources:
        prepared = _prepare(report, Config(), resources)
        gc.collect()
        assert observed == [True]
        assert references and all(reference() is None for reference in references)
        assert observed_spools[0].closed
        records = list(prepared.report.iter_records("findings"))
        assert all(redaction._has_finding_redaction_proof(finding) for finding in records)
        records[0].metadata["consumer_change"] = True
        assert "consumer_change" not in next(prepared.report.iter_records("findings")).metadata
    assert report.model_dump() == before


@pytest.mark.parametrize("failure_kind", ["unsupported", "quota"])
def test_final_spool_fallback_carries_restored_filtered_snapshot(
    monkeypatch, failure_kind, observed_spools,
):
    report = _command_report()
    config = Config()
    config.output.min_severity = "high"
    filtered = _apply_output_filters(report, config)
    expected = redaction._sanitizer_core_model_snapshot(filtered, Report)
    before = report.model_dump()
    original = ReportRecordSpool.append

    def append(self, kind, record):
        original(self, kind, record)
        if len(observed_spools) == 2 and self is observed_spools[1]:
            if failure_kind == "quota":
                raise SpoolLimitError(size_bytes=2, max_bytes=1, scope="total")
            raise SpoolUnsupported("injected final record incompatibility")

    monkeypatch.setattr(ReportRecordSpool, "append", append)
    with pytest.raises(redaction.SpooledSanitizationUnsupported) as caught:
        with ExitStack() as resources:
            _prepare(report, config, resources)
    restored = caught.value.source_report
    assert restored is not report
    assert restored.model_dump() == expected.model_dump()
    assert restored.assets[0].content == report.assets[0].content
    assert restored.findings[1].masked_value == "stale-mask"
    assert dashboard_join_references(restored) == dashboard_join_references(expected)
    assert len(observed_spools) == 2 and all(spool.closed for spool in observed_spools)
    assert report.model_dump() == before


@pytest.mark.parametrize("failure_kind", ["io", "cancel"])
def test_projection_failure_remains_fatal_and_closes_owned_spools(
    monkeypatch, failure_kind, observed_spools,
):
    report = _command_report()
    before = report.model_dump()
    failure = (
        OSError("injected spool write failure") if failure_kind == "io"
        else _PreparationCancelled("injected command cancellation")
    )
    original = ReportRecordSpool.append

    def append(self, kind, record):
        original(self, kind, record)
        raise failure

    monkeypatch.setattr(ReportRecordSpool, "append", append)
    with pytest.raises(type(failure)) as caught:
        with ExitStack() as resources:
            _prepare(report, Config(), resources)
    assert caught.value is failure
    assert observed_spools and all(spool.closed for spool in observed_spools)
    assert report.model_dump() == before


def test_checked_source_read_failure_cannot_publish_completed_command_records(
    tmp_path, monkeypatch, observed_spools,
):
    report = _escaped_report()[2]
    reader = ReportSourceReader(report, ArtifactStore(tmp_path / "sources"))
    calls = []

    def unavailable(self, index):
        assert self is reader
        calls.append(index)
        raise self._unavailable()

    monkeypatch.setattr(ReportSourceReader, "content_for_asset", unavailable)
    with report_source_session():
        assert register_report_sources(report, reader)
        with pytest.raises(SourceUnavailable):
            with ExitStack() as resources:
                with checked_report_sources(report) as accepted:
                    _prepare(report, Config(), resources, source_reader=accepted)
                    try:
                        accepted.content_for_asset(0)
                    except SourceUnavailable:
                        pass  # A swallowed consumer failure must still fail the checked scope.
    assert calls and reader.read_failure_count == len(calls)
    assert reader._cache is None
    assert observed_spools and all(spool.closed for spool in observed_spools)


def test_command_final_replay_rejects_changed_ciphertext(observed_spools):
    with ExitStack() as resources:
        prepared = _prepare(_report(), Config(), resources)
        stream = prepared.report._spool._files["findings"]
        stream.handle.seek(-1, 2)
        last = stream.handle.read(1)
        stream.handle.seek(-1, 2)
        stream.handle.write(bytes((last[0] ^ 1,)))
        with pytest.raises(SpoolIntegrityError):
            list(prepared.report.iter_records("findings"))
    assert all(spool.closed for spool in observed_spools)
