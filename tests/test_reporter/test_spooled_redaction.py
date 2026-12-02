"""Native spool projection preserves redaction semantics without a result Report."""

from __future__ import annotations

from copy import deepcopy

import pytest
from pydantic import ValidationError

from bundleInspector.core.report_context import (
    dashboard_join_references,
    provision_dashboard_join_context,
)
from bundleInspector.reporter import prepared_snapshot, redaction
from bundleInspector.storage.models import (
    Category,
    Cluster,
    CompletenessIssue,
    DashboardFindingJoinContext,
    FindingSourceProtectionInterval,
    JSAsset,
    Report,
)
from bundleInspector.storage.report_record_spool import ReportRecordSpool, SpoolUnsupported
from tests.fixtures.legacy_source_authority import legacy_authority
from tests.test_storage.test_report_streaming import _fixture

_KINDS = ("assets", "findings", "correlations", "clusters")


@pytest.fixture
def spool_factory(tmp_path):
    spools = []

    def create(spool_type=ReportRecordSpool):
        spool = spool_type(tmp_path, max_bytes=64 * 1024 * 1024)
        spools.append(spool)
        return spool

    yield create
    for spool in reversed(spools):
        spool.close()


class _ProjectionAbort(BaseException):
    pass


def _materialize(holder):
    """Only tests reconstruct the four result arrays."""
    assert type(holder.header) is Report
    result = holder.header.model_copy(deep=True)
    for kind in _KINDS:
        assert getattr(holder.header, kind) == []
        records = list(holder.iter_records(kind))
        assert len(records) == holder.count(kind)
        setattr(result, kind, records)
    return result


def _assert_same_report(actual, expected):
    assert actual.model_dump_json() == expected.model_dump_json()
    assert actual.dashboard_join_context == expected.dashboard_join_context
    assert actual.source_redaction_authority is None
    for projected, reference in zip(actual.findings, expected.findings, strict=True):
        assert projected.source_protection_intervals == reference.source_protection_intervals
        assert projected.dashboard_join_context == reference.dashboard_join_context
        assert redaction._has_finding_redaction_proof(projected)


@pytest.mark.parametrize("kind", ["empty", "plain", "v1", "v2", "mixed", "interval"])
def test_spooled_projection_matches_legacy_with_fresh_finished_records(kind, spool_factory):
    report = _fixture(kind)
    provision_dashboard_join_context(report)
    expected = redaction._sanitize_owned_storage_snapshot(
        redaction._capture_owned_storage_snapshot(report),
    )
    owned = redaction._capture_owned_storage_snapshot(report)
    source = owned.report
    before = prepared_snapshot._fingerprint(source)
    spool = spool_factory()

    holder = redaction._sanitize_owned_storage_spool(owned, spool)

    holder.validate_completed()
    actual = _materialize(holder)
    _assert_same_report(actual, expected)
    assert prepared_snapshot._fingerprint(source) == before
    if actual.findings:
        first = next(holder.iter_records("findings"))
        first.metadata["test_mutation"] = ["changed"]
        first.evidence.snippet = "changed"
        second = next(holder.iter_records("findings"))
        assert first is not second and first.evidence is not second.evidence
        assert "test_mutation" not in second.metadata
        assert second.evidence.snippet == actual.findings[0].evidence.snippet
        assert redaction._has_finding_redaction_proof(second)
    with pytest.raises(ValueError, match="consumed"):
        redaction._sanitize_owned_storage_spool(owned, spool_factory())


@pytest.mark.parametrize("duplicate_reference", [False, True])
def test_duplicate_ids_keep_ordinal_intervals_and_global_join_gate(
    duplicate_reference, spool_factory,
):
    report = _fixture("plain")
    report.findings = report.findings[:2]
    for ordinal, finding in enumerate(report.findings):
        finding.id = "same-finding-id"
        finding.source_protection_intervals = (FindingSourceProtectionInterval(
            file_hash=finding.evidence.file_hash,
            codepoint_start=ordinal * 3,
            codepoint_end=ordinal * 3 + 1,
        ),)
    provision_dashboard_join_context(report)
    assert dashboard_join_references(report) is not None
    if duplicate_reference:
        first = report.findings[0].dashboard_join_context
        assert first is not None
        report.findings[1].dashboard_join_context = DashboardFindingJoinContext(
            analysis_context_id=first.analysis_context_id,
            finding_ref=first.finding_ref,
            finding_id=report.findings[1].id,
        )
        assert dashboard_join_references(report) is None
    expected = redaction._sanitize_owned_storage_snapshot(
        redaction._capture_owned_storage_snapshot(report),
    )

    holder = redaction._sanitize_owned_storage_spool(
        redaction._capture_owned_storage_snapshot(report), spool_factory(),
    )
    actual = _materialize(holder)

    _assert_same_report(actual, expected)
    assert [finding.source_protection_intervals[0].codepoint_start
            for finding in actual.findings] == [0, 3]
    assert (actual.dashboard_join_context is None) is duplicate_reference
    assert all((finding.dashboard_join_context is None) is duplicate_reference
               for finding in actual.findings)


def test_later_traversal_failure_precedes_earlier_invalid_child(monkeypatch, spool_factory):
    report = _fixture("plain")
    report.assets[0].parser_used = "INVALID TOOL NAME"
    owned = redaction._capture_owned_storage_snapshot(report)
    source = owned.report
    before = prepared_snapshot._fingerprint(source)
    original_project = redaction._redact_model_fields
    original_array = redaction._redact_report_record_array
    invalid_arrays = []
    failure = redaction._UnsafeModelProjection("later trusted traversal failure")

    def array(values, *args, **options):
        result = original_array(values, *args, **options)
        if options["child_type"] is JSAsset:
            assert options["_record_sink"].invalid_record
            invalid_arrays.append(True)
        return result

    def project(value, *args, **options):
        if options["trusted_type"] is Cluster:
            assert invalid_arrays, "the earlier invalid asset must not abort traversal"
            raise failure
        return original_project(value, *args, **options)

    monkeypatch.setattr(redaction, "_redact_report_record_array", array)
    monkeypatch.setattr(redaction, "_redact_model_fields", project)
    with pytest.raises(redaction._UnsafeModelProjection) as caught:
        redaction._sanitize_owned_storage_spool(owned, spool_factory())
    assert caught.value is failure
    assert prepared_snapshot._fingerprint(source) == before


def test_invalid_header_and_child_replay_complete_report_validation_paths(spool_factory):
    report = _fixture("plain")
    report.duration_seconds = "invalid-duration"
    report.assets[0].parser_used = "INVALID TOOL NAME"
    outcomes = []
    for spooled in (False, True):
        owned = redaction._capture_owned_storage_snapshot(report)
        source = owned.report
        before = prepared_snapshot._fingerprint(source)
        with pytest.raises(ValidationError) as caught:
            if spooled:
                redaction._sanitize_owned_storage_spool(owned, spool_factory())
            else:
                redaction._sanitize_owned_storage_snapshot(owned)
        outcomes.append((caught.value.title, [
            (item["loc"], item["type"], item["msg"])
            for item in caught.value.errors()
        ]))
        assert prepared_snapshot._fingerprint(source) == before
    assert outcomes[0] == outcomes[1]
    assert [item[0] for item in outcomes[1][1]] == [
        ("duration_seconds",), ("assets", 0, "parser_used"),
    ]


def _restoration_report():
    report = _fixture("v2")
    report.source_redaction_authority = legacy_authority("v2")
    assert report.source_redaction_authority is not None
    finding = report.findings[0]
    finding.metadata.update({
        "request_contract": {"invalid": "scratch-only removal"},
        "extracted_fields": {"token": finding.extracted_value},
        "masked_fields": {"token": "invalid-mask"},
        "untouched": {"nested": ["retained"]},
    })
    report.assets[0].sourcemap_content = b'{"sourcesContent":["private source"]}'
    report.completeness.issues = [CompletenessIssue(
        code="test.issue", stage="test", message="test completeness",
    )]
    return report


@pytest.mark.parametrize("phase", ["success", "append", "provenance"])
def test_source_references_restore_on_success_and_baseexception(monkeypatch, phase, spool_factory):
    report = _restoration_report()
    caller_before = prepared_snapshot._fingerprint(report)
    owned = redaction._capture_owned_storage_snapshot(report)
    source = owned.report
    before = prepared_snapshot._fingerprint(source)
    finding = source.findings[0]
    metadata, evidence = finding.metadata, finding.evidence
    snippet = evidence.snippet
    issues, authority = source.completeness.issues, source.source_redaction_authority
    asset = source.assets[0]
    content, sourcemap = asset.content, asset.sourcemap_content
    failure = _ProjectionAbort("injected spool projection failure")
    spool = spool_factory()
    if phase == "append":
        original_append = ReportRecordSpool.append

        def append(self, kind, record):
            original_append(self, kind, record)
            raise failure

        monkeypatch.setattr(ReportRecordSpool, "append", append)
    elif phase == "provenance":
        original_provenance = redaction._sanitize_report_secret_evidence_provenance

        def provenance(*args, **options):
            original_provenance(*args, **options)
            assert finding.metadata is not metadata
            assert evidence.snippet == snippet
            raise failure

        monkeypatch.setattr(redaction, "_sanitize_report_secret_evidence_provenance", provenance)

    if phase == "success":
        redaction._sanitize_owned_storage_spool(owned, spool)
    else:
        with pytest.raises(_ProjectionAbort) as caught:
            redaction._sanitize_owned_storage_spool(owned, spool)
        assert caught.value is failure
    assert prepared_snapshot._fingerprint(source) == before
    assert prepared_snapshot._fingerprint(report) == caller_before
    assert finding.metadata is metadata and finding.evidence is evidence
    assert evidence.snippet is snippet
    assert source.completeness.issues is issues
    assert source.source_redaction_authority is authority
    assert asset.content is content and asset.sourcemap_content is sourcemap


@pytest.mark.parametrize("unsupported", ["fingerprint", "codec"])
def test_unsupported_spool_returns_restored_raw_snapshot_without_public_capture(
    monkeypatch, unsupported, spool_factory,
):
    report = _restoration_report()
    if unsupported == "fingerprint":
        report.config["storage_set"] = {"ordinary", "values"}
    owned = redaction._capture_owned_storage_snapshot(report)
    source = owned.report
    before = deepcopy(source.__dict__)
    spool = spool_factory()
    if unsupported == "codec":
        original_append = ReportRecordSpool.append

        def append(self, kind, record):
            original_append(self, kind, record)
            raise SpoolUnsupported("injected unsupported record")

        monkeypatch.setattr(ReportRecordSpool, "append", append)

    def forbidden_capture(*args, **options):
        pytest.fail("private spool fallback must not register public sanitized capture")

    monkeypatch.setattr(prepared_snapshot, "_complete_sanitization", forbidden_capture)
    with prepared_snapshot.capture_storage_sanitization(source) as capture:
        with pytest.raises(redaction.SpooledSanitizationUnsupported) as caught:
            redaction._sanitize_owned_storage_spool(owned, spool)
    assert caught.value.source_report is source
    assert source.__dict__ == before
    assert capture.prepared is None
    with pytest.raises(ValueError, match="consumed"):
        _ = owned.report


def test_successful_spool_does_not_register_public_sanitized_capture(monkeypatch, spool_factory):
    owned = redaction._capture_owned_storage_snapshot(_fixture("v2"))
    source = owned.report

    def forbidden_capture(*args, **options):
        pytest.fail("private spool success must not register public sanitized capture")

    monkeypatch.setattr(prepared_snapshot, "_complete_sanitization", forbidden_capture)
    with prepared_snapshot.capture_storage_sanitization(source) as capture:
        holder = redaction._sanitize_owned_storage_spool(owned, spool_factory())
    assert holder.count("findings") == len(source.findings)
    assert capture.prepared is None


@pytest.mark.parametrize("model_type", [Report, JSAsset])
def test_modified_model_validator_falls_back_before_projection(
    monkeypatch, model_type, spool_factory,
):
    owned = redaction._capture_owned_storage_snapshot(_fixture("plain"))
    source = owned.report
    before = prepared_snapshot._fingerprint(source)
    spool = spool_factory()

    def replaced_validator(cls, *args, **options):
        pytest.fail("native spool must not invoke a replacement model validator")

    def forbidden_projection(*args, **options):
        pytest.fail("modified model hooks must select fallback before projection")

    monkeypatch.setattr(model_type, "model_validate", classmethod(replaced_validator))
    monkeypatch.setattr(redaction, "_project_report_snapshot", forbidden_projection)
    with pytest.raises(redaction.SpooledSanitizationUnsupported) as caught:
        redaction._sanitize_owned_storage_spool(owned, spool)
    assert caught.value.source_report is source
    assert prepared_snapshot._fingerprint(source) == before
    assert all(spool.count(kind) == 0 for kind in _KINDS)


def test_empty_mask_state_is_captured_after_metadata_normalization_before_restore(spool_factory):
    report = _fixture("plain")
    report.findings = report.findings[:1]
    finding = report.findings[0]
    finding.category = Category.SECRET
    finding.extracted_value = finding.masked_value = ""
    finding.metadata = {
        "extracted_fields": {"token": "ordinary-raw"},
        "masked_fields": {"token": "bad-mask"},
    }
    redaction._mark_finding_redaction_proof(finding)
    assert redaction._finding_has_empty_mask_state(finding)
    expected = redaction._sanitize_owned_storage_snapshot(
        redaction._capture_owned_storage_snapshot(report),
    )
    assert expected.findings[0].extracted_value == ""
    owned = redaction._capture_owned_storage_snapshot(report)
    source = owned.report
    before = prepared_snapshot._fingerprint(source)
    assert before is not None

    holder = redaction._sanitize_owned_storage_spool(owned, spool_factory())

    assert prepared_snapshot._fingerprint(source) == before
    assert redaction._finding_has_empty_mask_state(source.findings[0])
    _assert_same_report(_materialize(holder), expected)
    assert next(holder.iter_records("findings")).extracted_value == ""


@pytest.mark.parametrize("invalid_child", [False, True])
def test_malformed_interval_handoff_is_validated_after_report_errors(invalid_child, spool_factory):
    report = _fixture("plain")
    finding = report.findings[0]
    finding.source_protection_intervals = [FindingSourceProtectionInterval(
        file_hash=finding.evidence.file_hash, codepoint_start=0, codepoint_end=1,
    )]
    if invalid_child:
        report.assets[0].parser_used = "INVALID TOOL NAME"
    outcomes = []
    for spooled in (False, True):
        owned = redaction._capture_owned_storage_snapshot(report)
        source = owned.report
        before = prepared_snapshot._fingerprint(source)
        assert before is not None
        assert type(source.findings[0].source_protection_intervals) is list
        expected_type = ValidationError if invalid_child else redaction._UnsafeModelProjection
        with pytest.raises(expected_type) as caught:
            if spooled:
                redaction._sanitize_owned_storage_spool(owned, spool_factory())
            else:
                redaction._sanitize_owned_storage_snapshot(owned)
        if invalid_child:
            outcomes.append([
                (item["loc"], item["type"], item["msg"])
                for item in caught.value.errors()
            ])
        else:
            outcomes.append(str(caught.value))
        assert prepared_snapshot._fingerprint(source) == before
    assert outcomes[0] == outcomes[1]
    if invalid_child:
        assert [item[0] for item in outcomes[1]] == [("assets", 0, "parser_used")]
    else:
        assert "finding source-protection handoff is not exact" in outcomes[1]


@pytest.mark.parametrize("kind", ["fake", "subclass"])
def test_only_exact_native_spool_is_admitted_before_scratch(monkeypatch, kind):
    owned = redaction._capture_owned_storage_snapshot(_fixture("plain"))
    source = owned.report
    before = prepared_snapshot._fingerprint(source)

    class ExternalSpool:
        def count(self, record_kind):
            pytest.fail("external spool callbacks must not run")

    class ExtendedSpool(ReportRecordSpool):
        pass

    spool = ExternalSpool() if kind == "fake" else object.__new__(ExtendedSpool)

    def forbidden_scratch(*args, **options):
        pytest.fail("external spool must be rejected before scratch mutation")

    monkeypatch.setattr(redaction, "_owned_storage_scratch", forbidden_scratch)
    with pytest.raises(redaction._UnsafeModelProjection):
        redaction._sanitize_owned_storage_spool(owned, spool)
    assert owned.report is source
    assert prepared_snapshot._fingerprint(source) == before
