"""Native storage owns one raw snapshot while public sanitization still isolates callers."""

from __future__ import annotations

import gc
import weakref

import pytest

from bundleInspector.core.report_context import provision_dashboard_join_context
from bundleInspector.reporter import prepared_snapshot, redaction
from bundleInspector.storage.models import CompletenessIssue, Finding, Report
from tests.fixtures.legacy_source_authority import legacy_authority
from tests.test_storage.test_report_streaming import _fixture


class _ProjectionAbort(BaseException):
    pass


@pytest.mark.parametrize("kind", ["v1", "v2", "mixed", "interval"])
def test_owned_projection_matches_public_and_restores_original_graph(kind):
    report = _fixture(kind)
    provision_dashboard_join_context(report)
    before = prepared_snapshot._fingerprint(report)
    expected = redaction.sanitize_report_copy(report, recordwise_redaction=True)
    owned = redaction._capture_owned_storage_snapshot(report)
    source = owned.report
    assert source is not report
    assert prepared_snapshot._fingerprint(source) == before is not None

    with prepared_snapshot.capture_storage_sanitization(source) as capture:
        actual = redaction._sanitize_owned_storage_snapshot(owned)

    assert prepared_snapshot._fingerprint(actual) == prepared_snapshot._fingerprint(expected)
    assert actual.dashboard_join_context == expected.dashboard_join_context
    for original, projected in zip(report.findings, actual.findings, strict=True):
        assert projected.source_protection_intervals == original.source_protection_intervals
        assert projected is not original
        assert projected.evidence is not original.evidence
        assert redaction._has_finding_redaction_proof(projected)
    assert prepared_snapshot._fingerprint(source) == before
    assert prepared_snapshot._fingerprint(report) == before
    # Existing non-default detector masks can intentionally disable prepared reuse.
    if capture.prepared is not None:
        assert capture.prepared.source_digest == before


def _restoration_fixture():
    report = _fixture("v2")
    report.source_redaction_authority = legacy_authority("v2")
    assert report.source_redaction_authority is not None
    finding = report.findings[0]
    finding.metadata.update({
        "request_contract": {"invalid": "discarded only in scratch"},
        "extracted_fields": {"token": finding.extracted_value},
        "masked_fields": {"token": "invalid-mask"},
        "untouched": {"nested": ["retained"]},
    })
    report.assets[0].sourcemap_content = b'{"sourcesContent": ["private source"]}'
    report.completeness.issues = [CompletenessIssue(
        code="test.issue", stage="test", message="test completeness",
    )]
    return report


@pytest.mark.parametrize("phase", ["success", "setup", "completeness", "provenance", "projection"])
def test_owned_scratch_restores_references_before_completion_or_baseexception(monkeypatch, phase):
    report = _restoration_fixture()
    caller_before = prepared_snapshot._fingerprint(report)
    owned = redaction._capture_owned_storage_snapshot(report)
    source = owned.report
    before = prepared_snapshot._fingerprint(source)
    finding = source.findings[0]
    metadata = finding.metadata
    evidence = finding.evidence
    snippet = evidence.snippet
    issues = source.completeness.issues
    authority = source.source_redaction_authority
    asset = source.assets[0]
    content, sourcemap = asset.content, asset.sourcemap_content
    completed = []

    def assert_restored():
        assert prepared_snapshot._fingerprint(source) == before
        assert prepared_snapshot._fingerprint(report) == caller_before
        assert finding.metadata is metadata
        assert finding.evidence is evidence
        assert evidence.snippet is snippet
        assert source.completeness.issues is issues
        assert source.source_redaction_authority is authority
        assert asset.content is content
        assert asset.sourcemap_content is sourcemap

    original_complete = prepared_snapshot._complete_sanitization

    def complete(original, sanitized, **options):
        assert original is source
        assert_restored()
        completed.append(sanitized)
        return original_complete(original, sanitized, **options)

    monkeypatch.setattr(prepared_snapshot, "_complete_sanitization", complete)
    error = _ProjectionAbort("injected owned projection failure")
    if phase == "setup":
        original_setattr = Finding.__setattr__
        raised = False

        def fail_after_metadata_assignment(self, name, value):
            nonlocal raised
            original_setattr(self, name, value)
            if self is finding and name == "metadata" and not raised:
                raised = True
                raise error

        monkeypatch.setattr(Finding, "__setattr__", fail_after_metadata_assignment)
    elif phase != "success":
        function = {
            "completeness": "normalize_report_completeness",
            "provenance": "_sanitize_report_secret_evidence_provenance",
            "projection": "_redact_model_data",
        }[phase]
        original_operation = getattr(redaction, function)

        def fail_after_mutations(*args, **kwargs):
            original_operation(*args, **kwargs)
            assert finding.metadata is not metadata
            assert source.source_redaction_authority is None
            if phase == "projection":
                assert not asset.content and asset.sourcemap_content is None
                assert evidence.snippet == snippet
            raise error

        monkeypatch.setattr(redaction, function, fail_after_mutations)

    with prepared_snapshot.capture_storage_sanitization(source) as capture:
        if phase == "success":
            sanitized = redaction._sanitize_owned_storage_snapshot(owned)
            assert completed == [sanitized]
        else:
            with pytest.raises(_ProjectionAbort) as caught:
                redaction._sanitize_owned_storage_snapshot(owned)
            assert caught.value is error
            assert completed == []
            assert capture.prepared is None
    assert_restored()
    with pytest.raises(ValueError, match="consumed"):
        redaction._sanitize_owned_storage_snapshot(owned)


def test_owned_path_takes_one_strict_snapshot_and_no_sanitizer_report_clone(monkeypatch):
    report = _fixture("v2")
    strict_calls = []
    clone_calls = []
    strict = redaction.snapshot_report_for_storage
    clone = redaction._sanitizer_core_model_snapshot

    def observe_strict(source):
        strict_calls.append(source)
        return strict(source)

    def observe_clone(value, trusted_type):
        if trusted_type is Report:
            clone_calls.append(value)
        return clone(value, trusted_type)

    monkeypatch.setattr(redaction, "snapshot_report_for_storage", observe_strict)
    monkeypatch.setattr(redaction, "_sanitizer_core_model_snapshot", observe_clone)
    owned = redaction._capture_owned_storage_snapshot(report)
    assert strict_calls == [report]
    redaction._sanitize_owned_storage_snapshot(owned)
    assert strict_calls == [report]
    assert clone_calls == []
    redaction.sanitize_report_copy(report)
    assert clone_calls == [report]


@pytest.mark.parametrize("kind", ["plain", "unissued", "copied", "subclass"])
def test_only_exact_issued_holder_is_admitted(kind):
    issued = redaction._capture_owned_storage_snapshot(_fixture("v1"))
    if kind == "plain":
        candidate = issued.report
    elif kind == "unissued":
        candidate = redaction._OwnedStorageSnapshot()
    else:
        holder_type = redaction._OwnedStorageSnapshot
        if kind == "subclass":
            class ExtendedHolder(holder_type):
                pass

            holder_type = ExtendedHolder
        candidate = holder_type()
        object.__setattr__(candidate, "_issuer", redaction._OWNED_STORAGE_ISSUER)
        object.__setattr__(candidate, "_report", issued.report)
    with pytest.raises(ValueError):
        redaction._sanitize_owned_storage_snapshot(candidate)
    if type(candidate) is redaction._OwnedStorageSnapshot:
        with pytest.raises(ValueError):
            _ = candidate.report
    # A forged reference cannot spend the real holder's admission.
    redaction._sanitize_owned_storage_snapshot(issued)


def test_holder_is_read_only_consumed_once_and_not_retained():
    owned = redaction._capture_owned_storage_snapshot(_fixture("v1"))
    with pytest.raises(AttributeError):
        owned.report = Report()
    with pytest.raises(AttributeError):
        owned._report = Report()
    redaction._sanitize_owned_storage_snapshot(owned)
    with pytest.raises(ValueError, match="consumed"):
        _ = owned.report
    with pytest.raises(ValueError, match="consumed"):
        redaction._sanitize_owned_storage_snapshot(owned)
    unconsumed = redaction._capture_owned_storage_snapshot(_fixture("v1"))
    identity = id(unconsumed)
    holder_ref, report_ref = weakref.ref(unconsumed), weakref.ref(unconsumed.report)
    del unconsumed
    gc.collect()
    assert holder_ref() is None and report_ref() is None
    assert identity not in redaction._OWNED_STORAGE_SNAPSHOTS


@pytest.mark.parametrize("mutation", ["metadata", "body", "issuer", "report"])
def test_mutated_supported_holder_is_rejected_and_failed_use_is_consumed(mutation):
    owned = redaction._capture_owned_storage_snapshot(_fixture("v2"))
    source = owned.report
    if mutation == "metadata":
        source.findings[0].metadata["new_value"] = "changed"
    elif mutation == "body":
        source.assets[0].content += b"changed"
    elif mutation == "issuer":
        object.__setattr__(owned, "_issuer", object())
    else:
        object.__setattr__(owned, "_report", source.model_copy(deep=True))
    with pytest.raises(ValueError):
        _ = owned.report
    with pytest.raises(ValueError):
        redaction._sanitize_owned_storage_snapshot(owned)
    with pytest.raises(ValueError, match="consumed"):
        redaction._sanitize_owned_storage_snapshot(owned)


def test_hash_unsupported_storage_graph_uses_public_clone_fallback(monkeypatch):
    report = _fixture("v1")
    report.config["supported_storage_set"] = {"ordinary", "values"}
    expected = redaction.sanitize_report_copy(report, recordwise_redaction=True)
    owned = redaction._capture_owned_storage_snapshot(report)
    source = owned.report
    before = source.model_dump()
    assert prepared_snapshot._fingerprint(source) is None
    clone_calls = []
    clone = redaction._sanitizer_core_model_snapshot

    def observe_clone(value, trusted_type):
        if trusted_type is Report:
            clone_calls.append(value)
        return clone(value, trusted_type)

    monkeypatch.setattr(redaction, "_sanitizer_core_model_snapshot", observe_clone)
    actual = redaction._sanitize_owned_storage_snapshot(owned)
    assert clone_calls == [source]
    assert actual.model_dump() == expected.model_dump()
    assert source.model_dump() == before
    assert report.config["supported_storage_set"] == {"ordinary", "values"}
    with pytest.raises(ValueError, match="consumed"):
        redaction._sanitize_owned_storage_snapshot(owned)
