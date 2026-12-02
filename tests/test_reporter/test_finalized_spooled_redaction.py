"""Final spool handoff releases its raw graph without changing redaction semantics."""

from __future__ import annotations

import gc
import weakref

import pytest

from bundleInspector.core.report_context import (
    dashboard_join_references,
    provision_dashboard_join_context,
)
from bundleInspector.reporter import prepared_snapshot, redaction
from bundleInspector.storage.finding_store import FindingStore
from bundleInspector.storage.models import (
    Category,
    DashboardFindingJoinContext,
    FindingSourceProtectionInterval,
    JSAsset,
)
from bundleInspector.storage.report_record_spool import (
    ReportRecordSpool,
    SpoolIntegrityError,
    SpoolUnsupported,
)
from tests.test_reporter.test_spooled_redaction import (
    _assert_same_report,
    _materialize,
    _restoration_report,
)
from tests.test_storage.test_report_streaming import _fixture

_KINDS = ("assets", "findings", "correlations", "clusters")


@pytest.fixture
def spools(tmp_path):
    created = []

    def create(**options):
        spool = ReportRecordSpool(
            tmp_path, **{"max_bytes": 64 * 1024 * 1024, **options},
        )
        created.append(spool)
        return spool

    yield create
    for spool in reversed(created):
        spool.close()


def _project(report, spools):
    owned = redaction._capture_owned_storage_snapshot(report)
    return owned, redaction._sanitize_owned_storage_spool(owned, spools())


def _assert_consumed(owned, projected):
    assert owned._report is None
    assert projected._source_report is None
    assert projected._replacements == ()
    assert projected._empty_mask_states == b""
    assert projected._join_context is None
    assert projected._completed is False
    with pytest.raises(redaction._UnsafeModelProjection, match="consumed"):
        _ = owned.report
    with pytest.raises(redaction._UnsafeModelProjection):
        projected.validate_completed()
    with pytest.raises(redaction._UnsafeModelProjection):
        list(projected.iter_records("findings"))


@pytest.mark.parametrize("kind", ["empty", "plain", "mixed"])
def test_finalized_records_match_legacy_bytes_and_release_retained_raw_holders(
    tmp_path, kind, spools,
):
    report = _fixture(kind)
    provision_dashboard_join_context(report)
    expected = redaction._sanitize_owned_storage_snapshot(
        redaction._capture_owned_storage_snapshot(report),
    )
    owned = redaction._capture_owned_storage_snapshot(report)
    source = owned.report
    references = [weakref.ref(source)] + [
        weakref.ref(record) for name in _KINDS for record in getattr(source, name)
    ]
    projected = redaction._sanitize_owned_storage_spool(owned, spools())
    final_spool = spools()

    final = redaction._finalize_spooled_report(projected, final_spool)

    assert type(final) is redaction._FinalizedSpooledReport
    assert final._spool is final_spool
    final.validate_completed()
    _assert_consumed(owned, projected)
    del source
    gc.collect()
    assert all(reference() is None for reference in references)
    actual = _materialize(final)
    _assert_same_report(actual, expected)
    encoder = FindingStore(tmp_path / "wire")
    assert encoder._encode_report_payload(actual) == encoder._encode_report_payload(expected)
    with pytest.raises(TypeError):
        final._counts["findings"] = 0
    if actual.findings:
        first = next(final.iter_records("findings"))
        first.metadata["consumer_mutation"] = ["changed"]
        first.evidence.snippet = "changed"
        second = next(final.iter_records("findings"))
        assert first is not second and first.evidence is not second.evidence
        assert "consumer_mutation" not in second.metadata
        assert second.evidence.snippet == actual.findings[0].evidence.snippet
        assert redaction._has_finding_redaction_proof(second)
    retry = spools()
    with pytest.raises(redaction._UnsafeModelProjection):
        redaction._finalize_spooled_report(projected, retry)
    assert retry.size_bytes == 0


@pytest.mark.parametrize("duplicate_reference", [False, True])
def test_finalization_preserves_ordinal_intervals_and_global_join_gate(
    duplicate_reference, spools,
):
    report = _fixture("plain")
    report.findings = report.findings[:2]
    for ordinal, finding in enumerate(report.findings):
        finding.id = "duplicate-id"
        finding.source_protection_intervals = (FindingSourceProtectionInterval(
            file_hash=finding.evidence.file_hash,
            codepoint_start=ordinal * 3, codepoint_end=ordinal * 3 + 1,
        ),)
    provision_dashboard_join_context(report)
    assert dashboard_join_references(report) is not None
    if duplicate_reference:
        first = report.findings[0].dashboard_join_context
        report.findings[1].dashboard_join_context = DashboardFindingJoinContext(
            analysis_context_id=first.analysis_context_id,
            finding_ref=first.finding_ref, finding_id=report.findings[1].id,
        )
    expected = redaction.sanitize_report_copy(report)
    _owned, projected = _project(report, spools)

    actual = _materialize(redaction._finalize_spooled_report(projected, spools()))

    _assert_same_report(actual, expected)
    assert [finding.source_protection_intervals[0].codepoint_start
            for finding in actual.findings] == [0, 3]
    assert (actual.dashboard_join_context is None) is duplicate_reference
    assert all((finding.dashboard_join_context is None) is duplicate_reference
               for finding in actual.findings)


def test_finalization_keeps_empty_mask_state_from_normalized_scratch(spools):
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
    expected = redaction.sanitize_report_copy(report)
    _owned, projected = _project(report, spools)
    assert redaction._finding_has_empty_mask_state(projected._source_report.findings[0])

    actual = _materialize(redaction._finalize_spooled_report(projected, spools()))

    _assert_same_report(actual, expected)
    assert actual.findings[0].extracted_value == ""


@pytest.mark.parametrize("invalid", ["foreign", "subclass", "same", "occupied", "sealed"])
def test_final_destination_is_exact_distinct_empty_and_unsealed(
    monkeypatch, invalid, spools,
):
    _owned, projected = _project(_fixture("plain"), spools)
    source = projected._source_report
    before = prepared_snapshot._fingerprint(source)

    class ForeignSpool:
        def count(self, _kind):
            pytest.fail("a foreign destination callback must not run")

    class ExtendedSpool(ReportRecordSpool):
        pass

    if invalid == "foreign":
        destination = ForeignSpool()
    elif invalid == "subclass":
        destination = object.__new__(ExtendedSpool)
    elif invalid == "same":
        destination = projected._spool
    else:
        destination = spools()
        if invalid == "occupied":
            destination.append("assets", JSAsset(url="https://example.test/occupied.js"))
        else:
            destination.seal()

    def forbidden_replay(*_args, **_options):
        pytest.fail("invalid final destinations must fail before source replay")

    monkeypatch.setattr(redaction._SpooledSanitizedReport, "iter_records", forbidden_replay)
    with pytest.raises(redaction._UnsafeModelProjection):
        redaction._finalize_spooled_report(projected, destination)
    projected.validate_completed()
    assert projected._source_report is source
    assert prepared_snapshot._fingerprint(source) == before


@pytest.mark.parametrize("failure_kind", ["quota", "unsupported", "integrity", "io"])
def test_finalization_failure_preserves_raw_fallback_and_keeps_fatal_errors_fatal(
    monkeypatch, failure_kind, spools,
):
    report = _restoration_report()
    _owned, projected = _project(report, spools)
    source = projected._source_report
    before = prepared_snapshot._fingerprint(source)
    destination = spools(max_bytes=0) if failure_kind == "quota" else spools()
    errors = {
        "unsupported": SpoolUnsupported("unsupported final record"),
        "integrity": SpoolIntegrityError("final spool integrity failure"),
        "io": OSError("final spool write failure"),
    }
    if failure_kind != "quota":
        original = ReportRecordSpool.append

        def append(self, kind, record):
            original(self, kind, record)
            if self is destination:
                raise errors[failure_kind]

        monkeypatch.setattr(ReportRecordSpool, "append", append)
    expected_error = (
        redaction.SpooledSanitizationUnsupported
        if failure_kind in ("quota", "unsupported") else type(errors[failure_kind])
    )

    with pytest.raises(expected_error) as caught:
        redaction._finalize_spooled_report(projected, destination)

    if failure_kind in ("quota", "unsupported"):
        assert caught.value.source_report is source
    else:
        assert caught.value is errors[failure_kind]
    assert projected._source_report is source
    projected.validate_completed()
    assert prepared_snapshot._fingerprint(source) == before
    _assert_same_report(_materialize(projected), redaction.sanitize_report_copy(report))


@pytest.mark.parametrize("damage", ["type", "missing", "count", "ciphertext"])
def test_final_replay_rechecks_type_count_and_authenticated_frames(monkeypatch, damage, spools):
    _owned, projected = _project(_fixture("plain"), spools)
    final_spool = spools()
    final = redaction._finalize_spooled_report(projected, final_spool)
    if damage == "ciphertext":
        stream = final_spool._files["findings"]
        stream.handle.seek(-1, 2)
        last = stream.handle.read(1)
        stream.handle.seek(-1, 2)
        stream.handle.write(bytes((last[0] ^ 1,)))
        expected_error = SpoolIntegrityError
    elif damage == "count":
        original_count = ReportRecordSpool.count

        def count(self, kind):
            value = original_count(self, kind)
            return value + 1 if self is final_spool and kind == "findings" else value

        monkeypatch.setattr(ReportRecordSpool, "count", count)
        expected_error = redaction._UnsafeModelProjection
    else:
        original_iter = ReportRecordSpool.iter_records

        def records(self, kind):
            for ordinal, record in enumerate(original_iter(self, kind)):
                if self is final_spool and kind == "findings" and ordinal == 0:
                    if damage == "missing":
                        continue
                    yield JSAsset(url="https://example.test/wrong-type.js")
                else:
                    yield record

        monkeypatch.setattr(ReportRecordSpool, "iter_records", records)
        expected_error = redaction._UnsafeModelProjection

    with pytest.raises(expected_error):
        list(final.iter_records("findings"))


@pytest.mark.parametrize("spooled", [False, True])
@pytest.mark.parametrize("failed", [False, True])
def test_native_sanitizers_tombstone_consumed_owned_handles(monkeypatch, spooled, failed, spools):
    owned = redaction._capture_owned_storage_snapshot(_fixture("plain"))
    source = owned.report
    references = [weakref.ref(source), weakref.ref(source.findings[0])]
    before = prepared_snapshot._fingerprint(source)
    if failed:
        def fail(*_args, **_options):
            raise RuntimeError("injected native projection failure")

        monkeypatch.setattr(redaction, "_project_report_snapshot", fail)

    def consume():
        if spooled:
            return redaction._sanitize_owned_storage_spool(owned, spools())
        return redaction._sanitize_owned_storage_snapshot(owned)

    if failed:
        with pytest.raises(RuntimeError, match="injected native projection failure"):
            consume()
    else:
        result = consume()
        if spooled:
            final = redaction._finalize_spooled_report(result, spools())
            final.validate_completed()
    assert owned._report is None
    assert prepared_snapshot._fingerprint(source) == before
    with pytest.raises(redaction._UnsafeModelProjection, match="consumed"):
        _ = owned.report
    del source
    gc.collect()
    assert all(reference() is None for reference in references)
