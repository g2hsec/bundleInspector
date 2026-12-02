"""Committed authority replay retains compact facts, not decoded report arrays."""

from __future__ import annotations

import asyncio
import json
import weakref

import pytest

from bundleInspector.reporter import redaction
from bundleInspector.storage import source_redaction_authority as authority
from bundleInspector.storage.models import AssetProvenance, Finding, JSAsset
from bundleInspector.storage.report_record_spool import ReportRecordSpool, SpoolIntegrityError
from tests.test_storage.test_report_streaming import _fixture

_KEY = b"k" * 32


def _expanded_report(kind):
    report = _fixture(kind)
    asset, finding = report.assets[0], report.findings[0]
    report.assets = []
    report.findings = []
    for ordinal in range(6):
        item = asset.model_copy(deep=True)
        item.id = f"asset-{ordinal}"
        item.url = f"https://example.test/source-{ordinal}.js"
        item.provenance = [AssetProvenance(
            url=item.url, initiator="entry", load_context="page-한글",
        )]
        item.provenance.append(item.provenance[0].model_copy(deep=True))
        subject = finding.model_copy(deep=True)
        subject.id = f"secret-{ordinal}"
        subject.evidence.file_url = item.url
        subject.evidence.snippet = "ordinary source context " * 128
        subject.metadata["unrelated_nested_detail"] = {"text": "ordinary detail " * 128}
        report.assets.append(item)
        report.findings.append(subject)
    report.assets.reverse()
    report.findings[:] = report.findings[3:] + report.findings[:3]
    if kind == "v1":
        # V1 admits duplicate subject rows; sorting must not silently dedupe.
        report.findings.append(report.findings[0].model_copy(deep=True))
    report.compute_summary()
    return report


def _canonical(value):
    return json.dumps(
        value, ensure_ascii=True, allow_nan=False, sort_keys=True, separators=(",", ":"),
    ).encode("ascii")


def _expected_material(report, kind):
    """Independent wire construction: do not call shared production encoders."""
    subjects = []
    for finding in report.findings:
        evidence, metadata = finding.evidence, finding.metadata
        row = {
            "finding_id": finding.id, "rule_id": finding.rule_id, "value_type": finding.value_type,
            "file_url": evidence.file_url, "file_hash": evidence.file_hash,
            "line": evidence.line, "column": evidence.column,
            "end_line": evidence.end_line, "end_column": evidence.end_column,
            "original_file_url": evidence.original_file_url,
            "original_line": evidence.original_line, "original_column": evidence.original_column,
            "resolved_match_start_present": "resolved_match_start" in metadata,
            "resolved_match_start": metadata.get("resolved_match_start"),
            "resolved_match_end_present": "resolved_match_end" in metadata,
            "resolved_match_end": metadata.get("resolved_match_end"),
        }
        for name in ("virtual_source", "static_composed", "source_assignment_match"):
            assert name not in metadata or type(metadata[name]) is bool
            row[name] = {"present": name in metadata, "value": metadata.get(name)}
        if kind == "v1":
            assert metadata["static_composed"] is False
            row["proof_mode"] = "literal"
        else:
            row["decoded_source_provenance"] = {
                **metadata["decoded_source_provenance"], "present": True,
                "source_start": metadata.get("source_start"), "source_end": metadata.get("source_end"),
            }
        subjects.append(row)
    subject_envelope = {
        "report_id": report.id, "job_id": report.job_id,
        "subjects": sorted(subjects, key=_canonical),
    }
    if kind == "v2":
        subject_envelope["version"] = 2
    assets = [{
        "asset_id": asset.id, "url": asset.url, "content_hash": asset.content_hash,
        "normalized_hash": asset.normalized_hash or asset.content_hash,
        "content_size": asset.size, "source": asset.source.value,
        "provenance": [{
            "url": item.url, "initiator": item.initiator,
            "load_context": item.load_context, "method": item.method.value,
        } for item in asset.provenance],
    } for asset in report.assets]
    return _canonical(subject_envelope), _canonical({
        "report_id": report.id, "job_id": report.job_id,
        "assets": sorted(assets, key=_canonical),
    })


class _TrackedRecords:
    """Stay test-owned after failure, so refcount cleanup cannot fake close()."""

    def __init__(self, owner, records, kind, expected):
        self.owner = owner
        self.records = records
        self.kind = kind
        self.expected = expected
        self.seen = 0
        self.closed = False

    def __iter__(self):
        return self

    def __next__(self):
        if self.owner.terminal is not None:
            self.owner.terminal(self.kind, self.seen, self.expected)
        record = next(self.records)
        if self.owner.transform is not None:
            self.owner.transform(self.kind, self.seen, record)
        self.seen += 1
        if self.kind == "assets":
            assert type(record) is JSAsset
            self.owner.references["assets"].append(weakref.ref(record))
        elif self.kind == "findings":
            assert type(record) is Finding
            self.owner.references["findings"].append(weakref.ref(record))
            self.owner.references["evidence"].append(weakref.ref(record.evidence))
        if self.owner.check_retention:
            # One previous consumer loop value and the newly decoded value may
            # coexist. A list of six decoded models exceeds this allowance.
            for references in self.owner.references.values():
                assert sum(reference() is not None for reference in references) <= 2
        return record

    def close(self):
        self.closed = True
        self.records.close()


class _ReplayObserver:
    def __init__(self, monkeypatch, *, check_retention=False, transform=None, terminal=None):
        self.check_retention = check_retention
        self.transform = transform
        self.terminal = terminal
        self.references = {kind: [] for kind in ("assets", "findings", "evidence")}
        self.iterators = []
        admitted = set()
        sanitize = redaction._sanitize_owned_storage_spool
        iterate = redaction._SpooledSanitizedReport.iter_records

        def after_sanitization(*args, **kwargs):
            projected = sanitize(*args, **kwargs)
            # Observe only authority replay after the sanitizer's own complete
            # validation passes. The source snapshot is a different graph.
            admitted.add(id(projected))
            return projected

        def records(projected, kind):
            iterator = iterate(projected, kind)
            if id(projected) not in admitted:
                return iterator
            tracked = _TrackedRecords(self, iterator, kind, projected.count(kind))
            self.iterators.append(tracked)
            return tracked

        monkeypatch.setattr(redaction, "_sanitize_owned_storage_spool", after_sanitization)
        monkeypatch.setattr(redaction._SpooledSanitizedReport, "iter_records", records)

    def assert_drained(self, report):
        assert [(iterator.kind, iterator.seen) for iterator in self.iterators] == [
            ("assets", len(report.assets)), ("findings", len(report.findings)),
        ]
        assert all(iterator.closed for iterator in self.iterators)


def _spooled_preparation(report, directory):
    with ReportRecordSpool(directory, max_bytes=2 * 1024 * 1024) as spool:
        projected, prepared = authority._prepare_spooled_storage_authority(
            redaction._capture_owned_storage_snapshot(report), spool,
        )
        assert all(not getattr(projected.header, kind) for kind in (
            "assets", "findings", "correlations", "clusters",
        ))
        return prepared




@pytest.mark.parametrize("budget", ["subject_scalars", "provenance_bytes"])
def test_compact_admission_applies_cumulative_native_budgets_and_drains(
    tmp_path, monkeypatch, budget,
):
    report = _expanded_report("v1")
    sanitized, expected = authority.prepare_sanitized_source_redaction_authority(report)
    assert expected is None
    observer = _ReplayObserver(monkeypatch)
    with ReportRecordSpool(tmp_path, max_bytes=2 * 1024 * 1024) as spool:
        projected = redaction._sanitize_owned_storage_spool(
            redaction._capture_owned_storage_snapshot(report), spool,
        )
        if budget == "subject_scalars":
            header = len(report.id) + len(report.job_id)
            rows = [sum(len(value) for value in (
                finding.id, finding.rule_id, finding.value_type, finding.evidence.file_url,
                finding.evidence.file_hash, finding.evidence.original_file_url or "",
            )) for finding in sanitized.findings]
            limit = header + max(rows) + 1
            assert all(header + row < limit for row in rows) and header + sum(rows) > limit
            monkeypatch.setattr(authority, "_MAX_SOURCE_AUTHORITY_SUBJECT_SCALARS", limit)
        else:
            header = len(report.id.encode()) + len(report.job_id.encode())
            rows = [sum(len(value.encode()) for value in (
                asset.id, asset.url, asset.source.value,
                *(value for item in asset.provenance for value in (
                    item.url, item.initiator, item.load_context, item.method.value,
                )),
            )) for asset in sanitized.assets]
            limit = header + max(rows) + 1
            assert all(header + row < limit for row in rows) and header + sum(rows) > limit
            monkeypatch.setattr(authority, "_MAX_SOURCE_AUTHORITY_PROVENANCE_BYTES", limit)
        assert authority._authority_admission(sanitized) is None
        assert authority._committed_spooled_authority_inputs(projected, use_v2=False) is None
        observer.assert_drained(report)
    assert not list(tmp_path.iterdir())




def test_compact_v2_rejects_duplicate_evidence_asset_binding(tmp_path, monkeypatch):
    report = _expanded_report("v2")
    sanitized, expected = authority.prepare_sanitized_source_redaction_authority(report)
    assert expected is None

    def duplicate(kind, ordinal, record):
        if kind == "assets" and ordinal == 1:
            record.url = report.assets[0].url

    duplicate("assets", 1, sanitized.assets[1])
    assert authority._v2_authority_admission(sanitized) is None
    observer = _ReplayObserver(monkeypatch, transform=duplicate)
    with ReportRecordSpool(tmp_path, max_bytes=2 * 1024 * 1024) as spool:
        projected = redaction._sanitize_owned_storage_spool(
            redaction._capture_owned_storage_snapshot(report), spool,
        )
        assert authority._committed_spooled_authority_inputs(projected, use_v2=True) is None
        observer.assert_drained(report)
    assert not list(tmp_path.iterdir())


@pytest.mark.parametrize("failure_kind", ["integrity", "count", "cancel"])
def test_ineligible_first_record_cannot_hide_late_replay_failure_or_leak_iterator(
    tmp_path, monkeypatch, failure_kind,
):
    report = _expanded_report("v1")
    failure = (
        asyncio.CancelledError("late authority replay cancellation") if failure_kind == "cancel"
        else SpoolIntegrityError("late authority replay integrity failure")
    )

    def invalid_first(kind, ordinal, finding):
        if kind == "findings" and ordinal == 0:
            finding.metadata["static_composed"] = "invalid proof premise"

    def late_failure(kind, seen, expected):
        if kind != "findings":
            return
        if failure_kind == "count":
            if seen == expected - 1:
                raise StopIteration
        elif seen == 2:
            raise failure

    observer = _ReplayObserver(monkeypatch, transform=invalid_first, terminal=late_failure)
    with ReportRecordSpool(tmp_path, max_bytes=2 * 1024 * 1024) as spool:
        projected = redaction._sanitize_owned_storage_spool(
            redaction._capture_owned_storage_snapshot(report), spool,
        )
        expected_error = redaction._UnsafeModelProjection if failure_kind == "count" else type(failure)
        with pytest.raises(expected_error) as caught:
            authority._committed_spooled_authority_inputs(projected, use_v2=False)
        if failure_kind == "count":
            assert "count changed" in str(caught.value)
        else:
            assert caught.value is failure
        assert [(iterator.kind, iterator.seen) for iterator in observer.iterators] == [
            ("assets", 6),
            ("findings", len(report.findings) - 1 if failure_kind == "count" else 2),
        ]
        assert all(iterator.closed for iterator in observer.iterators)
    assert spool.closed
    assert not list(tmp_path.iterdir())
