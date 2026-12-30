"""A journal page stores each file-level metadata value once and reads back every finding unchanged."""

import copy
import hashlib
import os
from datetime import datetime, timezone

import pytest
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from bundleInspector.core.report_budget import FILE_METADATA_REF_KEY
from bundleInspector.reporter.redaction import (
    _has_finding_redaction_proof,
    _mark_finding_redaction_proof,
)
from bundleInspector.storage import analysis_finding_journal as journal_module
from bundleInspector.storage.analysis_finding_journal import (
    AnalysisFindingIntegrityError,
    AnalysisFindingJournal,
    AnalysisFindingReader,
    JournalFindings,
)
from bundleInspector.storage.models import Category, Confidence, Evidence, Finding, Severity

_KEY = bytes(range(32))


def _tables(name, size=2_000):
    return {
        "call_graph": {f"{name}_fn_{index}": ["callee", "other"] for index in range(size // 40)},
        "scoped_calls": [{"scope": f"{name}:{index}", "callee": "send"} for index in range(size // 40)],
    }


def _finding(name, tables=None, *, file="app"):
    return Finding(
        id=f"finding-{name}", rule_id="page-values", category=Category.ENDPOINT, severity=Severity.LOW,
        confidence=Confidence.HIGH, title=f"finding {name}", extracted_value=f"/api/{name}",
        evidence=Evidence(file_url=f"https://example.test/{file}.js", file_hash=file[0] * 64, line=1),
        metadata={"note": f"note-{name}", **(tables or {})},
        created_at=datetime(2026, 12, 28, tzinfo=timezone.utc),
    )


def _journal(tmp_path, name="journal"):
    return AnalysisFindingJournal(tmp_path / name, job_id="page-values", cipher=AESGCM(_KEY))


def _state(rows):
    return [vars(finding) for finding in rows]


def _interleaved():
    """Findings of two files whose tables the findings of a file share, in alternating order."""
    first, second = _tables("first"), _tables("second")
    return [
        _finding(index, first if index % 2 else second, file="first" if index % 2 else "second")
        for index in range(8)
    ]


def test_a_page_holds_each_value_once_before_its_first_reference(tmp_path):
    journal = _journal(tmp_path)
    findings = _interleaved()
    expected = _state(copy.deepcopy(findings))
    rows = JournalFindings(journal)
    rows.extend(findings)

    records, values = journal._authenticated_records(rows.blocks[0])
    assert (len(records), len(values)) == (8, 4)
    assert _state(rows) == expected
    assert _state(rows[::-1]) == expected[::-1]
    reader = AnalysisFindingReader(rows)
    try:
        for index in (5, 0, 7, 0, 3, 5):
            assert vars(reader.get(index)) == expected[index]
    finally:
        reader.close()

    single = JournalFindings(_journal(tmp_path, "single"))
    single.extend(findings[:2])
    # Six more findings of the same two files add their own fields only.
    assert rows.size_bytes < single.size_bytes * 2


def test_equal_values_of_different_objects_are_one_value(tmp_path):
    journal = _journal(tmp_path)
    rows = JournalFindings(journal)
    rows.extend(_finding(index, _tables("app")) for index in range(3))
    records, values = journal._authenticated_records(rows.blocks[0])
    assert (len(records), len(values)) == (3, 2)


def test_every_page_is_complete_on_its_own(tmp_path, monkeypatch):
    findings = _interleaved()
    expected = _state(copy.deepcopy(findings))
    probe = JournalFindings(_journal(tmp_path, "probe"))
    probe.extend(findings[:3])
    # Room for three findings with both files' tables: the next one starts another page.
    monkeypatch.setattr(journal_module, "MAX_BLOCK_BYTES", probe.size_bytes + 40)
    journal = _journal(tmp_path)
    rows = JournalFindings(journal)
    rows.extend(findings)

    assert len(rows.blocks) > 1 and sum(block.count for block in rows.blocks) == 8
    assert _state(rows) == expected
    start = 0
    for block in rows.blocks:
        _records, values = journal._authenticated_records(block)
        assert len(values) == len(set(values))
        assert _state(journal.iter_findings((block,))) == expected[start:start + block.count]
        start += block.count
    reader = AnalysisFindingReader(rows)
    try:
        assert [vars(reader.get(index)) for index in (7, 0, 4, 1)] == [expected[i] for i in (7, 0, 4, 1)]
    finally:
        reader.close()


def test_a_short_value_stays_in_its_record(tmp_path):
    journal = _journal(tmp_path)
    rows = JournalFindings(journal)
    findings = [_finding(index, {"call_graph": {"f": ["g"]}, "imports": []}) for index in range(2)]
    rows.extend(findings)
    records, values = journal._authenticated_records(rows.blocks[0])
    assert (len(records), values) == (2, [])
    assert _state(rows) == _state(findings)


def test_the_record_limit_counts_every_value_a_finding_refers_to(tmp_path, monkeypatch):
    keys = journal_module._file_metadata_keys()
    assert len(keys) > 8
    # Each value is far below the limit; only together do they exceed it.
    monkeypatch.setattr(journal_module, "MAX_RECORD_BYTES", 16 * 1024)
    tables = {key: [f"{key}-{'x' * 1_900}"] for key in keys}
    small = {key: value for key, value in tables.items() if key in keys[:4]}
    journal = _journal(tmp_path)
    rows = JournalFindings(journal)
    rows.extend([_finding("fits", small), _finding("large", tables)])

    fits, large = rows
    assert fits.metadata == {"note": "note-fits", **small}
    assert large.metadata == {"note": "note-large", FILE_METADATA_REF_KEY: "finding-fits"}
    degradation = journal.degradation_ledger.drain()
    assert degradation is not None and degradation.elided_findings == 1


def test_a_verified_proof_survives_shared_values(tmp_path):
    findings = [_finding(index, _tables("app")) for index in range(2)]
    for finding in findings:
        _mark_finding_redaction_proof(finding)
    journal = _journal(tmp_path)
    rows = JournalFindings(journal)
    rows.extend(findings)
    assert len(journal._authenticated_records(rows.blocks[0])[1]) == 2
    assert all(_has_finding_redaction_proof(finding) for finding in rows)


def _frames(payload):
    offset, frames = journal_module._HEADER_BYTES, []
    while offset < len(payload):
        end = offset + 4 + 12 + int.from_bytes(payload[offset:offset + 4], "big")
        frames.append(payload[offset:end])
        offset = end
    return frames


def _rewritten(journal, block, frames):
    path = journal.directory / (block.generation + ".block")
    payload = path.read_bytes()[:journal_module._HEADER_BYTES] + b"".join(frames)
    path.write_bytes(payload)
    return block.model_copy(update={
        "size_bytes": len(payload), "sha256": hashlib.sha256(payload).hexdigest(),
    })


@pytest.mark.parametrize("change", ["flip", "swap", "remove"])
def test_changed_value_frames_fail_authentication(tmp_path, change):
    journal = _journal(tmp_path)
    [block] = journal.append([_finding(0, _tables("app")), _finding(1, _tables("app"))])
    frames = _frames((journal.directory / (block.generation + ".block")).read_bytes())
    assert len(frames) == 4
    if change == "flip":
        frames[0] = frames[0][:-1] + bytes((frames[0][-1] ^ 1,))
    elif change == "swap":
        frames[0], frames[1] = frames[1], frames[0]
    else:
        del frames[0]
    changed = _rewritten(journal, block, frames)
    with pytest.raises(AnalysisFindingIntegrityError, match="authentication"):
        list(journal.iter_findings([changed]))


def test_a_reference_to_a_value_the_page_does_not_hold_is_refused(tmp_path):
    journal = _journal(tmp_path)
    [block] = journal.append([_finding(0, _tables("app"))])
    records, values = journal._authenticated_records(block)
    assert len(values) == 2
    # Authentic frames of a page that holds one value less than its record names.
    frames = []
    for ordinal, plaintext in enumerate([bytes((2,)) + values[0], records[0]]):
        nonce = os.urandom(12)
        sealed = AESGCM(_KEY).encrypt(nonce, plaintext, journal._aad(block.generation, ordinal))
        frames.append(len(sealed).to_bytes(4, "big") + nonce + sealed)
    changed = _rewritten(journal, block, frames)
    with pytest.raises(AnalysisFindingIntegrityError):
        list(journal.iter_findings([changed]))
