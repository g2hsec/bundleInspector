"""FIX-P (R1-22): the journal reader serves repeated random access without re-decoding.

Sorting and graph passes revisit rows many times. The reader's second level keeps a
compact copy of every row decoded after the first out-of-order access and stores large
metadata values once per exact encoding. These tests pin exactness (every row equals a
fresh decode), the sharing contract (the file-level tables a page stores once are one object
in all its rows; other large values are shared only by rows rebuilt from compact copies),
budgets, validation and release.
"""

from __future__ import annotations

import gc
import random
import weakref
from datetime import datetime, timezone

import pytest
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from bundleInspector.reporter.redaction import (
    _has_finding_redaction_proof,
    _mark_finding_redaction_proof,
)
from bundleInspector.storage import analysis_finding_journal as journal_module
from bundleInspector.storage.models import Category, Confidence, Evidence, Finding, Severity
from bundleInspector.storage.report_record_spool import _Decoder

_KEY = bytes(range(32))


def _file_tables(prefix: str, scopes: int) -> dict[str, object]:
    """File-level tables shaped like core.asset_analyzer's, shared by every finding of an asset."""
    names = [f"function:{prefix}{index}" for index in range(scopes)]
    return {
        "imports": [f"./{prefix}-dep-{index}" for index in range(4)],
        "call_graph": {name: [names[(index + 1) % scopes]] for index, name in enumerate(names)},
        "scoped_calls": {name: [f"{prefix}call{index}", "fetch"] for index, name in enumerate(names)},
        "scope_parents": {name: ["global"] for name in names},
        "import_bindings": [
            {"source": f"./{prefix}-dep-{index}", "local": f"dep{index}", "imported": "x",
             "kind": "named", "scope": "global"}
            for index in range(4)
        ],
    }


def _finding(index: int, asset: str, tables: dict[str, object], **extra: object) -> Finding:
    metadata: dict[str, object] = {"rank": index, "enclosing_scope": f"function:{asset}{index % 7}"}
    metadata.update(tables)
    metadata.update(extra)
    return Finding(
        id=f"row-{index:03d}",
        rule_id="fixp-reader",
        category=Category.ENDPOINT if index % 2 else Category.SECRET,
        severity=Severity.MEDIUM,
        confidence=Confidence.HIGH,
        title=f"row {index}",
        extracted_value=f"/api/{asset}/{index}",
        value_type="api_endpoint" if index % 2 else "secret",
        evidence=Evidence(
            file_url=f"file:///src/{asset}.js", file_hash=asset * 8, line=index + 1,
            snippet=f"fetch('/api/{asset}/{index}')",
        ),
        tags=["fixp", asset],
        metadata=metadata,
        created_at=datetime(2026, 11, 30, tzinfo=timezone.utc),
    )


def _rows() -> list[Finding]:
    main_tables = _file_tables("main", 120)
    side_tables = _file_tables("side", 40)
    rows = [_finding(index, "main", main_tables) for index in range(30)]
    rows += [_finding(index, "side", side_tables) for index in range(30, 40)]
    # A large per-row value (not repeated) and a model-bearing large value (never shared).
    rows.append(_finding(40, "main", main_tables, unique_blob="u" * 4096))
    evidence_copy = [
        Evidence(file_url="file:///src/x.js", file_hash="x" * 8, line=1, snippet="s" * 64),
    ] * 6
    rows.append(_finding(41, "main", main_tables, evidence_copy=evidence_copy))
    rows.append(_finding(42, "main", main_tables, evidence_copy=evidence_copy))
    _mark_finding_redaction_proof(rows[5])
    return rows


@pytest.fixture(autouse=True)
def small_row_cache(monkeypatch):
    """Sixteen decoded rows, so that these tests' few rows are evicted and rebuilt."""
    monkeypatch.setattr(journal_module, "_READER_CACHE_MAX_RECORDS", 16)


@pytest.fixture
def journal_rows(tmp_path, monkeypatch):
    monkeypatch.setattr(journal_module, "ANALYSIS_FINDING_BLOCK_MAX_RECORDS", 8)
    journal = journal_module.AnalysisFindingJournal(
        tmp_path / "journal", job_id="fixp-reader", cipher=AESGCM(_KEY),
    )
    originals = _rows()
    source = journal_module.JournalFindings(journal, journal.append(originals))
    assert len(source.blocks) == 6
    loads: list[str] = []
    authenticate = journal._authenticated_records

    def counted(block):
        loads.append(block.generation)
        return authenticate(block)

    monkeypatch.setattr(journal, "_authenticated_records", counted)
    return source, originals, loads


def _fresh(source: journal_module.JournalFindings, index: int) -> Finding:
    return list(source)[index]


def _same_row(actual: Finding, expected: Finding) -> None:
    assert type(actual) is Finding
    assert vars(actual) == vars(expected)
    assert actual.model_dump() == expected.model_dump()


def _inline(record: bytes, encodings: list[bytes]) -> object:
    """Decode a record with the plain codec after writing its page values into it."""
    positions: list[tuple[int, int]] = []

    class References(journal_module._RecordDecoder):
        def value(self, depth: int = 0) -> object:
            start = self.offset
            if depth == 2 and self.data[start:start + 1] == journal_module._VALUE_REFERENCE:
                positions.append((start, int.from_bytes(self.data[start + 1:start + 5], "big")))
            return super().value(depth)

    References(record, [journal_module._SharedValue(encoded) for encoded in encodings]).value()
    for start, index in reversed(positions):
        record = record[:start] + encodings[index] + record[start + 5:]
    return _Decoder(record).value()


def test_span_decoder_decodes_exactly_like_the_codec(journal_rows):
    source, _originals, _loads = journal_rows
    journal = source.journal
    for block in source.blocks:
        records, encodings = journal._authenticated_records(block)
        values = [journal_module._SharedValue(encoded) for encoded in encodings]
        for plaintext in records:
            plain = _inline(plaintext[1:], encodings)
            spanned, decoder = journal_module._decode_record(plaintext, journal_module._SpanDecoder, values)
            assert decoder.offset == len(plaintext) - 1
            assert type(plain) is Finding
            assert plain.model_dump() == spanned.model_dump()
            assert isinstance(decoder, journal_module._SpanDecoder)
            for start, end in decoder.spans.values():
                assert end - start >= journal_module._READER_SHARED_MIN_BYTES


def test_the_rows_of_an_ordinary_scan_stay_decoded(journal_rows, monkeypatch):
    monkeypatch.undo()
    source, originals, _loads = journal_rows
    assert journal_module._READER_CACHE_MAX_RECORDS == 4096
    rebuild = journal_module._rebuild_record
    rebuilt = []
    monkeypatch.setattr(
        journal_module, "_rebuild_record", lambda row: rebuilt.append(row) or rebuild(row),
    )
    with journal_module.AnalysisFindingReader(source) as reader:
        rows = [reader.get(index) for index in range(len(originals))]
        for _sweep in range(3):
            assert all(reader.get(index) is row for index, row in enumerate(rows))
    assert rebuilt == []


def test_ascending_consumer_never_compacts(journal_rows):
    source, originals, loads = journal_rows
    with journal_module.AnalysisFindingReader(source) as reader:
        rows = [reader.get(index) for index in range(len(originals))]
        assert not reader._compacting
        assert reader._compact == {}
        # Only the tables of the two files, which the pages store.
        assert len(reader._shared) == 8
        assert len(loads) == len(source.blocks)
    for row, original in zip(rows, originals, strict=True):
        assert row.model_dump() == original.model_dump()
    # The rows of a file share its tables, as the findings of the analysis did.
    assert rows[0].metadata["call_graph"] is rows[1].metadata["call_graph"]
    assert rows[0].metadata is not rows[1].metadata


def test_repeated_random_access_rebuilds_exact_rows_without_pages(journal_rows):
    source, originals, loads = journal_rows
    expected = list(source)
    order = list(range(len(originals)))
    random.Random(1122).shuffle(order)
    with journal_module.AnalysisFindingReader(source) as reader:
        for index in order + order[::-1]:
            _same_row(reader.get(index), expected[index])
        assert reader._compacting
        compacted = set(reader._compact)
        assert compacted == set(range(len(originals)))
        loads_after_warm_up = len(loads)
        for index in order * 3:
            _same_row(reader.get(index), expected[index])
        # Every further miss is served from compact copies: no page is authenticated again.
        assert len(loads) == loads_after_warm_up
        assert len(reader._cache) <= journal_module._READER_CACHE_MAX_RECORDS

        first, second = reader.get(10), reader.get(11)
        # Shared exact file-level tables, fresh per-row parts.
        assert first.metadata["call_graph"] is second.metadata["call_graph"]
        assert first.metadata["scoped_calls"] is second.metadata["scoped_calls"]
        assert first.metadata is not second.metadata
        assert first.evidence is not second.evidence and first.tags is not second.tags
        side = reader.get(35)
        assert side.metadata["call_graph"] is not first.metadata["call_graph"]
        assert side.metadata["call_graph"] == expected[35].metadata["call_graph"]
        # A large value that is not repeated is still exact; a model-bearing value is never shared.
        assert reader.get(40).metadata["unique_blob"] == "u" * 4096
        model_rows = reader.get(41), reader.get(42)
        assert model_rows[0].metadata["evidence_copy"] == expected[41].metadata["evidence_copy"]
        assert model_rows[0].metadata["evidence_copy"] is not model_rows[1].metadata["evidence_copy"]
        for index in (5, 6):
            row = reader.get(index)
            for other in range(20, 40):  # push the row out of the LRU, then rebuild it
                reader.get(other)
            rebuilt = reader.get(index)
            assert rebuilt is not row
            assert _has_finding_redaction_proof(rebuilt) is (index == 5)
            _same_row(rebuilt, expected[index])


def test_rebuilt_rows_do_not_alias_per_row_state(journal_rows):
    source, _originals, _loads = journal_rows
    expected = list(source)
    with journal_module.AnalysisFindingReader(source) as reader:
        for index in range(25):
            reader.get(index)
        assert not reader._compacting
        decoded_again = reader.get(3)  # evicted from the LRU: an out-of-order page decode
        assert reader._compacting and 3 in reader._compact
        decoded_again.metadata["rank"] = "consumer mutation"
        decoded_again.tags.append("consumer mutation")
        for index in range(25, 43):
            reader.get(index)
        rebuilt = reader.get(3)
        assert rebuilt is not decoded_again
        _same_row(rebuilt, expected[3])
        rebuilt.metadata["rank"] = "consumer mutation"
        rebuilt.tags.append("consumer mutation")
        rebuilt.evidence.line = 999
        for index in range(25, 43):
            reader.get(index)
        rebuilt_again = reader.get(3)
        assert rebuilt_again is not rebuilt
        _same_row(rebuilt_again, expected[3])


def test_compact_and_shared_budgets_bound_memory_and_keep_exactness(journal_rows, monkeypatch):
    source, originals, _loads = journal_rows
    expected = list(source)
    order = list(range(len(originals)))
    random.Random(7).shuffle(order)
    monkeypatch.setattr(journal_module, "_READER_SHARED_MAX_BYTES", 0)
    monkeypatch.setattr(journal_module, "_READER_COMPACT_MAX_BYTES", 3 * len(_rows_plaintext(source)[0]))
    with journal_module.AnalysisFindingReader(source) as reader:
        for index in order * 3:
            _same_row(reader.get(index), expected[index])
        # A compact copy would keep the page values it refers to: without budget there is none.
        assert reader._shared == {} and reader._shared_bytes == 0
        assert reader._compact == {} and reader._compact_bytes == 0
    monkeypatch.undo()
    monkeypatch.setattr(journal_module, "_READER_COMPACT_MAX_BYTES", 3 * len(_rows_plaintext(source)[0]))
    with journal_module.AnalysisFindingReader(source) as reader:
        for index in order * 3:
            _same_row(reader.get(index), expected[index])
        assert 0 < len(reader._compact) < len(originals)
        assert reader._compact_bytes == sum(len(row.data) for row in reader._compact.values())
        assert reader._compact_bytes <= journal_module._READER_COMPACT_MAX_BYTES


def _rows_plaintext(source: journal_module.JournalFindings) -> list[bytes]:
    return [
        plaintext
        for block in source.blocks
        for plaintext in source.journal._authenticated_records(block)[0]
    ]


def test_shared_budget_is_charged_once_per_exact_encoding(journal_rows, monkeypatch):
    source, originals, _loads = journal_rows
    with journal_module.AnalysisFindingReader(source) as reader:
        for index in list(range(len(originals)))[::-1]:
            reader.get(index)
        assert reader._compacting
        shared = reader._shared
        assert reader._shared_bytes == sum(len(encoded) for encoded in shared)
        assert all(value.encoded == encoded for encoded, value in shared.items())
        # Two assets x four large tables, the unique blob; never the model-bearing value.
        assert len(shared) == 9
        assert reader._shared_bytes <= journal_module._READER_SHARED_MAX_BYTES


def test_compact_rows_validate_their_substitutions(journal_rows):
    source, _originals, _loads = journal_rows
    with journal_module.AnalysisFindingReader(source) as reader:
        for index in [42, 40, 1, 40, 42]:
            reader.get(index)
        row = reader._compact[40]  # its large per-row value was cut out
        assert row.substitutions and row.values
        lost = journal_module._CompactRow(row.flag, row.data, row.substitutions, row.values[:-1])
        with pytest.raises(journal_module.AnalysisFindingIntegrityError, match="cannot be decoded"):
            journal_module._rebuild_record(lost)
        missing = journal_module._CompactRow(row.flag, row.data, row.substitutions[:-1], row.values)
        with pytest.raises(journal_module.AnalysisFindingIntegrityError, match="cannot be decoded"):
            journal_module._rebuild_record(missing)
        shifted = journal_module._CompactRow(
            row.flag, row.data,
            ((row.substitutions[0][0] + 1, row.substitutions[0][1]), *row.substitutions[1:]), row.values,
        )
        with pytest.raises(journal_module.AnalysisFindingIntegrityError, match="cannot be decoded"):
            journal_module._rebuild_record(shifted)
        truncated = journal_module._CompactRow(row.flag, row.data, (
            (row.substitutions[0][0],
             journal_module._SharedValue(row.substitutions[0][1].encoded[:-1])),
            *row.substitutions[1:],
        ), row.values)
        with pytest.raises(journal_module.AnalysisFindingIntegrityError, match="cannot be decoded"):
            journal_module._rebuild_record(truncated)
        assert reader.get(40).id == "row-040"


def test_close_releases_compact_rows_and_shared_values(journal_rows):
    source, _originals, _loads = journal_rows
    reader = journal_module.AnalysisFindingReader(source)
    with reader:
        for index in [4, 3, 2, 1, 0] * 3:
            reader.get(index)
        assert reader._compact and reader._shared
        survivor = reader.get(0)
    assert reader._compact == {} and reader._compact_bytes == 0
    assert reader._shared == {} and reader._shared_bytes == 0
    assert not reader._compacting and reader._journal is None
    assert survivor.id == "row-000" and survivor.metadata["call_graph"]
    with pytest.raises(ValueError, match="closed"):
        reader.get(0)


def test_live_rows_stay_bounded_under_repeated_random_access(journal_rows, monkeypatch):
    source, originals, _loads = journal_rows
    original_get = journal_module.AnalysisFindingReader.get
    references: dict[int, weakref.ReferenceType[Finding]] = {}
    maximum_live = 0

    def observed(self, index):
        nonlocal maximum_live
        row = original_get(self, index)
        references[id(row)] = weakref.ref(row)
        maximum_live = max(maximum_live, sum(ref() is not None for ref in references.values()))
        return row

    monkeypatch.setattr(journal_module.AnalysisFindingReader, "get", observed)
    order = list(range(len(originals)))
    random.Random(3).shuffle(order)
    with journal_module.AnalysisFindingReader(source) as reader:
        for index in order * 4:
            assert reader.get(index).id == originals[index].id
        assert reader._compacting and len(reader._compact) == len(originals)
    assert maximum_live <= journal_module._READER_CACHE_MAX_RECORDS + 1
    gc.collect()
    assert not any(ref() is not None for ref in references.values())
