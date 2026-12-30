"""FIX-P2 (REVIEW-R4 S-2): a reader keeps decoded shared values within a measured budget.

FIX-P's reader kept the decoded form of every shared metadata value for its lifetime
while only the encodings counted toward a budget. A decoded table is several times its
encoding (about four to five times for file-level tables, about eighteen times for the
codec's densest values), so a journal of many distinct tables made one reader hold far
more than its budgets said. These tests pin the size measurement, the bounded cache
(resident tier, least recently used window, the rebuilt row's values kept together), the
LRU accounting of rebuilt rows, unchanged rows and correlation output under any budget,
and a peak bound for `correlate_journal` over a crafted journal that the unbounded cache
exceeds.
"""

from __future__ import annotations

import gc
import json
import sys
import tracemalloc
from datetime import datetime, timedelta, timezone

import pytest
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from bundleInspector.correlator.graph import Correlator
from bundleInspector.correlator.journal import correlate_journal
from bundleInspector.storage import analysis_finding_journal as journal_module
from bundleInspector.storage.models import Category, Confidence, Evidence, Finding, Severity
from bundleInspector.storage.report_record_spool import _Encoder

_KEY = bytes(range(32))
_MODULE_TABLES = ("call_graph", "scoped_calls", "scope_parents")


@pytest.fixture(autouse=True)
def small_row_cache(monkeypatch):
    """Sixteen decoded rows, so that these tests' few rows are evicted and rebuilt."""
    monkeypatch.setattr(journal_module, "_READER_CACHE_MAX_RECORDS", 16)


def _deep_size(value: object) -> int:
    """Measured independently of the module under test, so the peak test runs on any reader."""
    seen: set[int] = set()
    total = 0
    pending = [value]
    while pending:
        item = pending.pop()
        if id(item) in seen:
            continue
        seen.add(id(item))
        total += sys.getsizeof(item)
        if isinstance(item, dict):
            pending.extend(item.keys())
            pending.extend(item.values())
        elif isinstance(item, (list, tuple)):
            pending.extend(item)
    return total


def _finding(file_index: int, offset: int, metadata: dict[str, object]) -> Finding:
    return Finding(
        id=f"fixp2-{file_index:03d}-{offset}",
        rule_id="fixp2-decoded-budget",
        category=Category.ENDPOINT,
        severity=Severity.MEDIUM,
        confidence=Confidence.MEDIUM,
        title="decoded budget",
        extracted_value=f"/api/{file_index}/{offset}",
        value_type="api_endpoint",
        evidence=Evidence(
            file_url=f"file:///fixp2/m{file_index:03d}.js",
            file_hash=f"h{file_index:03d}",
            line=offset + 1,
        ),
        metadata=metadata,
    )


def _module_rows(files: int, per_file: int, scopes: int) -> list[Finding]:
    """core.asset_analyzer's shape: each module's tables repeated by every finding of it."""
    rows = []
    for file_index in range(files):
        names = [f"function:m{file_index}_{index}" for index in range(scopes)]
        follower = f"./m{file_index + 1:03d}.js"
        tables: dict[str, object] = {
            "imports": [follower],
            "import_bindings": [{
                "source": follower, "local": f"step{file_index + 1}",
                "imported": f"step{file_index + 1}", "kind": "named", "scope": "global",
            }],
            "exports": [f"step{file_index}"],
            "export_scopes": {f"step{file_index}": [names[0]]},
            "call_graph": {
                name: [names[(index + 1) % scopes]] for index, name in enumerate(names)
            },
            "scoped_calls": {
                name: [f"step{file_index + 1}", f"call{index}"] for index, name in enumerate(names)
            },
            "scope_parents": {name: ["global"] for name in names},
        }
        for offset in range(per_file):
            rows.append(_finding(
                file_index, offset, {**tables, "enclosing_scope": names[(offset * 7) % scopes]},
            ))
    return rows


def _dense_rows(files: int, per_file: int, width: int) -> list[Finding]:
    """Distinct per-file tables of the codec's densest values.

    ``{"ab": None}`` is 13 bytes encoded and about 235 bytes decoded (dict, key and the
    list slot), so these tables decode to about eighteen times their encoding.
    """
    rows = []
    for file_index in range(files):
        table = [{"ab": None} for _ in range(width)] + [file_index]
        for offset in range(per_file):
            rows.append(_finding(
                file_index, offset, {"dense_table": table, "enclosing_scope": "global"},
            ))
    return rows


def _journal(tmp_path, rows: list[Finding], name: str) -> journal_module.JournalFindings:
    journal = journal_module.AnalysisFindingJournal(
        tmp_path / name, job_id=f"fixp2-{name}", cipher=AESGCM(_KEY),
    )
    return journal_module.JournalFindings(journal, journal.append(rows))


def _shared_entry(owner, value: object) -> journal_module._SharedValue:
    encoder = _Encoder(1 << 24)
    encoder.value(value, 2)
    return journal_module._SharedValue(bytes(encoder.data), owner)


def _same_row(actual: Finding, expected: Finding) -> None:
    assert type(actual) is Finding
    assert vars(actual) == vars(expected)
    assert actual.model_dump() == expected.model_dump()


def _signature(graph, rows) -> tuple[object, ...]:
    return (
        [edge.model_dump(mode="json", exclude={"id"}) for edge in graph.edges],
        [cluster.model_dump(mode="json") for cluster in graph.clusters],
        json.dumps(graph.telemetry, sort_keys=True),
        [(row.id, row.cluster_id, row.correlation_ids) for row in rows],
    )


def test_decoded_size_counts_each_distinct_object_once():
    zone = timezone(timedelta(hours=9), "KST")
    stamp = datetime(2026, 12, 1, 12, 22, tzinfo=zone)
    repeated = ["r" * 300]
    value = {
        "table": [7, "xy" * 3, {"key": None}],
        "pair": ("t", 2.5),
        "at": stamp,
        "first": repeated,
        "second": repeated,
    }
    table, pair = value["table"], value["pair"]
    objects = [
        value, *value, table, *table, *table[2], None, pair, *pair,
        stamp, zone, zone.utcoffset(None), zone.tzname(None), repeated, repeated[0],
    ]
    distinct = {id(item): item for item in objects}
    assert journal_module._decoded_size(value) == sum(
        sys.getsizeof(item) for item in distinct.values()
    )
    # The measured size of a decode is what a decode of the same bytes holds.
    entry = _shared_entry(None, [{"scope": f"function:f{index}"} for index in range(50)])
    assert journal_module._decoded_size(entry.decode()) == _deep_size(entry.decode())


def test_an_entry_without_an_owner_decodes_on_every_use():
    entry = _shared_entry(None, ["x" * 300])
    first, second = entry.value(), entry.value()
    assert first == second == ["x" * 300]
    assert first is not second
    assert entry.decoded_size is None


def test_decoded_cache_keeps_a_resident_tier_and_a_bounded_window(monkeypatch):
    cache = journal_module._DecodedSharedValues()
    entries = [
        _shared_entry(cache, [f"value-{index}-{item:03d}" for item in range(40)])
        for index in range(6)
    ]
    size = journal_module._decoded_size(entries[0].decode())
    assert {journal_module._decoded_size(entry.decode()) for entry in entries} == {size}
    budget = 4 * size
    monkeypatch.setattr(journal_module, "_READER_DECODED_MAX_BYTES", budget)
    measured = []
    measure = journal_module._decoded_size
    monkeypatch.setattr(
        journal_module, "_decoded_size", lambda value: measured.append(1) or measure(value),
    )

    # Three quarters of the budget: kept for the cache's lifetime, in first-use order.
    resident = [entry.value() for entry in entries[:3]]
    assert cache.held_bytes == 3 * size
    cache.start_row()
    windowed = entries[3].value()
    assert entries[3].value() is windowed
    assert cache.held_bytes == budget
    cache.start_row()
    replacement = entries[4].value()  # evicts the least recently used window value
    assert entries[4].value() is replacement
    assert cache.held_bytes == budget
    cache.start_row()
    decoded_again = entries[3].value()
    assert decoded_again is not windowed
    assert decoded_again == windowed
    assert cache.held_bytes == budget
    assert all(entry.value() is value for entry, value in zip(entries[:3], resident, strict=True))
    # Each entry is measured on its first decode only.
    assert len(measured) == 5
    assert all(entry.decoded_size == size for entry in entries[:5])

    # A value larger than the window is still kept until another row needs the room.
    cache.start_row()
    large = _shared_entry(cache, [f"large-{item:04d}" * 4 for item in range(200)])
    large_value = large.value()
    assert large.decoded_size is not None and large.decoded_size > budget // 4
    assert large.value() is large_value
    assert cache.held_bytes == 3 * size + large.decoded_size
    cache.start_row()
    entries[5].value()
    assert cache.held_bytes == 4 * size

    cache.clear()
    assert cache.held_bytes == 0
    fresh = entries[0].value()
    assert fresh is not resident[0] and fresh == resident[0]


def test_a_rebuilt_rows_values_are_kept_together_past_the_window(monkeypatch):
    cache = journal_module._DecodedSharedValues()
    entries = [
        _shared_entry(cache, [f"table-{index}-{item:03d}" for item in range(60)])
        for index in range(4)
    ]
    size = journal_module._decoded_size(entries[0].decode())
    # No resident room for two values and a window smaller than one value.
    monkeypatch.setattr(journal_module, "_READER_DECODED_MAX_BYTES", (3 * size) // 2)
    resident = entries[0].value()
    cache.start_row()
    row = [entry.value() for entry in entries[1:]]
    # Within one row nothing is evicted, so a repeated substitution is the same object.
    assert [entry.value() for entry in entries[1:]] == row
    assert all(entry.value() is value for entry, value in zip(entries[1:], row, strict=True))
    assert cache.held_bytes == 4 * size
    # The next row of the same file takes the same objects without decoding.
    cache.start_row()
    assert all(entry.value() is value for entry, value in zip(entries[1:], row, strict=True))
    assert entries[0].value() is resident
    # A value of another row evicts the previous row's values down to the window budget.
    cache.start_row()
    other = _shared_entry(cache, ["other"] * 100)
    other.value()
    assert other.decoded_size is not None and other.decoded_size > size
    assert cache.held_bytes == size + other.decoded_size


def test_rows_of_one_file_share_their_tables_beyond_the_resident_tier(tmp_path, monkeypatch):
    rows = _module_rows(files=10, per_file=3, scopes=60)
    source = _journal(tmp_path, rows, "identity")
    expected = list(source)
    file_bytes = sum(
        journal_module._decoded_size(expected[0].metadata[name]) for name in _MODULE_TABLES
    )
    # The resident tier holds about three files; the window a little more than one.
    budget = 4 * file_bytes + file_bytes // 2
    monkeypatch.setattr(journal_module, "_READER_DECODED_MAX_BYTES", budget)
    decodes = []
    decode = journal_module._SharedValue.decode
    monkeypatch.setattr(
        journal_module._SharedValue, "decode", lambda self: decodes.append(self) or decode(self),
    )
    with journal_module.AnalysisFindingReader(source) as reader:
        for index in reversed(range(len(rows))):  # out of order: compact copies from here on
            reader.get(index)
        assert len(reader._compact) == len(rows) - 1
        for sweep in range(4):
            before = len(decodes)
            previous = None
            for index in range(len(rows)):
                row = reader.get(index)
                _same_row(row, expected[index])
                if sweep and index % 3:
                    # Rows of one file are rebuilt with the same table objects.
                    for name in _MODULE_TABLES:
                        assert row.metadata[name] is previous.metadata[name]
                previous = row
            assert reader._decoded.held_bytes <= budget
            if sweep:
                # Values outside the resident tier are decoded again, at most once a sweep.
                outside = len(reader._shared) - len(reader._decoded._resident)
                assert 0 < len(decodes) - before <= outside
        assert 0 < len(reader._decoded._resident) < len(reader._shared)
    assert reader._decoded.held_bytes == 0


def _referenced(row):
    """The page values a compact row refers to (a value may lie in the page without being used)."""
    used = set()

    class Seen:
        def __init__(self, entry):
            self.entry = entry

        def value(self):
            used.add(self.entry)
            return self.entry.decode()

    journal_module._rebuild_record(journal_module._CompactRow(
        row.flag, row.data, row.substitutions, tuple(map(Seen, row.values)),
    ))
    return used


def test_the_lru_counts_shared_values_a_rebuilt_row_keeps_alive(tmp_path, monkeypatch):
    rows = _module_rows(files=12, per_file=2, scopes=60)  # more rows than the LRU holds
    source = _journal(tmp_path, rows, "lru")
    expected = list(source)
    file_bytes = sum(
        journal_module._decoded_size(expected[0].metadata[name]) for name in _MODULE_TABLES
    )
    monkeypatch.setattr(journal_module, "_READER_DECODED_MAX_BYTES", 2 * file_bytes)
    with journal_module.AnalysisFindingReader(source) as reader:
        for index in [*reversed(range(len(rows))), *range(len(rows)), *range(len(rows))]:
            reader.get(index)
        resident = reader._decoded._resident

        def transient(index: int) -> int:
            row = reader._compact[index]
            entries = {entry for _offset, entry in row.substitutions} | _referenced(row)
            return sum(entry.decoded_size for entry in entries if entry not in resident)

        for index, (_row, size_bytes) in reader._cache.items():
            assert size_bytes == 1 + len(reader._compact[index].data) + transient(index)
        assert reader._cache_bytes == sum(size for _row, size in reader._cache.values())
        assert min(map(transient, reader._cache)) == 0 < max(map(transient, reader._cache))
        # A row whose droppable values do not fit the LRU is returned but not cached.
        heavy = max(range(len(rows)), key=transient)
        monkeypatch.setattr(journal_module, "_READER_CACHE_MAX_BYTES", transient(heavy))
        for index in list(reader._cache):
            reader._cache_bytes -= reader._cache.pop(index)[1]
        _same_row(reader.get(heavy), expected[heavy])
        assert heavy not in reader._cache and reader._cache_bytes == 0


@pytest.mark.parametrize("budget", [0, 4096, 1 << 30])
def test_correlation_output_does_not_depend_on_the_decoded_budget(tmp_path, monkeypatch, budget):
    rows = _module_rows(files=14, per_file=3, scopes=40)
    source = _journal(tmp_path, rows, f"budget-{budget}")
    expected = _signature(Correlator().correlate(rows), rows)
    monkeypatch.setattr(journal_module, "_READER_DECODED_MAX_BYTES", budget)
    graph, correlated = correlate_journal(Correlator(), source)
    assert _signature(graph, list(correlated)) == expected


def test_correlate_journal_peak_is_bounded_by_the_decoded_budget(tmp_path, monkeypatch):
    """REVIEW-R4 S-2: FIX-P kept every decoded shared table alive and exceeds this bound."""
    files = 40
    source = _journal(tmp_path, _dense_rows(files=files, per_file=2, width=250), "peak")
    page_sizes = [
        sum(map(len, (*records, *values)))
        for records, values in map(source.journal._authenticated_records, source.blocks)
    ]
    block_bytes = max(block.size_bytes for block in source.blocks)
    journal_bytes, page_bytes = sum(page_sizes), max(page_sizes)
    table = next(iter(source)).metadata["dense_table"]
    table_bytes = _deep_size(table)
    encoder = _Encoder(1 << 26)
    encoder.value(table, 2)
    table_encoded = len(encoder.data)
    del table, encoder
    shared_budget, decoded_budget, lru_records = 256 * 1024, 128 * 1024, 4
    monkeypatch.setattr(journal_module, "_READER_SHARED_MAX_BYTES", shared_budget)
    monkeypatch.setattr(journal_module, "_READER_CACHE_MAX_RECORDS", lru_records)
    monkeypatch.setattr(journal_module, "_READER_DECODED_MAX_BYTES", decoded_budget, raising=False)
    # storage.atomic reserves max_bytes + 1 for every page read (8 MiB by default), a
    # transient unrelated to the reader's caches; reading with this journal's own page
    # size keeps it out of what this test bounds.
    monkeypatch.setattr(journal_module, "MAX_BLOCK_BYTES", block_bytes)
    # Every byte the reader holds is budgeted: a page while it is authenticated and its
    # plaintext records, the compact copies and shared encodings (together at most every
    # record once), the decoded cache, a rebuilt row's values kept past the window (one
    # table here: the window is smaller than a table), the LRU rows (a row decoded from
    # its page holds its own table) and a rebuild in progress. The slack covers the
    # views, the correlator's own state and decoder temporaries.
    bound = (
        block_bytes + page_bytes + journal_bytes + decoded_budget
        + (1 + lru_records + 1) * table_bytes + 512 * 1024
    )
    # FIX-P kept every admitted table decoded, which alone exceeds the bound.
    admitted = min(files, shared_budget // table_encoded)
    assert table_bytes > 16 * table_encoded
    assert admitted * table_bytes > bound

    peaks = []
    close = journal_module.AnalysisFindingReader.close

    def observed_close(self):
        peaks.append(tracemalloc.get_traced_memory()[1])
        close(self)

    monkeypatch.setattr(journal_module.AnalysisFindingReader, "close", observed_close)
    gc.collect()
    tracing = tracemalloc.is_tracing()
    if not tracing:
        tracemalloc.start()
    try:
        tracemalloc.reset_peak()
        start = tracemalloc.get_traced_memory()[0]
        _graph, correlated = correlate_journal(Correlator(), source)
    finally:
        if not tracing:
            tracemalloc.stop()
    # The peak from the start of correlate_journal until its reader closes.
    assert len(peaks) == 1
    peak = peaks[0] - start
    assert peak <= bound, (peak, bound, admitted * table_bytes)
    assert [row.id for row in correlated] == [row.id for row in source]
