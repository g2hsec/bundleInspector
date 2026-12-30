"""FIX-P2 C-P2-3: a bounded read of a persistent file allocates the file, not the bound.

`_read_existing_regular_bytes_bounded` read with `handle.read(max_bytes + 1)`. A buffered
read reserves its whole request before reading, so every journal page read reserved
8 MiB and every stored report or checkpoint read 64 MiB, however small the file. These
tests pin the unchanged contract (bytes, limit error, identity check, a file that grows
or shrinks after its size is taken) and that read requests and allocations follow the
file size.
"""

from __future__ import annotations

import gc
import tracemalloc

import pytest
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from bundleInspector.storage import analysis_finding_journal as journal_module
from bundleInspector.storage import atomic as atomic_module
from bundleInspector.storage.models import Category, Confidence, Evidence, Finding, Severity

_PATTERN = bytes(range(256))


def _content(size: int) -> bytes:
    return (_PATTERN * (size // len(_PATTERN) + 1))[:size]


class _RecordingHandle:
    """A regular-file handle that records the size of every read request."""

    def __init__(self, handle, requests: list[int]) -> None:
        self._handle = handle
        self._requests = requests

    def read(self, size: int = -1) -> bytes:
        self._requests.append(size)
        return self._handle.read(size)

    def fileno(self) -> int:
        return self._handle.fileno()

    def __enter__(self) -> _RecordingHandle:
        return self

    def __exit__(self, *_exc: object) -> None:
        self._handle.close()


@pytest.fixture
def read_requests(monkeypatch) -> list[int]:
    requests: list[int] = []
    open_handle = atomic_module._open_existing_regular_handle

    def recording(path, *, writable=False):
        return _RecordingHandle(open_handle(path, writable=writable), requests)

    monkeypatch.setattr(atomic_module, "_open_existing_regular_handle", recording)
    return requests


@pytest.mark.parametrize("max_bytes", [0, 32, 4096])
@pytest.mark.parametrize("size", [0, 1, 31, 32, 33, 4095, 4096, 4097, 100_000])
def test_bounded_read_returns_what_a_whole_bound_read_returned(tmp_path, size, max_bytes):
    path = tmp_path / "persistent.bin"
    path.write_bytes(_content(size))
    with open(path, "rb") as handle:
        reference = handle.read(max_bytes + 1)
    if len(reference) > max_bytes:
        with pytest.raises(atomic_module.AtomicReadLimitError) as raised:
            atomic_module._read_existing_regular_bytes_bounded(path, max_bytes=max_bytes)
        assert raised.value.max_bytes == max_bytes and raised.value.path == path
    else:
        assert atomic_module._read_existing_regular_bytes_bounded(path, max_bytes=max_bytes) == reference


def test_read_requests_follow_the_file_size_not_the_bound(tmp_path, read_requests):
    limit = journal_module.MAX_BLOCK_BYTES
    small = tmp_path / "small.bin"
    small.write_bytes(_content(100))
    assert atomic_module._read_existing_regular_bytes_bounded(small, max_bytes=limit) == _content(100)
    assert read_requests == [101]

    read_requests.clear()
    exact = tmp_path / "exact.bin"
    exact.write_bytes(_content(4096))
    assert atomic_module._read_existing_regular_bytes_bounded(exact, max_bytes=4096) == _content(4096)
    assert read_requests == [4097]

    read_requests.clear()
    oversized = tmp_path / "oversized.bin"
    oversized.write_bytes(_content(10_000))
    with pytest.raises(atomic_module.AtomicReadLimitError):
        atomic_module._read_existing_regular_bytes_bounded(oversized, max_bytes=4096)
    assert read_requests == [4097]


def test_a_file_that_grows_or_shrinks_after_its_size_is_taken_reads_like_the_whole_bound(tmp_path):
    path = tmp_path / "moving.bin"
    content = _content(10_000)
    path.write_bytes(content)
    cases = [
        # (limit, size taken before the read, expected requests)
        (20_000, 100, [101, 19_899]),  # grew: read on to the bound
        (5_000, 100, [101, 4_899]),  # grew past the bound: stop at the bound
        (20_000, 50_000, [20_000]),  # shrank: the end of file ends the read
        (20_000, 10_000, [10_001]),  # unchanged
        (101, 100, [101]),  # grew by exactly the byte that shows the end
    ]
    for limit, expected_size, expected_requests in cases:
        requests: list[int] = []
        with open(path, "rb") as raw, _RecordingHandle(raw, requests) as handle:
            assert atomic_module._read_up_to(handle, limit, expected_size) == content[:limit]
        assert requests == expected_requests, (limit, expected_size)


def test_identity_and_limit_checks_are_unchanged(tmp_path, monkeypatch):
    with pytest.raises(ValueError, match="non-negative"):
        atomic_module._read_existing_regular_bytes_bounded(tmp_path / "missing", max_bytes=-1)
    with pytest.raises(FileNotFoundError):
        atomic_module._read_existing_regular_bytes_bounded(tmp_path / "missing", max_bytes=1)

    class Moved(OSError):
        pass

    path = tmp_path / "moved.bin"
    path.write_bytes(_content(5_000))
    verify = atomic_module._verify_regular_identity
    calls = []

    def moved_after_read(checked_path, file_descriptor):
        calls.append(checked_path)
        if len(calls) > 1:  # the open's own check passes; the check after the read fails
            raise Moved("opened file no longer matches its path")
        return verify(checked_path, file_descriptor)

    monkeypatch.setattr(atomic_module, "_verify_regular_identity", moved_after_read)
    # The identity check still runs after the read and before the limit check.
    with pytest.raises(Moved):
        atomic_module._read_existing_regular_bytes_bounded(path, max_bytes=100)
    assert calls == [path, path]


def _finding(index: int) -> Finding:
    return Finding(
        id=f"fixp2-page-{index}",
        rule_id="fixp2-page",
        category=Category.ENDPOINT,
        severity=Severity.MEDIUM,
        confidence=Confidence.MEDIUM,
        title="page",
        extracted_value=f"/api/page/{index}",
        value_type="api_endpoint",
        evidence=Evidence(file_url="file:///fixp2/page.js", file_hash="p", line=index + 1),
        metadata={"enclosing_scope": "global"},
    )


def _traced_peak(read) -> int:
    gc.collect()
    tracing = tracemalloc.is_tracing()
    if not tracing:
        tracemalloc.start()
    try:
        tracemalloc.reset_peak()
        start = tracemalloc.get_traced_memory()[0]
        read()
        return tracemalloc.get_traced_memory()[1] - start
    finally:
        if not tracing:
            tracemalloc.stop()


def test_a_journal_page_read_allocates_the_page_not_the_page_limit(tmp_path):
    journal = journal_module.AnalysisFindingJournal(
        tmp_path / "journal", job_id="fixp2-page", cipher=AESGCM(bytes(range(32))),
    )
    source = journal_module.JournalFindings(journal, journal.append([_finding(i) for i in range(20)]))
    (block,) = source.blocks
    assert block.size_bytes < 64 * 1024 < journal_module.MAX_BLOCK_BYTES
    records, values = journal._authenticated_records(block)
    assert len(records) == 20 and values == []
    assert [finding.id for finding in journal.iter_findings((block,))] == [f"fixp2-page-{i}" for i in range(20)]
    # Reading the page holds the page, its records and the decrypted copies, never the
    # 8 MiB page limit.
    peak = _traced_peak(lambda: journal._authenticated_records(block))
    assert peak < 8 * block.size_bytes + 256 * 1024, peak


def test_a_bounded_store_read_allocates_the_file_not_its_limit(tmp_path):
    path = tmp_path / "report.json"
    path.write_bytes(_content(2_000))
    limit = 64 * 1024 * 1024  # the stored report and checkpoint limit
    payload = atomic_module.atomic_read_bytes_bounded(path, max_bytes=limit)
    assert payload == _content(2_000)
    peak = _traced_peak(lambda: atomic_module.atomic_read_bytes_bounded(path, max_bytes=limit))
    assert peak < 1024 * 1024, peak
