from __future__ import annotations

from array import array

import pytest

from bundleInspector.mcp_server.privileged import source_slice as source_slice_module
from bundleInspector.storage import source_redaction_authority as authority_module
from bundleInspector.storage.normalized_source import (
    MAX_NORMALIZED_SOURCE_LINES,
    NormalizedSourceLineIndexError,
    normalized_utf8_line_starts,
)


@pytest.mark.parametrize(
    ("content", "expected"),
    [
        (b"first\r\nsecond", (0, 7)),
        (b"first\rsecond", (0, 6)),
        (b"first\nsecond", (0, 6)),
        ("first\u2028second".encode(), (0, 8)),
        ("first\u2029second".encode(), (0, 8)),
        (
            "a\r\nb\rc\nd\u2028e\u2029f".encode(),
            (0, 3, 5, 7, 11, 15),
        ),
    ],
)
def test_normalized_utf8_line_starts_use_exact_ecmascript_coordinates(
    content: bytes,
    expected: tuple[int, ...],
) -> None:
    starts = normalized_utf8_line_starts(content)

    assert isinstance(starts, array)
    assert tuple(starts) == expected


@pytest.mark.parametrize(
    "content",
    [
        b"\xff",
        b"\xe2\x80",
        b"\xc0\xaf",
        b"\xed\xa0\x80",
    ],
)
def test_normalized_utf8_line_starts_reject_non_utf8(content: bytes) -> None:
    with pytest.raises(NormalizedSourceLineIndexError):
        normalized_utf8_line_starts(content)


def test_normalized_utf8_line_starts_reject_embedded_nul() -> None:
    content = b"Alpha\x00Credential123"

    with pytest.raises(NormalizedSourceLineIndexError):
        normalized_utf8_line_starts(content)
    assert authority_module._line_starts(content) is None
    with pytest.raises(source_slice_module.SourceSliceError):
        source_slice_module._ByteLineIndex(content)


def test_normalized_utf8_line_starts_enforce_exact_line_cap() -> None:
    accepted = b"\n" * (MAX_NORMALIZED_SOURCE_LINES - 1)
    rejected = accepted + b"\n"

    assert len(normalized_utf8_line_starts(accepted)) == MAX_NORMALIZED_SOURCE_LINES
    with pytest.raises(NormalizedSourceLineIndexError):
        normalized_utf8_line_starts(rejected)


def test_authority_and_slice_consumers_share_the_normalized_line_contract() -> None:
    content = "alpha\r\nbeta\rgamma\ndelta\u2028epsilon\u2029omega".encode()
    expected = normalized_utf8_line_starts(content)

    authority_starts = authority_module._line_starts(content)
    slice_index = source_slice_module._ByteLineIndex(content)

    assert authority_module._MAX_SOURCE_AUTHORITY_LINES == MAX_NORMALIZED_SOURCE_LINES
    assert source_slice_module._MAX_SOURCE_LINES == MAX_NORMALIZED_SOURCE_LINES
    assert authority_starts == expected
    assert slice_index._starts == expected


def test_authority_and_slice_consumers_fail_closed_on_invalid_utf8() -> None:
    invalid = b"first\nsecond\xff"

    assert authority_module._line_starts(invalid) is None
    with pytest.raises(source_slice_module.SourceSliceError):
        source_slice_module._ByteLineIndex(invalid)
