"""Bounded normalized UTF-8 line coordinates shared by storage and disclosure."""

from __future__ import annotations

import codecs
from array import array

from bundleInspector.core.source_limits import NORMALIZED_SOURCE_LINES_MAX

__all__ = [
    "MAX_NORMALIZED_SOURCE_LINES",
    "NormalizedSourceLineIndexError",
    "normalized_utf8_line_starts",
]

MAX_NORMALIZED_SOURCE_LINES = NORMALIZED_SOURCE_LINES_MAX
_UTF8_VALIDATION_CHUNK_BYTES = 64 * 1024


class NormalizedSourceLineIndexError(ValueError):
    """The source cannot be represented in the bounded normalized line coordinate space."""


def _validate_utf8(content: bytes) -> None:
    decoder = codecs.getincrementaldecoder("utf-8")(errors="strict")
    try:
        for start in range(0, len(content), _UTF8_VALIDATION_CHUNK_BYTES):
            chunk = content[start : start + _UTF8_VALIDATION_CHUNK_BYTES]
            if b"\x00" in chunk:
                raise NormalizedSourceLineIndexError(
                    "source content contains an embedded NUL"
                )
            decoder.decode(
                chunk,
                final=False,
            )
        decoder.decode(b"", final=True)
    except UnicodeDecodeError as exc:
        raise NormalizedSourceLineIndexError("source content is not valid UTF-8") from exc


def normalized_utf8_line_starts(content: object) -> array[int]:
    """Return ECMAScript line-start byte offsets for exact, strictly valid UTF-8 bytes."""

    if type(content) is not bytes:
        raise NormalizedSourceLineIndexError("source content must be exact immutable bytes")
    _validate_utf8(content)

    starts = array("Q", (0,))
    cursor = 0
    while cursor < len(content):
        width = 0
        byte = content[cursor]
        if byte == 0x0D:
            width = 2 if cursor + 1 < len(content) and content[cursor + 1] == 0x0A else 1
        elif byte == 0x0A:
            width = 1
        elif (
            byte == 0xE2
            and cursor + 2 < len(content)
            and content[cursor + 1] == 0x80
            and content[cursor + 2] in {0xA8, 0xA9}
        ):
            width = 3
        if width == 0:
            cursor += 1
            continue
        if len(starts) >= MAX_NORMALIZED_SOURCE_LINES:
            raise NormalizedSourceLineIndexError("source content exceeds the supported line count")
        cursor += width
        starts.append(cursor)
    return starts
