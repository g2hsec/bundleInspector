"""Byte -> text decoding for JS assets, and target text -> JSON data.

Deliberately dependency-free so the parallel-worker import graph (asset_analyzer)
stays playwright/httpx-free.
"""

from __future__ import annotations

import json
import re
from typing import Any

from bundleInspector.core.web_encoding import decode_with_web_encoding, is_web_encoding_name

_ENCODING_PROBE_BYTES = 8192
_TEXT_PROBE_CHARS = 4096
_SURROGATE_CODE_POINT = re.compile("[\ud800-\udfff]")


def json_integer_value(text: str) -> int | float:
    """``parse_int`` for ``json.loads``: a JSON integer as ``JSON.parse`` reads it.

    Python refuses to convert an integer of more than ``sys.get_int_max_str_digits()`` digits, and
    ``json.loads`` lets that ValueError through as a plain ValueError, not a JSONDecodeError.
    ``JSON.parse`` reads such a number as a double, so it becomes its float value here (+/-inf
    beyond the double range). Every integer Python converts keeps its exact int value.
    """
    try:
        return int(text)
    except ValueError:
        return float(text)


def loads_json_text(text: str | bytes, **kwargs: Any) -> Any:
    """``json.loads`` for target-served JSON: one over-long integer never rejects the document.

    A manifest, source map or embedded JSON document stays readable when one of its numbers has
    more digits than Python converts (``json_integer_value``); a document with a syntax error still
    raises ``json.JSONDecodeError`` and nesting beyond the recursion limit still raises
    ``RecursionError``. Documents ``json.loads`` accepts take the unchanged fast path.
    """
    try:
        return json.loads(text, **kwargs)
    except json.JSONDecodeError:
        raise
    except ValueError:
        return json.loads(text, parse_int=json_integer_value, **kwargs)


def has_surrogate_code_point(value: str) -> bool:
    """Whether ``value`` holds a UTF-16 surrogate code point (see ``usv_text``)."""
    return not value.isascii() and _SURROGATE_CODE_POINT.search(value) is not None


def usv_text(value: str) -> str:
    """Return ``value`` as Unicode scalar values, the only text a UTF-8 output can carry.

    A JavaScript string is a sequence of UTF-16 code units, so a value decoded from JS escapes or
    from JSON (``"\\uD83D\\uDE00"``, ``"\\uD800"``) can hold surrogate code points; JSON/pydantic
    serialization and the report writers raise on them. A valid high/low pair becomes its astral
    scalar and a lone surrogate becomes U+FFFD: the WHATWG USVString conversion a browser applies
    when such a string reaches a URL, ``fetch`` or ``TextEncoder``. Any other string is returned
    unchanged (the same object).
    """
    if not has_surrogate_code_point(value):
        return value
    return value.encode("utf-16-le", "surrogatepass").decode("utf-16-le", "replace")


def _zero_ratio(values: bytes) -> float:
    """Return the NUL ratio for one sampled byte lane."""
    if not values:
        return 0.0
    return values.count(0) / len(values)


def _looks_like_text(value: str) -> bool:
    """Reject binary-looking decodes before accepting a BOM-less Unicode guess."""
    sample = value[:_TEXT_PROBE_CHARS]
    if not sample:
        return True
    disallowed = sum(
        char == "\x00" or (ord(char) < 0x20 and char not in "\t\r\n\f")
        for char in sample
    )
    return disallowed / len(sample) <= 0.02


def _decode_bomless_unicode(content: bytes) -> str | None:
    """Conservatively recognize common BOM-less UTF-16/32 byte-lane patterns."""
    if len(content) < 4:
        return None

    probe = content[:_ENCODING_PROBE_BYTES]
    lanes4 = [probe[offset::4] for offset in range(4)]
    ratios4 = [_zero_ratio(lane) for lane in lanes4]
    candidates: list[str] = []

    # ASCII-heavy JS in UTF-32 has three near-empty byte lanes. Check this before UTF-16,
    # because the same bytes can also resemble a UTF-16 stream with alternating NUL code units.
    if ratios4[1] >= 0.70 and ratios4[2] >= 0.70 and ratios4[3] >= 0.70 and ratios4[0] <= 0.20:
        candidates.append("utf-32-le")
    if ratios4[0] >= 0.70 and ratios4[1] >= 0.70 and ratios4[2] >= 0.70 and ratios4[3] <= 0.20:
        candidates.append("utf-32-be")

    even_ratio = _zero_ratio(probe[0::2])
    odd_ratio = _zero_ratio(probe[1::2])
    if odd_ratio >= 0.60 and even_ratio <= 0.20:
        candidates.append("utf-16-le")
    if even_ratio >= 0.60 and odd_ratio <= 0.20:
        candidates.append("utf-16-be")

    for encoding in candidates:
        try:
            decoded = content.decode(encoding, errors="strict")
        except (UnicodeDecodeError, ValueError):
            continue
        if _looks_like_text(decoded):
            return decoded
    return None


def decode_js_bytes(content: bytes, *, encoding: str | None = None) -> str:
    """Decode JS asset bytes to text, honoring a leading BOM.

    Falls back to UTF-8 with replacement so parsing always proceeds, but a
    UTF-16 or UTF-8-BOM bundle is decoded correctly instead of being mangled
    into U+FFFD replacement chars -- which would silently hide any secrets /
    endpoints embedded in the non-ASCII regions. For BOM-less UTF-8 (the common
    case) this is byte-for-byte identical to `content.decode("utf-8", "replace")`,
    so it does not perturb the detection-invariance gate.

    ``encoding`` is the WHATWG encoding a browser decodes this body with when it has no BOM
    (``asset_text_encoding``: the HTTP charset, the referring ``<script charset>`` or document
    encoding of a classic script). It applies after the BOM and the BOM-less UTF-16/32
    recognition; None or ``UTF-8`` keeps the UTF-8 default (FIX-RX3).
    """
    if not isinstance(content, (bytes, bytearray)):
        return str(content)
    content = bytes(content)
    if content.startswith(b"\xef\xbb\xbf"):
        return content.decode("utf-8-sig", errors="replace")
    if content.startswith((b"\xff\xfe\x00\x00", b"\x00\x00\xfe\xff")):
        # Check UTF-32 first: the little-endian BOM starts with the UTF-16LE BOM.
        return content.decode("utf-32", errors="replace")
    if content.startswith((b"\xff\xfe", b"\xfe\xff")):
        # The "utf-16" codec reads and strips the BOM to pick endianness.
        return content.decode("utf-16", errors="replace")
    decoded = _decode_bomless_unicode(content)
    if decoded is not None:
        return decoded
    if encoding is not None and encoding != "UTF-8" and is_web_encoding_name(encoding):
        return decode_with_web_encoding(content, encoding)
    return content.decode("utf-8", errors="replace")


def asset_text_encoding(asset: Any) -> str | None:
    """The declared encoding of an asset's CURRENT body, for ``decode_js_bytes(encoding=...)``.

    The download step records the WHATWG encoding of the raw body (``JSAsset.script_encoding``).
    A normalized body - ``normalized_hash`` set, the same invariant that selects the body
    everywhere else (``normalized_hash or content_hash``) - is the UTF-8 text the normalizer
    wrote, so no declared encoding applies to it.
    """
    if getattr(asset, "normalized_hash", None) is not None:
        return None
    encoding = getattr(asset, "script_encoding", None)
    return encoding if is_web_encoding_name(encoding) else None
