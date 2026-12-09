"""Bounded, non-executing evaluation of selected JavaScript intrinsics."""

from __future__ import annotations

import base64
import binascii
import re
import unicodedata
from dataclasses import dataclass, field
from typing import Literal

BROWSER_ATOB_INPUT_LIMIT = 16_384
BROWSER_ATOB_OUTPUT_LIMIT = 16_384

_ASCII_WHITESPACE = frozenset("\t\n\f\r ")
_BASE64_ALPHABET = frozenset(
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
)


@dataclass(frozen=True, slots=True)
class Base64TextDecode:
    status: Literal["resolved", "invalid", "input_limit", "output_limit"]
    value: str = field(default="", repr=False)
    encoding: Literal["base64", "base64url"] = "base64"
    byte_length: int = 0


def decode_base64_text(
    value: str, *, alphabet: Literal["auto", "base64", "base64url"] = "auto",
    max_input_chars: int = 8 << 20, max_output_bytes: int = 6 << 20,
) -> Base64TextDecode:
    """Decode a text carrier, accepting optional padding and ASCII MIME whitespace."""
    if alphabet not in {"auto", "base64", "base64url"}:
        raise ValueError("unknown base64 alphabet")
    if min(max_input_chars, max_output_bytes) < 0:
        raise ValueError("base64 limits must be nonnegative")
    if len(value) > max_input_chars:
        return Base64TextDecode("input_limit")
    compact = value.translate(_BASE64_WHITESPACE)
    data = compact.rstrip("=")
    padding = len(compact) - len(data)
    urlsafe = "-" in data or "_" in data
    encoding: Literal["base64", "base64url"] = "base64url" if urlsafe else "base64"
    required = -len(data) % 4
    if (not data or required == 3 or (padding and padding != required)
            or not _BASE64_DATA.fullmatch(data)
            or (urlsafe and (alphabet == "base64" or "+" in data or "/" in data))
            or (alphabet == "base64url" and ("+" in data or "/" in data))):
        return Base64TextDecode("invalid")
    if len(data) * 6 // 8 > max_output_bytes:
        return Base64TextDecode("output_limit")
    try:
        raw = base64.b64decode(data + "=" * required, altchars=b"-_" if urlsafe else None,
                               validate=True)
        decoded = raw.decode("utf-8-sig")
    except (binascii.Error, UnicodeDecodeError):
        return Base64TextDecode("invalid")
    if len(decoded) < 6 or _CONTROL.search(decoded):
        return Base64TextDecode("invalid")
    if not decoded.isascii():
        printable = sum(
            c.isspace() or unicodedata.category(c)[0] in "LMNPS"
            for c in decoded
        )
        if printable < len(decoded) * 0.95:
            return Base64TextDecode("invalid")
    return Base64TextDecode("resolved", decoded, encoding, len(raw))


_BASE64_WHITESPACE = str.maketrans("", "", "\t\n\f\r ")
_BASE64_DATA = re.compile(r"[a-zA-Z0-9+/_-]+")
_CONTROL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]")


@dataclass(frozen=True, slots=True)
class BrowserAtobDecode:
    """One exact, bounded browser ``atob`` evaluation."""

    status: Literal["resolved", "invalid", "input_limit", "output_limit"]
    value: str = field(default="", repr=False)

    @property
    def resolved(self) -> bool:
        return self.status == "resolved"


def decode_browser_atob(
    value: str,
    *,
    max_input_chars: int = BROWSER_ATOB_INPUT_LIMIT,
    max_output_chars: int = BROWSER_ATOB_OUTPUT_LIMIT,
) -> BrowserAtobDecode:
    """Decode a static string with the HTML forgiving-base64 ``atob`` contract."""

    if type(value) is not str:
        raise TypeError("browser atob input must be a string")
    if (
        type(max_input_chars) is not int
        or type(max_output_chars) is not int
        or max_input_chars < 0
        or max_output_chars < 0
    ):
        raise ValueError("browser atob limits must be non-negative integers")
    if len(value) > max_input_chars:
        return BrowserAtobDecode("input_limit")

    encoded = "".join(character for character in value if character not in _ASCII_WHITESPACE)
    if len(encoded) % 4 == 0:
        if encoded.endswith("=="):
            encoded = encoded[:-2]
        elif encoded.endswith("="):
            encoded = encoded[:-1]

    if len(encoded) % 4 == 1 or any(
        character not in _BASE64_ALPHABET for character in encoded
    ):
        return BrowserAtobDecode("invalid")

    predicted_output = (len(encoded) * 6) // 8
    if predicted_output > max_output_chars:
        return BrowserAtobDecode("output_limit")

    padded = encoded + "=" * (-len(encoded) % 4)
    try:
        decoded = base64.b64decode(padded, validate=True)
    except (binascii.Error, ValueError):
        return BrowserAtobDecode("invalid")
    if len(decoded) != predicted_output:
        return BrowserAtobDecode("invalid")
    return BrowserAtobDecode("resolved", decoded.decode("latin-1"))
