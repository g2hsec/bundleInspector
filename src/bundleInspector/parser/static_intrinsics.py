"""Bounded, non-executing evaluation of selected JavaScript intrinsics."""

from __future__ import annotations

import base64
import binascii
from dataclasses import dataclass, field
from typing import Literal

BROWSER_ATOB_INPUT_LIMIT = 16_384
BROWSER_ATOB_OUTPUT_LIMIT = 16_384

_ASCII_WHITESPACE = frozenset("\t\n\f\r ")
_BASE64_ALPHABET = frozenset(
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
)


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
