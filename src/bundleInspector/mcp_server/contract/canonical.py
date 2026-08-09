"""Deterministic canonical JSON for the privileged-MCP wire contract.

Every signed or security-critical MCP envelope is compared and digested over these exact
canonical bytes (doc 09 sec. 7.4 / 8.1, ``MCP-AI-031``). The encoding is I-JSON compatible
(RFC 7493): strict UTF-8, sorted object member names, minimal separators, finite numbers only,
exact-integer range, and no construct that could serialize two different ways.

This module is the shared serialization/parse primitive for the whole ``mcp_server.contract``
package. It performs no cryptography and touches no runtime state; the public MCP server does not
import it.
"""

from __future__ import annotations

import hashlib
import json
from typing import Any

__all__ = [
    "CanonicalizationError",
    "canonical_json_bytes",
    "canonical_json_text",
    "decoded_byte_digest",
    "parse_strict_json",
]

# I-JSON (RFC 7493) exact-integer range; larger integers are not interoperable across JSON parsers.
_MAX_SAFE_INTEGER = (1 << 53) - 1
# Maximum container nesting. Every wire DTO is shallow; this bounds parse/serialize so pathological
# nesting fails closed with a CanonicalizationError instead of an uncaught RecursionError.
_MAX_DEPTH = 64


class CanonicalizationError(ValueError):
    """Raised when a value cannot be represented as, or parsed from, canonical I-JSON."""


def _has_lone_surrogate(text: str) -> bool:
    return any("\ud800" <= character <= "\udfff" for character in text)


def _check(value: Any, path: str, depth: int = 0) -> None:
    """Validate that ``value`` is a canonical-JSON-representable I-JSON value."""
    if depth > _MAX_DEPTH:
        raise CanonicalizationError(f"nesting exceeds the maximum depth of {_MAX_DEPTH} at {path}")
    if value is None:
        return
    # bool must be handled before int because bool is an int subclass.
    if isinstance(value, bool):
        return
    if isinstance(value, int):
        if not -_MAX_SAFE_INTEGER <= value <= _MAX_SAFE_INTEGER:
            raise CanonicalizationError(f"integer at {path} exceeds the I-JSON exact-integer range")
        return
    # Floating-point numbers are rejected outright: every security-relevant numeric field must be an
    # exact integer (doc 09 sec. 7.4), and floats have no unique canonical encoding (1 vs 1.0, -0.0,
    # exponent forms), which would let equal values produce different digests.
    if isinstance(value, float):
        raise CanonicalizationError(f"floating-point number at {path}; use an exact integer")
    if isinstance(value, str):
        if _has_lone_surrogate(value):
            raise CanonicalizationError(f"lone surrogate in string at {path}")
        return
    if isinstance(value, list):
        for index, item in enumerate(value):
            _check(item, f"{path}[{index}]", depth + 1)
        return
    if isinstance(value, dict):
        for key, item in value.items():
            if not isinstance(key, str):
                raise CanonicalizationError(f"non-string object member name at {path}")
            if _has_lone_surrogate(key):
                raise CanonicalizationError(f"lone surrogate in member name at {path}")
            _check(item, f"{path}.{key}", depth + 1)
        return
    raise CanonicalizationError(f"unsupported type {type(value).__name__} at {path}")


def canonical_json_text(value: Any) -> str:
    """Return the canonical JSON text for ``value`` (sorted keys, minimal separators)."""
    _check(value, "$")
    return json.dumps(
        value,
        ensure_ascii=False,
        allow_nan=False,
        sort_keys=True,
        separators=(",", ":"),
    )


def canonical_json_bytes(value: Any) -> bytes:
    """Return the canonical UTF-8 bytes for ``value``."""
    try:
        return canonical_json_text(value).encode("utf-8")
    except UnicodeEncodeError as exc:
        raise CanonicalizationError("value contains an unencodable Unicode scalar") from exc


def decoded_byte_digest(value: Any) -> str:
    """Return the SHA-256 hex digest of the canonical bytes of ``value``.

    This is the content digest used by the ``OpaqueSignedEnvelope`` ``decoded_byte_digest`` field.
    It is a plain content hash, not one of the HMAC-scoped opaque identifiers minted elsewhere.
    """
    return hashlib.sha256(canonical_json_bytes(value)).hexdigest()


def _reject_duplicate_members(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    seen: dict[str, Any] = {}
    for key, item in pairs:
        if key in seen:
            raise CanonicalizationError(f"duplicate object member name: {key!r}")
        seen[key] = item
    return seen


def _reject_non_finite(token: str) -> Any:
    raise CanonicalizationError(f"non-finite JSON constant is not permitted: {token}")


def parse_strict_json(data: bytes) -> Any:
    """Strictly parse canonical wire bytes.

    Rejects a UTF-8 BOM, invalid UTF-8, duplicate member names, and ``NaN``/``Infinity``
    constants, then validates the I-JSON value shape. Used by the canonicalization-vector
    round-trip contract and, later, by signed-envelope verification.
    """
    if data[:3] == b"\xef\xbb\xbf":
        raise CanonicalizationError("a UTF-8 BOM is not permitted")
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise CanonicalizationError("input is not valid UTF-8") from exc
    try:
        value = json.loads(
            text,
            object_pairs_hook=_reject_duplicate_members,
            parse_constant=_reject_non_finite,
        )
    except json.JSONDecodeError as exc:
        raise CanonicalizationError("input is not valid JSON") from exc
    except RecursionError as exc:
        raise CanonicalizationError("input nesting is too deep") from exc
    _check(value, "$")
    return value
