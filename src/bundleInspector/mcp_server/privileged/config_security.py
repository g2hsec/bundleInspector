"""Authenticated startup-profile envelope for the default-off privileged MCP server."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import stat
from pathlib import Path
from typing import Any

from bundleInspector.mcp_server.contract.canonical import canonical_json_bytes
from bundleInspector.storage.atomic import atomic_read_bytes, atomic_write_bytes, load_or_create_key

CONFIG_SCHEMA_VERSION = "bundleinspector.privileged-config/v1"
_SIGNING_DOMAIN = b"bundleinspector.privileged-startup-config.v1\0"
_MAX_CONFIG_BYTES = 1024 * 1024


class PrivilegedConfigError(ValueError):
    """A startup profile is unsafe, unauthenticated, malformed, or unsupported."""


def create_config_key(path: Path) -> bytes:
    """Create or load the dedicated 32-byte startup-profile key at *path*."""
    key = load_or_create_key(path, length=32)
    _require_private_file(path, label="privileged config key")
    return key


def load_config_key(path: Path) -> bytes:
    """Load an existing startup-profile key without ever creating a replacement."""
    _require_private_file(path, label="privileged config key")
    key = atomic_read_bytes(path)
    if len(key) != 32:
        raise PrivilegedConfigError("privileged config key must be exactly 32 bytes")
    return key


def sign_config_payload(payload: dict[str, Any], key: bytes) -> dict[str, Any]:
    """Return a closed authenticated envelope around one startup payload."""
    if len(key) != 32:
        raise PrivilegedConfigError("privileged config key must be exactly 32 bytes")
    if not isinstance(payload, dict) or not payload:
        raise PrivilegedConfigError("privileged config payload must be a non-empty object")
    canonical = canonical_json_bytes(payload)
    if len(canonical) > _MAX_CONFIG_BYTES:
        raise PrivilegedConfigError("privileged config payload exceeds its byte limit")
    signature = hmac.new(key, _SIGNING_DOMAIN + canonical, hashlib.sha256).digest()
    return {
        "schema_version": CONFIG_SCHEMA_VERSION,
        "payload": payload,
        "signature_b64url": _b64url(signature),
    }


def write_signed_config(payload: dict[str, Any], *, path: Path, key: bytes) -> None:
    envelope = sign_config_payload(payload, key)
    atomic_write_bytes(path, canonical_json_bytes(envelope))
    _require_private_file(path, label="privileged config")


def load_signed_config(path: Path, *, key_path: Path) -> dict[str, Any]:
    """Load and authenticate a protected startup profile without trusting fields before verification."""
    _require_private_file(path, label="privileged config")
    raw = atomic_read_bytes(path)
    if len(raw) > _MAX_CONFIG_BYTES + 4096:
        raise PrivilegedConfigError("privileged config exceeds its byte limit")
    key = load_config_key(key_path)
    try:
        envelope = json.loads(raw)
    except (UnicodeDecodeError, ValueError) as exc:
        raise PrivilegedConfigError("privileged config is not valid JSON") from exc
    if not isinstance(envelope, dict) or set(envelope) != {
        "schema_version",
        "payload",
        "signature_b64url",
    }:
        raise PrivilegedConfigError("privileged config envelope is malformed")
    if envelope["schema_version"] != CONFIG_SCHEMA_VERSION:
        raise PrivilegedConfigError("privileged config schema is unsupported")
    payload = envelope["payload"]
    if not isinstance(payload, dict) or not payload:
        raise PrivilegedConfigError("privileged config payload is malformed")
    canonical = canonical_json_bytes(payload)
    expected = hmac.new(key, _SIGNING_DOMAIN + canonical, hashlib.sha256).digest()
    supplied = _decode_b64url(envelope["signature_b64url"])
    if not hmac.compare_digest(expected, supplied):
        raise PrivilegedConfigError("privileged config authentication failed")
    return payload


def _require_private_file(path: Path, *, label: str) -> None:
    try:
        metadata = os.lstat(path)
    except FileNotFoundError as exc:
        raise PrivilegedConfigError(f"{label} does not exist") from exc
    reparse_flag = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
    is_reparse = bool(getattr(metadata, "st_file_attributes", 0) & reparse_flag)
    if (
        not stat.S_ISREG(metadata.st_mode)
        or stat.S_ISLNK(metadata.st_mode)
        or is_reparse
        or metadata.st_nlink != 1
    ):
        raise PrivilegedConfigError(f"{label} must be a regular non-link file")
    # POSIX mode bits are authoritative. On Windows, the atomic storage layer still rejects reparse
    # points/hard links and creates files through a 0600 path; ACL policy remains an installation gate.
    if os.name != "nt" and metadata.st_mode & (stat.S_IRWXG | stat.S_IRWXO):
        raise PrivilegedConfigError(f"{label} permissions must be owner-only")


def _b64url(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode("ascii")


def _decode_b64url(value: object) -> bytes:
    if not isinstance(value, str) or not value.isascii() or "=" in value:
        raise PrivilegedConfigError("privileged config signature encoding is invalid")
    try:
        decoded = base64.b64decode(value + "=" * (-len(value) % 4), altchars=b"-_", validate=True)
    except (ValueError, UnicodeEncodeError) as exc:
        raise PrivilegedConfigError("privileged config signature encoding is invalid") from exc
    if len(decoded) != 32 or _b64url(decoded) != value:
        raise PrivilegedConfigError("privileged config signature encoding is invalid")
    return decoded
