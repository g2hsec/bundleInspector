"""Restart-safe authenticated audit chain for privileged MCP operations."""

from __future__ import annotations

import hashlib
import json
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from bundleInspector.mcp_server.contract.canonical import canonical_json_bytes
from bundleInspector.mcp_server.privileged.service import AuditEvent
from bundleInspector.storage.atomic import (
    atomic_create_or_validate_bytes,
    atomic_read_bytes,
    atomic_update_bytes,
)

_MAGIC = b"BIAP1"
_NONCE_BYTES = 12
_SCHEMA = 1
_MAX_RECORDS = 100_000
_ZERO_DIGEST = "0" * 64


class AuditJournalTamperError(ValueError):
    """The authenticated audit snapshot is malformed, corrupt, or tampered with."""


@dataclass(frozen=True)
class AuditChainRecord:
    sequence: int
    previous_digest: str
    current_digest: str
    event: AuditEvent


class DurableAuditSink:
    """Atomic sealed audit chain implementing the passive service's ``AuditSink`` protocol."""

    def __init__(self, *, path: Path, key: bytes) -> None:
        if len(key) < 32:
            raise ValueError("privileged audit key must be at least 32 bytes")
        self._path = path
        self._aead = AESGCM(key[:32])
        empty = self._seal(self._encode(()))
        atomic_create_or_validate_bytes(path, empty, self._validate_sealed)

    def record(self, event: AuditEvent) -> None:
        """Append exactly one event under the cross-process file lock."""

        def append(sealed: bytes) -> bytes:
            records = list(self._decode(self._open(sealed)))
            if len(records) >= _MAX_RECORDS:
                raise OSError("privileged audit retention limit reached")
            previous = records[-1].current_digest if records else _ZERO_DIGEST
            sequence = len(records) + 1
            digest = hashlib.sha256(
                canonical_json_bytes(
                    {
                        "sequence": sequence,
                        "previous_digest": previous,
                        "event": event.model_dump(mode="json"),
                    }
                )
            ).hexdigest()
            records.append(
                AuditChainRecord(
                    sequence=sequence,
                    previous_digest=previous,
                    current_digest=digest,
                    event=event,
                )
            )
            return self._seal(self._encode(tuple(records)))

        atomic_update_bytes(self._path, append)

    def records(self) -> tuple[AuditChainRecord, ...]:
        """Return a verified protected-side snapshot for diagnostics/tests."""
        return self._decode(self._open(atomic_read_bytes(self._path)))

    @property
    def head_digest(self) -> str:
        records = self.records()
        return records[-1].current_digest if records else _ZERO_DIGEST

    def _validate_sealed(self, sealed: bytes) -> None:
        self._decode(self._open(sealed))

    def _seal(self, plaintext: bytes) -> bytes:
        nonce = os.urandom(_NONCE_BYTES)
        return _MAGIC + nonce + self._aead.encrypt(nonce, plaintext, _MAGIC)

    def _open(self, sealed: bytes) -> bytes:
        minimum = len(_MAGIC) + _NONCE_BYTES + 16
        if len(sealed) < minimum or not sealed.startswith(_MAGIC):
            raise AuditJournalTamperError("privileged audit journal is missing its seal")
        nonce_start = len(_MAGIC)
        nonce = sealed[nonce_start : nonce_start + _NONCE_BYTES]
        ciphertext = sealed[nonce_start + _NONCE_BYTES :]
        try:
            return self._aead.decrypt(nonce, ciphertext, _MAGIC)
        except InvalidTag as exc:
            raise AuditJournalTamperError(
                "privileged audit journal failed authentication"
            ) from exc

    @staticmethod
    def _encode(records: tuple[AuditChainRecord, ...]) -> bytes:
        payload = {
            "schema": _SCHEMA,
            "records": [
                {
                    "sequence": record.sequence,
                    "previous_digest": record.previous_digest,
                    "current_digest": record.current_digest,
                    "event": record.event.model_dump(mode="json"),
                }
                for record in records
            ],
        }
        return canonical_json_bytes(payload)

    @staticmethod
    def _decode(plaintext: bytes) -> tuple[AuditChainRecord, ...]:
        try:
            payload: Any = json.loads(plaintext)
        except (UnicodeDecodeError, ValueError) as exc:
            raise AuditJournalTamperError("privileged audit payload is invalid") from exc
        if not isinstance(payload, dict) or set(payload) != {"schema", "records"}:
            raise AuditJournalTamperError("privileged audit payload is malformed")
        if payload["schema"] != _SCHEMA or not isinstance(payload["records"], list):
            raise AuditJournalTamperError("privileged audit schema is unrecognized")
        if len(payload["records"]) > _MAX_RECORDS:
            raise AuditJournalTamperError("privileged audit payload exceeds its record limit")

        decoded: list[AuditChainRecord] = []
        expected_previous = _ZERO_DIGEST
        for expected_sequence, raw in enumerate(payload["records"], start=1):
            if not isinstance(raw, dict) or set(raw) != {
                "sequence",
                "previous_digest",
                "current_digest",
                "event",
            }:
                raise AuditJournalTamperError("privileged audit record is malformed")
            sequence = raw["sequence"]
            previous = raw["previous_digest"]
            current = raw["current_digest"]
            if (
                isinstance(sequence, bool)
                or not isinstance(sequence, int)
                or sequence != expected_sequence
                or previous != expected_previous
                or not _is_digest(previous)
                or not _is_digest(current)
            ):
                raise AuditJournalTamperError("privileged audit chain is inconsistent")
            try:
                event = AuditEvent.model_validate(raw["event"])
            except ValueError as exc:
                raise AuditJournalTamperError("privileged audit event is malformed") from exc
            expected = hashlib.sha256(
                canonical_json_bytes(
                    {
                        "sequence": sequence,
                        "previous_digest": previous,
                        "event": event.model_dump(mode="json"),
                    }
                )
            ).hexdigest()
            if current != expected:
                raise AuditJournalTamperError("privileged audit record digest is invalid")
            decoded.append(
                AuditChainRecord(
                    sequence=sequence,
                    previous_digest=previous,
                    current_digest=current,
                    event=event,
                )
            )
            expected_previous = current
        return tuple(decoded)


def _is_digest(value: object) -> bool:
    return (
        isinstance(value, str)
        and len(value) == 64
        and all(char in "0123456789abcdef" for char in value)
    )
