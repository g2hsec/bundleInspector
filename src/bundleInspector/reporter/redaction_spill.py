"""Bounded authenticated temporary storage for scalable report redaction.

The spill is deliberately attempt-local: its key is never persisted, filenames are random, and
every ordered record (including the terminal record) is authenticated.  The module knows nothing
about reports or findings so it cannot accidentally become publication authority.
"""

from __future__ import annotations

import heapq
import json
import os
import struct
import tempfile
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Literal, TypeAlias

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

RedactionExhaustionKind = Literal[
    "entries",
    "integrity",
    "pattern",
    "scalar",
    "spill",
    "variant",
    "wall",
]
SpillRecord: TypeAlias = tuple[str, str]

_MAGIC = b"BIRSP2\0"
_FRAME_LENGTH = struct.Struct(">I")
_MAX_CAPACITY_PROFILE_CHARS = 32
_TERMINAL = "__bundleinspector_spill_terminal_v2__"


class RedactionResourceExhausted(RuntimeError):
    """A raw-free, closed failure describing scalable redaction exhaustion."""

    _MESSAGES = {
        "entries": "redaction index entry envelope exhausted",
        "integrity": "redaction spill authentication failed",
        "pattern": "redaction single-pattern envelope exhausted",
        "scalar": "redaction section scalar envelope exhausted",
        "spill": "redaction spill envelope exhausted",
        "variant": "redaction variant envelope exhausted",
        "wall": "redaction publication time envelope exhausted",
    }

    def __init__(self, kind: RedactionExhaustionKind) -> None:
        super().__init__(self._MESSAGES[kind])
        self.kind = kind


@dataclass(frozen=True, slots=True)
class RedactionResourceEnvelopeV2:
    """Closed resource contract for the scalable publication-redaction path."""

    max_resident_bytes: int = 64 * 1024
    max_spill_bytes: int = 64 * 1024 * 1024
    max_index_entries: int = 262_144
    max_single_pattern_bytes: int = 16 * 1024
    max_variant_expansion_per_subject: int = 64
    max_scalar_bytes_per_section: int = 8 * 1024 * 1024
    max_publication_wall_seconds: int = 120
    max_section_retries: int = 1
    capacity_profile: str = "desktop"

    def __post_init__(self) -> None:
        numeric = (
            self.max_resident_bytes,
            self.max_spill_bytes,
            self.max_index_entries,
            self.max_single_pattern_bytes,
            self.max_variant_expansion_per_subject,
            self.max_scalar_bytes_per_section,
            self.max_publication_wall_seconds,
            self.max_section_retries,
        )
        if any(type(value) is not int or value <= 0 for value in numeric):
            raise ValueError("redaction resource limits must be positive integers")
        if self.max_resident_bytes < self.max_single_pattern_bytes:
            raise ValueError("resident envelope must admit one maximum-size pattern")
        if self.max_spill_bytes < self.max_resident_bytes:
            raise ValueError("spill envelope must be at least the resident envelope")
        if (
            type(self.capacity_profile) is not str
            or not self.capacity_profile
            or len(self.capacity_profile) > _MAX_CAPACITY_PROFILE_CHARS
            or not self.capacity_profile.replace("_", "").replace("-", "").isalnum()
        ):
            raise ValueError("capacity_profile must be a short portable identifier")


DEFAULT_REDACTION_RESOURCE_ENVELOPE = RedactionResourceEnvelopeV2()
LARGE_REDACTION_RESOURCE_ENVELOPE = RedactionResourceEnvelopeV2(
    max_spill_bytes=128 * 1024 * 1024,
    capacity_profile="large",
)


def redaction_resource_envelope_for_profile(
    capacity_profile: str,
) -> RedactionResourceEnvelopeV2:
    """Resolve one closed built-in capacity profile without weakening any semantic limit."""
    if capacity_profile == "desktop":
        return DEFAULT_REDACTION_RESOURCE_ENVELOPE
    if capacity_profile == "large":
        return LARGE_REDACTION_RESOURCE_ENVELOPE
    raise ValueError("unknown redaction capacity profile")


@dataclass(frozen=True, slots=True)
class SpillChunk:
    """Opaque descriptor; the random filename carries no raw-derived identity."""

    path: Path
    record_count: int
    logical_bytes: int


class AuthenticatedRedactionSpill:
    """Encrypted ordered-record chunks with quota tracking and idempotent cleanup."""

    def __init__(self, envelope: RedactionResourceEnvelopeV2) -> None:
        self.envelope = envelope
        self._temporary = tempfile.TemporaryDirectory(prefix="bundleinspector-redaction-")
        self.root = Path(self._temporary.name)
        self._cipher = AESGCM(os.urandom(32))
        self._stored_bytes = 0
        self._peak_stored_bytes = 0
        self._peak_owned_files = 0
        self._closed = False
        self._owned: set[Path] = set()

    @property
    def stored_bytes(self) -> int:
        return self._stored_bytes

    @property
    def peak_stored_bytes(self) -> int:
        """Maximum authenticated spill bytes owned by this attempt."""
        return self._peak_stored_bytes

    @property
    def peak_owned_files(self) -> int:
        """Maximum authenticated spill chunks owned by this attempt."""
        return self._peak_owned_files

    def _ensure_open(self) -> None:
        if self._closed:
            raise RedactionResourceExhausted("integrity")

    @staticmethod
    def _encode(record: SpillRecord) -> bytes:
        return json.dumps(record, ensure_ascii=True, separators=(",", ":")).encode("utf-8")

    @staticmethod
    def _decode(payload: bytes) -> SpillRecord:
        try:
            value = json.loads(payload)
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise RedactionResourceExhausted("integrity") from exc
        if (
            type(value) is not list
            or len(value) != 2
            or any(type(item) is not str for item in value)
        ):
            raise RedactionResourceExhausted("integrity")
        return value[0], value[1]

    def write_chunk(self, records: Iterable[SpillRecord], *, logical_bytes: int) -> SpillChunk:
        """Write one authenticated chunk, committing it only after its terminal frame."""
        self._ensure_open()
        if type(logical_bytes) is not int or logical_bytes < 0:
            raise ValueError("logical_bytes must be a non-negative integer")
        path = self.root / f"chunk-{os.urandom(16).hex()}.bin"
        file_id = os.urandom(16)
        count = 0
        try:
            with path.open("xb") as handle:
                handle.write(_MAGIC)
                handle.write(file_id)
                for count, record in enumerate(records, start=1):
                    plaintext = self._encode(record)
                    nonce = os.urandom(12)
                    sequence = count - 1
                    aad = _MAGIC + file_id + sequence.to_bytes(8, "big") + len(plaintext).to_bytes(8, "big")
                    ciphertext = self._cipher.encrypt(nonce, plaintext, aad)
                    handle.write(_FRAME_LENGTH.pack(len(ciphertext)))
                    handle.write(nonce)
                    handle.write(ciphertext)
                terminal = self._encode((_TERMINAL, str(count)))
                nonce = os.urandom(12)
                aad = _MAGIC + file_id + count.to_bytes(8, "big") + len(terminal).to_bytes(8, "big")
                ciphertext = self._cipher.encrypt(nonce, terminal, aad)
                handle.write(_FRAME_LENGTH.pack(len(ciphertext)))
                handle.write(nonce)
                handle.write(ciphertext)
                handle.flush()
                os.fsync(handle.fileno())
            size = path.stat().st_size
            if size > self.envelope.max_spill_bytes - self._stored_bytes:
                path.unlink(missing_ok=True)
                raise RedactionResourceExhausted("spill")
            self._stored_bytes += size
            self._owned.add(path)
            self._peak_stored_bytes = max(self._peak_stored_bytes, self._stored_bytes)
            self._peak_owned_files = max(self._peak_owned_files, len(self._owned))
            return SpillChunk(path=path, record_count=count, logical_bytes=logical_bytes)
        except RedactionResourceExhausted:
            raise
        except OSError as exc:
            path.unlink(missing_ok=True)
            raise RedactionResourceExhausted("spill") from exc

    def iter_chunk(self, chunk: SpillChunk) -> Iterator[SpillRecord]:
        """Authenticate the complete sequence before accepting its terminal boundary."""
        self._ensure_open()
        if chunk.path not in self._owned:
            raise RedactionResourceExhausted("integrity")
        try:
            with chunk.path.open("rb") as handle:
                if handle.read(len(_MAGIC)) != _MAGIC:
                    raise RedactionResourceExhausted("integrity")
                file_id = handle.read(16)
                if len(file_id) != 16:
                    raise RedactionResourceExhausted("integrity")
                sequence = 0
                while True:
                    raw_length = handle.read(_FRAME_LENGTH.size)
                    if len(raw_length) != _FRAME_LENGTH.size:
                        raise RedactionResourceExhausted("integrity")
                    (ciphertext_length,) = _FRAME_LENGTH.unpack(raw_length)
                    maximum = 12 * self.envelope.max_single_pattern_bytes + 4096
                    if ciphertext_length < 16 or ciphertext_length > maximum:
                        raise RedactionResourceExhausted("integrity")
                    nonce = handle.read(12)
                    ciphertext = handle.read(ciphertext_length)
                    if len(nonce) != 12 or len(ciphertext) != ciphertext_length:
                        raise RedactionResourceExhausted("integrity")
                    plaintext_length = ciphertext_length - 16
                    aad = (
                        _MAGIC
                        + file_id
                        + sequence.to_bytes(8, "big")
                        + plaintext_length.to_bytes(8, "big")
                    )
                    try:
                        plaintext = self._cipher.decrypt(nonce, ciphertext, aad)
                    except InvalidTag as exc:
                        raise RedactionResourceExhausted("integrity") from exc
                    record = self._decode(plaintext)
                    if record[0] == _TERMINAL:
                        if record != (_TERMINAL, str(sequence)) or handle.read(1):
                            raise RedactionResourceExhausted("integrity")
                        if sequence != chunk.record_count:
                            raise RedactionResourceExhausted("integrity")
                        return
                    if sequence >= chunk.record_count:
                        raise RedactionResourceExhausted("integrity")
                    yield record
                    sequence += 1
        except RedactionResourceExhausted:
            raise
        except OSError as exc:
            raise RedactionResourceExhausted("integrity") from exc

    def merge_sorted(
        self,
        chunks: Iterable[SpillChunk],
        *,
        key: Callable[[SpillRecord], tuple[object, ...]],
        release_consumed: bool = False,
    ) -> Iterator[SpillRecord]:
        """External merge with at most one decrypted record resident per chunk."""
        selected_chunks = tuple(chunks)
        iterators = [iter(self.iter_chunk(chunk)) for chunk in selected_chunks]
        pending: list[tuple[tuple[object, ...], int, SpillRecord]] = []
        try:
            for ordinal, iterator in enumerate(iterators):
                try:
                    record = next(iterator)
                except StopIteration:
                    if release_consumed:
                        self.release((selected_chunks[ordinal],))
                    continue
                heapq.heappush(pending, (key(record), ordinal, record))
            while pending:
                _record_key, ordinal, record = heapq.heappop(pending)
                yield record
                try:
                    following = next(iterators[ordinal])
                except StopIteration:
                    if release_consumed:
                        self.release((selected_chunks[ordinal],))
                    continue
                heapq.heappush(pending, (key(following), ordinal, following))
        finally:
            for iterator in iterators:
                close = getattr(iterator, "close", None)
                if callable(close):
                    close()

    def release(self, chunks: Iterable[SpillChunk]) -> None:
        """Release only chunks owned by this attempt and restore available quota."""
        for chunk in chunks:
            path = chunk.path
            if path not in self._owned:
                continue
            try:
                size = path.stat().st_size
            except OSError:
                size = 0
            path.unlink(missing_ok=True)
            self._owned.discard(path)
            self._stored_bytes = max(0, self._stored_bytes - size)

    def cleanup(self) -> None:
        if self._closed:
            return
        self._closed = True
        self._owned.clear()
        self._stored_bytes = 0
        self._cipher = AESGCM(os.urandom(32))
        self._temporary.cleanup()

    def __enter__(self) -> AuthenticatedRedactionSpill:
        self._ensure_open()
        return self

    def __exit__(self, *_exc: object) -> None:
        self.cleanup()

    def __del__(self) -> None:
        try:
            self.cleanup()
        except Exception:
            pass


__all__ = [
    "AuthenticatedRedactionSpill",
    "DEFAULT_REDACTION_RESOURCE_ENVELOPE",
    "LARGE_REDACTION_RESOURCE_ENVELOPE",
    "RedactionResourceEnvelopeV2",
    "RedactionResourceExhausted",
    "SpillChunk",
    "SpillRecord",
    "redaction_resource_envelope_for_profile",
]
