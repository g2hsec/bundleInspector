"""Read an existing authenticated checkpoint as one pinned, mutation-checked snapshot.

The captured generation remains the selected generation if a cooperating writer
later replaces checkpoint.json. This reader neither promises latest-at-publication
semantics nor provisions keys, ownership records, directories, or lock sidecars.
"""

from __future__ import annotations

import asyncio
import errno
import hashlib
import hmac
import stat
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from pathlib import Path
from typing import cast

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from pydantic import BaseModel, ValidationError

from bundleInspector.storage import models
from bundleInspector.storage.atomic import (
    UnsafePathError,
    atomic_file_transaction,
    safe_regular_file_stat,
)
from bundleInspector.storage.finding_store import (
    _CHECKPOINT_KEY_BYTES,
    _CHECKPOINT_MAGIC,
    _MAX_CHECKPOINT_BYTES,
)
from bundleInspector.storage.identifiers import is_reparse_path, validate_portable_component
from bundleInspector.storage.job_repository import JobRepository
from bundleInspector.storage.models import PipelineCheckpoint

_GENERATION_DOMAIN = b"bundleinspector.authenticated-checkpoint-generation.v1\0"
_CONTENTS_DOMAIN = b"bundleinspector.authenticated-checkpoint-contents.v1\0"
_ISSUER = object()
_MODEL_TYPES = frozenset(
    candidate
    for candidate in vars(models).values()
    if isinstance(candidate, type)
    and candidate.__module__ == models.__name__
    and issubclass(candidate, BaseModel)
)
_ENUM_TYPES = frozenset(
    candidate
    for candidate in vars(models).values()
    if isinstance(candidate, type)
    and candidate.__module__ == models.__name__
    and issubclass(candidate, Enum)
)


class CheckpointSnapshotError(ValueError):
    """The checkpoint cannot establish an unchanged authenticated snapshot."""


@dataclass(frozen=True, slots=True)
class AuthenticatedCheckpointGeneration:
    """Opaque identity and non-secret metadata of exact authenticated sealed bytes."""

    principal_id: str
    job_id: str
    token: str
    envelope_size_bytes: int
    envelope_sha256: str


@dataclass(frozen=True, slots=True)
class AuthenticatedCheckpointSnapshot:
    """A pinned checkpoint; consumers must validate it before using mutable inputs.

    Frozen metadata does not freeze the decoded Pydantic graph. validate_contents
    checks that graph against the reader-issued digest, including fields normally
    excluded by model_dump. It never reads a later checkpoint or grants authority
    to a manually constructed/replaced wrapper.
    """

    checkpoint: PipelineCheckpoint = field(repr=False)
    generation: AuthenticatedCheckpointGeneration
    _contents_digest: bytes = field(default=b"", init=False, repr=False, compare=False)
    _issuer: object | None = field(default=None, init=False, repr=False, compare=False)

    def validate_contents(self) -> None:
        if type(self) is not AuthenticatedCheckpointSnapshot or self._issuer is not _ISSUER:
            raise CheckpointSnapshotError("checkpoint snapshot was not issued by this reader")
        if (
            type(self.checkpoint) is not PipelineCheckpoint
            or self.checkpoint.job_id != self.generation.job_id
            or not hmac.compare_digest(_contents_digest(self.checkpoint), self._contents_digest)
        ):
            raise CheckpointSnapshotError(
                "checkpoint snapshot contents changed after authentication"
            )


def _contents_digest(checkpoint: PipelineCheckpoint) -> bytes:
    """Hash inert native fields without serializers, omitted fields, or a second JSON tree."""
    digest = hashlib.sha256(_CONTENTS_DOMAIN)
    active: set[int] = set()
    remaining = _MAX_CHECKPOINT_BYTES

    def add(tag: bytes, payload: bytes = b"") -> None:
        digest.update(tag)
        digest.update(len(payload).to_bytes(8, "big"))
        digest.update(payload)

    def visit(value: object) -> None:
        nonlocal remaining
        remaining -= 1
        if remaining < 0:
            raise CheckpointSnapshotError("checkpoint content validation budget exceeded")
        kind = type(value)
        if value is None:
            add(b"n")
        elif kind is bool:
            add(b"b", b"1" if value else b"0")
        elif kind is int:
            add(b"i", str(value).encode("ascii"))
        elif kind is float:
            add(b"f", cast(float, value).hex().encode("ascii"))
        elif kind is str:
            add(b"s", cast(str, value).encode("utf-8"))
        elif kind is bytes:
            add(b"y", cast(bytes, value))
        elif kind is datetime:
            add(b"d", cast(datetime, value).isoformat().encode("ascii"))
        elif kind in _ENUM_TYPES:
            add(b"e", kind.__qualname__.encode("ascii"))
            visit(cast(Enum, value).value)
        elif kind in _MODEL_TYPES or kind in (dict, list, tuple):
            identity = id(value)
            if identity in active:
                raise CheckpointSnapshotError("checkpoint content graph contains a cycle")
            active.add(identity)
            try:
                if kind in _MODEL_TYPES:
                    fields = kind.model_fields
                    values = object.__getattribute__(value, "__dict__")
                    proof = None
                    if type(values) is dict and kind is models.Finding:
                        from bundleInspector.reporter.redaction import (
                            _FINDING_REDACTION_PROOF_FIELD,
                            _has_finding_redaction_proof,
                        )

                        if _FINDING_REDACTION_PROOF_FIELD in values:
                            if not _has_finding_redaction_proof(cast(models.Finding, value)):
                                raise CheckpointSnapshotError("checkpoint finding proof is invalid")
                            proof = values[_FINDING_REDACTION_PROOF_FIELD]
                    expected = set(fields)
                    if proof is not None:
                        expected.add(_FINDING_REDACTION_PROOF_FIELD)
                    if type(values) is not dict or set(values) != expected:
                        raise CheckpointSnapshotError("checkpoint model contains unsupported state")
                    add(b"m", kind.__qualname__.encode("ascii"))
                    for name in fields:
                        visit(name)
                        visit(values[name])
                    if proof is not None:
                        # A trusted journal may reissue a verified mask capability.
                        # Bind it as well as declared fields in this mutable snapshot.
                        visit(_FINDING_REDACTION_PROOF_FIELD)
                        visit(proof)
                elif kind is dict:
                    mapping = cast(dict[object, object], value)
                    add(b"o", len(mapping).to_bytes(8, "big"))
                    for key, item in mapping.items():
                        if type(key) is not str:
                            raise CheckpointSnapshotError(
                                "checkpoint mapping contains an invalid key"
                            )
                        visit(key)
                        visit(item)
                else:
                    sequence = cast(list[object] | tuple[object, ...], value)
                    add(b"l" if kind is list else b"t", len(sequence).to_bytes(8, "big"))
                    for item in sequence:
                        visit(item)
            finally:
                active.remove(identity)
        else:
            raise CheckpointSnapshotError("checkpoint model contains an unsupported value")

    try:
        if type(checkpoint) is not PipelineCheckpoint:
            raise CheckpointSnapshotError("checkpoint model is not native")
        visit(checkpoint)
    except (AttributeError, TypeError, ValueError, RuntimeError, OverflowError, RecursionError):
        raise CheckpointSnapshotError(
            "checkpoint snapshot contents are invalid or changed"
        ) from None
    return digest.digest()


def _existing_directory(path: Path) -> tuple[Path, tuple[int, int]]:
    metadata = path.lstat()
    if is_reparse_path(path) or not stat.S_ISDIR(metadata.st_mode):
        raise UnsafePathError(
            errno.EINVAL, "checkpoint storage must be an existing plain directory", str(path)
        )
    resolved = path.resolve(strict=True)
    current = resolved.lstat()
    identity = (metadata.st_dev, metadata.st_ino)
    if (
        is_reparse_path(path)
        or not stat.S_ISDIR(current.st_mode)
        or identity != (current.st_dev, current.st_ino)
    ):
        raise UnsafePathError(errno.EINVAL, "checkpoint storage directory changed", str(path))
    return resolved, identity


class _ExistingJobRepository(JobRepository):
    def __init__(self, base_path: Path):
        self.base_path, self._root_identity = _existing_directory(base_path)
        self._public_key_path = self.base_path / ".public-view-key"

    def assert_existing_access(
        self, job_id: str, principal_id: str
    ) -> tuple[Path, tuple[int, int]]:
        root, identity = _existing_directory(self.base_path)
        if root != self.base_path or identity != self._root_identity:
            raise UnsafePathError(
                errno.EINVAL, "checkpoint cache directory changed", str(self.base_path)
            )
        job_path = self.assert_access(job_id, principal_id, existing_only=True)
        return _existing_directory(job_path)


def _generation(
    key: bytes,
    *,
    principal_id: str,
    job_id: str,
    envelope: bytes,
) -> AuthenticatedCheckpointGeneration:
    envelope_sha256 = hashlib.sha256(envelope).hexdigest()
    digest = hmac.new(key, _GENERATION_DOMAIN, hashlib.sha256)
    for label, value in (
        ("principal", principal_id),
        ("job", job_id),
        ("envelope-size", str(len(envelope))),
        ("envelope-sha256", envelope_sha256),
    ):
        label_bytes, value_bytes = label.encode("ascii"), value.encode("utf-8")
        digest.update(len(label_bytes).to_bytes(2, "big"))
        digest.update(label_bytes)
        digest.update(len(value_bytes).to_bytes(8, "big"))
        digest.update(value_bytes)
    return AuthenticatedCheckpointGeneration(
        principal_id,
        job_id,
        digest.hexdigest(),
        len(envelope),
        envelope_sha256,
    )


def read_authenticated_checkpoint_snapshot(
    cache_dir: Path,
    job_id: str,
    principal_id: str = "local",
) -> AuthenticatedCheckpointSnapshot:
    """Synchronously capture one existing authenticated checkpoint generation.

    The native checkpoint lock serializes cooperating checkpoint replacements.
    The existing key is read and rechecked within that same transaction; it is
    never returned or retained in the snapshot. Later same-key writes do not
    invalidate the already captured snapshot.
    """
    validate_portable_component(job_id, label="job_id")
    repository = _ExistingJobRepository(cache_dir)
    job_path, job_identity = repository.assert_existing_access(job_id, principal_id)
    checkpoint_path = job_path / "checkpoint.json"
    key_path = job_path / ".checkpoint-key"
    for path in (checkpoint_path, key_path):
        repository._assert_plain_child(path, parent=job_path, allow_missing=True)
        safe_regular_file_stat(path)

    with atomic_file_transaction(
        checkpoint_path,
        read_only_fallback=True,
        existing_only=True,
    ) as transaction:
        key_stat = safe_regular_file_stat(key_path)
        key = transaction.read_bytes(key_path, max_bytes=_CHECKPOINT_KEY_BYTES)
        if len(key) != _CHECKPOINT_KEY_BYTES:
            raise CheckpointSnapshotError("invalid checkpoint encryption key")
        envelope = transaction.read_bytes(checkpoint_path, max_bytes=_MAX_CHECKPOINT_BYTES)
        if (
            not envelope.startswith(_CHECKPOINT_MAGIC)
            or len(envelope) < len(_CHECKPOINT_MAGIC) + 12 + 16
        ):
            raise CheckpointSnapshotError("checkpoint is not a valid authenticated envelope")
        nonce_start = len(_CHECKPOINT_MAGIC)
        try:
            plaintext = AESGCM(key).decrypt(
                envelope[nonce_start : nonce_start + 12],
                envelope[nonce_start + 12 :],
                checkpoint_path.name.encode("ascii"),
            )
        except InvalidTag:
            raise CheckpointSnapshotError("checkpoint authentication failed") from None
        try:
            checkpoint = PipelineCheckpoint.model_validate_json(plaintext)
        except (ValidationError, ValueError):
            raise CheckpointSnapshotError("authenticated checkpoint schema is invalid") from None
        finally:
            del plaintext
        if checkpoint.job_id != job_id:
            raise CheckpointSnapshotError("authenticated checkpoint job does not match its path")
        if checkpoint.schema_version in (3, 4):
            from bundleInspector.storage.analysis_finding_journal import (
                AnalysisFindingJournal,
                JournalFindings,
            )

            journal = AnalysisFindingJournal(
                job_path / "analysis-findings", job_id=job_id,
                cipher=AESGCM(key), existing_only=True,
            )
            # This API explicitly exposes a mutable native snapshot. Authenticate
            # all referenced records before issuing its process-local digest.
            if checkpoint.schema_version == 4:
                from bundleInspector.core.terminal_analysis import hydrate_terminal_checkpoint

                checkpoint = hydrate_terminal_checkpoint(
                    checkpoint, JournalFindings(journal, checkpoint.finding_blocks),
                )
            else:
                checkpoint = checkpoint.model_copy(update={
                    "schema_version": 2,
                    "findings": list(journal.iter_findings(checkpoint.finding_blocks)),
                    "finding_blocks": [],
                })
        contents_digest = _contents_digest(checkpoint)
        generation = _generation(key, principal_id=principal_id, job_id=job_id, envelope=envelope)
        checked_key = transaction.read_bytes(key_path, max_bytes=_CHECKPOINT_KEY_BYTES)
        checked_stat = safe_regular_file_stat(key_path)
        if not hmac.compare_digest(key, checked_key) or (
            key_stat.st_dev,
            key_stat.st_ino,
            key_stat.st_size,
            key_stat.st_mtime_ns,
        ) != (
            checked_stat.st_dev,
            checked_stat.st_ino,
            checked_stat.st_size,
            checked_stat.st_mtime_ns,
        ):
            raise CheckpointSnapshotError("checkpoint encryption key changed during authentication")
        del key, checked_key, envelope

    checked_path, checked_identity = repository.assert_existing_access(job_id, principal_id)
    if checked_path != job_path or checked_identity != job_identity:
        raise UnsafePathError(errno.EINVAL, "checkpoint job directory changed", str(job_path))
    snapshot = AuthenticatedCheckpointSnapshot(checkpoint, generation)
    object.__setattr__(snapshot, "_contents_digest", contents_digest)
    object.__setattr__(snapshot, "_issuer", _ISSUER)
    return snapshot


async def load_authenticated_checkpoint(
    cache_dir: Path,
    job_id: str,
    principal_id: str = "local",
) -> AuthenticatedCheckpointSnapshot:
    """Load without collection, parser/rule work, or storage provisioning."""
    return await asyncio.to_thread(
        read_authenticated_checkpoint_snapshot,
        cache_dir,
        job_id,
        principal_id,
    )
