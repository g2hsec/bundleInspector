"""Bounded authenticated publication attempts, separate from report authority.

One lease serializes the entire attempt. Its transaction may be used by the
native report worker while the owning thread waits for that worker to settle.
No raw report values, sources, error text, or output paths enter this journal.
"""

from __future__ import annotations

import hashlib
import hmac
import json
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import asdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field

from bundleInspector.storage.atomic import (
    AtomicFileTransaction,
    _read_existing_regular_bytes_bounded,
    atomic_file_transaction,
    ensure_safe_directory,
    safe_regular_file_stat,
)
from bundleInspector.storage.checkpoint_snapshot import (
    AuthenticatedCheckpointGeneration,
    _existing_directory,
    _ExistingJobRepository,
)
from bundleInspector.storage.finding_store import ReportCommitHead
from bundleInspector.storage.identifiers import validate_portable_component

_MAX_BYTES = 16 * 1024
_DOMAIN = b"bundleinspector.publication-attempt.v1\0"
_TOKEN_DOMAIN = b"bundleinspector.publication-binding.v1\0"
_GENERATION_DOMAIN = b"bundleinspector.authenticated-checkpoint-generation.v1\0"
Digest = Annotated[str, Field(pattern=r"^[0-9a-f]{64}$", strict=True)]
Identifier = Annotated[str, Field(min_length=1, max_length=128, strict=True)]


class PublicationAttemptError(ValueError):
    """A fixed-message publication failure safe to show without source details."""


class _ClosedModel(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)


class PublicationPackagePolicy(_ClosedModel):
    """The immutable, explicit package policy for one publication attempt."""

    revision: Literal["report-package-v2"] = "report-package-v2"
    max_bytes: Annotated[int, Field(ge=1, le=1024**4, strict=True)]


class PublicationBinding(_ClosedModel):
    job_id: Identifier
    owner_ref: Digest
    checkpoint_generation: Digest
    analysis_revision: Digest
    original_report_id: Identifier
    completeness_digest: Digest
    redaction_revision: Identifier
    report_schema_revision: Literal["report-v1"] = "report-v1"
    requested_format: Literal["json", "html", "sarif"]
    locale: Literal["en", "ko"]
    allow_partial: bool
    package_policy: PublicationPackagePolicy | None = None

    def record(self) -> dict[str, object]:
        """Keep legacy binding bytes and report identities when packages are off."""
        value = self.model_dump()
        if self.package_policy is None:
            value.pop("package_policy")
        return value


class CommitReceipt(_ClosedModel):
    job_id: Identifier
    report_id: Identifier
    sequence: Annotated[int, Field(ge=1, le=(1 << 63) - 1)]
    commit_nonce: Digest
    size_bytes: Annotated[int, Field(ge=0, le=64 * 1024 * 1024)]
    content_sha256: Digest
    authentication: Digest

    @classmethod
    def from_head(cls, head: ReportCommitHead) -> CommitReceipt:
        return cls.model_validate(asdict(head))

    def matches(self, head: ReportCommitHead) -> bool:
        return self.model_dump() == asdict(head)


class PublicationAttempt(_ClosedModel):
    schema_version: Literal[1] = 1
    attempt_id: Identifier
    binding: PublicationBinding
    report_id: Identifier
    phase: Literal["planned", "prepared", "committed", "failed"] = "planned"
    error_code: Literal["source_unavailable", "publication_failed", "commit_unavailable"] | None = None
    output_state: Literal["pending", "complete", "failed"] = "pending"
    candidate: CommitReceipt | None = None
    previous: CommitReceipt | None = None
    created_at: Annotated[str, Field(max_length=64)]
    updated_at: Annotated[str, Field(max_length=64)]

    def record(self) -> dict[str, object]:
        """Preserve established defaults while projecting the additive policy."""
        value = self.model_dump()
        value["binding"] = self.binding.record()
        return value


def _canonical(value: object) -> bytes:
    return json.dumps(
        value, ensure_ascii=True, separators=(",", ":"), sort_keys=True, allow_nan=False,
    ).encode("ascii")


def _closed_pairs(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result = {}
    for name, value in pairs:
        if name in result:
            raise PublicationAttemptError("publication attempt has duplicate fields")
        result[name] = value
    return result


def _file_identity(path: Path) -> tuple[int, int, int, int]:
    value = safe_regular_file_stat(path)
    return value.st_dev, value.st_ino, value.st_size, value.st_mtime_ns


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


class PublicationAttemptLease:
    """An existing owner/key capability and one currently held journal lease."""

    def __init__(
        self, repository: _ExistingJobRepository, job_path: Path,
        job_identity: tuple[int, int], principal_id: str, attempt_id: str,
        key: bytes, key_identity: tuple[int, int, int, int], owner: bytes,
        directory: Path, directory_identity: tuple[int, int],
        transaction: AtomicFileTransaction,
    ) -> None:
        self.repository = repository
        self.job_path = job_path
        self.job_id = job_path.name
        self.principal_id = principal_id
        self.attempt_id = attempt_id
        self.path = directory / f"{attempt_id}.json"
        self._job_identity = job_identity
        self._directory_identity = directory_identity
        self._key = key
        self._key_identity = key_identity
        self._owner = owner
        self._transaction = transaction

    def validate_access(self) -> None:
        # No nested atomic locks: the lease includes its parent job directory.
        root, root_identity = _existing_directory(self.repository.base_path)
        job, job_identity = _existing_directory(self.job_path)
        directory, identity = _existing_directory(self.path.parent)
        if (
            root != self.repository.base_path or root_identity != self.repository._root_identity
            or job != self.job_path or job_identity != self._job_identity
            or directory != self.path.parent or identity != self._directory_identity
        ):
            raise PublicationAttemptError("publication storage identity changed")
        key_path = self.job_path / ".checkpoint-key"
        key = self._transaction.read_bytes(key_path, max_bytes=32)
        owner = self._transaction.read_bytes(self.job_path / ".owner", max_bytes=256)
        if (
            _file_identity(key_path) != self._key_identity
            or not hmac.compare_digest(key, self._key)
            or not hmac.compare_digest(owner, self._owner)
        ):
            raise PublicationAttemptError("publication ownership or key changed")

    def token(self, label: str, value: object) -> str:
        return hmac.new(
            self._key, _TOKEN_DOMAIN + label.encode("ascii") + b"\0" + _canonical(value),
            hashlib.sha256,
        ).hexdigest()

    def validate_generation(self, generation: AuthenticatedCheckpointGeneration) -> None:
        self.validate_access()
        if generation.job_id != self.job_id or generation.principal_id != self.principal_id:
            raise PublicationAttemptError("checkpoint publication identity does not match")
        digest = hmac.new(self._key, _GENERATION_DOMAIN, hashlib.sha256)
        for label, value in (
            ("principal", generation.principal_id), ("job", generation.job_id),
            ("envelope-size", str(generation.envelope_size_bytes)),
            ("envelope-sha256", generation.envelope_sha256),
        ):
            label_bytes, value_bytes = label.encode("ascii"), value.encode("utf-8")
            digest.update(len(label_bytes).to_bytes(2, "big"))
            digest.update(label_bytes)
            digest.update(len(value_bytes).to_bytes(8, "big"))
            digest.update(value_bytes)
        if not hmac.compare_digest(digest.hexdigest(), generation.token):
            raise PublicationAttemptError("checkpoint publication generation is unavailable")

    def read(self) -> PublicationAttempt | None:
        self.validate_access()
        try:
            encoded = self._transaction.read_bytes(self.path, max_bytes=_MAX_BYTES)
        except FileNotFoundError:
            return None
        try:
            envelope = json.loads(encoded, object_pairs_hook=_closed_pairs)
            if type(envelope) is not dict or set(envelope) != {"payload", "authentication"}:
                raise ValueError
            payload, authentication = envelope["payload"], envelope["authentication"]
            if type(payload) is not dict or type(authentication) is not str:
                raise ValueError
            if type(payload.get("schema_version")) is not int:
                raise ValueError
            expected = hmac.new(self._key, _DOMAIN + _canonical(payload), hashlib.sha256).hexdigest()
            if not hmac.compare_digest(authentication, expected):
                raise ValueError
            result = PublicationAttempt.model_validate(payload)
            self._validate_record(result)
        except (TypeError, ValueError, RecursionError, OverflowError):
            raise PublicationAttemptError("publication attempt authentication or schema is invalid") from None
        self.validate_access()
        return result

    def _validate_record(self, record: PublicationAttempt) -> None:
        for identifier in (
            record.attempt_id, record.report_id, record.binding.original_report_id,
        ):
            validate_portable_component(identifier)
        if (
            record.attempt_id != self.attempt_id or record.binding.job_id != self.job_id
            or record.binding.owner_ref != self.token("owner", [self.principal_id, self.job_id])
            or record.report_id != "publication-" + self.token(
                "report", [record.attempt_id, record.binding.record()],
            )[:32]
            or (record.phase in {"prepared", "committed"} and record.candidate is None)
            or (record.phase == "planned" and record.candidate is not None)
            or (record.previous is not None and record.candidate is None)
            or (record.candidate is not None and (
                record.candidate.job_id != self.job_id
                or record.candidate.report_id != record.report_id
            ))
            or (record.previous is not None and record.previous.job_id != self.job_id)
            or (record.candidate is not None and record.candidate.sequence != (
                record.previous.sequence + 1 if record.previous is not None else 1
            ))
            or (record.output_state == "complete" and record.phase != "committed")
        ):
            raise PublicationAttemptError("publication attempt binding is inconsistent")

    def write(self, record: PublicationAttempt) -> PublicationAttempt:
        # model_copy is intentionally revalidated; frozen roots do not validate updates.
        record = PublicationAttempt.model_validate(record.model_dump())
        self._validate_record(record)
        self.validate_access()
        payload = record.record()
        authentication = hmac.new(self._key, _DOMAIN + _canonical(payload), hashlib.sha256).hexdigest()
        encoded = _canonical({"payload": payload, "authentication": authentication})
        if len(encoded) > _MAX_BYTES:
            raise PublicationAttemptError("publication attempt exceeds its fixed limit")
        self._transaction.write_bytes(self.path, encoded)
        if self._transaction.read_bytes(self.path, max_bytes=_MAX_BYTES) != encoded:
            raise PublicationAttemptError("publication attempt readback failed")
        self.validate_access()
        return record

    def initialize(self, binding: PublicationBinding) -> PublicationAttempt:
        now = _now()
        return self.write(PublicationAttempt(
            attempt_id=self.attempt_id, binding=binding,
            report_id="publication-" + self.token(
                "report", [self.attempt_id, binding.record()],
            )[:32],
            created_at=now, updated_at=now,
        ))

    def update(self, record: PublicationAttempt, **changes: object) -> PublicationAttempt:
        return self.write(record.model_copy(update={**changes, "updated_at": _now()}))


@contextmanager
def publication_attempt_lease(
    cache_dir: Path, job_id: str, principal_id: str, attempt_id: str, *, create: bool,
) -> Iterator[PublicationAttemptLease]:
    validate_portable_component(job_id, label="job_id")
    validate_portable_component(attempt_id, label="attempt_id")
    repository = _ExistingJobRepository(cache_dir)
    job_path, job_identity = repository.assert_existing_access(job_id, principal_id)
    key_path = job_path / ".checkpoint-key"
    key_identity = _file_identity(key_path)
    key = _read_existing_regular_bytes_bounded(key_path, max_bytes=32)
    owner = _read_existing_regular_bytes_bounded(job_path / ".owner", max_bytes=256)
    if (
        len(key) != 32 or _file_identity(key_path) != key_identity
        or owner.decode("utf-8").strip() != principal_id
    ):
        raise PublicationAttemptError("publication checkpoint key is unavailable")
    directory = job_path / "publication-attempts"
    repository._assert_plain_child(directory, parent=job_path, allow_missing=create)
    if create:
        ensure_safe_directory(directory)
    directory, directory_identity = _existing_directory(directory)
    if directory.parent != job_path:
        raise PublicationAttemptError("publication directory is unavailable")
    path = directory / f"{attempt_id}.json"
    with atomic_file_transaction(
        path, include_parent_directory=True, existing_only=not create,
    ) as transaction:
        lease = PublicationAttemptLease(
            repository, job_path, job_identity, principal_id, attempt_id,
            key, key_identity, owner, directory, directory_identity, transaction,
        )
        lease.validate_access()
        yield lease
