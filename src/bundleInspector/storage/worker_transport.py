"""Bounded, authenticated transport for trusted local analysis workers.

Only small envelopes cross the process result channel. Larger pickles live in
encrypted chunks in a fresh, run-owned directory. This is not an untrusted-pickle
API: authentication precedes deserialization, and both endpoints are trusted code.
No key is written to disk. These temporary files are not durable checkpoints.
"""

from __future__ import annotations

import hashlib
import hmac
import io
import math
import os
import pickle
import re
import shutil
import stat
import tempfile
from collections.abc import Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from typing_extensions import Buffer

from bundleInspector.storage.atomic import (
    STAGING_FILE_PREFIX,
    STAGING_FILE_SUFFIX,
    AtomicCommitError,
    _read_existing_regular_bytes_bounded,
    atomic_publish_bytes,
    ensure_safe_directory,
    safe_regular_file_stat,
)

_TOKEN = re.compile(r"[0-9a-f]{32}\Z")
_DIGEST = re.compile(r"[0-9a-f]{64}\Z")
_OWNED_FILE = re.compile(r"[0-9a-f]{32}\.(?:input|output|bootstrap)\.[0-9]{4}\.chunk\Z")
# The staging sibling of a chunk write in flight (or one a killed worker left behind). Its name
# carries no owner: see `Transport.cleanup`.
_STAGING_FILE = re.compile(
    re.escape(STAGING_FILE_PREFIX) + r"[A-Za-z0-9_]{1,64}" + re.escape(STAGING_FILE_SUFFIX) + r"\Z"
)
_OVERHEAD = 28  # nonce + AEAD tag
_ENVELOPE_RESERVE = 16 * 1024
_WRITE_CAPTURE: ContextVar[_TransportWriteCapture | None] = ContextVar(
    "worker_transport_write_capture", default=None,
)
_RESOURCE_CODES = frozenset(
    {
        "asset_payload_limit",
        "asset_result_limit",
        "asset_normalization_output_limit",
        "asset_memory_admission_limit",
        "asset_os_memory_limit",
        "asset_os_memory_limit_unavailable",
        "asset_os_memory_monitor_failed",
        "asset_worker_memory_exhausted",
        "asset_worker_crashed_under_memory_limit",
        "asset_worker_descendants_remaining",
        "asset_spill_limit",
        "asset_spill_space_limit",
        "asset_transport_integrity_failed",
        "asset_transport_unavailable",
        "asset_transport_serialization_failed",
    }
)


class WorkerResourceError(RuntimeError):
    """A fixed, source-free resource/protocol failure, not a successful empty result."""

    def __init__(self, code: str) -> None:
        self.code = code if code in _RESOURCE_CODES else "asset_transport_integrity_failed"
        super().__init__(self.code)


class TransportCleanupError(RuntimeError):
    def __init__(self) -> None:
        super().__init__("asset_transport_cleanup_failed")


@dataclass(frozen=True)
class TransportWriteSummary:
    """Source-free facts from one observed pack boundary, including failed publication."""

    direction: str
    pack_started: bool = False
    pack_completed: bool = False
    serialized_payload_bytes: int = 0
    inline_prepared_bytes: int = 0
    publication_attempts: int = 0
    published_chunks: int = 0
    published_bytes: int = 0
    failed_publications: int = 0
    uncertain_publications: int = 0
    capture_valid: bool = True


class _TransportWriteCapture:
    def __init__(self, owner: str, direction: str) -> None:
        self.owner = owner
        self.values = dict(vars(TransportWriteSummary(direction)))

    def record(self, event: str, value: int = 0) -> None:
        """Observation failure must not replace the native transport outcome."""
        try:
            if event == "start":
                if self.values["pack_started"]:
                    self.values["capture_valid"] = False
                self.values["pack_started"] = True
                self.values["serialized_payload_bytes"] = value
            elif event == "attempt":
                self.values["publication_attempts"] += 1
            elif event == "published":
                self.values["published_chunks"] += 1
                self.values["published_bytes"] += value
            elif event == "failed":
                self.values["failed_publications"] += 1
            elif event == "uncertain":
                self.values["uncertain_publications"] += 1
            elif event == "complete":
                self.values["pack_completed"] = True
                self.values["inline_prepared_bytes"] = value
        except BaseException:
            self.values["capture_valid"] = False

    def snapshot(self) -> TransportWriteSummary | None:
        try:
            return TransportWriteSummary(**self.values)
        except BaseException:
            return None


@contextmanager
def capture_transport_writes(
    owner: str, direction: str, *, enabled: bool,
) -> Iterator[_TransportWriteCapture | None]:
    """Capture one pack without changing its public signature or retaining payload bytes."""
    if not enabled:
        yield None
        return
    try:
        capture = _TransportWriteCapture(owner, direction)
        token = _WRITE_CAPTURE.set(capture)
    except BaseException:
        yield None
        return
    try:
        yield capture
    finally:
        try:
            _WRITE_CAPTURE.reset(token)
        except BaseException:
            capture.values["capture_valid"] = False


def transport_write_values(summary: TransportWriteSummary, direction: str) -> dict[str, int] | None:
    """Validate a bounded child summary before admitting only its numeric facts."""
    if type(summary) is not TransportWriteSummary or direction not in {"input", "output"}:
        return None
    if set(vars(summary)) != {
        "direction", "pack_started", "pack_completed", "serialized_payload_bytes",
        "inline_prepared_bytes", "publication_attempts", "published_chunks", "published_bytes",
        "failed_publications", "uncertain_publications", "capture_valid",
    }:
        return None
    if (
        summary.direction != direction or summary.capture_valid is not True
        or type(summary.pack_started) is not bool or type(summary.pack_completed) is not bool
    ):
        return None
    names = (
        "serialized_payload_bytes", "inline_prepared_bytes", "publication_attempts",
        "published_chunks", "published_bytes", "failed_publications", "uncertain_publications",
    )
    values = {name: getattr(summary, name) for name in names}
    if any(type(value) is not int or not 0 <= value <= 257 * 1024 * 1024 for value in values.values()):
        return None
    if (
        summary.publication_attempts > 4096
        or summary.publication_attempts != (
            summary.published_chunks + summary.failed_publications + summary.uncertain_publications
        )
        or summary.failed_publications + summary.uncertain_publications > 1
        or summary.serialized_payload_bytes > 256 * 1024 * 1024
        or summary.inline_prepared_bytes > summary.serialized_payload_bytes
        or summary.published_bytes > summary.serialized_payload_bytes + _OVERHEAD * summary.published_chunks
        or (summary.published_chunks == 0) != (summary.published_bytes == 0)
        or summary.published_bytes < (_OVERHEAD + 1) * summary.published_chunks
    ):
        return None
    if not summary.pack_started:
        if summary.pack_completed or any(values.values()):
            return None
    elif summary.serialized_payload_bytes == 0:
        return None
    if summary.pack_completed:
        if summary.failed_publications or summary.uncertain_publications:
            return None
        if summary.inline_prepared_bytes:
            if summary.inline_prepared_bytes != summary.serialized_payload_bytes or summary.publication_attempts:
                return None
        elif (
            summary.published_chunks == 0
            or summary.published_bytes != summary.serialized_payload_bytes + _OVERHEAD * summary.published_chunks
        ):
            return None
    elif summary.inline_prepared_bytes:
        return None
    return {"packs_started": int(summary.pack_started), "packs_completed": int(summary.pack_completed), **values}


class _BoundedBuffer(io.BytesIO):
    def __init__(self, limit: int, code: str) -> None:
        super().__init__()
        self.limit, self.code = limit, code

    def write(self, value: Buffer, /) -> int:
        if memoryview(value).nbytes > self.limit - self.tell():
            raise WorkerResourceError(self.code)
        return super().write(value)


class _CountingWriter:
    def __init__(self, limit: int) -> None:
        self.limit, self.size = limit, 0

    def write(self, value: bytes) -> int:
        count = memoryview(value).nbytes
        if count > self.limit - self.size:
            raise WorkerResourceError("asset_payload_limit")
        self.size += count
        return count


def bounded_size(value: Any, limit: int) -> int:
    """Count a candidate without retaining a serialized body while it waits."""
    output = _CountingWriter(limit)
    try:
        pickle.Pickler(output, protocol=5).dump(value)
        return output.size
    except WorkerResourceError:
        raise
    except Exception:
        raise WorkerResourceError("asset_transport_serialization_failed") from None


def bounded_dumps(value: Any, limit: int, *, result: bool = False) -> bytes:
    """Reject during serialization, not after allocating an unlimited pickle."""
    buffer = _BoundedBuffer(limit, "asset_result_limit" if result else "asset_payload_limit")
    try:
        pickle.Pickler(buffer, protocol=5).dump(value)
        return buffer.getvalue()
    except WorkerResourceError:
        raise
    except Exception:
        raise WorkerResourceError("asset_transport_serialization_failed") from None


@dataclass(frozen=True)
class TransportPolicy:
    ipc_bytes: int = 2 * 1024 * 1024
    payload_bytes: int = 64 * 1024 * 1024
    chunk_bytes: int = 1024 * 1024
    free_reserve_bytes: int = 2 * 1024 * 1024 * 1024
    free_reserve_fraction: float = 0.1

    def __post_init__(self) -> None:
        if type(self.ipc_bytes) is not int or not 32768 <= self.ipc_bytes <= 2 * 1024 * 1024:
            raise ValueError("ipc_bytes_invalid")
        if type(self.payload_bytes) is not int or not 1 <= self.payload_bytes <= 256 * 1024 * 1024:
            raise ValueError("payload_bytes_invalid")
        if type(self.chunk_bytes) is not int or not 1 <= self.chunk_bytes <= 1024 * 1024:
            raise ValueError("chunk_bytes_invalid")
        if math.ceil(self.payload_bytes / self.chunk_bytes) > 4096:
            raise ValueError("chunk_count_invalid")
        if type(self.free_reserve_bytes) is not int or self.free_reserve_bytes < 0:
            raise ValueError("free_reserve_bytes_invalid")
        if (
            type(self.free_reserve_fraction) not in (int, float)
            or not math.isfinite(self.free_reserve_fraction)
            or not 0 <= self.free_reserve_fraction < 1
        ):
            raise ValueError("free_reserve_fraction_invalid")

    @property
    def inline_bytes(self) -> int:
        return self.ipc_bytes - _ENVELOPE_RESERVE

    def disk_bytes(self, size: int) -> int:
        if size <= self.inline_bytes:
            return 0
        return size + math.ceil(size / self.chunk_bytes) * _OVERHEAD

    @property
    def write_reserve(self) -> int:
        # Atomic publication temporarily holds one extra ciphertext chunk.
        return self.chunk_bytes + _OVERHEAD


@dataclass(frozen=True)
class Transfer:
    owner: str
    direction: str
    size: int
    count: int
    digest: str
    signature: bytes = field(repr=False)
    inline: bytes | None = field(default=None, repr=False)


@dataclass(frozen=True)
class Transport:
    root: Path
    device: int
    inode: int
    key: bytes = field(repr=False)
    policy: TransportPolicy

    @classmethod
    def create(cls, parent: Path, policy: TransportPolicy) -> Transport:
        try:
            parent = ensure_safe_directory(parent)
            root = Path(tempfile.mkdtemp(prefix="worker-", dir=parent))
            metadata = root.lstat()
            return cls(root, metadata.st_dev, metadata.st_ino, os.urandom(32), policy)
        except Exception:
            raise WorkerResourceError("asset_transport_unavailable") from None

    def _validate_root(self) -> None:
        metadata = self.root.lstat()
        if (
            not stat.S_ISDIR(metadata.st_mode)
            or stat.S_ISLNK(metadata.st_mode)
            or getattr(metadata, "st_file_attributes", 0) & 0x400
            or (metadata.st_dev, metadata.st_ino) != (self.device, self.inode)
        ):
            raise WorkerResourceError("asset_transport_integrity_failed")

    def retained_bytes(self) -> int:
        """Observed sealed-file lengths at this boundary, excluding temporary files."""
        self._validate_root()
        total = 0
        with os.scandir(self.root) as entries:
            for entry in entries:
                if _OWNED_FILE.fullmatch(entry.name) is None:
                    continue
                try:
                    metadata = entry.stat(follow_symlinks=False)
                except FileNotFoundError:
                    # An owning slot completed cleanup between listing and stat.
                    continue
                if not stat.S_ISREG(metadata.st_mode) or getattr(metadata, "st_file_attributes", 0) & 0x400:
                    raise WorkerResourceError("asset_transport_integrity_failed")
                total += metadata.st_size
        self._validate_root()
        return total

    @staticmethod
    def _identity(owner: str, direction: str, size: int, count: int, digest: str) -> bytes:
        return f"v1:{owner}:{direction}:{size}:{count}:{digest}".encode("ascii")

    def _path(self, owner: str, direction: str, index: int) -> Path:
        return self.root / f"{owner}.{direction}.{index:04d}.chunk"

    def pack(self, raw: bytes, owner: str, direction: str) -> Transfer:
        if (
            type(owner) is not str
            or not _TOKEN.fullmatch(owner)
            or direction not in {"input", "output", "bootstrap"}
            or type(raw) is not bytes
            or not 0 < len(raw) <= self.policy.payload_bytes
        ):
            raise WorkerResourceError("asset_transport_integrity_failed")
        capture = _WRITE_CAPTURE.get()
        if capture is not None and (
            capture.owner != owner or capture.values["direction"] != direction
        ):
            capture = None
        if capture is not None:
            capture.record("start", len(raw))
        inline = len(raw) <= self.policy.inline_bytes
        count = 0 if inline else math.ceil(len(raw) / self.policy.chunk_bytes)
        digest = hashlib.sha256(raw).hexdigest()
        identity = self._identity(owner, direction, len(raw), count, digest)
        signature = hmac.digest(self.key, identity, "sha256")
        transfer = Transfer(
            owner, direction, len(raw), count, digest, signature, raw if inline else None
        )
        try:
            self._validate_root()
            from cryptography.hazmat.primitives.ciphers.aead import AESGCM

            cipher = AESGCM(self.key)
            for index in range(count):
                self._validate_root()
                chunk = raw[index * self.policy.chunk_bytes : (index + 1) * self.policy.chunk_bytes]
                usage = shutil.disk_usage(self.root)
                reserve = max(
                    self.policy.free_reserve_bytes,
                    int(usage.total * self.policy.free_reserve_fraction),
                )
                if usage.free - len(chunk) - _OVERHEAD < reserve:
                    raise WorkerResourceError("asset_spill_space_limit")
                nonce = os.urandom(12)
                sealed = nonce + cipher.encrypt(nonce, chunk, identity + f":{index}".encode())
                if capture is not None:
                    capture.record("attempt")
                try:
                    atomic_publish_bytes(self._path(owner, direction, index), sealed)
                except AtomicCommitError:
                    if capture is not None:
                        capture.record("uncertain")
                    raise
                except BaseException:
                    if capture is not None:
                        capture.record("failed")
                    raise
                else:
                    if capture is not None:
                        capture.record("published", len(sealed))
                self._validate_root()
            # Including the descriptor in an executor wrapper must still fit the
            # policy. The reserved 16 KiB covers the fixed wrapper/bootstrap fields.
            bounded_dumps(transfer, self.policy.ipc_bytes - 8192)
            if capture is not None:
                capture.record("complete", len(raw) if inline else 0)
            return transfer
        except WorkerResourceError:
            raise
        except Exception:
            raise WorkerResourceError("asset_transport_unavailable") from None

    def unpack(self, transfer: Transfer, owner: str, direction: str) -> Any:
        """Validate ownership, shape, limits and authentication before pickle.loads."""
        policy = self.policy
        if (
            type(transfer) is not Transfer
            or type(transfer.owner) is not str
            or not _TOKEN.fullmatch(transfer.owner)
            or transfer.owner != owner
            or transfer.direction != direction
            or direction not in {"input", "output", "bootstrap"}
            or type(transfer.size) is not int
            or not 0 < transfer.size <= policy.payload_bytes
            or type(transfer.count) is not int
            or type(transfer.digest) is not str
            or not _DIGEST.fullmatch(transfer.digest)
            or type(transfer.signature) is not bytes
            or len(transfer.signature) != 32
        ):
            raise WorkerResourceError("asset_transport_integrity_failed")
        inline = transfer.inline is not None
        expected_count = 0 if inline else math.ceil(transfer.size / policy.chunk_bytes)
        if (
            transfer.count != expected_count
            or (
                inline
                and (
                    type(transfer.inline) is not bytes
                    or len(transfer.inline) != transfer.size
                    or transfer.size > policy.inline_bytes
                )
            )
            or (not inline and transfer.size <= policy.inline_bytes)
        ):
            raise WorkerResourceError("asset_transport_integrity_failed")
        identity = self._identity(owner, direction, transfer.size, transfer.count, transfer.digest)
        if not hmac.compare_digest(transfer.signature, hmac.digest(self.key, identity, "sha256")):
            raise WorkerResourceError("asset_transport_integrity_failed")
        try:
            self._validate_root()
            if inline:
                raw = transfer.inline
            else:
                from cryptography.hazmat.primitives.ciphers.aead import AESGCM

                output = _BoundedBuffer(policy.payload_bytes, "asset_result_limit")
                cipher = AESGCM(self.key)
                for index in range(transfer.count):
                    self._validate_root()
                    expected = min(policy.chunk_bytes, transfer.size - index * policy.chunk_bytes)
                    sealed = _read_existing_regular_bytes_bounded(
                        self._path(owner, direction, index),
                        max_bytes=expected + _OVERHEAD,
                    )
                    self._validate_root()
                    if len(sealed) != expected + _OVERHEAD:
                        raise WorkerResourceError("asset_transport_integrity_failed")
                    output.write(
                        cipher.decrypt(sealed[:12], sealed[12:], identity + f":{index}".encode())
                    )
                raw = output.getvalue()
            if (
                raw is None
                or len(raw) != transfer.size
                or hashlib.sha256(raw).hexdigest() != transfer.digest
            ):
                raise WorkerResourceError("asset_transport_integrity_failed")
            return pickle.loads(raw)
        except Exception:
            raise WorkerResourceError("asset_transport_integrity_failed") from None

    def cleanup(self, owner: str | None = None) -> None:
        """Remove only this run's known temporary files; never recurse into a path.

        A staging sibling names no owner. While slots run it belongs to another write in flight,
        which publishes or removes it, so an owner's cleanup leaves it. The whole-transport cleanup
        runs after every slot settled and removes one a killed worker left behind.
        """
        if owner is not None and (type(owner) is not str or not _TOKEN.fullmatch(owner)):
            raise TransportCleanupError()
        try:
            self._validate_root()
            for path in self.root.iterdir():
                if _STAGING_FILE.fullmatch(path.name):
                    if owner is not None:
                        continue
                elif not _OWNED_FILE.fullmatch(path.name):
                    raise TransportCleanupError()
                elif owner is not None and not path.name.startswith(owner + "."):
                    continue
                self._validate_root()
                safe_regular_file_stat(path)
                path.unlink()
            self._validate_root()
            if owner is None:
                self.root.rmdir()
        except Exception:
            raise TransportCleanupError() from None
