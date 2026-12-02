"""Transient, private disk staging for an already sanitized report candidate.

This is not a report format, an authority, or a durable recovery file. One
publication worker owns the handle through encoding, re-signing and commit.
"""

from __future__ import annotations

import hashlib
import os
import tempfile
from collections.abc import Generator, Iterable
from pathlib import Path

from bundleInspector.storage.atomic import (
    UnsafePathError,
    _set_private_mode,
    _verify_regular_identity,
    ensure_safe_directory,
)

_CHUNK_BYTES = 64 * 1024
_CHUNK_CHARACTERS = 4096


class StagedPayloadSizeLimitError(ValueError):
    def __init__(self, *, size_bytes: int, max_bytes: int) -> None:
        super().__init__("staged report candidate exceeds its byte limit")
        self.size_bytes = size_bytes
        self.max_bytes = max_bytes


class StagedReportPayload:
    """A replayable bounded byte stream with a fixed size and content digest."""

    __slots__ = ("_handle", "_path", "size_bytes", "content_sha256")

    def __init__(self, directory: Path) -> None:
        directory = ensure_safe_directory(directory)
        before = os.stat(directory, follow_symlinks=False)
        handle = tempfile.NamedTemporaryFile(
            mode="w+b", prefix=".report-buffer-", suffix=".tmp", dir=directory,
        )
        self._handle = handle
        self._path = Path(handle.name)
        self.size_bytes = 0
        self.content_sha256 = ""
        try:
            after_directory = ensure_safe_directory(directory)
            after = os.stat(after_directory, follow_symlinks=False)
            if after_directory != directory or (before.st_dev, before.st_ino) != (
                after.st_dev, after.st_ino,
            ):
                raise UnsafePathError("report candidate directory changed during creation")
            _set_private_mode(handle.fileno(), self._path)
            _verify_regular_identity(self._path, handle.fileno())
        except BaseException:
            handle.close()
            raise

    @classmethod
    def prepare(
        cls, directory: Path, chunks: Iterable[str], *, max_bytes: int,
    ) -> StagedReportPayload:
        if type(max_bytes) is not int or max_bytes < 0:
            raise ValueError("max_bytes must be a non-negative integer")
        candidate = cls(directory)
        size = 0
        digest = hashlib.sha256()
        try:
            for chunk in chunks:
                if type(chunk) is not str:
                    raise TypeError("report candidate chunks must be strings")
                for offset in range(0, len(chunk), _CHUNK_CHARACTERS):
                    encoded = chunk[offset:offset + _CHUNK_CHARACTERS].encode("utf-8")
                    size += len(encoded)
                    if size <= max_bytes:
                        candidate._handle.write(encoded)
                        digest.update(encoded)
            # Continue through overflow so a later serializer error still wins,
            # and an otherwise valid oversized report reports its exact size.
            if size > max_bytes:
                raise StagedPayloadSizeLimitError(size_bytes=size, max_bytes=max_bytes)
            candidate._handle.flush()
            _verify_regular_identity(candidate._path, candidate._handle.fileno())
            candidate.size_bytes = size
            candidate.content_sha256 = digest.hexdigest()
            return candidate
        except BaseException:
            candidate.close()
            raise

    @property
    def closed(self) -> bool:
        return self._handle.closed

    @classmethod
    def prepare_bytes(
        cls, directory: Path, chunks: Iterable[bytes], *, max_bytes: int,
    ) -> StagedReportPayload:
        """Copy a byte snapshot without decoding or retaining its whole body."""
        if type(max_bytes) is not int or max_bytes < 0:
            raise ValueError("max_bytes must be a non-negative integer")
        candidate = cls(directory)
        size = 0
        digest = hashlib.sha256()
        try:
            for chunk in chunks:
                if type(chunk) is not bytes:
                    raise TypeError("report recovery chunks must be bytes")
                for offset in range(0, len(chunk), _CHUNK_BYTES):
                    part = chunk[offset:offset + _CHUNK_BYTES]
                    size += len(part)
                    if size <= max_bytes:
                        candidate._handle.write(part)
                        digest.update(part)
            if size > max_bytes:
                raise StagedPayloadSizeLimitError(size_bytes=size, max_bytes=max_bytes)
            candidate._handle.flush()
            _verify_regular_identity(candidate._path, candidate._handle.fileno())
            candidate.size_bytes = size
            candidate.content_sha256 = digest.hexdigest()
            return candidate
        except BaseException:
            candidate.close()
            raise

    def iter_bytes(self) -> Generator[bytes, None, None]:
        if not self.content_sha256 or self.closed:
            raise ValueError("report candidate is not available")
        _verify_regular_identity(self._path, self._handle.fileno())
        self._handle.seek(0)
        digest = hashlib.sha256()
        size = 0
        while chunk := self._handle.read(min(_CHUNK_BYTES, self.size_bytes - size + 1)):
            size += len(chunk)
            if size > self.size_bytes:
                raise ValueError("report candidate size changed")
            digest.update(chunk)
            yield chunk
        _verify_regular_identity(self._path, self._handle.fileno())
        if size != self.size_bytes or digest.hexdigest() != self.content_sha256:
            raise ValueError("report candidate content changed")

    def close(self) -> None:
        self._handle.close()
