"""Disposable encrypted dashboard fragments with a disk-backed ordinal index.

This is a command-local rendering aid, not a durable format or sanitization
authority. Only one encoded/decoded fragment is retained per operation. The
mapping has no mutable dict backing; callers may retain their own reads.
"""

from __future__ import annotations

import os
import struct
import tempfile
import threading
from collections.abc import ItemsView, Iterator, KeysView, Mapping, ValuesView
from pathlib import Path
from typing import Any, BinaryIO, NoReturn, cast

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from bundleInspector.reporter.streaming import ProjectedObject
from bundleInspector.storage.atomic import (
    UnsafePathError,
    _set_private_mode,
    _verify_regular_identity,
    safe_regular_file_stat,
)
from bundleInspector.storage.private_spool import spool_parent
from bundleInspector.storage.report_record_spool import (
    _MAX_DEPTH,
    MAX_RECORD_BYTES,
    SpoolIntegrityError,
    SpoolLimitError,
    SpoolUnsupported,
    _Decoder,
    _directory_identity,
    _Encoder,
    _OwnedFile,
)

MAX_SPOOL_BYTES = 256 * 1024 * 1024
_PAYLOAD_MAGIC = b"BI-FS\x01P"
_INDEX_MAGIC = b"BI-FS\x01I"
_FRAME = struct.Struct(">IQ")
_INDEX = struct.Struct(">QI")
_COUNT = struct.Struct(">I")
_INERT_TAGS = (b"n", b"t", b"f", b"i", b"d", b"s", b"l", b"q", b"j")


class FragmentSpoolUnsupported(SpoolUnsupported):
    """The exact inert fragment shape requires the ordinary rendering path."""


class FragmentSpoolLimitError(SpoolLimitError):
    """An encoded fragment or the complete disposable spool exceeds its quota."""


class FragmentSpoolIntegrityError(SpoolIntegrityError):
    """The owned spool is unavailable, has changed, or failed authentication."""


class _FragmentEncoder(_Encoder):
    hook_depth = _MAX_DEPTH + 1

    def value(self, value: object, depth: int = 0) -> None:
        kind = type(value)
        if value is not None and not any(
            kind is allowed for allowed in (bool, int, float, str, dict, list, tuple)
        ):
            raise FragmentSpoolUnsupported("dashboard fragment value is unsupported")
        super().value(value, depth)

    def container(self, value: object, kind: type, depth: int) -> None:
        if kind is not dict:
            super().container(value, kind, depth)
            return
        mapping = cast(dict[object, object], value)
        count = dict.__len__(mapping)
        minimum = len(self.data) + 5 + count * 2
        if minimum > self.limit:
            raise FragmentSpoolLimitError(
                size_bytes=minimum, max_bytes=self.limit, scope="record",
            )
        # The record codec's string-only dictionary tag cannot preserve JSON's
        # accepted scalar key types. A private tag keeps their exact types.
        self.write(b"j" + _COUNT.pack(count))
        for key, item in dict.items(mapping):
            self.value(key, depth + 1)
            self.value(item, depth + 1)


class _FragmentDecoder(_Decoder):
    hook_depth = _MAX_DEPTH + 1

    def value(self, depth: int = 0) -> object:
        if self.data[self.offset:self.offset + 1] not in _INERT_TAGS:
            raise FragmentSpoolIntegrityError("dashboard fragment tag is invalid")
        if self.data[self.offset:self.offset + 1] != b"j":
            return super().value(depth)
        if depth > _MAX_DEPTH:
            raise FragmentSpoolIntegrityError("dashboard fragment nesting is invalid")
        self.take(1)
        count = self.integer(4)
        if count * 2 > len(self.data) - self.offset:
            raise FragmentSpoolIntegrityError("dashboard fragment dictionary is invalid")
        result: dict[Any, Any] = {}
        for _ in range(count):
            key = self.value(depth + 1)
            try:
                if key in result:
                    raise FragmentSpoolIntegrityError("dashboard fragment keys are invalid")
                result[key] = self.value(depth + 1)
            except TypeError as exc:
                raise FragmentSpoolIntegrityError("dashboard fragment key is invalid") from exc
        return result


class _FragmentView(ProjectedObject[dict[str, Any]]):
    """Read-only mapping consumed by the internal streaming JSON walkers."""

    def __init__(self, spool: FragmentSpool) -> None:
        self._spool = spool

    def __len__(self) -> int:
        return self._spool._count_ready()

    def __bool__(self) -> bool:
        return bool(len(self))

    def __iter__(self) -> Iterator[str]:
        count = len(self)
        return (str(ordinal) for ordinal in range(count))

    def __reversed__(self) -> Iterator[str]:
        count = len(self)
        return (str(ordinal) for ordinal in range(count - 1, -1, -1))

    def _ordinal(self, key: object) -> int | None:
        count = len(self)
        if type(key) is not str or not key or len(key) > 20:
            return None
        if not key.isascii() or not key.isdecimal() or (len(key) > 1 and key[0] == "0"):
            return None
        ordinal = int(key)
        return ordinal if ordinal < count else None

    def __contains__(self, key: object) -> bool:
        return self._ordinal(key) is not None

    def __getitem__(self, key: str) -> dict[str, Any]:
        ordinal = self._ordinal(key)
        if ordinal is None:
            raise KeyError(key)
        return self._spool._read(ordinal)

    def get(self, key: str, default: Any = None) -> Any:
        ordinal = self._ordinal(key)
        return default if ordinal is None else self._spool._read(ordinal)

    def keys(self) -> KeysView[str]:
        return KeysView(self)

    def values(self) -> ValuesView[dict[str, Any]]:
        return ValuesView(self)

    def items(self) -> ItemsView[str, dict[str, Any]]:
        return ItemsView(self)

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, Mapping):
            return NotImplemented
        if len(self) != len(other):
            return False
        return all(key in other and value == other[key] for key, value in self.items())

    def __ne__(self, other: object) -> bool:
        result = self.__eq__(other)
        return NotImplemented if result is NotImplemented else not result

    @staticmethod
    def _readonly(*_args: object, **_kwargs: object) -> NoReturn:
        raise TypeError("dashboard fragment view is read-only")

    __setitem__ = __delitem__ = clear = pop = popitem = setdefault = update = __ior__ = _readonly


class FragmentSpool:
    """Own two private temporary files until the complete render is consumed.

    Quotas include both file headers, authenticated framing, ciphertext and
    fixed-width index entries. The per-fragment limit cannot exceed 8 MiB.
    ``seal`` is required before mapping operations; each lookup decodes a fresh
    value. Disk/integrity failures are fatal, never a fallback classification.
    """

    def __init__(
        self, *, max_bytes: int = MAX_SPOOL_BYTES, max_record_bytes: int = MAX_RECORD_BYTES,
    ) -> None:
        if type(max_bytes) is not int or max_bytes < 0:
            raise ValueError("max_bytes must be a non-negative integer")
        if type(max_record_bytes) is not int or not 1 <= max_record_bytes <= MAX_RECORD_BYTES:
            raise ValueError("max_record_bytes must be between 1 and 8 MiB")
        self.max_bytes = max_bytes
        self.max_record_bytes = max_record_bytes
        self.size_bytes = 0
        self._lock = threading.RLock()
        self._files: dict[str, _OwnedFile] = {}
        self._directory: Path | None = None
        self._directory_id: tuple[int, int] | None = None
        self._pins: tuple[tuple[Path, tuple[int, int]], ...] = ()
        self._closed = False
        self._failed = False
        self._sealed = False
        self._count = 0
        self._cipher: AESGCM | None = None
        self._view = _FragmentView(self)
        # The private spool area (storage.private_spool, S-5); resolve its alias once (e.g.
        # macOS /var) and pin the canonical ancestry rather than rejecting a legitimate alias.
        self._base = spool_parent().resolve(strict=True)
        self._pins = tuple(
            (path, _directory_identity(path)) for path in (self._base, *self._base.parents)
        )
        self._cipher = AESGCM(AESGCM.generate_key(bit_length=256))

    @property
    def view(self) -> _FragmentView:
        return self._view

    @property
    def closed(self) -> bool:
        return self._closed

    def _available(self, *, sealed: bool = False) -> AESGCM:
        if self._closed or self._failed or self._cipher is None:
            raise FragmentSpoolIntegrityError("dashboard fragment spool is unavailable")
        if sealed and not self._sealed:
            raise FragmentSpoolIntegrityError("dashboard fragment spool is not sealed")
        return self._cipher

    def _count_ready(self) -> int:
        with self._lock:
            self._available(sealed=True)
            return self._count

    def _directories(self) -> None:
        for path, identity in self._pins:
            if _directory_identity(path) != identity:
                raise UnsafePathError("dashboard fragment temporary ancestry changed")
        if self._directory is not None and _directory_identity(self._directory) != self._directory_id:
            raise UnsafePathError("dashboard fragment temporary directory changed")

    @staticmethod
    def _handle(owned: _OwnedFile) -> BinaryIO:
        """The open handle that every fragment passes through.

        No path is looked up for a fragment: each one is authenticated together with its place in
        the files. That the paths still name these files is checked when they are made, when the
        store is sealed and before they are removed (`_file`).
        """
        if owned.handle is None:
            raise FragmentSpoolIntegrityError("dashboard fragment spool file is unavailable")
        return owned.handle

    def _file(self, owned: _OwnedFile) -> BinaryIO:
        self._directories()
        handle = self._handle(owned)
        metadata = _verify_regular_identity(owned.path, handle.fileno())
        if (metadata.st_dev, metadata.st_ino) != owned.identity or metadata.st_size != owned.size:
            raise FragmentSpoolIntegrityError("dashboard fragment spool file changed")
        return handle

    def _create_file(self, kind: str, magic: bytes) -> _OwnedFile:
        descriptor, name = tempfile.mkstemp(prefix=f".{kind}-", suffix=".tmp", dir=self._directory)
        # Adopt the descriptor and exact pathname before any fallible inspection.
        owned = _OwnedFile(None, descriptor, Path(name), None, 0)
        self._files[kind] = owned
        metadata = os.fstat(descriptor)
        owned.identity = metadata.st_dev, metadata.st_ino
        owned.handle = os.fdopen(descriptor, "w+b", buffering=0)
        self._directories()
        _set_private_mode(descriptor, owned.path)
        _verify_regular_identity(owned.path, descriptor)
        self._write(owned.handle, magic)
        owned.size = len(magic)
        return owned

    @staticmethod
    def _write(handle: BinaryIO, value: bytes) -> None:
        if handle.write(value) != len(value):
            raise OSError("dashboard fragment spool write was incomplete")

    def append(self, fragment: dict[str, Any]) -> None:
        with self._lock:
            cipher = self._available()
            if self._sealed:
                raise FragmentSpoolIntegrityError("dashboard fragment spool is sealed")
            if type(fragment) is not dict:
                raise FragmentSpoolUnsupported("dashboard fragment root is unsupported")
            try:
                encoder = _FragmentEncoder(self.max_record_bytes)
                encoder.value(fragment)
                plaintext = bytes(encoder.data)
                del encoder
            except SpoolLimitError as exc:
                raise FragmentSpoolLimitError(
                    size_bytes=exc.size_bytes, max_bytes=exc.max_bytes, scope=exc.scope,
                ) from exc
            except SpoolUnsupported as exc:
                raise FragmentSpoolUnsupported("dashboard fragment value is unsupported") from exc
            overhead = 0 if self._files else len(_PAYLOAD_MAGIC) + len(_INDEX_MAGIC)
            total = self.size_bytes + overhead + _FRAME.size + len(plaintext) + 16 + _INDEX.size
            if total > self.max_bytes:
                raise FragmentSpoolLimitError(size_bytes=total, max_bytes=self.max_bytes, scope="total")
            try:
                if not self._files:
                    self._directories()
                if self._directory is None:
                    self._directory = Path(tempfile.mkdtemp(prefix=".bundleinspector-fragments-", dir=self._base))
                    self._directory_id = _directory_identity(self._directory)
                if not self._files:
                    self._create_file("payload", _PAYLOAD_MAGIC)
                    self._create_file("index", _INDEX_MAGIC)
                payload, index = self._files["payload"], self._files["index"]
                payload_handle = self._handle(payload)
                index_handle = self._handle(index)
                header = _FRAME.pack(len(plaintext), self._count)
                entry = _INDEX.pack(payload.size, len(plaintext))
                ciphertext = cipher.encrypt(
                    struct.pack(">IQ", 0, self._count), plaintext,
                    _PAYLOAD_MAGIC + _INDEX_MAGIC + header + entry,
                )
                del plaintext
                payload_handle.seek(payload.size)
                self._write(payload_handle, header)
                self._write(payload_handle, ciphertext)
                index_handle.seek(index.size)
                self._write(index_handle, entry)
                payload.size += _FRAME.size + len(ciphertext)
                index.size += _INDEX.size
                self._count += 1
                self.size_bytes = total
            except BaseException:
                self._failed = True
                raise

    def seal(self) -> None:
        with self._lock:
            self._available()
            try:
                self._directories()
                for owned in self._files.values():
                    self._handle(owned).flush()
                    self._file(owned)
                self._sealed = True
            except BaseException:
                self._failed = True
                raise

    def _read(self, ordinal: int) -> dict[str, Any]:
        with self._lock:
            cipher = self._available(sealed=True)
            try:
                payload, index = self._files["payload"], self._files["index"]
                handles: list[BinaryIO] = []
                for owned, magic in ((payload, _PAYLOAD_MAGIC), (index, _INDEX_MAGIC)):
                    handle = self._handle(owned)
                    if os.fstat(handle.fileno()).st_size != owned.size:
                        raise FragmentSpoolIntegrityError("dashboard fragment spool file changed")
                    handles.append(handle)
                    handle.seek(0)
                    if handle.read(len(magic)) != magic:
                        raise FragmentSpoolIntegrityError("dashboard fragment spool header changed")
                payload_handle, index_handle = handles
                index_handle.seek(len(_INDEX_MAGIC) + ordinal * _INDEX.size)
                entry = index_handle.read(_INDEX.size)
                offset, length = _INDEX.unpack(entry)
                if (
                    not 1 <= length <= self.max_record_bytes or offset < len(_PAYLOAD_MAGIC)
                    or offset + _FRAME.size + length + 16 > payload.size
                ):
                    raise FragmentSpoolIntegrityError("dashboard fragment index is invalid")
                payload_handle.seek(offset)
                header = payload_handle.read(_FRAME.size)
                if _FRAME.unpack(header) != (length, ordinal):
                    raise FragmentSpoolIntegrityError("dashboard fragment framing is invalid")
                ciphertext = payload_handle.read(length + 16)
                if len(ciphertext) != length + 16:
                    raise FragmentSpoolIntegrityError("dashboard fragment ciphertext is truncated")
                plaintext = cipher.decrypt(
                    struct.pack(">IQ", 0, ordinal), ciphertext,
                    _PAYLOAD_MAGIC + _INDEX_MAGIC + header + entry,
                )
                del ciphertext
                decoder = _FragmentDecoder(plaintext)
                fragment = decoder.value()
                if type(fragment) is not dict or decoder.offset != len(plaintext):
                    raise FragmentSpoolIntegrityError("dashboard fragment payload is invalid")
                return fragment
            except (InvalidTag, UnicodeError, struct.error, OverflowError, SpoolIntegrityError) as exc:
                self._failed = True
                raise FragmentSpoolIntegrityError("dashboard fragment authentication or codec failed") from exc
            except BaseException:
                self._failed = True
                raise

    def close(self) -> None:
        with self._lock:
            if self._closed:
                return
            self._closed = True
            self._cipher = None
            failure: BaseException | None = None
            for owned in self._files.values():
                identity_ok = False
                try:
                    self._directories()
                    descriptor = owned.handle.fileno() if owned.handle is not None else owned.descriptor
                    metadata = _verify_regular_identity(owned.path, descriptor)
                    identity = metadata.st_dev, metadata.st_ino
                    if owned.identity is None:
                        owned.identity = identity
                    identity_ok = identity == owned.identity
                    if not identity_ok:
                        raise UnsafePathError("dashboard fragment cleanup identity changed")
                except BaseException as exc:
                    failure = failure or exc
                finally:
                    try:
                        if owned.handle is not None:
                            owned.handle.close()
                        else:
                            os.close(owned.descriptor)
                        owned.descriptor = -1
                    except BaseException as exc:
                        identity_ok = False
                        failure = failure or exc
                if identity_ok:
                    try:
                        self._directories()
                        metadata = safe_regular_file_stat(owned.path)
                        if (metadata.st_dev, metadata.st_ino) != owned.identity:
                            raise UnsafePathError("dashboard fragment cleanup identity changed")
                        owned.path.unlink()
                    except BaseException as exc:
                        failure = failure or exc
            if self._directory is not None:
                try:
                    # If initial inspection failed, retry exactly this newly
                    # created empty directory; never enumerate/delete children.
                    if self._directory_id is None:
                        self._directory_id = _directory_identity(self._directory)
                    self._directories()
                    self._directory.rmdir()
                except BaseException as exc:
                    failure = failure or exc
            if failure is not None:
                raise failure

    def __enter__(self) -> FragmentSpool:
        self._available()
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()

    def __del__(self) -> None:
        try:
            self.close()
        except BaseException:
            pass


__all__ = [
    "FragmentSpool", "FragmentSpoolUnsupported", "FragmentSpoolLimitError",
    "FragmentSpoolIntegrityError",
]
