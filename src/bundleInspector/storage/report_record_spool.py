"""Disposable encrypted core records for one native publication worker.

This is an in-process handoff, not a durable format or an authority. Its key
never leaves memory. Readers use the original owned handles and return fresh
inert model graphs; redaction proofs are deliberately not carried over.
"""

from __future__ import annotations

import os
import stat
import struct
import tempfile
import threading
from collections.abc import Callable, Generator
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone, tzinfo
from enum import Enum
from pathlib import Path
from typing import BinaryIO, cast

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from pydantic import BaseModel
from pydantic.fields import FieldInfo
from pydantic_core import SchemaValidator

from bundleInspector.storage import models
from bundleInspector.storage.atomic import (
    UnsafePathError,
    _set_private_mode,
    _verify_regular_identity,
    ensure_safe_directory,
    safe_regular_file_stat,
)

MAX_SPOOL_BYTES = 32 * 1024 * 1024 * 1024
MAX_RECORD_BYTES = 8 * 1024 * 1024
_MAX_DEPTH = 128
_KINDS = ("assets", "findings", "correlations", "clusters")
_ROOT_MODELS = (models.JSAsset, models.Finding, models.Correlation, models.Cluster)
_MODELS = (
    *_ROOT_MODELS,
    models.Evidence, models.AssetProvenance,
    models.DashboardAnalysisJoinContext, models.DashboardFindingJoinContext,
    models.FindingSourceProtectionInterval, models.SourceProtectedInterval,
    models.SourceSecretWitness, models.SourceRedactionRecipeSegment,
    models.SourceRedactionRecipe, models.SourceRedactionAuthority,
    models.SourceRedactionAuthorityV2, models.CompletenessIssue,
    models.AnalysisCompleteness, models.ReportSummary,
)
_ENUMS: tuple[type[Enum], ...] = (
    models.Severity, models.Confidence, models.Category, models.RiskTier,
    models.CompletenessStatus, models.LoadMethod, models.AssetSource, models.EdgeType,
)
_ENUM_MEMBERS = tuple(tuple(enum) for enum in _ENUMS)
_FIELDS = tuple(tuple(model.__pydantic_fields__) for model in _MODELS)
_FIELD_MAPS = tuple(model.__pydantic_fields__ for model in _MODELS)
_FIELD_OBJECTS = tuple(tuple(model.__pydantic_fields__.values()) for model in _MODELS)
_CONFIGS = tuple(dict(model.model_config) for model in _MODELS)
_CONSTRUCT = cast(Callable[..., BaseModel], BaseModel.__dict__["model_construct"].__func__)
# Older pydantic-core releases do not export TzInfo. Pin the exact native
# fixed-offset class from a constant parse; input never chooses the class.
_JSON_DATETIME = cast(datetime, SchemaValidator({"type": "datetime"}).validate_json(
    '"2000-01-01T00:00:00+01:00"',
))
_JSON_TIMEZONE_TYPE = type(_JSON_DATETIME.tzinfo)
_MAGIC = b"BI-RS\x01"
_U32 = struct.Struct(">I")
_U16 = struct.Struct(">H")
_FRAME = struct.Struct(">IQ")
_DOUBLE = struct.Struct(">d")
_DATETIME = struct.Struct(">HBBBBBIB")


class SpoolUnsupported(ValueError):
    """The inert codec cannot preserve an input shape; use the caller's fallback."""


class SpoolLimitError(ValueError):
    """A record or total encrypted-byte budget was exceeded."""

    def __init__(self, *, size_bytes: int, max_bytes: int, scope: str) -> None:
        super().__init__("report record spool exceeds its byte limit")
        self.size_bytes = size_bytes
        self.max_bytes = max_bytes
        self.scope = scope


class SpoolIntegrityError(ValueError):
    """A sealed spool or its private framing changed or is unavailable."""


def _type_index(kind: type, registry: tuple[type, ...]) -> int | None:
    # Hashing or comparing an unregistered class could invoke its metaclass.
    return next((index for index, registered in enumerate(registry) if kind is registered), None)


def _supported_model(index: int) -> None:
    model = _MODELS[index]
    field_map = model.__pydantic_fields__
    config = cast(dict[str, object], model.model_config)
    if (
        field_map is not _FIELD_MAPS[index]
        or type(field_map) is not dict
        or any(type(name) is not str for name in field_map)
        or tuple(field_map) != _FIELDS[index]
        or model.__pydantic_post_init__ is not None
        or model.__pydantic_root_model__
        or model.__new__ is not object.__new__
        or type(model.model_config) is not dict
        or any(type(name) is not str for name in model.model_config)
        or len(model.model_config) != len(_CONFIGS[index])
        or any(
            name not in config
            or type(config[name]) is not type(value)
            or config[name] != value
            for name, value in _CONFIGS[index].items()
        )
        or any(
            field is not original or type(field) is not FieldInfo
            for field, original in zip(field_map.values(), _FIELD_OBJECTS[index], strict=True)
        )
        or any(
            field.alias is not None or field.validation_alias is not None
            for field in field_map.values()
        )
    ):
        raise SpoolUnsupported("report record model hooks are unsupported")


class _Encoder:
    def __init__(self, limit: int) -> None:
        self.limit = limit
        self.data = bytearray()
        self.active: set[int] = set()

    def write(self, value: bytes | bytearray) -> None:
        size = len(self.data) + len(value)
        if size > self.limit:
            raise SpoolLimitError(size_bytes=size, max_bytes=self.limit, scope="record")
        self.data.extend(value)

    def string(self, value: str) -> None:
        self.write(b"s")
        position = len(self.data)
        self.write(b"\0\0\0\0")
        for offset in range(0, len(value), 4096):
            self.write(value[offset:offset + 4096].encode("utf-8", "surrogatepass"))
        _U32.pack_into(self.data, position, len(self.data) - position - 4)

    def timezone(self, value: tzinfo | None, depth: int) -> None:
        if value is None:
            self.write(b"n")
            return
        if type(value) is not timezone and type(value) is not _JSON_TIMEZONE_TYPE:
            raise SpoolUnsupported("report record timezone is unsupported")
        self.write(b"z")
        delta = value.utcoffset(None)
        name = value.tzname(None)
        if type(delta) is not timedelta or type(name) is not str:
            raise SpoolUnsupported("report record timezone is unsupported")
        offset = (delta.days * 86400 + delta.seconds) * 1_000_000 + delta.microseconds
        self.value(offset, depth + 1)
        self.string(name)

    def value(self, value: object, depth: int = 0) -> None:
        if depth > _MAX_DEPTH:
            raise SpoolUnsupported("report record nesting is unsupported")
        kind = type(value)
        if value is None:
            self.write(b"n")
        elif type(value) is bool:
            self.write(b"t" if value else b"f")
        elif type(value) is int:
            if int.bit_length(value) > 13_000:
                raise SpoolUnsupported("report record integer is unsupported")
            length = max(1, (int.bit_length(value) + 7) // 8)
            self.write(b"i" + bytes((value < 0,)) + _U16.pack(length))
            self.write(abs(value).to_bytes(length, "big"))
        elif type(value) is float:
            self.write(b"d" + _DOUBLE.pack(value))
        elif type(value) is str:
            self.string(value)
        elif type(value) is bytes:
            if len(value) > self.limit:
                raise SpoolLimitError(size_bytes=len(value), max_bytes=self.limit, scope="record")
            self.write(b"b" + _U32.pack(len(value)))
            self.write(value)
        elif type(value) is datetime:
            if value.tzinfo is not None and type(value.tzinfo) is not timezone and type(value.tzinfo) is not _JSON_TIMEZONE_TYPE:
                raise SpoolUnsupported("report record timezone is unsupported")
            self.write(b"D" + _DATETIME.pack(
                value.year, value.month, value.day, value.hour, value.minute,
                value.second, value.microsecond, value.fold,
            ))
            self.timezone(value.tzinfo, depth)
        elif type(value) is timezone:
            self.timezone(value, depth)
        elif kind is _JSON_TIMEZONE_TYPE:
            self.timezone(cast(tzinfo, value), depth)
        elif (enum_index := _type_index(kind, _ENUMS)) is not None:
            for index, member in enumerate(_ENUM_MEMBERS[enum_index]):
                if value is member:
                    self.write(b"e" + _U16.pack(enum_index) + _U16.pack(index))
                    return
            raise SpoolUnsupported("report record enum is unsupported")
        elif kind is dict or kind is list or kind is tuple or _type_index(kind, _MODELS) is not None:
            identity = id(value)
            if identity in self.active:
                raise SpoolUnsupported("report record cycles are unsupported")
            self.active.add(identity)
            try:
                self.container(value, kind, depth)
            finally:
                self.active.remove(identity)
        else:
            raise SpoolUnsupported("report record value is unsupported")

    def container(self, value: object, kind: type, depth: int) -> None:
        if type(value) is not kind:
            raise SpoolUnsupported("report record container type is unsupported")
        if kind is dict or kind is list or kind is tuple:
            container = cast(dict[object, object] | list[object] | tuple[object, ...], value)
            count = len(container)
            # Each element needs at least one tag; refuse impossible lengths
            # before iterating or allocating a transformed container.
            minimum = len(self.data) + 5 + count * (2 if kind is dict else 1)
            if minimum > self.limit:
                raise SpoolLimitError(size_bytes=minimum, max_bytes=self.limit, scope="record")
            self.write({dict: b"o", list: b"l", tuple: b"q"}[kind] + _U32.pack(count))
            if kind is dict:
                for key, item in dict.items(cast(dict[object, object], container)):
                    if type(key) is not str:
                        raise SpoolUnsupported("report record dictionary keys are unsupported")
                    self.string(key)
                    self.value(item, depth + 1)
            else:
                for item in container:
                    self.value(item, depth + 1)
            return
        index = _type_index(kind, _MODELS)
        if index is None:
            raise SpoolUnsupported("report record model is unsupported")
        _supported_model(index)
        values = object.__getattribute__(value, "__dict__")
        fields = _FIELDS[index]
        if (
            type(values) is not dict or any(type(name) is not str for name in values)
            or any(name not in values for name in fields)
        ):
            raise SpoolUnsupported("report record model fields are unsupported")
        extra = object.__getattribute__(value, "__pydantic_extra__")
        private = object.__getattribute__(value, "__pydantic_private__")
        if extra is not None or private is not None:
            raise SpoolUnsupported("report record model extension state is unsupported")
        field_set = object.__getattribute__(value, "__pydantic_fields_set__")
        if type(field_set) is not set or any(type(name) is not str or name not in fields for name in field_set):
            raise SpoolUnsupported("report record model field set is unsupported")
        self.write(b"m" + _U16.pack(index))
        self.write(bytes(name in field_set for name in fields))
        for name in fields:
            self.value(dict.__getitem__(values, name), depth + 1)


class _Decoder:
    def __init__(self, data: bytes) -> None:
        self.data = data
        self.offset = 0

    def take(self, count: int) -> bytes:
        if count < 0 or count > len(self.data) - self.offset:
            raise SpoolIntegrityError("report record spool value is truncated")
        start = self.offset
        self.offset += count
        return self.data[start:self.offset]

    def integer(self, width: int) -> int:
        return int.from_bytes(self.take(width), "big")

    def value(self, depth: int = 0) -> object:
        if depth > _MAX_DEPTH:
            raise SpoolIntegrityError("report record spool nesting is invalid")
        tag = self.take(1)
        if tag == b"n":
            return None
        if tag in (b"t", b"f"):
            return tag == b"t"
        if tag == b"i":
            sign = self.integer(1)
            length = self.integer(2)
            if sign > 1 or not 1 <= length <= 1625:
                raise SpoolIntegrityError("report record spool integer is invalid")
            value = self.integer(length)
            return -value if sign else value
        if tag == b"d":
            return _DOUBLE.unpack(self.take(8))[0]
        if tag in (b"s", b"b"):
            data = self.take(self.integer(4))
            return data.decode("utf-8", "surrogatepass") if tag == b"s" else data
        if tag == b"e":
            enum_index, member_index = self.integer(2), self.integer(2)
            if enum_index >= len(_ENUM_MEMBERS) or member_index >= len(_ENUM_MEMBERS[enum_index]):
                raise SpoolIntegrityError("report record spool enum is invalid")
            return _ENUM_MEMBERS[enum_index][member_index]
        if tag == b"z":
            offset, name = self.value(depth + 1), self.value(depth + 1)
            if type(offset) is not int or type(name) is not str or abs(offset) >= 86_400_000_000:
                raise SpoolIntegrityError("report record spool timezone is invalid")
            return timezone(timedelta(microseconds=offset), name)
        if tag == b"D":
            year, month, day, hour, minute, second, microsecond, fold = _DATETIME.unpack(
                self.take(_DATETIME.size)
            )
            zone = self.value(depth + 1)
            if zone is not None and type(zone) is not timezone:
                raise SpoolIntegrityError("report record spool datetime is invalid")
            return datetime(year, month, day, hour, minute, second, microsecond, tzinfo=zone, fold=fold)
        if tag in (b"l", b"q", b"o"):
            count = self.integer(4)
            if count * (2 if tag == b"o" else 1) > len(self.data) - self.offset:
                raise SpoolIntegrityError("report record spool container is invalid")
            if tag == b"o":
                result = {}
                for _ in range(count):
                    key = self.value(depth + 1)
                    if type(key) is not str or key in result:
                        raise SpoolIntegrityError("report record spool dictionary is invalid")
                    result[key] = self.value(depth + 1)
                return result
            values = [self.value(depth + 1) for _ in range(count)]
            return tuple(values) if tag == b"q" else values
        if tag == b"m":
            index = self.integer(2)
            if index >= len(_MODELS):
                raise SpoolIntegrityError("report record spool model is invalid")
            _supported_model(index)
            fields = _FIELDS[index]
            present = self.take(len(fields))
            if any(item > 1 for item in present):
                raise SpoolIntegrityError("report record spool field set is invalid")
            field_values = {name: self.value(depth + 1) for name in fields}
            return _CONSTRUCT(
                _MODELS[index], _fields_set={name for name, flag in zip(fields, present, strict=True) if flag},
                **field_values,
            )
        raise SpoolIntegrityError("report record spool tag is invalid")


@dataclass
class _OwnedFile:
    handle: BinaryIO | None
    descriptor: int
    path: Path
    identity: tuple[int, int] | None
    size: int
    count: int = 0


def _directory_identity(path: Path) -> tuple[int, int]:
    metadata = path.lstat()
    if (
        not stat.S_ISDIR(metadata.st_mode) or stat.S_ISLNK(metadata.st_mode)
        or getattr(metadata, "st_file_attributes", 0) & 0x400
    ):
        raise UnsafePathError("report record spool directory is unsafe")
    return metadata.st_dev, metadata.st_ino


class ReportRecordSpool:
    """Four sequential encrypted streams, bounded by record and total bytes.

    ``max_bytes`` counts headers, framing and ciphertext and is capped at
    32 GiB. Reads require ``seal`` and never reopen a pathname. Arbitrary
    concurrent readers may retain their own current decoded record; this is
    not an aggregate consumer-memory or process-RSS bound.
    """

    def __init__(
        self, directory: Path, *, max_bytes: int, max_record_bytes: int = MAX_RECORD_BYTES,
    ) -> None:
        if type(max_bytes) is not int or max_bytes < 0:
            raise ValueError("max_bytes must be a non-negative integer")
        if type(max_record_bytes) is not int or not 1 <= max_record_bytes <= MAX_RECORD_BYTES:
            raise ValueError("max_record_bytes must be between 1 and 8 MiB")
        self.max_bytes = min(max_bytes, MAX_SPOOL_BYTES)
        self.max_record_bytes = max_record_bytes
        self.size_bytes = 0
        self._lock = threading.RLock()
        self._files: dict[str, _OwnedFile] = {}
        self._closed = False
        self._failed = False
        self._sealed = False
        self._last_kind = -1
        self._cipher: AESGCM | None = None
        self._directory = ensure_safe_directory(Path(directory))
        self._pins = tuple(
            (path, _directory_identity(path))
            for path in (self._directory, *self._directory.parents)
        )
        self._cipher = AESGCM(AESGCM.generate_key(bit_length=256))

    @property
    def closed(self) -> bool:
        return self._closed

    def _available(self) -> AESGCM:
        if self._closed or self._failed or self._cipher is None:
            raise SpoolIntegrityError("report record spool is unavailable")
        return self._cipher

    def _directories(self) -> None:
        for path, identity in self._pins:
            if _directory_identity(path) != identity:
                raise UnsafePathError("report record spool directory changed")

    def _file(self, owned: _OwnedFile) -> BinaryIO:
        self._directories()
        handle = owned.handle
        if handle is None:
            raise SpoolIntegrityError("report record spool handle is unavailable")
        metadata = _verify_regular_identity(owned.path, handle.fileno())
        if (metadata.st_dev, metadata.st_ino) != owned.identity or metadata.st_size != owned.size:
            raise SpoolIntegrityError("report record spool file changed")
        return handle

    @staticmethod
    def _kind(kind: str) -> int:
        if type(kind) is not str or kind not in _KINDS:
            raise ValueError("unsupported report record kind")
        return _KINDS.index(kind)

    def count(self, kind: str) -> int:
        self._kind(kind)
        with self._lock:
            self._available()
            owned = self._files.get(kind)
            return owned.count if owned else 0

    def append(self, kind: str, record: BaseModel) -> None:
        index = self._kind(kind)
        with self._lock:
            cipher = self._available()
            if self._sealed or index < self._last_kind:
                raise SpoolIntegrityError("report record spool append order is invalid")
            if type(record) is not _ROOT_MODELS[index]:
                raise SpoolUnsupported("report record root model is unsupported")
            encoder = _Encoder(self.max_record_bytes)
            encoder.value(record)
            plaintext = bytes(encoder.data)
            del encoder
            owned = self._files.get(kind)
            ordinal = owned.count if owned else 0
            header = _FRAME.pack(len(plaintext), ordinal)
            file_header = _MAGIC + bytes((index,))
            frame_size = len(header) + len(plaintext) + 16
            total = self.size_bytes + frame_size + (0 if owned else len(file_header))
            if total > self.max_bytes:
                raise SpoolLimitError(size_bytes=total, max_bytes=self.max_bytes, scope="total")
            try:
                self._directories()
                if owned is None:
                    descriptor, name = tempfile.mkstemp(
                        prefix=".report-records-", suffix=".tmp", dir=self._directory,
                    )
                    path = Path(name)
                    # Adopt both outputs before a fallible fstat/fdopen step.
                    # close() can verify and retire the original descriptor
                    # even if no Python file object was constructed.
                    owned = _OwnedFile(None, descriptor, path, None, 0)
                    self._files[kind] = owned
                    metadata = os.fstat(descriptor)
                    owned.identity = metadata.st_dev, metadata.st_ino
                    owned.handle = os.fdopen(descriptor, "w+b", buffering=0)
                    handle: BinaryIO = owned.handle
                    self._directories()
                    _set_private_mode(handle.fileno(), path)
                    _verify_regular_identity(path, handle.fileno())
                    self._write(handle, file_header)
                    owned.size = len(file_header)
                handle = self._file(owned)
                ciphertext = cipher.encrypt(
                    struct.pack(">IQ", index, ordinal), plaintext, file_header + header,
                )
                del plaintext
                handle.seek(owned.size)
                self._write(handle, header)
                self._write(handle, ciphertext)
                owned.size += frame_size
                owned.count += 1
                self.size_bytes = total
                self._last_kind = index
                self._file(owned)
            except BaseException:
                self._failed = True
                raise

    @staticmethod
    def _write(handle: BinaryIO, value: bytes) -> None:
        if handle.write(value) != len(value):
            raise OSError("report record spool write was incomplete")

    def seal(self) -> None:
        with self._lock:
            self._available()
            try:
                self._directories()
                for owned in self._files.values():
                    if owned.handle is None:
                        raise SpoolIntegrityError("report record spool handle is unavailable")
                    owned.handle.flush()
                    self._file(owned)
                self._sealed = True
            except BaseException:
                self._failed = True
                raise

    def iter_records(self, kind: str) -> Generator[BaseModel, None, None]:
        index = self._kind(kind)
        with self._lock:
            self._available()
            if not self._sealed:
                raise SpoolIntegrityError("report record spool is not sealed")
            owned = self._files.get(kind)
            count = owned.count if owned else 0

        def records() -> Generator[BaseModel, None, None]:
            try:
                offset = len(_MAGIC) + 1
                with self._lock:
                    self._available()
                    self._directories()
                    if owned is not None:
                        handle = self._file(owned)
                        handle.seek(0)
                        if handle.read(offset) != _MAGIC + bytes((index,)):
                            raise SpoolIntegrityError("report record spool header changed")
                for ordinal in range(count):
                    with self._lock:
                        cipher = self._available()
                        if owned is None:
                            raise SpoolIntegrityError("report record spool stream is unavailable")
                        handle = self._file(owned)
                        handle.seek(offset)
                        header = handle.read(_FRAME.size)
                        if len(header) != _FRAME.size:
                            raise SpoolIntegrityError("report record spool frame is truncated")
                        length, stored_ordinal = _FRAME.unpack(header)
                        if (
                            stored_ordinal != ordinal or not 1 <= length <= self.max_record_bytes
                            or offset + _FRAME.size + length + 16 > owned.size
                        ):
                            raise SpoolIntegrityError("report record spool frame is invalid")
                        ciphertext = handle.read(length + 16)
                        if len(ciphertext) != length + 16:
                            raise SpoolIntegrityError("report record spool frame is truncated")
                        plaintext = cipher.decrypt(
                            struct.pack(">IQ", index, ordinal), ciphertext,
                            _MAGIC + bytes((index,)) + header,
                        )
                        del ciphertext
                        self._file(owned)
                        offset += _FRAME.size + length + 16
                    decoder = _Decoder(plaintext)
                    model = decoder.value()
                    if type(model) is not _ROOT_MODELS[index] or decoder.offset != len(plaintext):
                        raise SpoolIntegrityError("report record spool payload is invalid")
                    del decoder, plaintext
                    yield cast(BaseModel, model)
                    del model
                with self._lock:
                    self._available()
                    self._directories()
                    if owned is not None:
                        self._file(owned)
                        if offset != owned.size:
                            raise SpoolIntegrityError("report record spool has trailing records")
            except (InvalidTag, UnicodeError, struct.error, OverflowError) as exc:
                self._failed = True
                raise SpoolIntegrityError("report record spool authentication or codec failed") from exc
            except GeneratorExit:
                raise
            except BaseException:
                self._failed = True
                raise

        return records()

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
                        raise UnsafePathError("report record spool cleanup identity changed")
                except BaseException as exc:
                    if failure is None:
                        failure = exc
                finally:
                    try:
                        if owned.handle is not None:
                            owned.handle.close()
                        else:
                            os.close(owned.descriptor)
                        owned.descriptor = -1
                    except BaseException as exc:
                        identity_ok = False
                        if failure is None:
                            failure = exc
                if identity_ok:
                    try:
                        self._directories()
                        metadata = safe_regular_file_stat(owned.path)
                        if (metadata.st_dev, metadata.st_ino) != owned.identity:
                            raise UnsafePathError("report record spool cleanup identity changed")
                        owned.path.unlink()
                    except BaseException as exc:
                        if failure is None:
                            failure = exc
            if failure is not None:
                raise failure

    def __enter__(self) -> ReportRecordSpool:
        self._available()
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()

    def __del__(self) -> None:
        try:
            self.close()
        except BaseException:
            pass


__all__ = ["ReportRecordSpool", "SpoolUnsupported", "SpoolLimitError", "SpoolIntegrityError"]
