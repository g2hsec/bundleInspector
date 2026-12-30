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
from collections.abc import Callable, Generator, Iterable
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone, tzinfo
from enum import Enum
from itertools import compress
from operator import attrgetter, is_
from pathlib import Path
from typing import Any, BinaryIO, cast

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from pydantic import BaseModel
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
_ALIASES = attrgetter("alias", "validation_alias")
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
_INTEGER = struct.Struct(">BH")
_ENUM = struct.Struct(">HH")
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


def _supported_model(index: int) -> None:
    model = _MODELS[index]
    field_map = model.__pydantic_fields__
    config = cast(dict[str, object], model.model_config)
    if (
        field_map is not _FIELD_MAPS[index]
        or type(field_map) is not dict
        or len(field_map) != len(_FIELDS[index])
        # The registered names, field objects and settings themselves, in their order.
        or not all(map(is_, field_map, _FIELDS[index]))
        or not all(map(is_, field_map.values(), _FIELD_OBJECTS[index]))
        or any(map(_is_set, map(_ALIASES, field_map.values())))
        or model.__pydantic_post_init__ is not None
        or model.__pydantic_root_model__
        or model.__new__ is not object.__new__
        or type(config) is not dict
        or len(config) != len(_CONFIGS[index])
        or not (
            all(map(is_, config, _CONFIGS[index]))
            and all(map(is_, config.values(), _CONFIGS[index].values()))
            or _equal_config(config, _CONFIGS[index])
        )
    ):
        raise SpoolUnsupported("report record model hooks are unsupported")


def _is_set(aliases: tuple[object, object]) -> bool:
    return aliases[0] is not None or aliases[1] is not None


def _equal_config(config: dict[str, object], registered: dict[str, object]) -> bool:
    return all(type(name) is str for name in config) and all(
        name in config and type(config[name]) is type(value) and config[name] == value
        for name, value in registered.items()
    )


# Records hold a few hundred small values each and pass through this codec several times on their
# way to a report, so the loops below write and read the common ones (text, `None`, booleans, small
# numbers) without a call. Types and enum members are found by identity: hashing or comparing an
# unregistered class could invoke its metaclass.
_MODEL_INDEXES = {id(model): index for index, model in enumerate(_MODELS)}
_ENUM_TYPES = {id(kind) for kind in _ENUMS}
_ENUM_CODES = {
    id(member): b"e" + _U16.pack(index) + _U16.pack(position)
    for index, members in enumerate(_ENUM_MEMBERS) for position, member in enumerate(members)
}
_TEXT_CHUNK = 4096


def _integer_code(value: int) -> bytes:
    if int.bit_length(value) > 13_000:
        raise SpoolUnsupported("report record integer is unsupported")
    length = max(1, (int.bit_length(value) + 7) // 8)
    return b"i" + bytes((value < 0,)) + _U16.pack(length) + abs(value).to_bytes(length, "big")


_SMALL_INTEGERS = tuple(_integer_code(value) for value in range(1024))


def _check_record_size(size: int, limit: int) -> None:
    if size > limit:
        raise SpoolLimitError(size_bytes=size, max_bytes=limit, scope="record")


def _encode_text(out: bytearray, value: str, limit: int) -> None:
    """A text of any length: one that does not fit is refused before all of it is encoded."""
    out += b"s\0\0\0\0"
    position = len(out)
    _check_record_size(position, limit)
    for offset in range(0, len(value), _TEXT_CHUNK):
        chunk = value[offset:offset + _TEXT_CHUNK].encode("utf-8", "surrogatepass")
        _check_record_size(len(out) + len(chunk), limit)
        out += chunk
    _U32.pack_into(out, position - 4, len(out) - position)


def _encode_timezone(out: bytearray, value: tzinfo | None, limit: int) -> None:
    if value is None:
        out += b"n"
        return
    if type(value) is not timezone and type(value) is not _JSON_TIMEZONE_TYPE:
        raise SpoolUnsupported("report record timezone is unsupported")
    delta = value.utcoffset(None)
    name = value.tzname(None)
    if type(delta) is not timedelta or type(name) is not str:
        raise SpoolUnsupported("report record timezone is unsupported")
    out += b"z"
    out += _integer_code((delta.days * 86400 + delta.seconds) * 1_000_000 + delta.microseconds)
    _encode_text(out, name, limit)


def _container_start(value: dict[Any, Any] | list[Any] | tuple[Any, ...], size: int, limit: int) -> bytes:
    """The tag and length of a container of plain values."""
    kind = type(value)
    count = len(value)
    # Each element needs at least one tag; refuse impossible lengths before iterating or
    # allocating a transformed container.
    _check_record_size(size + 5 + count * (2 if kind is dict else 1), limit)
    return (b"o" if kind is dict else b"l" if kind is list else b"q") + _U32.pack(count)


def _model_start(value: BaseModel, index: int) -> tuple[bytes, list[object]]:
    """The tag, type and field set of a registered model, and the values of its fields."""
    _supported_model(index)
    values = object.__getattribute__(value, "__dict__")
    fields = _FIELDS[index]
    if type(values) is not dict or any(type(name) is not str for name in values):
        raise SpoolUnsupported("report record model fields are unsupported")
    try:
        items = [values[name] for name in fields]
    except KeyError:
        raise SpoolUnsupported("report record model fields are unsupported") from None
    if (
        object.__getattribute__(value, "__pydantic_extra__") is not None
        or object.__getattribute__(value, "__pydantic_private__") is not None
    ):
        raise SpoolUnsupported("report record model extension state is unsupported")
    field_set = object.__getattribute__(value, "__pydantic_fields_set__")
    if type(field_set) is not set or any(type(name) is not str or name not in fields for name in field_set):
        raise SpoolUnsupported("report record model field set is unsupported")
    return b"m" + _U16.pack(index) + bytes(name in field_set for name in fields), items


def _encode(out: bytearray, value: object, depth: int, limit: int, active: set[int]) -> None:
    """Append the encoding of ``value`` to ``out``."""
    if depth > _MAX_DEPTH:
        raise SpoolUnsupported("report record nesting is unsupported")
    kind = type(value)
    if value is None:
        out += b"n"
    elif type(value) is str:
        _encode_text(out, value, limit)
    elif type(value) is bool:
        out += b"t" if value else b"f"
    elif type(value) is int:
        out += _integer_code(value)
    elif type(value) is float:
        out += b"d" + _DOUBLE.pack(value)
    elif kind is dict or kind is list or kind is tuple or id(kind) in _MODEL_INDEXES:
        identity = id(value)
        if identity in active:
            raise SpoolUnsupported("report record cycles are unsupported")
        active.add(identity)
        try:
            if type(value) is dict:
                _encode_items(out, value, depth + 1, limit, active)
            elif type(value) is list or type(value) is tuple:
                out += _container_start(value, len(out), limit)
                _encode_values(out, value, depth + 1, limit, active)
            else:
                start, items = _model_start(cast(BaseModel, value), _MODEL_INDEXES[id(kind)])
                out += start
                _encode_values(out, items, depth + 1, limit, active)
        finally:
            active.remove(identity)
        return
    elif type(value) is bytes:
        _check_record_size(len(out) + 5 + len(value), limit)
        out += b"b" + _U32.pack(len(value))
        out += value
    elif type(value) is datetime:
        if (
            value.tzinfo is not None and type(value.tzinfo) is not timezone
            and type(value.tzinfo) is not _JSON_TIMEZONE_TYPE
        ):
            raise SpoolUnsupported("report record timezone is unsupported")
        out += b"D" + _DATETIME.pack(
            value.year, value.month, value.day, value.hour, value.minute,
            value.second, value.microsecond, value.fold,
        )
        _encode_timezone(out, value.tzinfo, limit)
    elif type(value) is timezone or kind is _JSON_TIMEZONE_TYPE:
        _encode_timezone(out, cast(tzinfo, value), limit)
    elif id(kind) in _ENUM_TYPES:
        code = _ENUM_CODES.get(id(value))
        if code is None:
            raise SpoolUnsupported("report record enum is unsupported")
        out += code
    else:
        raise SpoolUnsupported("report record value is unsupported")
    _check_record_size(len(out), limit)


def _encode_items(
    out: bytearray, value: dict[object, object], depth: int, limit: int, active: set[int],
) -> None:
    """Append a dictionary whose values lie at ``depth``."""
    out += _container_start(value, len(out), limit)
    if value and depth > _MAX_DEPTH:
        raise SpoolUnsupported("report record nesting is unsupported")
    pack = _U32.pack
    for key, item in value.items():
        if type(key) is not str:
            raise SpoolUnsupported("report record dictionary keys are unsupported")
        if len(key) <= _TEXT_CHUNK:
            text = key.encode("utf-8", "surrogatepass")
            out += b"s" + pack(len(text)) + text
        else:
            _encode_text(out, key, limit)
        if type(item) is str and len(item) <= _TEXT_CHUNK:
            text = item.encode("utf-8", "surrogatepass")
            out += b"s" + pack(len(text)) + text
        elif item is None:
            out += b"n"
        elif item is True:
            out += b"t"
        elif item is False:
            out += b"f"
        elif type(item) is int and 0 <= item < 1024:
            out += _SMALL_INTEGERS[item]
        else:
            _encode(out, item, depth, limit, active)
        if len(out) > limit:
            _check_record_size(len(out), limit)


def _encode_values(
    out: bytearray, values: list[Any] | tuple[Any, ...], depth: int, limit: int, active: set[int],
) -> None:
    """Append values that lie at ``depth``: the elements of a sequence or the fields of a model."""
    if values and depth > _MAX_DEPTH:
        raise SpoolUnsupported("report record nesting is unsupported")
    pack = _U32.pack
    for item in values:
        if type(item) is str and len(item) <= _TEXT_CHUNK:
            text = item.encode("utf-8", "surrogatepass")
            out += b"s" + pack(len(text)) + text
        elif item is None:
            out += b"n"
        elif item is True:
            out += b"t"
        elif item is False:
            out += b"f"
        elif type(item) is int and 0 <= item < 1024:
            out += _SMALL_INTEGERS[item]
        else:
            _encode(out, item, depth, limit, active)
        if len(out) > limit:
            _check_record_size(len(out), limit)


class _Encoder:
    """Encode one record. A subclass may treat the values down to ``hook_depth`` in ``value``."""

    hook_depth = -1

    def __init__(self, limit: int) -> None:
        self.limit = limit
        self.data = bytearray()
        self.active: set[int] = set()

    def write(self, value: bytes | bytearray) -> None:
        _check_record_size(len(self.data) + len(value), self.limit)
        self.data.extend(value)

    def value(self, value: object, depth: int = 0) -> None:
        kind = type(value)
        if depth >= self.hook_depth or not (
            kind is dict or kind is list or kind is tuple or id(kind) in _MODEL_INDEXES
        ):
            _encode(self.data, value, depth, self.limit, self.active)
            return
        if depth > _MAX_DEPTH:
            raise SpoolUnsupported("report record nesting is unsupported")
        identity = id(value)
        if identity in self.active:
            raise SpoolUnsupported("report record cycles are unsupported")
        self.active.add(identity)
        try:
            self.container(value, kind, depth)
        finally:
            self.active.remove(identity)

    def container(self, value: object, kind: type, depth: int) -> None:
        if type(value) is dict:
            self.write(_container_start(value, len(self.data), self.limit))
            for key, item in value.items():
                if type(key) is not str:
                    raise SpoolUnsupported("report record dictionary keys are unsupported")
                _encode_text(self.data, key, self.limit)
                self.value(item, depth + 1)
            return
        if type(value) is list or type(value) is tuple:
            self.write(_container_start(value, len(self.data), self.limit))
            items: Iterable[object] = value
        else:
            start, items = _model_start(cast(BaseModel, value), _MODEL_INDEXES[id(kind)])
            self.write(start)
        for item in items:
            self.value(item, depth + 1)


def _decode_text(data: bytes, at: int) -> tuple[str, int]:
    """The text whose length field starts at ``at``, and where it ends."""
    start = at + 4
    end = start + int.from_bytes(data[at:start], "big")
    if end > len(data):
        raise IndexError
    return data[start:end].decode("utf-8", "surrogatepass"), end


def _container_count(data: bytes, at: int, element: int) -> int:
    count = cast(int, _U32.unpack_from(data, at)[0])
    if count * element > len(data) - at - 4:
        raise SpoolIntegrityError("report record spool container is invalid")
    return count


def _model_fields(data: bytes, at: int) -> tuple[int, bytes, int]:
    """The registered type of a model, which of its fields were set, and where its values start."""
    index = cast(int, _U16.unpack_from(data, at)[0])
    if index >= len(_MODELS):
        raise SpoolIntegrityError("report record spool model is invalid")
    _supported_model(index)
    start = at + 2
    end = start + len(_FIELDS[index])
    if end > len(data):
        raise IndexError
    present = data[start:end]
    if max(present) > 1:
        raise SpoolIntegrityError("report record spool field set is invalid")
    return index, present, end


def _build_model(index: int, present: bytes, values: list[Any]) -> BaseModel:
    fields = _FIELDS[index]
    return _CONSTRUCT(
        _MODELS[index], _fields_set=set(compress(fields, present)), **dict(zip(fields, values, strict=True)),
    )


def _decode(data: bytes, at: int, depth: int) -> tuple[Any, int]:
    """The value that starts at ``at``, and where it ends."""
    if depth > _MAX_DEPTH:
        raise SpoolIntegrityError("report record spool nesting is invalid")
    tag = data[at]
    at += 1
    if tag == 0x73:  # s
        return _decode_text(data, at)
    if tag == 0x6E:  # n
        return None, at
    if tag == 0x74 or tag == 0x66:  # t, f
        return tag == 0x74, at
    if tag == 0x6F:  # o
        return _decode_items(data, at + 4, _container_count(data, at, 2), depth + 1)
    if tag == 0x6C:  # l
        return _decode_values(data, at + 4, _container_count(data, at, 1), depth + 1)
    if tag == 0x71:  # q
        values, at = _decode_values(data, at + 4, _container_count(data, at, 1), depth + 1)
        return tuple(values), at
    if tag == 0x6D:  # m
        index, present, at = _model_fields(data, at)
        values, at = _decode_values(data, at, len(present), depth + 1)
        return _build_model(index, present, values), at
    if tag == 0x69:  # i
        sign, length = _INTEGER.unpack_from(data, at)
        if sign > 1 or not 1 <= length <= 1625:
            raise SpoolIntegrityError("report record spool integer is invalid")
        start = at + 3
        at = start + length
        if at > len(data):
            raise IndexError
        number = int.from_bytes(data[start:at], "big")
        return -number if sign else number, at
    if tag == 0x65:  # e
        enum_index, member_index = _ENUM.unpack_from(data, at)
        if enum_index >= len(_ENUM_MEMBERS) or member_index >= len(_ENUM_MEMBERS[enum_index]):
            raise SpoolIntegrityError("report record spool enum is invalid")
        return _ENUM_MEMBERS[enum_index][member_index], at + 4
    if tag == 0x64:  # d
        return _DOUBLE.unpack_from(data, at)[0], at + 8
    if tag == 0x62:  # b
        start = at + 4
        at = start + cast(int, _U32.unpack_from(data, at)[0])
        if at > len(data):
            raise IndexError
        return data[start:at], at
    if tag == 0x7A:  # z
        offset, at = _decode(data, at, depth + 1)
        name, at = _decode(data, at, depth + 1)
        if type(offset) is not int or type(name) is not str or abs(offset) >= 86_400_000_000:
            raise SpoolIntegrityError("report record spool timezone is invalid")
        return timezone(timedelta(microseconds=offset), name), at
    if tag == 0x44:  # D
        year, month, day, hour, minute, second, microsecond, fold = _DATETIME.unpack_from(data, at)
        zone, at = _decode(data, at + _DATETIME.size, depth + 1)
        if zone is not None and type(zone) is not timezone:
            raise SpoolIntegrityError("report record spool datetime is invalid")
        return datetime(year, month, day, hour, minute, second, microsecond, tzinfo=zone, fold=fold), at
    raise SpoolIntegrityError("report record spool tag is invalid")


def _decode_items(data: bytes, at: int, count: int, depth: int) -> tuple[dict[str, Any], int]:
    """``count`` dictionary entries whose values lie at ``depth``."""
    if count and depth > _MAX_DEPTH:
        raise SpoolIntegrityError("report record spool nesting is invalid")
    size = len(data)
    result: dict[str, Any] = {}
    value: Any
    for _ in range(count):
        if data[at] != 0x73:
            raise SpoolIntegrityError("report record spool dictionary is invalid")
        start = at + 5
        at = start + int.from_bytes(data[at + 1:start], "big")
        if at > size:
            raise IndexError
        key = data[start:at].decode("utf-8", "surrogatepass")
        if key in result:
            raise SpoolIntegrityError("report record spool dictionary is invalid")
        tag = data[at]
        if tag == 0x73:
            start = at + 5
            at = start + int.from_bytes(data[at + 1:start], "big")
            if at > size:
                raise IndexError
            value = data[start:at].decode("utf-8", "surrogatepass")
        elif tag == 0x6E:
            value = None
            at += 1
        elif tag == 0x74 or tag == 0x66:
            value = tag == 0x74
            at += 1
        else:
            value, at = _decode(data, at, depth)
        result[key] = value
    return result, at


def _decode_values(data: bytes, at: int, count: int, depth: int) -> tuple[list[Any], int]:
    """``count`` values that lie at ``depth``: the elements of a sequence or the fields of a model."""
    if count and depth > _MAX_DEPTH:
        raise SpoolIntegrityError("report record spool nesting is invalid")
    size = len(data)
    result: list[Any] = []
    append = result.append
    value: Any
    for _ in range(count):
        tag = data[at]
        if tag == 0x73:
            start = at + 5
            at = start + int.from_bytes(data[at + 1:start], "big")
            if at > size:
                raise IndexError
            append(data[start:at].decode("utf-8", "surrogatepass"))
        elif tag == 0x6E:
            append(None)
            at += 1
        elif tag == 0x74 or tag == 0x66:
            append(tag == 0x74)
            at += 1
        else:
            value, at = _decode(data, at, depth)
            append(value)
    return result, at


class _Decoder:
    """Decode one record. A subclass may treat the values down to ``hook_depth`` in ``value``."""

    hook_depth = -1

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
        try:
            if depth >= self.hook_depth or self.data[self.offset] not in b"olqm":
                value, self.offset = _decode(self.data, self.offset, depth)
                return cast(object, value)
            return self._container(depth)
        except (IndexError, struct.error) as exc:
            raise SpoolIntegrityError("report record spool value is truncated") from exc

    def _container(self, depth: int) -> object:
        """A container whose elements a subclass treats in ``value``."""
        if depth > _MAX_DEPTH:
            raise SpoolIntegrityError("report record spool nesting is invalid")
        tag = self.take(1)
        if tag == b"m":
            index, present, self.offset = _model_fields(self.data, self.offset)
            return _build_model(index, present, [self.value(depth + 1) for _ in present])
        count = _container_count(self.data, self.offset, 2 if tag == b"o" else 1)
        self.offset += 4
        if tag != b"o":
            values = [self.value(depth + 1) for _ in range(count)]
            return tuple(values) if tag == b"q" else values
        result = {}
        for _ in range(count):
            if self.take(1) != b"s":
                raise SpoolIntegrityError("report record spool dictionary is invalid")
            key, self.offset = _decode_text(self.data, self.offset)
            if key in result:
                raise SpoolIntegrityError("report record spool dictionary is invalid")
            result[key] = self.value(depth + 1)
        return result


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

    @staticmethod
    def _handle(owned: _OwnedFile) -> BinaryIO:
        """The open handle that every record passes through.

        No path is looked up for a record: each one is authenticated together with its place in the
        stream. That the path still names this file is checked when the file is made, when the
        store is sealed, at both ends of an iteration and before the file is removed (`_file`).
        """
        if owned.handle is None:
            raise SpoolIntegrityError("report record spool handle is unavailable")
        return owned.handle

    def _file(self, owned: _OwnedFile) -> BinaryIO:
        self._directories()
        handle = self._handle(owned)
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
                if owned is None:
                    self._directories()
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
                handle = self._handle(owned)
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
                    self._handle(owned).flush()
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
                    if owned is None:
                        self._directories()
                    else:
                        handle = self._file(owned)
                        handle.seek(0)
                        if handle.read(offset) != _MAGIC + bytes((index,)):
                            raise SpoolIntegrityError("report record spool header changed")
                for ordinal in range(count):
                    with self._lock:
                        cipher = self._available()
                        if owned is None:
                            raise SpoolIntegrityError("report record spool stream is unavailable")
                        handle = self._handle(owned)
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
                    if owned is None:
                        self._directories()
                    else:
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
