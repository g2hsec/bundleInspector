"""Disposable, quota-bounded indexes for sanitized native package HTML records.

The database contains sanitized presentation data only. Its page-cache target
and file quota are not process-memory bounds. Lazy adapters retain no complete
result arrays and callers own the workspace through their final output pass.
SQLite journaling is disabled: this workspace grants no rollback guarantee.
Savepoint, rollback and release commands are rejected rather than silently
retaining writes that a caller expected to undo.
"""

from __future__ import annotations

import json
import math
import operator
import os
import sqlite3
import stat
import tempfile
from collections.abc import Callable, Generator, ItemsView, Iterator, KeysView, Mapping, ValuesView
from contextlib import closing
from functools import lru_cache
from itertools import zip_longest
from pathlib import Path
from typing import Any, Literal, NoReturn, SupportsIndex, TypeAlias, TypeVar, cast, overload

from bundleInspector.reporter.streaming import ProjectedObject
from bundleInspector.storage.atomic import (
    _set_private_mode,
    _verify_regular_identity,
    safe_regular_file_stat,
)
from bundleInspector.storage.private_spool import spool_parent

MAX_INDEX_BYTES = 256 * 1024 * 1024
MAX_RECORD_BYTES = 8 * 1024 * 1024
INDEX_CACHE_BYTES = 2 * 1024 * 1024
_PAGE_BYTES = 4096
_MAX_DEPTH = 128
_Item = TypeVar("_Item")
_SQLValue: TypeAlias = str | int | float | bytes | None
_Parameters: TypeAlias = tuple[_SQLValue, ...]
# Columns depend on the query and SQLite's selected expressions. Projectors
# establish their own field schema; row arity is deliberately not fixed here.
_Row: TypeAlias = tuple[Any, ...]


class PackageHTMLIndexError(ValueError):
    """The disposable HTML index or its inert record is unavailable."""


class PackageHTMLIndexLimitError(PackageHTMLIndexError):
    """An HTML index file or record exceeded its explicit byte budget."""


class PackageHTMLIndexRecordLimitError(PackageHTMLIndexLimitError):
    """One HTML index record exceeded ``MAX_RECORD_BYTES`` (the base class: the index file exceeded its limit)."""


def key(value: str) -> bytes:
    """Preserve Python string identity, including NUL and lone surrogates."""
    if type(value) is not str:
        raise PackageHTMLIndexError("HTML index key is invalid")
    return value.encode("utf-8", "surrogatepass")


_ENCODER = json.JSONEncoder(ensure_ascii=True, allow_nan=False, separators=(",", ":"))
_SMALL_RECORD_VALUES = 65_536
_SMALL_RECORD_CHARACTERS = 1024 * 1024


def _is_small_record(value: Any) -> bool:
    """Whether *value* is a tree of exact JSON types that `json` can encode as `dump` would.

    It answers no for whatever `dump` must refuse, and for what is too large to encode in one step.
    """
    pending = [(value, 0)]
    values = characters = 0
    while pending:
        item, depth = pending.pop()
        kind = type(item)
        if kind is dict:
            for name in item:
                if type(name) is not str:
                    return False
                characters += len(name)
            children = item.values()
        elif kind is list or kind is tuple:
            children = item
        else:
            children = (item,)
            depth -= 1
        values += len(children)
        if values > _SMALL_RECORD_VALUES or depth >= _MAX_DEPTH:
            return False
        for child in children:
            kind = type(child)
            if kind is str:
                characters += len(child)
            elif child is None or kind is bool:
                continue
            elif kind is int:
                if child.bit_length() > 1024:
                    return False
            elif kind is float:
                if not math.isfinite(child):
                    return False
            elif kind is dict or kind is list or kind is tuple:
                pending.append((child, depth + 1))
            else:
                return False
        if characters > _SMALL_RECORD_CHARACTERS:
            return False
    return True


def dump(value: Any) -> bytes:
    """Encode exact inert JSON values without model or custom container hooks."""
    if _is_small_record(value):
        encoded = _ENCODER.encode(value).encode("ascii")
        if len(encoded) > MAX_RECORD_BYTES:
            raise PackageHTMLIndexRecordLimitError("HTML index record exceeds its byte limit")
        return encoded
    return _dump_checked(value)


def _dump_checked(value: Any) -> bytes:
    """`dump` value by value: it names what it refuses, and stops at the byte limit."""
    output = bytearray()
    active: set[int] = set()

    def write(part: bytes) -> None:
        if len(part) > MAX_RECORD_BYTES - len(output):
            raise PackageHTMLIndexRecordLimitError("HTML index record exceeds its byte limit")
        output.extend(part)

    def string(text: str) -> None:
        if len(text) > MAX_RECORD_BYTES:
            raise PackageHTMLIndexRecordLimitError("HTML index record exceeds its byte limit")
        write(b'"')
        for offset in range(0, len(text), 4096):
            write(json.dumps(text[offset:offset + 4096], ensure_ascii=True)[1:-1].encode("ascii"))
        write(b'"')

    def encode(item: Any, depth: int = 0) -> None:
        if depth > _MAX_DEPTH:
            raise PackageHTMLIndexError("HTML index record nesting is invalid")
        kind = type(item)
        if item is None:
            write(b"null")
        elif kind is bool:
            write(b"true" if item else b"false")
        elif kind is str:
            string(item)
        elif kind is int:
            # Refuse impossible output before decimal conversion allocates it.
            if item.bit_length() > MAX_RECORD_BYTES * 4:
                raise PackageHTMLIndexRecordLimitError("HTML index record exceeds its byte limit")
            try:
                encoded = str(item).encode("ascii")
            except ValueError:
                raise PackageHTMLIndexError("HTML index integer is invalid") from None
            write(encoded)
        elif kind is float:
            if not math.isfinite(item):
                raise PackageHTMLIndexError("HTML index number is invalid")
            write(json.dumps(item, allow_nan=False).encode("ascii"))
        elif kind is list or kind is tuple or kind is dict:
            identity = id(item)
            if identity in active:
                raise PackageHTMLIndexError("HTML index record contains a cycle")
            if len(item) > MAX_RECORD_BYTES:
                raise PackageHTMLIndexRecordLimitError("HTML index record exceeds its byte limit")
            active.add(identity)
            try:
                if kind is dict:
                    write(b"{")
                    for ordinal, (name, child) in enumerate(dict.items(item)):
                        if type(name) is not str:
                            raise PackageHTMLIndexError("HTML index record key is invalid")
                        if ordinal:
                            write(b",")
                        string(name)
                        write(b":")
                        encode(child, depth + 1)
                    write(b"}")
                else:
                    write(b"[")
                    for ordinal, child in enumerate(item):
                        if ordinal:
                            write(b",")
                        encode(child, depth + 1)
                    write(b"]")
            finally:
                active.remove(identity)
        else:
            raise PackageHTMLIndexError("HTML index record value is unsupported")

    encode(value)
    return bytes(output)


def load(blob: bytes) -> Any:
    """Decode one bounded inert JSON record, rejecting ambiguous objects."""
    if type(blob) is not bytes:
        raise PackageHTMLIndexError("HTML index record encoding is invalid")
    if len(blob) > MAX_RECORD_BYTES:
        raise PackageHTMLIndexRecordLimitError("HTML index record exceeds its byte limit")

    def object_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        result = {}
        for name, value in pairs:
            if name in result:
                raise PackageHTMLIndexError("HTML index record has duplicate keys")
            result[name] = value
        return result

    def constant(_value: str) -> NoReturn:
        raise PackageHTMLIndexError("HTML index number is invalid")

    def number(text: str) -> float:
        value = float(text)
        if not math.isfinite(value):
            raise PackageHTMLIndexError("HTML index number is invalid")
        return value

    def validate(value: Any, depth: int = 0) -> None:
        if depth > _MAX_DEPTH:
            raise PackageHTMLIndexError("HTML index record nesting is invalid")
        if type(value) is list:
            for child in value:
                validate(child, depth + 1)
        elif type(value) is dict:
            for child in value.values():
                validate(child, depth + 1)

    try:
        result = json.loads(
            blob, object_pairs_hook=object_pairs, parse_constant=constant, parse_float=number,
        )
        if blob.count(b"[") + blob.count(b"{") > _MAX_DEPTH:
            validate(result)
        return result
    except PackageHTMLIndexError:
        raise
    except (UnicodeError, ValueError, RecursionError):
        raise PackageHTMLIndexError("HTML index record encoding is invalid") from None


def _directory_identity(path: Path) -> tuple[int, int]:
    value = path.lstat()
    if (
        not stat.S_ISDIR(value.st_mode) or stat.S_ISLNK(value.st_mode)
        or getattr(value, "st_file_attributes", 0) & 0x400
    ):
        raise PackageHTMLIndexError("HTML index directory is unsafe")
    return value.st_dev, value.st_ino


def _metadata(value: os.stat_result) -> tuple[int, int, int, int, int]:
    return value.st_dev, value.st_ino, value.st_size, value.st_mtime_ns, value.st_ctime_ns


def _sqlite_error(exc: sqlite3.Error) -> PackageHTMLIndexError:
    code = getattr(exc, "sqlite_errorcode", 0)
    if (type(code) is int and code & 0xFF == getattr(sqlite3, "SQLITE_FULL", 13)) or str(exc) == "database or disk is full":
        return PackageHTMLIndexLimitError("HTML index exceeds its byte limit")
    return PackageHTMLIndexError("HTML index query failed")


@lru_cache(maxsize=256)
def _statement_keyword(sql: str) -> str:
    remaining = sql.lstrip()
    while remaining.startswith(("--", "/*")):
        if remaining.startswith("--"):
            _comment, separator, remaining = remaining.partition("\n")
            if not separator:
                return ""
        else:
            _comment, separator, remaining = remaining.partition("*/")
            if not separator:
                return ""
        remaining = remaining.lstrip()
    length = 0
    for character in remaining:
        if not ("a" <= character <= "z" or "A" <= character <= "Z"):
            break
        length += 1
    return remaining[:length].upper()


class _Cursor:
    """Own one independent cursor; validate at traversal boundaries, not each row."""

    def __init__(self, owner: HTMLIndex, cursor: sqlite3.Cursor) -> None:
        self._owner = owner
        self._cursor: sqlite3.Cursor | None = cursor
        self._finished = False

    @overload
    def _fetch(self, method: Literal["fetchone"]) -> _Row | None: ...

    @overload
    def _fetch(self, method: Literal["fetchmany"], size: int, /) -> list[_Row]: ...

    def _fetch(self, method: Literal["fetchone", "fetchmany"], *args: int) -> _Row | None | list[_Row]:
        if self._cursor is None:
            raise PackageHTMLIndexError("HTML index cursor is closed")
        self._owner._available()
        try:
            result = getattr(self._cursor, method)(*args)
        except sqlite3.Error as exc:
            raise _sqlite_error(exc) from None
        if result is None or (method == "fetchmany" and not result):
            self._owner._read_boundary()
            self._finished = True
        return cast(_Row | None | list[_Row], result)

    def fetchone(self) -> _Row | None:
        return self._fetch("fetchone")

    def fetchmany(self, size: int = 1) -> list[_Row]:
        return self._fetch("fetchmany", size)

    @property
    def rowcount(self) -> int:
        if self._cursor is None:
            raise PackageHTMLIndexError("HTML index cursor is closed")
        return self._cursor.rowcount

    @property
    def lastrowid(self) -> int | None:
        if self._cursor is None:
            raise PackageHTMLIndexError("HTML index cursor is closed")
        return self._cursor.lastrowid

    def __iter__(self) -> _Cursor:
        return self

    def __next__(self) -> _Row:
        row = self.fetchone()
        if row is None:
            raise StopIteration
        return row

    def close(self) -> None:
        cursor, self._cursor = self._cursor, None
        self._owner._cursors.discard(self)
        if cursor is not None:
            failure = None
            if not self._owner.closed and not self._finished:
                try:
                    self._owner._read_boundary()
                except BaseException as exc:
                    failure = exc
            try:
                cursor.close()
            except sqlite3.Error as exc:
                if failure is None:
                    failure = _sqlite_error(exc)
            if failure is not None:
                raise failure

    def __enter__(self) -> _Cursor:
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()


def _readonly(*_args: object, **_kwargs: object) -> NoReturn:
    raise TypeError("HTML index views are read-only")


class _ReadOnlyArray(list[_Item]):
    __slots__ = ()
    append = clear = extend = insert = pop = remove = reverse = sort = _readonly
    __setitem__ = __delitem__ = __iadd__ = __imul__ = _readonly

    def __bool__(self) -> bool:
        return len(self) != 0

    def __contains__(self, value: object) -> bool:
        return any(candidate == value for candidate in self)

    def __reversed__(self) -> Iterator[_Item]:
        return iter(self[::-1])

    def __iter__(self) -> Generator[_Item, None, None]:
        yield from list.__iter__(self)

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, list):
            return NotImplemented
        if len(self) != len(other):
            return False
        sentinel = object()
        with closing(iter(self)) as values:
            return all(left == right for left, right in zip_longest(values, other, fillvalue=sentinel))

    def __ne__(self, other: object) -> bool:
        equal = self.__eq__(other)
        return NotImplemented if equal is NotImplemented else not equal


class _ArrayWindow(_ReadOnlyArray[_Item]):
    __slots__ = ("_parent", "_positions")

    def __init__(self, parent: _ReadOnlyArray[_Item], positions: range) -> None:
        self._parent, self._positions = parent, positions

    def __len__(self) -> int:
        return len(self._positions)

    def __iter__(self) -> Generator[_Item, None, None]:
        for position in self._positions:
            yield self._parent[position]

    @overload
    def __getitem__(self, position: SupportsIndex) -> _Item: ...

    @overload
    def __getitem__(self, position: slice) -> _ArrayWindow[_Item]: ...

    def __getitem__(self, position: SupportsIndex | slice) -> _Item | _ArrayWindow[_Item]:
        if isinstance(position, slice):
            return _ArrayWindow(self._parent, self._positions[position])
        return self._parent[self._positions[operator.index(position)]]


class _Array(_ReadOnlyArray[_Item]):
    __slots__ = ("_index", "_sql", "_params", "_project", "_count")

    def __init__(
        self, index: HTMLIndex, sql: str, params: _Parameters,
        project: Callable[[_Row], _Item] | None, count: int | None,
    ) -> None:
        self._index, self._sql, self._params = index, sql, params
        self._project, self._count = project, count

    def __len__(self) -> int:
        self._index._available()
        return self._count if self._count is not None else cast(int, self._index.scalar(
            f"SELECT COUNT(*) FROM ({self._sql})", self._params,
        ))

    def __iter__(self) -> Generator[_Item, None, None]:
        with closing(self._index.rows(self._sql, self._params)) as rows:
            for row in rows:
                yield self._project(row) if self._project is not None else row[0]

    @overload
    def __getitem__(self, position: SupportsIndex) -> _Item: ...

    @overload
    def __getitem__(self, position: slice) -> _ArrayWindow[_Item]: ...

    def __getitem__(self, position: SupportsIndex | slice) -> _Item | _ArrayWindow[_Item]:
        if isinstance(position, slice):
            return _ArrayWindow(self, range(*position.indices(len(self))))
        offset = operator.index(position)
        count = len(self)
        if offset < 0:
            offset += count
        if not 0 <= offset < count:
            raise IndexError("HTML index array index out of range")
        row = self._index.one(
            f"SELECT * FROM ({self._sql}) LIMIT 1 OFFSET ?", self._params + (offset,),
        )
        if row is None:
            raise PackageHTMLIndexError("HTML index array count changed")
        return self._project(row) if self._project is not None else cast(_Item, row[0])


class _MappingItems(ItemsView[str, Any]):
    def __init__(self, owner: _Mapping) -> None:
        super().__init__(owner)
        self._owner = owner

    def __iter__(self) -> Generator[tuple[str, Any], None, None]:
        yield from self._owner._iter_items()


class _MappingValues(ValuesView[Any]):
    def __init__(self, owner: _Mapping) -> None:
        super().__init__(owner)
        self._owner = owner

    def __iter__(self) -> Generator[Any, None, None]:
        with closing(self._owner._iter_items()) as items:
            for _name, value in items:
                yield value


class _Mapping(ProjectedObject[Any]):
    __slots__ = ("_index", "_sql", "_params", "_project", "_count")
    clear = pop = popitem = setdefault = update = _readonly
    __setitem__ = __delitem__ = __ior__ = _readonly

    def __init__(
        self, index: HTMLIndex, sql: str, params: _Parameters,
        project: Callable[[_Row], tuple[str, Any]] | None, count: int | None,
    ) -> None:
        self._index, self._sql, self._params = index, sql, params
        self._project, self._count = project, count

    def _pair(self, row: _Row) -> tuple[str, Any]:
        pair = self._project(row) if self._project is not None else row
        if type(pair) is not tuple or len(pair) != 2 or type(pair[0]) is not str:
            raise PackageHTMLIndexError("HTML index mapping row is invalid")
        return cast(tuple[str, Any], pair)

    def __len__(self) -> int:
        self._index._available()
        return self._count if self._count is not None else cast(int, self._index.scalar(
            f"SELECT COUNT(*) FROM ({self._sql})", self._params,
        ))

    def __bool__(self) -> bool:
        return len(self) != 0

    def _iter_items(self) -> Generator[tuple[str, Any], None, None]:
        with closing(self._index.rows(self._sql, self._params)) as rows:
            for row in rows:
                yield self._pair(row)

    def items(self) -> ItemsView[str, Any]:
        return _MappingItems(self)

    def keys(self) -> KeysView[str]:
        return KeysView(self)

    def values(self) -> ValuesView[Any]:
        return _MappingValues(self)

    def __iter__(self) -> Generator[str, None, None]:
        with closing(self._iter_items()) as items:
            for name, _value in items:
                yield name

    def __getitem__(self, name: str) -> Any:
        with closing(self._iter_items()) as items:
            for candidate, value in items:
                if candidate == name:
                    return value
        raise KeyError(name)

    def get(self, name: str, default: Any = None) -> Any:
        try:
            return self[name]
        except KeyError:
            return default

    def __contains__(self, name: object) -> bool:
        with closing(self._iter_items()) as items:
            return any(candidate == name for candidate, _value in items)

    def __reversed__(self) -> Generator[str, None, None]:
        for ordinal in range(len(self) - 1, -1, -1):
            row = self._index.one(
                f"SELECT * FROM ({self._sql}) LIMIT 1 OFFSET ?", self._params + (ordinal,),
            )
            if row is None:
                raise PackageHTMLIndexError("HTML index mapping count changed")
            yield self._pair(row)[0]

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, Mapping):
            return NotImplemented
        if len(self) != len(other):
            return False
        sentinel = object()
        with closing(self._iter_items()) as items:
            return all(other.get(name, sentinel) == value for name, value in items)

    def __ne__(self, other: object) -> bool:
        equal = self.__eq__(other)
        return NotImplemented if equal is NotImplemented else not equal


class HTMLIndex:
    """Disposable SQLite workspace with no tables or transactional recovery.

    Journaling stays disabled. Builders must discard failed private views;
    they cannot use savepoints or rollback to recover partially written rows.
    """

    key = staticmethod(key)
    dump = staticmethod(dump)
    load = staticmethod(load)

    def __init__(self, max_bytes: int = MAX_INDEX_BYTES) -> None:
        self.directory: Path | None = None
        self.path: Path | None = None
        self.descriptor: int | None = None
        self.identity: tuple[int, int] | None = None
        self.connection: sqlite3.Connection | None = None
        self.pins: tuple[tuple[Path, tuple[int, int]], ...] = ()
        self._cursors: set[_Cursor] = set()
        self._sealed_metadata: tuple[int, int, int, int, int] | None = None
        self._sealed_path_metadata: tuple[int, int, int, int, int] | None = None
        self.closed = False
        if type(max_bytes) is not int or max_bytes < _PAGE_BYTES:
            raise PackageHTMLIndexLimitError("HTML index byte limit is invalid")
        self.limit = min(max_bytes, MAX_INDEX_BYTES) // _PAGE_BYTES * _PAGE_BYTES
        try:
            temporary_base = spool_parent().resolve(strict=True)
            self.directory = Path(tempfile.mkdtemp(prefix="bundleinspector-html-", dir=temporary_base))
            self.pins = ((self.directory, _directory_identity(self.directory)),)
            for parent in self.directory.parents:
                self.pins += ((parent, _directory_identity(parent)),)
            descriptor, filename = tempfile.mkstemp(prefix="index-", suffix=".sqlite3", dir=self.directory)
            self.descriptor, self.path = descriptor, Path(filename)
            opened = os.fstat(descriptor)
            self.identity = opened.st_dev, opened.st_ino
            _set_private_mode(descriptor, self.path)
            self._check()
            self.connection = sqlite3.connect(self.path.as_uri() + "?mode=rw", uri=True)
            self._check()
            for statement in (
                f"PRAGMA page_size={_PAGE_BYTES}", "PRAGMA journal_mode=OFF",
                "PRAGMA synchronous=OFF", "PRAGMA temp_store=FILE", "PRAGMA mmap_size=0",
                f"PRAGMA cache_size=-{INDEX_CACHE_BYTES // 1024}", "PRAGMA cache_spill=ON",
                f"PRAGMA max_page_count={self.limit // _PAGE_BYTES}",
            ):
                self.execute(statement).close()
            self.execute("BEGIN").close()
        except BaseException:
            self.close()
            raise

    def _directories(self) -> None:
        for path, identity in self.pins:
            if _directory_identity(path) != identity:
                raise PackageHTMLIndexError("HTML index directory changed")

    def _owned_file(self) -> os.stat_result | None:
        self._directories()
        if self.descriptor is None or self.path is None:
            return None
        value = _verify_regular_identity(self.path, self.descriptor)
        if self.identity is not None and (value.st_dev, value.st_ino) != self.identity:
            raise PackageHTMLIndexError("HTML index file identity changed")
        if self._sealed_metadata is not None and _metadata(value) != self._sealed_metadata:
            raise PackageHTMLIndexError("sealed HTML index file changed")
        return value

    def _check(self) -> None:
        self._available()
        try:
            value = self._owned_file()
        except OSError:
            raise PackageHTMLIndexError("HTML index file is unavailable") from None
        if value is not None and value.st_size > self.limit:
            raise PackageHTMLIndexLimitError("HTML index exceeds its byte limit")

    def _available(self) -> None:
        if self.closed:
            raise PackageHTMLIndexError("HTML index is closed")

    def _read_boundary(self) -> None:
        """A read of the sealed index: the open file must be the one that was sealed.

        SQLite opened the file once, so a changed path cannot redirect a read. `finish`, `validate`
        and `close` check the path and its folders.
        """
        self._available()
        if self._sealed_metadata is None or self.descriptor is None:
            return
        try:
            value = os.fstat(self.descriptor)
        except OSError:
            raise PackageHTMLIndexError("HTML index file is unavailable") from None
        if _metadata(value) != self._sealed_metadata:
            raise PackageHTMLIndexError("sealed HTML index file changed")

    def validate(self) -> None:
        """Check the file, its path and its folders, as the output ends."""
        self._check()

    @staticmethod
    def _parameters(params: object) -> _Parameters:
        if type(params) is not tuple and type(params) is not list:
            raise PackageHTMLIndexError("HTML index query parameters are invalid")
        if any(
            value is not None and type(value) not in (bool, int, float, str, bytes)
            for value in params
        ):
            raise PackageHTMLIndexError("HTML index query parameters are invalid")
        return cast(_Parameters, tuple(params))

    def execute(self, sql: str, params: object = ()) -> _Cursor:
        # SQLite and the anchor already own the file. During construction the
        # hard page quota applies without repeating ancestor stats per insert.
        self._read_boundary()
        if type(sql) is not str or not sql.strip() or self.connection is None:
            raise PackageHTMLIndexError("HTML index query is invalid")
        if _statement_keyword(sql) in {"SAVEPOINT", "ROLLBACK", "RELEASE"}:
            raise PackageHTMLIndexError("HTML index rollback operations are unsupported")
        parameters = self._parameters(params)
        try:
            cursor = self.connection.execute(sql, parameters)
        except sqlite3.Error as exc:
            raise _sqlite_error(exc) from None
        result = _Cursor(self, cursor)
        self._cursors.add(result)
        return result

    def rows(self, sql: str, params: object = ()) -> Generator[_Row, None, None]:
        with self.execute(sql, params) as cursor:
            while (row := cursor.fetchone()) is not None:
                yield row

    def one(self, sql: str, params: object = ()) -> _Row | None:
        with self.execute(sql, params) as cursor:
            return cursor.fetchone()

    def scalar(self, sql: str, params: object = ()) -> Any:
        row = self.one(sql, params)
        return None if row is None else row[0]

    def collation(self, name: str, compare: Callable[[str, str], int]) -> None:
        self._check()
        if (
            self._sealed_metadata is not None or type(name) is not str
            or not callable(compare) or self.connection is None
        ):
            raise PackageHTMLIndexError("HTML index collation is unavailable")
        try:
            self.connection.create_collation(name, compare)
        except sqlite3.Error as exc:
            raise _sqlite_error(exc) from None
        self._check()

    def _view_arguments(
        self, sql: str, params: object, project: Callable[[_Row], _Item] | None,
        count: int | None,
    ) -> tuple[str, _Parameters, Callable[[_Row], _Item] | None, int | None]:
        self._available()
        if (
            type(sql) is not str or not sql.strip()
            or (project is not None and not callable(project))
            or (count is not None and (type(count) is not int or count < 0))
        ):
            raise PackageHTMLIndexError("HTML index view is invalid")
        return sql.strip().removesuffix(";"), self._parameters(params), project, count

    @overload
    def array(
        self, sql: str, params: object = (), project: None = None, count: int | None = None,
    ) -> _Array[Any]: ...

    @overload
    def array(
        self, sql: str, params: object = (), project: Callable[[_Row], _Item] = ...,
        count: int | None = None,
    ) -> _Array[_Item]: ...

    def array(
        self, sql: str, params: object = (), project: Callable[[_Row], Any] | None = None,
        count: int | None = None,
    ) -> _Array[Any]:
        return _Array(self, *self._view_arguments(sql, params, project, count))

    def mapping(
        self, sql: str, params: object = (), project: Callable[[_Row], tuple[str, Any]] | None = None,
        count: int | None = None,
    ) -> _Mapping:
        return _Mapping(self, *self._view_arguments(sql, params, project, count))

    def finish(self) -> None:
        self._check()
        if self._sealed_metadata is not None:
            return
        self.execute("COMMIT").close()
        self.execute("PRAGMA query_only=ON").close()
        self._check()
        owned_file = self._owned_file()
        if owned_file is None or self.path is None:
            raise PackageHTMLIndexError("HTML index file is unavailable")
        self._sealed_metadata = _metadata(owned_file)
        # Windows can expose different ctime meanings through fstat and lstat.
        # Pin each domain independently rather than comparing their timestamps.
        self._sealed_path_metadata = _metadata(safe_regular_file_stat(self.path))

    def close(self) -> None:
        if self.closed:
            return
        self.closed = True
        failure = None
        for cursor in tuple(self._cursors):
            try:
                cursor.close()
            except BaseException as exc:
                if failure is None:
                    failure = exc
        if self.connection is not None:
            try:
                self.connection.close()
            except sqlite3.Error as exc:
                if failure is None:
                    failure = _sqlite_error(exc)
            finally:
                self.connection = None
        removable = False
        if self.descriptor is not None:
            try:
                value = self._owned_file()
                if value is None:
                    raise PackageHTMLIndexError("HTML index cleanup identity changed")
                if self.identity is None:
                    self.identity = value.st_dev, value.st_ino
                removable = True
            except BaseException as exc:
                if failure is None:
                    failure = (
                        PackageHTMLIndexError("HTML index cleanup identity changed")
                        if isinstance(exc, OSError) else exc
                    )
            finally:
                try:
                    os.close(self.descriptor)
                except OSError:
                    removable = False
                    if failure is None:
                        failure = PackageHTMLIndexError("HTML index descriptor cleanup failed")
                self.descriptor = None
        if removable:
            try:
                self._directories()
                if self.path is None:
                    raise PackageHTMLIndexError("HTML index cleanup identity changed")
                value = safe_regular_file_stat(self.path)
                if (value.st_dev, value.st_ino) != self.identity or (
                    self._sealed_path_metadata is not None
                    and _metadata(value) != self._sealed_path_metadata
                ):
                    raise PackageHTMLIndexError("HTML index cleanup identity changed")
                self.path.unlink()
            except BaseException as exc:
                if failure is None:
                    failure = (
                        PackageHTMLIndexError("HTML index file cleanup failed")
                        if isinstance(exc, OSError) else exc
                    )
        if self.directory is not None:
            try:
                self._directories()
                if self.pins and _directory_identity(self.directory) == self.pins[0][1]:
                    self.directory.rmdir()
            except BaseException as exc:
                if failure is None:
                    failure = (
                        PackageHTMLIndexError("HTML index directory cleanup failed")
                        if isinstance(exc, OSError) else exc
                    )
        if failure is not None:
            raise failure

    def __enter__(self) -> HTMLIndex:
        self._check()
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()

    def __del__(self) -> None:
        try:
            self.close()
        except BaseException:
            pass


__all__ = [
    "HTMLIndex", "PackageHTMLIndexError", "PackageHTMLIndexLimitError", "PackageHTMLIndexRecordLimitError",
    "key", "dump", "load",
]
