"""Internal projection and text-fragment helpers for file-output serializers."""

from __future__ import annotations

import json
from collections.abc import Callable, Generator, Iterable, Iterator, Mapping
from typing import Any, Generic, Protocol, TypeVar, cast

_Item = TypeVar("_Item")
_Item_co = TypeVar("_Item_co", covariant=True)
_NATIVE_JSON_ENCODER = json.JSONEncoder
_NATIVE_JSON_ENCODE = json.JSONEncoder.encode
_NATIVE_JSON_ITERENCODE = json.JSONEncoder.iterencode
_NATIVE_C_ENCODER = getattr(json.encoder, "c_make_encoder", None)


def _encoder_indents_members_lazily() -> bool:
    """Whether ``JSONEncoder`` writes an object's member newline only once it emits a member.

    Python 3.14 and recent 3.13 patch releases encode an indented object whose every key
    ``skipkeys`` drops as ``{}``; earlier releases wrote the opening newline and indentation and
    then closed the object on its own line. Probing the running encoder keeps the output in step
    with each version.
    """
    probe = json.JSONEncoder(skipkeys=True, indent=1).iterencode({object(): None})
    return "".join(probe) == "{}"


_LAZY_OBJECT_MEMBER_INDENT = _encoder_indents_members_lazily()
_CHUNK_CHARACTERS = 4096


def _bounded_native_record(value: object) -> bool:
    """Admit only a small hook-free tree to the native JSON record encoder.

    A record has at most 128 values/keys, 4,096 source characters and depth 12.
    Each string is at most 1,024 characters, as in the incremental string codec.
    Repeated containers, subclasses and projected collections keep streaming.
    """
    pending = [(value, 0)]
    containers: set[int] = set()
    work = characters = 0
    while pending:
        item, depth = pending.pop()
        work += 1
        if work > 128 or depth > 12:
            return False
        kind = type(item)
        if kind is str:
            text = cast(str, item)
            if len(text) > 1024:
                return False
            characters += len(text)
            if characters > 4096:
                return False
        elif item is None or kind is bool or kind is float:
            continue
        elif kind is int:
            if int.bit_length(cast(int, item)) > 1024:
                return False
        elif kind is dict or kind is list or kind is tuple:
            if id(item) in containers:
                return False
            containers.add(id(item))
            if kind is dict:
                mapping = item
                if not isinstance(mapping, dict) or len(mapping) * 2 + work + len(pending) > 128:
                    return False
                for key, child in mapping.items():
                    key_type = type(key)
                    # Keys are scalar; validate them here instead of allocating
                    # another traversal entry for every member of every record.
                    work += 1
                    if key_type is str:
                        key_length = len(key)
                        if key_length > 1024:
                            return False
                        characters += key_length
                        if characters > 4096:
                            return False
                    elif key_type is int:
                        if int.bit_length(key) > 1024:
                            return False
                    elif not (key_type is float or key_type is bool or key is None):
                        return False
                    pending.append((child, depth + 1))
            else:
                if not isinstance(item, (list, tuple)) or len(item) + work + len(pending) > 128:
                    return False
                pending.extend((child, depth + 1) for child in item)
        else:
            return False
    return True


class SizedIterable(Protocol[_Item_co]):
    """The serializer needs a count and a fresh iterator, never random access."""

    def __len__(self) -> int: ...

    def __iter__(self) -> Iterator[_Item_co]: ...


class ProjectedObject(Mapping[str, _Item_co]):
    """Internal JSON object view whose members are retrieved as they are read.

    A mapping has no mutable dict backing store. The streaming encoder opts in
    to this interface explicitly; arbitrary mappings keep JSONEncoder's normal
    unsupported-object behavior.
    """


class ProjectedArray(list[Any], Generic[_Item]):
    """JSONEncoder.iterencode list view that projects only the current record.

    Never pass this to the encoder's one-shot/C fast path, which may inspect
    the empty backing list rather than its Python iterator. The input sequence
    and the largest projected record remain resident; this is not a Report cap.
    """

    def __init__(self, items: SizedIterable[_Item], project: Callable[[_Item], Any]) -> None:
        super().__init__()
        self._items = items
        self._project = project

    def __len__(self) -> int:
        return len(self._items)

    def __iter__(self) -> Iterator[Any]:
        for item in self._items:
            yield self._project(item)


def iter_text_chunks(parts: Iterable[str]) -> Generator[str, None, None]:
    """Bound emitted fragments, not allocations already owned by the producer."""
    iterator = iter(parts)
    try:
        for piece in iterator:
            for offset in range(0, len(piece), _CHUNK_CHARACTERS):
                yield piece[offset:offset + _CHUNK_CHARACTERS]
    finally:
        close = getattr(iterator, "close", None)
        if callable(close):
            close()


def _iter_joined_chunks(parts: Iterable[str]) -> Generator[str, None, None]:
    """`iter_text_chunks` with short neighbours joined, up to the same size.

    An empty part hands on what was joined so far.
    """
    joined: list[str] = []
    size = 0
    for piece in parts:
        length = len(piece)
        if not length:
            if joined:
                yield "".join(joined)
                joined.clear()
                size = 0
            continue
        if size + length > _CHUNK_CHARACTERS:
            if joined:
                yield "".join(joined)
                joined.clear()
                size = 0
            if length > _CHUNK_CHARACTERS:
                yield from iter_text_chunks((piece,))
                continue
        joined.append(piece)
        size += length
    if joined:
        yield "".join(joined)


def iter_json_chunks(
    value: Any,
    *,
    ensure_ascii: bool = True,
    indent: int | str | None = None,
    separators: tuple[str, str] | None = None,
    sort_keys: bool = False,
    skipkeys: bool = False,
    allow_nan: bool = True,
    check_circular: bool = True,
    default: Callable[[Any], Any] | None = None,
    bounded_native_records: bool = False,
) -> Generator[str, None, None]:
    """Encode JSON without constructing a complete escaped string token.

    The standard encoder escapes each string as one allocation even when using
    iterencode. Here its native string codec sees at most 1,024 code points per
    call. Container order, scalar formatting and whitespace follow JSONEncoder;
    ProjectedArray is traversed using its Python iterator. The original graph,
    largest projected record, sorted key list and indentation remain resident.
    """
    encoder = json.JSONEncoder(
        ensure_ascii=ensure_ascii, indent=indent, separators=separators,
        sort_keys=sort_keys, skipkeys=skipkeys, allow_nan=allow_nan,
        check_circular=check_circular, default=default,
    )
    native_records = (
        bounded_native_records and indent is None
        and type(encoder) is _NATIVE_JSON_ENCODER
        and type(encoder).encode is _NATIVE_JSON_ENCODE
        and type(encoder).iterencode is _NATIVE_JSON_ITERENCODE
        and getattr(json.encoder, "c_make_encoder", None) is _NATIVE_C_ENCODER
    )
    indentation = encoder.indent
    if indentation is not None and not isinstance(indentation, str):
        indentation = " " * indentation
    string_codec = (
        json.encoder.encode_basestring_ascii if encoder.ensure_ascii
        else json.encoder.encode_basestring
    )
    markers: dict[int, Any] | None = {} if encoder.check_circular else None
    infinity = float("inf")

    def string_parts(text: str) -> Iterator[str]:
        if str.__len__(text) <= 1024:
            yield string_codec(text)
            return
        yield '"'
        # Read native unicode storage as JSONEncoder does; a str subclass's
        # __len__/__getitem__ hooks must not change the encoded value.
        for offset in range(0, str.__len__(text), 1024):
            chunk = str.__getitem__(text, slice(offset, offset + 1024))
            yield string_codec(chunk)[1:-1]
        yield '"'

    def float_text(number: float) -> str:
        if number != number:
            result = "NaN"
        elif number == infinity:
            result = "Infinity"
        elif number == -infinity:
            result = "-Infinity"
        else:
            return float.__repr__(number)
        if not encoder.allow_nan:
            raise ValueError("Out of range float values are not JSON compliant: " + repr(number))
        return result

    def short_text(item: Any) -> str | None:
        """The whole text of a small plain value, or nothing if `visit` must write it."""
        kind = type(item)
        if kind is str:
            return string_codec(item) if len(item) <= 1024 else None
        if item is None:
            return "null"
        if kind is bool:
            return "true" if item else "false"
        if kind is int:
            return int.__repr__(item)
        return float_text(item) if kind is float else None

    def enter(item: Any) -> None:
        if markers is not None:
            if id(item) in markers:
                raise ValueError("Circular reference detected")
            markers[id(item)] = item

    def leave(item: Any) -> None:
        if markers is not None:
            del markers[id(item)]

    def visit(item: Any, level: int) -> Iterator[str]:
        if (native_records and (type(item) is dict or type(item) is list or type(item) is tuple)
                and _bounded_native_record(item)):
            yield encoder.encode(item)
        elif isinstance(item, str):
            yield from string_parts(item)
        elif item is None:
            yield "null"
        elif item is True:
            yield "true"
        elif item is False:
            yield "false"
        elif isinstance(item, int):
            yield int.__repr__(item)
        elif isinstance(item, float):
            yield float_text(item)
        elif isinstance(item, (list, tuple)):
            if not item:
                yield "[]"
                return
            enter(item)
            try:
                yield "["
                # What precedes a record leaves before a lazy list is asked for that record.
                lazy = type(item) is not list and type(item) is not tuple
                if lazy:
                    yield ""
                next_level = level + 1 if indentation is not None else level
                newline = "\n" + indentation * next_level if indentation is not None else ""
                separator = encoder.item_separator + newline
                if newline:
                    yield newline
                first = True
                for child in item:
                    if not first:
                        yield separator
                    first = False
                    text = short_text(child)
                    if text is not None:
                        yield text
                    else:
                        yield from visit(child, next_level)
                    if lazy:
                        yield ""
                    # A lazy ProjectedArray may allocate its next record when
                    # advanced. Release this record before asking for that one.
                    del child
                if indentation is not None:
                    yield "\n" + indentation * level
                yield "]"
            finally:
                leave(item)
        elif isinstance(item, (dict, ProjectedObject)):
            if not item:
                yield "{}"
                return
            enter(item)
            try:
                yield "{"
                next_level = level + 1 if indentation is not None else level
                newline = "\n" + indentation * next_level if indentation is not None else ""
                separator = encoder.item_separator + newline
                if newline and not _LAZY_OBJECT_MEMBER_INDENT:
                    yield newline
                items = sorted(item.items()) if encoder.sort_keys else item.items()
                first = True
                for key, child in items:
                    if isinstance(key, str):
                        pass
                    elif isinstance(key, float):
                        key = float_text(key)
                    elif key is True:
                        key = "true"
                    elif key is False:
                        key = "false"
                    elif key is None:
                        key = "null"
                    elif isinstance(key, int):
                        key = int.__repr__(key)
                    elif encoder.skipkeys:
                        continue
                    else:
                        raise TypeError(
                            "keys must be str, int, float, bool or None, "
                            f"not {key.__class__.__name__}"
                        )
                    if first:
                        first = False
                        if newline and _LAZY_OBJECT_MEMBER_INDENT:
                            yield newline
                    else:
                        yield separator
                    yield from string_parts(key)
                    yield encoder.key_separator
                    text = short_text(child)
                    if text is not None:
                        yield text
                    else:
                        yield from visit(child, next_level)
                if indentation is not None and not (first and _LAZY_OBJECT_MEMBER_INDENT):
                    yield "\n" + indentation * level
                yield "}"
            finally:
                leave(item)
        else:
            enter(item)
            try:
                yield from visit(encoder.default(item), level)
            finally:
                leave(item)

    yield from _iter_joined_chunks(visit(value, 0))
