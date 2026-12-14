"""JavaScript string-composition semantics shared by the request resolvers (F02 §7.2).

Three resolvers project request targets: the source-ordered interpreter
(``EndpointDetector._flow_*``), the name-only resolver
(``EndpointDetector._resolve_string_expr_inner``) and the syntax index
(``SourceSyntax._request_shape``). Each resolves its own operands; this module decides what a
``String.prototype`` operation makes of them, so the three agree on every expression.

Values
    A string operand is a ``StringParts``: literal text and ``Hole`` pieces, in order. A hole
    is a value its resolver could not determine; ``Hole.name`` is the source name of a simple
    operand (``ue``) or None for a complex expression. A caller renders holes in its own
    notation (``${dynamic}``, ``${...}``, ``${name}``) with ``render``. Other primitive
    operands are JavaScript numbers (``int``/``float``), booleans, ``None`` for null and
    ``UNDEFINED``; ``JsRegExp`` is a regular-expression literal.

Operations
    ``apply_method(receiver, method, arguments)`` evaluates ``receiver.method(...arguments)``
    for a string receiver and a method in ``STRING_METHODS``. ``concat``, ``toString`` and
    ``valueOf`` keep holes in place: each unresolved operand stays one piece. Every other
    method computes only when the receiver and every argument are fully known; otherwise the
    whole result is one hole -- a partial result is never computed. ``split_join`` does the
    same for ``s.split(separator).join(joiner)``. A None result means the call is outside the
    model (an argument of a type the method would convert through user code, an unsupported
    pattern), and the caller keeps its own fallback.

Syntax
    ``string_method_call(node)`` recognizes ``receiver.method(...)``,
    ``String.prototype.method.call(receiver, ...)`` and
    ``String.prototype.method.apply(receiver, [...])`` in an ESTree node. Whether ``String``
    is the unshadowed global, and whether the built-in method is intact, stays the caller's
    question (``SourceSyntax.builtin_method_state``, F02 §8.2).

Page location (F03 §5)
    A read of the page location (``location.origin``, ``document.URL``, ``window.origin``,
    ``new URL(location.href).pathname`` ...) is a known symbolic value, not an unknown one.
    ``page_location_read(node)`` recognizes the expression; whether each root identifier is the
    unshadowed global it names (``LocationRead.roots``), and whether the String built-ins a
    document-URL form relies on are intact (``LocationRead.string_methods``), stays the
    caller's question, as for String methods. A resolver spells the value ``location_token``
    (``${location.origin}``, ``${location.documentUrl}``, ``${document.baseURI}``); as a piece
    of ``StringParts`` it is a ``LocationPart``, a hole that names its part (no operation
    computes over it). ``parts_from_text`` reads the tokens back, and
    ``normalize_location_text`` folds the spellings of the origin into ``${location.origin}``
    (F03 §5.3), the display form the location lane renders.
"""

from __future__ import annotations

import math
import re
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass
from typing import Any, Final, Literal


@dataclass(frozen=True)
class Hole:
    """One operand whose value is unknown."""

    name: str | None = None


@dataclass(frozen=True)
class LocationPart(Hole):
    """A page-location value (F03 §5): ``location.<part>``, the document URL or ``document.baseURI``.

    Its text depends on the page that runs the script, so every operation treats it as a hole;
    ``part`` keeps which value it is, for the resolvers' rendering (``location_token``).
    """

    part: str = "href"


class _Undefined:
    __slots__ = ()

    def __repr__(self) -> str:
        return "UNDEFINED"


UNDEFINED: Final = _Undefined()


@dataclass(frozen=True)
class JsRegExp:
    """A regular-expression literal ``/pattern/flags``."""

    pattern: str
    flags: str


Piece = str | Hole
StringParts = tuple[Piece, ...]
Operand = StringParts | Hole | int | float | bool | None | _Undefined | JsRegExp

# WhiteSpace and LineTerminator code points removed by `String.prototype.trim`.
JS_WHITESPACE: Final = (
    "\t\n\v\f\r             "
    "     　﻿"
)
# Methods whose result keeps the receiver's and the operands' holes in place.
HOLE_PRESERVING_METHODS: Final = frozenset({"concat", "toString", "valueOf"})
# Methods computed only over fully known operands.
COMPUTED_METHODS: Final = frozenset({
    "trim", "trimStart", "trimEnd", "toLowerCase", "toUpperCase", "slice", "substring",
    "replace", "replaceAll",
})
STRING_METHODS: Final = HOLE_PRESERVING_METHODS | COMPUTED_METHODS
# Upper bound on the text one operation produces; larger results stay one hole.
MAX_RESULT_LENGTH: Final = 65_536
# A pattern that matches its own text: escaped or plain non-special characters only.
_SIMPLE_PATTERN = re.compile(r"(?:\\[^A-Za-z0-9]|[^\\^$.|?*+()\[\]{}])+")
_WHOLE_HOLE: Final[StringParts] = (Hole(),)
# Page-location parts (F03 §5.2): the `Location` (and `URL`) properties a request target reads.
LOCATION_PARTS: Final = (
    "href", "origin", "protocol", "host", "hostname", "port", "pathname", "search", "hash",
)
# The document URL without query and hash (F03 §5.3), and the document base URL.
DOCUMENT_URL_PART: Final = "documentUrl"
BASE_URI_PART: Final = "baseURI"
# `top.location` / `parent.location` are taken to be this document's location (README §6, F-03).
SAME_DOCUMENT_LOCATION: Final = "same_document_location"
_LOCATION_TOKEN: Final = re.compile(
    r"\$\{(?:location\.(" + "|".join((*LOCATION_PARTS, DOCUMENT_URL_PART)) + r")|document\.baseURI)\}"
)


def parts(pieces: Iterable[Piece]) -> StringParts:
    """Normalize pieces: adjacent text merged, empty text dropped, holes kept in order."""
    normalized: list[Piece] = []
    for piece in pieces:
        if isinstance(piece, Hole):
            normalized.append(piece)
        elif piece:
            if normalized and isinstance(normalized[-1], str):
                normalized[-1] += piece
            else:
                normalized.append(piece)
    return tuple(normalized)


def known_text(value: StringParts) -> str | None:
    """The text of fully known parts, or None when any piece is a hole."""
    if any(isinstance(piece, Hole) for piece in value):
        return None
    return "".join(piece for piece in value if isinstance(piece, str))


def parts_from_text(text: str, marker: str) -> StringParts:
    """Parts of a resolver's rendered text whose unresolved slots are spelled ``marker``.

    A page-location token (``location_token``) in the text is the ``LocationPart`` it spells.
    """
    pieces: list[Piece] = []
    for index, chunk in enumerate(text.split(marker)):
        if index:
            pieces.append(Hole())
        position = 0
        for match in _LOCATION_TOKEN.finditer(chunk):
            pieces.append(chunk[position:match.start()])
            pieces.append(LocationPart(part=match.group(1) or BASE_URI_PART))
            position = match.end()
        pieces.append(chunk[position:])
    return parts(pieces)


def render(value: StringParts, placeholder: Callable[[Hole], str]) -> str:
    """Spell parts in a resolver's notation."""
    return "".join(placeholder(piece) if isinstance(piece, Hole) else piece for piece in value)


# One more than the largest array index: indices are the integers 0 .. 2**32 - 2.
_ARRAY_INDEX_LIMIT: Final = 2**32 - 1
_MAX_ARRAY_INDEX_DIGITS: Final = 10


def js_array_index(key: str) -> int | None:
    """The array index a property key names, or ``None`` (ECMAScript array index).

    A key is an array index when it is the canonical decimal text of an integer below
    ``2**32 - 1``: ASCII digits, no leading zero. ``"01"`` and keys of other digits (U+00B2
    superscript two, U+0661 Arabic-Indic one) are ordinary property names, as in JavaScript. At
    most ten characters are converted, so a key of any length or script is safe to test.
    """
    if not 0 < len(key) <= _MAX_ARRAY_INDEX_DIGITS or not key.isascii() or not key.isdigit():
        return None
    if len(key) > 1 and key[0] == "0":
        return None
    index = int(key)
    return index if index < _ARRAY_INDEX_LIMIT else None


def js_number_to_string(value: int | float) -> str:
    """ECMAScript Number::toString(10) for a finite or non-finite number."""
    if isinstance(value, bool):
        raise TypeError("a boolean is not a number")
    if isinstance(value, int):
        if abs(value) < 2**53:
            return str(value)
        value = float(value)
    if math.isnan(value):
        return "NaN"
    if math.isinf(value):
        return "Infinity" if value > 0 else "-Infinity"
    if value == 0:
        return "0"
    if value < 0:
        return "-" + js_number_to_string(-value)
    mantissa, _, exponent_text = repr(value).partition("e")
    exponent = int(exponent_text) if exponent_text else 0
    integer, _, fraction = mantissa.partition(".")
    raw = integer + fraction
    leading = len(raw) - len(raw.lstrip("0"))
    digits = raw.strip("0") or "0"
    # value = 0.<digits> x 10**point
    point = len(integer) + exponent - leading
    count = len(digits)
    if count <= point <= 21:
        return digits + "0" * (point - count)
    if 0 < point <= 21:
        return digits[:point] + "." + digits[point:]
    if -6 < point <= 0:
        return "0." + "0" * -point + digits
    shown = point - 1
    sign = "+" if shown >= 0 else "-"
    head = digits if count == 1 else digits[0] + "." + digits[1:]
    return f"{head}e{sign}{abs(shown)}"


def to_string(operand: Operand) -> StringParts | None:
    """ECMAScript ToString of a primitive operand; None for a value converted through code."""
    if isinstance(operand, tuple):
        return operand
    if isinstance(operand, Hole):
        return (operand,)
    if operand is None:
        return ("null",)
    if operand is UNDEFINED:
        return ("undefined",)
    if isinstance(operand, bool):
        return ("true" if operand else "false",)
    if isinstance(operand, (int, float)):
        return (js_number_to_string(operand),)
    return None


def _code_units_match_code_points(text: str) -> bool:
    return all(ord(character) < 0x10000 for character in text)


def _integer_argument(operand: Operand, default: float) -> float | None:
    """ToIntegerOrInfinity of a numeric or undefined argument; None for any other type."""
    if operand is UNDEFINED:
        return default
    if isinstance(operand, bool) or not isinstance(operand, (int, float)):
        return None
    if isinstance(operand, float):
        if math.isnan(operand):
            return 0.0
        if math.isinf(operand):
            return operand
        return float(math.trunc(operand))
    return float(operand)


def _clamp(position: float, length: int) -> int:
    return int(min(max(position, 0.0), float(length)))


def _slice(text: str, arguments: Sequence[Operand]) -> str | None:
    length = len(text)
    start = _integer_argument(arguments[0] if arguments else UNDEFINED, 0.0)
    end = _integer_argument(arguments[1] if len(arguments) > 1 else UNDEFINED, float(length))
    if start is None or end is None:
        return None
    first = _clamp(length + start if start < 0 else start, length)
    last = _clamp(length + end if end < 0 else end, length)
    return text[first:last] if first < last else ""


def _substring(text: str, arguments: Sequence[Operand]) -> str | None:
    length = len(text)
    start = _integer_argument(arguments[0] if arguments else UNDEFINED, 0.0)
    end = _integer_argument(arguments[1] if len(arguments) > 1 else UNDEFINED, float(length))
    if start is None or end is None:
        return None
    first, last = _clamp(start, length), _clamp(end, length)
    return text[min(first, last):max(first, last)]


def _substitution(matched: str, position: int, text: str, replacement: str) -> str | None:
    """GetSubstitution without capture groups; None for a `$<digit>`/`$<` reference."""
    out: list[str] = []
    index = 0
    while index < len(replacement):
        character = replacement[index]
        following = replacement[index + 1] if index + 1 < len(replacement) else ""
        if character != "$" or not following:
            out.append(character)
            index += 1
            continue
        if following == "$":
            out.append("$")
        elif following == "&":
            out.append(matched)
        elif following == "`":
            out.append(text[:position])
        elif following == "'":
            out.append(text[position + len(matched):])
        elif following.isdigit() or following == "<":
            return None
        else:
            out.append("$" + following)
        index += 2
    return "".join(out)


def _literal_pattern(pattern: Operand, *, require_global: bool) -> tuple[str, bool] | None:
    """The searched text of a string or simple regular expression, and whether all match."""
    if isinstance(pattern, JsRegExp):
        if set(pattern.flags) - {"g"} or not _SIMPLE_PATTERN.fullmatch(pattern.pattern):
            return None
        if require_global and "g" not in pattern.flags:
            return None
        return re.sub(r"\\(.)", r"\1", pattern.pattern), "g" in pattern.flags
    if isinstance(pattern, tuple):
        text = known_text(pattern)
        return (text, False) if text is not None else None
    return None


def _replace(text: str, arguments: Sequence[Operand], *, every: bool) -> str | None:
    if len(arguments) < 2:
        return None
    searched = _literal_pattern(arguments[0], require_global=every and isinstance(arguments[0], JsRegExp))
    replacement_parts = arguments[1] if isinstance(arguments[1], tuple) else None
    replacement = known_text(replacement_parts) if replacement_parts is not None else None
    if searched is None or replacement is None:
        return None
    needle, global_flag = searched
    every = every or global_flag
    out: list[str] = []
    position = 0
    while True:
        found = text.find(needle, position)
        if found < 0 or found > len(text):
            break
        substituted = _substitution(needle, found, text, replacement)
        if substituted is None:
            return None
        out.append(text[position:found])
        out.append(substituted)
        if not every:
            position = found + len(needle)
            break
        if needle:
            position = found + len(needle)
        else:
            # An empty pattern matches before every code unit and at the end.
            if found < len(text):
                out.append(text[found])
            position = found + 1
            if position > len(text):
                return "".join(out)
        if position > len(text):
            break
    out.append(text[position:])
    return "".join(out)


def _computed(text: str, method: str, arguments: Sequence[Operand]) -> str | None:
    if method in {"trim", "trimStart", "trimEnd"}:
        if method != "trimEnd":
            text = text.lstrip(JS_WHITESPACE)
        if method != "trimStart":
            text = text.rstrip(JS_WHITESPACE)
        return text
    if method in {"toLowerCase", "toUpperCase"}:
        # Locale-independent case mapping agrees with Unicode default mapping only for ASCII.
        if not text.isascii():
            return None
        return text.lower() if method == "toLowerCase" else text.upper()
    if not _code_units_match_code_points(text):
        return None
    if method == "slice":
        return _slice(text, arguments)
    if method == "substring":
        return _substring(text, arguments)
    if method in {"replace", "replaceAll"}:
        return _replace(text, arguments, every=method == "replaceAll")
    return None


def apply_method(
    receiver: StringParts, method: str, arguments: Sequence[Operand],
) -> StringParts | None:
    """Evaluate ``receiver.method(...arguments)`` for a string receiver (see module doc)."""
    if method not in STRING_METHODS:
        return None
    if method in {"toString", "valueOf"}:
        return receiver
    if method == "concat":
        pieces: list[Piece] = list(receiver)
        for argument in arguments:
            converted = to_string(argument)
            if converted is None:
                return None
            pieces.extend(converted)
        result = parts(pieces)
        return result if sum(len(piece) for piece in result if isinstance(piece, str)) <= MAX_RESULT_LENGTH else _WHOLE_HOLE
    text = known_text(receiver)
    if text is None or any(isinstance(argument, Hole) or (
        isinstance(argument, tuple) and known_text(argument) is None
    ) for argument in arguments):
        return _WHOLE_HOLE
    computed = _computed(text, method, arguments)
    if computed is None:
        return None
    return parts((computed,)) if len(computed) <= MAX_RESULT_LENGTH else _WHOLE_HOLE


def _string_text(operand: Operand) -> tuple[bool, str | None]:
    """(is a string or undefined, known text); undefined has no text."""
    if operand is UNDEFINED:
        return True, None
    if isinstance(operand, Hole):
        return True, None
    if isinstance(operand, tuple):
        return True, known_text(operand)
    return False, None


def split_join(receiver: StringParts, separator: Operand, joiner: Operand) -> StringParts | None:
    """Evaluate ``receiver.split(separator).join(joiner)`` (no limit argument)."""
    separator_ok, separator_text = _string_text(separator)
    joiner_ok, joiner_text = _string_text(joiner)
    if not separator_ok or not joiner_ok:
        return None
    text = known_text(receiver)
    if (
        text is None
        or separator is not UNDEFINED and separator_text is None
        or joiner is not UNDEFINED and joiner_text is None
    ):
        return _WHOLE_HOLE
    if separator_text is None:
        return parts((text,))
    if not _code_units_match_code_points(text):
        return None
    pieces = list(text) if separator_text == "" else text.split(separator_text)
    joined = ("," if joiner_text is None else joiner_text).join(pieces)
    return parts((joined,)) if len(joined) <= MAX_RESULT_LENGTH else _WHOLE_HOLE


@dataclass(frozen=True)
class StringMethodCall:
    """A recognized String method call in an ESTree tree."""

    receiver: Any
    method: str
    arguments: tuple[Any, ...]
    # `String.prototype.m.call|apply(...)`: the method is read from the global `String`.
    borrowed_from: Any = None
    via: Literal["member", "call", "apply"] = "member"


def _static_member_name(node: Any) -> str | None:
    if not isinstance(node, dict) or node.get("type") != "MemberExpression":
        return None
    prop = node.get("property")
    if not isinstance(prop, dict):
        return None
    if not node.get("computed"):
        name = prop.get("name")
        return name if isinstance(name, str) else None
    value = prop.get("value")
    return value if prop.get("type") == "Literal" and isinstance(value, str) else None


def _unwrap(node: Any) -> Any:
    while isinstance(node, dict) and node.get("type") in {"ParenthesizedExpression", "ChainExpression"}:
        node = node.get("expression")
    return node


def string_method_call(node: Any) -> StringMethodCall | None:
    """Recognize a direct or borrowed String method call (see module doc)."""
    node = _unwrap(node)
    if not isinstance(node, dict) or node.get("type") != "CallExpression" or node.get("optional"):
        return None
    callee = _unwrap(node.get("callee"))
    method = _static_member_name(callee)
    if method is None or not isinstance(callee, dict) or callee.get("optional"):
        return None
    arguments = tuple(node.get("arguments") or ())
    if method in {"call", "apply"}:
        borrowed = _unwrap(callee.get("object"))
        borrowed_method = _static_member_name(borrowed)
        prototype = _unwrap(borrowed.get("object")) if isinstance(borrowed, dict) else None
        if (
            borrowed_method in STRING_METHODS
            and _static_member_name(prototype) == "prototype"
            and isinstance(prototype, dict)
        ):
            constructor = _unwrap(prototype.get("object"))
            if not arguments or any(
                not isinstance(argument, dict) or argument.get("type") == "SpreadElement"
                for argument in arguments
            ):
                return None
            receiver, rest = arguments[0], arguments[1:]
            if method == "apply":
                if len(rest) > 1:
                    return None
                listed = _unwrap(rest[0]) if rest else None
                if listed is None:
                    rest = ()
                elif listed.get("type") == "ArrayExpression" and all(
                    isinstance(element, dict) and element.get("type") != "SpreadElement"
                    for element in listed.get("elements") or ()
                ):
                    rest = tuple(listed.get("elements") or ())
                else:
                    return None
            assert isinstance(borrowed_method, str)
            via: Literal["call", "apply"] = "apply" if method == "apply" else "call"
            return StringMethodCall(receiver, borrowed_method, tuple(rest), constructor, via)
        return None
    if method not in STRING_METHODS:
        return None
    return StringMethodCall(_unwrap(callee.get("object")), method, arguments)


def is_string_prototype_reference(node: Any, is_global_string: Callable[[Any], bool]) -> bool:
    """Whether ``node`` is ``<String>.prototype`` for a node the caller proves is ``String``."""
    node = _unwrap(node)
    return _static_member_name(node) == "prototype" and isinstance(node, dict) and is_global_string(
        _unwrap(node.get("object")),
    )


# ------------------------------------------------------------------------------------------------
# Page location (F03 §5)

_GLOBAL_OBJECT_NAMES: Final = frozenset({"window", "self", "globalThis"})
_FRAME_NAMES: Final = frozenset({"top", "parent"})
# `document` properties that are the document URL (`href`) or its base URL.
_DOCUMENT_URL_PROPERTIES: Final = {"URL": "href", "documentURI": "href", "baseURI": BASE_URI_PART}
# The pattern of `href.replace(/[?#].*$/, "")`, which drops the query and the fragment.
_QUERY_HASH_PATTERN: Final = JsRegExp("[?#].*$", "")
# A root identifier and the global it must be: `(global name, Identifier node)`.
LocationRoot = tuple[str, dict[str, Any]]


@dataclass(frozen=True)
class LocationRead:
    """A recognized page-location read (``page_location_read``)."""

    part: str
    # Named assumptions of the value (`same_document_location` for `top` / `parent`).
    assumptions: frozenset[str]
    # Each identifier must be the unshadowed global it names for the read to be the page's.
    roots: tuple[LocationRoot, ...]
    # `String.prototype` methods the value relies on (the document-URL forms).
    string_methods: tuple[str, ...] = ()

    @property
    def token(self) -> str:
        return location_token(self.part)

    @property
    def piece(self) -> LocationPart:
        return LocationPart(part=self.part)


def location_token(part: str) -> str:
    """The display spelling of a page-location value, as the location lane renders it."""
    return "${document.baseURI}" if part == BASE_URI_PART else f"${{location.{part}}}"


_ORIGIN_TOKEN: Final = location_token("origin")
# Compositions that spell the origin (F03 §5.3): `protocol//hostname:port` first, the longer one.
_ORIGIN_SPELLINGS: Final = (
    f"{location_token('protocol')}//{location_token('hostname')}:{location_token('port')}",
    f"{location_token('protocol')}//{location_token('host')}",
)


def has_location_token(text: str) -> bool:
    """Whether rendered text holds a page-location value."""
    return "${" in text and _LOCATION_TOKEN.search(text) is not None


def location_free_text(text: str) -> str:
    """Rendered text without its page-location tokens (the characters every page sees)."""
    return _LOCATION_TOKEN.sub("", text)


def normalize_location_text(text: str) -> str:
    """Fold the spellings of the page origin into ``${location.origin}`` (display form only)."""
    if "${location.protocol}//" not in text:
        return text
    for spelling in _ORIGIN_SPELLINGS:
        text = text.replace(spelling, _ORIGIN_TOKEN)
    return text


def _identifier_name(node: Any) -> str | None:
    if isinstance(node, dict) and node.get("type") == "Identifier":
        name = node.get("name")
        return name if isinstance(name, str) else None
    return None


def _plain_member(node: Any) -> tuple[Any, str | None]:
    """The receiver and static key of a non-optional member expression."""
    if not isinstance(node, dict) or node.get("type") != "MemberExpression" or node.get("optional"):
        return None, None
    return _unwrap(node.get("object")), _static_member_name(node)


def _global_object_roots(node: Any) -> tuple[LocationRoot, ...] | None:
    """`window` / `self` / `globalThis`."""
    name = _identifier_name(node)
    return ((name, node),) if name in _GLOBAL_OBJECT_NAMES else None


def _global_member_roots(node: Any, names: frozenset[str]) -> tuple[LocationRoot, ...] | None:
    """A global named in ``names``: bare, or read from the global object."""
    name = _identifier_name(node)
    if name is not None:
        return ((name, node),) if name in names else None
    receiver, key = _plain_member(node)
    return _global_object_roots(receiver) if key in names else None


def _location_object(node: Any) -> tuple[frozenset[str], tuple[LocationRoot, ...]] | None:
    """A reference to the page's `Location` object, or a `URL` parsed from its href."""
    node = _unwrap(node)
    if _identifier_name(node) == "location":
        return frozenset(), (("location", node),)
    if isinstance(node, dict) and node.get("type") == "NewExpression":
        arguments = node.get("arguments") or []
        if _identifier_name(_unwrap(node.get("callee"))) != "URL" or len(arguments) != 1:
            return None
        argument = _unwrap(arguments[0])
        constructor: LocationRoot = ("URL", _unwrap(node.get("callee")))
        if _identifier_name(argument) == "location":
            # `new URL(location)` stringifies the Location object: its href.
            return frozenset(), (constructor, ("location", argument))
        read = _href_read(argument)
        return (read.assumptions, (constructor, *read.roots)) if read is not None else None
    receiver, key = _plain_member(node)
    if key != "location":
        return None
    roots = _global_object_roots(receiver) or _global_member_roots(receiver, frozenset({"document"}))
    if roots is not None:
        return frozenset(), roots
    frame = _global_member_roots(receiver, _FRAME_NAMES)
    if frame is not None:
        return frozenset({SAME_DOCUMENT_LOCATION}), frame
    return None


def _href_read(node: Any) -> LocationRead | None:
    read = page_location_read(node)
    return read if read is not None and read.part == "href" and not read.string_methods else None


def _literal_value(node: Any) -> tuple[bool, Any]:
    node = _unwrap(node)
    if (
        not isinstance(node, dict) or node.get("type") != "Literal"
        or node.get("regex") is not None or "bigint" in node
    ):
        return False, None
    return True, node.get("value")


def _document_url_split(node: dict[str, Any]) -> LocationRead | None:
    """`href.split("#")[0]` / `href.split("?")[0]`."""
    if not node.get("computed") or node.get("optional"):
        return None
    found, index = _literal_value(node.get("property"))
    if not found or index not in (0, "0") or isinstance(index, bool):
        return None
    call = _unwrap(node.get("object"))
    if not isinstance(call, dict) or call.get("type") != "CallExpression" or call.get("optional"):
        return None
    receiver, method = _plain_member(_unwrap(call.get("callee")))
    arguments = call.get("arguments") or []
    if method != "split" or len(arguments) != 1:
        return None
    found, separator = _literal_value(arguments[0])
    read = _href_read(receiver) if found and separator in ("#", "?") else None
    if read is None:
        return None
    return LocationRead(DOCUMENT_URL_PART, read.assumptions, read.roots, ("split",))


def _document_url_replace(node: dict[str, Any]) -> LocationRead | None:
    """`href.replace(/[?#].*$/, "")`."""
    if node.get("optional"):
        return None
    receiver, method = _plain_member(_unwrap(node.get("callee")))
    arguments = [_unwrap(argument) for argument in node.get("arguments") or []]
    if method != "replace" or len(arguments) != 2:
        return None
    pattern = arguments[0].get("regex") if isinstance(arguments[0], dict) else None
    found, replacement = _literal_value(arguments[1])
    if (
        not isinstance(pattern, dict)
        or JsRegExp(str(pattern.get("pattern")), str(pattern.get("flags"))) != _QUERY_HASH_PATTERN
        or not found or replacement != ""
    ):
        return None
    read = _href_read(receiver)
    if read is None:
        return None
    return LocationRead(DOCUMENT_URL_PART, read.assumptions, read.roots, ("replace",))


def page_location_read(node: Any) -> LocationRead | None:
    """Recognize a page-location read (F03 §5.2) in an ESTree node.

    ``location.<part>`` through ``location``, ``window|self|globalThis.location``,
    ``document.location`` and ``top|parent.location`` (``same_document_location``);
    ``document.URL`` / ``document.documentURI`` (the href) and ``document.baseURI``;
    ``origin`` and ``window|self|globalThis.origin``; ``new URL(<href>).<part>``; and the
    document URL ``<href>.split("#"|"?")[0]`` / ``<href>.replace(/[?#].*$/, "")``.
    """
    node = _unwrap(node)
    if not isinstance(node, dict):
        return None
    kind = node.get("type")
    if kind == "Identifier":
        return LocationRead("origin", frozenset(), (("origin", node),)) if node.get("name") == "origin" else None
    if kind == "CallExpression":
        return _document_url_replace(node)
    if kind != "MemberExpression" or node.get("optional"):
        return None
    receiver, key = _plain_member(node)
    if key is None or key == "0":
        return _document_url_split(node)
    if key in LOCATION_PARTS:
        located = _location_object(receiver)
        if located is not None:
            return LocationRead(key, located[0], located[1])
    if key in _DOCUMENT_URL_PROPERTIES:
        roots = _global_member_roots(receiver, frozenset({"document"}))
        if roots is not None:
            return LocationRead(_DOCUMENT_URL_PROPERTIES[key], frozenset(), roots)
    if key == "origin":
        roots = _global_object_roots(receiver)
        if roots is not None:
            return LocationRead("origin", frozenset(), roots)
    return None
