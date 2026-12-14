"""Bounded evaluation of inert URL programs for an explicitly named document (F-03 §7).

A URL program is the serialisable expression tree that the location lane
(:mod:`bundleInspector.rules.location_urls`) stores in ``ResolvedUrl.program``. Detection never
runs JavaScript: this module evaluates the tree for one page URL and returns a concrete URL only
when every operation on the way reproduces the JavaScript semantics exactly. Any operation it
cannot reproduce (an unsupported coercion, a regular expression outside the supported subset, a
``placeholder`` operand, a WHATWG parse failure) makes the evaluation fail, so a variant is either
concretized character for character or left as a template (F-03 §4 invariant 2).
"""

from __future__ import annotations

import math
import re
from collections.abc import Callable, Iterator, Mapping, Sequence
from dataclasses import dataclass
from itertools import islice
from typing import Any, Final, TypeVar
from urllib.parse import quote

import regex
from pydantic_core import Url

from bundleInspector.rules.string_ops import js_array_index, js_number_to_string

LOCATION_PARTS: Final = (
    "href", "origin", "protocol", "host", "hostname", "port", "pathname", "search", "hash",
)
_PARTS = frozenset(LOCATION_PARTS)
# `document.baseURI`: the document base URL (`AssetProvenance.document_base_url`), else `href`.
DOCUMENT_BASE_PART: Final = "baseURI"
PROGRAM_OPS: Final = frozenset({
    "lit", "num", "loc", "concat", "cond", "split", "len", "index", "replace", "slice",
    "substring", "substr", "indexOf", "lastIndexOf", "startsWith", "endsWith", "includes",
    "lower", "upper", "add", "sub", "gt", "ge", "lt", "le", "eq", "ne", "not", "and", "or",
    "url", "prop", "placeholder", "null", "array", "object", "encode",
})
STRING_METHOD_OPS: Final = frozenset({
    "slice", "substring", "substr", "indexOf", "lastIndexOf", "startsWith", "endsWith",
    "includes",
})
COMPARISON_OPS: Final = frozenset({"gt", "ge", "lt", "le", "eq", "ne"})
MAX_PROGRAM_NODES: Final = 256
MAX_VARIANTS: Final = 8
MAX_REGEX_LENGTH: Final = 1024
REGEX_TIMEOUT_SECONDS: Final = 0.05
_MAX_TEXT = 8192
_MAX_DEPTH = 64
_MAX_SAFE_INTEGER = 2**53 - 1
_SCHEME = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*:")
# ECMAScript WhiteSpace and LineTerminator code points (StringToNumber trims them).
_JS_WHITESPACE = (
    "\t\n\v\f\r             "
    "     　﻿"
)
_JS_LINE_TERMINATORS = "\n\r  "
_DECIMAL_INTEGER = re.compile(r"[+-]?[0-9]+")
_NUMERIC_LITERAL = re.compile(
    r"[+-]?(?:Infinity|[0-9]+\.?[0-9]*(?:[eE][+-]?[0-9]+)?|\.[0-9]+(?:[eE][+-]?[0-9]+)?)"
    r"|0[xX][0-9A-Fa-f]+|0[oO][0-7]+|0[bB][01]+"
)


# What one evaluation turns the program's result into (`evaluate_program`, `evaluate_program_value`).
_Result = TypeVar("_Result")


class ProgramEvaluationError(Exception):
    """The program uses an operation whose JavaScript result is not reproduced exactly."""


class _Undefined:
    """JavaScript `undefined` (an out-of-range index)."""


_UNDEFINED = _Undefined()

# `encodeURIComponent` and `encodeURI` leave these characters as they are (ECMAScript Encode).
_URI_COMPONENT_SAFE = "-_.!~*'()"
_URI_SAFE = _URI_COMPONENT_SAFE + ";,/?:@&=+$#"
ENCODE_FUNCTIONS: Final = {"component": "encodeURIComponent", "uri": "encodeURI"}
# Keys an object value may not have: `__proto__` sets the prototype of a literal, and the others are
# called by `JSON.stringify` and string conversion (user code).
_OBJECT_KEYS_CALLED = frozenset({"__proto__", "toJSON", "toString", "valueOf"})


@dataclass(frozen=True)
class JsArray:
    """A JavaScript array value: its items in order."""

    items: tuple[RequestValue, ...]


@dataclass(frozen=True)
class JsObject:
    """A plain JavaScript object value: its own properties in property order.

    Property order is ECMAScript's: array-index keys ascending, then the other keys in the order
    they were created (a later duplicate key keeps the first key's position).
    """

    entries: tuple[tuple[str, RequestValue], ...]


# A value of a program that a request can take: a string, a number (a safe integer or a finite
# double that is not one), a boolean, null, an array or a plain object.
RequestValue = str | int | float | bool | None | JsArray | JsObject


@dataclass(frozen=True)
class _UrlObject:
    """A `URL` object (the result of `new URL(...)`): its serialized href and parts."""

    parts: Mapping[str, str]


@dataclass(frozen=True)
class _ObjectValue:
    """A plain object (an object literal) during evaluation: its properties in property order."""

    entries: tuple[tuple[str, Any], ...]


def _property_order(entries: Sequence[tuple[str, Any]]) -> tuple[tuple[str, Any], ...]:
    """Own properties in ECMAScript order: array-index keys ascending, then creation order."""
    values: dict[str, Any] = {}
    for key, value in entries:
        # A later duplicate replaces the value and keeps the first key's position.
        values[key] = value
    indexed = sorted((index, key) for key in values if (index := js_array_index(key)) is not None)
    ordered = [*(key for _, key in indexed), *(key for key in values if js_array_index(key) is None)]
    return tuple((key, values[key]) for key in ordered)


def location_parts(value: str) -> dict[str, str] | None:
    """The `Location` serialization of an HTTP(S) URL (`port` is "" for the default port)."""
    if len(value) > _MAX_TEXT:
        return None
    try:
        url = Url(value)
    except ValueError:
        return None
    if url.scheme not in {"http", "https"} or not url.host or url.username or url.password:
        return None
    port = str(url.port) if url.port not in (None, 443 if url.scheme == "https" else 80) else ""
    host = url.host + (":" + port if port else "")
    return {
        "href": str(url),
        "protocol": url.scheme + ":",
        "host": host,
        "hostname": url.host,
        "port": port,
        "origin": url.scheme + "://" + host,
        "pathname": url.path or "/",
        "search": "?" + url.query if url.query else "",
        "hash": "#" + url.fragment if url.fragment else "",
    }


def resolve_document_url(value: str, page_url: str) -> str | None:
    """Resolve HTTP(S) URL references without collapsing consecutive path separators."""
    parts = location_parts(page_url)
    if (
        parts is None
        or len(value) > _MAX_TEXT
        or value != value.strip()
        or any(ord(c) < 32 for c in value)
    ):
        return None
    if _SCHEME.match(value):
        if not re.match(r"https?://", value, re.I):
            return None
        absolute = value
    elif not value or value.startswith("#"):
        absolute = parts["href"].partition("#")[0] + value
    elif value.startswith("?"):
        absolute = parts["origin"] + parts["pathname"] + value
    else:
        path = re.split(r"(?=[?#])", value, maxsplit=1)[0]
        reference = path.replace("\\", "/") + value[len(path) :]
        if reference.startswith("//"):
            absolute = parts["protocol"] + reference
        else:
            base = "" if reference.startswith("/") else parts["pathname"].rpartition("/")[0] + "/"
            absolute = parts["origin"] + base + reference
    result = location_parts(absolute)
    return result["href"] if result is not None else None


# --------------------------------------------------------------------------------------------
# Program structure


def _children(node: Mapping[str, Any]) -> Iterator[Any]:
    op = node.get("op")
    if op == "concat":
        items = node.get("items")
        yield from items if isinstance(items, list) else [None]
    elif op == "cond":
        yield node.get("test")
        yield node.get("then")
        yield node.get("else")
    elif op in {"add", "sub", "and", "or"} | COMPARISON_OPS:
        yield node.get("left")
        yield node.get("right")
    elif op == "url":
        yield node.get("rel")
        if "base" in node:
            yield node.get("base")
    elif op in STRING_METHOD_OPS:
        yield node.get("of")
        args = node.get("args")
        yield from args if isinstance(args, list) else [None]
    elif op == "index":
        yield node.get("of")
        if not isinstance(node.get("index"), int):
            yield node.get("index")
    elif op in {"split", "len", "replace", "lower", "upper", "not", "prop", "encode"}:
        yield node.get("of")
    elif op == "array":
        items = node.get("items")
        yield from items if isinstance(items, list) else [None]
    elif op == "object":
        entries = node.get("entries")
        if not isinstance(entries, list):
            yield None
            return
        for entry in entries:
            valid = isinstance(entry, list) and len(entry) == 2 and isinstance(entry[0], str)
            yield entry[1] if valid else None


def program_node_count(program: object, limit: int = MAX_PROGRAM_NODES) -> int | None:
    """Number of nodes of a well-formed program, or None (malformed, or more than ``limit``)."""
    count = 0
    pending: list[tuple[object, int]] = [(program, 0)]
    while pending:
        node, depth = pending.pop()
        count += 1
        if (
            count > limit
            or depth > _MAX_DEPTH
            or not isinstance(node, dict)
            or node.get("op") not in PROGRAM_OPS
        ):
            return None
        pending.extend((child, depth + 1) for child in _children(node))
    return count


def _skeleton_choices(node: Mapping[str, Any]) -> Iterator[tuple[bool, ...]]:
    """Branch choices of the conditionals that select template text, true branch first."""
    op = node.get("op")
    if op == "cond":
        for key, truth in (("then", True), ("else", False)):
            for choices in _skeleton_choices(node[key]):
                yield (truth, *choices)
    elif op == "concat":
        rows: list[tuple[bool, ...]] = [()]
        for item in node["items"]:
            options = list(islice(_skeleton_choices(item), MAX_VARIANTS + 1))
            rows = list(
                islice((left + right for left in rows for right in options), MAX_VARIANTS + 1)
            )
        yield from rows
    else:
        yield ()


def program_variants(program: Mapping[str, Any]) -> tuple[list[tuple[bool, ...]], bool]:
    """Choice sequences of the program's template conditionals (at most 8) and a truncated flag.

    The template skeleton is the program root, the items of a skeleton ``concat`` and the
    branches of a skeleton ``cond``; each skeleton conditional doubles the variants (product,
    true branch first). ``evaluate_url(..., branches=...)`` records the choices of the same
    conditionals in the same order, so :func:`variant_id` maps an evaluation to its variant.
    """
    choices = list(islice(_skeleton_choices(program), MAX_VARIANTS + 1))
    return choices[:MAX_VARIANTS], len(choices) > MAX_VARIANTS


def variant_id(program: Mapping[str, Any], branches: list[bool]) -> str | None:
    """The id (``V1``…) of the variant an evaluation took, given its recorded ``branches``."""
    if program_node_count(program) is None:
        return None
    choices, _ = program_variants(program)
    if len(choices) < 2:
        return None
    selected = tuple(branches)
    for index, row in enumerate(choices, 1):
        if row == selected:
            return f"V{index}"
    return None


# --------------------------------------------------------------------------------------------
# JavaScript regular expression subset (F-03 §7.3 item 3)

_JS_SPACE_CLASS = (
    "\\t\\n\\x0b\\x0c\\r \\u00a0\\u1680\\u2000-\\u200a\\u2028\\u2029\\u202f\\u205f\\u3000\\ufeff"
)
_SHORTHAND = {"d": "0-9", "w": "A-Za-z0-9_", "s": _JS_SPACE_CLASS}
_CONTROL_ESCAPES = {"n": "\n", "r": "\r", "t": "\t", "f": "\f", "v": "\v"}
_SYNTAX_CHARACTERS = frozenset("^$\\.*+?()[]{}|/-")


@dataclass(frozen=True)
class JsRegex:
    """A JavaScript regular expression converted to an equivalent Python (`regex`) pattern."""

    compiled: Any
    global_match: bool
    group_count: int
    # A capturing group inside a quantified group: JavaScript resets its capture on every
    # iteration and Python does not, so `$n` replacements of such a pattern are not reproduced.
    quantified_captures: bool


def _literal(char: str) -> str:
    """One character as Python pattern text (valid inside and outside a character class)."""
    if char.isascii() and char.isalnum():
        return char
    code = ord(char)
    if code < 0x100:
        return f"\\x{code:02x}"
    if code < 0x10000:
        return f"\\u{code:04x}"
    return f"\\U{code:08x}"


class _RegexParser:
    """Recursive-descent translation of the supported JavaScript pattern subset."""

    def __init__(self, source: str, multiline: bool):
        self.source = source
        self.position = 0
        self.multiline = multiline
        self.groups = 0
        self.quantified_captures = False

    def fail(self) -> ProgramEvaluationError:
        return ProgramEvaluationError("unsupported regular expression")

    def peek(self, offset: int = 0) -> str:
        index = self.position + offset
        return self.source[index] if index < len(self.source) else ""

    def parse(self) -> str:
        result = self.disjunction()
        if self.position != len(self.source):
            raise self.fail()
        return result

    def disjunction(self) -> str:
        alternatives = [self.alternative()]
        while self.peek() == "|":
            self.position += 1
            alternatives.append(self.alternative())
        return "|".join(alternatives)

    def alternative(self) -> str:
        output: list[str] = []
        while self.position < len(self.source) and self.peek() not in "|)":
            output.append(self.term())
        return "".join(output)

    def term(self) -> str:
        char = self.peek()
        if char == "^":
            self.position += 1
            self.reject_quantifier()
            return "(?:(?<=[\\n\\r\\u2028\\u2029])|\\A)" if self.multiline else "\\A"
        if char == "$":
            self.position += 1
            self.reject_quantifier()
            return "(?=[\\n\\r\\u2028\\u2029]|\\Z)" if self.multiline else "\\Z"
        groups_before = self.groups
        atom, quantifiable = self.atom()
        if not quantifiable:
            return atom
        quantifier = self.quantifier()
        if quantifier and self.groups > groups_before:
            self.quantified_captures = True
        return atom + quantifier

    def reject_quantifier(self) -> None:
        if self.peek() in {"*", "+", "?"} or (self.peek() == "{" and self.quantifier_ahead()):
            raise self.fail()

    def quantifier_ahead(self) -> bool:
        return re.match(r"\{[0-9]+(?:,[0-9]*)?\}", self.source[self.position :]) is not None

    def quantifier(self) -> str:
        char = self.peek()
        if char in {"*", "+", "?"}:
            self.position += 1
            quantifier = char
        elif char == "{":
            found = re.match(r"\{([0-9]+)(?:(,)([0-9]*))?\}", self.source[self.position :])
            if found is None:
                raise self.fail()
            low = int(found.group(1))
            high = int(found.group(3)) if found.group(3) else None
            if low > 1000 or (high is not None and (high > 1000 or high < low)):
                raise self.fail()
            self.position += found.end()
            quantifier = found.group(0)
        else:
            return ""
        if self.peek() == "?":
            self.position += 1
            quantifier += "?"
        return quantifier

    def atom(self) -> tuple[str, bool]:
        char = self.peek()
        if char == "(":
            if self.peek(1) == "?":
                if self.peek(2) != ":":
                    # Lookaround, named groups and modifiers are outside the subset.
                    raise self.fail()
                self.position += 3
                prefix = "(?:"
            else:
                self.position += 1
                self.groups += 1
                prefix = "("
            inner = self.disjunction()
            if self.peek() != ")":
                raise self.fail()
            self.position += 1
            return prefix + inner + ")", True
        if char == ")":
            raise self.fail()
        if char == "[":
            return self.character_class(), True
        if char == ".":
            self.position += 1
            return "[^\\n\\r\\u2028\\u2029]", True
        if char in {"*", "+", "?"}:
            raise self.fail()
        if char == "{":
            raise self.fail()
        if char == "\\":
            return self.escape(), True
        self.position += 1
        return _literal(char), True

    def escape(self) -> str:
        self.position += 1
        char = self.peek()
        if not char:
            raise self.fail()
        self.position += 1
        if char in _SHORTHAND:
            return "[" + _SHORTHAND[char] + "]"
        if char.lower() in _SHORTHAND:
            return "[^" + _SHORTHAND[char.lower()] + "]"
        if char in _CONTROL_ESCAPES:
            return _literal(_CONTROL_ESCAPES[char])
        if char == "0" and not self.peek().isdigit():
            return "\\x00"
        if char in {"x", "u"}:
            return _literal(self.hex_escape(char))
        if char in _SYNTAX_CHARACTERS or (not char.isalnum() and char != "_" and char.isascii()):
            return _literal(char)
        # Backreferences (`\1`, `\k<…>`), word boundaries, `\c`, and identity escapes of letters.
        raise self.fail()

    def hex_escape(self, kind: str) -> str:
        width = 2 if kind == "x" else 4
        digits = self.source[self.position : self.position + width]
        if len(digits) != width or not re.fullmatch(r"[0-9A-Fa-f]+", digits):
            raise self.fail()
        self.position += width
        code = int(digits, 16)
        if 0xD800 <= code <= 0xDFFF:
            raise self.fail()
        return chr(code)

    def class_atom(self) -> tuple[bool, str]:
        """One class member: (True, range text) for a shorthand, else (False, the character)."""
        char = self.peek()
        if char == "\\":
            self.position += 1
            escaped = self.peek()
            if not escaped:
                raise self.fail()
            self.position += 1
            if escaped in _SHORTHAND:
                return True, _SHORTHAND[escaped]
            if escaped == "b":
                return False, "\b"
            if escaped in _CONTROL_ESCAPES:
                return False, _CONTROL_ESCAPES[escaped]
            if escaped == "0" and not self.peek().isdigit():
                return False, "\x00"
            if escaped in {"x", "u"}:
                return False, self.hex_escape(escaped)
            if escaped in _SYNTAX_CHARACTERS or (
                not escaped.isalnum() and escaped != "_" and escaped.isascii()
            ):
                return False, escaped
            # `\D \W \S` inside a class, `\c`, backreferences and identity escapes of letters.
            raise self.fail()
        if not char:
            raise self.fail()
        self.position += 1
        return False, char

    def character_class(self) -> str:
        self.position += 1
        negated = self.peek() == "^"
        if negated:
            self.position += 1
        members: list[str] = []
        while self.peek() != "]":
            if not self.peek():
                raise self.fail()
            first_set, first = self.class_atom()
            if self.peek() == "-" and self.peek(1) not in {"]", ""}:
                self.position += 1
                last_set, last = self.class_atom()
                if first_set or last_set or ord(first) > ord(last):
                    raise self.fail()
                members.append(_literal(first) + "-" + _literal(last))
            else:
                members.append(first if first_set else _literal(first))
        self.position += 1
        if not members:
            # `[]` matches nothing, `[^]` matches every code unit.
            return "[\\s\\S]" if negated else "(?!)"
        return "[" + ("^" if negated else "") + "".join(members) + "]"


def convert_js_regex(source: str, flags: str) -> JsRegex:
    """Translate a JavaScript regular expression (non-Unicode mode) of the supported subset.

    Supported: literals, the escapes ``\\/ \\. \\d \\w \\s \\\\`` (and the other syntax-character,
    punctuation, control and hex escapes), character classes, ``^ $``, capturing and ``(?: )``
    groups, ``|``, the quantifiers ``* + ? {m,n}`` (greedy or lazy) and the flags ``g i m``.
    Everything else (backreferences, lookaround, named groups, word boundaries, the ``u y s d v``
    flags) raises :class:`ProgramEvaluationError`, as does a pattern or translation longer than
    1,024 characters.
    """
    if (
        not isinstance(source, str)
        or not isinstance(flags, str)
        or len(source) > MAX_REGEX_LENGTH
        or len(set(flags)) != len(flags)
        or set(flags) - {"g", "i", "m"}
        or ("i" in flags and not source.isascii())
    ):
        raise ProgramEvaluationError("unsupported regular expression")
    parser = _RegexParser(source, "m" in flags)
    translated = parser.parse()
    if len(translated) > MAX_REGEX_LENGTH:
        raise ProgramEvaluationError("unsupported regular expression")
    try:
        compiled = regex.compile(
            translated, regex.V0 | (regex.IGNORECASE if "i" in flags else 0),
        )
    except (regex.error, ValueError, OverflowError) as error:
        raise ProgramEvaluationError("unsupported regular expression") from error
    return JsRegex(compiled, "g" in flags, parser.groups, parser.quantified_captures)


def _substitution(
    replacement: str, matched: str, subject: str, position: int, captures: tuple[str | None, ...],
) -> str:
    """ECMAScript GetSubstitution (no named groups)."""
    output: list[str] = []
    index = 0
    while index < len(replacement):
        char = replacement[index]
        if char != "$" or index + 1 >= len(replacement):
            output.append(char)
            index += 1
            continue
        following = replacement[index + 1]
        if following == "$":
            output.append("$")
            index += 2
        elif following == "&":
            output.append(matched)
            index += 2
        elif following == "`":
            output.append(subject[:position])
            index += 2
        elif following == "'":
            output.append(subject[min(len(subject), position + len(matched)) :])
            index += 2
        elif following.isdigit() and following.isascii():
            digits = replacement[index + 1 : index + 3]
            if len(digits) == 2 and digits.isdigit() and digits.isascii():
                number = int(digits)
                if number > len(captures):
                    digits = digits[0]
                    number = int(digits)
            else:
                digits = following
                number = int(digits)
            if 1 <= number <= len(captures):
                output.append(captures[number - 1] or "")
            else:
                output.append("$" + digits)
            index += 1 + len(digits)
        else:
            output.append("$")
            index += 1
    return "".join(output)


def _regex_search(pattern: JsRegex, subject: str, position: int) -> Any:
    try:
        return pattern.compiled.search(subject, position, timeout=REGEX_TIMEOUT_SECONDS)
    except TimeoutError as error:
        raise ProgramEvaluationError("regular expression timeout") from error


def js_replace(subject: str, pattern: str | Mapping[str, Any], replacement: str) -> str:
    """``String.prototype.replace`` with a string or a supported regular-expression pattern."""
    if isinstance(pattern, str):
        position = subject.find(pattern)
        if position < 0:
            return subject
        changed = _substitution(replacement, pattern, subject, position, ())
        return subject[:position] + changed + subject[position + len(pattern) :]
    source, flags = pattern.get("regex"), pattern.get("flags", "")
    if not isinstance(source, str) or not isinstance(flags, str):
        raise ProgramEvaluationError("malformed pattern")
    if not _bmp(subject) or ("i" in flags and not subject.isascii()):
        # JavaScript matches UTF-16 code units (outside the BMP they differ from code points),
        # and its non-Unicode case folding differs from Python's beyond ASCII.
        raise ProgramEvaluationError("unsupported subject")
    compiled = convert_js_regex(source, flags)
    if compiled.quantified_captures and re.search(r"\$[0-9]", replacement):
        raise ProgramEvaluationError("capture of a quantified group")
    matches = []
    last_index = 0
    while last_index <= len(subject):
        found = _regex_search(compiled, subject, last_index)
        if found is None:
            break
        matches.append(found)
        if not compiled.global_match:
            break
        last_index = found.end() + 1 if found.end() == found.start() else found.end()
        if len(matches) > len(subject) + 1:
            raise ProgramEvaluationError("replacement loop")
    output: list[str] = []
    next_position = 0
    for found in matches:
        position = found.start()
        captures = tuple(found.group(index) for index in range(1, compiled.group_count + 1))
        if position >= next_position:
            output.append(subject[next_position:position])
            output.append(_substitution(replacement, found.group(0), subject, position, captures))
            next_position = position + len(found.group(0))
    output.append(subject[next_position:])
    return "".join(output)


# --------------------------------------------------------------------------------------------
# JavaScript value semantics


def _bmp(value: str) -> bool:
    return all(ord(char) < 0x10000 for char in value)


def _utf16_length(value: str) -> int:
    return len(value.encode("utf-16-le", "surrogatepass")) // 2


def _number(value: int) -> int:
    if type(value) is not int or abs(value) > _MAX_SAFE_INTEGER:
        raise ProgramEvaluationError("number outside the safe integer range")
    return value


def js_number(value: float) -> int | float:
    """A finite JavaScript number as programs hold it: a safe integer as ``int``, else ``float``.

    ``-0`` is ``0`` (every conversion a request makes spells both ``0``); a non-finite value is
    not one a program holds (`ProgramEvaluationError`).
    """
    if type(value) is not float or not math.isfinite(value):
        raise ProgramEvaluationError("not a finite number")
    if value.is_integer() and abs(value) <= _MAX_SAFE_INTEGER:
        return int(value)
    return value


def _number_value(value: Any) -> int | float:
    """A program's number operand: a safe integer or a finite double that is not one."""
    if type(value) is int:
        return _number(value)
    if type(value) is float and math.isfinite(value) and js_number(value) is value:
        return value
    raise ProgramEvaluationError("malformed number")


def _arithmetic(op: str, a: int | float, b: int | float) -> int | float:
    """`a + b` or `a - b` on JavaScript numbers (IEEE binary64, as Python floats compute)."""
    if (type(a) is float and math.isnan(a)) or (type(b) is float and math.isnan(b)):
        return math.nan
    if type(a) is int and type(b) is int:
        return _number(a + b if op == "add" else a - b)
    total = float(a) + float(b) if op == "add" else float(a) - float(b)
    if math.isnan(total):
        return math.nan
    return js_number(total)


def _to_primitive(value: Any) -> Any:
    if isinstance(value, list):
        # `Array.prototype.join`: null and undefined items are empty.
        return ",".join(
            "" if item is None or isinstance(item, _Undefined) else _to_string(item) for item in value
        )
    if isinstance(value, _UrlObject):
        return value.parts["href"]
    if isinstance(value, _ObjectValue):
        return "[object Object]"
    return value


def _to_string(value: Any) -> str:
    value = _to_primitive(value)
    if type(value) is str:
        return value
    if type(value) is bool:
        return "true" if value else "false"
    if type(value) is int:
        return str(_number(value))
    if type(value) is float and (math.isnan(value) or math.isfinite(value)):
        return js_number_to_string(value)
    if value is None:
        return "null"
    raise ProgramEvaluationError("unsupported string conversion")


def _to_number(value: Any) -> int | float:
    value = _to_primitive(value)
    if value is None:
        return 0
    if type(value) is bool:
        return int(value)
    if type(value) is int:
        return _number(value)
    if type(value) is float and (math.isnan(value) or math.isfinite(value)):
        return value
    if type(value) is str:
        text = value.strip(_JS_WHITESPACE)
        if not text:
            return 0
        if _DECIMAL_INTEGER.fullmatch(text):
            return _number(int(text))
        if _NUMERIC_LITERAL.fullmatch(text):
            raise ProgramEvaluationError("non-integer numeric string")
        return math.nan
    raise ProgramEvaluationError("unsupported number conversion")


def _truthy(value: Any) -> bool:
    if type(value) is bool:
        return value
    if type(value) is str:
        return bool(value)
    if type(value) is int:
        return value != 0
    if type(value) is float:
        return not math.isnan(value) and value != 0
    if value is None:
        return False
    if isinstance(value, (list, _UrlObject, _ObjectValue)):
        return True
    raise ProgramEvaluationError("unsupported truthiness")


def _strict_equal(left: Any, right: Any) -> bool:
    if isinstance(left, (list, _UrlObject, _Undefined, _ObjectValue)) or isinstance(
        right, (list, _UrlObject, _Undefined, _ObjectValue)
    ):
        # Object identity (and `undefined`) is not modelled.
        raise ProgramEvaluationError("unsupported strict equality")
    if type(left) is not type(right):
        return (
            type(left) in {int, float} and type(right) in {int, float}
            and not isinstance(left, bool) and not isinstance(right, bool) and left == right
        )
    return bool(left == right)


def _loose_equal(left: Any, right: Any) -> bool:
    if isinstance(left, _Undefined) or isinstance(right, _Undefined):
        raise ProgramEvaluationError("unsupported loose equality")
    if left is None or right is None:
        # `null` is loosely equal to `null` and `undefined` alone.
        return left is None and right is None
    left_object = isinstance(left, (list, _UrlObject, _ObjectValue))
    right_object = isinstance(right, (list, _UrlObject, _ObjectValue))
    if left_object and right_object:
        raise ProgramEvaluationError("unsupported object equality")
    if left_object:
        left = _to_primitive(left)
    if right_object:
        right = _to_primitive(right)
    if type(left) is type(right):
        return bool(left == right)
    if type(left) is bool:
        return _loose_equal(int(left), right)
    if type(right) is bool:
        return _loose_equal(left, int(right))
    return bool(_to_number(left) == _to_number(right))


def _relational(op: str, left: Any, right: Any) -> bool:
    left, right = _to_primitive(left), _to_primitive(right)
    if type(left) is str and type(right) is str:
        # Strings compare by UTF-16 code unit sequence.
        a_units = left.encode("utf-16-be", "surrogatepass")
        b_units = right.encode("utf-16-be", "surrogatepass")
        ordering = (a_units > b_units) - (a_units < b_units)
    else:
        a, b = _to_number(left), _to_number(right)
        if (type(a) is float and math.isnan(a)) or (type(b) is float and math.isnan(b)):
            return False
        ordering = (a > b) - (a < b)
    return {"gt": ordering > 0, "ge": ordering >= 0, "lt": ordering < 0, "le": ordering <= 0}[op]


def _integer_argument(value: Any) -> int:
    if type(value) is not int:
        raise ProgramEvaluationError("non-integer index argument")
    return _number(value)


def _string_method(op: str, value: str, args: list[Any]) -> str | int | bool:
    # JavaScript indexes UTF-16 code units: the same as code points within the BMP.
    if not _bmp(value):
        raise ProgramEvaluationError("astral receiver")
    if op in {"substring", "slice", "substr"}:
        numbers = [_integer_argument(arg) for arg in args]
        start = numbers[0] if numbers else 0
        if op == "slice":
            end = numbers[1] if len(numbers) == 2 else len(value)
            return value[start:end]
        if op == "substr":
            length = numbers[1] if len(numbers) == 2 else len(value)
            begin = min(len(value), start) if start >= 0 else max(0, len(value) + start)
            return value[begin : begin + max(0, length)]
        end = numbers[1] if len(numbers) == 2 else len(value)
        first, last = sorted(min(len(value), max(0, index)) for index in (start, end))
        return value[first:last]
    if not args:
        raise ProgramEvaluationError("missing search argument")
    needle = _to_string(args[0])
    if not _bmp(needle):
        raise ProgramEvaluationError("astral search argument")
    end_based = op in {"lastIndexOf", "endsWith"}
    if len(args) == 2:
        pos = min(len(value), max(0, _integer_argument(args[1])))
    else:
        pos = len(value) if end_based else 0
    if op == "indexOf":
        return value.find(needle, pos)
    if op == "lastIndexOf":
        return value.rfind(needle, 0, min(len(value), pos + len(needle)))
    if op == "startsWith":
        return value.startswith(needle, pos)
    if op == "endsWith":
        return value.endswith(needle, 0, pos)
    return needle in value[pos:]


def _array_slice(value: list[str], args: list[Any]) -> list[str]:
    numbers = [_integer_argument(arg) for arg in args]
    start = numbers[0] if numbers else 0
    end = numbers[1] if len(numbers) == 2 else len(value)
    return value[start:end]


def _absolute_url(value: str) -> _UrlObject:
    if not re.match(r"https?://", value, re.I):
        raise ProgramEvaluationError("unsupported URL")
    parts = location_parts(value)
    if parts is None or value != value.strip() or any(ord(c) < 32 for c in value):
        raise ProgramEvaluationError("URL parse failure")
    return _UrlObject(parts)


class _Evaluator:
    def __init__(
        self,
        parts: Mapping[str, str],
        base_href: str,
        branches: list[bool],
        choices: tuple[bool, ...] | None,
    ):
        self.parts = parts
        self.base_href = base_href
        self.branches = branches
        self.choices = choices
        self.remaining = 4 * MAX_PROGRAM_NODES

    def visit(self, node: Any, depth: int = 0, skeleton: bool = False) -> Any:
        self.remaining -= 1
        if self.remaining < 0 or depth > _MAX_DEPTH or not isinstance(node, dict):
            raise ProgramEvaluationError("malformed program")
        op = node.get("op")

        def child(key: str) -> Any:
            return self.visit(node[key], depth + 1)

        if op == "lit":
            text = node.get("text")
            if type(text) is not str or len(text) > _MAX_TEXT:
                raise ProgramEvaluationError("malformed literal")
            return text
        if op == "num":
            return _number_value(node.get("value"))
        if op == "null":
            return None
        if op == "array":
            items = node.get("items")
            if type(items) is not list or len(items) > MAX_PROGRAM_NODES:
                raise ProgramEvaluationError("malformed array")
            return [self.visit(item, depth + 1) for item in items]
        if op == "object":
            entries = node.get("entries")
            if type(entries) is not list or len(entries) > MAX_PROGRAM_NODES:
                raise ProgramEvaluationError("malformed object")
            members: list[tuple[str, Any]] = []
            for entry in entries:
                if (
                    type(entry) is not list or len(entry) != 2 or type(entry[0]) is not str
                    or len(entry[0]) > _MAX_TEXT or entry[0] in _OBJECT_KEYS_CALLED
                ):
                    raise ProgramEvaluationError("malformed object member")
                members.append((entry[0], self.visit(entry[1], depth + 1)))
            return _ObjectValue(_property_order(members))
        if op == "encode":
            function = node.get("fn")
            if function not in ENCODE_FUNCTIONS:
                raise ProgramEvaluationError("malformed encode")
            text = _to_string(child("of"))
            safe = _URI_COMPONENT_SAFE if function == "component" else _URI_SAFE
            try:
                # ECMAScript Encode: UTF-8 octets as uppercase `%XX`; a lone surrogate is a URIError.
                encoded = quote(text, safe=safe, encoding="utf-8", errors="strict")
            except UnicodeError as error:
                raise ProgramEvaluationError("lone surrogate") from error
            if len(encoded) > _MAX_TEXT:
                raise ProgramEvaluationError("value too long")
            return encoded
        if op == "loc":
            part = node.get("part")
            if part == DOCUMENT_BASE_PART:
                return self.base_href
            if part in _PARTS:
                return self.parts[part]
            raise ProgramEvaluationError("unknown location part")
        if op == "concat":
            items = node.get("items")
            if type(items) is not list or len(items) > MAX_PROGRAM_NODES:
                raise ProgramEvaluationError("malformed concat")
            text = "".join(_to_string(self.visit(item, depth + 1, skeleton)) for item in items)
            if len(text) > _MAX_TEXT:
                raise ProgramEvaluationError("value too long")
            return text
        if op == "cond":
            if skeleton and self.choices is not None:
                if len(self.branches) >= len(self.choices):
                    raise ProgramEvaluationError("variant choices exhausted")
                truth = self.choices[len(self.branches)]
                test = node.get("test")
                # A test that names an unknown condition (a placeholder) is taken as chosen;
                # any other test must evaluate to the chosen branch.
                if not (isinstance(test, dict) and test.get("op") == "placeholder") and (
                    _truthy(child("test")) is not truth
                ):
                    raise ProgramEvaluationError("variant condition does not hold")
            else:
                truth = _truthy(child("test"))
            if skeleton:
                self.branches.append(truth)
            return self.visit(node["then" if truth else "else"], depth + 1, skeleton)
        if op in {"add", "sub"}:
            left, right = _to_primitive(child("left")), _to_primitive(child("right"))
            if op == "add" and (type(left) is str or type(right) is str):
                text = _to_string(left) + _to_string(right)
                if len(text) > _MAX_TEXT:
                    raise ProgramEvaluationError("value too long")
                return text
            return _arithmetic(op, _to_number(left), _to_number(right))
        if op in {"gt", "ge", "lt", "le"}:
            return _relational(op, child("left"), child("right"))
        if op in {"eq", "ne"}:
            strict = node.get("strict", True)
            if type(strict) is not bool:
                raise ProgramEvaluationError("malformed equality")
            left, right = child("left"), child("right")
            equal = _strict_equal(left, right) if strict else _loose_equal(left, right)
            return equal if op == "eq" else not equal
        if op == "not":
            return not _truthy(child("of"))
        if op in {"and", "or"}:
            left = child("left")
            if _truthy(left) is (op == "or"):
                return left
            return child("right")
        if op == "url":
            rel = _to_string(child("rel"))
            if "base" not in node:
                return _absolute_url(rel)
            base = _to_string(child("base"))
            resolved = resolve_document_url(rel, base)
            if resolved is None:
                raise ProgramEvaluationError("URL parse failure")
            return _absolute_url(resolved)
        if op == "prop":
            value = child("of")
            part = node.get("part")
            if not isinstance(value, _UrlObject) or part not in _PARTS:
                raise ProgramEvaluationError("unsupported URL property")
            return value.parts[part]
        if op == "placeholder":
            raise ProgramEvaluationError("unresolved operand")
        value = child("of")
        if op == "len":
            if type(value) is str:
                return _utf16_length(value)
            if isinstance(value, list):
                return len(value)
            raise ProgramEvaluationError("unsupported length")
        if op == "index":
            raw_index = node.get("index")
            index = raw_index if type(raw_index) is int else self.visit(raw_index, depth + 1)
            if type(index) is not int or index < 0:
                raise ProgramEvaluationError("unsupported index")
            if isinstance(value, list):
                if index >= len(value):
                    raise ProgramEvaluationError("index out of range")
                return value[index]
            if type(value) is str and _bmp(value):
                if index >= len(value):
                    raise ProgramEvaluationError("index out of range")
                return value[index]
            raise ProgramEvaluationError("unsupported index receiver")
        if op == "slice" and isinstance(value, list):
            args = node.get("args")
            if type(args) is not list or len(args) > 2:
                raise ProgramEvaluationError("malformed arguments")
            return _array_slice(value, [self.visit(arg, depth + 1) for arg in args])
        if type(value) is not str:
            raise ProgramEvaluationError("string method on a non-string")
        if op in STRING_METHOD_OPS:
            args = node.get("args")
            if type(args) is not list or len(args) > 2:
                raise ProgramEvaluationError("malformed arguments")
            return _string_method(op, value, [self.visit(arg, depth + 1) for arg in args])
        if op == "split":
            separator = node.get("sep")
            limit = node.get("limit")
            if type(separator) is not str or (limit is not None and type(limit) is not int):
                raise ProgramEvaluationError("malformed split")
            if separator:
                pieces = value.split(separator)
            elif _bmp(value):
                pieces = list(value)
            else:
                raise ProgramEvaluationError("code unit split")
            # The limit argument is converted with ToUint32.
            return pieces if limit is None else pieces[: _number(limit) % 2**32]
        if op == "replace":
            pattern, replacement = node.get("pattern"), node.get("with")
            if type(replacement) is not str or len(replacement) > _MAX_TEXT or not isinstance(
                pattern, (str, dict)
            ):
                raise ProgramEvaluationError("malformed replace")
            changed = js_replace(value, pattern, replacement)
            if len(changed) > _MAX_TEXT:
                raise ProgramEvaluationError("value too long")
            return changed
        if op in {"lower", "upper"}:
            if not value.isascii():
                raise ProgramEvaluationError("non-ASCII case mapping")
            return value.lower() if op == "lower" else value.upper()
        raise ProgramEvaluationError("unknown operation")


def evaluate_program(
    program: Mapping[str, Any],
    page_url: str,
    *,
    branches: list[bool] | None = None,
    document_base_url: str | None = None,
    variant_choices: tuple[bool, ...] | list[bool] | None = None,
) -> str | None:
    """The string the program yields in the page ``page_url``, or None.

    ``document_base_url`` is the document base URL (``<base href>``) that ``document.baseURI``
    reads; without it ``document.baseURI`` is the page URL. ``variant_choices`` (a row of
    :func:`program_variants`) evaluates one variant: each template conditional takes the given
    branch, and a test that can be evaluated must agree with it.
    """
    return _run_program(
        program, page_url, _to_string, branches=branches, document_base_url=document_base_url,
        variant_choices=variant_choices,
    )


def _request_value(value: Any, depth: int = 0) -> RequestValue:
    """A result a request can take as it is (`RequestValue`); anything else is not one value."""
    if depth > _MAX_DEPTH:
        raise ProgramEvaluationError("value too deep")
    if value is None or type(value) is str or type(value) is bool:
        return value
    if type(value) is int:
        return _number(value)
    if type(value) is float:
        return js_number(value)
    if isinstance(value, list):
        return JsArray(tuple(_request_value(item, depth + 1) for item in value))
    if isinstance(value, _ObjectValue):
        return JsObject(tuple((key, _request_value(item, depth + 1)) for key, item in value.entries))
    # A URL object, `undefined`, NaN.
    raise ProgramEvaluationError("not a value a request takes")


def value_identity(value: RequestValue) -> tuple[Any, ...]:
    """A hashable key that tells JavaScript values apart (``True`` and ``1`` are two values)."""
    if isinstance(value, JsArray):
        return ("array", tuple(value_identity(item) for item in value.items))
    if isinstance(value, JsObject):
        return ("object", tuple((key, value_identity(item)) for key, item in value.entries))
    if isinstance(value, bool):
        return ("boolean", value)
    if isinstance(value, (int, float)):
        return ("number", value)
    if value is None:
        return ("null",)
    return ("string", value)


def evaluate_program_value(
    program: Mapping[str, Any],
    page_url: str,
    *,
    variant_choices: tuple[bool, ...] | list[bool] | None = None,
) -> RequestValue | None:
    """The value the program yields in the page ``page_url`` (a `RequestValue`), or None.

    :func:`evaluate_program` without the final string conversion: a string, a number, a boolean,
    null, an array or a plain object is returned as it is (``50`` and ``"50"`` stay different
    values); any other result (a URL object, ``undefined``, ``NaN``) or a failed evaluation is
    None. A None value (``null``) and a failed evaluation are told apart by
    :func:`evaluate_program_values`.
    """
    found = evaluate_program_values(program, page_url, variant_choices=variant_choices)
    return found[0] if found else None


def evaluate_program_values(
    program: Mapping[str, Any],
    page_url: str,
    *,
    variant_choices: tuple[bool, ...] | list[bool] | None = None,
) -> tuple[RequestValue] | None:
    """:func:`evaluate_program_value` as a one-item tuple, or None when there is no value."""
    return _run_program(
        program, page_url, lambda result: (_request_value(result),), variant_choices=variant_choices,
    )


def _run_program(
    program: Mapping[str, Any],
    page_url: str,
    finish: Callable[[Any], _Result],
    *,
    branches: list[bool] | None = None,
    document_base_url: str | None = None,
    variant_choices: tuple[bool, ...] | list[bool] | None = None,
) -> _Result | None:
    parts = location_parts(page_url)
    if parts is None or program_node_count(program) is None:
        return None
    base_href = parts["href"]
    if document_base_url is not None:
        base_parts = location_parts(document_base_url)
        if base_parts is None:
            return None
        base_href = base_parts["href"]
    recorded: list[bool] = []
    choices = None if variant_choices is None else tuple(variant_choices)
    if choices is not None and not all(type(choice) is bool for choice in choices):
        return None
    try:
        result = _Evaluator(parts, base_href, recorded, choices).visit(program, skeleton=True)
        value = finish(result)
    except (ProgramEvaluationError, IndexError, KeyError, TypeError, ValueError, RecursionError):
        return None
    if choices is not None and len(recorded) != len(choices):
        return None
    if branches is not None:
        branches.extend(recorded)
    return value


def evaluate_url(
    program: Mapping[str, Any],
    page_url: str,
    *,
    branches: list[bool] | None = None,
    document_base_url: str | None = None,
    variant_choices: tuple[bool, ...] | list[bool] | None = None,
) -> str | None:
    """Return the concrete URL the program yields in the page ``page_url``, or None.

    The result string is resolved as a URL reference against the document base URL (the page
    URL unless ``document_base_url`` is given) and serialized by the WHATWG URL parser.
    ``branches`` receives the choices of the template conditionals (see :func:`variant_id`);
    ``variant_choices`` evaluates one variant (see :func:`evaluate_program`).
    """
    recorded: list[bool] = []
    text = evaluate_program(
        program, page_url, branches=recorded, document_base_url=document_base_url,
        variant_choices=variant_choices,
    )
    if text is None:
        return None
    resolved = resolve_document_url(text, document_base_url or page_url)
    if resolved is not None and branches is not None:
        branches.extend(recorded)
    return resolved
