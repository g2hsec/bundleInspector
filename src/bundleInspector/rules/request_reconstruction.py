"""Structured request reconstruction for replayable HTTP findings (F02-6, F02-7, F02-9 model).

`metadata.request_reconstruction` (version 1) describes one request call site as the code spells
it: the URL as a named-placeholder template with its resolved absolute forms, the method, every
header and query value, the request body text with its original values, and a named placeholder
(with the reason it stayed unresolved) for every value the static analysis could not prove. It is
an additive key next to `metadata.request_contract`, whose meaning and 2,048-character
`raw_preview` projection are unchanged.

Value resolution at a call site, in order:

1. a literal the provenance walk materialized for the request (the walk's own environment);
2. the syntax index of the file (`rules.source_syntax`): the unique declaration a read sees in its
   lexical scope (`initializer`), a static member of an unmutated literal object
   (`object_member`), or the position of a plain parameter (`parameter_position`);
3. the flat constant table of the endpoint detector, only for a name that no other declaration
   of the file shares, and only where the syntax index has no answer.

A parameter of the function that encloses the request is traced back to the calls of that
function in the same asset (by binding name, export path or object property, at most
`MAX_CALLER_SITES`); each call's argument yields one body variant (at most `MAX_BODY_VARIANTS`).

A prefix that stays unresolved receives base URL candidates from the same asset (F02-6), ranked
`named_binding` > `client_config` > `url_literal` > `env_default` and then by source position.
They are never presented as resolved: each produces an `absolute[]` item with basis
`base_candidate` and confidence `low`; the finding's `extracted_value` is not changed.

New structured fields name placeholders `{{name}}` (an original identifier, a static member path
or a location piece) or `{{expr#N}}` (N is the order within the finding). The existing
`extracted_value` notation (`${...}`, `${name}`, `${dynamic}`) is not changed. A placeholder of a
global value records, per header, query and body, how the request writes it (`encodings`:
JSON, percent or form encoding), so a value known later is written in as the request spells it.
"""

from __future__ import annotations

import copy
import json
import math
import re
from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field, replace
from typing import Any, Final, Literal
from urllib.parse import quote, unquote_plus

from bundleInspector.core.analysis_deadline import deadline_checkpoint
from bundleInspector.core.text_decode import has_surrogate_code_point, usv_text
from bundleInspector.core.url_program import JsArray, JsObject
from bundleInspector.core.url_program import RequestValue as RequestValue
from bundleInspector.rules import string_ops
from bundleInspector.rules.client_urls import (
    AXIOS_HEADER_GROUPS,
    DYNAMIC_TEXT,
    AxiosBase,
    axios_joins_base,
    ky_join_text,
    ufo_with_base,
)
from bundleInspector.rules.source_syntax import SourceSyntax, SyntaxBudgetExceeded

Node = dict[str, Any]

RECONSTRUCTION_VERSION = 1
MAX_URL_PARTS = 64
MAX_ABSOLUTE_URLS = 16
MAX_NAMED_VALUES = 64
MAX_PLACEHOLDERS = 64
MAX_PLACEHOLDER_CANDIDATES = 5
MAX_BODY_DEPTH = 16
MAX_BODY_PROPERTIES = 256
MAX_BODY_TEXT = 64 * 1024
RAW_PREVIEW_LIMIT = 2048
MAX_CALLER_SITES = 16
MAX_BODY_VARIANTS = 8
MAX_FORM_FIELDS = 64
MAX_EXPR_TEXT = 200
# Nested resolutions of one value (identifier -> initializer -> ...), and evaluation steps of one
# request. Both bound adversarial inputs; the per-file syntax session bounds the index queries.
_MAX_EVAL_DEPTH = 32
REQUEST_WORK_LIMIT = 50_000
# Walk steps between two deadline checks of the file-level scans.
_DEADLINE_STRIDE = 4_096

_LONE_SURROGATE = re.compile(r"[\ud800-\udfff]")
BUDGET_EXHAUSTED_REASON = "request_reconstruction_budget_exhausted"
COMPONENT_FAILED_REASON = "request_reconstruction_component_failed"

ValueSource = Literal[
    "literal", "binding", "module_export", "member_path", "caller_argument", "default",
    "assumed", "unresolved",
]
BodyKind = Literal["none", "json", "text", "urlencoded", "form", "unknown"]

_FUNCTIONS = frozenset({"FunctionDeclaration", "FunctionExpression", "ArrowFunctionExpression"})
_TRANSPARENT = frozenset({
    "ParenthesizedExpression", "ChainExpression", "TSAsExpression", "TSNonNullExpression",
    "TSSatisfiesExpression", "TSTypeAssertion", "TypeCastExpression",
})
_GLOBAL_OBJECTS = frozenset({"window", "self", "globalThis", "global"})
_LOCATION_PARTS = frozenset({
    "origin", "protocol", "host", "hostname", "port", "pathname", "search", "hash", "href",
})
_ABSOLUTE_URL = re.compile(r"^(?:https?|wss?)://[^\s/?#]+", re.IGNORECASE)
_URL_SCHEME = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*:")
_PLACEHOLDER_IN_URL = re.compile(r"\$\{([^{}]*)\}")
_IDENTIFIER_PATH = re.compile(r"^[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)*$")
_URLENCODED_TEXT = re.compile(r"^[^=&\s]+=[^&\s]*(?:&[^=&\s]+=[^&\s]*)*$")
# A placeholder token (`{{expr#1}}`, `{{user.id}}`): its text is never URL or JSON syntax.
_TOKEN = re.compile(r"\{\{[^{}]+\}\}")
# F02-6 §11.1: identifier or key words that mark a base URL binding.
_BASE_NAME_WORDS = (
    "base", "api", "url", "host", "endpoint", "server", "origin", "root", "gateway", "domain",
)
_CANDIDATE_RANKS: Mapping[str, int] = {
    "named_binding": 1, "client_config": 2, "url_literal": 3, "env_default": 4,
}
_ENV_OBJECT_NAMES = frozenset({"__ENV__", "__CONFIG__", "__env__", "__config__"})
# Member names that too many unrelated receivers define: a call `x.get(...)` is not evidence of a
# call to an enclosing function named `get`.
_COMMON_METHOD_NAMES = frozenset({
    "add", "apply", "bind", "call", "create", "delete", "emit", "fetch", "filter", "forEach",
    "get", "has", "init", "map", "off", "on", "open", "post", "push", "put", "remove", "render",
    "request", "run", "send", "set", "then", "update",
})
_JS_ENCODE_URI_COMPONENT_SAFE = "-_.!~*'()"
_FORM_ENCODE_SAFE = "*-._"


# ----------------------------------------------------------------------------------- values


class _Sentinel:
    __slots__ = ("label",)

    def __init__(self, label: str) -> None:
        self.label = label

    def __repr__(self) -> str:
        return self.label


UNDEFINED = _Sentinel("undefined")
FUNCTION = _Sentinel("function")
# A value below the serialization depth or property limit.
TRUNCATED = _Sentinel("truncated")


@dataclass(frozen=True)
class Unknown:
    """A value the analysis could not prove, rendered as a named placeholder.

    ``encoding`` is how this occurrence writes the value (`ENCODING_STEPS`, innermost first): the
    token text never changes, so the encoding says what a known value would be written as. It is
    not part of the placeholder's identity.
    """

    expr: str
    name: str
    reason: str
    key: tuple[int, int] | None = None
    hint: str | None = None
    encoding: tuple[str, ...] = field(default=(), compare=False)


# How an occurrence of a placeholder writes its value, one step per conversion applied to it:
# `json` - the token is `JSON.stringify(value)`; `json_value` - the quoted token `"{{t}}"` is
# `JSON.stringify(value)` (a member or item of a JSON text); `json_string` - the token is inside a
# JSON string (JSON escaping of `String(value)`); `encodeURIComponent`, `encodeURI` - percent
# encoding; `form` - application/x-www-form-urlencoded encoding; `opaque` - a conversion the
# analysis does not reproduce (a spread marker, a chain of more than `MAX_ENCODING_STEPS`).
ENCODING_STEPS = frozenset({
    "json", "json_value", "json_string", "encodeURIComponent", "encodeURI", "form", "opaque",
})
MAX_ENCODING_STEPS = 8


def _encoded(part: Unknown, step: str) -> Unknown:
    """``part`` with one more conversion applied where it is written."""
    if part.encoding and part.encoding[-1] == "opaque":
        return part
    steps = part.encoding + (step,)
    if len(steps) > MAX_ENCODING_STEPS:
        steps = part.encoding[: MAX_ENCODING_STEPS - 1] + ("opaque",)
    return replace(part, encoding=steps)


@dataclass(frozen=True)
class Text:
    """A string value; unresolved parts stay placeholders."""

    parts: tuple[str | Unknown, ...]
    json: bool = False

    @property
    def known(self) -> str | None:
        if all(isinstance(part, str) for part in self.parts):
            return "".join(part for part in self.parts if isinstance(part, str))
        return None


@dataclass(frozen=True)
class SpreadItem:
    unknown: Unknown


@dataclass(frozen=True)
class Entry:
    key: str | Unknown
    value: Value
    node: Node | None
    source: ValueSource
    spread: bool = False


@dataclass(frozen=True)
class ObjectValue:
    entries: tuple[Entry, ...]
    truncated: bool = False

    def get(self, key: str) -> Entry | None:
        """The last entry spelling `key`, unless a later member may replace it.

        A member whose key the analysis could not resolve (an unknown spread, a computed key)
        may be `key` itself, so the value of an entry before it is not known.
        """
        found: Entry | None = None
        for entry in self.entries:
            if isinstance(entry.key, Unknown):
                found = None
            elif entry.key == key:
                found = entry
        return found


@dataclass(frozen=True)
class ArrayValue:
    items: tuple[Value, ...]
    truncated: bool = False


@dataclass(frozen=True)
class FieldList:
    """`URLSearchParams` (urlencoded) or `FormData` (form) fields in append order."""

    kind: Literal["urlencoded", "form"]
    fields: tuple[tuple[str | Unknown, Value], ...]
    truncated: bool = False


Value = (
    None | bool | int | float | Text | Unknown | ObjectValue | ArrayValue | FieldList | SpreadItem
    | _Sentinel
)


# The values an axios request leaves out instead of sending their text: a header whose value is
# null, undefined or false (`AxiosHeaders.toJSON`, which the xhr and fetch adapters send; axios
# 1.x, while 0.x sent the text) and a param whose value is null or undefined (`buildURL` in both).
# An entry whose whole value is unknown lists them as its `omitted_if`.
AXIOS_OMITTED_VALUES: Final[Mapping[str, tuple[str, ...]]] = {
    "header": ("null", "undefined", "false"),
    "query": ("null", "undefined"),
}
# Named in `analysis_assumptions` when an axios header is left out for its value.
AXIOS_HEADER_ASSUMPTION: Final = "axios_1x_header_semantics"
# Named in `analysis_assumptions` when axios's default `params` serializer (`axios_param_pairs`)
# writes an array or an object or trims a key. The serializer of axios 1.x and of the 0.x line
# since `AxiosURLSearchParams`, with no `paramsSerializer`: one the file does not show (on an
# instance or `axios.defaults` another script sets up) writes something else, and axios 0.27 and
# older wrote an object as JSON.
AXIOS_PARAMS_ASSUMPTION: Final = "axios_default_params_serializer"
# The reason of a placeholder for a `params` member whose written entries are not reproduced:
# an array or object another client's (or a custom) serializer writes, or a value whose entries
# the default serializer's output is not known for (a spread into an array, a function).
PARAMS_SERIALIZATION_REASON: Final = "params_serialization"
# `params_serializer` of a query entry whose whole value is unknown: how an array or object it may
# take is written. `axios`: by axios's default serializer, into the entries it writes (a later
# known value is expanded); `opaque`: in a way not reproduced here (another client's or a custom
# serializer, or an item of an array or object, whose keys would change with it).
PARAMS_SERIALIZER_AXIOS: Final = "axios"
PARAMS_SERIALIZER_OPAQUE: Final = "opaque"
# The reason of a placeholder for a body whose text the client's versions, or fetch, write
# differently: an object or array ofetch sends under an urlencoded (or unknown) content type, or
# with a verb it does not serialize a body for.
BODY_SERIALIZATION_REASON: Final = "body_serialization"
# Clients whose own option set a reconstruction reads (`rules.request_sites`): ofetch (`$fetch`,
# `ofetch`, Nuxt `useFetch`) and ky.
CLIENT_KINDS: Final = frozenset({"ofetch", "ky"})
# `query_merge` of an ofetch reconstruction: a query entry with `replaces` stands in place for
# the URL's own pairs of its name (ufo `withQuery`), which no entry stands for are not sent.
QUERY_MERGE_SET: Final = "set"
# ky's verb shortcuts.
_KY_VERBS: Final = {
    "get": "GET", "post": "POST", "put": "PUT", "patch": "PATCH", "delete": "DELETE", "head": "HEAD",
}
# The verbs ofetch serializes a body for, and an unresolved verb, which the detector counts as one.
_OFETCH_PAYLOAD_METHODS: Final = frozenset({"PATCH", "POST", "PUT", "DELETE", "UNKNOWN"})
# A URL template part inside a joined client URL text (`_client_url_parts`).
_SLOT_OPEN: Final = "\ue000"
_SLOT_CLOSE: Final = "\ue001"
_CLIENT_SLOT = re.compile(re.escape(DYNAMIC_TEXT) + _SLOT_OPEN + r"(\d+)" + _SLOT_CLOSE)


def empty_value_label(value: object) -> str | None:
    """`null`, `undefined` or `false` for those JavaScript values (`AXIOS_OMITTED_VALUES`), else None."""
    if value is None:
        return "null"
    if value is UNDEFINED:
        return "undefined"
    if value is False:
        return "false"
    return None


class ParamsNotReproduced(Exception):
    """A `params` member whose written entries `_axios_param_pairs` does not know."""


# How `_axios_param_pairs` reads one kind of value: `skip` (null, undefined), `object` (members as
# `(key, value)` in property order, a later member of one name in the first one's place), `array`
# (items as `(index, item)`) or `leaf`. A reader raises `ParamsNotReproduced` for a value whose
# entries are not known (an object with a member of unknown key, an array with a spread in it).
ParamsShape = tuple[Literal["skip", "object", "array", "leaf"], Sequence[tuple[str | int, Any]]]
# Members `_axios_param_pairs` visits for one top-level member before it cuts the list.
_MAX_PARAM_STEPS = 4 * MAX_BODY_PROPERTIES


@dataclass
class AxiosParamPairs:
    """The entries axios's default `params` serializer writes for one top-level member.

    ``pairs`` holds `(name, value, how)`: `how` is `whole` (the member's own value, as it is),
    `item` (an item or member inside it, as it is) or `json` (the member's JSON text, for a key
    ending in `{}`). ``structured``: an array or object was written; ``trimmed``: a key lost
    surrounding whitespace; ``cut``: there were more than `MAX_NAMED_VALUES` entries (``pairs``
    holds the first `MAX_NAMED_VALUES + 1`) or more members than `_MAX_PARAM_STEPS`.
    """

    pairs: list[tuple[str, Any, Literal["whole", "item", "json"]]] = field(default_factory=list)
    structured: bool = False
    trimmed: bool = False
    cut: bool = False


class _ParamsCut(Exception):
    pass


def js_trim(text: str) -> str:
    """`String.prototype.trim`: ECMAScript white space and line terminators at both ends."""
    return text.strip(string_ops.JS_WHITESPACE)


def _param_key(path: tuple[str | int, ...] | None, key: str | int) -> str:
    """axios `renderKey` (no dots): `a[b][0]`; each token loses a trailing `[]`."""
    if path is None:
        return str(key)
    tokens = [str(token) for token in (*path, key)]
    tokens = [token[:-2] if token.endswith("[]") else token for token in tokens]
    return tokens[0] + "".join("[" + token + "]" for token in tokens[1:])


def axios_param_pairs(key: str, value: Any, shape: Callable[[Any], ParamsShape]) -> AxiosParamPairs:
    """What axios's default `params` serializer writes for the top-level member ``key: value``.

    axios (1.x, and 0.x since `AxiosURLSearchParams`) serializes `params` with `toFormData`
    (`metaTokens: true`, `dots: false`, `indexes: false`):

    - `build` visits each member that is not null or undefined, with its key trimmed (``key`` is
      already trimmed by the caller).
    - At the top level, an array or object under a key ending in `{}` is written as its JSON.
      A flat array (no array or object item), or any array under a key ending in `[]`, writes
      `key[]` (the key without its `[]`) once per item that is not null or undefined, as the
      item's text.
    - Any other array or object is walked: each member that is not null or undefined is written
      under `renderKey`, `key[member][0]`, and a nested array always takes indexes.
    - A boolean is `true`/`false`, and other values are written as their text.

    ``shape`` reads a value (`ParamsShape`); it raises `ParamsNotReproduced`, which this raises
    too.
    """
    result = AxiosParamPairs()
    steps = 0

    def append(name: str, item: Any, how: Literal["whole", "item", "json"]) -> None:
        result.pairs.append((name, item, how))
        if len(result.pairs) > MAX_NAMED_VALUES:
            raise _ParamsCut

    def visit(item: Any, item_key: str | int, path: tuple[str | int, ...] | None, depth: int) -> None:
        nonlocal steps
        steps += 1
        if steps > _MAX_PARAM_STEPS:
            raise _ParamsCut
        kind, members = shape(item)
        if kind == "skip":
            # A null or undefined member or item: `build` writes nothing for it.
            return
        if path is None and kind in {"object", "array"}:
            text_key = str(item_key)
            if text_key.endswith("{}"):
                result.structured = True
                append(text_key, item, "json")
                return
            if kind == "object" and text_key.endswith("[]") and any(name == "length" for name, _ in members):
                # `toArray` copies an object with a numeric `length` as an array.
                raise ParamsNotReproduced
            if kind == "array" and (
                text_key.endswith("[]") or all(shape(element)[0] not in {"object", "array"} for _, element in members)
            ):
                result.structured = True
                name = (text_key[:-2] if text_key.endswith("[]") else text_key) + "[]"
                for _, element in members:
                    if shape(element)[0] != "skip":
                        append(name, element, "item")
                return
        if kind in {"object", "array"}:
            if depth >= MAX_BODY_DEPTH:
                raise ParamsNotReproduced
            result.structured = True
            inner = (*(path or ()), item_key)
            for member_key, member in members:
                if isinstance(member_key, str):
                    trimmed = js_trim(member_key)
                    result.trimmed = result.trimmed or trimmed != member_key
                    member_key = trimmed
                visit(member, member_key, inner, depth + 1)
            return
        append(_param_key(path, item_key), item, "whole" if path is None else "item")

    try:
        visit(value, key, None, 0)
    except _ParamsCut:
        result.cut = True
    return result


def value_params_shape(value: Value) -> ParamsShape:
    """`ParamsShape` of a value this module evaluates.

    An object's members follow JavaScript property semantics (array-index keys first in ascending
    order, a later member of one name in the first one's place); an object with a member of unknown
    key or a spread of an unknown object, an array with a spread of unknown items, and values cut
    by the evaluation limits, functions, `URLSearchParams` and `FormData` objects are not
    reproduced. Anything else (strings with placeholders, numbers, booleans, a whole unknown
    value) is a leaf written as its text.
    """
    if value is None or value is UNDEFINED:
        return "skip", ()
    if isinstance(value, ObjectValue):
        if value.truncated:
            raise ParamsNotReproduced
        members: dict[str, Value] = {}
        for entry in value.entries:
            if entry.spread or isinstance(entry.key, Unknown):
                raise ParamsNotReproduced
            members[entry.key] = entry.value
        return "object", tuple((key, members[key]) for key in _ordered_keys(list(members)))
    if isinstance(value, ArrayValue):
        # The items a spread adds are not known (the JSON of a `{}` key would hold them too).
        if value.truncated or any(isinstance(item, SpreadItem) for item in value.items):
            raise ParamsNotReproduced
        return "array", tuple(enumerate(value.items))
    if value is FUNCTION or value is TRUNCATED or isinstance(value, (FieldList, SpreadItem)):
        raise ParamsNotReproduced
    return "leaf", ()


def _request_value_shape(value: RequestValue) -> ParamsShape:
    """`ParamsShape` of a global's value (`RequestValue`; an array's null item is null or undefined)."""
    if value is None:
        return "skip", ()
    if isinstance(value, JsObject):
        return "object", value.entries
    if isinstance(value, JsArray):
        return "array", tuple(enumerate(value.items))
    return "leaf", ()


# `_string_operand`: a value the shared string semantics cannot take as an argument.
_NOT_AN_OPERAND: Any = object()


def _string_operand(value: Value, node: Any) -> Any:
    """``value`` as a `string_ops` operand, or `_NOT_AN_OPERAND`.

    A regular-expression literal argument (which this interpreter keeps unresolved) is read from
    its node; a string must be fully known; other values outside the shared model (objects,
    arrays, functions, placeholders) are not operands.
    """
    if isinstance(node, dict) and node.get("type") == "Literal" and isinstance(node.get("regex"), dict):
        regex = node["regex"]
        pattern, flags = regex.get("pattern"), regex.get("flags")
        if isinstance(pattern, str) and isinstance(flags, str):
            return string_ops.JsRegExp(pattern, flags)
        return _NOT_AN_OPERAND
    if isinstance(value, Text):
        known = value.known
        return (known,) if known is not None else _NOT_AN_OPERAND
    if value is UNDEFINED:
        return string_ops.UNDEFINED
    if value is None or isinstance(value, (bool, int, float)):
        return value
    return _NOT_AN_OPERAND


def _text(value: str) -> Text:
    return Text((value,))


def _join_texts(parts: Sequence[str | Unknown], *, json_text: bool = False) -> Text:
    merged: list[str | Unknown] = []
    for part in parts:
        if isinstance(part, str):
            if not part:
                continue
            if merged and isinstance(merged[-1], str):
                merged[-1] = merged[-1] + part
                continue
        merged.append(part)
    return Text(tuple(merged), json=json_text)


def js_number_text(value: float | int) -> str:
    """`Number.prototype.toString` for the finite and special values a literal can hold.

    An integer outside the safe range is the double JavaScript holds for it
    (`9007199254740993` is `9007199254740992`).
    """
    if isinstance(value, bool):
        return "true" if value else "false"
    return string_ops.js_number_to_string(value)


# ----------------------------------------------------------------------- placeholder registry


# `Placeholders.checkpoint`: entry count, token count, truncation, recorded encodings.
_PlaceholderMark = tuple[int, int, bool, dict[str, dict[str, frozenset[tuple[str, ...]]]]]


class Placeholders:
    """Token assignment and the unresolved-placeholder list of one finding."""

    def __init__(self) -> None:
        self._expr_tokens: dict[object, str] = {}
        self._counter = 0
        self._entries: dict[str, dict[str, Any]] = {}
        self.truncated = False
        # The request part (`header`, `query`, `body`) being written, if any: there the encodings
        # of each occurrence of a global value (`external_value`) are recorded, per part, for
        # `resolve_request_values` to spell a known value with.
        self.recording: str | None = None
        self._encodings: dict[str, dict[str, set[tuple[str, ...]]]] = {}

    def token(self, unknown: Unknown, *, register: bool = True) -> str:
        if unknown.name:
            token = "{{" + unknown.name + "}}"
        else:
            identity: object = (
                unknown.key if unknown.key is not None else (unknown.expr, unknown.reason)
            )
            existing = self._expr_tokens.get(identity)
            if existing is None:
                self._counter += 1
                existing = "{{expr#" + str(self._counter) + "}}"
                self._expr_tokens[identity] = existing
            token = existing
        if register and token not in self._entries:
            if len(self._entries) >= MAX_PLACEHOLDERS:
                self.truncated = True
            else:
                entry: dict[str, Any] = {
                    "token": token, "expr": unknown.expr, "reason": unknown.reason,
                    "candidates": [],
                }
                if unknown.hint:
                    entry["hint"] = unknown.hint
                self._entries[token] = entry
        if register and self.recording is not None and token in self._entries:
            if self._entries[token]["reason"] == "external_value":
                parts = self._encodings.setdefault(token, {})
                parts.setdefault(self.recording, set()).add(unknown.encoding)
        return token

    def checkpoint(self) -> _PlaceholderMark:
        """The state to return to when a component's output is discarded."""
        return (
            len(self._entries), len(self._expr_tokens), self.truncated,
            {
                token: {part: frozenset(chains) for part, chains in parts.items()}
                for token, parts in self._encodings.items()
            },
        )

    def restore(self, mark: _PlaceholderMark) -> None:
        """Forget the tokens assigned after `mark`; numbering continues from there."""
        entries, tokens, truncated, encodings = mark
        for token in list(self._entries)[entries:]:
            del self._entries[token]
        for identity in list(self._expr_tokens)[tokens:]:
            del self._expr_tokens[identity]
        self._counter = tokens
        self.truncated = truncated
        self._encodings = {
            token: {part: set(chains) for part, chains in parts.items()} for token, parts in encodings.items()
        }

    def add_candidates(self, token: str, candidates: Sequence[str]) -> None:
        entry = self._entries.get(token)
        if entry is None:
            return
        for candidate in candidates:
            if (
                candidate not in entry["candidates"]
                and len(entry["candidates"]) < MAX_PLACEHOLDER_CANDIDATES
            ):
                entry["candidates"].append(candidate)

    def entries(self) -> list[dict[str, Any]]:
        """The placeholder list; a global value written in an encoding lists its `encodings`.

        ``encodings`` maps a request part (`header`, `query`, `body`) to the encoding chains of
        the places the value stands in it (`[]`: written as it is); a part where every place
        writes the value as it is is left out.
        """
        result: list[dict[str, Any]] = []
        for token, entry in self._entries.items():
            listed = {
                part: [list(chain) for chain in sorted(chains)]
                for part, chains in sorted(self._encodings.get(token, {}).items())
                if any(chains)
            }
            if listed:
                entry = {**entry, "encodings": listed}
            result.append(entry)
        return result


# ----------------------------------------------------------------------------- rendering
#
# Rendering produces parts: text, and the unresolved values in their places. A placeholder is
# registered for the finding only when its parts are written into the output (`render_parts`).

Parts = list[str | Unknown]


@dataclass
class RenderState:
    """One serialization's identity tokens and its property and depth limits."""

    placeholders: Placeholders
    properties: int = 0
    truncated: bool = False


def render_parts(parts: Sequence[str | Unknown], placeholders: Placeholders) -> str:
    return "".join(
        part if isinstance(part, str) else placeholders.token(part) for part in parts
    )


def render_text(value: Text, placeholders: Placeholders) -> str:
    return render_parts(value.parts, placeholders)


def js_string_parts(value: Value, *, depth: int = 0) -> Parts:
    """ECMAScript ToString of a value, as fetch and XHR convert a header value or body."""
    if isinstance(value, Text):
        return list(value.parts)
    if isinstance(value, Unknown):
        return [value]
    if value is None:
        return ["null"]
    if isinstance(value, bool):
        return ["true" if value else "false"]
    if isinstance(value, (int, float)):
        return [js_number_text(value)]
    if value is UNDEFINED:
        return ["undefined"]
    if isinstance(value, ArrayValue):
        parts: Parts = []
        if depth >= MAX_BODY_DEPTH:
            return parts
        for index, item in enumerate(value.items):
            if index:
                parts.append(",")
            if item is not None and item is not UNDEFINED:
                parts.extend(js_string_parts(item, depth=depth + 1))
        return parts
    if isinstance(value, SpreadItem):
        return ["...", _encoded(value.unknown, "opaque")]
    if isinstance(value, FieldList):
        return field_parts(value)
    if value is FUNCTION:
        return ["function () { [code] }"]
    return ["[object Object]"]


def to_js_string(value: Value, placeholders: Placeholders) -> str:
    return render_parts(js_string_parts(value), placeholders)


def _json_string(text: str) -> str:
    """`JSON.stringify` of a string."""
    return _json_surrogates(json.dumps(text, ensure_ascii=False))


def _json_surrogates(written: str) -> str:
    """JSON text with each surrogate pair as one character and each lone surrogate as `\\udXXX`."""
    if not has_surrogate_code_point(written):
        return written
    paired = written.encode("utf-16-le", "surrogatepass").decode("utf-16-le", "surrogatepass")
    return _LONE_SURROGATE.sub(lambda match: f"\\u{ord(match.group(0)):04x}", paired)


def _uri_component(value: str, safe: str) -> str | None:
    """`encodeURIComponent` / `encodeURI` of a known string; None where it throws (URIError)."""
    try:
        text = value.encode("utf-16-le", "surrogatepass").decode("utf-16-le")
    except UnicodeDecodeError:
        return None
    return quote(text, safe=safe)


def _json_string_parts(parts: Sequence[str | Unknown], prefix: str = "") -> Parts:
    """A JSON string literal whose unresolved pieces stay placeholders (tokens need no escape)."""
    encoded: Parts = ['"' + _json_string(prefix)[1:-1]]
    for part in parts:
        encoded.append(_json_string(part)[1:-1] if isinstance(part, str) else _encoded(part, "json_string"))
    encoded.append('"')
    return encoded


def _ordered_keys(keys: Sequence[str]) -> list[str]:
    """`JSON.stringify` key order: array-index keys ascending, then insertion order."""
    indexed = sorted((index, key) for key in keys if (index := string_ops.js_array_index(key)) is not None)
    return [*(key for _, key in indexed), *(key for key in keys if string_ops.js_array_index(key) is None)]


def json_parts(value: Value, state: RenderState, *, depth: int = 0, in_array: bool = False) -> Parts | None:
    """`JSON.stringify` of a value; ``None`` where JSON omits it (undefined, a function)."""
    if value is UNDEFINED or value is FUNCTION:
        return ["null"] if in_array else None
    if value is TRUNCATED:
        state.truncated = True
        return [_json_string("…")]
    if value is None:
        return ["null"]
    if isinstance(value, bool):
        return ["true" if value else "false"]
    if isinstance(value, (int, float)):
        if isinstance(value, float) and (math.isnan(value) or math.isinf(value)):
            return ["null"]
        return [js_number_text(value)]
    if isinstance(value, Text):
        return _json_string_parts(value.parts)
    if isinstance(value, Unknown):
        # The whole value: `"{{t}}"` with its quotes is the value's JSON text.
        return ['"', _encoded(value, "json_value"), '"']
    if isinstance(value, SpreadItem):
        return _json_string_parts([_encoded(value.unknown, "opaque")], "...")
    if isinstance(value, FieldList):
        # `URLSearchParams` and `FormData` have no own enumerable properties.
        return ["{}"]
    if depth >= MAX_BODY_DEPTH:
        state.truncated = True
        return [_json_string("…")]
    if isinstance(value, ArrayValue):
        parts: Parts = ["["]
        for index, element in enumerate(value.items):
            if state.properties >= MAX_BODY_PROPERTIES:
                state.truncated = True
                break
            state.properties += 1
            if index:
                parts.append(",")
            parts.extend(json_parts(element, state, depth=depth + 1, in_array=True) or ["null"])
        if value.truncated:
            state.truncated = True
        parts.append("]")
        return parts
    if isinstance(value, ObjectValue):
        # Later properties of one name replace earlier ones and keep the first position.
        keyed: dict[str, tuple[Parts, Value]] = {}
        for entry in value.entries:
            if isinstance(entry.key, Unknown):
                identity = ("..." if entry.spread else "") + state.placeholders.token(entry.key, register=False)
                # A spread of an unknown object is listed as one marker member, not a value.
                key = _encoded(entry.key, "opaque") if entry.spread else entry.key
                key_parts = _json_string_parts([key], "..." if entry.spread else "")
                item: Value = key if entry.spread else entry.value
            else:
                identity, key_parts, item = entry.key, [_json_string(entry.key)], entry.value
            if identity in keyed:
                keyed[identity] = (keyed[identity][0], item)
            else:
                keyed[identity] = (key_parts, item)
        parts = ["{"]
        members = 0
        for identity in _ordered_keys(list(keyed)):
            if state.properties >= MAX_BODY_PROPERTIES:
                state.truncated = True
                break
            key_parts, item = keyed[identity]
            rendered = json_parts(item, state, depth=depth + 1)
            if rendered is None:
                continue
            state.properties += 1
            if members:
                parts.append(",")
            members += 1
            parts.extend(key_parts)
            parts.append(":")
            parts.extend(rendered)
        if value.truncated:
            state.truncated = True
        parts.append("}")
        return parts
    return None


def _form_component(value: str) -> str:
    """application/x-www-form-urlencoded serialization of one known component."""
    return quote(usv_text(value), safe=_FORM_ENCODE_SAFE).replace("%20", "+")


def _field_value_parts(value: str | Unknown | Value, *, encode: bool) -> Parts:
    pieces = [value] if isinstance(value, (str, Unknown)) else js_string_parts(value)
    if not encode:
        return pieces
    return [_form_component(piece) if isinstance(piece, str) else _encoded(piece, "form") for piece in pieces]


def field_parts(value: FieldList) -> Parts:
    """`a=1&b={{x}}` (urlencoded) or one `name=value` line per field (form)."""
    separator, encode = ("&", True) if value.kind == "urlencoded" else ("\n", False)
    parts: Parts = []
    for index, (name, item) in enumerate(value.fields):
        if index:
            parts.append(separator)
        if isinstance(item, SpreadItem):
            # Fields the analysis cannot list (`new FormData(form)`, an unknown init): one marker.
            parts.extend(["...", _encoded(item.unknown, "opaque")])
            continue
        parts.extend(_field_value_parts(name, encode=encode))
        parts.append("=")
        parts.extend(_field_value_parts(item, encode=encode))
    return parts


def text_parts(value: Value) -> tuple[str | Unknown, ...]:
    """String conversion of a value that keeps unresolved parts as placeholders."""
    if isinstance(value, Text):
        return value.parts
    return tuple(js_string_parts(value))


# A string's delimiter, an escape, a structural character, or a run of any other text.
_JSON_PIECE = re.compile(r'\\.|["{}\[\],:]|[^\\"{}\[\],:]+', re.DOTALL)


def reindented_json(parts: Sequence[str | Unknown], indent: str) -> Parts:
    """`JSON.stringify(value, null, indent)` from the compact parts `json_parts` wrote.

    Only white space is added: numbers (`1e-7`), strings and placeholders, which stand inside
    strings, keep the text of the compact form.
    """
    result: Parts = []
    depth = 0
    quoted = opened = False
    for part in parts:
        if not isinstance(part, str):
            result.append(part)
            continue
        for piece in _JSON_PIECE.findall(part):
            if quoted:
                quoted = piece != '"'
                result.append(piece)
                continue
            closing = piece in "}]"
            depth -= closing
            if closing != opened:
                # Before the first member, and before the bracket that ends a non-empty list.
                result.append("\n" + indent * depth)
            opened = piece in "{["
            depth += opened
            quoted = piece == '"'
            result.append(piece + "\n" + indent * depth if piece == "," else ": " if piece == ":" else piece)
    return result


# --------------------------------------------------------------------------- AST helpers


def unwrap(node: Any) -> Any:
    """Strip syntax that never changes the produced value (parentheses, `(0, f)`)."""
    for _ in range(32):
        if not isinstance(node, dict):
            return node
        kind = node.get("type")
        if kind in _TRANSPARENT:
            node = node.get("expression")
        elif kind == "SequenceExpression":
            expressions = node.get("expressions") or []
            if (
                len(expressions) == 2 and isinstance(expressions[0], dict)
                and expressions[0].get("type") == "Literal"
            ):
                node = expressions[1]
            else:
                return node
        else:
            return node
    return node


def node_range(node: Any) -> tuple[int, int] | None:
    value = node.get("range") if isinstance(node, dict) else None
    if isinstance(value, (list, tuple)) and len(value) == 2 and all(type(v) is int for v in value):
        return int(value[0]), int(value[1])
    return None


def node_location(node: Any) -> tuple[int, int] | None:
    loc = node.get("loc") if isinstance(node, dict) else None
    start = loc.get("start") if isinstance(loc, dict) else None
    if (
        isinstance(start, dict)
        and type(start.get("line")) is int and type(start.get("column")) is int
    ):
        return int(start["line"]), int(start["column"])
    return None


def property_key(prop: Node) -> str | None:
    key = prop.get("key")
    if not isinstance(key, dict):
        return None
    if not prop.get("computed") and key.get("type") == "Identifier":
        name = key.get("name")
        return name if isinstance(name, str) else None
    if key.get("type") == "Literal":
        value = key.get("value")
        if isinstance(value, str):
            return value
        if isinstance(value, (int, float)) and not isinstance(value, bool):
            return js_number_text(value)
    return None


def callee_name(callee: Any) -> str:
    callee = unwrap(callee)
    if not isinstance(callee, dict):
        return ""
    if callee.get("type") == "Identifier":
        return str(callee.get("name") or "")
    if callee.get("type") == "MemberExpression":
        prop = callee.get("property")
        if not isinstance(prop, dict):
            return ""
        if not callee.get("computed"):
            return str(prop.get("name") or "")
        literal = prop.get("value") if prop.get("type") == "Literal" else None
        return literal if isinstance(literal, str) else ""
    return ""


def static_member_path(node: Any) -> str | None:
    """`a.b.c` for a static member chain rooted at an identifier (or `this`)."""
    segments: list[str] = []
    current = unwrap(node)
    for _ in range(32):
        if not isinstance(current, dict):
            return None
        kind = current.get("type")
        if kind == "Identifier":
            segments.append(str(current.get("name") or ""))
            break
        if kind == "ThisExpression":
            segments.append("this")
            break
        if kind == "MetaProperty":
            meta, prop = current.get("meta"), current.get("property")
            if isinstance(meta, dict) and isinstance(prop, dict):
                segments.append(f"{meta.get('name') or ''}.{prop.get('name') or ''}")
                break
            return None
        if kind != "MemberExpression":
            return None
        prop = current.get("property")
        if not isinstance(prop, dict):
            return None
        if current.get("computed"):
            literal = prop.get("value") if prop.get("type") == "Literal" else None
            if not isinstance(literal, str) or not re.fullmatch(r"[A-Za-z_$][\w$]*", literal):
                return None
            segments.append(literal)
        else:
            segments.append(str(prop.get("name") or ""))
        current = unwrap(current.get("object"))
    else:
        return None
    if not all(segments):
        return None
    return ".".join(reversed(segments))


def location_piece(path: str) -> str | None:
    """`origin` for `location.origin`, `window.location.origin`, `document.location.origin`."""
    segments = path.split(".")
    while len(segments) > 2 and segments[0] in (*_GLOBAL_OBJECTS, "document"):
        segments = segments[1:]
    if len(segments) == 2 and segments[0] == "location" and segments[1] in _LOCATION_PARTS:
        return segments[1]
    return None


def static_string(node: Node) -> str | None:
    if node.get("type") == "Literal":
        value = node.get("value")
        return value if isinstance(value, str) else None
    if node.get("type") == "TemplateLiteral" and not node.get("expressions"):
        quasis = node.get("quasis") or []
        if len(quasis) == 1 and isinstance(quasis[0], dict):
            cooked = (quasis[0].get("value") or {}).get("cooked")
            return cooked if isinstance(cooked, str) else None
    return None


# Operators whose result is a number (or a BigInt), whatever the operands are.
_ARITHMETIC_OPERATORS = frozenset({"-", "*", "/", "%", "**", "|", "&", "^", "<<", ">>", ">>>"})


def _is_numeric_operand(node: Any, value: Value) -> bool:
    if isinstance(value, (int, float)):
        return True
    root = unwrap(node)
    if not isinstance(root, dict):
        return False
    kind = root.get("type")
    return (
        kind == "UpdateExpression"
        or kind == "BinaryExpression" and root.get("operator") in _ARITHMETIC_OPERATORS
        or kind == "UnaryExpression" and root.get("operator") in {"-", "+", "~"}
    )


def may_be_sum(node: Node, left: Value, right: Value) -> bool:
    """Whether a `+` that is not fully known can add numbers instead of joining text.

    `page + 1` is a sum unless `page` holds a string, which nothing in the code says: joining
    the two (`{{page}}1`) would send another value. One operand is a number here and no text is
    seen in the other; `a + b` with two unknown operands is taken as joined text.
    """
    numeric_left = _is_numeric_operand(node.get("left"), left)
    numeric_right = _is_numeric_operand(node.get("right"), right)
    if numeric_left and numeric_right:
        return True
    if not (numeric_left or numeric_right):
        return False
    other = right if numeric_left else left
    if isinstance(other, Unknown):
        return not other.encoding
    # `a + b + 1`: the text of `a + b` is itself only assumed.
    inner = unwrap(node.get("right") if numeric_left else node.get("left"))
    return (
        isinstance(other, Text) and not any(isinstance(part, str) for part in other.parts)
        and isinstance(inner, dict) and inner.get("type") == "BinaryExpression"
    )


def is_base_name(name: str) -> bool:
    lowered = name.lower()
    return any(word in lowered for word in _BASE_NAME_WORDS)



def from_legacy_text(text: str, *, reason: str = "unresolved_binding") -> Text:
    """Text of a value spelled in the `extracted_value` notation (`${name}`, `${...}`)."""
    parts: list[str | Unknown] = []
    position = 0
    for index, match in enumerate(_PLACEHOLDER_IN_URL.finditer(text)):
        parts.append(text[position:match.start()])
        inner = match.group(1).strip()
        named = inner if _IDENTIFIER_PATH.match(inner) and inner != "dynamic" else ""
        parts.append(Unknown(
            expr=named, name=named, reason=reason if named else "dynamic_expression",
            key=(-1, index),
        ))
        position = match.end()
    parts.append(text[position:])
    return _join_texts(parts)


def _children(value: Value) -> list[Value]:
    if isinstance(value, ArrayValue):
        return list(value.items)
    if isinstance(value, ObjectValue):
        return [
            entry.key if isinstance(entry.key, Unknown) else entry.value for entry in value.entries
        ]
    if isinstance(value, FieldList):
        children: list[Value] = []
        for name, item in value.fields:
            if isinstance(name, Unknown):
                children.append(name)
            children.append(item)
        return children
    return []


def value_is_known(value: Value, *, depth: int = 0) -> bool:
    """Whether a value holds no unresolved part (it renders without a placeholder)."""
    if depth > MAX_BODY_DEPTH + 2:
        return False
    if isinstance(value, Text):
        return value.known is not None
    if isinstance(value, (Unknown, SpreadItem)) or value is TRUNCATED:
        return False
    if isinstance(value, ObjectValue) and any(entry.spread for entry in value.entries):
        return False
    return all(value_is_known(child, depth=depth + 1) for child in _children(value))


def first_unknown(value: Value, *, depth: int = 0) -> Unknown | None:
    """The first unresolved leaf of a value, in rendering order."""
    if depth > MAX_BODY_DEPTH + 2:
        return None
    if isinstance(value, Unknown):
        return value
    if isinstance(value, SpreadItem):
        return value.unknown
    if isinstance(value, Text):
        return next((part for part in value.parts if isinstance(part, Unknown)), None)
    for child in _children(value):
        found = first_unknown(child, depth=depth + 1)
        if found is not None:
            return found
    return None


def holds_empty_container(value: Value, *, depth: int = 0) -> bool:
    """Whether a value is, or has inside it, an object or an array without members."""
    if depth > MAX_BODY_DEPTH + 2:
        return False
    if isinstance(value, Text):
        return value.json and ("{}" in (value.known or "") or "[]" in (value.known or ""))
    if isinstance(value, ObjectValue) and not value.entries or isinstance(value, ArrayValue) and not value.items:
        return True
    return any(holds_empty_container(child, depth=depth + 1) for child in _children(value))


# ------------------------------------------------------------------------- evaluation


@dataclass
class Trace:
    """What one evaluation read: whether a binding supplied the value, and parameters."""

    via_binding: bool = False
    parameters: list[tuple[Node, int]] = field(default_factory=list)

    def absorb(self, other: Trace) -> None:
        self.via_binding = self.via_binding or other.via_binding
        self.parameters.extend(other.parameters)


class BudgetExhausted(Exception):
    """The evaluation work of one request ran out."""


_MISSING: Any = object()


def truthiness(value: Value) -> bool | None:
    if isinstance(value, Text):
        known = value.known
        return None if known is None else bool(known)
    if isinstance(value, (Unknown, SpreadItem)) or value is TRUNCATED:
        return None
    if value is None or value is UNDEFINED:
        return False
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return not (value == 0 or (isinstance(value, float) and math.isnan(value)))
    return True


def value_source(value: Value, trace: Trace) -> ValueSource:
    if isinstance(value, Unknown):
        return "unresolved"
    if trace.via_binding:
        return "binding"
    return "literal"


class Evaluator:
    """Static values of the expressions of one request site."""

    def __init__(
        self,
        scope: RequestReconstructor,
        placeholders: Placeholders,
        *,
        request_call: Node | None,
        parameters: Mapping[tuple[int, int], Node | None] | None = None,
    ) -> None:
        self.scope = scope
        self.placeholders = placeholders
        self.request_call = request_call
        self.parameters = dict(parameters or {})
        self.properties = 0
        self.truncated = False

    def unknown(self, node: Any, reason: str, *, name: str = "", hint: str | None = None) -> Unknown:
        return Unknown(
            expr=self.scope.expr_text(node), name=name, reason=reason,
            key=node_range(node), hint=hint,
        )

    def evaluate(
        self, node: Any, trace: Trace, *, depth: int = 0, nest: int = 0,
        active: frozenset[int] = frozenset(),
    ) -> Value:
        self.scope.spend()
        node = unwrap(node)
        if not isinstance(node, dict):
            return UNDEFINED
        if depth > _MAX_EVAL_DEPTH or id(node) in active:
            return self.unknown(node, "dynamic_expression")
        active = active | {id(node)}
        kind = node.get("type")
        if kind == "Literal":
            return self._literal(node)
        if kind == "TemplateLiteral":
            return self._template(node, trace, depth=depth, active=active)
        if kind == "Identifier":
            return self._identifier(node, trace, depth=depth, nest=nest, active=active)
        if kind in {"MemberExpression", "OptionalMemberExpression"}:
            return self._member(node, trace, depth=depth, nest=nest, active=active)
        if kind == "BinaryExpression":
            return self._binary(node, trace, depth=depth, active=active)
        if kind == "UnaryExpression":
            return self._unary(node, trace, depth=depth, active=active)
        if kind == "LogicalExpression":
            return self._logical(node, trace, depth=depth, nest=nest, active=active)
        if kind == "ConditionalExpression":
            test = truthiness(self.evaluate(node.get("test"), Trace(), depth=depth + 1, active=active))
            if test is None:
                return self.unknown(node, "conditional_value")
            branch = node.get("consequent") if test else node.get("alternate")
            return self.evaluate(branch, trace, depth=depth + 1, nest=nest, active=active)
        if kind == "ObjectExpression":
            return self._object(node, trace, depth=depth, nest=nest, active=active)
        if kind == "ArrayExpression":
            return self._array(node, trace, depth=depth, nest=nest, active=active)
        if kind in {"CallExpression", "OptionalCallExpression"}:
            return self._call(node, trace, depth=depth, nest=nest, active=active)
        if kind == "NewExpression":
            return self._new(node, trace, depth=depth, nest=nest, active=active)
        if kind == "AssignmentExpression" and node.get("operator") == "=":
            return self.evaluate(node.get("right"), trace, depth=depth + 1, nest=nest, active=active)
        if kind in _FUNCTIONS or kind in {"ClassExpression", "ClassDeclaration"}:
            return FUNCTION
        return self.unknown(node, "dynamic_expression")

    def _literal(self, node: Node) -> Value:
        if "regex" in node or "bigint" in node:
            return self.unknown(node, "dynamic_expression")
        value = node.get("value")
        if isinstance(value, str):
            return _text(value)
        if isinstance(value, bool) or value is None:
            return value
        if isinstance(value, (int, float)):
            return value
        return self.unknown(node, "dynamic_expression")

    def _template(self, node: Node, trace: Trace, *, depth: int, active: frozenset[int]) -> Value:
        quasis = node.get("quasis") or []
        expressions = node.get("expressions") or []
        parts: list[str | Unknown] = []
        for index, quasi in enumerate(quasis):
            cooked = (quasi.get("value") or {}).get("cooked") if isinstance(quasi, dict) else None
            if not isinstance(cooked, str):
                return self.unknown(node, "dynamic_expression")
            parts.append(cooked)
            if index < len(expressions):
                value = self.evaluate(expressions[index], trace, depth=depth + 1, active=active)
                parts.extend(text_parts(value))
        return _join_texts(parts)

    def _identifier(
        self, node: Node, trace: Trace, *, depth: int, nest: int, active: frozenset[int],
    ) -> Value:
        identifier = str(node.get("name") or "")
        syntax = self.scope.syntax_for(node)
        if syntax is None:
            if identifier == "undefined":
                return UNDEFINED
            return self._flat(node, identifier, trace)
        try:
            owner = syntax.scopes[id(node)].owner(identifier)
            if owner is None:
                if identifier == "undefined":
                    return UNDEFINED
                if identifier == "NaN":
                    return math.nan
                if identifier == "Infinity":
                    return math.inf
                return self.unknown(node, "external_value", name=identifier)
            position = syntax.parameter_position(node)
            if position is None:
                definition = syntax.initializer(node) or syntax.destructured_member(node)
        except SyntaxBudgetExceeded:
            self.scope.note_syntax_budget()
            return self._flat(node, identifier, trace)
        if position is not None:
            function, index = position
            supplied = self.parameters.get((id(function), index), _MISSING)
            if supplied is _MISSING:
                trace.parameters.append((function, index))
                function_name = self.scope.function_binding(function)[0] or "anonymous"
                return self.unknown(node, f"parameter_of:{function_name}#{index}", name=identifier)
            trace.via_binding = True
            if supplied is None:
                return UNDEFINED
            caller = Evaluator(self.scope, self.placeholders, request_call=self.request_call)
            value = caller.evaluate(supplied, trace, depth=depth + 1, nest=nest)
            self.truncated = self.truncated or caller.truncated
            return value
        if syntax.dynamic_scope:
            return self.unknown(node, "dynamic_scope", name=identifier)
        if definition is None:
            return self.unknown(node, "unresolved_binding", name=identifier)
        trace.via_binding = True
        return self.evaluate(definition, trace, depth=depth + 1, nest=nest, active=active)

    def _flat(self, node: Node, path: str, trace: Trace) -> Value:
        value = self.scope.flat_constant(path)
        if value is not None:
            trace.via_binding = True
            return _text(value)
        return self.unknown(node, "unresolved_binding", name=path)

    def _member(
        self, node: Node, trace: Trace, *, depth: int, nest: int, active: frozenset[int],
    ) -> Value:
        path = static_member_path(node)
        if path is not None:
            piece = location_piece(path)
            if piece is not None:
                return self.unknown(node, "page_location", name=f"location.{piece}")
            if path.startswith(("process.env.", "import.meta.env.")):
                return self.unknown(node, "environment_value", name=path)
        syntax = self.scope.syntax_for(node)
        definition: Node | None = None
        if syntax is not None:
            try:
                receiver = unwrap(node.get("object"))
                if isinstance(receiver, dict) and receiver.get("type") == "ThisExpression":
                    definition = syntax.this_member(node)
                else:
                    definition = syntax.object_member(node)
            except SyntaxBudgetExceeded:
                self.scope.note_syntax_budget()
                syntax = None
        if definition is not None:
            trace.via_binding = True
            return self.evaluate(definition, trace, depth=depth + 1, nest=nest, active=active)
        receiver_value = self.evaluate(node.get("object"), Trace(), depth=depth + 1, active=active)
        key = self._member_key(node, depth=depth, active=active)
        if isinstance(key, str):
            if isinstance(receiver_value, ObjectValue) and not any(
                entry.spread for entry in receiver_value.entries
            ):
                entry = receiver_value.get(key)
                if entry is not None:
                    trace.via_binding = True
                    return entry.value
            if isinstance(receiver_value, ArrayValue):
                index = string_ops.js_array_index(key)
                if index is not None and index < len(receiver_value.items):
                    trace.via_binding = True
                    return receiver_value.items[index]
            if key == "length" and isinstance(receiver_value, ArrayValue):
                return len(receiver_value.items)
            if key == "length" and isinstance(receiver_value, Text) and receiver_value.known is not None:
                return len(receiver_value.known.encode("utf-16-le", "surrogatepass")) // 2
        if path is not None and syntax is None:
            return self._flat(node, path, trace)
        reason = "unresolved_binding"
        root = unwrap(node.get("object"))
        while isinstance(root, dict) and root.get("type") == "MemberExpression":
            root = unwrap(root.get("object"))
        if syntax is not None and isinstance(root, dict) and root.get("type") == "Identifier":
            try:
                if syntax.scopes[id(root)].owner(str(root.get("name") or "")) is None:
                    reason = "external_value"
            except (KeyError, SyntaxBudgetExceeded):
                reason = "unresolved_binding"
        return self.unknown(node, reason, name=path or "")

    def _member_key(self, node: Node, *, depth: int, active: frozenset[int]) -> str | None:
        prop = node.get("property")
        if not isinstance(prop, dict):
            return None
        if not node.get("computed"):
            name = prop.get("name")
            return name if isinstance(name, str) else None
        value = self.evaluate(prop, Trace(), depth=depth + 1, active=active)
        if isinstance(value, Text):
            return value.known
        if isinstance(value, (int, float)) and not isinstance(value, bool):
            return js_number_text(value)
        return None

    def _binary(self, node: Node, trace: Trace, *, depth: int, active: frozenset[int]) -> Value:
        operator = node.get("operator")
        left = self.evaluate(node.get("left"), trace, depth=depth + 1, active=active)
        right = self.evaluate(node.get("right"), trace, depth=depth + 1, active=active)
        numbers = (
            isinstance(left, (int, float)) and isinstance(right, (int, float))
            and not isinstance(left, bool) and not isinstance(right, bool)
        )
        if numbers and isinstance(left, (int, float)) and isinstance(right, (int, float)):
            if operator == "+":
                return left + right
            if operator == "-":
                return left - right
            if operator == "*":
                return left * right
        if operator != "+" or numbers or may_be_sum(node, left, right):
            return self.unknown(node, "dynamic_expression")
        return _join_texts([
            *text_parts(left), *text_parts(right),
        ])

    def _unary(self, node: Node, trace: Trace, *, depth: int, active: frozenset[int]) -> Value:
        operator = node.get("operator")
        if operator == "void":
            return UNDEFINED
        argument = self.evaluate(node.get("argument"), trace, depth=depth + 1, active=active)
        if operator == "!":
            truth = truthiness(argument)
            return self.unknown(node, "dynamic_expression") if truth is None else not truth
        if (
            operator in {"-", "+"} and isinstance(argument, (int, float))
            and not isinstance(argument, bool)
        ):
            return -argument if operator == "-" else argument
        return self.unknown(node, "dynamic_expression")

    def _logical(
        self, node: Node, trace: Trace, *, depth: int, nest: int, active: frozenset[int],
    ) -> Value:
        operator = node.get("operator")
        left = self.evaluate(node.get("left"), trace, depth=depth + 1, nest=nest, active=active)
        decided: bool | None
        if operator == "??":
            if isinstance(left, (Unknown, SpreadItem)) or left is TRUNCATED:
                decided = None
            else:
                decided = left is not None and left is not UNDEFINED
        else:
            truth = truthiness(left)
            decided = None if truth is None else (truth if operator == "||" else not truth)
        if decided is True:
            return left
        right = self.evaluate(node.get("right"), trace, depth=depth + 1, nest=nest, active=active)
        if decided is False:
            return right
        if isinstance(left, Unknown):
            fallback = right.known if isinstance(right, Text) else None
            return Unknown(
                expr=left.expr, name=left.name, reason=left.reason, key=left.key,
                hint=f"default: {fallback}" if fallback is not None and operator != "&&" else left.hint,
            )
        return self.unknown(node, "conditional_value")

    def _object(
        self, node: Node, trace: Trace, *, depth: int, nest: int, active: frozenset[int],
    ) -> Value:
        if nest >= MAX_BODY_DEPTH:
            self.truncated = True
            return TRUNCATED
        writes = self.scope.object_writes(node)
        if "*" in writes:
            return self.unknown(node, "written_elsewhere", name=self.scope.declared_name(node))
        entries: list[Entry] = []
        literal_keys: set[str] = set()
        truncated = False
        for prop in node.get("properties") or []:
            if not isinstance(prop, dict):
                continue
            if self.properties >= MAX_BODY_PROPERTIES:
                truncated = True
                self.truncated = True
                break
            self.properties += 1
            if prop.get("type") == "SpreadElement":
                entries.extend(self._spread_entries(prop.get("argument"), trace, depth=depth, nest=nest, active=active))
                continue
            key: str | Unknown | None
            if prop.get("computed"):
                key_value = self.evaluate(prop.get("key"), trace, depth=depth + 1, active=active)
                if isinstance(key_value, Text) and key_value.known is not None:
                    key = key_value.known
                elif isinstance(key_value, (int, float)) and not isinstance(key_value, bool):
                    key = js_number_text(key_value)
                elif isinstance(key_value, Unknown):
                    key = key_value
                else:
                    key = self.unknown(prop.get("key"), "dynamic_expression")
            else:
                key = property_key(prop)
            if key is None:
                continue
            value_node = prop.get("value")
            value: Value
            source: ValueSource
            if prop.get("kind") in {"get", "set"} or prop.get("type") != "Property":
                value, source = self.unknown(value_node, "accessor"), "unresolved"
            elif value_node is None:
                # The interpreter's object: a property was written, with a value it could not follow.
                value, source = self.unknown(value_node, "dynamic_expression"), "unresolved"
            elif isinstance(key, str) and key in writes:
                owner = self.scope.declared_name(node)
                value = self.unknown(value_node, "written_elsewhere", name=f"{owner}.{key}" if owner else "")
                source = "unresolved"
            else:
                entry_trace = Trace()
                value = self.evaluate(value_node, entry_trace, depth=depth + 1, nest=nest + 1, active=active)
                trace.absorb(entry_trace)
                source = value_source(value, entry_trace)
            if isinstance(key, str):
                literal_keys.add(key)
            entries.append(Entry(key, value, value_node if isinstance(value_node, dict) else None, source))
        owner = self.scope.declared_name(node)
        for key in sorted(writes - literal_keys):
            # A property this file adds to the object after its literal was written.
            entries.append(Entry(
                key,
                Unknown(expr=f"{owner}.{key}" if owner else key, name=f"{owner}.{key}" if owner else "",
                        reason="written_elsewhere"),
                None, "unresolved",
            ))
        return ObjectValue(tuple(entries), truncated)

    def _spread_entries(
        self, argument: Any, trace: Trace, *, depth: int, nest: int, active: frozenset[int],
    ) -> list[Entry]:
        spread = self.evaluate(argument, trace, depth=depth + 1, nest=nest + 1, active=active)
        if isinstance(spread, ObjectValue):
            return list(spread.entries)
        if isinstance(spread, ArrayValue):
            return [Entry(str(index), item, None, "binding") for index, item in enumerate(spread.items)]
        if spread is None or spread is UNDEFINED or isinstance(spread, (bool, int, float)):
            return []
        if isinstance(spread, Unknown):
            marker = spread
        else:
            path = static_member_path(argument) or ""
            marker = self.unknown(argument, "dynamic_expression", name=path)
        return [Entry(marker, marker, argument if isinstance(argument, dict) else None, "unresolved", spread=True)]

    def _array(
        self, node: Node, trace: Trace, *, depth: int, nest: int, active: frozenset[int],
    ) -> Value:
        if nest >= MAX_BODY_DEPTH:
            self.truncated = True
            return TRUNCATED
        writes = self.scope.object_writes(node)
        if writes:
            return self.unknown(node, "written_elsewhere", name=self.scope.declared_name(node))
        items: list[Value] = []
        truncated = False
        for element in node.get("elements") or []:
            if self.properties >= MAX_BODY_PROPERTIES:
                truncated = True
                self.truncated = True
                break
            self.properties += 1
            if element is None:
                items.append(UNDEFINED)
                continue
            if isinstance(element, dict) and element.get("type") == "SpreadElement":
                spread = self.evaluate(element.get("argument"), trace, depth=depth + 1, nest=nest + 1, active=active)
                if isinstance(spread, ArrayValue):
                    items.extend(spread.items)
                elif isinstance(spread, Unknown):
                    items.append(SpreadItem(spread))
                else:
                    path = static_member_path(element.get("argument")) or ""
                    items.append(SpreadItem(self.unknown(element.get("argument"), "dynamic_expression", name=path)))
                continue
            items.append(self.evaluate(element, trace, depth=depth + 1, nest=nest + 1, active=active))
        return ArrayValue(tuple(items), truncated)

    def _global_callee(self, callee: Any) -> bool:
        """Whether the root of a callee such as `JSON.stringify` is the global object's binding."""
        root = unwrap(callee)
        while isinstance(root, dict) and root.get("type") == "MemberExpression":
            root = unwrap(root.get("object"))
        if not isinstance(root, dict) or root.get("type") != "Identifier":
            return False
        identifier = str(root.get("name") or "")
        syntax = self.scope.syntax_for(root)
        if syntax is None:
            return identifier not in self.scope.declared_names()
        try:
            return syntax.scopes[id(root)].owner(identifier) is None
        except SyntaxBudgetExceeded:
            self.scope.note_syntax_budget()
            return identifier not in self.scope.declared_names()

    def _call(
        self, node: Node, trace: Trace, *, depth: int, nest: int, active: frozenset[int],
    ) -> Value:
        callee = unwrap(node.get("callee"))
        arguments = list(node.get("arguments") or [])
        if any(isinstance(argument, dict) and argument.get("type") == "SpreadElement" for argument in arguments):
            return self.unknown(node, "call_result")
        path = _global_path(callee)
        if path == "JSON.stringify" and self._global_callee(callee):
            return self._json_stringify(node, arguments, trace, depth=depth, active=active)
        if path in {"String", "encodeURIComponent", "encodeURI"} and self._global_callee(callee):
            value = self.evaluate(arguments[0], trace, depth=depth + 1, active=active) if arguments else UNDEFINED
            parts = text_parts(value)
            if path == "String":
                return _join_texts(list(parts))
            safe = _JS_ENCODE_URI_COMPONENT_SAFE + ("" if path == "encodeURIComponent" else ";,/?:@&=+$#")
            encoded: Parts = []
            for part in parts:
                piece = _uri_component(part, safe) if isinstance(part, str) else _encoded(part, path)
                if piece is None:
                    return self.unknown(node, "call_result")
                encoded.append(piece)
            return _join_texts(encoded)
        if isinstance(callee, dict) and callee.get("type") == "MemberExpression":
            method = callee_name(callee)
            if method == "join" or method in string_ops.STRING_METHODS:
                receiver = self.evaluate(callee.get("object"), trace, depth=depth + 1, nest=nest, active=active)
                values = [
                    self.evaluate(argument, trace, depth=depth + 1, nest=nest, active=active)
                    for argument in arguments
                ]
                result = self._string_method(method, receiver, values, arguments)
                if result is not None:
                    return result
        return self.unknown(node, "call_result")

    def _string_method(
        self, method: str, receiver: Value, values: list[Value], argument_nodes: Sequence[Any] = (),
    ) -> Value | None:
        """``receiver.method(...values)``; None leaves the call an unresolved call result.

        ``concat`` (also of arrays) and ``Array.prototype.join`` keep placeholders in place.
        Every other ``String.prototype`` method is computed by the shared string semantics
        (`rules.string_ops`, F02 §7.2) over a fully known receiver and arguments, so this
        interpreter and the endpoint resolvers agree on each expression.
        """
        if method == "concat":
            if isinstance(receiver, ArrayValue):
                items: list[Value] = list(receiver.items)
                for value in values:
                    items.extend(value.items if isinstance(value, ArrayValue) else (value,))
                return ArrayValue(tuple(items), receiver.truncated)
            if isinstance(receiver, (Text, Unknown)):
                parts = list(text_parts(receiver))
                for value in values:
                    parts.extend(text_parts(value))
                return _join_texts(parts)
            return None
        if method == "join" and isinstance(receiver, ArrayValue):
            separator_value = values[0] if values else UNDEFINED
            if separator_value is UNDEFINED:
                separator = ","
            elif isinstance(separator_value, Text) and separator_value.known is not None:
                separator = separator_value.known
            else:
                return None
            joined: list[str | Unknown] = []
            for index, item in enumerate(receiver.items):
                if index:
                    joined.append(separator)
                if item is not None and item is not UNDEFINED:
                    joined.extend(text_parts(item))
            return _join_texts(joined)
        if not isinstance(receiver, Text) or method not in string_ops.STRING_METHODS:
            return None
        if method in {"toString", "valueOf"}:
            return receiver
        known = receiver.known
        if known is None:
            return None
        operands: list[string_ops.Operand] = []
        for index, value in enumerate(values):
            node = argument_nodes[index] if index < len(argument_nodes) else None
            operand = _string_operand(value, node)
            if operand is _NOT_AN_OPERAND:
                return None
            operands.append(operand)
        result = string_ops.apply_method((known,), method, operands)
        text = string_ops.known_text(result) if result is not None else None
        return _text(text) if text is not None else None

    def _json_stringify(
        self, node: Node, arguments: list[Any], trace: Trace, *, depth: int, active: frozenset[int],
    ) -> Value:
        if len(arguments) > 1:
            replacer = self.evaluate(arguments[1], Trace(), depth=depth + 1, active=active)
            if replacer is not None and replacer is not UNDEFINED:
                return self.unknown(node, "call_result")
        indent = ""
        if len(arguments) > 2:
            space = self.evaluate(arguments[2], Trace(), depth=depth + 1, active=active)
            if isinstance(space, (int, float)) and not isinstance(space, bool):
                indent = " " * max(0, min(10, int(space)))
            elif isinstance(space, Text) and space.known is not None:
                indent = space.known[:10]
            elif space is not None and space is not UNDEFINED:
                return self.unknown(node, "call_result")
        value = self.evaluate(arguments[0], trace, depth=depth + 1, active=active) if arguments else UNDEFINED
        if isinstance(value, Unknown):
            # The whole JSON text of an unknown value, not a JSON string holding a placeholder.
            return Text((_encoded(value, "json"),), json=True)
        state = RenderState(self.placeholders)
        parts = json_parts(value, state)
        self.truncated = self.truncated or state.truncated
        if parts is None:
            return UNDEFINED
        if indent:
            parts = reindented_json(parts, indent)
        return _join_texts(parts, json_text=True)

    def _new(
        self, node: Node, trace: Trace, *, depth: int, nest: int, active: frozenset[int],
    ) -> Value:
        callee = unwrap(node.get("callee"))
        constructor = _global_path(callee)
        arguments = list(node.get("arguments") or [])
        if constructor not in {"URLSearchParams", "FormData", "Headers"} or not self._global_callee(callee):
            return self.unknown(node, "dynamic_expression")
        initial: Value = (
            self.evaluate(arguments[0], trace, depth=depth + 1, nest=nest, active=active)
            if arguments else UNDEFINED
        )
        fields: list[tuple[str | Unknown, Value]] = []
        opaque: Unknown | None = None
        if constructor == "FormData":
            if initial is not UNDEFINED and initial is not None:
                opaque = initial if isinstance(initial, Unknown) else self.unknown(arguments[0], "form_element")
        elif isinstance(initial, ObjectValue):
            for entry in initial.entries:
                if entry.spread and isinstance(entry.key, Unknown):
                    opaque = opaque or entry.key
                elif not entry.spread:
                    fields.append((entry.key, entry.value))
        elif isinstance(initial, ArrayValue):
            for item in initial.items:
                if isinstance(item, ArrayValue) and len(item.items) == 2:
                    name = item.items[0]
                    fields.append((
                        name.known if isinstance(name, Text) and name.known is not None
                        else self.unknown(arguments[0], "dynamic_expression"),
                        item.items[1],
                    ))
                else:
                    opaque = opaque or self.unknown(arguments[0], "dynamic_expression")
        elif isinstance(initial, Text) and constructor == "URLSearchParams":
            known = initial.known
            if known is None:
                opaque = self.unknown(arguments[0], "unresolved_binding")
            else:
                for pair in known.removeprefix("?").split("&"):
                    if pair:
                        name_text, _, value_text = pair.partition("=")
                        fields.append((name_text, _text(value_text)))
        elif isinstance(initial, Unknown):
            opaque = initial
        truncated = False
        for method, call_arguments in self.scope.mutations_of(node, self.request_call):
            name_value = self._field_name(call_arguments, depth=depth, active=active)
            if method == "delete":
                fields = [item for item in fields if item[0] != name_value]
                continue
            if len(call_arguments) < 2:
                continue
            value = self.evaluate(call_arguments[1], trace, depth=depth + 1, nest=nest, active=active)
            if method == "set":
                fields = [item for item in fields if item[0] != name_value]
            if len(fields) >= MAX_FORM_FIELDS:
                truncated = True
                self.truncated = True
                break
            fields.append((name_value, value))
        if constructor == "Headers":
            entries: list[Entry] = []
            if opaque is not None:
                entries.append(Entry(opaque, opaque, None, "unresolved", spread=True))
            for name_value, item in fields:
                entries.append(Entry(name_value, item, None, value_source(item, Trace(via_binding=True))))
            return ObjectValue(tuple(entries), truncated)
        if opaque is not None:
            fields.insert(0, (opaque, SpreadItem(opaque)))
        return FieldList("form" if constructor == "FormData" else "urlencoded", tuple(fields), truncated)

    def _field_name(self, arguments: list[Any], *, depth: int, active: frozenset[int]) -> str | Unknown:
        if not arguments:
            return Unknown(expr="", name="", reason="dynamic_expression")
        value = self.evaluate(arguments[0], Trace(), depth=depth + 1, active=active)
        if isinstance(value, Text) and value.known is not None:
            return value.known
        if isinstance(value, Unknown):
            return value
        return self.unknown(arguments[0], "dynamic_expression")


def _global_path(callee: Any) -> str:
    path = static_member_path(callee) or ""
    for prefix in ("window.", "globalThis.", "self.", "global."):
        if path.startswith(prefix):
            return path[len(prefix):]
    return path


# ------------------------------------------------------------------------- file scope


@dataclass(frozen=True)
class BaseCandidate:
    """An absolute URL of this asset that may be the unresolved prefix of a request (F02-6)."""

    value: str
    detail: str
    line: int
    column: int
    offset: int


class RequestReconstructor:
    """Per-file reconstruction context of the endpoint detector (one `match`).

    ``syntax`` is the detector's own session of the file's syntax index, or ``None``; a session
    whose allowance runs out is not used again for this file, and the rest of the file resolves
    through the flat constant table. ``constants`` is that flat table and ``ambiguous_names`` the
    names it must not answer for (declared more than once in the file).
    """

    def __init__(
        self,
        *,
        root: Node | None,
        syntax: SourceSyntax | None,
        source: str | None,
        constants: Mapping[str, str],
        ambiguous_names: frozenset[str],
        url_literal_filter: Callable[[str], bool],
    ) -> None:
        self.root = root if isinstance(root, dict) else None
        self.syntax = syntax
        self.source = source if isinstance(source, str) else None
        self.constants = constants
        self.ambiguous_names = ambiguous_names
        self.url_literal_filter = url_literal_filter
        self.syntax_unusable = False
        self.budget_exhausted = False
        # Exception type of a request component that could not be built (`RequestSite._guard`).
        self.component_failure = ""
        self._work = 0
        self._parents: dict[int, Node] | None = None
        self._walked: dict[str, list[Node]] | None = None
        self._calls_at: dict[tuple[int, int], list[Node]] | None = None
        self._member_calls: dict[str, list[Node]] | None = None
        self._calls_by_name: dict[str, list[Node]] | None = None
        self._declared_names: frozenset[str] | None = None
        self._functions: dict[int, Node | None] = {}
        self._export_keys: dict[str, frozenset[str]] = {}
        self._base_candidates: list[BaseCandidate] | None = None
        self._named_members: dict[str, bool] = {}

    # ------------------------------------------------------------------ budgets

    def begin_request(self) -> None:
        self._work = 0

    def spend(self) -> None:
        self._work += 1
        if self._work > REQUEST_WORK_LIMIT:
            self.budget_exhausted = True
            raise BudgetExhausted()
        if self._work % _DEADLINE_STRIDE == 0:
            deadline_checkpoint()

    def note_syntax_budget(self) -> None:
        self.syntax_unusable = True
        self.budget_exhausted = True

    def syntax_for(self, node: Any) -> SourceSyntax | None:
        """The syntax session when it indexed `node` (an interpreter clone has no scope)."""
        syntax = self.syntax
        if syntax is None or self.syntax_unusable or not isinstance(node, dict):
            return None
        return syntax if id(node) in syntax.scopes else None

    # ------------------------------------------------------------------ lookups

    def flat_constant(self, path: str) -> str | None:
        if path.split(".", 1)[0] in self.ambiguous_names:
            return None
        value = self.constants.get(path)
        return value if isinstance(value, str) else None

    def _walk_index(self) -> dict[str, list[Node]]:
        if self._walked is None:
            by_type: dict[str, list[Node]] = {}
            parents: dict[int, Node] = {}
            pending: list[tuple[Any, Node | None]] = [(self.root, None)] if self.root else []
            seen: set[int] = set()
            steps = 0
            while pending:
                node, parent = pending.pop()
                if not isinstance(node, dict) or id(node) in seen:
                    continue
                seen.add(id(node))
                steps += 1
                if steps % _DEADLINE_STRIDE == 0:
                    deadline_checkpoint()
                owner = parent
                if isinstance(node.get("type"), str):
                    by_type.setdefault(node["type"], []).append(node)
                    if parent is not None:
                        parents[id(node)] = parent
                    owner = node
                for key, value in reversed(list(node.items())):
                    if key in {"loc", "range", "raw"}:
                        continue
                    if isinstance(value, dict):
                        pending.append((value, owner))
                    elif isinstance(value, list):
                        pending.extend((item, owner) for item in reversed(value) if isinstance(item, dict))
            self._walked = by_type
            self._parents = parents
        return self._walked

    def nodes_of(self, kind: str) -> Sequence[Node]:
        if self.syntax is not None:
            return self.syntax.nodes_by_type.get(kind, ())
        return self._walk_index().get(kind, ())

    def parent(self, node: Node) -> Node | None:
        if self.syntax is not None:
            return self.syntax.parents.get(id(node))
        self._walk_index()
        return (self._parents or {}).get(id(node))

    def call_node(self, line: int, column: int, name: str) -> Node | None:
        """The call or `new` expression of a finding's call site."""
        if self._calls_at is None:
            index: dict[tuple[int, int], list[Node]] = {}
            for kind in ("CallExpression", "NewExpression"):
                for node in self.nodes_of(kind):
                    location = node_location(node)
                    if location is not None:
                        index.setdefault(location, []).append(node)
            self._calls_at = index
        candidates = self._calls_at.get((line, column), [])
        named = [node for node in candidates if callee_name(node.get("callee")) == name]
        pool = named or candidates
        # Nested calls can start at one position (`a(b)(c)`); the innermost one is the site.
        return min(pool, key=_span_length) if pool else None

    def expr_text(self, node: Any) -> str:
        node = unwrap(node)
        if not isinstance(node, dict):
            return ""
        if node.get("type") == "Identifier":
            return str(node.get("name") or "")
        path = static_member_path(node)
        if path is not None:
            return path
        bounds = node_range(node)
        if self.source is not None and bounds is not None and 0 <= bounds[0] < bounds[1] <= len(self.source):
            text = " ".join(self.source[bounds[0]:bounds[1]].split())
            return text if len(text) <= MAX_EXPR_TEXT else text[: MAX_EXPR_TEXT - 1] + "…"
        kind = node.get("type")
        return kind if isinstance(kind, str) else ""

    def declared_name(self, node: Node) -> str:
        """`A` for the literal of `const A = {...}` or `A = {...}`, else empty."""
        parent = self.parent(node)
        if not isinstance(parent, dict):
            return ""
        if parent.get("type") == "VariableDeclarator" and parent.get("init") is node:
            identifier = parent.get("id")
            if isinstance(identifier, dict) and identifier.get("type") == "Identifier":
                return str(identifier.get("name") or "")
        if parent.get("type") == "AssignmentExpression" and parent.get("right") is node:
            return static_member_path(parent.get("left")) or ""
        return ""

    def declared_names(self) -> frozenset[str]:
        """Every name this file declares (the scope test when no syntax index answers)."""
        if self._declared_names is None:
            names: set[str] = set()
            for declarator in self.nodes_of("VariableDeclarator"):
                identifier = declarator.get("id")
                if isinstance(identifier, dict) and identifier.get("type") == "Identifier":
                    names.add(str(identifier.get("name") or ""))
            for kind in sorted(_FUNCTIONS):
                for function in self.nodes_of(kind):
                    identifier = function.get("id")
                    if isinstance(identifier, dict):
                        names.add(str(identifier.get("name") or ""))
                    for param in function.get("params") or []:
                        if isinstance(param, dict) and param.get("type") == "Identifier":
                            names.add(str(param.get("name") or ""))
            self._declared_names = frozenset(names)
        return self._declared_names

    def object_writes(self, node: Node) -> frozenset[str]:
        """Keys this file writes into a literal object or array after creating it."""
        syntax = self.syntax_for(node)
        if syntax is None:
            return frozenset()
        try:
            if not (node.get("elements") or node.get("properties")) and syntax.filled_by_call(node):
                return frozenset({"*"})
            return frozenset(syntax._object_write_index().get(id(node), ()))
        except SyntaxBudgetExceeded:
            self.note_syntax_budget()
            return frozenset({"*"})

    # ------------------------------------------------------------------ functions

    def enclosing_function(self, node: Node) -> Node | None:
        if id(node) in self._functions:
            return self._functions[id(node)]
        current = node
        found: Node | None = None
        for _ in range(4_096):
            parent = self.parent(current)
            if parent is None:
                break
            if parent.get("type") in _FUNCTIONS:
                found = parent
                break
            current = parent
        self._functions[id(node)] = found
        return found

    def function_binding(self, function: Node) -> tuple[str, bool]:
        """(name, bound as a property) of the binding a function is reachable through."""
        identifier = function.get("id")
        if function.get("type") == "FunctionDeclaration" and isinstance(identifier, dict):
            return str(identifier.get("name") or ""), False
        parent = self.parent(function)
        if isinstance(parent, dict):
            kind = parent.get("type")
            if kind == "VariableDeclarator" and parent.get("init") is function:
                target = parent.get("id")
                if isinstance(target, dict) and target.get("type") == "Identifier":
                    return str(target.get("name") or ""), False
            if kind == "AssignmentExpression" and parent.get("right") is function:
                left = unwrap(parent.get("left"))
                if isinstance(left, dict) and left.get("type") == "Identifier":
                    return str(left.get("name") or ""), False
                if isinstance(left, dict) and left.get("type") == "MemberExpression":
                    return callee_name(left), True
            if kind in {"Property", "MethodDefinition", "PropertyDefinition"} and parent.get("value") is function:
                return property_key(parent) or "", True
        if isinstance(identifier, dict):
            return str(identifier.get("name") or ""), False
        return "", False

    def _calls_named(self, name: str) -> list[Node]:
        if self._calls_by_name is None:
            index: dict[str, list[Node]] = {}
            for node in self.nodes_of("CallExpression"):
                callee = unwrap(node.get("callee"))
                called = callee_name(callee)
                if called == "call" and isinstance(callee, dict) and callee.get("type") == "MemberExpression":
                    called = callee_name(callee.get("object"))
                if called:
                    index.setdefault(called, []).append(node)
            for calls in index.values():
                calls.sort(key=lambda node: (node_range(node) or (0, 0))[0])
            self._calls_by_name = index
        return self._calls_by_name.get(name, [])

    def export_keys(self, name: str) -> frozenset[str]:
        """Keys under which this file exports the binding `name` (`{Ee: () => Ee}`, `e.Ee = Ee`)."""
        cached = self._export_keys.get(name)
        if cached is not None:
            return cached
        keys: set[str] = set()
        for prop in self.nodes_of("Property"):
            key = property_key(prop)
            if key and _returns_identifier(prop.get("value"), name):
                keys.add(key)
        for assignment in self.nodes_of("AssignmentExpression"):
            right = unwrap(assignment.get("right"))
            left = unwrap(assignment.get("left"))
            if (
                isinstance(right, dict) and right.get("type") == "Identifier" and right.get("name") == name
                and isinstance(left, dict) and left.get("type") == "MemberExpression"
            ):
                key = callee_name(left)
                if key:
                    keys.add(key)
        result = frozenset(keys)
        self._export_keys[name] = result
        return result

    def names_member(self, name: str) -> bool:
        """Whether the file spells a property `name`: an object key, a class field or a member.

        `paramsSerializer` anywhere in the file (a request config, `axios.create`, an assignment
        to `axios.defaults`, an interceptor) may change how axios writes `params`.
        """
        cached = self._named_members.get(name)
        if cached is not None:
            return cached
        found = any(
            property_key(prop) == name
            for kind in ("Property", "PropertyDefinition", "MethodDefinition")
            for prop in self.nodes_of(kind)
        ) or any(callee_name(member) == name for member in self.nodes_of("MemberExpression"))
        self._named_members[name] = found
        return found

    def call_sites(self, function: Node) -> list[tuple[Node, int]]:
        """Calls of a function in this asset with the argument shift of `f.call(thisArg, ...)`.

        A call names the function through its binding, a key that exports the binding, or the
        property the function is defined as. Member calls of names many receivers define (`get`,
        `post`, ...) are not taken as evidence.
        """
        name, property_bound = self.function_binding(function)
        if not name:
            return []
        member_names = set(self.export_keys(name)) if not property_bound else {name}
        if not property_bound:
            member_names.add(name)
        candidates: list[Node] = []
        for member in sorted(member_names):
            candidates.extend(self._calls_named(member))
        candidates.sort(key=lambda node: (node_range(node) or (0, 0))[0])
        sites: list[tuple[Node, int]] = []
        seen: set[int] = set()
        for call in candidates:
            if id(call) in seen:
                continue
            seen.add(id(call))
            self.spend()
            callee = unwrap(call.get("callee"))
            shift = 0
            if (
                isinstance(callee, dict) and callee.get("type") == "MemberExpression"
                and callee_name(callee) == "call"
            ):
                callee = unwrap(callee.get("object"))
                shift = 1
            if not isinstance(callee, dict):
                continue
            if callee.get("type") == "Identifier":
                if property_bound or callee.get("name") != name or not self._is_function(callee, function):
                    continue
            elif callee.get("type") == "MemberExpression":
                member = callee_name(callee)
                if member not in member_names or member in _COMMON_METHOD_NAMES:
                    continue
            else:
                continue
            sites.append((call, shift))
            if len(sites) >= MAX_CALLER_SITES:
                break
        return sites

    def _is_function(self, identifier: Node, function: Node) -> bool:
        syntax = self.syntax_for(identifier)
        if syntax is None:
            return str(identifier.get("name") or "") not in self.ambiguous_names
        try:
            return syntax.value_node(identifier) is function
        except SyntaxBudgetExceeded:
            self.note_syntax_budget()
            return False

    # ------------------------------------------------------------- source order

    def _member_call_index(self) -> dict[str, list[Node]]:
        if self._member_calls is None:
            index: dict[str, list[Node]] = {}
            for node in self.nodes_of("CallExpression"):
                callee = unwrap(node.get("callee"))
                if isinstance(callee, dict) and callee.get("type") == "MemberExpression":
                    method = callee_name(callee)
                    if method in {"append", "set", "delete", "setRequestHeader", "send", "open"}:
                        index.setdefault(method, []).append(node)
            for calls in index.values():
                calls.sort(key=lambda node: (node_range(node) or (0, 0))[0])
            self._member_calls = index
        return self._member_calls

    def _same_receiver(self, receiver: Any, path: str, anchor: Node) -> bool:
        receiver = unwrap(receiver)
        if static_member_path(receiver) != path:
            return False
        root = receiver
        while isinstance(root, dict) and root.get("type") == "MemberExpression":
            root = unwrap(root.get("object"))
        anchor_root = anchor
        while isinstance(anchor_root, dict) and anchor_root.get("type") == "MemberExpression":
            anchor_root = unwrap(anchor_root.get("object"))
        if not isinstance(root, dict) or root.get("type") != "Identifier" or not isinstance(anchor_root, dict):
            return True
        syntax = self.syntax_for(root)
        if syntax is None or id(anchor_root) not in syntax.scopes:
            return True
        identifier = str(root.get("name") or "")
        try:
            return syntax.scopes[id(root)].owner(identifier) is syntax.scopes[id(anchor_root)].owner(identifier)
        except SyntaxBudgetExceeded:
            self.note_syntax_budget()
            return False

    def mutations_of(self, created: Node, request_call: Node | None) -> list[tuple[str, list[Any]]]:
        """`append` / `set` / `delete` calls on the binding a `new URLSearchParams()` or
        `new FormData()` was stored in, in source order, in the function that created it."""
        parent = self.parent(created)
        anchor: Node | None = None
        if isinstance(parent, dict) and parent.get("type") == "VariableDeclarator" and parent.get("init") is created:
            anchor = parent.get("id")
        elif isinstance(parent, dict) and parent.get("type") == "AssignmentExpression" and parent.get("right") is created:
            anchor = unwrap(parent.get("left"))
        path = static_member_path(anchor) if isinstance(anchor, dict) else None
        if anchor is None or path is None:
            return []
        function = self.enclosing_function(created)
        start = (node_range(created) or (0, 0))[1]
        end: int | None = None
        if isinstance(request_call, dict) and self.enclosing_function(request_call) is function:
            request_range = node_range(request_call)
            if request_range is not None and request_range[0] >= start:
                end = request_range[0]
        found: list[tuple[int, str, list[Any]]] = []
        index = self._member_call_index()
        for method in ("append", "set", "delete"):
            for call in index.get(method, ()):
                bounds = node_range(call)
                if bounds is None or bounds[0] < start or (end is not None and bounds[0] > end):
                    continue
                callee = unwrap(call.get("callee"))
                if self.enclosing_function(call) is not function or not self._same_receiver(callee.get("object"), path, anchor):
                    continue
                found.append((bounds[0], method, list(call.get("arguments") or [])))
        found.sort(key=lambda item: item[0])
        return [(method, arguments) for _, method, arguments in found[:MAX_FORM_FIELDS * 2]]

    def xhr_followups(self, open_call: Node) -> tuple[list[tuple[Any, Any]], Any, bool]:
        """`setRequestHeader` and `send` calls on the receiver of `xhr.open(...)` after it, in the
        same function, up to the next `open` of that receiver: (headers, body, send seen)."""
        callee = unwrap(open_call.get("callee"))
        receiver = unwrap(callee.get("object")) if isinstance(callee, dict) else None
        path = static_member_path(receiver)
        bounds = node_range(open_call)
        if path is None or bounds is None or not isinstance(receiver, dict):
            return [], None, False
        function = self.enclosing_function(open_call)
        index = self._member_call_index()
        followups = sorted(
            (
                (call_range[0], method, call)
                for method in ("setRequestHeader", "send", "open")
                for call in index.get(method, ())
                for call_range in [node_range(call)]
                if call_range is not None and call_range[0] >= bounds[1]
            ),
            key=lambda item: item[0],
        )
        headers: list[tuple[Any, Any]] = []
        for _, method, call in followups:
            if self.enclosing_function(call) is not function:
                continue
            call_callee = unwrap(call.get("callee"))
            if not self._same_receiver(call_callee.get("object"), path, receiver):
                continue
            arguments = list(call.get("arguments") or [])
            if method == "open":
                break
            if method == "setRequestHeader":
                if len(arguments) >= 2:
                    headers.append((arguments[0], arguments[1]))
                continue
            return headers, arguments[0] if arguments else None, True
        return headers, None, False

    # ---------------------------------------------------------- base candidates

    def base_candidates(self) -> list[BaseCandidate]:
        """F02-6 base URL candidates of this asset, ordered by rank and source position."""
        if self._base_candidates is not None:
            return self._base_candidates
        found: list[tuple[int, int, BaseCandidate]] = []
        for kind in ("Literal", "TemplateLiteral"):
            for literal in self.nodes_of(kind):
                value = static_string(literal)
                if value is None or not value.lower().startswith(("http://", "https://")):
                    continue
                if not _ABSOLUTE_URL.match(value):
                    continue
                detail = self._candidate_detail(literal, value)
                if detail is None:
                    continue
                line, column = node_location(literal) or (0, 0)
                offset = (node_range(literal) or (0, 0))[0]
                found.append((_CANDIDATE_RANKS[detail], offset, BaseCandidate(value, detail, line, column, offset)))
        found.sort(key=lambda item: (item[0], item[1], item[2].value))
        ordered: list[BaseCandidate] = []
        seen: set[str] = set()
        for _, _, candidate in found:
            if candidate.value not in seen:
                seen.add(candidate.value)
                ordered.append(candidate)
        self._base_candidates = ordered
        return ordered

    def _candidate_detail(self, literal: Node, value: str) -> str | None:
        parent = self.parent(literal)
        if not isinstance(parent, dict):
            return None
        kind = parent.get("type")
        if (
            kind == "LogicalExpression" and parent.get("right") is literal
            and parent.get("operator") in {"||", "??"}
        ):
            left = static_member_path(parent.get("left")) or ""
            if left.startswith(("process.env.", "import.meta.env.")):
                return "env_default"
        branch = literal
        while kind == "ConditionalExpression" and parent.get("test") is not branch:
            # `baseURL: dev ? "https://a" : "https://b"`: either branch may be the base.
            branch, parent = parent, self.parent(parent) or {}
            kind = parent.get("type")
        if branch is not literal:
            if (
                kind == "Property" and parent.get("value") is branch
                and property_key(parent) in {"baseURL", "baseUrl"}
            ):
                return "client_config"
            return self._url_literal(value)
        if kind == "Property" and parent.get("value") is literal:
            key = property_key(parent) or ""
            if key in {"baseURL", "baseUrl"}:
                return "client_config"
            if self._in_environment_object(parent):
                return "env_default"
            return "named_binding" if is_base_name(key) else self._url_literal(value)
        if kind == "AssignmentExpression" and parent.get("right") is literal:
            target = static_member_path(parent.get("left")) or ""
            if target.endswith((".defaults.baseURL", ".defaults.baseUrl")):
                return "client_config"
            segments = target.split(".")
            if len(segments) > 1 and segments[-2] in _ENV_OBJECT_NAMES:
                return "env_default"
            return "named_binding" if is_base_name(segments[-1]) else self._url_literal(value)
        if kind == "VariableDeclarator" and parent.get("init") is literal:
            identifier = parent.get("id")
            name = str(identifier.get("name") or "") if isinstance(identifier, dict) else ""
            return "named_binding" if is_base_name(name) else self._url_literal(value)
        return self._url_literal(value)

    def _in_environment_object(self, prop: Node) -> bool:
        holder = self.parent(prop)
        owner = self.parent(holder) if isinstance(holder, dict) else None
        if not isinstance(owner, dict):
            return False
        target = ""
        if owner.get("type") == "AssignmentExpression" and owner.get("right") is holder:
            target = static_member_path(owner.get("left")) or ""
        elif owner.get("type") == "VariableDeclarator" and owner.get("init") is holder:
            identifier = owner.get("id")
            target = str(identifier.get("name") or "") if isinstance(identifier, dict) else ""
        return target.split(".")[-1] in _ENV_OBJECT_NAMES

    def _url_literal(self, value: str) -> str | None:
        return "url_literal" if self.url_literal_filter(value) else None


def _span_length(node: Node) -> int:
    bounds = node_range(node)
    return bounds[1] - bounds[0] if bounds else 0


def _returns_identifier(node: Any, name: str) -> bool:
    """`name`, `() => name` or `function () { return name; }`."""
    node = unwrap(node)
    if not isinstance(node, dict):
        return False
    if node.get("type") == "Identifier":
        return node.get("name") == name
    if node.get("type") not in _FUNCTIONS or node.get("params"):
        return False
    body = node.get("body")
    if isinstance(body, dict) and body.get("type") == "BlockStatement":
        statements = body.get("body") or []
        if len(statements) != 1 or not isinstance(statements[0], dict):
            return False
        if statements[0].get("type") != "ReturnStatement":
            return False
        body = statements[0].get("argument")
    body = unwrap(body)
    return isinstance(body, dict) and body.get("type") == "Identifier" and body.get("name") == name


# ------------------------------------------------------------------------ request sites


_HTTP_VERBS = frozenset({"get", "post", "put", "patch", "delete", "head", "options"})
_CONFIDENCE_RANK: Mapping[str, int] = {"low": 0, "medium": 1, "high": 2}
_OPTION_KEYS = ("credentials", "mode", "cache", "redirect")
_LITERAL_ROOTS = frozenset({"Literal", "TemplateLiteral", "ObjectExpression", "ArrayExpression"})


@dataclass(frozen=True)
class InterpreterFacts:
    """What the endpoint detector proved for the request (its `request_contract` inputs)."""

    url: str
    method: str
    headers: Mapping[str, str]
    base_headers: Mapping[str, str]
    query: Mapping[str, Any]
    config_node: Any
    body_node: Any
    unknown_method: str
    extract_headers: bool
    extract_parameters: bool
    # The static defaults objects of the ky, ofetch or axios instance the call goes through,
    # oldest first (`rules.request_sites.RequestSite.client_defaults`).
    client_defaults: tuple[Any, ...] = ()
    axios_base: AxiosBase | None = None


@dataclass
class _Shape:
    """Where a request call spells its URL, method, config and body."""

    url: Any = None
    method: Any = None
    method_literal: str | None = None
    config: Any = None
    body: Any = None
    body_from_config: str | None = None
    receiver: str = ""
    xhr_headers: list[tuple[Any, Any]] = field(default_factory=list)
    xhr_send: bool = False


def _call_shape(scope: RequestReconstructor, kind: str, name: str, call: Node | None, arguments: list[Any]) -> _Shape:
    shape = _Shape()
    lowered = name.lower()
    callee = unwrap(call.get("callee")) if isinstance(call, dict) else None
    if isinstance(callee, dict) and callee.get("type") == "MemberExpression":
        shape.receiver = static_member_path(callee.get("object")) or ""
    if kind == "xhr":
        shape.method = arguments[0] if arguments else None
        shape.url = arguments[1] if len(arguments) > 1 else None
        if isinstance(call, dict):
            shape.xhr_headers, shape.body, shape.xhr_send = scope.xhr_followups(call)
        return shape
    shape.url = arguments[0] if arguments else None
    if kind in CLIENT_KINDS:
        # `$fetch(url, options)`, `useFetch(url, options)`, `ky(url, options)`, `ky.post(url, options)`.
        shape.config = arguments[1] if len(arguments) > 1 else None
        if kind == "ofetch":
            shape.url = _returned_value(shape.url)
            shape.body_from_config = "body"
        else:
            # ky's `json` wins over `body` (`RequestSite._body_node`).
            shape.body_from_config = "json"
            if isinstance(callee, dict) and callee.get("type") == "MemberExpression":
                verb = _KY_VERBS.get(callee_name(callee))
                if verb is not None:
                    shape.method_literal = verb
    elif kind == "fetch":
        shape.config = arguments[1] if len(arguments) > 1 else None
        shape.body_from_config = "body"
    elif lowered in {"get", "head", "options"}:
        shape.config = arguments[1] if len(arguments) > 1 else None
        shape.method_literal = lowered.upper()
    elif lowered == "delete":
        shape.config = arguments[1] if len(arguments) > 1 else None
        shape.body_from_config = "data"
        shape.method_literal = "DELETE"
    elif lowered in {"post", "put", "patch"}:
        shape.body = arguments[1] if len(arguments) > 1 else None
        shape.config = arguments[2] if len(arguments) > 2 else None
        shape.method_literal = lowered.upper()
    else:
        first = unwrap(arguments[0]) if arguments else None
        if isinstance(first, dict) and first.get("type") == "ObjectExpression":
            shape.config = first
            shape.url = None
        else:
            shape.config = arguments[1] if len(arguments) > 1 else None
        shape.body_from_config = "data"
    first_url = unwrap(shape.url)
    if (
        isinstance(first_url, dict) and first_url.get("type") == "NewExpression"
        and _global_path(first_url.get("callee")) in {"Request", "URL"}
    ):
        nested = first_url.get("arguments") or []
        shape.url = nested[0] if nested else None
    return shape


def _returned_value(node: Any) -> Any:
    """The value a function literal returns (`() => url`, `function () { return url }`).

    Nuxt's `useFetch` takes its URL as a function. Any other node is returned as it is.
    """
    root = unwrap(node)
    if not isinstance(root, dict) or root.get("type") not in {"ArrowFunctionExpression", "FunctionExpression"}:
        return node
    body = root.get("body")
    if not isinstance(body, dict):
        return node
    if body.get("type") != "BlockStatement":
        return body
    statements = body.get("body")
    if (
        isinstance(statements, list) and len(statements) == 1 and isinstance(statements[0], dict)
        and statements[0].get("type") == "ReturnStatement" and statements[0].get("argument") is not None
    ):
        return statements[0].get("argument")
    return node


@dataclass
class _Part:
    kind: str
    # The text of a literal; for a placeholder the text it stands for, when that is known.
    text: str = ""
    token: str = ""
    expr: str = ""
    node: Any = None
    name: str = ""
    # The unresolved value itself, when the part is not an expression of the call.
    unknown: Unknown | None = None


def _merged_literals(parts: Sequence[_Part]) -> list[_Part]:
    """The parts with neighbouring literals joined and empty ones dropped."""
    merged: list[_Part] = []
    for part in parts:
        if part.kind == "literal" and merged and merged[-1].kind == "literal":
            merged[-1] = _Part("literal", text=merged[-1].text + part.text)
        elif part.kind != "literal" or part.text:
            merged.append(part)
    return merged


class RequestSite:
    """The reconstruction of one request site, before its finding's confidence is known."""

    def __init__(
        self,
        scope: RequestReconstructor,
        *,
        kind: str,
        name: str,
        line: int,
        column: int,
        arguments: Sequence[Any],
        facts: InterpreterFacts,
    ) -> None:
        self.scope = scope
        self.facts = facts
        self.placeholders = Placeholders()
        scope.begin_request()
        self.call = scope.call_node(line, column, name)
        call_arguments = list(self.call.get("arguments") or []) if isinstance(self.call, dict) else list(arguments)
        self.kind = kind
        # Assumptions the reconstruction itself makes (`analysis_assumptions`).
        self.assumptions: set[str] = set()
        self.url_confidence = "low"
        # Whether text of the URL was read through a name (`_with_known_values`).
        self.url_reads_names = False
        # The literal pieces of the URL expression itself.
        self.url_literal_text = ""
        self.shape = self._guard(
            lambda: _call_shape(scope, kind, name, self.call, call_arguments), _Shape,
        )
        self.config_value: Value = self._guard(
            lambda: self._evaluate(self.shape.config)[0] if self.shape.config is not None else UNDEFINED,
            lambda: Unknown(expr="", name="", reason=BUDGET_EXHAUSTED_REASON),
        )
        # The instance defaults' values, oldest first: objects the inventory proved static.
        self.default_values: tuple[Value, ...] = self._guard(
            lambda: tuple(self._evaluate(node)[0] for node in facts.client_defaults),
            lambda: (),
        ) if kind in CLIENT_KINDS or kind == "axios" else ()
        # `QUERY_MERGE_SET` for a client whose query option replaces the URL's own pairs.
        self.query_merge: str | None = None
        self.url = self._guard(self._build_url, self._fallback_url)
        self.method = self._guard(
            self._build_method, lambda: {"value": facts.method, "source": "unresolved"},
        )
        self.headers, self.headers_truncated, self.headers_confidence = self._guard(
            self._build_headers, lambda: ([], False, "low"), values="header",
        )
        self.query, self.query_truncated = self._guard(self._build_query, lambda: ([], False), values="query")
        self.body, self.body_confidence = self._guard(self._build_body, self._fallback_body, values="body")
        self.options = self._guard(self._build_options, lambda: dict.fromkeys(_OPTION_KEYS))

    # ------------------------------------------------------------------ helpers

    def _guard(self, build: Callable[[], Any], fallback: Callable[[], Any], *, values: str | None = None) -> Any:
        """Run one component; an exhausted request allowance leaves its bounded fallback.

        ``values`` names the request part (`header`, `query`, `body`) the component writes, whose
        placeholders of global values record how they are written (`Placeholders.recording`).
        """
        mark = self.placeholders.checkpoint()
        self.placeholders.recording = values
        try:
            return build()
        except BudgetExhausted:
            self.scope.budget_exhausted = True
            # Tokens of the discarded partial output name nothing in the result.
            self.placeholders.restore(mark)
            return fallback()
        except ValueError as error:
            # One unreadable value costs its component, never the other findings of the file.
            self.scope.component_failure = type(error).__name__
            self.placeholders.restore(mark)
            return fallback()
        finally:
            self.placeholders.recording = None

    def _evaluate(
        self, node: Any, parameters: Mapping[tuple[int, int], Node | None] | None = None,
    ) -> tuple[Value, Trace, bool]:
        evaluator = Evaluator(
            self.scope, self.placeholders, request_call=self.call, parameters=parameters,
        )
        trace = Trace()
        value = evaluator.evaluate(node, trace)
        return value, trace, evaluator.truncated

    def _config_entry(self, key: str) -> Entry | None:
        value = self.config_value
        return value.get(key) if isinstance(value, ObjectValue) else None

    def _default_entry(self, key: str) -> Entry | None:
        """The option `key` of the instance defaults: the last layer that spells it, as `default`.

        ofetch merges its defaults one level deep and ky replaces a scalar option: either way the
        last layer that names the option holds it.
        """
        for value in reversed(self.default_values):
            entry = value.get(key) if isinstance(value, ObjectValue) else None
            if entry is not None:
                return replace(entry, source="default")
        return None

    def _client_entry(self, key: str) -> Entry | None:
        """The option `key` the client sends: the call's own, else the instance defaults'."""
        entry = self._config_entry(key)
        return entry if entry is not None else self._default_entry(key)

    def _config_opaque(self) -> bool:
        """Whether the config may hold members the analysis cannot see."""
        value = self.config_value
        if isinstance(value, ObjectValue):
            return any(isinstance(entry.key, Unknown) for entry in value.entries)
        return not (value is UNDEFINED or value is None)

    def _axios_omits(self, value: Value, part: str) -> bool:
        """Whether axios leaves out a header (``part`` `header`) or param (`query`) of this value."""
        return self.kind == "axios" and empty_value_label(value) in AXIOS_OMITTED_VALUES[part]

    def _mark_omittable(self, record: dict[str, Any], value: Value, part: str) -> None:
        """List, on an axios entry whose whole value is unknown, the values that leave it out.

        Only a value used as it is: `String(x)`, a template literal or an encoding sends the text.
        """
        if self.kind == "axios" and isinstance(value, Unknown):
            record["omitted_if"] = list(AXIOS_OMITTED_VALUES[part])

    def _render(self, value: Value) -> str:
        if isinstance(value, Text):
            return render_text(value, self.placeholders)
        return to_js_string(value, self.placeholders)

    def _expr(self, node: Any) -> str | None:
        root = unwrap(node)
        if not isinstance(root, dict) or root.get("type") in _LITERAL_ROOTS:
            return None
        text = self.scope.expr_text(root)
        return text or None

    # ---------------------------------------------------------------------- URL

    def _template_parts(self, node: Any, out: list[_Part], depth: int = 0) -> None:
        self.scope.spend()
        node = unwrap(node)
        if not isinstance(node, dict) or depth > _MAX_EVAL_DEPTH:
            out.append(self._placeholder_part(node))
            return
        kind = node.get("type")
        literal = static_string(node)
        if literal is not None:
            if literal:
                out.append(_Part("literal", text=literal))
            return
        number = node.get("value") if kind == "Literal" else None
        if isinstance(number, (int, float)) and not isinstance(number, bool):
            out.append(_Part("literal", text=js_number_text(number)))
            return
        if kind == "TemplateLiteral":
            quasis = node.get("quasis") or []
            expressions = node.get("expressions") or []
            for index, quasi in enumerate(quasis):
                cooked = (quasi.get("value") or {}).get("cooked") if isinstance(quasi, dict) else None
                if isinstance(cooked, str) and cooked:
                    out.append(_Part("literal", text=cooked))
                if index < len(expressions):
                    self._template_parts(expressions[index], out, depth + 1)
            return
        if kind == "BinaryExpression" and node.get("operator") == "+":
            if not self._joins_text(node):
                # A sum is one value: its operands are not neighbours in the URL.
                value = self._evaluate(node)[0]
                out.append(
                    _Part("literal", text=self._render(value)) if value_is_known(value)
                    else self._placeholder_part(node)
                )
                return
            self._template_parts(node.get("left"), out, depth + 1)
            self._template_parts(node.get("right"), out, depth + 1)
            return
        callee = unwrap(node.get("callee")) if kind == "CallExpression" else None
        if (
            isinstance(callee, dict) and callee.get("type") == "MemberExpression"
            and callee_name(callee) == "concat"
            and not any(
                isinstance(argument, dict) and argument.get("type") == "SpreadElement"
                for argument in node.get("arguments") or []
            )
        ):
            receiver = unwrap(callee.get("object"))
            # `[...].concat(...)` builds an array, not a string.
            if isinstance(receiver, dict) and receiver.get("type") != "ArrayExpression":
                self._template_parts(receiver, out, depth + 1)
                for argument in node.get("arguments") or []:
                    self._template_parts(argument, out, depth + 1)
                return
        out.append(self._placeholder_part(node))

    def _joins_text(self, node: Node) -> bool:
        """Whether a `+` joins text rather than adding numbers."""
        for side in ("left", "right"):
            operand = unwrap(node.get(side))
            if isinstance(operand, dict) and (
                operand.get("type") == "TemplateLiteral" or static_string(operand) is not None
            ):
                return True
        return isinstance(self._evaluate(node)[0], Text)

    def _known_pieces(self, node: Any) -> tuple[str | Unknown, ...] | None:
        """The text an expression's value holds, with the unresolved values inside it.

        None when no text of it is known, or when it reads the page's location: the location lane
        composes that.
        """
        value = self._evaluate(node)[0]
        if not (isinstance(value, Text) or value_is_known(value)):
            return None
        pieces = text_parts(value)
        if any(isinstance(piece, Unknown) and piece.reason == "page_location" for piece in pieces):
            return None
        return None if pieces and not any(isinstance(piece, str) for piece in pieces) else pieces

    def _with_known_values(self, parts: Sequence[_Part]) -> list[_Part]:
        """The parts with the text the analysis knows in place of the names that hold it.

        A name whose value is partly known (`const base = "/api/" + version`) gives its text and
        the unresolved values inside it.
        """
        written: list[_Part] = []
        for part in parts:
            if part.kind == "placeholder" and part.text:
                written.append(_Part("literal", text=part.text))
                self.url_reads_names = True
                continue
            pieces = self._known_pieces(part.node) if part.kind == "placeholder" and part.node is not None else None
            if pieces is None:
                written.append(part)
                continue
            self.url_reads_names = True
            written.extend(
                _Part("literal", text=piece) if isinstance(piece, str)
                else _Part(
                    "placeholder", token=self.placeholders.token(piece, register=False),
                    expr=piece.expr, name=piece.name, unknown=piece,
                )
                for piece in pieces
            )
        return _merged_literals(written)

    def _placeholder_part(self, node: Any) -> _Part:
        path = static_member_path(node) if isinstance(node, dict) else None
        if path is not None:
            piece = location_piece(path)
            if piece is not None:
                return _Part("location", text=piece, token="{{location." + piece + "}}", node=node)
            return _Part("placeholder", token="{{" + path + "}}", expr=path, node=node, name=path)
        unknown = Unknown(
            expr=self.scope.expr_text(node), name="", reason="dynamic_expression", key=node_range(node),
        )
        return _Part(
            "placeholder", token=self.placeholders.token(unknown, register=False),
            expr=unknown.expr, node=node,
        )

    def _fallback_url(self) -> dict[str, Any]:
        """The detector's own URL text when the call's URL expression is not available."""
        text = from_legacy_text(self.facts.url)
        parts = self._legacy_parts(text)
        first = text.parts[0] if text.parts else ""
        if text.known is not None and _ABSOLUTE_URL.match(text.known):
            self.url_confidence = "high"
            return self._url_dict(parts, "resolved", [_absolute(text.known, "static_binding", "high")], 1)
        if isinstance(first, str) and first and not _ABSOLUTE_URL.match(first):
            self.url_confidence = "high" if text.known is not None else "medium"
            return self._url_dict(parts, "page_relative", [], 0)
        return self._url_dict(parts, "unresolved", [], 0)

    def _opaque_partial_url(self, parts: list[_Part], final: Text) -> bool:
        """Whether the URL is one value analysis cannot open of which the detector proved text.

        ``fetch(u)`` for ``const u = new URL("/api/search", base); u.searchParams.set("q", t)``
        templates to ``{{u}}`` while the detector proved ``/api/search?q=${...}``; its own text
        then names more of the request than the single placeholder. A value that is opened
        (``const u = base + "/x"``) keeps the names of its unknown parts, which that text lacks.
        """
        if len(parts) != 1 or parts[0].kind != "placeholder" or final.known is not None:
            return False
        first = final.parts[0] if final.parts else ""
        if isinstance(first, str) and first:
            return False
        if isinstance(first, Unknown) and first.reason == "page_location":
            return False
        detector = self.facts.url
        if not detector or "${" not in detector or string_ops.has_location_token(detector):
            # A fully known text is the interpreter's own; a location token stays the lane's.
            return False
        opened, proven = (
            sum(len(part) for part in text.parts if isinstance(part, str))
            for text in (final, from_legacy_text(detector))
        )
        return proven > opened

    def _legacy_parts(self, text: Text) -> list[_Part]:
        """Template parts of a text in the ``extracted_value`` notation; each hole is registered."""
        return [
            _Part("literal", text=part) if isinstance(part, str)
            else _Part("placeholder", token=self.placeholders.token(part), expr=part.expr, unknown=part)
            for part in text.parts
        ]

    def _url_dict(
        self, parts: list[_Part], resolution: str, absolute: list[dict[str, Any]], total: int,
    ) -> dict[str, Any]:
        template = "".join(part.text if part.kind == "literal" else part.token for part in parts)
        public_parts: list[dict[str, Any]] = []
        for part in parts[:MAX_URL_PARTS]:
            if part.kind == "literal":
                public_parts.append({"kind": "literal", "text": part.text})
            elif part.kind == "location":
                public_parts.append({"kind": "location", "part": part.text})
            else:
                public_parts.append({"kind": "placeholder", "token": part.token, "expr": part.expr})
        return {
            "template": template,
            "parts": public_parts,
            "resolution": resolution,
            "variants": [],
            "variants_truncated": False,
            "absolute": absolute[:MAX_ABSOLUTE_URLS],
            "absolute_total": total,
        }

    def _build_url(self) -> dict[str, Any]:
        parts: list[_Part] = []
        node = self.shape.url
        if node is None:
            entry = self._config_entry("url")
            node = entry.node if entry is not None else None
        if node is not None:
            self._template_parts(node, parts)
        if not parts:
            return self._fallback_url()
        parts = _merged_literals(parts)
        self.url_literal_text = "".join(part.text for part in parts if part.kind == "literal")
        interpreter = self.facts.url if self.facts.url and "${" not in self.facts.url else None
        client_joined = False
        client_parts = (
            self._client_url_parts(parts) if self.kind in CLIENT_KINDS else self._axios_url_parts(parts)
        )
        if client_parts is not None:
            # The client joined its own base option with the call's target.
            parts, client_joined = client_parts, True
            if self.kind == "axios" and self.facts.axios_base is not None and self.facts.axios_base.unresolved:
                # The detector's text leaves out a base URL it does not know.
                interpreter = None
        elif (
            self.kind not in CLIENT_KINDS
            and interpreter is not None and _ABSOLUTE_URL.match(interpreter)
            and parts[0].kind == "literal" and parts[0].text.startswith("/")
        ):
            # The detector joined an HTTP client's configured base URL with the call's path.
            parts.insert(0, self._base_placeholder())
            client_joined = True
        if interpreter is not None:
            final: Text = _text(interpreter)
        elif client_parts is not None:
            final = self._parts_text(parts)
        else:
            value = self._evaluate(node)[0]
            final = value if isinstance(value, Text) else Text(text_parts(value))
        all_literal = not self.url_reads_names and all(part.kind == "literal" for part in parts)
        known = final.known is not None
        first = final.parts[0] if final.parts else ""
        if self._opaque_partial_url(parts, final):
            # The detector's text replaces the single placeholder and is classified like any URL.
            final = from_legacy_text(self.facts.url)
            parts = self._legacy_parts(final)
            all_literal, known = False, False
            first = final.parts[0] if final.parts else ""
        absolute: list[dict[str, Any]] = []
        if final.known:
            if not _ABSOLUTE_URL.match(final.known):
                parts = [_Part("literal", text=final.known)]
        elif not (isinstance(first, str) and _ABSOLUTE_URL.match(first)):
            # The names of known values stay only beside an absolute URL, which holds the values.
            parts = self._with_known_values(parts)
        if not known:
            self._register_unresolved_parts(parts)
        if isinstance(first, str) and first:
            if _ABSOLUTE_URL.match(first):
                resolution = "exact" if all_literal and known else "resolved"
                basis = (
                    "literal" if resolution == "exact"
                    else "client_config" if client_joined else "static_binding"
                )
                self.url_confidence = "high" if known else "medium"
                absolute.append(_absolute(self._render(final), basis, self.url_confidence))
                return self._url_dict(parts, resolution, absolute, len(absolute))
            if _URL_SCHEME.match(first) and not first.startswith("//"):
                # A scheme whose host the analysis could not resolve.
                return self._url_dict(parts, "unresolved", [], 0)
            self.url_confidence = "high" if known else "medium"
            return self._url_dict(parts, "page_relative", [], 0)
        if isinstance(first, Unknown):
            if first.reason == "page_location" or parts[0].kind == "location":
                self._render(final)
                self.url_confidence = "medium"
                return self._url_dict(parts, "location", [], 0)
            following = final.parts[1] if len(final.parts) > 1 else None
            candidates = (
                self.scope.base_candidates()[:MAX_PLACEHOLDER_CANDIDATES]
                if isinstance(following, str) and following.startswith("/") else []
            )
            if candidates:
                rest = render_text(Text(final.parts[1:]), self.placeholders)
                token = parts[0].token if parts[0].kind == "placeholder" else self.placeholders.token(first)
                self.placeholders.add_candidates(token, [candidate.value for candidate in candidates])
                for candidate in candidates:
                    base = candidate.value[:-1] if candidate.value.endswith("/") else candidate.value
                    item = _absolute(base + rest, "base_candidate", "low")
                    item["basis_detail"] = candidate.detail
                    item["basis_location"] = {"line": candidate.line, "column": candidate.column}
                    absolute.append(item)
                return self._url_dict(parts, "candidate", absolute, len(absolute))
        return self._url_dict(parts, "unresolved", [], 0)

    def _base_placeholder(self, known: str = "") -> _Part:
        """The base URL of the client the call goes through, by its name in axios.

        ``known`` is its text as the client joins it, when the analysis knows it.
        """
        path = (self.shape.receiver or "client") + ".defaults.baseURL"
        return _Part("placeholder", text=known, token="{{" + path + "}}", expr=path, name=path)

    def _axios_url_parts(self, parts: list[_Part]) -> list[_Part] | None:
        """The URL template joined with the axios base URL (`AxiosBase`), as axios joins it.

        A base known to be absolute that the client holds is written as the client's
        `defaults.baseURL`, whose value the absolute URL shows. Any other base is written as its
        own expression, and as `defaults.baseURL` when no single expression gives it. None when no
        base applies or axios may not join this target.
        """
        base = self.facts.axios_base if self.kind == "axios" else None
        if base is None or not (base.text or base.unresolved):
            return None
        # What the target starts with decides whether axios joins it.
        parts = self._with_known_values(parts)
        if not parts or parts[0].kind != "literal" or not axios_joins_base(parts[0].text):
            return None
        absolute = "" if base.unresolved or not _ABSOLUTE_URL.match(base.text) else base.text.rstrip("/")
        head: list[_Part] = []
        if base.unresolved or base.origin == "call" or not _ABSOLUTE_URL.match(base.text):
            if base.node is not None:
                self._template_parts(base.node, head)
                if absolute and len(head) == 1 and head[0].kind == "placeholder":
                    # The name stays beside the absolute URL, which holds its value.
                    head = [replace(head[0], text=absolute)]
                else:
                    head = self._with_known_values(head)
            elif not base.unresolved:
                head.append(_Part("literal", text=base.text))
        if not head:
            head.append(self._base_placeholder(absolute))
            if base.unresolved:
                self.placeholders.token(Unknown(
                    expr=head[0].expr, name=head[0].name, reason="unresolved_binding",
                ))
        if head[-1].kind == "literal":
            head[-1] = replace(head[-1], text=head[-1].text.rstrip("/"))
        return _merged_literals(
            (*head, _Part("literal", text="/" + parts[0].text.lstrip("/")), *parts[1:]),
        )

    def _client_url_parts(self, parts: list[_Part]) -> list[_Part] | None:
        """The URL template joined with the client's base option, as the client joins it.

        ofetch joins `baseURL` with ufo's `withBase`, ky its `prefixUrl`, `prefix` and `baseUrl`
        (`rules.client_urls`). An unresolved part of the base or the target stays its placeholder
        in place. None when the call sets no base, or when the client does not join the pair
        uniformly (the inventory then publishes no assumed request).
        """
        keys = ("baseURL",) if self.kind == "ofetch" else ("prefixUrl", "prefix", "baseUrl")
        entries = [self._client_entry(key) for key in keys]
        if all(entry is None or entry.value is UNDEFINED or entry.value is None for entry in entries):
            return None
        pool: list[_Part] = []

        def encode(items: list[_Part]) -> str:
            pieces: list[str] = []
            for part in items:
                if part.kind == "literal":
                    pieces.append(part.text)
                else:
                    pieces.append(DYNAMIC_TEXT + _SLOT_OPEN + str(len(pool)) + _SLOT_CLOSE)
                    pool.append(part)
            return "".join(pieces)

        texts: list[str | None] = []
        exact = True
        named: _Part | None = None
        for entry in entries:
            if entry is None or entry.value is UNDEFINED or entry.value is None:
                texts.append(None)
                continue
            if entry.node is None:
                return None
            base_parts: list[_Part] = []
            self._template_parts(entry.node, base_parts)
            known_parts = self._with_known_values(base_parts)
            exact = exact and all(part.kind == "literal" for part in known_parts)
            if (
                len(base_parts) == 1 and base_parts[0].kind == "placeholder"
                and len(known_parts) == 1 and _ABSOLUTE_URL.match(known_parts[0].text)
            ):
                named = replace(base_parts[0], text=known_parts[0].text.rstrip("/"))
            texts.append(encode(known_parts))
        # The client joins the values, so the names that hold them are read first.
        path = encode(self._with_known_values(parts))
        joined = (
            ufo_with_base(path, texts[0] or "") if self.kind == "ofetch"
            else ky_join_text(path, texts[0], texts[1], texts[2], exact=exact)
        )
        if joined is None:
            return None
        result: list[_Part] = []
        text = joined[0]
        position = 0
        for match in _CLIENT_SLOT.finditer(text):
            if match.start() > position:
                result.append(_Part("literal", text=text[position:match.start()]))
            result.append(pool[int(match.group(1))])
            position = match.end()
        if position < len(text):
            result.append(_Part("literal", text=text[position:]))
        merged = _merged_literals(result)
        if named is not None and merged and merged[0].text.startswith(named.text + "/"):
            # The base keeps its name beside the absolute URL, which holds its value.
            merged = [named, _Part("literal", text=merged[0].text[len(named.text):]), *merged[1:]]
        return merged or None

    def _parts_text(self, parts: list[_Part]) -> Text:
        """The string value of URL template parts, each placeholder evaluated where it stands."""
        pieces: list[str | Unknown] = []
        for part in parts:
            if part.text:
                pieces.append(part.text)
            elif part.unknown is not None:
                pieces.append(part.unknown)
            elif part.node is not None:
                pieces.extend(text_parts(self._evaluate(part.node)[0]))
            else:
                pieces.append(Unknown(expr=part.expr, name=part.name, reason="unresolved_binding"))
        return _join_texts(pieces)

    def _register_unresolved_parts(self, parts: list[_Part]) -> None:
        """Every placeholder of an unresolved template names its unresolved value."""
        for part in parts:
            if part.kind != "placeholder" or part.text:
                continue
            if part.unknown is not None or part.node is None:
                self.placeholders.token(
                    part.unknown or Unknown(expr=part.expr, name=part.name, reason="unresolved_binding"),
                )
                continue
            value = self._evaluate(part.node)[0]
            if value_is_known(value):
                continue
            leaf = first_unknown(value)
            reason = leaf.reason if leaf is not None else "unresolved_binding"
            hint = leaf.hint if leaf is not None else None
            if leaf is not None and hint is None and leaf.expr and leaf.expr != part.expr:
                hint = f"reads {leaf.expr}"
            self.placeholders.token(Unknown(
                expr=part.expr, name=part.name, reason=reason, key=node_range(part.node), hint=hint,
            ))

    # ------------------------------------------------------------------- method

    def _build_method(self) -> dict[str, Any]:
        value = self.facts.method
        if value == self.facts.unknown_method:
            return {"value": value, "source": "unresolved"}
        if self.shape.method_literal is not None:
            return {"value": value, "source": "literal"}
        node: Any = self.shape.method
        if node is None:
            entry = self._config_entry("method")
            if entry is None:
                return {"value": value, "source": "unresolved" if self._config_opaque() else "default"}
            node = entry.node
        if node is None:
            return {"value": value, "source": "binding"}
        evaluated, trace, _ = self._evaluate(node)
        source = value_source(evaluated, trace)
        if isinstance(evaluated, Unknown):
            source = "caller_argument" if evaluated.reason.startswith("parameter_of:") else "binding"
        result: dict[str, Any] = {"value": value, "source": source}
        expr = self._expr(node)
        if expr is not None and source != "literal":
            result["expr"] = expr
        return result

    # ------------------------------------------------------------------ headers

    def _source_headers(self) -> tuple[list[Entry], bool]:
        """Header entries the code spells at the call site, and whether some are unknowable."""
        entries: list[Entry] = []
        opaque = False
        if self.kind == "xhr":
            for name_node, value_node in self.shape.xhr_headers:
                name_value, _, _ = self._evaluate(name_node)
                value, trace, _ = self._evaluate(value_node)
                key: str | Unknown = (
                    name_value.known if isinstance(name_value, Text) and name_value.known is not None
                    else name_value if isinstance(name_value, Unknown)
                    else Unknown(expr=self.scope.expr_text(name_node), name="", reason="dynamic_expression", key=node_range(name_node))
                )
                entries.append(Entry(key, value, value_node if isinstance(value_node, dict) else None, value_source(value, trace)))
            return entries, False
        entry = self._config_entry("headers")
        if entry is None:
            return entries, self._config_opaque()
        if isinstance(entry.value, ObjectValue):
            for item in entry.value.entries:
                if item.spread:
                    opaque = True
                    if isinstance(item.key, Unknown):
                        self.placeholders.token(item.key)
                    continue
                entries.append(item)
            return entries, opaque
        if isinstance(entry.value, Unknown):
            self.placeholders.token(entry.value)
        return entries, True

    def _default_headers_opaque(self) -> bool:
        """Whether the instance defaults may set headers the analysis cannot name.

        ofetch reads the `headers` of the last layer that sets them, ky and axios merge every
        layer's: a value there that is not a known object, or one with a spread or computed
        member, hides headers (and, for ky, headers it deletes).
        """
        layers = [
            entry for entry in (
                value.get("headers") if isinstance(value, ObjectValue) else None for value in self.default_values
            )
            if entry is not None
        ]
        if self.kind == "ofetch":
            layers = layers[-1:]
        for entry in layers:
            if entry.value is UNDEFINED or entry.value is None:
                continue
            if not isinstance(entry.value, ObjectValue) or any(
                item.spread or not isinstance(item.key, str) for item in entry.value.entries
            ):
                return True
        return False

    def _axios_header_entries(self, call_entries: list[Entry]) -> tuple[list[Entry], bool]:
        """The headers axios sends for the instance's config and the call's, and whether some are hidden.

        `headers.common`, then the group of the request's method, then the headers outside a
        group; inside each, the call's entry replaces the instance's. A group whose members are
        not known hides headers.
        """
        entry = self._default_entry("headers")
        layers = [
            [replace(item, source="default") for item in entry.value.entries if not item.spread]
            if entry is not None and isinstance(entry.value, ObjectValue) else [],
            call_entries,
        ]
        hidden = False
        ranked: dict[str, list[Entry]] = {"common": [], self.facts.method.lower(): [], "": []}
        for layer, origin in zip(layers, ("default", None), strict=True):
            for item in layer:
                if item.key not in AXIOS_HEADER_GROUPS:
                    ranked[""].append(item)
                elif item.key in ranked:
                    if isinstance(item.value, ObjectValue):
                        for member in item.value.entries:
                            if member.spread:
                                hidden = True
                            else:
                                ranked[str(item.key)].append(
                                    member if origin is None else replace(member, source="default")
                                )
                    elif isinstance(item.value, Unknown):
                        hidden = True
        named: dict[str, Entry] = {}
        unnamed: list[Entry] = []
        for group in ranked.values():
            for item in group:
                if isinstance(item.key, str):
                    named[item.key.lower()] = item
                else:
                    unnamed.append(item)
        return [*named.values(), *unnamed], hidden

    def _build_headers(self) -> tuple[list[dict[str, Any]], bool, str]:
        if not self.facts.extract_headers:
            return [], False, "high"
        source_entries, opaque = self._source_headers()
        opaque = opaque or self._default_headers_opaque()
        if self.kind == "axios":
            source_entries, hidden = self._axios_header_entries(source_entries)
            opaque = opaque or hidden
        by_name: dict[str, Entry] = {}
        for item in source_entries:
            if isinstance(item.key, str):
                by_name[item.key.lower()] = item
        base = {str(name).lower(): value for name, value in self.facts.base_headers.items()}
        headers: list[dict[str, Any]] = []
        covered: set[str] = set()
        partial = opaque
        omitted = False
        for name, text in self.facts.headers.items():
            lowered = str(name).lower()
            covered.add(lowered)
            entry = by_name.get(lowered)
            if entry is not None and self.kind == "ky" and entry.value is UNDEFINED:
                # ky deletes the call's `undefined` header; one ky then adds itself (the `json`
                # content type, a body shortcut's `accept`) is the client's own.
                entry = None
            interpreter_known = isinstance(text, str) and "${" not in text
            if entry is not None:
                if self._axios_omits(entry.value, "header"):
                    omitted = True
                    continue
                value: Value = entry.value
                source: ValueSource = entry.source
                if not value_is_known(value) and interpreter_known:
                    leaf = first_unknown(value)
                    value = _text(text)
                    source = (
                        source if source == "default" else "caller_argument" if leaf is not None and leaf.reason.startswith("parameter_of:")
                        else "binding"
                    )
                record: dict[str, Any] = {"name": str(name), "value": self._render(value), "source": source}
                expr = self._expr(entry.node)
                if expr is not None and source != "literal":
                    record["expr"] = expr
                self._mark_omittable(record, value, "header")
            elif lowered in base and base[lowered] == text:
                record = {"name": str(name), "value": self._render(from_legacy_text(str(text))), "source": "default"}
            else:
                legacy = from_legacy_text(str(text))
                record = {
                    "name": str(name), "value": self._render(legacy),
                    "source": "binding" if legacy.known is not None else "unresolved",
                }
            partial = partial or record["source"] == "unresolved" or "{{" in str(record["value"])
            headers.append(record)
        for item in source_entries:
            if isinstance(item.key, str) and item.key.lower() in covered:
                continue
            if self.kind == "ky" and item.value is UNDEFINED:
                # ky deletes a header whose value is `undefined`: it is not sent.
                continue
            if self._axios_omits(item.value, "header"):
                omitted = True
                continue
            name_text = item.key if isinstance(item.key, str) else self.placeholders.token(item.key)
            record = {"name": name_text, "value": self._render(item.value), "source": item.source}
            expr = self._expr(item.node)
            if expr is not None and item.source != "literal":
                record["expr"] = expr
            self._mark_omittable(record, item.value, "header")
            partial = partial or not isinstance(item.key, str) or not value_is_known(item.value)
            headers.append(record)
        if omitted:
            self.assumptions.add(AXIOS_HEADER_ASSUMPTION)
        truncated = len(headers) > MAX_NAMED_VALUES
        confidence = "low" if opaque and not headers else "medium" if partial else "high"
        return headers[:MAX_NAMED_VALUES], truncated, confidence

    # -------------------------------------------------------------------- query

    def _url_query_records(self) -> list[dict[str, Any]]:
        """One query entry per pair of the URL's own query, in URL order."""
        exact = self.url.get("resolution") == "exact"
        # A pair spelled inside one literal piece of the URL expression is a literal.
        literal_text = self.url_literal_text
        return [
            {
                "name": name, "value": value,
                "source": (
                    "unresolved" if "{{" in pair
                    else "literal" if exact or pair in literal_text else "binding"
                ),
            }
            for pair, name, value in url_query_pairs(_query_url_text(self.url))
        ]

    def _build_query(self) -> tuple[list[dict[str, Any]], bool]:
        if not self.facts.extract_parameters:
            return [], False
        if self.kind == "ofetch":
            return self._ofetch_query()
        if self.kind == "ky":
            return self._ky_query()
        query = self._url_query_records()
        names: set[str] = {str(record["name"]) for record in query}
        if query:
            # The URL's own text names what the detector's text of the same query leaves open.
            names |= {str(name) for name in self.facts.query if "${" in str(name)}
        # `fetch` has no `params` option: a `params` member of its init object is never sent.
        entry = self._config_entry("params") if self.kind != "fetch" else None
        cut = False
        if entry is not None and isinstance(entry.value, ObjectValue):
            default = self._axios_default_params()
            for item in self._params_members(entry.value):
                if item.spread:
                    if isinstance(item.key, Unknown):
                        self.placeholders.token(item.key)
                    continue
                if default and self._axios_omits(item.value, "query"):
                    # Left out; the interpreter's own entry of that name must not return it.
                    if isinstance(item.key, str):
                        names.add(item.key)
                    continue
                name = item.key if isinstance(item.key, str) else self.placeholders.token(item.key)
                names.add(name)
                records, cut = self._param_entries(name, item, default=default)
                query.extend(records)
                if cut:
                    # The list is cut inside this member: no later entry is in its place.
                    break
        elif entry is not None and isinstance(entry.value, Unknown):
            self.placeholders.token(entry.value)
        for name, value in self.facts.query.items() if not cut else ():
            if str(name) in names:
                continue
            legacy = from_legacy_text(value if isinstance(value, str) else str(value))
            query.append({
                "name": str(name), "value": self._render(legacy),
                "source": "binding" if legacy.known is not None else "unresolved",
            })
        return query[:MAX_NAMED_VALUES], cut or len(query) > MAX_NAMED_VALUES

    def _ofetch_query(self) -> tuple[list[dict[str, Any]], bool]:
        """ofetch's query: ufo `withQuery(url, {...params, ...query})`.

        The URL's own pairs come first, one slot per name. A member of the instance defaults'
        `params` and `query`, then of the call's `params` and `query`, takes the slot of its name
        in place (its entries carry `replaces` when the URL has the name) or a new slot at the
        end. An `undefined` member removes its name. Array-index names come first, as in any
        object. A `params` or `query` value that is not a known object, or a member whose key is
        not known, may replace any pair: the list is then incomplete.
        """
        self.query_merge = QUERY_MERGE_SET
        slots: dict[str, tuple[list[dict[str, Any]], list[Entry]]] = {}
        for record in self._url_query_records():
            slots.setdefault(str(record["name"]), ([], []))[0].append(record)
        incomplete = False
        sources = [
            self._default_entry("params"), self._default_entry("query"),
            self._config_entry("params"), self._config_entry("query"),
        ]
        for entry in sources:
            if entry is None or entry.value is UNDEFINED or entry.value is None:
                continue
            if not isinstance(entry.value, ObjectValue):
                if isinstance(entry.value, Unknown):
                    self.placeholders.token(entry.value)
                incomplete = True
                continue
            for item in self._params_members(entry.value):
                if item.spread or not isinstance(item.key, str):
                    if isinstance(item.key, Unknown):
                        self.placeholders.token(item.key)
                    incomplete = True
                    continue
                members = slots.setdefault(item.key, ([], []))[1]
                members[:] = [replace(item, source="default") if entry.source == "default" else item]
        query: list[dict[str, Any]] = []
        for name in _ordered_keys(list(slots)):
            url_records, members = slots[name]
            if not members:
                query.extend(url_records)
                continue
            member = members[0]
            if member.value is UNDEFINED:
                continue
            records = self._ofetch_entries(name, member, collides=bool(url_records))
            if url_records:
                for record in records:
                    record["replaces"] = True
            query.extend(records)
        return query[:MAX_NAMED_VALUES], incomplete or len(query) > MAX_NAMED_VALUES

    def _ofetch_entries(self, name: str, item: Entry, *, collides: bool) -> list[dict[str, Any]]:
        """The query entries ufo writes for one ofetch query member.

        A string, number or boolean is its text, an object its JSON, and an array of strings,
        numbers and booleans one entry per item. ufo's versions write other values differently:
        null, an empty string, an array for a name the URL already has (``collides``) and any
        other array are one placeholder entry (`PARAMS_SERIALIZATION_REASON`).
        """
        value = item.value
        expr = self._expr(item.node)

        def record(text: str) -> dict[str, Any]:
            entry: dict[str, Any] = {"name": name, "value": text, "source": item.source}
            if expr is not None and item.source != "literal":
                entry["expr"] = expr
            return entry

        if isinstance(value, (bool, int, float)):
            return [record(self._render(value))]
        if isinstance(value, Text):
            if value.known == "":
                return [self._unserialized(name, item)]
            return [record(self._render(value))]
        if isinstance(value, Unknown):
            entry = record(self._render(value))
            entry["params_serializer"] = PARAMS_SERIALIZER_OPAQUE
            return [entry]
        if (
            isinstance(value, ArrayValue) and value.items and not value.truncated and not collides
            and all(isinstance(element, (bool, int, float, Text)) for element in value.items)
        ):
            texts: list[str] = []
            for element in value.items:
                if isinstance(element, Text):
                    texts.append(self._render(element))
                else:
                    state = RenderState(self.placeholders)
                    texts.append(render_parts(json_parts(element, state) or ["null"], self.placeholders))
            return [record(text) for text in texts]
        if isinstance(value, ObjectValue):
            state = RenderState(self.placeholders)
            parts = json_parts(value, state)
            if parts is not None and not state.truncated and not value.truncated:
                return [record(render_parts(parts, self.placeholders))]
        return [self._unserialized(name, item)]

    def _ky_query(self) -> tuple[list[dict[str, Any]], bool]:
        """ky's query: the URL's own pairs, then `searchParams` as `new URLSearchParams(value)` writes it.

        ky takes query text (one leading `?` dropped), a list of name and value pairs, a
        `URLSearchParams`, or an object whose strings, numbers, booleans and null (`"null"`) are
        written as text. ky's versions write `undefined`, an array and an object member
        differently: one placeholder entry (`PARAMS_SERIALIZATION_REASON`). ky has no `params`.
        The `searchParams` of every instance defaults layer come first, in layer order: the
        inventory assumes only layers whose static names are distinct, which ky's versions write
        alike.
        """
        query = self._url_query_records()
        incomplete = False
        layers = [
            replace(entry, source="default")
            for entry in (
                value.get("searchParams") if isinstance(value, ObjectValue) else None
                for value in self.default_values
            )
            if entry is not None
        ]
        call_entry = self._config_entry("searchParams")
        for entry in [*layers, *([call_entry] if call_entry is not None else [])]:
            added, cut = self._ky_search_params(entry)
            query.extend(added)
            incomplete = incomplete or cut
        return query[:MAX_NAMED_VALUES], incomplete or len(query) > MAX_NAMED_VALUES

    def _ky_search_params(self, entry: Entry) -> tuple[list[dict[str, Any]], bool]:
        """The query entries of one ky `searchParams` value, and whether some may be missing."""
        query: list[dict[str, Any]] = []
        incomplete = False
        value = entry.value
        if value is UNDEFINED or value is None or value is False:
            pass
        elif isinstance(value, Text):
            source: ValueSource = entry.source
            text = self._render(value)
            for pair, name, item_value in url_query_pairs("?" + text.removeprefix("?")):
                opaque = "{{" in pair
                query.append({
                    "name": name if opaque else unquote_plus(name),
                    "value": item_value if opaque else unquote_plus(item_value),
                    "source": "unresolved" if opaque else source,
                })
        elif isinstance(value, ArrayValue):
            for element in value.items:
                pair_value = element.items if isinstance(element, ArrayValue) else ()
                if (
                    len(pair_value) != 2 or not isinstance(pair_value[0], Text)
                    or pair_value[0].known is None
                    or not isinstance(pair_value[1], (bool, int, float, Text, Unknown))
                    and pair_value[1] is not None
                ):
                    incomplete = True
                    continue
                query.append({
                    "name": pair_value[0].known,
                    "value": "null" if pair_value[1] is None else self._render(pair_value[1]),
                    "source": entry.source,
                })
            incomplete = incomplete or value.truncated
        elif isinstance(value, FieldList) and value.kind == "urlencoded":
            for field_name, field_value in value.fields:
                if not isinstance(field_name, str):
                    incomplete = True
                    continue
                query.append({"name": field_name, "value": self._render(field_value), "source": entry.source})
            incomplete = incomplete or value.truncated
        elif isinstance(value, ObjectValue):
            for item in self._params_members(value):
                if item.spread or not isinstance(item.key, str):
                    if isinstance(item.key, Unknown):
                        self.placeholders.token(item.key)
                    incomplete = True
                    continue
                member = item.value
                if member is None or isinstance(member, (bool, int, float, Text, Unknown)):
                    member_source: ValueSource = "default" if entry.source == "default" else item.source
                    record: dict[str, Any] = {
                        "name": item.key, "value": "null" if member is None else self._render(member),
                        "source": member_source,
                    }
                    expr = self._expr(item.node)
                    if expr is not None and member_source != "literal":
                        record["expr"] = expr
                    if isinstance(member, Unknown):
                        record["params_serializer"] = PARAMS_SERIALIZER_OPAQUE
                    query.append(record)
                else:
                    query.append(self._unserialized(item.key, item))
            incomplete = incomplete or value.truncated
        else:
            if isinstance(value, Unknown):
                self.placeholders.token(value)
            incomplete = True
        return query, incomplete

    def _axios_default_params(self) -> bool:
        """Whether axios's default serializer writes this request's `params` (`axios_param_pairs`).

        An axios request, in a file that names no `paramsSerializer`; one set up in another file is
        the assumption `AXIOS_PARAMS_ASSUMPTION` names.
        """
        return self.kind == "axios" and not self.scope.names_member("paramsSerializer")

    def _params_members(self, value: ObjectValue) -> list[Entry]:
        """The members of a `params` object in JavaScript property order.

        A later member of one name replaces an earlier one in its place, and array-index keys come
        first in ascending order. A member of unknown key and a spread of an unknown object keep
        their places among the other keys: they name no key that could be ordered or merged.
        """
        slots: dict[str, Entry] = {}
        for index, item in enumerate(value.entries):
            slot = item.key if isinstance(item.key, str) and not item.spread else f"\0{index}"
            slots[slot] = item
        return [slots[slot] for slot in _ordered_keys(list(slots))]

    def _param_entries(self, name: str, item: Entry, *, default: bool) -> tuple[list[dict[str, Any]], bool]:
        """The query entries one `params` member writes, and whether the list was cut in them.

        With axios's default serializer (``default``), the member is written as
        `axios_param_pairs` writes it, with its key trimmed. A whole unknown value there may be
        null or undefined (`omitted_if`) and is marked `params_serializer: axios`. An unknown item
        or member inside an array or object is marked `opaque`.

        Another client's serializer, or a custom one, writes a string, number or boolean as its
        text; its whole unknown value is marked `opaque`. Every other value stays one placeholder
        entry (`PARAMS_SERIALIZATION_REASON`): null, undefined, an array, an object. So does a
        value whose entries the default serializer's output is not known for.
        """
        value = item.value
        expr = self._expr(item.node)

        def record(entry_name: str, text: str) -> dict[str, Any]:
            entry: dict[str, Any] = {"name": entry_name, "value": text, "source": item.source}
            if expr is not None and item.source != "literal":
                entry["expr"] = expr
            return entry

        if not default:
            if value is None or value is UNDEFINED or isinstance(
                value, (ObjectValue, ArrayValue, FieldList, SpreadItem),
            ) or value is FUNCTION or value is TRUNCATED:
                return [self._unserialized(name, item)], False
            entry = record(name, self._render(value))
            if isinstance(value, Unknown):
                entry["params_serializer"] = PARAMS_SERIALIZER_OPAQUE
            return [entry], False
        key = js_trim(name) if isinstance(item.key, str) else name
        try:
            pairs = axios_param_pairs(key, value, value_params_shape)
            # A key ending in `{}` writes the member's JSON: the only entry the member writes.
            json_state = RenderState(self.placeholders)
            json_text: Parts | None = None
            if pairs.pairs and pairs.pairs[0][2] == "json":
                json_text = json_parts(pairs.pairs[0][1], json_state)
                if json_text is None or json_state.truncated:
                    raise ParamsNotReproduced
        except ParamsNotReproduced:
            return [self._unserialized(key, item)], False
        # Nothing is rendered (no placeholder registered) before the member is known to be written.
        entries: list[dict[str, Any]] = []
        for pair_name, pair_value, how in pairs.pairs:
            if how == "json" and json_text is not None:
                entries.append(record(pair_name, render_parts(json_text, self.placeholders)))
                continue
            entry = record(pair_name, self._render(pair_value))
            if isinstance(pair_value, Unknown):
                entry["omitted_if"] = list(AXIOS_OMITTED_VALUES["query"])
                entry["params_serializer"] = (
                    PARAMS_SERIALIZER_AXIOS if how == "whole" else PARAMS_SERIALIZER_OPAQUE
                )
            entries.append(entry)
        if pairs.structured or pairs.trimmed or key != name:
            self.assumptions.add(AXIOS_PARAMS_ASSUMPTION)
        return entries, pairs.cut

    def _unserialized(self, name: str, item: Entry) -> dict[str, Any]:
        """One placeholder entry for a `params` member whose written entries are not known."""
        node = unwrap(item.node)
        expr = self.scope.expr_text(node) if isinstance(node, dict) else name
        unknown = Unknown(
            expr=expr, name="", reason=PARAMS_SERIALIZATION_REASON,
            key=node_range(node) if isinstance(node, dict) else None,
        )
        return {"name": name, "value": self.placeholders.token(unknown), "source": "unresolved", "expr": expr}

    # --------------------------------------------------------------------- body

    def _body_node(self) -> tuple[Any, bool]:
        """(body expression, whether a body may exist that the code does not spell here)."""
        if self.kind == "xhr":
            return self.shape.body, not self.shape.xhr_send
        if self.kind == "ky":
            json_entry = self._ky_json_entry()
            if json_entry is not None:
                return json_entry.node, json_entry.node is None
            entry = self._config_entry("body")
            if entry is not None:
                return entry.node, entry.node is None
            return None, self._config_opaque()
        if self.shape.body is not None or self.shape.body_from_config is None:
            return self.shape.body, False
        entry = self._config_entry(self.shape.body_from_config)
        if entry is not None:
            return entry.node, entry.node is None
        return None, self._config_opaque()

    def _ky_json_entry(self) -> Entry | None:
        """ky's `json` option, which wins over `body` unless it is `undefined`."""
        entry = self._config_entry("json")
        return entry if entry is not None and entry.value is not UNDEFINED else None

    def _ofetch_content_type(self) -> str | None:
        """The content type an ofetch call sets ("" for none), or None when it is not known.

        The call's headers are set over those of the instance defaults (`_default_entry`).
        """
        found: str | None = ""
        for entry in (self._default_entry("headers"), self._config_entry("headers")):
            if entry is None or entry.value is UNDEFINED or entry.value is None:
                continue
            if not isinstance(entry.value, ObjectValue):
                found = None
                continue
            for item in entry.value.entries:
                if item.spread or not isinstance(item.key, str):
                    found = None
                elif item.key.lower() == "content-type":
                    found = item.value.known if isinstance(item.value, Text) else None
        return found

    def _client_body(self, node: Any, value: Value, truncated: bool) -> tuple[BodyKind, str | None, bool] | None:
        """The body a client writes, where it differs from fetch's: None to classify the value.

        ky writes its `json` option with `JSON.stringify` whatever its type. ofetch writes an
        object or array as JSON only for a payload verb, and its versions differ on one under an
        urlencoded content type; either case is a `BODY_SERIALIZATION_REASON` placeholder.
        """
        if self.kind == "ky":
            json_entry = self._ky_json_entry()
            if json_entry is None or json_entry.node is not node:
                return None
            if value is None:
                return "json", "null", truncated
            if isinstance(value, (Unknown, SpreadItem)) or value is FUNCTION or value is TRUNCATED:
                return None
            state = RenderState(self.placeholders)
            parts = json_parts(value, state)
            if parts is None:
                return None
            text = usv_text(render_parts(parts, self.placeholders))
            truncated = truncated or state.truncated
            encoded = text.encode("utf-8")
            if len(encoded) > MAX_BODY_TEXT:
                text = encoded[:MAX_BODY_TEXT].decode("utf-8", errors="ignore")
                truncated = True
            return "json", text, truncated
        if not isinstance(value, (ObjectValue, ArrayValue)):
            return None
        content_type = self._ofetch_content_type()
        if (
            self.facts.method in _OFETCH_PAYLOAD_METHODS and content_type is not None
            and not content_type.lower().startswith("application/x-www-form-urlencoded")
        ):
            return None
        root = unwrap(node)
        unknown = Unknown(
            expr=self.scope.expr_text(root) if isinstance(root, dict) else "body", name="",
            reason=BODY_SERIALIZATION_REASON, key=node_range(root) if isinstance(root, dict) else None,
        )
        return "unknown", self.placeholders.token(unknown), False

    def _fallback_body(self) -> tuple[dict[str, Any], str]:
        """A body present but not restored: a placeholder for its expression when one is seen."""
        node, _ = self._body_node()
        root = unwrap(node)
        if not isinstance(root, dict):
            root = unwrap(self.facts.body_node)
        body: dict[str, Any] = {"kind": "unknown", "text": None, "source": "unresolved"}
        if isinstance(root, dict):
            # Only an exhausted allowance leaves a spelled body expression unevaluated.
            name = root.get("name") if root.get("type") == "Identifier" else None
            body["text"] = self.placeholders.token(Unknown(
                expr=self.scope.expr_text(root), name=name if isinstance(name, str) else "",
                reason=BUDGET_EXHAUSTED_REASON, key=node_range(root), hint=None,
            ))
            expr = self._expr(root)
            if expr is not None:
                body["expr"] = expr
        body["variants"] = []
        body["truncated"] = False
        return body, "low"

    def _classify(self, value: Value, truncated: bool) -> tuple[BodyKind, str | None, bool]:
        state = RenderState(self.placeholders)
        kind: BodyKind
        text: str | None
        if value is None or value is UNDEFINED:
            return "none", None, False
        if isinstance(value, Unknown) or isinstance(value, SpreadItem):
            return "unknown", to_js_string(value, self.placeholders), truncated
        if value is FUNCTION or value is TRUNCATED:
            return "unknown", None, True
        if isinstance(value, (ObjectValue, ArrayValue)):
            kind, text = "json", render_parts(json_parts(value, state) or [], self.placeholders)
        elif isinstance(value, FieldList):
            kind, text = value.kind, render_parts(field_parts(value), self.placeholders)
            truncated = truncated or value.truncated
        elif isinstance(value, Text):
            text = render_text(value, self.placeholders)
            if value.json or _looks_json(text):
                kind = "json"
            elif _URLENCODED_TEXT.match(text):
                kind = "urlencoded"
            else:
                kind = "text"
        else:
            kind, text = "text", to_js_string(value, self.placeholders)
        truncated = truncated or state.truncated
        if text is not None:
            text = usv_text(text)
            encoded = text.encode("utf-8")
            if len(encoded) > MAX_BODY_TEXT:
                text = encoded[:MAX_BODY_TEXT].decode("utf-8", errors="ignore")
                truncated = True
        return kind, text, truncated

    def _build_body(self) -> tuple[dict[str, Any], str]:
        node, opaque = self._body_node()
        if node is None:
            interpreter = self.facts.body_node
            if not isinstance(interpreter, dict):
                if opaque:
                    return self._fallback_body()
                return {"kind": "none", "text": None, "source": "literal", "variants": [], "truncated": False}, "high"
            node = interpreter
        value, trace, truncated = self._evaluate(node)
        source: ValueSource = value_source(value, trace)
        # The calls of the function whose parameters the body reads, whichever value is shown.
        variants = self._variants(node, trace)
        interpreter = self.facts.body_node
        if (
            not value_is_known(value) and isinstance(interpreter, dict) and interpreter is not node
        ):
            interpreted, _, interpreted_truncated = self._evaluate(interpreter)
            leaf = first_unknown(value)
            # Code elsewhere fills an object that the interpreter still shows as it was created.
            unfilled = (
                leaf is not None and leaf.reason == "written_elsewhere"
                and "".join(leaf.expr.split()) in {"{}", "[]"} and holds_empty_container(interpreted)
            )
            if value_is_known(interpreted) and interpreted is not UNDEFINED and not unfilled:
                source = (
                    "caller_argument" if leaf is not None and leaf.reason.startswith("parameter_of:")
                    else "binding"
                )
                value, truncated = interpreted, interpreted_truncated
        written = self._client_body(node, value, truncated) if self.kind in CLIENT_KINDS else None
        if written is not None and written[0] == "unknown":
            # The client's own serialization decides the text: no value of the code is it.
            source = "unresolved"
            variants = []
        kind, text, truncated = written if written is not None else self._classify(value, truncated)
        root = unwrap(node)
        if (
            isinstance(root, dict) and root.get("type") == "CallExpression"
            and _global_path(root.get("callee")) == "JSON.stringify" and root.get("arguments")
        ):
            root = unwrap((root.get("arguments") or [None])[0])
        body: dict[str, Any] = {"kind": kind, "text": text, "source": source}
        expr = self._expr(root)
        if expr is not None and source != "literal":
            body["expr"] = expr
        body["variants"] = variants
        body["truncated"] = truncated
        if kind == "none":
            confidence = "low" if opaque else "high"
        elif kind == "unknown":
            confidence = "medium" if body["variants"] else "low"
        else:
            confidence = "high" if value_is_known(value) and not truncated else "medium"
        return body, confidence

    def _variants(self, node: Any, trace: Trace) -> list[dict[str, Any]]:
        """Body texts of the calls of the function whose parameter the body reads."""
        if not trace.parameters:
            return []
        function = trace.parameters[0][0]
        indexes = sorted({index for owner, index in trace.parameters if owner is function})
        variants: list[dict[str, Any]] = []
        for call, shift in self.scope.call_sites(function):
            arguments = list(call.get("arguments") or [])
            mapping: dict[tuple[int, int], Node | None] = {}
            usable = True
            for index in indexes:
                position = index + shift
                if any(
                    isinstance(argument, dict) and argument.get("type") == "SpreadElement"
                    for argument in arguments[: position + 1]
                ):
                    usable = False
                    break
                argument = arguments[position] if position < len(arguments) else None
                mapping[(id(function), index)] = argument if isinstance(argument, dict) else None
            if not usable:
                continue
            value, _, truncated = self._evaluate(node, mapping)
            _, text, truncated = self._classify(value, truncated)
            line, column = node_location(call) or (0, 0)
            variants.append({
                "text": text, "source": "caller_argument",
                "caller": {"line": line, "column": column}, "truncated": truncated,
            })
            if len(variants) >= MAX_BODY_VARIANTS:
                break
        return variants

    # ------------------------------------------------------------------ options

    def _build_options(self) -> dict[str, Any]:
        options: dict[str, Any] = dict.fromkeys(_OPTION_KEYS)
        # ofetch and ky pass these options on to fetch.
        if self.kind != "fetch" and self.kind not in CLIENT_KINDS:
            return options
        for key in _OPTION_KEYS:
            entry = self._client_entry(key)
            if entry is not None:
                options[key] = self._render(entry.value)
        return options

    # ------------------------------------------------------------------- output

    def body_preview(self) -> tuple[str | None, bool]:
        """The restored body text for `request_contract.body.raw_preview`, and its truncation."""
        body = self.body
        text = body.get("text")
        if body.get("kind") in {"none", "unknown"} or not isinstance(text, str):
            return None, False
        truncated = len(text) > RAW_PREVIEW_LIMIT or body.get("truncated") is True
        return text[:RAW_PREVIEW_LIMIT], truncated

    def as_metadata(self, *, finding_confidence: str, assumptions: Sequence[str]) -> dict[str, Any]:
        """`metadata.request_reconstruction` (version 1)."""
        method_source = self.method.get("source")
        method_confidence = (
            "low" if method_source == "unresolved" else "medium" if method_source == "caller_argument" else "high"
        )

        def capped(level: str) -> str:
            limit = finding_confidence if finding_confidence in _CONFIDENCE_RANK else "low"
            return level if _CONFIDENCE_RANK[level] <= _CONFIDENCE_RANK[limit] else limit

        placeholders = self.placeholders.entries()
        metadata: dict[str, Any] = {
            "version": RECONSTRUCTION_VERSION,
            "method": dict(self.method),
            "url": self.url,
            "query": self.query,
            "headers": self.headers,
            "body": self.body,
            "placeholders": placeholders,
            "options": self.options,
            "confidence": {
                "method": capped(method_confidence),
                "url": capped(self.url_confidence),
                "headers": capped(self.headers_confidence),
                "body": capped(self.body_confidence),
            },
            "analysis_assumptions": sorted({item for item in assumptions if isinstance(item, str)} | self.assumptions),
            "limits": {
                "query_truncated": self.query_truncated,
                "headers_truncated": self.headers_truncated,
                "placeholders_truncated": self.placeholders.truncated,
            },
        }
        if self.query_merge is not None:
            metadata["query_merge"] = self.query_merge
        return metadata


def _absolute(url: str, basis: str, confidence: str) -> dict[str, Any]:
    return {
        "url": url, "basis": basis, "page_url": None, "target_ids": [],
        "confidence": confidence, "condition": None,
    }


def _query_url_text(url: Mapping[str, Any]) -> str:
    """The URL text a reconstruction reads its query from.

    That is the first absolute URL (unless it only joins a base candidate), else the template.
    """
    absolute = url.get("absolute") or []
    if absolute and isinstance(absolute[0], Mapping) and absolute[0].get("basis") != "base_candidate":
        return str(absolute[0].get("url") or "")
    return str(url.get("template") or "")


def url_query_pairs(url_text: str) -> list[tuple[str, str, str]]:
    """The non-empty `&`-separated pairs of a URL's query, as ``(pair, name, value)``.

    A token such as `{{expr#1}}` holds a `#`: the URL is read around its placeholder tokens.
    """
    head = _split_outside_tokens(url_text, "#", 1)[0]
    pieces = _split_outside_tokens(head, "?", 1)
    search = pieces[1] if len(pieces) > 1 else ""
    pairs: list[tuple[str, str, str]] = []
    for pair in _split_outside_tokens(search, "&") if search else ():
        if not pair:
            continue
        name, *rest = _split_outside_tokens(pair, "=", 1)
        pairs.append((pair, name, rest[0] if rest else ""))
    return pairs


def _split_outside_tokens(text: str, separator: str, maxsplit: int = -1) -> list[str]:
    """``text.split(separator, maxsplit)`` that never splits inside a placeholder token.

    A token's name may hold URL syntax: an anonymous one is ``{{expr#N}}`` and a member name may
    end in any object key, so a URL template is cut only at a separator outside every token.
    """
    spans = [match.span() for match in _TOKEN.finditer(text)]
    pieces: list[str] = []
    start = cursor = index = 0
    while maxsplit < 0 or len(pieces) < maxsplit:
        position = text.find(separator, cursor)
        if position < 0:
            break
        while index < len(spans) and spans[index][1] <= position:
            index += 1
        if index < len(spans) and spans[index][0] <= position:
            cursor = spans[index][1]
            continue
        pieces.append(text[start:position])
        start = cursor = position + len(separator)
    pieces.append(text[start:])
    return pieces


def _looks_json(text: str) -> bool:
    stripped = text.strip()
    if not stripped or stripped[0] not in "{[" or stripped[-1] not in "}]":
        return False
    try:
        json.loads(stripped)
    except ValueError:
        return False
    return True


# ------------------------------------------------------------------ values of global paths
#
# A header, query or body value that reads a global member path the request's script does not
# write stays a placeholder here (`external_value`). When the same script or another script of
# the page writes that path, `rules.location_urls` and `correlator.member_path_linker` know its
# value and write it in with `resolve_request_values`.

MEMBER_PATH_SOURCE: ValueSource = "member_path"

# The value of a global path a request can take is `core.url_program.RequestValue`: a string, a
# number (a safe integer or a finite double), a boolean, null, an array or a plain object.


@dataclass(frozen=True)
class ValueFill:
    """What `resolve_request_values` changed in one finding."""

    # Token -> the request parts (`header`, `query`, `body`) its value was written into, or where
    # it left an entry out (`omitted_if`).
    filled: Mapping[str, tuple[str, ...]]
    # Tokens whose values were added to their placeholder's candidates instead.
    listed: frozenset[str]

    @property
    def changed(self) -> bool:
        return bool(self.filled or self.listed)


# A token's spelling of one value: (the text replaces the quoted token `"{{t}}"`, the text).
_Spelling = tuple[bool, str]


def _value_string(value: RequestValue, depth: int = 0) -> str:
    """ECMAScript ToString of a global's value (`50`, `0.5`, `true`, `null`, the string itself).

    An array joins its items with `,` (a null item is empty); a plain object is `[object Object]`.
    """
    if depth > MAX_BODY_DEPTH:
        raise ValueError("value too deep")
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        return js_number_text(value)
    if value is None:
        return "null"
    if isinstance(value, JsArray):
        return ",".join("" if item is None else _value_string(item, depth + 1) for item in value.items)
    if isinstance(value, JsObject):
        return "[object Object]"
    return value


def _value_json(value: RequestValue, depth: int = 0) -> str:
    """`JSON.stringify` of a global's value; a lone surrogate in a string is not reproduced."""
    if depth > MAX_BODY_DEPTH:
        raise ValueError("value too deep")
    if isinstance(value, str):
        return '"' + _escaped(value) + '"'
    if isinstance(value, JsArray):
        return "[" + ",".join(_value_json(item, depth + 1) for item in value.items) + "]"
    if isinstance(value, JsObject):
        return "{" + ",".join(
            '"' + _escaped(key) + '":' + _value_json(item, depth + 1) for key, item in value.entries
        ) + "}"
    return _value_string(value)


def _candidate_text(value: RequestValue) -> str:
    """How a placeholder lists a value among its candidates: an array or object as its JSON."""
    try:
        return _value_json(value) if isinstance(value, (JsArray, JsObject)) else _value_string(value)
    except ValueError:
        return ""


def _escaped(text: str) -> str:
    """The inside of the JSON string literal of ``text``; a lone surrogate is not reproduced."""
    if any("\ud800" <= char <= "\udfff" for char in text):
        raise ValueError("lone surrogate")
    return _json_string(text)[1:-1]


def _spelled(value: RequestValue, chain: Sequence[str]) -> _Spelling | None:
    """How one occurrence written with the encoding ``chain`` spells ``value``, or None."""
    current: RequestValue = value
    try:
        for index, step in enumerate(chain):
            if step == "json_value":
                if isinstance(current, str):
                    current = _escaped(current)
                elif index == len(chain) - 1:
                    # `{"n":"{{t}}"}` holds the number or boolean itself: `{"n":50}`.
                    return True, _value_json(current)
                else:
                    return None
            elif step == "json":
                current = _value_json(current)
            elif step == "json_string":
                current = _escaped(_value_string(current))
            elif step in {"encodeURIComponent", "encodeURI"}:
                safe = _JS_ENCODE_URI_COMPONENT_SAFE + ("" if step == "encodeURIComponent" else ";,/?:@&=+$#")
                component = _uri_component(_value_string(current), safe)
                if component is None:
                    return None
                current = component
            elif step == "form":
                current = _form_component(_value_string(current))
            else:
                return None
    except (UnicodeError, ValueError):
        return None
    return False, _value_string(current)


_VALUE_PARTS = frozenset({"header", "query", "body"})
# The encoding chains of each token in one request part (None: the entry's list is malformed).
_Chains = Mapping[str, list[tuple[str, ...]] | None]


def _encodings(entry: object) -> dict[str, list[tuple[str, ...]]] | None:
    """A placeholder entry's encoding chains per request part; None when malformed.

    A part the entry does not list writes the value as it is (the chain ``()``).
    """
    if not isinstance(entry, dict) or "encodings" not in entry:
        return {}
    listed = entry["encodings"]
    if not isinstance(listed, dict) or not listed:
        return None
    result: dict[str, list[tuple[str, ...]]] = {}
    for part, chains in listed.items():
        if part not in _VALUE_PARTS or not isinstance(chains, list) or not chains:
            return None
        for chain in chains:
            if not isinstance(chain, list) or not all(isinstance(step, str) and step in ENCODING_STEPS for step in chain):
                return None
        result[part] = [tuple(chain) for chain in chains]
    return result


def _part_chains(encodings: Mapping[str, dict[str, list[tuple[str, ...]]] | None], part: str) -> _Chains:
    """Each token's encoding chains in ``part``."""
    return {
        token: None if listed is None else listed.get(part, [()]) for token, listed in encodings.items()
    }


def _body_encoder(kind: object) -> Callable[[str], str] | None:
    """How a body of ``kind`` spells a string value, when one encoding is certain.

    A JSON body from `JSON.stringify` escapes a string; a URL-encoded body from `URLSearchParams`
    encodes it; a body built by string concatenation holds it as it is. A placeholder records the
    encoding of each place it stands (`encodings`); one that records none may stand in such a
    body as concatenated text or (in a finding of an older analysis) inside an encoding, so its
    value goes into a JSON or URL-encoded body only when both spellings agree (the encoder returns
    the value unchanged).
    """
    if kind == "json":
        return lambda value: _json_string(value)[1:-1]
    if kind == "urlencoded":
        return _form_component
    return None


def _spellings(
    values: Mapping[str, RequestValue], chains: _Chains, raw: Callable[[str], str] | None,
) -> dict[str, _Spelling | None]:
    """Each token's spelling of its value in one request part, or None when it has no one spelling.

    Every place a token stands in the part must spell the value the same way (the places are not
    told apart); ``raw`` is the part's check for a place that writes the value as it is
    (`_body_encoder`).
    """
    result: dict[str, _Spelling | None] = {}
    for token, value in values.items():
        token_chains = chains.get(token, [()])
        spellings: set[_Spelling] = set()
        for chain in token_chains or ():
            spelled = _spelled(value, chain)
            if spelled is None or (not chain and raw is not None and raw(spelled[1]) != spelled[1]):
                spellings.clear()
                break
            spellings.add(spelled)
        result[token] = spellings.pop() if len(spellings) == 1 else None
    return result


def _filled_text(text: str, spellings: Mapping[str, _Spelling | None]) -> tuple[str, set[str], set[str]]:
    """``text`` with the tokens it holds replaced by their values; (text, used, not placeable)."""
    used: set[str] = set()
    blocked: set[str] = set()
    for token in sorted(spellings):
        if token not in text:
            continue
        spelled = spellings[token]
        if spelled is None:
            blocked.add(token)
            continue
        quoted, replacement = spelled
        if quoted:
            target = '"' + token + '"'
            if text.count(target) != text.count(token):
                blocked.add(token)
                continue
            text = text.replace(target, replacement)
        else:
            text = text.replace(token, replacement)
        used.add(token)
    return text, used, blocked


def _bounded_body(text: str) -> tuple[str, bool]:
    text = usv_text(text)
    encoded = text.encode("utf-8")
    if len(encoded) <= MAX_BODY_TEXT:
        return text, False
    return encoded[:MAX_BODY_TEXT].decode("utf-8", errors="ignore"), True


def _named_item(mapping: dict[str, Any], name: str) -> str | None:
    """The key of ``mapping`` that spells ``name`` (exactly, else ignoring case)."""
    if name in mapping:
        return name
    lowered = name.lower()
    matches = [key for key in mapping if isinstance(key, str) and key.lower() == lowered]
    return matches[0] if len(matches) == 1 else None


def _fill_named(
    items: object, contract_values: object, values: Mapping[str, RequestValue],
    spellings: Mapping[str, _Spelling | None], part: str,
    filled: dict[str, set[str]], blocked: set[str], effects: set[str],
) -> None:
    """Fill the values of `headers` or `query` entries, and the contract entries they complete.

    An entry whose `omitted_if` lists the value its placeholder takes (axios: a header whose value
    is null or false, a param whose value is null) is left out instead, and `<part>_left_out` is
    added to ``effects``. Its contract entry is completed all the same: the contract describes the
    value the code gives the entry, the reconstruction what the request sends.

    A query entry whose whole value is the placeholder of an array or object is written as its
    `params_serializer` writes it. With `axios`, the entry is replaced by the entries axios's
    default serializer writes (`axios_param_pairs`), and `params_serialized` is added to
    ``effects`` (`query_cut` too when they are more than the list holds). Its contract entry is
    completed with the value's type, `array` or `object`, as the contract describes a literal
    one. With `opaque`, or a null value with `opaque`, the entry keeps its placeholder and the
    value becomes a candidate. Every other entry takes the value as its text.
    """
    if not isinstance(items, list):
        return
    kept: list[object] = []
    for item in items:
        if isinstance(item, dict) and _left_out(item, values, spellings):
            token = item["value"]
            filled.setdefault(token, set()).add(part)
            effects.add(f"{part}_left_out")
            spelled = spellings.get(token)
            if spelled is not None:
                _complete_contract_value(contract_values, item.get("name"), spelled[1])
            continue
        taken = _serialized_param(item, values, spellings) if part == "query" and isinstance(item, dict) else None
        if taken is not None and isinstance(item, dict):
            token, value = taken
            expanded = (
                _axios_param_entries(item, value)
                if item.get("params_serializer") == PARAMS_SERIALIZER_AXIOS and value is not None else None
            )
            if expanded is None:
                blocked.add(token)
                kept.append(item)
                continue
            entries, cut = expanded
            kept.extend(entries)
            filled.setdefault(token, set()).add(part)
            effects.add("params_serialized")
            if cut:
                effects.add("query_cut")
            _complete_contract_value(
                contract_values, item.get("name"), "array" if isinstance(value, JsArray) else "object",
            )
            continue
        kept.append(item)
        if not isinstance(item, dict) or not isinstance(item.get("value"), str):
            continue
        text, used, not_placed = _filled_text(item["value"], spellings)
        blocked |= not_placed
        if not used:
            continue
        item["value"] = text
        for token in used:
            filled.setdefault(token, set()).add(part)
        if "{{" in text:
            continue
        # The value is known: the entry is sent as it is.
        item.pop("omitted_if", None)
        item.pop("params_serializer", None)
        item["source"] = MEMBER_PATH_SOURCE
        _complete_contract_value(contract_values, item.get("name"), text)
    items[:] = kept


def _serialized_param(
    item: Mapping[str, Any], values: Mapping[str, RequestValue], spellings: Mapping[str, _Spelling | None],
) -> tuple[str, RequestValue] | None:
    """(token, value) when a param's whole placeholder takes a value its text does not spell.

    That is an array or object, for an entry marked `params_serializer`, or null for one marked
    `opaque` (another client's or a custom serializer may write null in any way).
    """
    serializer = item.get("params_serializer")
    token = item.get("value")
    if (
        serializer not in {PARAMS_SERIALIZER_AXIOS, PARAMS_SERIALIZER_OPAQUE}
        or not isinstance(token, str) or token not in values or spellings.get(token) is None
    ):
        return None
    value = values[token]
    if isinstance(value, (JsArray, JsObject)) or (value is None and serializer == PARAMS_SERIALIZER_OPAQUE):
        return token, value
    return None


def _axios_param_entries(
    item: Mapping[str, Any], value: RequestValue,
) -> tuple[list[dict[str, Any]], bool] | None:
    """The entries axios's default serializer writes for a param's known value, and whether they
    were cut; None when its output is not known.

    The entries keep the param's `expr`; their source is `member_path`.
    """
    try:
        pairs = axios_param_pairs(str(item.get("name") or ""), value, _request_value_shape)
        entries: list[dict[str, Any]] = []
        for name, pair_value, how in pairs.pairs:
            entry: dict[str, Any] = {
                "name": name,
                "value": _value_json(pair_value) if how == "json" else _value_string(pair_value),
                "source": MEMBER_PATH_SOURCE,
            }
            if isinstance(item.get("expr"), str):
                entry["expr"] = item["expr"]
            entries.append(entry)
    except (ParamsNotReproduced, ValueError):
        return None
    return entries, pairs.cut


def _left_out(
    item: Mapping[str, Any], values: Mapping[str, RequestValue], spellings: Mapping[str, _Spelling | None],
) -> bool:
    """Whether the value an entry's whole placeholder takes is one its `omitted_if` lists."""
    listed = item.get("omitted_if")
    token = item.get("value")
    if not isinstance(listed, list) or not isinstance(token, str) or token not in values:
        return False
    # A token whose places in the part would spell it differently stays a placeholder (candidates).
    return spellings.get(token) is not None and empty_value_label(values[token]) in listed


def _complete_contract_value(contract_values: object, name: object, text: str) -> None:
    """Write a completed header or query value into its `request_contract` entry, if unresolved."""
    if not isinstance(contract_values, dict) or not isinstance(name, str):
        return
    key = _named_item(contract_values, name)
    current = contract_values.get(key) if key is not None else None
    # The contract spells an unresolved value `${…}`, or an `axios` param's as `unknown`.
    if key is not None and isinstance(current, str) and ("${" in current or current == "unknown"):
        contract_values[key] = text


def query_from_replaced_url(
    metadata: dict[str, Any], replaced_url: object, value_exprs: Iterable[str],
) -> None:
    """Re-read the query entries a request's URL gave after another analysis completed the URL.

    ``metadata["request_reconstruction"]["url"]`` is already the new URL; ``replaced_url`` is the
    one it replaced. An entry the replaced URL gave whose value held the placeholder of an
    expression other than ``value_exprs`` (the reads `resolve_request_values` fills in, such as
    ``encodeURIComponent(window.X)`` around one) takes its value from the new URL when the new
    template spells that pair completely, the same name at the same place: its source becomes
    `member_path` and its `request_contract.query_params` entry follows. Entries that do not line
    up with the replaced URL's pairs are left as they are.
    """
    reconstruction = metadata.get("request_reconstruction")
    if not isinstance(reconstruction, dict) or not isinstance(replaced_url, Mapping):
        return
    query = reconstruction.get("query")
    url = reconstruction.get("url")
    placeholders = reconstruction.get("placeholders")
    if not isinstance(query, list) or not isinstance(url, Mapping) or not isinstance(placeholders, list):
        return
    old = url_query_pairs(_query_url_text(replaced_url))
    new = url_query_pairs(str(url.get("template") or ""))
    if not old or len(old) != len(new) or len(query) < len(old):
        return
    given = query[: len(old)]
    for item, (_pair, name, value) in zip(given, old, strict=True):
        if not isinstance(item, dict) or item.get("name") != name or item.get("value") != value:
            return
    reads = frozenset(value_exprs)
    tokens = {
        item["token"] for item in placeholders
        if isinstance(item, dict) and isinstance(item.get("token"), str) and item.get("expr") not in reads
    }
    contract = metadata.get("request_contract")
    contract_values = contract.get("query_params") if isinstance(contract, dict) else None
    for item, (_pair, name, value), (pair, new_name, new_value) in zip(given, old, new, strict=True):
        if new_name != name or "{{" in pair or not any(token in value for token in tokens):
            continue
        item["value"] = new_value
        item["source"] = MEMBER_PATH_SOURCE
        _complete_contract_value(contract_values, name, new_value)


_ANONYMOUS_TOKEN = re.compile(r"\{\{expr#(\d+)\}\}")


def _token_pieces(text: str) -> list[tuple[bool, str]]:
    """The non-empty pieces of a template, each with whether it is a placeholder token."""
    pieces: list[tuple[bool, str]] = []
    end = 0
    for match in _TOKEN.finditer(text):
        if match.start() > end:
            pieces.append((False, text[end:match.start()]))
        pieces.append((True, match.group(0)))
        end = match.end()
    if end < len(text):
        pieces.append((False, text[end:]))
    return pieces


def _tokens_in(value: object) -> Iterator[str]:
    """Every placeholder token written in the texts of a JSON value, in reading order."""
    if isinstance(value, str):
        yield from _TOKEN.findall(value)
    elif isinstance(value, dict):
        for item in value.values():
            yield from _tokens_in(item)
    elif isinstance(value, list):
        for item in value:
            yield from _tokens_in(item)


def _token_exprs(placeholders: object) -> dict[str, str]:
    """``token -> expression`` of a placeholder list, without the parts of the page location."""
    return {
        item["token"]: str(item.get("expr") or "")
        for item in (placeholders if isinstance(placeholders, list) else ())
        if isinstance(item, dict) and isinstance(item.get("token"), str) and item.get("reason") != "page_location"
    }


def _aligned_tokens(
    old_text: str, new_text: str, old_exprs: Mapping[str, str], new_exprs: Mapping[str, str],
) -> dict[str, str]:
    """The unnamed tokens of a rewritten URL that stand for a value the replaced URL had a token for.

    When only tokens changed, each token stands where the replaced one stood. Otherwise a value
    is recognized by its expression *and* its place: the n-th of as many occurrences, or the same
    distance from either end. The expression alone is not enough: two calls ``f()`` are two values.
    """
    old, new = _token_pieces(old_text), _token_pieces(new_text)
    pairs: list[tuple[str, str]] = []
    if len(old) == len(new) and all(a[0] == b[0] and (a[0] or a == b) for a, b in zip(old, new, strict=True)):
        pairs = [(a[1], b[1]) for a, b in zip(old, new, strict=True) if a[0]]
    else:
        def occurrences(pieces: list[tuple[bool, str]], exprs: Mapping[str, str]) -> dict[str, list[str]]:
            found: dict[str, list[str]] = {}
            for token, text in pieces:
                if token and exprs.get(text):
                    found.setdefault(exprs[text], []).append(text)
            return found

        before, after = occurrences(old, old_exprs), occurrences(new, new_exprs)
        for expr, tokens in after.items():
            if len(before.get(expr, ())) == len(tokens):
                pairs.extend(zip(before[expr], tokens, strict=True))
        for step in (1, -1):
            for a, b in zip(old[::step], new[::step], strict=False):
                same = a[0] and b[0] and old_exprs.get(a[1]) and old_exprs[a[1]] == new_exprs.get(b[1])
                if not same and a != b:
                    break
                if same:
                    pairs.append((a[1], b[1]))
    aligned: dict[str, str] = {}
    for left, right in pairs:
        if left in old_exprs and _ANONYMOUS_TOKEN.fullmatch(right):
            aligned.setdefault(right, left)
    return aligned


def reconcile_url_placeholders(
    metadata: dict[str, Any], replaced_url: object, foreign: Iterable[str] = (),
) -> None:
    """Give a rewritten URL and the rest of its request one numbering of placeholders (in place).

    ``metadata["request_reconstruction"]["url"]`` is already the new URL, which numbered its own
    unnamed values; ``replaced_url`` is the one it replaced. An unnamed value that already had a
    token keeps it (`_aligned_tokens`), any other gets the number after the highest one in use.
    ``foreign`` names tokens of the new URL that are variables of another file: where this
    request uses the same name for its own variable, the foreign one is numbered too. Query
    entries the URL gives follow it, tokens nothing uses leave the list and the URL's own join
    it. ``extracted_value`` and `request_contract` keep their numbering: it is part of the
    finding's identity.
    """
    reconstruction = metadata.get("request_reconstruction")
    if not isinstance(reconstruction, dict):
        return
    url, entries = reconstruction.get("url"), reconstruction.get("placeholders")
    if not isinstance(url, dict) or not isinstance(entries, list) or not isinstance(replaced_url, Mapping):
        return
    old_exprs, new_exprs = _token_exprs(entries), _token_exprs(url.get("placeholders"))
    template = str(url.get("template") or "")
    aligned: dict[str, str] = {}
    for old_text in dict.fromkeys((
        *(str(item.get("url") or "") for item in (replaced_url.get("absolute") or [])[:1] if isinstance(item, Mapping)),
        str(replaced_url.get("template") or ""),
    )):
        for token, known in _aligned_tokens(old_text, template, old_exprs, new_exprs).items():
            aligned.setdefault(token, known)
    query = reconstruction.get("query")
    old_pairs = url_query_pairs(_query_url_text(replaced_url))
    new_pairs = url_query_pairs(template)
    given: list[tuple[dict[str, Any], int]] = []
    if isinstance(query, list) and len(old_pairs) == len(new_pairs) <= len(query):
        given = [
            (item, index) for index, (item, old, new) in enumerate(zip(query, old_pairs, new_pairs, strict=False))
            if isinstance(item, dict) and item.get("name") == old[1] == new[1] and item.get("value") == old[2]
            and "{{" in new[2]
        ]
    for item, index in given:
        item["value"] = new_pairs[index][2]
    # The tokens other parts of the request use; the entries above now spell the URL's own.
    mirrored = {id(item) for item, _ in given}
    rest = {key: value for key, value in reconstruction.items() if key not in {"placeholders", "url", "query"}}
    others = [item for item in query if id(item) not in mirrored] if isinstance(query, list) else query
    in_use = set(_tokens_in([rest, others])) | set(aligned.values())
    highest = max((int(match.group(1)) for token in in_use if (match := _ANONYMOUS_TOKEN.fullmatch(token))), default=0)
    renamed: dict[str, str] = {}
    outsiders = {"{{" + name + "}}" for name in foreign}
    for token in dict.fromkeys(_tokens_in(url)):
        if token in aligned:
            renamed[token] = aligned[token]
        elif _ANONYMOUS_TOKEN.fullmatch(token) or token in outsiders and token in in_use:
            highest += 1
            renamed[token] = "{{expr#" + str(highest) + "}}"

    def rename(node: Any, key: str = "") -> Any:
        if isinstance(node, dict):
            own = node.get("op") == "placeholder"
            return {
                name: renamed.get("{{" + item + "}}", "{{" + item + "}}")[2:-2]
                if own and name == "token" and isinstance(item, str) else rename(item, name)
                for name, item in node.items()
            }
        if isinstance(node, list):
            return [rename(item, key) for item in node]
        if isinstance(node, str) and key != "expr":
            return _TOKEN.sub(lambda match: renamed.get(match.group(0), match.group(0)), node)
        return node

    if any(old != new for old, new in renamed.items()):
        url = rename(url)
        reconstruction["url"] = url
        metadata["url_resolution"] = copy.deepcopy(url)
        for item, _ in given:
            item["value"] = rename(item["value"])
    used = set(_tokens_in({key: value for key, value in reconstruction.items() if key != "placeholders"}))
    kept = [item for item in entries if not isinstance(item, dict) or item.get("token") in used]
    listed = {item.get("token") for item in kept if isinstance(item, dict)}
    # A part of the page location is spelled by its own name, so the URL carries no entry for it.
    locations = [
        {"token": token, "expr": token[2:-2], "reason": "page_location", "candidates": []}
        for token in dict.fromkeys(_tokens_in(url)) if token.startswith("{{location.")
    ]
    for item in [*(url.get("placeholders") or []), *locations]:
        if not isinstance(item, dict) or item.get("token") in listed:
            continue
        if len(kept) >= MAX_PLACEHOLDERS:
            limits = reconstruction.get("limits")
            if isinstance(limits, dict):
                limits["placeholders_truncated"] = True
            break
        listed.add(item.get("token"))
        kept.append(copy.deepcopy(item))
    reconstruction["placeholders"] = kept


def _literal_body_contract(contract_body: dict[str, Any], text: str, truncated: bool) -> None:
    """Describe a whole body the page writes as `request_contract` describes a string literal body.

    A text with `=` lists its `&`-separated field names (kind `urlencoded`), any other text is
    `raw`; `raw_preview` holds its first 2048 characters.
    """
    keys = {pair.split("=", 1)[0]: "string" for pair in text.split("&") if "=" in pair}
    contract_body["kind"] = "urlencoded" if keys else "raw"
    contract_body["shape"] = keys
    contract_body["raw_preview"] = text[:RAW_PREVIEW_LIMIT]
    if len(text) > RAW_PREVIEW_LIMIT or truncated:
        contract_body["raw_preview_truncated"] = True
    else:
        contract_body.pop("raw_preview_truncated", None)


def _holds(item: object, tokens: Iterable[str] | None = None) -> bool:
    """Whether a parsed JSON member holds ``tokens`` (by default: any `{{` placeholder text)."""
    wanted = tuple(tokens) if tokens is not None else ("{{",)
    pending: list[object] = [item]
    while pending:
        current = pending.pop()
        if isinstance(current, dict):
            pending.extend(current.keys())
            pending.extend(current.values())
        elif isinstance(current, list):
            pending.extend(current)
        elif isinstance(current, str) and any(token in current for token in wanted):
            return True
    return False


def _json_type(item: object, filled_here: bool = False) -> str | None:
    """The `request_contract` shape type of a JSON body member the value completed, if any.

    A string, number or boolean member is described when no placeholder text is left in it; a
    null, array or object member only when a value written into that member made it
    (``filled_here``) and nothing in it is still unresolved.
    """
    if isinstance(item, bool):
        return "boolean"
    if isinstance(item, (int, float)):
        return "number"
    if isinstance(item, str):
        return "string" if "{{" not in item else None
    if not filled_here or _holds(item):
        return None
    if item is None:
        return "null"
    if isinstance(item, list):
        return "array"
    if isinstance(item, dict):
        return "object"
    return None


# The members a JSON body's `request_contract.shape` lists (as the endpoint detector's `_shape_of`).
_MAX_SHAPE_MEMBERS = 50


def _fill_body(
    body: dict[str, Any], contract: dict[str, Any] | None, values: Mapping[str, RequestValue],
    chains: _Chains, filled: dict[str, set[str]], blocked: set[str],
) -> None:
    kind = body.get("kind")
    text = body.get("text")
    contract_body = contract.get("body") if contract is not None else None
    if kind == "unknown":
        # The body is one unresolved value: a value the page writes is the whole body.
        if not isinstance(text, str) or text not in values:
            return
        spelled = _spellings({text: values[text]}, chains, None)[text]
        if spelled is None or spelled[0]:
            blocked.add(text)
            return
        whole = spelled[1]
        body["text"], truncated = _bounded_body(whole)
        body["kind"] = "json" if _looks_json(whole) else "urlencoded" if _URLENCODED_TEXT.match(whole) else "text"
        body["source"] = MEMBER_PATH_SOURCE
        body["truncated"] = truncated
        filled.setdefault(text, set()).add("body")
        if isinstance(contract_body, dict) and contract_body.get("kind") == "unknown":
            _literal_body_contract(contract_body, str(body["text"]), truncated)
        return
    if kind not in {"json", "text", "urlencoded", "form"}:
        return
    spellings = _spellings(values, chains, _body_encoder(kind))
    changed = False
    used_in_text: set[str] = set()
    if isinstance(text, str):
        new_text, used, not_placed = _filled_text(text, spellings)
        blocked |= not_placed
        used_in_text = used
        if used:
            body["text"], truncated = _bounded_body(new_text)
            if truncated:
                body["truncated"] = True
            changed = True
            for token in used:
                filled.setdefault(token, set()).add("body")
    for variant in body.get("variants") or []:
        if not isinstance(variant, dict) or not isinstance(variant.get("text"), str):
            continue
        new_text, used, not_placed = _filled_text(variant["text"], spellings)
        blocked |= not_placed
        if used:
            variant["text"], truncated = _bounded_body(new_text)
            if truncated:
                variant["truncated"] = True
            for token in used:
                filled.setdefault(token, set()).add("body")
    if not changed or not isinstance(contract_body, dict) or not isinstance(contract_body.get("raw_preview"), str):
        return
    new_text = str(body["text"])
    contract_body["raw_preview"] = new_text[:RAW_PREVIEW_LIMIT]
    if len(new_text) > RAW_PREVIEW_LIMIT or body.get("truncated") is True:
        contract_body["raw_preview_truncated"] = True
    else:
        contract_body.pop("raw_preview_truncated", None)
    shape = contract_body.get("shape")
    if kind == "json" and isinstance(shape, dict) and isinstance(text, str):
        try:
            parsed = json.loads(new_text)
        except (ValueError, RecursionError):
            return
        if text in used_in_text and not shape and isinstance(parsed, dict):
            # The whole JSON text was one object value: its members are described the way an
            # object literal's are (at most `_MAX_SHAPE_MEMBERS`, then `__truncated__`).
            members = list(parsed.items())
            for key, item in members[:_MAX_SHAPE_MEMBERS]:
                shape[key] = _json_type(item, True) or "unknown"
            if len(members) > _MAX_SHAPE_MEMBERS:
                shape["__truncated__"] = True
            return
        try:
            before = json.loads(text)
        except (ValueError, RecursionError):
            return
        if isinstance(parsed, dict):
            before = before if isinstance(before, dict) else {}
            for key, described in list(shape.items()):
                completed = _json_type(
                    parsed.get(key), _holds(before.get(key), used_in_text),
                ) if key in parsed else None
                if described == "unknown" and completed is not None:
                    shape[key] = completed


def resolve_request_values(
    metadata: dict[str, Any], values: Mapping[str, Sequence[RequestValue]],
) -> ValueFill:
    """Write the values of global member paths into a request finding's headers, query and body.

    ``values`` maps a placeholder token (``{{window.APP_ID}}``) to the values its read takes
    (`RequestValue`: strings, numbers, booleans, null, arrays, plain objects): one value is
    written in wherever the token stands in a header or query value or in the body (and its
    variants), with source ``member_path``; several values are not known to be the value and
    become the placeholder's candidates (at most 5, as strings; an array or object as its JSON).
    A header or query entry whose whole value is the token and whose ``omitted_if`` lists the
    value (an axios header of null or false, an axios param of null) is left out instead; a
    header left out adds ``axios_1x_header_semantics`` to ``analysis_assumptions``.
    Each place spells the value the way the script writes it there — the placeholder's
    ``encodings`` for that request part: as it is (`String(value)`: `0.5`, `null`,
    `[object Object]`, an array's items joined with `,`), as JSON (`JSON.stringify`; a value
    that is not a string unquoted as a member of a JSON text), JSON-escaped inside a JSON string,
    percent-encoded by ``encodeURIComponent`` or ``encodeURI``, or form-encoded in a URL-encoded
    body. A token whose
    places in one part would spell the value differently, a value with ``{{`` in it, and a value
    written as it is that a JSON or URL-encoded body would spell differently than its text are
    listed as candidates too. The
    request contract follows: a header or query entry the reconstruction completes, the body's
    ``raw_preview`` and a JSON body's ``shape`` entries that become strings, numbers or booleans
    (or null, arrays or objects that a value written into the member made; a JSON body that is
    one object value lists its members as an object literal body does); a whole body that
    was one unknown value is described as a string literal body with that text
    would be. A placeholder that no longer stands anywhere in the reconstruction is dropped. The
    URL is not changed here. ``metadata`` is changed in place.
    """
    reconstruction = metadata.get("request_reconstruction")
    if not isinstance(reconstruction, dict) or not values:
        return ValueFill({}, frozenset())
    contract = metadata.get("request_contract")
    contract = contract if isinstance(contract, dict) else None
    placeholders = reconstruction.get("placeholders")
    entries = {
        item["token"]: item for item in placeholders or ()
        if isinstance(item, dict) and isinstance(item.get("token"), str)
    } if isinstance(placeholders, list) else {}
    single: dict[str, RequestValue] = {}
    listed: dict[str, list[str]] = {}
    for token, options in values.items():
        texts = [text for text in dict.fromkeys(_candidate_text(value) for value in options) if text]
        if len(options) == 1 and texts and "{{" not in texts[0]:
            single[token] = options[0]
        elif texts:
            listed[token] = texts
    encodings = {token: _encodings(entries.get(token)) for token in single}
    filled: dict[str, set[str]] = {}
    blocked: set[str] = set()
    effects: set[str] = set()
    _fill_named(
        reconstruction.get("headers"), contract.get("headers") if contract else None, single,
        _spellings(single, _part_chains(encodings, "header"), None), "header", filled, blocked, effects,
    )
    _fill_named(
        reconstruction.get("query"), contract.get("query_params") if contract else None, single,
        _spellings(single, _part_chains(encodings, "query"), None), "query", filled, blocked, effects,
    )
    assumed = {
        name for effect, name in (
            ("header_left_out", AXIOS_HEADER_ASSUMPTION), ("params_serialized", AXIOS_PARAMS_ASSUMPTION),
        ) if effect in effects
    }
    if assumed:
        known = reconstruction.get("analysis_assumptions")
        current = [item for item in known if isinstance(item, str)] if isinstance(known, list) else []
        reconstruction["analysis_assumptions"] = sorted({*current, *assumed})
    query = reconstruction.get("query")
    if isinstance(query, list) and ("query_cut" in effects or len(query) > MAX_NAMED_VALUES):
        del query[MAX_NAMED_VALUES:]
        limits = reconstruction.get("limits")
        if isinstance(limits, dict):
            limits["query_truncated"] = True
        else:
            reconstruction["limits"] = {"query_truncated": True}
    body = reconstruction.get("body")
    if isinstance(body, dict):
        _fill_body(body, contract, single, _part_chains(encodings, "body"), filled, blocked)
    for token in blocked:
        text = _candidate_text(single[token])
        if text:
            listed.setdefault(token, []).append(text)
    added: set[str] = set()
    if isinstance(placeholders, list) and (filled or listed):
        rest = json.dumps(
            {key: value for key, value in reconstruction.items() if key != "placeholders"}, sort_keys=True,
        )
        kept: list[Any] = []
        for item in placeholders:
            name = item.get("token") if isinstance(item, dict) else None
            if isinstance(name, str) and name in filled and json.dumps(name)[1:-1] not in rest:
                continue
            if isinstance(name, str) and name in listed and isinstance(item.get("candidates"), list):
                before = len(item["candidates"])
                for candidate in listed[name]:
                    if candidate not in item["candidates"] and len(item["candidates"]) < MAX_PLACEHOLDER_CANDIDATES:
                        item["candidates"].append(candidate)
                if len(item["candidates"]) != before:
                    added.add(name)
            kept.append(item)
        reconstruction["placeholders"] = kept
    return ValueFill(
        {token: tuple(sorted(parts)) for token, parts in sorted(filled.items())},
        frozenset(added),
    )
