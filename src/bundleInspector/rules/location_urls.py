"""Page-location URLs: base URL definitions, member paths and location-composed requests (F-03).

The lane runs inside :meth:`bundleInspector.rules.engine.RuleEngine.analyze` after the detectors,
on the source-bound syntax index of the file. It never executes JavaScript: every expression it
understands is compiled to an inert URL program (:mod:`bundleInspector.core.url_program`) and a
named template, and everything it does not understand stays a named placeholder.

* **Location model (F03-1/2).** ``location``, ``window.location``, ``document.URL``,
  ``document.baseURI``, ``window.origin``, ``new URL(location.href)`` and their properties are page
  location parts unless a local binding shadows the name (decided with scope information). String
  operations, comparisons and conditionals compile to program operations; a ternary or an
  ``if``/``else`` single assignment becomes conditional variants (at most 8).
* **Definitions (F03-4).** An assignment, declaration or configuration property whose value
  composes a location part with a path literal (A), is a location part under a base-like name (B),
  or is an absolute URL literal under a base-like name (C, merged into the Lane C ``full_url``
  finding of the literal) is reported as a ``base_url`` definition.
* **Member paths (F03-5).** Assignments to static member paths (``NX.direct.api.URL = ...``) are
  recorded per file, so later reads resolve to the symbolic value under the soundness rules of
  F-03 §9.1 (:func:`member_path_table` exposes the table for cross-asset linking).
* **Requests.** A request finding of the endpoint detector whose URL argument resolves to a
  location-composed value is re-templated (``${location.origin}/${contextPath}service/extdirect``)
  with its URL program; ``Ext.direct.Manager.addProvider`` configurations are request sites (F03-7).
* **Literals (F03-6).** A path literal composed with a location part is a piece of that URL, never
  a standalone Lane C clue.

Concrete URLs need the page URL, which only the asset stage knows: the URL programs this lane
records are evaluated in every page the asset ran in (or the local ``--base-url`` page) by
:func:`bundleInspector.core.request_urls.absolutize_findings` (F02-8).
"""

from __future__ import annotations

import copy
import dataclasses
import json
import re
from bisect import bisect_left
from collections.abc import Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, Final, Protocol

from bundleInspector.core.finding_semantics import HTTP_LOCATION_CLUE_VALUE_TYPES
from bundleInspector.core.text_decode import usv_text
from bundleInspector.core.url_program import (
    ENCODE_FUNCTIONS,
    MAX_PROGRAM_NODES,
    MAX_REGEX_LENGTH,
    MAX_VARIANTS,
    ProgramEvaluationError,
    RequestValue,
    convert_js_regex,
    evaluate_program,
    evaluate_program_values,
    js_number,
    location_parts,
    program_node_count,
    program_variants,
    value_identity,
)
from bundleInspector.rules.base import AnalysisContext, RuleResult
from bundleInspector.rules.client_urls import axios_joins_base
from bundleInspector.rules.request_reconstruction import (
    query_from_replaced_url,
    reconcile_url_placeholders,
    resolve_request_values,
    static_member_path,
)
from bundleInspector.rules.source_syntax import (
    SourceSyntax,
    SyntaxBudgetExceeded,
    name,
    record_syntax_incomplete,
    source_syntax,
    span,
)
from bundleInspector.rules.string_ops import (
    SAME_DOCUMENT_LOCATION,
    js_array_index,
    js_number_to_string,
)
from bundleInspector.storage.models import (
    Category,
    Confidence,
    Evidence,
    Finding,
    IntermediateRepresentation,
    Severity,
)

if TYPE_CHECKING:
    from bundleInspector.rules.detectors.endpoints import EndpointDetector
    from bundleInspector.rules.engine import RuleEngine

Program = dict[str, Any]
PathKey = tuple[int, tuple[str, ...]]

LANE_ID: Final = "location-urls"
LANE_COMPONENT: Final = "location_urls"
ENDPOINT_RULE_ID: Final = "endpoint-detector"
MEMBER_PATH_LAST_WRITE_UNKNOWN: Final = "member_path_last_write_unknown"
MEMBER_PATH_NOT_ALIASED: Final = "member_path_not_aliased"
LOCATION_VARIANTS_TRUNCATED: Final = "location_variants_truncated"
MEMBER_PATH_BUDGET_EXHAUSTED: Final = "member_path_budget_exhausted"
# The `rule_analysis_incomplete` reasons of this lane (README §6), by phase.
LANE_REASONS: Final[Mapping[str, str]] = {
    LOCATION_VARIANTS_TRUNCATED: "location_variants",
    MEMBER_PATH_BUDGET_EXHAUSTED: "member_paths",
}
ANALYSIS_ASSUMPTIONS: Final = frozenset({
    SAME_DOCUMENT_LOCATION, MEMBER_PATH_LAST_WRITE_UNKNOWN, MEMBER_PATH_NOT_ALIASED,
})
MAX_MEMBER_PATHS: Final = 50_000
MAX_PATH_WRITES: Final = 8
MAX_READERS: Final = 16
MAX_PARTS: Final = 64
MAX_PLACEHOLDERS: Final = 64
MAX_CANDIDATES: Final = 5
MAX_RPC_ACTIONS: Final = 64
MAX_ABSOLUTE: Final = 16
# Cross-asset member paths (F-03 §9.1 item 4): version of the per-file summary the linker reads
# (`correlator.member_path_linker`), the key that marks a placeholder node of a request URL program
# as a read of a global member path the file never writes (its value is the path, a list of keys),
# and the absolute-URL basis of a value another asset wrote (README §4.3, rank 4).
MEMBER_PATH_SUMMARY_VERSION: Final = 2  # 2: positions of the delivered file
# At most this many characters of recorded value programs (canonical JSON) per file summary.
MAX_LINK_PROGRAM_CHARS: Final = 4 * 1024 * 1024
# The sparse key under which a file's link summary (`AssetAnalyzer.module_export_summary`)
# carries its member-path summary (:func:`member_path_summary`).
MEMBER_PATH_SUMMARY_KEY: Final = "member_paths"
MEMBER_PATH_READ_KEY: Final = "member_path"
# Marks a read of such a path that ends an axios base URL: a `/` at the end of its value is dropped.
BASE_URL_END_KEY: Final = "base_url_end"
# Marks, in a file's link summary, a placeholder named after a variable only that file has.
LOCAL_NAME_KEY: Final = "local_name"
MEMBER_PATH_BASIS: Final = "member_path"
EXT_DIRECT_BODY_TEMPLATE: Final = (
    '{"action":"{{action}}","method":"{{method}}","data":[],"type":"rpc","tid":1}'
)

_COMPILE_VISITS = 2048
_COMPILE_DEPTH = 40
# A request finding merged from more call sites than this is not re-templated or linked.
_MAX_SITES = 16
# The page a value that never reads the page location is evaluated in (it cannot depend on it).
_NO_PAGE = "https://page.invalid/"
# The value kinds a member-path summary records for a write (`_MemberTable._link_writes`); a
# write of kind `unknown` is recorded only when every operand it cannot read is a global path
# read (which the cross-asset linker resolves).
_SUMMARY_WRITE_KINDS = frozenset({"string", "number", "boolean", "null", "array", "object", "unknown"})
# The kinds of a value that request values take as programs (`_Compiler` in value mode).
_VALUE_KINDS = frozenset({"string", "number", "boolean", "null", "array", "object", "unknown"})
# The program operations of an array or object value.
_STRUCTURE_OPS = frozenset({"array", "object"})
# Object and array literals the value compiler takes: at most this many members.
_MAX_STRUCTURE_ITEMS = 256
# Keys an object value may not have (`core.url_program`): `__proto__` sets a literal's prototype,
# and `JSON.stringify` and string conversion call the others.
_OBJECT_KEYS_CALLED = frozenset({"__proto__", "toJSON", "toString", "valueOf"})
_PATH_DEPTH = 16
_IF_CHAIN = 8
_MAX_TEXT = 8192
_MAX_SAFE_INTEGER = 2**53 - 1
_EXPR_PREVIEW = 160
_LOCATION_PARTS = frozenset({
    "href", "origin", "protocol", "host", "hostname", "port", "pathname", "search", "hash",
})
_GLOBAL_OBJECTS = frozenset({"window", "self", "globalThis"})
_FRAMES = frozenset({"top", "parent"})
# Global names that are never data member-path roots.
_SPECIAL_ROOTS = frozenset({"location", "document", "top", "parent", "frames", "opener", "origin"})
_ROOT_NAMES = _GLOBAL_OBJECTS | _FRAMES | {"location", "document", "origin"}
_STRING_KINDS = frozenset({"string", "number", "boolean", "null", "array", "url", "location", "unknown"})
_NEVER_NULLISH = frozenset({"string", "number", "boolean", "array", "url", "location"})
_COMPARE: Final[Mapping[str, tuple[str, bool]]] = {
    ">": ("gt", True), ">=": ("ge", True), "<": ("lt", True), "<=": ("le", True),
    "===": ("eq", True), "!==": ("ne", True), "==": ("eq", False), "!=": ("ne", False),
}
_STRING_METHOD_KINDS: Final[Mapping[str, str]] = {
    "slice": "string", "substring": "string", "substr": "string", "indexOf": "number",
    "lastIndexOf": "number", "startsWith": "boolean", "endsWith": "boolean",
    "includes": "boolean",
}
_URL_KEYS = frozenset({"url", "uri", "endpoint", "path"})
_CONFIG_READER_KEYS = frozenset({"url", "uri", "baseURL", "baseUrl", "endpoint"})
_TRIM_SLASHES = {"regex": r"^\/|\/$", "flags": "g"}
_STRIP_QUERY_HASH = {"regex": "[?#].*$", "flags": ""}
_BASE_WORDS = frozenset({
    "base", "url", "urls", "uri", "root", "endpoint", "endpoints", "api", "apis", "server", "host",
    "origin",
})
_STRONG_BASE_WORDS = frozenset({"base", "root", "endpoint", "endpoints", "api", "apis", "server"})
_PATH_PIECE = re.compile(r"[A-Za-z0-9]")
_SPACE = re.compile(r"[\s\x00-\x1f]")
_NAME_WORDS = re.compile(r"[A-Z]?[a-z]+|[A-Z]+(?![a-z])|[0-9]+")
_LOCATION_TOKEN = re.compile(
    r"\b(?:location|documentURI|baseURI)\b|\bdocument\.URL\b|\b(?:window|self|globalThis)\.origin\b"
)
# The start of a URL that names its own host (`https://h/x`, `//h/x`).
_ABSOLUTE_LEAD = re.compile(r"(?:[a-z][a-z0-9+.-]*:)?//", re.I)
_DOLLAR_TOKEN = re.compile(r"\$\{[^{}]*\}")
_ABSOLUTE_LITERAL = re.compile(r"^https?://[^/?#\s]+/[^?#\s]*[A-Za-z0-9]", re.I)
_EXT_DIRECT_CALLEES = frozenset({
    ("Ext", "direct", "Manager", "addProvider"), ("Ext", "Direct", "addProvider"),
})
_CONFIG_REQUEST_CALLEES = frozenset({
    ("$", "ajax"), ("jQuery", "ajax"), ("Ext", "Ajax", "request"), ("axios",), ("axios", "request"),
})
_CONFIG_REQUEST_TOKEN = re.compile(r"\baddProvider\b|\bajax\b|\bAjax\b|\baxios\b")
_HTTP_METHODS = frozenset({"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"})
_DEFINERS = frozenset({
    ("Object", "defineProperty"), ("Reflect", "defineProperty"), ("Object", "defineProperties"),
})
# Methods that change the array, map or set they are called on (`P.push(x)`).
_MUTATING_METHODS = frozenset({
    "push", "pop", "shift", "unshift", "splice", "sort", "reverse", "fill", "copyWithin",
    "set", "add", "delete", "clear",
})
_LANE_C_CLUES = HTTP_LOCATION_CLUE_VALUE_TYPES - {"full_url"}
_FUNCTION_TYPES = frozenset({
    "FunctionDeclaration", "FunctionExpression", "ArrowFunctionExpression",
})
# A `URL` object can change after it is built (`searchParams`, `search`, `pathname`, ...). Its
# initializer is its value only while every use of the binding is one of these.
_URL_READ_PROPERTIES = frozenset({
    "href", "origin", "protocol", "host", "hostname", "port", "pathname", "search", "hash",
    "username", "password", "toString", "toJSON",
})
_URL_CONSUMER_CALLEES = frozenset({
    "fetch", "Request", "URL", "String", "encodeURI", "sendBeacon", "open", "get", "post", "put",
    "patch", "delete", "head", "request", "ajax",
})
_LOOP_TYPES = frozenset({
    "ForStatement", "ForInStatement", "ForOfStatement", "WhileStatement", "DoWhileStatement",
})


def _base_words(identifier: str) -> set[str]:
    return {word.lower() for word in _NAME_WORDS.findall(identifier)}


def _position(node: Any) -> tuple[int, int] | None:
    start = (node.get("loc") or {}).get("start") if isinstance(node, dict) else None
    if not isinstance(start, dict):
        return None
    line, column = start.get("line"), start.get("column")
    if type(line) is not int or type(column) is not int:
        return None
    return line, column


@dataclass(frozen=True)
class _Value:
    """A compiled JavaScript value: its kind, its URL program and how it was resolved."""

    kind: str
    program: Program | None = None
    location: bool = False
    unresolved: bool = False
    assumptions: frozenset[str] = frozenset()
    member_path: bool = False
    node: dict[str, Any] | None = None
    literals: frozenset[tuple[int, int]] = frozenset()


def _joined(kind: str, program: Program, *values: _Value, location: bool | None = None) -> _Value:
    return _Value(
        kind,
        program,
        location=any(value.location for value in values) if location is None else location,
        unresolved=any(value.unresolved for value in values),
        assumptions=frozenset().union(*(value.assumptions for value in values)),
        member_path=any(value.member_path for value in values),
        literals=frozenset().union(*(value.literals for value in values)),
    )


def _with_flags(value: _Value, *, assumptions: frozenset[str] = frozenset(), member_path: bool = False) -> _Value:
    return _Value(
        value.kind, value.program, value.location, value.unresolved,
        value.assumptions | assumptions, value.member_path or member_path, value.node,
        value.literals,
    )


@dataclass
class _Write:
    value: dict[str, Any]
    offset: int
    position: tuple[int, int]
    origins: frozenset[int] = frozenset()


@dataclass
class _Lookup:
    writes: list[_Write]
    assumptions: frozenset[str]


@dataclass
class _Definition:
    target: dict[str, Any]
    value: dict[str, Any] | None
    branches: list[tuple[dict[str, Any], dict[str, Any]]] = field(default_factory=list)
    fallback: dict[str, Any] | None = None
    key: PathKey | None = None
    display: str = ""
    property_definition: bool = False


@dataclass
class _Plan:
    """What the lane changes, applied atomically once every stage has finished."""

    new: list[Finding] = field(default_factory=list)
    updates: list[tuple[Finding, dict[str, Any]]] = field(default_factory=list)
    removed: set[int] = field(default_factory=set)
    covered_literals: dict[int, frozenset[tuple[int, int]]] = field(default_factory=dict)
    # Header, query and body values of a request that read global paths the file writes: the
    # values each placeholder token takes, and the assumptions each value rests on.
    values: list[tuple[Finding, dict[str, tuple[RequestValue, ...]], dict[str, frozenset[str]]]] = field(
        default_factory=list,
    )


class _MemberTable:
    """Static member-path writes of one file (F-03 §9.1)."""

    def __init__(self, lane: _Lane):
        self.lane = lane
        self.writes: dict[PathKey, list[_Write]] = {}
        self.poisoned: set[PathKey] = set()
        self.unknown_children: set[PathKey] = set()
        self.replaced: set[PathKey] = set()
        self.object_assignments: dict[PathKey, list[tuple[int, int]]] = {}
        self.overflow: set[PathKey] = set()
        self.exhausted = False
        self.escapes: set[PathKey] = set()
        # Paths a method is called on (`P.push(x)`): the call may change the object or array.
        self.receivers: set[PathKey] = set()
        # Global paths a mutating method is called on (`P.push(x)`), wherever the file reads them.
        self.mutators: set[PathKey] = set()
        self.reads: dict[PathKey, list[dict[str, Any]]] = {}
        self.read_roots: set[str] = set()
        self.write_roots: set[str] = set()
        self.global_writes = False
        self.reads_built = False
        self.built = False
        # Targets written inside a `with` body (root and static keys, global objects dropped): the
        # `with` object may own them, so each names the tail of any path it may touch.
        self.with_writes: set[tuple[str, ...]] = set()

    # ---------------------------------------------------------------- recording

    def build(self) -> None:
        """Record the file's writes once, on first use."""
        if self.built:
            return
        self.built = True
        lane = self.lane
        syntax = lane.syntax
        for node in syntax.nodes_by_type.get("AssignmentExpression", []):
            syntax.spend()
            self._assignment(node)
        for node in syntax.nodes_by_type.get("VariableDeclarator", []):
            syntax.spend()
            identifier = node.get("id") or {}
            init = node.get("init")
            if identifier.get("type") != "Identifier" or not isinstance(init, dict):
                continue
            # `var x = …` in a `with` body assigns the `with` object's `x` when it has one.
            self._with_write(identifier)
            key = lane.static_path(identifier)
            if key is None:
                continue
            init = syntax.unwrap(init)
            if key[0] == 0:
                self._record(key, init, node)
            guarded = self._guard_object(key, init)
            if init.get("type") == "ObjectExpression":
                self._object_assignment(key, init)
                self._nested(key, init, frozenset({id(init)}), 0)
            elif guarded is not None:
                self._nested(key, guarded, frozenset({id(guarded)}), 0)
        for node in syntax.nodes_by_type.get("UpdateExpression", []):
            syntax.spend()
            self._poison(node.get("argument"))
        for node in syntax.nodes_by_type.get("UnaryExpression", []):
            if node.get("operator") == "delete":
                syntax.spend()
                self._poison(node.get("argument"))
        for node in syntax.nodes_by_type.get("CallExpression", []):
            syntax.spend()
            self._call(node)
        self.write_roots = {path[0] for _, path in self.writes if path}
        self.global_writes = any(scope == 0 for scope, _ in self.writes)

    def _add_key(self, key: PathKey) -> bool:
        if key in self.writes:
            return True
        if len(self.writes) >= MAX_MEMBER_PATHS:
            if not self.exhausted:
                self.exhausted = True
                self.lane.event(MEMBER_PATH_BUDGET_EXHAUSTED, limit=MAX_MEMBER_PATHS)
            return False
        self.writes[key] = []
        return True

    def _record(
        self, key: PathKey, value: dict[str, Any], site: dict[str, Any],
        origins: frozenset[int] = frozenset(),
    ) -> None:
        if not self._add_key(key):
            return
        writes = self.writes[key]
        if len(writes) >= MAX_PATH_WRITES:
            if key not in self.overflow:
                self.overflow.add(key)
                self.lane.event(MEMBER_PATH_BUDGET_EXHAUSTED, limit=MAX_PATH_WRITES)
            return
        offset = (span(site) or (0, 0))[0]
        writes.append(_Write(value, offset, _position(site) or (0, 0), origins))

    def _object_assignment(self, key: PathKey, value: dict[str, Any]) -> None:
        offset = (span(value) or (0, 0))[0]
        self.object_assignments.setdefault(key, []).append((offset, id(value)))

    def _nested(
        self, base: PathKey, obj: dict[str, Any], origins: frozenset[int], depth: int,
    ) -> None:
        syntax = self.lane.syntax
        if depth > _PATH_DEPTH:
            self.unknown_children.add(base)
            return
        scope, path = base
        for prop in obj.get("properties") or []:
            syntax.spend()
            if not isinstance(prop, dict):
                continue
            if prop.get("type") != "Property":
                self.unknown_children.add(base)
                continue
            key = self.lane.property_key(prop)
            if key is None:
                self.unknown_children.add(base)
                continue
            child = (scope, (*path, key))
            if prop.get("kind") != "init":
                self.poisoned.add(child)
                continue
            value = syntax.unwrap(prop.get("value"))
            if not isinstance(value, dict):
                continue
            self._record(child, value, prop, origins)
            if value.get("type") == "ObjectExpression":
                self._nested(child, value, origins | {id(value)}, depth + 1)

    def _guard_object(self, key: PathKey, value: dict[str, Any]) -> dict[str, Any] | None:
        """`P = P || {...}`: the object literal of a guard that keeps an existing value."""
        if value.get("type") != "LogicalExpression" or value.get("operator") not in {"||", "??"}:
            return None
        right = self.lane.syntax.unwrap(value.get("right"))
        if not isinstance(right, dict) or right.get("type") != "ObjectExpression":
            return None
        return right if self.lane.static_path(value.get("left")) == key else None

    def _assignment(self, node: dict[str, Any]) -> None:
        lane = self.lane
        left = lane.syntax.unwrap(node.get("left"))
        if not isinstance(left, dict):
            return
        self._with_write(left)
        key = lane.static_path(left)
        if key is None:
            prefix = lane.static_prefix(left)
            if prefix is not None:
                self.unknown_children.add(prefix)
            return
        if node.get("operator") != "=":
            self.poisoned.add(key)
            return
        right = lane.syntax.unwrap(node.get("right"))
        if not isinstance(right, dict):
            return
        if left.get("type") != "Identifier" or key[0] == 0:
            self._record(key, right, left)
        guarded = self._guard_object(key, right)
        if right.get("type") == "ObjectExpression":
            self._object_assignment(key, right)
            self._nested(key, right, frozenset({id(right)}), 0)
        elif guarded is not None:
            self._nested(key, guarded, frozenset({id(guarded)}), 0)
        else:
            self.replaced.add(key)

    def _poison(self, target: Any) -> None:
        lane = self.lane
        target = lane.syntax.unwrap(target)
        if not isinstance(target, dict):
            return
        self._with_write(target)
        key = lane.static_path(target)
        if key is not None:
            self.poisoned.add(key)
            return
        prefix = lane.static_prefix(target)
        if prefix is not None:
            self.poisoned.add(prefix)

    def _call(self, node: dict[str, Any]) -> None:
        lane = self.lane
        callee = lane.global_path(node.get("callee"))
        args = node.get("arguments") or []
        if callee is not None and len(callee) > 1 and callee[-1] in _MUTATING_METHODS and (
            callee[0] not in _SPECIAL_ROOTS
        ):
            self.mutators.add((0, callee[:-1]))
        if callee is None or not args:
            return
        if callee in _DEFINERS:
            key = lane.literal_key(args[1]) if len(args) > 1 and callee[1] == "defineProperty" else None
            self._with_write(args[0], key)
            target = lane.object_path(args[0])
            if target is None:
                return
            self.poisoned.add((target[0], (*target[1], key)) if key is not None else target)
        elif callee == ("Object", "assign"):
            self._with_write(args[0])
            target = lane.object_path(args[0])
            if target is None:
                return
            for source in args[1:]:
                source = lane.syntax.unwrap(source)
                if isinstance(source, dict) and source.get("type") == "ObjectExpression":
                    self._nested(target, source, frozenset({id(source)}), 0)
                else:
                    self.unknown_children.add(target)

    def _with_write(self, node: Any, key: str | None = None) -> None:
        """Record a write whose target is inside a ``with`` body (static paths there are unknown).

        The target ``a.b`` may be the global ``a.b`` or ``<with object>.a.b``: it touches any path in
        which ``a.b`` occurs. A computed key ends the target at the object it writes into.
        """
        lane = self.lane
        if not lane.has_with:
            return
        chain = lane._chain(node)
        if chain is None or not lane.inside_with(chain[0]):
            return
        root, keys = chain
        path = [name(root)]
        for item in keys:
            if item is None:
                break
            path.append(item)
        else:
            if key is not None:
                path.append(key)
        while path and path[0] in _GLOBAL_OBJECTS:
            path = path[1:]
        if path and len(self.with_writes) < MAX_MEMBER_PATHS:
            self.with_writes.add(tuple(path))

    # ---------------------------------------------------------------- reads

    def build_reads(self, roots: set[str]) -> None:
        """Index the reads (and escaping uses) of the recorded paths and of ``roots``."""
        self.build()
        if self.reads_built and roots <= self.read_roots:
            return
        self.reads_built = True
        self.read_roots |= self.write_roots | roots
        self.reads.clear()
        self.escapes.clear()
        self.receivers.clear()
        lane = self.lane
        syntax = lane.syntax
        names = self.read_roots | (_GLOBAL_OBJECTS if self.global_writes else set())
        for identifier in syntax.nodes_by_type.get("Identifier", []):
            if identifier.get("name") not in names:
                continue
            syntax.spend()
            if not lane.is_reference(identifier):
                continue
            top = identifier
            for _ in range(_PATH_DEPTH):
                parent = syntax.parents.get(id(top))
                if (
                    not isinstance(parent, dict) or parent.get("type") != "MemberExpression"
                    or parent.get("object") is not top or parent.get("optional")
                    or lane.static_key(parent) is None
                ):
                    break
                top = parent
            key = lane.static_path(top)
            if key is None:
                continue
            use = lane.use_of(top, key)
            if use == "write":
                continue
            self.reads.setdefault(key, []).append(top)
            if use == "escape":
                self.escapes.add(key)
            elif use == "receiver" and len(key[1]) > 1:
                self.escapes.add((key[0], key[1][:-1]))
                self.receivers.add((key[0], key[1][:-1]))

    # ---------------------------------------------------------------- lookup

    def lookup(self, key: PathKey, *, through_with: bool = False) -> _Lookup | None:
        """The writes of a path and the assumptions they rest on; None when the file has none.

        In a file with a ``with`` statement no path resolves in-file. ``through_with`` looks past
        that for cross-asset linking, where the targets written inside ``with`` bodies are recorded
        (``with_writes``) and block exactly the paths they may touch.
        """
        self.build()
        scope, path = key
        if self.lane.has_with and not through_with:
            return _Lookup([], frozenset())
        for size in range(1, len(path) + 1):
            if (scope, path[:size]) in self.poisoned:
                return _Lookup([], frozenset())
        if key in self.overflow:
            return _Lookup([], frozenset())
        writes = self.writes.get(key)
        if not writes:
            return _Lookup([], frozenset()) if self.exhausted else None
        self.build_reads(set())
        assumptions: set[str] = set()
        first = min(write.offset for write in writes)
        defined = frozenset().union(*(write.origins for write in writes))
        for size in range(1, len(path)):
            prefix = (scope, path[:size])
            if prefix in self.unknown_children or prefix in self.escapes or prefix in self.replaced:
                assumptions.add(MEMBER_PATH_NOT_ALIASED)
            for offset, origin in self.object_assignments.get(prefix, ()):
                if origin not in defined and offset > first:
                    assumptions.add(MEMBER_PATH_LAST_WRITE_UNKNOWN)
        return _Lookup(list(writes), frozenset(assumptions))

    def member_write(self, key: PathKey, write: _Write) -> bool:
        """Whether ``write`` is a member of an object literal assigned to an ancestor of ``key``.

        Such a write is part of the ancestor's object value; any other write of a path below an
        object (an assignment, `Object.assign`) changes that object after it was written.
        """
        scope, path = key
        assigned = {
            origin for size in range(1, len(path))
            for _, origin in self.object_assignments.get((scope, path[:size]), ())
        }
        return bool(write.origins & assigned)

    def structure_blocked(self, key: PathKey) -> bool:
        """Whether the file may change the object or array written to ``key`` after writing it.

        A write of a path below ``key`` that is not a member of the object literal itself, a
        compound, update or computed-key write, ``delete``, ``Object.defineProperty`` or
        ``Object.assign`` of the path or a path below it, or a method called on any of them
        (``P.push(x)``). Passing the object on is not a change the file shows: the value rests on
        ``member_path_not_aliased`` instead.
        """
        self.build()
        self.build_reads(set())
        if self.exhausted or self.lane.has_with:
            return True
        scope, path = key
        size = len(path)
        for prefix in range(1, size + 1):
            if (scope, path[:prefix]) in self.poisoned:
                return True
        for collection in (self.poisoned, self.unknown_children, self.receivers, self.mutators, self.overflow):
            for other_scope, other in collection:
                if other_scope == scope and other[:size] == path:
                    return True
        for (other_scope, other), writes in self.writes.items():
            if other_scope == scope and len(other) > size and other[:size] == path and any(
                not self.member_write((other_scope, other), write) for write in writes
            ):
                return True
        return False

    def public_table(self) -> dict[str, list[dict[str, Any]]]:
        """The global paths of the file, JSON-serializable (for cross-asset linking)."""
        self.build()
        table: dict[str, list[dict[str, Any]]] = {}
        for key in sorted(self.writes, key=lambda item: item[1]):
            scope, path = key
            if scope != 0:
                continue
            found = self.lookup(key)
            if found is None:
                continue
            entries: list[dict[str, Any]] = []
            for write in found.writes:
                value = self.lane.compiler().compile(write.value)
                entry: dict[str, Any] = {"line": write.position[0], "column": write.position[1]}
                if value.program is not None and value.kind in _STRING_KINDS - {"unknown"}:
                    rendered = _Renderer(self.lane).render(value)
                    entry["template"] = rendered.template
                    if rendered.program is not None:
                        entry["program"] = rendered.program
                assumptions = sorted(found.assumptions | value.assumptions)
                if assumptions:
                    entry["analysis_assumptions"] = assumptions
                entries.append(entry)
            if not entries:
                entries.append({"unresolved": True})
            table[".".join(path)] = entries
        return table

    def link_entries(self, roots: set[str]) -> tuple[list[dict[str, Any]], bool]:
        """The file's global member-path facts for cross-asset linking (F-03 §9.1 items 3–5).

        One entry per global path the file writes, poisons, assigns an object literal to, may
        re-alias or calls a mutating method on, in path order (``path`` is the list of keys):

        * ``writes``: each resolvable value (``line``, ``column``, ``program`` and the file's own
          ``analysis_assumptions`` for the path, as :meth:`lookup` derives them; ``kind``
          ``number``, ``boolean``, ``null``, ``array``, ``object`` or ``unknown`` for a value that
          is not a string; ``member`` for a member of an object literal assigned to an ancestor);
        * ``opaque``: some write is not such a value, or is an object or array the file changes
          after writing it (:meth:`structure_blocked`);
        * ``state``: ``blocked`` (``Object.defineProperty``, ``delete``, or a compound or update
          write of the path or an ancestor), ``overflow`` (more than 8 writes) or ``unrecorded``
          (its values would exceed ``MAX_LINK_PROGRAM_CHARS`` of recorded programs);
        * ``object``: assigned an object literal (which drops the children it does not list);
        * ``aliased``: written through a computed key, passed on (escape) or replaced by a value;
        * ``mutated``: written through a computed key or given to `Object.assign` with a value that
          is not an object literal, or a method is called on it (``P.push(x)``; a mutating method
          of an array, map or set is recorded wherever the file calls it): an object or array there
          may change.

        ``roots`` adds the roots whose escapes matter beyond the file's own write roots (the paths
        the file's requests read). The flag is True when not every path could be recorded (the
        50,000-path budget): a path missing from the entries may still be written by the file.
        """
        self.build()
        self.build_reads(roots)
        keys: set[PathKey] = set()
        for collection in (
            self.writes, self.poisoned, self.object_assignments, self.unknown_children,
            self.escapes, self.replaced, self.overflow, self.mutators,
        ):
            keys.update(key for key in collection if key[0] == 0 and key[1])
        truncated = self.exhausted or len(keys) > MAX_MEMBER_PATHS
        if len(keys) > MAX_MEMBER_PATHS and not self.exhausted:
            self.lane.event(MEMBER_PATH_BUDGET_EXHAUSTED, limit=MAX_MEMBER_PATHS)
        aliased = self.unknown_children | self.escapes | self.replaced
        entries: list[dict[str, Any]] = []
        recorded = 0
        for key in sorted(keys, key=lambda item: item[1])[:MAX_MEMBER_PATHS]:
            entry: dict[str, Any] = {"path": list(key[1])}
            if key in self.overflow:
                entry["state"] = "overflow"
            elif key in self.poisoned:
                entry["state"] = "blocked"
            elif self.writes.get(key):
                found = self.lookup(key, through_with=True)
                if found is None or not found.writes:
                    entry["state"] = "blocked"
                else:
                    writes = self._link_writes(key, found)
                    size = sum(len(json.dumps(item["program"], sort_keys=True)) for item in writes or ())
                    if writes is None:
                        entry["opaque"] = True
                    elif recorded + size > MAX_LINK_PROGRAM_CHARS:
                        # The summary stays compact: this path's values are not recorded.
                        entry["state"] = "unrecorded"
                        self.lane.event(MEMBER_PATH_BUDGET_EXHAUSTED, limit=MAX_LINK_PROGRAM_CHARS)
                    else:
                        recorded += size
                        entry["writes"] = writes
            if key in self.object_assignments:
                entry["object"] = True
            if key in aliased:
                entry["aliased"] = True
            if key in self.unknown_children or key in self.receivers or key in self.mutators:
                entry["mutated"] = True
            entries.append(entry)
        return entries, truncated

    def _link_writes(self, key: PathKey, found: _Lookup) -> list[dict[str, Any]] | None:
        """The writes of one path as linkable values, or None when one of them is not linkable.

        Each value is compiled as request values are (:class:`_ReadCompiler` in value mode): a
        read of a global path the file never writes keeps its path (``MEMBER_PATH_READ_KEY``),
        for the linker to resolve from the other scripts of the page. A string, number, boolean,
        null, array or object value is recorded, and a value of mixed kinds (``unknown``) whose
        only unknown operands are such reads; a value that is not a string names its ``kind``.
        Only a string stands in for a URL read (the reader compiled it as an unknown string
        operand): the linker gives the others to header, query and body values alone. An object
        or array the file changes after writing it (:meth:`structure_blocked`) is not linkable.
        """
        writes: list[dict[str, Any]] = []
        for write in sorted(found.writes, key=lambda item: item.offset):
            value = _ReadCompiler(self.lane, values=True).write_value(key, write.value)
            program = value.program
            if (
                program is None or value.kind not in _SUMMARY_WRITE_KINDS
                or (value.kind == "unknown" and _untagged_unresolved(program))
                or program_node_count(program, MAX_PROGRAM_NODES) is None
                or (_structured(program) and self.structure_blocked(key))
            ):
                return None
            item: dict[str, Any] = {
                "line": write.position[0], "column": write.position[1], "program": copy.deepcopy(program),
            }
            if value.kind != "string":
                item["kind"] = value.kind
            if self.member_write(key, write):
                item["member"] = True
            assumptions = sorted(found.assumptions | value.assumptions)
            if assumptions:
                item["analysis_assumptions"] = assumptions
            writes.append(item)
        return writes


class _Compiler:
    """Compile one expression into a :class:`_Value` (bounded, cycle safe).

    In value mode (``values``, for header, query and body values and the writes a member-path
    summary records) ``null`` is a value, and an object or array literal written to a member path
    (:meth:`write_value`), with the literals nested in it, compiles to an ``object`` or ``array``
    program. URL programs never hold those: a URL never takes ``null`` or an object.
    """

    def __init__(self, lane: _Lane, *, values: bool = False, names: Mapping[str, int] | None = None):
        self.lane = lane
        self.syntax = lane.syntax
        self.visits = 0
        self.active: set[int] = set()
        self.values = values
        # The object and array literals that compile to values (value mode).
        self.structures: set[int] = set()
        # The variable each placeholder name stands for (`_Lane.variable_owner`). A second variable
        # of the same name is numbered; ``names`` holds the names the request itself uses.
        self.names: dict[str, int] = dict(names or {})

    def compile(self, node: Any) -> _Value:
        return self.visit(node, 0)

    def placeholder(self, node: Any, token: str = "", *, key: PathKey | None = None) -> _Value:
        """An operand the file does not tell: named ``token`` (the path ``key``) or numbered."""
        owner = key[0] if key is not None else self.lane.variable_owner(node) if token else 0
        if token and self.names.setdefault(token, owner) != owner:
            token = ""
        program: Program = {"op": "placeholder", "token": token, "expr": self.lane.source_text(node)}
        return _Value("unknown", self.named(program, owner), unresolved=True)

    def named(self, program: Program, owner: int) -> Program:
        """A placeholder of a variable ``owner`` declares."""
        return program

    def visit(self, node: Any, depth: int) -> _Value:
        self.syntax.spend()
        self.visits += 1
        node = self.syntax.unwrap(node)
        if not isinstance(node, dict):
            return self.placeholder(node)
        if self.visits > _COMPILE_VISITS or depth > _COMPILE_DEPTH or id(node) in self.active:
            return self.placeholder(node, self.lane.path_token(node))
        self.active.add(id(node))
        try:
            return self._visit(node, depth + 1)
        finally:
            self.active.discard(id(node))

    def _visit(self, node: dict[str, Any], depth: int) -> _Value:
        kind = node.get("type")
        if kind == "Literal":
            return self._literal(node)
        if kind == "TemplateLiteral":
            return self._template(node, depth)
        if kind == "Identifier":
            return self._identifier(node, depth)
        if kind == "MemberExpression":
            return self._member(node, depth)
        if kind == "BinaryExpression":
            return self._binary(node, depth)
        if kind == "LogicalExpression":
            return self._logical(node, depth)
        if kind == "UnaryExpression":
            return self._unary(node, depth)
        if kind == "ConditionalExpression":
            return self.conditional(
                self.visit(node.get("test"), depth), self.visit(node.get("consequent"), depth),
                self.visit(node.get("alternate"), depth),
            )
        if kind == "CallExpression" and not node.get("optional"):
            return self._call(node, depth)
        if kind == "NewExpression":
            return self._new(node, depth)
        if kind == "AssignmentExpression" and node.get("operator") == "=":
            return self.visit(node.get("right"), depth)
        if kind == "SequenceExpression" and node.get("expressions"):
            return self.visit(node["expressions"][-1], depth)
        if kind == "ObjectExpression":
            if id(node) in self.structures:
                return self._object(node, depth)
            return _Value("object", node=node)
        if kind == "ArrayExpression" and id(node) in self.structures:
            return self._array(node, depth)
        return self.placeholder(node)

    # ---------------------------------------------------------------- values

    def write_value(self, key: PathKey, node: Any, depth: int = 0) -> _Value:
        """The value of one write of ``key``: its object or array literal is a value (value mode)."""
        self._take_structure(node)
        return self.visit(node, depth)

    def _take_structure(self, node: Any) -> None:
        target = self.syntax.unwrap(node)
        if self.values and isinstance(target, dict) and target.get("type") in {"ObjectExpression", "ArrayExpression"}:
            self.structures.add(id(target))

    def _member_items(self, nodes: Sequence[Any], depth: int) -> list[_Value] | None:
        values: list[_Value] = []
        for item in nodes:
            self._take_structure(item)
            value = self.visit(item, depth)
            if value.program is None or value.kind not in _VALUE_KINDS:
                return None
            values.append(value)
        return values

    def _object(self, node: dict[str, Any], depth: int) -> _Value:
        """An object literal as a value: plain ``key: value`` members only."""
        keys: list[str] = []
        members: list[Any] = []
        for prop in node.get("properties") or []:
            if (
                not isinstance(prop, dict) or prop.get("type") != "Property" or prop.get("kind") != "init"
                or prop.get("method") or len(keys) >= _MAX_STRUCTURE_ITEMS
            ):
                # A spread, getter, setter or method runs code the value does not reproduce.
                return self.placeholder(node)
            key = self.lane.property_key(prop)
            if key is None or key in _OBJECT_KEYS_CALLED or len(key) > _MAX_TEXT:
                return self.placeholder(node)
            keys.append(key)
            members.append(prop.get("value"))
        values = self._member_items(members, depth)
        if values is None:
            return self.placeholder(node)
        program = {"op": "object", "entries": [[key, value.program] for key, value in zip(keys, values, strict=True)]}
        joined = _joined("object", program, *values)
        return dataclasses.replace(joined, node=node)

    def _array(self, node: dict[str, Any], depth: int) -> _Value:
        """An array literal as a value: no holes and no spread elements."""
        elements = node.get("elements") or []
        if len(elements) > _MAX_STRUCTURE_ITEMS or any(
            not isinstance(item, dict) or item.get("type") == "SpreadElement" for item in elements
        ):
            return self.placeholder(node)
        values = self._member_items(elements, depth)
        if values is None:
            return self.placeholder(node)
        return _joined("array", {"op": "array", "items": [value.program for value in values]}, *values)

    # ---------------------------------------------------------------- leaves

    def _literal(self, node: dict[str, Any]) -> _Value:
        value = node.get("value")
        if node.get("regex") is None and node.get("bigint") is None:
            if type(value) is str and len(value) <= _MAX_TEXT:
                position = _position(node)
                return _Value(
                    "string", {"op": "lit", "text": value},
                    literals=frozenset({position}) if position else frozenset(),
                )
            if type(value) is bool:
                return _Value("boolean", {"op": "not", "of": {"op": "num", "value": 0 if value else 1}})
            if isinstance(value, (int, float)):
                try:
                    # The number JavaScript holds: a safe integer, or the double nearest the literal.
                    number = js_number(float(value))
                except (OverflowError, ProgramEvaluationError):
                    # Infinity (`1e999`) is not reproduced.
                    return self.placeholder(node)
                return _Value("number", {"op": "num", "value": number})
            if value is None and node.get("raw") == "null" and self.values:
                return _Value("null", {"op": "null"})
        return self.placeholder(node)

    def _template(self, node: dict[str, Any], depth: int) -> _Value:
        quasis = node.get("quasis") or []
        expressions = node.get("expressions") or []
        if len(quasis) != len(expressions) + 1:
            return self.placeholder(node)
        items: list[Program] = []
        values: list[_Value] = []
        for index, quasi in enumerate(quasis):
            cooked = ((quasi or {}).get("value") or {}).get("cooked")
            if type(cooked) is not str:
                return self.placeholder(node)
            if cooked:
                items.append({"op": "lit", "text": cooked})
            if index < len(expressions):
                value = self.as_string(self.visit(expressions[index], depth))
                values.append(value)
                items.append(value.program or {})
        return _joined("string", _concat(items), *values)

    def as_string(self, value: _Value) -> _Value:
        """The value of ``ToString(value)`` as a string-producing program."""
        if value.kind == "location":
            return _Value(
                "string", {"op": "loc", "part": "href"}, True, value.unresolved,
                value.assumptions, value.member_path, None, value.literals,
            )
        if value.kind in _STRING_KINDS and value.program is not None:
            return value
        placeholder = {"op": "placeholder", "token": "", "expr": "(object)"}
        return _Value("unknown", placeholder, unresolved=True, assumptions=value.assumptions)

    def _identifier(self, node: dict[str, Any], depth: int) -> _Value:
        lane = self.lane
        identifier = name(node)
        root = lane.global_root(node)
        if root is not None:
            return _root_value(root)
        owner = lane.owner(node)
        if owner is None:
            if identifier in {"undefined", "NaN", "Infinity"}:
                return self.placeholder(node)
            return self.member_value((0, (identifier,)), node, depth)
        if lane.inside_with(node):
            return self.placeholder(node, identifier)
        initial = self.syntax.initializer(node)
        if isinstance(initial, dict):
            if initial.get("type") in _FUNCTION_TYPES or initial.get("type", "").startswith("Class"):
                return self.placeholder(node, identifier)
            if lane.url_object(initial) and not lane.url_binding_unchanged(node):
                # A use such as `u.searchParams.set(...)` changes the URL the request reads.
                return self.placeholder(node, identifier)
            return self.visit(initial, depth)
        branch = lane.branch_binding(node)
        if branch is not None:
            tests, values, fallback = branch
            return self.chain(tests, values, fallback, depth)
        key = lane.static_path(node)
        if key is not None and key[0] == 0:
            return self.member_value(key, node, depth)
        return self.placeholder(node, identifier)

    def chain(
        self, tests: Sequence[dict[str, Any]], values: Sequence[dict[str, Any]],
        fallback: dict[str, Any], depth: int,
    ) -> _Value:
        result = self.visit(fallback, depth)
        for test, value in zip(reversed(tests), reversed(values), strict=True):
            result = self.conditional(self.visit(test, depth), self.visit(value, depth), result)
        return result

    def member_value(self, key: PathKey, node: dict[str, Any], depth: int) -> _Value:
        lane = self.lane
        token = ".".join(key[1])
        found = lane.paths.lookup(key)
        if found is None or not found.writes:
            return self.placeholder(node, token, key=key)
        if any(lane.url_object(write.value) for write in found.writes) and not lane.url_path_unchanged(key):
            # The file changes the `URL` object it wrote there (`api.searchParams.set(...)`).
            return self.placeholder(node, token, key=key)
        result = self._member_writes(key, token, found, node, depth)
        if self.values and result.program is not None and _structured(result.program):
            if lane.paths.structure_blocked(key):
                # The file changes the object or array after writing it.
                return self.placeholder(node, token, key=key)
            # The object may still change through another reference to it.
            return _with_flags(result, assumptions=frozenset({MEMBER_PATH_NOT_ALIASED}))
        return result

    def _member_writes(
        self, key: PathKey, token: str, found: _Lookup, node: dict[str, Any], depth: int,
    ) -> _Value:
        values: list[tuple[_Write, _Value]] = []
        seen: dict[str, int] = {}
        for write in sorted(found.writes, key=lambda item: item.offset):
            value = self.write_value(key, write.value, depth)
            fingerprint = json.dumps(
                [value.kind, value.program, id(value.node) if value.node is not None else None],
                sort_keys=True,
            )
            if fingerprint in seen:
                values[seen[fingerprint]] = (write, value)
                continue
            seen[fingerprint] = len(values)
            values.append((write, value))
        if len(values) == 1:
            return _with_flags(values[0][1], assumptions=found.assumptions, member_path=True)
        if any(value.program is None for _, value in values):
            return self.placeholder(node, token, key=key)
        # Every distinct value is a variant; the last write in source order is the first one.
        ordered = sorted(values, key=lambda item: item[0].offset, reverse=True)
        result = ordered[-1][1]
        for write, value in reversed(ordered[:-1]):
            test = {
                "op": "placeholder", "token": "", "reason": MEMBER_PATH_LAST_WRITE_UNKNOWN,
                "expr": f"last write of {token} is at {write.position[0]}:{write.position[1]}",
            }
            result = self.conditional(_Value("boolean", test), value, result)
        return _with_flags(
            result,
            assumptions=found.assumptions | {MEMBER_PATH_LAST_WRITE_UNKNOWN},
            member_path=True,
        )

    # ---------------------------------------------------------------- operators

    def _binary(self, node: dict[str, Any], depth: int) -> _Value:
        operator = node.get("operator")
        if operator not in {"+", "-"} and operator not in _COMPARE:
            return self.placeholder(node)
        left = self.visit(node.get("left"), depth)
        right = self.visit(node.get("right"), depth)
        if operator == "+":
            if self._is_text(left) or self._is_text(right):
                first, second = self.as_string(left), self.as_string(right)
                return _joined(
                    "string", _concat([first.program or {}, second.program or {}]), first, second,
                )
            if left.kind in {"unknown", "object", "array", "document", "global", "frame"} or (
                right.kind in {"unknown", "object", "array", "document", "global", "frame"}
            ):
                return self.placeholder(node)
            return self._arithmetic("add", node, left, right)
        if left.kind in {"object", "document", "global", "frame", "location"} or right.kind in {
            "object", "document", "global", "frame", "location",
        } or left.program is None or right.program is None:
            return self.placeholder(node)
        if operator == "-":
            if left.kind == "unknown" or right.kind == "unknown":
                return self.placeholder(node)
            return self._arithmetic("sub", node, left, right)
        op, strict = _COMPARE[str(operator)]
        program: Program = {"op": op, "left": left.program, "right": right.program}
        if op in {"eq", "ne"}:
            program["strict"] = strict
        return _joined("boolean", program, left, right, location=False)

    def _is_text(self, value: _Value) -> bool:
        """Whether ``+`` with this operand joins texts."""
        return value.kind in {"string", "location", "url"}

    def _arithmetic(self, op: str, node: dict[str, Any], left: _Value, right: _Value) -> _Value:
        program: Program = {"op": op, "left": left.program, "right": right.program}
        a = (left.program or {}).get("value") if (left.program or {}).get("op") == "num" else None
        b = (right.program or {}).get("value") if (right.program or {}).get("op") == "num" else None
        if type(a) is int and type(b) is int:
            total = a + b if op == "add" else a - b
            if abs(total) > _MAX_SAFE_INTEGER:
                # JavaScript loses integer precision here: the value is not reproduced.
                return self.placeholder(node)
            program = {"op": "num", "value": total}
        return _joined("number", program, left, right)

    def _logical(self, node: dict[str, Any], depth: int) -> _Value:
        operator = node.get("operator")
        left = self.visit(node.get("left"), depth)
        if operator == "??":
            return left if left.kind in _NEVER_NULLISH else self.placeholder(node)
        right = self.visit(node.get("right"), depth)
        if operator not in {"&&", "||"} or left.program is None or right.program is None:
            return self.placeholder(node)
        program = {"op": "and" if operator == "&&" else "or", "left": left.program, "right": right.program}
        kind = left.kind if left.kind == right.kind else "unknown"
        return _joined(kind, program, left, right)

    def _unary(self, node: dict[str, Any], depth: int) -> _Value:
        operator = node.get("operator")
        argument = self.visit(node.get("argument"), depth)
        if operator == "!" and argument.program is not None and argument.kind != "object":
            return _joined("boolean", {"op": "not", "of": argument.program}, argument, location=False)
        if operator in {"-", "+"} and (argument.program or {}).get("op") == "num":
            number = argument.program["value"] if argument.program else 0
            return _Value("number", {"op": "num", "value": -number if operator == "-" else number})
        return self.placeholder(node)

    def conditional(self, test: _Value, then: _Value, other: _Value) -> _Value:
        if then.program is not None and then.program == other.program and then.kind == other.kind:
            return _joined(then.kind, then.program, then, other)
        if test.program is None or then.program is None or other.program is None:
            if then.kind == "object" and then.node is other.node:
                return then
            placeholder = {"op": "placeholder", "token": "", "expr": "(conditional)"}
            return _Value("unknown", placeholder, unresolved=True)
        kind = then.kind if then.kind == other.kind else "unknown"
        program = {"op": "cond", "test": test.program, "then": then.program, "else": other.program}
        return _Value(
            kind,
            program,
            location=then.location or other.location,
            unresolved=test.unresolved or then.unresolved or other.unresolved,
            assumptions=test.assumptions | then.assumptions | other.assumptions,
            member_path=test.member_path or then.member_path or other.member_path,
            literals=then.literals | other.literals,
        )

    # ---------------------------------------------------------------- members and calls

    def _member(self, node: dict[str, Any], depth: int) -> _Value:
        lane = self.lane
        if node.get("optional"):
            return self.placeholder(node, lane.path_token(node))
        key = lane.static_path(node)
        if key is not None:
            found = lane.paths.lookup(key)
            if found is not None:
                return self.member_value(key, node, depth)
        target = self.visit(node.get("object"), depth)
        prop = lane.static_key(node)
        token = lane.path_token(node)
        if prop is None:
            index = self.visit(node.get("property"), depth)
            if target.kind in {"string", "array"} and index.kind == "number" and target.program and index.program:
                program = {"op": "index", "of": target.program, "index": index.program}
                return _joined("string", program, target, index)
            return self.placeholder(node, token)
        kind = target.kind
        if kind == "global":
            if prop in {"location", "document", "origin"} | _GLOBAL_OBJECTS | _FRAMES:
                return _with_flags(_root_value(prop), assumptions=target.assumptions)
            return self.placeholder(node, token)
        if kind == "frame":
            if prop == "location":
                return _with_flags(_Value("location"), assumptions=target.assumptions)
            if prop == "document":
                return _with_flags(_Value("document"), assumptions=target.assumptions)
            return self.placeholder(node, token)
        if kind == "document":
            if prop == "location":
                return _with_flags(_Value("location"), assumptions=target.assumptions)
            if prop in {"URL", "documentURI"}:
                return _Value("string", {"op": "loc", "part": "href"}, True, assumptions=target.assumptions)
            if prop == "baseURI":
                return _Value("string", {"op": "loc", "part": "baseURI"}, True, assumptions=target.assumptions)
            return self.placeholder(node, token)
        if kind == "location":
            if prop in _LOCATION_PARTS:
                return _Value(
                    "string", {"op": "loc", "part": prop}, True, target.unresolved,
                    target.assumptions, target.member_path,
                )
            return self.placeholder(node, token)
        if kind == "url" and prop in _LOCATION_PARTS and target.program is not None:
            return _joined("string", {"op": "prop", "of": target.program, "part": prop}, target)
        if kind in {"string", "array"} and target.program is not None:
            if prop == "length":
                return _joined("number", {"op": "len", "of": target.program}, target)
            element = js_array_index(prop)
            if element is not None:
                indexed: Program = {"op": "index", "of": target.program, "index": element}
                return _joined("string", indexed, target)
        if kind == "object" and target.node is not None:
            value = lane.object_property(target.node, prop)
            if value is not None:
                return _with_flags(
                    self.visit(value, depth), assumptions=target.assumptions,
                    member_path=target.member_path,
                )
        return self.placeholder(node, token)

    def _call(self, node: dict[str, Any], depth: int) -> _Value:
        lane = self.lane
        callee = self.syntax.unwrap(node.get("callee"))
        args = node.get("arguments") or []
        if not isinstance(callee, dict) or any(
            not isinstance(arg, dict) or arg.get("type") == "SpreadElement" for arg in args
        ):
            return self.placeholder(node)
        if callee.get("type") == "Identifier" and name(callee) == "String" and len(args) == 1 and (
            lane.global_identifier(callee)
        ):
            return self.as_string(self.visit(args[0], depth))
        encode = {spelled: short for short, spelled in ENCODE_FUNCTIONS.items()}.get(name(callee))
        if callee.get("type") == "Identifier" and encode is not None and len(args) == 1 and (
            lane.global_identifier(callee)
        ):
            text = self.as_string(self.visit(args[0], depth))
            if text.program is None or (
                text.unresolved and not text.location and not _tagged_reads(text.program)
            ):
                # Nothing of it is known: the call stays one placeholder, as any other call.
                return self.placeholder(node)
            return _joined("string", {"op": "encode", "fn": encode, "of": text.program}, text)
        if callee.get("type") != "MemberExpression" or callee.get("optional"):
            return self.placeholder(node)
        method = lane.static_key(callee)
        receiver = self.visit(callee.get("object"), depth)
        if method is None or receiver.program is None and receiver.kind != "location":
            return self.placeholder(node)
        if receiver.kind == "location":
            if method == "toString" and not args:
                return self.as_string(receiver)
            return self.placeholder(node)
        if receiver.kind == "url":
            if method in {"toString", "toJSON"} and not args:
                return _joined("string", {"op": "prop", "of": receiver.program, "part": "href"}, receiver)
            return self.placeholder(node)
        if receiver.kind == "number" and method == "toString" and not args:
            return _joined("string", {"op": "concat", "items": [receiver.program]}, receiver)
        if receiver.kind == "array" and method == "slice" and len(args) <= 2:
            values = [self.visit(arg, depth) for arg in args]
            if all(value.program is not None for value in values):
                program = {"op": "slice", "of": receiver.program, "args": [v.program for v in values]}
                return _joined("array", program, receiver, *values)
            return self.placeholder(node)
        if receiver.kind not in {"string", "unknown"} or (
            receiver.kind == "unknown" and not receiver.location and not self._is_text(receiver)
        ):
            return self.placeholder(node)
        # The receiver is a string value (a location part or a composed string): a primitive.
        if self.syntax.builtin_method_replaced("String", method, receiver_kind="primitive"):
            return self.placeholder(node)
        return self._string_method(node, receiver, method, args, depth)

    def _string_method(
        self, node: dict[str, Any], receiver: _Value, method: str, args: list[dict[str, Any]],
        depth: int,
    ) -> _Value:
        of = receiver.program
        if method in _STRING_METHOD_KINDS and len(args) <= 2:
            values = [self.visit(arg, depth) for arg in args]
            if any(value.program is None or value.kind == "object" for value in values):
                return self.placeholder(node)
            call: Program = {"op": method, "of": of, "args": [value.program for value in values]}
            kind = _STRING_METHOD_KINDS[method]
            return _joined(
                kind, call, receiver, *values,
                location=receiver.location if kind == "string" else False,
            )
        if method == "split" and 1 <= len(args) <= 2:
            separator = self.visit(args[0], depth)
            limit = self.visit(args[1], depth) if len(args) == 2 else None
            if (separator.program or {}).get("op") != "lit" or (
                limit is not None and (limit.program or {}).get("op") != "num"
            ):
                return self.placeholder(node)
            program: Program = {"op": "split", "of": of, "sep": (separator.program or {})["text"]}
            if limit is not None and limit.program is not None:
                program["limit"] = limit.program["value"]
            return _joined("array", program, receiver)
        if method == "replace" and len(args) == 2:
            pattern = self._pattern(args[0], depth)
            replacement = self.visit(args[1], depth)
            if pattern is None or (replacement.program or {}).get("op") != "lit":
                return self.placeholder(node)
            program = {
                "op": "replace", "of": of, "pattern": pattern,
                "with": (replacement.program or {})["text"],
            }
            return _joined("string", program, receiver)
        if method in {"toLowerCase", "toUpperCase"} and not args:
            return _joined("string", {"op": "lower" if method == "toLowerCase" else "upper", "of": of}, receiver)
        if method in {"toString", "valueOf"} and not args:
            return receiver
        if method == "concat":
            values = [self.as_string(self.visit(arg, depth)) for arg in args]
            return _joined("string", _concat([of or {}, *(value.program or {} for value in values)]), receiver, *values)
        return self.placeholder(node)

    def _pattern(self, node: dict[str, Any], depth: int) -> str | dict[str, str] | None:
        node = self.syntax.unwrap(node)
        if not isinstance(node, dict):
            return None
        regex = node.get("regex")
        if isinstance(regex, dict):
            source, flags = regex.get("pattern"), regex.get("flags", "")
            if not isinstance(source, str) or not isinstance(flags, str) or len(source) > MAX_REGEX_LENGTH:
                return None
            try:
                convert_js_regex(source, flags)
            except ProgramEvaluationError:
                # Outside the supported JavaScript subset: the call stays a placeholder.
                return None
            return {"regex": source, "flags": flags}
        value = self.visit(node, depth)
        program = value.program or {}
        return program["text"] if program.get("op") == "lit" else None

    def _new(self, node: dict[str, Any], depth: int) -> _Value:
        callee = self.syntax.unwrap(node.get("callee"))
        args = node.get("arguments") or []
        if (
            not isinstance(callee, dict) or callee.get("type") != "Identifier"
            or name(callee) != "URL" or not self.lane.global_identifier(callee)
            or not 1 <= len(args) <= 2
            or any(not isinstance(arg, dict) or arg.get("type") == "SpreadElement" for arg in args)
        ):
            return self.placeholder(node)
        relative = self.visit(args[0], depth)
        if len(args) == 1:
            if relative.kind == "location" or relative.program == {"op": "loc", "part": "href"}:
                # `new URL(location.href)` is the page location itself (F-03 §5.2).
                return _Value(
                    "location", None, True, relative.unresolved, relative.assumptions,
                    relative.member_path,
                )
            text = self.as_string(relative)
            return _joined("url", {"op": "url", "rel": text.program}, text)
        base = self.as_string(self.visit(args[1], depth))
        text = self.as_string(relative)
        value = _joined("url", {"op": "url", "rel": text.program, "base": base.program}, text, base)
        position = _position(node)
        if base.location and position is not None:
            # The relative reference is a piece of this URL (F03-6), wherever a clue anchors it.
            value = _Value(
                value.kind, value.program, value.location, value.unresolved, value.assumptions,
                value.member_path, value.node, value.literals | {position},
            )
        return value


class _PathCompiler(_Compiler):
    """Compile a request URL writing in the global paths this file gives a known text.

    ``open_exprs`` are the operands of the URL the reconstruction could not read. A global path one
    of them reads is written in only as a string known in full, as a value of another file is
    (:mod:`correlator.member_path_linker`); it stays the named placeholder it is otherwise.
    ``open_paths`` collects these paths: another call of the same request may spell one of them
    otherwise (``window.CFG.api`` and ``CFG.api``).
    """

    def __init__(
        self, lane: _Lane, open_exprs: Sequence[str], names: Mapping[str, int], open_paths: set[tuple[str, ...]],
    ):
        super().__init__(lane, names=names)
        self.open_exprs = open_exprs
        self.open_paths = open_paths
        # The paths written in, each with the position of its (first) write.
        self.resolved: dict[tuple[str, ...], tuple[int, int]] = {}

    def _identifier(self, node: dict[str, Any], depth: int) -> _Value:
        value = super()._identifier(node, depth)
        token = name(node)
        if value.program is not None and value.program.get("op") == "placeholder" and (
            token and self.names.get(token) == self.lane.variable_owner(node)
        ):
            # ``const id = getId()``: the request already names this value after its variable.
            return self.placeholder(node, token)
        return value

    def member_value(self, key: PathKey, node: dict[str, Any], depth: int) -> _Value:
        value = super().member_value(key, node, depth)
        text = self.lane.source_text(node)
        if key[0] == 0 and any(text in expr for expr in self.open_exprs):
            self.open_paths.add(key[1])
        if key[0] != 0 or key[1] not in self.open_paths:
            return value
        if value.program is None or value.kind != "string" or value.unresolved or value.location:
            return self.placeholder(node, ".".join(key[1]), key=key)
        found = self.lane.paths.lookup(key)
        if found is not None and found.writes:
            self.resolved[key[1]] = found.writes[0].position
        return value


class _ReadCompiler(_Compiler):
    """Compile a request URL keeping its reads of global member paths the file never writes.

    The plain compiler turns such a read into an anonymous placeholder. Here it is a placeholder
    that carries the path under ``MEMBER_PATH_READ_KEY``, so the cross-asset linker can put in the
    value another asset of the page writes (F-03 §9.1 item 4). A path the file writes or poisons
    resolves, or stays unresolved, exactly as it does in-file: the file's own writes take
    precedence. A read inside a ``with`` body has no static path and is never a member-path read;
    elsewhere a ``with`` statement blocks only the paths its body may write (``with_writes``).
    A placeholder named after a variable of the file carries ``LOCAL_NAME_KEY``: the same name in
    another file is another variable.
    """

    def __init__(self, lane: _Lane, *, values: bool = False, names: Mapping[str, int] | None = None):
        super().__init__(lane, values=values, names=names)
        self.reads: list[tuple[tuple[str, ...], dict[str, Any]]] = []

    def _is_text(self, value: _Value) -> bool:
        # Another file's value is put into a URL only when every write of the path is a text.
        return super()._is_text(value) or not self.values and MEMBER_PATH_READ_KEY in (value.program or {})

    def named(self, program: Program, owner: int) -> Program:
        return {**program, LOCAL_NAME_KEY: True} if program["token"] and owner else program

    def member_value(self, key: PathKey, node: dict[str, Any], depth: int) -> _Value:
        read = self._global_read(key, node)
        return read if read is not None else super().member_value(key, node, depth)

    def _member(self, node: dict[str, Any], depth: int) -> _Value:
        if not node.get("optional"):
            key = self.lane.static_path(node)
            if key is not None:
                read = self._global_read(key, node)
                if read is not None:
                    return read
        return super()._member(node, depth)

    def _global_read(self, key: PathKey, node: dict[str, Any]) -> _Value | None:
        scope, path = key
        if scope != 0 or not path or self.lane.paths.lookup(key, through_with=True) is not None:
            return None
        self.reads.append((path, node))
        program = {
            "op": "placeholder", "token": ".".join(path), "expr": self.lane.source_text(node),
            MEMBER_PATH_READ_KEY: list(path),
        }
        return _Value("unknown", program, unresolved=True)


class _IdentityCompiler(_ReadCompiler):
    """Compile a request URL keeping every global path it reads, also those this file writes."""

    def _global_read(self, key: PathKey, node: dict[str, Any]) -> _Value | None:
        scope, path = key
        if scope != 0 or not path:
            return None
        self.reads.append((path, node))
        return _Value("unknown", {"op": "placeholder", MEMBER_PATH_READ_KEY: list(path)}, unresolved=True)


def _root_value(root: str) -> _Value:
    if root in _GLOBAL_OBJECTS:
        return _Value("global")
    if root in _FRAMES:
        return _Value("frame", assumptions=frozenset({SAME_DOCUMENT_LOCATION}))
    if root == "location":
        return _Value("location", location=True)
    if root == "document":
        return _Value("document")
    return _Value("string", {"op": "loc", "part": "origin"}, location=True)


def _program_items(program: Program | None) -> list[Program]:
    """The pieces of a composed text, in order, without an empty literal."""
    if program is None:
        return []
    items = program["items"] if program.get("op") == "concat" else [program]
    return [item for item in items if item.get("op") != "lit" or item.get("text")]


def without_end_slash(program: Program) -> Program | None:
    """``program`` without the `/` its text ends in; None when that depends on the page.

    A read another script's value replaces is marked instead (``BASE_URL_END_KEY``).
    """
    op = program.get("op")
    if op == "lit":
        return {"op": "lit", "text": str(program.get("text") or "").rstrip("/")}
    if op == "placeholder":
        return {**program, BASE_URL_END_KEY: True} if MEMBER_PATH_READ_KEY in program else program
    if op == "cond":
        then, other = without_end_slash(program["then"]), without_end_slash(program["else"])
        return None if then is None or other is None else {**program, "then": then, "else": other}
    if op == "concat" and program["items"]:
        end = without_end_slash(program["items"][-1])
        return None if end is None else {**program, "items": [*program["items"][:-1], end]}
    return program if program == {"op": "loc", "part": "origin"} else None


def _concat(items: Sequence[Program]) -> Program:
    flat: list[Program] = []
    for item in items:
        for piece in item["items"] if item.get("op") == "concat" else [item]:
            if piece.get("op") == "lit" and flat and flat[-1].get("op") == "lit":
                flat[-1] = {"op": "lit", "text": flat[-1]["text"] + piece["text"]}
            elif piece.get("op") != "lit" or piece.get("text"):
                flat.append(piece)
    return {"op": "concat", "items": flat}


# ------------------------------------------------------------------------------------------------
# Rendering: templates, parts, variants


@dataclass(frozen=True)
class _Part:
    """A template piece: a literal, a named location part, or a placeholder.

    A placeholder without ``token`` is numbered (``expr#N``) when the template is finished, in
    order of appearance; ``key`` identifies the program node it stands for.
    """

    kind: str
    text: str = ""
    token: str = ""
    expr: str = ""
    key: int = 0
    reason: str = ""
    candidates: tuple[str, ...] = ()
    context: bool = False
    derived: str = ""

    def name(self) -> str:
        if self.kind == "location":
            return "document.baseURI" if self.token == "baseURI" else "location." + self.token
        return self.token


@dataclass
class _Rendered:
    """A rendered URL program.

    ``location_named``: the template spells a part of the page address. ``location_encoded``: it
    only reads one inside an encoding (`"/x?next=" + encodeURIComponent(location.href)`), behind
    literal text of the page's own host.
    """

    template: str
    dollar: str
    parts: list[dict[str, Any]]
    parts_truncated: bool
    variants: list[dict[str, str]]
    variants_truncated: bool
    program: Program | None
    placeholders: list[dict[str, Any]]
    location_named: bool
    location_encoded: bool = False
    lead: str = ""
    lead_text: str = ""
    path_literal: bool = False
    spaced_literal: bool = False
    lead_named: bool = False
    location_parts: frozenset[str] = frozenset()


def _display(node: Any) -> str:
    """JavaScript-like text of a program node (conditions, placeholder expressions)."""
    if not isinstance(node, dict):
        return "?"
    op = node.get("op")
    if op == "lit":
        return json.dumps(node.get("text"), ensure_ascii=False)
    if op == "num":
        return _number_text(node.get("value"))
    if op == "null":
        return "null"
    if op == "loc":
        return "document.baseURI" if node.get("part") == "baseURI" else f"location.{node.get('part')}"
    if op == "placeholder":
        return str(node.get("expr") or node.get("token") or "?")
    if op == "array":
        return "[" + ", ".join(_display(item) for item in node.get("items") or []) + "]"
    if op == "object":
        return "{" + ", ".join(
            f"{json.dumps(entry[0], ensure_ascii=False)}: {_display(entry[1])}"
            for entry in node.get("entries") or [] if isinstance(entry, list) and len(entry) == 2
        ) + "}"
    if op == "encode":
        function = ENCODE_FUNCTIONS.get(str(node.get("fn")), "encode")
        return f"{function}({_display(node.get('of'))})"
    if op == "concat":
        return " + ".join(_display(item) for item in node.get("items") or [])
    if op == "cond":
        return f"({_display(node.get('test'))} ? {_display(node.get('then'))} : {_display(node.get('else'))})"
    if op in {"add", "sub"}:
        sign = "+" if op == "add" else "-"
        return f"({_display(node.get('left'))} {sign} {_display(node.get('right'))})"
    if op in {"gt", "ge", "lt", "le", "eq", "ne"}:
        symbol = {"gt": ">", "ge": ">=", "lt": "<", "le": "<="}.get(str(op))
        if symbol is None:
            strict = node.get("strict", True)
            symbol = ("===" if strict else "==") if op == "eq" else ("!==" if strict else "!=")
        return f"{_display(node.get('left'))} {symbol} {_display(node.get('right'))}"
    if op == "not":
        inner = node.get("of") or {}
        if inner.get("op") == "num":
            return "false" if inner.get("value") else "true"
        return f"!({_display(inner)})"
    if op in {"and", "or"}:
        return f"({_display(node.get('left'))} {'&&' if op == 'and' else '||'} {_display(node.get('right'))})"
    if op == "url":
        base = f", {_display(node.get('base'))}" if "base" in node else ""
        return f"new URL({_display(node.get('rel'))}{base})"
    receiver = _display(node.get("of"))
    if " " in receiver and not receiver.startswith("("):
        receiver = f"({receiver})"
    if op == "prop":
        return f"{receiver}.{node.get('part')}"
    if op == "len":
        return receiver + ".length"
    if op == "index":
        index = node.get("index")
        return f"{receiver}[{index if isinstance(index, int) else _display(index)}]"
    if op == "split":
        limit = f", {node['limit']}" if "limit" in node else ""
        return f"{receiver}.split({json.dumps(node.get('sep'), ensure_ascii=False)}{limit})"
    if op == "replace":
        pattern = node.get("pattern")
        shown = (
            f"/{pattern.get('regex')}/{pattern.get('flags', '')}" if isinstance(pattern, dict)
            else json.dumps(pattern, ensure_ascii=False)
        )
        return f"{receiver}.replace({shown}, {json.dumps(node.get('with'), ensure_ascii=False)})"
    if op in {"lower", "upper"}:
        return receiver + (".toLowerCase()" if op == "lower" else ".toUpperCase()")
    args = ", ".join(_display(arg) for arg in node.get("args") or [])
    return f"{receiver}.{op}({args})"


def _number_text(value: Any) -> str:
    """A program number as JavaScript spells it (`0.00005`, `1e+21`)."""
    if type(value) in {int, float}:
        return js_number_to_string(value)
    return str(value)


def _structured(program: Program) -> bool:
    """Whether a program builds an array or object value."""
    return any(node.get("op") in _STRUCTURE_OPS for node in _program_nodes(program))


def _tagged_reads(program: Program) -> set[tuple[str, ...]]:
    """The global paths a program reads that its file never writes (``MEMBER_PATH_READ_KEY``)."""
    return {
        tuple(node[MEMBER_PATH_READ_KEY]) for node in _program_nodes(program)
        if node.get("op") == "placeholder" and isinstance(node.get(MEMBER_PATH_READ_KEY), list)
    }


def _untagged_unresolved(program: Program) -> bool:
    """Whether a program has an operand it could not read that is not a global path read."""
    return any(
        node.get("op") == "placeholder" and node.get("reason") != MEMBER_PATH_LAST_WRITE_UNKNOWN
        and not isinstance(node.get(MEMBER_PATH_READ_KEY), list)
        for node in _program_nodes(program)
    )


def _named_location(node: Program) -> str | None:
    """The location-fragment name of a program node, if it has one (F-03 §5.3)."""
    op = node.get("op")
    if op == "loc":
        return str(node.get("part"))
    raw_of = node.get("of")
    of: dict[str, Any] = raw_of if isinstance(raw_of, dict) else {}
    if op == "replace" and of == {"op": "loc", "part": "pathname"} and node.get("with") == "" and (
        node.get("pattern") == _TRIM_SLASHES
    ):
        return 'pathname|trim("/")'
    if op == "replace" and of == {"op": "loc", "part": "href"} and node.get("with") == "" and (
        node.get("pattern") == _STRIP_QUERY_HASH
    ):
        return "documentUrl"
    if op == "index" and node.get("index") == 0 and of.get("op") == "split" and "limit" not in of and (
        of.get("of") == {"op": "loc", "part": "href"} and of.get("sep") in {"#", "?"}
    ):
        return "documentUrl"
    return None


def _merge_literals(parts: list[_Part]) -> list[_Part]:
    merged: list[_Part] = []
    for part in parts:
        if part.kind == "literal":
            if not part.text:
                continue
            if merged and merged[-1].kind == "literal":
                merged[-1] = _Part("literal", merged[-1].text + part.text)
                continue
        merged.append(part)
    return merged


def _normalize(parts: list[_Part]) -> list[_Part]:
    """Fold `protocol + "//" + host` (or `hostname + ":" + port`) into `origin` (F-03 §5.3)."""
    parts = _merge_literals(parts)
    result: list[_Part] = []
    index = 0
    while index < len(parts):
        window = parts[index : index + 5]
        if (
            len(window) >= 3 and window[0] == _Part("location", token="protocol")
            and window[1] == _Part("literal", "//")
        ):
            if window[2] == _Part("location", token="host"):
                result.append(_Part("location", token="origin"))
                index += 3
                continue
            if len(window) == 5 and window[2] == _Part("location", token="hostname") and (
                window[3] == _Part("literal", ":") and window[4] == _Part("location", token="port")
            ):
                result.append(_Part("location", token="origin"))
                index += 5
                continue
        result.append(parts[index])
        index += 1
    return _merge_literals(result)


def _template_text(parts: Sequence[_Part], *, dollar: bool) -> str:
    opening, closing = ("${", "}") if dollar else ("{{", "}}")
    return "".join(
        part.text if part.kind == "literal" else opening + part.name() + closing for part in parts
    )


def _optional_port(node: Any) -> bool:
    """`(location.port ? ":" + location.port : "")`: the port part of the page origin."""
    if not isinstance(node, dict) or node.get("op") != "cond":
        return False
    port = {"op": "loc", "part": "port"}
    test = node.get("test")
    tested = test == port or (
        isinstance(test, dict) and test.get("op") == "ne" and test.get("left") == port
        and test.get("right") == {"op": "lit", "text": ""}
    )
    then = node.get("then")
    return tested and node.get("else") == {"op": "lit", "text": ""} and then == {
        "op": "concat", "items": [{"op": "lit", "text": ":"}, port],
    }


def _fold_origin(program: Program) -> Program:
    """Replace `protocol + "//" + hostname + (port ? ":" + port : "")` by the equal `origin`."""
    for node in _program_nodes(program):
        items = node.get("items") if node.get("op") == "concat" else None
        if not isinstance(items, list):
            continue
        index = 0
        while index + 3 < len(items):
            if (
                items[index] == {"op": "loc", "part": "protocol"}
                and items[index + 1] == {"op": "lit", "text": "//"}
                and items[index + 2] == {"op": "loc", "part": "hostname"}
                and _optional_port(items[index + 3])
            ):
                items[index : index + 4] = [{"op": "loc", "part": "origin"}]
            index += 1
    return program


def _common_prefix(first: str, second: str) -> str:
    """The longest common prefix of two literals that ends at a path separator."""
    size = 0
    for left, right in zip(first, second, strict=False):
        if left != right:
            break
        size += 1
    return first[: first.rfind("/", 0, size) + 1]


def _common_suffix(first: str, second: str) -> str:
    """The longest common suffix of two literals that starts at a path-segment boundary."""
    size = 0
    for left, right in zip(reversed(first), reversed(second), strict=False):
        if left != right:
            break
        size += 1
    for length in range(size, 0, -1):
        suffix = first[len(first) - length :]
        if suffix.startswith("/") or all(
            len(text) == length or text[len(text) - length - 1] == "/" for text in (first, second)
        ):
            return suffix
    return ""


def _constant_text(node: Program) -> str | None:
    """The text of an expression that reads no page location, URL or unknown operand, if any."""
    for child in _program_nodes(node):
        if child.get("op") in {"loc", "url", "prop", "placeholder"}:
            return None
    if program_node_count(node, MAX_PROGRAM_NODES) is None:
        return None
    return evaluate_program(node, _NO_PAGE)


def _derived_part(node: Program) -> str:
    """The first page-location part an expression reads, if any."""
    for child in _program_nodes(node):
        if child.get("op") == "loc":
            return str(child.get("part"))
    return ""


def lane_event(reason: str, *, limit: int) -> dict[str, Any]:
    """The analysis note of one lane reason (README §6): the finding is kept, the limit is named."""
    return {
        "component": LANE_COMPONENT, "phase": LANE_REASONS[reason], "reason": reason,
        "partial_results": True, "coverage_preserved": True, "limit": limit,
    }


class _EventSink(Protocol):
    def event(self, reason: str, *, limit: int) -> None: ...


class _CollectedEvents:
    """The lane events of a rendering outside a lane run (the cross-asset linker)."""

    def __init__(self) -> None:
        self.events: list[dict[str, Any]] = []

    def event(self, reason: str, *, limit: int) -> None:
        event = lane_event(reason, limit=limit)
        if event not in self.events:
            self.events.append(event)


class _Renderer:
    """Render one finding's program: representative template, parts, variants, placeholders."""

    def __init__(self, lane: _EventSink):
        self.lane = lane
        self.numbers: dict[int, str] = {}
        self.placeholders: dict[str, dict[str, Any]] = {}
        self.context_key: int | None = None

    def add_placeholder(self, part: _Part) -> None:
        key = "{{" + part.token + "}}"
        if key in self.placeholders or len(self.placeholders) >= MAX_PLACEHOLDERS:
            return
        self.placeholders[key] = {
            "token": key,
            "expr": part.expr[:_EXPR_PREVIEW],
            "reason": part.reason or "unresolved_operand",
            "candidates": list(part.candidates)[:MAX_CANDIDATES],
        }

    def finish(self, parts: list[_Part]) -> list[_Part]:
        """Name the placeholders of a finished template (contextPath first, then ``expr#N``)."""
        finished: list[_Part] = []
        for part in parts:
            if part.kind == "placeholder" and not part.token:
                if part.context and self.context_key in {None, part.key}:
                    self.context_key = part.key
                    token = "contextPath"
                else:
                    token = self.numbers.setdefault(part.key, f"expr#{len(self.numbers) + 1}")
                part = _Part(
                    "placeholder", token=token, expr=part.expr, key=part.key, reason=part.reason,
                    candidates=part.candidates, context=part.context, derived=part.derived,
                )
            if part.kind == "placeholder":
                self.add_placeholder(part)
            finished.append(part)
        return finished

    def leaf(self, node: Program) -> list[_Part]:
        op = node.get("op")
        if op == "lit":
            return [_Part("literal", str(node.get("text", "")))]
        if op == "num":
            return [_Part("literal", _number_text(node.get("value")))]
        constant = _constant_text(node)
        if constant is not None:
            # A value that reads nothing (`encodeURIComponent("a b")`) is the text it yields.
            return [_Part("literal", constant)]
        named = _named_location(node)
        if named is not None:
            return [_Part("location", token=named)]
        if op in {"url", "prop"}:
            url = node if op == "url" else node.get("of") or {}
            rel = url.get("rel") or {}
            base = url.get("base") or {}
            text = rel.get("text") if rel.get("op") == "lit" else None
            if (
                url.get("op") == "url" and (op == "url" or node.get("part") == "href")
                and isinstance(text, str) and text.startswith("/") and not text.startswith("//")
                and base.get("op") == "loc" and base.get("part") in {"href", "origin"}
            ):
                return [_Part("location", token="origin"), _Part("literal", text)]
        if op == "placeholder":
            return [_Part(
                "placeholder", token=str(node.get("token") or ""), expr=str(node.get("expr") or ""),
                key=id(node), reason=str(node.get("reason") or "unresolved_operand"),
            )]
        reads_location = any(child.get("op") == "loc" for child in _program_nodes(node))
        return [_Part(
            "placeholder", expr=_display(node), key=id(node),
            reason="location_expression" if reads_location else "unresolved_operand",
            derived=_derived_part(node),
        )]

    def parts(self, node: Program, choices: Iterator[bool] | None, conditions: list[str] | None) -> list[_Part]:
        op = node.get("op")
        if op == "concat":
            return [part for item in node.get("items") or [] for part in self.parts(item, choices, conditions)]
        if op == "cond":
            if choices is not None:
                truth = next(choices)
                if conditions is not None:
                    shown = _display(node.get("test"))
                    conditions.append(shown if truth else f"!({shown})")
                return self.parts(node["then" if truth else "else"], choices, conditions)
            return self.branches(node)
        return self.leaf(node)

    def branches(self, node: Program) -> list[_Part]:
        """One representative for both branches: their common parts around one placeholder."""
        then = _merge_literals(self.parts(node["then"], None, None))
        other = _merge_literals(self.parts(node["else"], None, None))
        prefix: list[_Part] = []
        while then and other and then[0] == other[0]:
            prefix.append(then.pop(0))
            other.pop(0)
        if then and other and then[0].kind == other[0].kind == "literal":
            common = _common_prefix(then[0].text, other[0].text)
            if common:
                prefix.append(_Part("literal", common))
                then = [_Part("literal", then[0].text[len(common) :]), *then[1:]]
                other = [_Part("literal", other[0].text[len(common) :]), *other[1:]]
                then, other = _merge_literals(then), _merge_literals(other)
        suffix: list[_Part] = []
        while then and other and then[-1] == other[-1]:
            suffix.insert(0, then.pop())
            other.pop()
        if then and other and then[-1].kind == other[-1].kind == "literal":
            common = _common_suffix(then[-1].text, other[-1].text)
            if common:
                suffix.insert(0, _Part("literal", common))
                then = [*then[:-1], _Part("literal", then[-1].text[: len(then[-1].text) - len(common)])]
                other = [*other[:-1], _Part("literal", other[-1].text[: len(other[-1].text) - len(common)])]
                then, other = _merge_literals(then), _merge_literals(other)
        if not then and not other:
            return prefix + suffix
        sides = [then, other]
        candidates = tuple(
            _template_text(side, dollar=False) for side in sides
            if all(part.kind != "placeholder" or part.token for part in side)
        )
        pathname = any(
            (part.kind == "location" and part.token.startswith("pathname"))
            or part.derived == "pathname"
            for part in then + other
        )
        context = pathname and (not then or not other) and (
            _template_text(then or other, dollar=False).endswith("/")
        )
        placeholder = _Part(
            "placeholder", expr=_display(node), key=id(node), reason="location_condition",
            candidates=candidates, context=context, derived=_derived_part(node),
        )
        return [*prefix, placeholder, *suffix]

    def render(self, value: _Value) -> _Rendered:
        program = _fold_origin(copy.deepcopy(value.program or {}))
        representative = self.finish(_normalize(self.parts(program, None, None)))
        rows, truncated = program_variants(program)
        variants: list[dict[str, str]] = []
        if len(rows) > 1:
            for index, row in enumerate(rows, 1):
                conditions: list[str] = []
                variant = self.finish(_normalize(self.parts(program, iter(row), conditions)))
                variants.append({
                    "id": f"V{index}",
                    "condition": " && ".join(conditions),
                    "template": _template_text(variant, dollar=False),
                })
        if truncated:
            self.lane.event(LOCATION_VARIANTS_TRUNCATED, limit=MAX_VARIANTS)
        for node in _program_nodes(program):
            if node.get("op") == "placeholder" and not node.get("token"):
                node["token"] = self.numbers.setdefault(id(node), f"expr#{len(self.numbers) + 1}")
        stored = program if program_node_count(program, MAX_PROGRAM_NODES) is not None else None
        parts = [
            {"kind": "literal", "text": part.text} if part.kind == "literal"
            else {"kind": "location", "part": part.token} if part.kind == "location"
            else {"kind": "placeholder", "token": "{{" + part.token + "}}", "expr": part.expr[:_EXPR_PREVIEW]}
            for part in representative
        ]
        first = representative[0] if representative else None
        location_named = any(part.kind == "location" for part in representative)
        return _Rendered(
            template=_template_text(representative, dollar=False),
            dollar=_template_text(representative, dollar=True),
            parts=parts[:MAX_PARTS],
            parts_truncated=len(parts) > MAX_PARTS,
            variants=variants,
            variants_truncated=truncated,
            program=stored,
            placeholders=list(self.placeholders.values()),
            location_named=location_named,
            location_encoded=(
                not location_named and first is not None and first.kind == "literal"
                and _ABSOLUTE_LEAD.match(first.text) is None
                and any(node.get("op") == "encode" and _derived_part(node) for node in _program_nodes(program))
            ),
            lead=(
                first.token if first is not None and first.kind == "location"
                else "contextPath" if first is not None and first.token == "contextPath"
                else first.derived if first is not None and first.kind == "placeholder"
                else ""
            ),
            lead_text=first.text if first is not None and first.kind == "literal" else "",
            path_literal=any(_PATH_PIECE.search(text) for text in _value_literals(program)),
            spaced_literal=any(_SPACE.search(text) for text in _value_literals(program)),
            lead_named=first is not None and (first.kind == "location" or first.token == "contextPath"),
            location_parts=frozenset(
                part.token if part.kind == "location" else part.derived
                for part in representative if part.kind == "location" or part.derived
            ),
        )


def _program_nodes(program: Program) -> Iterator[Program]:
    pending: list[Any] = [program]
    while pending:
        node = pending.pop()
        if not isinstance(node, dict):
            continue
        yield node
        for key in ("items", "args"):
            items = node.get(key)
            if isinstance(items, list):
                pending.extend(reversed(items))
        entries = node.get("entries") if node.get("op") == "object" else None
        if isinstance(entries, list):
            pending.extend(
                entry[1] for entry in reversed(entries) if isinstance(entry, list) and len(entry) == 2
            )
        for key in ("else", "then", "test", "right", "left", "base", "rel", "index", "of"):
            child = node.get(key)
            if isinstance(child, dict):
                pending.append(child)


def _value_literals(program: Program) -> Iterator[str]:
    """The literal texts in value positions of a program (not in tests or operation arguments)."""
    pending: list[Any] = [program]
    while pending:
        node = pending.pop()
        if not isinstance(node, dict):
            continue
        op = node.get("op")
        if op == "lit":
            yield str(node.get("text") or "")
        elif op == "concat":
            pending.extend(node.get("items") or [])
        elif op == "cond":
            pending.extend([node.get("then"), node.get("else")])
        elif op == "url":
            pending.append(node.get("rel"))
        elif op == "prop" and node.get("part") == "href":
            pending.append(node.get("of"))


def resolved_url(
    rendered: _Rendered, resolution: str, absolute: list[dict[str, Any]],
) -> dict[str, Any]:
    """A ``ResolvedUrl`` (README §4.2) of a rendered program."""
    result: dict[str, Any] = {
        "template": rendered.template,
        "parts": rendered.parts,
        "resolution": resolution,
        "variants": rendered.variants,
        "variants_truncated": rendered.variants_truncated,
    }
    if rendered.program is not None:
        result["program"] = rendered.program
    result["absolute"] = absolute[:MAX_ABSOLUTE]
    result["absolute_total"] = len(absolute)
    if rendered.parts_truncated:
        result["parts_truncated"] = True
    if rendered.placeholders:
        result["placeholders"] = rendered.placeholders
    return result


# ------------------------------------------------------------------------------------------------
# The lane


class _Lane:
    def __init__(
        self,
        syntax: SourceSyntax,
        ir: IntermediateRepresentation,
        context: AnalysisContext,
        findings: list[Finding],
        engine: RuleEngine | None,
    ):
        self.syntax = syntax
        self.ir = ir
        self.context = context
        self.findings = findings
        self.engine = engine
        self.source = context.source_content
        self.is_module = syntax.is_module()
        self.paths = _MemberTable(self)
        self.events: list[dict[str, Any]] = []
        self.plan = _Plan()
        self._calls: dict[tuple[int, int], list[dict[str, Any]]] | None = None
        self._base_nodes: dict[int, dict[str, Any]] | None = None
        self.with_spans = [
            node_span for node in syntax.nodes_by_type.get("WithStatement", [])
            if (node_span := span(node.get("body"))) is not None
        ]
        self.has_with = bool(syntax.nodes_by_type.get("WithStatement"))
        self.token_offsets = [match.start() for match in _LOCATION_TOKEN.finditer(self.source)]
        self._unchanged_url_bindings: dict[tuple[int, str], bool] = {}
        self._unchanged_url_paths: dict[PathKey, bool] = {}

    def compiler(self) -> _Compiler:
        return _Compiler(self)

    def event(self, reason: str, *, limit: int) -> None:
        event = lane_event(reason, limit=limit)
        if event not in self.events:
            self.events.append(event)

    # ---------------------------------------------------------------- syntax helpers

    def owner(self, node: dict[str, Any]) -> Any:
        scope = self.syntax.scopes.get(id(node))
        return None if scope is None else scope.owner(name(node))

    def _scope_id(self, owner: Any) -> int:
        """The first item of a :data:`PathKey`: 0 for a global variable."""
        return 0 if owner is None or owner is self.syntax.root_scope and not self.is_module else id(owner)

    def variable_owner(self, node: Any) -> int:
        """The scope declaring the variable a static path starts at (0: a global one)."""
        chain = self._chain(node)
        return self._scope_id(self.owner(chain[0])) if chain is not None else 0

    def request_names(self, finding: Finding, call: dict[str, Any]) -> dict[str, int]:
        """The variable each placeholder name of a request stands for where the request is made."""
        reconstruction = finding.metadata.get("request_reconstruction")
        listed = reconstruction.get("placeholders") if isinstance(reconstruction, dict) else None
        scope = self.syntax.scopes.get(id(call))
        names: dict[str, int] = {}
        for item in listed if isinstance(listed, list) else ():
            token = item.get("token") if isinstance(item, dict) else None
            path = token[2:-2] if isinstance(token, str) else ""
            if scope is None or not _STATIC_PATH_EXPR.fullmatch(path):
                continue
            names[path] = self._scope_id(scope.owner(path.partition(".")[0]))
        return names

    def global_identifier(self, node: dict[str, Any]) -> bool:
        return self.owner(node) is None and not self.syntax.has_direct_write(node)

    def inside_with(self, node: dict[str, Any]) -> bool:
        node_span = span(node)
        return node_span is not None and any(
            start <= node_span[0] < end for start, end in self.with_spans
        )

    def global_root(self, node: dict[str, Any]) -> str | None:
        identifier = name(node)
        if identifier in _ROOT_NAMES and self.owner(node) is None and not self.inside_with(node):
            return identifier
        return None

    def url_object(self, node: Any) -> bool:
        """Whether ``node`` constructs a global ``URL`` object (``new URL(...)``)."""
        node = self.syntax.unwrap(node)
        if not isinstance(node, dict) or node.get("type") != "NewExpression":
            return False
        callee = self.syntax.unwrap(node.get("callee"))
        return (
            isinstance(callee, dict) and callee.get("type") == "Identifier" and name(callee) == "URL"
            and self.global_identifier(callee)
        )

    def url_binding_unchanged(self, node: dict[str, Any]) -> bool:
        """Whether no use of the ``URL`` object bound to ``node``'s name can change it.

        Allowed uses read a URL property, convert the object to a string, or hand it to a request
        consumer (``fetch(u)``, ``new Request(u)``, ``xhr.open(m, u)``). Any other use -- a member
        call such as ``u.searchParams.set``, a property write, an alias, an argument of another
        function -- may change the URL before the request reads it.
        """
        owner = self.owner(node)
        identifier = name(node)
        if owner is None:
            return False
        key = (id(owner), identifier)
        cached = self._unchanged_url_bindings.get(key)
        if cached is not None:
            return cached
        unchanged = True
        for other in self.syntax.nodes_by_type.get("Identifier", []):
            if name(other) != identifier or self.owner(other) is not owner:
                continue
            if not self._unchanging_url_use(other):
                unchanged = False
                break
        self._unchanged_url_bindings[key] = unchanged
        return unchanged

    def url_path_unchanged(self, key: PathKey) -> bool:
        """Whether no use of the member path ``key`` in this file can change its ``URL`` object.

        The uses are classified as in `url_binding_unchanged`. What another script of the page
        does with the path stays under the member table's own assumptions about global paths.
        """
        cached = self._unchanged_url_paths.get(key)
        if cached is not None:
            return cached
        last = key[1][-1] if key[1] else None
        unchanged = last is not None
        if unchanged:
            for node in self.syntax.nodes_by_type.get("MemberExpression", []):
                if self.static_key(node) == last and self.static_path(node) == key and not self._unchanging_url_use(node):
                    unchanged = False
                    break
        if unchanged and len(key[1]) == 1:
            for node in self.syntax.nodes_by_type.get("Identifier", []):
                if name(node) == last and self.static_path(node) == key and not self._unchanging_url_use(node):
                    unchanged = False
                    break
        self._unchanged_url_paths[key] = unchanged
        return unchanged

    def _unchanging_url_use(self, node: dict[str, Any]) -> bool:
        parent = self.syntax.parents.get(id(node))
        if not isinstance(parent, dict):
            return False
        kind = parent.get("type")
        if kind == "VariableDeclarator" and parent.get("id") is node:
            return True
        if kind == "AssignmentExpression" and parent.get("left") is node and parent.get("operator") == "=":
            # A write of the whole value; the binding's or path's own writes are tracked apart.
            return True
        if kind == "MemberExpression" and parent.get("property") is node and not parent.get("computed"):
            return True
        if kind == "Property" and parent.get("key") is node and not parent.get("computed") and not parent.get("shorthand"):
            return True
        if kind == "MemberExpression" and parent.get("object") is node:
            if self.static_key(parent) not in _URL_READ_PROPERTIES:
                return False
            holder = self.syntax.parents.get(id(parent))
            if not isinstance(holder, dict):
                return True
            holder_kind = holder.get("type")
            # A write to a URL property (`u.search = ...`, `u.port++`, `delete u.hash`) changes it.
            return not (
                (holder_kind == "AssignmentExpression" and holder.get("left") is parent)
                or holder_kind == "UpdateExpression"
                or (holder_kind == "UnaryExpression" and holder.get("operator") == "delete")
            )
        if kind in {"CallExpression", "NewExpression"} and any(
            argument is node for argument in parent.get("arguments") or []
        ):
            callee = self.syntax.unwrap(parent.get("callee"))
            if not isinstance(callee, dict):
                return False
            if callee.get("type") == "Identifier":
                return name(callee) in _URL_CONSUMER_CALLEES
            if callee.get("type") == "MemberExpression":
                return self.static_key(callee) in _URL_CONSUMER_CALLEES
            return False
        if kind == "BinaryExpression" and parent.get("operator") == "+":
            return True
        return kind == "TemplateLiteral"

    def static_key(self, member: dict[str, Any]) -> str | None:
        prop = member.get("property")
        if not isinstance(prop, dict):
            return None
        if not member.get("computed"):
            return name(prop) if prop.get("type") == "Identifier" else None
        return self.literal_key(prop)

    def literal_key(self, node: Any) -> str | None:
        node = self.syntax.unwrap(node)
        if not isinstance(node, dict):
            return None
        if node.get("type") == "Literal" and node.get("regex") is None:
            value = node.get("value")
            if type(value) is str:
                return value
            if type(value) is int:
                return str(value)
        if node.get("type") == "TemplateLiteral" and not node.get("expressions"):
            quasis = node.get("quasis") or []
            cooked = ((quasis[0] or {}).get("value") or {}).get("cooked") if len(quasis) == 1 else None
            return cooked if type(cooked) is str else None
        return None

    def property_key(self, prop: dict[str, Any]) -> str | None:
        key = prop.get("key")
        if not prop.get("computed"):
            if isinstance(key, dict) and key.get("type") == "Identifier":
                return name(key)
            return self.literal_key(key)
        return self.literal_key(key)

    def _chain(self, node: Any) -> tuple[dict[str, Any], list[str | None]] | None:
        keys: list[str | None] = []
        current = self.syntax.unwrap(node)
        for _ in range(_PATH_DEPTH + 1):
            if not isinstance(current, dict):
                return None
            if current.get("type") == "Identifier":
                return current, list(reversed(keys))
            if current.get("type") != "MemberExpression" or current.get("optional"):
                return None
            keys.append(self.static_key(current))
            current = self.syntax.unwrap(current.get("object"))
        return None

    def _key(self, root: dict[str, Any], path: list[str]) -> PathKey | None:
        owner = self.owner(root)
        if owner is None:
            if self.inside_with(root):
                return None
            while path and path[0] in _GLOBAL_OBJECTS:
                path = path[1:]
            if not path or path[0] in _SPECIAL_ROOTS:
                return None
            return 0, tuple(path)
        if owner is self.syntax.root_scope and not self.is_module:
            return 0, tuple(path)
        return id(owner), tuple(path)

    def static_path(self, node: Any) -> PathKey | None:
        chain = self._chain(node)
        if chain is None or any(key is None for key in chain[1]):
            return None
        root, keys = chain
        return self._key(root, [name(root), *(key for key in keys if key is not None)])

    def static_prefix(self, node: Any) -> PathKey | None:
        """The static path before the first computed key of a member chain."""
        chain = self._chain(node)
        if chain is None:
            return None
        root, keys = chain
        path = [name(root)]
        for key in keys:
            if key is None:
                break
            path.append(key)
        return self._key(root, path)

    def object_path(self, node: Any) -> PathKey | None:
        """The path of an object operand; the global object itself is the empty path."""
        node = self.syntax.unwrap(node)
        if isinstance(node, dict) and node.get("type") == "Identifier" and name(node) in _GLOBAL_OBJECTS and (
            self.owner(node) is None
        ):
            return 0, ()
        return self.static_path(node)

    def global_path(self, node: Any) -> tuple[str, ...] | None:
        chain = self._chain(node)
        if chain is None or any(key is None for key in chain[1]):
            return None
        root, keys = chain
        if self.owner(root) is not None:
            return None
        path = [name(root), *(key for key in keys if key is not None)]
        while path and path[0] in _GLOBAL_OBJECTS:
            path = path[1:]
        return tuple(path)

    def path_token(self, node: Any) -> str:
        chain = self._chain(node)
        if chain is None or any(key is None for key in chain[1]):
            return ""
        root, keys = chain
        path = [name(root), *(key for key in keys if key is not None)]
        while len(path) > 1 and path[0] in _GLOBAL_OBJECTS:
            path = path[1:]
        return ".".join(path)

    def object_property(self, obj: dict[str, Any], key: str) -> dict[str, Any] | None:
        found: dict[str, Any] | None = None
        for prop in obj.get("properties") or []:
            if not isinstance(prop, dict) or prop.get("type") != "Property":
                return None
            prop_key = self.property_key(prop)
            if prop_key is None or prop.get("kind") != "init":
                return None
            if prop_key == key:
                found = prop.get("value")
        return found if isinstance(found, dict) else None

    def source_text(self, node: Any) -> str:
        node_span = span(node) if isinstance(node, dict) else None
        if node_span is None or not 0 <= node_span[0] < node_span[1] <= len(self.source):
            return str(node.get("type", "expression")) if isinstance(node, dict) else "expression"
        text = " ".join(self.source[node_span[0] : min(node_span[1], node_span[0] + 4 * _EXPR_PREVIEW)].split())
        return text if len(text) <= _EXPR_PREVIEW else text[: _EXPR_PREVIEW - 1] + "…"

    def is_reference(self, identifier: dict[str, Any]) -> bool:
        parent = self.syntax.parents.get(id(identifier))
        if not isinstance(parent, dict):
            return False
        kind = parent.get("type")
        if kind == "MemberExpression":
            return parent.get("object") is identifier or bool(parent.get("computed"))
        if kind in {"Property", "MethodDefinition", "PropertyDefinition"}:
            return parent.get("value") is identifier or (
                parent.get("key") is identifier and bool(parent.get("computed"))
            )
        if kind == "VariableDeclarator":
            return parent.get("init") is identifier
        if kind in _FUNCTION_TYPES or kind in {"ClassDeclaration", "ClassExpression"}:
            return parent.get("body") is identifier
        return kind not in {
            "LabeledStatement", "BreakStatement", "ContinueStatement", "ImportSpecifier",
            "ImportDefaultSpecifier", "ImportNamespaceSpecifier", "ExportSpecifier", "MetaProperty",
            "CatchClause",
        }

    def use_of(self, top: dict[str, Any], key: PathKey) -> str:
        """How the value of a path expression is used: write, escape, receiver or read."""
        syntax = self.syntax
        parent = syntax.parents.get(id(top))
        if not isinstance(parent, dict):
            return "read"
        kind = parent.get("type")
        if kind == "AssignmentExpression" and parent.get("left") is top:
            return "write"
        if kind in {"UpdateExpression", "ForInStatement", "ForOfStatement"} and (
            parent.get("argument") is top or parent.get("left") is top
        ):
            return "write"
        if kind == "UnaryExpression" and parent.get("operator") == "delete":
            return "write"
        if kind in {"CallExpression", "NewExpression"} and parent.get("callee") is top:
            return "receiver"
        current = top
        for _ in range(8):
            parent = syntax.parents.get(id(current))
            if not isinstance(parent, dict):
                return "read"
            kind = parent.get("type")
            if kind in {"LogicalExpression", "ParenthesizedExpression", "SequenceExpression"} or (
                kind == "ConditionalExpression" and parent.get("test") is not current
            ):
                current = parent
                continue
            if kind in {"CallExpression", "NewExpression"}:
                if parent.get("callee") is current:
                    return "read"
                arguments = parent.get("arguments") or []
                if arguments and arguments[0] is current and self.global_path(parent.get("callee")) == (
                    "Object", "assign"
                ):
                    # The target of `Object.assign` is written (recorded), not aliased.
                    return "read"
                return "escape"
            if kind == "VariableDeclarator" and parent.get("init") is current:
                return "read" if self.static_path(parent.get("id")) == key else "escape"
            if kind == "AssignmentExpression" and parent.get("right") is current:
                return "read" if self.static_path(parent.get("left")) == key else "escape"
            if kind in {"Property", "ArrayExpression", "ReturnStatement", "SpreadElement", "YieldExpression"} or (
                kind == "ArrowFunctionExpression" and parent.get("body") is current
            ):
                return "escape"
            return "read"
        return "read"

    def has_location_token(self, node: Any) -> bool:
        node_span = span(node) if isinstance(node, dict) else None
        if node_span is None:
            return False
        index = bisect_left(self.token_offsets, node_span[0])
        return index < len(self.token_offsets) and self.token_offsets[index] < node_span[1]

    def calls_at(self, position: tuple[int, int]) -> list[dict[str, Any]]:
        if self._calls is None:
            self._calls = {}
            for kind in ("CallExpression", "NewExpression"):
                for node in self.syntax.nodes_by_type.get(kind, []):
                    self.syntax.spend()
                    where = _position(node)
                    if where is not None:
                        self._calls.setdefault(where, []).append(node)
        return self._calls.get(position, [])

    # ---------------------------------------------------------------- if / else single assignments

    def _single_assignment(self, statement: Any) -> dict[str, Any] | None:
        statement = statement if isinstance(statement, dict) else {}
        if statement.get("type") == "BlockStatement":
            body = statement.get("body") or []
            statement = body[0] if len(body) == 1 and isinstance(body[0], dict) else {}
        expression = statement.get("expression") if statement.get("type") == "ExpressionStatement" else None
        if isinstance(expression, dict) and expression.get("type") == "AssignmentExpression" and (
            expression.get("operator") == "="
        ):
            return expression
        return None

    def if_chain(
        self, node: dict[str, Any],
    ) -> tuple[list[dict[str, Any]], list[dict[str, Any]], dict[str, Any] | None, PathKey | None] | None:
        """`if (t1) x = a; else if (t2) x = b; else x = c;`: tests, assignments, final else."""
        tests: list[dict[str, Any]] = []
        assignments: list[dict[str, Any]] = []
        current: Any = node
        target: PathKey | None = None
        target_node: dict[str, Any] | None = None
        final: dict[str, Any] | None = None
        while isinstance(current, dict) and current.get("type") == "IfStatement" and len(tests) < _IF_CHAIN:
            assignment = self._single_assignment(current.get("consequent"))
            if assignment is None:
                return None
            tests.append(current.get("test") or {})
            assignments.append(assignment)
            alternate = current.get("alternate")
            if isinstance(alternate, dict) and alternate.get("type") == "IfStatement":
                current = alternate
                continue
            if alternate is not None:
                final = self._single_assignment(alternate)
                if final is None:
                    return None
            break
        else:
            return None
        for assignment in [*assignments, *([final] if final else [])]:
            left = self.syntax.unwrap(assignment.get("left"))
            key = self.static_path(left)
            if key is None and isinstance(left, dict) and left.get("type") == "Identifier":
                owner = self.owner(left)
                key = (id(owner), (name(left),)) if owner is not None else None
            if key is None or (target is not None and key != target):
                return None
            target, target_node = key, left
        if target_node is None:
            return None
        return tests, assignments, final, target

    def branch_binding(
        self, node: dict[str, Any],
    ) -> tuple[list[dict[str, Any]], list[dict[str, Any]], dict[str, Any]] | None:
        """The values of a binding written only by one preceding if/else single-assignment chain."""
        identifier = name(node)
        owner = self.owner(node)
        if owner is None:
            return None
        definitions = owner.bindings.get(identifier) or []
        if len(definitions) != 1:
            return None
        sites = [
            target for path, target in self.syntax.reference_write_sites.get(id(owner), {}).get(identifier, [])
            if path == (identifier,)
        ]
        if not sites or len(sites) > _IF_CHAIN + 1:
            return None
        statements = []
        for target in sites:
            self.syntax.spend()
            assignment = self.syntax.parents.get(id(target)) or {}
            statement = self.syntax.parents.get(id(assignment)) or {}
            holder = self.syntax.parents.get(id(statement)) or {}
            if holder.get("type") == "BlockStatement":
                holder = self.syntax.parents.get(id(holder)) or {}
            if assignment.get("type") != "AssignmentExpression" or holder.get("type") != "IfStatement":
                return None
            statements.append(holder)
        top = statements[0]
        for _ in range(_IF_CHAIN):
            parent = self.syntax.parents.get(id(top)) or {}
            if parent.get("type") == "IfStatement" and parent.get("alternate") is top:
                top = parent
            else:
                break
        chain = self.if_chain(top)
        if chain is None:
            return None
        tests, assignments, final, _ = chain
        if len(assignments) + (1 if final else 0) != len(sites):
            return None
        fallback = final.get("right") if final else definitions[0]
        top_span, read_span = span(top), span(node)
        declaration_span = span(fallback) if isinstance(fallback, dict) else None
        if (
            not isinstance(fallback, dict) or top_span is None or read_span is None
            or read_span[0] < top_span[1]
            or (final is None and (declaration_span is None or declaration_span[0] > top_span[0]))
            or self._function_of(top) is not self._function_of(node)
            or self._inside_loop(top)
        ):
            return None
        return tests, [assignment.get("right") or {} for assignment in assignments], fallback

    def _function_of(self, node: dict[str, Any]) -> dict[str, Any] | None:
        current = self.syntax.parents.get(id(node))
        for _ in range(4096):
            if not isinstance(current, dict):
                return None
            if current.get("type") in _FUNCTION_TYPES:
                return current
            current = self.syntax.parents.get(id(current))
        return None

    def _inside_loop(self, node: dict[str, Any]) -> bool:
        current = self.syntax.parents.get(id(node))
        for _ in range(4096):
            if not isinstance(current, dict) or current.get("type") in _FUNCTION_TYPES:
                return False
            if current.get("type") in _LOOP_TYPES:
                return True
            current = self.syntax.parents.get(id(current))
        return True

    # ---------------------------------------------------------------- stages

    def run(self) -> None:
        self.retemplate_requests()
        if _CONFIG_REQUEST_TOKEN.search(self.source):
            self.config_requests()
        self.definitions()

    def request_positions(self) -> set[tuple[int, int]]:
        positions: set[tuple[int, int]] = set()
        for finding in [*self.findings, *self.plan.new]:
            if finding.rule_id != ENDPOINT_RULE_ID or finding.value_type not in {
                "api_endpoint", "websocket_url",
            }:
                continue
            positions.add((finding.evidence.line, finding.evidence.column))
            for site in finding.metadata.get("call_sites") or []:
                if isinstance(site, (list, tuple)) and len(site) == 2:
                    positions.add((site[0], site[1]))
        return positions

    def request_call(self, position: tuple[int, int], function: object) -> dict[str, Any] | None:
        calls = self.calls_at(position)
        if not calls:
            return None
        wanted = str(function).rsplit(".", 1)[-1] if isinstance(function, str) and function else ""
        for call in reversed(calls):
            callee = self.syntax.unwrap(call.get("callee")) or {}
            last = self.static_key(callee) if callee.get("type") == "MemberExpression" else name(callee)
            if wanted and last == wanted:
                return call
        return calls[-1]

    def url_argument(self, call: dict[str, Any]) -> dict[str, Any] | None:
        args = call.get("arguments") or []
        if not args:
            return None
        callee = self.syntax.unwrap(call.get("callee")) or {}
        method = self.static_key(callee) if callee.get("type") == "MemberExpression" else name(callee)
        node = self.syntax.unwrap(args[1] if method == "open" and len(args) > 1 else args[0])
        for _ in range(3):
            if not isinstance(node, dict):
                return None
            if node.get("type") == "NewExpression" and name(node.get("callee")) == "Request":
                inner = node.get("arguments") or []
                node = self.syntax.unwrap(inner[0]) if inner else None
                continue
            if node.get("type") == "ObjectExpression":
                node = next(
                    (
                        self.syntax.unwrap(prop.get("value")) for prop in node.get("properties") or []
                        if isinstance(prop, dict) and prop.get("type") == "Property"
                        and self.property_key(prop) in _URL_KEYS
                    ),
                    None,
                )
                continue
            break
        return node if isinstance(node, dict) else None

    def compile_url(self, node: dict[str, Any], compiler: _Compiler | None = None) -> _Value:
        compiler = compiler if compiler is not None else self.compiler()
        value = compiler.compile(node)
        if value.kind == "object" and value.node is not None:
            for key in sorted(_URL_KEYS):
                inner = self.object_property(value.node, key)
                if inner is not None:
                    return _with_flags(
                        compiler.as_string(compiler.compile(inner)), assumptions=value.assumptions,
                        member_path=value.member_path,
                    )
        return compiler.as_string(value)

    def retemplate_requests(self) -> None:
        detector = self.detector()
        for finding in self.findings:
            if (
                finding.rule_id != ENDPOINT_RULE_ID or finding.value_type != "api_endpoint"
                or finding.category is not Category.ENDPOINT
                or "${" not in finding.extracted_value
                or "decoded_payload" in finding.metadata
            ):
                continue
            metadata = finding.metadata
            sites = [
                (site[0], site[1]) for site in metadata.get("call_sites") or []
                if isinstance(site, (list, tuple)) and len(site) == 2
            ] or [(finding.evidence.line, finding.evidence.column)]
            if len(sites) > _MAX_SITES:
                continue
            _own_site_first(sites, finding)
            resolved = self._site_value(sites[0], finding)
            if resolved is None:
                continue
            rendered, value = resolved
            literals = set(value.literals)
            agreed = True
            for site in sites[1:]:
                other = self._site_value(site, finding)
                if other is None or other[0].dollar != rendered.dollar and not _same_composition(
                    other[1].program, value.program,
                ):
                    agreed = False
                    break
                literals |= other[1].literals
            if not agreed:
                continue
            self.plan.updates.append((finding, self._retemplated(finding, rendered, value, detector)))
            self.plan.covered_literals[id(finding)] = frozenset(literals)

    def _site_value(self, site: tuple[int, int], finding: Finding) -> tuple[_Rendered, _Value] | None:
        """The rendered location-composed URL argument of the request call at ``site``."""
        call = self.request_call(site, finding.metadata.get("function"))
        argument = self.url_argument(call) if call is not None else None
        if call is None or argument is None:
            return None
        names = self.request_names(finding, call)
        base = self._base_node(call)
        if not any(self.has_location_token(node) or self._reads_paths(node) for node in (argument, base) if node):
            return None
        value = self.request_url(call, argument, _Compiler(self, names=names))
        if not value.location or value.program is None:
            return None
        rendered = _Renderer(self).render(value)
        named = rendered.location_named or rendered.location_encoded and not value.unresolved
        return (rendered, value) if named else None

    def _base_node(self, call: dict[str, Any]) -> dict[str, Any] | None:
        """The expression of the base URL axios joins a request call's target with, if it is one."""
        if self._base_nodes is None:
            from bundleInspector.rules.request_sites import request_site_inventory

            inventory = request_site_inventory(self.ir, self.context)
            self._base_nodes = {
                id(site.node): site.base_node for site in (inventory.sites if inventory is not None else ())
                if site.base_node is not None
            }
        return self._base_nodes.get(id(call))

    def request_url(self, call: dict[str, Any], argument: dict[str, Any], compiler: _Compiler) -> _Value:
        """The URL a request call sends: its target, after the base URL axios puts before it.

        The value has no program when the joined text is not known: the base cannot be compiled, or
        it ends in a location part that may end with `/`.
        """
        url = self.compile_url(argument, compiler)
        base_node = self._base_node(call)
        items = _program_items(url.program)
        first = items[0] if items else {"op": "lit", "text": ""}
        text = str(first.get("text") or "") if first.get("op") == "lit" else None
        if base_node is None or url.program is None or text is None or text and not axios_joins_base(text):
            return url
        base = compiler.as_string(compiler.compile(base_node))
        head = _program_items(base.program)
        if base.program is not None and not head:
            # axios joins nothing to an empty base.
            return url
        if not items:
            return base
        last = without_end_slash(head[-1]) if head else None
        if last is None:
            return _Value("string", None, location=base.location, unresolved=True)
        head[-1] = last
        path = {"op": "lit", "text": "/" + text.lstrip("/")}
        return _joined("string", _concat([*head, path, *items[1:]]), base, url)

    def request_reads(self) -> tuple[list[dict[str, Any]], bool]:
        """The file's unresolved requests that read global member paths it never writes (§9.1-4).

        For each endpoint-detector ``api_endpoint`` whose URL is still a template, the URL argument
        of every call site is compiled with the reads kept named (:class:`_ReadCompiler`). A request
        is recorded when all its sites compose the same URL (:func:`_same_composition`) and it reads
        such a path: ``finding_id``, the ``value`` it had (the linker leaves a finding that changed since
        alone), its ``severity`` before IDOR evidence, the ``program``, the compiled value's
        ``analysis_assumptions`` and ``readers`` (each read's path, position and reader kind). The
        flag is True when more than 50,000 requests were found (the rest are not recorded).
        """
        requests = self.request_positions()
        rows: list[dict[str, Any]] = []
        for finding in self.findings:
            metadata = finding.metadata
            if (
                finding.rule_id != ENDPOINT_RULE_ID or finding.value_type != "api_endpoint"
                or finding.category is not Category.ENDPOINT
                or not _open_url_text(finding)
                or "decoded_payload" in metadata
            ):
                continue
            sites = [
                (site[0], site[1]) for site in metadata.get("call_sites") or []
                if isinstance(site, (list, tuple)) and len(site) == 2
            ] or [(finding.evidence.line, finding.evidence.column)]
            if len(sites) > _MAX_SITES:
                continue
            _own_site_first(sites, finding)
            read = self._site_reads(sites, finding, requests)
            if read is None:
                continue
            if len(rows) >= MAX_MEMBER_PATHS:
                self.event(MEMBER_PATH_BUDGET_EXHAUSTED, limit=MAX_MEMBER_PATHS)
                return rows, True
            program, assumptions, readers = read
            row: dict[str, Any] = {
                "finding_id": finding.id,
                "value": finding.extracted_value,
                "severity": base_severity(finding).value,
                "program": program,
                "readers": readers,
            }
            if assumptions:
                row["analysis_assumptions"] = sorted(assumptions)
            rows.append(row)
        return rows, False

    def _site_reads(
        self, sites: Sequence[tuple[int, int]], finding: Finding, requests: set[tuple[int, int]],
    ) -> tuple[Program, frozenset[str], list[dict[str, Any]]] | None:
        program: Program | None = None
        assumptions: frozenset[str] = frozenset()
        positions: set[tuple[tuple[str, ...], int, int, str]] = set()
        for site in sites:
            call = self.request_call(site, finding.metadata.get("function"))
            argument = self.url_argument(call) if call is not None else None
            if call is None or argument is None:
                return None
            base = self._base_node(call)
            if not self._reads_paths(argument) and (base is None or not self._reads_paths(base)):
                return None
            compiler = _ReadCompiler(self, names=self.request_names(finding, call))
            value = self.request_url(call, argument, compiler)
            if value.program is None:
                return None
            if program is None:
                program, assumptions = value.program, value.assumptions
            elif not _same_composition(value.program, program):
                # The sites of one finding compose different URLs: none of them speaks for it.
                return None
            read_paths = {
                tuple(node[MEMBER_PATH_READ_KEY]) for node in _program_nodes(value.program)
                if isinstance(node.get(MEMBER_PATH_READ_KEY), list)
            }
            for path, node in compiler.reads:
                position = _position(node)
                if path in read_paths and position is not None:
                    kind = self._reader_kind(node, requests) or "fetch"
                    positions.add((path, position[0], position[1], kind))
        if program is None or not positions or program_node_count(program, MAX_PROGRAM_NODES) is None:
            return None
        readers = [
            {"path": list(path), "line": line, "column": column, "kind": kind}
            for path, line, column, kind in sorted(positions)
        ]
        return copy.deepcopy(program), assumptions, readers

    def definition_ids(self) -> list[dict[str, Any]]:
        """The file's definition findings of global paths: ``{finding_id, path}`` (for readers).

        A ``base_url`` definition (or a Lane C ``full_url`` it enriched) names its path in
        ``definition_target`` and stands at the position of the write.
        """
        written: dict[tuple[int, int], set[tuple[str, ...]]] = {}
        for (scope, path), writes in self.paths.writes.items():
            if scope != 0:
                continue
            for write in writes:
                written.setdefault(write.position, set()).add(path)
        rows: list[dict[str, Any]] = []
        for finding in self.findings:
            target = finding.metadata.get("definition_target")
            if (
                finding.rule_id != ENDPOINT_RULE_ID or finding.value_type not in {"base_url", "full_url"}
                or not isinstance(target, str)
            ):
                continue
            for path in sorted(written.get((finding.evidence.line, finding.evidence.column), ())):
                if ".".join(path) == target:
                    rows.append({"finding_id": finding.id, "path": list(path)})
        return sorted(rows, key=lambda row: (row["finding_id"], row["path"]))

    def value_reads(self, *, written: bool) -> list[tuple[Finding, list[tuple[str, PathKey, dict[str, Any]]]]]:
        """Requests whose header, query or body values read global member paths (§9.1 item 4).

        The placeholders :func:`value_read_tokens` names are matched to the reads that spell them.
        A placeholder qualifies when every read of the file spelled that way is the same static
        global path outside any ``with`` body. ``written`` selects the paths the file writes
        itself (resolved in-file, :meth:`resolve_values`) or those it never writes, which the
        cross-asset linker resolves from the other scripts of the page. Each read is
        ``(token, path key, one read node)``.
        """
        wanted = [(finding, tokens) for finding in self.findings if (tokens := value_read_tokens(finding))]
        if not wanted:
            return []
        exprs = {expr for _, tokens in wanted for expr in tokens.values()}
        index = self._expression_nodes(exprs)
        keys = {expr: self._read_key(index.get(expr, [])) for expr in sorted(exprs)}
        result: list[tuple[Finding, list[tuple[str, PathKey, dict[str, Any]]]]] = []
        for finding, tokens in wanted:
            reads: list[tuple[str, PathKey, dict[str, Any]]] = []
            for token, expr in sorted(tokens.items()):
                found = keys.get(expr)
                if found is None:
                    continue
                key, node = found
                if written:
                    lookup = self.paths.lookup(key)
                    if lookup is None or not lookup.writes:
                        continue
                elif self.paths.lookup(key, through_with=True) is not None:
                    continue
                reads.append((token, key, node))
            if reads:
                result.append((finding, reads))
        return result

    def _expression_nodes(self, exprs: set[str]) -> dict[str, list[dict[str, Any]]]:
        """The identifier references and static member chains of the file spelled as ``exprs``.

        Only a member whose property is the last key of a wanted path is walked (and charged to
        the syntax allowance), so a large file pays for the candidates alone.
        """
        syntax = self.syntax
        index: dict[str, list[dict[str, Any]]] = {}
        for identifier in syntax.nodes_by_type.get("Identifier", []):
            text = name(identifier)
            if text in exprs:
                syntax.spend()
                if self.is_reference(identifier):
                    index.setdefault(text, []).append(identifier)
        tails = {expr.rsplit(".", 1)[1] for expr in exprs if "." in expr}
        if not tails:
            return index
        for member in syntax.nodes_by_type.get("MemberExpression", []):
            prop = member.get("property")
            if not isinstance(prop, dict):
                continue
            if member.get("computed"):
                tail = prop.get("value") if prop.get("type") == "Literal" else None
            else:
                tail = name(prop) if prop.get("type") == "Identifier" else None
            if tail not in tails:
                continue
            syntax.spend()
            spelled = static_member_path(member)
            if spelled is not None and spelled in exprs:
                index.setdefault(spelled, []).append(member)
        return index

    def _read_key(self, nodes: Sequence[dict[str, Any]]) -> tuple[PathKey, dict[str, Any]] | None:
        """The global path all ``nodes`` read, and one of them; None unless every one is that path."""
        key: PathKey | None = None
        for node in nodes:
            current = self.static_path(node)
            if current is None or current[0] != 0 or not current[1] or self.inside_with(node):
                return None
            if key is None:
                key = current
            elif current != key:
                return None
        return (key, nodes[0]) if key is not None else None

    def value_compile(self, node: dict[str, Any], compiler: _Compiler | None = None) -> _Value:
        """A request value's read of a global path, compiled in value mode."""
        return (compiler or _Compiler(self, values=True)).compile(node)

    def resolve_values(self) -> None:
        """Plan the request values that read global paths this file writes (F-03 §9.1 item 4).

        Each read compiles as the file's URL reads do (:meth:`_Compiler.member_value`), in value
        mode: one string, number, boolean, null, array or object value is written in, several (the
        last write is not known) become candidates, and any other value or one that depends on the
        page location or on an operand the file cannot read stays a placeholder (a read of a
        global path another script writes goes to the linker, :meth:`value_read_rows`).
        """
        for finding, reads in self.value_reads(written=True):
            values: dict[str, tuple[RequestValue, ...]] = {}
            assumptions: dict[str, frozenset[str]] = {}
            for token, _key, node in reads:
                value = self.value_compile(node)
                if value.program is None:
                    continue
                found: tuple[RequestValue, ...] | None
                if value.kind == "string":
                    found = constant_texts(value.program)
                elif value.kind in _VALUE_KINDS:
                    # A number, a boolean, null, an array, an object, or writes of different kinds
                    # (each a variant).
                    found = constant_values(value.program)
                else:
                    continue
                if found is None:
                    continue
                values[token] = found
                assumptions[token] = value.assumptions
            if values:
                self.plan.values.append((finding, values, assumptions))

    def value_read_rows(self) -> tuple[list[dict[str, Any]], bool]:
        """The member-path summary rows of value reads left to the cross-asset linker.

        One row per request: ``finding_id``, the ``value`` it had (the linker leaves a finding that
        changed since alone) and ``reads``: each placeholder ``token`` with its global ``path``.
        A read of a path the file never writes takes the value other scripts give the path; a
        read of a path the file writes with a value that reads global paths the file never
        writes (``window.B = window.A + "-x"``) carries that value's ``program`` (those reads
        keep their paths, ``MEMBER_PATH_READ_KEY``) and its ``analysis_assumptions``, for the
        linker to complete; such programs share a budget of ``MAX_LINK_PROGRAM_CHARS`` (a read
        past it is not recorded and keeps its placeholder). The flag is True when more than 50,000
        requests were found (the rest are not recorded).
        """
        found: dict[int, list[dict[str, Any]]] = {}
        for finding, reads in self.value_reads(written=False):
            found[id(finding)] = [{"token": token, "path": list(key[1])} for token, key, _node in reads]
        recorded = 0
        for finding, reads in self.value_reads(written=True):
            for token, key, node in reads:
                value = self.value_compile(node, _ReadCompiler(self, values=True))
                program = value.program
                if (
                    program is None or value.kind not in _VALUE_KINDS or not _tagged_reads(program)
                    or _untagged_unresolved(program) or any(child.get("op") == "loc" for child in _program_nodes(program))
                    or program_node_count(program, MAX_PROGRAM_NODES) is None
                ):
                    continue
                size = len(json.dumps(program, sort_keys=True))
                if recorded + size > MAX_LINK_PROGRAM_CHARS:
                    # The summary stays compact: this read's value is not recorded.
                    self.event(MEMBER_PATH_BUDGET_EXHAUSTED, limit=MAX_LINK_PROGRAM_CHARS)
                    continue
                recorded += size
                item: dict[str, Any] = {"token": token, "path": list(key[1]), "program": copy.deepcopy(program)}
                if value.assumptions:
                    item["analysis_assumptions"] = sorted(value.assumptions)
                found.setdefault(id(finding), []).append(item)
        rows: list[dict[str, Any]] = []
        for finding in self.findings:
            listed = found.get(id(finding))
            if not listed:
                continue
            if len(rows) >= MAX_MEMBER_PATHS:
                self.event(MEMBER_PATH_BUDGET_EXHAUSTED, limit=MAX_MEMBER_PATHS)
                return rows, True
            rows.append({
                "finding_id": finding.id,
                "value": finding.extracted_value,
                "reads": sorted(listed, key=lambda item: item["token"]),
            })
        return rows, False

    def resolve_urls(self) -> None:
        """Plan the request URLs that read global paths this file writes with a known text (§9.1-4).

        The counterpart of the cross-asset linker for a definition in the request's own file,
        rendered the same way. A request is completed when every call site composes the same URL,
        a path was written in, and nothing the reconstruction could read is lost.
        """
        planned = {id(finding) for finding, _ in self.plan.updates}
        detector = self.detector()
        for finding in self.findings:
            if id(finding) in planned or not url_reads_globals(finding):
                continue
            metadata = finding.metadata
            sites = [
                (site[0], site[1]) for site in metadata.get("call_sites") or []
                if isinstance(site, (list, tuple)) and len(site) == 2
            ] or [(finding.evidence.line, finding.evidence.column)]
            if len(sites) > _MAX_SITES:
                continue
            _own_site_first(sites, finding)
            open_paths: set[tuple[str, ...]] = set()
            open_exprs = _open_url_exprs(metadata)
            composed: list[tuple[_Value, tuple[int, int]]] = []
            for site in sites:
                call = self.request_call(site, metadata.get("function"))
                argument = self.url_argument(call) if call is not None else None
                if call is None or argument is None:
                    break
                compiler = _PathCompiler(self, list(open_exprs), self.request_names(finding, call), open_paths)
                value = self.request_url(call, argument, compiler)
                if (
                    value.program is None or value.location or not compiler.resolved
                    or program_node_count(value.program, MAX_PROGRAM_NODES) is None
                    or not (
                        _same_composition(value.program, composed[0][0].program) if composed
                        else not _adds_unknown(value.program, open_exprs)
                    )
                ):
                    break
                composed.append((value, compiler.resolved[min(compiler.resolved)]))
            if len(composed) != len(sites):
                continue
            value, (line, column) = composed[0]
            linked = render_linked_url(
                value.program or {}, confidence="medium" if value.assumptions else "high",
                basis_location={"line": line, "column": column},
            )
            if linked is not None:
                self.plan.updates.append((finding, self._completed(finding, linked, value.assumptions, detector)))

    def _completed(
        self, finding: Finding, linked: LinkedUrl, assumptions: frozenset[str], detector: EndpointDetector | None,
    ) -> dict[str, Any]:
        old, new = finding.extracted_value, linked.value
        metadata = self._with_url(finding, new, copy.deepcopy(linked.resolution))
        reconstruction = metadata["request_reconstruction"]
        reconstruction["confidence"]["url"] = linked.level(assumed=bool(assumptions))
        add_analysis_assumptions(metadata, assumptions)
        for event in linked.events:
            if event not in self.events:
                self.events.append(event)
        changes: dict[str, Any] = {
            "extracted_value": new,
            "title": finding.title.replace(old, new),
            "description": finding.description.replace(old, new),
            "confidence": retemplated_confidence(
                finding.confidence, unresolved=linked.unresolved, assumptions=bool(assumptions),
            ),
            "metadata": metadata,
        }
        if detector is not None:
            changes |= refreshed_path_evidence(finding, metadata, new, base_severity(finding), detector)
        return changes

    def _with_url(self, finding: Finding, new: str, resolution: dict[str, Any]) -> dict[str, Any]:
        """The finding's metadata with its request URL replaced wherever it is kept."""
        metadata = copy.deepcopy(finding.metadata)
        metadata["url_resolution"] = resolution
        contract = metadata.get("request_contract")
        if isinstance(contract, dict) and "url" in contract:
            contract["url"] = new
        reconstruction = metadata.get("request_reconstruction")
        if isinstance(reconstruction, dict) and "url" in reconstruction:
            replaced = reconstruction["url"]
            reconstruction["url"] = copy.deepcopy(resolution)
            query_from_replaced_url(metadata, replaced, value_read_tokens(finding).values())
            reconcile_url_placeholders(metadata, replaced)
        return metadata

    def _reads_paths(self, node: dict[str, Any]) -> bool:
        """Whether an expression may read a binding or member path (cheap syntactic test)."""
        return node.get("type") in {
            "Identifier", "MemberExpression", "BinaryExpression", "TemplateLiteral",
            "ConditionalExpression", "CallExpression", "LogicalExpression",
        }

    def detector(self) -> EndpointDetector | None:
        """The registered endpoint detector, whose path-parameter analysis requests share."""
        from bundleInspector.rules.detectors.endpoints import EndpointDetector

        for rule in self.engine.rules if self.engine is not None else ():
            if type(rule) is EndpointDetector:
                return rule
        return None

    def _retemplated(
        self, finding: Finding, rendered: _Rendered, value: _Value, detector: EndpointDetector | None,
    ) -> dict[str, Any]:
        old = finding.extracted_value
        new = rendered.dollar
        if not rendered.location_named and _DOLLAR_TOKEN.sub("${}", old) == _DOLLAR_TOKEN.sub("${}", new):
            # Nothing new to spell: the request keeps its value, and gains the program that gives
            # its URL on each page.
            new = old
        metadata = self._with_url(finding, new, resolved_url(rendered, "location", []))
        for key in ("path_params", "path_parameter_inferred_type"):
            metadata.pop(key, None)
        tags = [tag for tag in finding.tags if tag != "path_parameter"]
        if detector is not None:
            params = detector._detect_path_params(_path_value(new))
            if params:
                metadata["path_params"] = params
                metadata["path_parameter_inferred_type"] = detector._idor_inferred_type(params)
                tags.append("path_parameter")
        assumptions = sorted(set(metadata.get("analysis_assumptions") or []) | value.assumptions)
        if assumptions:
            metadata["analysis_assumptions"] = assumptions
        confidence = retemplated_confidence(
            finding.confidence, unresolved=value.unresolved, assumptions=bool(value.assumptions),
        )
        return {
            "extracted_value": new,
            "title": finding.title.replace(old, new),
            "description": finding.description.replace(old, new),
            "confidence": confidence,
            "metadata": metadata,
            "tags": tags,
        }

    def config_requests(self) -> None:
        """Request sites of configuration-object APIs that the endpoint detector did not report.

        An ``Ext.direct.Manager.addProvider`` provider is a request site (F03-7). A ``$.ajax``,
        ``Ext.Ajax.request`` or ``axios`` configuration whose ``url`` resolves to a page-location
        URL (directly or through a member path, F-03 §9.1 item 2) is one as well.
        """
        reported = self.request_positions()
        for call in self.syntax.nodes_by_type.get("CallExpression", []):
            self.syntax.spend()
            callee = self.global_path(call.get("callee"))
            if callee not in _EXT_DIRECT_CALLEES and callee not in _CONFIG_REQUEST_CALLEES:
                continue
            position = _position(call)
            if position is None or position in reported:
                continue
            arguments = (call.get("arguments") or [])[: 8 if callee in _EXT_DIRECT_CALLEES else 1]
            for argument in arguments:
                config = self.compiler().compile(argument)
                if config.kind != "object" or config.node is None:
                    continue
                if callee in _EXT_DIRECT_CALLEES:
                    finding = self._provider_finding(call, position, config)
                else:
                    finding = self._config_finding(call, position, config)
                if finding is not None:
                    self.plan.new.append(finding)
                    break

    def _literal_text(self, node: dict[str, Any] | None) -> str | None:
        if node is None:
            return None
        program = self.compiler().compile(node).program or {}
        text = program.get("text") if program.get("op") == "lit" else None
        return text if isinstance(text, str) else None

    def _config_finding(
        self, call: dict[str, Any], position: tuple[int, int], config: _Value,
    ) -> Finding | None:
        node = config.node or {}
        url_node = self.object_property(node, "url")
        if url_node is None:
            return None
        compiler = self.compiler()
        url = compiler.as_string(compiler.compile(url_node))
        url = _with_flags(url, assumptions=config.assumptions, member_path=config.member_path)
        if not url.location or url.program is None:
            return None
        rendered = _Renderer(self).render(url)
        if not rendered.location_named:
            return None
        method, method_source = "GET", "default"
        for key in ("method", "type"):
            literal = self._literal_text(self.object_property(node, key))
            if literal is not None and literal.upper() in _HTTP_METHODS:
                method, method_source = literal.upper(), "literal"
                break
        headers: dict[str, str] = {}
        header_node = self.object_property(node, "headers")
        if header_node is not None and header_node.get("type") == "ObjectExpression":
            for prop in header_node.get("properties") or []:
                header = self.property_key(prop) if isinstance(prop, dict) and prop.get("type") == "Property" else None
                header_value = self._literal_text(prop.get("value")) if header is not None else None
                if header is not None and header_value is not None:
                    headers[header] = header_value
        has_body = any(
            self.object_property(node, key) is not None for key in ("data", "jsonData", "rawData")
        )
        function = ".".join(self.global_path(call.get("callee")) or ())
        return self._request_finding(
            call, position, url, url_node, rendered,
            method=method,
            method_source=method_source,
            function=function,
            headers=headers,
            header_source="literal",
            body_kind="unknown" if has_body else "none",
            body_text="",
            note="Request configuration object",
            description=f"{function} request {method}",
        )

    def _provider_finding(self, call: dict[str, Any], position: tuple[int, int], config: _Value) -> Finding | None:
        node = config.node or {}
        compiler = self.compiler()
        provider_type = self._literal_text(self.object_property(node, "type"))
        url_node = self.object_property(node, "url")
        if provider_type not in {"remoting", "polling"} or url_node is None:
            return None
        url = compiler.as_string(compiler.compile(url_node))
        url = _with_flags(url, assumptions=config.assumptions, member_path=config.member_path)
        if url.program is None:
            return None
        rendered = _Renderer(self).render(url)
        method_source = "default"
        if provider_type == "remoting":
            method = "POST"
        else:
            literal = self._literal_text(self.object_property(node, "method"))
            if isinstance(literal, str) and literal.upper() in {"GET", "POST"}:
                method, method_source = literal.upper(), "literal"
            else:
                method = "POST" if self.object_property(node, "baseParams") is not None else "GET"
        remoting = provider_type == "remoting"
        finding = self._request_finding(
            call, position, url, url_node, rendered,
            method=method,
            method_source=method_source,
            function=".".join(self.global_path(call.get("callee")) or ()),
            headers={"Content-Type": "application/json"} if remoting else {},
            header_source="default",
            body_kind="json" if remoting else "none",
            body_text=EXT_DIRECT_BODY_TEMPLATE if remoting else "",
            note=f"Ext.Direct {provider_type} provider configuration",
            description=f"Ext.Direct {provider_type} provider {method}",
        )
        if remoting:
            entries, truncated = self._rpc_actions(node)
            metadata = finding.metadata
            metadata["request_contract"]["body"]["shape"] = {
                "action": "string", "method": "string", "data": "array", "type": "string",
                "tid": "number",
            }
            reconstruction = metadata["request_reconstruction"]
            reconstruction["placeholders"] = [
                {"token": "{{action}}", "expr": "actions", "reason": "rpc_action",
                 "candidates": list(dict.fromkeys(entry["action"] for entry in entries))[:MAX_CANDIDATES]},
                {"token": "{{method}}", "expr": "actions", "reason": "rpc_method",
                 "candidates": list(dict.fromkeys(entry["method"] for entry in entries))[:MAX_CANDIDATES]},
                *reconstruction["placeholders"],
            ][:MAX_PLACEHOLDERS]
            reconstruction["limits"]["placeholders_truncated"] = (
                len(reconstruction["placeholders"]) >= MAX_PLACEHOLDERS
            )
            reconstruction["confidence"]["body"] = "medium"
            if entries:
                metadata["rpc_actions"] = entries
            if truncated:
                metadata["rpc_actions_truncated"] = True
        return finding

    def _request_finding(
        self,
        call: dict[str, Any],
        position: tuple[int, int],
        url: _Value,
        url_node: dict[str, Any],
        rendered: _Rendered,
        *,
        method: str,
        method_source: str,
        function: str,
        headers: dict[str, str],
        header_source: str,
        body_kind: str,
        body_text: str,
        note: str,
        description: str,
    ) -> Finding:
        """An ``api_endpoint`` finding of a request site this lane recognized."""
        confidence = (
            Confidence.LOW if url.unresolved
            else Confidence.MEDIUM if url.assumptions else Confidence.HIGH
        )
        absolute = self._literal_absolute(rendered, url)
        if url.location:
            resolution_kind = "location"
        elif absolute:
            resolution_kind = "resolved" if url.member_path else "exact"
        elif url.unresolved:
            resolution_kind = "unresolved"
        else:
            resolution_kind = "page_relative"
        resolution = resolved_url(rendered, resolution_kind, absolute)
        template = rendered.dollar
        content_type = next(
            (value for key, value in headers.items() if key.lower() == "content-type"), None,
        )
        contract: dict[str, Any] = {
            "method": method, "url": template, "headers": dict(headers), "query_params": {},
            "body": {"kind": body_kind, "shape": {}, "raw_preview": body_text or None},
            "content_type": content_type,
            "confidence": confidence.value,
            "notes": [note],
        }
        reconstruction: dict[str, Any] = {
            "version": 1,
            "method": {"value": method, "source": method_source},
            "url": copy.deepcopy(resolution),
            "query": [],
            "headers": [
                {"name": key, "value": value, "source": header_source} for key, value in headers.items()
            ],
            "body": {
                "kind": body_kind, "text": body_text, "source": "default" if body_text else "unresolved",
                "variants": [], "truncated": False,
            } if body_kind != "none" else {
                "kind": "none", "text": "", "source": "default", "variants": [], "truncated": False,
            },
            "placeholders": list(rendered.placeholders)[:MAX_PLACEHOLDERS],
            "options": {"credentials": None, "mode": None},
            "confidence": {
                "method": "high", "url": confidence.value, "headers": "high",
                "body": "low" if body_kind == "unknown" else "high",
            },
            "analysis_assumptions": sorted(url.assumptions),
            "limits": {
                "query_truncated": False, "headers_truncated": False,
                "placeholders_truncated": len(rendered.placeholders) > MAX_PLACEHOLDERS,
            },
        }
        metadata: dict[str, Any] = {
            "method": method,
            "function": function,
            "base_url": "",
            "request_contract": contract,
            "request_reconstruction": reconstruction,
            "url_resolution": resolution,
            "call_sites": [[position[0], position[1]]],
            "methods_observed": [method],
            "is_first_party": self.context.is_first_party,
        }
        url_span = span(url_node)
        if url_span is not None:
            metadata["url_argument_sources"] = [[position[0], position[1], url_span[0], url_span[1]]]
        if url.assumptions:
            metadata["analysis_assumptions"] = sorted(url.assumptions)
        params = self._path_params(template)
        if params is not None:
            metadata.update(params)
        finding = self._finding(
            position,
            value_type="api_endpoint",
            confidence=confidence,
            title=f"API Endpoint: {method} {template}",
            description=f"{description} to {template}",
            value=template,
            metadata=metadata,
            tags=["http", method.lower(), *(["path_parameter"] if params else [])],
            node_type="CallExpression",
        )
        self.plan.covered_literals[id(finding)] = url.literals
        return finding

    def _path_params(self, template: str) -> dict[str, Any] | None:
        detector = self.detector()
        if detector is None:
            return None
        params = detector._detect_path_params(_path_value(template))
        if not params:
            return None
        return {"path_params": params, "path_parameter_inferred_type": detector._idor_inferred_type(params)}

    def _rpc_actions(self, node: dict[str, Any]) -> tuple[list[dict[str, str]], bool]:
        actions_node = self.object_property(node, "actions")
        if actions_node is None:
            return [], False
        actions = self.compiler().compile(actions_node)
        if actions.kind != "object" or actions.node is None:
            return [], False
        entries: list[dict[str, str]] = []
        truncated = False
        for prop in actions.node.get("properties") or []:
            if not isinstance(prop, dict) or prop.get("type") != "Property":
                continue
            action = self.property_key(prop)
            methods = self.syntax.unwrap(prop.get("value"))
            if action is None or not isinstance(methods, dict) or methods.get("type") != "ArrayExpression":
                continue
            for item in methods.get("elements") or []:
                item = self.syntax.unwrap(item)
                method_node = self.object_property(item, "name") if isinstance(item, dict) and (
                    item.get("type") == "ObjectExpression"
                ) else None
                method = self.literal_key(method_node) if method_node is not None else None
                if method is None:
                    continue
                if len(entries) >= MAX_RPC_ACTIONS:
                    truncated = True
                    break
                entries.append({"action": action, "method": method})
        return entries, truncated

    def _literal_absolute(self, rendered: _Rendered, value: _Value) -> list[dict[str, Any]]:
        """The absolute URL of a value that is a constant absolute http(s) URL."""
        if value.location or value.unresolved or rendered.program is None:
            return []
        text = evaluate_program(rendered.program, "https://page.invalid/")
        parts = location_parts(text) if text is not None and re.match(r"https?://", text, re.I) else None
        if parts is None:
            return []
        basis = "member_path" if value.member_path else "literal"
        return [{
            "url": parts["href"], "basis": basis,
            "confidence": "medium" if value.assumptions else "high", "target_ids": [],
        }]

    # ---------------------------------------------------------------- definitions

    def definition_sites(self) -> Iterator[_Definition]:
        syntax = self.syntax
        consumed: set[int] = set()
        for node in syntax.nodes_by_type.get("IfStatement", []):
            syntax.spend()
            parent = syntax.parents.get(id(node)) or {}
            if parent.get("type") == "IfStatement" and parent.get("alternate") is node:
                continue
            if not self.has_location_token(node):
                continue
            chain = self.if_chain(node)
            if chain is None:
                continue
            tests, assignments, final, key = chain
            if final is None:
                continue
            for assignment in [*assignments, final]:
                consumed.add(id(assignment))
            target = syntax.unwrap(assignments[0].get("left")) or {}
            yield _Definition(
                target, None,
                branches=[(test, assignment.get("right") or {}) for test, assignment in zip(tests, assignments, strict=True)],
                fallback=final.get("right") or {},
                key=key,
                display=self.display_path(target, key),
            )
        for node in syntax.nodes_by_type.get("VariableDeclarator", []):
            syntax.spend()
            target = node.get("id") or {}
            if target.get("type") != "Identifier" or not self._candidate_value(node.get("init")):
                continue
            owner = self.owner(target)
            key = self.static_path(target) or ((id(owner), (name(target),)) if owner is not None else None)
            yield _Definition(target, node["init"], key=key, display=name(target))
        for node in syntax.nodes_by_type.get("AssignmentExpression", []):
            syntax.spend()
            if node.get("operator") != "=" or id(node) in consumed or not self._candidate_value(node.get("right")):
                continue
            target = syntax.unwrap(node.get("left")) or {}
            if target.get("type") == "Identifier":
                owner = self.owner(target)
                key = (0, (name(target),)) if owner is None else self.static_path(target) or (
                    id(owner), (name(target),)
                )
                if owner is None and (name(target) in _ROOT_NAMES or self.inside_with(target)):
                    continue
            else:
                key = self.static_path(target)
                if key is None:
                    continue
            yield _Definition(target, node["right"], key=key, display=self.display_path(target, key))
        for node in syntax.nodes_by_type.get("Property", []):
            syntax.spend()
            if node.get("kind") != "init" or node.get("method") or node.get("shorthand"):
                continue
            value = node.get("value")
            if not self._candidate_value(value):
                continue
            key_name = self.property_key(node)
            if key_name is None or not isinstance(value, dict):
                continue
            definition = self._property_definition(node, key_name, value)
            if definition is not None:
                yield definition

    def _candidate_value(self, node: Any) -> bool:
        """Cheap pre-test: a value that mentions the page location or is an absolute URL literal."""
        if not isinstance(node, dict):
            return False
        if node.get("type") in {"Literal", "TemplateLiteral"}:
            text = self.literal_key(node)
            if text is not None:
                return bool(_ABSOLUTE_LITERAL.match(text))
        return self.has_location_token(node)

    def _property_definition(
        self, prop: dict[str, Any], key_name: str, value: dict[str, Any],
    ) -> _Definition | None:
        """A configuration property; inside a call argument only a base-named client option."""
        path = [key_name]
        current = self.syntax.parents.get(id(prop)) or {}
        for _ in range(_PATH_DEPTH):
            holder = self.syntax.parents.get(id(current)) or {}
            kind = holder.get("type")
            if kind == "Property" and holder.get("value") is current:
                parent_key = self.property_key(holder)
                if parent_key is None:
                    return None
                path.insert(0, parent_key)
                current = self.syntax.parents.get(id(holder)) or {}
                continue
            if kind == "VariableDeclarator" and holder.get("init") is current:
                root = holder.get("id") or {}
                if root.get("type") != "Identifier":
                    break
                key = self.static_path(root)
                owner = self.owner(root)
                base = key or ((id(owner), (name(root),)) if owner is not None else None)
                full = (base[0], (*base[1], *path)) if base else None
                return _Definition(
                    prop.get("key") or prop, value, key=full,
                    display=".".join([name(root), *path]), property_definition=True,
                )
            if kind == "AssignmentExpression" and holder.get("right") is current:
                key = self.static_path(holder.get("left"))
                if key is None:
                    break
                full = (key[0], (*key[1], *path))
                return _Definition(
                    prop.get("key") or prop, value, key=full,
                    display=".".join([*key[1], *path]), property_definition=True,
                )
            if kind in {"CallExpression", "NewExpression"}:
                if "base" not in _base_words(key_name):
                    return None
            break
        return _Definition(prop.get("key") or prop, value, key=None, display=".".join(path), property_definition=True)

    def display_path(self, target: dict[str, Any], key: PathKey | None) -> str:
        token = self.path_token(target)
        if token:
            return token
        if key is not None:
            return ".".join(key[1])
        return self.source_text(target)

    def definitions(self) -> None:
        full_urls = {
            (finding.evidence.line, finding.evidence.column): finding
            for finding in self.findings
            if finding.rule_id == ENDPOINT_RULE_ID and finding.value_type == "full_url"
            and finding.category is Category.ENDPOINT
        }
        reported: list[tuple[_Definition, Finding | None, _Value | None, Finding | None]] = []
        finding: Finding | None
        value: _Value | None
        for definition in self.definition_sites():
            target_name = definition.display.rsplit(".", 1)[-1]
            if definition.value is not None:
                literal = self._absolute_literal(definition.value)
                if literal is not None:
                    enriched = full_urls.get(literal[0])
                    if enriched is not None and enriched.extracted_value == literal[1] and (
                        _base_words(target_name) & _BASE_WORDS
                    ):
                        reported.append((definition, None, None, enriched))
                    continue
            if definition.value is not None and not self.has_location_token(definition.value):
                continue
            if definition.value is None and not definition.branches:
                continue
            compiler = self.compiler()
            if definition.value is not None:
                value = compiler.compile(definition.value)
            else:
                value = compiler.chain(
                    [test for test, _ in definition.branches], [right for _, right in definition.branches],
                    definition.fallback or {}, 0,
                )
            if value.kind not in _STRING_KINDS or value.kind in {"location", "array"} or (
                not value.location or value.program is None
            ):
                continue
            rendered = _Renderer(self).render(value)
            if not self._qualifies(rendered, target_name):
                continue
            finding = self._definition_finding(definition, rendered, value)
            reported.append((definition, finding, value, None))
        if not reported:
            return
        keys = {definition.key[1][0] for definition, *_ in reported if definition.key and definition.key[1]}
        self.paths.build_reads(keys)
        requests = self.request_positions()
        for definition, finding, value, enriched in reported:
            readers = self.readers(definition, requests)
            if finding is not None and value is not None:
                if readers:
                    finding.metadata["readers"] = readers[:MAX_READERS]
                    if len(readers) > MAX_READERS:
                        finding.metadata["readers_truncated"] = True
                self.plan.new.append(finding)
                self.plan.covered_literals[id(finding)] = value.literals
            elif enriched is not None:
                self.plan.updates.append((enriched, self._enriched(enriched, definition, readers)))

    def _absolute_literal(self, node: dict[str, Any]) -> tuple[tuple[int, int], str] | None:
        node = self.syntax.unwrap(node)
        if not isinstance(node, dict):
            return None
        text = self.literal_key(node) if node.get("type") in {"Literal", "TemplateLiteral"} else None
        position = _position(node)
        if text is None or position is None or not _ABSOLUTE_LITERAL.match(text):
            return None
        return position, text

    def _qualifies(self, rendered: _Rendered, target_name: str) -> bool:
        """Conditions A and B of F-03 §8.2 over the representative template."""
        parts = rendered.location_parts
        if not parts or parts <= {"search", "hash"}:
            return False
        url_shaped = rendered.lead in {"origin", "href", "documentUrl", "baseURI", "contextPath"} or (
            rendered.lead.startswith("pathname")
        ) or rendered.lead_text.startswith(("/", "http://", "https://")) or (
            rendered.template.startswith("{{location.protocol}}//")
        )
        if not url_shaped or rendered.spaced_literal:
            # Text with white space is a message about the page, not a URL.
            return False
        if rendered.path_literal:
            return True
        words = _base_words(target_name)
        if not words & _BASE_WORDS or (not rendered.lead_named and rendered.lead.startswith("pathname")):
            # A location part alone is a URL only under a base-like name, and only when it is a
            # whole part (`location.pathname`), not a piece cut from one.
            return False
        bare = len(rendered.parts) == 1 and rendered.lead in {"href", "documentUrl"}
        return not bare or bool(words & _STRONG_BASE_WORDS)

    def _finding(
        self,
        position: tuple[int, int],
        *,
        value_type: str,
        confidence: Confidence,
        title: str,
        description: str,
        value: str,
        metadata: dict[str, Any],
        tags: list[str],
        node_type: str = "",
    ) -> Finding:
        line, column = position
        snippet, lines = self.context.get_snippet(line, column=column)
        return Finding(
            rule_id=ENDPOINT_RULE_ID,
            category=Category.ENDPOINT,
            severity=Severity.INFO,
            confidence=confidence,
            title=title,
            description=description,
            extracted_value=value,
            value_type=value_type,
            evidence=Evidence(
                file_url=self.context.file_url,
                file_hash=self.context.file_hash,
                line=line,
                column=column,
                snippet=snippet,
                snippet_lines=lines,
                snippet_column_offset=self.context.snippet_column_offset(line, column),
                snippet_column_utf16=self.context.snippet_uses_utf16(line, column),
                ast_node_type=node_type,
            ),
            metadata=metadata,
            tags=tags,
        )

    def _definition_finding(self, definition: _Definition, rendered: _Rendered, value: _Value) -> Finding:
        confidence = (
            Confidence.LOW if value.unresolved
            else Confidence.MEDIUM if value.assumptions else Confidence.HIGH
        )
        metadata: dict[str, Any] = {
            "definition_target": definition.display,
            "url_resolution": resolved_url(rendered, "location", []),
            "is_first_party": self.context.is_first_party,
        }
        if value.assumptions:
            metadata["analysis_assumptions"] = sorted(value.assumptions)
        position = _position(definition.target) or (1, 0)
        return self._finding(
            position,
            value_type="base_url",
            confidence=confidence,
            title="Document-based URL definition",
            description=(
                f"{definition.display} is defined from the page location as {rendered.dollar}"
            ),
            value=rendered.dollar,
            metadata=metadata,
            tags=["base-url", "page-location"],
        )

    def _enriched(self, finding: Finding, definition: _Definition, readers: list[dict[str, Any]]) -> dict[str, Any]:
        metadata = copy.deepcopy(finding.metadata)
        literal = finding.extracted_value
        parts = location_parts(literal)
        metadata["definition_target"] = definition.display
        metadata["url_resolution"] = {
            "template": literal,
            "parts": [{"kind": "literal", "text": literal}],
            "resolution": "exact",
            "variants": [],
            "variants_truncated": False,
            "absolute": (
                [{"url": parts["href"], "basis": "literal", "confidence": "high", "target_ids": []}]
                if parts is not None else []
            ),
            "absolute_total": 1 if parts is not None else 0,
        }
        if readers:
            metadata["readers"] = readers[:MAX_READERS]
            if len(readers) > MAX_READERS:
                metadata["readers_truncated"] = True
        return {"metadata": metadata}

    def readers(self, definition: _Definition, requests: set[tuple[int, int]]) -> list[dict[str, Any]]:
        if definition.key is None:
            return []
        rows: set[tuple[int, int, str]] = set()
        target_span = span(definition.target)
        for read in self.paths.reads.get(definition.key, []):
            self.syntax.spend()
            read_span = span(read)
            if target_span is not None and read_span == target_span:
                continue
            kind = self._reader_kind(read, requests)
            position = _position(read)
            if kind is not None and position is not None:
                rows.add((position[0], position[1], kind))
        return [{"line": line, "column": column, "kind": kind} for line, column, kind in sorted(rows)]

    def _reader_kind(self, read: dict[str, Any], requests: set[tuple[int, int]]) -> str | None:
        """`fetch` (a request argument), `config` (a URL configuration key) or `concat`."""
        syntax = self.syntax
        current = read
        concatenated = False
        for _ in range(16):
            parent = syntax.parents.get(id(current))
            if not isinstance(parent, dict):
                break
            kind = parent.get("type")
            if (kind == "BinaryExpression" and parent.get("operator") == "+") or kind == "TemplateLiteral":
                concatenated = True
            elif kind in {"CallExpression", "NewExpression"} and parent.get("callee") is not current:
                if _position(parent) in requests:
                    return "fetch"
                if kind != "NewExpression" or name(parent.get("callee")) not in {"Request", "URL"}:
                    break
            elif kind == "Property" and parent.get("value") is current:
                if self.property_key(parent) in _CONFIG_READER_KEYS:
                    return "config"
                break
            elif kind not in {"LogicalExpression", "ParenthesizedExpression"} and not (
                kind == "ConditionalExpression" and parent.get("test") is not current
            ):
                break
            current = parent
        return "concat" if concatenated else None

    # ---------------------------------------------------------------- apply

    def apply(self) -> tuple[list[Finding], list[Finding]]:
        """The updated finding list and the findings this lane created or changed."""
        plan = self.plan
        touched: list[Finding] = []
        for finding, changes in plan.updates:
            for attribute, value in changes.items():
                setattr(finding, attribute, value)
            touched.append(finding)
        for finding, values, assumptions in plan.values:
            metadata = copy.deepcopy(finding.metadata)
            fill = resolve_request_values(metadata, values)
            if not fill.changed:
                continue
            used: set[str] = set()
            for token in fill.filled:
                used |= assumptions.get(token, frozenset())
            add_analysis_assumptions(metadata, used)
            finding.metadata = metadata
            if all(item is not finding for item in touched):
                touched.append(finding)
        findings = [*self.findings, *plan.new]
        touched.extend(plan.new)
        findings = self._merge_requests(findings, plan.removed)
        return findings, touched

    def _merge_requests(self, findings: list[Finding], removed: set[int]) -> list[Finding]:
        """Re-templated requests that are now the same request become one finding."""
        groups: dict[str, Finding] = {}
        for finding in findings:
            if id(finding) in removed or "url_resolution" not in finding.metadata or (
                finding.value_type != "api_endpoint" or finding.rule_id != ENDPOINT_RULE_ID
            ):
                continue
            metadata = finding.metadata
            key = json.dumps(
                [metadata.get("method"), finding.extracted_value, metadata.get("request_contract")],
                sort_keys=True, default=str,
            )
            first = groups.get(key)
            if first is None:
                groups[key] = finding
                continue
            for field_name in ("call_sites", "url_argument_sources"):
                merged = [*(first.metadata.get(field_name) or []), *(metadata.get(field_name) or [])]
                if merged:
                    unique = sorted({json.dumps(item): item for item in merged}.values(), key=json.dumps)
                    first.metadata[field_name] = unique
            observed = sorted({*(first.metadata.get("methods_observed") or []), *(metadata.get("methods_observed") or [])})
            if observed:
                first.metadata["methods_observed"] = observed
            removed.add(id(finding))
            covered = self.plan.covered_literals.get(id(finding))
            if covered:
                self.plan.covered_literals[id(first)] = self.plan.covered_literals.get(id(first), frozenset()) | covered
        return [finding for finding in findings if id(finding) not in removed]


def _path_value(template: str) -> str:
    """The path of a request template, for path-parameter detection (location parts removed)."""
    value = re.sub(r"^\$\{(?:location\.(?:origin|href|documentUrl)|document\.baseURI)\}", "", template)
    return value.replace("${contextPath}", "")


def request_path_value(template: str) -> str:
    """The path of a re-templated request URL that path-parameter detection reads (public)."""
    return _path_value(template)


def base_severity(finding: Finding) -> Severity:
    """A request's severity before IDOR evidence, which alone raises INFO to LOW."""
    if "idor_candidate" in finding.tags and finding.severity is Severity.LOW:
        return Severity.INFO
    return finding.severity


def refreshed_path_evidence(
    finding: Finding, metadata: dict[str, Any], url: str, severity: Severity, detector: EndpointDetector,
) -> dict[str, Any]:
    """The ``tags``, ``severity`` and ``metadata`` of a request after its URL became ``url``.

    Path parameters and IDOR evidence follow the new text (the module-export linker's rule);
    location parts are not path segments (the location lane's rule). ``severity`` is the one
    before IDOR evidence; one that something else set since is kept.
    """
    expected = Severity.LOW if "idor_candidate" in finding.tags and severity == Severity.INFO else severity
    result = RuleResult(
        rule_id=finding.rule_id, category=finding.category, severity=severity,
        confidence=finding.confidence, title=finding.title, description=finding.description,
        extracted_value=request_path_value(url), value_type=finding.value_type,
        line=finding.evidence.line, column=finding.evidence.column,
        tags=list(finding.tags), metadata=metadata,
    )
    detector.refresh_path_parameters(result)
    return {
        "tags": result.tags,
        "severity": result.severity if finding.severity == expected else finding.severity,
        "metadata": result.metadata,
    }


def retemplated_confidence(confidence: Confidence, *, unresolved: bool, assumptions: bool) -> Confidence:
    """The confidence of a request whose URL the lane (or the member-path linker) composed.

    The detector rated the URL it could not read; once every part of it is read, the request is
    rated like a directly composed one (b3 like b2, F-03 §2.1): LOW becomes MEDIUM. A URL that
    rests on an assumption is at most MEDIUM.
    """
    if not unresolved and confidence is Confidence.LOW:
        confidence = Confidence.MEDIUM
    if assumptions and confidence is Confidence.HIGH:
        confidence = Confidence.MEDIUM
    return confidence


def _describes_locations(context: AnalysisContext, findings: Sequence[Finding]) -> bool:
    if _LOCATION_TOKEN.search(context.source_content) or "addProvider" in context.source_content:
        return True
    return any(
        finding.rule_id == ENDPOINT_RULE_ID and finding.value_type == "full_url" for finding in findings
    )


def location_lane_applies(context: AnalysisContext, findings: list[Finding]) -> bool:
    """Whether the file has anything the lane describes (a cheap check, no syntax work).

    Without a page-location token, an Ext.Direct provider, an absolute URL literal or a request
    that reads a global path (:func:`value_read_tokens`, :func:`url_reads_globals`) the lane has
    nothing to describe, so it neither runs nor discloses that it did not run.
    """
    return _describes_locations(context, findings) or any(
        value_read_tokens(finding) or url_reads_globals(finding) for finding in findings
    )


def apply_location_lane(
    ir: IntermediateRepresentation,
    context: AnalysisContext,
    findings: list[Finding],
    engine: RuleEngine,
) -> list[Finding]:
    """Run the location lane over one analysed file and return its updated findings.

    Every change is planned first and applied at the end, so an interruption (the work deadline,
    raised as ``AnalysisDeadlineReached`` by the syntax queries) leaves the findings unchanged.
    """
    from bundleInspector.rules.engine import _usv_finding

    locations = _describes_locations(context, findings)
    values = any(value_read_tokens(finding) for finding in findings)
    urls = any(url_reads_globals(finding) for finding in findings)
    if not locations and not values and not urls:
        return findings
    syntax = source_syntax(ir, context)
    if syntax is None:
        return findings
    lane = _Lane(syntax, ir, context, findings, engine)
    try:
        if locations:
            lane.run()
        # A file without page-location code only has its requests' URLs and values resolved.
        if urls:
            lane.resolve_urls()
        if values:
            lane.resolve_values()
    except SyntaxBudgetExceeded as error:
        record_syntax_incomplete(context, str(error))
    # Like every other producer, the lane adds the event list only when it has an event.
    events = context.metadata.setdefault("analysis_incomplete", []) if lane.events else None
    if isinstance(events, list):
        for event in lane.events:
            if event not in events:
                events.append(event)
    if not lane.plan.updates and not lane.plan.new and not lane.plan.values:
        return findings
    updated, touched = lane.apply()
    for finding in touched:
        _usv_finding(finding)
    kept = {id(finding) for finding in engine._apply_confidence_threshold(touched, context)}
    touched_ids = {id(finding) for finding in touched}
    result = [finding for finding in updated if id(finding) not in touched_ids or id(finding) in kept]
    covered: set[tuple[int, int]] = set()
    for finding in result:
        covered |= lane.plan.covered_literals.get(id(finding), frozenset())
    if covered:
        # F03-6: a path literal composed with a page location part is a piece of that URL; it is
        # never also a standalone Lane C clue.
        result = [
            finding for finding in result
            if not (
                finding.rule_id == ENDPOINT_RULE_ID and finding.value_type in _LANE_C_CLUES
                and (finding.evidence.line, finding.evidence.column) in covered
                and id(finding) not in touched_ids
            )
        ]
    return result


def open_url_identities(
    ir: IntermediateRepresentation,
    context: AnalysisContext,
    calls: Sequence[tuple[tuple[int, int], object]],
) -> list[str]:
    """What tells the URLs of requests apart whose known text is the same.

    ``calls`` are request calls (position, function name). Each one's identity is the URL program
    with its reads of global paths and of the page location; it is empty when the URL reads
    neither, because its unknown parts then say nothing about the request (``fetch(a+"/x")`` and
    ``fetch(b+"/x")`` with two parameters). ``window.A+"/x"`` and ``window.B+"/x"`` are requests to
    two servers: this file or another one of the page gives each path its value.
    """
    identities = [""] * len(calls)
    syntax = source_syntax(ir, context)
    if syntax is None:
        return identities
    lane = _Lane(syntax, ir, context, [], None)
    try:
        for index, (site, function) in enumerate(calls):
            call = lane.request_call(site, function)
            argument = lane.url_argument(call) if call is not None else None
            if call is None or argument is None:
                continue
            compiler = _IdentityCompiler(lane)
            value = lane.request_url(call, argument, compiler)
            if value.program is not None and (compiler.reads or value.location):
                identities[index] = json.dumps(_without_local_names(value.program), sort_keys=True)
    except SyntaxBudgetExceeded as error:
        record_syntax_incomplete(context, str(error))
    return identities


def _own_site_first(sites: list[tuple[int, int]], finding: Finding) -> None:
    """Put the call the finding describes first: its reconstruction names that call's operands."""
    sites.sort(key=(finding.evidence.line, finding.evidence.column).__ne__)


def _same_composition(first: Program | None, second: Program | None) -> bool:
    """Whether two calls compose the same URL, however they name what the analysis does not know.

    ``fetch(API + "/users/" + id)`` and ``fetch(API + "/users/" + userId)`` are one request.
    """
    if first is None or second is None or first == second:
        return first is second or first == second
    return _without_local_names(first) == _without_local_names(second)


def _without_local_names(program: Program) -> Program:
    """The program with every operand numbered instead of named; a global path is its own number.

    Equal names keep one number: ``"/" + a + "/" + a`` is not ``"/" + a + "/" + b``.
    """
    numbers: dict[str, int] = {}

    def unnamed(node: Any) -> Any:
        if isinstance(node, list):
            return [unnamed(item) for item in node]
        if not isinstance(node, dict):
            return node
        if node.get("op") == "placeholder":
            if MEMBER_PATH_READ_KEY in node:
                return {"op": "placeholder", MEMBER_PATH_READ_KEY: node[MEMBER_PATH_READ_KEY]}
            # An operand without a name is a value of its own.
            token = str(node.get("token") or f"#{len(numbers)}")
            return {"op": "placeholder", "number": numbers.setdefault(token, len(numbers))}
        return {key: unnamed(item) for key, item in node.items()}

    result: Program = unnamed(program)
    return result


def member_path_table(ir: IntermediateRepresentation, context: AnalysisContext, engine: RuleEngine) -> dict[str, list[dict[str, Any]]]:
    """The global member-path table of one file (F-03 §9.1 item 4, for cross-asset linking).

    Keys are dotted global paths (``NX.direct.api.PROVIDER_BASE_URL``); each entry lists the
    file's writes in source order as ``{line, column, template?, program?, analysis_assumptions?}``
    or ``{unresolved: true}`` when the soundness rules forbid resolving the path.
    """
    syntax = source_syntax(ir, context)
    if syntax is None:
        return {}
    lane = _Lane(syntax, ir, context, [], engine)
    try:
        return lane.paths.public_table()
    except SyntaxBudgetExceeded as error:
        record_syntax_incomplete(context, str(error))
        return {}


# ------------------------------------------------------------------------------------------------
# Cross-asset member paths (F-03 §9.1 item 4)


def _usv_json(value: Any) -> Any:
    """Copy of JSON data with every string a sequence of Unicode scalar values (UTF-8 safe)."""
    if type(value) is str:
        return usv_text(value)
    if isinstance(value, dict):
        return {usv_text(key) if type(key) is str else key: _usv_json(item) for key, item in value.items()}
    if isinstance(value, list):
        return [_usv_json(item) for item in value]
    return value


def member_path_summary(
    ir: IntermediateRepresentation,
    context: AnalysisContext,
    engine: RuleEngine,
    findings: Sequence[Finding],
    *,
    pages: Sequence[Mapping[str, str]],
) -> tuple[dict[str, Any] | None, list[dict[str, Any]]]:
    """The file's member-path summary for cross-asset linking, and the notes it raised.

    Scripts of one page share the global namespace (F-03 §9.1 item 4). The summary (JSON, it
    crosses process boundaries and is kept in checkpoints) records, version
    ``MEMBER_PATH_SUMMARY_VERSION``:

    * ``pages``: the document pages that ran the file as a script, in the JSON form of
      ``core.request_urls.execution_page_json`` (each page's scripts are one linking family);
    * ``paths``: the file's global member-path facts (:meth:`_MemberTable.link_entries`);
    * ``with_writes``: targets written inside ``with`` bodies (``_MemberTable._with_write``);
    * ``reads``: its requests that read global paths it never writes (:meth:`_Lane.request_reads`);
    * ``values``: its requests whose header, query or body values read global paths it never
      writes (:meth:`_Lane.value_read_rows`);
    * ``definitions``: its definition findings of global paths (:meth:`_Lane.definition_ids`);
    * ``truncated``: not every path or read is recorded (the 50,000 budget, the syntax allowance,
      or no syntax index for the file): a path missing from ``paths`` may still be written.

    Keys without content are left out. None when the file has nothing to link (no global paths,
    reads, value reads, ``with`` writes or truncation). The notes are the lane's budget events and any syntax
    notes this pass recorded in ``context`` (the caller discloses them with the file's events).

    Escapes (an object passed on, which code elsewhere may mutate) are indexed for the roots the
    file writes or reads in a request; code that only passes another script's object on is
    covered by the analysis assumption that external code preserves network globals.
    """
    summary: dict[str, Any] = {
        "version": MEMBER_PATH_SUMMARY_VERSION,
        "pages": sorted((dict(page) for page in pages), key=lambda page: page.get("page_url", "")),
    }
    recorded = context.metadata.get("analysis_incomplete")
    known = list(recorded) if isinstance(recorded, list) else []
    events: list[dict[str, Any]] = []

    def new_notes() -> list[dict[str, Any]]:
        current = context.metadata.get("analysis_incomplete")
        if not isinstance(current, list):
            return []
        return [dict(event) for event in current if isinstance(event, dict) and event not in known]

    if ir.partial or not isinstance(ir.raw_ast, dict):
        # No syntax index exists for a partial tree: what the file writes is unknown.
        summary["truncated"] = True
        return summary, events
    syntax = source_syntax(ir, context)
    if syntax is None:
        summary["truncated"] = True
        return summary, new_notes()
    lane = _Lane(syntax, ir, context, list(findings), engine)
    try:
        reads, reads_truncated = lane.request_reads()
        value_rows, values_truncated = lane.value_read_rows()
        roots = {reader["path"][0] for row in reads for reader in row["readers"]}
        roots |= {item["path"][0] for row in value_rows for item in row["reads"]}
        roots |= {
            path[0] for row in value_rows for item in row["reads"] if "program" in item
            for path in _tagged_reads(item["program"])
        }
        entries, paths_truncated = lane.paths.link_entries(roots)
        definitions = lane.definition_ids()
        with_writes = sorted(lane.paths.with_writes)
    except SyntaxBudgetExceeded as error:
        record_syntax_incomplete(context, str(error))
        summary["truncated"] = True
        return summary, [*lane.events, *new_notes()]
    if entries:
        summary["paths"] = entries
    if with_writes:
        summary["with_writes"] = [list(path) for path in with_writes]
    if reads:
        summary["reads"] = reads
    if value_rows:
        summary["values"] = value_rows
    if definitions:
        summary["definitions"] = definitions
    if reads_truncated or values_truncated or paths_truncated:
        summary["truncated"] = True
    events = [*lane.events, *new_notes()]
    if set(summary) <= {"version", "pages"}:
        return None, events
    return _usv_json(summary), events


def _program_unresolved(program: Program) -> bool:
    """Whether a program has an operand it could not read (which last write applies is not one)."""
    return any(
        node.get("op") == "placeholder" and node.get("reason") != MEMBER_PATH_LAST_WRITE_UNKNOWN
        for node in _program_nodes(program)
    )


# A placeholder expression that is a static member path (`window.APP_ID`, `APP_ID`).
_STATIC_PATH_EXPR = re.compile(r"[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)*")
# A string method of one that the compiler evaluates (`window.API_BASE.replace(/\/$/, "")`).
_STATIC_PATH_TEXT_CALL = re.compile(
    _STATIC_PATH_EXPR.pattern
    + r"\.(?:concat|replace|split|toLowerCase|toString|toUpperCase|valueOf)\("
)


def _open_url_exprs(metadata: Mapping[str, Any]) -> dict[str, str]:
    """``expression -> reason`` of the operands a request's URL template could not read."""
    reconstruction = metadata.get("request_reconstruction")
    url = reconstruction.get("url") if isinstance(reconstruction, dict) else None
    listed = reconstruction.get("placeholders") if isinstance(reconstruction, dict) else None
    template = url.get("template") if isinstance(url, dict) else None
    if not isinstance(listed, list) or not isinstance(template, str):
        return {}
    return {
        entry["expr"]: str(entry.get("reason")) for entry in listed
        if isinstance(entry, dict) and isinstance(entry.get("token"), str) and entry["token"] in template
        and isinstance(entry.get("expr"), str) and entry["expr"]
    }


def _open_url_text(finding: Finding) -> bool:
    """Whether the request's text has an unknown part, or leaves out a base URL it does not know.

    The text of a request whose axios base URL is not known is the path alone; the URL template of
    its reconstruction has the base's expression before it.
    """
    if "${" in finding.extracted_value:
        return True
    reconstruction = finding.metadata.get("request_reconstruction")
    url = reconstruction.get("url") if isinstance(reconstruction, dict) else None
    template = url.get("template") if isinstance(url, dict) else None
    return (
        isinstance(template, str) and template.startswith("{{")
        and template.endswith("}}/" + finding.extracted_value.lstrip("/"))
    )


def url_reads_globals(finding: Finding) -> bool:
    """Whether a request's URL has an operand that may be a global path the file writes.

    A cheap check on the finding alone: the operand's root is no binding of the file (reason
    ``external_value``), or it is a string method of a static path.
    """
    metadata = finding.metadata
    return (
        finding.rule_id == ENDPOINT_RULE_ID and finding.value_type == "api_endpoint"
        and finding.category is Category.ENDPOINT and "decoded_payload" not in metadata
        and _open_url_text(finding) and any(
            reason == "external_value" or reason == "call_result" and _STATIC_PATH_TEXT_CALL.match(expr)
            for expr, reason in _open_url_exprs(metadata).items()
        )
    )


def _adds_unknown(program: Program, open_exprs: Mapping[str, str]) -> bool:
    """Whether a composed URL has an unknown operand that the reconstruction had read.

    An operand the reconstruction could not read either keeps its expression, or a binding of the
    file (``const t = f()``) is replaced by its value: one operand each.
    """
    unknown = {
        str(node.get("expr")) for node in _program_nodes(program)
        if node.get("op") == "placeholder" and node.get("reason") != MEMBER_PATH_LAST_WRITE_UNKNOWN
    }
    replaced = [
        expr for expr, reason in open_exprs.items() if expr not in unknown and reason != "external_value"
    ]
    return len(unknown - set(open_exprs)) > len(replaced)


def value_read_tokens(finding: Finding) -> dict[str, str]:
    """The placeholders of a request's header, query and body values that read a global path.

    A request finding of the endpoint detector whose ``request_reconstruction`` lists a
    placeholder of reason ``external_value`` (its root is no binding of the file) named by a
    static member path, standing in a header or query value or in the body or a body variant:
    ``token`` -> the path expression (``{{window.APP_ID}}`` -> ``window.APP_ID``). A cheap check on
    the finding alone; the lane confirms the reads in the syntax.
    """
    metadata = finding.metadata
    if (
        finding.rule_id != ENDPOINT_RULE_ID or finding.value_type != "api_endpoint"
        or finding.category is not Category.ENDPOINT or "decoded_payload" in metadata
    ):
        return {}
    reconstruction = metadata.get("request_reconstruction")
    if not isinstance(reconstruction, dict) or not isinstance(reconstruction.get("placeholders"), list):
        return {}
    texts: list[str] = []
    for part in ("headers", "query"):
        for item in reconstruction.get(part) or []:
            if isinstance(item, dict) and isinstance(item.get("value"), str):
                texts.append(item["value"])
    body = reconstruction.get("body")
    if isinstance(body, dict):
        if isinstance(body.get("text"), str):
            texts.append(body["text"])
        for variant in body.get("variants") or []:
            if isinstance(variant, dict) and isinstance(variant.get("text"), str):
                texts.append(variant["text"])
    if not any("{{" in text for text in texts):
        return {}
    tokens: dict[str, str] = {}
    for entry in reconstruction["placeholders"]:
        if not isinstance(entry, dict) or entry.get("reason") != "external_value":
            continue
        token, expr = entry.get("token"), entry.get("expr")
        if (
            isinstance(token, str) and isinstance(expr, str) and token == "{{" + expr + "}}"
            and _STATIC_PATH_EXPR.fullmatch(expr) and any(token in text for text in texts)
        ):
            tokens[token] = expr
    return tokens


def constant_texts(program: Program) -> tuple[str, ...] | None:
    """The strings a value program yields wherever it runs (one per variant), or None.

    None when the program reads the page location or has an operand it could not read: such a
    value is not one string a request value can take. Variants come from writes whose order is
    not known (``member_path_last_write_unknown``).
    """
    nodes = list(_program_nodes(program))
    if any(node.get("op") == "loc" for node in nodes) or _program_unresolved(program):
        return None
    rows, truncated = program_variants(program)
    if truncated:
        return None
    choices: list[tuple[bool, ...] | None] = list(rows) if len(rows) > 1 else [None]
    texts: list[str] = []
    for row in choices:
        text = evaluate_program(program, _NO_PAGE, variant_choices=row)
        if text is None:
            return None
        if text not in texts:
            texts.append(text)
    return tuple(texts)


def constant_values(program: Program) -> tuple[RequestValue, ...] | None:
    """The values a value program yields wherever it runs (one per variant), or None.

    :func:`constant_texts` for a program whose value need not be a string: each variant is a
    `RequestValue` as JavaScript holds it — a string, a number, a boolean, null, an array or a
    plain object (``50`` and ``"50"`` stay two values); any other result, the page location or an
    operand the program could not read makes the value None.
    """
    nodes = list(_program_nodes(program))
    if any(node.get("op") == "loc" for node in nodes) or _program_unresolved(program):
        return None
    rows, truncated = program_variants(program)
    if truncated:
        return None
    choices: list[tuple[bool, ...] | None] = list(rows) if len(rows) > 1 else [None]
    values: dict[tuple[Any, ...], RequestValue] = {}
    for row in choices:
        found = evaluate_program_values(program, _NO_PAGE, variant_choices=row)
        if found is None:
            return None
        # `True == 1` in Python: a value is told apart by its type too.
        values.setdefault(value_identity(found[0]), found[0])
    return tuple(values.values())


def add_analysis_assumptions(metadata: dict[str, Any], assumptions: Iterable[str]) -> None:
    """Add assumptions to a request finding's metadata and its reconstruction (in place)."""
    added = set(assumptions)
    if not added:
        return
    containers = [metadata]
    reconstruction = metadata.get("request_reconstruction")
    if isinstance(reconstruction, dict):
        containers.append(reconstruction)
    for container in containers:
        known = container.get("analysis_assumptions")
        known_list = [item for item in known if isinstance(item, str)] if isinstance(known, list) else []
        container["analysis_assumptions"] = sorted(set(known_list) | added)


@dataclass(frozen=True)
class LinkedUrl:
    """A request URL composed with member-path values another asset of the page writes.

    ``value`` is the representative template in the ``${…}`` form (``extracted_value`` and
    ``request_contract.url``); ``resolution`` the ``ResolvedUrl`` (README §4.2) of both URL
    containers. ``location`` is True when the URL reads the page location (its absolute URLs are
    computed per page); ``events`` are lane notes of the rendering (``location_variants_truncated``).
    """

    value: str
    resolution: dict[str, Any]
    location: bool
    unresolved: bool
    events: tuple[dict[str, Any], ...]

    def level(self, *, assumed: bool) -> str:
        """The confidence of the URL: an unknown host is low, a known one with unknown parts medium."""
        if self.unresolved and not self.resolution["absolute"]:
            return "low"
        return "medium" if self.unresolved or assumed else "high"


def render_linked_url(
    program: Program, *, confidence: str, basis_location: Mapping[str, Any] | None = None,
) -> LinkedUrl | None:
    """Render a composed request URL program the way the lane re-templates in-file requests.

    A program that reads the page location is rendered only when its template names a location
    part or encodes one behind literal text (as :meth:`_Lane._site_value` requires); its resolution is ``location`` and keeps the
    program for page-by-page concretization. Any other program is text: an absolute http(s) value
    (or the absolute value of each variant) is an ``absolute[]`` entry of basis ``member_path``
    (``confidence``; a variant is ``medium`` and names its ``condition``), resolution
    ``resolved``. So is a template whose host is known in full (``https://h.example.com/u/{{id}}``,
    ``medium``). Otherwise the resolution is ``unresolved`` (an operand is unknown) or ``page_relative``. The
    program of a text URL is not stored, so page absolutization resolves its text.
    """
    sink = _CollectedEvents()
    location = any(node.get("op") == "loc" for node in _program_nodes(program))
    unresolved = _program_unresolved(program)
    value = _Value("string", copy.deepcopy(program), location=location, unresolved=unresolved)
    rendered = _Renderer(sink).render(value)
    if location and not rendered.location_named and (unresolved or not rendered.location_encoded):
        return None
    absolute: list[dict[str, Any]] = []
    if not location and rendered.program is not None:
        absolute = _member_path_absolute(rendered, confidence, basis_location)
    if location:
        kind = "location"
    elif absolute:
        kind = "resolved"
    elif unresolved:
        kind = "unresolved"
    else:
        kind = "page_relative"
    resolution = resolved_url(rendered, kind, absolute)
    if not location:
        resolution.pop("program", None)
    return LinkedUrl(rendered.dollar, resolution, location, unresolved, tuple(sink.events))


# The host of a URL template, complete before its first placeholder.
_KNOWN_HOST = re.compile(r"https?://[^/?#\\{}\s]+(?=[/?#])", re.IGNORECASE)


def _member_path_absolute(
    rendered: _Rendered, confidence: str, basis_location: Mapping[str, Any] | None,
) -> list[dict[str, Any]]:
    program = rendered.program or {}
    rows, _ = program_variants(program)
    choices: list[tuple[str | None, tuple[bool, ...] | None]] = (
        [(f"V{index}", row) for index, row in enumerate(rows, 1)] if len(rows) > 1 else [(None, None)]
    )
    entries: list[dict[str, Any]] = []
    for condition, row in choices:
        text = evaluate_program(program, _NO_PAGE, variant_choices=row)
        if text is not None:
            parts = location_parts(text) if re.match(r"https?://", text, re.I) else None
            url = parts["href"] if parts is not None else ""
        else:
            template = rendered.template if condition is None else next(
                (item["template"] for item in rendered.variants if item["id"] == condition), "",
            )
            host = _KNOWN_HOST.match(template)
            url = template if host is not None and location_parts(host.group(0)) is not None else ""
        if not url:
            continue
        entry: dict[str, Any] = {"url": url, "basis": MEMBER_PATH_BASIS}
        if condition is None and basis_location is not None:
            entry["basis_location"] = dict(basis_location)
        entry["target_ids"] = []
        entry["confidence"] = confidence if condition is None and text is not None else "medium"
        if condition is not None:
            entry["condition"] = condition
        entries.append(entry)
    return entries
