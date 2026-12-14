"""
Static evaluation of bundler runtimes.

A production bundle rarely names its lazy scripts with a literal ``import("./x.js")``. The URLs
live in generated runtime code instead: a webpack chunk-filename function, a Vite preload table,
a Next.js build manifest, or an argument of ``new Worker`` / ``navigator.serviceWorker.register``
/ ``importScripts``. This module recovers those script references from an ESTree-like AST (the
shape produced by :mod:`bundleInspector.parser.js_parser`) without executing anything.

The module is pure: no I/O, no network, no dependency on the rest of the pipeline. Every result
is plain, hashable, picklable data so it can cross a worker-process boundary, and every traversal
is linear in its input or stops at an explicit bound that is reported: analysis bounds in
``BundleRuntimeFacts.truncated``, the resolution bound ``MAX_CHUNK_FILENAMES`` through
``chunk_filename_demand``.

Public API
----------
``analyze_bundle_runtime(ast)``
    Walk one AST and return :class:`BundleRuntimeFacts`.
``analyze_source_text(source)``
    Regex/lexical fallback for sources whose AST is unavailable.
``analyze_parsed_bundle(ast, source)``
    Pick between the two for one parse result (structural AST, else source text).
``resolve_runtime_urls(facts, script_url=..., document_urls=..., extra_chunk_ids=...)``
    Turn the facts of one script into absolute candidate URLs (bounded; incremental for newly
    known chunk ids with ``extra_ids_only``).
``chunk_filename_demand(facts, extra_chunk_ids)``
    How many chunk-filename evaluations that resolution needs, against ``MAX_CHUNK_FILENAMES``.
``ChunkUrlRule.filenames(extra_chunk_ids)``
    Evaluate one chunk-filename function for every known chunk id (public-path relative).
``extract_route_paths(source)``
    Lexical extraction of client-route patterns from a bundle body.
``expand_route_pattern(pattern, placeholder)``
    Turn a route pattern into a concrete path (or ``None`` when it is parameterized and no
    placeholder was configured).
"""

from __future__ import annotations

import re
from collections.abc import Callable, Iterable, Iterator, Sequence
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urljoin, urlsplit, urlunsplit

__all__ = [
    "BASE_DEPLOYMENT",
    "BASE_DOCUMENT",
    "BASE_NEXT_ASSETS",
    "BASE_SCRIPT",
    "EMPTY_FACTS",
    "KIND_IMPORT_SCRIPTS",
    "KIND_MODULE_URL",
    "KIND_NEXT_PAGE_CHUNK",
    "KIND_SERVICE_WORKER",
    "KIND_SHARED_WORKER",
    "KIND_VITE_DEPENDENCY",
    "KIND_WEBPACK_CHUNK",
    "KIND_WORKER",
    "MAX_CHUNK_FILENAMES",
    "MAX_CHUNK_IDS",
    "MAX_REFERENCES",
    "BundleRuntimeFacts",
    "ChunkUrlRule",
    "PublicPath",
    "ResolvedRuntimeUrl",
    "RouteScan",
    "RuntimeReference",
    "analyze_bundle_runtime",
    "analyze_parsed_bundle",
    "analyze_source_text",
    "chunk_filename_demand",
    "chunk_global_name",
    "expand_route_pattern",
    "extract_route_paths",
    "is_parameterized_route",
    "js_number_text",
    "resolve_runtime_urls",
]

# --------------------------------------------------------------------------------------------
# Identities
# --------------------------------------------------------------------------------------------

KIND_WEBPACK_CHUNK = "webpack_chunk"
KIND_WORKER = "worker"
KIND_SHARED_WORKER = "shared_worker"
KIND_SERVICE_WORKER = "service_worker"
KIND_IMPORT_SCRIPTS = "import_scripts"
KIND_MODULE_URL = "module_url"
KIND_VITE_DEPENDENCY = "vite_dependency"
KIND_NEXT_PAGE_CHUNK = "next_page_chunk"

# How a specifier is turned into an absolute URL.
BASE_SCRIPT = "script"  # relative to the script that contains the reference
BASE_DOCUMENT = "document"  # relative to the page that loaded the script
BASE_DEPLOYMENT = "deployment"  # relative to the bundler's deployment base (Vite `base`)
BASE_NEXT_ASSETS = "next_assets"  # relative to `<assetPrefix>/_next/`

# --------------------------------------------------------------------------------------------
# Bounds (every one that drops work is reported: through `truncated`, or for the resolution bound
# MAX_CHUNK_FILENAMES through `chunk_filename_demand`)
# --------------------------------------------------------------------------------------------

MAX_CHUNK_IDS = 20_000
# Chunk-filename evaluations (rule x chunk id) one resolution of one script may spend across ALL
# of its chunk rules. Every rule that accepts ids it does not list is evaluated for every known
# id, so the per-rule id bound alone would let 16 rules over 20,000 ids name 320,000 scripts.
MAX_CHUNK_FILENAMES = MAX_CHUNK_IDS
MAX_REFERENCES = 5_000
MAX_SPECIFIER_LENGTH = 2_048
MAX_CHUNK_RULES = 16
MAX_PUBLIC_PATHS = 64
MAX_EXPRESSION_DEPTH = 24
MAX_EXPRESSION_OPERANDS = 4_096
MAX_CASE_BRANCHES = 4_096
MAX_RESOLUTION_BASES = 4
MAX_ROUTE_PATHS = 200
MAX_ROUTE_CANDIDATE_MATCHES = 2_000
_MAX_ARRAY_ELEMENTS = 50_000
_ROUTE_OBJECT_LOOKBEHIND = 1_500
_ROUTE_OBJECT_LOOKAHEAD = 3_000
# Characters one route scan may spend inspecting the object literals around its candidates.
# An ordinary route record costs a few hundred; only input built to defeat the scan (every
# candidate inside a literal that never closes) reaches the window size per candidate.
_ROUTE_SCAN_CHARACTER_BUDGET = 3_000_000

_TRUNCATED_CHUNK_IDS = "chunk_ids"
_TRUNCATED_REFERENCES = "references"
_TRUNCATED_CHUNK_RULES = "chunk_rules"

# An id no object literal can name; evaluating a rule with it tells whether the rule also
# produces a filename for ids it does not list.
_PROBE_CHUNK_ID = "\x00bundleinspector-probe"

_JS_FILE_RE = re.compile(r"\.(?:js|mjs|cjs)(?:\?[^\s#]{0,512})?$", re.IGNORECASE)
_URL_SCHEME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*:")
_WEB_SCHEME_RE = re.compile(r"^https?://", re.IGNORECASE)
_CHUNK_GLOBAL_PREFIXES = ("webpackChunk", "webpackJsonp")
_GLOBAL_OBJECT_NAMES = frozenset({"self", "window", "globalThis", "global"})
_SHADOWABLE_GLOBALS = frozenset({"Worker", "SharedWorker", "URL", "importScripts"})
_DOCUMENT_BASE_MEMBERS = frozenset({"baseURI", "location", "href", "URL", "documentURI"})
_PUBLIC_PATH_PREFIXES = ("/", "./", "../", "http://", "https://")
_SKIP_KEYS = frozenset({
    "loc",
    "range",
    "raw",
    "start",
    "end",
    "parse_completeness",
    "_bundleinspector_source_coordinates",
})


# --------------------------------------------------------------------------------------------
# Data model
# --------------------------------------------------------------------------------------------


@dataclass(frozen=True)
class RuntimeReference:
    """One script reference written literally in the bundle.

    ``specifier`` is the path or URL exactly as the runtime would request it before the browser
    resolves it; ``base`` says which URL it is relative to.
    """

    specifier: str
    kind: str
    base: str = BASE_SCRIPT


@dataclass(frozen=True)
class PublicPath:
    """A webpack public path assignment (``X.p = ...``) owned by the runtime object ``owner``.

    ``kind == "literal"``: ``value`` is the configured ``output.publicPath`` string.
    ``kind == "automatic"``: the runtime derives the path from ``document.currentScript.src``;
    ``value`` is the relative suffix it appends to the script directory (usually ``""`` or
    ``"../../"``).
    """

    owner: str
    kind: str
    value: str


@dataclass(frozen=True)
class ChunkUrlRule:
    """A statically evaluated chunk-filename function.

    ``expression`` is a small, closed expression tree (nested tuples only) over the chunk id:

    ``("lit", text)`` | ``("id",)`` | ``("map", ((key, value), ...))`` |
    ``("cat", (expr, ...))`` | ``("or", expr, expr)`` | ``("nc", expr, expr)`` |
    ``("case", ((test, expr), ...), default)`` with tests
    ``("eq", (text, ...))`` | ``("ne", (text, ...))`` | ``("in", (key, ...))`` |
    ``("not", test)`` | ``("any", (test, ...))``.

    ``chunk_ids`` are the ids the function itself names (object-literal keys and equality
    literals). ``accepts_unknown_ids`` is true when the function also yields a filename for an id
    it does not name (for example ``e => e + ".js"``); such ids must come from elsewhere, e.g.
    ``X.e(<id>)`` calls recorded in ``BundleRuntimeFacts.ensure_chunk_ids``.
    ``owner`` is the runtime object the function belongs to (``X`` in ``X.u = ...`` or in an
    ``X.p +`` prefix) and selects the matching :class:`PublicPath`. ``includes_public_path``
    marks the webpack <= 4 form whose expression already started with ``X.p``; the public path
    is applied once, by :func:`resolve_runtime_urls`.
    """

    expression: tuple[Any, ...]
    chunk_ids: tuple[str, ...]
    owner: str | None = None
    includes_public_path: bool = False
    accepts_unknown_ids: bool = False

    def filename(self, chunk_id: str) -> str | None:
        """Return the public-path-relative script filename for one chunk id, if it has one."""
        value = _compile_expression(self.expression)(chunk_id)
        return value if value is not None and _is_script_filename(value) else None

    def filenames(self, extra_chunk_ids: Iterable[str] = ()) -> list[tuple[str, str]]:
        """Evaluate the rule for every named id (plus ``extra_chunk_ids`` when it accepts them).

        Returns ``(chunk_id, filename)`` pairs in deterministic id order; a filename shared by
        several ids is reported once. A constant function (``e => "async.js"``) names no id and
        yields a single pair with an empty id.
        """
        return _evaluate_rule(
            self,
            sorted(_rule_chunk_ids(self, extra_chunk_ids), key=_chunk_id_sort_key),
            constant=self.accepts_unknown_ids,
        )


def _rule_chunk_ids(
    rule: ChunkUrlRule,
    extra_chunk_ids: Iterable[str],
    *,
    extra_ids_only: bool = False,
) -> dict[str, None]:
    """The chunk ids ``rule`` is evaluated for (unordered; bounded by ``MAX_CHUNK_IDS``).

    ``extra_ids_only`` keeps only ids the rule does not list itself: the newly known ids of an
    incremental resolution. A rule that accepts no unknown id has none then.
    """
    if extra_ids_only:
        if not rule.accepts_unknown_ids:
            return {}
        listed = frozenset(rule.chunk_ids)
        ids: dict[str, None] = {}
        for extra in extra_chunk_ids:
            if len(ids) >= MAX_CHUNK_IDS:
                break
            if extra not in listed:
                ids.setdefault(extra, None)
        return ids
    ids = dict.fromkeys(rule.chunk_ids)
    if rule.accepts_unknown_ids:
        for extra in extra_chunk_ids:
            if len(ids) >= MAX_CHUNK_IDS:
                break
            ids.setdefault(extra, None)
    return ids


def _evaluate_rule(
    rule: ChunkUrlRule,
    ordered_ids: Sequence[str],
    *,
    constant: bool,
) -> list[tuple[str, str]]:
    """``(chunk_id, filename)`` for ``ordered_ids``; without ids, a constant function's file."""
    evaluate = _compile_expression(rule.expression)
    if not ordered_ids:
        if not constant:
            return []
        value = evaluate("")
        if value is not None and value == evaluate(_PROBE_CHUNK_ID) and _is_script_filename(value):
            return [("", value)]
        return []
    results: list[tuple[str, str]] = []
    seen: set[str] = set()
    for chunk_id in ordered_ids:
        value = evaluate(chunk_id)
        if value is None or value in seen or not _is_script_filename(value):
            continue
        seen.add(value)
        results.append((chunk_id, value))
    return results


@dataclass(frozen=True)
class BundleRuntimeFacts:
    """Everything one script statically says about other scripts it can load."""

    references: tuple[RuntimeReference, ...] = ()
    chunk_rules: tuple[ChunkUrlRule, ...] = ()
    public_paths: tuple[PublicPath, ...] = ()
    ensure_chunk_ids: tuple[str, ...] = ()
    chunk_globals: tuple[str, ...] = ()
    truncated: tuple[str, ...] = ()

    @property
    def is_empty(self) -> bool:
        """True when the script contributes nothing to dependency discovery."""
        return not (self.references or self.chunk_rules or self.ensure_chunk_ids)


@dataclass(frozen=True)
class ResolvedRuntimeUrl:
    """An absolute candidate script URL and the kind of reference that produced it.

    ``inferred`` is true when the bundle does not state the base the URL was resolved against;
    ``group`` then names the set of results that depend on the same inference.

    ``order`` is the result's position in a complete resolution of the script (references in
    source order, then chunk rules in order, chunk ids in id order, then the resolution bases):
    results of separate incremental resolutions merge into that order by sorting on it. It is
    not part of the result's identity.
    """

    url: str
    kind: str
    inferred: bool = False
    group: str = ""
    order: tuple[int | str, ...] = field(default=(), compare=False)


@dataclass(frozen=True)
class RouteScan:
    """Client-route patterns found in one bundle body, in first-seen order."""

    paths: tuple[str, ...] = ()
    truncated: bool = False


EMPTY_FACTS = BundleRuntimeFacts()


# --------------------------------------------------------------------------------------------
# Small shared helpers
# --------------------------------------------------------------------------------------------


def _is_script_filename(value: str) -> bool:
    return (
        0 < len(value) <= MAX_SPECIFIER_LENGTH
        and _JS_FILE_RE.search(value) is not None
        and not any(ord(char) < 0x21 or ord(char) == 0x7F for char in value)
    )


def _clean_specifier(value: object) -> str | None:
    """Accept only a bounded, whitespace-free specifier that can name a fetchable script."""
    if not isinstance(value, str):
        return None
    text = value.strip()
    if not text or len(text) > MAX_SPECIFIER_LENGTH:
        return None
    if any(ord(char) < 0x21 or ord(char) == 0x7F for char in text):
        return None
    if _URL_SCHEME_RE.match(text) and not _WEB_SCHEME_RE.match(text):
        # blob:, data:, javascript:, chrome-extension:, ... are not collectable scripts.
        return None
    return text


def _chunk_id_sort_key(value: str) -> tuple[int, int, str]:
    if value.isascii() and value.isdigit():
        # Leading zeros count toward Python's int text limit, so convert the significant digits
        # (same value). An id with more significant digits than Python converts
        # (`sys.get_int_max_str_digits()`, target text of any length) is no real chunk id: it
        # sorts after every other id, by its text, so the key stays total and keeps its shape.
        significant = value.lstrip("0") or "0"
        try:
            return (0, int(significant), value)
        except ValueError:
            return (2, 0, value)
    return (1, 0, value)


def js_number_text(value: int | float) -> str:
    """Spell a numeric literal the way JavaScript converts it to a property key / string."""
    if isinstance(value, float):
        if value != value:
            return "NaN"
        if value in (float("inf"), float("-inf")):
            return "Infinity" if value > 0 else "-Infinity"
        if value.is_integer() and abs(value) < 1e21:
            return str(int(value))
        return repr(value)
    return str(value)


def _literal_text(node: object) -> str | None:
    """String form of a string/number literal node; ``None`` for everything else."""
    if type(node) is not dict or node.get("type") != "Literal":
        return None
    if "regex" in node or "bigint" in node:
        return None
    value = node.get("value")
    if isinstance(value, str):
        return value
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    return js_number_text(value)


def _identifier_name(node: object) -> str | None:
    if type(node) is dict and node.get("type") == "Identifier":
        name = node.get("name")
        if isinstance(name, str) and name:
            return name
    return None


def _property_name(node: dict[str, Any]) -> str | None:
    """Name of a non-computed member property (``a.b`` -> ``b``)."""
    if node.get("computed"):
        return None
    return _identifier_name(node.get("property"))


def _flatten_concatenation(node: dict[str, Any]) -> list[Any] | None:
    """Operands of an ``a + b + c`` tree in source order (iterative: chains can be long)."""
    operands: list[Any] = []
    stack: list[Any] = [node]
    while stack:
        current = stack.pop()
        if (
            type(current) is dict
            and current.get("type") == "BinaryExpression"
            and current.get("operator") == "+"
        ):
            stack.append(current.get("right"))
            stack.append(current.get("left"))
            continue
        operands.append(current)
        if len(operands) > MAX_EXPRESSION_OPERANDS:
            return None
    return operands


def _template_parts(node: dict[str, Any]) -> list[Any] | None:
    """Interleaved cooked strings and expression nodes of a template literal."""
    expressions = node.get("expressions") or []
    quasis = node.get("quasis") or []
    if len(quasis) != len(expressions) + 1 or len(quasis) > MAX_EXPRESSION_OPERANDS:
        return None
    parts: list[Any] = []
    for index, quasi in enumerate(quasis):
        cooked = (quasi.get("value") or {}).get("cooked") if type(quasi) is dict else None
        if not isinstance(cooked, str):
            return None
        parts.append(cooked)
        if index < len(expressions):
            parts.append(expressions[index])
    return parts


def _static_string(node: object, depth: int = 0) -> str | None:
    """Evaluate a compile-time constant string: literals, plain templates, ``+`` and concat."""
    if type(node) is not dict or depth > MAX_EXPRESSION_DEPTH:
        return None
    node_type = node.get("type")
    if node_type == "Literal":
        value = node.get("value")
        return value if isinstance(value, str) else None
    operands: list[Any] | None = None
    if node_type == "TemplateLiteral":
        operands = _template_parts(node)
    elif node_type == "BinaryExpression" and node.get("operator") == "+":
        operands = _flatten_concatenation(node)
    elif node_type == "CallExpression":
        callee = node.get("callee")
        arguments = node.get("arguments") or []
        if (
            type(callee) is dict
            and callee.get("type") == "MemberExpression"
            and _property_name(callee) == "concat"
            and len(arguments) <= MAX_EXPRESSION_OPERANDS
        ):
            operands = [callee.get("object"), *arguments]
    if operands is None:
        return None
    pieces: list[str] = []
    for operand in operands:
        if isinstance(operand, str):
            pieces.append(operand)
            continue
        text = _static_string(operand, depth + 1)
        if text is None:
            return None
        pieces.append(text)
    return "".join(pieces)


def _is_function_node(node: object) -> bool:
    return type(node) is dict and node.get("type") in (
        "FunctionExpression",
        "ArrowFunctionExpression",
        "FunctionDeclaration",
    )


# --------------------------------------------------------------------------------------------
# Chunk-filename expression: evaluation
# --------------------------------------------------------------------------------------------

_Evaluator = Callable[[str], "str | None"]
_Predicate = Callable[[str], bool]


def _compile_test(test: tuple[Any, ...]) -> _Predicate:
    tag = test[0]
    if tag in ("eq", "in"):
        accepted = frozenset(test[1])
        return lambda chunk_id: chunk_id in accepted
    if tag == "ne":
        rejected = frozenset(test[1])
        return lambda chunk_id: chunk_id not in rejected
    if tag == "not":
        inner = _compile_test(test[1])
        return lambda chunk_id: not inner(chunk_id)
    if tag == "any":
        options = tuple(_compile_test(item) for item in test[1])
        return lambda chunk_id: any(option(chunk_id) for option in options)
    raise ValueError(f"unknown chunk test node: {tag!r}")


def _compile_expression(expression: tuple[Any, ...]) -> _Evaluator:
    """Compile an expression tree into a closure. ``None`` models JavaScript ``undefined``."""
    tag = expression[0]
    if tag == "lit":
        text: str = expression[1]
        return lambda _chunk_id: text
    if tag == "id":
        return lambda chunk_id: chunk_id
    if tag == "map":
        table: dict[str, str] = dict(expression[1])
        return lambda chunk_id: table.get(chunk_id)
    if tag == "cat":
        parts = tuple(_compile_expression(item) for item in expression[1])

        def concatenate(chunk_id: str) -> str | None:
            pieces: list[str] = []
            for part in parts:
                piece = part(chunk_id)
                if piece is None:
                    return None
                pieces.append(piece)
            return "".join(pieces)

        return concatenate
    if tag in ("or", "nc"):
        left = _compile_expression(expression[1])
        right = _compile_expression(expression[2])
        if tag == "or":
            return lambda chunk_id: left(chunk_id) or right(chunk_id)

        def nullish(chunk_id: str) -> str | None:
            value = left(chunk_id)
            return right(chunk_id) if value is None else value

        return nullish
    if tag == "case":
        branches = tuple(
            (_compile_test(test), _compile_expression(value)) for test, value in expression[1]
        )
        default = _compile_expression(expression[2])

        def select(chunk_id: str) -> str | None:
            for predicate, value in branches:
                if predicate(chunk_id):
                    return value(chunk_id)
            return default(chunk_id)

        return select
    raise ValueError(f"unknown chunk expression node: {tag!r}")


# --------------------------------------------------------------------------------------------
# Chunk-filename expression: construction from the AST
# --------------------------------------------------------------------------------------------


class _ChunkExpressionBuilder:
    """Convert one candidate chunk-filename expression; ``None`` means "not that shape".

    Conversion fails on the first node outside the closed grammar, and the grammar contains no
    function nodes, so trying it on every single-parameter function of a bundle stays linear in
    the bundle size.
    """

    def __init__(self, parameter: str | None) -> None:
        self.parameter = parameter
        self.ids: dict[str, None] = {}
        self.has_lookup = False
        self.uses_parameter = False
        self.public_path_owner: str | None = None
        self.hash_owners: set[str] = set()
        self.truncated = False

    def _note_id(self, value: str) -> bool:
        if value in self.ids:
            return True
        if len(self.ids) >= MAX_CHUNK_IDS:
            self.truncated = True
            return False
        self.ids[value] = None
        return True

    def _is_parameter(self, node: object) -> bool:
        name = _identifier_name(node)
        if name is None:
            return False
        if self.parameter is None:
            # Inline `script.src = ...` form: the chunk id is the identifier the expression uses.
            self.parameter = name
        if name != self.parameter:
            return False
        self.uses_parameter = True
        return True

    def _object_entries(self, node: object) -> list[tuple[str, str, bool]] | None:
        """``(key, text, truthy)`` for an object literal of literal keys and literal values."""
        if type(node) is not dict or node.get("type") != "ObjectExpression":
            return None
        entries: list[tuple[str, str, bool]] = []
        for item in node.get("properties") or []:
            if (
                type(item) is not dict
                or item.get("type") != "Property"
                or item.get("computed")
                or item.get("method")
                or item.get("kind", "init") != "init"
            ):
                return None
            key_node = item.get("key")
            key = _identifier_name(key_node)
            if key is None:
                key = _literal_text(key_node)
            if key is None:
                return None
            value_node = item.get("value")
            text = _literal_text(value_node)
            if text is None or type(value_node) is not dict:
                return None
            raw_value = value_node.get("value")
            truthy = raw_value != "" if isinstance(raw_value, str) else bool(raw_value)
            entries.append((key, text, truthy))
        return entries

    def _lookup(self, node: dict[str, Any]) -> list[tuple[str, str, bool]] | None:
        """Entries of an ``{...}[id]`` lookup, or ``None`` when ``node`` is not one."""
        if not node.get("computed"):
            return None
        entries = self._object_entries(node.get("object"))
        if entries is None or not self._is_parameter(node.get("property")):
            return None
        self.has_lookup = True
        return entries

    def test(self, node: object, depth: int) -> tuple[Any, ...] | None:
        if type(node) is not dict or depth > MAX_EXPRESSION_DEPTH:
            return None
        node_type = node.get("type")
        operator = node.get("operator")
        if node_type == "BinaryExpression" and operator in ("===", "==", "!==", "!="):
            left, right = node.get("left"), node.get("right")
            literal = _literal_text(right) if _identifier_name(left) is not None else None
            subject = left
            if literal is None:
                literal = _literal_text(left)
                subject = right
            if literal is None or not self._is_parameter(subject):
                return None
            self._note_id(literal)
            return ("eq" if operator in ("===", "==") else "ne", (literal,))
        if node_type == "MemberExpression":
            entries = self._lookup(node)
            if entries is None:
                return None
            members = [key for key, _text, truthy in entries if truthy and self._note_id(key)]
            return ("in", tuple(members))
        if node_type == "UnaryExpression" and operator == "!":
            inner = self.test(node.get("argument"), depth + 1)
            return None if inner is None else ("not", inner)
        if node_type == "LogicalExpression" and operator == "||":
            options: list[tuple[Any, ...]] = []
            stack: list[Any] = [node]
            while stack:
                current = stack.pop()
                if (
                    type(current) is dict
                    and current.get("type") == "LogicalExpression"
                    and current.get("operator") == "||"
                ):
                    stack.append(current.get("right"))
                    stack.append(current.get("left"))
                    continue
                option = self.test(current, depth + 1)
                if option is None or len(options) >= MAX_CASE_BRANCHES:
                    return None
                options.append(option)
            return ("any", tuple(options))
        return None

    def expression(
        self,
        node: object,
        depth: int = 0,
        *,
        leading: bool = False,
    ) -> tuple[Any, ...] | None:
        """Convert ``node``. ``leading`` marks the leftmost operand, where ``X.p`` may appear."""
        if type(node) is not dict or depth > MAX_EXPRESSION_DEPTH:
            return None
        node_type = node.get("type")
        if node_type == "Literal":
            text = _literal_text(node)
            return None if text is None else ("lit", text)
        if node_type == "Identifier":
            return ("id",) if self._is_parameter(node) else None
        if node_type == "BinaryExpression":
            if node.get("operator") != "+":
                return None
            operands = _flatten_concatenation(node)
            return None if operands is None else self._concatenate(operands, depth, leading)
        if node_type == "TemplateLiteral":
            parts = _template_parts(node)
            return None if parts is None else self._concatenate(parts, depth, leading)
        if node_type == "MemberExpression":
            entries = self._lookup(node)
            if entries is not None:
                pairs = [(key, text) for key, text, _truthy in entries if self._note_id(key)]
                return ("map", tuple(pairs))
            # `X.p`: the webpack <= 4 public-path prefix. URL resolution applies the real value.
            # The runtime object is never the chunk id itself (`e => e.p + ...` is unrelated).
            owner = _identifier_name(node.get("object"))
            if (
                leading
                and owner is not None
                and owner != self.parameter
                and _property_name(node) == "p"
                and self.public_path_owner in (None, owner)
            ):
                self.public_path_owner = owner
                return ("lit", "")
            return None
        if node_type == "LogicalExpression":
            operator = node.get("operator")
            if operator not in ("||", "??"):
                return None
            left = self.expression(node.get("left"), depth + 1)
            right = self.expression(node.get("right"), depth + 1)
            if left is None or right is None:
                return None
            return ("or" if operator == "||" else "nc", left, right)
        if node_type == "ConditionalExpression":
            branches: list[tuple[tuple[Any, ...], tuple[Any, ...]]] = []
            current: Any = node
            while type(current) is dict and current.get("type") == "ConditionalExpression":
                condition = self.test(current.get("test"), depth + 1)
                value = self.expression(current.get("consequent"), depth + 1, leading=leading)
                if condition is None or value is None or len(branches) >= MAX_CASE_BRANCHES:
                    return None
                branches.append((condition, value))
                current = current.get("alternate")
            default = self.expression(current, depth + 1, leading=leading)
            return None if default is None else ("case", tuple(branches), default)
        if node_type == "CallExpression":
            callee = node.get("callee")
            if type(callee) is not dict or callee.get("type") != "MemberExpression":
                return None
            arguments = node.get("arguments") or []
            method = _property_name(callee)
            if method == "concat":
                return self._concatenate([callee.get("object"), *arguments], depth, leading)
            owner = _identifier_name(callee.get("object"))
            if method == "h" and owner is not None and not arguments:
                # webpack 5 `[fullhash]`: `X.h()` is resolved from `X.h = () => "<hash>"`.
                self.hash_owners.add(owner)
                return ("hash", owner)
        return None

    def _concatenate(
        self,
        operands: Sequence[object],
        depth: int,
        leading: bool,
    ) -> tuple[Any, ...] | None:
        if len(operands) > MAX_EXPRESSION_OPERANDS:
            return None
        parts: list[tuple[Any, ...]] = []
        for index, operand in enumerate(operands):
            if isinstance(operand, str):
                if operand:
                    parts.append(("lit", operand))
                continue
            part = self.expression(operand, depth + 1, leading=leading and index == 0)
            if part is None:
                return None
            parts.append(part)
        return ("cat", tuple(parts))

    def function_body(self, function: dict[str, Any]) -> tuple[Any, ...] | None:
        """``e => <expr>`` or ``function (e) { if (<test>) return <expr>; ... return <expr>; }``."""
        if function.get("async") or function.get("generator"):
            return None
        body = function.get("body")
        if type(body) is not dict:
            return None
        if body.get("type") != "BlockStatement":
            return self.expression(body, leading=True)
        statements = body.get("body") or []
        if not statements or len(statements) > MAX_CASE_BRANCHES:
            return None
        branches: list[tuple[tuple[Any, ...], tuple[Any, ...]]] = []
        for statement in statements[:-1]:
            if (
                type(statement) is not dict
                or statement.get("type") != "IfStatement"
                or statement.get("alternate") is not None
            ):
                return None
            returned = statement.get("consequent")
            if type(returned) is dict and returned.get("type") == "BlockStatement":
                inner = returned.get("body") or []
                returned = inner[0] if len(inner) == 1 else None
            if type(returned) is not dict or returned.get("type") != "ReturnStatement":
                return None
            condition = self.test(statement.get("test"), 1)
            value = self.expression(returned.get("argument"), 1, leading=True)
            if condition is None or value is None:
                return None
            branches.append((condition, value))
        last = statements[-1]
        if type(last) is not dict or last.get("type") != "ReturnStatement":
            return None
        default = self.expression(last.get("argument"), 1, leading=True)
        if default is None:
            return None
        return ("case", tuple(branches), default) if branches else default


def _replace_hash_nodes(
    expression: tuple[Any, ...],
    hashes: dict[str, str],
) -> tuple[Any, ...] | None:
    """Substitute ``("hash", owner)`` with the owner's literal hash; ``None`` if one is unknown."""
    tag = expression[0]
    if tag == "hash":
        value = hashes.get(expression[1])
        return None if value is None else ("lit", value)
    if tag == "cat":
        parts: list[tuple[Any, ...]] = []
        for part in expression[1]:
            replaced = _replace_hash_nodes(part, hashes)
            if replaced is None:
                return None
            parts.append(replaced)
        return ("cat", tuple(parts))
    if tag in ("or", "nc"):
        left = _replace_hash_nodes(expression[1], hashes)
        right = _replace_hash_nodes(expression[2], hashes)
        return None if left is None or right is None else (tag, left, right)
    if tag == "case":
        branches: list[tuple[tuple[Any, ...], tuple[Any, ...]]] = []
        for condition, value in expression[1]:
            replaced = _replace_hash_nodes(value, hashes)
            if replaced is None:
                return None
            branches.append((condition, replaced))
        default = _replace_hash_nodes(expression[2], hashes)
        return None if default is None else ("case", tuple(branches), default)
    return expression


# --------------------------------------------------------------------------------------------
# AST walk
# --------------------------------------------------------------------------------------------


@dataclass(frozen=True)
class _CandidateRule:
    """A converted chunk-filename function that has not been validated yet."""

    expression: tuple[Any, ...]
    ids: tuple[str, ...]
    owner: str | None
    webpack_named: bool
    includes_public_path: bool


def _build_chunk_rule(candidate: _CandidateRule) -> ChunkUrlRule | None:
    """Validate one converted function: it must name at least one script file."""
    evaluate = _compile_expression(candidate.expression)
    # A function that only concatenates its parameter is a chunk-filename function only when
    # webpack itself marks it as one (`X.u = ...`, or an `X.p +` prefix in webpack <= 4); it then
    # also yields names for ids it does not list. A function with id lookups is recognizable by
    # shape alone but never accepts foreign ids.
    accepts_unknown = candidate.webpack_named and evaluate(_PROBE_CHUNK_ID) is not None
    rule = ChunkUrlRule(
        expression=candidate.expression,
        chunk_ids=tuple(sorted(candidate.ids, key=_chunk_id_sort_key)),
        owner=candidate.owner,
        includes_public_path=candidate.includes_public_path,
        accepts_unknown_ids=accepts_unknown,
    )
    if rule.filenames():
        return rule
    if accepts_unknown:
        sample = evaluate("0")
        if sample is not None and _is_script_filename(sample):
            return rule
    return None


class _RuntimeCollector:
    """Single-pass AST visitor state."""

    def __init__(self) -> None:
        self.references: dict[tuple[str, str, str], frozenset[str]] = {}
        self.rules: dict[tuple[Any, ...], ChunkUrlRule] = {}
        self.hash_rules: list[_CandidateRule] = []
        self.public_path_literals: dict[tuple[str, str], None] = {}
        self.public_path_dynamic: dict[tuple[str, str], None] = {}
        self.hash_values: dict[str, str] = {}
        self.ensure_ids: dict[str, None] = {}
        self.chunk_globals: dict[str, None] = {}
        self.shadowed: set[str] = set()
        # id(function node) -> owner, for functions assigned to `X.u` (webpack 5 marker).
        self.chunk_function_owners: dict[int, str | None] = {}
        self.consumed: set[int] = set()
        self.saw_current_script = False
        self.truncated: dict[str, None] = {}

    # -- recording ---------------------------------------------------------------------------

    def add_reference(
        self,
        specifier: object,
        kind: str,
        base: str,
        *,
        requires: frozenset[str] = frozenset(),
    ) -> None:
        text = _clean_specifier(specifier)
        if text is None:
            return
        key = (text, kind, base)
        if key in self.references:
            return
        if len(self.references) >= MAX_REFERENCES:
            self.truncated[_TRUNCATED_REFERENCES] = None
            return
        self.references[key] = requires

    def add_ensure_id(self, node: object) -> None:
        text = _literal_text(node)
        if text is None or len(text) > 256 or text in self.ensure_ids:
            return
        if len(self.ensure_ids) >= MAX_CHUNK_IDS:
            self.truncated[_TRUNCATED_CHUNK_IDS] = None
            return
        self.ensure_ids[text] = None

    def note_declared_name(self, node: object) -> None:
        name = _identifier_name(node)
        if name in _SHADOWABLE_GLOBALS:
            self.shadowed.add(name)

    # -- chunk rules -------------------------------------------------------------------------

    def try_chunk_function(self, function: dict[str, Any]) -> bool:
        """Record ``function`` when it is a chunk-filename function; True means "consumed"."""
        params = function.get("params") or []
        if len(params) != 1:
            return False
        parameter = _identifier_name(params[0])
        if parameter is None:
            return False
        builder = _ChunkExpressionBuilder(parameter)
        expression = builder.function_body(function)
        if expression is None:
            return False
        marker = id(function)
        return self._record_rule(
            builder,
            expression,
            owner=self.chunk_function_owners.get(marker),
            webpack_named=marker in self.chunk_function_owners,
        )

    def try_inline_chunk_expression(self, node: dict[str, Any]) -> bool:
        """webpack <= 4 inline form: ``script.src = X.p + "" + id + "." + {...}[id] + ".js"``."""
        builder = _ChunkExpressionBuilder(None)
        expression = builder.expression(node, leading=True)
        if expression is None or not builder.has_lookup:
            return False
        return self._record_rule(builder, expression, owner=None, webpack_named=False)

    def _record_rule(
        self,
        builder: _ChunkExpressionBuilder,
        expression: tuple[Any, ...],
        *,
        owner: str | None,
        webpack_named: bool,
    ) -> bool:
        includes_public_path = builder.public_path_owner is not None
        # An `X.p +` prefix marks a webpack <= 4 chunk function only when the id takes part.
        webpack_named = webpack_named or (includes_public_path and builder.uses_parameter)
        if not builder.has_lookup and not webpack_named:
            return False
        candidate = _CandidateRule(
            expression=expression,
            ids=tuple(builder.ids),
            owner=builder.public_path_owner or owner,
            webpack_named=webpack_named,
            includes_public_path=includes_public_path,
        )
        if builder.truncated:
            self.truncated[_TRUNCATED_CHUNK_IDS] = None
        if builder.hash_owners:
            # `X.h` may be assigned after the function that calls it; resolve at the end.
            if len(self.hash_rules) < MAX_CHUNK_RULES:
                self.hash_rules.append(candidate)
            else:
                self.truncated[_TRUNCATED_CHUNK_RULES] = None
            return True
        return self._keep_rule(candidate)

    def _keep_rule(self, candidate: _CandidateRule) -> bool:
        rule = _build_chunk_rule(candidate)
        if rule is None:
            return False
        identity = (rule.expression, rule.owner, rule.includes_public_path)
        if identity not in self.rules:
            if len(self.rules) >= MAX_CHUNK_RULES:
                self.truncated[_TRUNCATED_CHUNK_RULES] = None
            else:
                self.rules[identity] = rule
        return True

    # -- finalization ------------------------------------------------------------------------

    def finalize(self) -> BundleRuntimeFacts:
        for candidate in self.hash_rules:
            expression = _replace_hash_nodes(candidate.expression, self.hash_values)
            if expression is not None:
                self._keep_rule(
                    _CandidateRule(
                        expression=expression,
                        ids=candidate.ids,
                        owner=candidate.owner,
                        webpack_named=candidate.webpack_named,
                        includes_public_path=candidate.includes_public_path,
                    )
                )
        rules = tuple(self.rules.values())
        owners = {rule.owner for rule in rules if rule.owner}
        public_paths = [
            PublicPath(owner=owner, kind="literal", value=value)
            for owner, value in self.public_path_literals
            if owner in owners
        ]
        if self.saw_current_script:
            public_paths.extend(
                PublicPath(owner=owner, kind="automatic", value=suffix)
                for owner, suffix in self.public_path_dynamic
                if owner in owners
            )
        references = tuple(
            RuntimeReference(specifier=specifier, kind=kind, base=base)
            for (specifier, kind, base), requires in self.references.items()
            if not (requires & self.shadowed)
        )
        return BundleRuntimeFacts(
            references=references,
            chunk_rules=rules,
            public_paths=tuple(public_paths),
            ensure_chunk_ids=tuple(sorted(self.ensure_ids, key=_chunk_id_sort_key)),
            chunk_globals=tuple(sorted(self.chunk_globals)),
            truncated=tuple(sorted(self.truncated)),
        )


def _global_constructor(callee: object) -> tuple[str, bool] | None:
    """``("Worker", bare)`` for ``Worker`` (bare) and ``window.Worker`` / ``self.Worker`` (not)."""
    name = _identifier_name(callee)
    if name is not None:
        return name, True
    if type(callee) is dict and callee.get("type") == "MemberExpression":
        if _identifier_name(callee.get("object")) in _GLOBAL_OBJECT_NAMES:
            member = _property_name(callee)
            if member is not None:
                return member, False
    return None


def _is_import_meta_url(node: object) -> bool:
    if type(node) is not dict or node.get("type") != "MemberExpression":
        return False
    if _property_name(node) != "url":
        return False
    meta = node.get("object")
    return (
        type(meta) is dict
        and meta.get("type") == "MetaProperty"
        and _identifier_name(meta.get("meta")) == "import"
        and _identifier_name(meta.get("property")) == "meta"
    )


def _is_document_base(node: object, depth: int = 0) -> bool:
    """``document.baseURI`` / ``location.href`` / ``self.location`` / ``location``."""
    if _identifier_name(node) == "location":
        return True
    if type(node) is not dict or node.get("type") != "MemberExpression" or depth > 3:
        return False
    if _property_name(node) not in _DOCUMENT_BASE_MEMBERS:
        return False
    owner = node.get("object")
    owner_name = _identifier_name(owner)
    if owner_name in ("document", "location") or owner_name in _GLOBAL_OBJECT_NAMES:
        return True
    return _is_document_base(owner, depth + 1)


def _url_constructor_target(node: object) -> tuple[str, str, bool] | None:
    """``(specifier, base, bare)`` of a ``new URL("<literal>", <base>)`` expression."""
    if type(node) is not dict or node.get("type") != "NewExpression":
        return None
    constructor = _global_constructor(node.get("callee"))
    if constructor is None or constructor[0] != "URL":
        return None
    arguments = node.get("arguments") or []
    if not arguments:
        return None
    specifier = _static_string(arguments[0])
    if specifier is None:
        return None
    if len(arguments) == 1:
        if _WEB_SCHEME_RE.match(specifier):
            return specifier, BASE_SCRIPT, constructor[1]
        return None
    if _is_import_meta_url(arguments[1]):
        return specifier, BASE_SCRIPT, constructor[1]
    if _is_document_base(arguments[1]):
        return specifier, BASE_DOCUMENT, constructor[1]
    return None


def _string_array(node: object) -> list[str] | None:
    """Values of a non-empty array literal made only of string literals (bounded)."""
    if type(node) is not dict or node.get("type") != "ArrayExpression":
        return None
    elements = node.get("elements") or []
    if not elements or len(elements) > _MAX_ARRAY_ELEMENTS:
        return None
    values: list[str] = []
    for element in elements:
        if type(element) is not dict or element.get("type") != "Literal":
            return None
        value = element.get("value")
        if not isinstance(value, str):
            return None
        values.append(value)
    return values


def _ensure_call_id(node: object) -> Any | None:
    """The chunk-id literal node of an ``X.e(<literal>)`` call, else ``None``."""
    if type(node) is not dict or node.get("type") != "CallExpression":
        return None
    callee = node.get("callee")
    if type(callee) is not dict or callee.get("type") != "MemberExpression":
        return None
    if _property_name(callee) != "e" or _identifier_name(callee.get("object")) is None:
        return None
    arguments = node.get("arguments") or []
    if len(arguments) != 1 or _literal_text(arguments[0]) is None:
        return None
    return arguments[0]


def _returned_string(function: dict[str, Any]) -> str | None:
    """Literal returned by ``() => "x"`` / ``function () { return "x"; }``."""
    if function.get("params"):
        return None
    body = function.get("body")
    if type(body) is not dict:
        return None
    if body.get("type") != "BlockStatement":
        return _static_string(body)
    statements = body.get("body") or []
    if (
        len(statements) == 1
        and type(statements[0]) is dict
        and statements[0].get("type") == "ReturnStatement"
    ):
        return _static_string(statements[0].get("argument"))
    return None


def _is_dynamic_import_thunk(node: object) -> bool:
    """``() => import("./x.js")`` (either AST spelling of a dynamic import)."""
    if type(node) is not dict or node.get("type") != "ArrowFunctionExpression":
        return False
    if node.get("params"):
        return False
    body = node.get("body")
    if type(body) is not dict:
        return False
    if body.get("type") == "ImportExpression":
        return True
    callee = body.get("callee") if body.get("type") == "CallExpression" else None
    return type(callee) is dict and callee.get("type") == "Import"


def _add_vite_dependencies(collector: _RuntimeCollector, values: Iterable[str]) -> None:
    for value in values:
        if _JS_FILE_RE.search(value):
            # A relative Vite `base` emits importer-relative paths; an absolute base emits
            # base-relative ones.
            base = BASE_SCRIPT if value.startswith(("./", "../")) else BASE_DEPLOYMENT
            collector.add_reference(value, KIND_VITE_DEPENDENCY, base)


def _first_string_array(root: object, node_budget: int = 512) -> list[str] | None:
    """First all-string array literal in a small subtree (the Vite ``m.f = [...]`` table)."""
    stack: list[Any] = [root]
    visited = 0
    while stack and visited < node_budget:
        current = stack.pop()
        if type(current) is not dict:
            continue
        visited += 1
        if current.get("type") == "ArrayExpression":
            values = _string_array(current)
            if values is not None:
                return values
            continue
        for key, value in current.items():
            if key in _SKIP_KEYS:
                continue
            if type(value) is dict:
                stack.append(value)
            elif type(value) is list:
                stack.extend(item for item in value if type(item) is dict)
    return None


def _collect_next_build_manifest(collector: _RuntimeCollector, value: object) -> None:
    """``self.__BUILD_MANIFEST = {...}`` or the minified ``function(a,b){return{...}}("x","y")``."""
    environment: dict[str, str] = {}
    manifest: Any = value
    if type(value) is dict and value.get("type") == "CallExpression":
        function = value.get("callee")
        if type(function) is not dict or not _is_function_node(function):
            return
        arguments = value.get("arguments") or []
        for parameter, argument in zip(function.get("params") or [], arguments, strict=False):
            name = _identifier_name(parameter)
            text = _static_string(argument)
            if name is not None and text is not None:
                environment[name] = text
        manifest = function.get("body")
        if type(manifest) is dict and manifest.get("type") == "BlockStatement":
            statements = manifest.get("body") or []
            manifest = None
            for statement in statements:
                if type(statement) is dict and statement.get("type") == "ReturnStatement":
                    manifest = statement.get("argument")
                    break
    if type(manifest) is not dict or manifest.get("type") != "ObjectExpression":
        return
    for item in manifest.get("properties") or []:
        if type(item) is not dict or item.get("type") != "Property":
            continue
        files = item.get("value")
        if type(files) is not dict or files.get("type") != "ArrayExpression":
            continue
        for element in files.get("elements") or []:
            path = _static_string(element)
            if path is None:
                name = _identifier_name(element)
                path = environment.get(name) if name is not None else None
            if path is not None and _JS_FILE_RE.search(path):
                collector.add_reference(path, KIND_NEXT_PAGE_CHUNK, BASE_NEXT_ASSETS)


def _visit_new_expression(collector: _RuntimeCollector, node: dict[str, Any]) -> None:
    if id(node) in collector.consumed:
        return
    constructor = _global_constructor(node.get("callee"))
    if constructor is None:
        return
    name, bare = constructor
    arguments = node.get("arguments") or []
    if name in ("Worker", "SharedWorker") and arguments:
        kind = KIND_WORKER if name == "Worker" else KIND_SHARED_WORKER
        requires = frozenset({name}) if bare else frozenset()
        target = arguments[0]
        specifier = _static_string(target)
        if specifier is not None:
            collector.add_reference(specifier, kind, BASE_DOCUMENT, requires=requires)
            return
        resolved = _url_constructor_target(target)
        if resolved is not None:
            collector.consumed.add(id(target))
            if resolved[2]:
                requires = requires | {"URL"}
            collector.add_reference(resolved[0], kind, resolved[1], requires=requires)
        return
    if name == "URL" and len(arguments) >= 2 and _is_import_meta_url(arguments[1]):
        specifier = _static_string(arguments[0])
        if specifier is not None and _JS_FILE_RE.search(specifier):
            collector.add_reference(
                specifier,
                KIND_MODULE_URL,
                BASE_SCRIPT,
                requires=frozenset({"URL"}) if bare else frozenset(),
            )


def _visit_call_expression(collector: _RuntimeCollector, node: dict[str, Any]) -> None:
    callee = node.get("callee")
    arguments = node.get("arguments") or []
    if _identifier_name(callee) == "importScripts":
        for argument in arguments:
            collector.add_reference(
                _static_string(argument),
                KIND_IMPORT_SCRIPTS,
                BASE_SCRIPT,
                requires=frozenset({"importScripts"}),
            )
        return
    if type(callee) is dict and callee.get("type") == "MemberExpression":
        method = _property_name(callee)
        owner = callee.get("object")
        if method == "importScripts" and _identifier_name(owner) in _GLOBAL_OBJECT_NAMES:
            for argument in arguments:
                collector.add_reference(_static_string(argument), KIND_IMPORT_SCRIPTS, BASE_SCRIPT)
            return
        if (
            method == "register"
            and arguments
            and type(owner) is dict
            and owner.get("type") == "MemberExpression"
            and _property_name(owner) == "serviceWorker"
        ):
            collector.add_reference(
                _static_string(arguments[0]),
                KIND_SERVICE_WORKER,
                BASE_DOCUMENT,
            )
            return
        # `X.e(217).then(...)` / `Promise.all([X.e(1), X.e(2)])`: webpack ensure-chunk calls.
        if method in ("then", "catch", "finally"):
            ensured = _ensure_call_id(owner)
            if ensured is not None:
                collector.add_ensure_id(ensured)
        elif method == "all" and _identifier_name(owner) == "Promise" and arguments:
            batch = arguments[0]
            if type(batch) is dict and batch.get("type") == "ArrayExpression":
                for element in batch.get("elements") or []:
                    ensured = _ensure_call_id(element)
                    if ensured is not None:
                        collector.add_ensure_id(ensured)
    # Vite < 5 preload: `preload(() => import("./x.js"), ["assets/x.js", "assets/x.css"])`.
    if len(arguments) >= 2 and _is_dynamic_import_thunk(arguments[0]):
        dependencies = _string_array(arguments[1])
        if dependencies is not None:
            _add_vite_dependencies(collector, dependencies)


def _note_public_path(collector: _RuntimeCollector, owner: str, value: object) -> None:
    if len(collector.public_path_literals) + len(collector.public_path_dynamic) >= MAX_PUBLIC_PATHS:
        return
    literal = _static_string(value)
    if literal is not None:
        # `X.p = "..."` is a very common minified shape; keep only values that can be a path.
        if (
            len(literal) <= MAX_SPECIFIER_LENGTH
            and not any(ord(char) < 0x21 or ord(char) == 0x7F for char in literal)
            and (
                literal in ("", "auto")
                or literal.startswith(_PUBLIC_PATH_PREFIXES)
                or literal.endswith("/")
            )
        ):
            collector.public_path_literals[(owner, literal)] = None
        return
    if type(value) is not dict:
        return
    node_type = value.get("type")
    if node_type == "LogicalExpression" and value.get("operator") in ("||", "??"):
        # `X.p = window.__cdn__ || "/"`: the literal is the documented fallback.
        fallback = _static_string(value.get("right"))
        if fallback is not None:
            _note_public_path(collector, owner, value.get("right"))
        return
    if node_type == "Identifier":
        collector.public_path_dynamic[(owner, "")] = None
        return
    if node_type == "BinaryExpression" and value.get("operator") == "+":
        suffix = _static_string(value.get("right"))
        if (
            _identifier_name(value.get("left")) is not None
            and suffix is not None
            and len(suffix) <= 256
            and not any(ord(char) < 0x21 or ord(char) == 0x7F for char in suffix)
        ):
            collector.public_path_dynamic[(owner, suffix)] = None


def _visit_assignment_expression(collector: _RuntimeCollector, node: dict[str, Any]) -> bool:
    """Returns True when the right-hand side was consumed and must not be walked again."""
    if node.get("operator") != "=":
        return False
    left = node.get("left")
    right = node.get("right")
    if type(left) is not dict or left.get("type") != "MemberExpression":
        return False
    name = _property_name(left)
    if name is None:
        return False
    owner = _identifier_name(left.get("object"))
    if name == "__BUILD_MANIFEST":
        _collect_next_build_manifest(collector, right)
        return False
    if type(right) is dict and _is_function_node(right):
        if name == "u":
            collector.chunk_function_owners[id(right)] = owner
        elif name == "h" and owner is not None and len(collector.hash_values) < MAX_PUBLIC_PATHS:
            text = _returned_string(right)
            if text is not None and len(text) <= 256:
                collector.hash_values.setdefault(owner, text)
        return False
    if name == "p" and owner is not None:
        _note_public_path(collector, owner, right)
        return False
    if name == "src" and type(right) is dict and right.get("type") == "BinaryExpression":
        return collector.try_inline_chunk_expression(right)
    return False


def _visit_function(collector: _RuntimeCollector, node: dict[str, Any]) -> bool:
    for parameter in node.get("params") or []:
        collector.note_declared_name(parameter)
    if node.get("type") == "FunctionDeclaration":
        collector.note_declared_name(node.get("id"))
    return collector.try_chunk_function(node)


def _visit_variable_declarator(collector: _RuntimeCollector, node: dict[str, Any]) -> None:
    identifier = node.get("id")
    collector.note_declared_name(identifier)
    name = _identifier_name(identifier)
    initializer = node.get("init")
    if name is None or type(initializer) is not dict:
        return
    if name == "__vite__fileDeps":
        dependencies = _string_array(initializer)
        if dependencies is not None:
            _add_vite_dependencies(collector, dependencies)
    elif name == "__vite__mapDeps":
        dependencies = _first_string_array(initializer)
        if dependencies is not None:
            _add_vite_dependencies(collector, dependencies)


def chunk_global_name(node: object) -> str | None:
    """The webpack chunk-loading global a member expression names, else ``None``.

    ``self.webpackChunk<name>`` / ``window.webpackJsonp`` (also through ``globalThis``,
    ``global`` or ``this``): every script of one build pushes its chunks onto the same global.
    """
    if type(node) is not dict or node.get("type") != "MemberExpression" or node.get("computed"):
        return None
    name = _identifier_name(node.get("property"))
    if name is None or not name.startswith(_CHUNK_GLOBAL_PREFIXES) or len(name) > 128:
        return None
    owner = node.get("object")
    if _identifier_name(owner) in _GLOBAL_OBJECT_NAMES or (
        type(owner) is dict and owner.get("type") == "ThisExpression"
    ):
        return name
    return None


def _visit_member_expression(collector: _RuntimeCollector, node: dict[str, Any]) -> None:
    if node.get("computed"):
        return
    name = _identifier_name(node.get("property"))
    if name is None:
        return
    if name == "currentScript":
        collector.saw_current_script = True
        return
    chunk_global = chunk_global_name(node)
    if chunk_global is not None and len(collector.chunk_globals) < 16:
        collector.chunk_globals[chunk_global] = None


_FUNCTION_NODE_TYPES = frozenset({
    "FunctionExpression",
    "ArrowFunctionExpression",
    "FunctionDeclaration",
})
_IMPORT_SPECIFIER_TYPES = frozenset({
    "ImportSpecifier",
    "ImportDefaultSpecifier",
    "ImportNamespaceSpecifier",
})


def analyze_bundle_runtime(ast: object) -> BundleRuntimeFacts:
    """Extract statically known script references from one ESTree-like AST.

    Linear in the number of AST nodes. Anything that is not a Program-like dict yields
    :data:`EMPTY_FACTS`; so does the parser's regex-fallback pseudo AST, which carries no
    expression structure (use :func:`analyze_source_text` for those sources).
    """
    if type(ast) is not dict:
        return EMPTY_FACTS
    collector = _RuntimeCollector()
    stack: list[dict[str, Any]] = [ast]
    while stack:
        node = stack.pop()
        node_type = node.get("type")
        if node_type == "MemberExpression":
            _visit_member_expression(collector, node)
        elif node_type == "CallExpression":
            _visit_call_expression(collector, node)
        elif node_type == "NewExpression":
            _visit_new_expression(collector, node)
        elif node_type == "AssignmentExpression":
            if _visit_assignment_expression(collector, node):
                left = node.get("left")
                if type(left) is dict:
                    stack.append(left)
                continue
        elif node_type in _FUNCTION_NODE_TYPES:
            if _visit_function(collector, node):
                continue
        elif node_type == "VariableDeclarator":
            _visit_variable_declarator(collector, node)
        elif node_type == "ClassDeclaration":
            collector.note_declared_name(node.get("id"))
        elif node_type in _IMPORT_SPECIFIER_TYPES:
            collector.note_declared_name(node.get("local"))
        elif node_type == "CatchClause":
            collector.note_declared_name(node.get("param"))
        for key, value in node.items():
            if key in _SKIP_KEYS:
                continue
            value_type = type(value)
            if value_type is dict:
                stack.append(value)
            elif value_type is list:
                for item in value:
                    if type(item) is dict:
                        stack.append(item)
    return collector.finalize()


# --------------------------------------------------------------------------------------------
# Source-text fallback (AST unavailable)
# --------------------------------------------------------------------------------------------

_STRING_BODY = r"[^\"'`\\\s]{1,2048}"
_IDENTIFIER = r"[A-Za-z_$][\w$]{0,63}"
_FALLBACK_WORKER_RE = re.compile(
    r"\bnew\s+(Shared)?Worker\s*\(\s*([\"'`])(" + _STRING_BODY + r")\2"
)
_FALLBACK_WORKER_URL_RE = re.compile(
    r"\bnew\s+(Shared)?Worker\s*\(\s*new\s+URL\s*\(\s*([\"'`])(" + _STRING_BODY + r")\2"
    r"\s*,\s*import\.meta\.url"
)
_FALLBACK_SERVICE_WORKER_RE = re.compile(
    r"\bserviceWorker\s*\.\s*register\s*\(\s*([\"'`])(" + _STRING_BODY + r")\1"
)
_FALLBACK_IMPORT_SCRIPTS_RE = re.compile(r"\bimportScripts\s*\(([^()]{1,8192})\)")
_FALLBACK_STRING_RE = re.compile(r"([\"'`])(" + _STRING_BODY + r")\1")
_FALLBACK_VITE_TABLE_RE = re.compile(
    r"(?:\bm\.f\s*\|\|\s*\(\s*m\.f\s*=|\b__vite__fileDeps\s*=)\s*\[([^\[\]]{1,400000})\]"
)
_FALLBACK_NEXT_CHUNK_RE = re.compile(r"\"(static/[^\"\\\s]{1,512}\.m?js)\"")
# webpack 5: `X.u = e => ...` / `X.u = function (e) { return ...`.
_FALLBACK_CHUNK_MEMBER_RE = re.compile(
    r"(" + _IDENTIFIER + r")\.u\s*=\s*(?:function\s*\(\s*(" + _IDENTIFIER + r")\s*\)\s*\{\s*return\b"
    r"|\(?\s*(" + _IDENTIFIER + r")\s*\)?\s*=>)\s*"
)
# webpack <= 4: `function jsonpScriptSrc(e) { return X.p + ...`.
_FALLBACK_CHUNK_FUNCTION_RE = re.compile(
    r"\bfunction\b\s*[\w$]{0,64}\s*\(\s*(" + _IDENTIFIER + r")\s*\)\s*\{\s*return\b\s*"
    r"(?=" + _IDENTIFIER + r"\.p\s*\+)"
)
_FALLBACK_PUBLIC_PATH_RE = re.compile(
    r"(" + _IDENTIFIER + r")\.p\s*=\s*([\"'])([^\"'\\\s]{0,2048})\2"
)
_FALLBACK_IDENTIFIER_RE = re.compile(_IDENTIFIER)
_FALLBACK_NUMBER_RE = re.compile(r"\d{1,32}(?:\.\d{1,32})?")
_FALLBACK_MAX_RULE_ATTEMPTS = 64
_FALLBACK_EXPRESSION_WINDOW = 4_000_000


class _TextExpressionParser:
    """Tiny recursive-descent reader for a chunk-filename expression written in source text.

    It accepts a subset of the :class:`_ChunkExpressionBuilder` grammar (string/number literals,
    the parameter, ``{...}[param]`` lookups, parentheses, ``+``, ``||`` and ``??``, and a leading
    ``X.p``) and produces the same expression tuples, so both paths share one evaluator.
    """

    def __init__(self, source: str, position: int, parameter: str) -> None:
        self.source = source
        self.position = position
        self.parameter = parameter
        self.ids: dict[str, None] = {}
        self.has_lookup = False
        self.public_path_owner: str | None = None
        self.limit = min(len(source), position + _FALLBACK_EXPRESSION_WINDOW)
        self.depth = 0
        # A lookup table listed more ids than are retained (the rest was read and dropped).
        self.ids_truncated = False
        self.table_started = False

    @property
    def window_exhausted(self) -> bool:
        """Reading stopped at the end of the scan window, not at the end of the expression.

        A token cut by the window fails a little before it (an unterminated string is not
        consumed), hence the margin of one maximal token.
        """
        return (
            self.limit < len(self.source)
            and self.position >= self.limit - MAX_SPECIFIER_LENGTH
        )

    def _skip_space(self) -> None:
        source, limit = self.source, self.limit
        while self.position < limit and source[self.position] in " \t\r\n":
            self.position += 1

    def _peek(self, text: str) -> bool:
        self._skip_space()
        return self.source.startswith(text, self.position, self.limit)

    def _take(self, text: str) -> bool:
        if self._peek(text):
            self.position += len(text)
            return True
        return False

    def _string(self) -> str | None:
        self._skip_space()
        if self.position >= self.limit or self.source[self.position] not in "\"'":
            return None
        quote = self.source[self.position]
        end = self.source.find(quote, self.position + 1, self.limit)
        if end < 0:
            return None
        value = self.source[self.position + 1:end]
        if "\\" in value or "\n" in value or "\r" in value:
            return None
        self.position = end + 1
        return value

    def _literal(self) -> str | None:
        text = self._string()
        if text is not None:
            return text
        self._skip_space()
        match = _FALLBACK_NUMBER_RE.match(self.source, self.position, self.limit)
        if match is None:
            return None
        self.position = match.end()
        raw = match.group(0)
        return js_number_text(float(raw) if "." in raw else int(raw))

    def _identifier(self) -> str | None:
        self._skip_space()
        match = _FALLBACK_IDENTIFIER_RE.match(self.source, self.position, self.limit)
        if match is None:
            return None
        self.position = match.end()
        return match.group(0)

    def _object(self) -> list[tuple[str, str]] | None:
        if not self._take("{"):
            return None
        self.table_started = True
        entries: list[tuple[str, str]] = []
        while not self._take("}"):
            if entries and not self._take(","):
                return None
            if self._take("}"):
                break
            key = self._literal()
            if key is None:
                key = self._identifier()
            if key is None or not self._take(":"):
                return None
            value = self._literal()
            if value is None:
                return None
            if len(entries) < MAX_CHUNK_IDS:
                entries.append((key, value))
            else:
                self.ids_truncated = True
        return entries

    def _primary(self, leading: bool) -> tuple[Any, ...] | None:
        if self._take("("):
            self.depth += 1
            if self.depth > MAX_EXPRESSION_DEPTH:
                return None
            inner = self._logical(leading)
            self.depth -= 1
            return inner if inner is not None and self._take(")") else None
        if self._peek("{"):
            entries = self._object()
            if entries is None or not self._take("[") or self._identifier() != self.parameter:
                return None
            if not self._take("]"):
                return None
            self.has_lookup = True
            for key, _value in entries:
                self.ids[key] = None
            return ("map", tuple(entries))
        literal = self._literal()
        if literal is not None:
            return ("lit", literal)
        name = self._identifier()
        if name is None:
            return None
        if self.source.startswith(".", self.position, self.limit):
            if (
                not leading
                or name == self.parameter
                or not self.source.startswith(".p", self.position, self.limit)
            ):
                return None
            if _FALLBACK_IDENTIFIER_RE.match(self.source, self.position + 2, self.limit):
                return None
            self.position += 2
            self.public_path_owner = name
            return ("lit", "")
        return ("id",) if name == self.parameter else None

    def _concatenation(self, leading: bool) -> tuple[Any, ...] | None:
        first = self._primary(leading)
        if first is None:
            return None
        parts = [first]
        while self._peek("+") and not self._peek("++"):
            self.position += 1
            part = self._primary(False)
            if part is None or len(parts) >= MAX_EXPRESSION_OPERANDS:
                return None
            parts.append(part)
        return parts[0] if len(parts) == 1 else ("cat", tuple(parts))

    def _logical(self, leading: bool) -> tuple[Any, ...] | None:
        left = self._concatenation(leading)
        if left is None:
            return None
        for operator, tag in (("||", "or"), ("??", "nc")):
            if self._take(operator):
                right = self._concatenation(False)
                return None if right is None else (tag, left, right)
        return left

    def parse(self) -> tuple[Any, ...] | None:
        return self._logical(True)


def _fallback_chunk_rules(
    source: str,
) -> tuple[list[ChunkUrlRule], list[PublicPath], dict[str, None]]:
    """Chunk-filename rules read from source text, plus every bound that cut the reading short."""
    truncated: dict[str, None] = {}
    candidates: list[tuple[int, str | None, str]] = []
    for match in _FALLBACK_CHUNK_MEMBER_RE.finditer(source):
        if len(candidates) >= _FALLBACK_MAX_RULE_ATTEMPTS:
            truncated[_TRUNCATED_CHUNK_RULES] = None
            break
        candidates.append((match.end(), match.group(1), match.group(2) or match.group(3)))
    for match in _FALLBACK_CHUNK_FUNCTION_RE.finditer(source):
        if len(candidates) >= 2 * _FALLBACK_MAX_RULE_ATTEMPTS:
            truncated[_TRUNCATED_CHUNK_RULES] = None
            break
        candidates.append((match.end(), None, match.group(1)))
    rules: dict[tuple[Any, ...], ChunkUrlRule] = {}
    for position, member_owner, parameter in candidates:
        if len(rules) >= MAX_CHUNK_RULES:
            truncated[_TRUNCATED_CHUNK_RULES] = None
            break
        parser = _TextExpressionParser(source, position, parameter)
        expression = parser.parse()
        if parser.ids_truncated:
            truncated[_TRUNCATED_CHUNK_IDS] = None
        if expression is None:
            if parser.window_exhausted and parser.table_started:
                # A chunk table longer than the scan window: it exists but cannot be read.
                truncated[_TRUNCATED_CHUNK_RULES] = None
            continue
        rule = _build_chunk_rule(
            _CandidateRule(
                expression=expression,
                ids=tuple(parser.ids),
                owner=parser.public_path_owner or member_owner,
                webpack_named=True,
                includes_public_path=parser.public_path_owner is not None,
            )
        )
        if rule is not None:
            rules.setdefault((rule.expression, rule.owner, rule.includes_public_path), rule)
    owners = {rule.owner for rule in rules.values() if rule.owner}
    public_paths: dict[tuple[str, str], None] = {}
    if owners:
        for match in _FALLBACK_PUBLIC_PATH_RE.finditer(source):
            if len(public_paths) >= MAX_PUBLIC_PATHS:
                break
            value = match.group(3)
            if match.group(1) in owners and (
                value in ("", "auto") or value.startswith(_PUBLIC_PATH_PREFIXES) or value.endswith("/")
            ):
                public_paths[(match.group(1), value)] = None
    return (
        list(rules.values()),
        [PublicPath(owner=owner, kind="literal", value=value) for owner, value in public_paths],
        truncated,
    )


def analyze_source_text(source: object) -> BundleRuntimeFacts:
    """Best-effort lexical extraction for a source whose AST is unavailable.

    Only literal, unambiguous shapes are recognized; every pattern is bounded and linear. Prefer
    :func:`analyze_bundle_runtime` whenever an AST exists.
    """
    if not isinstance(source, str) or not source:
        return EMPTY_FACTS
    collector = _RuntimeCollector()
    if "Worker" in source:
        for match in _FALLBACK_WORKER_URL_RE.finditer(source):
            kind = KIND_SHARED_WORKER if match.group(1) else KIND_WORKER
            collector.add_reference(match.group(3), kind, BASE_SCRIPT)
        for match in _FALLBACK_WORKER_RE.finditer(source):
            kind = KIND_SHARED_WORKER if match.group(1) else KIND_WORKER
            collector.add_reference(match.group(3), kind, BASE_DOCUMENT)
        for match in _FALLBACK_SERVICE_WORKER_RE.finditer(source):
            collector.add_reference(match.group(2), KIND_SERVICE_WORKER, BASE_DOCUMENT)
    if "importScripts" in source:
        for match in _FALLBACK_IMPORT_SCRIPTS_RE.finditer(source):
            for literal in _FALLBACK_STRING_RE.finditer(match.group(1)):
                collector.add_reference(literal.group(2), KIND_IMPORT_SCRIPTS, BASE_SCRIPT)
    if "__vite__" in source:
        for match in _FALLBACK_VITE_TABLE_RE.finditer(source):
            _add_vite_dependencies(
                collector,
                (literal.group(2) for literal in _FALLBACK_STRING_RE.finditer(match.group(1))),
            )
    if "__BUILD_MANIFEST" in source:
        for match in _FALLBACK_NEXT_CHUNK_RE.finditer(source):
            collector.add_reference(match.group(1), KIND_NEXT_PAGE_CHUNK, BASE_NEXT_ASSETS)
    rules: list[ChunkUrlRule] = []
    public_paths: list[PublicPath] = []
    if ".u" in source or ".p" in source:
        rules, public_paths, rule_bounds = _fallback_chunk_rules(source)
        collector.truncated.update(rule_bounds)
    return BundleRuntimeFacts(
        references=tuple(
            RuntimeReference(specifier=specifier, kind=kind, base=base)
            for specifier, kind, base in collector.references
        ),
        chunk_rules=tuple(rules),
        public_paths=tuple(public_paths),
        truncated=tuple(sorted(collector.truncated)),
    )


def analyze_parsed_bundle(ast: object, source: str | None = None) -> BundleRuntimeFacts:
    """Facts for one parse result: the structural AST when there is one, else the source text.

    The parser's lexical fallback returns a pseudo AST (``regex_fallback``) that only lists
    string literals; for it - and for a missing AST - the bounded text scan is used when the
    caller still has the source.
    """
    if type(ast) is dict and not ast.get("regex_fallback"):
        return analyze_bundle_runtime(ast)
    return analyze_source_text(source) if source else EMPTY_FACTS


# --------------------------------------------------------------------------------------------
# URL resolution
# --------------------------------------------------------------------------------------------


def _web_url(value: str) -> str | None:
    """Drop the fragment and require an absolute http(s) URL with an authority."""
    try:
        parts = urlsplit(value)
    except ValueError:
        return None
    if parts.scheme.lower() not in ("http", "https") or not parts.netloc:
        return None
    return urlunsplit((parts.scheme, parts.netloc, parts.path, parts.query, ""))


def _join(base: str | None, reference: str) -> str | None:
    if base is None:
        return None
    try:
        return _web_url(urljoin(base, reference))
    except ValueError:
        return None


def _directory_url(url: str) -> str | None:
    """``https://h/a/b/c.js?x`` -> ``https://h/a/b/``."""
    try:
        parts = urlsplit(url)
    except ValueError:
        return None
    if parts.scheme.lower() not in ("http", "https") or not parts.netloc:
        return None
    directory = parts.path[: parts.path.rfind("/") + 1] or "/"
    return urlunsplit((parts.scheme, parts.netloc, directory, "", ""))


def _aligned_base(script_url: str, relative_path: str) -> tuple[str, bool] | None:
    """Infer the deployment base a base-relative asset path is anchored to.

    A bundler emits the runtime script and its chunks under one base. When the chunk path starts
    with a directory that is also part of the script's own path (``static/js/x.js`` next to
    ``.../static/js/runtime.js``), the base is everything before that directory; a chunk path
    without a directory sits next to the script. Returns ``(base, exact)`` where ``exact`` is
    false when the two paths merely share a first directory (``static/js`` vs ``static/chunks``),
    or ``None`` when they share no directory and the base cannot be inferred.
    """
    directory = _directory_url(script_url)
    if directory is None:
        return None
    parts = urlsplit(directory)
    script_segments = [segment for segment in parts.path.split("/") if segment]
    relative_directories = [
        segment
        for segment in relative_path.split("?", 1)[0].split("/")[:-1]
        if segment and segment != "."
    ]
    if not relative_directories:
        return directory, True
    first = relative_directories[0]
    partial: int | None = None
    selected: int | None = None
    for index in range(len(script_segments) - 1, -1, -1):
        if script_segments[index] != first:
            continue
        tail = script_segments[index:]
        shared = min(len(tail), len(relative_directories))
        if tail[:shared] == relative_directories[:shared]:
            selected = index
            break
        if partial is None:
            partial = index
    exact = selected is not None
    if selected is None:
        selected = partial
    if selected is None:
        return None
    prefix = "/".join(script_segments[:selected])
    base = urlunsplit((parts.scheme, parts.netloc, f"/{prefix}/" if prefix else "/", "", ""))
    return base, exact


def _document_bases(script_url: str, document_urls: Sequence[str]) -> list[str]:
    """Up to ``MAX_RESOLUTION_BASES`` page URLs (shallowest first); the script when none."""
    unique: dict[str, None] = {}
    for candidate in sorted(document_urls, key=lambda item: (item.count("/"), item)):
        url = _web_url(candidate)
        if url is not None and url not in unique:
            unique[url] = None
            if len(unique) >= MAX_RESOLUTION_BASES:
                break
    if unique:
        return list(unique)
    fallback = _web_url(script_url)
    return [fallback] if fallback is not None else []


def _resolve_reference(
    reference: RuntimeReference,
    script_url: str,
    documents: Sequence[str],
) -> Iterator[tuple[str, bool]]:
    """Yield ``(url, inferred)`` for one literal reference."""
    specifier = reference.specifier
    if reference.base == BASE_DOCUMENT:
        for document in documents:
            resolved = _join(document, specifier)
            if resolved is not None:
                yield resolved, False
        return
    if reference.base == BASE_NEXT_ASSETS:
        # `<prefix>/_next/static/<buildId>/_buildManifest.js` lists paths relative to `/_next/`.
        resolved = _join(_join(_directory_url(script_url), "../../"), specifier)
        if resolved is not None:
            yield resolved, False
        return
    if reference.base == BASE_DEPLOYMENT and not (
        specifier.startswith(("/", "./", "../")) or _WEB_SCHEME_RE.match(specifier)
    ):
        # Vite emits deployment-base-relative paths. The base is not written in the bundle: it
        # is the directory the importing chunk's own path is anchored to, else the origin root
        # (Vite's default base `/`).
        aligned = _aligned_base(script_url, specifier)
        resolved = _join(aligned[0] if aligned is not None else _join(script_url, "/"), specifier)
        if resolved is not None:
            yield resolved, True
        return
    resolved = _join(script_url, specifier)
    if resolved is not None:
        yield resolved, False


def _resolve_chunk_filename(
    rule: ChunkUrlRule,
    filename: str,
    public_paths: Sequence[PublicPath],
    script_url: str,
    documents: Sequence[str],
) -> Iterator[tuple[str, bool]]:
    """Yield ``(url, inferred)`` for one public-path-relative chunk filename."""
    if _WEB_SCHEME_RE.match(filename) or filename.startswith("//"):
        resolved = _join(script_url, filename)
        if resolved is not None:
            yield resolved, False
        return
    produced = False
    for path in public_paths:
        if rule.owner is None or path.owner != rule.owner:
            continue
        if path.kind == "automatic" or path.value == "auto":
            # The runtime derives the path from its own script URL (plus a relative suffix).
            suffix = path.value if path.kind == "automatic" else ""
            resolved = _join(_directory_url(script_url), suffix + filename)
            if resolved is not None:
                produced = True
                yield resolved, False
            continue
        # webpack concatenates `publicPath + filename` as plain strings; the browser then
        # resolves the result against the page, never against the script.
        target = path.value + filename
        if target.startswith("/") or _WEB_SCHEME_RE.match(target):
            for document in documents:
                resolved = _join(document, target)
                if resolved is not None:
                    produced = True
                    yield resolved, False
            continue
        # A relative public path depends on the page URL (and its `<base href>`), which a bundle
        # does not state. The runtime script was itself loaded through that base, so its own
        # location is the stronger evidence whenever the two paths line up.
        aligned = _aligned_base(script_url, target)
        if aligned is not None and aligned[1] and not target.startswith("../"):
            resolved = _join(aligned[0], target)
            if resolved is not None:
                produced = True
                yield resolved, True
            continue
        for document in documents:
            resolved = _join(document, target)
            if resolved is not None:
                produced = True
                yield resolved, True
    if produced:
        return
    # No usable public path in this file: the chunks share the runtime script's deployment base.
    aligned = _aligned_base(script_url, filename)
    resolved = _join(aligned[0] if aligned is not None else _directory_url(script_url), filename)
    if resolved is not None:
        yield resolved, True


def chunk_filename_demand(
    facts: BundleRuntimeFacts,
    extra_chunk_ids: Iterable[str] = (),
    *,
    extra_ids_only: bool = False,
) -> int:
    """Chunk-filename evaluations ``resolve_runtime_urls`` needs for these arguments.

    Counted without evaluating anything. A resolution spends ``min(demand, limit)``
    evaluations; a demand above its ``chunk_filename_limit`` means chunk scripts the rules
    name were not resolved.
    """
    extras = tuple(extra_chunk_ids)
    demand = 0
    for rule in facts.chunk_rules:
        ids = _rule_chunk_ids(rule, extras, extra_ids_only=extra_ids_only)
        if ids:
            demand += len(ids)
        elif rule.accepts_unknown_ids and not extra_ids_only:
            demand += 1  # the one evaluation that tells whether the function is constant
    return demand


def resolve_runtime_urls(
    facts: BundleRuntimeFacts,
    *,
    script_url: str,
    document_urls: Sequence[str] = (),
    extra_chunk_ids: Iterable[str] = (),
    chunk_filename_limit: int = MAX_CHUNK_FILENAMES,
    extra_ids_only: bool = False,
) -> list[ResolvedRuntimeUrl]:
    """Resolve every script reference of one bundle into absolute http(s) URLs.

    ``script_url`` is the URL the analyzed script was served from. ``document_urls`` are the
    pages known to have loaded it (used for page-relative references such as
    ``new Worker("w.js")`` and a webpack public path); when empty, the script URL stands in for
    the page. ``extra_chunk_ids`` supplies chunk ids for rules that accept ids they do not name
    themselves.

    Each result says whether its base URL was stated by the bundle or ``inferred`` (no public
    path in the file, a page-relative public path, a Vite base). Inferred results that depend on
    the same inference carry the same ``group``, so a caller can confirm a group with a few
    requests before requesting all of it.

    The result is deterministic, free of duplicates and bounded by :data:`MAX_REFERENCES`
    references plus ``chunk_filename_limit`` (at most :data:`MAX_CHUNK_FILENAMES`) chunk-filename
    evaluations shared by ALL rules of the script - rules in order, ids in id order, so the
    lowest ids of the first rules are kept - each resolved against at most
    ``MAX_RESOLUTION_BASES`` pages. :func:`chunk_filename_demand` tells whether the limit cut
    anything. ``extra_ids_only`` resolves only ``extra_chunk_ids`` a rule does not list itself
    (no references, no listed ids): the increment for chunk ids that became known after an
    earlier resolution of the same script, with results whose ``order`` merges into it. Scope
    and download policy are the caller's responsibility: nothing here performs I/O.
    """
    documents = _document_bases(script_url, document_urls)
    resolved: dict[str, ResolvedRuntimeUrl] = {}
    if not extra_ids_only:
        for reference_index, reference in enumerate(facts.references):
            for position, (url, inferred) in enumerate(
                _resolve_reference(reference, script_url, documents)
            ):
                if url not in resolved:
                    resolved[url] = ResolvedRuntimeUrl(
                        url=url,
                        kind=reference.kind,
                        inferred=inferred,
                        group=reference.kind if inferred else "",
                        order=(0, reference_index, position),
                    )
    extras = tuple(extra_chunk_ids)
    budget = max(0, min(int(chunk_filename_limit), MAX_CHUNK_FILENAMES))
    for index, rule in enumerate(facts.chunk_rules):
        if budget <= 0:
            break
        ids = sorted(
            _rule_chunk_ids(rule, extras, extra_ids_only=extra_ids_only),
            key=_chunk_id_sort_key,
        )[:budget]
        constant = rule.accepts_unknown_ids and not extra_ids_only
        budget -= len(ids) if ids else int(constant)
        for chunk_id, filename in _evaluate_rule(rule, ids, constant=constant):
            id_key = _chunk_id_sort_key(chunk_id)
            for position, (url, inferred) in enumerate(
                _resolve_chunk_filename(rule, filename, facts.public_paths, script_url, documents)
            ):
                if url not in resolved:
                    resolved[url] = ResolvedRuntimeUrl(
                        url=url,
                        kind=KIND_WEBPACK_CHUNK,
                        inferred=inferred,
                        group=f"{KIND_WEBPACK_CHUNK}:{index}" if inferred else "",
                        order=(1, index, *id_key, position),
                    )
    return list(resolved.values())


# --------------------------------------------------------------------------------------------
# Client-route extraction (lexical; used to drive route exploration)
# --------------------------------------------------------------------------------------------

_ROUTE_PATH_RE = re.compile(
    r"(?<![\w$.])path[\"']?\s*:\s*([\"'`])([^\"'`\\\r\n${}]{1,200})\1"
)
_NEXT_ROUTE_KEY_RE = re.compile(r"[{,]\s*\"(/[^\"\\\s]{0,200})\"\s*:\s*\[")
_NEXT_SORTED_PAGES_RE = re.compile(r"\bsortedPages\s*:\s*\[([^\[\]]{0,100000})\]")
_OBJECT_KEY_RE = re.compile(
    r"\s*(?:[\"']([A-Za-z_$][\w$]{0,40})[\"']|([A-Za-z_$][\w$]{0,40}))\s*:"
)
# Keys that only a router's route record carries. A bare `{path: "/x", name: "y"}` is too generic
# (file descriptors, API tables) and is deliberately not treated as a route.
_ROUTE_SIBLING_KEYS = frozenset({
    "component",
    "components",
    "Component",
    "element",
    "errorElement",
    "children",
    "loadChildren",
    "loadComponent",
    "lazy",
    "loader",
    "redirect",
    "redirectTo",
    "canActivate",
    "canActivateChild",
    "canMatch",
    "beforeEnter",
    "pathMatch",
})
_NEXT_INTERNAL_ROUTES = frozenset({"/_app", "/_error", "/_document", "/404", "/500"})
_ROUTE_SEGMENT_RE = re.compile(r"^[A-Za-z0-9._~%!&'()*+,;=:@\[\]-]+$")
_ROUTE_PARAMETER_RE = re.compile(r"^[:*\[]|[*?]$|[()\[\]]")
_ROUTE_QUERY_RE = re.compile(r"\?(?!/|$)")


def _enclosing_object_span(source: str, start: int, end: int) -> tuple[int, int] | None:
    """Span of the object literal that directly contains ``source[start:end]`` (bounded scan)."""
    depth = 0
    index = start - 1
    floor = max(0, start - _ROUTE_OBJECT_LOOKBEHIND)
    opening = -1
    while index >= floor:
        char = source[index]
        if char in "\"'`":
            closing = source.rfind(char, floor, index)
            if closing < 0:
                return None
            index = closing - 1
            continue
        if char in "})]":
            depth += 1
        elif char in "{([":
            if depth == 0:
                if char != "{":
                    return None
                opening = index
                break
            depth -= 1
        index -= 1
    if opening < 0:
        return None
    depth = 0
    index = end
    ceiling = min(len(source), end + _ROUTE_OBJECT_LOOKAHEAD)
    while index < ceiling:
        char = source[index]
        if char in "\"'`":
            closing = source.find(char, index + 1, ceiling)
            if closing < 0:
                break
            index = closing + 1
            continue
        if char in "{([":
            depth += 1
        elif char in "})]":
            if depth == 0:
                return (opening, index) if char == "}" else None
            depth -= 1
        index += 1
    # The record is longer than the window (a large inline component): the keys seen so far
    # still belong to it.
    return opening, ceiling


def _object_keys(source: str, opening: int, closing: int) -> set[str]:
    """Property names written directly in the object literal that starts at ``opening``."""
    keys: set[str] = set()
    depth = 0
    index = opening
    while index < closing:
        char = source[index]
        if char in "\"'`":
            ending = source.find(char, index + 1, closing)
            if ending < 0:
                break
            index = ending + 1
            continue
        if char in "{([":
            depth += 1
        elif char in "})]":
            depth -= 1
            if depth <= 0:
                break
        if depth == 1 and (char == "," or (char == "{" and index == opening)):
            match = _OBJECT_KEY_RE.match(source, index + 1, closing)
            if match is not None:
                keys.add(match.group(1) or match.group(2))
        index += 1
    return keys


def _normalize_route_pattern(value: str) -> str | None:
    """Canonical same-site route pattern (leading slash, no query/fragment), or ``None``."""
    text = value.strip().split("#", 1)[0]
    if not text or len(text) > 200 or "://" in text or text.startswith("//"):
        return None
    # `?` ends an optional segment (`/docs/:slug?`) unless it starts a query string.
    query = _ROUTE_QUERY_RE.search(text)
    if query is not None:
        text = text[: query.start()]
    if not text.startswith("/"):
        text = "/" + text
    segments = text.split("/")[1:]
    if segments and segments[-1] == "":
        segments = segments[:-1]
    for segment in segments:
        name = segment[:-1] if segment.endswith("?") else segment
        if not name or name in (".", "..", "**") or not _ROUTE_SEGMENT_RE.match(name):
            return None
    return "/" + "/".join(segments)


def extract_route_paths(source: object, *, limit: int = MAX_ROUTE_PATHS) -> RouteScan:
    """Find client-route patterns in a bundle body without parsing it.

    Recognized shapes:

    * router records - ``{path: "/admin", component|element|children|loadChildren|lazy|...}``
      (React Router, Vue Router, Angular; a relative ``path: "admin"`` becomes ``/admin``);
    * Next.js ``__BUILD_MANIFEST`` page keys and ``sortedPages``.

    The scan is linear: one bounded regex pass plus a fixed-size window per candidate. Patterns
    are returned as written (``/reports/:id``, ``/users/[id]``); use
    :func:`expand_route_pattern` to make them navigable.
    """
    if not isinstance(source, str) or not source or limit <= 0:
        return RouteScan()
    found: dict[str, None] = {}
    truncated = False

    def record(pattern: str) -> bool:
        nonlocal truncated
        if pattern in found:
            return True
        if len(found) >= limit:
            truncated = True
            return False
        found[pattern] = None
        return True

    if "path" in source:
        examined = 0
        budget = _ROUTE_SCAN_CHARACTER_BUDGET
        for match in _ROUTE_PATH_RE.finditer(source):
            # Cheap shape check first: SVG path data, URLs and free text never reach the
            # (bounded but costlier) record scan and do not consume its budget.
            pattern = _normalize_route_pattern(match.group(2))
            if pattern is None or pattern in found:
                continue
            examined += 1
            if examined > MAX_ROUTE_CANDIDATE_MATCHES or budget <= 0:
                truncated = True
                break
            start = match.start()
            if start > 0 and source[start - 1] in "\"'":
                start -= 1  # quoted key: `"path": "/x"`
            span = _enclosing_object_span(source, start, match.end())
            if span is None:
                budget -= _ROUTE_OBJECT_LOOKBEHIND + _ROUTE_OBJECT_LOOKAHEAD
                continue
            # The span was walked to find it and is walked once more to read its keys.
            budget -= 2 * (span[1] - span[0])
            if not (_object_keys(source, span[0], span[1]) & _ROUTE_SIBLING_KEYS):
                continue
            if not record(pattern):
                break
    if "__BUILD_MANIFEST" in source and not truncated:
        routes = [match.group(1) for match in _NEXT_ROUTE_KEY_RE.finditer(source)]
        pages = _NEXT_SORTED_PAGES_RE.search(source)
        if pages is not None:
            routes.extend(literal.group(2) for literal in _FALLBACK_STRING_RE.finditer(pages.group(1)))
        for route in routes:
            if route in _NEXT_INTERNAL_ROUTES or route.startswith("/api/"):
                continue
            pattern = _normalize_route_pattern(route)
            if pattern is not None and not record(pattern):
                break
    return RouteScan(paths=tuple(found), truncated=truncated)


def is_parameterized_route(pattern: str) -> bool:
    """True when a route pattern has a dynamic segment (``:id``, ``[id]``, ``*``, ``(.*)``)."""
    return any(_ROUTE_PARAMETER_RE.search(segment) for segment in pattern.split("/") if segment)


def expand_route_pattern(pattern: str, placeholder: str | None = None) -> str | None:
    """Return a concrete path for ``pattern``.

    Static patterns are returned unchanged. A parameterized pattern returns ``None`` unless a
    ``placeholder`` is supplied, in which case every dynamic segment is replaced by it.
    """
    normalized = _normalize_route_pattern(pattern)
    if normalized is None:
        return None
    if not is_parameterized_route(normalized):
        return normalized
    if (
        not placeholder
        or not _ROUTE_SEGMENT_RE.match(placeholder)
        or _ROUTE_PARAMETER_RE.search(placeholder)
    ):
        return None
    segments = [
        placeholder if _ROUTE_PARAMETER_RE.search(segment) else segment
        for segment in normalized.split("/")[1:]
    ]
    return "/" + "/".join(segments)
