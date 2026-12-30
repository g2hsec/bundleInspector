"""Static values that bundler modules export, and the request targets that read them (F02-5).

A webpack module factory is a function of a module table: a property of
``{5678: function (e, t, n) {...}}`` (a chunk's ``push([[ids], {...}])``, ``__webpack_modules__``,
the object a webpack 4 runtime is called with) or an element of the array a webpack 4 runtime is
called with. Minifiers rename its parameters but keep their positions: ``(module, exports,
require)``. It exports through ``n.d(t, {Z: () => r})`` (webpack 5), ``n.d(t, "Z", function () {
return r; })`` (webpack 4), ``t.Z = r``, ``module.exports = {...}`` and ``e.exports = ...``. A
Rollup/Vite chunk exports through ``export { a as B }`` and ``export const B = ...``; its module id
is its own URL.

The index keeps, per module id and export path, the static leaves of every export whose value is a
string, number or boolean, or an object/array of those (depth 8, 256 items). An endpoint whose
request target reads an export (``"".concat(t(5678).Z.API_BASE_URL, "/x")``) is rewritten while its
own file is analyzed when the module is in that file. Otherwise the reference is kept, with the
finding it belongs to, in the file's summary; ``correlator.module_export_linker`` resolves it across
the files of one bundle family before the findings are correlated.
"""

from __future__ import annotations

import math
import re
from collections.abc import Callable, Container, Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field, replace
from typing import TYPE_CHECKING, Any, TypeAlias
from urllib.parse import urljoin, urlsplit

from bundleInspector.core.analysis_deadline import AnalysisDeadlineReached
from bundleInspector.parser.bundle_runtime import chunk_global_name, js_number_text
from bundleInspector.rules.request_reconstruction import AXIOS_HEADER_ASSUMPTION
from bundleInspector.rules.source_syntax import (
    SourceSyntax,
    SyntaxBudgetExceeded,
    name,
    record_syntax_incomplete,
    span,
    syntax_index,
)
from bundleInspector.rules.string_ops import js_array_index, js_number_to_string
from bundleInspector.storage.models import Confidence, FunctionCall, IntermediateRepresentation

if TYPE_CHECKING:
    from bundleInspector.rules.base import AnalysisContext, RuleResult
    from bundleInspector.storage.models import Finding

SUMMARY_VERSION = 2  # 2: positions of the delivered file
MODULE_EXPORT_BASIS = "module_export"
REFERENCE_KIND = "module_export"
# Finding metadata key recording which request text an export supplied (sparse).
RESOLUTION_METADATA_KEY = "module_export_resolution"
# StaticValue bounds (F02 §10.2).
MAX_VALUE_DEPTH = 8
MAX_VALUE_ITEMS = 256
MAX_TEXT_LENGTH = 8_192
# Per-file bounds of the index and of the references it keeps for the linker. The linker's
# per-family bounds (`module_export_linker`) are the same numbers.
MAX_ASSET_MODULES = 50_000
MAX_ASSET_EXPORTS = 50_000
MAX_ASSET_REFERENCES = 100_000
# Re-exports followed from one export to the module it forwards to.
MAX_FORWARD_DEPTH = 8
# Endpoint value lengths aligned against a request expression.
MAX_ALIGNED_VALUE = 8_192
_MAX_EXPRESSION_DEPTH = 24
_MAX_PARTS = 64
_MAX_OPEN_PARTS = 8
_MAX_EXPR_TEXT = 256
_MODULE_ID_LENGTH = 512
_FUNCTION_TYPES = frozenset({"FunctionExpression", "ArrowFunctionExpression"})
_ALL_FUNCTION_TYPES = frozenset({"FunctionDeclaration", "FunctionExpression", "ArrowFunctionExpression"})
_WEBPACK_REQUIRE_NAMES = frozenset({"__webpack_require__"})
_CHUNK_GLOBAL_MARKERS = ("webpackChunk", "webpackJsonp")
_PLACEHOLDER = re.compile(r"\$\{[^{}]*\}")
_PLACEHOLDER_GROUP = r"(\$\{[^{}]*\})"
_OPEN_GROUP = r"(.*?)"
DYNAMIC_URL_NOTE_PREFIX = "URL remained dynamic after "
_OBJECT_WRITERS = frozenset({
    ("Object", "assign"), ("Object", "defineProperty"), ("Object", "defineProperties"),
    ("Object", "setPrototypeOf"), ("Reflect", "defineProperty"), ("Reflect", "deleteProperty"),
    ("Reflect", "set"), ("Reflect", "setPrototypeOf"),
})
_CONFIDENCE_RANK = {"low": 0, "medium": 1, "high": 2}

StaticValue: TypeAlias = str | int | float | bool | list["StaticValue"] | dict[str, "StaticValue"]
Scalar: TypeAlias = str | int | float | bool
ExportPath: TypeAlias = tuple[str, ...]


def value_text(value: Scalar) -> str:
    """The text JavaScript produces when the value is concatenated into a string."""
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        return js_number_to_string(value)
    return value


def weaker_confidence(left: str, right: str) -> str:
    return left if _CONFIDENCE_RANK.get(left, 0) <= _CONFIDENCE_RANK.get(right, 0) else right


# --------------------------------------------------------------------------------------- index


@dataclass(frozen=True)
class ExportLeaf:
    """One string, number or boolean of an export, with the position that defines it."""

    value: Scalar
    line: int
    column: int


@dataclass(frozen=True)
class ModuleExport:
    """One export of a module: its static leaves by sub-path, or the export it forwards to."""

    leaves: Mapping[ExportPath, ExportLeaf]
    line: int
    column: int
    confidence: str
    forward: tuple[str, ExportPath] | None = None

    def same_value(self, other: ModuleExport) -> bool:
        """Equal exported values, wherever each copy of the module defines them."""
        return self.forward == other.forward and {
            path: leaf.value for path, leaf in self.leaves.items()
        } == {path: leaf.value for path, leaf in other.leaves.items()}


ModuleExports: TypeAlias = Mapping[ExportPath, ModuleExport]


@dataclass
class ModuleExportIndex:
    """The exports of the bundler modules of one file."""

    modules: dict[str, dict[ExportPath, ModuleExport]] = field(default_factory=dict)
    # Module ids this file registers twice with different exports: never resolved.
    conflicts: set[str] = field(default_factory=set)
    chunk_globals: tuple[str, ...] = ()
    # The file's own module id when it is an ES module that exports values (its URL).
    esm_module_id: str | None = None
    truncated: bool = False

    def __bool__(self) -> bool:
        """Whether the file defines anything another file can read (or lost some of it)."""
        return bool(self.modules or self.conflicts or self.esm_module_id or self.truncated)

    def values(self) -> dict[str, dict[ExportPath, StaticValue]]:
        """``{module_id: {export_path: StaticValue}}`` of every export with a static value."""
        return {
            module_id: {
                path: value
                for path, export in sorted(exports.items())
                if export.forward is None
                for value in (_unflatten(export.leaves),)
                if value is not None
            }
            for module_id, exports in sorted(self.modules.items())
        }


def _unflatten(leaves: Mapping[ExportPath, ExportLeaf]) -> StaticValue | None:
    if () in leaves:
        return leaves[()].value
    if not leaves:
        return None
    root: dict[str, Any] = {}
    for path, leaf in sorted(leaves.items()):
        target = root
        for key in path[:-1]:
            child = target.setdefault(key, {})
            if not isinstance(child, dict):
                break
            target = child
        else:
            target[path[-1]] = leaf.value
    return _arrays(root)


def _arrays(value: object) -> StaticValue:
    """Objects whose keys are exactly 0..n-1 were arrays."""
    if isinstance(value, dict):
        items = {str(key): _arrays(item) for key, item in value.items()}
        # Distinct array-index keys name distinct indices, so the set is 0..n-1 only for those keys.
        if items and {js_array_index(key) for key in items} == set(range(len(items))):
            return [items[str(index)] for index in range(len(items))]
        return items
    if isinstance(value, (str, int, float)):
        return value
    raise TypeError("not a static value")


@dataclass(frozen=True)
class ExportResolution:
    """The scalar one export path names, and the module and position that define it."""

    value: Scalar
    module_id: str
    line: int
    column: int
    confidence: str


def resolve_export(
    lookup: Callable[[str], ModuleExports | None],
    module_id: str,
    path: Sequence[str],
    *,
    excluded: Container[str] = (),
) -> ExportResolution | None:
    """The scalar that ``require(module_id)`` followed by ``path`` reads, through re-exports.

    The longest export path that prefixes ``path`` answers it (``t.Z = r`` before
    ``module.exports = {...}``). A module in ``excluded`` (a conflict) answers nothing.
    """
    current_id, current_path = module_id, tuple(path)
    confidence = "high"
    for _ in range(MAX_FORWARD_DEPTH + 1):
        if current_id in excluded:
            return None
        exports = lookup(current_id)
        if not exports:
            return None
        export: ModuleExport | None = None
        size = len(current_path)
        while size >= 0:
            export = exports.get(current_path[:size])
            if export is not None:
                break
            size -= 1
        if export is None:
            return None
        confidence = weaker_confidence(confidence, export.confidence)
        rest = current_path[size:]
        if export.forward is not None:
            current_id, current_path = export.forward[0], export.forward[1] + rest
            continue
        leaf = export.leaves.get(rest)
        if leaf is None:
            return None
        return ExportResolution(leaf.value, current_id, leaf.line, leaf.column, confidence)
    return None


# ---------------------------------------------------------------------------- per-file facts


@dataclass(frozen=True)
class Reference:
    """A request-text slot that reads an export the file does not define (or defines twice)."""

    module_id: str
    path: ExportPath
    placeholder: str
    expr: str
    kind: str = REFERENCE_KIND

    def to_json(self) -> dict[str, Any]:
        return {
            "placeholder": self.placeholder,
            "kind": self.kind,
            "module_id": self.module_id,
            "path": list(self.path),
            "expr": self.expr,
        }


Segment: TypeAlias = str | Reference


@dataclass(frozen=True)
class HeaderRewrite:
    name: str
    value: str
    segments: tuple[Segment, ...]


@dataclass(frozen=True)
class PendingRewrite:
    """How one endpoint's request text changes once its references are resolved."""

    value: str
    url: tuple[Segment, ...]
    contract_url: bool
    headers: tuple[HeaderRewrite, ...]
    severity: str

    def references(self) -> Iterator[Reference]:
        for segments in (self.url, *(header.segments for header in self.headers)):
            for segment in segments:
                if isinstance(segment, Reference):
                    yield segment


@dataclass(eq=False)
class ModuleExportFacts:
    """Module-export state of one analysis context (``AnalysisContext.module_export_facts``)."""

    index: ModuleExportIndex | None = None
    built: bool = False
    # Rewrites waiting for the finding of their result, keyed by the result object's id (the
    # result itself is kept so that the id cannot be reused).
    pending: dict[int, tuple[RuleResult, PendingRewrite]] = field(default_factory=dict)
    bound: dict[str, PendingRewrite] = field(default_factory=dict)
    references: int = 0
    truncated: bool = False


def context_facts(context: AnalysisContext) -> ModuleExportFacts:
    facts = context.module_export_facts
    if facts is None:
        facts = ModuleExportFacts()
        context.module_export_facts = facts
    return facts


def module_export_index(
    ir: IntermediateRepresentation, context: AnalysisContext,
) -> ModuleExportIndex | None:
    """The export index of this input, built once per context (None without a syntax index)."""
    facts = context_facts(context)
    if facts.built:
        return facts.index
    facts.built = True
    if ir.partial or not isinstance(ir.raw_ast, dict):
        # No syntax index exists for a partial tree: asking for one would only run (and
        # record the notes of) the static analysis the rules of this input already ran.
        return None
    syntax = syntax_index(ir, context)
    if syntax is None:
        return None
    session = syntax.session()
    try:
        facts.index = _IndexBuilder(session, context).build()
    except SyntaxBudgetExceeded as error:
        record_syntax_incomplete(context, str(error))
        facts.index = None
    except (AnalysisDeadlineReached, RecursionError):
        facts.index = None
    return facts.index


def _position(node: Any) -> tuple[int, int]:
    loc = node.get("loc") if isinstance(node, dict) else None
    start = loc.get("start") if isinstance(loc, dict) else None
    if isinstance(start, dict):
        line, column = start.get("line"), start.get("column")
        if type(line) is int and type(column) is int:
            return line, column
    return 0, 0


def _module_id(node: Any) -> str | None:
    """A module id literal: a number or a non-empty request string."""
    if not isinstance(node, dict) or node.get("type") != "Literal" or "regex" in node:
        return None
    value = node.get("value")
    if isinstance(value, str):
        return value if value and len(value) <= _MODULE_ID_LENGTH else None
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    if isinstance(value, float) and not math.isfinite(value):
        return None
    return js_number_text(value)


def _scalar(value: object) -> Scalar | None:
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        return value if len(value) <= MAX_TEXT_LENGTH else None
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        return value if math.isfinite(value) else None
    return None


@dataclass
class _Leaf:
    value: Scalar
    line: int
    column: int


_Static: TypeAlias = _Leaf | dict[str, "_Static"] | list["_Static"]


class _Evaluator:
    """Static values and module references of expressions, over one syntax session."""

    def __init__(self, syntax: SourceSyntax, context: AnalysisContext) -> None:
        self.syntax = syntax
        self.context = context
        self._table_cache: dict[int, bool] = {}
        self._factories: dict[int, str] | None = None
        self._defined_bindings: set[tuple[int, str]] | None = None
        # Object bindings an export value reads, with the exports that read them.
        self.bindings_read: dict[tuple[int, str], set[tuple[str, ExportPath]]] = {}
        self._reading: tuple[str, ExportPath] | None = None
        self.assumed = False
        base = context.file_url.split("#", 1)[0].split("?", 1)[0]
        self.base_url = base if urlsplit(base).scheme.lower() in {"http", "https", "file"} else ""

    # -- module tables ------------------------------------------------------------------

    def factories(self) -> dict[int, str]:
        """Module factories of this file: id(function) -> module id."""
        if self._factories is not None:
            return self._factories
        found: dict[int, str] = {}
        syntax = self.syntax
        for kind in ("FunctionExpression", "ArrowFunctionExpression"):
            for function in syntax.nodes_by_type.get(kind, ()):
                syntax.spend()
                if len(function.get("params") or []) > 3:
                    continue
                parent = syntax.parents.get(id(function))
                if not isinstance(parent, dict):
                    continue
                module_id: str | None = None
                if parent.get("type") == "Property" and parent.get("value") is function:
                    table = syntax.parents.get(id(parent))
                    if (
                        isinstance(table, dict) and table.get("type") == "ObjectExpression"
                        and self._object_table(table)
                    ):
                        module_id = _module_id(parent.get("key"))
                elif parent.get("type") == "ArrayExpression" and self._array_table(parent):
                    elements = parent.get("elements") or []
                    module_id = next(
                        (str(index) for index, element in enumerate(elements) if element is function),
                        None,
                    )
                if module_id is not None:
                    found[id(function)] = module_id
        self._factories = found
        return found

    @staticmethod
    def _factory_shaped(node: Any) -> bool:
        return (
            isinstance(node, dict) and node.get("type") in _FUNCTION_TYPES
            and len(node.get("params") or []) <= 3
        )

    def _object_table(self, table: dict[str, Any]) -> bool:
        cached = self._table_cache.get(id(table))
        if cached is not None:
            return cached
        properties = table.get("properties") or []
        result = bool(properties) and all(
            isinstance(prop, dict) and prop.get("type") == "Property" and not prop.get("computed")
            and prop.get("kind") == "init" and _module_id(prop.get("key")) is not None
            and self._factory_shaped(prop.get("value"))
            for prop in properties
        )
        self._table_cache[id(table)] = result
        return result

    def _array_table(self, array: dict[str, Any]) -> bool:
        """Webpack 4: the module array its runtime is called with, or a chunk's module array."""
        cached = self._table_cache.get(id(array))
        if cached is not None:
            return cached
        elements = [element for element in array.get("elements") or [] if element is not None]
        result = bool(elements) and all(self._factory_shaped(element) for element in elements)
        if result:
            holder = self.syntax.parents.get(id(array)) or {}
            if holder.get("type") == "CallExpression":
                callee = self.syntax.unwrap(holder.get("callee"))
                result = isinstance(callee, dict) and callee.get("type") in _FUNCTION_TYPES
            elif holder.get("type") == "ArrayExpression":
                call = self.syntax.parents.get(id(holder)) or {}
                _, member, _ = self.syntax.member(self.syntax.unwrap(call.get("callee")))
                result = call.get("type") == "CallExpression" and member == "push"
            else:
                result = False
        self._table_cache[id(array)] = result
        return result

    # -- bindings -----------------------------------------------------------------------

    def _owner(self, node: dict[str, Any]) -> Any:
        scope = self.syntax.scopes.get(id(node))
        identifier = name(node)
        return scope.owner(identifier) if scope is not None and identifier else None

    def definition(self, node: Any) -> dict[str, Any] | None:
        """The single, never reassigned definition an identifier reads.

        A read before the declaration counts only from inside a function the declaration is
        outside of (an export getter runs after its module's body).
        """
        syntax = self.syntax
        if not isinstance(node, dict) or node.get("type") != "Identifier":
            return None
        owner = self._owner(node)
        identifier = name(node)
        if owner is None:
            return None
        definitions = owner.bindings.get(identifier) or []
        if (
            len(definitions) != 1 or not isinstance(definitions[0], dict)
            or (id(owner), identifier) in syntax.writes
        ):
            return None
        value = definitions[0]
        value_span, read_span = span(value), span(node)
        if value_span is not None and read_span is not None and value_span[0] > read_span[0]:
            if not self._deferred_read(node, value_span):
                return None
        return value

    def _deferred_read(self, node: dict[str, Any], value_span: tuple[int, int]) -> bool:
        current = node
        for _ in range(4_096):
            self.syntax.spend()
            parent = self.syntax.parents.get(id(current))
            if not isinstance(parent, dict):
                return False
            if parent.get("type") in _ALL_FUNCTION_TYPES:
                function_span = span(parent)
                return function_span is not None and not (
                    function_span[0] <= value_span[0] and value_span[1] <= function_span[1]
                )
            current = parent
        return False

    def _parameter_of(self, node: Any, function: dict[str, Any], index: int) -> bool:
        position = self.syntax.parameter_position(node)
        return position is not None and position[0] is function and position[1] == index

    def is_require(self, node: Any) -> bool:
        """`n` of a module factory, or the runtime's own `__webpack_require__`."""
        node = self.syntax.unwrap(node)
        if not isinstance(node, dict) or node.get("type") != "Identifier":
            return False
        if name(node) in _WEBPACK_REQUIRE_NAMES:
            owner = self._owner(node)
            return (id(owner or self.syntax.root_scope), name(node)) not in self.syntax.writes
        position = self.syntax.parameter_position(node)
        return (
            position is not None and position[1] == 2
            and id(position[0]) in self.factories()
        )

    def require_call(self, node: Any) -> str | None:
        node = self.syntax.unwrap(node)
        if (
            not isinstance(node, dict) or node.get("type") != "CallExpression"
            or node.get("optional")
        ):
            return None
        arguments = node.get("arguments") or []
        if len(arguments) != 1:
            return None
        module_id = _module_id(arguments[0])
        if module_id is None or not self.is_require(node.get("callee")):
            return None
        return module_id

    def esm_module_id(self, specifier: str) -> str | None:
        if not specifier or len(specifier) > _MODULE_ID_LENGTH:
            return None
        if specifier.startswith(("http://", "https://")):
            return specifier.split("#", 1)[0].split("?", 1)[0]
        if not self.base_url or not specifier.startswith(("./", "../", "/")):
            return None
        return urljoin(self.base_url, specifier).split("#", 1)[0].split("?", 1)[0]

    def _static_key(self, member: dict[str, Any]) -> str | None:
        prop = member.get("property")
        if not member.get("computed"):
            return name(prop) or None
        if isinstance(prop, dict) and prop.get("type") == "Literal":
            key = _scalar(prop.get("value"))
            if key is not None and not isinstance(key, bool):
                return value_text(key)
        return None

    def module_reference(self, node: Any, depth: int = 0) -> tuple[str, ExportPath] | None:
        """(module id, export path) an expression reads from another module, else None.

        ``t(5678).Z.API_BASE_URL``, ``r.Z.API`` of ``var r = t(5678)``, ``c.API`` of
        ``import { B as c } from "./chunk.js"`` (module id: the chunk's URL, path ``B.API``).
        """
        syntax = self.syntax
        if depth > _MAX_EXPRESSION_DEPTH:
            return None
        current = syntax.unwrap(node)
        path: list[str] = []
        for _ in range(_MAX_EXPRESSION_DEPTH):
            syntax.spend()
            if not isinstance(current, dict) or current.get("type") != "MemberExpression":
                break
            if current.get("optional"):
                return None
            key = self._static_key(current)
            if key is None:
                return None
            path.insert(0, key)
            current = syntax.unwrap(current.get("object"))
        if not isinstance(current, dict):
            return None
        module_id = self.require_call(current)
        if module_id is not None:
            return module_id, tuple(path)
        if current.get("type") != "Identifier":
            return None
        owner = self._owner(current)
        if owner is not None:
            source = syntax.import_sources.get((id(owner), name(current)))
            if source is not None:
                specifier, imported = source
                esm_id = self.esm_module_id(specifier)
                if esm_id is None:
                    return None
                return esm_id, tuple(path) if imported == "*" else (imported, *path)
        definition = self.definition(current)
        if definition is None:
            return None
        inner = self.module_reference(definition, depth + 1)
        if inner is None:
            return None
        return inner[0], inner[1] + tuple(path)

    # -- static values ------------------------------------------------------------------

    def static(self, node: Any, *, level: int = 0, depth: int = 0,
               active: frozenset[int] = frozenset(), budget: list[int] | None = None) -> _Static | None:
        """A static value (strings, numbers, booleans and objects/arrays of them), else None."""
        syntax = self.syntax
        syntax.spend()
        if budget is None:
            budget = [MAX_VALUE_ITEMS]
        node = syntax.unwrap(node)
        if not isinstance(node, dict) or depth > _MAX_EXPRESSION_DEPTH:
            return None
        kind = node.get("type")
        line, column = _position(node)
        if kind == "Literal":
            if "regex" in node or "bigint" in node:
                return None
            scalar = _scalar(node.get("value"))
            return _Leaf(scalar, line, column) if scalar is not None else None
        if kind == "TemplateLiteral":
            text = self._template_text(node, depth, active, budget)
            return _Leaf(text, line, column) if text is not None else None
        if kind == "UnaryExpression":
            return self._unary(node, depth, active, budget)
        if kind == "BinaryExpression" and node.get("operator") == "+":
            left = self.static(node.get("left"), depth=depth + 1, active=active, budget=budget)
            right = self.static(node.get("right"), depth=depth + 1, active=active, budget=budget)
            if not isinstance(left, _Leaf) or not isinstance(right, _Leaf):
                return None
            if isinstance(left.value, str) or isinstance(right.value, str):
                joined = value_text(left.value) + value_text(right.value)
                return _Leaf(joined, line, column) if len(joined) <= MAX_TEXT_LENGTH else None
            if isinstance(left.value, bool) or isinstance(right.value, bool):
                return None
            total = left.value + right.value
            return _Leaf(total, line, column) if math.isfinite(total) else None
        if kind == "CallExpression":
            return self._concat(node, depth, active, budget)
        if kind == "Identifier":
            return self._identifier(node, level, depth, active, budget)
        if kind == "MemberExpression":
            key = self._static_key(node)
            if key is None or node.get("optional"):
                return None
            owner = self.static(node.get("object"), level=0, depth=depth + 1, active=active,
                                budget=[MAX_VALUE_ITEMS])
            if isinstance(owner, dict):
                return owner.get(key)
            index = js_array_index(key) if isinstance(owner, list) else None
            if isinstance(owner, list) and index is not None and index < len(owner):
                return owner[index]
            return None
        if kind == "ObjectExpression":
            return self._object(node, level, depth, active, budget)
        if kind == "ArrayExpression":
            if level >= MAX_VALUE_DEPTH:
                return None
            items: list[_Static] = []
            for element in node.get("elements") or []:
                if budget[0] <= 0:
                    return None
                budget[0] -= 1
                value = self.static(element, level=level + 1, depth=depth + 1, active=active, budget=budget)
                if value is None:
                    return None
                items.append(value)
            return items
        return None

    def _template_text(self, node: dict[str, Any], depth: int, active: frozenset[int],
                       budget: list[int]) -> str | None:
        quasis = node.get("quasis") or []
        expressions = node.get("expressions") or []
        if len(quasis) != len(expressions) + 1:
            return None
        pieces: list[str] = []
        for index, quasi in enumerate(quasis):
            cooked = (quasi.get("value") or {}).get("cooked") if isinstance(quasi, dict) else None
            if not isinstance(cooked, str):
                return None
            pieces.append(cooked)
            if index < len(expressions):
                value = self.static(expressions[index], depth=depth + 1, active=active, budget=budget)
                if not isinstance(value, _Leaf):
                    return None
                pieces.append(value_text(value.value))
        text = "".join(pieces)
        return text if len(text) <= MAX_TEXT_LENGTH else None

    def _unary(self, node: dict[str, Any], depth: int, active: frozenset[int],
               budget: list[int]) -> _Static | None:
        operator = node.get("operator")
        line, column = _position(node)
        operand = self.static(node.get("argument"), depth=depth + 1, active=active, budget=budget)
        if not isinstance(operand, _Leaf):
            return None
        if operator == "!":
            value = operand.value
            return _Leaf(not (value if isinstance(value, bool) else bool(value)), line, column)
        if operator == "-" and not isinstance(operand.value, (bool, str)):
            return _Leaf(-operand.value, line, column)
        return None

    def _concat(self, node: dict[str, Any], depth: int, active: frozenset[int],
                budget: list[int]) -> _Static | None:
        callee = self.syntax.unwrap(node.get("callee"))
        receiver, member, _ = self.syntax.member(callee)
        if member != "concat" or node.get("optional") or (isinstance(callee, dict) and callee.get("computed")):
            return None
        first = self.static(receiver, depth=depth + 1, active=active, budget=budget)
        if not isinstance(first, _Leaf) or not isinstance(first.value, str):
            return None
        pieces = [first.value]
        for argument in node.get("arguments") or []:
            value = self.static(argument, depth=depth + 1, active=active, budget=budget)
            if not isinstance(value, _Leaf):
                return None
            pieces.append(value_text(value.value))
        text = "".join(pieces)
        line, column = _position(node)
        return _Leaf(text, line, column) if len(text) <= MAX_TEXT_LENGTH else None

    def _object(self, node: dict[str, Any], level: int, depth: int, active: frozenset[int],
                budget: list[int]) -> _Static | None:
        if level >= MAX_VALUE_DEPTH:
            return None
        values: dict[str, _Static] = {}
        for prop in node.get("properties") or []:
            self.syntax.spend()
            if not isinstance(prop, dict):
                continue
            if prop.get("type") in {"SpreadElement", "ExperimentalSpreadProperty"}:
                spread = self.static(prop.get("argument"), level=level, depth=depth + 1,
                                     active=active, budget=budget)
                if isinstance(spread, dict):
                    values.update(spread)
                else:
                    # Unknown keys may replace every earlier property.
                    values.clear()
                    self.assumed = True
                continue
            if prop.get("type") != "Property":
                continue
            if prop.get("computed"):
                key_value = self.static(prop.get("key"), depth=depth + 1, active=active, budget=budget)
                key = (
                    value_text(key_value.value)
                    if isinstance(key_value, _Leaf) and not isinstance(key_value.value, bool) else None
                )
            else:
                key_node = prop.get("key")
                literal = key_node.get("value") if isinstance(key_node, dict) else None
                key = name(key_node) or (
                    value_text(literal) if isinstance(literal, (int, float)) and not isinstance(literal, bool)
                    else None
                )
            if key is None:
                values.clear()
                self.assumed = True
                continue
            if prop.get("kind") != "init" or prop.get("method"):
                values.pop(key, None)
                continue
            if budget[0] <= 0:
                self.assumed = True
                break
            budget[0] -= 1
            value = self.static(prop.get("value"), level=level + 1, depth=depth + 1, active=active, budget=budget)
            if value is None:
                values.pop(key, None)
            else:
                values[key] = value
        return values

    def _identifier(self, node: dict[str, Any], level: int, depth: int, active: frozenset[int],
                    budget: list[int]) -> _Static | None:
        definition = self.definition(node)
        owner = self._owner(node)
        if definition is None or owner is None or id(definition) in active:
            return None
        binding = (id(owner), name(node))
        if binding in self.defined_bindings():
            return None
        value = self.static(definition, level=level, depth=depth + 1, active=active | {id(definition)},
                            budget=budget)
        if value is None or isinstance(value, _Leaf):
            return value
        # Writes through the binding's members remove what they may replace.
        for path, _ in self.syntax.reference_write_sites.get(id(owner), {}).get(name(node), ()):
            self.syntax.spend()
            if len(path) < 2 or path[0] != name(node):
                continue
            written = tuple(path[1:])
            if "*" in written:
                written = written[: written.index("*")]
            self.assumed = True
            if not written:
                return None
            value = _without(value, written)
        if self._reading is not None:
            self.bindings_read.setdefault(binding, set()).add(self._reading)
        return value

    def defined_bindings(self) -> set[tuple[int, str]]:
        """Bindings an `Object.assign` / `defineProperty`-style call writes."""
        if self._defined_bindings is not None:
            return self._defined_bindings
        found: set[tuple[int, str]] = set()
        syntax = self.syntax
        for call in syntax.nodes_by_type.get("CallExpression", ()):
            syntax.spend()
            receiver, method, _ = syntax.member(syntax.unwrap(call.get("callee")))
            if (name(syntax.unwrap(receiver)), method) not in _OBJECT_WRITERS:
                continue
            arguments = call.get("arguments") or []
            target = syntax.unwrap(arguments[0]) if arguments else None
            if isinstance(target, dict) and target.get("type") == "Identifier":
                owner = self._owner(target)
                if owner is not None:
                    found.add((id(owner), name(target)))
        self._defined_bindings = found
        return found

    def read_static(self, node: Any, reading: tuple[str, ExportPath]) -> tuple[_Static | None, bool]:
        """The static value of an export expression, and whether it rests on an assumption."""
        self._reading = reading
        self.assumed = bool(self.syntax.dynamic_scope)
        try:
            value = self.static(node)
        finally:
            self._reading = None
        return value, self.assumed


def _without(value: _Static, path: ExportPath) -> _Static:
    if not path:
        return value
    if isinstance(value, dict):
        trimmed = dict(value)
        if len(path) == 1:
            trimmed.pop(path[0], None)
        elif path[0] in trimmed:
            trimmed[path[0]] = _without(trimmed[path[0]], path[1:])
        return trimmed
    written = js_array_index(path[0]) if isinstance(value, list) else None
    if isinstance(value, list) and written is not None and written < len(value):
        # A written element changes the array: it no longer has a known value at that index.
        items = list(value)
        if len(path) == 1:
            return {str(index): item for index, item in enumerate(items) if index != written}
        items[written] = _without(items[written], path[1:])
        return items
    return value


def _leaves(value: _Static, prefix: ExportPath = ()) -> Iterator[tuple[ExportPath, ExportLeaf]]:
    if isinstance(value, _Leaf):
        yield prefix, ExportLeaf(value.value, value.line, value.column)
    elif isinstance(value, dict):
        for key in sorted(value):
            yield from _leaves(value[key], (*prefix, key))
    else:
        for index, item in enumerate(value):
            yield from _leaves(item, (*prefix, str(index)))


class _IndexBuilder:
    def __init__(self, syntax: SourceSyntax, context: AnalysisContext) -> None:
        self.syntax = syntax
        self.context = context
        self.evaluator = _Evaluator(syntax, context)
        self.index = ModuleExportIndex()
        self.exports = 0
        # Assignment targets whose value `_registrations` read as the export's.
        self.registered_targets: set[int] = set()
        # Nodes whose value is an export (an escape check does not count them as an escape).
        self.export_nodes: set[int] = set()
        self.getters: set[int] = set()
        self._function_lookup: dict[int, dict[str, Any]] | None = None

    def build(self) -> ModuleExportIndex:
        index = self.index
        source = self.context.source_content
        if any(marker in source for marker in _CHUNK_GLOBAL_MARKERS):
            index.chunk_globals = self._chunk_globals()
        modules: dict[str, list[dict[ExportPath, ModuleExport]]] = {}
        factories = self.evaluator.factories()
        for function_id, module_id in sorted(factories.items(), key=lambda item: item[1]):
            if module_id not in modules and len(modules) >= MAX_ASSET_MODULES:
                index.truncated = True
                continue
            function = self._function_by_id(function_id)
            modules.setdefault(module_id, []).append(self._factory_exports(module_id, function))
        own_id = self.evaluator.base_url
        if self.syntax.is_module() and own_id:
            esm_exports = self._esm_exports(own_id)
            if esm_exports:
                index.esm_module_id = own_id
                modules.setdefault(own_id, []).append(esm_exports)
        self._downgrade_escaped(modules)
        for module_id, copies in modules.items():
            first = copies[0]
            if any(not same_exports(first, other) for other in copies[1:]):
                index.conflicts.add(module_id)
                continue
            if first:
                index.modules[module_id] = first
        return index

    def _functions(self) -> Iterator[dict[str, Any]]:
        for kind in ("FunctionExpression", "ArrowFunctionExpression"):
            yield from self.syntax.nodes_by_type.get(kind, ())

    def _function_by_id(self, function_id: int) -> dict[str, Any]:
        lookup = self._function_lookup
        if lookup is None:
            factories = self.evaluator.factories()
            lookup = {id(node): node for node in self._functions() if id(node) in factories}
            self._function_lookup = lookup
        return lookup[function_id]

    def _chunk_globals(self) -> tuple[str, ...]:
        found: set[str] = set()
        for member in self.syntax.nodes_by_type.get("MemberExpression", ()):
            self.syntax.spend()
            global_name = chunk_global_name(member)
            if global_name is not None:
                found.add(global_name)
                if len(found) >= 16:
                    break
        return tuple(sorted(found))

    # -- webpack ------------------------------------------------------------------------

    def _factory_exports(self, module_id: str, function: dict[str, Any]) -> dict[ExportPath, ModuleExport]:
        syntax = self.syntax
        body = function.get("body")
        statements: list[Any]
        if isinstance(body, dict) and body.get("type") == "BlockStatement":
            statements = list(body.get("body") or [])
        else:
            statements = [body]
        exports: dict[ExportPath, ModuleExport] = {}
        for statement in statements:
            syntax.spend()
            expression = statement.get("expression") if (
                isinstance(statement, dict) and statement.get("type") == "ExpressionStatement"
            ) else statement
            expression = syntax.unwrap(expression)
            expressions = (
                expression.get("expressions") or []
                if isinstance(expression, dict) and expression.get("type") == "SequenceExpression"
                else [expression]
            )
            for item in expressions:
                for path, value_node in self._registrations(function, syntax.unwrap(item)):
                    whole = exports.get(())
                    if path and whole is not None and whole.forward is None:
                        # `module.exports = {b: 1}; module.exports.b = v`
                        self._drop_member(exports, (), path)
                    self._register(module_id, exports, path, value_node)
        self._drop_overwritten(function, exports)
        return exports

    def _drop_overwritten(self, function: dict[str, Any], exports: dict[ExportPath, ModuleExport]) -> None:
        """Take out what a write other than a registration may replace.

        `t.L.b = v` changes a member of an export; `t.L = v` in a branch or a function runs at an
        unknown time. A computed name (`t[k] = v`, `export *`) may be any export or a new one: the
        values stay, as an assumption.
        """
        syntax = self.syntax
        params = [name(param) for param in function.get("params") or []]
        sites = syntax.reference_write_sites.get(id(syntax.scopes[id(function)]), {})
        for position, root in ((1, 1), (0, 2)):
            if len(params) <= position or not params[position]:
                continue
            for path, target in sites.get(params[position], ()):
                syntax.spend()
                if len(path) < root or id(target) in self.registered_targets:
                    continue
                if root == 2 and path[1] != "exports":
                    continue
                written = path[root:]
                if not written and (root == 1 or self._own_exports(function, target)):
                    # `t = v` rebinds the parameter; `e.exports = t.default` hands on the exports.
                    continue
                if written and written[0] == "*":
                    self._assume(exports)
                else:
                    self._drop_written(exports, written)

    def _own_exports(self, function: dict[str, Any], target: dict[str, Any]) -> bool:
        """Whether a write of `module.exports` stores the exports object or a member of it."""
        value = self.syntax.unwrap(self.syntax.parents.get(id(target), {}).get("right"))
        if isinstance(value, dict) and value.get("type") == "MemberExpression" and not self._exports_object(
            function, value,
        ):
            value = value.get("object")
        return self._exports_object(function, value)

    @staticmethod
    def _assume(exports: dict[ExportPath, ModuleExport]) -> None:
        for path, export in exports.items():
            exports[path] = replace(export, confidence="medium")

    def _drop_written(self, exports: dict[ExportPath, ModuleExport], written: ExportPath) -> None:
        """Drop the values a write to ``written`` may replace; `*` is a key that is not known."""
        if "*" in written:
            written = written[: written.index("*")]
        for path in list(exports):
            shared = min(len(path), len(written))
            if path[:shared] == written[:shared]:
                self._drop_member(exports, path, written[shared:])

    @staticmethod
    def _drop_member(exports: dict[ExportPath, ModuleExport], path: ExportPath, member: ExportPath) -> None:
        """Remove the values of the export ``path`` below ``member``; the rest become an assumption."""
        export = exports[path]
        leaves = {leaf: value for leaf, value in export.leaves.items() if leaf[: len(member)] != member}
        if export.forward is not None or not leaves:
            del exports[path]
        elif len(leaves) != len(export.leaves):
            exports[path] = replace(export, leaves=leaves, confidence="medium")

    def _registrations(
        self, function: dict[str, Any], node: Any,
    ) -> Iterator[tuple[ExportPath, Any]]:
        """(export path, value expression) of one export registration statement."""
        syntax = self.syntax
        evaluator = self.evaluator
        if not isinstance(node, dict):
            return
        if node.get("type") == "CallExpression":
            callee = syntax.unwrap(node.get("callee"))
            receiver, member, _ = syntax.member(callee)
            arguments = node.get("arguments") or []
            if (
                member == "d" and isinstance(callee, dict) and not callee.get("computed")
                and evaluator.is_require(receiver) and arguments
                and self._exports_object(function, arguments[0])
            ):
                if len(arguments) == 2 and isinstance(arguments[1], dict) and arguments[1].get(
                    "type"
                ) == "ObjectExpression":
                    for prop in arguments[1].get("properties") or []:
                        if not isinstance(prop, dict) or prop.get("type") != "Property":
                            continue
                        key = None if prop.get("computed") else name(prop.get("key"))
                        value = self._getter_value(prop.get("value"))
                        if key and value is not None:
                            yield (key,), value
                elif len(arguments) == 3:
                    key = name(arguments[1]) if (arguments[1] or {}).get("type") == "Literal" else ""
                    value = self._getter_value(arguments[2])
                    if key and value is not None:
                        yield (key,), value
                return
            if (name(syntax.unwrap(receiver)), member) == ("Object", "defineProperty") and len(arguments) == 3:
                target = arguments[0]
                key = name(arguments[1]) if (arguments[1] or {}).get("type") == "Literal" else ""
                descriptor = syntax.unwrap(arguments[2])
                if key and self._exports_object(function, target) and isinstance(descriptor, dict):
                    for prop in descriptor.get("properties") or []:
                        if not isinstance(prop, dict) or prop.get("computed"):
                            continue
                        prop_name = name(prop.get("key"))
                        if prop_name == "value":
                            yield (key,), prop.get("value")
                        elif prop_name == "get":
                            value = self._getter_value(prop.get("value"))
                            if value is not None:
                                yield (key,), value
            return
        if node.get("type") != "AssignmentExpression" or node.get("operator") != "=":
            return
        # `t.a = t.b = v` gives every target of the chain the last value.
        targets = [node.get("left")]
        right = node.get("right")
        for _ in range(16):
            inner = syntax.unwrap(right)
            if not isinstance(inner, dict) or inner.get("type") != "AssignmentExpression" or inner.get(
                "operator"
            ) != "=":
                break
            targets.append(inner.get("left"))
            right = inner.get("right")
        for target in targets:
            left = syntax.unwrap(target)
            if not isinstance(left, dict) or left.get("type") != "MemberExpression":
                continue
            key = evaluator._static_key(left)
            if key is None:
                continue
            owner = syntax.unwrap(left.get("object"))
            if key == "exports" and self._module_object(function, owner):
                path: ExportPath = ()
            elif self._exports_object(function, owner):
                path = (key,)
            else:
                continue
            self.registered_targets.add(id(left))
            yield path, right

    def _module_object(self, function: dict[str, Any], node: Any) -> bool:
        return self.evaluator._parameter_of(self.syntax.unwrap(node), function, 0)

    def _exports_object(self, function: dict[str, Any], node: Any) -> bool:
        node = self.syntax.unwrap(node)
        if self.evaluator._parameter_of(node, function, 1):
            return True
        # `module.exports.X = ...`
        if isinstance(node, dict) and node.get("type") == "MemberExpression":
            key = self.evaluator._static_key(node)
            return key == "exports" and self._module_object(function, node.get("object"))
        return False

    def _getter_value(self, node: Any) -> Any:
        node = self.syntax.unwrap(node)
        if not isinstance(node, dict) or node.get("type") not in _FUNCTION_TYPES or node.get("params"):
            return None
        body = node.get("body")
        if isinstance(body, dict) and body.get("type") == "BlockStatement":
            statements = body.get("body") or []
            if len(statements) != 1 or not isinstance(statements[0], dict) or statements[0].get(
                "type"
            ) != "ReturnStatement":
                return None
            self.getters.add(id(node))
            return statements[0].get("argument")
        self.getters.add(id(node))
        return body

    def _register(
        self, module_id: str, exports: dict[ExportPath, ModuleExport], path: ExportPath, value_node: Any,
    ) -> None:
        if not isinstance(value_node, dict):
            return
        if self.exports >= MAX_ASSET_EXPORTS:
            self.index.truncated = True
            return
        self.export_nodes.add(id(self.syntax.unwrap(value_node)))
        line, column = _position(value_node)
        forward = self.evaluator.module_reference(value_node)
        if forward is not None:
            exports[path] = ModuleExport({}, line, column, "high", forward)
            self.exports += 1
            return
        value, assumed = self.evaluator.read_static(value_node, (module_id, path))
        if value is None:
            exports.pop(path, None)
            return
        leaves = dict(_leaves(value))
        if not leaves:
            exports.pop(path, None)
            return
        exports[path] = ModuleExport(leaves, line, column, "medium" if assumed else "high")
        self.exports += 1

    # -- ES modules ---------------------------------------------------------------------

    def _esm_exports(self, module_id: str) -> dict[ExportPath, ModuleExport]:
        syntax = self.syntax
        exports: dict[ExportPath, ModuleExport] = {}
        for declaration in syntax.nodes_by_type.get("ExportNamedDeclaration", ()):
            syntax.spend()
            source = name(declaration.get("source"))
            for specifier in declaration.get("specifiers") or []:
                if not isinstance(specifier, dict):
                    continue
                local = specifier.get("local")
                exported = name(specifier.get("exported")) or name(local)
                if not exported:
                    continue
                if source:
                    target = self.evaluator.esm_module_id(source)
                    if target is not None and name(local):
                        line, column = _position(specifier)
                        exports[(exported,)] = ModuleExport({}, line, column, "high", (target, (name(local),)))
                        self.exports += 1
                    continue
                self._register(module_id, exports, (exported,), local)
            inner = declaration.get("declaration")
            if isinstance(inner, dict) and inner.get("type") == "VariableDeclaration":
                for declarator in inner.get("declarations") or []:
                    if not isinstance(declarator, dict):
                        continue
                    identifier = declarator.get("id")
                    if isinstance(identifier, dict) and identifier.get("type") == "Identifier":
                        self._register(module_id, exports, (name(identifier),), declarator.get("init"))
                        self._drop_reassigned(exports, identifier)
        for declaration in syntax.nodes_by_type.get("ExportDefaultDeclaration", ()):
            syntax.spend()
            self._register(module_id, exports, ("default",), declaration.get("declaration"))
        return exports

    def _drop_reassigned(self, exports: dict[ExportPath, ModuleExport], identifier: dict[str, Any]) -> None:
        """Take out what writes of an exported variable or of its members may replace."""
        owner = self.evaluator._owner(identifier)
        if owner is None:
            return
        exported = name(identifier)
        if (id(owner), exported) in self.evaluator.defined_bindings():
            self._drop_written(exports, (exported,))
        for path, _ in self.syntax.reference_write_sites.get(id(owner), {}).get(exported, ()):
            self.syntax.spend()
            self._drop_written(exports, path)

    # -- assumptions --------------------------------------------------------------------

    def _downgrade_escaped(self, modules: dict[str, list[dict[ExportPath, ModuleExport]]]) -> None:
        """An exported object that also escapes through another use may be changed elsewhere."""
        bindings = self.evaluator.bindings_read
        if not bindings:
            return
        names = {identifier for _, identifier in bindings}
        escaped: set[tuple[str, ExportPath]] = set()
        syntax = self.syntax
        for node in syntax.nodes_by_type.get("Identifier", ()):
            syntax.spend()
            identifier = name(node)
            if identifier not in names:
                continue
            owner = self.evaluator._owner(node)
            readers = bindings.get((id(owner), identifier)) if owner is not None else None
            if not readers or not self._escapes(node):
                continue
            escaped.update(readers)
        if not escaped:
            return
        for module_id, path in sorted(escaped):
            for exports in modules.get(module_id, ()):
                export = exports.get(path)
                if export is not None and export.forward is None:
                    exports[path] = ModuleExport(export.leaves, export.line, export.column, "medium")

    def _escapes(self, node: dict[str, Any]) -> bool:
        syntax = self.syntax
        parent = syntax.parents.get(id(node))
        if not isinstance(parent, dict):
            return False
        kind = parent.get("type")
        if id(node) in self.export_nodes:
            return False
        if kind == "VariableDeclarator" and parent.get("id") is node:
            return False
        if kind == "MemberExpression":
            # A member read (`r.API`) or a key (`x[r]`, `x.r`): the object does not escape.
            return False
        if kind == "Property":
            return parent.get("value") is node and bool(parent.get("shorthand"))
        if kind in {"ExportSpecifier", "ImportSpecifier", "ImportDefaultSpecifier", "ImportNamespaceSpecifier"}:
            return False
        if kind == "ReturnStatement":
            function = parent
            for _ in range(8):
                function = syntax.parents.get(id(function)) or {}
                if function.get("type") in _FUNCTION_TYPES:
                    return id(function) not in self.getters
            return True
        if kind in _FUNCTION_TYPES and parent.get("body") is node:
            return id(parent) not in self.getters
        if kind in _ALL_FUNCTION_TYPES or kind in {"ClassDeclaration", "ClassExpression", "LabeledStatement",
                                                  "BreakStatement", "ContinueStatement"}:
            return False
        return True


def same_exports(left: Mapping[ExportPath, ModuleExport], right: Mapping[ExportPath, ModuleExport]) -> bool:
    """Whether two copies of a module export the same values (positions aside)."""
    return left.keys() == right.keys() and all(left[path].same_value(right[path]) for path in left)


# ------------------------------------------------------------------- request text resolution


@dataclass(frozen=True)
class _Literal:
    text: str


@dataclass(frozen=True)
class _Ref:
    module_id: str
    path: ExportPath
    expr: str


@dataclass(frozen=True)
class _Opaque:
    pass


_Part: TypeAlias = _Literal | _Ref | _Opaque


@dataclass(frozen=True)
class AppliedReference:
    """One reference whose export value now stands in a finding's request text."""

    expr: str
    module_id: str
    path: ExportPath
    placeholder: str
    value: str
    asset_url: str
    line: int
    column: int
    confidence: str
    target: str  # "url" | "header"
    header: str | None = None
    basis: str = MODULE_EXPORT_BASIS
    # The export's value, when the resolver knows it (`value` is its text).
    scalar: Scalar | None = None

    def to_json(self) -> dict[str, Any]:
        record: dict[str, Any] = {
            "basis": self.basis,
            "expr": self.expr,
            "module_id": self.module_id,
            "path": list(self.path),
            "target": self.target,
            "location": {"asset_url": self.asset_url, "line": self.line, "column": self.column},
            "confidence": self.confidence,
        }
        if self.header is not None:
            record["header"] = self.header
        return record


class _PartReader:
    """Request text expressions as literal text, export references and opaque slots."""

    def __init__(self, evaluator: _Evaluator, source: str) -> None:
        self.evaluator = evaluator
        self.source = source

    def expr(self, node: dict[str, Any]) -> str:
        bounds = span(node)
        if bounds is None or bounds[1] - bounds[0] > _MAX_EXPR_TEXT or bounds[0] < 0:
            return ""
        return self.source[bounds[0]:bounds[1]]

    def parts(self, node: Any, depth: int = 0, active: frozenset[int] = frozenset()) -> list[_Part]:
        evaluator = self.evaluator
        syntax = evaluator.syntax
        syntax.spend()
        node = syntax.unwrap(node)
        if not isinstance(node, dict) or depth > _MAX_EXPRESSION_DEPTH:
            return [_Opaque()]
        kind = node.get("type")
        if kind == "Literal":
            scalar = _scalar(node.get("value"))
            return [_Literal(value_text(scalar))] if scalar is not None and "regex" not in node else [_Opaque()]
        if kind == "TemplateLiteral":
            quasis = node.get("quasis") or []
            expressions = node.get("expressions") or []
            if len(quasis) != len(expressions) + 1:
                return [_Opaque()]
            parts: list[_Part] = []
            for index, quasi in enumerate(quasis):
                cooked = (quasi.get("value") or {}).get("cooked") if isinstance(quasi, dict) else None
                parts.append(_Literal(cooked) if isinstance(cooked, str) else _Opaque())
                if index < len(expressions):
                    parts.extend(self.parts(expressions[index], depth + 1, active))
            return parts
        if kind == "BinaryExpression" and node.get("operator") == "+":
            return [*self.parts(node.get("left"), depth + 1, active),
                    *self.parts(node.get("right"), depth + 1, active)]
        if kind == "CallExpression":
            callee = syntax.unwrap(node.get("callee"))
            receiver, member, _ = syntax.member(callee)
            if member == "concat" and not node.get("optional") and isinstance(callee, dict) and not callee.get(
                "computed"
            ):
                parts = self.parts(receiver, depth + 1, active)
                for argument in node.get("arguments") or []:
                    parts.extend(self.parts(argument, depth + 1, active))
                return parts
        reference = evaluator.module_reference(node)
        if reference is not None:
            return [_Ref(reference[0], reference[1], self.expr(node))]
        if kind == "Identifier":
            definition = evaluator.definition(node)
            if definition is not None and id(definition) not in active:
                inner = self.parts(definition, depth + 1, active | {id(definition)})
                if any(isinstance(part, _Ref) for part in inner):
                    return inner
        return [_Opaque()]


def _normalized(parts: list[_Part]) -> list[_Part] | None:
    """Adjacent literals joined; adjacent slots folded into one opaque slot."""
    merged: list[_Part] = []
    for part in parts:
        if isinstance(part, _Literal):
            if not part.text:
                continue
            if merged and isinstance(merged[-1], _Literal):
                merged[-1] = _Literal(merged[-1].text + part.text)
            else:
                merged.append(part)
            continue
        if merged and not isinstance(merged[-1], _Literal):
            merged[-1] = _Opaque()
            continue
        merged.append(part)
    if len(merged) > _MAX_PARTS or sum(isinstance(part, _Opaque) for part in merged) > _MAX_OPEN_PARTS:
        return None
    return merged


def _align(value: str, parts: list[_Part]) -> list[tuple[_Ref, int, int]] | None:
    """Where each reference's placeholder stands in ``value``; None when the shapes differ."""
    if len(value) > MAX_ALIGNED_VALUE:
        return None
    normalized = _normalized(parts)
    if normalized is None or not any(isinstance(part, _Ref) for part in normalized):
        return None
    pattern = "".join(
        re.escape(part.text) if isinstance(part, _Literal)
        else _PLACEHOLDER_GROUP if isinstance(part, _Ref) else _OPEN_GROUP
        for part in normalized
    )
    match = re.fullmatch(pattern, value, re.DOTALL)
    if match is None:
        return None
    slots = [part for part in normalized if not isinstance(part, _Literal)]
    return [
        (slot, match.start(group), match.end(group))
        for group, slot in enumerate(slots, start=1)
        if isinstance(slot, _Ref)
    ]


@dataclass
class _Rewritten:
    value: str
    segments: tuple[Segment, ...]
    applied: list[AppliedReference]


def _rewrite_text(
    value: str,
    slots: list[tuple[_Ref, int, int]],
    resolve: Callable[[_Ref], ExportResolution | None],
    pending: Callable[[_Ref], bool],
    *,
    asset_url: str,
    target: str,
    header: str | None = None,
) -> _Rewritten:
    pieces: list[Segment] = []
    applied: list[AppliedReference] = []
    position = 0
    for slot, start, end in slots:
        if start > position:
            pieces.append(value[position:start])
        placeholder = value[start:end]
        resolution = resolve(slot)
        if resolution is not None:
            text = value_text(resolution.value)
            pieces.append(text)
            applied.append(AppliedReference(
                slot.expr, slot.module_id, slot.path, placeholder, text, asset_url,
                resolution.line, resolution.column, resolution.confidence, target, header,
                scalar=resolution.value,
            ))
        elif pending(slot):
            pieces.append(Reference(slot.module_id, slot.path, placeholder, slot.expr))
        else:
            pieces.append(placeholder)
        position = end
    if position < len(value):
        pieces.append(value[position:])
    segments: list[Segment] = []
    for piece in pieces:
        if isinstance(piece, str) and segments and isinstance(segments[-1], str):
            segments[-1] = segments[-1] + piece
        elif not isinstance(piece, str) or piece:
            segments.append(piece)
    text = "".join(piece.placeholder if isinstance(piece, Reference) else piece for piece in segments)
    return _Rewritten(text, tuple(segments), applied)


class _Anchors:
    """The syntax-index node a request call's expression stands for.

    The endpoint detector may describe a call with copies of its argument trees (an
    occurrence derived from the call's provenance). Scopes, bindings and import sources are
    keyed by the identity of the indexed tree, so a copy is matched to the indexed node of
    the same source span and node type.
    """

    def __init__(self, syntax: SourceSyntax) -> None:
        self.syntax = syntax
        self._by_span: dict[tuple[int, int, str], dict[str, Any]] | None = None

    def node(self, node: Any) -> dict[str, Any] | None:
        if not isinstance(node, dict):
            return None
        syntax = self.syntax
        if node is syntax.root or id(node) in syntax.parents:
            return node
        bounds = span(node)
        kind = node.get("type")
        if bounds is None or not isinstance(kind, str):
            return None
        if self._by_span is None:
            table: dict[tuple[int, int, str], dict[str, Any]] = {}
            for item in syntax.nodes:
                item_bounds = span(item)
                item_kind = item.get("type")
                if item_bounds is not None and isinstance(item_kind, str):
                    table.setdefault((item_bounds[0], item_bounds[1], item_kind), item)
            self._by_span = table
        return self._by_span.get((bounds[0], bounds[1], kind))


def _url_node(call: FunctionCall, bounds: tuple[int, int]) -> dict[str, Any] | None:
    stack: list[tuple[Any, int]] = [(argument, 0) for argument in call.arguments]
    while stack:
        node, depth = stack.pop()
        if isinstance(node, list):
            stack.extend((item, depth) for item in node)
            continue
        if not isinstance(node, dict) or depth > 6:
            continue
        if span(node) == bounds:
            return node
        stack.extend(
            (value, depth + 1)
            for key, value in node.items()
            if key not in {"loc", "range", "raw"} and isinstance(value, (dict, list))
        )
    return None


def _header_nodes(anchors: _Anchors, call: FunctionCall) -> dict[str, dict[str, Any]]:
    """Header value expressions of a call's literal `headers: {...}` option (lower-case names)."""
    syntax = anchors.syntax
    found: dict[str, dict[str, Any]] = {}
    arguments = [anchored for argument in call.arguments if (anchored := anchors.node(argument)) is not None]
    candidates: list[Any] = list(arguments)
    for argument in arguments:
        node = syntax.unwrap(argument)
        if isinstance(node, dict) and node.get("type") == "NewExpression":
            candidates.extend(node.get("arguments") or [])
    for candidate in candidates:
        node = syntax.unwrap(candidate)
        if not isinstance(node, dict) or node.get("type") != "ObjectExpression":
            continue
        for prop in node.get("properties") or []:
            if (
                not isinstance(prop, dict) or prop.get("type") != "Property" or prop.get("computed")
                or name(prop.get("key")).lower() != "headers"
            ):
                continue
            headers = syntax.unwrap(prop.get("value"))
            if not isinstance(headers, dict) or headers.get("type") != "ObjectExpression":
                continue
            for header in headers.get("properties") or []:
                if isinstance(header, dict) and header.get("type") == "Property" and not header.get("computed"):
                    header_name = name(header.get("key"))
                    value = header.get("value")
                    if header_name and isinstance(value, dict):
                        found.setdefault(header_name.lower(), value)
    return found


def resolve_endpoint_results(
    results: Sequence[RuleResult],
    calls: Mapping[int, FunctionCall],
    url_range: Callable[[FunctionCall], tuple[int, int] | None],
    ir: IntermediateRepresentation,
    context: AnalysisContext,
) -> dict[int, tuple[tuple[str, ExportPath], ...]]:
    """Rewrite HTTP results whose request text reads a module export (F02-5, same file).

    Runs before the endpoint detector groups its results: a resolved value takes part in that
    deduplication. A reference to a module this file does not define (or defines twice) is kept
    for the linker; the returned signature (id(result) -> its pending references) keeps results
    that wait for different exports apart.
    """
    candidates = [
        result for result in results
        if id(result) in calls and (_PLACEHOLDER.search(result.extracted_value) or _header_placeholders(result))
    ]
    if not candidates:
        return {}
    index = module_export_index(ir, context)
    if index is None:
        return {}
    facts = context_facts(context)
    syntax = syntax_index(ir, context)
    if syntax is None:
        return {}
    session = syntax.session()
    evaluator = _Evaluator(session, context)
    reader = _PartReader(evaluator, context.source_content)
    anchors = _Anchors(session)
    signatures: dict[int, tuple[tuple[str, ExportPath], ...]] = {}
    for result in candidates:
        try:
            signature = _resolve_result(
                result, calls[id(result)], url_range, reader, anchors, index, facts, context,
            )
        except SyntaxBudgetExceeded as error:
            record_syntax_incomplete(context, str(error))
            break
        except (AnalysisDeadlineReached, RecursionError):
            break
        if signature:
            signatures[id(result)] = signature
    return signatures


def _header_placeholders(result: RuleResult) -> bool:
    contract = result.metadata.get("request_contract")
    headers = contract.get("headers") if isinstance(contract, dict) else None
    return isinstance(headers, dict) and any(
        isinstance(value, str) and _PLACEHOLDER.search(value) for value in headers.values()
    )


def _resolve_result(
    result: RuleResult,
    call: FunctionCall,
    url_range: Callable[[FunctionCall], tuple[int, int] | None],
    reader: _PartReader,
    anchors: _Anchors,
    index: ModuleExportIndex,
    facts: ModuleExportFacts,
    context: AnalysisContext,
) -> tuple[tuple[str, ExportPath], ...]:
    def resolve(slot: _Ref) -> ExportResolution | None:
        return resolve_export(index.modules.get, slot.module_id, slot.path, excluded=index.conflicts)

    def pending(slot: _Ref) -> bool:
        # A module of this file answers a reference finally, unless the file defines it twice.
        return slot.module_id not in index.modules or slot.module_id in index.conflicts

    asset_url = context.file_url
    original = result.extracted_value
    url_rewrite: _Rewritten | None = None
    bounds = url_range(call)
    url_node = anchors.node(_url_node(call, bounds)) if bounds is not None else None
    if url_node is not None and _PLACEHOLDER.search(original):
        slots = _align(original, reader.parts(url_node))
        if slots:
            url_rewrite = _rewrite_text(original, slots, resolve, pending, asset_url=asset_url, target="url")
    contract = result.metadata.get("request_contract")
    contract = dict(contract) if isinstance(contract, dict) else None
    contract_url = bool(contract is not None and contract.get("url") == original)
    header_rewrites: list[tuple[str, str, _Rewritten]] = []
    headers = contract.get("headers") if contract is not None else None
    if isinstance(headers, dict):
        header_nodes = _header_nodes(anchors, call)
        for header_name, header_value in headers.items():
            if not isinstance(header_name, str) or not isinstance(header_value, str):
                continue
            node = header_nodes.get(header_name.lower())
            if node is None or not _PLACEHOLDER.search(header_value):
                continue
            slots = _align(header_value, reader.parts(node))
            if slots:
                header_rewrites.append((header_name, header_value, _rewrite_text(
                    header_value, slots, resolve, pending, asset_url=asset_url, target="header",
                    header=header_name,
                )))
    applied = [
        *(url_rewrite.applied if url_rewrite is not None else ()),
        *(reference for _, _, rewrite in header_rewrites for reference in rewrite.applied),
    ]
    new_value = url_rewrite.value if url_rewrite is not None else original
    if applied:
        header_values = {header_name: rewrite.value for header_name, _, rewrite in header_rewrites}
        apply_resolution(result, original, new_value, header_values, applied, contract)
    url_segments: tuple[Segment, ...] = url_rewrite.segments if url_rewrite is not None else (new_value,)
    pending_headers = tuple(
        HeaderRewrite(header_name, rewrite.value, rewrite.segments)
        for header_name, _, rewrite in header_rewrites
        if any(isinstance(segment, Reference) for segment in rewrite.segments)
    )
    rewrite = PendingRewrite(
        value=new_value,
        url=url_segments,
        contract_url=contract_url,
        headers=pending_headers,
        severity=result.severity.value,
    )
    references = list(rewrite.references())
    if not references:
        return ()
    if facts.references + len(references) > MAX_ASSET_REFERENCES:
        facts.truncated = True
        return ()
    facts.references += len(references)
    facts.pending[id(result)] = (result, rewrite)
    return tuple((reference.module_id, reference.path) for reference in references)


def apply_resolution(
    result: RuleResult | Finding,
    original: str,
    new_value: str,
    header_values: Mapping[str, str],
    applied: Sequence[AppliedReference],
    contract: dict[str, Any] | None = None,
) -> None:
    """Write resolved request text into a result or finding (value, contract, reconstruction).

    ``contract`` is a private copy of the request contract to change (None: none to change).
    """
    metadata = dict(result.metadata)
    if new_value != original:
        result.extracted_value = new_value
        if original and original in result.title:
            result.title = result.title.replace(original, new_value)
        if original and original in result.description:
            result.description = result.description.replace(original, new_value)
    if contract is not None:
        if new_value != original and contract.get("url") == original:
            contract["url"] = new_value
        headers = contract.get("headers")
        if isinstance(headers, dict) and header_values:
            contract["headers"] = {
                header: header_values.get(header, value) for header, value in headers.items()
            }
        notes = contract.get("notes")
        if isinstance(notes, list) and not _PLACEHOLDER.search(new_value):
            kept = [
                note for note in notes
                if not (isinstance(note, str) and note.startswith(DYNAMIC_URL_NOTE_PREFIX))
            ]
            if len(kept) != len(notes):
                contract["notes"] = kept
        metadata["request_contract"] = contract
    confidence = "high"
    for reference in applied:
        confidence = weaker_confidence(confidence, reference.confidence)
    previous = metadata.get(RESOLUTION_METADATA_KEY)
    references = [
        *(previous.get("references") or [] if isinstance(previous, dict) else []),
        *(reference.to_json() for reference in applied),
    ]
    if isinstance(previous, dict) and isinstance(previous.get("confidence"), str):
        confidence = weaker_confidence(confidence, previous["confidence"])
    metadata[RESOLUTION_METADATA_KEY] = {
        "basis": MODULE_EXPORT_BASIS,
        "confidence": confidence,
        "references": references,
    }
    reconstruction = metadata.get("request_reconstruction")
    if isinstance(reconstruction, dict):
        metadata["request_reconstruction"] = update_request_reconstruction(
            reconstruction, applied, target_ids=list(getattr(result, "target_ids", None) or []),
        )
    result.metadata = metadata
    if confidence != "high" and result.confidence == Confidence.HIGH:
        result.confidence = Confidence.MEDIUM


def bind_endpoint_finding(context: AnalysisContext, result: RuleResult, finding: Finding) -> None:
    """Attach the pending rewrite of ``result`` to the finding converted from it."""
    facts = context.module_export_facts
    if facts is None:
        return
    entry = facts.pending.pop(id(result), None)
    if entry is None or entry[0] is not result:
        return
    rewrite = entry[1]
    if finding.extracted_value != rewrite.value:
        # The published text differs (a redaction): its placeholders cannot be located.
        return
    contract = finding.metadata.get("request_contract")
    contract = contract if isinstance(contract, dict) else {}
    headers = contract.get("headers")
    headers = headers if isinstance(headers, dict) else {}
    kept_headers = tuple(header for header in rewrite.headers if headers.get(header.name) == header.value)
    facts.bound[finding.id] = PendingRewrite(
        value=rewrite.value,
        url=rewrite.url,
        contract_url=rewrite.contract_url and contract.get("url") == rewrite.value,
        headers=kept_headers,
        severity=rewrite.severity,
    )


# ----------------------------------------------------------------------- request reconstruction

# README §4.3: rank of each absolute-URL basis (lower first).
BASIS_RANKS = {
    "literal": 1, "static_binding": 2, "module_export": 3, "member_path": 4, "client_config": 5,
    "page_location": 6, "page_relative": 7, "worker_relative": 8, "user_base_url": 9,
    "base_candidate": 10,
}
MAX_ABSOLUTE_URLS = 16


def _absolute_key(item: Mapping[str, Any]) -> tuple[int, str, str]:
    basis = item.get("basis")
    page_url = item.get("page_url")
    url = item.get("url")
    return (
        BASIS_RANKS.get(basis, len(BASIS_RANKS) + 1) if isinstance(basis, str) else len(BASIS_RANKS) + 1,
        page_url if isinstance(page_url, str) else "",
        url if isinstance(url, str) else "",
    )


def update_request_reconstruction(
    reconstruction: Mapping[str, Any],
    applied: Sequence[AppliedReference],
    *,
    target_ids: Sequence[str] = (),
) -> dict[str, Any]:
    """``request_reconstruction`` with the resolved references written in (README §4.2, C1).

    A URL placeholder part whose expression a reference resolves becomes literal text; a URL
    whose parts are then all literal is ``resolved`` and, when absolute, gains an ``absolute[]``
    item of basis ``module_export`` (ordered by README §4.3, at most 16, ``absolute_total`` kept).
    Resolved placeholders leave ``placeholders[]``; a header whose value came from the export gets
    the value and source ``module_export``, unless its ``omitted_if`` lists the export's value
    (an axios header whose whole value is an export of ``false``): that header is left out and
    ``axios_1x_header_semantics`` joins ``analysis_assumptions``.
    """
    updated = dict(reconstruction)
    url_refs = {reference.expr: reference for reference in applied if reference.target == "url" and reference.expr}
    resolved_tokens: set[str] = set()
    url = updated.get("url")
    if isinstance(url, dict) and url_refs:
        url = dict(url)
        parts = url.get("parts")
        if isinstance(parts, list):
            new_parts: list[Any] = []
            template = url.get("template")
            used: list[AppliedReference] = []
            for part in parts:
                if isinstance(part, dict) and part.get("kind") == "placeholder":
                    token, expr = part.get("token"), part.get("expr")
                    reference = url_refs.get(expr) if isinstance(expr, str) else None
                    if reference is None and isinstance(token, str):
                        reference = url_refs.get(token)
                    if reference is not None:
                        if isinstance(token, str):
                            resolved_tokens.add(token)
                            if isinstance(template, str):
                                template = template.replace("{{" + token + "}}", reference.value)
                        used.append(reference)
                        part = {"kind": "literal", "text": reference.value}
                if (
                    isinstance(part, dict) and part.get("kind") == "literal" and new_parts
                    and isinstance(new_parts[-1], dict) and new_parts[-1].get("kind") == "literal"
                    and isinstance(new_parts[-1].get("text"), str) and isinstance(part.get("text"), str)
                ):
                    new_parts[-1] = {"kind": "literal", "text": new_parts[-1]["text"] + part["text"]}
                else:
                    new_parts.append(part)
            if used:
                url["parts"] = new_parts
                if isinstance(template, str):
                    url["template"] = template
                literal = all(isinstance(part, dict) and part.get("kind") == "literal" for part in new_parts)
                if literal:
                    url["resolution"] = "resolved"
                    text = "".join(str(part.get("text") or "") for part in new_parts)
                    if urlsplit(text).scheme.lower() in {"http", "https"} and urlsplit(text).netloc:
                        _add_absolute(url, text, used, target_ids)
        updated["url"] = url
    header_refs = {
        (reference.header or "").lower(): reference for reference in applied if reference.target == "header"
    }
    headers = updated.get("headers")
    if isinstance(headers, list) and header_refs:
        new_headers = []
        left_out = False
        for item in headers:
            if isinstance(item, dict) and isinstance(item.get("name"), str):
                reference = header_refs.get(item["name"].lower())
                if reference is not None:
                    omitted_if = item.get("omitted_if")
                    expr = item.get("expr")
                    if isinstance(expr, str):
                        resolved_tokens.add(expr)
                    # Exports are strings, numbers and booleans: of the omitted values only false.
                    if isinstance(omitted_if, list) and reference.scalar is False and "false" in omitted_if:
                        left_out = True
                        continue
                    item = {**item, "value": reference.value, "source": MODULE_EXPORT_BASIS}
                    item.pop("omitted_if", None)
            new_headers.append(item)
        updated["headers"] = new_headers
        if left_out:
            known = updated.get("analysis_assumptions")
            assumed = [item for item in known if isinstance(item, str)] if isinstance(known, list) else []
            updated["analysis_assumptions"] = sorted({*assumed, AXIOS_HEADER_ASSUMPTION})
    resolved_exprs = {reference.expr for reference in applied if reference.expr}
    placeholders = updated.get("placeholders")
    if isinstance(placeholders, list) and (resolved_tokens or resolved_exprs):
        updated["placeholders"] = [
            item for item in placeholders
            if not (
                isinstance(item, dict)
                and (item.get("token") in resolved_tokens or item.get("expr") in resolved_exprs)
            )
        ]
    return updated


def _add_absolute(
    url: dict[str, Any], text: str, used: Sequence[AppliedReference], target_ids: Sequence[str],
) -> None:
    confidence = "high"
    for reference in used:
        confidence = weaker_confidence(confidence, reference.confidence)
    first = used[0]
    item = {
        "url": text,
        "basis": first.basis,
        "basis_location": {"asset_url": first.asset_url, "line": first.line, "column": first.column},
        "target_ids": sorted(set(target_ids)),
        "confidence": confidence,
    }
    existing = [entry for entry in url.get("absolute") or [] if isinstance(entry, dict)]
    replaced = [entry for entry in existing if entry.get("url") == text and entry.get("basis") == item["basis"]]
    kept = [entry for entry in existing if entry not in replaced]
    total = url.get("absolute_total")
    total = total if type(total) is int and total >= len(existing) else len(existing)
    ordered = sorted([*kept, item], key=_absolute_key)
    url["absolute"] = ordered[:MAX_ABSOLUTE_URLS]
    url["absolute_total"] = total + (0 if replaced else 1)


# ------------------------------------------------------------------------------------ summary


def module_export_summary(
    ir: IntermediateRepresentation,
    context: AnalysisContext,
    *,
    initiators: Iterable[str] = (),
) -> dict[str, Any] | None:
    """The file's exports and its unresolved references as plain JSON data, else None.

    It crosses process boundaries and is kept in checkpoints. ``initiators`` are the URLs that
    loaded the file (a runtime script that loads its chunks).
    """
    facts = context_facts(context)
    index = module_export_index(ir, context)
    rewrites = sorted(facts.bound.items())
    if not index and not rewrites:
        return None
    summary: dict[str, Any] = {
        "version": SUMMARY_VERSION,
        "file_url": context.file_url,
        "file_hash": context.file_hash,
    }
    if index is not None and index.chunk_globals:
        summary["chunk_globals"] = list(index.chunk_globals)
    initiator_urls = sorted({
        url for url in initiators
        if isinstance(url, str) and url != context.file_url and urlsplit(url).scheme.lower() in {"http", "https"}
    })
    if initiator_urls:
        summary["initiators"] = initiator_urls
    if index is not None and index.esm_module_id:
        summary["esm_module_id"] = index.esm_module_id
    if index is not None and index.modules:
        summary["modules"] = [
            {"id": module_id, "exports": [_export_json(path, export) for path, export in sorted(exports.items())]}
            for module_id, exports in sorted(index.modules.items())
        ]
    if index is not None and index.conflicts:
        summary["conflicts"] = sorted(index.conflicts)
    if rewrites:
        unresolved: dict[tuple[str, str, tuple[str, ...], str, str], set[str]] = {}
        for finding_id, rewrite in rewrites:
            for reference in rewrite.references():
                key = (reference.kind, reference.module_id, reference.path, reference.placeholder, reference.expr)
                unresolved.setdefault(key, set()).add(finding_id)
        summary["unresolved"] = [
            {**Reference(module_id, path, placeholder, expr, kind).to_json(), "finding_ids": sorted(ids)}
            for (kind, module_id, path, placeholder, expr), ids in sorted(unresolved.items())
        ]
        summary["rewrites"] = [_rewrite_json(finding_id, rewrite) for finding_id, rewrite in rewrites]
    if (index is not None and index.truncated) or facts.truncated:
        summary["truncated"] = True
    return summary


def _export_json(path: ExportPath, export: ModuleExport) -> dict[str, Any]:
    record: dict[str, Any] = {
        "path": list(path),
        "line": export.line,
        "column": export.column,
        "confidence": export.confidence,
    }
    if export.forward is not None:
        record["forward"] = {"module_id": export.forward[0], "path": list(export.forward[1])}
    else:
        record["leaves"] = [
            [list(subpath), leaf.value, leaf.line, leaf.column]
            for subpath, leaf in sorted(export.leaves.items())
        ]
    return record


def segments_json(segments: Iterable[Segment]) -> list[Any]:
    return [segment.to_json() if isinstance(segment, Reference) else segment for segment in segments]


def _rewrite_json(finding_id: str, rewrite: PendingRewrite) -> dict[str, Any]:
    record: dict[str, Any] = {
        "finding_id": finding_id,
        "value": rewrite.value,
        "url": segments_json(rewrite.url),
        "contract_url": rewrite.contract_url,
        "severity": rewrite.severity,
    }
    if rewrite.headers:
        record["headers"] = [
            {"name": header.name, "value": header.value, "segments": segments_json(header.segments)}
            for header in rewrite.headers
        ]
    return record
