"""Bounded, source-authenticated syntax facts, explicitly without execution authority.

Literal and declaration relationships are useful even when an interpreter abstains.
The optional string-table projection is conditional on the declared table, decoder,
and native operations retaining their source-shaped meanings. It never supplies a
native-call witness, a replay contract, or secret-suppression authority.
"""

from __future__ import annotations

import hashlib
import math
import re
from collections.abc import Collection, Iterator
from contextlib import contextmanager
from copy import copy
from dataclasses import dataclass, field, replace
from operator import itemgetter
from typing import Any, Literal

from bundleInspector.core.analysis_deadline import deadline_checkpoint
from bundleInspector.parser.block_functions import block_function_vars, is_strict_body
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.parser.js_string_codec import AST_SOURCE_SHA256_METADATA_KEY
from bundleInspector.rules.base import AnalysisContext
from bundleInspector.rules.detectors.public_config import (
    public_static_analysis,
    source_bound_ir_view,
)
from bundleInspector.rules.string_ops import (
    UNDEFINED,
    Hole,
    JsRegExp,
    Operand,
    StringParts,
    apply_method,
    has_location_token,
    js_number_to_string,
    known_text,
    normalize_location_text,
    page_location_read,
    parts_from_text,
    split_join,
    string_method_call,
)
from bundleInspector.storage.models import IntermediateRepresentation

# One syntax index is built per analyzed input and shared by every consumer. Building it
# and querying it are budgeted separately, and every consumer queries it through a
# session of its own (`SourceSyntax.session`). Neither the build nor another consumer's
# queries spend a consumer's allowance, so no result depends on which consumer ran first.
# Every allowance is linear in the number of indexed nodes:
#
#   index    at most MAX_NODES nodes; build work at most BUILD_WORK_FLOOR plus
#            BUILD_WORK_PER_NODE for every admitted node
#   session  max(MAX_WORK, QUERY_WORK_PER_NODE per indexed node) of query work
#   request  max(REQUEST_WORK_FLOOR, REQUEST_WORK_PER_NODE per indexed node) for each phase
#            of the request-site inventory, the never-erase lane for production bundles
MAX_NODES = 2_000_000
MAX_WORK = 400_000
MAX_VALUE = 8_192
MAX_SOURCE_BYTES = 8 * 1024 * 1024
BUILD_WORK_FLOOR = 100_000
BUILD_WORK_PER_NODE = 8
QUERY_WORK_PER_NODE = 8
REQUEST_WORK_PER_NODE = 48
REQUEST_WORK_FLOOR = 1_000_000
_SHAPE_DEPTH = 24
_SHAPE_CHAIN_OPERANDS = 4_096
# A function or method whose name says that it builds a URL (`createRelativeUrl`, `getURL`,
# `toHref`, `endpointFor`, `url_for`): `url`, `uri`, `href` or `endpoint` as a whole word of
# a camel-case or snake-case identifier, or at its start. `security`, `during` and `curl`
# only contain the letters. Fixed alternatives with fixed-width lookarounds, matched
# against one identifier of bounded length: linear.
_URL_BUILDER_NAME = re.compile(
    r"^(?:url|uri|href|endpoint)"
    r"|(?:(?<![A-Za-z])(?:url|uri|href|endpoint)|Url|Uri|Href|Endpoint|(?<![A-Z])(?:URL|URI|HREF|ENDPOINT))"
    r"(?![a-z])"
)
# The most arguments of a URL-builder call that are inspected; a longer call gives nothing.
_URL_BUILDER_ARGUMENTS = 8
# Assumptions that only the unverified candidate lane may rely on.
LIBERAL_ONLY_ASSUMPTIONS = frozenset({"target_from_url_builder_argument"})
_FUNCTIONS = {"FunctionDeclaration", "FunctionExpression", "ArrowFunctionExpression"}
# Unshadowed identifiers that denote the global object (`global` is the bundler and Node spelling).
_GLOBAL_OBJECT_NAMES = frozenset({"window", "self", "globalThis", "global"})
# Unshadowed identifiers that denote the global object of this or of a related browsing
# context: a write through one of them may, but need not, replace a global of this file.
_POSSIBLE_GLOBAL_OBJECT_NAMES = frozenset({"top", "parent", "frames"})
# The most expressions one request argument is expanded into (see `value_alternatives`).
MAX_VALUE_ALTERNATIVES = 8
# Work of one session for following definitions through statements (`reaching_definitions`):
# a floor plus a share per indexed node. Past it a read keeps the answer it had without this
# refinement (its unique declaration, or no projection); nothing is raised or dropped.
_FLOW_WORK_FLOOR = 50_000
# The work deadline's finish instant is read each time the syntax work of the index build or of a
# consumer session (request inventory, endpoint queries) crosses a multiple of 2**_DEADLINE_SHIFT
# units; without a deadline the read is a context-variable lookup.
_DEADLINE_SHIFT = 12
_FLOW_WORK_PER_NODE = 2
# AST nodes of one replacement value that are searched for a reference to what it replaces.
_REPLACEMENT_SCAN_NODES = 2_000
# Operands of one constant condition that are folded (see `_constant_truthiness`).
_CONSTANT_CONDITION_DEPTH = 32
# Class members whose code runs when the class is evaluated or instantiated, not where it
# is written.
_DEFERRED_CLASS_MEMBERS = frozenset({"PropertyDefinition", "ClassProperty", "StaticBlock"})
# Who a built-in method is looked up through (F02 §8.2) and what in-file code did to it.
BuiltinReceiverKind = Literal["primitive", "global_binding"]
BuiltinMethodState = Literal["intact", "possible", "replaced"]
PrototypeExposure = Literal["none", "read", "escaped"]
# A projection that computed a String built-in only possibly replaced in this file.
STRING_BUILTINS_ASSUMPTION = "string_builtins_preserved"
_GLOBAL_OBJECT_MEMBERS = frozenset({"window", "self", "globalThis", "top", "parent", "frames"})
# Members of the global object that are the global object itself (`window.window`, `self.globalThis`).
# `top`, `parent` and `frames` may be another browsing context's global object instead.
_SAME_GLOBAL_OBJECT_MEMBERS = frozenset({"window", "self", "globalThis"})
_TRANSPARENT_EXPRESSIONS = frozenset({
    "ParenthesizedExpression", "ChainExpression", "TSAsExpression", "TSNonNullExpression",
    "TSTypeAssertion", "TSSatisfiesExpression",
})


_ARRAY_MUTATORS = frozenset({
    "copyWithin", "fill", "pop", "push", "reverse", "shift", "sort", "splice", "unshift",
})
# `$.extend(target, …)`, `_.merge(target, …)`: each stores the members of the others in the first.
_MERGE_METHODS = frozenset({"assign", "assignIn", "defaults", "defaultsDeep", "extend", "merge", "mixin"})
_MAX_WRITTEN_LITERAL_DEPTH = 64


class SyntaxBudgetExceeded(Exception):
    pass


class _ShapeDepthExceeded(Exception):
    """A request-target expression nests deeper than its projection follows."""


class _DefinitionFlowUnknown(Exception):
    """A statement without source coordinates: the definitions that reach a read are unknown."""


# Stands for "not assigned yet" on the paths that reach a read before the declaration ran.
_UNSET_DEFINITION: dict[str, Any] = {"type": "UnsetDefinition"}


@dataclass(eq=False)
class _DefinitionFlow:
    """One read of a rewritten variable and every definition of that variable."""

    read: tuple[int, int]
    declarator: dict[str, Any]
    initial: dict[str, Any]
    # Assignment expression -> the value it stores.
    assigned: dict[int, dict[str, Any]]
    # Source span and value of every definition, the declaration included.
    located: list[tuple[tuple[int, int], dict[str, Any]]]

    def inside(self, location: tuple[int, int]) -> dict[int, dict[str, Any]]:
        return {
            id(value): value for (start, end), value in self.located
            if location[0] <= start and end <= location[1]
        }

    def holds_read(self, location: tuple[int, int]) -> bool:
        return location[0] <= self.read[0] and self.read[1] <= location[1]


def name(node: Any) -> str:
    if not isinstance(node, dict):
        return ""
    if node.get("type") == "Identifier":
        return str(node.get("name") or "")
    value = node.get("value")
    if node.get("type") == "Literal" and isinstance(value, str):
        return value
    return ""


def span(node: Any) -> tuple[int, int] | None:
    value = node.get("range") if isinstance(node, dict) else None
    if isinstance(value, (list, tuple)) and len(value) == 2 and all(type(v) is int for v in value):
        return value[0], value[1]
    return None


@dataclass(eq=False)
class SyntaxScope:
    parent: SyntaxScope | None
    function: bool = False
    bindings: dict[str, list[dict[str, Any] | None]] = field(default_factory=dict)

    def owner(self, identifier: str) -> SyntaxScope | None:
        scope: SyntaxScope | None = self
        for _ in range(256):
            if scope is None or identifier in scope.bindings:
                return scope
            scope = scope.parent
        raise SyntaxBudgetExceeded("syntax_scope_depth")


@dataclass(frozen=True)
class StringProjection:
    value: str
    origins: tuple[tuple[int, int], ...]
    conditional: bool = False
    shape_kind: Literal["literal", "template", "dynamic"] = "literal"
    # A static default that a runtime value can replace (``env.X ?? "https://..."``).
    fallback: bool = False
    # Text read from an object that code outside this file's visible writes can reach
    # (an escaping literal, an instance field). True only for a declaration projection.
    heap_state: bool = False
    # Text produced by a built-in string or URL operation (`.concat`, `.trim`, `new URL`).
    builtins: bool = False
    # Further named assumptions the text depends on (see `SourceSyntax.request_shape`).
    assumptions: frozenset[str] = frozenset()

    @classmethod
    def join(cls, parts: list[StringProjection]) -> StringProjection:
        """Carry the AST's distinction between a literal and an unresolved slot."""
        if sum(len(part.value) for part in parts) > MAX_VALUE:
            raise SyntaxBudgetExceeded("syntax_value_length")
        unresolved = any(part.shape_kind != "literal" for part in parts)
        has_text = any(part.shape_kind != "dynamic" and part.value for part in parts)
        conditional = any(part.conditional for part in parts)
        fallback = any(part.fallback for part in parts)
        heap_state = any(part.heap_state for part in parts)
        builtins = any(part.builtins for part in parts)
        assumptions = frozenset().union(*(part.assumptions for part in parts))
        origins = tuple(origin for part in parts for origin in part.origins)
        if unresolved and not has_text:
            return cls("${dynamic}", origins, conditional, "dynamic", fallback, heap_state, builtins, assumptions)
        return cls("".join(part.value for part in parts), origins, conditional,
                   "template" if unresolved else "literal", fallback, heap_state, builtins, assumptions)

    @classmethod
    def compose(cls, parts: list[StringProjection]) -> StringProjection:
        """Join request-target operands, folding adjacent unresolved operands into one slot."""
        folded: list[StringProjection] = []
        for part in parts:
            if part.shape_kind == "literal" and not part.value:
                # An empty literal between two operands contributes no separating text.
                if (
                    part.origins or part.conditional or part.fallback or part.heap_state
                    or part.builtins or part.assumptions
                ):
                    folded.append(part)
                continue
            if part.shape_kind == "dynamic" and folded and folded[-1].shape_kind == "dynamic":
                previous = folded[-1]
                folded[-1] = cls(
                    "${dynamic}", (*previous.origins, *part.origins),
                    previous.conditional or part.conditional, "dynamic",
                    previous.fallback or part.fallback,
                    previous.heap_state or part.heap_state,
                    previous.builtins or part.builtins,
                    previous.assumptions | part.assumptions,
                )
                continue
            folded.append(part)
        return cls.join(folded)


UNKNOWN_STRING = StringProjection("${dynamic}", (), shape_kind="dynamic")
# Arguments of `getPrototypeOf` that are never a string primitive.
_NON_PRIMITIVE_LITERALS = frozenset({
    "ObjectExpression", "ArrayExpression", "FunctionExpression", "ArrowFunctionExpression",
    "ClassExpression", "NewExpression", "ThisExpression",
})


def _projection_parts(shape: StringProjection) -> StringParts:
    """A projection in the shared `rules.string_ops` model.

    `${dynamic}` slots are holes; page-location values are `LocationPart` holes (F03 §5).
    """
    if shape.shape_kind == "dynamic":
        return (Hole(),)
    if shape.shape_kind == "literal":
        return (shape.value,) if shape.value else ()
    return parts_from_text(shape.value, "${dynamic}")


@dataclass(frozen=True)
class _Decoder:
    table_name: str
    entries: tuple[dict[str, Any], ...]
    base: int
    rotation: int


class SourceSyntax:
    def __init__(
        self, root: dict[str, Any], *, node_limit: int | None = None, work_limit: int | None = None,
    ):
        self.root = root
        # The caps are read when the index is built, as they always were.
        self.node_limit = MAX_NODES if node_limit is None else node_limit
        # The build allowance grows with every admitted node (see `_index`).
        self.work_limit = BUILD_WORK_FLOOR
        # Suffixes of file paths that the consumer of a session does not report as request
        # targets. A consumer sets them on its own session (see `_url_builder_argument`).
        self.asset_suffixes: tuple[str, ...] = ()
        self.import_sources: dict[tuple[int, str], tuple[str, str]] = {}
        self.pattern_sources: dict[tuple[int, str], dict[str, Any]] = {}
        # Static key that `const {key: name} = source` reads into the binding `name`.
        self.destructured_keys: dict[tuple[int, str], str] = {}
        self._object_writes: dict[int, set[str]] | None = None
        self._direct_object_writes: dict[int, set[str]] = {}
        # The write targets and defining calls behind `_object_writes`, by (literal, key).
        self._object_write_sites: dict[tuple[int, str], list[dict[str, Any]]] = {}
        self._filled_literals: frozenset[int] | None = None
        self._escaped_literals: set[int] | None = None
        self._methods_by_name: dict[str, list[dict[str, Any]]] | None = None
        # Arguments bound to the parameters of the function whose return is being projected.
        self._shape_arguments: dict[tuple[int, str], dict[str, Any]] = {}
        # Reads of the names of function declarations, by (owning scope, name).
        self._function_references: dict[tuple[int, str], list[dict[str, Any]]] | None = None
        # The block of a written variable's declaration and writes, and their (end, value) in order.
        self._straight_writes: dict[
            tuple[int, str], tuple[dict[str, Any], list[tuple[int, dict[str, Any]]]] | None
        ] = {}
        self._class_fields: dict[int, dict[str, list[dict[str, Any]]]] = {}
        self._global_effects: dict[str, Any] | None = None
        self._prototype_exposure: dict[str, PrototypeExposure] = {}
        self._dead_nodes: dict[int, bool] = {}
        self._block_exits: dict[int, tuple[dict[int, int], int | None]] = {}
        self._exiting_statements: dict[int, bool] = {}
        self._constant_conditions: dict[int, bool | None] = {}
        self._execution_units: dict[int, dict[str, Any] | None] = {}
        self._reaching_writes: dict[tuple[int, tuple[int, tuple[str, ...]]], bool] = {}
        self._flow_work = 0
        self._flow_limit = _FLOW_WORK_FLOOR
        # Top-level bindings that `Function` or indirect-eval program text may assign.
        self.dynamic_code_writes: set[tuple[int, str]] = set()
        # Names a top-level `var` or function declaration binds: in a script (no import or export)
        # each is a property of the global object (`global_object_binding`).
        self._top_level_var_names: set[str] = set()
        self.nodes: list[dict[str, Any]] = []
        self.nodes_by_type: dict[str, list[dict[str, Any]]] = {}
        self.scopes: dict[int, SyntaxScope] = {}
        self.parents: dict[int, dict[str, Any]] = {}
        self.writes: set[tuple[int, str]] = set()
        self._mutable_declarations: dict[tuple[int, str], dict[str, Any]] = {}
        self.reference_writes: set[tuple[int, tuple[str, ...]]] = set()
        # Writes of the script's top-level variables spelled through the global object: `window.x.y`.
        self.global_object_writes: set[tuple[str, ...]] = set()
        self.reference_write_sites: dict[int, dict[str, list[tuple[tuple[str, ...], Any]]]] = {}
        self.root_scope = SyntaxScope(None, function=True)
        # The scope of the `var` that a function declaration in a block of sloppy code also binds.
        self._block_function_scopes: dict[int, SyntaxScope] = {}
        self.work = 0
        self.decoders: dict[int, _Decoder] = {}
        self.dynamic_scope = False
        reference_targets = self._index()
        self._index_dynamic_code_writes()
        if not self.dynamic_scope:
            self._index_decoders()
        for target in reference_targets:
            reference = self._reference(target)
            if reference is not None:
                self.reference_writes.add(reference)
                owner, path = reference
                self.reference_write_sites.setdefault(owner, {}).setdefault(path[0] if path else "", []).append((path, target))
        self._index_global_object_writes()
        self.build_work = self.work
        # A directly constructed instance is its own first session.
        self._begin_session(work_limit)

    def session(self, work_limit: int | None = None) -> SourceSyntax:
        """Return one consumer's own view of this index.

        The view shares the index (nodes, scopes, parents, writes, decoders) and nothing
        else. It has its own query allowance and derives its own lazily built facts, so
        what one consumer spends or caches never changes what another one can resolve.
        """
        view = copy(self)
        view._begin_session(work_limit)
        return view

    def _begin_session(self, work_limit: int | None) -> None:
        self.work = 0
        self.work_limit = self.query_allowance() if work_limit is None else work_limit
        self.asset_suffixes = ()
        self._object_writes = None
        self._filled_literals = None
        self._escaped_literals = None
        self._methods_by_name = None
        self._shape_arguments = {}
        self._straight_writes = {}
        self._function_references = None
        self._class_fields = {}
        self._global_effects = None
        self._prototype_exposure = {}
        self._dead_nodes = {}
        self._block_exits = {}
        self._exiting_statements = {}
        self._constant_conditions = {}
        self._execution_units = {}
        self._reaching_writes = {}
        self._flow_work = 0
        self._flow_limit = max(_FLOW_WORK_FLOOR, len(self.nodes) * _FLOW_WORK_PER_NODE)

    def query_allowance(self) -> int:
        """Query work of one consumer session: the former fixed budget, linear above it."""
        return max(MAX_WORK, len(self.nodes) * QUERY_WORK_PER_NODE)

    def request_work_allowance(self) -> int:
        """Query work of one phase of the request-site inventory."""
        return max(REQUEST_WORK_FLOOR, len(self.nodes) * REQUEST_WORK_PER_NODE)

    def spend(self, count: int = 1) -> None:
        previous = self.work
        work = previous + count
        self.work = work
        if work > self.work_limit:
            raise SyntaxBudgetExceeded("syntax_relation_work")
        if work >> _DEADLINE_SHIFT != previous >> _DEADLINE_SHIFT:
            # Past the work deadline's finish instant the consumer is interrupted
            # (AnalysisDeadlineReached), so the other rules' findings are still returned.
            deadline_checkpoint()

    def _index_global_object_writes(self) -> None:
        """Index `window.x = v` and `window.x.y = v` as writes of the script's top-level `var x`.

        Left out: a write that keeps the variable's value (`window.x = x`, the wrapper in
        `window.load = debounce(load)`) and `delete`, which does not remove a declared variable.
        A computed name (`window[k] = v`) is evidence about every global (`callee_evidence`), not
        a write of this one.
        """
        written = self.reference_write_sites.get(0, {})
        if not written or self.is_module():
            return
        for identifier in sorted(written.keys() & self._top_level_var_names):
            definitions = self.root_scope.bindings.get(identifier) or ()
            if any(isinstance(item, dict) and item.get("type") == "FunctionDeclaration" for item in definitions):
                continue
            binding = (id(self.root_scope), identifier)
            for path, target in written[identifier]:
                self.spend()
                if self.parents.get(id(target), {}).get("type") == "UnaryExpression" or (
                    self._writes_own_binding(path, target, identifier)
                    or path == (identifier,) and self._wraps_own_binding(target, identifier)
                ):
                    continue
                self.global_object_writes.add(path)
                self.reference_writes.add((id(self.root_scope), path))
                self.reference_write_sites.setdefault(id(self.root_scope), {}).setdefault(identifier, []).append(
                    (path, target)
                )
                if path == (identifier,):
                    self.writes.add(binding)

    def _wraps_own_binding(self, target: Any, identifier: str) -> bool:
        """Whether a write stores a call that is given the variable's own value: `debounce(load)`."""
        value = self.unwrap(self._written_value(target, identifier))
        if not isinstance(value, dict) or value.get("type") != "CallExpression":
            return False
        own = ((id(self.root_scope), (identifier,)), (0, (identifier,)))
        return any(
            isinstance(argument, dict) and self._reference(argument) in own
            for argument in value.get("arguments") or []
        )

    def _index_dynamic_code_writes(self) -> None:
        """Count program text run by `Function` or indirect eval as top-level writes.

        Such text runs in the global scope and can assign every top-level binding of
        this file by name. A declaration it may assign is no longer a unique value, so
        no projection reads through it. Literal program text limits the affected
        bindings to the identifiers it contains; any other text may assign them all.
        """
        root = self.root_scope
        if not root.bindings:
            return
        for kind in ("CallExpression", "NewExpression"):
            for call in self.nodes_by_type.get(kind, ()):
                self.spend()
                raw_callee = call.get("callee")
                callee = self.unwrap(raw_callee)
                if not isinstance(callee, dict) or not isinstance(raw_callee, dict):
                    continue
                callee_name = name(callee) if callee.get("type") == "Identifier" else ""
                if callee_name == "Function":
                    if self.scopes[id(callee)].owner("Function") is not None:
                        continue
                elif kind != "CallExpression" or raw_callee.get("type") == "Identifier":
                    # A plain `eval(...)` call is direct eval: `dynamic_scope` covers it.
                    continue
                elif callee_name == "eval":
                    if self.scopes[id(callee)].owner("eval") is not None:
                        continue
                else:
                    owner, member, _ = self.member(callee)
                    if member != "eval" or not self.is_global_object(owner):
                        continue
                arguments = [arg for arg in call.get("arguments") or [] if isinstance(arg, dict)]
                if any(arg.get("type") != "Literal" or not isinstance(arg.get("value"), str) for arg in arguments):
                    assigned = set(root.bindings)
                else:
                    assigned = {
                        found for arg in arguments
                        for found in re.findall(r"[A-Za-z_$][A-Za-z0-9_$]{0,63}", arg["value"][:MAX_VALUE])
                    } & set(root.bindings)
                self.writes.update((id(root), identifier) for identifier in assigned)
                self.dynamic_code_writes.update((id(root), identifier) for identifier in assigned)

    @contextmanager
    def request_allowance(self) -> Iterator[None]:
        """Run one phase of the request-site inventory under a fresh request allowance.

        The phases belong to one consumer and run in a fixed order on its own session.
        """
        saved = (self.work, self.work_limit)
        self.work = 0
        self.work_limit = self.request_work_allowance()
        try:
            yield
        finally:
            self.work, self.work_limit = saved

    def pattern_targets(self, node: Any) -> Iterator[dict[str, Any]]:
        """Yield assignment leaves without treating keys or defaults as writes."""
        pending = [node]
        while pending:
            self.spend()
            item = pending.pop()
            if not isinstance(item, dict):
                continue
            kind = item.get("type")
            if kind in {"Identifier", "MemberExpression"}:
                yield item
            elif kind == "RestElement":
                pending.append(item.get("argument"))
            elif kind == "AssignmentPattern":
                pending.append(item.get("left"))
            elif kind == "ArrayPattern":
                pending.extend(item.get("elements") or [])
            elif kind == "ObjectPattern":
                pending.extend(p.get("value", p.get("argument")) for p in item.get("properties") or [] if isinstance(p, dict))

    def pattern_names(self, node: Any) -> list[str]:
        return [name(target) for target in self.pattern_targets(node) if target.get("type") == "Identifier"]

    def _index(self) -> list[Any]:
        pending: list[tuple[dict[str, Any], SyntaxScope, dict[str, Any] | None]] = [(self.root, self.root_scope, None)]
        seen: set[int] = set()
        writes = []
        reference_targets: list[Any] = []
        valueless: list[tuple[SyntaxScope, str]] = []
        block_functions: list[dict[str, Any]] = []
        while pending:
            self.spend()
            node, scope, parent = pending.pop()
            if not isinstance(node, dict) or "type" not in node:
                continue
            if id(node) in seen or len(self.nodes) >= self.node_limit:
                raise SyntaxBudgetExceeded("syntax_node_inventory")
            seen.add(id(node))
            kind = node.get("type")
            if kind == "WithStatement" or kind == "CallExpression" and name(node.get("callee")) == "eval":
                self.dynamic_scope = True
            if kind in _FUNCTIONS:
                if kind == "FunctionDeclaration":
                    scope.bindings.setdefault(name(node.get("id")), []).append(node)
                    if scope is self.root_scope:
                        self._top_level_var_names.add(name(node.get("id")))
                    elif not (
                        isinstance(parent, dict) and parent.get("type") == "BlockStatement"
                        and self.parents.get(id(parent), {}).get("type") in _FUNCTIONS
                    ):
                        block_functions.append(node)
                scope = SyntaxScope(scope, function=True)
                for param in node.get("params") or []:
                    for identifier in self.pattern_names(param):
                        scope.bindings.setdefault(identifier, []).append(None)
                if node.get("id") and kind == "FunctionExpression":
                    scope.bindings.setdefault(name(node["id"]), []).append(node)
            elif kind in {"BlockStatement", "CatchClause", "ForStatement", "ForInStatement", "ForOfStatement"}:
                scope = SyntaxScope(scope)
                for identifier in self.pattern_names(node.get("param")):
                    scope.bindings.setdefault(identifier, []).append(None)
            elif kind == "ClassExpression":
                scope = SyntaxScope(scope)
                if node.get("id"):
                    scope.bindings.setdefault(name(node["id"]), []).append(None)
            self.scopes[id(node)] = scope
            if parent is not None:
                self.parents[id(node)] = parent
            self.nodes.append(node)
            self.work_limit += BUILD_WORK_PER_NODE
            self.nodes_by_type.setdefault(str(kind), []).append(node)
            if kind == "VariableDeclaration":
                owner = scope
                if node.get("kind") == "var":
                    while not owner.function and owner.parent is not None:
                        self.spend()
                        owner = owner.parent
                for decl in node.get("declarations") or []:
                    if not isinstance(decl, dict):
                        continue
                    ident = decl.get("id") or {}
                    if node.get("kind") == "var" and owner is self.root_scope:
                        self._top_level_var_names.update(self.pattern_names(ident))
                    destructured = decl.get("init") if ident.get("type") != "Identifier" else None
                    if ident.get("type") == "ObjectPattern" and isinstance(destructured, dict):
                        for prop in ident.get("properties") or []:
                            if (
                                isinstance(prop, dict) and prop.get("type") == "Property"
                                and not prop.get("computed")
                                and (prop.get("value") or {}).get("type") == "Identifier"
                                and name(prop.get("key"))
                            ):
                                self.destructured_keys[id(owner), name(prop["value"])] = name(prop.get("key"))
                    for identifier in self.pattern_names(ident):
                        if (
                            node.get("kind") == "var" and ident.get("type") == "Identifier" and decl.get("init") is None
                            and not (
                                isinstance(parent, dict) and parent.get("type") in {"ForInStatement", "ForOfStatement"}
                                and parent.get("left") is node
                            )
                        ):
                            # `var x;` stores nothing: a definition only when the name has no other.
                            valueless.append((owner, identifier))
                            continue
                        owner.bindings.setdefault(identifier, []).append(decl.get("init") if ident.get("type") == "Identifier" else None)
                        if isinstance(destructured, dict):
                            self.pattern_sources[id(owner), identifier] = destructured
                        if ident.get("type") == "Identifier" and (
                            node.get("kind") == "let" or node.get("kind") == "var" and owner is not self.root_scope
                        ):
                            self._mutable_declarations[id(owner), identifier] = decl
            elif kind == "ImportDeclaration":
                module = name(node.get("source"))
                for spec in node.get("specifiers") or []:
                    local = name(spec.get("local"))
                    scope.bindings.setdefault(local, []).append(None)
                    if module and local and isinstance(spec, dict):
                        imported = (
                            "default" if spec.get("type") == "ImportDefaultSpecifier"
                            else "*" if spec.get("type") == "ImportNamespaceSpecifier"
                            else name(spec.get("imported")) or local
                        )
                        self.import_sources[id(scope), local] = (module, imported)
            elif kind == "ClassDeclaration" and node.get("id"):
                scope.bindings.setdefault(name(node["id"]), []).append(None)
            if kind in {"AssignmentExpression", "UpdateExpression", "ForInStatement", "ForOfStatement"}:
                target = node.get("left", node.get("argument"))
                for leaf in self.pattern_targets(target):
                    reference_targets.append(leaf)
                    if leaf.get("type") == "Identifier":
                        writes.append((scope, name(leaf)))
            elif kind == "UnaryExpression" and node.get("operator") == "delete":
                reference_targets.append(node.get("argument"))
            for key, value in reversed(list(node.items())):
                if key in {"loc", "range", "raw"}:
                    continue
                if kind == "JSXElement" and key == "securityProjections":
                    # Parser-derived sinks share nodes with the real JSX
                    # expression. They are not additional source statements.
                    continue
                if isinstance(value, dict) and "type" in value:
                    pending.append((value, scope, node))
                elif isinstance(value, list):
                    pending.extend((item, scope, node) for item in reversed(value) if isinstance(item, dict) and "type" in item)
        if block_functions:
            self._bind_block_functions(block_functions)
        for owner, identifier in valueless:
            owner.bindings.setdefault(identifier, [None])
        self.writes = {(id(scope.owner(identifier) or self.root_scope), identifier) for scope, identifier in writes}
        return reference_targets

    def _bind_block_functions(self, functions: list[dict[str, Any]]) -> None:
        """Bind the functions declared in blocks where sloppy code also reads them (`block_functions`)."""
        bodies: dict[int, dict[str, Any]] = {}
        for function in functions:
            holder = self._function_of(function) or self.root
            bodies[id(holder)] = holder
        for holder in bodies.values():
            if self._is_strict_code(holder):
                continue
            body = holder if holder is self.root else holder.get("body") or {}
            parameters = [item for param in holder.get("params") or [] for item in self.pattern_names(param)]
            scope = self.root_scope if holder is self.root else self.scopes[id(holder)]
            for function in block_function_vars(body.get("body") or (), parameters):
                identifier = name(function.get("id"))
                if self.scopes[id(function)].parent is scope:
                    # `if (q) function f() {}`: indexed there already.
                    continue
                self._block_function_scopes[id(function)] = scope
                scope.bindings.setdefault(identifier, []).append(function)
                if scope is self.root_scope:
                    self._top_level_var_names.add(identifier)

    def _is_strict_code(self, node: dict[str, Any]) -> bool:
        """Whether the code of a function or of the program is strict."""
        current: dict[str, Any] | None = node
        while current is not None:
            self.spend()
            kind = current.get("type")
            if kind in {"ClassDeclaration", "ClassExpression"}:
                return True
            body = current if current is self.root else current.get("body") if kind in _FUNCTIONS else None
            if isinstance(body, dict) and is_strict_body(body.get("body") or ()):
                return True
            current = self.parents.get(id(current))
        return self.is_module()

    def declaration_scopes(self, function: dict[str, Any]) -> list[SyntaxScope]:
        """The scopes in which a function declaration's name is bound to it."""
        scopes = [self.scopes[id(function)].parent, self._block_function_scopes.get(id(function))]
        return [scope for scope in scopes if scope is not None]

    def _reference(self, node: Any, depth: int = 0) -> tuple[int, tuple[str, ...]] | None:
        self.spend()
        if not isinstance(node, dict) or depth > 24:
            return None
        if node.get("type") == "Identifier":
            identifier = name(node)
            owner = self.scopes[id(node)].owner(identifier)
            if owner is None:
                return (0, () if identifier in _GLOBAL_OBJECT_NAMES else (identifier,))
            return id(owner), (identifier,)
        if node.get("type") != "MemberExpression":
            return None
        reference_owner = self._reference(node.get("object"), depth + 1)
        if reference_owner is None:
            return None
        prop = node.get("property") or {}
        projected = self.project(prop) if node.get("computed") else None
        key = projected.value if projected is not None else name(prop) if not node.get("computed") else ""
        if node.get("computed") and projected is None:
            # `(function(w,l){w[l]=…})(window,"dataLayer")`: the key is the literal argument.
            key = self._bound_argument_text(prop)
        if reference_owner == (0, ()) and key in _SAME_GLOBAL_OBJECT_MEMBERS:
            # `window.window`, `self.globalThis`: still the global object. `window.top` is
            # indexed as `top`, the spelling `_written_through_related_global` reads.
            return reference_owner
        return reference_owner[0], (*reference_owner[1], key or "*")

    def direct_write_sites(self, node: Any) -> Iterator[Any]:
        """Inspect writes to the same root, including wildcard and root replacement."""
        reference = self._reference(node)
        if reference is None:
            return
        yield from self._write_sites(*reference)

    def global_object_binding(self, identifier: str) -> bool:
        """Whether a top-level binding of this file is a property of the global object.

        In a classic script a top-level `var` or function declaration creates the global object's
        property of its name (`window.f = g` rebinds `f`, `var fetch = g` replaces `window.fetch`).
        An ES module's top-level bindings are private to it, and `let`, `const` and `class` bindings
        live in the global lexical environment, not on the global object.
        """
        return identifier in self._top_level_var_names and not self.is_module()

    def _write_sites(self, owner: int, path: tuple[str, ...]) -> Iterator[Any]:
        """Writes indexed under ``owner`` to ``path``, a prefix of it, or a wildcard on the way."""
        roots = (path[0], "*", "") if path and path[0] != "*" else None
        # Unknown global keys must not scan every unrelated lexical owner. All
        # candidate write visits below remain charged to the shared work budget.
        owner_writes = self.reference_write_sites.get(owner, {})
        groups = (
            (owner_writes.get(root, ()) for root in roots)
            if roots is not None else owner_writes.values()
        )
        for sites in groups:
            for written_path, target in sites:
                self.spend()
                if len(written_path) <= len(path) and all(w == p or w == "*" or p == "*" for w, p in zip(written_path, path, strict=False)):
                    yield target

    def has_direct_write(self, node: Any) -> bool:
        """Reject known replacement syntax, without claiming all aliases are modeled."""
        return next(self.direct_write_sites(node), None) is not None

    def _same_reference_syntax(self, left: Any, right: Any, depth: int = 0) -> bool:
        self.spend()
        if not isinstance(left, dict) or not isinstance(right, dict) or depth > 24:
            return False
        kind = left.get("type")
        if kind != right.get("type"):
            return False
        if kind == "Identifier":
            identifier = name(left)
            return identifier == name(right) and self.scopes[id(left)].owner(identifier) is self.scopes[id(right)].owner(identifier)
        if kind == "MemberExpression" and not left.get("optional") and not right.get("optional"):
            if not self._same_reference_syntax(left.get("object"), right.get("object"), depth + 1):
                return False
            if bool(left.get("computed")) != bool(right.get("computed")):
                return False
            left_key, right_key = left.get("property"), right.get("property")
            if not left.get("computed"):
                return bool(name(left_key)) and name(left_key) == name(right_key)
            if isinstance(left_key, dict) and left_key.get("type") == "Identifier":
                return self.initializer(left_key) is not None and self._same_reference_syntax(left_key, right_key, depth + 1)
            left_value, right_value = self.project(left_key), self.project(right_key)
            return left_value is not None and right_value is not None and left_value.value == right_value.value
        return False

    def guarded_factory_write(self, target: Any, reference: tuple[int, tuple[str, ...]]) -> str:
        """Classify one write as an excused container default, a guarded factory, or neither."""
        assignment = self.parents.get(id(target), {})
        guard = self.parents.get(id(assignment), {})
        call = assignment.get("right") or {}
        # A framework bundle may initialize an unrelated computed global as
        # `window[key] = window[key] || []`. Retain the call shape under the
        # declared guard; this is not proof of key stability or runtime state.
        if (
            assignment.get("type") == "AssignmentExpression" and assignment.get("operator") == "="
            and call.get("type") == "LogicalExpression" and call.get("operator") in {"||", "??"}
            and self._same_reference_syntax(target, call.get("left"))
            and (call.get("right") or {}).get("type") in {"ArrayExpression", "ObjectExpression"}
        ):
            return "default"
        factory, method, conditional = self.member(call.get("callee"))
        if (
            self._reference(target) != reference
            or assignment.get("type") != "AssignmentExpression" or assignment.get("operator") != "="
            or guard.get("type") != "LogicalExpression" or guard.get("operator") not in {"||", "??"}
            or guard.get("right") is not assignment or self._reference(guard.get("left")) != reference
            or call.get("type") != "CallExpression" or call.get("optional")
            or method != "create" or conditional or not isinstance(factory, dict)
        ):
            return ""
        return "factory"

    def has_only_guarded_factory_writes(self, node: Any) -> bool:
        """Recognize a global $fetch factory guard as syntax, never as implementation proof."""
        reference = self._reference(node)
        if reference != (0, ("$fetch",)):
            return False
        found = False
        for target in self.direct_write_sites(node):
            self.spend()
            basis = self.guarded_factory_write(target, reference)
            if basis == "default":
                continue
            if basis != "factory":
                return False
            found = True
        return found

    def initializer(self, node: Any) -> dict[str, Any] | None:
        """The expression a variable declared once holds where ``node`` reads it, or None.

        A variable no code writes holds its initializer; any other, the last value straight-line
        code gives it before the read (`_straight_line_value`). `window.x = v` writes a script's
        top-level `var x`.
        """
        self.spend()
        if not isinstance(node, dict) or node.get("type") != "Identifier":
            return None
        identifier = name(node)
        return self._declared_value(node, self.scopes[id(node)].owner(identifier), identifier)

    def _global_spelling_value(self, node: Any) -> dict[str, Any] | None:
        """`initializer` for a script's top-level `var x` read as `window.x`."""
        if not isinstance(node, dict) or node.get("type") != "MemberExpression":
            return None
        owner, path = self._reference(node) or (None, ())
        if owner != 0 or len(path) != 1 or not self.global_object_binding(path[0]):
            return None
        return self._declared_value(node, self.root_scope, path[0])

    def _declared_value(
        self, node: dict[str, Any], owner: SyntaxScope | None, identifier: str,
    ) -> dict[str, Any] | None:
        definitions = owner.bindings.get(identifier) or [] if owner is not None else []
        if owner is None or len(definitions) != 1:
            return None
        value = definitions[0]
        if (id(owner), identifier) in self.writes:
            value = self._straight_line_value(node, owner, identifier, value)
        # This is a declaration relationship, never a live binding proof. Avoid
        # forward references even for this weaker projection.
        value_span, node_span = span(value), span(node)
        if value_span is not None and node_span is not None and value_span[0] > node_span[0]:
            return None
        return value

    def undeclared_value(self, node: Any) -> dict[str, Any] | None:
        """The last value straight-line code gives an undeclared name before ``node`` reads it.

        `f = fetch; f(u)` in a script creates a property of the global object. Code of other files
        can replace it as well: the caller publishes that assumption.
        """
        identifier = name(node) if isinstance(node, dict) and node.get("type") == "Identifier" else ""
        if not identifier or self.scopes[id(node)].owner(identifier) is not None or self.is_module():
            return None
        if identifier not in self.reference_write_sites.get(0, {}):
            return None
        return self._straight_line_value(node, self.root_scope, identifier, None)

    def reassigned_script_globals(self, clients: Collection[str]) -> frozenset[str]:
        """Global names whose values, all from straight-line code, this index reads at a call.

        A written top-level `var`, and an undeclared name that is only given a global of ``clients``
        (`f = fetch`, `f = window.fetch`).
        """
        root = self.root_scope
        found = {
            identifier for owner, identifier in self.writes
            if owner == id(root) and identifier in self._top_level_var_names
            and len(root.bindings.get(identifier) or ()) == 1
            and self._straight_line_writes(root, identifier, root.bindings[identifier][0]) is not None
        }
        for identifier in self.reference_write_sites.get(0, {}):
            straight = None if identifier in root.bindings else self._straight_line_writes(root, identifier, None)
            if straight is not None and all(
                (self._reference(self.unwrap(value)) or (1, ())) in {(0, (client,)) for client in clients}
                for _, value in straight[1]
            ):
                found.add(identifier)
        return frozenset(found)

    def _straight_line_value(
        self, node: dict[str, Any], owner: SyntaxScope, identifier: str, definition: Any,
    ) -> dict[str, Any] | None:
        """The value of a written variable at a read, or None when it is open.

        The declaration and every write must be plain statements of one block: they then run in
        source order, and a read in that block sees the last one before it. A read in a nested
        function runs at another time: it has a known value only when that time is after the last
        write (`_runs_after`).
        """
        binding = (id(owner), identifier)
        if binding not in self._straight_writes:
            self._straight_writes[binding] = self._straight_line_writes(owner, identifier, definition)
        home, writes = self._straight_writes[binding] or (None, ())
        if home is None or not self._is_inside(node, home):
            return None
        for end, value in reversed(writes):
            follows = self._runs_after(node, end, home)
            if follows is None:
                return None
            if follows:
                return value
        return None

    def _straight_line_writes(
        self, owner: SyntaxScope, identifier: str, definition: Any,
    ) -> tuple[dict[str, Any], list[tuple[int, dict[str, Any]]]] | None:
        """The block that holds a variable's declaration and writes, and their (end, value) in order."""
        if (
            self.dynamic_scope or (id(owner), identifier) in self.dynamic_code_writes
            or self._declared_const(owner, identifier)
        ):
            return None
        values = [(definition, definition)] if isinstance(definition, dict) else []
        function = self._function_scope(owner)
        # A name without a declaration is indexed under the global object.
        written = self.reference_write_sites.get(id(owner) if identifier in owner.bindings else 0, {})
        for path, target in written.get(identifier, ()):
            self.spend()
            if path != (identifier,):
                # A member write changes the object, not the variable.
                continue
            assignment = self.parents.get(id(target), {})
            value = assignment.get("right")
            if (
                assignment.get("type") != "AssignmentExpression" or assignment.get("operator") != "="
                or assignment.get("left") is not target or not isinstance(value, dict)
                or self._function_scope(self.scopes[id(target)]) is not function
            ):
                return None
            values.append((assignment, value))
        home: dict[str, Any] | None = None
        found: list[tuple[int, dict[str, Any]]] = []
        for written_at, value in values:
            block, bounds = self._straight_line_home(written_at), span(written_at)
            if block is None or bounds is None or home is not None and block is not home:
                return None
            home = block
            found.append((bounds[1], value))
        return (home, sorted(found, key=itemgetter(0))) if home is not None else None

    def runs_before(self, write: dict[str, Any], start: dict[str, Any], read: Any) -> bool | None:
        """Whether an assignment to a part of the value ``start`` makes has run at ``read``.

        None when the order is open: the assignment is no plain statement of the block that makes
        the value, or ``read`` is outside that block or runs at another time (`_runs_after`).
        """
        written, begun, home = span(write), span(start), self._straight_line_home(write)
        if (
            written is None or begun is None or written[0] < begun[1] or home is None
            or self._enclosing_block(start) is not home or not self._is_inside(read, home)
        ):
            return None
        return self._runs_after(read, written[1], home)

    def _runs_after(self, read: Any, position: int, home: dict[str, Any]) -> bool | None:
        """Whether ``read``, inside the block ``home``, runs after its code up to ``position``.

        None for a read in a nested function that may be called on either side of it: one made
        before ``position``, a hoisted declaration that code before ``position`` can reach, or any
        function of a block that can run again.
        """
        reading = span(read)
        if reading is None:
            return None
        holder = self.parents.get(id(home))
        function = holder if holder is not None and holder.get("type") in _FUNCTIONS else None
        body = function is not None or home.get("type") == "Program"
        nested = self._nested_function(read, function if body else self._function_of(home))
        if nested is None:
            return position <= reading[0]
        return None if not body or self._may_be_called_before(nested, position, function) else True

    def _nested_function(self, node: Any, home: dict[str, Any] | None) -> dict[str, Any] | None:
        """The outermost function below the body ``home`` that holds ``node``; None at its own level."""
        outermost: dict[str, Any] | None = None
        current = self._function_of(node)
        while current is not None and current is not home:
            outermost = current
            current = self._function_of(current)
        return outermost

    def _may_be_called_before(self, function: dict[str, Any], position: int, home: dict[str, Any] | None) -> bool:
        """Whether a function of the body ``home`` can run before its code reaches ``position``.

        A function expression exists from its own place on. A declaration is hoisted: it can run as
        soon as any code before ``position`` names it, or names a declaration that names it.
        """
        pending, seen = [function], {id(function)}
        while pending:
            current = pending.pop()
            bounds = span(current)
            if bounds is None:
                return True
            if current.get("type") != "FunctionDeclaration":
                if bounds[0] < position:
                    return True
                continue
            for reference in self._declaration_references(current):
                self.spend()
                holder = self._nested_function(reference, home)
                if holder is None:
                    location = span(reference)
                    if location is None or location[0] < position:
                        return True
                elif id(holder) not in seen:
                    seen.add(id(holder))
                    pending.append(holder)
        return False

    def _declaration_references(self, function: dict[str, Any]) -> list[dict[str, Any]]:
        """The identifiers that read the name of a function declaration."""
        if self._function_references is None:
            declared = {
                name(node.get("id")) for node in self.nodes_by_type.get("FunctionDeclaration", ())
            }
            found: dict[tuple[int, str], list[dict[str, Any]]] = {}
            for reference in self.nodes_by_type.get("Identifier", ()):
                identifier = name(reference)
                if identifier not in declared or not self._is_reference_identifier(reference):
                    continue
                self.spend()
                holder = self.parents.get(id(reference), {})
                scope = self.scopes.get(id(reference))
                if scope is None or holder.get("type") in _FUNCTIONS and holder.get("id") is reference:
                    continue
                found.setdefault((id(scope.owner(identifier)), identifier), []).append(reference)
            self._function_references = found
        identifier = name(function.get("id"))
        return [
            reference for scope in self.declaration_scopes(function)
            for reference in self._function_references.get((id(scope), identifier), ())
        ]

    def _function_scope(self, scope: SyntaxScope) -> SyntaxScope:
        while not scope.function and scope.parent is not None:
            self.spend()
            scope = scope.parent
        return scope

    def _straight_line_home(self, node: dict[str, Any]) -> dict[str, Any] | None:
        """The block whose statement always evaluates an expression; None where a branch decides."""
        current = node
        for _ in range(4_096):
            self.spend()
            parent = self.parents.get(id(current), {})
            kind = parent.get("type")
            if kind in {"Program", "BlockStatement"}:
                return parent
            if kind == "AssignmentExpression":
                if current is parent.get("right") and parent.get("operator") in {"&&=", "||=", "??="}:
                    return None
            elif kind not in {"ExpressionStatement", "SequenceExpression", "VariableDeclarator", "VariableDeclaration"}:
                return None
            current = parent
        return None

    def _enclosing_block(self, node: dict[str, Any]) -> dict[str, Any] | None:
        """The nearest block or program around a node, within its own function."""
        current: dict[str, Any] | None = node
        for _ in range(4_096):
            self.spend()
            current = self.parents.get(id(current))
            if current is None or current.get("type") in {"Program", "BlockStatement"}:
                return current
            if current.get("type") in _FUNCTIONS:
                return None
        return None

    def _is_inside(self, node: Any, block: dict[str, Any]) -> bool:
        if block.get("type") == "Program":
            return True
        inner, outer = span(node), span(block)
        return inner is not None and outer is not None and outer[0] <= inner[0] and inner[1] <= outer[1]

    def binding_written_elsewhere(self, node: Any) -> bool:
        """Whether an identifier read may see a value this file assigns at another time.

        True for a binding that a function other than the read's assigns (an exported
        setter, a callback) and for a script's top-level `var` / `let` (other scripts can
        assign it). A constant, an unwritten binding, a global this file does not declare,
        and a binding written only in the read's own function are not.
        """
        if not isinstance(node, dict) or node.get("type") != "Identifier":
            return False
        identifier = name(node)
        scope = self.scopes.get(id(node))
        owner = scope.owner(identifier) if scope is not None and identifier else None
        if owner is None:
            return False
        if owner is self.root_scope and not self.is_module() and not self._declared_const(owner, identifier):
            return True
        if (id(owner), identifier) not in self.writes:
            return False
        writes = self.reference_write_sites.get(id(owner), {}).get(identifier, ())
        if not writes:
            # Written by dynamic code: at any time.
            return True
        read_unit = self._function_of(node)
        return any(
            written_path == (identifier,) and self._function_of(target) is not read_unit
            for written_path, target in writes
        )

    def _declared_const(self, owner: SyntaxScope, identifier: str) -> bool:
        definitions = owner.bindings.get(identifier) or []
        if len(definitions) != 1 or not isinstance(definitions[0], dict):
            return False
        declarator = self.parents.get(id(definitions[0]))
        declaration = self.parents.get(id(declarator)) if isinstance(declarator, dict) else None
        return isinstance(declaration, dict) and declaration.get("kind") == "const"

    def _function_of(self, node: dict[str, Any]) -> dict[str, Any] | None:
        """The nearest enclosing function, class field or static block (None at the top)."""
        current = node
        for _ in range(4_096):
            self.spend()
            parent = self.parents.get(id(current))
            if parent is None or parent.get("type") in _FUNCTIONS or parent.get("type") in _DEFERRED_CLASS_MEMBERS:
                return parent
            current = parent
        raise SyntaxBudgetExceeded("syntax_scope_depth")

    def destructured_member(self, node: Any) -> dict[str, Any] | None:
        """The value of `name` in `const {key: name} = source` from an unmutated literal object.

        The binding is a `destructured_source`; the source is followed through unique declarations
        to an object literal whose own static property `key` no write in this file changes.
        """
        found = self.destructured_source(node)
        if found is None:
            return None
        key, source = found
        fields, _ = self.object_fields(source)
        value = fields.get(key)
        return value if isinstance(value, dict) else None

    def destructured_source(self, node: Any) -> tuple[str, dict[str, Any]] | None:
        """``(key, source)`` of `name` in `const {key: name} = source`.

        The binding must be declared once, never written, and destructured with a static key
        (no default) before the read.
        """
        if not isinstance(node, dict) or node.get("type") != "Identifier":
            return None
        identifier = name(node)
        scope = self.scopes.get(id(node))
        owner = scope.owner(identifier) if scope is not None and identifier else None
        if owner is None:
            return None
        binding = (id(owner), identifier)
        key = self.destructured_keys.get(binding)
        source = self.pattern_sources.get(binding)
        if (
            key is None or source is None or binding in self.writes
            or len(owner.bindings.get(identifier) or ()) != 1
        ):
            return None
        source_span, read_span = span(source), span(node)
        if source_span is None or read_span is None or source_span[0] > read_span[0]:
            return None
        return key, source

    def value_alternatives(self, node: Any) -> list[dict[str, Any]]:
        """The expressions one of which is the value of a request argument.

        A conditional contributes each branch (only the live one under a constant test).
        An identifier contributes its unique initializer when that is itself a choice,
        and, for a rewritten local variable, every definition that reaches the read
        (`reaching_definitions`). Any other expression is its own single alternative, and
        so is the whole argument when it expands beyond `MAX_VALUE_ALTERNATIVES`.
        """
        root = self.unwrap(node)
        if not isinstance(root, dict):
            return []
        found: list[dict[str, Any]] = []
        if self._collect_alternatives(root, found, frozenset(), 0):
            return found
        return [root]

    def _collect_alternatives(
        self, node: Any, found: list[dict[str, Any]], active: frozenset[int], depth: int,
    ) -> bool:
        self.spend()
        node = self.unwrap(node)
        if not isinstance(node, dict) or depth > _SHAPE_DEPTH:
            return False
        kind = node.get("type")
        if id(node) not in active:
            following: list[Any] | None = None
            if kind == "ConditionalExpression":
                decision = self._constant_truthiness(node.get("test"))
                following = [
                    node.get(branch) for branch, live in (("consequent", True), ("alternate", False))
                    if decision is None or decision is live
                ]
            elif kind == "Identifier":
                following = self.reaching_definitions(node)
                if following is None:
                    initial = self.unwrap(self.initializer(node))
                    if isinstance(initial, dict) and initial.get("type") in {
                        "ConditionalExpression", "Identifier",
                    }:
                        following = [initial]
            if following is not None:
                inner = active | {id(node)}
                return all(
                    self._collect_alternatives(item, found, inner, depth + 1) for item in following
                )
        if not any(item is node for item in found):
            found.append(node)
        return len(found) <= MAX_VALUE_ALTERNATIVES

    def _charge_flow(self, count: int = 1) -> None:
        """Spend definition-flow work; past the session's flow budget the query is abandoned."""
        self.spend(count)
        self._flow_work += count
        if self._flow_work > self._flow_limit:
            raise _DefinitionFlowUnknown

    def _execution_unit(self, node: dict[str, Any]) -> dict[str, Any] | None:
        """`_function_of` for the definition flow: cached, charged to the flow budget, and
        abandoning the query (not the inventory) on a pathologically deep tree."""
        identity = id(node)
        if identity in self._execution_units:
            return self._execution_units[identity]
        before = self.work
        try:
            unit = self._function_of(node)
        except SyntaxBudgetExceeded as error:
            if str(error) != "syntax_scope_depth":
                raise
            raise _DefinitionFlowUnknown from error
        self._execution_units[identity] = unit
        self._flow_work += self.work - before
        if self._flow_work > self._flow_limit:
            raise _DefinitionFlowUnknown
        return unit

    def reaching_definitions(self, node: dict[str, Any]) -> list[dict[str, Any]] | None:
        """Value expressions that a rewritten local variable may hold at one read.

        None unless the read names a `let` or a function-scoped `var` that is declared
        once, with an initializer, and written only by plain `=` assignments to the name
        (a script's top-level `let` is writable by other scripts and is excluded), and
        unless the declaration, every write and the read are in one function (or all at
        the top level of a module). The definitions are then followed through its
        statements in source order: an assignment replaces what reaches it, the branches
        of an `if` are joined (one that ends in `return` or `throw` contributes nothing
        after it), and a loop, `try`, `switch` or labelled statement contributes every
        definition it contains. A write or a read in a nested function runs at a time
        this file does not fix, so it leaves the read unresolved (None).
        """
        if self.dynamic_scope or node.get("type") != "Identifier" or self._flow_work >= self._flow_limit:
            return None
        identifier = name(node)
        scope = self.scopes.get(id(node))
        owner = scope.owner(identifier) if scope is not None and identifier else None
        if owner is None or (owner is self.root_scope and not self.is_module()):
            return None
        binding = (id(owner), identifier)
        declarator = self._mutable_declarations.get(binding)
        if (
            declarator is None or binding not in self.writes or binding in self.dynamic_code_writes
            or len(owner.bindings.get(identifier) or ()) != 1
        ):
            return None
        try:
            return self._reaching_definitions(node, identifier, owner, declarator)
        except _DefinitionFlowUnknown:
            return None

    def _reaching_definitions(
        self, node: dict[str, Any], identifier: str, owner: SyntaxScope, declarator: dict[str, Any],
    ) -> list[dict[str, Any]] | None:
        initial = declarator.get("init")
        read_span, declared_span = span(node), span(declarator)
        if not isinstance(initial, dict) or read_span is None or declared_span is None:
            return None
        sites: list[tuple[tuple[int, int], dict[str, Any], dict[str, Any]]] = [
            (declared_span, declarator, initial),
        ]
        for written_path, target in self.reference_write_sites.get(id(owner), {}).get(identifier, ()):
            self._charge_flow()
            if written_path != (identifier,):
                # A member write changes the object, not the variable.
                continue
            assignment = self.parents.get(id(target), {})
            location, value = span(assignment), assignment.get("right")
            if (
                assignment.get("type") != "AssignmentExpression" or assignment.get("operator") != "="
                or assignment.get("left") is not target or not isinstance(value, dict)
                or location is None
            ):
                return None
            sites.append((location, assignment, value))
        sites.sort(key=lambda item: item[0])
        home = self._execution_unit(declarator)
        if self._execution_unit(node) is not home or any(
            self._execution_unit(site) is not home for _, site, _ in sites
        ):
            # A read or a write in another function runs at a time this file does not fix:
            # which definitions reach the read depends on the order of calls, and listing
            # every one would claim values the program may never hold at the read.
            return None
        if home is None:
            statements = self.root.get("body")
        else:
            body = home.get("body") if home.get("type") in _FUNCTIONS else None
            statements = (
                body.get("body") if isinstance(body, dict) and body.get("type") == "BlockStatement"
                else None
            )
        if not isinstance(statements, list):
            return None
        flow = _DefinitionFlow(
            read_span, declarator, initial,
            {id(site): value for _, site, value in sites if site is not declarator},
            [(location, value) for location, _, value in sites],
        )
        state, found = self._flow_statements(
            statements, {id(_UNSET_DEFINITION): _UNSET_DEFINITION}, flow,
        )
        if not found or not state or id(_UNSET_DEFINITION) in state:
            return None
        order = {id(value): index for index, (_, _, value) in enumerate(sites)}
        return sorted(state.values(), key=lambda value: order.get(id(value), len(order)))

    def _flow_statements(
        self, statements: list[Any], state: dict[int, dict[str, Any]], flow: _DefinitionFlow,
    ) -> tuple[dict[int, dict[str, Any]], bool]:
        """Definitions that reach the end of a statement list, or the read inside it."""
        for statement in statements:
            if not isinstance(statement, dict):
                continue
            state, found = self._flow_statement(statement, state, flow)
            if found:
                return state, True
        return state, False

    def _flow_statement(
        self, statement: dict[str, Any], state: dict[int, dict[str, Any]], flow: _DefinitionFlow,
    ) -> tuple[dict[int, dict[str, Any]], bool]:
        location = span(statement)
        if location is None:
            raise _DefinitionFlowUnknown
        self._charge_flow(1 + len(flow.located))
        inner = flow.inside(location)
        holds_read = flow.holds_read(location)
        if not inner and not holds_read:
            return state, False
        kind = statement.get("type")
        if kind == "BlockStatement":
            return self._flow_statements(statement.get("body") or [], state, flow)
        if kind == "ExpressionStatement":
            return self._flow_expression(statement.get("expression"), state, flow)
        if kind in {"ReturnStatement", "ThrowStatement"}:
            return self._flow_expression(statement.get("argument"), state, flow)
        if kind == "VariableDeclaration":
            for declarator in statement.get("declarations") or []:
                declared = span(declarator) if isinstance(declarator, dict) else None
                if declared is None:
                    raise _DefinitionFlowUnknown
                if flow.holds_read(declared):
                    return {**state, **flow.inside(declared)}, True
                if declarator is flow.declarator:
                    state = {id(flow.initial): flow.initial}
                else:
                    state = {**state, **flow.inside(declared)}
            return state, False
        if kind == "IfStatement":
            test = statement.get("test")
            state, found = self._flow_expression(test, state, flow)
            if found:
                return state, True
            decision = self._constant_truthiness(test)
            joined: dict[int, dict[str, Any]] | None = None
            for key, live in (("consequent", True), ("alternate", False)):
                if decision is not None and decision is not live:
                    continue
                branch = statement.get(key)
                if isinstance(branch, dict):
                    after, found = self._flow_statement(branch, dict(state), flow)
                    if found:
                        return after, True
                    if self._exits_function(branch):
                        continue
                else:
                    after = state
                joined = dict(after) if joined is None else {**joined, **after}
            return ({} if joined is None else joined), False
        if kind in {"ExportNamedDeclaration", "ExportDefaultDeclaration"}:
            declaration = statement.get("declaration")
            if isinstance(declaration, dict) and declaration.get("type") == "VariableDeclaration":
                return self._flow_statement(declaration, state, flow)
        # A loop, `try`, `switch`, a labelled or any other statement: each definition in
        # it may run before any point of it, any number of times.
        state = {**state, **inner}
        if not holds_read:
            return state, False
        for child in self._child_nodes(statement):
            located = span(child)
            if located is None or not flow.holds_read(located):
                continue
            child_kind = child.get("type")
            if child_kind == "SwitchCase":
                test = child.get("test")
                tested = span(test) if isinstance(test, dict) else None
                if tested is not None and flow.holds_read(tested):
                    return state, True
                return self._flow_statements(child.get("consequent") or [], state, flow)
            if child_kind == "CatchClause":
                body = child.get("body")
                return self._flow_statement(body, state, flow) if isinstance(body, dict) else (state, True)
            if child_kind == "VariableDeclaration" or str(child_kind).endswith("Statement"):
                return self._flow_statement(child, state, flow)
            return state, True
        return state, True

    def _flow_expression(
        self, expression: Any, state: dict[int, dict[str, Any]], flow: _DefinitionFlow,
    ) -> tuple[dict[int, dict[str, Any]], bool]:
        """Definitions after an expression, or at the read inside it."""
        if not isinstance(expression, dict):
            return state, False
        location = span(expression)
        if location is None:
            raise _DefinitionFlowUnknown
        self._charge_flow(1 + len(flow.located))
        inner = flow.inside(location)
        holds_read = flow.holds_read(location)
        if not inner and not holds_read:
            return state, False
        kind = expression.get("type")
        if kind in _TRANSPARENT_EXPRESSIONS:
            return self._flow_expression(expression.get("expression"), state, flow)
        if kind == "SequenceExpression":
            for item in expression.get("expressions") or []:
                state, found = self._flow_expression(item, state, flow)
                if found:
                    return state, True
            return state, False
        if kind == "AssignmentExpression" and id(expression) in flow.assigned:
            # The right side is evaluated first; then the variable holds its value.
            state, found = self._flow_expression(expression.get("right"), state, flow)
            if found:
                return state, True
            value = flow.assigned[id(expression)]
            return {id(value): value}, False
        # An assignment nested deeper runs conditionally, or in an order not followed here.
        return {**state, **inner}, holds_read

    @staticmethod
    def _exits_function(statement: dict[str, Any]) -> bool:
        """Whether a branch always leaves the function: nothing after it follows it."""
        exits = {"ReturnStatement", "ThrowStatement"}
        if statement.get("type") in exits:
            return True
        if statement.get("type") != "BlockStatement":
            return False
        body = [item for item in statement.get("body") or [] if isinstance(item, dict)]
        return bool(body) and body[-1].get("type") in exits

    @staticmethod
    def _child_nodes(node: dict[str, Any]) -> Iterator[dict[str, Any]]:
        for key, value in node.items():
            if key in {"loc", "range", "raw"}:
                continue
            if isinstance(value, dict) and "type" in value:
                yield value
            elif isinstance(value, list):
                for item in value:
                    if isinstance(item, dict) and "type" in item:
                        yield item

    def project(self, node: Any, *, depth: int = 0, active: frozenset[int] = frozenset()) -> StringProjection | None:
        self.spend()
        if not isinstance(node, dict) or depth > 24 or id(node) in active:
            return None
        active = active | {id(node)}
        kind = node.get("type")
        if kind == "Literal" and isinstance(node.get("value"), str):
            if len(node["value"]) > MAX_VALUE:
                raise SyntaxBudgetExceeded("syntax_value_length")
            location = span(node)
            return StringProjection(node["value"], (location,) if location else ())
        if kind == "Identifier":
            return self.project(self.initializer(node), depth=depth + 1, active=active)
        if kind in {"ParenthesizedExpression", "ChainExpression"}:
            return self.project(node.get("expression"), depth=depth + 1, active=active)
        if kind == "CallExpression" and not node.get("optional"):
            args = node.get("arguments") or []
            function = self._decoder_function(node.get("callee"))
            decoder = self.decoders.get(id(function)) if function else None
            if decoder is not None and args:
                numeric = self._constant_number(args[0])
                if numeric is not None and numeric.is_integer():
                    index = int(numeric) - decoder.base
                    if 0 <= index < len(decoder.entries):
                        literal = decoder.entries[(index + decoder.rotation) % len(decoder.entries)]
                        projected = self.project(literal, depth=depth + 1, active=active)
                        if projected is not None:
                            return StringProjection(projected.value, projected.origins, True)
            return None
        return None

    def shape(self, node: Any, *, depth: int = 0) -> str:
        return self.shape_projection(node, depth=depth).value

    def shape_projection(self, node: Any, *, depth: int = 0) -> StringProjection:
        """Keep conditional origin through every composed URL fragment."""
        self.spend()
        if not isinstance(node, dict) or depth > 24:
            return UNKNOWN_STRING
        projected = self.project(node)
        if projected is not None:
            return projected
        kind = node.get("type")
        parts = []
        if kind == "BinaryExpression" and node.get("operator") == "+":
            parts = [self.shape_projection(node.get("left"), depth=depth + 1), self.shape_projection(node.get("right"), depth=depth + 1)]
        elif kind == "TemplateLiteral":
            quasis, expressions = node.get("quasis") or [], node.get("expressions") or []
            if len(quasis) != len(expressions) + 1:
                return UNKNOWN_STRING
            for i, quasi in enumerate(quasis):
                self.spend()
                cooked = (quasi.get("value") or {}).get("cooked")
                if not isinstance(cooked, str):
                    return UNKNOWN_STRING
                parts.append(StringProjection(cooked, ()))
                if i < len(expressions):
                    parts.append(self.shape_projection(expressions[i], depth=depth + 1))
        elif kind == "Identifier":
            return self.shape_projection(self.initializer(node), depth=depth + 1)
        if not parts:
            return UNKNOWN_STRING
        return StringProjection.join(parts)

    # ---- request-target projection -----------------------------------------------------------

    def passed_as_argument(self, node: dict[str, Any]) -> bool:
        """Whether a value is, as written, an argument of a call or of a construction.

        Followed upward within a small bound: transparent wrappers, a member read of the
        value, and a call of that member (`value.toString()`).
        """
        current = node
        for _ in range(16):
            self.spend()
            parent = self.parents.get(id(current))
            if not isinstance(parent, dict):
                return False
            kind = parent.get("type")
            if kind in {"CallExpression", "NewExpression"}:
                if any(argument is current for argument in parent.get("arguments") or []):
                    return True
                if parent.get("callee") is not current:
                    return False
            elif kind == "MemberExpression":
                if parent.get("object") is not current:
                    return False
            elif kind not in _TRANSPARENT_EXPRESSIONS:
                return False
            current = parent
        return False

    def unwrap(self, node: Any) -> Any:
        """Strip syntax that never changes the produced value."""
        for _ in range(32):
            if not isinstance(node, dict):
                return node
            kind = node.get("type")
            if kind in _TRANSPARENT_EXPRESSIONS:
                node = node.get("expression")
            elif kind == "SequenceExpression":
                expressions = node.get("expressions") or []
                # `(0, callee)` is the compiled indirect-call idiom. Any other prefix can write.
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

    def declaration_origin(self, node: Any) -> dict[str, Any]:
        """Follow only unique, unwritten declarations of variables (a script's also as `window.x`)."""
        current = self.unwrap(node)
        for _ in range(24):
            self.spend()
            initial = self.initializer(current) or self._global_spelling_value(current)
            if initial is None:
                break
            current = self.unwrap(initial)
        return current if isinstance(current, dict) else {}

    def _object_write_index(self) -> dict[int, set[str]]:
        """Property names written through any declaration alias of a literal object."""
        if self._object_writes is None:
            indexed: dict[int, set[str]] = {}
            direct: dict[int, set[str]] = {}
            sites: dict[tuple[int, str], list[dict[str, Any]]] = {}
            seen: set[int] = set()

            def add(site: dict[str, Any], owner: dict[str, Any], key: str) -> None:
                written = self._written_literal(owner, key)
                if written is None:
                    return
                indexed.setdefault(id(written[0]), set()).add(written[1])
                sites.setdefault((id(written[0]), written[1]), []).append(site)
                if written[0] is self.declaration_origin(owner):
                    direct.setdefault(id(written[0]), set()).add(written[1])

            for groups in self.reference_write_sites.values():
                for writes in groups.values():
                    for _, target in writes:
                        self.spend()
                        if not isinstance(target, dict) or id(target) in seen:
                            continue
                        seen.add(id(target))
                        owner, member, _ = self.member(target)
                        if not isinstance(owner, dict):
                            continue
                        add(target, owner, member)
            for call in self.nodes_by_type.get("CallExpression", ()):
                self.spend()
                definer = self._definer_call(call) or self._array_mutator_call(call)
                if definer is not None:
                    add(call, *definer)
            self._object_writes = indexed
            self._direct_object_writes = direct
            self._object_write_sites = sites
        return self._object_writes

    def _written_literal(self, owner: Any, key: str, *, depth: int = 0) -> tuple[dict[str, Any], str] | None:
        """The literal a write to ``owner[key]`` changes, with the key it changes there.

        ``config.headers.accept = x`` changes the literal of ``headers``. A step whose key is not
        known may reach every element, so the literal before it counts as written as a whole.
        """
        origin = self.declaration_origin(owner)
        if origin.get("type") in {"ObjectExpression", "ArrayExpression"}:
            return origin, key or "*"
        parent, step, conditional = self.member(origin)
        position = origin.get("property")
        if isinstance(position, dict) and position.get("type") == "Literal" and type(position.get("value")) is int:
            step = str(position["value"])
        if not isinstance(parent, dict) or depth >= _MAX_WRITTEN_LITERAL_DEPTH:
            return None
        outer = self._written_literal(parent, "" if conditional else step, depth=depth + 1)
        if outer is None or outer[1] == "*":
            return outer
        value = self._literal_member(*outer)
        return self._written_literal(value, key, depth=depth + 1) if value is not None else None

    @staticmethod
    def _literal_member(literal: dict[str, Any], key: str) -> dict[str, Any] | None:
        """The value node one literal spells for a key; None when it spells none or may replace it."""
        if literal.get("type") == "ArrayExpression":
            elements = literal.get("elements") or []
            position = int(key) if key.isascii() and key.isdigit() and len(key) < 10 else len(elements)
            before = elements[: position + 1]
            if position >= len(elements) or any(
                isinstance(item, dict) and item.get("type") == "SpreadElement" for item in before
            ):
                return None
            value = elements[position]
            return value if isinstance(value, dict) else None
        for prop in reversed(literal.get("properties") or []):
            if not isinstance(prop, dict) or prop.get("type") != "Property" or prop.get("computed"):
                return None
            if name(prop.get("key")) == key:
                value = prop.get("value")
                return value if isinstance(value, dict) and prop.get("kind", "init") == "init" else None
        return None

    def _array_mutator_call(self, call: dict[str, Any]) -> tuple[dict[str, Any], str] | None:
        """Return the array literal's reference changed by a native mutator such as `push`."""
        owner, method, _ = self.member(self.unwrap(call.get("callee")))
        if method not in _ARRAY_MUTATORS or not isinstance(owner, dict):
            return None
        written = self._written_literal(owner, "")
        return (owner, "") if written is not None and written[0].get("type") == "ArrayExpression" else None

    def _definer_call(self, call: dict[str, Any]) -> tuple[dict[str, Any], str] | None:
        """Return the target and static key of a property-defining intrinsic call."""
        callee = self.unwrap(call.get("callee"))
        owner, method, _ = self.member(callee)
        receiver = name(self.unwrap(owner))
        arguments = call.get("arguments") or []
        if not arguments or not isinstance(arguments[0], dict):
            return None
        if (receiver, method) in {
            ("Object", "defineProperty"), ("Reflect", "defineProperty"),
            ("Reflect", "set"), ("Reflect", "deleteProperty"),
        }:
            key = self.project(arguments[1]) if len(arguments) > 1 else None
            return arguments[0], key.value if key is not None and not key.conditional else ""
        if (receiver, method) in {
            ("Object", "assign"), ("Object", "defineProperties"), ("Object", "setPrototypeOf"),
        }:
            return arguments[0], ""
        if method in _MERGE_METHODS:
            # `$.extend(true, target, source)` merges deeply.
            deep = arguments[0].get("type") == "Literal" and isinstance(arguments[0].get("value"), bool)
            target = arguments[1] if deep and len(arguments) > 1 else arguments[0]
            if len(arguments) > 1 + deep and isinstance(target, dict):
                return target, ""
        return None

    def filled_by_call(self, literal: dict[str, Any]) -> bool:
        """Whether a function gets an empty literal before other code reads it: `collect(rows, ids)`.

        The function fills it, or the call would have no use for it.
        """
        if self._filled_literals is None:
            given: dict[int, int] = {}  # literal -> where the first call that gets it ends
            names: set[str] = set()

            def empty_literal(node: Any) -> dict[str, Any] | None:
                origin = self.unwrap(self.initializer(node))
                kind = origin.get("type") if isinstance(origin, dict) else None
                members = {"ArrayExpression": "elements", "ObjectExpression": "properties"}.get(str(kind))
                return origin if members and not origin.get(members) else None

            for call in self.nodes_by_type.get("CallExpression", ()):
                self.spend()
                location = span(call)
                if location is None or (self.unwrap(call.get("callee")) or {}).get("type") != "Identifier":
                    continue
                for argument in call.get("arguments") or ():
                    origin = empty_literal(argument)
                    if origin is not None:
                        given[id(origin)] = min(location[1], given.get(id(origin), location[1]))
                        names.add(name(argument))
            filled: set[int] = set()
            for reference in self.nodes_by_type.get("Identifier", ()) if given else ():
                location = span(reference)
                if name(reference) in names and location is not None and id(reference) in self.scopes:
                    origin = empty_literal(reference)
                    if origin is not None and location[0] >= given.get(id(origin), location[1]):
                        filled.add(id(origin))
            self._filled_literals = frozenset(filled)
        return id(literal) in self._filled_literals

    def object_fields(self, node: Any) -> tuple[dict[str, dict[str, Any]], bool]:
        """Static own data properties of an unmutated literal object, plus an uncertainty flag."""
        origin = self.value_node(node)
        if origin.get("type") != "ObjectExpression":
            return {}, True
        writes = self._object_write_index().get(id(origin), set())
        values: dict[str, dict[str, Any]] = {}
        uncertain = False
        for prop in origin.get("properties") or []:
            self.spend()
            if not isinstance(prop, dict) or prop.get("type") != "Property" or prop.get("kind") not in {None, "init"}:
                # A spread or accessor can supply or replace every earlier property.
                values.clear()
                uncertain = True
                continue
            projected = self.project(prop.get("key")) if prop.get("computed") else None
            key = projected.value if projected else name(prop.get("key")) if not prop.get("computed") else ""
            if not key:
                values.clear()
                uncertain = True
                continue
            value = prop.get("value")
            if isinstance(value, dict):
                values[key] = value
        if "*" in writes:
            return {}, True
        for key in writes:
            values.pop(key, None)
        return values, uncertain or bool(writes)

    def object_member(
        self, node: dict[str, Any], *, depth: int = 0, nested_writes: bool = True,
    ) -> dict[str, Any] | None:
        """Value expression of a static member read from a literal object.

        A member no code writes has its spelled value, one that is written the only value
        straight-line code has given it (`_assigned_member`). ``nested_writes=False`` also keeps
        the spelled value of a member that is only written through the literal that holds the
        object (`config.api.base = x`): the caller publishes an assumption.
        """
        owner, key, conditional = self.member(node)
        if not key or conditional or not isinstance(owner, dict) or depth > 24:
            return None
        origin = self.value_node(owner, depth=depth + 1)
        if origin.get("type") != "ObjectExpression":
            return None
        indexed = self._object_write_index()
        writes = (indexed if nested_writes else self._direct_object_writes).get(id(origin), ())
        if key in indexed.get(id(origin), ()) and "*" not in writes:
            assigned = self._assigned_member(origin, key, node)
            if assigned is not None:
                return assigned
        if "*" in writes or key in writes:
            return None
        found: Any = None
        for prop in origin.get("properties") or []:
            self.spend()
            if not isinstance(prop, dict) or prop.get("type") != "Property":
                return None
            if prop.get("computed"):
                projected = self.project(prop.get("key"))
                if projected is None:
                    return None
                prop_key = projected.value
            else:
                prop_key = name(prop.get("key"))
            if prop_key == key:
                if prop.get("kind") not in {None, "init"}:
                    return None
                found = prop.get("value")
        return found if isinstance(found, dict) else None

    def _assigned_member(
        self, literal: dict[str, Any], key: str, read: dict[str, Any],
    ) -> dict[str, Any] | None:
        """The value of `o.key = value` at a read it certainly precedes, when it is the only write."""
        sites = self._object_write_sites.get((id(literal), key), ())
        if len(sites) != 1 or self.dynamic_scope:
            return None
        assignment = self.parents.get(id(sites[0]), {})
        if (
            assignment.get("type") != "AssignmentExpression" or assignment.get("operator") != "="
            or assignment.get("left") is not sites[0]
        ):
            return None
        value = assignment.get("right")
        return value if isinstance(value, dict) and self.runs_before(assignment, literal, read) else None

    def _enclosing_class_body(self, node: dict[str, Any]) -> dict[str, Any] | None:
        """Class body whose instance is the `this` value at `node`."""
        current = node
        for _ in range(512):
            self.spend()
            parent = self.parents.get(id(current))
            if parent is None:
                return None
            kind = parent.get("type")
            if kind == "ClassBody":
                return parent
            if kind in {"FunctionDeclaration", "FunctionExpression"}:
                holder = self.parents.get(id(parent), {})
                if holder.get("type") not in {"MethodDefinition", "PropertyDefinition", "ClassProperty"}:
                    return None
                if holder.get("static"):
                    return None
            elif kind == "StaticBlock" or (
                kind in {"PropertyDefinition", "ClassProperty", "MethodDefinition"} and parent.get("static")
            ):
                return None
            current = parent
        return None

    def _class_field_index(self, class_body: dict[str, Any]) -> dict[str, list[dict[str, Any]]]:
        cached = self._class_fields.get(id(class_body))
        if cached is not None:
            return cached
        fields: dict[str, list[dict[str, Any]]] = {}
        pending: list[Any] = [class_body]
        while pending:
            self.spend()
            item = pending.pop()
            if isinstance(item, list):
                pending.extend(item)
                continue
            if not isinstance(item, dict):
                continue
            kind = item.get("type")
            if kind in {"PropertyDefinition", "ClassProperty"} and not item.get("static"):
                key = "" if item.get("computed") else name(item.get("key"))
                value = item.get("value")
                fields.setdefault(key or "*", []).append(value if isinstance(value, dict) else {})
            elif kind in {"AssignmentExpression", "UpdateExpression"} or (
                kind == "UnaryExpression" and item.get("operator") == "delete"
            ):
                target = self.unwrap(item.get("left", item.get("argument")))
                if (
                    isinstance(target, dict) and target.get("type") == "MemberExpression"
                    and (self.unwrap(target.get("object")) or {}).get("type") == "ThisExpression"
                ):
                    key = "" if target.get("computed") else name(target.get("property"))
                    plain = kind == "AssignmentExpression" and item.get("operator") == "="
                    value = item.get("right") if plain else None
                    fields.setdefault(key or "*", []).append(value if isinstance(value, dict) else {})
                    if not plain:
                        # A compound or deleting write leaves no single defining expression.
                        fields[key or "*"].append({})
            for child_key, child in item.items():
                if child_key not in {"loc", "range", "raw"} and isinstance(child, (dict, list)):
                    pending.append(child)
        self._class_fields[id(class_body)] = fields
        return fields

    def this_member(self, node: dict[str, Any]) -> dict[str, Any] | None:
        """The single defining expression of `this.<key>` inside its class, if any."""
        if node.get("computed"):
            return None
        key = name(node.get("property"))
        class_body = self._enclosing_class_body(node) if key else None
        if class_body is None:
            return None
        fields = self._class_field_index(class_body)
        writes = fields.get(key)
        if writes is None or len(writes) != 1 or "*" in fields or not writes[0]:
            return None
        return writes[0]

    def value_node(self, node: Any, *, depth: int = 0) -> dict[str, Any]:
        """Follow unique declarations and stable literal-object members to a defining expression."""
        current = self.unwrap(node)
        for _ in range(24):
            self.spend()
            if not isinstance(current, dict) or depth > 24:
                break
            kind = current.get("type")
            following: dict[str, Any] | None = None
            if kind == "Identifier":
                following = self.initializer(current)
            elif kind == "MemberExpression":
                receiver = self.unwrap(current.get("object"))
                if isinstance(receiver, dict) and receiver.get("type") == "ThisExpression":
                    following = self.this_member(current)
                else:
                    following = self.object_member(current, depth=depth + 1)
            if following is None:
                break
            current = self.unwrap(following)
        return current if isinstance(current, dict) else {}

    def function_return(self, callee: Any, *, depth: int = 0) -> dict[str, Any] | None:
        """The single returned expression of an in-file function reached by declarations."""
        function = self.value_node(callee, depth=depth + 1)
        if function.get("type") not in _FUNCTIONS or function.get("async") or function.get("generator"):
            return None
        body = function.get("body")
        if not isinstance(body, dict):
            return None
        if body.get("type") != "BlockStatement":
            return body
        statements = [item for item in body.get("body") or [] if isinstance(item, dict)]
        if not statements or statements[-1].get("type") != "ReturnStatement":
            return None
        if any(item.get("type") != "VariableDeclaration" for item in statements[:-1]):
            return None
        returned = statements[-1].get("argument")
        return returned if isinstance(returned, dict) else None

    def _escaped_literal_index(self) -> set[int]:
        """Object and array literals whose identity leaves the reads of their declaration.

        A literal that this file only reads through static member access of its
        declaration aliases is reachable by this file's own writes alone, which the
        write index already tracks. Any other use of an alias or of a member chain that
        yields the literal (an argument, a stored, returned or exported value, a method
        receiver, a destructuring source) hands the object to code that can change it.
        """
        if self._escaped_literals is not None:
            return self._escaped_literals
        escaped: set[int] = set()
        containers = {"ObjectExpression", "ArrayExpression"}
        for reference in self.nodes_by_type.get("Identifier", ()):
            self.spend()
            expression = reference
            parent = self.parents.get(id(expression))
            # The maximal static chain `reference.a.b` and the syntax that uses its value.
            for _ in range(64):
                if parent is None:
                    break
                kind = parent.get("type")
                if kind in _TRANSPARENT_EXPRESSIONS or (
                    kind == "MemberExpression" and parent.get("object") is expression
                ):
                    expression = parent
                    parent = self.parents.get(id(expression))
                    continue
                break
            if parent is None:
                continue
            kind = parent.get("type")
            receiver: Any = None
            if kind in {"CallExpression", "NewExpression"} and parent.get("callee") is expression:
                # A method call passes the object it is read from as `this`.
                callee = self.unwrap(expression)
                if not isinstance(callee, dict) or callee.get("type") != "MemberExpression":
                    continue
                receiver = callee.get("object")
            elif kind == "VariableDeclarator":
                if parent.get("id") is expression or (parent.get("id") or {}).get("type") == "Identifier":
                    # The declared name itself, or an alias whose own uses are classified.
                    continue
                receiver = expression
            elif kind == "MemberExpression":
                # A property name, or a key of a computed access.
                continue
            elif (kind in _FUNCTIONS and parent.get("body") is not expression) or kind in {
                "ExpressionStatement", "LabeledStatement", "BreakStatement", "ContinueStatement",
                "ClassDeclaration", "ClassExpression", "MethodDefinition", "ImportSpecifier",
                "ImportDefaultSpecifier", "ImportNamespaceSpecifier", "CatchClause",
            }:
                continue
            elif kind in {"AssignmentExpression", "UpdateExpression"} and parent.get(
                "left", parent.get("argument")
            ) is expression:
                # A write: the binding and object write indexes account for it.
                continue
            elif kind == "UnaryExpression" and parent.get("operator") in {"typeof", "!", "void", "delete"}:
                continue
            elif kind == "Property" and parent.get("key") is expression and parent.get("value") is not expression and not parent.get("computed"):
                continue
            else:
                receiver = expression
            origin = self.value_node(receiver)
            if origin.get("type") in containers:
                escaped.add(id(origin))
        self._escaped_literals = escaped
        return escaped

    def reads_heap_state(self, node: Any, *, depth: int = 0) -> bool:
        """Whether a member read depends on an object that other code can reach and change.

        True for instance state read through `this` and for every literal on the read
        path whose identity escapes. Such a value is still a declaration projection, but
        not one this file alone controls.
        """
        self.spend()
        node = self.unwrap(node)
        if not isinstance(node, dict) or depth > 24:
            return False
        kind = node.get("type")
        if kind == "Identifier":
            initial = self.initializer(node)
            return initial is not None and self.reads_heap_state(initial, depth=depth + 1)
        if kind != "MemberExpression":
            return False
        receiver = self.unwrap(node.get("object"))
        if isinstance(receiver, dict) and receiver.get("type") == "ThisExpression":
            return True
        if id(self.value_node(receiver, depth=depth + 1)) in self._escaped_literal_index():
            return True
        return self.reads_heap_state(receiver, depth=depth + 1)

    def request_shape(self, node: Any, *, depth: int = 0, stable: bool = False) -> StringProjection:
        """Project a request-target expression, keeping literal text around unresolved slots.

        The default projection reads through every unique declaration and marks text
        that came from reachable object state (`heap_state`). It also takes the path
        argument of a call to a function named as a URL builder. A stable projection
        leaves both unresolved, so it holds whatever code outside this file does.

        Named assumptions of the result (`StringProjection.assumptions`):
        `method_resolved_by_unique_name` (a method call resolved through the only method
        of that name in the file) and, in the default projection only,
        `target_from_url_builder_argument` (see `LIBERAL_ONLY_ASSUMPTIONS`).

        An expression nested deeper than the projection follows is unresolved as a
        whole: a slot that only marks the analysis bound would read as a runtime value.
        """
        if depth:
            return self._request_shape(node, depth, stable)
        try:
            shape = self._request_shape(node, 0, stable)
        except _ShapeDepthExceeded:
            return UNKNOWN_STRING
        # The display form of a page-location composition (F03 §5.3), as the location lane spells it.
        normalized = normalize_location_text(shape.value)
        return shape if normalized == shape.value else replace(shape, value=normalized)

    def _page_location_shape(self, node: dict[str, Any]) -> StringProjection | None:
        """A page-location read (F03 §5.2): known text that differs per page, never `${dynamic}`.

        Every root must be the global it names (no scope binds it, and no `with` or direct
        `eval` can); a document-URL form relies on intact String built-ins, as
        `_string_method_shape` does.
        """
        read = page_location_read(node)
        if read is None or self.dynamic_scope:
            return None
        for global_name, identifier in read.roots:
            self.spend()
            scope = self.scopes.get(id(identifier))
            if scope is None or scope.owner(global_name) is not None:
                return None
        states = {
            self.builtin_method_state("String", method, receiver_kind="primitive")
            for method in read.string_methods
        }
        if "replaced" in states:
            return None
        assumed = frozenset({STRING_BUILTINS_ASSUMPTION}) if "possible" in states else frozenset()
        return StringProjection(
            read.token, (), shape_kind="template", builtins=bool(read.string_methods),
            assumptions=read.assumptions | assumed,
        )

    def _concatenation_operands(self, node: dict[str, Any]) -> list[Any]:
        """Operands of a left-nested `a + b + c` chain, in source order."""
        operands: list[Any] = []
        current: Any = node
        for _ in range(_SHAPE_CHAIN_OPERANDS):
            self.spend()
            current = self.unwrap(current)
            if (
                not isinstance(current, dict) or current.get("type") != "BinaryExpression"
                or current.get("operator") != "+"
            ):
                operands.append(current)
                operands.reverse()
                return operands
            operands.append(current.get("right"))
            current = current.get("left")
        raise _ShapeDepthExceeded

    def _concat_call_operands(self, node: dict[str, Any]) -> tuple[Any, list[Any]] | None:
        """Receiver and arguments of a `x.concat(a).concat(b, c)` chain, in source order."""
        groups: list[list[Any]] = []
        current: Any = node
        for _ in range(_SHAPE_CHAIN_OPERANDS):
            self.spend()
            current = self.unwrap(current)
            if not isinstance(current, dict) or current.get("type") != "CallExpression" or current.get("optional"):
                break
            owner, method, _ = self.member(self.unwrap(current.get("callee")))
            if method != "concat" or not isinstance(owner, dict):
                break
            groups.append(list(current.get("arguments") or []))
            current = owner
        else:
            raise _ShapeDepthExceeded
        if not groups:
            return None
        return current, [argument for group in reversed(groups) for argument in group]

    def _request_shape(self, node: Any, depth: int, stable: bool) -> StringProjection:
        self.spend()
        node = self.unwrap(node)
        if not isinstance(node, dict):
            return UNKNOWN_STRING
        if depth > _SHAPE_DEPTH:
            raise _ShapeDepthExceeded
        projected = self.project(node)
        if projected is not None:
            return projected
        kind = node.get("type")
        if kind in {"Identifier", "MemberExpression", "CallExpression"}:
            location = self._page_location_shape(node)
            if location is not None:
                return location
        if kind == "BinaryExpression" and node.get("operator") == "+":
            operands = self._concatenation_operands(node)
            shapes = [self.request_shape(operand, depth=depth + 1, stable=stable) for operand in operands]
            text = False
            for index, shape in enumerate(shapes):
                # A number is written as text after a string or right before one; `1 + n` is a sum.
                if shape.shape_kind == "dynamic" and (
                    text or (index == 0 and len(shapes) > 1 and shapes[1].shape_kind != "dynamic")
                ):
                    shapes[index] = self._number_operand_shape(operands[index], stable) or shape
                text = text or shapes[index].shape_kind != "dynamic"
            return StringProjection.compose(shapes)
        if kind == "TemplateLiteral":
            quasis, expressions = node.get("quasis") or [], node.get("expressions") or []
            if len(quasis) != len(expressions) + 1:
                return UNKNOWN_STRING
            parts: list[StringProjection] = []
            for index, quasi in enumerate(quasis):
                self.spend()
                cooked = (quasi.get("value") or {}).get("cooked")
                if not isinstance(cooked, str):
                    return UNKNOWN_STRING
                parts.append(StringProjection(cooked, ()))
                if index < len(expressions):
                    shape = self.request_shape(expressions[index], depth=depth + 1, stable=stable)
                    if shape.shape_kind == "dynamic":
                        shape = self._number_operand_shape(expressions[index], stable) or shape
                    parts.append(shape)
            return StringProjection.compose(parts)
        if kind == "Identifier":
            if self._shape_arguments:
                scope = self.scopes.get(id(node))
                owner = scope.owner(name(node)) if scope is not None else None
                argument = self._shape_arguments.get((id(owner), name(node))) if owner is not None else None
                if argument is not None:
                    return self.request_shape(argument, depth=depth + 1, stable=stable)
            initial = self.initializer(node)
            if initial is None:
                return UNKNOWN_STRING
            return self.request_shape(initial, depth=depth + 1, stable=stable)
        if kind == "MemberExpression":
            receiver = self.unwrap(node.get("object"))
            if isinstance(receiver, dict) and receiver.get("type") == "ThisExpression":
                value = self.this_member(node)
            else:
                value = self._global_spelling_value(node) or self.object_member(
                    node, depth=depth + 1, nested_writes=False,
                )
            if value is None:
                return UNKNOWN_STRING
            return self._heap_marked(node, value, depth=depth, stable=stable)
        if kind == "LogicalExpression" and node.get("operator") in {"||", "??"}:
            left = self.request_shape(node.get("left"), depth=depth + 1, stable=stable)
            if left.shape_kind != "dynamic" and left.value:
                return left
            right = self.request_shape(node.get("right"), depth=depth + 1, stable=stable)
            if (
                left.shape_kind == "dynamic" and right.shape_kind != "dynamic"
                and self.is_external_value(node.get("left"))
            ):
                # The right operand is the default of a value supplied from outside this
                # file (environment, host configuration, caller). In-file state has no
                # default: its unresolved value is simply unknown.
                return replace(right, fallback=True)
            return UNKNOWN_STRING
        if kind == "ConditionalExpression":
            consequent = self.request_shape(node.get("consequent"), depth=depth + 1, stable=stable)
            alternate = self.request_shape(node.get("alternate"), depth=depth + 1, stable=stable)
            if consequent.shape_kind != "dynamic" and (consequent.value, consequent.shape_kind) == (
                alternate.value, alternate.shape_kind,
            ):
                # The same text either way: it relies on what either branch relies on.
                return replace(
                    consequent,
                    origins=consequent.origins + alternate.origins,
                    conditional=consequent.conditional or alternate.conditional,
                    fallback=consequent.fallback or alternate.fallback,
                    heap_state=consequent.heap_state or alternate.heap_state,
                    builtins=consequent.builtins or alternate.builtins,
                    assumptions=consequent.assumptions | alternate.assumptions,
                )
            return UNKNOWN_STRING
        if kind == "NewExpression":
            return self._url_constructor_shape(node, depth=depth, stable=stable)
        if kind == "CallExpression" and not node.get("optional"):
            string_shape = self._string_method_shape(node, depth, stable)
            if string_shape is not None:
                return string_shape
            callee = self.unwrap(node.get("callee"))
            arguments = node.get("arguments") or []
            projection = self._called_function_shape(callee, arguments, depth, stable)
            if projection.shape_kind == "dynamic" and not stable:
                # The function is unknown, or it is not a plain single return. One that is
                # named as a URL builder still tells the unverified lane what it was given.
                return self._url_builder_argument(callee, arguments, depth) or projection
            return projection
        return UNKNOWN_STRING

    def number_text(self, node: Any) -> str | None:
        """The text of a number the code fixes: a numeric literal, or a name or member that holds one."""
        found, value = self._primitive_literal(self.value_node(node))
        if not found or isinstance(value, bool) or not isinstance(value, (int, float)):
            return None
        return js_number_to_string(value)

    def _number_operand_shape(self, node: Any, stable: bool) -> StringProjection | None:
        """The projection of a known number that is joined to text; None for anything else."""
        text = self.number_text(node)
        if text is None:
            return None
        node = self.unwrap(node)
        heap_state = node.get("type") == "MemberExpression" and self.reads_heap_state(node)
        return None if heap_state and stable else StringProjection(text, (), heap_state=heap_state)

    def _string_method_shape(self, node: Any, depth: int, stable: bool) -> StringProjection | None:
        """A String built-in call on a projected receiver (F02 §7.2, `rules.string_ops`).

        None leaves the call to the in-file function projection: the callee is not a String
        method of a string, or its arguments are outside the shared model.
        """
        call = string_method_call(node)
        if call is None:
            return self._split_join_shape(node, depth, stable)
        # Receivers the index always treated as strings (their unresolved form is unknown).
        established = call.method in {"concat", "toString", "valueOf", "trim"}
        receiver, arguments = call.receiver, list(call.arguments)
        constructors: tuple[str, ...] = ("String",)
        receiver_kind: BuiltinReceiverKind = "primitive"
        if call.borrowed_from is not None:
            if self._reference(call.borrowed_from) != (0, ("String",)):
                return None
            receiver_kind = "global_binding"
        else:
            if call.method in {"toString", "valueOf", "trim"} and arguments:
                return None
            if call.method in {"toString", "valueOf"}:
                # A URL object's own built-in answers these as well.
                constructors = ("String", "URL")
            if call.method == "concat":
                chain = self._concat_call_operands(node)
                if chain is not None:
                    receiver, arguments = chain
        receiver_shape = self.request_shape(receiver, depth=depth + 1, stable=stable)
        if receiver_shape.shape_kind == "dynamic" and call.borrowed_from is None:
            # An unresolved receiver can be an array or another object: only a string
            # has the string semantics of these methods.
            return UNKNOWN_STRING if established else None
        states = {
            self.builtin_method_state(constructor, call.method, receiver_kind=receiver_kind)
            for constructor in constructors
        }
        if "replaced" in states:
            return UNKNOWN_STRING
        assumed = frozenset({STRING_BUILTINS_ASSUMPTION}) if "possible" in states else frozenset()
        if call.method == "concat":
            result = StringProjection.compose([
                receiver_shape,
                *(self._string_operand_shape(argument, depth, stable) for argument in arguments),
            ])
        elif call.method in {"toString", "valueOf"}:
            result = receiver_shape
        else:
            operands = [self._string_operand(argument, depth, stable) for argument in arguments]
            computed = apply_method(
                _projection_parts(receiver_shape), call.method,
                [operand for operand in operands if operand is not None],
            ) if all(operand is not None for operand in operands) else None
            text = known_text(computed) if computed is not None else None
            if text is None:
                # Never a partial result: an unknown operand leaves the whole value unknown.
                return UNKNOWN_STRING
            result = replace(receiver_shape, value=text, shape_kind="literal")
        return replace(result, builtins=True, assumptions=result.assumptions | assumed)

    def _split_join_shape(self, node: Any, depth: int, stable: bool) -> StringProjection | None:
        """`s.split(separator).join(joiner)` on a projected string (F02 §7.2)."""
        node = self.unwrap(node)
        joined = self.unwrap(node.get("callee"))
        split_call, joiner_method, _ = self.member(joined)
        split_call = self.unwrap(split_call)
        joiners = node.get("arguments") or []
        if (
            joiner_method != "join" or len(joiners) > 1 or not isinstance(split_call, dict)
            or split_call.get("type") != "CallExpression" or split_call.get("optional")
        ):
            return None
        split_callee = self.unwrap(split_call.get("callee"))
        receiver, split_method, _ = self.member(split_callee)
        separators = split_call.get("arguments") or []
        if split_method != "split" or len(separators) > 1 or not isinstance(receiver, dict):
            return None
        receiver_shape = self.request_shape(receiver, depth=depth + 1, stable=stable)
        if receiver_shape.shape_kind == "dynamic":
            return None
        separator = self._string_operand(separators[0], depth, stable) if separators else UNDEFINED
        joiner = self._string_operand(joiners[0], depth, stable) if joiners else UNDEFINED
        if separator is None or joiner is None:
            return None
        states = {
            self.builtin_method_state("String", "split", receiver_kind="primitive"),
            self.builtin_method_state("Array", "join", receiver_kind="primitive"),
        }
        if "replaced" in states:
            return UNKNOWN_STRING
        computed = split_join(_projection_parts(receiver_shape), separator, joiner)
        if computed is None:
            return None
        text = known_text(computed)
        if text is None:
            return UNKNOWN_STRING
        assumed = frozenset({STRING_BUILTINS_ASSUMPTION}) if "possible" in states else frozenset()
        return replace(
            receiver_shape, value=text, shape_kind="literal", builtins=True,
            assumptions=receiver_shape.assumptions | assumed,
        )

    def _string_operand(self, node: Any, depth: int, stable: bool) -> Operand | None:
        """A String method argument in the `rules.string_ops` model; None when unsupported."""
        node = self.unwrap(node)
        if not isinstance(node, dict) or node.get("type") == "SpreadElement":
            return None
        found, literal = self._primitive_literal(node)
        if found:
            return literal
        regex = node.get("regex") if node.get("type") == "Literal" else None
        if isinstance(regex, dict):
            pattern, flags = regex.get("pattern"), regex.get("flags")
            return JsRegExp(pattern, flags) if isinstance(pattern, str) and isinstance(flags, str) else None
        return _projection_parts(self.request_shape(node, depth=depth + 1, stable=stable))

    def _string_operand_shape(self, node: Any, depth: int, stable: bool) -> StringProjection:
        """A `.concat` argument converted by ToString."""
        node = self.unwrap(node)
        if not isinstance(node, dict) or node.get("type") == "SpreadElement":
            return UNKNOWN_STRING
        found, literal = self._primitive_literal(node)
        if found:
            if literal is None:
                text = "null"
            elif literal is UNDEFINED:
                text = "undefined"
            elif isinstance(literal, bool):
                text = "true" if literal else "false"
            elif isinstance(literal, (int, float)):
                text = js_number_to_string(literal)
            else:
                return UNKNOWN_STRING
            return StringProjection(text, ())
        return self.request_shape(node, depth=depth + 1, stable=stable)

    def _primitive_literal(self, node: dict[str, Any]) -> tuple[bool, Operand]:
        """(True, value) for a non-string primitive literal operand, else (False, None)."""
        kind = node.get("type")
        if kind == "Literal" and not isinstance(node.get("regex"), dict) and "bigint" not in node:
            value = node.get("value")
            if value is None and node.get("raw") == "null":
                return True, None
            if isinstance(value, (bool, int, float)):
                return True, value
        if kind == "UnaryExpression" and node.get("operator") in {"-", "void"}:
            argument = self.unwrap(node.get("argument"))
            if node.get("operator") == "void" and isinstance(argument, dict) and argument.get("type") == "Literal":
                return True, UNDEFINED
            value = argument.get("value") if isinstance(argument, dict) and argument.get("type") == "Literal" else None
            if node.get("operator") == "-" and isinstance(value, (int, float)) and not isinstance(value, bool):
                return True, -value
        if kind == "Identifier" and name(node) == "undefined" and self._reference(node) == (0, ("undefined",)):
            return True, UNDEFINED
        return False, None

    def _called_function_shape(
        self, callee: Any, arguments: list[Any], depth: int, stable: bool,
    ) -> StringProjection:
        """Project a call through the single return of the in-file function it reaches."""
        function = self.value_node(callee, depth=depth + 1)
        by_name = False
        if function.get("type") not in _FUNCTIONS:
            unique = self._unique_method(callee)
            if unique is None:
                return UNKNOWN_STRING
            function, by_name = unique, True
        returned = self.function_return(function, depth=depth + 1)
        if returned is None:
            return UNKNOWN_STRING
        projection = self._call_shape(callee, function, arguments, returned, depth, stable)
        if by_name and projection.shape_kind != "dynamic":
            return replace(
                projection,
                assumptions=projection.assumptions | {"method_resolved_by_unique_name"},
            )
        return projection

    def _url_builder_argument(
        self, callee: Any, arguments: list[Any], depth: int,
    ) -> StringProjection | None:
        """Text of the one path-shaped argument of a call to a function named as a URL builder.

        `client.createRelativeUrl(`sha1/${id}`)` returns a URL made from its argument. The
        function is not followed (it may assemble a `URL` object), so the text is a clue
        for the unverified candidate lane only, and it names its assumption. Two
        path-shaped arguments, or none, give nothing. Neither does a path with one of the
        session's asset suffixes: what a builder was given does not prove what is
        requested, so it must not decide that the request is for a static asset.
        """
        if not isinstance(callee, dict) or len(arguments) > _URL_BUILDER_ARGUMENTS:
            return None
        terminal = name(callee) if callee.get("type") == "Identifier" else self.member(callee)[1]
        if not terminal or len(terminal) > 64 or not _URL_BUILDER_NAME.search(terminal):
            return None
        found: StringProjection | None = None
        for argument in arguments:
            if not isinstance(argument, dict) or argument.get("type") == "SpreadElement":
                return None
            shape = self.request_shape(argument, depth=depth + 1)
            literal_text = shape.value.replace("${dynamic}", "")
            if shape.shape_kind == "dynamic" or not ("/" in literal_text or "?" in literal_text):
                continue
            if found is not None:
                return None
            found = shape
        if found is None:
            return None
        path = found.value.split("?", 1)[0].split("#", 1)[0].lower()
        if self.asset_suffixes and path.endswith(self.asset_suffixes):
            return None
        return replace(found, assumptions=found.assumptions | LIBERAL_ONLY_ASSUMPTIONS)

    def _call_shape(
        self, callee: Any, function: dict[str, Any], arguments: list[Any], returned: dict[str, Any],
        depth: int, stable: bool,
    ) -> StringProjection:
        """Project a function's single return with its plain parameters bound to the arguments.

        A parameter that the body writes, a destructured one, and every parameter after a
        spread argument keep no value and stay unresolved slots.
        """
        scope = self.scopes.get(id(function))
        bound: list[tuple[tuple[int, str], dict[str, Any] | None]] = []
        if scope is not None:
            for index, parameter in enumerate(function.get("params") or []):
                if index >= len(arguments):
                    break
                argument = arguments[index]
                if not isinstance(argument, dict) or argument.get("type") == "SpreadElement":
                    break
                if not isinstance(parameter, dict) or parameter.get("type") != "Identifier":
                    continue
                key = (id(scope), name(parameter))
                if key in self.writes:
                    continue
                bound.append((key, self._shape_arguments.get(key)))
                self._shape_arguments[key] = argument
        try:
            return self._heap_marked(callee, returned, depth=depth, stable=stable)
        finally:
            for key, previous in reversed(bound):
                if previous is None:
                    self._shape_arguments.pop(key, None)
                else:
                    self._shape_arguments[key] = previous

    def _unique_method(self, callee: Any) -> dict[str, Any] | None:
        """The only function this file defines under the called method name, if any.

        `receiver.buildUrl(x)` on a parameter or a local of unknown type cannot be bound
        to a class. When exactly one method, function-valued property or prototype
        assignment in the file carries that name, the call is projected through it and the
        result names that assumption. A receiver rooted at an unshadowed global or an
        import is some other library's object and is never resolved this way.
        """
        if not isinstance(callee, dict) or callee.get("type") != "MemberExpression" or callee.get("computed"):
            return None
        method = name(callee.get("property"))
        root: Any = self.unwrap(callee.get("object"))
        for _ in range(16):
            self.spend()
            if not isinstance(root, dict) or root.get("type") != "MemberExpression":
                break
            root = self.unwrap(root.get("object"))
        if not method or not isinstance(root, dict):
            return None
        if root.get("type") == "Identifier":
            scope = self.scopes.get(id(root))
            owner = scope.owner(name(root)) if scope is not None else None
            if owner is None or (id(owner), name(root)) in self.import_sources:
                return None
        elif root.get("type") != "ThisExpression":
            return None
        if self._methods_by_name is None:
            index: dict[str, list[dict[str, Any]]] = {}
            for definition in self.nodes_by_type.get("MethodDefinition", ()):
                self.spend()
                value = definition.get("value")
                if (
                    not definition.get("computed") and definition.get("kind") in {None, "method"}
                    and isinstance(value, dict) and value.get("type") in _FUNCTIONS
                ):
                    index.setdefault(name(definition.get("key")), []).append(value)
            for prop in self.nodes_by_type.get("Property", ()):
                self.spend()
                value = prop.get("value")
                if (
                    not prop.get("computed") and prop.get("kind") in {None, "init"}
                    and isinstance(value, dict) and value.get("type") in _FUNCTIONS
                ):
                    index.setdefault(name(prop.get("key")), []).append(value)
            for assignment in self.nodes_by_type.get("AssignmentExpression", ()):
                self.spend()
                target = self.unwrap(assignment.get("left"))
                value = self.unwrap(assignment.get("right"))
                if (
                    isinstance(target, dict) and target.get("type") == "MemberExpression"
                    and not target.get("computed") and assignment.get("operator") == "="
                    and isinstance(value, dict) and value.get("type") in _FUNCTIONS
                ):
                    index.setdefault(name(target.get("property")), []).append(value)
            self._methods_by_name = index
        definitions = self._methods_by_name.get(method) or []
        return definitions[0] if len(definitions) == 1 else None

    def _heap_marked(
        self, read: Any, value: dict[str, Any], *, depth: int, stable: bool,
    ) -> StringProjection:
        """Project the value behind a member read, accounting for reachable object state."""
        heap_state = self.reads_heap_state(read)
        if heap_state and stable:
            return UNKNOWN_STRING
        projection = self.request_shape(value, depth=depth + 1, stable=stable)
        if heap_state and projection.shape_kind != "dynamic":
            return replace(projection, heap_state=True)
        return projection

    def builtin_method_state(
        self, constructor: str, method: str, *, receiver_kind: BuiltinReceiverKind,
    ) -> BuiltinMethodState:
        """What in-file code does to `<constructor>.prototype.<method>` (F02 §8.2).

        ``replaced``: a statically named write of that path -- for a method read through the
        global binding (``String.prototype.concat.call``) also of the constructor or its
        prototype. ``possible``: a write that may reach it -- a wildcard path through any
        spelling of the global object, a property definer, dynamic scope or code.
        ``intact``: neither. A method looked up on a primitive (``"".concat``) reaches
        ``%String.prototype%`` without the global binding: a possible write matters only
        when the file can obtain that object at all (`_builtin_prototype_exposure`, §8.1).
        An exposure that hands the prototype on as a value (`redefine(g[T].prototype, k, v)`)
        or reaches it without the global binding is itself a possible write: a write
        through that value is not a write of a global path.
        """
        effects = self._global_effect_index()
        possible = bool(self.dynamic_scope or effects["dynamic_code"] or constructor in effects["named"])
        path = (constructor, "prototype", method)
        written_paths = [written for written, _ in effects["writes"]]
        owner_writes = self.reference_write_sites.get(0, {})
        for root in (constructor, "*", ""):
            written_paths.extend(written for written, _ in owner_writes.get(root, ()))
        for written in written_paths:
            self.spend()
            if len(written) <= len(path) and all(
                part == expected or part == "*" for part, expected in zip(written, path, strict=False)
            ):
                if "*" not in written and (written == path or receiver_kind == "global_binding"):
                    return "replaced"
                possible = True
        exposure = self._builtin_prototype_exposure(constructor)
        if exposure == "escaped":
            return "possible"
        if not possible:
            return "intact"
        if receiver_kind == "primitive" and not (
            self.dynamic_scope or effects["dynamic_code"] or exposure != "none"
        ):
            return "intact"
        return "possible"

    def builtin_method_replaced(
        self, constructor: str, method: str, *, receiver_kind: BuiltinReceiverKind,
    ) -> bool:
        """Whether in-file code writes, or may write, `<constructor>.prototype.<method>`."""
        return self.builtin_method_state(constructor, method, receiver_kind=receiver_kind) != "intact"

    def _builtin_prototype_exposure(self, constructor: str) -> PrototypeExposure:
        """How the file can obtain `%<constructor>.prototype%` (F02 §8.1).

        The exposing expressions are `<constructor>.prototype` on a spelling of the global
        binding, a computed global read followed by `.prototype` (`g[k].prototype`),
        `<value>.constructor.prototype`, a `__proto__` read and `Object.getPrototypeOf` /
        `Reflect.getPrototypeOf`. ``read``: one of them occurs and only members of its value
        are read (`String.prototype.concat.call`, `Object.getPrototypeOf(o).constructor`).
        ``escaped``: one is written through outside the global path (`"".__proto__.concat = f`)
        or handed on as a value (`redefine(g[T].prototype, k, v)`), or the constructor itself
        escapes (`const S = String`): a write through that value is not a write of a global
        path, which `builtin_method_state` matches. ``none``: no exposing expression.
        """
        cached = self._prototype_exposure.get(constructor)
        if cached is not None:
            return cached
        exposure = self._find_prototype_exposure(constructor)
        self._prototype_exposure[constructor] = exposure
        return exposure

    def _find_prototype_exposure(self, constructor: str) -> PrototypeExposure:
        exposure: PrototypeExposure = "none"
        for node in self.nodes_by_type.get("MemberExpression", ()):
            self.spend()
            target, key, _ = self.member(node)
            target = self.unwrap(target)
            if key == "prototype":
                if self._reference(target) == (0, (constructor,)):
                    if self._escapes_as_value(node):
                        return "escaped"
                    exposure = "read"
                elif isinstance(target, dict) and target.get("type") == "MemberExpression":
                    _, inner, _ = self.member(target)
                    if inner in {"", "constructor", constructor}:
                        if self._prototype_value_use(node) == "escaped":
                            return "escaped"
                        exposure = "read"
            elif key == "__proto__":
                parent = self.parents.get(id(node), {})
                if not (parent.get("type") == "AssignmentExpression" and parent.get("left") is node):
                    if self._prototype_value_use(node) == "escaped":
                        return "escaped"
                    exposure = "read"
            elif key == constructor and self.is_global_object(target) and self._escapes_as_value(node):
                return "escaped"
        for call in self.nodes_by_type.get("CallExpression", ()):
            self.spend()
            _, key, _ = self.member(self.unwrap(call.get("callee")))
            if key == "getPrototypeOf" and any(
                not isinstance(argument, dict) or argument.get("type") not in _NON_PRIMITIVE_LITERALS
                for argument in call.get("arguments") or ()
            ):
                if self._prototype_value_use(call) == "escaped":
                    return "escaped"
                exposure = "read"
        for identifier in self.nodes_by_type.get("Identifier", ()):
            if name(identifier) != constructor:
                continue
            self.spend()
            if self._is_reference_identifier(identifier) and self._reference(identifier) == (0, (constructor,)) and (
                self._escapes_as_value(identifier)
            ):
                return "escaped"
        return exposure

    def _is_reference_identifier(self, node: dict[str, Any]) -> bool:
        """Whether an Identifier node reads a binding (not a property or key name)."""
        parent = self.parents.get(id(node), {})
        kind = parent.get("type")
        if kind == "MemberExpression" and parent.get("property") is node and not parent.get("computed"):
            return False
        if kind in {"Property", "MethodDefinition", "PropertyDefinition"} and parent.get("key") is node and not parent.get("computed"):
            return parent.get("shorthand") is True and parent.get("value") is node
        return kind not in {"LabeledStatement", "BreakStatement", "ContinueStatement"}

    def _prototype_value_use(self, node: dict[str, Any]) -> PrototypeExposure:
        """How an expression that may evaluate to a built-in prototype is used (F02 §8.1).

        ``read`` when only a member of its value is read; ``escaped`` when a member of it is
        written or deleted, or the value itself is handed on.
        """
        parent = self.parents.get(id(node), {})
        if parent.get("type") != "MemberExpression" or parent.get("object") is not node:
            return "escaped" if self._escapes_as_value(node) else "read"
        holder = self.parents.get(id(parent), {})
        holder_type = holder.get("type")
        written = (
            (holder_type == "AssignmentExpression" and holder.get("left") is parent)
            or (holder_type == "UpdateExpression" and holder.get("argument") is parent)
            or (
                holder_type == "UnaryExpression" and holder.get("operator") == "delete"
                and holder.get("argument") is parent
            )
        )
        return "escaped" if written else "read"

    def _escapes_as_value(self, node: dict[str, Any]) -> bool:
        """Whether a constructor reference is used as a value someone can inspect."""
        parent = self.parents.get(id(node), {})
        kind = parent.get("type")
        if kind in {"CallExpression", "NewExpression"} and parent.get("callee") is node:
            return False
        if kind == "MemberExpression" and parent.get("object") is node:
            # `<constructor>.prototype` is checked by the caller; other members are static.
            return False
        if kind == "BinaryExpression" and parent.get("operator") == "instanceof" and parent.get("right") is node:
            return False
        if kind == "UnaryExpression" and parent.get("operator") == "typeof":
            return False
        return not (kind == "AssignmentExpression" and parent.get("left") is node)

    def is_external_value(self, node: Any, *, depth: int = 0) -> bool:
        """Whether an expression reads a value that this file does not define.

        Environment and host configuration (`process.env.X`, `import.meta.env.X`,
        `window.__CONFIG__.api`), an imported binding, a parameter and instance state
        reached through `this` are supplied from outside. A local declaration is
        external only through its unique initializer or destructuring source. A value
        this file builds itself (a literal, a container, the result of a local
        function, a rewritten variable) is not.
        """
        self.spend()
        node = self.unwrap(node)
        if not isinstance(node, dict) or depth > 16:
            return False
        kind = node.get("type")
        if kind in {"ThisExpression", "MetaProperty"}:
            return True
        if kind == "MemberExpression":
            return self.is_external_value(node.get("object"), depth=depth + 1)
        if kind == "CallExpression":
            return self.is_external_value(node.get("callee"), depth=depth + 1)
        if kind == "LogicalExpression":
            return self.is_external_value(node.get("left"), depth=depth + 1)
        if kind != "Identifier":
            return False
        identifier = name(node)
        scope = self.scopes.get(id(node))
        if scope is None or not identifier:
            return False
        owner = scope.owner(identifier)
        if owner is None:
            return identifier not in {"undefined", "NaN", "Infinity"}
        definitions = owner.bindings.get(identifier) or []
        if len(definitions) != 1 or (id(owner), identifier) in self.writes:
            return False
        definition = definitions[0]
        if isinstance(definition, dict):
            return definition.get("type") not in _FUNCTIONS and self.is_external_value(
                definition, depth=depth + 1,
            )
        source = self.pattern_sources.get((id(owner), identifier))
        if source is not None:
            return self.is_external_value(source, depth=depth + 1)
        # A parameter, an import, a catch binding: no value is defined in this file.
        return True

    def _url_constructor_shape(
        self, node: dict[str, Any], *, depth: int, stable: bool = False,
    ) -> StringProjection:
        callee = self.unwrap(node.get("callee"))
        if not isinstance(callee, dict):
            return UNKNOWN_STRING
        owner, member, _ = self.member(callee)
        constructor = name(callee) if callee.get("type") == "Identifier" else member
        scope = self.scopes.get(id(callee))
        root = name(self.unwrap(owner)) if isinstance(owner, dict) else constructor
        if (
            constructor != "URL" or scope is None or scope.owner(root) is not None
            or (isinstance(owner, dict) and root not in _GLOBAL_OBJECT_NAMES)
        ):
            return UNKNOWN_STRING
        if self.callee_evidence(callee, absence_guards=True)[0] not in {"none", "guarded"}:
            # In-file code replaces or may replace the constructor.
            return UNKNOWN_STRING
        arguments = node.get("arguments") or []
        if not arguments or not isinstance(arguments[0], dict) or arguments[0].get("type") == "SpreadElement":
            return UNKNOWN_STRING
        target = self.request_shape(arguments[0], depth=depth + 1, stable=stable)
        if target.shape_kind == "dynamic":
            return target
        target = replace(target, builtins=True)
        if len(arguments) == 1:
            return target
        if target.value.startswith(("http://", "https://", "ws://", "wss://", "//", "/")):
            # An absolute reference keeps its own path; only the origin comes from the base.
            return target
        base = (
            self.request_shape(arguments[1], depth=depth + 1, stable=stable)
            if isinstance(arguments[1], dict) else UNKNOWN_STRING
        )
        if base.shape_kind == "dynamic" or has_location_token(base.value):
            # A page-location base is resolved per page by the location lane (F03-3).
            return target
        prefix = base.value if base.value.endswith("/") else base.value.rsplit("/", 1)[0] + "/"
        return StringProjection.compose([replace(base, value=prefix), target])

    # ---- in-file evidence about a global callee -----------------------------------------------

    def is_global_object(self, node: Any, *, depth: int = 0) -> bool:
        """Whether an expression syntactically denotes (an alias of) the global object."""
        self.spend()
        node = self.unwrap(node)
        if not isinstance(node, dict) or depth > 8:
            return False
        kind = node.get("type")
        if kind == "Identifier":
            identifier = name(node)
            scope = self.scopes.get(id(node))
            if scope is None:
                return False
            owner = scope.owner(identifier)
            if owner is None:
                return identifier in _GLOBAL_OBJECT_NAMES
            definitions = owner.bindings.get(identifier) or []
            if len(definitions) != 1 or (id(owner), identifier) in self.writes:
                return False
            definition = definitions[0]
            if isinstance(definition, dict):
                return definition.get("type") not in _FUNCTIONS and self.is_global_object(definition, depth=depth + 1)
            return self._parameter_argument_is_global(node, owner, identifier, depth=depth)
        if kind == "ThisExpression":
            return self._this_is_global(node, depth=depth)
        if kind == "MemberExpression" and not node.get("computed"):
            return name(node.get("property")) in _GLOBAL_OBJECT_MEMBERS and self.is_global_object(
                node.get("object"), depth=depth + 1,
            )
        if kind == "ConditionalExpression":
            return self.is_global_object(node.get("consequent"), depth=depth + 1) or self.is_global_object(
                node.get("alternate"), depth=depth + 1,
            )
        if kind == "LogicalExpression":
            return self.is_global_object(node.get("left"), depth=depth + 1) or self.is_global_object(
                node.get("right"), depth=depth + 1,
            )
        if kind == "CallExpression":
            # `Function("return this")()` and `new Function("return this")()`.
            factory = self.unwrap(node.get("callee"))
            if isinstance(factory, dict) and factory.get("type") in {"CallExpression", "NewExpression"}:
                source = factory.get("arguments") or []
                return (
                    name(self.unwrap(factory.get("callee"))) == "Function" and len(source) == 1
                    and isinstance(source[0], dict) and source[0].get("type") == "Literal"
                    and isinstance(source[0].get("value"), str) and "this" in source[0]["value"]
                )
        return False

    def _invocation(self, function: dict[str, Any]) -> tuple[dict[str, Any], str] | None:
        """The call that immediately invokes a function expression, with its dispatch form."""
        current = function
        for _ in range(8):
            parent = self.parents.get(id(current))
            if parent is None:
                return None
            kind = parent.get("type")
            if kind in _TRANSPARENT_EXPRESSIONS:
                current = parent
                continue
            if kind == "CallExpression" and parent.get("callee") is current:
                return parent, "direct"
            if kind == "MemberExpression" and parent.get("object") is current and not parent.get("computed"):
                dispatch = name(parent.get("property"))
                call = self.parents.get(id(parent), {})
                if dispatch in {"call", "apply"} and call.get("type") == "CallExpression" and call.get("callee") is parent:
                    return call, dispatch
            return None
        return None

    def parameter_position(self, node: Any) -> tuple[dict[str, Any], int] | None:
        """(function, index) of the plain parameter an identifier reads.

        Only a simple identifier parameter that is the binding's single, unwritten definition
        (no same-named `var`, no assignment anywhere) qualifies: its value is then exactly the
        argument at that position of each call.
        """
        node = self.unwrap(node)
        if not isinstance(node, dict) or node.get("type") != "Identifier":
            return None
        identifier = name(node)
        scope = self.scopes.get(id(node))
        owner = scope.owner(identifier) if scope is not None and identifier else None
        if (
            owner is None or not owner.function or owner.bindings.get(identifier) != [None]
            or (id(owner), identifier) in self.writes
        ):
            return None
        current = node
        for _ in range(512):
            self.spend()
            parent = self.parents.get(id(current))
            if parent is None:
                return None
            if parent.get("type") in _FUNCTIONS and self.scopes.get(id(parent)) is owner:
                for index, param in enumerate(parent.get("params") or []):
                    if isinstance(param, dict) and param.get("type") == "Identifier" and name(param) == identifier:
                        return parent, index
                return None
            current = parent
        return None

    def _bound_argument_text(self, node: Any) -> str:
        """The string literal an unwritten parameter of an immediately invoked function holds.

        ``""`` for anything else: a parameter of a function called elsewhere, a written one,
        or one whose argument is not a string literal.
        """
        position = self.parameter_position(node)
        if position is None:
            return ""
        argument = self.invocation_argument(*position)
        value = argument.get("value") if isinstance(argument, dict) and argument.get("type") == "Literal" else None
        return value if isinstance(value, str) else ""

    def invocation_argument(self, function: dict[str, Any], index: int) -> dict[str, Any] | None:
        """The argument an immediately invoked function receives at parameter ``index``.

        `(function(e){...})(x)` and `!function(e){...}(x)` bind `e` to `x`; `.call(thisArg, x)`
        shifts the position by one. `.apply(...)`, a spread before the position or a missing
        argument leave the parameter unknown.
        """
        invocation = self._invocation(function)
        if invocation is None:
            return None
        call, dispatch = invocation
        if dispatch == "apply":
            return None
        arguments: list[Any] = call.get("arguments") or []
        position = index + (1 if dispatch == "call" else 0)
        if position >= len(arguments) or any(
            not isinstance(argument, dict) or argument.get("type") == "SpreadElement"
            for argument in arguments[: position + 1]
        ):
            return None
        argument: dict[str, Any] = arguments[position]
        return argument

    def outer_parent(self, node: Any) -> tuple[Any, dict[str, Any] | None]:
        """``node`` with the syntax around it that never changes its value (parentheses, a type
        assertion, an optional chain), and the parent of that (None at the root)."""
        current = node
        for _ in range(32):
            parent = self.parents.get(id(current))
            if not isinstance(parent, dict):
                return current, None
            if parent.get("type") not in _TRANSPARENT_EXPRESSIONS:
                return current, parent
            current = parent
        return current, None

    def sole_callback_call(self, function: dict[str, Any]) -> dict[str, Any] | None:
        """The call that receives a function expression as its only argument (`f(function(){...})`)."""
        current = function
        for _ in range(8):
            parent = self.parents.get(id(current))
            if parent is None:
                return None
            if parent.get("type") in _TRANSPARENT_EXPRESSIONS:
                current = parent
                continue
            arguments = parent.get("arguments") or []
            if (
                parent.get("type") == "CallExpression" and parent.get("callee") is not current
                and len(arguments) == 1 and arguments[0] is current
            ):
                return parent
            return None
        return None

    def _parameter_argument_is_global(
        self, node: dict[str, Any], owner: SyntaxScope, identifier: str, *, depth: int,
    ) -> bool:
        current = node
        for _ in range(512):
            self.spend()
            parent = self.parents.get(id(current))
            if parent is None:
                return False
            if parent.get("type") in _FUNCTIONS and self.scopes.get(id(parent)) is owner:
                params = parent.get("params") or []
                index = next((
                    position for position, param in enumerate(params)
                    if isinstance(param, dict) and param.get("type") == "Identifier" and name(param) == identifier
                ), None)
                invocation = self._invocation(parent)
                if index is None or invocation is None:
                    return False
                call, dispatch = invocation
                arguments = call.get("arguments") or []
                if dispatch == "apply":
                    return True
                position = index + (1 if dispatch == "call" else 0)
                if any(isinstance(arg, dict) and arg.get("type") == "SpreadElement" for arg in arguments[:position + 1]):
                    return True
                return position < len(arguments) and self.is_global_object(arguments[position], depth=depth + 1)
            current = parent
        return False

    def _this_is_global(self, node: dict[str, Any], *, depth: int) -> bool:
        current = node
        for _ in range(512):
            self.spend()
            parent = self.parents.get(id(current))
            if parent is None:
                return True
            kind = parent.get("type")
            if kind in {"ClassBody", "ClassDeclaration", "ClassExpression"}:
                return False
            if kind in {"FunctionDeclaration", "FunctionExpression"}:
                invocation = self._invocation(parent)
                if invocation is None:
                    return False
                call, dispatch = invocation
                if dispatch == "direct":
                    # A sloppy plain call binds the global object.
                    return True
                arguments = call.get("arguments") or []
                return bool(arguments) and self.is_global_object(arguments[0], depth=depth + 1)
            current = parent
        return False

    def _constant_truthiness(self, node: Any, depth: int = 0) -> bool | None:
        """Truthiness of a condition that is the same on every evaluation, else None.

        Constant are: a primitive literal, `void <literal>`, a negation, a short-circuit
        or an equality of constants, and a binding that this file declares once with a
        constant initializer and never writes (see `_constant_binding_truthiness`). Each
        expression is folded once per session, to a bounded depth.
        """
        node = self.unwrap(node)
        if not isinstance(node, dict) or depth > _CONSTANT_CONDITION_DEPTH:
            return None
        identity = id(node)
        if identity in self._constant_conditions:
            return self._constant_conditions[identity]
        self.spend()
        result = self._fold_truthiness(node, depth)
        self._constant_conditions[identity] = result
        return result

    def _fold_truthiness(self, node: dict[str, Any], depth: int) -> bool | None:
        kind = node.get("type")
        if kind == "Literal" and "regex" not in node and "bigint" not in node:
            value = node.get("value")
            if value is None or isinstance(value, (bool, int, float, str)):
                return bool(value) and not (isinstance(value, float) and math.isnan(value))
            return None
        if kind == "UnaryExpression":
            if node.get("operator") == "void":
                argument = self.unwrap(node.get("argument"))
                return False if isinstance(argument, dict) and argument.get("type") == "Literal" else None
            if node.get("operator") == "!":
                inner = self._constant_truthiness(node.get("argument"), depth + 1)
                return None if inner is None else not inner
            return None
        if kind == "Identifier":
            return self._constant_binding_truthiness(node, depth)
        if kind == "LogicalExpression":
            operator = node.get("operator")
            if operator not in {"&&", "||"}:
                return None
            left = self._constant_truthiness(node.get("left"), depth + 1)
            if left is None:
                return None
            if (operator == "||" and left) or (operator == "&&" and not left):
                # `<truthy> || x` and `<falsy> && x` never evaluate their right operand.
                return left
            return self._constant_truthiness(node.get("right"), depth + 1)
        if kind == "BinaryExpression" and node.get("operator") in {"===", "!==", "==", "!="}:
            left_value = self._constant_primitive(node.get("left"), depth + 1)
            right_value = self._constant_primitive(node.get("right"), depth + 1)
            if left_value is None or right_value is None:
                return None
            if left_value[0] == right_value[0]:
                equal = left_value[0] in {"null", "undefined"} or (
                    left_value[1] == right_value[1]
                    and not (left_value[0] == "number" and math.isnan(left_value[1]))
                )
            elif node["operator"] in {"===", "!=="}:
                equal = False
            elif {left_value[0], right_value[0]} == {"null", "undefined"}:
                equal = True
            else:
                # A loose comparison of different types coerces: not folded.
                return None
            return equal if node["operator"] in {"===", "=="} else not equal
        return None

    def _constant_primitive(self, node: Any, depth: int) -> tuple[str, Any] | None:
        """(type, value) of a primitive constant: a literal, `void <literal>`, `undefined`,
        or a binding that holds one of these for its whole life."""
        node = self.unwrap(node)
        if not isinstance(node, dict) or depth > _CONSTANT_CONDITION_DEPTH:
            return None
        self.spend()
        kind = node.get("type")
        if kind == "Literal" and "regex" not in node and "bigint" not in node:
            value = node.get("value")
            if value is None:
                return "null", None
            if isinstance(value, bool):
                return "boolean", value
            if isinstance(value, (int, float)):
                return "number", float(value)
            if isinstance(value, str):
                return "string", value
            return None
        if kind == "UnaryExpression" and node.get("operator") == "void":
            argument = self.unwrap(node.get("argument"))
            if isinstance(argument, dict) and argument.get("type") == "Literal":
                return "undefined", None
            return None
        if kind != "Identifier":
            return None
        scope = self.scopes.get(id(node))
        if scope is None or self.dynamic_scope:
            return None
        if scope.owner(name(node)) is None:
            return ("undefined", None) if name(node) == "undefined" else None
        initial = self._constant_initializer(node)
        return None if initial is None else self._constant_primitive(initial, depth + 1)

    def is_module(self) -> bool:
        """Whether the file is an ES module: its top-level bindings are private to it."""
        return any(
            self.nodes_by_type.get(kind) for kind in (
                "ImportDeclaration", "ExportNamedDeclaration", "ExportDefaultDeclaration",
                "ExportAllDeclaration",
            )
        )

    def _single_declaration(
        self, node: dict[str, Any],
    ) -> tuple[str, dict[str, Any], SyntaxScope] | None:
        """(kind, initializer, owner scope) of a variable declared once and never written.

        Dynamic scope (`with`, direct `eval`) can redirect or assign any name: no binding
        is single under it.
        """
        if self.dynamic_scope:
            return None
        identifier = name(node)
        scope = self.scopes.get(id(node))
        owner = scope.owner(identifier) if scope is not None and identifier else None
        if owner is None:
            return None
        definitions = owner.bindings.get(identifier) or []
        if len(definitions) != 1 or (id(owner), identifier) in self.writes:
            return None
        initial = definitions[0]
        if not isinstance(initial, dict):
            return None
        value: dict[str, Any] = initial
        declarator = self.parents.get(id(value))
        if (
            not isinstance(declarator, dict) or declarator.get("type") != "VariableDeclarator"
            or declarator.get("init") is not value
        ):
            return None
        declaration = self.parents.get(id(declarator))
        if not isinstance(declaration, dict) or declaration.get("type") != "VariableDeclaration":
            return None
        kind = declaration.get("kind")
        if kind not in {"const", "let", "var"}:
            return None
        return str(kind), value, owner

    def _constant_initializer(self, node: dict[str, Any]) -> dict[str, Any] | None:
        """Initializer of a `const` or `let` that holds one value for its whole life.

        A read before the declaration ran throws, so the value is the initializer's
        wherever a read completes. A script's top-level `let` lives in the global lexical
        environment, where another script can assign it, and is excluded. `var` is handled
        by `_constant_binding_truthiness`.
        """
        declaration = self._single_declaration(node)
        if declaration is None:
            return None
        kind, initial, owner = declaration
        if kind == "var" or (kind == "let" and owner is self.root_scope and not self.is_module()):
            return None
        return initial

    def _constant_binding_truthiness(self, node: dict[str, Any], depth: int) -> bool | None:
        """Truthiness of a binding that this file declares once and never writes.

        `const` and `let` hold their initializer wherever a read completes. A `var` is
        `undefined` until its declaration runs: a falsy initializer makes it falsy either
        way, a truthy one only where the declaration provably ran before the read. A
        script's top-level `var` and `let` are writable by other scripts and are never
        constant.
        """
        scope = self.scopes.get(id(node))
        if scope is None or self.dynamic_scope:
            return None
        if scope.owner(name(node)) is None:
            # The non-writable value properties of the global object.
            return {"undefined": False, "NaN": False, "Infinity": True}.get(name(node))
        declaration = self._single_declaration(node)
        if declaration is None:
            return None
        kind, initial, owner = declaration
        if kind != "const" and owner is self.root_scope and not self.is_module():
            return None
        value = self._constant_truthiness(initial, depth + 1)
        if value is None or kind in {"const", "let"} or not value:
            return value
        return True if self._declaration_ran_before(initial, node) else None

    def _declaration_ran_before(self, initial: dict[str, Any], read: dict[str, Any]) -> bool:
        """Whether a `var` declaration is a statement of the function body (or program)
        that also holds the read, textually before it and outside any nested function."""
        declaration = self.parents.get(id(self.parents.get(id(initial), {})), {})
        container = self.parents.get(id(declaration))
        if not isinstance(container, dict):
            return False
        if container.get("type") == "BlockStatement":
            holder = self.parents.get(id(container))
            if (
                not isinstance(holder, dict) or holder.get("type") not in _FUNCTIONS
                or holder.get("body") is not container
            ):
                return False
        elif container.get("type") != "Program":
            return False
        declared, used = span(declaration), span(read)
        if declared is None or used is None or declared[1] > used[0]:
            return False
        current = read
        for _ in range(4_096):
            self.spend()
            parent = self.parents.get(id(current))
            if parent is None or parent.get("type") in _FUNCTIONS:
                return False
            if parent is container:
                return True
            current = parent
        return False

    def _always_exits(self, statement: Any, *, depth: int = 0) -> bool:
        """Whether no path runs what follows ``statement`` in its list.

        A label, a loop and a `switch` can end a `break` inside them, so they count as passable.
        """
        if not isinstance(statement, dict):
            return False
        kind = statement.get("type")
        if kind in {"ReturnStatement", "ThrowStatement", "BreakStatement", "ContinueStatement"}:
            return True
        if kind not in {"BlockStatement", "IfStatement", "TryStatement"}:
            return False
        cached = self._exiting_statements.get(id(statement))
        if cached is not None or depth > 64:
            return bool(cached)
        self.spend()

        def exits(part: Any) -> bool:
            return self._always_exits(part, depth=depth + 1)

        if kind == "BlockStatement":
            result = any(map(exits, statement.get("body") or ()))
        elif kind == "IfStatement":
            result = exits(statement.get("consequent")) and exits(statement.get("alternate"))
        else:
            handler = statement.get("handler")
            result = exits(statement.get("finalizer")) or exits(statement.get("block")) and (
                handler is None or exits((handler or {}).get("body"))
            )
        self._exiting_statements[id(statement)] = result
        return result

    def _follows_exit(self, block: dict[str, Any], statement: dict[str, Any]) -> bool:
        """Whether a statement comes after an unconditional exit of its own statement list."""
        cached = self._block_exits.get(id(block))
        if cached is None:
            statements = block.get("consequent" if block.get("type") == "SwitchCase" else "body") or []
            positions: dict[int, int] = {}
            first_exit: int | None = None
            if isinstance(statements, list):
                for position, item in enumerate(statements):
                    self.spend()
                    if not isinstance(item, dict):
                        continue
                    positions[id(item)] = position
                    if first_exit is None and self._always_exits(item):
                        first_exit = position
            cached = (positions, first_exit)
            self._block_exits[id(block)] = cached
        known_positions, exit_position = cached
        own_position = known_positions.get(id(statement))
        return exit_position is not None and own_position is not None and own_position > exit_position

    def is_dead(self, node: dict[str, Any]) -> bool:
        """Syntactically proven unreachability: a constant branch or a suffix after an exit."""
        chain: list[int] = []
        current = node
        dead = False
        for _ in range(4_096):
            self.spend()
            identity = id(current)
            cached = self._dead_nodes.get(identity)
            if cached is not None:
                dead = cached
                break
            chain.append(identity)
            parent = self.parents.get(identity)
            if parent is None:
                break
            kind = parent.get("type")
            if kind in {"IfStatement", "ConditionalExpression"} and current is not parent.get("test"):
                decision = self._constant_truthiness(parent.get("test"))
                if decision is not None and current is parent.get("alternate" if decision else "consequent"):
                    dead = True
                    break
            elif kind == "LogicalExpression" and current is parent.get("right"):
                decision = self._constant_truthiness(parent.get("left"))
                operator = parent.get("operator")
                if decision is not None and (
                    (operator == "&&" and not decision) or (operator == "||" and decision)
                ):
                    dead = True
                    break
            elif kind in {"WhileStatement", "ForStatement"} and (
                current is parent.get("body")
                or (kind == "ForStatement" and current is parent.get("update"))
            ):
                if parent.get("test") is not None and self._constant_truthiness(parent.get("test")) is False:
                    dead = True
                    break
            elif kind in {"BlockStatement", "Program", "SwitchCase", "StaticBlock"}:
                if current.get("type") != "FunctionDeclaration" and self._follows_exit(parent, current):
                    dead = True
                    break
            current = parent
        for identity in chain:
            self._dead_nodes[identity] = dead
        return dead

    def _global_relative_path(self, target: Any) -> tuple[str, ...] | None:
        """Path of a member write below the global object, through a declared alias."""
        target = self.unwrap(target)
        keys: list[str] = []
        current = target
        for _ in range(24):
            self.spend()
            if not isinstance(current, dict) or current.get("type") != "MemberExpression":
                break
            prop = current.get("property") or {}
            if current.get("computed"):
                projected = self.project(prop)
                keys.append(projected.value if projected is not None else self._bound_argument_text(prop))
            else:
                keys.append(name(prop))
            current = self.unwrap(current.get("object"))
        if not keys or not isinstance(current, dict):
            return None
        root = self._alias_global_path(current)
        if root is None:
            return None
        return (*root, *reversed([key or "*" for key in keys]))

    def _alias_global_path(self, node: dict[str, Any]) -> tuple[str, ...] | None:
        """Global-relative path that a write root denotes through a declaration.

        Empty for (an alias of) the global object. `("XMLHttpRequest", "prototype")` for
        `P` after `var P = XMLHttpRequest.prototype`: a unique, unwritten declaration
        whose initializer is a statically named global path. A name used directly is not
        an alias; its writes are indexed under the global owner already.
        """
        if self.is_global_object(node):
            return ()
        if node.get("type") != "Identifier":
            return None
        scope = self.scopes.get(id(node))
        if scope is None or scope.owner(name(node)) is None:
            return None
        origin = self.declaration_origin(node)
        if origin is node or origin.get("type") not in {"Identifier", "MemberExpression"}:
            return None
        reference = self._reference(origin)
        if reference is None or reference[0] != 0 or not reference[1] or "*" in reference[1]:
            return None
        return reference[1]

    def _global_effect_index(self) -> dict[str, Any]:
        """File-wide writes that reach the global object without naming it directly."""
        if self._global_effects is not None:
            return self._global_effects
        writes: list[tuple[tuple[str, ...], dict[str, Any]]] = []
        dynamic_code = False
        named: set[str] = set()
        for owner, groups in self.reference_write_sites.items():
            if owner == 0:
                continue
            for sites in groups.values():
                for _, target in sites:
                    self.spend()
                    if isinstance(target, dict) and target.get("type") == "MemberExpression":
                        relative = self._global_relative_path(target)
                        if relative is not None:
                            writes.append((relative, target))
        for kind in ("AssignmentExpression", "UpdateExpression", "UnaryExpression"):
            for write in self.nodes_by_type.get(kind, ()):
                self.spend()
                if kind == "UnaryExpression" and write.get("operator") != "delete":
                    continue
                for leaf in self.pattern_targets(write.get("left", write.get("argument"))):
                    root = leaf
                    for _ in range(24):
                        if root.get("type") != "MemberExpression":
                            break
                        root = self.unwrap(root.get("object")) or {}
                    if leaf.get("type") == "MemberExpression" and root.get("type") == "ThisExpression":
                        relative = self._global_relative_path(leaf)
                        if relative is not None:
                            writes.append((relative, leaf))
        for kind in ("CallExpression", "NewExpression"):
            for call in self.nodes_by_type.get(kind, ()):
                self.spend()
                arguments = [arg for arg in call.get("arguments") or [] if isinstance(arg, dict)]
                callee = self.unwrap(call.get("callee"))
                callee_name = name(callee) if isinstance(callee, dict) and callee.get("type") == "Identifier" else ""
                owner, member, _ = self.member(callee)
                indirect_eval = (
                    kind == "CallExpression" and isinstance(call.get("callee"), dict)
                    and call["callee"].get("type") != "Identifier"
                    and (callee_name == "eval" or (member == "eval" and self.is_global_object(owner)))
                )
                if (callee_name == "Function" and self.scopes[id(callee)].owner("Function") is None) or indirect_eval:
                    if any(arg.get("type") != "Literal" or not isinstance(arg.get("value"), str) for arg in arguments):
                        dynamic_code = True
                    else:
                        # Literal program text can still assign a global by name.
                        named.update(
                            found for arg in arguments
                            for found in re.findall(r"[A-Za-z_$][A-Za-z0-9_$]{0,63}", arg["value"][:MAX_VALUE])
                        )
                    continue
                if kind != "CallExpression" or not arguments:
                    continue
                definer = self._definer_call(call)
                if definer is not None:
                    target_node, key = definer
                    # `Object.assign` writes the fields of every source bag and
                    # `Object.defineProperties` the fields of its descriptor map; a bag
                    # without static fields may write any key.
                    keys: list[str] = [key or "*"]
                    bags = (
                        arguments[1:] if member == "assign"
                        else arguments[1:2] if member == "defineProperties" else []
                    )
                    if bags:
                        keys = []
                        for bag in bags:
                            fields, uncertain = self.object_fields(bag)
                            if uncertain and not fields:
                                keys.append("*")
                            keys.extend(fields)
                    prefix: tuple[str, ...] | None = None
                    if self.is_global_object(target_node):
                        prefix = ()
                    else:
                        relative = self._global_relative_path(target_node)
                        reference = self._reference(target_node)
                        if relative is not None:
                            prefix = relative
                        elif reference is not None and reference[0] == 0:
                            prefix = reference[1]
                    if prefix is not None:
                        writes.extend(((*prefix, written), call) for written in keys)
                    continue
                if any(self.is_global_object(arg) for arg in arguments):
                    named.update(
                        arg["value"] for arg in arguments
                        if arg.get("type") == "Literal" and isinstance(arg.get("value"), str) and len(arg["value"]) <= 64
                    )
        self._global_effects = {"writes": writes, "dynamic_code": dynamic_code, "named": named}
        return self._global_effects

    def _same_reference(self, left: Any, right: Any) -> bool:
        """Same statically named reference, also across `fetch` and `window.fetch` spellings."""
        if self._same_reference_syntax(left, right):
            return True
        first, second = self._reference(left), self._reference(right)
        return first is not None and first == second and "*" not in first[1] and bool(first[1])

    def existence_test(self, test: Any, target: dict[str, Any]) -> bool | None:
        """What a true test says about a reference: it exists, it is missing, or nothing (None).

        `X`, `typeof X === "function"`, `X != null` and `"x" in G` say that it exists; `!X`,
        `typeof X === "undefined"`, `typeof X > "u"` and `X == null` that it is missing.
        """
        self.spend()
        test = self.unwrap(test)
        if not isinstance(test, dict):
            return None
        kind, operator = test.get("type"), test.get("operator")
        if kind == "UnaryExpression" and operator == "!":
            inner = self.existence_test(test.get("argument"), target)
            return None if inner is None else not inner
        if kind == "LogicalExpression" and operator == "&&":
            left = self.existence_test(test.get("left"), target)
            return left if left is not None else self.existence_test(test.get("right"), target)
        if kind == "BinaryExpression" and operator == "in":
            owner, member, _ = self.member(target)
            key = self.project(test.get("left"))
            return True if (
                key is not None and bool(member) and key.value == member
                and isinstance(owner, dict) and self._same_reference(self.unwrap(test.get("right")), owner)
            ) else None
        if kind == "BinaryExpression" and operator in {"==", "===", "!=", "!==", "<", ">"}:
            equal = operator in {"==", "==="}
            for value, other, compared in (
                (test.get("left"), test.get("right"), operator),
                (test.get("right"), test.get("left"), {"<": ">", ">": "<"}.get(str(operator), operator)),
            ):
                value, other = self.unwrap(value), self.unwrap(other)
                if not isinstance(value, dict) or not isinstance(other, dict):
                    continue
                if (
                    value.get("type") == "UnaryExpression" and value.get("operator") == "typeof"
                    and self._same_reference(self.unwrap(value.get("argument")), target)
                    and other.get("type") == "Literal" and isinstance(other.get("value"), str)
                ):
                    if compared in {"<", ">"}:
                        return compared == "<" if other["value"] == "u" else None
                    if other["value"] == "undefined":
                        return not equal
                    return equal if other["value"] == "function" else (True if equal else None)
                if compared not in {"<", ">"} and self._same_reference(value, target) and (
                    (other.get("type") == "Literal" and other.get("value") is None and "regex" not in other)
                    or name(other) == "undefined"
                    or (other.get("type") == "UnaryExpression" and other.get("operator") == "void")
                ):
                    return not equal
            return None
        return True if self._same_reference(test, target) else None

    def is_absence_guarded_write(self, target: Any) -> bool:
        """A default that only runs when the written global is missing (polyfill shape)."""
        if not isinstance(target, dict):
            return False
        written: dict[str, Any] = target
        assignment = self.parents.get(id(written), {})
        if assignment.get("type") != "AssignmentExpression" or assignment.get("left") is not written:
            return False
        operator = assignment.get("operator")
        if operator in {"||=", "??="}:
            return True
        if operator != "=":
            return False
        value = self.unwrap(assignment.get("right"))
        if (
            isinstance(value, dict) and value.get("type") == "LogicalExpression"
            and value.get("operator") in {"||", "??"}
            and self._same_reference(self.unwrap(value.get("left")), written)
        ):
            return True
        current: dict[str, Any] = assignment
        for _ in range(16):
            self.spend()
            parent = self.parents.get(id(current))
            if parent is None:
                return False
            kind = parent.get("type")
            if kind == "LogicalExpression" and parent.get("right") is current:
                if parent.get("operator") in {"||", "??"}:
                    return self._same_reference(self.unwrap(parent.get("left")), written)
                return bool(
                    parent.get("operator") == "&&" and self.existence_test(parent.get("left"), written) is False
                )
            if kind == "IfStatement":
                return bool(
                    parent.get("consequent") is current
                    and self.existence_test(parent.get("test"), written) is False
                )
            if kind not in _TRANSPARENT_EXPRESSIONS and kind not in {
                "ExpressionStatement", "BlockStatement", "SequenceExpression",
            }:
                return False
            current = parent
        return False

    def callee_evidence(
        self, reference_node: Any, *, absence_guards: bool = False, factory_guards: bool = False,
    ) -> tuple[str, bool]:
        """Classify in-file evidence that a callee reference may be replaced.

        ``explicit``: every statically named write to the reference stores a value that
        does not reach what it replaces (a proven negative). ``ambiguous``: a computed
        write, dynamic scope or code, a named helper call or a write through `top` /
        `parent` / `frames` that may target it, or a statically named replacement that
        still reaches the original (an interceptor, a wrapper, a restore). ``guarded``:
        only missing-value defaults or the guarded framework factory. ``none``: no in-file
        evidence at all. The flag reports that a guarded framework factory was seen.
        """
        collected = self._callee_write_candidates(reference_node)
        if collected is None:
            return "ambiguous", False
        reference, candidates, ambiguous = collected
        return self._write_evidence(
            reference, candidates, ambiguous,
            absence_guards=absence_guards, factory_guards=factory_guards,
        )

    def alias_evidence(self, node: Any) -> str:
        """`callee_evidence` of a variable read as an alias of its value (`f = fetch; f(u)`).

        The straight-line writes that decide the value (`_straight_line_value`) are no evidence
        against it; every other write is.
        """
        collected = self._callee_write_candidates(node)
        if collected is None:
            return "ambiguous"
        reference, candidates, ambiguous = collected
        identifier = name(node)
        owner = self.scopes[id(node)].owner(identifier) or self.root_scope
        _, followed = self._straight_writes.get((id(owner), identifier)) or (None, ())
        values = {id(value) for _, value in followed}
        candidates = [
            (path, target) for path, target in candidates
            if path != (identifier,) or id(self._written_value(target, identifier)) not in values
        ]
        return self._write_evidence(
            reference, candidates, ambiguous, absence_guards=False, factory_guards=False,
        )[0]

    def replacement_reaches_original(self, reference_node: Any) -> bool:
        """Whether this file replaces a callee reference only with values that reach it.

        True when there is at least one statically named replacement and every one of
        them still reaches the original (an interceptor, a wrapper, a restore) while no
        other in-file evidence (a computed write, dynamic scope or code) exists. A call of
        the replaced name then reaches the network primitive through the replacement.
        """
        collected = self._callee_write_candidates(reference_node)
        if collected is None:
            return False
        reference, candidates, ambiguous = collected
        explicit, reaching, ambiguous, _, _ = self._write_flags(
            reference, candidates, ambiguous, absence_guards=True, factory_guards=False,
        )
        return reaching and not explicit and not ambiguous

    def _callee_write_candidates(
        self, reference_node: Any,
    ) -> tuple[tuple[int, tuple[str, ...]], list[tuple[tuple[str, ...], Any]], bool] | None:
        """(reference, candidate writes, in-file ambiguity) of a callee reference."""
        reference = self._reference(reference_node)
        if reference is None:
            return None
        owner, path = reference
        ambiguous = self.dynamic_scope
        candidates: list[tuple[tuple[str, ...], Any]] = []
        # A script's top-level `var` / function binding and the global object's property of its
        # name are one reference: the writes of either spelling are evidence about the other.
        shared = bool(path) and (owner in (0, id(self.root_scope))) and self.global_object_binding(path[0])
        if owner == 0 or shared:
            effects = self._global_effect_index()
            ambiguous = (
                ambiguous or bool(effects["dynamic_code"])
                or bool(path and path[0] in effects["named"])
                or self._written_through_related_global(path)
            )
            candidates.extend(
                (written_path, target) for written_path, target in effects["writes"]
                if owner == 0 or not self._writes_own_binding(written_path, target, path[0])
            )
        for target in self.direct_write_sites(reference_node):
            written = self._reference(target)
            candidates.append((written[1] if written is not None else ("*",), target))
        if shared and owner == 0:
            candidates.extend(self._binding_writes(path[0]))
        elif shared:
            for target in self._write_sites(0, path):
                written = self._reference(target)
                written_path = written[1] if written is not None else ("*",)
                if not self._writes_own_binding(written_path, target, path[0]):
                    candidates.append((written_path, target))
        return reference, candidates, ambiguous

    def _writes_own_binding(self, written_path: tuple[str, ...], target: Any, identifier: str) -> bool:
        """Whether a write through the global object stores a top-level binding's own value back
        (`window.api = api`), which replaces nothing. A stand-in for a missing value does not
        change that (`var fetch = window.fetch || polyfill`)."""
        if written_path != (identifier,):
            return False
        value = self.unwrap(self._written_value(target, identifier))
        if isinstance(value, dict) and value.get("type") == "LogicalExpression" and value.get("operator") in {"||", "??"}:
            value = self.unwrap(value.get("left"))
        found = self._reference(value) if isinstance(value, dict) else None
        return found in ((id(self.root_scope), (identifier,)), (0, (identifier,)))

    def _binding_writes(self, identifier: str) -> list[tuple[tuple[str, ...], Any]]:
        """A global-object binding's writes and its declarations that store a value, as writes of
        the global path of its name (`var fetch = g` and `function fetch(){}` replace `window.fetch`;
        `var fetch;` and `var fetch = window.fetch`, which stores the property's own value back,
        keep it)."""
        found = [
            (written_path, target)
            for written_path, target in self.reference_write_sites.get(id(self.root_scope), {}).get(
                identifier, (),
            )
            if not self._writes_own_binding(written_path, target, identifier)
        ]
        for definition in self.root_scope.bindings.get(identifier) or ():
            self.spend()
            if not isinstance(definition, dict):
                continue
            if definition.get("type") == "FunctionDeclaration":
                found.append(((identifier,), definition))
                continue
            declarator = self.parents.get(id(definition))
            if (
                isinstance(declarator, dict) and declarator.get("type") == "VariableDeclarator"
                and declarator.get("init") is definition and isinstance(declarator.get("id"), dict)
                and not self._writes_own_binding((identifier,), declarator["id"], identifier)
            ):
                found.append(((identifier,), declarator["id"]))
        return found

    def global_path_evidence(self, path: tuple[str, ...], *, minimum: int = 1) -> str:
        """Write evidence about a statically named global path, by any spelling.

        `("XMLHttpRequest", "prototype", "open")` is written by `XMLHttpRequest.prototype.open
        = f`, through an alias of the prototype, by a property definer, and by a wildcard
        or whole-object write on the way. Only writes of at least `minimum` components
        count, so the evidence about a shorter path (the constructor itself) stays with
        its own query. The answer is one of the `callee_evidence` classes; dynamic scope
        and dynamic code are left to the query about the constructor.
        """
        candidates: list[tuple[tuple[str, ...], Any]] = list(self._global_effect_index()["writes"])
        owner_writes = self.reference_write_sites.get(0, {})
        for root in (path[0], "*", ""):
            candidates.extend(owner_writes.get(root, ()))
        return self._write_evidence(
            (0, path), candidates, False, absence_guards=True, factory_guards=False,
            minimum=minimum,
        )[0]

    def _written_through_related_global(self, path: tuple[str, ...]) -> bool:
        """Whether `top`, `parent` or `frames` is written on this global path.

        Each is the global object of this or of a related browsing context: such a write
        may replace the global of this file, and may leave it alone.
        """
        if not path:
            return False
        owner_writes = self.reference_write_sites.get(0, {})
        for related in _POSSIBLE_GLOBAL_OBJECT_NAMES:
            for written_path, _ in owner_writes.get(related, ()):
                self.spend()
                tail = written_path[1:]
                if tail and len(tail) <= len(path) and all(
                    written == expected or written == "*"
                    for written, expected in zip(tail, path, strict=False)
                ):
                    return True
        return False

    def _write_evidence(
        self, reference: tuple[int, tuple[str, ...]], candidates: list[tuple[tuple[str, ...], Any]],
        ambiguous: bool, *, absence_guards: bool, factory_guards: bool, minimum: int = 0,
    ) -> tuple[str, bool]:
        """Classify the candidate writes that target a reference or a prefix of it."""
        explicit, reaching, ambiguous, guarded, guarded_factory = self._write_flags(
            reference, candidates, ambiguous,
            absence_guards=absence_guards, factory_guards=factory_guards, minimum=minimum,
        )
        if reaching:
            # An interceptor or a restore keeps the request: in-file doubt, not a negative.
            return "ambiguous", guarded_factory
        if explicit:
            return "explicit", guarded_factory
        if ambiguous:
            return "ambiguous", guarded_factory
        return ("guarded" if guarded or guarded_factory else "none"), guarded_factory

    def _write_flags(
        self, reference: tuple[int, tuple[str, ...]], candidates: list[tuple[tuple[str, ...], Any]],
        ambiguous: bool, *, absence_guards: bool, factory_guards: bool, minimum: int = 0,
    ) -> tuple[bool, bool, bool, bool, bool]:
        """(explicit, reaching, ambiguous, guarded, guarded factory) of the candidate writes."""
        _, path = reference
        explicit = reaching = guarded = guarded_factory = False
        factory_reference = factory_guards and reference == (0, ("$fetch",))
        for written_path, target in candidates:
            self.spend()
            if len(written_path) > len(path) or len(written_path) < minimum or not all(
                written == expected or written == "*" or expected == "*"
                for written, expected in zip(written_path, path, strict=False)
            ):
                continue
            if factory_reference:
                basis = self.guarded_factory_write(target, reference)
                if basis == "default":
                    continue
                if basis == "factory":
                    guarded_factory = True
                    continue
            if "*" in written_path:
                ambiguous = True
            elif absence_guards and self.is_absence_guarded_write(target):
                guarded = True
            elif self._replacement_reaches_original(target, written_path, reference):
                reaching = True
            else:
                explicit = True
        return explicit, reaching, ambiguous, guarded, guarded_factory

    def _replacement_reaches_original(
        self, target: Any, written_path: tuple[str, ...], reference: tuple[int, tuple[str, ...]],
    ) -> bool:
        """Whether a statically named replacement still reaches what it replaces.

        An interceptor or a wrapper (`window.fetch = (...a) => original(...a)`, a `Proxy`,
        `.bind`, a subclass, a later restore) names the original that it stands in for,
        directly or through a declared alias. A value that does not, and a write whose
        value this file does not spell (a destructuring target), replaces it.
        """
        key = (id(target), reference)
        cached = self._reaching_writes.get(key)
        if cached is not None:
            return cached
        value = self._written_value(target, written_path[-1] if written_path else "")
        reaches = value is not None and self._mentions_reference(
            value, reference, max(len(written_path), 1),
        )
        self._reaching_writes[key] = reaches
        return reaches

    def _written_value(self, target: Any, key: str) -> dict[str, Any] | None:
        """The expression a statically named write stores, when it stores an expression.

        None for a write that stores a primitive (an arithmetic compound assignment, an
        update, a `delete`) and for one whose value is not written at the target (a
        destructuring or loop target, a definer without a literal descriptor).
        """
        if not isinstance(target, dict):
            return None
        if target.get("type") == "CallExpression":
            return self._defined_value(target, key)
        parent = self.parents.get(id(target))
        if (
            isinstance(parent, dict) and parent.get("type") == "AssignmentExpression"
            and parent.get("left") is target and parent.get("operator") in {"=", "&&=", "||=", "??="}
        ):
            value = parent.get("right")
            return value if isinstance(value, dict) else None
        if isinstance(parent, dict) and parent.get("type") == "VariableDeclarator" and parent.get("id") is target:
            # A script's top-level `var` declaration writes the global property of its name.
            value = parent.get("init")
            return value if isinstance(value, dict) else None
        return None

    def _defined_value(self, call: dict[str, Any], key: str) -> dict[str, Any] | None:
        """The value expression that a property-defining intrinsic call stores under `key`."""
        owner, method, _ = self.member(self.unwrap(call.get("callee")))
        receiver = name(self.unwrap(owner))
        arguments = [
            argument if isinstance(argument, dict) and argument.get("type") != "SpreadElement" else None
            for argument in call.get("arguments") or []
        ]

        def descriptor(node: Any) -> dict[str, Any] | None:
            fields, uncertain = self.object_fields(node) if isinstance(node, dict) else ({}, True)
            if uncertain:
                return None
            # An accessor is searched as the value: what its getter returns comes from it.
            return fields.get("value") or fields.get("get")

        if (receiver, method) in {("Object", "defineProperty"), ("Reflect", "defineProperty")}:
            return descriptor(arguments[2]) if len(arguments) > 2 else None
        if (receiver, method) == ("Reflect", "set"):
            return arguments[2] if len(arguments) > 2 else None
        if (receiver, method) == ("Object", "assign"):
            found: dict[str, Any] | None = None
            for bag in arguments[1:]:
                fields, _ = self.object_fields(bag) if bag is not None else ({}, True)
                found = fields.get(key, found)
            return found
        if (receiver, method) == ("Object", "defineProperties"):
            fields, uncertain = self.object_fields(arguments[1]) if len(arguments) > 1 else ({}, True)
            return None if uncertain else descriptor(fields.get(key))
        return None

    def _mentions_reference(
        self, node: dict[str, Any], reference: tuple[int, tuple[str, ...]], minimum: int,
    ) -> bool:
        """Whether an expression names a reference, a prefix of it of at least `minimum`
        components, or a declared alias of one (followed three declarations deep).

        The search is bounded; an expression too large to clear counts as naming it, so a
        bound never turns a request into a proven negative.
        """
        owner, path = reference
        pending: list[tuple[Any, int]] = [(node, 0)]
        followed: set[int] = set()
        visited = 0
        while pending:
            item, depth = pending.pop()
            if isinstance(item, list):
                pending.extend((child, depth) for child in item)
                continue
            if not isinstance(item, dict) or "type" not in item:
                continue
            visited += 1
            if visited > _REPLACEMENT_SCAN_NODES:
                return True
            self.spend()
            kind = item.get("type")
            if kind in {"Identifier", "MemberExpression"}:
                found = self._reference(item)
                if (
                    found is not None and found[0] == owner
                    and minimum <= len(found[1]) <= len(path) and found[1] == path[:len(found[1])]
                ):
                    return True
            if kind == "Identifier":
                scope = self.scopes.get(id(item))
                binding_owner = scope.owner(name(item)) if scope is not None else None
                if binding_owner is None or depth >= 3:
                    continue
                source = self.pattern_sources.get((id(binding_owner), name(item)))
                if owner == 0 and source is not None and self.is_global_object(source):
                    # `const {fetch: original} = window`: a destructured global.
                    return True
                initial = self.initializer(item)
                if isinstance(initial, dict) and id(initial) not in followed:
                    followed.add(id(initial))
                    pending.append((initial, depth + 1))
                continue
            for field_name, child in item.items():
                if field_name in {"loc", "range", "raw"} or not isinstance(child, (dict, list)):
                    continue
                if field_name == "property" and kind == "MemberExpression" and not item.get("computed"):
                    continue
                if field_name == "key" and not item.get("computed") and kind in {
                    "Property", "MethodDefinition", "PropertyDefinition", "ClassProperty",
                }:
                    continue
                pending.append((child, depth))
        return False

    def _decoder_reference(self, callee: Any) -> dict[str, Any] | None:
        """The callee itself when it is the global base64 decoder or one of its call helpers.

        Accepted: `atob`, `<global object>.atob`, and `.call` / `.apply` / `.bind` on either.
        """
        callee = self.unwrap(callee)
        if not isinstance(callee, dict):
            return None
        root: Any = callee
        if (
            root.get("type") == "MemberExpression" and not root.get("computed")
            and name(root.get("property")) in {"call", "apply", "bind"}
        ):
            root = self.unwrap(root.get("object"))
        if not isinstance(root, dict):
            return None
        if root.get("type") == "Identifier":
            scope = self.scopes.get(id(root))
            if name(root) == "atob" and scope is not None and scope.owner("atob") is None:
                return callee
            return None
        if root.get("type") == "MemberExpression":
            owner, member, _ = self.member(root)
            if member == "atob" and self.is_global_object(owner):
                return callee
        return None

    def reads_replaced_decode(self, node: Any) -> bool:
        """Whether a request target is read from a base64 decode that this file replaces.

        Followed, within a small bound: wrappers, a unique declaration, a call (its callee,
        or the declaration of a callee alias such as `const decode = atob.bind(null)`),
        concatenation, template and branch operands, and a member read of an in-file array
        or object literal. The decode counts as replaced when the file writes the decoder
        reference explicitly or ambiguously (an assignment to `atob` or to one of its call
        helpers other than a missing-value default, dynamic scope or code), or writes the
        literal that stores its result.
        """
        pending: list[tuple[Any, bool]] = [(node, False)]
        for _ in range(64):
            if not pending:
                return False
            self.spend()
            current, storage_written = pending.pop()
            current = self.unwrap(current)
            if not isinstance(current, dict):
                continue
            kind = current.get("type")
            if kind == "CallExpression":
                callee = self.unwrap(current.get("callee"))
                reference = self._decoder_reference(callee)
                if reference is None and isinstance(callee, dict) and callee.get("type") == "Identifier":
                    alias = self.unwrap(self.initializer(callee))
                    if isinstance(alias, dict):
                        reference = self._decoder_reference(
                            alias.get("callee") if alias.get("type") == "CallExpression" else alias
                        )
                if reference is not None and (
                    storage_written
                    # A missing-value default (a polyfill) is not a replacement.
                    or self.callee_evidence(reference, absence_guards=True)[0] in {"explicit", "ambiguous"}
                ):
                    return True
            elif kind == "Identifier":
                pending.append((self.initializer(current), storage_written))
            elif kind == "MemberExpression":
                holder = self.unwrap(current.get("object"))
                literal = self.unwrap(self.initializer(holder)) if isinstance(holder, dict) else None
                if isinstance(literal, dict) and literal.get("type") in {"ArrayExpression", "ObjectExpression"}:
                    written = storage_written or self.has_direct_write(current)
                    members = literal.get("elements") or literal.get("properties") or []
                    pending.extend(
                        (member.get("value") if member.get("type") == "Property" else member, written)
                        for member in members[:32] if isinstance(member, dict)
                    )
            elif kind == "BinaryExpression" and current.get("operator") == "+":
                pending.extend(((current.get("left"), storage_written), (current.get("right"), storage_written)))
            elif kind == "TemplateLiteral":
                pending.extend((part, storage_written) for part in (current.get("expressions") or [])[:32])
            elif kind in {"ConditionalExpression", "LogicalExpression"}:
                pending.extend(
                    (current.get(key), storage_written)
                    for key in ("consequent", "alternate", "left", "right") if key in current
                )
        return False

    def member(self, node: Any) -> tuple[Any, str, bool]:
        if not isinstance(node, dict) or node.get("type") != "MemberExpression":
            return None, "", False
        prop = node.get("property")
        if not node.get("computed"):
            return node.get("object"), name(prop), False
        value = self.project(prop)
        return node.get("object"), value.value if value else "", bool(value and value.conditional)

    def _decoder_function(self, node: Any, depth: int = 0) -> dict[str, Any] | None:
        self.spend()
        if not isinstance(node, dict) or depth > 16:
            return None
        if node.get("type") == "Identifier":
            owner = self.scopes[id(node)].owner(name(node))
            definitions = owner.bindings[name(node)] if owner else []
            if len(definitions) == 1 and isinstance(definitions[0], dict):
                value = definitions[0]
                if value.get("type") == "FunctionDeclaration":
                    # The only admitted decoder shape self-replaces. Its identity
                    # is still a conditional declaration projection, not a value.
                    return value
                if owner and (id(owner), name(node)) not in self.writes:
                    return self._decoder_function(value, depth + 1)
        return None

    @staticmethod
    def _body(node: Any) -> list[dict[str, Any]]:
        body = node.get("body") if isinstance(node, dict) else None
        return body.get("body", []) if isinstance(body, dict) else []

    @staticmethod
    def _declaration(node: Any) -> tuple[str, Any]:
        if isinstance(node, dict) and node.get("type") == "VariableDeclaration":
            declarations = node.get("declarations") or []
            if len(declarations) == 1:
                return name(declarations[0].get("id")), declarations[0].get("init")
        return "", None

    def _constant_number(self, node: Any) -> float | None:
        self.spend()
        if not isinstance(node, dict):
            return None
        if node.get("type") == "Literal" and type(node.get("value")) in {int, float}:
            value = float(node["value"])
            return value if math.isfinite(value) and abs(value) <= 2**53 else None
        if node.get("type") == "UnaryExpression" and node.get("operator") in {"+", "-"}:
            arg = node.get("argument") or {}
            if arg.get("type") == "Literal" and type(arg.get("value")) in {int, float}:
                argument = self._constant_number(arg)
                return argument * (-1 if node["operator"] == "-" else 1) if argument is not None else None
        return None

    def _index_decoders(self) -> None:
        tables = {}
        functions = self.nodes_by_type.get("FunctionDeclaration", ())
        for function in functions:
            self.spend()
            body = self._body(function)
            if len(body) != 3 or function.get("params") or function.get("async") or function.get("generator"):
                continue
            table_name, array = self._declaration(body[0])
            assignment = body[1].get("expression") or {}
            replacement = assignment.get("right") or {}
            replacement_body = self._body(replacement)
            returned = body[2].get("argument") or {}
            elements = array.get("elements") if isinstance(array, dict) and array.get("type") == "ArrayExpression" else None
            if (
                table_name and isinstance(elements, list) and 1 <= len(elements) <= 512
                and all(isinstance(e, dict) and e.get("type") == "Literal" and isinstance(e.get("value"), str) and len(e["value"]) <= MAX_VALUE for e in elements)
                and assignment.get("type") == "AssignmentExpression" and assignment.get("operator") == "="
                and name(assignment.get("left")) == name(function.get("id"))
                and replacement.get("type") == "FunctionExpression" and not replacement.get("params")
                and not replacement.get("async") and not replacement.get("generator")
                and len(replacement_body) == 1 and replacement_body[0].get("type") == "ReturnStatement"
                and name(replacement_body[0].get("argument")) == table_name
                and body[2].get("type") == "ReturnStatement" and returned.get("type") == "CallExpression"
                and name(returned.get("callee")) == name(function.get("id")) and not returned.get("arguments")
            ):
                tables[id(function)] = (function, tuple(elements))
        for function in functions:
            self.spend()
            body = self._body(function)
            if len(body) != 2 or body[1].get("type") != "ReturnStatement":
                continue
            array_name, get_table = self._declaration(body[0])
            sequence = body[1].get("argument") or {}
            parts = sequence.get("expressions") or []
            if sequence.get("type") != "SequenceExpression" or len(parts) != 2 or not isinstance(get_table, dict):
                continue
            table_function = self._decoder_function(get_table.get("callee"))
            assignment = parts[0]
            replacement = assignment.get("right") or {}
            inner = self._body(replacement)
            params = replacement.get("params") or []
            if (
                id(table_function) not in tables or get_table.get("type") != "CallExpression" or get_table.get("arguments")
                or assignment.get("type") != "AssignmentExpression" or assignment.get("operator") != "="
                or name(assignment.get("left")) != name(function.get("id"))
                or replacement.get("type") != "FunctionExpression" or len(inner) != 3 or not params
                or any(p.get("type") != "Identifier" for p in params)
                or function.get("async") or function.get("generator")
                or replacement.get("async") or replacement.get("generator")
                or parts[1].get("type") != "CallExpression" or parts[1].get("optional")
                or name(parts[1].get("callee")) != name(function.get("id"))
                or [name(a) for a in parts[1].get("arguments") or []] != [name(p) for p in function.get("params") or []]
                or any(p.get("type") != "Identifier" for p in function.get("params") or [])
            ):
                continue
            adjustment = inner[0].get("expression") or {}
            subtract = adjustment.get("right") or {}
            result_name, access = self._declaration(inner[1])
            base = self._constant_number(subtract.get("right"))
            if (
                adjustment.get("type") != "AssignmentExpression" or adjustment.get("operator") != "="
                or name(adjustment.get("left")) != name(params[0])
                or subtract.get("type") != "BinaryExpression" or subtract.get("operator") != "-"
                or name(subtract.get("left")) != name(params[0]) or base is None or not base.is_integer()
                or not isinstance(access, dict) or access.get("type") != "MemberExpression" or not access.get("computed")
                or name(access.get("object")) != array_name or name(access.get("property")) != name(params[0])
                or inner[2].get("type") != "ReturnStatement" or name(inner[2].get("argument")) != result_name
            ):
                continue
            table_function, entries = tables[id(table_function)]
            table_name = name(table_function.get("id"))
            rotation = self._rotation(function, table_function, entries, int(base))
            if rotation is not None:
                self.decoders[id(function)] = _Decoder(table_name, entries, int(base), rotation)

    def _rotation(self, decoder: dict[str, Any], table_function: dict[str, Any], entries: tuple[dict[str, Any], ...], base: int) -> int | None:
        candidates = []
        for call in self.nodes_by_type.get("CallExpression", ()):
            self.spend()
            args = call.get("arguments") or []
            fn = call.get("callee") or {}
            if fn.get("type") != "FunctionExpression" or len(args) != 2 or self._decoder_function(args[0]) is not table_function:
                continue
            target = self._constant_number(args[1])
            params = fn.get("params") or []
            if target is None or len(params) != 2 or any(p.get("type") != "Identifier" for p in params):
                continue
            body = self._body(fn)
            if len(body) != 2 or body[0].get("type") != "VariableDeclaration" or body[1].get("type") != "WhileStatement":
                continue
            loop_test = body[1].get("test") or {}
            truthy = loop_test.get("type") == "Literal" and loop_test.get("value") is True
            if loop_test.get("type") == "UnaryExpression" and loop_test.get("operator") == "!":
                inner_test = loop_test.get("argument") or {}
                array_test = inner_test.get("argument") or {}
                truthy = inner_test.get("type") == "UnaryExpression" and inner_test.get("operator") == "!" and array_test.get("type") == "ArrayExpression" and not array_test.get("elements")
            if not truthy or fn.get("async") or fn.get("generator") or len(body[0].get("declarations") or []) != 2:
                continue
            aliases = {}
            for decl in body[0].get("declarations") or []:
                aliases[name(decl.get("id"))] = decl.get("init") or {}
            decoder_aliases = {k for k, v in aliases.items() if self._decoder_function(v) is decoder}
            array_aliases = {k for k, v in aliases.items() if v.get("type") == "CallExpression" and name(v.get("callee")) == name(params[0]) and not v.get("arguments")}
            loop_body = self._body(body[1])
            if len(loop_body) != 1 or loop_body[0].get("type") != "TryStatement" or not decoder_aliases or len(array_aliases) != 1:
                continue
            trial = loop_body[0]
            statements = (trial.get("block") or {}).get("body") or []
            if len(statements) != 2 or statements[1].get("type") != "IfStatement" or trial.get("finalizer"):
                continue
            checksum_name, arithmetic = self._declaration(statements[0])
            branch = statements[1]
            test = branch.get("test") or {}
            if (
                test.get("type") != "BinaryExpression" or test.get("operator") != "==="
                or name(test.get("left")) != checksum_name or name(test.get("right")) != name(params[1])
                or (branch.get("consequent") or {}).get("type") != "BreakStatement"
                or (branch.get("consequent") or {}).get("label")
            ):
                continue
            array_alias = next(iter(array_aliases))
            catch_body = ((trial.get("handler") or {}).get("body") or {}).get("body") or []
            if not self._is_rotation(branch.get("alternate"), array_alias) or len(catch_body) != 1 or not self._is_rotation(catch_body[0], array_alias):
                continue
            matches = []
            for rotation in range(len(entries)):
                value = self._checksum(arithmetic, decoder_aliases, entries, base, rotation)
                if value == target:
                    matches.append(rotation)
            if len(matches) != 1:
                return None
            candidates.append(matches[0])
        return candidates[0] if len(candidates) == 1 else None

    def _is_rotation(self, statement: Any, array: str) -> bool:
        if not isinstance(statement, dict):
            return False
        call = statement.get("expression") or {}
        owner, method, _ = self.member(call.get("callee"))
        args = call.get("arguments") or []
        if call.get("type") != "CallExpression" or name(owner) != array or method != "push" or len(args) != 1:
            return False
        shifted = args[0]
        owner, method, _ = self.member(shifted.get("callee"))
        return shifted.get("type") == "CallExpression" and name(owner) == array and method == "shift" and not shifted.get("arguments")

    def _checksum(self, node: Any, aliases: set[str], entries: tuple[dict[str, Any], ...], base: int, rotation: int, depth: int = 0) -> float | None:
        self.spend()
        if not isinstance(node, dict) or depth > 32:
            return None
        constant = self._constant_number(node)
        if constant is not None:
            return constant
        kind = node.get("type")
        if kind == "CallExpression" and name(node.get("callee")) == "parseInt":
            if self.scopes[id(node)].owner("parseInt") is not None or (id(self.root_scope), "parseInt") in self.writes:
                return None
            args = node.get("arguments") or []
            if len(args) != 1 or not isinstance(args[0], dict):
                return None
            decoded = args[0]
            indices = decoded.get("arguments") or []
            if decoded.get("type") != "CallExpression" or name(decoded.get("callee")) not in aliases or len(indices) != 1:
                return None
            index = self._constant_number(indices[0])
            if index is None or not index.is_integer() or not 0 <= int(index) - base < len(entries):
                return None
            value = entries[(int(index) - base + rotation) % len(entries)]["value"].lstrip(" \t\r\n\f\v")
            # A narrow decimal-prefix projection; hexadecimal and unusual whitespace
            # are deliberately unsupported instead of borrowing Python semantics.
            prefix = re.match(r"^[+-]?[0-9]+", value)
            if not prefix or re.match(r"^[+-]?0[xX]", value):
                return None
            number = float(prefix.group())
            return number if math.isfinite(number) and abs(number) <= 2**53 else None
        if kind == "UnaryExpression" and node.get("operator") in {"+", "-"}:
            value = self._checksum(node.get("argument"), aliases, entries, base, rotation, depth + 1)
            return value * (-1 if node["operator"] == "-" else 1) if value is not None else None
        if kind == "BinaryExpression" and node.get("operator") in {"+", "-", "*", "/"}:
            left = self._checksum(node.get("left"), aliases, entries, base, rotation, depth + 1)
            right = self._checksum(node.get("right"), aliases, entries, base, rotation, depth + 1)
            if left is None or right is None:
                return None
            try:
                result = {"+": lambda: left + right, "-": lambda: left - right, "*": lambda: left * right, "/": lambda: left / right}[node["operator"]]()
            except (ValueError, OverflowError, ZeroDivisionError):
                return None
            return result if math.isfinite(result) and abs(result) <= 2**53 else None
        return None


# Marks an omitted source-bound view (``None`` is a real answer: no bound view exists).
NOT_GIVEN: Any = object()


def _authenticated_syntax_root(
    ir: IntermediateRepresentation, context: AnalysisContext, analysis: Any,
    view: Any = NOT_GIVEN,
) -> dict[str, Any] | None:
    """Return the source-authenticated AST root that syntax facts may be built from.

    The answer is kept per context: every consumer asks for the same root, and the cap
    fallback below parses the whole source to produce it.
    A caller that already holds the source-bound view of this analysis passes it in.
    """
    key = (id(ir.raw_ast), id(analysis), context.file_hash, context.source_content)
    cache = context.__dict__.get("_authenticated_syntax_root_cache")
    if isinstance(cache, tuple) and len(cache) == 2 and cache[0] == key:
        cached = cache[1]
        if cached is None or isinstance(cached, dict):
            return cached
    authenticated = _authenticate_syntax_root(ir, context, analysis, view)
    context.__dict__["_authenticated_syntax_root_cache"] = (key, authenticated)
    return authenticated


def analysis_cap_recorded(context: AnalysisContext, phase: str, reasons: frozenset[str]) -> bool:
    """Whether the shared static analysis recorded one of its own caps for this input."""
    events = context.metadata.get("analysis_incomplete")
    return isinstance(events, list) and any(
        type(event) is dict and event.get("phase") == phase and event.get("reason") in reasons
        for event in events
    )


STATIC_ANALYSIS_CAPS = frozenset({"ast_node_cap", "ast_work_cap"})
SOURCE_VIEW_CAPS = frozenset({"source_bound_ir_work_cap"})


def source_view_capped(context: AnalysisContext) -> bool:
    """Whether the source-bound IR view of this input ended at its own work cap."""
    return analysis_cap_recorded(context, "source_bound_ir_validation", SOURCE_VIEW_CAPS)


def _authenticate_syntax_root(
    ir: IntermediateRepresentation, context: AnalysisContext, analysis: Any, view: Any,
) -> dict[str, Any] | None:
    """The authenticated root, or None after recording why the index has no root (F02 §6.2)."""
    root = ir.raw_ast
    if not isinstance(root, dict):
        record_syntax_unavailable(context, "raw_ast_missing")
        return None
    if analysis.source_binding_valid:
        if view is NOT_GIVEN:
            view = source_bound_ir_view(ir, context, analysis=analysis)
        if view is not None and not view.partial:
            return root
        # The view validates the IR lists against the tree. When its own work cap ended
        # that validation, the syntax is taken from the sealed source below instead.
        if not source_view_capped(context):
            record_syntax_unavailable(
                context, "source_view_missing" if view is None else "source_view_partial",
            )
            return None
    elif not analysis_cap_recorded(context, "static_atob_authority", STATIC_ANALYSIS_CAPS):
        record_syntax_unavailable(context, "source_binding_invalid")
        return None
    # An execution-analysis cap must not erase independently parseable source syntax.
    # The old diagnostic remains, and no raw IR node is used below. A cap event only
    # admits this fallback; the fresh parse supplies its facts.
    source = context.source_content
    if not isinstance(source, str) or ir.file_hash != context.file_hash:
        record_syntax_unavailable(context, "source_unavailable")
        return None
    payload = source.encode("utf-8", errors="surrogatepass")
    if len(payload) > MAX_SOURCE_BYTES:
        record_syntax_incomplete(context, "syntax_source_byte_limit")
        return None
    if root.get(AST_SOURCE_SHA256_METADATA_KEY) != hashlib.sha256(payload).hexdigest():
        record_syntax_unavailable(context, "source_hash_mismatch")
        return None
    try:
        parsed = parse_js(source)
    except Exception:
        record_syntax_incomplete(context, "syntax_source_parse_failed")
        return None
    if not parsed.success or parsed.partial or not isinstance(parsed.ast, dict):
        record_syntax_incomplete(context, "syntax_source_parse_incomplete")
        return None
    return parsed.ast


def source_syntax(ir: IntermediateRepresentation, context: AnalysisContext) -> SourceSyntax | None:
    """Return a new consumer session over the syntax index of this input.

    Every call starts a session with its own query allowance (`SourceSyntax.session`):
    a consumer obtains its facts once and keeps them for its whole pass.
    """
    index = syntax_index(ir, context)
    return None if index is None else index.session()


def syntax_index(
    ir: IntermediateRepresentation, context: AnalysisContext, *,
    analysis: Any = None, view: Any = NOT_GIVEN,
) -> SourceSyntax | None:
    """The one syntax index of this input, built once per context under its own allowance.

    Consumers do not query the index itself: they take a session from it, so the index
    never carries one consumer's spent work or cached answers over to another.

    ``analysis`` and ``view`` are the caller's static analysis and source-bound view of
    this same input. Both are validated against the whole AST on every lookup, so a
    caller that holds them passes them in instead of having them looked up again.
    """
    if analysis is None:
        analysis = public_static_analysis(ir, context)
    # Only the raw AST's own partiality disables the index (F02 §6.2): the index is built from
    # the tree, so a fact-table bound of the IR never decides it. Every None answer below
    # leaves an `analysis_incomplete` event -- the request lanes it feeds are never lost silently.
    root = ir.raw_ast
    if not isinstance(root, dict):
        record_syntax_unavailable(context, "raw_ast_missing")
        return None
    if root.get("regex_fallback"):
        record_syntax_unavailable(context, "regex_fallback")
        return None
    if root.get("partial"):
        record_syntax_unavailable(context, "partial_ast")
        return None
    cache = context.__dict__.get("_source_syntax_cache")
    key = (id(root), id(analysis), context.file_hash, context.source_content)
    if isinstance(cache, tuple) and len(cache) == 2 and cache[0] == key:
        cached = cache[1]
        if cached is None or isinstance(cached, SourceSyntax):
            return cached
    authenticated = _authenticated_syntax_root(ir, context, analysis, view)
    if authenticated is None:
        return None
    try:
        result = SourceSyntax(authenticated)
    except SyntaxBudgetExceeded as error:
        record_syntax_incomplete(context, str(error))
        result = None
    context.__dict__["_source_syntax_cache"] = (key, result)
    return result


def record_syntax_incomplete(context: AnalysisContext, reason: str) -> None:
    event = {"component": "source_syntax", "phase": "syntax_inventory", "reason": reason, "partial_results": True}
    events = context.metadata.setdefault("analysis_incomplete", [])
    if isinstance(events, list) and event not in events:
        events.append(event)


# Why `syntax_index` had no root to build from (`syntax_index_unavailable:<cause>`, F02 §6.2).
# A cap of the index itself keeps recording its own reason (`syntax_node_inventory`, ...).
SYNTAX_INDEX_UNAVAILABLE_PREFIX = "syntax_index_unavailable:"
SYNTAX_INDEX_UNAVAILABLE_CAUSES = frozenset({
    "raw_ast_missing", "regex_fallback", "partial_ast", "source_view_missing",
    "source_view_partial", "source_binding_invalid", "source_unavailable", "source_hash_mismatch",
})
SYNTAX_INDEX_UNAVAILABLE_REASONS = frozenset(
    SYNTAX_INDEX_UNAVAILABLE_PREFIX + cause for cause in SYNTAX_INDEX_UNAVAILABLE_CAUSES
)


def record_syntax_unavailable(context: AnalysisContext, cause: str) -> None:
    """Record that the syntax index has no authenticated root for this input."""
    if cause not in SYNTAX_INDEX_UNAVAILABLE_CAUSES:
        raise ValueError(f"unregistered syntax index cause: {cause}")
    record_syntax_incomplete(context, SYNTAX_INDEX_UNAVAILABLE_PREFIX + cause)
