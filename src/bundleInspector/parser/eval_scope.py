"""Bounded sloppy direct-eval scope analysis."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import InitVar, dataclass, field
from typing import Any, Literal

from bundleInspector.parser.js_parser import parse_js

__all__ = [
    "DirectEvalVarBindingAnalysis",
    "analyze_sloppy_direct_eval_var_bindings",
    "sloppy_direct_eval_var_bindings",
]

DirectEvalVarBindingKind = Literal[
    "no_eval",
    "exact",
    "unresolved",
    "invalid",
    "limit_exhausted",
]
EvalCompletionOutcome = Literal["normal", "throw"]


@dataclass(frozen=True, slots=True)
class _FrozenEvalMapping:
    items: tuple[tuple[str, object], ...] = field(repr=False)


@dataclass(frozen=True, slots=True)
class _FrozenEvalSequence:
    items: tuple[object, ...] = field(repr=False)


def _freeze_eval_program_value(value: object) -> object:
    if isinstance(value, dict):
        items: list[tuple[str, object]] = []
        for key, child in value.items():
            if not isinstance(key, str):
                raise TypeError("eval Program keys must be strings")
            items.append((key, _freeze_eval_program_value(child)))
        return _FrozenEvalMapping(tuple(items))
    if isinstance(value, list):
        return _FrozenEvalSequence(tuple(_freeze_eval_program_value(child) for child in value))
    if value is None or type(value) in {bool, int, float, str}:
        return value
    raise TypeError("eval Program contains an unsupported value")


def _thaw_eval_program_value(value: object) -> object:
    if isinstance(value, _FrozenEvalMapping):
        return {key: _thaw_eval_program_value(child) for key, child in value.items}
    if isinstance(value, _FrozenEvalSequence):
        return [_thaw_eval_program_value(child) for child in value.items]
    return value


class _AuthenticatedEvalProgram:
    """Opaque immutable holder for one parser-authenticated eval Program."""

    __slots__ = ("_root",)
    _root: _FrozenEvalMapping

    def __init__(self, program: dict[str, Any]) -> None:
        root = _freeze_eval_program_value(program)
        if not isinstance(root, _FrozenEvalMapping):
            raise TypeError("eval Program projection must be a mapping")
        object.__setattr__(self, "_root", root)

    def __setattr__(self, name: str, value: object) -> None:
        del name, value
        raise AttributeError("authenticated eval Program is immutable")

    def __repr__(self) -> str:
        return "<authenticated-eval-program>"

    def __deepcopy__(self, memo: dict[int, object]) -> _AuthenticatedEvalProgram:
        del memo
        return self

    def materialize(self) -> dict[str, Any]:
        materialized = _thaw_eval_program_value(self._root)
        if not isinstance(materialized, dict):
            raise TypeError("authenticated eval Program projection is invalid")
        return materialized


@dataclass(frozen=True, slots=True)
class DirectEvalVarBindingAnalysis:
    """One bounded classification of a possible direct-eval argument."""

    kind: DirectEvalVarBindingKind
    names: frozenset[str] = frozenset()
    bare_writes: frozenset[str] = frozenset()
    global_member_writes: frozenset[tuple[str, str]] = frozenset()
    possible_bare_writes: frozenset[str] = frozenset()
    possible_global_member_writes: frozenset[tuple[str, str]] = frozenset()
    completion_outcomes: frozenset[EvalCompletionOutcome] = frozenset()
    has_unknown_effects: bool = False
    _authenticated_program: _AuthenticatedEvalProgram | None = field(
        default=None,
        repr=False,
        compare=False,
    )
    _completion_outcomes_explicit: InitVar[bool] = False

    def __post_init__(self, _completion_outcomes_explicit: bool) -> None:
        if _completion_outcomes_explicit or self.completion_outcomes:
            return
        if self.kind == "no_eval":
            object.__setattr__(self, "completion_outcomes", frozenset({"normal"}))
        elif self.kind == "invalid":
            object.__setattr__(self, "completion_outcomes", frozenset({"throw"}))
        elif self.kind in {"limit_exhausted", "unresolved"}:
            object.__setattr__(
                self,
                "completion_outcomes",
                frozenset({"normal", "throw"}),
            )
            object.__setattr__(self, "has_unknown_effects", True)
        elif self.kind == "exact":
            object.__setattr__(self, "completion_outcomes", frozenset({"normal"}))


def _materialize_authenticated_eval_program(
    analysis: DirectEvalVarBindingAnalysis,
) -> dict[str, Any] | None:
    """Return a fresh private Program only for an exact parser-authenticated analysis."""

    projection = analysis._authenticated_program
    if analysis.kind != "exact" or projection is None:
        return None
    return projection.materialize()


def _uninitialized_eval_var_names(
    analysis: DirectEvalVarBindingAnalysis,
) -> frozenset[str] | None:
    """Prove an eval body consists solely of var declarations without initializers."""
    if (
        analysis.kind != "exact" or not analysis.names or analysis.has_unknown_effects
        or analysis.bare_writes or analysis.possible_bare_writes
        or analysis.global_member_writes or analysis.possible_global_member_writes
        or analysis.completion_outcomes != frozenset({"normal"})
    ):
        return None
    program = _materialize_authenticated_eval_program(analysis)
    statements = program.get("body") if isinstance(program, dict) else None
    if not isinstance(statements, list) or not statements:
        return None
    names: set[str] = set()
    for statement in statements:
        if (
            not isinstance(statement, dict)
            or statement.get("type") != "VariableDeclaration" or statement.get("kind") != "var"
        ):
            return None
        declarations = statement.get("declarations")
        if not isinstance(declarations, list) or not declarations:
            return None
        for declaration in declarations:
            target = declaration.get("id") if isinstance(declaration, dict) else None
            if (
                not isinstance(declaration, dict) or declaration.get("init") is not None
                or not isinstance(target, dict) or target.get("type") != "Identifier"
                or not isinstance(target.get("name"), str)
            ):
                return None
            names.add(target["name"])
    return frozenset(names) if names == analysis.names else None


_FUNCTION_OR_CLASS_BODIES = frozenset(
    {
        "ArrowFunctionExpression",
        "ClassDeclaration",
        "ClassExpression",
        "FunctionExpression",
    }
)

_NORMAL = frozenset({"normal"})
_UNKNOWN = object()
_UNDEFINED = object()
_TDZ = object()
_OPTIONAL_SHORT_CIRCUIT = object()
_REGEXP_VALUE = object()
_MAX_STATIC_CALL_DEPTH = 64
_MAX_STATIC_LOOP_ITERATIONS = 64
_JSX_OR_TYPED_NODE_PREFIXES = ("JSX", "TS")
_MODULE_DECLARATIONS = frozenset(
    {
        "ExportAllDeclaration",
        "ExportDefaultDeclaration",
        "ExportNamedDeclaration",
        "ImportDeclaration",
    }
)
_FUNCTION_NODES = frozenset(
    {
        "ArrowFunctionExpression",
        "FunctionDeclaration",
        "FunctionExpression",
    }
)
_LOOP_NODES = frozenset(
    {
        "DoWhileStatement",
        "ForInStatement",
        "ForOfStatement",
        "ForStatement",
        "WhileStatement",
    }
)


@dataclass(frozen=True, slots=True)
class _HostValue:
    name: str


@dataclass(frozen=True, slots=True)
class _IntrinsicValue:
    name: str


@dataclass(frozen=True, slots=True)
class _ObjectValue:
    properties: tuple[tuple[str, object], ...]
    complete: bool


@dataclass(frozen=True, slots=True)
class _ArrayValue:
    elements: tuple[object, ...]


@dataclass(frozen=True, slots=True)
class _ChoiceValue:
    values: tuple[object, ...]


@dataclass(frozen=True, slots=True)
class _FunctionValue:
    node: dict[str, Any]
    closure: _Environment
    strict: bool


@dataclass(frozen=True, slots=True)
class _ClassValue:
    pass


@dataclass(frozen=True, slots=True)
class _BigIntValue:
    value: str


@dataclass(frozen=True, slots=True)
class _AccessorValue:
    getter: _FunctionValue | None
    setter: _FunctionValue | None


@dataclass(slots=True)
class _Binding:
    value: object
    initialized: bool
    mutable: bool


@dataclass(frozen=True, slots=True)
class _EffectState:
    bare_writes: frozenset[str]
    global_member_writes: frozenset[tuple[str, str]]
    possible_bare_writes: frozenset[str]
    possible_global_member_writes: frozenset[tuple[str, str]]
    has_unknown_effects: bool


@dataclass(frozen=True, slots=True)
class _ExpressionResult:
    value: object = _UNKNOWN
    outcomes: frozenset[str] = _NORMAL


@dataclass(frozen=True, slots=True)
class _Reference:
    kind: Literal[
        "bare",
        "binding",
        "global_member",
        "object_member",
        "other",
        "possible_global_member",
    ]
    name: str | None = None
    host: str | None = None
    possible_hosts: tuple[str, ...] = ()
    property_name: str | None = None
    owner: object = _UNKNOWN


@dataclass(frozen=True, slots=True)
class _FlowResult:
    outcomes: frozenset[str] = _NORMAL
    return_value: object = _UNKNOWN


class _Environment:
    def __init__(
        self,
        parent: _Environment | None = None,
        *,
        strict: bool | None = None,
    ) -> None:
        self.parent = parent
        self.strict: bool = parent.strict if strict is None and parent is not None else bool(strict)
        self.bindings: dict[str, _Binding] = {}

    def declare(
        self,
        name: str,
        value: object = _UNKNOWN,
        *,
        initialized: bool = True,
        mutable: bool = True,
        replace: bool = True,
    ) -> None:
        if replace or name not in self.bindings:
            self.bindings[name] = _Binding(value, initialized, mutable)

    def resolve(self, name: str) -> object:
        current: _Environment | None = self
        while current is not None:
            if name in current.bindings:
                binding = current.bindings[name]
                return binding.value if binding.initialized else _TDZ
            current = current.parent
        return _UNKNOWN

    def contains(self, name: str) -> bool:
        current: _Environment | None = self
        while current is not None:
            if name in current.bindings:
                return True
            current = current.parent
        return False

    def assign(self, name: str, value: object) -> Literal["assigned", "missing", "throw"]:
        current: _Environment | None = self
        while current is not None:
            if name in current.bindings:
                binding = current.bindings[name]
                if not binding.initialized or not binding.mutable:
                    return "throw"
                binding.value = value
                return "assigned"
            current = current.parent
        return "missing"

    def initialize(self, name: str, value: object) -> bool:
        current: _Environment | None = self
        while current is not None:
            binding = current.bindings.get(name)
            if binding is not None:
                binding.value = value
                binding.initialized = True
                return True
            current = current.parent
        return False

    def clone(self) -> _Environment:
        parent = self.parent.clone() if self.parent is not None else None
        cloned = _Environment(parent, strict=self.strict)
        cloned.bindings = {
            name: _Binding(binding.value, binding.initialized, binding.mutable)
            for name, binding in self.bindings.items()
        }
        return cloned

    def join(self, left: _Environment, right: _Environment) -> None:
        current: _Environment | None = self
        left_current: _Environment | None = left
        right_current: _Environment | None = right
        while current is not None and left_current is not None and right_current is not None:
            for name in current.bindings:
                left_binding = left_current.bindings[name]
                right_binding = right_current.bindings[name]
                binding = current.bindings[name]
                binding.initialized = left_binding.initialized and right_binding.initialized
                binding.mutable = left_binding.mutable and right_binding.mutable
                binding.value = (
                    _join_values(left_binding.value, right_binding.value)
                    if binding.initialized
                    else _UNKNOWN
                )
            current = current.parent
            left_current = left_current.parent
            right_current = right_current.parent

    def copy_values_from(self, source: _Environment) -> None:
        current: _Environment | None = self
        source_current: _Environment | None = source
        while current is not None and source_current is not None:
            for name, binding in current.bindings.items():
                source_binding = source_current.bindings[name]
                binding.value = source_binding.value
                binding.initialized = source_binding.initialized
                binding.mutable = source_binding.mutable
            current = current.parent
            source_current = source_current.parent


def sloppy_direct_eval_var_bindings(
    argument: object,
    *,
    max_source_chars: int,
    max_ast_nodes: int,
) -> frozenset[str] | None:
    """Return names a sloppy direct eval can persist in its caller's variable environment.

    ``argument`` may be an already resolved Python string, an ESTree string ``Literal``, or an
    ESTree no-substitution ``TemplateLiteral``. The caller remains responsible for proving that
    the call is direct, unshadowed, non-optional ``eval`` in a sloppy execution context.

    ``None`` means that the input is non-static, invalid as a JavaScript Script, or outside either
    budget. A successfully parsed strict eval, lexical-only eval, or declaration-free eval returns
    an empty frozenset. Parsing uses the canonical complete JavaScript path and never consumes
    module, typed, JSX, syntax-lowered, partial, or regex-fallback ASTs.
    """

    result = analyze_sloppy_direct_eval_var_bindings(
        argument,
        max_source_chars=max_source_chars,
        max_ast_nodes=max_ast_nodes,
    )
    return result.names if result.kind == "exact" else None


def analyze_sloppy_direct_eval_var_bindings(
    argument: object,
    *,
    max_source_chars: int,
    max_ast_nodes: int,
) -> DirectEvalVarBindingAnalysis:
    """Classify whether eval executes source and which persistent names it declares."""

    if (
        not isinstance(max_source_chars, int)
        or isinstance(max_source_chars, bool)
        or max_source_chars <= 0
        or not isinstance(max_ast_nodes, int)
        or isinstance(max_ast_nodes, bool)
        or max_ast_nodes <= 0
    ):
        return DirectEvalVarBindingAnalysis("limit_exhausted")

    try:
        source_kind, source = _classify_static_source(argument)
    except Exception:
        return DirectEvalVarBindingAnalysis("unresolved")
    if source_kind != "exact":
        return DirectEvalVarBindingAnalysis(source_kind)
    if source is None:
        return DirectEvalVarBindingAnalysis("unresolved")
    if len(source) > max_source_chars:
        return DirectEvalVarBindingAnalysis("limit_exhausted")

    try:
        parsed = parse_js(
            source,
            tolerant=False,
            partial_on_error=False,
            language_hint="javascript",
        )
    except Exception:
        return DirectEvalVarBindingAnalysis("invalid")
    program = parsed.ast
    authority_kind = _script_authority_kind(parsed, program, source)
    if authority_kind != "exact":
        try:
            legacy = parse_js(
                source,
                tolerant=False,
                partial_on_error=False,
            )
        except Exception:
            legacy = None
        if legacy is not None:
            legacy_kind = _script_authority_kind(legacy, legacy.ast, source)
            if legacy_kind == "exact":
                parsed = legacy
                program = legacy.ast
                authority_kind = legacy_kind
    if authority_kind != "exact":
        return DirectEvalVarBindingAnalysis(authority_kind)
    if not isinstance(program, dict):
        return DirectEvalVarBindingAnalysis("invalid")
    if not _within_node_budget(program, max_ast_nodes):
        return DirectEvalVarBindingAnalysis("limit_exhausted")

    names: set[str] = set()
    if not _has_own_strict_directive(program, source):
        _collect_persistent_names(program, names)

    effects = _ExecutionEffectAnalyzer(
        max_work=max_ast_nodes,
        source=source,
    )
    try:
        effects.analyze(program)
    except RecursionError:
        return DirectEvalVarBindingAnalysis("limit_exhausted")
    if effects.limit_exhausted:
        return DirectEvalVarBindingAnalysis("limit_exhausted")
    if effects.unresolved:
        return DirectEvalVarBindingAnalysis("unresolved")
    try:
        authenticated_program = _AuthenticatedEvalProgram(program)
    except (TypeError, ValueError, RecursionError):
        authenticated_program = None
    return DirectEvalVarBindingAnalysis(
        "exact",
        frozenset(names),
        frozenset(effects.bare_writes),
        frozenset(effects.global_member_writes),
        frozenset(effects.possible_bare_writes - effects.bare_writes),
        frozenset(effects.possible_global_member_writes - effects.global_member_writes),
        completion_outcomes=effects.completion_outcomes,
        has_unknown_effects=effects.has_unknown_effects,
        _authenticated_program=authenticated_program,
        _completion_outcomes_explicit=True,
    )


def _classify_static_source(
    argument: object,
) -> tuple[Literal["no_eval", "exact", "unresolved"], str | None]:
    if isinstance(argument, str):
        return "exact", argument
    if not isinstance(argument, Mapping):
        return "no_eval", None

    node_type = argument.get("type")
    if not isinstance(node_type, str):
        return "no_eval", None
    if node_type == "Literal":
        value = argument.get("value")
        return ("exact", value) if isinstance(value, str) else ("no_eval", None)

    if node_type == "TemplateLiteral":
        expressions = argument.get("expressions")
        quasis = argument.get("quasis")
        if expressions != [] or not isinstance(quasis, list) or len(quasis) != 1:
            return "unresolved", None
        quasi = quasis[0]
        if not isinstance(quasi, Mapping) or quasi.get("tail") is not True:
            return "unresolved", None
        value = quasi.get("value")
        if not isinstance(value, Mapping):
            return "unresolved", None
        cooked = value.get("cooked")
        return ("exact", cooked) if isinstance(cooked, str) else ("unresolved", None)

    if node_type in {
        "ArrayExpression",
        "ArrowFunctionExpression",
        "ClassExpression",
        "FunctionExpression",
        "JSXElement",
        "JSXFragment",
        "NewExpression",
        "ObjectExpression",
        "RegExpLiteral",
        "ThisExpression",
    }:
        return "no_eval", None

    wrapper_key = {
        "ChainExpression": "expression",
        "ParenthesizedExpression": "expression",
        "TSAsExpression": "expression",
        "TSNonNullExpression": "expression",
        "TypeCastExpression": "expression",
    }.get(node_type)
    if wrapper_key is not None:
        return _classify_static_source(argument.get(wrapper_key))

    if node_type == "SequenceExpression":
        expressions = argument.get("expressions")
        if isinstance(expressions, list) and expressions:
            return _classify_static_source(expressions[-1])

    return "unresolved", None


def _script_authority_kind(
    parsed: object,
    program: object,
    source: str,
) -> Literal["exact", "invalid", "unresolved"]:
    if (
        getattr(parsed, "success", False) is not True
        or getattr(parsed, "partial", True) is not False
        or getattr(parsed, "completeness", "failed") != "complete"
        or not isinstance(program, dict)
        or program.get("type") != "Program"
    ):
        return "invalid"

    parser_used = getattr(parsed, "parser_used", "")
    if parser_used == "tree-sitter-javascript":
        if (
            program.get("source_language") != "javascript"
            or program.get("parser_capability") != "tree_sitter_structural"
            or getattr(parsed, "errors", ())
            or getattr(parsed, "capability_gaps", ())
            or getattr(parsed, "truncation_reasons", ())
        ):
            return "invalid"
        completeness = program.get("parse_completeness")
        if (
            not isinstance(completeness, dict)
            or completeness.get("status") != "complete"
            or completeness.get("capability_gaps") != []
            or completeness.get("truncation_reasons") != []
            or completeness.get("unsupported_runtime_nodes") != []
        ):
            return "unresolved"
    elif parser_used in {"acorn", "esprima", "pyjsparser"}:
        if program.get("sourceType") != "script":
            return "invalid"
        capability = program.get("parser_capability")
        if capability in {"regex_fallback", "syntax_lowered"}:
            return "unresolved"
    else:
        return "unresolved"

    if not _is_valid_script_structure(program, source):
        return "invalid"
    return "exact"


def _is_valid_script_structure(program: dict[str, Any], source: str) -> bool:
    strict_script = _has_own_strict_directive(program, source)
    active_nodes: set[int] = set()
    method_functions: set[int] = set()

    def visit(
        node: dict[str, Any],
        *,
        function_depth: int,
        loop_depth: int,
        switch_depth: int,
        strict_context: bool,
        labels: tuple[tuple[str, bool], ...],
        super_allowed: bool,
        new_target_allowed: bool,
    ) -> bool:
        node_id = id(node)
        if node_id in active_nodes:
            return False
        active_nodes.add(node_id)
        try:
            return visit_active(
                node,
                function_depth=function_depth,
                loop_depth=loop_depth,
                switch_depth=switch_depth,
                strict_context=strict_context,
                labels=labels,
                super_allowed=super_allowed,
                new_target_allowed=new_target_allowed,
            )
        finally:
            active_nodes.remove(node_id)

    def visit_active(
        node: dict[str, Any],
        *,
        function_depth: int,
        loop_depth: int,
        switch_depth: int,
        strict_context: bool,
        labels: tuple[tuple[str, bool], ...],
        super_allowed: bool,
        new_target_allowed: bool,
    ) -> bool:
        node_type = node.get("type")
        if not isinstance(node_type, str):
            return True
        if node_type.startswith(_JSX_OR_TYPED_NODE_PREFIXES):
            return False
        if node_type in _MODULE_DECLARATIONS:
            return False
        if node_type == "ReturnStatement" and function_depth == 0:
            return False
        if node_type in {"AwaitExpression", "YieldExpression"} and function_depth == 0:
            return False
        if node_type == "ForOfStatement" and node.get("await") is True and function_depth == 0:
            return False
        if node_type in {"BreakStatement", "ContinueStatement"}:
            label_node = node.get("label")
            label_name = label_node.get("name") if isinstance(label_node, dict) else None
            if isinstance(label_name, str):
                matching = next(
                    (is_iteration for name, is_iteration in reversed(labels) if name == label_name),
                    None,
                )
                if matching is None or (node_type == "ContinueStatement" and not matching):
                    return False
            elif node_type == "BreakStatement":
                if loop_depth == 0 and switch_depth == 0:
                    return False
            elif loop_depth == 0:
                return False
        if strict_context and node_type == "WithStatement":
            return False
        if (
            strict_context
            and node_type == "UnaryExpression"
            and node.get("operator") == "delete"
            and isinstance(node.get("argument"), dict)
            and node["argument"].get("type") == "Identifier"
        ):
            return False
        if node_type == "MetaProperty":
            meta = node.get("meta")
            property_node = node.get("property")
            meta_name = meta.get("name") if isinstance(meta, dict) else None
            property_name = property_node.get("name") if isinstance(property_node, dict) else None
            if meta_name == "import" or (
                meta_name == "new" and property_name == "target" and not new_target_allowed
            ):
                return False
        if node_type == "Super" and not super_allowed:
            return False
        if node_type in {"BlockStatement", "Program", "StaticBlock"}:
            body = node.get("body")
            if not isinstance(body, list) or _has_invalid_statement_list_bindings(body):
                return False
        if node_type == "SwitchStatement":
            cases = node.get("cases")
            if not isinstance(cases, list):
                return False
            if (
                sum(
                    isinstance(case, dict) and not isinstance(case.get("test"), dict)
                    for case in cases
                )
                > 1
            ):
                return False
            switch_statements: list[object] = []
            for case in cases:
                if not isinstance(case, dict):
                    continue
                consequent = case.get("consequent")
                if isinstance(consequent, list):
                    switch_statements.extend(consequent)
            if _has_invalid_statement_list_bindings(switch_statements):
                return False
        if node_type == "ClassBody" and _class_body_has_early_error(node):
            return False

        if node_type in _FUNCTION_NODES:
            body = node.get("body")
            function_strict = strict_context or (
                isinstance(body, dict) and _has_own_strict_directive(body, source)
            )
            params = node.get("params")
            if not isinstance(params, list):
                return False
            parameter_names: list[str] = []
            for parameter in params:
                _collect_bound_name_list(parameter, parameter_names)
            simple_parameters = all(
                isinstance(parameter, dict) and parameter.get("type") == "Identifier"
                for parameter in params
            )
            if len(parameter_names) != len(set(parameter_names)) and (
                function_strict or not simple_parameters
            ):
                return False
            if function_strict and set(parameter_names).intersection({"eval", "arguments"}):
                return False
            identifier = node.get("id")
            function_name = identifier.get("name") if isinstance(identifier, dict) else None
            if function_strict and function_name in {"eval", "arguments"}:
                return False
            if isinstance(body, dict):
                body_statements = body.get("body")
                if isinstance(body_statements, list):
                    lexical_names = _statement_list_lexical_names(body_statements)
                    if set(parameter_names).intersection(lexical_names):
                        return False

            child_super_allowed = (
                super_allowed
                if node_type == "ArrowFunctionExpression" or id(node) in method_functions
                else False
            )
            child_new_target_allowed = (
                new_target_allowed if node_type == "ArrowFunctionExpression" else True
            )
            for child in _child_nodes(node):
                if not visit(
                    child,
                    function_depth=function_depth + 1,
                    loop_depth=0,
                    switch_depth=0,
                    strict_context=function_strict,
                    labels=(),
                    super_allowed=child_super_allowed,
                    new_target_allowed=child_new_target_allowed,
                ):
                    return False
            return True

        if strict_context and node_type in {
            "ClassDeclaration",
            "FunctionDeclaration",
            "VariableDeclaration",
        }:
            bound_names: set[str] = set()
            if node_type == "VariableDeclaration":
                declarations = node.get("declarations")
                if isinstance(declarations, list):
                    for declaration in declarations:
                        if isinstance(declaration, dict):
                            _collect_bound_names(declaration.get("id"), bound_names)
            else:
                identifier = node.get("id")
                if isinstance(identifier, dict):
                    name = identifier.get("name")
                    if isinstance(name, str):
                        bound_names.add(name)
            if bound_names.intersection({"eval", "arguments"}):
                return False
        if strict_context and node_type in {"AssignmentExpression", "UpdateExpression"}:
            assignment_names: set[str] = set()
            _collect_bound_names(
                node.get("left" if node_type == "AssignmentExpression" else "argument"),
                assignment_names,
            )
            if assignment_names.intersection({"eval", "arguments"}):
                return False
        if strict_context and node_type == "CatchClause":
            catch_names: set[str] = set()
            _collect_bound_names(node.get("param"), catch_names)
            if catch_names.intersection({"eval", "arguments"}):
                return False
        if node_type in {"ClassDeclaration", "ClassExpression"}:
            identifier = node.get("id")
            class_name = identifier.get("name") if isinstance(identifier, dict) else None
            if class_name in {"eval", "arguments"}:
                return False

        child_strict_context = strict_context or node_type in {
            "ClassDeclaration",
            "ClassExpression",
            "ClassBody",
        }
        child_loop_depth = loop_depth + int(node_type in _LOOP_NODES)
        child_switch_depth = switch_depth + int(node_type == "SwitchStatement")
        child_labels = labels
        if node_type == "LabeledStatement":
            label_node = node.get("label")
            label_name = label_node.get("name") if isinstance(label_node, dict) else None
            if not isinstance(label_name, str) or any(name == label_name for name, _ in labels):
                return False
            child_labels = (
                *labels,
                (label_name, _label_targets_iteration(node.get("body"))),
            )

        if node_type == "MethodDefinition":
            key = node.get("key")
            if isinstance(key, dict) and not visit(
                key,
                function_depth=function_depth,
                loop_depth=loop_depth,
                switch_depth=switch_depth,
                strict_context=True,
                labels=labels,
                super_allowed=super_allowed,
                new_target_allowed=new_target_allowed,
            ):
                return False
            method = node.get("value")
            if not isinstance(method, dict):
                return True
            method_functions.add(id(method))
            try:
                return visit(
                    method,
                    function_depth=function_depth,
                    loop_depth=loop_depth,
                    switch_depth=switch_depth,
                    strict_context=True,
                    labels=labels,
                    super_allowed=True,
                    new_target_allowed=new_target_allowed,
                )
            finally:
                method_functions.remove(id(method))

        for child in _child_nodes(node):
            if not visit(
                child,
                function_depth=function_depth,
                loop_depth=child_loop_depth,
                switch_depth=child_switch_depth,
                strict_context=child_strict_context,
                labels=child_labels,
                super_allowed=super_allowed,
                new_target_allowed=new_target_allowed,
            ):
                return False
        return True

    return visit(
        program,
        function_depth=0,
        loop_depth=0,
        switch_depth=0,
        strict_context=strict_script,
        labels=(),
        super_allowed=False,
        new_target_allowed=False,
    )


def _statement_list_lexical_names(body: list[object]) -> set[str]:
    names: set[str] = set()
    for statement in body:
        if not isinstance(statement, dict):
            continue
        node_type = statement.get("type")
        if node_type == "VariableDeclaration" and statement.get("kind") in {"const", "let"}:
            declarations = statement.get("declarations")
            if isinstance(declarations, list):
                for declaration in declarations:
                    if isinstance(declaration, dict):
                        _collect_bound_names(declaration.get("id"), names)
        elif node_type == "ClassDeclaration":
            identifier = statement.get("id")
            name = identifier.get("name") if isinstance(identifier, dict) else None
            if isinstance(name, str):
                names.add(name)
    return names


def _class_body_has_early_error(node: dict[str, Any]) -> bool:
    elements = node.get("body")
    if not isinstance(elements, list):
        return True
    constructors = 0
    private_names: dict[str, set[str]] = {}
    for element in elements:
        if not isinstance(element, dict):
            continue
        if (
            element.get("type") == "MethodDefinition"
            and element.get("kind") == "constructor"
            and element.get("static") is not True
        ):
            constructors += 1
        key = element.get("key")
        if isinstance(key, dict) and key.get("type") == "PrivateIdentifier":
            name = key.get("name")
            if isinstance(name, str):
                category = (
                    str(element.get("kind")) if element.get("kind") in {"get", "set"} else "other"
                )
                existing = private_names.setdefault(name, set())
                if category in existing or category == "other" or "other" in existing:
                    return True
                existing.add(category)
    return constructors > 1


def _label_targets_iteration(value: object) -> bool:
    current = value
    while isinstance(current, dict) and current.get("type") == "LabeledStatement":
        current = current.get("body")
    return isinstance(current, dict) and current.get("type") in _LOOP_NODES


def _has_invalid_statement_list_bindings(body: list[object]) -> bool:
    lexical_names: list[str] = []
    for statement in body:
        if not isinstance(statement, dict):
            continue
        node_type = statement.get("type")
        if node_type == "VariableDeclaration" and statement.get("kind") in {
            "const",
            "let",
        }:
            declarations = statement.get("declarations")
            if isinstance(declarations, list):
                for declaration in declarations:
                    if isinstance(declaration, dict):
                        _collect_bound_name_list(
                            declaration.get("id"),
                            lexical_names,
                        )
        elif node_type == "ClassDeclaration":
            identifier = statement.get("id")
            if isinstance(identifier, dict):
                name = identifier.get("name")
                if isinstance(name, str):
                    lexical_names.append(name)
    lexical_name_set = set(lexical_names)
    if len(lexical_name_set) != len(lexical_names):
        return True

    var_names: set[str] = set()
    _collect_persistent_names({"type": "Program", "body": body}, var_names)
    return bool(lexical_name_set.intersection(var_names))


def _within_node_budget(program: dict[str, Any], max_ast_nodes: int) -> bool:
    count = 0
    pending: list[object] = [program]
    while pending:
        value = pending.pop()
        if isinstance(value, dict):
            if isinstance(value.get("type"), str):
                count += 1
                if count > max_ast_nodes:
                    return False
            pending.extend(value.values())
        elif isinstance(value, list):
            pending.extend(value)
    return True


def _has_own_strict_directive(program: dict[str, Any], source: str) -> bool:
    body = program.get("body")
    if not isinstance(body, list):
        return False
    for statement in body:
        if not isinstance(statement, dict) or statement.get("type") != "ExpressionStatement":
            break
        directive = statement.get("directive")
        if not isinstance(directive, str):
            expression = statement.get("expression")
            if not isinstance(expression, dict) or expression.get("type") != "Literal":
                break
            raw = expression.get("raw")
            value = expression.get("value")
            if not isinstance(raw, str) or not isinstance(value, str):
                break
            statement_range = statement.get("range")
            expression_range = expression.get("range")
            if (
                not isinstance(statement_range, list)
                or len(statement_range) != 2
                or not all(isinstance(item, int) for item in statement_range)
                or not isinstance(expression_range, list)
                or len(expression_range) != 2
                or not all(isinstance(item, int) for item in expression_range)
                or statement_range[0] != expression_range[0]
                or expression_range[0] < 0
                or expression_range[1] > len(source)
                or source[expression_range[0] : expression_range[1]] != raw
            ):
                break
            directive = value if raw in {f'"{value}"', f"'{value}'"} else ""
        if directive == "use strict":
            return True
    return False


def _collect_bound_names(pattern: object, names: set[str]) -> None:
    pending = [pattern]
    while pending:
        current = pending.pop()
        if not isinstance(current, dict):
            continue
        node_type = current.get("type")
        if node_type == "Identifier":
            name = current.get("name")
            if isinstance(name, str):
                names.add(name)
        elif node_type in {"AssignmentPattern", "RestElement"}:
            child = current.get("left" if node_type == "AssignmentPattern" else "argument")
            pending.append(child)
        elif node_type == "ArrayPattern":
            elements = current.get("elements")
            if isinstance(elements, list):
                pending.extend(elements)
        elif node_type == "ObjectPattern":
            properties = current.get("properties")
            if isinstance(properties, list):
                pending.extend(properties)
        elif node_type in {"Property", "ExperimentalRestProperty"}:
            pending.append(current.get("value" if node_type == "Property" else "argument"))


def _collect_bound_name_list(pattern: object, names: list[str]) -> None:
    pending = [pattern]
    while pending:
        current = pending.pop()
        if not isinstance(current, dict):
            continue
        node_type = current.get("type")
        if node_type == "Identifier":
            name = current.get("name")
            if isinstance(name, str):
                names.append(name)
        elif node_type in {"AssignmentPattern", "RestElement"}:
            pending.append(current.get("left" if node_type == "AssignmentPattern" else "argument"))
        elif node_type == "ArrayPattern":
            elements = current.get("elements")
            if isinstance(elements, list):
                pending.extend(reversed(elements))
        elif node_type == "ObjectPattern":
            properties = current.get("properties")
            if isinstance(properties, list):
                pending.extend(reversed(properties))
        elif node_type in {"Property", "ExperimentalRestProperty"}:
            pending.append(current.get("value" if node_type == "Property" else "argument"))


def _collect_persistent_names(program: dict[str, Any], names: set[str]) -> None:
    pending: list[dict[str, Any]] = [program]
    while pending:
        node = pending.pop()
        node_type = node.get("type")

        if node_type == "FunctionDeclaration":
            identifier = node.get("id")
            if isinstance(identifier, dict):
                name = identifier.get("name")
                if isinstance(name, str):
                    names.add(name)
            continue

        if node_type in _FUNCTION_OR_CLASS_BODIES:
            continue

        if node_type == "VariableDeclaration":
            if node.get("kind") == "var":
                declarations = node.get("declarations")
                if isinstance(declarations, list):
                    for declaration in declarations:
                        if isinstance(declaration, dict):
                            _collect_bound_names(declaration.get("id"), names)
            continue

        _append_child_nodes(node, pending)


class _ExecutionEffectAnalyzer:
    def __init__(self, *, max_work: int, source: str) -> None:
        self.max_work = max_work
        self.source = source
        self.work = 0
        self.limit_exhausted = False
        self.unresolved = False
        self.bare_writes: set[str] = set()
        self.global_member_writes: set[tuple[str, str]] = set()
        self.possible_bare_writes: set[str] = set()
        self.possible_global_member_writes: set[tuple[str, str]] = set()
        self.completion_outcomes: frozenset[EvalCompletionOutcome] = frozenset({"normal"})
        self.has_unknown_effects = False
        self._active_functions: set[int] = set()
        self._call_depth = 0
        self._iteration_label_targets: dict[int, set[str]] = {}
        self._async_after_await: list[bool] = []
        self._member_receivers: dict[int, object] = {}

    def analyze(self, program: dict[str, Any]) -> None:
        body = program.get("body")
        if not isinstance(body, list):
            self.unresolved = True
            return
        environment = _Environment(
            strict=_has_own_strict_directive(program, self.source),
        )
        environment.declare("globalThis", _HostValue("globalThis"))
        environment.declare("self", _HostValue("self"))
        environment.declare("window", _HostValue("window"))
        environment.declare("Object", _IntrinsicValue("Object"))
        environment.declare("Reflect", _IntrinsicValue("Reflect"))
        environment.declare("undefined", _UNDEFINED)
        self._prepare_scope(body, environment, hoist_vars=True)
        result = self._execute_statements(body, environment, certain=True)
        completion_outcomes: set[EvalCompletionOutcome] = set()
        if "normal" in result.outcomes:
            completion_outcomes.add("normal")
        if "throw" in result.outcomes:
            completion_outcomes.add("throw")
        self.completion_outcomes = frozenset(completion_outcomes)

    def _tick(self) -> bool:
        self.work += 1
        if self.work <= self.max_work:
            return True
        self.limit_exhausted = True
        return False

    def _snapshot_effects(self) -> _EffectState:
        return _EffectState(
            frozenset(self.bare_writes),
            frozenset(self.global_member_writes),
            frozenset(self.possible_bare_writes),
            frozenset(self.possible_global_member_writes),
            self.has_unknown_effects,
        )

    def _restore_effects(self, state: _EffectState) -> None:
        self.bare_writes = set(state.bare_writes)
        self.global_member_writes = set(state.global_member_writes)
        self.possible_bare_writes = set(state.possible_bare_writes)
        self.possible_global_member_writes = set(state.possible_global_member_writes)
        self.has_unknown_effects = state.has_unknown_effects

    @staticmethod
    def _effect_delta(before: _EffectState, after: _EffectState) -> _EffectState:
        return _EffectState(
            after.bare_writes - before.bare_writes,
            after.global_member_writes - before.global_member_writes,
            after.possible_bare_writes - before.possible_bare_writes,
            after.possible_global_member_writes - before.possible_global_member_writes,
            after.has_unknown_effects and not before.has_unknown_effects,
        )

    def _merge_effect_branches(
        self,
        baseline: _EffectState,
        branches: list[_EffectState],
        *,
        promote_common: bool,
    ) -> None:
        self._restore_effects(baseline)
        if not branches:
            return
        common_bare = set(branches[0].bare_writes)
        common_global = set(branches[0].global_member_writes)
        for branch in branches[1:]:
            common_bare.intersection_update(branch.bare_writes)
            common_global.intersection_update(branch.global_member_writes)
        if not promote_common:
            common_bare.clear()
            common_global.clear()

        self.bare_writes.update(common_bare)
        self.global_member_writes.update(common_global)
        all_bare: set[str] = set()
        all_global: set[tuple[str, str]] = set()
        for branch in branches:
            all_bare.update(branch.bare_writes)
            all_bare.update(branch.possible_bare_writes)
            all_global.update(branch.global_member_writes)
            all_global.update(branch.possible_global_member_writes)
            self.has_unknown_effects = self.has_unknown_effects or branch.has_unknown_effects
        self.possible_bare_writes.update(all_bare - common_bare)
        self.possible_global_member_writes.update(all_global - common_global)

    def _prepare_scope(
        self,
        statements: list[object],
        environment: _Environment,
        *,
        hoist_vars: bool,
    ) -> None:
        if hoist_vars:
            var_names: set[str] = set()
            for statement in statements:
                self._collect_var_names(statement, var_names)
            for name in var_names:
                environment.declare(
                    name,
                    _UNDEFINED,
                    replace=False,
                )

        for statement in statements:
            if not isinstance(statement, dict):
                continue
            node_type = statement.get("type")
            if node_type == "FunctionDeclaration":
                identifier = statement.get("id")
                binding_name = identifier.get("name") if isinstance(identifier, dict) else None
                if isinstance(binding_name, str):
                    environment.declare(
                        binding_name,
                        self._function_value(statement, environment),
                    )
            elif node_type == "ClassDeclaration":
                identifier = statement.get("id")
                class_name = identifier.get("name") if isinstance(identifier, dict) else None
                if isinstance(class_name, str):
                    environment.declare(
                        class_name,
                        initialized=False,
                    )
            elif node_type == "VariableDeclaration" and statement.get("kind") in {
                "const",
                "let",
            }:
                declarations = statement.get("declarations")
                if isinstance(declarations, list):
                    for declaration in declarations:
                        if not isinstance(declaration, dict):
                            continue
                        names: set[str] = set()
                        _collect_bound_names(declaration.get("id"), names)
                        for name in names:
                            environment.declare(
                                name,
                                initialized=False,
                                mutable=statement.get("kind") != "const",
                            )

    def _function_value(
        self,
        node: dict[str, Any],
        environment: _Environment,
    ) -> _FunctionValue:
        body = node.get("body")
        own_strict = isinstance(body, dict) and _has_own_strict_directive(body, self.source)
        return _FunctionValue(
            node,
            environment,
            environment.strict or own_strict,
        )

    def _collect_var_names(self, value: object, names: set[str]) -> None:
        if not isinstance(value, dict):
            return
        node_type = value.get("type")
        if node_type in _FUNCTION_NODES or node_type in {
            "ClassDeclaration",
            "ClassExpression",
        }:
            if node_type == "FunctionDeclaration":
                identifier = value.get("id")
                name = identifier.get("name") if isinstance(identifier, dict) else None
                if isinstance(name, str):
                    names.add(name)
            return
        if node_type == "VariableDeclaration" and value.get("kind") == "var":
            declarations = value.get("declarations")
            if isinstance(declarations, list):
                for declaration in declarations:
                    if isinstance(declaration, dict):
                        _collect_bound_names(declaration.get("id"), names)
            return
        for child in _child_nodes(value):
            self._collect_var_names(child, names)

    def _execute_statements(
        self,
        statements: list[object],
        environment: _Environment,
        *,
        certain: bool,
    ) -> _FlowResult:
        outcomes: set[str] = {"normal"}
        return_value: object = _UNKNOWN
        for statement in statements:
            if "normal" not in outcomes or self.limit_exhausted:
                break
            if not isinstance(statement, dict):
                self.unresolved = True
                break
            statement_certain = certain and outcomes == {"normal"}
            result = self._execute_statement(
                statement,
                environment,
                certain=statement_certain,
            )
            outcomes.discard("normal")
            outcomes.update(result.outcomes)
            if result.return_value is not _UNKNOWN:
                return_value = result.return_value
        return _FlowResult(frozenset(outcomes), return_value)

    def _execute_statement(
        self,
        node: dict[str, Any],
        environment: _Environment,
        *,
        certain: bool,
    ) -> _FlowResult:
        if not self._tick():
            return _FlowResult(frozenset())
        if self._async_after_await and self._async_after_await[-1]:
            certain = False
        node_type = node.get("type")

        if node_type in {"DebuggerStatement", "EmptyStatement", "FunctionDeclaration"}:
            return _FlowResult()
        if node_type == "ExpressionStatement":
            expression = self._evaluate_expression(
                node.get("expression"),
                environment,
                certain=certain,
            )
            return _FlowResult(expression.outcomes)
        if node_type == "VariableDeclaration":
            return self._execute_variable_declaration(node, environment, certain=certain)
        if node_type == "BlockStatement":
            body = node.get("body")
            if not isinstance(body, list):
                self.unresolved = True
                return _FlowResult(frozenset())
            block_environment = _Environment(environment)
            self._prepare_scope(body, block_environment, hoist_vars=False)
            return self._execute_statements(body, block_environment, certain=certain)
        if node_type == "IfStatement":
            return self._execute_if(node, environment, certain=certain)
        if node_type == "ThrowStatement":
            argument = self._evaluate_expression(
                node.get("argument"),
                environment,
                certain=certain,
            )
            outcomes = set(argument.outcomes)
            if "normal" in outcomes:
                outcomes.remove("normal")
                outcomes.add("throw")
            return _FlowResult(frozenset(outcomes))
        if node_type == "ReturnStatement":
            return_argument = node.get("argument")
            if isinstance(return_argument, dict):
                evaluated = self._evaluate_expression(
                    return_argument,
                    environment,
                    certain=certain,
                )
            else:
                evaluated = _ExpressionResult(_UNDEFINED)
            outcomes = set(evaluated.outcomes)
            if "normal" in outcomes:
                outcomes.remove("normal")
                outcomes.add("return")
            return _FlowResult(frozenset(outcomes), evaluated.value)
        if node_type == "BreakStatement":
            return _FlowResult(frozenset({_abrupt_completion_name("break", node.get("label"))}))
        if node_type == "ContinueStatement":
            return _FlowResult(frozenset({_abrupt_completion_name("continue", node.get("label"))}))
        if node_type == "TryStatement":
            return self._execute_try(node, environment, certain=certain)
        if node_type in _LOOP_NODES:
            return self._execute_loop(node, environment, certain=certain)
        if node_type == "SwitchStatement":
            return self._execute_switch(node, environment, certain=certain)
        if node_type == "LabeledStatement":
            labeled_body = node.get("body")
            label_node = node.get("label")
            label_name = label_node.get("name") if isinstance(label_node, dict) else None
            iteration_target = _target_iteration_node(labeled_body)
            if isinstance(label_name, str) and iteration_target is not None:
                self._iteration_label_targets.setdefault(id(iteration_target), set()).add(
                    label_name
                )
            try:
                result = self._execute_statement(
                    labeled_body if isinstance(labeled_body, dict) else {},
                    environment,
                    certain=certain,
                )
            finally:
                if isinstance(label_name, str) and iteration_target is not None:
                    target_labels = self._iteration_label_targets.get(id(iteration_target))
                    if target_labels is not None:
                        target_labels.discard(label_name)
                        if not target_labels:
                            self._iteration_label_targets.pop(id(iteration_target), None)
            outcomes = set(result.outcomes)
            labeled_break = f"break:{label_name}" if isinstance(label_name, str) else None
            if labeled_break is not None and labeled_break in outcomes:
                outcomes.remove(labeled_break)
                outcomes.add("normal")
            return _FlowResult(frozenset(outcomes), result.return_value)
        if node_type == "WithStatement":
            object_result = self._evaluate_expression(
                node.get("object"),
                environment,
                certain=certain,
            )
            outcomes = set(object_result.outcomes)
            if "normal" in outcomes and isinstance(node.get("body"), dict):
                body_result = self._execute_statement(
                    node["body"],
                    _Environment(environment),
                    certain=False,
                )
                outcomes.remove("normal")
                outcomes.update(body_result.outcomes)
            return _FlowResult(frozenset(outcomes))
        if node_type == "ClassDeclaration":
            result = self._execute_class(node, environment, certain=certain)
            identifier = node.get("id")
            name = identifier.get("name") if isinstance(identifier, dict) else None
            if isinstance(name, str) and "normal" in result.outcomes:
                environment.initialize(name, _ClassValue())
            return result

        self.unresolved = True
        return _FlowResult(frozenset())

    def _execute_variable_declaration(
        self,
        node: dict[str, Any],
        environment: _Environment,
        *,
        certain: bool,
    ) -> _FlowResult:
        declarations = node.get("declarations")
        if not isinstance(declarations, list):
            self.unresolved = True
            return _FlowResult(frozenset())
        declaration_kind = node.get("kind")
        outcomes: set[str] = {"normal"}
        for declaration in declarations:
            if "normal" not in outcomes or not isinstance(declaration, dict):
                break
            initializer = declaration.get("init")
            if isinstance(initializer, dict):
                result = self._evaluate_expression(
                    initializer,
                    environment,
                    certain=certain and outcomes == {"normal"},
                )
            elif declaration_kind == "var":
                continue
            else:
                result = _ExpressionResult(_UNDEFINED)
            outcomes.discard("normal")
            outcomes.update(result.outcomes)
            if "normal" in result.outcomes:
                bound = self._apply_pattern(
                    declaration.get("id"),
                    result.value,
                    environment,
                    certain=certain and outcomes == {"normal"},
                    initialize=True,
                )
                outcomes.discard("normal")
                outcomes.update(bound.outcomes)
        return _FlowResult(frozenset(outcomes))

    def _execute_if(
        self,
        node: dict[str, Any],
        environment: _Environment,
        *,
        certain: bool,
    ) -> _FlowResult:
        test = self._evaluate_expression(node.get("test"), environment, certain=certain)
        outcomes = set(test.outcomes)
        if "normal" not in outcomes:
            return _FlowResult(frozenset(outcomes))

        truth = _static_truthiness(test.value)
        consequent = node.get("consequent")
        alternate = node.get("alternate")
        if truth is not None:
            selected = consequent if truth else alternate
            branch = (
                self._execute_statement(selected, environment, certain=certain)
                if isinstance(selected, dict)
                else _FlowResult()
            )
            outcomes.remove("normal")
            outcomes.update(branch.outcomes)
            return _FlowResult(frozenset(outcomes), branch.return_value)

        consequent_environment = environment.clone()
        alternate_environment = environment.clone()
        baseline_effects = self._snapshot_effects()
        branch_certain = certain and outcomes == {"normal"}
        consequent_result = (
            self._execute_statement(
                consequent,
                consequent_environment,
                certain=branch_certain,
            )
            if isinstance(consequent, dict)
            else _FlowResult()
        )
        consequent_effects = self._effect_delta(
            baseline_effects,
            self._snapshot_effects(),
        )
        self._restore_effects(baseline_effects)
        alternate_result = (
            self._execute_statement(
                alternate,
                alternate_environment,
                certain=branch_certain,
            )
            if isinstance(alternate, dict)
            else _FlowResult()
        )
        alternate_effects = self._effect_delta(
            baseline_effects,
            self._snapshot_effects(),
        )
        self._merge_effect_branches(
            baseline_effects,
            [consequent_effects, alternate_effects],
            promote_common=branch_certain,
        )
        normal_environments = [
            branch_environment
            for branch_environment, branch_result in (
                (consequent_environment, consequent_result),
                (alternate_environment, alternate_result),
            )
            if "normal" in branch_result.outcomes
        ]
        if len(normal_environments) == 1:
            environment.copy_values_from(normal_environments[0])
        elif len(normal_environments) == 2:
            environment.join(*normal_environments)
        outcomes.remove("normal")
        outcomes.update(consequent_result.outcomes)
        outcomes.update(alternate_result.outcomes)
        return _FlowResult(frozenset(outcomes))

    def _execute_try(
        self,
        node: dict[str, Any],
        environment: _Environment,
        *,
        certain: bool,
    ) -> _FlowResult:
        block = node.get("block")
        if not isinstance(block, dict):
            self.unresolved = True
            return _FlowResult(frozenset())
        block_result = self._execute_statement(block, environment, certain=certain)
        outcomes = set(block_result.outcomes)

        handler = node.get("handler")
        if "throw" in outcomes and isinstance(handler, dict):
            handler_environment = _Environment(environment)
            parameter_names: set[str] = set()
            _collect_bound_names(handler.get("param"), parameter_names)
            for name in parameter_names:
                handler_environment.declare(name, initialized=False)
            parameter_result = self._apply_pattern(
                handler.get("param"),
                _UNKNOWN,
                handler_environment,
                certain=certain and outcomes == {"throw"},
                initialize=True,
            )
            handler_body = handler.get("body")
            handler_result = (
                self._execute_statement(
                    handler_body,
                    handler_environment,
                    certain=certain and outcomes == {"throw"},
                )
                if "normal" in parameter_result.outcomes and isinstance(handler_body, dict)
                else parameter_result
            )
            outcomes.remove("throw")
            outcomes.update(handler_result.outcomes)

        finalizer = node.get("finalizer")
        if isinstance(finalizer, dict):
            final_result = self._execute_statement(
                finalizer,
                environment,
                certain=certain,
            )
            final_outcomes = set(final_result.outcomes)
            if "normal" not in final_outcomes:
                outcomes = final_outcomes
            elif final_outcomes != {"normal"}:
                outcomes.update(final_outcomes - {"normal"})
        return _FlowResult(frozenset(outcomes))

    def _execute_loop(
        self,
        node: dict[str, Any],
        environment: _Environment,
        *,
        certain: bool,
    ) -> _FlowResult:
        node_type = node.get("type")
        if node_type in {"ForInStatement", "ForOfStatement"}:
            return self._execute_for_each(node, environment, certain=certain)
        if node_type == "DoWhileStatement":
            return self._execute_do_while(node, environment, certain=certain)

        loop_environment = environment
        init = node.get("init")
        if isinstance(init, dict) and init.get("type") != "EmptyStatement":
            if init.get("type") == "VariableDeclaration":
                if init.get("kind") in {"const", "let"}:
                    loop_environment = _Environment(environment)
                    self._prepare_scope(
                        [init],
                        loop_environment,
                        hoist_vars=False,
                    )
                init_result = self._execute_variable_declaration(
                    init,
                    loop_environment,
                    certain=certain,
                )
            else:
                evaluated = self._evaluate_expression(
                    init,
                    loop_environment,
                    certain=certain,
                )
                init_result = _FlowResult(evaluated.outcomes)
            if "normal" not in init_result.outcomes:
                return init_result

        body = node.get("body")
        test_node = node.get("test")
        update = node.get("update")
        loop_outcomes: set[str] = set()
        iteration = 0
        while True:
            if iteration >= _MAX_STATIC_LOOP_ITERATIONS:
                self.limit_exhausted = True
                return _FlowResult(frozenset())
            test = (
                _ExpressionResult(True)
                if not isinstance(test_node, dict) or test_node.get("type") == "EmptyStatement"
                else self._evaluate_expression(
                    test_node,
                    loop_environment,
                    certain=certain,
                )
            )
            loop_outcomes.update(test.outcomes - {"normal"})
            if "normal" not in test.outcomes:
                return _FlowResult(frozenset(loop_outcomes))
            truth = _static_truthiness(test.value)
            if truth is False:
                loop_outcomes.add("normal")
                return _FlowResult(frozenset(loop_outcomes))
            if truth is None:
                return self._execute_unknown_loop_iteration(
                    node,
                    body,
                    update,
                    loop_environment,
                    environment,
                    loop_outcomes,
                )

            body_result = (
                self._execute_statement(
                    body,
                    loop_environment,
                    certain=certain,
                )
                if isinstance(body, dict)
                else _FlowResult()
            )
            body_outcomes = set(body_result.outcomes)
            if "break" in body_outcomes:
                body_outcomes.remove("break")
                loop_outcomes.update(body_outcomes)
                loop_outcomes.add("normal")
                return _FlowResult(frozenset(loop_outcomes), body_result.return_value)
            continuations = self._iteration_continue_outcomes(node)
            can_continue = bool(body_outcomes.intersection({"normal", *continuations}))
            body_outcomes.discard("normal")
            body_outcomes.difference_update(continuations)
            loop_outcomes.update(body_outcomes)
            if not can_continue:
                return _FlowResult(frozenset(loop_outcomes), body_result.return_value)

            if isinstance(update, dict):
                update_result = self._evaluate_expression(
                    update,
                    loop_environment,
                    certain=certain,
                )
                loop_outcomes.update(update_result.outcomes - {"normal"})
                if "normal" not in update_result.outcomes:
                    return _FlowResult(frozenset(loop_outcomes))
            iteration += 1
            if _is_unconditional_loop_test(test_node):
                return _FlowResult(frozenset(loop_outcomes))

    def _execute_unknown_loop_iteration(
        self,
        node: dict[str, Any],
        body: object,
        update: object,
        loop_environment: _Environment,
        outer_environment: _Environment,
        prior_outcomes: set[str],
    ) -> _FlowResult:
        self.has_unknown_effects = True
        executed_environment = loop_environment.clone()
        skipped_environment = loop_environment.clone()
        body_result = (
            self._execute_statement(body, executed_environment, certain=False)
            if isinstance(body, dict)
            else _FlowResult()
        )
        body_outcomes = set(body_result.outcomes)
        continuations = self._iteration_continue_outcomes(node)
        can_update = bool(body_outcomes.intersection({"normal", *continuations}))
        if isinstance(update, dict) and can_update:
            update_result = self._evaluate_expression(
                update,
                executed_environment,
                certain=False,
            )
            body_outcomes.update(update_result.outcomes - {"normal"})
        body_outcomes.discard("normal")
        body_outcomes.difference_update(continuations)
        if "break" in body_outcomes:
            body_outcomes.remove("break")
        loop_environment.join(executed_environment, skipped_environment)
        if (
            loop_environment is not outer_environment
            and loop_environment.parent is outer_environment
        ):
            outer_environment.copy_values_from(loop_environment.parent)
        prior_outcomes.update(body_outcomes)
        prior_outcomes.add("normal")
        return _FlowResult(frozenset(prior_outcomes), body_result.return_value)

    def _iteration_continue_outcomes(self, node: dict[str, Any]) -> set[str]:
        return {
            "continue",
            *(f"continue:{label}" for label in self._iteration_label_targets.get(id(node), set())),
        }

    def _execute_do_while(
        self,
        node: dict[str, Any],
        environment: _Environment,
        *,
        certain: bool,
    ) -> _FlowResult:
        body = node.get("body")
        continuations = self._iteration_continue_outcomes(node)
        loop_outcomes: set[str] = set()
        iteration = 0
        while True:
            if iteration >= _MAX_STATIC_LOOP_ITERATIONS:
                self.limit_exhausted = True
                return _FlowResult(frozenset())
            body_result = (
                self._execute_statement(
                    body,
                    environment,
                    certain=certain and not loop_outcomes,
                )
                if isinstance(body, dict)
                else _FlowResult()
            )
            body_outcomes = set(body_result.outcomes)
            if "break" in body_outcomes:
                body_outcomes.remove("break")
                loop_outcomes.update(body_outcomes)
                loop_outcomes.add("normal")
                return _FlowResult(frozenset(loop_outcomes), body_result.return_value)
            test_reachable = bool(body_outcomes.intersection({"normal", *continuations}))
            body_outcomes.discard("normal")
            body_outcomes.difference_update(continuations)
            loop_outcomes.update(body_outcomes)
            if not test_reachable:
                return _FlowResult(frozenset(loop_outcomes), body_result.return_value)

            test = self._evaluate_expression(
                node.get("test"),
                environment,
                certain=certain and not loop_outcomes,
            )
            loop_outcomes.update(test.outcomes - {"normal"})
            if "normal" not in test.outcomes:
                return _FlowResult(frozenset(loop_outcomes))
            truth = _static_truthiness(test.value)
            if truth is False:
                loop_outcomes.add("normal")
                return _FlowResult(frozenset(loop_outcomes))
            if truth is None:
                self.has_unknown_effects = True
                loop_outcomes.add("normal")
                return _FlowResult(frozenset(loop_outcomes))
            iteration += 1
            if _is_unconditional_loop_test(node.get("test")):
                return _FlowResult(frozenset(loop_outcomes))

    def _execute_for_each(
        self,
        node: dict[str, Any],
        environment: _Environment,
        *,
        certain: bool,
    ) -> _FlowResult:
        iterable = self._evaluate_expression(
            node.get("right"),
            environment,
            certain=certain,
        )
        outcomes = set(iterable.outcomes)
        if "normal" not in outcomes:
            return _FlowResult(frozenset(outcomes))

        for_in = node.get("type") == "ForInStatement"
        if for_in and (iterable.value is None or iterable.value is _UNDEFINED):
            return _FlowResult(frozenset(outcomes))
        if not for_in and _is_known_non_iterable(iterable.value):
            outcomes.remove("normal")
            outcomes.add("throw")
            return _FlowResult(frozenset(outcomes))

        iteration_values = _static_iteration_values(
            iterable.value,
            for_in=for_in,
        )
        if iteration_values == ():
            return _FlowResult(frozenset(outcomes))

        loop_outcomes: set[str]
        if iteration_values is None:
            self.has_unknown_effects = True
            if not for_in:
                outcomes.add("throw")
            body_result = self._execute_for_each_iteration(
                node,
                _UNKNOWN,
                environment.clone(),
                certain=False,
            )
            loop_outcomes = set(body_result.outcomes)
            loop_outcomes.discard("continue")
            if "break" in loop_outcomes:
                loop_outcomes.remove("break")
            loop_outcomes.add("normal")
        else:
            loop_outcomes = set()
            for iteration_value in iteration_values:
                if len(iteration_values) > _MAX_STATIC_LOOP_ITERATIONS:
                    self.limit_exhausted = True
                    return _FlowResult(frozenset())
                body_result = self._execute_for_each_iteration(
                    node,
                    iteration_value,
                    environment,
                    certain=certain,
                )
                current = set(body_result.outcomes)
                if "break" in current:
                    current.remove("break")
                    loop_outcomes.update(current)
                    loop_outcomes.add("normal")
                    break
                continuations = self._iteration_continue_outcomes(node)
                can_continue = bool(current.intersection({"normal", *continuations}))
                current.discard("normal")
                current.difference_update(continuations)
                loop_outcomes.update(current)
                if not can_continue:
                    break
            else:
                loop_outcomes.add("normal")
        outcomes.discard("normal")
        outcomes.update(loop_outcomes)
        return _FlowResult(frozenset(outcomes))

    def _execute_for_each_iteration(
        self,
        node: dict[str, Any],
        iteration_value: object,
        environment: _Environment,
        *,
        certain: bool,
    ) -> _FlowResult:
        left = node.get("left")
        iteration_environment = environment
        if isinstance(left, dict) and left.get("type") == "VariableDeclaration":
            if left.get("kind") in {"const", "let"}:
                iteration_environment = _Environment(environment)
                self._prepare_scope([left], iteration_environment, hoist_vars=False)
            declarations = left.get("declarations")
            declaration = (
                declarations[0]
                if isinstance(declarations, list)
                and len(declarations) == 1
                and isinstance(declarations[0], dict)
                else None
            )
            if declaration is None:
                self.unresolved = True
                return _FlowResult(frozenset())
            left_result = self._apply_pattern(
                declaration.get("id"),
                iteration_value,
                iteration_environment,
                certain=certain,
                initialize=True,
            )
        else:
            left_result = self._apply_pattern(
                left,
                iteration_value,
                iteration_environment,
                certain=certain,
                initialize=False,
            )
        body = node.get("body")
        return (
            self._execute_statement(
                body,
                iteration_environment,
                certain=certain,
            )
            if "normal" in left_result.outcomes and isinstance(body, dict)
            else left_result
        )

    def _execute_switch(
        self,
        node: dict[str, Any],
        environment: _Environment,
        *,
        certain: bool,
    ) -> _FlowResult:
        discriminant = self._evaluate_expression(
            node.get("discriminant"),
            environment,
            certain=certain,
        )
        outcomes = set(discriminant.outcomes)
        cases = node.get("cases")
        if "normal" not in outcomes or not isinstance(cases, list):
            return _FlowResult(frozenset(outcomes))
        switch_environment = _Environment(environment)
        switch_statements: list[object] = []
        for case in cases:
            consequent = case.get("consequent") if isinstance(case, dict) else None
            if isinstance(consequent, list):
                switch_statements.extend(consequent)
        self._prepare_scope(
            switch_statements,
            switch_environment,
            hoist_vars=False,
        )

        if discriminant.value is not _UNKNOWN and not isinstance(
            discriminant.value,
            _ChoiceValue,
        ):
            branch_result = self._execute_known_switch(
                discriminant.value,
                cases,
                switch_environment,
                certain=certain,
            )
        else:
            branch_result = self._execute_unknown_switch(
                cases,
                switch_environment,
                certain=certain and outcomes == {"normal"},
            )
        outcomes.remove("normal")
        outcomes.update(branch_result.outcomes)
        return _FlowResult(frozenset(outcomes))

    def _execute_known_switch(
        self,
        discriminant: object,
        cases: list[object],
        environment: _Environment,
        *,
        certain: bool,
    ) -> _FlowResult:
        default_index: int | None = None
        selected_index: int | None = None
        outcomes: set[str] = {"normal"}
        for index, case in enumerate(cases):
            if not isinstance(case, dict):
                self.unresolved = True
                return _FlowResult(frozenset())
            test_node = case.get("test")
            if not isinstance(test_node, dict):
                default_index = index
                continue
            test = self._evaluate_expression(
                test_node,
                environment,
                certain=certain and outcomes == {"normal"},
            )
            outcomes.discard("normal")
            outcomes.update(test.outcomes)
            if "normal" not in test.outcomes:
                return _FlowResult(frozenset(outcomes))
            equal = _static_strict_equal(discriminant, test.value)
            if equal is None:
                return self._execute_unknown_switch(
                    cases,
                    environment,
                    certain=False,
                )
            if equal:
                selected_index = index
                break
        if selected_index is None:
            selected_index = default_index
        if selected_index is None:
            return _FlowResult(frozenset(outcomes))

        branch = self._execute_switch_consequents(
            cases,
            selected_index,
            environment,
            certain=certain and outcomes == {"normal"},
        )
        outcomes.discard("normal")
        outcomes.update(branch.outcomes)
        return _FlowResult(frozenset(outcomes), branch.return_value)

    def _execute_unknown_switch(
        self,
        cases: list[object],
        environment: _Environment,
        *,
        certain: bool,
    ) -> _FlowResult:
        default_index: int | None = None
        selectable_indexes: list[int] = []
        for index, case in enumerate(cases):
            if not isinstance(case, dict):
                self.unresolved = True
                return _FlowResult(frozenset())
            if isinstance(case.get("test"), dict):
                selectable_indexes.append(index)
            else:
                default_index = index
        selectable_indexes.append(default_index if default_index is not None else len(cases))

        baseline_effects = self._snapshot_effects()
        branch_effects: list[_EffectState] = []
        branch_outcomes: set[str] = set()
        normal_environments: list[_Environment] = []
        return_value: object = _UNKNOWN
        for selected_index in selectable_indexes:
            self._restore_effects(baseline_effects)
            branch_environment = environment.clone()
            path_outcomes: set[str] = {"normal"}
            for index, case in enumerate(cases):
                if "normal" not in path_outcomes:
                    break
                test_node = case.get("test") if isinstance(case, dict) else None
                if not isinstance(test_node, dict):
                    continue
                test = self._evaluate_expression(
                    test_node,
                    branch_environment,
                    certain=certain,
                )
                path_outcomes.discard("normal")
                path_outcomes.update(test.outcomes)
                if index == selected_index:
                    break
            if "normal" in path_outcomes and selected_index < len(cases):
                consequent = self._execute_switch_consequents(
                    cases,
                    selected_index,
                    branch_environment,
                    certain=certain,
                )
                path_outcomes.discard("normal")
                path_outcomes.update(consequent.outcomes)
                if consequent.return_value is not _UNKNOWN:
                    return_value = consequent.return_value
            if "break" in path_outcomes:
                path_outcomes.remove("break")
                path_outcomes.add("normal")
            branch_outcomes.update(path_outcomes)
            if "normal" in path_outcomes:
                normal_environments.append(branch_environment)
            branch_effects.append(
                self._effect_delta(
                    baseline_effects,
                    self._snapshot_effects(),
                )
            )

        self._merge_effect_branches(
            baseline_effects,
            branch_effects,
            promote_common=certain,
        )
        if len(normal_environments) == 1:
            environment.copy_values_from(normal_environments[0])
        elif normal_environments:
            joined = normal_environments[0]
            for branch_environment in normal_environments[1:]:
                merged = environment.clone()
                merged.join(joined, branch_environment)
                joined = merged
            environment.copy_values_from(joined)
        return _FlowResult(frozenset(branch_outcomes), return_value)

    def _execute_switch_consequents(
        self,
        cases: list[object],
        start_index: int,
        environment: _Environment,
        *,
        certain: bool,
    ) -> _FlowResult:
        outcomes: set[str] = {"normal"}
        return_value: object = _UNKNOWN
        for case in cases[start_index:]:
            if "normal" not in outcomes or not isinstance(case, dict):
                break
            consequent = case.get("consequent")
            if not isinstance(consequent, list):
                self.unresolved = True
                return _FlowResult(frozenset())
            result = self._execute_statements(
                consequent,
                environment,
                certain=certain and outcomes == {"normal"},
            )
            outcomes.discard("normal")
            outcomes.update(result.outcomes)
            if result.return_value is not _UNKNOWN:
                return_value = result.return_value
            if "break" in outcomes:
                outcomes.remove("break")
                outcomes.add("normal")
                break
        return _FlowResult(frozenset(outcomes), return_value)

    def _execute_class(
        self,
        node: dict[str, Any],
        environment: _Environment,
        *,
        certain: bool,
    ) -> _FlowResult:
        outcomes: set[str] = {"normal"}
        super_class = node.get("superClass")
        if isinstance(super_class, dict):
            result = self._evaluate_expression(
                super_class,
                environment,
                certain=certain,
            )
            outcomes = set(result.outcomes)
            if "normal" in outcomes:
                constructable = _is_constructable(result.value)
                if constructable is False:
                    outcomes.remove("normal")
                    outcomes.add("throw")
                elif constructable is None:
                    outcomes.add("throw")
                    self.has_unknown_effects = True
        body = node.get("body")
        elements = body.get("body") if isinstance(body, dict) else None
        if not isinstance(elements, list):
            self.unresolved = True
            return _FlowResult(frozenset())

        # Class definition evaluates every computed key before static initialization begins.
        for element in elements:
            if "normal" not in outcomes or not isinstance(element, dict):
                break
            element_certain = certain and outcomes == {"normal"}
            decorators = element.get("decorators")
            if isinstance(decorators, list) and decorators:
                self.unresolved = True
                return _FlowResult(frozenset())
            if element.get("computed") is True:
                key_result = self._evaluate_expression(
                    element.get("key"),
                    environment,
                    certain=element_certain,
                )
                outcomes.discard("normal")
                outcomes.update(key_result.outcomes)
        if "normal" not in outcomes:
            return _FlowResult(frozenset(outcomes))

        if node.get("type") == "ClassDeclaration":
            identifier = node.get("id")
            class_name = identifier.get("name") if isinstance(identifier, dict) else None
            if isinstance(class_name, str):
                environment.initialize(class_name, _ClassValue())

        for element in elements:
            if "normal" not in outcomes or not isinstance(element, dict):
                break
            element_certain = certain and outcomes == {"normal"}
            if element.get("type") == "StaticBlock":
                body_statements = element.get("body")
                if not isinstance(body_statements, list):
                    self.unresolved = True
                    return _FlowResult(frozenset())
                static_environment = _Environment(environment)
                self._prepare_scope(
                    body_statements,
                    static_environment,
                    hoist_vars=True,
                )
                block_result = self._execute_statements(
                    body_statements,
                    static_environment,
                    certain=element_certain,
                )
                outcomes.discard("normal")
                outcomes.update(block_result.outcomes)
            elif (
                element.get("type") == "PropertyDefinition"
                and element.get("static") is True
                and isinstance(element.get("value"), dict)
            ):
                value_result = self._evaluate_expression(
                    element["value"],
                    environment,
                    certain=element_certain,
                )
                outcomes.discard("normal")
                outcomes.update(value_result.outcomes)
            elif element.get("type") not in {
                "MethodDefinition",
                "PropertyDefinition",
            }:
                self.unresolved = True
                return _FlowResult(frozenset())
        return _FlowResult(frozenset(outcomes))

    def _evaluate_expression(
        self,
        value: object,
        environment: _Environment,
        *,
        certain: bool,
    ) -> _ExpressionResult:
        if not isinstance(value, dict):
            return _ExpressionResult()
        if not self._tick():
            return _ExpressionResult(outcomes=frozenset())
        node_type = value.get("type")

        if node_type == "Literal":
            bigint = value.get("bigint")
            if isinstance(bigint, str):
                return _ExpressionResult(_BigIntValue(bigint))
            if isinstance(value.get("regex"), dict):
                return _ExpressionResult(_REGEXP_VALUE)
            return _ExpressionResult(value.get("value"))
        if node_type == "Identifier":
            name = value.get("name")
            resolved = environment.resolve(name) if isinstance(name, str) else _UNKNOWN
            if resolved is _TDZ:
                return _ExpressionResult(outcomes=frozenset({"throw"}))
            return _ExpressionResult(resolved)
        if node_type in {"FunctionExpression", "ArrowFunctionExpression"}:
            return _ExpressionResult(self._function_value(value, environment))
        if node_type == "ClassExpression":
            class_result = self._execute_class(value, environment, certain=certain)
            class_value = _ClassValue() if "normal" in class_result.outcomes else _UNKNOWN
            return _ExpressionResult(class_value, class_result.outcomes)
        if node_type in {"ChainExpression", "ParenthesizedExpression"}:
            wrapped_result = self._evaluate_expression(
                value.get("expression"),
                environment,
                certain=certain,
            )
            if (
                node_type == "ParenthesizedExpression"
                and wrapped_result.value is _OPTIONAL_SHORT_CIRCUIT
            ):
                return _ExpressionResult(_UNDEFINED, wrapped_result.outcomes)
            return wrapped_result
        if node_type == "SequenceExpression":
            expressions = value.get("expressions")
            return self._evaluate_expression_sequence(
                expressions if isinstance(expressions, list) else [],
                environment,
                certain=certain,
            )
        if node_type == "MemberExpression":
            return self._evaluate_member(value, environment, certain=certain)
        if node_type == "AssignmentExpression":
            return self._evaluate_assignment(value, environment, certain=certain)
        if node_type == "UpdateExpression":
            reference, outcomes = self._evaluate_reference(
                value.get("argument"),
                environment,
                certain=certain,
            )
            current_value, read_outcomes = self._reference_value(reference, environment)
            combined_outcomes = set(outcomes)
            combined_outcomes.discard("normal")
            combined_outcomes.update(read_outcomes)
            if "normal" not in read_outcomes:
                return _ExpressionResult(outcomes=frozenset(combined_outcomes))
            operator = value.get("operator")
            assigned_value = (
                current_value + (1 if operator == "++" else -1)
                if isinstance(current_value, (int, float)) and not isinstance(current_value, bool)
                else _UNKNOWN
            )
            write_outcomes = self._apply_reference_write(
                reference,
                assigned_value,
                environment,
                certain=certain,
            )
            combined_outcomes.discard("normal")
            combined_outcomes.update(write_outcomes)
            return _ExpressionResult(assigned_value, frozenset(combined_outcomes))
        if node_type == "UnaryExpression":
            if value.get("operator") == "delete":
                argument_node = value.get("argument")
                if not _is_reference_expression(argument_node):
                    argument = self._evaluate_expression(
                        argument_node,
                        environment,
                        certain=certain,
                    )
                    return _ExpressionResult(True, argument.outcomes)
                reference, outcomes = self._evaluate_reference(
                    argument_node,
                    environment,
                    certain=certain,
                )
                delete_value: object = (
                    False
                    if reference.kind == "binding"
                    else _UNKNOWN
                    if reference.kind in {"global_member", "possible_global_member"}
                    else True
                )
                if "normal" in outcomes and reference.kind in {
                    "global_member",
                    "possible_global_member",
                }:
                    write_outcomes = self._apply_reference_write(
                        reference,
                        _UNDEFINED,
                        environment,
                        certain=certain,
                    )
                    outcomes = frozenset((set(outcomes) - {"normal"}) | set(write_outcomes))
                return _ExpressionResult(delete_value, outcomes)
            argument = self._evaluate_expression(
                value.get("argument"),
                environment,
                certain=certain,
            )
            return _ExpressionResult(
                _evaluate_unary(value.get("operator"), argument.value),
                argument.outcomes,
            )
        if node_type in {"BinaryExpression", "LogicalExpression"}:
            return self._evaluate_binary_or_logical(value, environment, certain=certain)
        if node_type == "ConditionalExpression":
            return self._evaluate_conditional(value, environment, certain=certain)
        if node_type in {"CallExpression", "NewExpression"}:
            return self._evaluate_call(value, environment, certain=certain)
        if node_type == "ArrayExpression":
            return self._evaluate_array(value, environment, certain=certain)
        if node_type == "ObjectExpression":
            return self._evaluate_object(value, environment, certain=certain)
        if node_type == "TemplateLiteral":
            return self._evaluate_template(value, environment, certain=certain)
        if node_type == "TaggedTemplateExpression":
            tag_node = value.get("tag")
            tag = self._evaluate_expression(tag_node, environment, certain=certain)
            if "normal" not in tag.outcomes:
                return tag
            tag_receiver = (
                self._member_receivers.pop(id(tag_node), None)
                if isinstance(tag_node, dict) and tag_node.get("type") == "MemberExpression"
                else None
            )
            quasi_node = value.get("quasi")
            expressions = quasi_node.get("expressions") if isinstance(quasi_node, dict) else None
            quasis = quasi_node.get("quasis") if isinstance(quasi_node, dict) else None
            if not isinstance(expressions, list) or not isinstance(quasis, list):
                self.unresolved = True
                return _ExpressionResult(outcomes=frozenset())
            tagged_outcomes = set(tag.outcomes)
            tag_arguments: list[object] = [_UNKNOWN]
            for expression in expressions:
                if "normal" not in tagged_outcomes:
                    break
                substitution = self._evaluate_expression(
                    expression,
                    environment,
                    certain=certain and tagged_outcomes == {"normal"},
                )
                tagged_outcomes.discard("normal")
                tagged_outcomes.update(substitution.outcomes)
                tag_arguments.append(substitution.value)
            if "normal" not in tagged_outcomes:
                return _ExpressionResult(outcomes=frozenset(tagged_outcomes))
            if isinstance(tag.value, _FunctionValue):
                invoked = self._invoke_function(
                    tag.value,
                    tag_arguments,
                    certain=certain and tagged_outcomes == {"normal"},
                    this_value=tag_receiver,
                )
                tagged_outcomes.discard("normal")
                tagged_outcomes.update(invoked.outcomes)
                return _ExpressionResult(
                    invoked.return_value,
                    frozenset(tagged_outcomes),
                )
            if _is_definitely_non_callable(tag.value):
                tagged_outcomes.discard("normal")
                tagged_outcomes.add("throw")
                return _ExpressionResult(outcomes=frozenset(tagged_outcomes))
            self.has_unknown_effects = True
            tagged_outcomes.add("throw")
            return _ExpressionResult(_UNKNOWN, frozenset(tagged_outcomes))
        if node_type == "ThisExpression":
            this_value = environment.resolve("this")
            return _ExpressionResult(
                _UNKNOWN if this_value is _TDZ else this_value,
            )
        if node_type in {"MetaProperty", "Super"}:
            return _ExpressionResult()
        if node_type == "AwaitExpression":
            if not self._async_after_await:
                self.unresolved = True
                return _ExpressionResult(outcomes=frozenset())
            argument = self._evaluate_expression(
                value.get("argument"),
                environment,
                certain=certain,
            )
            if "normal" in argument.outcomes:
                self._async_after_await[-1] = True
            return _ExpressionResult(_UNKNOWN, argument.outcomes)
        if node_type == "YieldExpression":
            self.unresolved = True
            return _ExpressionResult(outcomes=frozenset())

        self.unresolved = True
        return _ExpressionResult(outcomes=frozenset())

    def _evaluate_expression_sequence(
        self,
        expressions: list[object],
        environment: _Environment,
        *,
        certain: bool,
    ) -> _ExpressionResult:
        outcomes: set[str] = {"normal"}
        result_value: object = _UNDEFINED
        for expression in expressions:
            if "normal" not in outcomes:
                break
            result = self._evaluate_expression(
                expression,
                environment,
                certain=certain and outcomes == {"normal"},
            )
            outcomes.discard("normal")
            outcomes.update(result.outcomes)
            result_value = result.value
        return _ExpressionResult(result_value, frozenset(outcomes))

    def _evaluate_member(
        self,
        node: dict[str, Any],
        environment: _Environment,
        *,
        certain: bool,
    ) -> _ExpressionResult:
        object_result = self._evaluate_expression(
            node.get("object"),
            environment,
            certain=certain,
        )
        outcomes = set(object_result.outcomes)
        if "normal" not in outcomes:
            return _ExpressionResult(outcomes=frozenset(outcomes))
        if object_result.value is _OPTIONAL_SHORT_CIRCUIT:
            if _chain_is_continuous(node, node.get("object")):
                return object_result
            object_result = _ExpressionResult(_UNDEFINED, object_result.outcomes)
        if node.get("optional") is True and (
            object_result.value is None or object_result.value is _UNDEFINED
        ):
            return _ExpressionResult(
                _OPTIONAL_SHORT_CIRCUIT,
                frozenset(outcomes),
            )
        if object_result.value is None or object_result.value is _UNDEFINED:
            outcomes.remove("normal")
            outcomes.add("throw")
            return _ExpressionResult(outcomes=frozenset(outcomes))
        property_result = self._property_value(
            node,
            environment,
            certain=certain and outcomes == {"normal"},
        )
        outcomes.discard("normal")
        outcomes.update(property_result.outcomes)
        if "normal" not in property_result.outcomes:
            return _ExpressionResult(outcomes=frozenset(outcomes))
        if isinstance(property_result.value, str):
            read = self._read_property(
                object_result.value,
                property_result.value,
                certain=certain and outcomes == {"normal"},
            )
            outcomes.discard("normal")
            outcomes.update(read.outcomes)
            self._member_receivers[id(node)] = object_result.value
            return _ExpressionResult(read.value, frozenset(outcomes))
        read = self._read_unknown_property(
            object_result.value,
            certain=certain and outcomes == {"normal"},
        )
        outcomes.discard("normal")
        outcomes.update(read.outcomes)
        return _ExpressionResult(read.value, frozenset(outcomes))

    def _read_property(
        self,
        owner: object,
        property_name: str,
        *,
        certain: bool,
    ) -> _ExpressionResult:
        if isinstance(owner, _ObjectValue):
            if not owner.complete:
                return self._read_unknown_property(owner, certain=certain)
            property_value = dict(owner.properties).get(property_name, _UNDEFINED)
            if isinstance(property_value, _AccessorValue):
                if property_value.getter is None:
                    return _ExpressionResult(_UNDEFINED)
                invoked = self._invoke_function(
                    property_value.getter,
                    [],
                    certain=certain,
                    this_value=owner,
                )
                return _ExpressionResult(invoked.return_value, invoked.outcomes)
            return _ExpressionResult(property_value)
        if isinstance(owner, _ArrayValue):
            if property_name == "length":
                return _ExpressionResult(len(owner.elements))
            try:
                index = int(property_name)
            except ValueError:
                return _ExpressionResult(_UNKNOWN)
            return _ExpressionResult(
                owner.elements[index] if 0 <= index < len(owner.elements) else _UNDEFINED
            )
        if owner is _UNKNOWN or isinstance(owner, _ChoiceValue):
            self.has_unknown_effects = True
            return _ExpressionResult(
                _UNKNOWN,
                frozenset({"normal", "throw"}),
            )
        return _ExpressionResult(_UNKNOWN)

    def _read_unknown_property(
        self,
        owner: object,
        *,
        certain: bool,
    ) -> _ExpressionResult:
        if isinstance(owner, _ObjectValue):
            accessors = [
                value.getter
                for _, value in owner.properties
                if isinstance(value, _AccessorValue) and value.getter is not None
            ]
            if owner.complete and not accessors:
                return _ExpressionResult()
            self.has_unknown_effects = True
            outcomes: set[str] = {"normal", "throw"}
            for getter in accessors:
                invoked = self._invoke_possible_accessor(
                    getter,
                    [],
                    this_value=owner,
                )
                outcomes.update(invoked.outcomes)
            return _ExpressionResult(_UNKNOWN, frozenset(outcomes))
        if isinstance(owner, _ArrayValue):
            return _ExpressionResult()
        self.has_unknown_effects = True
        return _ExpressionResult(
            _UNKNOWN,
            frozenset({"normal", "throw"}),
        )

    def _invoke_possible_accessor(
        self,
        function: _FunctionValue,
        arguments: list[object],
        *,
        this_value: object,
    ) -> _FlowResult:
        possible_function = _FunctionValue(
            function.node,
            function.closure.clone(),
            function.strict,
        )
        return self._invoke_function(
            possible_function,
            arguments,
            certain=False,
            this_value=this_value,
        )

    def _evaluate_assignment(
        self,
        node: dict[str, Any],
        environment: _Environment,
        *,
        certain: bool,
    ) -> _ExpressionResult:
        left = node.get("left")
        operator = node.get("operator")
        if (
            operator == "="
            and isinstance(left, dict)
            and left.get("type") in {"ArrayPattern", "ObjectPattern"}
        ):
            right = self._evaluate_expression(
                node.get("right"),
                environment,
                certain=certain,
            )
            outcomes = set(right.outcomes)
            if "normal" in right.outcomes:
                assigned = self._apply_pattern(
                    left,
                    right.value,
                    environment,
                    certain=certain and outcomes == {"normal"},
                    initialize=False,
                )
                outcomes.discard("normal")
                outcomes.update(assigned.outcomes)
            return _ExpressionResult(right.value, frozenset(outcomes))

        reference, reference_outcomes = self._evaluate_reference(
            left,
            environment,
            certain=certain,
        )
        outcomes = set(reference_outcomes)
        if "normal" not in outcomes:
            return _ExpressionResult(outcomes=frozenset(outcomes))

        if operator in {"&&=", "||=", "??="}:
            current_value, read_outcomes = self._reference_value(reference, environment)
            outcomes.discard("normal")
            outcomes.update(read_outcomes)
            if "normal" not in read_outcomes:
                return _ExpressionResult(outcomes=frozenset(outcomes))
            decision = _logical_assignment_decision(operator, current_value)
            if decision is False:
                return _ExpressionResult(current_value, frozenset(outcomes))
            if decision is None:
                executed_environment = environment.clone()
                skipped_environment = environment.clone()
                right = self._evaluate_expression(
                    node.get("right"),
                    executed_environment,
                    certain=False,
                )
                write_outcomes = (
                    self._apply_reference_write(
                        reference,
                        right.value,
                        executed_environment,
                        certain=False,
                    )
                    if "normal" in right.outcomes
                    else frozenset()
                )
                environment.join(executed_environment, skipped_environment)
                outcomes.update(right.outcomes - {"normal"})
                outcomes.update(write_outcomes - {"normal"})
                outcomes.add("normal")
                return _ExpressionResult(
                    _join_values(current_value, right.value),
                    frozenset(outcomes),
                )
            right = self._evaluate_expression(
                node.get("right"),
                environment,
                certain=certain and outcomes == {"normal"},
            )
            outcomes.discard("normal")
            outcomes.update(right.outcomes)
            if "normal" in right.outcomes:
                write_outcomes = self._apply_reference_write(
                    reference,
                    right.value,
                    environment,
                    certain=certain and outcomes == {"normal"},
                )
                outcomes.discard("normal")
                outcomes.update(write_outcomes)
            return _ExpressionResult(right.value, frozenset(outcomes))

        left_value = _UNKNOWN
        if isinstance(operator, str) and operator != "=":
            left_value, read_outcomes = self._reference_value(reference, environment)
            outcomes.discard("normal")
            outcomes.update(read_outcomes)
            if "normal" not in read_outcomes:
                return _ExpressionResult(outcomes=frozenset(outcomes))

        right = self._evaluate_expression(
            node.get("right"),
            environment,
            certain=certain and outcomes == {"normal"},
        )
        outcomes.discard("normal")
        outcomes.update(right.outcomes)
        assigned_value = (
            right.value
            if operator == "="
            else _evaluate_binary(
                operator[:-1] if isinstance(operator, str) and operator.endswith("=") else operator,
                left_value,
                right.value,
            )
        )
        if "normal" in right.outcomes:
            write_outcomes = self._apply_reference_write(
                reference,
                assigned_value,
                environment,
                certain=certain and outcomes == {"normal"},
            )
            outcomes.discard("normal")
            outcomes.update(write_outcomes)
        return _ExpressionResult(assigned_value, frozenset(outcomes))

    def _evaluate_reference(
        self,
        value: object,
        environment: _Environment,
        *,
        certain: bool,
    ) -> tuple[_Reference, frozenset[str]]:
        if not isinstance(value, dict):
            return _Reference("other"), _NORMAL
        node_type = value.get("type")
        if node_type == "Identifier":
            name = value.get("name")
            if not isinstance(name, str):
                return _Reference("other"), _NORMAL
            if not environment.contains(name):
                return _Reference("bare", name=name), _NORMAL
            return _Reference("binding", name=name), _NORMAL
        if node_type == "MemberExpression":
            object_result = self._evaluate_expression(
                value.get("object"),
                environment,
                certain=certain,
            )
            outcomes = set(object_result.outcomes)
            if "normal" not in outcomes:
                return _Reference("other"), frozenset(outcomes)
            if object_result.value is _OPTIONAL_SHORT_CIRCUIT:
                if _chain_is_continuous(value, value.get("object")):
                    return _Reference("other"), frozenset(outcomes)
                object_result = _ExpressionResult(_UNDEFINED, object_result.outcomes)
            if object_result.value is None or object_result.value is _UNDEFINED:
                outcomes.remove("normal")
                outcomes.add("throw")
                return _Reference("other"), frozenset(outcomes)
            property_result = self._property_value(
                value,
                environment,
                certain=certain and outcomes == {"normal"},
            )
            outcomes.discard("normal")
            outcomes.update(property_result.outcomes)
            if isinstance(object_result.value, _HostValue) and isinstance(
                property_result.value,
                str,
            ):
                return (
                    _Reference(
                        "global_member",
                        host=object_result.value.name,
                        property_name=property_result.value,
                    ),
                    frozenset(outcomes),
                )
            if isinstance(object_result.value, _ObjectValue) and isinstance(
                property_result.value,
                str,
            ):
                return (
                    _Reference(
                        "object_member",
                        property_name=property_result.value,
                        owner=object_result.value,
                    ),
                    frozenset(outcomes),
                )
            if isinstance(object_result.value, _ObjectValue):
                self.has_unknown_effects = True
                outcomes.add("throw")
                return (
                    _Reference(
                        "object_member",
                        owner=object_result.value,
                    ),
                    frozenset(outcomes),
                )
            if isinstance(object_result.value, _ChoiceValue) and isinstance(
                property_result.value,
                str,
            ):
                possible_hosts = tuple(
                    dict.fromkeys(
                        choice.name
                        for choice in object_result.value.values
                        if isinstance(choice, _HostValue)
                    )
                )
                if possible_hosts:
                    return (
                        _Reference(
                            "possible_global_member",
                            possible_hosts=possible_hosts,
                            property_name=property_result.value,
                        ),
                        frozenset(outcomes),
                    )
            if isinstance(object_result.value, (_HostValue, _ChoiceValue)):
                self.has_unknown_effects = True
                outcomes.add("throw")
            if object_result.value is _UNKNOWN or isinstance(
                object_result.value,
                _ChoiceValue,
            ):
                self.has_unknown_effects = True
                outcomes.add("throw")
            return _Reference("other"), frozenset(outcomes)
        if node_type in {
            "AssignmentPattern",
            "ChainExpression",
            "ParenthesizedExpression",
            "RestElement",
        }:
            key = (
                "left"
                if node_type == "AssignmentPattern"
                else "argument"
                if node_type == "RestElement"
                else "expression"
            )
            return self._evaluate_reference(value.get(key), environment, certain=certain)
        return _Reference("other"), _NORMAL

    def _reference_value(
        self,
        reference: _Reference,
        environment: _Environment,
    ) -> tuple[object, frozenset[str]]:
        if reference.kind == "binding" and reference.name is not None:
            value = environment.resolve(reference.name)
            if value is _TDZ:
                return _UNKNOWN, frozenset({"throw"})
            return value, _NORMAL
        if reference.kind == "global_member":
            return _UNKNOWN, _NORMAL
        if reference.kind == "object_member" and isinstance(reference.owner, _ObjectValue):
            if reference.property_name is None:
                read = self._read_unknown_property(
                    reference.owner,
                    certain=True,
                )
                return read.value, read.outcomes
            read = self._read_property(
                reference.owner,
                reference.property_name,
                certain=True,
            )
            return read.value, read.outcomes
        if reference.kind == "possible_global_member":
            return _UNKNOWN, _NORMAL
        if reference.kind == "bare":
            return _UNKNOWN, _NORMAL
        return _UNKNOWN, _NORMAL

    def _apply_reference_write(
        self,
        reference: _Reference,
        assigned_value: object,
        environment: _Environment,
        *,
        certain: bool,
    ) -> frozenset[str]:
        if reference.kind == "binding" and reference.name is not None:
            if environment.assign(reference.name, assigned_value) == "throw":
                return frozenset({"throw"})
        elif reference.kind == "bare" and reference.name is not None:
            if certain:
                self.bare_writes.add(reference.name)
            else:
                self.possible_bare_writes.add(reference.name)
        elif (
            reference.kind == "global_member"
            and reference.host is not None
            and reference.property_name is not None
        ):
            write = (reference.host, reference.property_name)
            if certain:
                self.global_member_writes.add(write)
            else:
                self.possible_global_member_writes.add(write)
        elif reference.kind == "object_member" and isinstance(reference.owner, _ObjectValue):
            if reference.property_name is None:
                self.has_unknown_effects = True
                outcomes: set[str] = {"normal", "throw"}
                setters = [
                    value.setter
                    for _, value in reference.owner.properties
                    if isinstance(value, _AccessorValue) and value.setter is not None
                ]
                for setter in setters:
                    invoked = self._invoke_possible_accessor(
                        setter,
                        [assigned_value],
                        this_value=reference.owner,
                    )
                    outcomes.update(invoked.outcomes)
                return frozenset(outcomes)
            property_value = dict(reference.owner.properties).get(
                reference.property_name,
                _UNDEFINED,
            )
            if not reference.owner.complete:
                self.has_unknown_effects = True
                if isinstance(property_value, _AccessorValue) and property_value.setter is not None:
                    self._invoke_possible_accessor(
                        property_value.setter,
                        [assigned_value],
                        this_value=reference.owner,
                    )
                return frozenset({"normal", "throw"})
            if isinstance(property_value, _AccessorValue):
                if property_value.setter is None:
                    return frozenset({"throw"}) if environment.strict else _NORMAL
                invoked = self._invoke_function(
                    property_value.setter,
                    [assigned_value],
                    certain=certain,
                    this_value=reference.owner,
                )
                return invoked.outcomes
            self.has_unknown_effects = True
        elif reference.kind == "possible_global_member" and reference.property_name is not None:
            self.possible_global_member_writes.update(
                (host, reference.property_name) for host in reference.possible_hosts
            )
        return _NORMAL

    def _evaluate_binary_or_logical(
        self,
        node: dict[str, Any],
        environment: _Environment,
        *,
        certain: bool,
    ) -> _ExpressionResult:
        left = self._evaluate_expression(node.get("left"), environment, certain=certain)
        outcomes = set(left.outcomes)
        if "normal" not in outcomes:
            return _ExpressionResult(outcomes=frozenset(outcomes))
        operator = node.get("operator")
        if node.get("type") == "LogicalExpression":
            truth = _static_truthiness(left.value)
            skip_right = (
                operator == "&&"
                and truth is False
                or operator == "||"
                and truth is True
                or operator == "??"
                and left.value is not _UNKNOWN
                and left.value is not None
                and left.value is not _UNDEFINED
            )
            take_right = (
                operator == "&&"
                and truth is True
                or operator == "||"
                and truth is False
                or operator == "??"
                and (left.value is None or left.value is _UNDEFINED)
            )
            if skip_right:
                return left
            right_environment = environment if take_right else environment.clone()
            right = self._evaluate_expression(
                node.get("right"),
                right_environment,
                certain=certain and take_right,
            )
            if take_right:
                outcomes.remove("normal")
                outcomes.update(right.outcomes)
                return _ExpressionResult(right.value, frozenset(outcomes))
            skipped_environment = environment.clone()
            environment.join(right_environment, skipped_environment)
            outcomes.update(right.outcomes)
            return _ExpressionResult(_UNKNOWN, frozenset(outcomes))

        right = self._evaluate_expression(
            node.get("right"),
            environment,
            certain=certain and outcomes == {"normal"},
        )
        outcomes.discard("normal")
        outcomes.update(right.outcomes)
        return _ExpressionResult(
            _evaluate_binary(operator, left.value, right.value),
            frozenset(outcomes),
        )

    def _evaluate_conditional(
        self,
        node: dict[str, Any],
        environment: _Environment,
        *,
        certain: bool,
    ) -> _ExpressionResult:
        test = self._evaluate_expression(node.get("test"), environment, certain=certain)
        outcomes = set(test.outcomes)
        if "normal" not in outcomes:
            return _ExpressionResult(outcomes=frozenset(outcomes))
        truth = _static_truthiness(test.value)
        if truth is not None:
            selected = node.get("consequent" if truth else "alternate")
            result = self._evaluate_expression(selected, environment, certain=certain)
            outcomes.remove("normal")
            outcomes.update(result.outcomes)
            return _ExpressionResult(result.value, frozenset(outcomes))
        consequent_environment = environment.clone()
        alternate_environment = environment.clone()
        baseline_effects = self._snapshot_effects()
        branch_certain = certain and outcomes == {"normal"}
        consequent = self._evaluate_expression(
            node.get("consequent"),
            consequent_environment,
            certain=branch_certain,
        )
        consequent_effects = self._effect_delta(
            baseline_effects,
            self._snapshot_effects(),
        )
        self._restore_effects(baseline_effects)
        alternate = self._evaluate_expression(
            node.get("alternate"),
            alternate_environment,
            certain=branch_certain,
        )
        alternate_effects = self._effect_delta(
            baseline_effects,
            self._snapshot_effects(),
        )
        self._merge_effect_branches(
            baseline_effects,
            [consequent_effects, alternate_effects],
            promote_common=branch_certain,
        )
        environment.join(consequent_environment, alternate_environment)
        outcomes.remove("normal")
        outcomes.update(consequent.outcomes)
        outcomes.update(alternate.outcomes)
        value = (
            consequent.value
            if _same_static_value(
                consequent.value,
                alternate.value,
            )
            else _UNKNOWN
        )
        return _ExpressionResult(value, frozenset(outcomes))

    def _evaluate_call(
        self,
        node: dict[str, Any],
        environment: _Environment,
        *,
        certain: bool,
    ) -> _ExpressionResult:
        callee = self._evaluate_expression(
            node.get("callee"),
            environment,
            certain=certain,
        )
        outcomes = set(callee.outcomes)
        if "normal" not in outcomes:
            return _ExpressionResult(outcomes=frozenset(outcomes))

        if callee.value is _OPTIONAL_SHORT_CIRCUIT:
            if _chain_is_continuous(node, node.get("callee")):
                return _ExpressionResult(_UNDEFINED, frozenset(outcomes))
            callee = _ExpressionResult(_UNDEFINED, callee.outcomes)
        if node.get("optional") is True and (callee.value is None or callee.value is _UNDEFINED):
            return _ExpressionResult(_UNDEFINED, frozenset(outcomes))
        optional_unknown = node.get("optional") is True and callee.value is _UNKNOWN
        arguments = node.get("arguments")
        argument_values: list[object] = []
        if isinstance(arguments, list):
            for argument in arguments:
                if "normal" not in outcomes:
                    break
                spread = isinstance(argument, dict) and argument.get("type") == "SpreadElement"
                expression = argument.get("argument") if spread else argument
                result = self._evaluate_expression(
                    expression,
                    environment,
                    certain=certain and outcomes == {"normal"} and not optional_unknown,
                )
                outcomes.discard("normal")
                outcomes.update(result.outcomes)
                if "normal" not in result.outcomes:
                    continue
                if spread:
                    spread_values = _static_spread_values(result.value)
                    if spread_values is None:
                        if _is_known_non_iterable(result.value):
                            outcomes.remove("normal")
                            outcomes.add("throw")
                        else:
                            outcomes.add("throw")
                            self.has_unknown_effects = True
                    else:
                        argument_values.extend(spread_values)
                else:
                    argument_values.append(result.value)
        if "normal" not in outcomes:
            return _ExpressionResult(outcomes=frozenset(outcomes))

        call_certain = certain and outcomes == {"normal"} and not optional_unknown
        callee_node = node.get("callee")
        receiver = (
            self._member_receivers.pop(id(callee_node), None)
            if isinstance(callee_node, dict) and callee_node.get("type") == "MemberExpression"
            else None
        )
        builtin = self._apply_builtin_call(
            node.get("callee"),
            argument_values,
            environment,
            certain=call_certain,
        )
        if builtin is not None:
            outcomes.remove("normal")
            outcomes.update(builtin.outcomes)
            return _ExpressionResult(builtin.value, frozenset(outcomes))
        if isinstance(callee.value, _FunctionValue):
            if node.get("type") == "NewExpression" and not _function_is_constructable(callee.value):
                outcomes.remove("normal")
                outcomes.add("throw")
                return _ExpressionResult(outcomes=frozenset(outcomes))
            invoked = self._invoke_function(
                callee.value,
                argument_values,
                certain=call_certain,
                this_value=(
                    _ObjectValue((), True) if node.get("type") == "NewExpression" else receiver
                ),
            )
            outcomes.remove("normal")
            outcomes.update(invoked.outcomes)
            return _ExpressionResult(invoked.return_value, frozenset(outcomes))
        if isinstance(callee.value, _ClassValue):
            if node.get("type") == "NewExpression":
                return _ExpressionResult(_ObjectValue((), True), frozenset(outcomes))
            outcomes.remove("normal")
            outcomes.add("throw")
            return _ExpressionResult(outcomes=frozenset(outcomes))
        if _is_definitely_non_callable(callee.value):
            outcomes.remove("normal")
            outcomes.add("throw")
            return _ExpressionResult(outcomes=frozenset(outcomes))
        self.has_unknown_effects = True
        outcomes.add("throw")
        return _ExpressionResult(_UNKNOWN, frozenset(outcomes))

    def _apply_builtin_call(
        self,
        callee: object,
        arguments: list[object],
        environment: _Environment,
        *,
        certain: bool,
    ) -> _ExpressionResult | None:
        intrinsic, method = self._intrinsic_method(callee, environment)
        if intrinsic == "Object" and method == "defineProperty" and len(arguments) >= 3:
            target_status = _object_target_status(arguments[0])
            if target_status is False:
                return _ExpressionResult(outcomes=frozenset({"throw"}))
            if target_status is None:
                self.has_unknown_effects = True
                return _ExpressionResult(
                    outcomes=frozenset({"normal", "throw"}),
                )
            if not isinstance(arguments[1], str):
                self.has_unknown_effects = True
                return _ExpressionResult(
                    outcomes=frozenset({"normal", "throw"}),
                )
            descriptor = arguments[2]
            if (
                descriptor is None
                or descriptor is _UNDEFINED
                or isinstance(
                    descriptor,
                    (bool, int, float, str, _BigIntValue),
                )
            ):
                return _ExpressionResult(outcomes=frozenset({"throw"}))
            if not isinstance(descriptor, _ObjectValue):
                self.has_unknown_effects = True
                return _ExpressionResult(
                    outcomes=frozenset({"normal", "throw"}),
                )
            descriptor_outcomes = self._property_descriptor_outcomes(
                descriptor,
                certain=certain,
            )
            if "normal" not in descriptor_outcomes:
                return _ExpressionResult(
                    arguments[0],
                    descriptor_outcomes,
                )
            if isinstance(arguments[0], _HostValue):
                self._record_host_property(
                    arguments[0],
                    arguments[1],
                    certain=certain and descriptor_outcomes == {"normal"},
                )
            else:
                self.has_unknown_effects = True
            return _ExpressionResult(arguments[0], descriptor_outcomes)
        if intrinsic == "Object" and method == "defineProperties" and len(arguments) >= 2:
            target_status = _object_target_status(arguments[0])
            if target_status is False:
                return _ExpressionResult(outcomes=frozenset({"throw"}))
            if target_status is None:
                self.has_unknown_effects = True
                return _ExpressionResult(
                    outcomes=frozenset({"normal", "throw"}),
                )
            descriptors = arguments[1]
            if isinstance(descriptors, _ObjectValue):
                if not descriptors.complete:
                    self.has_unknown_effects = True
                    return _ExpressionResult(
                        outcomes=frozenset({"normal", "throw"}),
                    )
                define_outcomes: set[str] = {"normal"}
                for property_name, _ in descriptors.properties:
                    if "normal" not in define_outcomes:
                        break
                    descriptor_read = self._read_property(
                        descriptors,
                        property_name,
                        certain=certain and define_outcomes == {"normal"},
                    )
                    define_outcomes.discard("normal")
                    define_outcomes.update(descriptor_read.outcomes)
                    if "normal" not in descriptor_read.outcomes:
                        continue
                    if not isinstance(descriptor_read.value, _ObjectValue):
                        descriptor_status = _object_target_status(descriptor_read.value)
                        if descriptor_status is not False:
                            self.has_unknown_effects = True
                            define_outcomes.update({"normal", "throw"})
                        else:
                            define_outcomes.discard("normal")
                            define_outcomes.add("throw")
                        continue
                    descriptor_outcomes = self._property_descriptor_outcomes(
                        descriptor_read.value,
                        certain=certain and define_outcomes == {"normal"},
                    )
                    define_outcomes.discard("normal")
                    define_outcomes.update(descriptor_outcomes)
                    if "normal" in descriptor_outcomes:
                        self._record_host_property(
                            arguments[0],
                            property_name,
                            certain=certain and define_outcomes == {"normal"},
                        )
                if not isinstance(arguments[0], _HostValue):
                    self.has_unknown_effects = True
                return _ExpressionResult(
                    arguments[0],
                    frozenset(define_outcomes),
                )
            if descriptors is None or descriptors is _UNDEFINED:
                return _ExpressionResult(outcomes=frozenset({"throw"}))
            self.has_unknown_effects = True
            return _ExpressionResult(outcomes=frozenset({"normal", "throw"}))
        if intrinsic == "Object" and method == "assign" and len(arguments) >= 2:
            target = arguments[0]
            if target is None or target is _UNDEFINED:
                return _ExpressionResult(outcomes=frozenset({"throw"}))
            assign_outcomes: set[str] = {"normal"}
            for source in arguments[1:]:
                if "normal" not in assign_outcomes:
                    break
                if source is None or source is _UNDEFINED:
                    continue
                if isinstance(source, (bool, int, float, _BigIntValue)):
                    continue
                if isinstance(source, str):
                    source_properties: tuple[tuple[str, object], ...] = tuple(
                        (str(index), character) for index, character in enumerate(source)
                    )
                elif isinstance(source, _ObjectValue):
                    source_properties = source.properties
                else:
                    self.has_unknown_effects = True
                    return _ExpressionResult(
                        target,
                        frozenset(assign_outcomes | {"throw"}),
                    )
                if not isinstance(source, _ObjectValue):
                    source_complete = True
                else:
                    source_complete = source.complete
                if not source_complete:
                    self.has_unknown_effects = True
                    return _ExpressionResult(
                        target,
                        frozenset(assign_outcomes | {"throw"}),
                    )
                for property_name, property_value in source_properties:
                    if "normal" not in assign_outcomes:
                        break
                    copied_value = property_value
                    if isinstance(property_value, _AccessorValue):
                        getter = property_value.getter
                        if getter is None:
                            copied_value = _UNDEFINED
                        else:
                            invoked = self._invoke_function(
                                getter,
                                [],
                                certain=certain and assign_outcomes == {"normal"},
                                this_value=source,
                            )
                            assign_outcomes.discard("normal")
                            assign_outcomes.update(invoked.outcomes)
                            if "normal" not in invoked.outcomes:
                                continue
                            copied_value = invoked.return_value
                    if isinstance(target, _ObjectValue):
                        target_reference = _Reference(
                            "object_member",
                            property_name=property_name,
                            owner=target,
                        )
                        target_outcomes = self._apply_reference_write(
                            target_reference,
                            copied_value,
                            environment,
                            certain=certain and assign_outcomes == {"normal"},
                        )
                        assign_outcomes.discard("normal")
                        assign_outcomes.update(target_outcomes)
                        if "normal" not in target_outcomes:
                            continue
                    else:
                        self._record_host_property(
                            target,
                            property_name,
                            certain=certain and assign_outcomes == {"normal"},
                        )
            return _ExpressionResult(target, frozenset(assign_outcomes))
        if intrinsic == "Reflect" and method == "set" and len(arguments) >= 3:
            target_status = _object_target_status(arguments[0])
            if target_status is False:
                return _ExpressionResult(outcomes=frozenset({"throw"}))
            if target_status is None:
                self.has_unknown_effects = True
                return _ExpressionResult(
                    outcomes=frozenset({"normal", "throw"}),
                )
            if not isinstance(arguments[1], str):
                self.has_unknown_effects = True
                return _ExpressionResult(
                    outcomes=frozenset({"normal", "throw"}),
                )
            if isinstance(arguments[0], _ObjectValue):
                target_outcomes = self._apply_reference_write(
                    _Reference(
                        "object_member",
                        property_name=arguments[1],
                        owner=arguments[0],
                    ),
                    arguments[2],
                    environment,
                    certain=certain,
                )
                return _ExpressionResult(True, target_outcomes)
            self._record_host_property(arguments[0], arguments[1], certain=certain)
            return _ExpressionResult(True)
        return None

    def _property_descriptor_outcomes(
        self,
        descriptor: _ObjectValue,
        *,
        certain: bool,
    ) -> frozenset[str]:
        if not descriptor.complete:
            self.has_unknown_effects = True
            return frozenset({"normal", "throw"})

        properties = dict(descriptor.properties)
        property_names = set(properties)
        values: dict[str, object] = {}
        outcomes: set[str] = {"normal"}
        for property_name in (
            "enumerable",
            "configurable",
            "value",
            "writable",
            "get",
            "set",
        ):
            if property_name not in property_names or "normal" not in outcomes:
                continue
            read = self._read_property(
                descriptor,
                property_name,
                certain=certain and outcomes == {"normal"},
            )
            outcomes.discard("normal")
            outcomes.update(read.outcomes)
            if "normal" in read.outcomes:
                values[property_name] = read.value

        if "normal" not in outcomes:
            return frozenset(outcomes)
        is_data = bool(property_names.intersection({"value", "writable"}))
        is_accessor = bool(property_names.intersection({"get", "set"}))
        if is_data and is_accessor:
            outcomes.discard("normal")
            outcomes.add("throw")
            return frozenset(outcomes)

        for property_name in ("get", "set"):
            if property_name not in property_names:
                continue
            callable_status = _descriptor_callable_status(
                values.get(property_name, _UNKNOWN),
            )
            if callable_status is False:
                outcomes.discard("normal")
                outcomes.add("throw")
                return frozenset(outcomes)
            if callable_status is None:
                self.has_unknown_effects = True
                outcomes.add("throw")
        return frozenset(outcomes)

    def _record_host_property(
        self,
        host: object,
        property_name: object,
        *,
        certain: bool,
    ) -> None:
        if not isinstance(host, _HostValue) or not isinstance(property_name, str):
            return
        write = (host.name, property_name)
        if certain:
            self.global_member_writes.add(write)
        else:
            self.possible_global_member_writes.add(write)

    def _intrinsic_method(
        self,
        callee: object,
        environment: _Environment,
    ) -> tuple[str | None, str | None]:
        if not isinstance(callee, dict) or callee.get("type") != "MemberExpression":
            return None, None
        owner = callee.get("object")
        owner_name = owner.get("name") if isinstance(owner, dict) else None
        owner_value = environment.resolve(owner_name) if isinstance(owner_name, str) else _UNKNOWN
        property_name = _static_property_name(callee)
        if isinstance(owner_value, _IntrinsicValue):
            return owner_value.name, property_name
        return None, None

    def _invoke_function(
        self,
        function: _FunctionValue,
        arguments: list[object],
        *,
        certain: bool,
        this_value: object | None = None,
    ) -> _FlowResult:
        if function.node.get("generator") is True:
            return _FlowResult()
        if self._call_depth >= _MAX_STATIC_CALL_DEPTH:
            self.limit_exhausted = True
            return _FlowResult(frozenset())
        node_id = id(function.node)
        if node_id in self._active_functions:
            self.unresolved = True
            return _FlowResult(frozenset())
        self._active_functions.add(node_id)
        self._call_depth += 1
        is_async = function.node.get("async") is True
        if is_async:
            self._async_after_await.append(False)
        try:
            environment = _Environment(function.closure, strict=function.strict)
            identifier = function.node.get("id")
            name = identifier.get("name") if isinstance(identifier, dict) else None
            if isinstance(name, str):
                environment.declare(name, function)
            params = function.node.get("params")
            if not isinstance(params, list):
                self.unresolved = True
                return _FlowResult(frozenset())
            parameter_names: set[str] = set()
            for parameter in params:
                _collect_bound_names(parameter, parameter_names)
            for parameter_name in parameter_names:
                environment.declare(parameter_name, initialized=False)
            if function.node.get("type") != "ArrowFunctionExpression":
                environment.declare(
                    "this",
                    (
                        this_value
                        if this_value is not None
                        else _UNDEFINED
                        if function.strict
                        else _HostValue("globalThis")
                    ),
                )
            parameter_outcomes: set[str] = {"normal"}
            for index, parameter in enumerate(params):
                if "normal" not in parameter_outcomes:
                    break
                argument = arguments[index] if index < len(arguments) else _UNDEFINED
                bound = self._apply_pattern(
                    parameter,
                    argument,
                    environment,
                    certain=certain and parameter_outcomes == {"normal"},
                    initialize=True,
                )
                parameter_outcomes.discard("normal")
                parameter_outcomes.update(bound.outcomes)
            if "normal" not in parameter_outcomes:
                flow = _FlowResult(frozenset(parameter_outcomes))
            else:
                body = function.node.get("body")
                if not isinstance(body, dict):
                    self.unresolved = True
                    return _FlowResult(frozenset())
                if body.get("type") != "BlockStatement":
                    result = self._evaluate_expression(body, environment, certain=certain)
                    outcomes = set(result.outcomes)
                    if "normal" in outcomes:
                        outcomes.remove("normal")
                        outcomes.add("return")
                    flow = _FlowResult(frozenset(outcomes), result.value)
                else:
                    statements = body.get("body")
                    if not isinstance(statements, list):
                        self.unresolved = True
                        return _FlowResult(frozenset())
                    self._prepare_scope(statements, environment, hoist_vars=True)
                    flow = self._execute_statements(
                        statements,
                        environment,
                        certain=certain,
                    )
            caller_outcomes: set[str] = set()
            if is_async:
                caller_outcomes.add("normal")
            else:
                if "normal" in flow.outcomes or "return" in flow.outcomes:
                    caller_outcomes.add("normal")
                if "throw" in flow.outcomes:
                    caller_outcomes.add("throw")
            if any(outcome.startswith(("break", "continue")) for outcome in flow.outcomes):
                self.unresolved = True
            return _FlowResult(frozenset(caller_outcomes), flow.return_value)
        finally:
            if is_async:
                self._async_after_await.pop()
            self._call_depth -= 1
            self._active_functions.remove(node_id)

    def _evaluate_array(
        self,
        node: dict[str, Any],
        environment: _Environment,
        *,
        certain: bool,
    ) -> _ExpressionResult:
        elements = node.get("elements")
        if not isinstance(elements, list):
            self.unresolved = True
            return _ExpressionResult(outcomes=frozenset())
        outcomes: set[str] = {"normal"}
        values: list[object] = []
        for element in elements:
            if "normal" not in outcomes:
                break
            if element is None:
                values.append(_UNDEFINED)
                continue
            spread = isinstance(element, dict) and element.get("type") == "SpreadElement"
            result = self._evaluate_expression(
                element.get("argument") if spread else element,
                environment,
                certain=certain and outcomes == {"normal"},
            )
            outcomes.discard("normal")
            outcomes.update(result.outcomes)
            if "normal" not in result.outcomes:
                continue
            if spread:
                spread_values = _static_spread_values(result.value)
                if spread_values is None:
                    if _is_known_non_iterable(result.value):
                        outcomes.remove("normal")
                        outcomes.add("throw")
                    else:
                        outcomes.add("throw")
                        self.has_unknown_effects = True
                else:
                    values.extend(spread_values)
            else:
                values.append(result.value)
        return _ExpressionResult(_ArrayValue(tuple(values)), frozenset(outcomes))

    def _evaluate_object(
        self,
        node: dict[str, Any],
        environment: _Environment,
        *,
        certain: bool,
    ) -> _ExpressionResult:
        properties = node.get("properties")
        if not isinstance(properties, list):
            self.unresolved = True
            return _ExpressionResult(outcomes=frozenset())
        outcomes: set[str] = {"normal"}
        values: list[tuple[str, object]] = []
        complete = True
        for property_node in properties:
            if "normal" not in outcomes or not isinstance(property_node, dict):
                complete = False
                break
            if property_node.get("type") in {"SpreadElement", "ExperimentalSpreadProperty"}:
                spread = self._evaluate_expression(
                    property_node.get("argument"),
                    environment,
                    certain=certain and outcomes == {"normal"},
                )
                outcomes.discard("normal")
                outcomes.update(spread.outcomes)
                if "normal" not in spread.outcomes:
                    continue
                if spread.value is None or spread.value is _UNDEFINED:
                    continue
                if isinstance(spread.value, _ObjectValue):
                    for property_name, property_value in spread.value.properties:
                        if isinstance(property_value, _AccessorValue):
                            getter = property_value.getter
                            if getter is None:
                                copied_value = _UNDEFINED
                            else:
                                invoked = self._invoke_function(
                                    getter,
                                    [],
                                    certain=certain and outcomes == {"normal"},
                                    this_value=spread.value,
                                )
                                outcomes.discard("normal")
                                outcomes.update(invoked.outcomes)
                                copied_value = invoked.return_value
                        else:
                            copied_value = property_value
                        values.append((property_name, copied_value))
                    complete = complete and spread.value.complete
                else:
                    complete = False
                    if spread.value is _UNKNOWN:
                        self.has_unknown_effects = True
                        outcomes.add("throw")
                continue
            if property_node.get("type") != "Property":
                complete = False
                continue
            static_property_name: str | None = _static_property_name(property_node)
            if property_node.get("computed") is True:
                key_result = self._evaluate_expression(
                    property_node.get("key"),
                    environment,
                    certain=certain and outcomes == {"normal"},
                )
                outcomes.discard("normal")
                outcomes.update(key_result.outcomes)
                static_property_name = (
                    key_result.value if isinstance(key_result.value, str) else None
                )
            if property_node.get("kind") in {"get", "set"}:
                function_node = property_node.get("value")
                function_value = (
                    self._function_value(function_node, environment)
                    if isinstance(function_node, dict)
                    else None
                )
                result = _ExpressionResult(
                    _AccessorValue(
                        function_value if property_node.get("kind") == "get" else None,
                        function_value if property_node.get("kind") == "set" else None,
                    )
                )
            else:
                result = self._evaluate_expression(
                    property_node.get("value"),
                    environment,
                    certain=certain and outcomes == {"normal"},
                )
                outcomes.discard("normal")
                outcomes.update(result.outcomes)
            if static_property_name is None:
                complete = False
            else:
                self._store_object_property(
                    values,
                    static_property_name,
                    result.value,
                )
        return _ExpressionResult(
            _ObjectValue(tuple(values), complete),
            frozenset(outcomes),
        )

    @staticmethod
    def _store_object_property(
        properties: list[tuple[str, object]],
        name: str,
        value: object,
    ) -> None:
        for index in range(len(properties) - 1, -1, -1):
            existing_name, existing_value = properties[index]
            if existing_name != name:
                continue
            if isinstance(existing_value, _AccessorValue) and isinstance(
                value,
                _AccessorValue,
            ):
                properties[index] = (
                    name,
                    _AccessorValue(
                        value.getter or existing_value.getter,
                        value.setter or existing_value.setter,
                    ),
                )
            else:
                properties[index] = (name, value)
            return
        properties.append((name, value))

    def _evaluate_template(
        self,
        node: dict[str, Any],
        environment: _Environment,
        *,
        certain: bool,
    ) -> _ExpressionResult:
        expressions = node.get("expressions")
        quasis = node.get("quasis")
        if not isinstance(expressions, list) or not isinstance(quasis, list):
            self.unresolved = True
            return _ExpressionResult(outcomes=frozenset())
        evaluated = self._evaluate_expression_sequence(
            expressions,
            environment,
            certain=certain,
        )
        if expressions:
            return _ExpressionResult(_UNKNOWN, evaluated.outcomes)
        if len(quasis) == 1 and isinstance(quasis[0], dict):
            value = quasis[0].get("value")
            if isinstance(value, dict) and isinstance(value.get("cooked"), str):
                return _ExpressionResult(value["cooked"], evaluated.outcomes)
        return _ExpressionResult(_UNKNOWN, evaluated.outcomes)

    def _property_value(
        self,
        node: dict[str, Any],
        environment: _Environment,
        *,
        certain: bool,
    ) -> _ExpressionResult:
        if node.get("computed") is not True:
            property_node = node.get("property")
            name = property_node.get("name") if isinstance(property_node, dict) else None
            return _ExpressionResult(name if isinstance(name, str) else _UNKNOWN)
        return self._evaluate_expression(
            node.get("property"),
            environment,
            certain=certain,
        )

    def _apply_pattern(
        self,
        pattern: object,
        value: object,
        environment: _Environment,
        *,
        certain: bool,
        initialize: bool,
    ) -> _FlowResult:
        if not isinstance(pattern, dict):
            return _FlowResult()
        node_type = pattern.get("type")
        if node_type == "Identifier":
            name = pattern.get("name")
            if isinstance(name, str):
                if initialize:
                    if not environment.initialize(name, value):
                        environment.declare(name, value)
                    return _FlowResult()
                reference = (
                    _Reference("binding", name=name)
                    if environment.contains(name)
                    else _Reference("bare", name=name)
                )
                return _FlowResult(
                    self._apply_reference_write(
                        reference,
                        value,
                        environment,
                        certain=certain,
                    )
                )
            return _FlowResult()
        if node_type == "MemberExpression":
            reference, reference_outcomes = self._evaluate_reference(
                pattern,
                environment,
                certain=certain,
            )
            if "normal" not in reference_outcomes:
                return _FlowResult(reference_outcomes)
            return _FlowResult(
                self._apply_reference_write(
                    reference,
                    value,
                    environment,
                    certain=certain,
                )
            )
        if node_type == "AssignmentPattern":
            assigned_value = value
            assignment_outcomes: set[str] = {"normal"}
            if value is _UNDEFINED:
                default = self._evaluate_expression(
                    pattern.get("right"),
                    environment,
                    certain=certain,
                )
                assignment_outcomes = set(default.outcomes)
                assigned_value = default.value
            if "normal" in assignment_outcomes:
                bound = self._apply_pattern(
                    pattern.get("left"),
                    assigned_value,
                    environment,
                    certain=certain and assignment_outcomes == {"normal"},
                    initialize=initialize,
                )
                assignment_outcomes.discard("normal")
                assignment_outcomes.update(bound.outcomes)
            return _FlowResult(frozenset(assignment_outcomes))
        if node_type == "RestElement":
            return self._apply_pattern(
                pattern.get("argument"),
                value,
                environment,
                certain=certain,
                initialize=initialize,
            )
        if node_type == "ArrayPattern":
            elements = pattern.get("elements")
            if not isinstance(elements, list):
                self.unresolved = True
                return _FlowResult(frozenset())
            if value is None or value is _UNDEFINED or _is_known_non_iterable(value):
                return _FlowResult(frozenset({"throw"}))
            spread_values = _static_spread_values(value)
            array_outcomes: set[str] = {"normal"}
            if spread_values is None:
                spread_values = tuple(_UNKNOWN for _ in elements)
                array_outcomes.add("throw")
                self.has_unknown_effects = True
            value_index = 0
            for element in elements:
                if "normal" not in array_outcomes:
                    break
                if element is None:
                    value_index += 1
                    continue
                if isinstance(element, dict) and element.get("type") == "RestElement":
                    element_value: object = _ArrayValue(tuple(spread_values[value_index:]))
                else:
                    element_value = (
                        spread_values[value_index]
                        if value_index < len(spread_values)
                        else _UNDEFINED
                    )
                    value_index += 1
                bound = self._apply_pattern(
                    element,
                    element_value,
                    environment,
                    certain=certain and array_outcomes == {"normal"},
                    initialize=initialize,
                )
                array_outcomes.discard("normal")
                array_outcomes.update(bound.outcomes)
            return _FlowResult(frozenset(array_outcomes))
        if node_type == "ObjectPattern":
            properties = pattern.get("properties")
            if not isinstance(properties, list):
                self.unresolved = True
                return _FlowResult(frozenset())
            if value is None or value is _UNDEFINED:
                return _FlowResult(frozenset({"throw"}))
            object_outcomes: set[str] = {"normal"}
            for property_node in properties:
                if "normal" not in object_outcomes or not isinstance(property_node, dict):
                    break
                if property_node.get("type") != "Property":
                    target = property_node.get("argument")
                    selected_value: object = _ObjectValue((), False)
                else:
                    pattern_property_name = _static_property_name(property_node)
                    if property_node.get("computed") is True:
                        key = self._evaluate_expression(
                            property_node.get("key"),
                            environment,
                            certain=certain and object_outcomes == {"normal"},
                        )
                        object_outcomes.discard("normal")
                        object_outcomes.update(key.outcomes)
                        pattern_property_name = key.value if isinstance(key.value, str) else None
                    if pattern_property_name is None:
                        selected_value = _UNKNOWN
                        self.has_unknown_effects = True
                        object_outcomes.add("throw")
                    else:
                        read = self._read_property(
                            value,
                            pattern_property_name,
                            certain=certain and object_outcomes == {"normal"},
                        )
                        object_outcomes.discard("normal")
                        object_outcomes.update(read.outcomes)
                        selected_value = read.value
                    target = property_node.get("value")
                if "normal" in object_outcomes:
                    bound = self._apply_pattern(
                        target,
                        selected_value,
                        environment,
                        certain=certain and object_outcomes == {"normal"},
                        initialize=initialize,
                    )
                    object_outcomes.discard("normal")
                    object_outcomes.update(bound.outcomes)
            return _FlowResult(frozenset(object_outcomes))
        self.unresolved = True
        return _FlowResult(frozenset())


def _static_truthiness(value: object) -> bool | None:
    if value is _UNKNOWN:
        return None
    if isinstance(value, _ChoiceValue):
        truth_values = {
            truth for choice in value.values if (truth := _static_truthiness(choice)) is not None
        }
        if len(truth_values) == 1 and len(truth_values) == len(
            {_static_truthiness(choice) for choice in value.values}
        ):
            return next(iter(truth_values))
        return None
    if value is _UNDEFINED or value is None:
        return False
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return value != 0 and value == value
    if isinstance(value, str):
        return bool(value)
    if isinstance(
        value,
        (
            _ArrayValue,
            _ClassValue,
            _FunctionValue,
            _HostValue,
            _IntrinsicValue,
            _ObjectValue,
        ),
    ):
        return True
    if value is _REGEXP_VALUE:
        return True
    if isinstance(value, _BigIntValue):
        try:
            return int(value.value) != 0
        except ValueError:
            return None
    return None


def _static_iteration_values(
    value: object,
    *,
    for_in: bool,
) -> tuple[object, ...] | None:
    if for_in and (value is None or value is _UNDEFINED):
        return ()
    if for_in and isinstance(value, _ObjectValue) and value.complete:
        return tuple(property_name for property_name, _ in value.properties)
    if not for_in and isinstance(value, _ArrayValue):
        return value.elements
    if not for_in and isinstance(value, str):
        return tuple(value)
    return None


def _static_spread_values(value: object) -> tuple[object, ...] | None:
    if isinstance(value, _ArrayValue):
        return value.elements
    if isinstance(value, str):
        return tuple(value)
    return None


def _is_known_non_iterable(value: object) -> bool:
    return (
        value is None
        or value is _UNDEFINED
        or (isinstance(value, _ObjectValue) and value.complete)
        or isinstance(
            value,
            (
                bool,
                int,
                float,
                _BigIntValue,
                _ClassValue,
                _HostValue,
                _IntrinsicValue,
            ),
        )
    )


def _is_reference_expression(value: object) -> bool:
    current = value
    while isinstance(current, dict) and current.get("type") in {
        "ChainExpression",
        "ParenthesizedExpression",
    }:
        current = current.get("expression")
    return isinstance(current, dict) and current.get("type") in {
        "Identifier",
        "MemberExpression",
    }


def _object_target_status(value: object) -> bool | None:
    if value is _REGEXP_VALUE or isinstance(
        value,
        (
            _ArrayValue,
            _ClassValue,
            _FunctionValue,
            _HostValue,
            _IntrinsicValue,
            _ObjectValue,
        ),
    ):
        return True
    if (
        value is None
        or value is _UNDEFINED
        or isinstance(
            value,
            (
                bool,
                float,
                int,
                str,
                _BigIntValue,
            ),
        )
    ):
        return False
    return None


def _descriptor_callable_status(value: object) -> bool | None:
    if value is _UNDEFINED or isinstance(value, (_ClassValue, _FunctionValue)):
        return True
    if isinstance(value, _IntrinsicValue):
        return value.name == "Object"
    if value is _UNKNOWN or isinstance(value, _ChoiceValue):
        return None
    return False


def _same_static_value(left: object, right: object) -> bool:
    if left is right:
        return True
    if isinstance(left, (bool, float, int, str)) and isinstance(
        right,
        type(left),
    ):
        return left == right
    if isinstance(left, _HostValue) and isinstance(right, _HostValue):
        return left.name == right.name
    if isinstance(left, _IntrinsicValue) and isinstance(right, _IntrinsicValue):
        return left.name == right.name
    if isinstance(left, _BigIntValue) and isinstance(right, _BigIntValue):
        return left.value == right.value
    if isinstance(left, _ClassValue) and isinstance(right, _ClassValue):
        return left is right
    if isinstance(left, _FunctionValue) and isinstance(right, _FunctionValue):
        return left.node is right.node and left.closure is right.closure
    return False


def _static_strict_equal(left: object, right: object) -> bool | None:
    if left is _UNKNOWN or right is _UNKNOWN:
        return None
    if left is _UNDEFINED or right is _UNDEFINED:
        return left is right
    if left is None or right is None:
        return left is right
    if isinstance(left, bool) or isinstance(right, bool):
        return isinstance(left, bool) and isinstance(right, bool) and left == right
    if isinstance(left, (int, float)) and isinstance(right, (int, float)):
        return left == right
    if isinstance(left, str) and isinstance(right, str):
        return left == right
    if isinstance(left, _BigIntValue) or isinstance(right, _BigIntValue):
        return (
            isinstance(left, _BigIntValue)
            and isinstance(right, _BigIntValue)
            and left.value == right.value
        )
    if isinstance(left, (_ArrayValue, _FunctionValue, _ObjectValue)) or isinstance(
        right,
        (_ArrayValue, _FunctionValue, _ObjectValue),
    ):
        return left is right
    return None


def _join_values(left: object, right: object) -> object:
    if _same_static_value(left, right):
        return left
    choices: list[object] = []
    for value in (left, right):
        values = value.values if isinstance(value, _ChoiceValue) else (value,)
        for choice in values:
            if not any(_same_static_value(choice, existing) for existing in choices):
                choices.append(choice)
    return _ChoiceValue(tuple(choices))


def _evaluate_unary(operator: object, value: object) -> object:
    if operator == "!":
        truth = _static_truthiness(value)
        return not truth if truth is not None else _UNKNOWN
    if operator == "void":
        return _UNDEFINED
    if operator == "typeof":
        if value is _UNDEFINED:
            return "undefined"
        if isinstance(value, bool):
            return "boolean"
        if isinstance(value, (int, float)):
            return "number"
        if isinstance(value, str):
            return "string"
        if isinstance(value, _FunctionValue):
            return "function"
        if value is not _UNKNOWN:
            return "object"
    if operator in {"+", "-"} and isinstance(value, (int, float)):
        return value if operator == "+" else -value
    if operator == "~" and isinstance(value, int):
        return ~value
    return _UNKNOWN


def _evaluate_binary(operator: object, left: object, right: object) -> object:
    if left is _UNKNOWN or right is _UNKNOWN:
        return _UNKNOWN
    if operator == "+":
        if isinstance(left, str) or isinstance(right, str):
            if isinstance(left, (str, int, float, bool)) and isinstance(
                right,
                (str, int, float, bool),
            ):
                return f"{left}{right}"
        elif isinstance(left, (int, float)) and isinstance(right, (int, float)):
            return left + right
    if operator in {"===", "!=="}:
        equal = _static_strict_equal(left, right)
        return equal if operator == "===" or equal is None else not equal
    if operator in {"==", "!="}:
        equal = _static_loose_equal(left, right)
        return equal if operator == "==" or equal is None else not equal
    if (
        operator in {"<", "<=", ">", ">="}
        and isinstance(left, (int, float))
        and isinstance(right, (int, float))
    ):
        if operator == "<":
            return left < right
        if operator == "<=":
            return left <= right
        if operator == ">":
            return left > right
        return left >= right
    if operator in {"<", "<=", ">", ">="} and isinstance(left, str) and isinstance(right, str):
        if operator == "<":
            return left < right
        if operator == "<=":
            return left <= right
        if operator == ">":
            return left > right
        return left >= right
    return _UNKNOWN


def _static_loose_equal(left: object, right: object) -> bool | None:
    strict = _static_strict_equal(left, right)
    if strict is not None and type(left) is type(right):
        return strict
    if (left is None and right is _UNDEFINED) or (left is _UNDEFINED and right is None):
        return True
    if isinstance(left, bool):
        return _static_loose_equal(int(left), right)
    if isinstance(right, bool):
        return _static_loose_equal(left, int(right))
    if isinstance(left, str) and isinstance(right, (int, float)):
        try:
            return float(left.strip() or "0") == right
        except ValueError:
            return False
    if isinstance(right, str) and isinstance(left, (int, float)):
        return _static_loose_equal(right, left)
    return False if strict is False else None


def _logical_assignment_decision(operator: object, value: object) -> bool | None:
    if operator == "??=":
        if value is _UNKNOWN or isinstance(value, _ChoiceValue):
            return None
        return value is None or value is _UNDEFINED
    truth = _static_truthiness(value)
    if truth is None:
        return None
    return truth if operator == "&&=" else not truth


def _is_definitely_non_callable(value: object) -> bool:
    return (
        value is None
        or value is _UNDEFINED
        or value is _REGEXP_VALUE
        or isinstance(
            value,
            (
                bool,
                int,
                float,
                str,
                _ArrayValue,
                _BigIntValue,
                _HostValue,
                _ObjectValue,
            ),
        )
    )


def _function_is_constructable(function: _FunctionValue) -> bool:
    return (
        function.node.get("type") != "ArrowFunctionExpression"
        and function.node.get("async") is not True
        and function.node.get("generator") is not True
    )


def _is_constructable(value: object) -> bool | None:
    if isinstance(value, _ClassValue):
        return True
    if isinstance(value, _FunctionValue):
        return _function_is_constructable(value)
    if value is _UNKNOWN or isinstance(value, _ChoiceValue):
        return None
    return False


def _chain_is_continuous(parent: dict[str, Any], child: object) -> bool:
    parent_range = parent.get("range")
    child_range = child.get("range") if isinstance(child, dict) else None
    return (
        isinstance(parent_range, list)
        and len(parent_range) == 2
        and isinstance(child_range, list)
        and len(child_range) == 2
        and parent_range[0] == child_range[0]
    )


def _abrupt_completion_name(kind: str, label: object) -> str:
    name = label.get("name") if isinstance(label, dict) else None
    return f"{kind}:{name}" if isinstance(name, str) else kind


def _target_iteration_node(value: object) -> dict[str, Any] | None:
    current = value
    while isinstance(current, dict) and current.get("type") == "LabeledStatement":
        current = current.get("body")
    return current if isinstance(current, dict) and current.get("type") in _LOOP_NODES else None


def _is_unconditional_loop_test(test: object) -> bool:
    return (
        not isinstance(test, dict)
        or test.get("type") == "EmptyStatement"
        or (
            test.get("type") == "Literal"
            and test.get("value") is True
            and not isinstance(test.get("bigint"), str)
        )
    )


def _static_property_name(node: dict[str, Any]) -> str | None:
    key_name = "property" if node.get("type") == "MemberExpression" else "key"
    key = node.get(key_name)
    if not isinstance(key, dict):
        return None
    if node.get("computed") is not True and key.get("type") in {
        "Identifier",
        "PrivateIdentifier",
    }:
        name = key.get("name")
        return name if isinstance(name, str) else None
    value = key.get("value")
    return value if isinstance(value, str) else None


def _child_nodes(node: dict[str, Any]) -> list[dict[str, Any]]:
    children: list[dict[str, Any]] = []
    for value in node.values():
        if isinstance(value, dict) and isinstance(value.get("type"), str):
            children.append(value)
        elif isinstance(value, list):
            children.extend(
                item
                for item in value
                if isinstance(item, dict) and isinstance(item.get("type"), str)
            )
    return children


def _append_child_nodes(node: dict[str, Any], pending: list[dict[str, Any]]) -> None:
    pending.extend(_child_nodes(node))
