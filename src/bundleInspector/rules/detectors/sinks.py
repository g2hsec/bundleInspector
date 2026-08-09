"""
DOM-XSS / code-injection sink detector.

Flags dangerous JavaScript sinks -- HTML-injection (innerHTML, document.write, jQuery
.html()/.append(), insertAdjacentHTML), attribute-injection (setAttribute src/href/on*),
and code-execution (eval, new Function, string setTimeout/setInterval) -- when the injected
argument is DYNAMIC (a variable / concatenation / template-with-expression rather than a
static string literal). A dynamic argument reaching one of these sinks is the client-side
half of a DOM-based or stored XSS / code-injection vulnerability.

This is a client-side INDICATOR: it does not prove the source is attacker-controlled (that
needs taint tracking / DAST), but it precisely points a reviewer at every injectable sink.
"""

from __future__ import annotations

import re
from bisect import bisect_left, bisect_right
from collections.abc import Iterator, Mapping
from typing import Any

from bundleInspector.rules.base import AnalysisContext, BaseRule, RuleResult
from bundleInspector.rules.detectors.public_config import (
    _static_atob_values_from_analysis,
    public_static_analysis,
)
from bundleInspector.storage.models import (
    Category,
    Confidence,
    IntermediateRepresentation,
    Severity,
)

_MAX_DOM_SINK_AST_NODES = 300_000

# AST node types that represent a runtime (non-static) value.
_DYNAMIC_NODE_TYPES = frozenset(
    {
        "Identifier",
        "MemberExpression",
        "CallExpression",
        "BinaryExpression",
        "ConditionalExpression",
        "LogicalExpression",
        "NewExpression",
        "AwaitExpression",
        "TaggedTemplateExpression",
        "SequenceExpression",
        "ChainExpression",
    }
)

# Attribute names that execute or navigate when their value is attacker-controlled.
_DANGEROUS_ATTRS = frozenset(
    {
        "src",
        "href",
        "xlink:href",
        "onerror",
        "onload",
        "onclick",
        "formaction",
        "action",
        "data",
        "srcdoc",
        "background",
        "poster",
        "codebase",
    }
)


def _is_dynamic(node: Any) -> bool:
    """True if an argument/RHS node is a runtime value, not a static literal."""
    if not isinstance(node, dict):
        return False
    node_type = node.get("type")
    if node_type == "Literal":
        return False
    if node_type == "TemplateLiteral":
        # `foo` is static; `foo${x}` is dynamic.
        return bool(node.get("expressions"))
    return node_type in _DYNAMIC_NODE_TYPES


def _literal_str(node: Any) -> str:
    """Return a string-literal value, else ''."""
    if isinstance(node, dict) and node.get("type") == "Literal":
        value = node.get("value")
        if isinstance(value, str):
            return value
    return ""


def _expr_source(node: Any, _depth: int = 0) -> str:
    """Best-effort source text of a (member/identifier/call) expression, e.g. `item.image_url`,
    `e.target.result`, `data.filePath` -- shown so a reviewer sees WHAT flows into the sink."""
    if not isinstance(node, dict) or _depth > 8:
        return "<expr>"
    t = node.get("type")
    if t == "Identifier":
        return node.get("name") or "<id>"
    if t == "ThisExpression":
        return "this"
    if t == "Literal":
        return repr(node.get("value"))
    if t == "MemberExpression":
        obj = _expr_source(node.get("object"), _depth + 1)
        prop = node.get("property", {})
        key = prop.get("name") or (
            prop.get("value") if isinstance(prop.get("value"), str) else None
        )
        return f"{obj}.{key}" if key else f"{obj}[…]"
    if t == "CallExpression":
        return f"{_expr_source(node.get('callee'), _depth + 1)}(…)"
    return "<expr>"


_SENTINEL = "\x00"
# A sentinel (interpolated expression) sitting as the VALUE of a dangerous HTML attribute:
#   <img src="${x}">  ->  ... src="␀ ;  <a href='${u}'  ;  onerror="${x}"
_DANGER_ATTR_RE = re.compile(
    # Bounded ({0,2048}): the unbounded `[^"'<>\x00]*` before the required `\x00` sentinel
    # backtracked O(n^2) on a long attacker-controlled template literal (e.g. `<`+`src=` repeated),
    # scanning to the sentinel at every attr-start. A real attribute-value prefix before a `${...}`
    # interpolation is short, so the match set is unchanged.
    r"""(?ix)
    (?P<attr>on\w{1,64}|src|href|xlink:href|srcdoc|formaction|action|poster|background)
    \s*=\s*["']?[^"'<>\x00]{0,2048}\x00
    """,
)
# Event handlers / srcdoc / style / formaction execute directly -> higher severity than a
# src/href value-injection (which needs an attribute break-out first).
_EXEC_ATTRS = ("on", "srcdoc", "style", "formaction")


def _flatten_concat(node: Any, out: list) -> None:
    """Flatten a string `+` concatenation into ordered operands (left-to-right)."""
    if (
        isinstance(node, dict)
        and node.get("type") == "BinaryExpression"
        and node.get("operator") == "+"
    ):
        _flatten_concat(node.get("left"), out)
        _flatten_concat(node.get("right"), out)
    else:
        out.append(node)


class DomSinkDetector(BaseRule):
    """Detect DOM-XSS and code-injection sinks fed a dynamic argument."""

    id = "sink-detector"
    name = "DOM-XSS / Code-Injection Sink Detector"
    description = "Detects HTML-injection, attribute-injection and code-execution sinks"
    category = Category.SINK
    severity = Severity.MEDIUM

    # jQuery / DOM HTML-injection methods (method name -> arg index carrying the HTML).
    _HTML_CALL_SINKS = {
        "html": 0,
        "append": 0,
        "prepend": 0,
        "after": 0,
        "before": 0,
        "replaceWith": 0,
        "wrap": 0,
        "appendTo": 0,
        "prependTo": 0,
    }
    _JQUERY_EXCLUSIVE_HTML_METHODS = {"html", "wrap", "appendTo", "prependTo"}
    # code-execution call sinks.
    _EVAL_NAMES = {"eval"}
    _TIMER_NAMES = {"setTimeout", "setInterval", "setImmediate", "execScript"}
    _REACT_ELEMENT_CALLS = {
        "createElement",
        "jsx",
        "jsxs",
        "jsxDEV",
        "_jsx",
        "_jsxs",
        "_jsxDEV",
    }
    _DOM_RECEIVER_NAMES = {
        "__bundleinspector_jsx_element__",
        "a",
        "body",
        "box",
        "el",
        "element",
        "frame",
        "iframe",
        "inner",
        "input",
        "node",
        "out",
        "output",
        "outer",
        "target",
    }
    _EVENT_NAMES = {"e", "ev", "evt", "event", "$event", "nativeevent", "domevent"}
    _EVENT_CONSTRUCTORS = {
        "CustomEvent",
        "Event",
        "InputEvent",
        "KeyboardEvent",
        "MessageEvent",
        "MouseEvent",
        "PointerEvent",
    }
    _GLOBAL_HOSTS = {"window", "self", "globalThis"}
    _REACT_ROOTS = {
        "React",
        "jsxRuntime",
        "_jsxRuntime",
        "jsx_runtime",
        "reactJsxRuntime",
    }

    def match(
        self,
        ir: IntermediateRepresentation,
        context: AnalysisContext,
    ) -> Iterator[RuleResult]:
        raw_ast = ir.raw_ast or {}
        analysis = public_static_analysis(ir, context)
        if not analysis.source_binding_valid:
            return
        detector_semantic_authority = bool(
            context.file_hash == ir.file_hash
            and not raw_ast.get("partial")
            and not raw_ast.get("regex_fallback")
        )
        if not detector_semantic_authority:
            yield from self._match_direct_ast(raw_ast, context)
            return
        nodes = list(self._iter_bounded_nodes(raw_ast, context))
        jquery_sites = self._jquery_html_call_sites(raw_ast, nodes)
        typed_sites, constants = self._typed_call_sites(
            raw_ast,
            context,
            nodes,
            atob_values=_static_atob_values_from_analysis(analysis),
        )
        yield from self._match_calls(ir, jquery_sites, typed_sites)
        yield from self._match_ast(
            raw_ast,
            jquery_sites,
            typed_sites,
            constants,
            context,
            nodes,
        )

    def _match_direct_ast(
        self,
        raw_ast: dict,
        context: AnalysisContext,
        nodes: list[dict] | None = None,
    ) -> Iterator[RuleResult]:
        """Emit raw, direct sink syntax without alias, composition, or decoded-key inference."""
        node_stream: Iterator[dict] = (
            self._iter_bounded_nodes(raw_ast, context) if nodes is None else iter(nodes)
        )
        for node in node_stream:
            if node.get("type") != "AssignmentExpression" or node.get("operator") not in {
                "=",
                "+=",
            }:
                continue
            left = node.get("left")
            if not isinstance(left, dict) or left.get("type") != "MemberExpression":
                continue
            prop = left.get("property") or {}
            if left.get("computed"):
                prop_name = (
                    prop.get("value")
                    if prop.get("type") == "Literal" and isinstance(prop.get("value"), str)
                    else ""
                )
            else:
                prop_name = prop.get("name") if isinstance(prop.get("name"), str) else ""
            if prop_name not in {"innerHTML", "outerHTML", "srcdoc"}:
                continue
            if not _is_dynamic(node.get("right")):
                continue
            loc = (node.get("loc") or {}).get("start", {})
            is_srcdoc = prop_name == "srcdoc"
            yield self._result(
                f"{prop_name}=",
                "dom_attr_sink" if is_srcdoc else "dom_html_sink",
                Severity.HIGH,
                Confidence.MEDIUM,
                loc.get("line", 0),
                loc.get("column", 0),
                f"Direct {prop_name} assignment with a dynamic value",
                metadata={"sink_attr": "srcdoc"} if is_srcdoc else None,
            )

    @classmethod
    def _iter_nodes(cls, raw_ast: dict) -> Iterator[dict]:
        yield from cls._iter_bounded_nodes(raw_ast)

    @classmethod
    def _iter_bounded_nodes(
        cls,
        raw_ast: dict,
        context: AnalysisContext | None = None,
    ) -> Iterator[dict]:
        if not isinstance(raw_ast, dict):
            return
        seen: set[int] = set()
        iterators: list[Iterator[dict]] = [iter((raw_ast,))]
        emitted = 0

        def children(node: dict) -> Iterator[dict]:
            # Preserve the historical LIFO traversal order without materializing all children.
            for value in reversed(tuple(node.values())):
                if isinstance(value, dict):
                    yield value
                elif isinstance(value, list):
                    yield from (item for item in reversed(value) if isinstance(item, dict))

        while iterators:
            try:
                node = next(iterators[-1])
            except StopIteration:
                iterators.pop()
                continue
            identity = id(node)
            if identity in seen:
                continue
            if emitted >= _MAX_DOM_SINK_AST_NODES:
                if context is not None:
                    event = {
                        "component": cls.id,
                        "reason": "ast_node_cap",
                        "processed": _MAX_DOM_SINK_AST_NODES,
                        "limit": _MAX_DOM_SINK_AST_NODES,
                        "partial_results": True,
                    }
                    events = context.metadata.setdefault(
                        "analysis_incomplete",
                        [],
                    )
                    if isinstance(events, list) and event not in events:
                        events.append(event)
                return
            seen.add(identity)
            emitted += 1
            yield node
            iterators.append(children(node))

    @staticmethod
    def _property_name(node: Any) -> str:
        if not isinstance(node, dict):
            return ""
        value = node.get("name")
        if isinstance(value, str):
            return value
        value = node.get("value")
        return value if isinstance(value, str) else ""

    @classmethod
    def _callee_name(cls, callee: Any) -> str:
        if not isinstance(callee, dict):
            return ""
        if callee.get("type") == "Identifier":
            return cls._property_name(callee)
        if callee.get("type") == "MemberExpression":
            return cls._property_name(callee.get("property"))
        return ""

    @classmethod
    def _is_jquery_expr(cls, node: Any, bindings: set[str], depth: int = 0) -> bool:
        if not isinstance(node, dict) or depth > 12:
            return False
        node_type = node.get("type")
        if node_type == "Identifier":
            name = cls._property_name(node)
            return name in {"$", "jQuery"} or name.startswith("$") or name in bindings
        if node_type == "CallExpression":
            return cls._is_jquery_expr(node.get("callee"), bindings, depth + 1)
        if node_type == "MemberExpression":
            return cls._is_jquery_expr(node.get("object"), bindings, depth + 1)
        return False

    @classmethod
    def _jquery_html_call_sites(
        cls,
        raw_ast: dict,
        nodes: list[dict] | None = None,
    ) -> set[tuple[int, int]]:
        nodes = list(cls._iter_nodes(raw_ast)) if nodes is None else nodes
        bindings: set[str] = set()
        changed = True
        while changed:
            changed = False
            for node in nodes:
                if node.get("type") != "VariableDeclarator":
                    continue
                ident = node.get("id") or {}
                name = cls._property_name(ident)
                if (
                    name
                    and name not in bindings
                    and cls._is_jquery_expr(node.get("init"), bindings)
                ):
                    bindings.add(name)
                    changed = True
        sites: set[tuple[int, int]] = set()
        for node in nodes:
            if node.get("type") != "CallExpression":
                continue
            callee = node.get("callee") or {}
            if not isinstance(callee, dict) or callee.get("type") != "MemberExpression":
                continue
            name = cls._property_name(callee.get("property"))
            if name not in cls._HTML_CALL_SINKS:
                continue
            if name not in cls._JQUERY_EXCLUSIVE_HTML_METHODS and not cls._is_jquery_expr(
                callee.get("object"), bindings
            ):
                continue
            loc = (node.get("loc") or {}).get("start", {})
            sites.add((loc.get("line", 0), loc.get("column", 0)))
        return sites

    @classmethod
    def _typed_call_sites(
        cls,
        raw_ast: dict,
        context: AnalysisContext,
        nodes: list[dict] | None = None,
        *,
        atob_values: Mapping[tuple[int, int], str] | None = None,
    ) -> tuple[set[tuple[str, int, int]], dict[int, str]]:
        nodes = list(cls._iter_nodes(raw_ast)) if nodes is None else nodes
        atob_values = {} if atob_values is None else atob_values
        declarators: dict[tuple[int, str], list[dict]] = {}
        react_direct_bindings: set[tuple[int, str]] = set()
        react_namespace_bindings: set[tuple[int, str]] = set()
        react_direct_origins: dict[tuple[int, str], list[dict]] = {}
        react_namespace_origins: dict[tuple[int, str], list[dict]] = {}
        event_target_bindings: set[tuple[int, str]] = set()
        event_object_bindings: set[tuple[int, str]] = set()
        event_target_origins: dict[tuple[int, str], list[dict]] = {}
        event_object_origins: dict[tuple[int, str], list[dict]] = {}
        parameter_defaults: list[tuple[int, int, dict]] = []
        conventional_event_parameters: list[tuple[int, int, dict]] = []
        scope_names: dict[int, set[str]] = {0: set()}
        parents: dict[int, dict] = {}
        reassignment_nodes: list[dict] = []
        lexical_scope_types = {
            "BlockStatement",
            "CatchClause",
            "ForInStatement",
            "ForOfStatement",
            "ForStatement",
            "FunctionDeclaration",
            "FunctionExpression",
            "ArrowFunctionExpression",
            "Program",
            "StaticBlock",
            "SwitchStatement",
        }
        function_scope_types = {
            "FunctionDeclaration",
            "FunctionExpression",
            "ArrowFunctionExpression",
            "Program",
        }

        def map_parents(node: Any) -> None:
            if not isinstance(node, dict):
                return
            for key, value in node.items():
                if key in {"loc", "range", "raw"}:
                    continue
                if isinstance(value, dict):
                    parents.setdefault(id(value), node)
                    map_parents(value)
                elif isinstance(value, list):
                    for item in value:
                        if isinstance(item, dict):
                            parents.setdefault(id(item), node)
                            map_parents(item)

        map_parents(raw_ast)

        def nearest_scope(node: Any, *, function_only: bool = False) -> int:
            current = parents.get(id(node)) if isinstance(node, dict) else None
            allowed = function_scope_types if function_only else lexical_scope_types
            while isinstance(current, dict):
                if current.get("type") in allowed:
                    return 0 if current.get("type") == "Program" else id(current)
                current = parents.get(id(current))
            return 0

        def declaration_scope(node: Any) -> int:
            declaration = parents.get(id(node)) if isinstance(node, dict) else None
            function_only = (
                isinstance(declaration, dict)
                and declaration.get("type") == "VariableDeclaration"
                and declaration.get("kind") == "var"
            )
            return nearest_scope(node, function_only=function_only)

        def visible_scope_ids(node: Any) -> list[int]:
            visible: list[int] = []
            current = parents.get(id(node)) if isinstance(node, dict) else None
            while isinstance(current, dict):
                if current.get("type") in lexical_scope_types:
                    scope_id = 0 if current.get("type") == "Program" else id(current)
                    if scope_id not in visible:
                        visible.append(scope_id)
                current = parents.get(id(current))
            if 0 not in visible:
                visible.append(0)
            return visible

        def identifier_names(pattern: Any) -> set[str]:
            if not isinstance(pattern, dict):
                return set()
            pattern_type = pattern.get("type")
            if pattern_type == "Identifier":
                name = cls._property_name(pattern)
                return {name} if name else set()
            names: set[str] = set()
            if pattern_type == "ObjectPattern":
                for prop in pattern.get("properties") or []:
                    if not isinstance(prop, dict):
                        continue
                    names.update(
                        identifier_names(
                            prop.get("value")
                            if prop.get("type") == "Property"
                            else prop.get("argument")
                        )
                    )
            elif pattern_type == "ArrayPattern":
                for item in pattern.get("elements") or []:
                    names.update(identifier_names(item))
            elif pattern_type in {"AssignmentPattern", "RestElement"}:
                names.update(identifier_names(pattern.get("left") or pattern.get("argument")))
            return names

        def event_target_names(pattern: Any) -> set[str]:
            while isinstance(pattern, dict) and pattern.get("type") == "AssignmentPattern":
                pattern = pattern.get("left")
            if not isinstance(pattern, dict) or pattern.get("type") != "ObjectPattern":
                return set()
            names: set[str] = set()
            for prop in pattern.get("properties") or []:
                if not isinstance(prop, dict) or prop.get("type") != "Property":
                    continue
                if cls._property_name(prop.get("key")).lower() not in {
                    "target",
                    "currenttarget",
                }:
                    continue
                names.update(identifier_names(prop.get("value")))
            return names

        def has_explicit_default(pattern: Any) -> bool:
            return bool(isinstance(pattern, dict) and pattern.get("type") == "AssignmentPattern")

        def register_react_binding(
            binding: tuple[int, str],
            origin: dict,
            *,
            namespace: bool,
        ) -> None:
            bindings = react_namespace_bindings if namespace else react_direct_bindings
            origins = react_namespace_origins if namespace else react_direct_origins
            bindings.add(binding)
            origins.setdefault(binding, []).append(origin)

        for node in nodes:
            node_type = node.get("type")
            if node_type == "VariableDeclarator":
                names = identifier_names(node.get("id"))
                scope_id = declaration_scope(node)
                scope_names.setdefault(scope_id, set()).update(names)
                for name in names:
                    declarators.setdefault((scope_id, name), []).append(node)
            elif node_type in {
                "FunctionDeclaration",
                "FunctionExpression",
                "ArrowFunctionExpression",
            }:
                own_scope = id(node)
                scope_names.setdefault(own_scope, set())
                name_scope = (
                    declaration_scope(node) if node_type == "FunctionDeclaration" else own_scope
                )
                scope_names.setdefault(name_scope, set()).update(identifier_names(node.get("id")))
                for parameter_index, param in enumerate(node.get("params") or []):
                    scope_names[own_scope].update(identifier_names(param))
                    if has_explicit_default(param):
                        parameter_defaults.append((own_scope, parameter_index, param))
                    else:
                        conventional_event_parameters.append((own_scope, parameter_index, param))
            elif node_type == "ClassDeclaration":
                scope_names.setdefault(declaration_scope(node), set()).update(
                    identifier_names(node.get("id"))
                )
            elif node_type == "ImportDeclaration":
                source = _literal_str(node.get("source")).lower()
                scope_id = declaration_scope(node)
                for specifier in node.get("specifiers") or []:
                    if not isinstance(specifier, dict):
                        continue
                    local = specifier.get("local") or {}
                    name = cls._property_name(local)
                    if not name:
                        continue
                    scope_names.setdefault(scope_id, set()).add(name)
                    imported_node = specifier.get("imported") or {}
                    imported = cls._property_name(imported_node).lower()
                    binding = (scope_id, name)
                    specifier_type = specifier.get("type")
                    if source in {
                        "react",
                        "react/jsx-runtime",
                        "react/jsx-dev-runtime",
                    } and (
                        specifier_type in {"ImportDefaultSpecifier", "ImportNamespaceSpecifier"}
                        or imported == "default"
                    ):
                        register_react_binding(
                            binding,
                            specifier,
                            namespace=True,
                        )
                    elif (source == "react" and imported == "createelement") or (
                        source
                        in {
                            "react/jsx-runtime",
                            "react/jsx-dev-runtime",
                        }
                        and imported in {factory.lower() for factory in cls._REACT_ELEMENT_CALLS}
                    ):
                        register_react_binding(
                            binding,
                            specifier,
                            namespace=False,
                        )
            elif node_type == "CatchClause":
                scope_names.setdefault(id(node), set()).update(identifier_names(node.get("param")))
            elif node_type in {"AssignmentExpression", "UpdateExpression"}:
                reassignment_nodes.append(node)

        def resolve_binding(name: str, node: Any) -> tuple[int, str] | None:
            for scope_id in visible_scope_ids(node):
                if name in scope_names.get(scope_id, set()):
                    return scope_id, name
            return None

        reassignments_by_binding: dict[tuple[int, str], list[dict]] = {}
        for node in reassignment_nodes:
            target = (
                node.get("left")
                if node.get("type") == "AssignmentExpression"
                else node.get("argument")
            )
            if not isinstance(target, dict) or target.get("type") == "MemberExpression":
                continue
            for name in identifier_names(target):
                resolved = resolve_binding(name, node)
                binding = resolved if resolved is not None else (0, name)
                reassignments_by_binding.setdefault(binding, []).append(node)
        reassigned_bindings = set(reassignments_by_binding)

        def intrinsic_constant(node: Any) -> str | None:
            if not isinstance(node, dict):
                return None
            raw_range = node.get("range")
            if (
                not isinstance(raw_range, (list, tuple))
                or len(raw_range) != 2
                or not all(isinstance(offset, int) for offset in raw_range)
            ):
                return None
            return atob_values.get((raw_range[0], raw_range[1]))

        def static_constant(node: Any, depth: int = 0) -> str | None:
            if not isinstance(node, dict) or depth > 12:
                return None
            intrinsic = intrinsic_constant(node)
            if intrinsic is not None:
                return intrinsic
            literal = _literal_str(node)
            if literal:
                return literal
            if node.get("type") == "TemplateLiteral" and not node.get("expressions"):
                quasis = node.get("quasis") or []
                if len(quasis) != 1 or not isinstance(quasis[0], dict):
                    return None
                value = quasis[0].get("value") or {}
                cooked = value.get("cooked")
                if isinstance(cooked, str):
                    return cooked
                raw = value.get("raw")
                return raw if isinstance(raw, str) else None
            if node.get("type") != "BinaryExpression" or node.get("operator") != "+":
                return None
            left = static_constant(node.get("left"), depth + 1)
            right = static_constant(node.get("right"), depth + 1)
            if left is None or right is None or len(left) + len(right) > 2_048:
                return None
            return left + right

        constant_bindings: dict[tuple[int, str], str] = {}
        for binding, definitions in declarators.items():
            if len(definitions) != 1 or binding in reassigned_bindings:
                continue
            initializer = definitions[0].get("init")
            value = static_constant(initializer)
            if value is None:
                continue
            constant_bindings[binding] = value

        constants: dict[int, str] = {}
        for node in nodes:
            static_value = static_constant(node)
            if static_value is not None:
                constants[id(node)] = static_value
            if node.get("type") != "Identifier":
                continue
            name = cls._property_name(node)
            resolved = resolve_binding(name, node)
            constant_value = constant_bindings.get(resolved) if resolved is not None else None
            if constant_value is not None:
                constants[id(node)] = constant_value

        def unshadowed(name: str, node: Any) -> bool:
            return bool(name) and resolve_binding(name, node) is None

        def source_position(node: Any) -> tuple[int, int]:
            start = (node.get("loc") or {}).get("start") or {} if isinstance(node, dict) else {}
            line = start.get("line", 0)
            column = start.get("column", 0)
            return (
                line if isinstance(line, int) else 0,
                column if isinstance(column, int) else 0,
            )

        def end_position(node: Any) -> tuple[int, int]:
            end = (node.get("loc") or {}).get("end") or {} if isinstance(node, dict) else {}
            line = end.get("line", 0)
            column = end.get("column", 0)
            return (
                line if isinstance(line, int) else 0,
                column if isinstance(column, int) else 0,
            )

        program_final_position = max(
            (max(source_position(candidate), end_position(candidate)) for candidate in nodes),
            default=(0, 0),
        )

        def execution_scope(node: Any) -> int:
            return nearest_scope(node, function_only=True)

        def execution_scope_ancestors(node: Any) -> set[int]:
            ancestors = {0}
            current = parents.get(id(node)) if isinstance(node, dict) else None
            while isinstance(current, dict):
                if current.get("type") in function_scope_types:
                    ancestors.add(0 if current.get("type") == "Program" else id(current))
                current = parents.get(id(current))
            return ancestors

        function_definitions: dict[tuple[int, str], list[dict]] = {}
        class_definitions: dict[tuple[int, str], list[dict]] = {}
        callable_events: dict[
            tuple[int, str],
            dict[int, list[tuple[tuple[int, int], object, dict]]],
        ] = {}

        def add_callable_event(
            binding: tuple[int, str],
            node: dict,
            value: object,
        ) -> None:
            callable_events.setdefault(binding, {}).setdefault(
                execution_scope(node),
                [],
            ).append((source_position(node), value, node))

        for candidate in nodes:
            candidate_type = candidate.get("type")
            if candidate_type == "FunctionDeclaration":
                identifier = candidate.get("id") or {}
                name = cls._property_name(identifier)
                function_binding = resolve_binding(name, candidate) if name else None
                if function_binding is not None:
                    function_definitions.setdefault(function_binding, []).append(candidate)
            elif candidate_type == "ClassDeclaration":
                identifier = candidate.get("id") or {}
                name = cls._property_name(identifier)
                class_binding = resolve_binding(name, candidate) if name else None
                if class_binding is not None:
                    class_definitions.setdefault(class_binding, []).append(candidate)
            elif candidate_type == "VariableDeclarator":
                initializer = candidate.get("init")
                identifier = candidate.get("id") or {}
                name = cls._property_name(identifier)
                function_binding = resolve_binding(name, candidate) if name else None
                if function_binding is None:
                    continue
                if isinstance(initializer, dict) and initializer.get("type") in {
                    "FunctionExpression",
                    "ArrowFunctionExpression",
                }:
                    add_callable_event(function_binding, candidate, initializer)
                elif isinstance(initializer, dict) and initializer.get("type") == "Identifier":
                    alias_name = cls._property_name(initializer)
                    alias_binding = resolve_binding(alias_name, initializer)
                    add_callable_event(
                        function_binding,
                        candidate,
                        ("alias", alias_binding),
                    )
                else:
                    add_callable_event(function_binding, candidate, None)
            elif candidate_type == "AssignmentExpression" and candidate.get("operator") == "=":
                target = candidate.get("left") or {}
                assigned_value = candidate.get("right") or {}
                if target.get("type") != "Identifier":
                    continue
                name = cls._property_name(target)
                function_binding = resolve_binding(name, target)
                if function_binding is None:
                    continue
                if isinstance(assigned_value, dict) and assigned_value.get("type") in {
                    "FunctionExpression",
                    "ArrowFunctionExpression",
                }:
                    add_callable_event(
                        function_binding,
                        candidate,
                        assigned_value,
                    )
                elif (
                    isinstance(assigned_value, dict) and assigned_value.get("type") == "Identifier"
                ):
                    alias_name = cls._property_name(assigned_value)
                    alias_binding = resolve_binding(alias_name, assigned_value)
                    add_callable_event(
                        function_binding,
                        candidate,
                        ("alias", alias_binding),
                    )
                else:
                    add_callable_event(function_binding, candidate, None)

        for scoped_events in callable_events.values():
            for scope_events in scoped_events.values():
                scope_events.sort(key=lambda event: event[0])

        value_events: dict[
            tuple[int, str],
            dict[int, list[tuple[tuple[int, int], object, dict]]],
        ] = {}
        handle_event_assignments: list[dict] = []

        def add_value_event(
            binding: tuple[int, str],
            node: dict,
            value: object,
        ) -> None:
            value_events.setdefault(binding, {}).setdefault(
                execution_scope(node),
                [],
            ).append((source_position(node), value, node))

        for candidate in nodes:
            candidate_type = candidate.get("type")
            if candidate_type == "VariableDeclarator":
                identifier = candidate.get("id") or {}
                if identifier.get("type") != "Identifier":
                    continue
                name = cls._property_name(identifier)
                value_binding = resolve_binding(name, identifier)
                if value_binding is not None:
                    add_value_event(
                        value_binding,
                        candidate,
                        candidate.get("init"),
                    )
                continue
            if candidate_type != "AssignmentExpression" or candidate.get("operator") != "=":
                continue
            target = candidate.get("left") or {}
            if target.get("type") == "Identifier":
                name = cls._property_name(target)
                value_binding = resolve_binding(name, target)
                if value_binding is not None:
                    add_value_event(
                        value_binding,
                        candidate,
                        candidate.get("right"),
                    )
            elif (
                target.get("type") == "MemberExpression"
                and cls._property_name(target.get("property")) == "handleEvent"
            ):
                handle_event_assignments.append(candidate)

        for scoped_events in value_events.values():
            for scope_events in scoped_events.values():
                scope_events.sort(key=lambda event: event[0])
        handle_event_assignments.sort(key=source_position)

        call_alias_cap_hit = False
        max_call_alias_depth = 32

        def resolve_callable_binding(
            binding: tuple[int, str],
            use_node: dict,
            *,
            depth: int,
            seen: frozenset[tuple[int, str]],
        ) -> dict | None:
            nonlocal call_alias_cap_hit
            if depth > max_call_alias_depth:
                call_alias_cap_hit = True
                return None
            if binding in seen:
                return None
            next_seen = seen | {binding}
            current_scope = execution_scope(use_node)
            use_position = source_position(use_node)
            scoped_events = callable_events.get(binding, {})
            candidates = scoped_events.get(current_scope, ())
            index = bisect_right(
                candidates,
                use_position,
                key=lambda event: event[0],
            )
            selected = candidates[index - 1] if index else None
            if selected is None:
                ancestors = execution_scope_ancestors(use_node) - {current_scope}
                outer_events = [
                    event
                    for scope_id, events in scoped_events.items()
                    if scope_id in ancestors
                    for event in events
                ]
                # Without a caller cutoff, only one immutable outer event is exact.
                if len(outer_events) == 1:
                    selected = outer_events[0]
                elif outer_events:
                    return None
            if selected is not None:
                _, value, origin = selected
                if isinstance(value, dict):
                    return value
                if (
                    isinstance(value, tuple)
                    and len(value) == 2
                    and value[0] == "alias"
                    and isinstance(value[1], tuple)
                ):
                    return resolve_callable_binding(
                        value[1],
                        origin,
                        depth=depth + 1,
                        seen=next_seen,
                    )
                return None
            definitions = function_definitions.get(binding, ())
            return definitions[0] if len(definitions) == 1 else None

        def resolve_callable(candidate: Any, use_node: dict) -> dict | None:
            if not isinstance(candidate, dict):
                return None
            if candidate.get("type") in {
                "FunctionExpression",
                "ArrowFunctionExpression",
            }:
                return candidate
            if candidate.get("type") == "CallExpression":
                adapter = candidate.get("callee") or {}
                if (
                    isinstance(adapter, dict)
                    and adapter.get("type") == "MemberExpression"
                    and cls._property_name(adapter.get("property")).lower() == "bind"
                ):
                    return resolve_callable(adapter.get("object"), use_node)
                return None
            if candidate.get("type") == "MemberExpression":
                if cls._property_name(candidate.get("property")).lower() != "call":
                    return None
                return resolve_callable(candidate.get("object"), use_node)
            if candidate.get("type") != "Identifier":
                return None
            name = cls._property_name(candidate)
            binding = resolve_binding(name, candidate)
            if binding is None:
                return None
            return resolve_callable_binding(
                binding,
                use_node,
                depth=0,
                seen=frozenset(),
            )

        def selected_value_event(
            binding: tuple[int, str],
            use_node: dict,
        ) -> tuple[tuple[int, int], object, dict] | None:
            current_scope = execution_scope(use_node)
            use_position = source_position(use_node)
            scoped_events = value_events.get(binding, {})
            candidates = scoped_events.get(current_scope, ())
            index = bisect_right(
                candidates,
                use_position,
                key=lambda event: event[0],
            )
            selected = candidates[index - 1] if index else None
            if selected is not None:
                return selected
            ancestors = execution_scope_ancestors(use_node) - {current_scope}
            outer_events = [
                event
                for scope_id, events in scoped_events.items()
                if scope_id in ancestors
                for event in events
            ]
            return outer_events[0] if len(outer_events) == 1 else None

        ListenerObject = tuple[str, int, dict]

        def resolve_listener_object(
            candidate: Any,
            use_node: dict,
            *,
            depth: int,
            seen: frozenset[tuple[int, str]],
        ) -> ListenerObject | None:
            nonlocal call_alias_cap_hit
            if depth > max_call_alias_depth:
                call_alias_cap_hit = True
                return None
            if not isinstance(candidate, dict):
                return None
            candidate_type = candidate.get("type")
            if candidate_type == "ObjectExpression":
                return "object", id(candidate), candidate
            if candidate_type == "NewExpression":
                callee = candidate.get("callee") or {}
                if callee.get("type") != "Identifier":
                    return None
                name = cls._property_name(callee)
                binding = resolve_binding(name, callee)
                definitions = class_definitions.get(binding, ()) if binding else ()
                if len(definitions) == 1:
                    return "class", id(definitions[0]), definitions[0]
                return None
            if candidate_type != "Identifier":
                return None
            name = cls._property_name(candidate)
            binding = resolve_binding(name, candidate)
            if binding is None or binding in seen:
                return None
            selected = selected_value_event(binding, use_node)
            if selected is None:
                return None
            _position, value, origin = selected
            return resolve_listener_object(
                value,
                origin,
                depth=depth + 1,
                seen=seen | {binding},
            )

        def initial_handle_event_method(identity: ListenerObject) -> dict | None:
            kind, _identity, definition = identity
            methods: list[dict] = []
            if kind == "object":
                members = definition.get("properties") or []
                expected_type = "Property"
            else:
                members = (definition.get("body") or {}).get("body") or []
                expected_type = "MethodDefinition"
            for member in members:
                if (
                    not isinstance(member, dict)
                    or member.get("type") != expected_type
                    or member.get("computed")
                    or cls._property_name(member.get("key")) != "handleEvent"
                ):
                    continue
                value = member.get("value")
                if isinstance(value, dict) and value.get("type") in {
                    "FunctionExpression",
                    "ArrowFunctionExpression",
                }:
                    methods.append(value)
            return methods[0] if len(methods) == 1 else None

        def resolve_method_expression(
            candidate: Any,
            use_node: dict,
            *,
            depth: int,
            seen_bindings: frozenset[tuple[int, str]],
            seen_methods: frozenset[tuple[str, int, tuple[int, int]]],
        ) -> dict | None:
            nonlocal call_alias_cap_hit
            if depth > max_call_alias_depth:
                call_alias_cap_hit = True
                return None
            if not isinstance(candidate, dict):
                return None
            direct = resolve_callable(candidate, use_node)
            if direct is not None:
                return direct
            candidate_type = candidate.get("type")
            if (
                candidate_type == "MemberExpression"
                and cls._property_name(candidate.get("property")) == "handleEvent"
            ):
                identity = resolve_listener_object(
                    candidate.get("object"),
                    use_node,
                    depth=depth + 1,
                    seen=frozenset(),
                )
                return (
                    resolve_handle_event_method(
                        identity,
                        use_node,
                        depth=depth + 1,
                        seen_bindings=seen_bindings,
                        seen_methods=seen_methods,
                    )
                    if identity is not None
                    else None
                )
            if candidate_type != "Identifier":
                return None
            name = cls._property_name(candidate)
            binding = resolve_binding(name, candidate)
            if binding is None or binding in seen_bindings:
                return None
            selected = selected_value_event(binding, use_node)
            if selected is None:
                return None
            _position, value, origin = selected
            return resolve_method_expression(
                value,
                origin,
                depth=depth + 1,
                seen_bindings=seen_bindings | {binding},
                seen_methods=seen_methods,
            )

        def resolve_handle_event_method(
            identity: ListenerObject,
            use_node: dict,
            *,
            depth: int,
            seen_bindings: frozenset[tuple[int, str]],
            seen_methods: frozenset[tuple[str, int, tuple[int, int]]],
        ) -> dict | None:
            nonlocal call_alias_cap_hit
            if depth > max_call_alias_depth:
                call_alias_cap_hit = True
                return None
            use_position = source_position(use_node)
            method_key = (identity[0], identity[1], use_position)
            if method_key in seen_methods:
                return None
            matching_assignments: list[dict] = []
            current_scope = execution_scope(use_node)
            for assignment in handle_event_assignments:
                assignment_position = source_position(assignment)
                assignment_scope = execution_scope(assignment)
                if assignment_scope == current_scope and assignment_position > use_position:
                    continue
                if assignment_scope != current_scope:
                    continue
                target = assignment.get("left") or {}
                assigned_identity = resolve_listener_object(
                    target.get("object"),
                    assignment,
                    depth=depth + 1,
                    seen=frozenset(),
                )
                if assigned_identity is not None and assigned_identity[:2] == identity[:2]:
                    matching_assignments.append(assignment)
            if not matching_assignments:
                return initial_handle_event_method(identity)
            latest = max(matching_assignments, key=source_position)
            return resolve_method_expression(
                latest.get("right"),
                latest,
                depth=depth + 1,
                seen_bindings=seen_bindings,
                seen_methods=seen_methods | {method_key},
            )

        def object_handle_event(candidate: Any, use_node: dict) -> dict | None:
            identity = resolve_listener_object(
                candidate,
                use_node,
                depth=0,
                seen=frozenset(),
            )
            if identity is None:
                return None
            return resolve_handle_event_method(
                identity,
                use_node,
                depth=0,
                seen_bindings=frozenset(),
                seen_methods=frozenset(),
            )

        def resolve_listener_callable(candidate: Any, use_node: dict) -> dict | None:
            return resolve_callable(candidate, use_node) or object_handle_event(
                candidate,
                use_node,
            )

        def register_event_callback(callback: dict) -> None:
            callback_params = callback.get("params") or []
            if not callback_params:
                return
            param = callback_params[0]
            callback_scope = id(callback)
            for name in event_target_names(param):
                binding = (callback_scope, name)
                event_target_bindings.add(binding)
                event_target_origins.setdefault(binding, []).append(param)
            event_param = param
            while isinstance(event_param, dict) and event_param.get("type") == "AssignmentPattern":
                event_param = event_param.get("left")
            if isinstance(event_param, dict) and event_param.get("type") == "Identifier":
                binding = (callback_scope, cls._property_name(event_param))
                event_object_bindings.add(binding)
                event_object_origins.setdefault(binding, []).append(param)

        def browser_event_receiver(receiver: Any, use_node: dict) -> bool:
            if not isinstance(receiver, dict):
                return False
            if receiver.get("type") != "Identifier":
                return False
            name = cls._property_name(receiver)
            binding = resolve_binding(name, receiver)
            if binding is None:
                return name in {
                    *cls._DOM_RECEIVER_NAMES,
                    "button",
                    "document",
                    "form",
                    "globalThis",
                    "self",
                    "window",
                }
            definitions = declarators.get(binding, ())
            if len(definitions) != 1 or reassignments_by_binding.get(binding):
                return False
            initializer = definitions[0].get("init") or {}
            callee = (
                initializer.get("callee") if initializer.get("type") == "CallExpression" else None
            )
            if not isinstance(callee, dict) or callee.get("type") != "MemberExpression":
                return False
            method = cls._property_name(callee.get("property"))
            owner = callee.get("object") or {}
            return bool(
                method in {"createElement", "getElementById", "querySelector"}
                and owner.get("type") == "Identifier"
                and cls._property_name(owner) == "document"
                and unshadowed("document", owner)
            )

        def browser_listener_callee(callee: Any, use_node: dict) -> bool:
            if not isinstance(callee, dict):
                return False
            if callee.get("type") == "Identifier":
                return cls._property_name(callee) == "addEventListener" and unshadowed(
                    "addEventListener", callee
                )
            return bool(
                callee.get("type") == "MemberExpression"
                and cls._property_name(callee.get("property")) == "addEventListener"
                and browser_event_receiver(callee.get("object"), use_node)
            )

        # A default plain object is not event provenance by itself. Once the exact function value
        # is registered as an addEventListener callback, however, the browser-supplied event
        # overrides that default and its first parameter is a typed Event.
        for candidate in nodes:
            if candidate.get("type") != "CallExpression":
                continue
            callee = candidate.get("callee") or {}
            if not browser_listener_callee(callee, candidate):
                continue
            args = candidate.get("arguments") or []
            if len(args) < 2:
                continue
            callback = resolve_listener_callable(args[1], candidate)
            if callback is not None:
                register_event_callback(callback)

        for candidate in nodes:
            if candidate.get("type") != "AssignmentExpression" or candidate.get("operator") != "=":
                continue
            target = candidate.get("left") or {}
            if not isinstance(target, dict) or target.get("type") != "MemberExpression":
                continue
            property_name = cls._property_name(target.get("property"))
            if (
                not property_name.startswith("on")
                or property_name != property_name.lower()
                or len(property_name) <= 2
                or not browser_event_receiver(target.get("object"), candidate)
            ):
                continue
            callback = resolve_callable(
                candidate.get("right"),
                candidate,
            )
            if callback is not None:
                register_event_callback(callback)

        abrupt_prefixes: dict[tuple[int, int], bool] = {}
        for parent in nodes:
            if parent.get("type") not in {"BlockStatement", "Program"}:
                continue
            body = parent.get("body")
            if not isinstance(body, list):
                continue
            abrupt_seen = False
            parent_identity = id(parent)
            for statement in body:
                if not isinstance(statement, dict):
                    continue
                abrupt_prefixes.setdefault(
                    (parent_identity, id(statement)),
                    abrupt_seen,
                )
                if statement.get("type") in {"ReturnStatement", "ThrowStatement"}:
                    abrupt_seen = True

        def syntactically_reachable(candidate: dict) -> bool:
            current: dict = candidate
            while True:
                parent = parents.get(id(current))
                if not isinstance(parent, dict):
                    return True
                parent_type = parent.get("type")
                if parent_type in {"BlockStatement", "Program"} and abrupt_prefixes.get(
                    (id(parent), id(current)),
                    False,
                ):
                    return False
                if parent_type == "IfStatement":
                    test = parent.get("test") or {}
                    literal = test.get("value") if test.get("type") == "Literal" else None
                    if isinstance(literal, bool):
                        if current is parent.get("consequent") and not literal:
                            return False
                        if current is parent.get("alternate") and literal:
                            return False
                current = parent

        def resolve_direct_callable(
            candidate: Any,
            use_node: dict,
            *,
            depth: int,
            seen: frozenset[tuple[int, str]],
        ) -> tuple[dict, tuple[dict, ...], int] | None:
            nonlocal call_alias_cap_hit
            if depth > max_call_alias_depth:
                call_alias_cap_hit = True
                return None
            if not isinstance(candidate, dict):
                return None
            candidate_type = candidate.get("type")
            if candidate_type == "CallExpression":
                adapter = candidate.get("callee") or {}
                if (
                    adapter.get("type") != "MemberExpression"
                    or cls._property_name(adapter.get("property")) != "bind"
                ):
                    return None
                base = resolve_direct_callable(
                    adapter.get("object"),
                    candidate,
                    depth=depth + 1,
                    seen=seen,
                )
                if base is None:
                    return None
                definition, prior_bound, prior_offset = base
                if prior_offset:
                    return None
                bound = tuple(
                    argument
                    for argument in (candidate.get("arguments") or [])[1:]
                    if isinstance(argument, dict)
                )
                return definition, (*prior_bound, *bound), 0
            if candidate_type == "MemberExpression":
                if cls._property_name(candidate.get("property")) != "call":
                    maybe_definition = resolve_callable(candidate, use_node)
                    return (maybe_definition, (), 0) if maybe_definition is not None else None
                base = resolve_direct_callable(
                    candidate.get("object"),
                    use_node,
                    depth=depth + 1,
                    seen=seen,
                )
                if base is None:
                    return None
                definition, bound, offset = base
                return definition, bound, offset + 1
            if candidate_type == "Identifier":
                name = cls._property_name(candidate)
                binding = resolve_binding(name, candidate)
                if binding is not None and binding not in seen:
                    selected = selected_value_event(binding, use_node)
                    if selected is not None:
                        _position, value, origin = selected
                        if isinstance(value, dict):
                            return resolve_direct_callable(
                                value,
                                origin,
                                depth=depth + 1,
                                seen=seen | {binding},
                            )
                        return None
            maybe_definition = resolve_callable(candidate, use_node)
            return (maybe_definition, (), 0) if maybe_definition is not None else None

        direct_calls: dict[int, list[tuple[dict, dict]]] = {}
        direct_invocations: dict[
            int,
            list[tuple[dict, int, tuple[dict, ...]]],
        ] = {}
        for candidate in nodes:
            if candidate.get("type") != "CallExpression" or not syntactically_reachable(candidate):
                continue
            callee = candidate.get("callee") or {}
            resolved_direct = resolve_direct_callable(
                callee,
                candidate,
                depth=0,
                seen=frozenset(),
            )
            if resolved_direct is not None:
                definition, bound_arguments, argument_offset = resolved_direct
                direct_calls.setdefault(execution_scope(candidate), []).append(
                    (candidate, definition)
                )
                direct_invocations.setdefault(id(definition), []).append(
                    (candidate, argument_offset, bound_arguments)
                )
        for calls in direct_calls.values():
            calls.sort(key=lambda item: source_position(item[0]))

        # Known direct synchronous calls receive their caller's dynamic source cutoff. This is
        # deliberately bounded: the detector needs enough context to avoid closure-order FP/FN,
        # not an unbounded interprocedural executor.
        execution_contexts: dict[
            int,
            list[dict[int, tuple[int, int]]],
        ] = {0: [{}]}
        queued: list[tuple[int, dict[int, tuple[int, int]]]] = [(0, {})]
        queued_index = 0
        context_count = 1
        max_contexts = 8192
        max_contexts_per_function = 128
        call_context_cap_hit = False
        while queued_index < len(queued) and context_count < max_contexts:
            caller_scope, caller_context = queued[queued_index]
            queued_index += 1
            for call, definition in direct_calls.get(caller_scope, ()):
                call_position = source_position(call)
                callee_scope = id(definition)
                if callee_scope == caller_scope or callee_scope in caller_context:
                    continue
                callee_context = dict(caller_context)
                callee_context[caller_scope] = call_position
                contexts = execution_contexts.setdefault(callee_scope, [])
                if callee_context in contexts:
                    continue
                if len(contexts) >= max_contexts_per_function:
                    call_context_cap_hit = True
                    continue
                contexts.append(callee_context)
                queued.append((callee_scope, callee_context))
                context_count += 1
                if context_count >= max_contexts:
                    call_context_cap_hit = True
                    break

        def direct_argument(
            call: dict,
            parameter_index: int,
            argument_offset: int,
            bound_arguments: tuple[dict, ...],
        ) -> tuple[dict | None, bool]:
            arguments = [
                *bound_arguments,
                *[
                    argument
                    for argument in (call.get("arguments") or [])[argument_offset:]
                    if isinstance(argument, dict)
                ],
            ]
            for index, argument in enumerate(arguments):
                if argument.get("type") == "SpreadElement":
                    return None, True
                if index == parameter_index:
                    return argument, False
            return None, False

        def definitely_overrides_default(
            argument: dict | None,
            unknown_argument: bool,
        ) -> bool:
            if unknown_argument:
                return True
            if not isinstance(argument, dict):
                return False
            argument_type = argument.get("type")
            if argument_type == "Identifier":
                return not (
                    cls._property_name(argument) == "undefined"
                    and resolve_binding("undefined", argument) is None
                )
            if argument_type == "UnaryExpression" and argument.get("operator") == "void":
                return False
            return True

        def reachable_invocations(
            function_scope: int,
        ) -> list[tuple[dict, int, tuple[dict, ...]]]:
            return [
                invocation
                for invocation in direct_invocations.get(function_scope, ())
                if execution_scope(invocation[0]) in execution_contexts
            ]

        for (
            parameter_scope,
            _parameter_index,
            parameter,
        ) in conventional_event_parameters:
            invocations = reachable_invocations(parameter_scope)
            if invocations:
                continue
            for name in event_target_names(parameter):
                binding = (parameter_scope, name)
                event_target_bindings.add(binding)
                event_target_origins.setdefault(binding, []).append(parameter)
            event_parameter: Any = parameter
            while (
                isinstance(event_parameter, dict)
                and event_parameter.get("type") == "AssignmentPattern"
            ):
                event_parameter = event_parameter.get("left")
            if (
                isinstance(event_parameter, dict)
                and event_parameter.get("type") == "Identifier"
                and cls._property_name(event_parameter).lower() in cls._EVENT_NAMES
            ):
                binding = (
                    parameter_scope,
                    cls._property_name(event_parameter),
                )
                event_object_bindings.add(binding)
                event_object_origins.setdefault(binding, []).append(parameter)
        incomplete_reasons = []
        if call_alias_cap_hit:
            incomplete_reasons.append("direct_call_alias_budget_exhausted")
        if call_context_cap_hit:
            incomplete_reasons.append("direct_call_context_budget_exhausted")
        for reason in incomplete_reasons:
            event = {
                "component": cls.id,
                "reason": reason,
                "partial_results": True,
                "alias_depth_limit": max_call_alias_depth,
                "context_limit": max_contexts,
                "per_function_context_limit": max_contexts_per_function,
            }
            incomplete_log = context.metadata.setdefault(
                "analysis_incomplete",
                [],
            )
            if isinstance(incomplete_log, list) and event not in incomplete_log:
                incomplete_log.append(event)

        reassignment_positions: dict[
            tuple[int, str],
            dict[int, list[tuple[int, int]]],
        ] = {}
        for binding, reassignments in reassignments_by_binding.items():
            for reassignment in reassignments:
                reassignment_positions.setdefault(binding, {}).setdefault(
                    execution_scope(reassignment),
                    [],
                ).append(source_position(reassignment))
        for scoped_positions in reassignment_positions.values():
            for positions in scoped_positions.values():
                positions.sort()

        def binding_active_at(
            binding: tuple[int, str],
            node: Any,
            origins: dict[tuple[int, str], list[dict]],
        ) -> bool:
            use_position = source_position(node)
            current_scope = execution_scope(node)
            known_contexts = execution_contexts.get(current_scope, ())
            # With no statically direct call, retain this detector's lexical indicator behavior.
            # Unlike TaintFlowDetector, this surface does not claim confirmed reachability.
            contexts: list[dict[int, tuple[int, int]] | None] = (
                list(known_contexts) if known_contexts else [None]
            )
            for context in contexts:
                if context is None:
                    cutoffs = [
                        (ancestor, use_position) for ancestor in execution_scope_ancestors(node)
                    ]
                else:
                    cutoffs = [
                        (ancestor, cutoff)
                        for ancestor, cutoff in context.items()
                        if ancestor != current_scope
                    ]
                    cutoffs.append((current_scope, use_position))
                ranks = {
                    execution_scope_id: rank for rank, (execution_scope_id, _) in enumerate(cutoffs)
                }
                eligible_origins: list[tuple[int, tuple[int, int]]] = []
                for origin in origins.get(binding, ()):
                    origin_scope = execution_scope(origin)
                    cutoff = dict(cutoffs).get(origin_scope)
                    origin_position = source_position(origin)
                    if cutoff is not None and origin_position <= cutoff:
                        eligible_origins.append((ranks[origin_scope], origin_position))
                if not eligible_origins:
                    continue
                latest_origin = max(eligible_origins)
                binding_reassignments = reassignment_positions.get(binding, {})
                killed = False
                for execution_scope_id, cutoff in cutoffs:
                    positions = binding_reassignments.get(execution_scope_id, ())
                    position_index = bisect_right(positions, cutoff)
                    latest_kill = (
                        (
                            ranks[execution_scope_id],
                            positions[position_index - 1],
                        )
                        if position_index
                        else None
                    )
                    if latest_kill is not None and latest_kill > latest_origin:
                        killed = True
                        break
                if not killed:
                    return True
            return False

        def global_binding_active(name: str, node: Any) -> bool:
            if not unshadowed(name, node):
                return False
            use_position = source_position(node)
            current_scope = execution_scope(node)
            known_contexts = execution_contexts.get(current_scope, ())
            contexts: list[dict[int, tuple[int, int]] | None] = (
                list(known_contexts) if known_contexts else [None]
            )
            binding_reassignments = reassignment_positions.get((0, name), {})
            for context in contexts:
                if context is None:
                    cutoffs = [
                        (ancestor, use_position) for ancestor in execution_scope_ancestors(node)
                    ]
                else:
                    cutoffs = [
                        (ancestor, cutoff)
                        for ancestor, cutoff in context.items()
                        if ancestor != current_scope
                    ]
                    cutoffs.append((current_scope, use_position))
                if not any(
                    bisect_right(
                        binding_reassignments.get(execution_scope_id, ()),
                        cutoff,
                    )
                    for execution_scope_id, cutoff in cutoffs
                ):
                    return True
            return False

        def react_direct_bound(name: str, node: Any) -> bool:
            binding = resolve_binding(name, node)
            return (
                binding in react_direct_bindings
                and binding is not None
                and binding_active_at(binding, node, react_direct_origins)
            )

        def react_namespace_bound(name: str, node: Any) -> bool:
            binding = resolve_binding(name, node)
            return (
                binding in react_namespace_bindings
                and binding is not None
                and binding_active_at(binding, node, react_namespace_origins)
            )

        def pattern_export(pattern: Any, local_name: str) -> str:
            if not isinstance(pattern, dict) or pattern.get("type") != "ObjectPattern":
                return ""
            for prop in pattern.get("properties") or []:
                if not isinstance(prop, dict) or prop.get("type") != "Property":
                    continue
                if local_name not in identifier_names(prop.get("value")):
                    continue
                return cls._property_name(prop.get("key")).lower()
            return ""

        for binding, definitions in declarators.items():
            for definition in definitions:
                init = definition.get("init")
                require_call = (
                    init
                    if isinstance(init, dict) and init.get("type") == "CallExpression"
                    else (
                        init.get("object")
                        if isinstance(init, dict) and init.get("type") == "MemberExpression"
                        else None
                    )
                )
                require_callee = (
                    require_call.get("callee")
                    if isinstance(require_call, dict)
                    and require_call.get("type") == "CallExpression"
                    else None
                )
                args = require_call.get("arguments") or [] if isinstance(require_call, dict) else []
                source = _literal_str(args[0]) if args else ""
                if (
                    isinstance(require_callee, dict)
                    and require_callee.get("type") == "Identifier"
                    and cls._property_name(require_callee) == "require"
                    and unshadowed("require", require_callee)
                    and source in {"react", "react/jsx-runtime", "react/jsx-dev-runtime"}
                ):
                    member_export = (
                        cls._property_name(init.get("property")).lower()
                        if isinstance(init, dict) and init.get("type") == "MemberExpression"
                        else ""
                    )
                    exported = pattern_export(definition.get("id"), binding[1]) or member_export
                    if not exported or exported == "default":
                        register_react_binding(
                            binding,
                            definition,
                            namespace=True,
                        )
                    elif (source == "react" and exported == "createelement") or (
                        source
                        in {
                            "react/jsx-runtime",
                            "react/jsx-dev-runtime",
                        }
                        and exported in {factory.lower() for factory in cls._REACT_ELEMENT_CALLS}
                    ):
                        register_react_binding(
                            binding,
                            definition,
                            namespace=False,
                        )

        for assignment in reassignment_nodes:
            if (
                assignment.get("type") != "AssignmentExpression"
                or assignment.get("operator") != "="
            ):
                continue
            target = assignment.get("left") or {}
            init = assignment.get("right") or {}
            if (
                not isinstance(target, dict)
                or target.get("type")
                not in {
                    "Identifier",
                    "ObjectPattern",
                }
                or not isinstance(init, dict)
            ):
                continue
            require_call = (
                init
                if init.get("type") == "CallExpression"
                else init.get("object")
                if init.get("type") == "MemberExpression"
                else None
            )
            require_callee = (
                require_call.get("callee")
                if isinstance(require_call, dict) and require_call.get("type") == "CallExpression"
                else None
            )
            args = require_call.get("arguments") or [] if isinstance(require_call, dict) else []
            source = _literal_str(args[0]) if args else ""
            if not (
                isinstance(require_callee, dict)
                and require_callee.get("type") == "Identifier"
                and cls._property_name(require_callee) == "require"
                and unshadowed("require", require_callee)
                and source in {"react", "react/jsx-runtime", "react/jsx-dev-runtime"}
            ):
                continue
            member_export = (
                cls._property_name(init.get("property")).lower()
                if init.get("type") == "MemberExpression"
                else ""
            )
            for name in identifier_names(target):
                assigned_binding = resolve_binding(name, target)
                if assigned_binding is None:
                    continue
                exported = pattern_export(target, name) or member_export
                if not exported or exported == "default":
                    register_react_binding(
                        assigned_binding,
                        assignment,
                        namespace=True,
                    )
                elif (source == "react" and exported == "createelement") or (
                    source
                    in {
                        "react/jsx-runtime",
                        "react/jsx-dev-runtime",
                    }
                    and exported in {factory.lower() for factory in cls._REACT_ELEMENT_CALLS}
                ):
                    register_react_binding(
                        assigned_binding,
                        assignment,
                        namespace=False,
                    )

        def global_document(node: Any) -> bool:
            if not isinstance(node, dict):
                return False
            if node.get("type") == "Identifier":
                return cls._property_name(node) == "document" and unshadowed("document", node)
            if node.get("type") != "MemberExpression":
                return False
            obj = node.get("object") or {}
            return (
                cls._property_name(node.get("property")) == "document"
                and obj.get("type") == "Identifier"
                and cls._property_name(obj) in cls._GLOBAL_HOSTS
                and unshadowed(cls._property_name(obj), obj)
            )

        dom_origins: dict[tuple[int, str], list[dict]] = {}
        range_origins: dict[tuple[int, str], list[dict]] = {}

        global_host_aliases: dict[tuple[int, str], dict] = {}
        for _depth in range(max_call_alias_depth + 1):
            changed = False
            for host_binding, definitions in declarators.items():
                if (
                    host_binding in global_host_aliases
                    or len(definitions) != 1
                    or reassignments_by_binding.get(host_binding)
                ):
                    continue
                definition = definitions[0]
                initializer = definition.get("init") or {}
                if initializer.get("type") != "Identifier":
                    continue
                initializer_name = cls._property_name(initializer)
                initializer_binding = resolve_binding(
                    initializer_name,
                    initializer,
                )
                if not (
                    (initializer_name in cls._GLOBAL_HOSTS and initializer_binding is None)
                    or initializer_binding in global_host_aliases
                ):
                    continue
                global_host_aliases[host_binding] = definition
                changed = True
            if not changed:
                break
        else:
            incomplete_event = {
                "component": cls.id,
                "reason": "event_global_host_alias_budget_exhausted",
                "partial_results": True,
                "alias_depth_limit": max_call_alias_depth,
            }
            incomplete_log = context.metadata.setdefault(
                "analysis_incomplete",
                [],
            )
            if isinstance(incomplete_log, list) and incomplete_event not in incomplete_log:
                incomplete_log.append(incomplete_event)

        def global_host(node: Any) -> bool:
            if not isinstance(node, dict) or node.get("type") != "Identifier":
                return False
            name = cls._property_name(node)
            binding = resolve_binding(name, node)
            if name in cls._GLOBAL_HOSTS and binding is None:
                return True
            origin = global_host_aliases.get(binding) if binding is not None else None
            if origin is None:
                return False
            return bool(
                execution_scope(origin) != execution_scope(node)
                or source_position(origin) <= source_position(node)
            )

        def global_event_constructor_name(node: Any) -> str:
            if not isinstance(node, dict):
                return ""
            if node.get("type") == "Identifier":
                name = cls._property_name(node)
                return name if name in cls._EVENT_CONSTRUCTORS and unshadowed(name, node) else ""
            if node.get("type") != "MemberExpression":
                return ""
            owner = node.get("object") or {}
            name = cls._property_name(node.get("property"))
            return name if global_host(owner) and name in cls._EVENT_CONSTRUCTORS else ""

        event_constructor_events: dict[
            tuple[int, str],
            dict[int, list[tuple[tuple[int, int], object, dict]]],
        ] = {}
        global_event_constructor_events: dict[
            str,
            dict[int, list[tuple[tuple[int, int], object, dict]]],
        ] = {}

        def constructor_event_value(
            expression: Any,
            origin: dict,
        ) -> object:
            global_name = global_event_constructor_name(expression)
            if global_name:
                return "global_at", global_name, expression
            if not isinstance(expression, dict):
                return None
            if expression.get("type") == "Identifier":
                name = cls._property_name(expression)
                binding = resolve_binding(name, expression)
                return ("alias", binding, expression) if binding is not None else None
            if expression.get("type") == "ClassExpression":
                return constructor_event_value(
                    expression.get("superClass"),
                    origin,
                )
            return None

        def add_event_constructor_event(
            binding: tuple[int, str],
            node: dict,
            value: object,
        ) -> None:
            event_constructor_events.setdefault(binding, {}).setdefault(
                execution_scope(node),
                [],
            ).append((source_position(node), value, node))

        def add_global_event_constructor_event(
            name: str,
            node: dict,
            value: object,
            *,
            position: tuple[int, int] | None = None,
        ) -> None:
            global_event_constructor_events.setdefault(name, {}).setdefault(
                execution_scope(node),
                [],
            ).append((position or source_position(node), value, node))

        event_pattern_cap_hit = False

        def global_pattern_writes(
            pattern: Any,
            source: Any,
            *,
            depth: int = 0,
        ) -> list[tuple[str, Any]]:
            nonlocal event_pattern_cap_hit
            if depth > max_call_alias_depth:
                event_pattern_cap_hit = True
                return []
            if not isinstance(pattern, dict):
                return []
            target_name = global_event_constructor_name(pattern)
            if target_name:
                return [(target_name, source)]
            pattern_type = pattern.get("type")
            if pattern_type == "AssignmentPattern":
                return global_pattern_writes(
                    pattern.get("left"),
                    source,
                    depth=depth + 1,
                )
            if pattern_type == "RestElement":
                return global_pattern_writes(
                    pattern.get("argument"),
                    None,
                    depth=depth + 1,
                )
            if pattern_type == "ObjectPattern":
                literal_values: dict[str, Any] = {}
                if isinstance(source, dict) and source.get("type") == "ObjectExpression":
                    for source_property in source.get("properties") or []:
                        if (
                            not isinstance(source_property, dict)
                            or source_property.get("type") != "Property"
                        ):
                            continue
                        key = cls._property_name(source_property.get("key"))
                        if key:
                            literal_values[key] = source_property.get("value")
                writes: list[tuple[str, Any]] = []
                for prop in pattern.get("properties") or []:
                    if not isinstance(prop, dict):
                        continue
                    if prop.get("type") == "RestElement":
                        writes.extend(
                            global_pattern_writes(
                                prop.get("argument"),
                                None,
                                depth=depth + 1,
                            )
                        )
                        continue
                    key = cls._property_name(prop.get("key"))
                    writes.extend(
                        global_pattern_writes(
                            prop.get("value"),
                            literal_values.get(key),
                            depth=depth + 1,
                        )
                    )
                return writes
            if pattern_type == "ArrayPattern":
                elements = (
                    source.get("elements") or []
                    if isinstance(source, dict) and source.get("type") == "ArrayExpression"
                    else []
                )
                writes = []
                for index, target in enumerate(pattern.get("elements") or []):
                    writes.extend(
                        global_pattern_writes(
                            target,
                            elements[index] if index < len(elements) else None,
                            depth=depth + 1,
                        )
                    )
                return writes
            return []

        for candidate in nodes:
            candidate_type = candidate.get("type")
            if candidate_type == "VariableDeclarator":
                identifier = candidate.get("id") or {}
                if identifier.get("type") != "Identifier":
                    continue
                name = cls._property_name(identifier)
                constructor_binding = resolve_binding(name, identifier)
                if constructor_binding is None:
                    continue
                initializer = candidate.get("init")
                add_event_constructor_event(
                    constructor_binding,
                    candidate,
                    constructor_event_value(initializer, candidate),
                )
                continue
            if candidate_type == "ClassDeclaration":
                identifier = candidate.get("id") or {}
                name = cls._property_name(identifier)
                class_constructor_binding = resolve_binding(name, identifier) if name else None
                if class_constructor_binding is not None:
                    add_event_constructor_event(
                        class_constructor_binding,
                        candidate,
                        constructor_event_value(
                            candidate.get("superClass"),
                            candidate,
                        ),
                    )
                continue
            if candidate_type == "AssignmentExpression":
                if not syntactically_reachable(candidate):
                    continue
                target = candidate.get("left") or {}
                assigned_expression = candidate.get("right")
                if candidate.get("operator") == "=" and target.get("type") in {
                    "ObjectPattern",
                    "ArrayPattern",
                }:
                    for target_global, pattern_source in global_pattern_writes(
                        target,
                        assigned_expression,
                    ):
                        add_global_event_constructor_event(
                            target_global,
                            candidate,
                            constructor_event_value(
                                pattern_source,
                                candidate,
                            ),
                        )
                target_global = global_event_constructor_name(target)
                if target_global:
                    assigned = constructor_event_value(
                        assigned_expression,
                        candidate,
                    )
                    if (
                        isinstance(assigned, tuple)
                        and len(assigned) == 3
                        and assigned[0] == "global_at"
                        and assigned[1] == target_global
                    ):
                        assigned = "global_before", target_global, candidate
                    add_global_event_constructor_event(
                        target_global,
                        candidate,
                        (
                            assigned
                            if candidate.get("operator") in {"=", "&&="}
                            else (
                                "global_before",
                                target_global,
                                candidate,
                            )
                            if candidate.get("operator") in {"||=", "??="}
                            else None
                        ),
                    )
                    continue
                if target.get("type") == "Identifier" and candidate.get("operator") == "=":
                    name = cls._property_name(target)
                    assigned_constructor_binding = resolve_binding(name, target)
                    if assigned_constructor_binding is not None:
                        add_event_constructor_event(
                            assigned_constructor_binding,
                            candidate,
                            constructor_event_value(
                                assigned_expression,
                                candidate,
                            ),
                        )
                continue
            if candidate_type == "UnaryExpression" and candidate.get("operator") == "delete":
                if not syntactically_reachable(candidate):
                    continue
                target_global = global_event_constructor_name(
                    candidate.get("argument"),
                )
                if target_global:
                    add_global_event_constructor_event(
                        target_global,
                        candidate,
                        None,
                    )
                continue
            if candidate_type == "CallExpression":
                if not syntactically_reachable(candidate):
                    continue
                callee = candidate.get("callee") or {}
                if (
                    callee.get("type") != "MemberExpression"
                    or cls._property_name(callee.get("property")) != "defineProperty"
                ):
                    continue
                owner = callee.get("object") or {}
                if (
                    owner.get("type") != "Identifier"
                    or cls._property_name(owner) != "Object"
                    or not unshadowed("Object", owner)
                ):
                    continue
                arguments = candidate.get("arguments") or []
                if len(arguments) < 3 or not global_host(arguments[0]):
                    continue
                target_name = _literal_str(arguments[1])
                if target_name not in cls._EVENT_CONSTRUCTORS:
                    continue
                descriptor = arguments[2]
                descriptor_value: Any = None
                if isinstance(descriptor, dict) and descriptor.get("type") == "ObjectExpression":
                    for prop in descriptor.get("properties") or []:
                        if (
                            isinstance(prop, dict)
                            and prop.get("type") == "Property"
                            and cls._property_name(prop.get("key")) == "value"
                        ):
                            descriptor_value = prop.get("value")
                add_global_event_constructor_event(
                    target_name,
                    candidate,
                    constructor_event_value(
                        descriptor_value,
                        candidate,
                    ),
                )
                continue
            if candidate_type == "UpdateExpression":
                if not syntactically_reachable(candidate):
                    continue
                target_global = global_event_constructor_name(
                    candidate.get("argument"),
                )
                if target_global:
                    add_global_event_constructor_event(
                        target_global,
                        candidate,
                        None,
                    )

        if event_pattern_cap_hit:
            incomplete_event = {
                "component": cls.id,
                "reason": "event_constructor_pattern_budget_exhausted",
                "partial_results": True,
                "pattern_depth_limit": max_call_alias_depth,
            }
            incomplete_log = context.metadata.setdefault(
                "analysis_incomplete",
                [],
            )
            if isinstance(incomplete_log, list) and incomplete_event not in incomplete_log:
                incomplete_log.append(incomplete_event)

        conditional_execution_types = {
            "CatchClause",
            "ConditionalExpression",
            "DoWhileStatement",
            "ForInStatement",
            "ForOfStatement",
            "ForStatement",
            "IfStatement",
            "LogicalExpression",
            "SwitchCase",
            "SwitchStatement",
            "TryStatement",
            "WhileStatement",
        }

        def descends_from(node: dict, ancestor: dict) -> bool:
            current: dict | None = node
            while isinstance(current, dict):
                if current is ancestor:
                    return True
                current = parents.get(id(current))
            return False

        def unconditionally_reaches_boundary(origin: dict, boundary: dict) -> bool:
            current: dict | None = origin
            while isinstance(current, dict):
                if current is boundary:
                    return True
                parent = parents.get(id(current))
                if not isinstance(parent, dict):
                    return False
                if parent is boundary:
                    return True
                if parent.get("type") in conditional_execution_types:
                    return False
                if parent.get("type") in {
                    "ArrowFunctionExpression",
                    "ClassDeclaration",
                    "ClassExpression",
                    "FunctionDeclaration",
                    "FunctionExpression",
                }:
                    return False
                current = parent
            return False

        def branch_event_state(
            branch: Any,
            name: str,
            incoming: object,
            scope_id: int,
        ) -> tuple[object, bool]:
            if not isinstance(branch, dict):
                return incoming, False
            branch_events = [
                event
                for event in global_event_constructor_events.get(name, {}).get(
                    scope_id,
                    (),
                )
                if descends_from(event[2], branch)
            ]
            if not branch_events:
                return incoming, False
            _position, value, origin = max(
                branch_events,
                key=lambda event: event[0],
            )
            return (
                value if unconditionally_reaches_boundary(origin, branch) else None,
                True,
            )

        def ancestor_depth(node: dict) -> int:
            depth = 0
            current = parents.get(id(node))
            while isinstance(current, dict):
                depth += 1
                current = parents.get(id(current))
            return depth

        control_nodes = sorted(
            (
                candidate
                for candidate in nodes
                if candidate.get("type")
                in {
                    "ConditionalExpression",
                    "DoWhileStatement",
                    "ForInStatement",
                    "ForOfStatement",
                    "ForStatement",
                    "IfStatement",
                    "LogicalExpression",
                    "SwitchStatement",
                    "TryStatement",
                    "WhileStatement",
                }
            ),
            key=ancestor_depth,
            reverse=True,
        )

        def literal_boolean(node: Any) -> bool | None:
            if not isinstance(node, dict) or node.get("type") != "Literal":
                return None
            value = node.get("value")
            return value if isinstance(value, bool) else None

        def always_abrupt(node: Any) -> bool:
            if not isinstance(node, dict):
                return False
            node_type = node.get("type")
            if node_type in {"ReturnStatement", "ThrowStatement"}:
                return True
            if node_type == "BlockStatement":
                return any(
                    always_abrupt(statement)
                    for statement in node.get("body") or []
                    if isinstance(statement, dict)
                )
            if node_type == "IfStatement":
                truth = literal_boolean(node.get("test"))
                if truth is not None:
                    return always_abrupt(node.get("consequent" if truth else "alternate"))
                return bool(
                    node.get("alternate")
                    and always_abrupt(node.get("consequent"))
                    and always_abrupt(node.get("alternate"))
                )
            if node_type == "TryStatement":
                finalizer = node.get("finalizer")
                if always_abrupt(finalizer):
                    return True
                handler = node.get("handler") or {}
                return bool(
                    handler
                    and always_abrupt(node.get("block"))
                    and always_abrupt(handler.get("body"))
                )
            return False

        def joined_event_value(
            values: list[object],
            candidate: dict,
        ) -> object:
            if not values:
                return None
            joined = values[0]
            for value in values[1:]:
                joined = "branch_join", joined, value, candidate
            return "branch_join", joined, joined, candidate

        def refresh_event_branch_joins() -> None:
            for candidate in control_nodes:
                scope_id = execution_scope(candidate)
                for name in cls._EVENT_CONSTRUCTORS:
                    scope_events = global_event_constructor_events.get(
                        name,
                        {},
                    ).get(scope_id)
                    if scope_events is not None:
                        scope_events[:] = [
                            event
                            for event in scope_events
                            if not (
                                event[2] is candidate
                                and isinstance(event[1], tuple)
                                and len(event[1]) == 4
                                and event[1][0] == "branch_join"
                            )
                        ]
                    incoming: object = (
                        "global_before",
                        name,
                        candidate,
                    )
                    candidate_type = candidate.get("type")
                    values: list[object] = []
                    touched = False
                    if candidate_type == "IfStatement":
                        truth = literal_boolean(candidate.get("test"))
                        branches = (
                            [candidate.get("consequent")]
                            if truth is True
                            else [candidate.get("alternate")]
                            if truth is False
                            else [
                                candidate.get("consequent"),
                                candidate.get("alternate"),
                            ]
                        )
                        for branch in branches:
                            branch_value, branch_touched = branch_event_state(
                                branch,
                                name,
                                incoming,
                                scope_id,
                            )
                            touched = touched or branch_touched
                            if not always_abrupt(branch):
                                values.append(branch_value)
                    elif candidate_type == "ConditionalExpression":
                        for branch in (
                            candidate.get("consequent"),
                            candidate.get("alternate"),
                        ):
                            branch_value, branch_touched = branch_event_state(
                                branch,
                                name,
                                incoming,
                                scope_id,
                            )
                            values.append(branch_value)
                            touched = touched or branch_touched
                    elif candidate_type == "LogicalExpression":
                        right_value, right_touched = branch_event_state(
                            candidate.get("right"),
                            name,
                            incoming,
                            scope_id,
                        )
                        values.extend((incoming, right_value))
                        touched = right_touched
                    elif candidate_type == "SwitchStatement":
                        cases = [
                            case for case in candidate.get("cases") or [] if isinstance(case, dict)
                        ]
                        for case in cases:
                            case_value, case_touched = branch_event_state(
                                case,
                                name,
                                incoming,
                                scope_id,
                            )
                            values.append(case_value)
                            touched = touched or case_touched
                        if not any(case.get("test") is None for case in cases):
                            values.append(incoming)
                    elif candidate_type == "TryStatement":
                        finalizer = candidate.get("finalizer")
                        final_value, final_touched = branch_event_state(
                            finalizer,
                            name,
                            incoming,
                            scope_id,
                        )
                        if final_touched:
                            values.append(final_value)
                            touched = True
                        else:
                            try_value, try_touched = branch_event_state(
                                candidate.get("block"),
                                name,
                                incoming,
                                scope_id,
                            )
                            handler = candidate.get("handler") or {}
                            catch_value, catch_touched = branch_event_state(
                                handler.get("body"),
                                name,
                                incoming,
                                scope_id,
                            )
                            values.extend(
                                (
                                    try_value,
                                    catch_value if handler else incoming,
                                )
                            )
                            touched = try_touched or catch_touched
                    else:
                        body_value, body_touched = branch_event_state(
                            candidate.get("body"),
                            name,
                            incoming,
                            scope_id,
                        )
                        values.append(body_value)
                        if candidate_type != "DoWhileStatement":
                            values.append(incoming)
                        touched = body_touched
                    if not touched or not values:
                        continue
                    add_global_event_constructor_event(
                        name,
                        candidate,
                        joined_event_value(values, candidate),
                        position=end_position(candidate),
                    )

        # Callee summaries must see all-path branch state, not whichever branch happens to be
        # lexically last. A second refresh below incorporates projected direct-call effects.
        refresh_event_branch_joins()

        abrupt_positions_by_scope: dict[int, list[tuple[int, int]]] = {}
        for candidate in nodes:
            if candidate.get("type") not in {"ReturnStatement", "ThrowStatement"}:
                continue
            abrupt_positions_by_scope.setdefault(
                execution_scope(candidate),
                [],
            ).append(source_position(candidate))
        for positions in abrupt_positions_by_scope.values():
            positions.sort()

        event_effect_cache: dict[tuple[int, str], tuple[bool, object]] = {}
        event_effect_in_progress: set[tuple[int, str]] = set()
        event_effect_cap_hit = False
        callers_by_function: dict[int, set[int]] = {}
        for caller_scope, calls in direct_calls.items():
            for _call, callee in calls:
                callers_by_function.setdefault(id(callee), set()).add(caller_scope)
        event_touched_scopes: dict[str, set[int]] = {}
        for constructor_name in cls._EVENT_CONSTRUCTORS:
            touched_scopes = {
                scope_id
                for scope_id, scope_events in global_event_constructor_events.get(
                    constructor_name,
                    {},
                ).items()
                if scope_events
            }
            queue = list(touched_scopes)
            queue_index = 0
            while queue_index < len(queue):
                touched_scope = queue[queue_index]
                queue_index += 1
                for caller_scope in callers_by_function.get(touched_scope, ()):
                    if caller_scope in touched_scopes:
                        continue
                    touched_scopes.add(caller_scope)
                    queue.append(caller_scope)
            event_touched_scopes[constructor_name] = touched_scopes

        def direct_function_event_effect(
            definition: dict,
            name: str,
            *,
            depth: int,
        ) -> tuple[bool, object]:
            nonlocal event_effect_cap_hit
            key = (id(definition), name)
            if depth > max_call_alias_depth:
                event_effect_cap_hit = True
                return True, None
            cached = event_effect_cache.get(key)
            if cached is not None:
                return cached
            if id(definition) not in event_touched_scopes.get(name, set()):
                result = (False, None)
                event_effect_cache[key] = result
                return result
            if key in event_effect_in_progress:
                return True, None
            event_effect_in_progress.add(key)
            try:
                operations = list(
                    global_event_constructor_events.get(name, {}).get(
                        id(definition),
                        (),
                    )
                )
                for call, callee in direct_calls.get(id(definition), ()):
                    touched, nested_effect_value = direct_function_event_effect(
                        callee,
                        name,
                        depth=depth + 1,
                    )
                    if touched:
                        operations.append(
                            (
                                source_position(call),
                                nested_effect_value,
                                call,
                            ),
                        )
                if not operations:
                    effect_result: tuple[bool, object] = (False, None)
                else:
                    position, operation_value, origin = max(
                        operations,
                        key=lambda event: event[0],
                    )
                    abrupt_positions = abrupt_positions_by_scope.get(
                        id(definition),
                        (),
                    )
                    has_prior_abrupt_exit = bool(bisect_left(abrupt_positions, position))
                    effect_result = (
                        True,
                        operation_value
                        if unconditionally_reaches_boundary(origin, definition)
                        and not has_prior_abrupt_exit
                        else None,
                    )
                event_effect_cache[key] = effect_result
                return effect_result
            finally:
                event_effect_in_progress.remove(key)

        direct_effect_events: list[tuple[str, dict, object]] = []
        for calls in direct_calls.values():
            for call, definition in calls:
                for constructor_name in cls._EVENT_CONSTRUCTORS:
                    touched, direct_effect_value = direct_function_event_effect(
                        definition,
                        constructor_name,
                        depth=0,
                    )
                    if touched:
                        direct_effect_events.append(
                            (
                                constructor_name,
                                call,
                                direct_effect_value,
                            )
                        )
        for constructor_name, call, direct_effect_value in direct_effect_events:
            add_global_event_constructor_event(
                constructor_name,
                call,
                direct_effect_value,
            )
        if event_effect_cap_hit:
            incomplete_event = {
                "component": cls.id,
                "reason": "event_constructor_effect_budget_exhausted",
                "partial_results": True,
                "effect_depth_limit": max_call_alias_depth,
            }
            incomplete_log = context.metadata.setdefault(
                "analysis_incomplete",
                [],
            )
            if isinstance(incomplete_log, list) and incomplete_event not in incomplete_log:
                incomplete_log.append(incomplete_event)

        refresh_event_branch_joins()

        for event_index in (
            event_constructor_events,
            global_event_constructor_events,
        ):
            for scoped_events in event_index.values():
                for events in scoped_events.values():
                    events.sort(key=lambda event: event[0])

        def event_execution_cutoffs(
            node: dict,
        ) -> list[list[tuple[int, tuple[int, int]]]]:
            current_scope = execution_scope(node)
            use_position = source_position(node)
            contexts = execution_contexts.get(current_scope, ())
            if not contexts:
                cutoffs = [(current_scope, use_position)]
                if current_scope != 0:
                    cutoffs.insert(0, (0, program_final_position))
                return [cutoffs]
            results: list[list[tuple[int, tuple[int, int]]]] = []
            for context_map in contexts:
                cutoffs = [
                    (scope_id, cutoff)
                    for scope_id, cutoff in context_map.items()
                    if scope_id != current_scope
                ]
                cutoffs.append((current_scope, use_position))
                results.append(cutoffs)
            return results

        def resolve_event_constructor_value(
            value: object,
            *,
            depth: int,
            seen_bindings: frozenset[tuple[int, str]],
            seen_global_events: frozenset[int],
        ) -> bool:
            if depth > max_call_alias_depth or not isinstance(value, tuple):
                return False
            if len(value) == 4 and value[0] == "branch_join":
                return resolve_event_constructor_value(
                    value[1],
                    depth=depth + 1,
                    seen_bindings=seen_bindings,
                    seen_global_events=seen_global_events,
                ) and resolve_event_constructor_value(
                    value[2],
                    depth=depth + 1,
                    seen_bindings=seen_bindings,
                    seen_global_events=seen_global_events,
                )
            if (
                len(value) == 3
                and value[0] == "alias"
                and isinstance(value[1], tuple)
                and isinstance(value[2], dict)
            ):
                return resolve_event_constructor_binding(
                    value[1],
                    value[2],
                    depth=depth + 1,
                    seen_bindings=seen_bindings,
                    seen_global_events=seen_global_events,
                )
            if (
                len(value) == 3
                and value[0] == "global_at"
                and isinstance(value[1], str)
                and isinstance(value[2], dict)
            ):
                return resolve_global_event_constructor(
                    value[1],
                    value[2],
                    depth=depth + 1,
                    seen_bindings=seen_bindings,
                    seen_global_events=seen_global_events,
                )
            if (
                len(value) == 3
                and value[0] == "global_before"
                and isinstance(value[1], str)
                and isinstance(value[2], dict)
            ):
                return resolve_global_event_constructor(
                    value[1],
                    value[2],
                    depth=depth + 1,
                    seen_bindings=seen_bindings,
                    seen_global_events=seen_global_events,
                    strictly_before=value[2],
                )
            return False

        def resolve_global_event_constructor(
            name: str,
            node: dict,
            *,
            depth: int,
            seen_bindings: frozenset[tuple[int, str]],
            seen_global_events: frozenset[int],
            strictly_before: dict | None = None,
        ) -> bool:
            if depth > max_call_alias_depth:
                return False
            scoped_index = global_event_constructor_events.get(name, {})
            results: list[bool] = []
            for cutoffs in event_execution_cutoffs(node):
                latest: tuple[int, tuple[int, int], object, dict] | None = None
                strict_scope = (
                    execution_scope(strictly_before) if strictly_before is not None else None
                )
                strict_position = (
                    source_position(strictly_before) if strictly_before is not None else None
                )
                for rank, (scope_id, cutoff) in enumerate(cutoffs):
                    events = scoped_index.get(scope_id, ())
                    index = (
                        bisect_left(
                            events,
                            strict_position,
                            key=lambda event: event[0],
                        )
                        if strict_scope == scope_id and strict_position is not None
                        else bisect_right(
                            events,
                            cutoff,
                            key=lambda event: event[0],
                        )
                    )
                    if index:
                        position, value, origin = events[index - 1]
                        selected = (rank, position, value, origin)
                        if latest is None or selected[:2] > latest[:2]:
                            latest = selected
                if latest is None:
                    cutoff_scopes = {scope_id for scope_id, _cutoff in cutoffs}
                    relevant_scopes = execution_scope_ancestors(node)
                    has_unordered_write = any(
                        scope_id in relevant_scopes
                        and scope_id not in cutoff_scopes
                        and bool(events)
                        for scope_id, events in scoped_index.items()
                    )
                    results.append(not has_unordered_write)
                    continue
                _rank, _position, value, origin = latest
                origin_id = id(origin)
                if origin_id in seen_global_events:
                    results.append(False)
                    continue
                results.append(
                    resolve_event_constructor_value(
                        value,
                        depth=depth + 1,
                        seen_bindings=seen_bindings,
                        seen_global_events=seen_global_events | {origin_id},
                    )
                )
            return bool(results) and all(results)

        def resolve_event_constructor_binding(
            binding: tuple[int, str],
            node: dict,
            *,
            depth: int,
            seen_bindings: frozenset[tuple[int, str]],
            seen_global_events: frozenset[int],
        ) -> bool:
            if depth > max_call_alias_depth or binding in seen_bindings:
                return False
            scoped_index = event_constructor_events.get(binding, {})
            results: list[bool] = []
            for cutoffs in event_execution_cutoffs(node):
                latest: tuple[int, tuple[int, int], object, dict] | None = None
                for rank, (scope_id, cutoff) in enumerate(cutoffs):
                    events = scoped_index.get(scope_id, ())
                    index = bisect_right(
                        events,
                        cutoff,
                        key=lambda event: event[0],
                    )
                    if index:
                        position, value, origin = events[index - 1]
                        selected = (rank, position, value, origin)
                        if latest is None or selected[:2] > latest[:2]:
                            latest = selected
                if latest is None:
                    results.append(False)
                    continue
                results.append(
                    resolve_event_constructor_value(
                        latest[2],
                        depth=depth + 1,
                        seen_bindings=seen_bindings | {binding},
                        seen_global_events=seen_global_events,
                    )
                )
            return bool(results) and all(results)

        def global_constructor_expr(node: Any, names: set[str]) -> bool:
            if not isinstance(node, dict) or node.get("type") != "NewExpression":
                return False
            callee = node.get("callee") or {}
            if callee.get("type") == "Identifier":
                name = cls._property_name(callee)
                return name in names and unshadowed(name, callee)
            if callee.get("type") != "MemberExpression":
                return False
            owner = callee.get("object") or {}
            name = cls._property_name(callee.get("property"))
            owner_name = cls._property_name(owner)
            return (
                owner.get("type") == "Identifier"
                and owner_name in cls._GLOBAL_HOSTS
                and unshadowed(owner_name, owner)
                and name in names
            )

        def event_new_expr(node: Any) -> bool:
            if not isinstance(node, dict) or node.get("type") != "NewExpression":
                return False
            callee = node.get("callee") or {}
            global_name = global_event_constructor_name(callee)
            if global_name:
                return resolve_global_event_constructor(
                    global_name,
                    callee,
                    depth=0,
                    seen_bindings=frozenset(),
                    seen_global_events=frozenset(),
                )
            if callee.get("type") != "Identifier":
                return False
            name = cls._property_name(callee)
            binding = resolve_binding(name, callee)
            return bool(
                binding is not None
                and resolve_event_constructor_binding(
                    binding,
                    callee,
                    depth=0,
                    seen_bindings=frozenset(),
                    seen_global_events=frozenset(),
                )
            )

        def event_expr(node: Any) -> bool:
            if not isinstance(node, dict):
                return False
            if node.get("type") == "Identifier":
                name = cls._property_name(node)
                resolved = resolve_binding(name, node)
                return (
                    resolved is not None
                    and resolved in event_object_bindings
                    and binding_active_at(
                        resolved,
                        node,
                        event_object_origins,
                    )
                )
            return event_new_expr(node)

        def dom_expr(node: Any) -> bool:
            if not isinstance(node, dict):
                return False
            if node.get("type") == "Identifier":
                name = cls._property_name(node)
                resolved = resolve_binding(name, node)
                return (
                    (resolved is not None and binding_active_at(resolved, node, dom_origins))
                    or (
                        resolved is not None
                        and resolved in event_target_bindings
                        and binding_active_at(
                            resolved,
                            node,
                            event_target_origins,
                        )
                    )
                    or (resolved is None and name.lower() in cls._DOM_RECEIVER_NAMES)
                )
            if node.get("type") == "MemberExpression":
                prop = cls._property_name(node.get("property"))
                owner = node.get("object") or {}
                if prop.lower() in {"target", "currenttarget"} and event_expr(owner):
                    return True
                return (prop.lower() in {"body", "documentelement"} and global_document(owner)) or (
                    prop.lower() in cls._DOM_RECEIVER_NAMES
                    and (
                        owner.get("type") == "ThisExpression"
                        or (
                            owner.get("type") == "Identifier"
                            and cls._property_name(owner).lower()
                            in {"this", "self", "_self", "that", "_this"}
                        )
                    )
                )
            if node.get("type") == "NewExpression":
                return global_constructor_expr(
                    node,
                    {
                        "HTMLElement",
                        "HTMLIFrameElement",
                        "Image",
                    },
                )
            if node.get("type") == "CallExpression":
                callee = node.get("callee") or {}
                return (
                    callee.get("type") == "MemberExpression"
                    and global_document(callee.get("object"))
                    and cls._property_name(callee.get("property"))
                    in {"createElement", "getElementById", "querySelector"}
                )
            return False

        def dom_assignment_expr(node: Any) -> bool:
            if dom_expr(node):
                return True
            if isinstance(node, dict) and node.get("type") == "Identifier":
                name = cls._property_name(node)
                return bool(name) and resolve_binding(name, node) is None
            if (
                isinstance(node, dict)
                and node.get("type") == "MemberExpression"
                and cls._property_name(node.get("property")).lower() in {"body", "documentelement"}
            ):
                return global_document(node.get("object"))
            return False

        def range_expr(node: Any) -> bool:
            if not isinstance(node, dict):
                return False
            if node.get("type") == "Identifier":
                name = cls._property_name(node)
                resolved = resolve_binding(name, node)
                return (
                    resolved is not None and binding_active_at(resolved, node, range_origins)
                ) or (resolved is None and name.lower() in {"range", "fragmentrange"})
            if node.get("type") == "CallExpression":
                callee = node.get("callee") or {}
                return (
                    callee.get("type") == "MemberExpression"
                    and global_document(callee.get("object"))
                    and cls._property_name(callee.get("property")) == "createRange"
                )
            return global_constructor_expr(node, {"Range"})

        origin_candidates: list[tuple[tuple[int, str], dict, Any]] = []
        event_destructure_candidates: list[tuple[tuple[int, str], dict, Any]] = []

        def exact_pattern_default_values(
            pattern: Any,
            value: Any,
        ) -> list[tuple[str, dict]]:
            """Map exact object/array pattern leaves to their source expressions."""
            results: list[tuple[str, dict]] = []
            stack: list[tuple[Any, Any]] = [(pattern, value)]
            processed = 0
            limit = 4000
            while stack and processed < limit:
                current_pattern, current_value = stack.pop()
                processed += 1
                if not isinstance(current_pattern, dict):
                    continue
                pattern_type = current_pattern.get("type")
                if pattern_type == "AssignmentPattern":
                    stack.append(
                        (
                            current_pattern.get("left"),
                            current_value
                            if isinstance(current_value, dict)
                            else current_pattern.get("right"),
                        )
                    )
                    continue
                if pattern_type == "Identifier":
                    name = cls._property_name(current_pattern)
                    if name and isinstance(current_value, dict):
                        results.append((name, current_value))
                    continue
                if (
                    pattern_type == "ObjectPattern"
                    and isinstance(current_value, dict)
                    and current_value.get("type") == "ObjectExpression"
                ):
                    literal_values: dict[str, Any] = {}
                    for source_property in current_value.get("properties") or []:
                        if (
                            not isinstance(source_property, dict)
                            or source_property.get("type") != "Property"
                            or source_property.get("computed")
                        ):
                            continue
                        property_name = cls._property_name(source_property.get("key"))
                        if property_name:
                            literal_values[property_name] = source_property.get("value")
                    for target_property in current_pattern.get("properties") or []:
                        if (
                            not isinstance(target_property, dict)
                            or target_property.get("type") != "Property"
                            or target_property.get("computed")
                        ):
                            continue
                        property_name = cls._property_name(target_property.get("key"))
                        stack.append(
                            (
                                target_property.get("value"),
                                literal_values.get(property_name),
                            )
                        )
                    continue
                if (
                    pattern_type == "ArrayPattern"
                    and isinstance(current_value, dict)
                    and current_value.get("type") == "ArrayExpression"
                ):
                    elements = current_value.get("elements") or []
                    for index, target_element in enumerate(current_pattern.get("elements") or []):
                        stack.append(
                            (
                                target_element,
                                elements[index] if index < len(elements) else None,
                            )
                        )
            if stack:
                event = {
                    "component": cls.id,
                    "reason": "parameter_default_pattern_budget_exhausted",
                    "partial_results": True,
                    "processed": limit,
                    "limit": limit,
                }
                incomplete_log = context.metadata.setdefault(
                    "analysis_incomplete",
                    [],
                )
                if isinstance(incomplete_log, list) and event not in incomplete_log:
                    incomplete_log.append(event)
            return results

        for (
            parameter_scope,
            parameter_index,
            parameter,
        ) in parameter_defaults:
            left = parameter.get("left")
            right = parameter.get("right")
            invocations = reachable_invocations(parameter_scope)
            default_overridden = bool(invocations) and all(
                definitely_overrides_default(
                    *direct_argument(
                        call,
                        parameter_index,
                        argument_offset,
                        bound_arguments,
                    )
                )
                for call, argument_offset, bound_arguments in invocations
            )
            if not default_overridden:
                for default_name, default_value in exact_pattern_default_values(
                    left,
                    right,
                ):
                    origin_candidates.append(
                        (
                            (parameter_scope, default_name),
                            parameter,
                            default_value,
                        )
                    )
                for name in event_target_names(left):
                    event_destructure_candidates.append(
                        (
                            (parameter_scope, name),
                            parameter,
                            right,
                        )
                    )
        for (
            parameter_scope,
            parameter_index,
            parameter,
        ) in [
            *parameter_defaults,
            *conventional_event_parameters,
        ]:
            pattern = (
                parameter.get("left") if parameter.get("type") == "AssignmentPattern" else parameter
            )
            for call, argument_offset, bound_arguments in reachable_invocations(parameter_scope):
                argument, unknown_argument = direct_argument(
                    call,
                    parameter_index,
                    argument_offset,
                    bound_arguments,
                )
                if argument is None or unknown_argument:
                    continue
                for argument_name, argument_value in exact_pattern_default_values(
                    pattern,
                    argument,
                ):
                    origin_candidates.append(
                        (
                            (parameter_scope, argument_name),
                            call,
                            argument_value,
                        )
                    )
                for name in event_target_names(pattern):
                    event_destructure_candidates.append(
                        (
                            (parameter_scope, name),
                            call,
                            argument,
                        )
                    )
        for binding, definitions in declarators.items():
            for definition in definitions:
                origin_candidates.append((binding, definition, definition.get("init")))
        for assignment in reassignment_nodes:
            if (
                assignment.get("type") != "AssignmentExpression"
                or assignment.get("operator") != "="
            ):
                continue
            target = assignment.get("left") or {}
            if target.get("type") != "Identifier":
                continue
            name = cls._property_name(target)
            origin_binding = resolve_binding(name, target)
            if origin_binding is not None:
                origin_candidates.append(
                    (
                        origin_binding,
                        assignment,
                        assignment.get("right"),
                    )
                )

        def add_origin(
            origins: dict[tuple[int, str], list[dict]],
            binding: tuple[int, str],
            origin: dict,
        ) -> bool:
            existing = origins.setdefault(binding, [])
            if any(item is origin for item in existing):
                return False
            existing.append(origin)
            return True

        changed = True
        while changed:
            changed = False
            for binding, origin, value in event_destructure_candidates:
                if event_expr(value):
                    changed = (
                        add_origin(
                            dom_origins,
                            binding,
                            origin,
                        )
                        or changed
                    )
            for binding, origin, value in origin_candidates:
                if dom_expr(value):
                    changed = (
                        add_origin(
                            dom_origins,
                            binding,
                            origin,
                        )
                        or changed
                    )
                if range_expr(value):
                    changed = (
                        add_origin(
                            range_origins,
                            binding,
                            origin,
                        )
                        or changed
                    )
                if event_expr(value):
                    event_object_bindings.add(binding)
                    changed = (
                        add_origin(
                            event_object_origins,
                            binding,
                            origin,
                        )
                        or changed
                    )

        typed_sites: set[tuple[str, int, int]] = set()
        for node in nodes:
            loc = (node.get("loc") or {}).get("start", {})
            if node.get("type") == "AssignmentExpression":
                target = node.get("left") or {}
                if (
                    isinstance(target, dict)
                    and target.get("type") == "MemberExpression"
                    and dom_assignment_expr(target.get("object"))
                ):
                    typed_sites.add(
                        (
                            "__dom_assignment__",
                            loc.get("line", 0),
                            loc.get("column", 0),
                        )
                    )
                continue
            if node.get("type") == "NewExpression":
                constructor = node.get("callee") or {}
                if (
                    constructor.get("type") == "Identifier"
                    and cls._property_name(constructor) == "Function"
                    and unshadowed("Function", constructor)
                ):
                    typed_sites.add(
                        (
                            "__new_function__",
                            loc.get("line", 0),
                            loc.get("column", 0),
                        )
                    )
                continue
            if node.get("type") != "CallExpression":
                continue
            callee = node.get("callee") or {}
            name = cls._callee_name(callee)
            site = (name.lower(), loc.get("line", 0), loc.get("column", 0))
            if callee.get("type") == "Identifier":
                if name in cls._TIMER_NAMES | cls._EVAL_NAMES and unshadowed(name, callee):
                    typed_sites.add(site)
                if react_direct_bound(name, callee) or (
                    name in cls._REACT_ELEMENT_CALLS
                    and name != "createElement"
                    and global_binding_active(name, callee)
                ):
                    typed_sites.add(site)
                    typed_sites.add(
                        (
                            "__react_factory__",
                            loc.get("line", 0),
                            loc.get("column", 0),
                        )
                    )
                continue
            if callee.get("type") != "MemberExpression":
                continue
            receiver = callee.get("object")
            if name in {"insertAdjacentHTML", "setHTMLUnsafe", "setAttribute"} and dom_expr(
                receiver
            ):
                typed_sites.add(site)
            elif name in {"write", "writeln"} and global_document(receiver):
                typed_sites.add(site)
            elif name == "createContextualFragment" and range_expr(receiver):
                typed_sites.add(site)
            elif name in {"attr", "prop"} and cls._is_jquery_expr(receiver, set()):
                typed_sites.add(site)
            receiver_name = (
                cls._property_name(receiver)
                if isinstance(receiver, dict) and receiver.get("type") == "Identifier"
                else ""
            )
            if (
                name in cls._TIMER_NAMES | cls._EVAL_NAMES
                and receiver_name in cls._GLOBAL_HOSTS
                and unshadowed(receiver_name, receiver)
            ):
                typed_sites.add(site)
            if name in cls._REACT_ELEMENT_CALLS and (
                react_namespace_bound(receiver_name, receiver)
                or (
                    receiver_name in cls._REACT_ROOTS
                    and global_binding_active(receiver_name, receiver)
                )
            ):
                typed_sites.add(site)
                typed_sites.add(
                    (
                        "__react_factory__",
                        loc.get("line", 0),
                        loc.get("column", 0),
                    )
                )
            if (
                (
                    (name == "set" and receiver_name == "Reflect")
                    or (name == "assign" and receiver_name == "Object")
                )
                and unshadowed(receiver_name, receiver)
                and (node.get("arguments") or [])
                and dom_expr(node["arguments"][0])
            ):
                typed_sites.add(site)
        return typed_sites, constants

    # ---------------------------------------------------------------- call-based sinks

    def _match_calls(
        self,
        ir: IntermediateRepresentation,
        jquery_sites: set[tuple[int, int]],
        typed_sites: set[tuple[str, int, int]],
    ) -> Iterator[RuleResult]:
        for call in ir.function_calls:
            name = call.name
            full = call.full_name or name
            args = call.arguments or []
            typed_site = (name.lower(), call.line, call.column) in typed_sites

            # document.write / document.writeln -> HTML injection
            if name in ("write", "writeln"):
                if typed_site and args and _is_dynamic(args[0]):
                    yield self._result(
                        f"document.{name}()",
                        "dom_html_sink",
                        Severity.HIGH,
                        Confidence.MEDIUM,
                        call.line,
                        call.column,
                        f"document.{name}() with a dynamic argument (HTML injection / DOM-XSS sink)",
                    )
                continue

            # insertAdjacentHTML(position, html) -> arg 1 is the HTML
            if name == "insertAdjacentHTML":
                if typed_site and len(args) >= 2 and _is_dynamic(args[1]):
                    yield self._result(
                        "insertAdjacentHTML()",
                        "dom_html_sink",
                        Severity.HIGH,
                        Confidence.MEDIUM,
                        call.line,
                        call.column,
                        "insertAdjacentHTML() with a dynamic argument (HTML injection / DOM-XSS sink)",
                    )
                continue

            # DQ-D06: Range.createContextualFragment(html) -- a modern HTML-injection sink (rare
            # method name -> low FP; arg 0 is parsed as HTML incl. active content when inserted).
            if name == "createContextualFragment":
                if typed_site and args and _is_dynamic(args[0]):
                    yield self._result(
                        "createContextualFragment()",
                        "dom_html_sink",
                        Severity.HIGH,
                        Confidence.MEDIUM,
                        call.line,
                        call.column,
                        "Range.createContextualFragment() with a dynamic argument (HTML injection sink)",
                    )
                continue

            if name == "setHTMLUnsafe":
                if typed_site and args and _is_dynamic(args[0]):
                    yield self._result(
                        "setHTMLUnsafe()",
                        "dom_html_sink",
                        Severity.HIGH,
                        Confidence.MEDIUM,
                        call.line,
                        call.column,
                        "Element.setHTMLUnsafe() with a dynamic argument (HTML injection sink)",
                    )
                continue

            # jQuery / DOM HTML-injection methods
            if name in self._HTML_CALL_SINKS:
                if (call.line, call.column) not in jquery_sites:
                    continue
                idx = self._HTML_CALL_SINKS[name]
                if len(args) > idx and _is_dynamic(args[idx]):
                    # .html()/.replaceWith() overwrite content (clearer HTML sink); the insertion
                    # methods (.append/.prepend/...) are lower-severity + lower-confidence (the
                    # argument is more often a built node than raw HTML).
                    strong = name in ("html", "replaceWith")
                    sev = Severity.MEDIUM if strong else Severity.LOW
                    conf = Confidence.MEDIUM if strong else Confidence.LOW
                    yield self._result(
                        f".{name}()",
                        "dom_html_sink",
                        sev,
                        conf,
                        call.line,
                        call.column,
                        f"jQuery/DOM .{name}() with a dynamic argument (possible HTML injection / DOM-XSS sink)",
                    )
                continue

            # eval(code) -> code execution
            if name in self._EVAL_NAMES and (full == name or full.endswith(f".{name}")):
                if typed_site and args and _is_dynamic(args[0]):
                    yield self._result(
                        "eval()",
                        "code_eval_sink",
                        Severity.HIGH,
                        Confidence.MEDIUM,
                        call.line,
                        call.column,
                        "eval() with a dynamic argument (code-injection sink)",
                    )
                continue

            # setTimeout/setInterval("code string", ...) -> code execution
            if name in self._TIMER_NAMES:
                if typed_site and args and (_is_dynamic(args[0]) or _literal_str(args[0])):
                    # Only a STRING (or dynamic) first arg is a code sink; a function ref is safe.
                    first = args[0]
                    if (
                        name != "execScript"
                        and isinstance(first, dict)
                        and first.get("type")
                        in (
                            "FunctionExpression",
                            "ArrowFunctionExpression",
                            "Identifier",
                        )
                        and not _literal_str(first)
                    ):
                        continue
                    if (
                        name != "execScript"
                        and isinstance(first, dict)
                        and first.get("type") == "CallExpression"
                        and self._callee_name(first.get("callee")) == "bind"
                    ):
                        continue
                    yield self._result(
                        f"{name}(string)",
                        "code_eval_sink",
                        Severity.MEDIUM,
                        Confidence.LOW,
                        call.line,
                        call.column,
                        f"{name}() with a string/dynamic first argument (code-injection sink)",
                    )
                continue

            # setAttribute(name, value) with a dangerous attribute + dynamic value
            if name == "setAttribute" and typed_site and len(args) >= 2:
                attr = _literal_str(args[0]).lower()
                if attr in _DANGEROUS_ATTRS and _is_dynamic(args[1]):
                    src = _expr_source(args[1])
                    yield self._result(
                        f"setAttribute({attr})",
                        "dom_attr_sink",
                        Severity.MEDIUM,
                        Confidence.LOW,
                        call.line,
                        call.column,
                        f"setAttribute('{attr}', {src}) -- attribute-injection sink",
                        metadata={"sink_source": src, "sink_attr": attr},
                    )
                continue

            # jQuery .attr('src'|..., value) / .prop(...) with a dangerous attribute + dynamic value.
            # This is the `$img.attr("src", uploaded.path)` upload -> <img src> stored-XSS pattern.
            if name in ("attr", "prop") and typed_site and len(args) >= 2:
                attr = _literal_str(args[0]).lower()
                if attr in _DANGEROUS_ATTRS and _is_dynamic(args[1]):
                    src = _expr_source(args[1])
                    yield self._result(
                        f".{name}({attr})",
                        "dom_attr_sink",
                        Severity.MEDIUM,
                        Confidence.MEDIUM,
                        call.line,
                        call.column,
                        f"jQuery .{name}('{attr}', {src}) -- attribute-injection "
                        f"sink (a dynamic value in a '{attr}' attribute)",
                        metadata={"sink_source": src, "sink_attr": attr},
                    )
                continue

    # ---------------------------------------------------------------- assignment sinks

    @classmethod
    def _ast_sink_context(
        cls,
        raw_ast: dict,
        jquery_sites: set[tuple[int, int]],
        typed_sites: set[tuple[str, int, int]],
        constants: dict[int, str],
        nodes: list[dict] | None = None,
    ) -> tuple[set[int], set[int]]:
        """Return HTML expressions consumed by a sink and React-owned dangerous prop nodes."""
        nodes = list(cls._iter_nodes(raw_ast)) if nodes is None else nodes
        bindings: dict[str, dict] = {}
        ambiguous: set[str] = set()
        for node in nodes:
            if node.get("type") != "VariableDeclarator":
                continue
            ident = node.get("id") or {}
            init = node.get("init")
            name = cls._property_name(ident)
            if not name or not isinstance(init, dict):
                continue
            if name in bindings:
                ambiguous.add(name)
            else:
                bindings[name] = init
        for name in ambiguous:
            bindings.pop(name, None)

        def resolve(node: Any, resolving: set[str] | None = None) -> Any:
            if not isinstance(node, dict) or node.get("type") != "Identifier":
                return node
            name = cls._property_name(node)
            if name not in bindings:
                return node
            resolving = set() if resolving is None else set(resolving)
            if name in resolving:
                return node
            resolving.add(name)
            return resolve(bindings[name], resolving)

        def object_property(obj: Any, name: str) -> Any:
            obj = resolve(obj)
            if not isinstance(obj, dict) or obj.get("type") != "ObjectExpression":
                return None
            for prop in reversed(obj.get("properties") or []):
                if not isinstance(prop, dict):
                    continue
                if prop.get("type") == "SpreadElement":
                    inherited = object_property(prop.get("argument"), name)
                    if inherited is not None:
                        return inherited
                elif cls._property_name(prop.get("key")) == name:
                    return prop.get("value")
            return None

        def member_property(member: Any) -> str:
            if not isinstance(member, dict):
                return ""
            prop = member.get("property") or {}
            if member.get("computed"):
                return constants.get(id(prop), cls._property_name(prop))
            return cls._property_name(prop)

        consumed: set[int] = set()
        react_props: set[int] = set()
        for node in nodes:
            node_type = node.get("type")
            if node_type == "AssignmentExpression":
                left = node.get("left") or {}
                loc = (node.get("loc") or {}).get("start", {})
                typed_assignment = (
                    "__dom_assignment__",
                    loc.get("line", 0),
                    loc.get("column", 0),
                ) in typed_sites
                if (
                    typed_assignment
                    and isinstance(left, dict)
                    and left.get("type") == "MemberExpression"
                ):
                    prop_name = member_property(left)
                    if prop_name in {"innerHTML", "outerHTML", "srcdoc"}:
                        right = resolve(node.get("right"))
                        if isinstance(right, dict):
                            consumed.add(id(right))
                continue
            if node_type != "CallExpression":
                continue
            callee = node.get("callee") or {}
            name = cls._callee_name(callee)
            args = node.get("arguments") or []
            loc = (node.get("loc") or {}).get("start", {})
            typed_site = (name.lower(), loc.get("line", 0), loc.get("column", 0)) in typed_sites
            react_site = (
                "__react_factory__",
                loc.get("line", 0),
                loc.get("column", 0),
            ) in typed_sites
            arg_index: int | None = None
            if (
                name in cls._HTML_CALL_SINKS
                and (loc.get("line", 0), loc.get("column", 0)) in jquery_sites
            ):
                arg_index = cls._HTML_CALL_SINKS[name]
            elif name in {"write", "writeln"}:
                obj = callee.get("object") if isinstance(callee, dict) else None
                if cls._property_name(obj) == "document" and typed_site:
                    arg_index = 0
            elif name in {"createContextualFragment", "setHTMLUnsafe"} and typed_site:
                arg_index = 0
            elif name == "insertAdjacentHTML" and typed_site:
                arg_index = 1
            if arg_index is not None and len(args) > arg_index:
                value = resolve(args[arg_index])
                if isinstance(value, dict):
                    consumed.add(id(value))

            if len(args) < 2 or not react_site:
                continue
            props = resolve(args[1])
            if not isinstance(props, dict) or props.get("type") != "ObjectExpression":
                continue
            for prop in props.get("properties") or []:
                if (
                    isinstance(prop, dict)
                    and prop.get("type") == "Property"
                    and cls._property_name(prop.get("key")) == "dangerouslySetInnerHTML"
                ):
                    react_props.add(id(prop))
                    html_node = object_property(prop.get("value"), "__html")
                    html_node = resolve(html_node)
                    if isinstance(html_node, dict):
                        consumed.add(id(html_node))
        return consumed, react_props

    def _match_ast(
        self,
        raw_ast: dict,
        jquery_sites: set[tuple[int, int]],
        typed_sites: set[tuple[str, int, int]],
        constants: dict[int, str],
        context: AnalysisContext,
        nodes: list[dict] | None = None,
    ) -> Iterator[RuleResult]:
        """Iterative walk for `x.innerHTML = <dynamic>` / `x.outerHTML = ...`, `new Function(...)`,
        and HTML strings (template literals / concatenation) that interpolate a dynamic value into
        a dangerous HTML attribute (`<img src="${x}">`, `onerror="${x}"` -- DOM/stored-XSS)."""
        if not isinstance(raw_ast, dict):
            return
        consumed_html, react_props = self._ast_sink_context(
            raw_ast,
            jquery_sites,
            typed_sites,
            constants,
            nodes,
        )
        nodes = list(self._iter_nodes(raw_ast)) if nodes is None else nodes
        seen_attr: set = set()
        for node in nodes:
            node_type = node.get("type")

            if node_type == "AssignmentExpression" and node.get("operator") in ("=", "+="):
                # `=` sets and `+=` APPENDS raw HTML into the element -- both are DOM-XSS sinks.
                left = node.get("left")
                loc = (node.get("loc") or {}).get("start", {})
                typed_assignment = (
                    "__dom_assignment__",
                    loc.get("line", 0),
                    loc.get("column", 0),
                ) in typed_sites
                if (
                    typed_assignment
                    and isinstance(left, dict)
                    and left.get("type") == "MemberExpression"
                ):
                    prop = left.get("property", {})
                    if left.get("computed"):
                        prop_name = constants.get(id(prop), self._property_name(prop))
                    else:
                        prop_name = self._property_name(prop)
                    if isinstance(prop_name, str) and prop_name in ("innerHTML", "outerHTML"):
                        if _is_dynamic(node.get("right")):
                            yield self._result(
                                f"{prop_name}=",
                                "dom_html_sink",
                                Severity.HIGH,
                                Confidence.MEDIUM,
                                loc.get("line", 0),
                                loc.get("column", 0),
                                f"element.{prop_name} = <dynamic> (HTML injection / DOM-XSS sink)",
                            )
                    elif prop_name == "srcdoc" and _is_dynamic(node.get("right")):
                        yield self._result(
                            "srcdoc=",
                            "dom_attr_sink",
                            Severity.HIGH,
                            Confidence.MEDIUM,
                            loc.get("line", 0),
                            loc.get("column", 0),
                            "iframe.srcdoc = <dynamic> (HTML injection / DOM-XSS sink)",
                            metadata={"sink_attr": "srcdoc"},
                        )

            elif node_type == "CallExpression":
                callee = node.get("callee") or {}
                name = self._callee_name(callee)
                loc = (node.get("loc") or {}).get("start", {})
                typed_site = (
                    name.lower(),
                    loc.get("line", 0),
                    loc.get("column", 0),
                ) in typed_sites
                dangerous_values: list[tuple[str, dict]] = []
                args = node.get("arguments") or []
                if name == "set" and typed_site and len(args) >= 3:
                    property_node = args[1]
                    property_name = _literal_str(property_node)
                    if not property_name and isinstance(property_node, dict):
                        property_name = constants.get(id(property_node), "")
                    if property_name in {"innerHTML", "outerHTML", "srcdoc"} and isinstance(
                        args[2], dict
                    ):
                        dangerous_values.append((property_name, args[2]))
                elif name == "assign" and typed_site and len(args) >= 2:
                    for source in args[1:]:
                        if not isinstance(source, dict) or source.get("type") != "ObjectExpression":
                            continue
                        for prop in source.get("properties") or []:
                            if not isinstance(prop, dict) or prop.get("type") != "Property":
                                continue
                            key = prop.get("key") or {}
                            property_name = self._property_name(key)
                            if prop.get("computed"):
                                property_name = constants.get(id(key), "")
                            value = prop.get("value")
                            if property_name in {"innerHTML", "outerHTML", "srcdoc"} and isinstance(
                                value, dict
                            ):
                                dangerous_values.append((property_name, value))
                for property_name, value in dangerous_values:
                    if not _is_dynamic(value):
                        continue
                    is_srcdoc = property_name == "srcdoc"
                    yield self._result(
                        f"{property_name}=",
                        "dom_attr_sink" if is_srcdoc else "dom_html_sink",
                        Severity.HIGH,
                        Confidence.MEDIUM,
                        loc.get("line", 0),
                        loc.get("column", 0),
                        f"{name}() writes a dynamic {property_name} value "
                        "(HTML injection / DOM-XSS sink)",
                        metadata={"sink_attr": "srcdoc"} if is_srcdoc else None,
                    )

            elif node_type == "NewExpression":
                callee = node.get("callee", {})
                loc = (node.get("loc") or {}).get("start", {})
                typed_constructor = (
                    "__new_function__",
                    loc.get("line", 0),
                    loc.get("column", 0),
                ) in typed_sites
                if (
                    typed_constructor
                    and isinstance(callee, dict)
                    and callee.get("name") == "Function"
                ):
                    args = node.get("arguments") or []
                    if args and _is_dynamic(args[-1]):
                        yield self._result(
                            "new Function()",
                            "code_eval_sink",
                            Severity.HIGH,
                            Confidence.MEDIUM,
                            loc.get("line", 0),
                            loc.get("column", 0),
                            "new Function(<dynamic>) (code-injection sink)",
                        )

            elif node_type == "Property":
                # DQ-D06: React `dangerouslySetInnerHTML={{__html: <dynamic>}}` -- a modern DOM-XSS sink.
                key = node.get("key", {})
                key_name = key.get("name") or (
                    key.get("value") if isinstance(key.get("value"), str) else ""
                )
                if key_name == "dangerouslySetInnerHTML" and id(node) in react_props:
                    val = node.get("value", {})
                    html_node = val
                    if isinstance(val, dict) and val.get("type") == "ObjectExpression":
                        html_node = None
                        for p in val.get("properties", []) or []:
                            pk = p.get("key") or {}
                            pkn = pk.get("name") or (
                                pk.get("value") if isinstance(pk.get("value"), str) else ""
                            )
                            if pkn == "__html":
                                html_node = p.get("value")
                                break
                    if _is_dynamic(html_node):
                        loc = (node.get("loc") or {}).get("start", {})
                        yield self._result(
                            "dangerouslySetInnerHTML",
                            "dom_html_sink",
                            Severity.HIGH,
                            Confidence.MEDIUM,
                            loc.get("line", 0),
                            loc.get("column", 0),
                            "React dangerouslySetInnerHTML={{__html: <dynamic>}} (HTML injection / DOM-XSS sink)",
                        )

            elif node_type == "TemplateLiteral" and id(node) in consumed_html:
                quasis = node.get("quasis") or []
                if any("<" in ((q.get("value") or {}).get("raw") or "") for q in quasis):
                    yield from self._html_attr_injections(
                        self._template_text(node), node.get("expressions") or [], node, seen_attr
                    )

            elif (
                node_type == "BinaryExpression"
                and node.get("operator") == "+"
                and id(node) in consumed_html
            ):
                parts: list = []
                _flatten_concat(node, parts)
                if any("<" in _literal_str(p) for p in parts):
                    text = "".join(_literal_str(p) if _literal_str(p) else _SENTINEL for p in parts)
                    exprs = [p for p in parts if not _literal_str(p)]
                    yield from self._html_attr_injections(text, exprs, node, seen_attr)

    # ---------------------------------------------------------------- HTML attribute injection

    def _template_text(self, node: dict) -> str:
        """Reconstruct a template literal's raw text with one _SENTINEL per ${expression}."""
        quasis = node.get("quasis") or []
        parts: list[str] = []
        for i, q in enumerate(quasis):
            parts.append((q.get("value") or {}).get("raw") or "")
            if i < len(quasis) - 1:
                parts.append(_SENTINEL)
        return "".join(parts)

    def _html_attr_injections(
        self, text: str, exprs: list, node: dict, seen: set
    ) -> Iterator[RuleResult]:
        """Emit a finding for each dynamic expression interpolated as the value of a dangerous
        HTML attribute inside an HTML string being built (`<img src="${item.image_url}">`)."""
        loc = (node.get("loc") or {}).get("start", {})
        line, col = loc.get("line", 0), loc.get("column", 0)
        for m in _DANGER_ATTR_RE.finditer(text):
            sent_idx = text[: m.end()].count(_SENTINEL) - 1
            if not (0 <= sent_idx < len(exprs)):
                continue
            attr = m.group("attr").lower()
            source = _expr_source(exprs[sent_idx])
            key = (line, attr, source)
            if key in seen:
                continue
            seen.add(key)
            # The `${source}` interpolation usually sits many lines below the template's start line;
            # anchor the SNIPPET there so it actually shows the vulnerable value (the finding `line`
            # stays at the construct start for the detection gate). Prefer the matched expression's
            # OWN source line -- counting sentinel-collapsed newlines undercounts when an earlier
            # `${...}` spanned multiple source lines.
            target_expr = exprs[sent_idx]
            expr_start = (
                (target_expr.get("loc") or {}).get("start") or {}
                if isinstance(target_expr, dict)
                else {}
            )
            snippet_line = expr_start.get("line") or (
                (line + text[: m.start()].count("\n")) if line else None
            )
            yield self._result(
                f"html {attr}= injection",
                "dom_attr_injection",
                Severity.HIGH,
                Confidence.MEDIUM,
                line,
                col,
                f"Dynamic value `{source}` interpolated into a '{attr}' HTML attribute "
                f'(e.g. <tag {attr}="${{{source}}}">) built for a DOM sink -- DOM/stored-XSS if '
                f"`{source}` is user- or upload-controlled",
                metadata={"sink_source": source, "sink_attr": attr},
                snippet_line=snippet_line,
            )

    # ---------------------------------------------------------------- helper

    def _result(
        self,
        sink: str,
        value_type: str,
        severity: Severity,
        confidence: Confidence,
        line: int,
        column: int,
        description: str,
        metadata: dict | None = None,
        snippet_line: int | None = None,
    ) -> RuleResult:
        return RuleResult(
            rule_id=self.id,
            category=self.category,
            severity=severity,
            confidence=confidence,
            title=f"DOM Sink: {sink}",
            description=description,
            extracted_value=sink,
            value_type=value_type,
            line=line,
            column=column,
            ast_node_type="",
            tags=["dom_sink", value_type],
            metadata=metadata or {},
            snippet_line=snippet_line,
        )
