"""Bounded declaration and call relationships for source-shaped request sites.

These records describe authenticated syntax, not dynamic dispatch or execution.
They contain coordinates and fixed role names, never captured body/header values.
"""

from __future__ import annotations

from typing import Any

from bundleInspector.reporter.redaction import redact_url_query_values
from bundleInspector.rules.source_syntax import (
    UNKNOWN_STRING,
    SourceSyntax,
    StringProjection,
    SyntaxScope,
    name,
    span,
)

Node = dict[str, Any]
_FUNCTIONS = {"FunctionDeclaration", "FunctionExpression", "ArrowFunctionExpression"}
_HOSTS = {"window", "self", "globalThis"}
_METHODS = {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"}
_MAX_LINKS = 32
_OPTION_KEYS = frozenset({"method", "body", "headers", "baseURL", "query", "params"})
# Option names that carry request structure in the client families of the syntax lane.
REQUEST_OPTION_KEYS = _OPTION_KEYS | frozenset({
    "type", "data", "json", "form", "url", "uri", "path", "endpoint", "baseUrl", "prefixUrl",
    "searchParams", "transports", "withCredentials", "credentials",
})


def coordinate(node: Node) -> dict[str, object]:
    start = (node.get("loc") or {}).get("start") or {}
    end = (node.get("loc") or {}).get("end") or {}
    return {
        "kind": str(node.get("type") or "Unknown"),
        "line": start.get("line", 0), "column": start.get("column", 0),
        "end_line": end.get("line", 0), "end_column": end.get("column", 0),
        "range": list(span(node) or (0, 0)),
    }


class RequestRelations:
    def __init__(self, facts: SourceSyntax):
        self.facts = facts
        self._origins: dict[int, tuple[Node, tuple[Node, ...]]] = {}
        self._functions: dict[int, Node | None] = {}
        self._references: dict[tuple[int, str], list[Node]] = {}
        self._indexed_references = False
        self.operations: dict[int, list[tuple[Node, str, bool]]] = {}
        self._object_writes: dict[int, set[str]] | None = None
        self._callers: dict[int, list[Node]] = {}
        self._incoming: dict[int, tuple[list[dict[str, object]], bool]] = {}

    def origin(self, node: Node) -> tuple[Node, tuple[Node, ...]]:
        """Follow only unique, unwritten declarations; never substitute a parameter."""
        cached = self._origins.get(id(node))
        if cached is not None:
            return cached
        current, chain = node, []
        seen: set[int] = set()
        for _ in range(24):
            self.facts.spend()
            if id(current) in seen:
                break
            seen.add(id(current))
            initial = self.facts.initializer(current)
            if initial is None:
                break
            chain.append(initial)
            current = initial
        result = current, tuple(chain)
        self._origins[id(node)] = result
        return result

    def enclosing_function(self, node: Node) -> Node | None:
        current: Node | None = node
        visited: list[int] = []
        found = None
        for _ in range(256):
            if current is None:
                break
            identity = id(current)
            if identity in self._functions:
                found = self._functions[identity]
                break
            self.facts.spend()
            visited.append(identity)
            if current.get("type") in _FUNCTIONS:
                found = current
                break
            current = self.facts.parents.get(identity)
        for identity in visited:
            self._functions[identity] = found
        return found

    def xhr_constructor(self, origin: Node) -> Node | None:
        """The unshadowed global XMLHttpRequest reference constructed by a `new` expression."""
        callee = origin.get("callee") or {}
        constructor, _ = self.origin(callee)
        scope = self.facts.scopes[id(constructor)]
        browser, member, _ = self.facts.member(constructor)
        direct = constructor.get("type") == "Identifier" and name(constructor) == "XMLHttpRequest" and scope.owner("XMLHttpRequest") is None
        qualified = member == "XMLHttpRequest" and name(browser) in _HOSTS and scope.owner(name(browser)) is None
        return constructor if direct or qualified else None

    def xhr_origin(self, owner: Node) -> Node | None:
        origin, _ = self.origin(owner)
        if origin.get("type") != "NewExpression":
            return None
        constructor = self.xhr_constructor(origin)
        # A statically named replacement of the constructor is a proven negative. A
        # write that only may target it keeps the syntax and is classified by the caller.
        if constructor is None or self.facts.callee_evidence(constructor)[0] == "explicit":
            return None
        return origin

    def add_operation(self, node: Node, owner: Node, member: str, conditional: bool) -> None:
        if member not in {"open", "setRequestHeader", "send", "abort"}:
            return
        origin = self.xhr_origin(owner)
        if origin is not None:
            self.operations.setdefault(id(origin), []).append((node, member, conditional))

    def xhr_request_operations(self, open_call: Node) -> list[tuple[Node, str, bool]]:
        """Same-object `setRequestHeader` / `send` syntax after an `open`, in source order.

        Only calls in the function of the `open` are linked, up to the next `open` or
        `abort` of that object. The relation is source order, never a proven path.
        """
        owner, _, _ = self.facts.member(open_call.get("callee"))
        constructor = self.xhr_origin(owner) if isinstance(owner, dict) else None
        if constructor is None:
            return []
        function = self.enclosing_function(open_call)
        same_function = [
            item for item in self.operations.get(id(constructor), ())
            if self.enclosing_function(item[0]) is function
        ]
        same_function.sort(key=lambda item: (span(item[0]) or (0, 0))[0])
        linked: list[tuple[Node, str, bool]] = []
        after = False
        for call, method, projected in same_function:
            self.facts.spend()
            if call is open_call:
                after = True
                continue
            if not after:
                continue
            if method in {"open", "abort"} or len(linked) >= _MAX_LINKS:
                break
            linked.append((call, method, projected))
        return linked

    def xhr_conditional(self, origin: Node) -> bool:
        constructor, _ = self.origin(origin.get("callee") or {})
        return self.facts.member(constructor)[2]

    def _written_properties(self, origin: Node) -> set[str]:
        if self._object_writes is None:
            indexed: dict[int, set[str]] = {}
            seen: set[int] = set()
            for groups in self.facts.reference_write_sites.values():
                for writes in groups.values():
                    for _, target in writes:
                        self.facts.spend()
                        if not isinstance(target, dict) or id(target) in seen:
                            continue
                        seen.add(id(target))
                        owner, member, _ = self.facts.member(target)
                        if not isinstance(owner, dict):
                            continue
                        initial, _ = self.origin(owner)
                        if initial.get("type") == "ObjectExpression":
                            indexed.setdefault(id(initial), set()).add(member or "*")
            self._object_writes = indexed
        return self._object_writes.get(id(origin), set())

    def _index_references(self) -> None:
        if self._indexed_references:
            return
        for node in self.facts.nodes_by_type.get("Identifier", ()):
            self.facts.spend()
            identifier = name(node)
            owner = self.facts.scopes[id(node)].owner(identifier)
            if owner is not None:
                self._references.setdefault((id(owner), identifier), []).append(node)
        self._indexed_references = True

    def incoming(self, function: Node | None) -> tuple[list[dict[str, object]], bool]:
        if function is None:
            return [], False
        cached = self._incoming.get(id(function))
        if cached is not None:
            return cached
        parent = self.facts.parents.get(id(function), {})
        references = [function]
        identifier = ""
        scopes: list[SyntaxScope] = []
        if function.get("type") == "FunctionDeclaration":
            identifier = name(function.get("id"))
            scopes = self.facts.declaration_scopes(function)
        elif parent.get("type") == "VariableDeclarator" and parent.get("init") is function:
            ident = parent.get("id") or {}
            if ident.get("type") == "Identifier":
                identifier = name(ident)
                owner = self.facts.scopes[id(ident)].owner(identifier)
                scopes = [owner] if owner is not None else []
        for scope in scopes:
            binding = (id(scope), identifier)
            definitions = scope.bindings.get(identifier, [])
            if len(definitions) == 1 and definitions[0] is function and binding not in self.facts.writes:
                self._index_references()
                references.extend(self._references.get(binding, ()))
        links: list[dict[str, object]] = []
        seen: set[tuple[int, str]] = set()
        truncated = False
        for reference in references:
            self.facts.spend()
            parent = self.facts.parents.get(id(reference), {})
            relation, index = "", None
            kind = parent.get("type")
            if kind == "CallExpression":
                if parent.get("callee") is reference:
                    relation = "direct_call"
                else:
                    index = next((i for i, item in enumerate(parent.get("arguments") or []) if item is reference), None)
                    if index is not None:
                        relation = "callback_argument"
            elif kind == "Property" and parent.get("value") is reference:
                relation = "property_reference"
            elif kind == "ReturnStatement" and parent.get("argument") is reference:
                relation = "returned_reference"
            elif kind == "VariableDeclarator" and parent.get("init") is reference and reference is not function:
                relation = "alias_reference"
            if not relation or (id(parent), relation) in seen:
                continue
            seen.add((id(parent), relation))
            if len(links) >= _MAX_LINKS:
                truncated = True
                break
            if relation == "direct_call":
                self._callers.setdefault(id(function), []).append(parent)
            link: dict[str, object] = {"relation": relation, "site": coordinate(parent)}
            if index is not None:
                link["argument_index"] = index
            caller = self.enclosing_function(parent)
            if caller is not None:
                link["enclosing_function"] = coordinate(caller)
            links.append(link)
        result = links, truncated
        self._incoming[id(function)] = result
        return result

    def _caller_projection(
        self, node: Node, function: Node, actuals: list[Node], *, depth: int = 0,
    ) -> StringProjection:
        self.facts.spend()
        if depth > 24:
            return UNKNOWN_STRING
        kind = node.get("type")
        if kind == "Identifier":
            identifier = name(node)
            owner = self.facts.scopes[id(node)].owner(identifier)
            if owner is self.facts.scopes[id(function)]:
                for index, param in enumerate(function.get("params") or []):
                    if param.get("type") == "Identifier" and name(param) == identifier:
                        if ((id(owner), identifier) not in self.facts.writes and index < len(actuals)
                                and not any(arg.get("type") == "SpreadElement" for arg in actuals[:index + 1])):
                            return self.facts.shape_projection(actuals[index])
                        return UNKNOWN_STRING
            initial = self.facts.initializer(node)
            if initial is not None:
                return self._caller_projection(initial, function, actuals, depth=depth + 1)
        if kind == "TemplateLiteral":
            parts = []
            quasis, expressions = node.get("quasis") or [], node.get("expressions") or []
            if len(quasis) != len(expressions) + 1:
                return UNKNOWN_STRING
            for index, quasi in enumerate(quasis):
                self.facts.spend()
                cooked = (quasi.get("value") or {}).get("cooked")
                if not isinstance(cooked, str):
                    return UNKNOWN_STRING
                parts.append(StringProjection(cooked, ()))
                if index < len(expressions):
                    parts.append(self._caller_projection(expressions[index], function, actuals, depth=depth + 1))
        elif kind == "BinaryExpression" and node.get("operator") == "+":
            parts = [self._caller_projection(node.get(key) or {}, function, actuals, depth=depth + 1)
                     for key in ("left", "right")]
        else:
            return self.facts.shape_projection(node)
        return StringProjection.join(parts)

    def argument(self, node: Node) -> dict[str, object]:
        origin, chain = self.origin(node)
        return {"expression": coordinate(node), "origin": coordinate(origin),
                "declarations": [coordinate(item) for item in chain]}

    def options(
        self, node: Node, keys: frozenset[str] = _OPTION_KEYS,
    ) -> tuple[dict[str, Node], bool]:
        origin, _ = self.origin(node)
        if origin.get("type") != "ObjectExpression":
            return {}, True
        writes = self._written_properties(origin)
        values: dict[str, Node] = {}
        uncertain = False
        for prop in origin.get("properties") or []:
            self.facts.spend()
            if prop.get("type") != "Property" or prop.get("kind") not in {None, "init"} or prop.get("method"):
                values.clear()
                uncertain = True
                continue
            projected = self.facts.project(prop.get("key")) if prop.get("computed") else None
            key = projected.value if projected else name(prop.get("key")) if not prop.get("computed") else ""
            if not key:
                values.clear()
                uncertain = True
            elif key in keys:
                value = prop.get("value")
                if isinstance(value, dict):
                    values[key] = value
        if "*" in writes:
            return {}, True
        for key in writes:
            values.pop(key, None)
        uncertain = uncertain or bool(writes)
        return values, uncertain

    def method(self, value: Node | None) -> tuple[str, bool]:
        projected = self.facts.project(value)
        if projected is not None and projected.value.upper() in _METHODS:
            return projected.value.upper(), projected.conditional
        return "UNKNOWN", False

    def trace(
        self, node: Node, family: str, target: Node, conditional: bool, target_projection: StringProjection,
        *, options_node: Node | None = None, body_node: Node | None = None,
    ) -> tuple[dict[str, object], list[str]]:
        function = self.enclosing_function(node)
        incoming, truncated = self.incoming(function)
        origin, _ = self.origin(target)
        target_status = "conditional_projection" if target_projection.conditional else target_projection.shape_kind
        trace: dict[str, object] = {
            "schema_version": 1, "basis": "source_syntax",
            "execution": "unverified", "dispatch": "unverified",
            "site": coordinate(node), "target": {**self.argument(target), "status": target_status,
                "literal_origins": [list(item) for item in target_projection.origins[:32]]},
            "incoming": incoming, "truncated": truncated,
            "conditional": conditional,
        }
        if function is not None:
            trace["enclosing_function"] = coordinate(function)
        steps = [f"Target expression ({origin.get('type', 'Unknown')}) at {_position(origin)}",
                 f"Source call: {family} at {_position(node)}"]
        if function is not None:
            steps.insert(0, f"Enclosing function at {_position(function)}; execution unverified")
            call_targets = []
            for call in self._callers.get(id(function), ()):
                projected = self._caller_projection(target, function, call.get("arguments") or [])
                if projected.shape_kind == "dynamic":
                    continue
                call_targets.append({"site": coordinate(call), "target": redact_url_query_values(projected.value),
                                     "conditional": projected.conditional,
                                     "literal_origins": [list(item) for item in projected.origins[:32]]})
                steps.append(f"Caller target shape at {_position(call)}: {redact_url_query_values(projected.value)}")
            trace["caller_targets"] = call_targets
        args = node.get("arguments") or []
        if family == "xhr":
            owner, _, _ = self.facts.member(node.get("callee"))
            constructor = self.xhr_origin(owner)
            if constructor is not None:
                trace["constructor"] = coordinate(constructor)
                same_function = [(call, method, projected) for call, method, projected in self.operations.get(id(constructor), ())
                                 if self.enclosing_function(call) is function]
                same_function.sort(key=lambda item: (span(item[0]) or (0, 0))[0])
                after = False
                linked: list[dict[str, object]] = []
                for call, method, projected_operation in same_function:
                    self.facts.spend()
                    if call is node:
                        after = True
                        continue
                    if not after:
                        continue
                    if method in {"open", "abort"}:
                        break
                    if len(linked) >= _MAX_LINKS:
                        trace["truncated"] = True
                        break
                    operation: dict[str, object] = {"operation": method, "site": coordinate(call), "conditional": projected_operation}
                    call_args = call.get("arguments") or []
                    if method == "send" and call_args and isinstance(call_args[0], dict):
                        operation["body"] = self.argument(call_args[0])
                    linked.append(operation)
                    steps.append(f"Same-object {method} syntax at {_position(call)}; path unverified")
                trace["operations"] = linked
                trace["ordering"] = "source_order_only"
                trace["conditional"] = conditional or self.xhr_conditional(constructor) or any(item[2] for item in same_function if item[0] is not node)
                steps.insert(1 if function is not None else 0, f"XHR constructor at {_position(constructor)}")
        elif family == "beacon" and len(args) > 1 and isinstance(args[1], dict):
            trace["body"] = self.argument(args[1])
        elif family == "ofetch" and len(args) > 1 and isinstance(args[1], dict):
            options, uncertain = self.options(args[1])
            trace["options"] = {key: self.argument(value) for key, value in options.items()}
            trace["options_incomplete"] = uncertain
        elif options_node is not None or body_node is not None:
            if options_node is not None:
                options, uncertain = self.options(options_node, REQUEST_OPTION_KEYS)
                trace["options"] = {key: self.argument(value) for key, value in options.items()}
                trace["options_incomplete"] = uncertain
            if body_node is not None:
                trace["body"] = self.argument(body_node)
        return trace, steps[:40]


def _position(node: Node) -> str:
    location = (node.get("loc") or {}).get("start") or {}
    return f"{location.get('line', 0)}:{location.get('column', 0)}"


def trace_description(family: str, trace: dict[str, object]) -> str:
    operations = trace.get("operations")
    count = len(operations) if isinstance(operations, list) else 0
    links = trace.get("incoming")
    incoming = len(links) if isinstance(links, list) else 0
    summary = f"Source-linked {family} target and argument origins"
    if count:
        summary += f", {count} same-object request operations"
    if incoming:
        summary += f", {incoming} enclosing-function call/reference sites"
    return summary + ". Source order and declaration links do not prove branch reachability, native dispatch, runtime execution, or network delivery."
