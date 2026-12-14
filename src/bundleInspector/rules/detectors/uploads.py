"""
File-upload surface detector.

Surfaces client-side file-upload logic:
- `new FormData()` / multipart usage (programmatic upload surface),
- `<input type="file">` markup built in JS,
- **client-side-only file-type/size validation** (an allow-list of extensions checked in JS),
  which is trivially bypassable and, if the server does not re-validate, enables unrestricted
  file upload.

Like the sink detector this reports an INDICATOR to review, not a proven vulnerability: the
server-side control cannot be seen from the bundle.
"""

from __future__ import annotations

import re
from bisect import bisect_left, bisect_right
from collections.abc import Iterator, Mapping, Sequence
from typing import Any

from bundleInspector.rules.base import AnalysisContext, BaseRule, RuleResult
from bundleInspector.rules.string_ops import js_array_index
from bundleInspector.storage.models import (
    Category,
    Confidence,
    IntermediateRepresentation,
    Severity,
)

# Extension/MIME-specific names: unambiguously about file uploads -> emitted unconditionally.
_UPLOAD_EXT_KEYS = frozenset(
    {
        "allowedext",
        "allowext",
        "allowedextension",
        "allowedextensions",
        "acceptext",
        "allowedfiletype",
        "allowedfiletypes",
        "allowedmimetype",
        "allowedmimetypes",
        "validextensions",
        "fileext",
    }
)
# DQ-D02: generic names also describe non-upload allow-lists (for example, roles). File-global
# upload surfaces are not provenance for the property; its own value must look like extensions or
# MIME types.
_UPLOAD_GENERIC_KEYS = frozenset({"allowedtype", "allowedtypes"})
_CLIENT_VALIDATION_KEYS = _UPLOAD_EXT_KEYS | _UPLOAD_GENERIC_KEYS

# Common file extensions (bare, without a leading dot) used to tell an upload allow-list from a
# role/enum list when evaluating a generic key.
_COMMON_UPLOAD_EXTS = frozenset(
    {
        "jpg",
        "jpeg",
        "png",
        "gif",
        "webp",
        "svg",
        "bmp",
        "ico",
        "pdf",
        "doc",
        "docx",
        "xls",
        "xlsx",
        "ppt",
        "pptx",
        "csv",
        "txt",
        "rtf",
        "zip",
        "rar",
        "7z",
        "gz",
        "tar",
        "mp4",
        "mov",
        "avi",
        "mkv",
        "webm",
        "mp3",
        "wav",
        "ogg",
        "json",
        "xml",
        "heic",
        "tiff",
    }
)
_RE_UPLOAD_MIME = re.compile(r"^[a-z]+/[a-z0-9.+*-]+$", re.IGNORECASE)
_RE_UPLOAD_DOTEXT = re.compile(r"^\.[a-z0-9]{1,5}$", re.IGNORECASE)

_RE_FILE_INPUT = re.compile(
    r"""<input\b[^>]{0,1000}\btype\s*=\s*['"]?file(?:['"]|\s|/?>)""",
    re.IGNORECASE,
)
_RE_MULTIPART = re.compile(r"multipart/form-data", re.IGNORECASE)
_FILE_VALUE_HINT = re.compile(
    r"(?:^|[_$-])(?:file|files|blob|upload|attachment|avatar|photo|image|document)(?:[_$-]|$)",
    re.IGNORECASE,
)
_FILE_FIELD_HINT = re.compile(
    r"(?:file|upload|attachment|avatar|photo|image|document)",
    re.IGNORECASE,
)
_MAX_WALK_NODES = 2_000_000  # DQ-D02: DoS guard far above any real bundle (~0.1s at 560k nodes)

# DQ-D02: attributes specific to an HTML file input, used to confirm a compiled/JSX
# `{type:"file", ...}` object props form (the dominant shape in minified bundles) is really a file
# input and not, say, a filesystem tree node `{type:"file", path:...}`.
_FILE_INPUT_ATTRS = frozenset(
    {
        "accept",
        "multiple",
        "capture",
        "webkitdirectory",
        "onchange",
        "onchangecapture",
    }
)


def _mask_comments(source: str) -> str:
    """Replace JavaScript comments with spaces while preserving offsets and newlines."""
    chars = list(source)
    state = "code"
    quote = ""
    escaped = False
    index = 0
    while index < len(chars):
        ch = chars[index]
        nxt = chars[index + 1] if index + 1 < len(chars) else ""
        if state == "string":
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == quote:
                state = "code"
            index += 1
            continue
        if state == "line":
            if ch in "\r\n":
                state = "code"
            else:
                chars[index] = " "
            index += 1
            continue
        if state == "block":
            if ch == "*" and nxt == "/":
                chars[index] = chars[index + 1] = " "
                index += 2
                state = "code"
            else:
                if ch not in "\r\n":
                    chars[index] = " "
                index += 1
            continue
        if ch in "'\"`":
            state = "string"
            quote = ch
            index += 1
        elif ch == "/" and nxt == "/":
            chars[index] = chars[index + 1] = " "
            index += 2
            state = "line"
        elif ch == "/" and nxt == "*":
            chars[index] = chars[index + 1] = " "
            index += 2
            state = "block"
        else:
            index += 1
    return "".join(chars)


class _LexicalScopeIndex:
    """Minimal lexical binding index for FormData and receiver provenance."""

    _FUNCTION_TYPES = frozenset(
        {"FunctionDeclaration", "FunctionExpression", "ArrowFunctionExpression"}
    )
    _MAX_CALL_ALIAS_DEPTH = 32
    _MAX_CALL_CONTEXTS = 8192
    _MAX_CALL_CONTEXTS_PER_FUNCTION = 128

    def __init__(self, raw_ast: dict):
        self.nodes: list[dict] = []
        self.node_scopes: dict[int, int] = {}
        self.node_parents: dict[int, dict] = {}
        self.scope_parents: dict[int, int | None] = {}
        self.scope_kinds: dict[int, str] = {}
        self.declarations: dict[int, set[str]] = {}
        self.declaration_bindings: dict[int, tuple[int, str]] = {}
        self._function_outer_scopes: dict[int, int | None] = {}
        self._next_scope = 0
        self.truncated = False
        self.direct_call_edges: list[tuple[dict, dict, int]] = []
        self.call_alias_cap_hit = False
        self.call_context_cap_hit = False
        self._visit(raw_ast, None, None)
        self._register_declarations()

    def _new_scope(self, parent: int | None, kind: str) -> int:
        scope = self._next_scope
        self._next_scope += 1
        self.scope_parents[scope] = parent
        self.scope_kinds[scope] = kind
        self.declarations[scope] = set()
        return scope

    def _visit(
        self,
        node: dict,
        current_scope: int | None,
        parent_node: dict | None,
    ) -> None:
        if len(self.nodes) >= _MAX_WALK_NODES:
            self.truncated = True
            return
        node_type = node.get("type")
        outer_scope = current_scope
        if node_type == "Program":
            current_scope = self._new_scope(None, "program")
        elif node_type in self._FUNCTION_TYPES:
            current_scope = self._new_scope(current_scope, "function")
            self._function_outer_scopes[id(node)] = outer_scope
        elif node_type in {"BlockStatement", "CatchClause"}:
            current_scope = self._new_scope(current_scope, "block")
        if current_scope is None:
            return

        self.nodes.append(node)
        self.node_scopes[id(node)] = current_scope
        if parent_node is not None:
            self.node_parents[id(node)] = parent_node
        for key, value in node.items():
            if key in {"loc", "range", "raw"}:
                continue
            if isinstance(value, dict):
                self._visit(value, current_scope, node)
            elif isinstance(value, list):
                for item in value:
                    if isinstance(item, dict):
                        self._visit(item, current_scope, node)

    @staticmethod
    def _pattern_identifiers(pattern: object) -> Iterator[dict]:
        if not isinstance(pattern, dict):
            return
        node_type = pattern.get("type")
        if node_type == "Identifier":
            yield pattern
        elif node_type == "AssignmentPattern":
            yield from _LexicalScopeIndex._pattern_identifiers(pattern.get("left"))
        elif node_type == "RestElement":
            yield from _LexicalScopeIndex._pattern_identifiers(pattern.get("argument"))
        elif node_type == "ArrayPattern":
            for element in pattern.get("elements") or []:
                yield from _LexicalScopeIndex._pattern_identifiers(element)
        elif node_type == "ObjectPattern":
            for prop in pattern.get("properties") or []:
                if not isinstance(prop, dict):
                    continue
                target = prop.get("argument") if prop.get("type") == "RestElement" else prop.get("value")
                yield from _LexicalScopeIndex._pattern_identifiers(target)

    def _nearest_function_scope(self, scope: int) -> int:
        current: int | None = scope
        while current is not None:
            if self.scope_kinds[current] in {"function", "program"}:
                return current
            current = self.scope_parents[current]
        return scope

    def _declare(self, identifier: dict, scope: int) -> None:
        name = identifier.get("name")
        if not isinstance(name, str) or not name:
            return
        self.declarations[scope].add(name)
        self.declaration_bindings[id(identifier)] = (scope, name)

    def _register_declarations(self) -> None:
        for node in self.nodes:
            node_type = node.get("type")
            scope = self.node_scopes[id(node)]
            if node_type == "VariableDeclarator":
                parent = self.node_parents.get(id(node), {})
                target_scope = (
                    self._nearest_function_scope(scope)
                    if parent.get("type") == "VariableDeclaration"
                    and parent.get("kind") == "var"
                    else scope
                )
                for identifier in self._pattern_identifiers(node.get("id")):
                    self._declare(identifier, target_scope)
            elif node_type in self._FUNCTION_TYPES:
                for parameter in node.get("params") or []:
                    for identifier in self._pattern_identifiers(parameter):
                        self._declare(identifier, scope)
                function_identifier = node.get("id")
                if isinstance(function_identifier, dict):
                    function_target_scope = (
                        self._function_outer_scopes.get(id(node))
                        if node_type == "FunctionDeclaration"
                        else scope
                    )
                    if function_target_scope is not None:
                        self._declare(function_identifier, function_target_scope)
            elif node_type == "ClassDeclaration":
                class_identifier = node.get("id")
                if isinstance(class_identifier, dict):
                    self._declare(class_identifier, scope)
            elif node_type == "CatchClause":
                for identifier in self._pattern_identifiers(node.get("param")):
                    self._declare(identifier, scope)
            elif node_type in {
                "ImportDefaultSpecifier",
                "ImportNamespaceSpecifier",
                "ImportSpecifier",
            }:
                local = node.get("local")
                if isinstance(local, dict):
                    self._declare(local, scope)

    def resolve(self, name: str, node: dict) -> tuple[int, str] | None:
        scope: int | None = self.node_scopes.get(id(node))
        while scope is not None:
            if name in self.declarations[scope]:
                return scope, name
            scope = self.scope_parents[scope]
        return None

    def declared_binding(self, identifier: dict) -> tuple[int, str] | None:
        return self.declaration_bindings.get(id(identifier))

    def execution_scope(self, node: dict) -> int:
        scope = self.node_scopes.get(id(node))
        return self._nearest_function_scope(scope) if scope is not None else 0

    def execution_ancestors(self, node: dict) -> list[int]:
        scope = self.node_scopes.get(id(node))
        ancestors: list[int] = []
        while scope is not None:
            execution_scope = self._nearest_function_scope(scope)
            if execution_scope not in ancestors:
                ancestors.append(execution_scope)
            scope = self.scope_parents.get(execution_scope)
        ancestors.reverse()
        return ancestors

    @staticmethod
    def _position(node: dict) -> tuple[int, int]:
        start = (node.get("loc") or {}).get("start", {})
        line = start.get("line", 0)
        column = start.get("column", 0)
        return (
            line if isinstance(line, int) else 0,
            column if isinstance(column, int) else 0,
        )

    def direct_call_contexts(self) -> dict[int, list[dict[int, tuple[int, int]]]]:
        """Bounded caller cutoffs for directly resolvable synchronous local calls."""
        function_definitions: dict[tuple[int, str], list[dict]] = {}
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
                self.execution_scope(node),
                [],
            ).append((self._position(node), value, node))

        for node in self.nodes:
            node_type = node.get("type")
            if node_type == "FunctionDeclaration":
                identifier = node.get("id") or {}
                binding = (
                    self.declared_binding(identifier)
                    if isinstance(identifier, dict)
                    else None
                )
                if binding is not None:
                    function_definitions.setdefault(binding, []).append(node)
            elif node_type == "VariableDeclarator":
                identifier = node.get("id") or {}
                initializer = node.get("init")
                binding = (
                    self.declared_binding(identifier)
                    if isinstance(identifier, dict)
                    else None
                )
                if binding is None:
                    continue
                if isinstance(initializer, dict) and initializer.get(
                    "type"
                ) in {"FunctionExpression", "ArrowFunctionExpression"}:
                    add_callable_event(binding, node, initializer)
                elif (
                    isinstance(initializer, dict)
                    and initializer.get("type") == "Identifier"
                ):
                    alias_name = initializer.get("name")
                    alias_binding = (
                        self.resolve(alias_name, initializer)
                        if isinstance(alias_name, str) and alias_name
                        else None
                    )
                    add_callable_event(
                        binding,
                        node,
                        ("alias", alias_binding),
                    )
                else:
                    add_callable_event(binding, node, None)
            elif (
                node_type == "AssignmentExpression"
                and node.get("operator") == "="
            ):
                target = node.get("left") or {}
                value = node.get("right") or {}
                if target.get("type") != "Identifier":
                    continue
                name = target.get("name")
                binding = (
                    self.resolve(name, target)
                    if isinstance(name, str) and name
                    else None
                )
                if binding is None:
                    continue
                if isinstance(value, dict) and value.get("type") in {
                    "FunctionExpression",
                    "ArrowFunctionExpression",
                }:
                    add_callable_event(binding, node, value)
                elif isinstance(value, dict) and value.get("type") == "Identifier":
                    alias_name = value.get("name")
                    alias_binding = (
                        self.resolve(alias_name, value)
                        if isinstance(alias_name, str) and alias_name
                        else None
                    )
                    add_callable_event(
                        binding,
                        node,
                        ("alias", alias_binding),
                    )
                else:
                    add_callable_event(binding, node, None)

        for scoped_events in callable_events.values():
            for scope_events in scoped_events.values():
                scope_events.sort(key=lambda event: event[0])

        def resolve_callable_binding(
            binding: tuple[int, str],
            use_node: dict,
            *,
            depth: int,
            seen: frozenset[tuple[int, str]],
        ) -> dict | None:
            if depth > self._MAX_CALL_ALIAS_DEPTH:
                self.call_alias_cap_hit = True
                return None
            if binding in seen:
                return None
            next_seen = seen | {binding}
            current_scope = self.execution_scope(use_node)
            use_position = self._position(use_node)
            scoped_events = callable_events.get(binding, {})
            candidates = scoped_events.get(current_scope, ())
            index = bisect_right(
                candidates,
                use_position,
                key=lambda event: event[0],
            )
            selected = candidates[index - 1] if index else None
            if selected is None:
                ancestors = set(self.execution_ancestors(use_node)) - {
                    current_scope
                }
                outer_events = [
                    event
                    for scope_id, events in scoped_events.items()
                    if scope_id in ancestors
                    for event in events
                ]
                # A mutable outer callable needs a caller cutoff. One exact event is immutable
                # enough to close without inventing an execution order for an uncalled closure.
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

        def resolve_callable(
            candidate: object,
            use_node: dict,
        ) -> tuple[dict | None, int]:
            if not isinstance(candidate, dict):
                return None, 0
            candidate_type = candidate.get("type")
            if candidate_type in {"FunctionExpression", "ArrowFunctionExpression"}:
                return candidate, 0
            if candidate_type == "MemberExpression":
                if FileUploadDetector._member_name(candidate) != "call":
                    return None, 0
                definition, _ = resolve_callable(candidate.get("object"), use_node)
                return definition, 1
            if candidate_type != "Identifier":
                return None, 0
            name = candidate.get("name")
            binding = (
                self.resolve(name, candidate)
                if isinstance(name, str) and name
                else None
            )
            if binding is None:
                return None, 0
            return (
                resolve_callable_binding(
                    binding,
                    use_node,
                    depth=0,
                    seen=frozenset(),
                ),
                0,
            )

        calls_by_scope: dict[int, list[tuple[dict, dict]]] = {}
        self.direct_call_edges = []
        for node in self.nodes:
            if node.get("type") != "CallExpression":
                continue
            callee = node.get("callee") or {}
            definition, argument_offset = resolve_callable(callee, node)
            if definition is not None:
                self.direct_call_edges.append(
                    (node, definition, argument_offset)
                )
                calls_by_scope.setdefault(self.execution_scope(node), []).append(
                    (node, definition)
                )
        for calls in calls_by_scope.values():
            calls.sort(key=lambda item: self._position(item[0]))

        contexts: dict[int, list[dict[int, tuple[int, int]]]] = {0: [{}]}
        queue: list[tuple[int, dict[int, tuple[int, int]]]] = [(0, {})]
        queue_index = 0
        context_count = 1
        while (
            queue_index < len(queue)
            and context_count < self._MAX_CALL_CONTEXTS
        ):
            caller_scope, caller_context = queue[queue_index]
            queue_index += 1
            for call, definition in calls_by_scope.get(caller_scope, ()):
                call_position = self._position(call)
                callee_scope = self.node_scopes.get(id(definition))
                if callee_scope is None:
                    continue
                if callee_scope == caller_scope or callee_scope in caller_context:
                    continue
                callee_context = dict(caller_context)
                callee_context[caller_scope] = call_position
                existing = contexts.setdefault(callee_scope, [])
                if callee_context in existing:
                    continue
                if len(existing) >= self._MAX_CALL_CONTEXTS_PER_FUNCTION:
                    self.call_context_cap_hit = True
                    continue
                existing.append(callee_context)
                queue.append((callee_scope, callee_context))
                context_count += 1
                if context_count >= self._MAX_CALL_CONTEXTS:
                    self.call_context_cap_hit = True
                    break
        return contexts


class FileUploadDetector(BaseRule):
    """Detect file-upload surfaces and bypassable client-side upload validation."""

    id = "upload-detector"
    name = "File Upload Surface Detector"
    description = "Detects file-upload surfaces and client-side-only upload validation"
    category = Category.UPLOAD
    severity = Severity.LOW

    def match(
        self,
        ir: IntermediateRepresentation,
        context: AnalysisContext,
    ) -> Iterator[RuleResult]:
        seen: set[tuple[str, int, int]] = set()
        source = context.source_content or ""
        scan_source = _mask_comments(source)
        line_starts = [0]
        line_starts.extend(index + 1 for index, char in enumerate(source) if char == "\n")
        literal_spans: dict[tuple[str, int], list[tuple[int, int]]] = {}

        # String-literal surfaces: <input type="file">, multipart content-type.
        for lit in ir.string_literals:
            value = lit.value or ""
            if _RE_FILE_INPUT.search(value):
                key = ("file_input", lit.line, lit.column)
                if key not in seen:
                    seen.add(key)
                    literal_spans.setdefault(("file_input", lit.line), []).append(
                        (lit.column, lit.end_column or lit.column + len(value) + 2),
                    )
                    yield self._result(
                        'input type="file"',
                        "file_input",
                        Severity.INFO,
                        Confidence.MEDIUM,
                        lit.line,
                        lit.column,
                        "File-upload input built in JS (upload surface)",
                    )
            if _RE_MULTIPART.search(value):
                key = ("multipart", lit.line, lit.column)
                if key not in seen:
                    seen.add(key)
                    literal_spans.setdefault(("multipart", lit.line), []).append(
                        (lit.column, lit.end_column or lit.column + len(value) + 2),
                    )
                    yield self._result(
                        "multipart/form-data",
                        "file_upload",
                        Severity.INFO,
                        Confidence.MEDIUM,
                        lit.line,
                        lit.column,
                        "multipart/form-data upload surface",
                    )

        # DQ-D02: also scan the raw source so a React JSX / HTML-in-JS `type="file"` -- which esprima
        # cannot parse as JSX, so it never survives as a single string literal -- is still surfaced.
        # Deduped against the literal pass by (kind, line).
        for kind, pat, desc in (
            ("file_input", _RE_FILE_INPUT, "File-upload input built in JS (upload surface)"),
            ("multipart", _RE_MULTIPART, "multipart/form-data upload surface"),
        ):
            for m in pat.finditer(scan_source):
                line_index = bisect_right(line_starts, m.start()) - 1
                line = line_index + 1
                column = m.start() - line_starts[line_index]
                if any(start <= column < end for start, end in literal_spans.get((kind, line), [])):
                    continue
                key = (kind, line, column)
                if key not in seen:
                    seen.add(key)
                    val = 'input type="file"' if kind == "file_input" else "multipart/form-data"
                    vt = "file_input" if kind == "file_input" else "file_upload"
                    yield self._result(
                        val, vt, Severity.INFO, Confidence.MEDIUM, line, column, desc
                    )

        # AST walk: new FormData(), and client-side extension/type allow-lists.
        yield from self._walk(ir.raw_ast or {}, seen, context)

    @classmethod
    def _formdata_upload_sites(
        cls,
        raw_ast: dict,
        context: AnalysisContext,
    ) -> set[tuple[int, int]]:
        """Return native FormData sites backed by a file/blob append or file-bearing form."""
        if not isinstance(raw_ast, dict):
            return set()
        scopes = _LexicalScopeIndex(raw_ast)
        execution_contexts = scopes.direct_call_contexts()
        binding_events: dict[
            tuple[int, str],
            dict[int, list[tuple[tuple[int, int], object | None]]],
        ] = {}
        constructor_binding_events: dict[
            tuple[int, str],
            dict[int, list[tuple[tuple[int, int], object | None]]],
        ] = {}
        global_constructor_events: dict[
            int,
            list[tuple[tuple[int, int], object | None, dict]],
        ] = {}
        member_events: dict[
            tuple[tuple[int, str], tuple[str, ...]],
            dict[int, list[tuple[tuple[int, int], object | None]]],
        ] = {}
        append_calls: list[dict] = []
        form_evidence_events: dict[
            tuple[int, str],
            dict[int, list[tuple[tuple[int, int], bool]]],
        ] = {}
        parameter_sources: dict[
            tuple[int, str],
            tuple[dict, int],
        ] = {}
        constructors: list[dict] = []
        no_event = object()
        killed = object()
        missing_value = object()
        unknown_value = object()
        binding_alias_cap_hit = False
        parameter_hop_cap_hit = False
        expression_depth_cap_hit = False
        max_binding_alias_depth = 32
        max_expression_depth = 32
        truthy_declaration_bindings: set[tuple[int, str]] = set()
        for declaration_node in scopes.nodes:
            if declaration_node.get("type") not in {
                "ClassDeclaration",
                "FunctionDeclaration",
            }:
                continue
            declaration_identifier = declaration_node.get("id")
            if isinstance(declaration_identifier, dict):
                declaration_binding = scopes.declared_binding(
                    declaration_identifier,
                )
                if declaration_binding is not None:
                    truthy_declaration_bindings.add(declaration_binding)

        exact_binding_initializers: dict[tuple[int, str], dict] = {}
        mutable_bindings: set[tuple[int, str]] = set()
        initializer_candidates: dict[tuple[int, str], list[dict]] = {}
        for candidate in scopes.nodes:
            candidate_type = candidate.get("type")
            if candidate_type == "VariableDeclarator":
                identifier = candidate.get("id") or {}
                initializer = candidate.get("init")
                if (
                    identifier.get("type") == "Identifier"
                    and isinstance(initializer, dict)
                ):
                    binding = scopes.declared_binding(identifier)
                    if binding is not None:
                        initializer_candidates.setdefault(binding, []).append(
                            initializer
                        )
                continue
            target = (
                candidate.get("left")
                if candidate_type == "AssignmentExpression"
                else candidate.get("argument")
                if candidate_type == "UpdateExpression"
                else None
            )
            if not isinstance(target, dict) or target.get("type") != "Identifier":
                continue
            name = str(target.get("name") or "")
            binding = scopes.resolve(name, target)
            if binding is not None:
                mutable_bindings.add(binding)
        for binding, initializers in initializer_candidates.items():
            if len(initializers) == 1 and binding not in mutable_bindings:
                exact_binding_initializers[binding] = initializers[0]

        def add_binding_event(
            binding: tuple[int, str],
            node: dict,
            value: object | None,
        ) -> None:
            binding_events.setdefault(binding, {}).setdefault(
                scopes.execution_scope(node),
                [],
            ).append((cls._location(node), value))

        def add_constructor_binding_event(
            binding: tuple[int, str],
            node: dict,
            value: object | None,
        ) -> None:
            constructor_binding_events.setdefault(binding, {}).setdefault(
                scopes.execution_scope(node),
                [],
            ).append((cls._location(node), value))

        def add_global_constructor_event(
            node: dict,
            value: object | None,
            *,
            position: tuple[int, int] | None = None,
        ) -> None:
            global_constructor_events.setdefault(
                scopes.execution_scope(node),
                [],
            ).append((position or cls._location(node), value, node))

        def add_member_event(
            binding: tuple[int, str],
            path: tuple[str, ...],
            node: dict,
            value: object | None,
        ) -> None:
            member_events.setdefault((binding, path), {}).setdefault(
                scopes.execution_scope(node),
                [],
            ).append((cls._location(node), value))

        def add_form_event(binding: tuple[int, str], node: dict) -> None:
            form_evidence_events.setdefault(binding, {}).setdefault(
                scopes.execution_scope(node),
                [],
            ).append((cls._location(node), True))

        def static_property_name(member: object) -> str | None:
            if not isinstance(member, dict) or member.get("type") != "MemberExpression":
                return None
            prop = member.get("property") or {}
            value = (
                prop.get("value")
                if member.get("computed")
                else prop.get("name")
            )
            if not isinstance(value, (str, int)) or isinstance(value, bool):
                return None
            return str(value)

        def member_binding_path(
            member: object,
        ) -> tuple[tuple[int, str], tuple[str, ...]] | None:
            path: list[str] = []
            current = member
            while (
                isinstance(current, dict)
                and current.get("type") == "MemberExpression"
            ):
                name = static_property_name(current)
                if name is None:
                    return None
                path.append(name)
                current = current.get("object")
            if not isinstance(current, dict) or current.get("type") != "Identifier":
                return None
            root_name = str(current.get("name") or "")
            binding = scopes.resolve(root_name, current)
            if binding is None:
                return None
            return binding, tuple(reversed(path))

        def pattern_binding_paths(
            pattern: object,
            *,
            declared: bool,
            prefix: tuple[str, ...] = (),
        ) -> Iterator[tuple[tuple[int, str], tuple[str, ...]]]:
            if not isinstance(pattern, dict):
                return
            node_type = pattern.get("type")
            if node_type == "Identifier":
                name = str(pattern.get("name") or "")
                binding = (
                    scopes.declared_binding(pattern)
                    if declared
                    else scopes.resolve(name, pattern) or ((-1, name) if name else None)
                )
                if binding is not None:
                    yield binding, prefix
                return
            if node_type == "AssignmentPattern":
                yield from pattern_binding_paths(
                    pattern.get("left"),
                    declared=declared,
                    prefix=prefix,
                )
                return
            if node_type == "ArrayPattern":
                for index, element in enumerate(pattern.get("elements") or []):
                    yield from pattern_binding_paths(
                        element,
                        declared=declared,
                        prefix=(*prefix, str(index)),
                    )
                return
            if node_type != "ObjectPattern":
                return
            for prop in pattern.get("properties") or []:
                if (
                    not isinstance(prop, dict)
                    or prop.get("type") != "Property"
                    or prop.get("computed")
                ):
                    continue
                key = prop.get("key") or {}
                value = key.get("name") or key.get("value")
                if not isinstance(value, (str, int)) or isinstance(value, bool):
                    continue
                yield from pattern_binding_paths(
                    prop.get("value"),
                    declared=declared,
                    prefix=(*prefix, str(value)),
                )

        def direct_formdata_reference(node: object) -> bool:
            if not isinstance(node, dict):
                return False
            if node.get("type") == "Identifier":
                return (
                    node.get("name") == "FormData"
                    and scopes.resolve("FormData", node) is None
                )
            if (
                node.get("type") != "MemberExpression"
                or static_property_name(node) != "FormData"
            ):
                return False
            owner = node.get("object") or {}
            owner_name = (
                owner.get("name")
                if isinstance(owner, dict)
                and owner.get("type") == "Identifier"
                else ""
            )
            return (
                owner_name in {"window", "globalThis", "self"}
                and scopes.resolve(owner_name, owner) is None
            )

        def global_formdata_target(node: object) -> bool:
            return direct_formdata_reference(node)

        def binding_event_value(expression: object, origin: dict) -> object | None:
            if not isinstance(expression, dict):
                return ("expression_state", False, True)
            if expression.get("type") == "Identifier":
                name = str(expression.get("name") or "")
                alias_binding = scopes.resolve(name, expression)
                if name == "undefined" and alias_binding is None:
                    return ("expression", expression, origin)
                return (
                    ("alias", alias_binding, expression)
                    if alias_binding is not None
                    else None
                )
            return ("expression", expression, origin)

        def constructor_event_value(
            expression: object,
            origin: dict,
        ) -> object | None:
            if direct_formdata_reference(expression):
                return ("global_at", expression)
            if isinstance(expression, dict) and expression.get("type") == "Identifier":
                name = str(expression.get("name") or "")
                alias_binding = scopes.resolve(name, expression)
                return (
                    ("alias", alias_binding, origin)
                    if alias_binding is not None
                    else None
                )
            return None

        def expression_nonnative_state(
            expression: object,
        ) -> tuple[str, bool | None, bool | None]:
            if expression is missing_value:
                return "nonnative", False, True
            truth: bool | None = None
            nullish: bool | None = None
            if isinstance(expression, dict):
                expression_type = expression.get("type")
                if expression_type == "Literal":
                    literal = expression.get("value")
                    truth = bool(literal)
                    nullish = literal is None
                elif (
                    expression_type == "Identifier"
                    and expression.get("name") == "undefined"
                    and scopes.resolve("undefined", expression) is None
                ) or (
                    expression_type == "UnaryExpression"
                    and expression.get("operator") == "void"
                ):
                    truth = False
                    nullish = True
                elif expression_type in {
                    "ArrayExpression",
                    "ArrowFunctionExpression",
                    "ClassExpression",
                    "FunctionExpression",
                    "NewExpression",
                    "ObjectExpression",
                }:
                    truth = True
                    nullish = False
            return "nonnative", truth, nullish

        def global_assignment_value(
            expression: object,
            origin: dict,
        ) -> object | None:
            if direct_formdata_reference(expression):
                return ("global_before", origin)
            constructor_value = constructor_event_value(expression, origin)
            if constructor_value is not None:
                return constructor_value
            return expression_nonnative_state(expression)

        def literal_pattern_child(
            expression: object,
            key: str,
            *,
            depth: int = 0,
            seen: frozenset[tuple[int, str]] = frozenset(),
        ) -> object:
            nonlocal expression_depth_cap_hit
            if depth > max_expression_depth:
                expression_depth_cap_hit = True
                return unknown_value
            if expression is missing_value:
                return missing_value
            if not isinstance(expression, dict):
                return unknown_value
            if expression.get("type") == "Identifier":
                name = str(expression.get("name") or "")
                binding = scopes.resolve(name, expression)
                if binding is None or binding in seen:
                    return unknown_value
                initializer = exact_binding_initializers.get(binding)
                if initializer is None:
                    return unknown_value
                return literal_pattern_child(
                    initializer,
                    key,
                    depth=depth + 1,
                    seen=seen | {binding},
                )
            if expression.get("type") == "ArrayExpression":
                index = js_array_index(key)
                if index is None:
                    return missing_value
                elements = expression.get("elements") or []
                return (
                    elements[index]
                    if 0 <= index < len(elements)
                    and isinstance(elements[index], dict)
                    else missing_value
                )
            if expression.get("type") != "ObjectExpression":
                return unknown_value
            for prop in reversed(expression.get("properties") or []):
                if (
                    not isinstance(prop, dict)
                    or prop.get("type") != "Property"
                ):
                    continue
                property_node = prop.get("key") or {}
                property_name = (
                    property_node.get("value")
                    if prop.get("computed")
                    else property_node.get("name")
                    or property_node.get("value")
                )
                if str(property_name) == key:
                    value = prop.get("value")
                    return value if isinstance(value, dict) else missing_value
            return missing_value

        def explicitly_undefined(expression: object) -> bool:
            return bool(
                expression is missing_value
                or (
                    isinstance(expression, dict)
                    and (
                        (
                            expression.get("type") == "Identifier"
                            and expression.get("name") == "undefined"
                            and scopes.resolve("undefined", expression) is None
                        )
                        or (
                            expression.get("type") == "UnaryExpression"
                            and expression.get("operator") == "void"
                        )
                    )
                )
            )

        def global_pattern_writes(
            pattern: object,
            source: object,
        ) -> Iterator[tuple[dict, object]]:
            if not isinstance(pattern, dict):
                return
            pattern_type = pattern.get("type")
            if pattern_type == "AssignmentPattern":
                assigned_source = (
                    pattern.get("right")
                    if explicitly_undefined(source)
                    else source
                )
                yield from global_pattern_writes(
                    pattern.get("left"),
                    assigned_source,
                )
                return
            if global_formdata_target(pattern):
                yield pattern, source
                return
            if pattern_type == "RestElement":
                yield from global_pattern_writes(
                    pattern.get("argument"),
                    {"type": "ObjectExpression", "properties": []},
                )
                return
            if pattern_type == "ArrayPattern":
                for index, element in enumerate(pattern.get("elements") or []):
                    yield from global_pattern_writes(
                        element,
                        literal_pattern_child(source, str(index)),
                    )
                return
            if pattern_type != "ObjectPattern":
                return
            for prop in pattern.get("properties") or []:
                if (
                    isinstance(prop, dict)
                    and prop.get("type") == "RestElement"
                ):
                    yield from global_pattern_writes(
                        prop,
                        {"type": "ObjectExpression", "properties": []},
                    )
                    continue
                if (
                    not isinstance(prop, dict)
                    or prop.get("type") != "Property"
                ):
                    continue
                key = prop.get("key") or {}
                property_name = (
                    key.get("value")
                    if prop.get("computed")
                    else key.get("name") or key.get("value")
                )
                if not isinstance(property_name, (str, int)) or isinstance(
                    property_name,
                    bool,
                ):
                    continue
                yield from global_pattern_writes(
                    prop.get("value"),
                    literal_pattern_child(source, str(property_name)),
                )

        def constructor_path_value(
            expression: object,
            path: tuple[str, ...],
            origin: dict,
        ) -> object | None:
            current = expression
            for path_part in path:
                current = literal_pattern_child(current, path_part)
            return constructor_event_value(current, origin)

        def syntactically_reachable(candidate: dict) -> bool:
            current = candidate
            while True:
                parent = scopes.node_parents.get(id(current))
                if not isinstance(parent, dict):
                    return True
                parent_type = parent.get("type")
                if parent_type in {"BlockStatement", "Program"}:
                    body = parent.get("body") or []
                    statement_index = next(
                        (
                            index
                            for index, statement in enumerate(body)
                            if statement is current
                        ),
                        -1,
                    )
                    if statement_index >= 0 and any(
                        isinstance(statement, dict)
                        and statement.get("type")
                        in {"ReturnStatement", "ThrowStatement"}
                        for statement in body[:statement_index]
                    ):
                        return False
                if parent_type == "IfStatement":
                    test = parent.get("test") or {}
                    literal = (
                        test.get("value")
                        if test.get("type") == "Literal"
                        else None
                    )
                    if isinstance(literal, bool):
                        if current is parent.get("consequent") and not literal:
                            return False
                        if current is parent.get("alternate") and literal:
                            return False
                current = parent

        for node in scopes.nodes:
            node_type = node.get("type")
            if node_type in _LexicalScopeIndex._FUNCTION_TYPES:
                for index, parameter in enumerate(node.get("params") or []):
                    while (
                        isinstance(parameter, dict)
                        and parameter.get("type") == "AssignmentPattern"
                    ):
                        parameter = parameter.get("left")
                    if (
                        isinstance(parameter, dict)
                        and parameter.get("type") == "Identifier"
                    ):
                        binding = scopes.declared_binding(parameter)
                        if binding is not None:
                            parameter_sources[binding] = (node, index)
            if node_type == "NewExpression":
                constructors.append(node)
            elif node_type == "VariableDeclarator":
                identifier = node.get("id") or {}
                initializer = node.get("init")
                for binding, path in pattern_binding_paths(
                    identifier,
                    declared=True,
                ):
                    event_value = (
                        binding_event_value(initializer, node)
                        if not path
                        else ("path_expression", initializer, path, node)
                    )
                    add_binding_event(binding, node, event_value)
                    add_constructor_binding_event(
                        binding,
                        node,
                        (
                            constructor_event_value(initializer, node)
                            if not path
                            else constructor_path_value(
                                initializer,
                                path,
                                node,
                            )
                        ),
                    )
            elif node_type == "AssignmentExpression":
                if not syntactically_reachable(node):
                    continue
                target = node.get("left") or {}
                value = node.get("right") or {}
                operator = node.get("operator")
                if global_formdata_target(target):
                    global_value = global_assignment_value(value, node)
                    add_global_constructor_event(
                        node,
                        (
                            global_value
                            if operator == "="
                            else (
                                "logical",
                                operator,
                                global_value,
                                node,
                            )
                            if operator in {"&&=", "||=", "??="}
                            else ("nonnative", None, None)
                        ),
                    )
                if operator != "=":
                    continue
                if (
                    isinstance(target, dict)
                    and target.get("type") in {"ObjectPattern", "ArrayPattern"}
                ):
                    for _global_target, assigned_source in global_pattern_writes(
                        target,
                        value,
                    ):
                        add_global_constructor_event(
                            node,
                            global_assignment_value(assigned_source, node),
                        )
                if (
                    isinstance(target, dict)
                    and target.get("type")
                    in {"Identifier", "ObjectPattern", "ArrayPattern"}
                ):
                    for binding, path in pattern_binding_paths(
                        target,
                        declared=False,
                    ):
                        event_value = (
                            binding_event_value(value, node)
                            if not path
                            else ("path_expression", value, path, node)
                        )
                        add_binding_event(binding, node, event_value)
                        add_constructor_binding_event(
                            binding,
                            node,
                            (
                                constructor_event_value(value, node)
                                if not path
                                else constructor_path_value(
                                    value,
                                    path,
                                    node,
                                )
                            ),
                        )
                elif isinstance(target, dict) and target.get("type") == "MemberExpression":
                    member_target = member_binding_path(target)
                    if member_target is not None:
                        member_binding, member_path = member_target
                        add_member_event(
                            member_binding,
                            member_path,
                            node,
                            binding_event_value(value, node),
                        )
                if cls._member_name(target) == "innerHTML":
                    receiver = target.get("object") if isinstance(target, dict) else None
                    literal = value.get("value") if isinstance(value, dict) else None
                    if (
                        isinstance(receiver, dict)
                        and receiver.get("type") == "Identifier"
                        and isinstance(literal, str)
                        and _RE_FILE_INPUT.search(literal)
                    ):
                        name = str(receiver.get("name") or "")
                        binding = scopes.resolve(name, node) or (-1, name)
                        add_form_event(binding, node)
            elif node_type == "UpdateExpression":
                if not syntactically_reachable(node):
                    continue
                target = node.get("argument") or {}
                if global_formdata_target(target):
                    add_global_constructor_event(node, None)
            elif node_type == "CallExpression":
                append_calls.append(node)
                if cls._member_name(node.get("callee")) in {
                    "querySelector",
                    "querySelectorAll",
                }:
                    callee = node.get("callee") or {}
                    receiver = callee.get("object") if isinstance(callee, dict) else None
                    arguments = node.get("arguments") or []
                    selector = (
                        arguments[0].get("value")
                        if arguments and isinstance(arguments[0], dict)
                        else None
                    )
                    if (
                        isinstance(receiver, dict)
                        and receiver.get("type") == "Identifier"
                        and isinstance(selector, str)
                        and "input" in selector.lower()
                        and "file" in selector.lower()
                    ):
                        name = str(receiver.get("name") or "")
                        binding = scopes.resolve(name, node) or (-1, name)
                        add_form_event(binding, node)

        def end_position(node: object) -> tuple[int, int]:
            end = (
                (node.get("loc") or {}).get("end", {})
                if isinstance(node, dict)
                else {}
            )
            line = end.get("line", 0)
            column = end.get("column", 0)
            return (
                line if isinstance(line, int) else 0,
                column if isinstance(column, int) else 0,
            )

        program_final_position = max(
            (
                max(cls._location(candidate), end_position(candidate))
                for candidate in scopes.nodes
            ),
            default=(0, 0),
        )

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
                current = scopes.node_parents.get(id(current))
            return False

        def unconditionally_reaches_boundary(
            origin: dict,
            boundary: dict,
        ) -> bool:
            current: dict | None = origin
            while isinstance(current, dict):
                if current is boundary:
                    return True
                parent = scopes.node_parents.get(id(current))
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

        def literal_boolean(node: object) -> bool | None:
            if not isinstance(node, dict) or node.get("type") != "Literal":
                return None
            value = node.get("value")
            return value if isinstance(value, bool) else None

        def always_abrupt(node: object) -> bool:
            if not isinstance(node, dict):
                return False
            node_type = node.get("type")
            if node_type in {"ReturnStatement", "ThrowStatement"}:
                return True
            if node_type in {"BlockStatement", "SwitchCase"}:
                statements = (
                    node.get("body") or []
                    if node_type == "BlockStatement"
                    else node.get("consequent") or []
                )
                return any(
                    always_abrupt(statement)
                    for statement in statements
                    if isinstance(statement, dict)
                )
            if node_type == "IfStatement":
                truth = literal_boolean(node.get("test"))
                if truth is not None:
                    return always_abrupt(
                        node.get("consequent" if truth else "alternate")
                    )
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

        def branch_event_state(
            branch: object,
            incoming: object,
            scope_id: int,
        ) -> tuple[object, bool]:
            if not isinstance(branch, dict):
                return incoming, False
            branch_events = [
                event
                for event in global_constructor_events.get(scope_id, ())
                if descends_from(event[2], branch)
            ]
            if not branch_events:
                return incoming, False
            _position, value, origin = max(
                branch_events,
                key=lambda event: event[0],
            )
            return (
                value
                if unconditionally_reaches_boundary(origin, branch)
                else None,
                True,
            )

        def ancestor_depth(node: dict) -> int:
            depth = 0
            current = scopes.node_parents.get(id(node))
            while isinstance(current, dict):
                depth += 1
                current = scopes.node_parents.get(id(current))
            return depth

        control_nodes = sorted(
            (
                candidate
                for candidate in scopes.nodes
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

        def joined_global_value(
            values: list[object],
            candidate: dict,
        ) -> object:
            if not values:
                return None
            joined = values[0]
            for value in values[1:]:
                joined = "branch_join", joined, value, candidate
            return "branch_join", joined, joined, candidate

        def refresh_branch_joins() -> None:
            for candidate in control_nodes:
                scope_id = scopes.execution_scope(candidate)
                scope_events = global_constructor_events.get(scope_id)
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
                incoming: object = ("global_before", candidate)
                candidate_type = candidate.get("type")
                values: list[object] = []
                touched = any(
                    descends_from(event[2], candidate)
                    for event in global_constructor_events.get(scope_id, ())
                )
                if candidate_type in {"IfStatement", "ConditionalExpression"}:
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
                        branch_value, _branch_touched = branch_event_state(
                            branch,
                            incoming,
                            scope_id,
                        )
                        if (
                            candidate_type == "ConditionalExpression"
                            or not always_abrupt(branch)
                        ):
                            values.append(branch_value)
                elif candidate_type == "LogicalExpression":
                    left_value, _left_touched = branch_event_state(
                        candidate.get("left"),
                        incoming,
                        scope_id,
                    )
                    right_value, _right_touched = branch_event_state(
                        candidate.get("right"),
                        left_value,
                        scope_id,
                    )
                    _kind, left_truth, left_nullish = expression_nonnative_state(
                        candidate.get("left")
                    )
                    operator = candidate.get("operator")
                    if (
                        operator == "&&"
                        and left_truth is False
                        or operator == "||"
                        and left_truth is True
                        or operator == "??"
                        and left_nullish is False
                    ):
                        values.append(left_value)
                    elif (
                        operator == "&&"
                        and left_truth is True
                        or operator == "||"
                        and left_truth is False
                        or operator == "??"
                        and left_nullish is True
                    ):
                        values.append(right_value)
                    else:
                        values.extend((left_value, right_value))
                elif candidate_type == "SwitchStatement":
                    discriminant_value, _discriminant_touched = branch_event_state(
                        candidate.get("discriminant"),
                        incoming,
                        scope_id,
                    )
                    cases = [
                        case
                        for case in candidate.get("cases") or []
                        if isinstance(case, dict)
                    ]
                    for case in cases:
                        case_value, _case_touched = branch_event_state(
                            case,
                            discriminant_value,
                            scope_id,
                        )
                        if not always_abrupt(case):
                            values.append(case_value)
                    if not any(case.get("test") is None for case in cases):
                        values.append(discriminant_value)
                elif candidate_type == "TryStatement":
                    finalizer = candidate.get("finalizer")
                    final_value, final_touched = branch_event_state(
                        finalizer,
                        incoming,
                        scope_id,
                    )
                    if final_touched:
                        if not always_abrupt(finalizer):
                            values.append(final_value)
                    else:
                        try_block = candidate.get("block")
                        try_value, _try_touched = branch_event_state(
                            try_block,
                            incoming,
                            scope_id,
                        )
                        if not always_abrupt(try_block):
                            values.append(try_value)
                        handler = candidate.get("handler") or {}
                        if handler:
                            handler_body = handler.get("body")
                            catch_value, _catch_touched = branch_event_state(
                                handler_body,
                                incoming,
                                scope_id,
                            )
                            if not always_abrupt(handler_body):
                                values.append(catch_value)
                else:
                    body_value, _body_touched = branch_event_state(
                        candidate.get("body"),
                        incoming,
                        scope_id,
                    )
                    values.append(body_value)
                    if candidate_type != "DoWhileStatement":
                        values.append(incoming)
                if not touched or not values:
                    continue
                add_global_constructor_event(
                    candidate,
                    joined_global_value(values, candidate),
                    position=end_position(candidate),
                )

        refresh_branch_joins()

        calls_by_scope: dict[int, list[tuple[dict, dict]]] = {}
        for call, definition, _argument_offset in scopes.direct_call_edges:
            if not syntactically_reachable(call):
                continue
            calls_by_scope.setdefault(
                scopes.execution_scope(call),
                [],
            ).append((call, definition))
        for calls in calls_by_scope.values():
            calls.sort(key=lambda item: cls._location(item[0]))

        callers_by_function: dict[int, set[int]] = {}
        for caller_scope, calls in calls_by_scope.items():
            for _call, definition in calls:
                callers_by_function.setdefault(
                    scopes.execution_scope(definition),
                    set(),
                ).add(caller_scope)
        effect_touched_scopes = {
            scope_id
            for scope_id, scope_events in global_constructor_events.items()
            if scope_events
        }
        touched_queue = list(effect_touched_scopes)
        queue_index = 0
        while queue_index < len(touched_queue):
            touched_scope = touched_queue[queue_index]
            queue_index += 1
            for caller_scope in callers_by_function.get(touched_scope, ()):
                if caller_scope in effect_touched_scopes:
                    continue
                effect_touched_scopes.add(caller_scope)
                touched_queue.append(caller_scope)

        effect_cache: dict[tuple[int, int], tuple[bool, object | None]] = {}
        effect_in_progress: set[int] = set()
        effect_cap_hit = False

        def direct_function_effect(
            definition: dict,
            *,
            depth: int,
        ) -> tuple[bool, object | None]:
            nonlocal effect_cap_hit
            function_scope = scopes.execution_scope(definition)
            if function_scope not in effect_touched_scopes:
                return False, None
            if depth > max_expression_depth:
                effect_cap_hit = True
                return True, None
            cache_key = function_scope, depth
            cached = effect_cache.get(cache_key)
            if cached is not None:
                return cached
            if function_scope in effect_in_progress:
                return True, None
            effect_in_progress.add(function_scope)
            try:
                operations = list(
                    global_constructor_events.get(function_scope, ())
                )
                for call, called_definition in calls_by_scope.get(
                    function_scope,
                    (),
                ):
                    touched, nested_value = direct_function_effect(
                        called_definition,
                        depth=depth + 1,
                    )
                    if touched:
                        operations.append(
                            (cls._location(call), nested_value, call)
                        )
                if not operations:
                    result: tuple[bool, object | None] = (False, None)
                else:
                    _position, value, origin = max(
                        operations,
                        key=lambda event: event[0],
                    )
                    result = (
                        True,
                        value
                        if unconditionally_reaches_boundary(
                            origin,
                            definition,
                        )
                        else None,
                    )
                effect_cache[cache_key] = result
                return result
            finally:
                effect_in_progress.remove(function_scope)

        projected_effects: list[tuple[dict, object | None]] = []
        for calls in calls_by_scope.values():
            for call, definition in calls:
                touched, effect_value = direct_function_effect(
                    definition,
                    depth=0,
                )
                if touched:
                    projected_effects.append((call, effect_value))
        for call, effect_value in projected_effects:
            add_global_constructor_event(call, effect_value)

        refresh_branch_joins()

        for scoped_events in binding_events.values():
            for scope_events in scoped_events.values():
                scope_events.sort(key=lambda event: event[0])
        for event_index in (constructor_binding_events, member_events):
            for scoped_events in event_index.values():
                for scope_events in scoped_events.values():
                    scope_events.sort(key=lambda event: event[0])
        for global_scope_events in global_constructor_events.values():
            global_scope_events.sort(key=lambda event: event[0])
        for form_scoped_events in form_evidence_events.values():
            for form_events in form_scoped_events.values():
                form_events.sort(key=lambda event: event[0])

        def execution_cutoffs(
            node: dict,
        ) -> list[list[tuple[int, tuple[int, int]]]]:
            current_scope = scopes.execution_scope(node)
            use_position = cls._location(node)
            known_contexts = execution_contexts.get(current_scope, ())
            if known_contexts:
                return [
                    [
                        *(
                            (execution_scope, cutoff)
                            for execution_scope, cutoff in context.items()
                            if execution_scope != current_scope
                        ),
                        (current_scope, use_position),
                    ]
                    for context in known_contexts
                ]
            # File-upload findings are surface indicators, not confirmed reachability. Preserve
            # potential uncalled closure surfaces while excluding sibling function events.
            return [
                [
                    (
                        execution_scope,
                        program_final_position
                        if execution_scope == 0 and current_scope != 0
                        else use_position,
                    )
                    for execution_scope in scopes.execution_ancestors(node)
                ]
            ]

        def active_event_records(
            binding: Any,
            node: dict,
            events_by_binding: Mapping[
                Any,
                Mapping[
                    int,
                    Sequence[tuple[tuple[int, int], Any]],
                ],
            ],
        ) -> list[tuple[int, int, tuple[int, int], Any]]:
            scoped_events = events_by_binding.get(binding, {})
            records: list[tuple[int, int, tuple[int, int], Any]] = []
            for context_index, cutoffs in enumerate(execution_cutoffs(node)):
                latest: tuple[int, tuple[int, int], object] | None = None
                for rank, (execution_scope, cutoff) in enumerate(cutoffs):
                    candidates = scoped_events.get(execution_scope, ())
                    index = bisect_right(
                        candidates,
                        cutoff,
                        key=lambda event: event[0],
                    )
                    if index:
                        position, value = candidates[index - 1]
                        current = (rank, position, value)
                        if latest is None or current[:2] > latest[:2]:
                            latest = current
                if latest is None:
                    continue
                records.append(
                    (context_index, latest[0], latest[1], latest[2])
                )
            return records

        def active_event_values(
            binding: Any,
            node: dict,
            events_by_binding: Mapping[
                Any,
                Mapping[
                    int,
                    Sequence[tuple[tuple[int, int], Any]],
                ],
            ],
        ) -> tuple[list[Any], bool]:
            records = active_event_records(
                binding,
                node,
                events_by_binding,
            )
            values: list[Any] = []
            for _context_index, _rank, _position, value in records:
                if value is not None and value not in values:
                    values.append(value)
            return values, bool(records)

        direct_call_definitions = {
            id(call): definition
            for call, definition, _ in scopes.direct_call_edges
        }

        native_global_state = ("native", True, False)
        unknown_global_state = ("nonnative", None, None)

        def resolve_nonnative_binding_state(
            binding: tuple[int, str],
            node: dict,
            *,
            depth: int,
            seen: frozenset[tuple[int, str]],
        ) -> tuple[str, bool | None, bool | None]:
            if depth > max_expression_depth or binding in seen:
                return unknown_global_state
            values, saw_event = active_event_values(
                binding,
                node,
                binding_events,
            )
            states: list[tuple[str, bool | None, bool | None]] = []
            next_seen = seen | {binding}
            for value in values:
                if not isinstance(value, tuple):
                    states.append(unknown_global_state)
                    continue
                if (
                    len(value) == 3
                    and value[0] == "alias"
                    and isinstance(value[1], tuple)
                    and isinstance(value[2], dict)
                ):
                    states.append(
                        resolve_nonnative_binding_state(
                            value[1],
                            value[2],
                            depth=depth + 1,
                            seen=next_seen,
                        )
                    )
                    continue
                if (
                    len(value) == 3
                    and value[0] == "expression_state"
                    and isinstance(value[1], bool)
                    and isinstance(value[2], bool)
                ):
                    states.append(("nonnative", value[1], value[2]))
                    continue
                if len(value) == 3 and value[0] == "expression":
                    states.append(expression_nonnative_state(value[1]))
                    continue
                if (
                    len(value) == 4
                    and value[0] == "path_expression"
                    and isinstance(value[2], tuple)
                ):
                    expression = value[1]
                    for path_part in value[2]:
                        expression = literal_pattern_child(
                            expression,
                            str(path_part),
                        )
                    states.append(expression_nonnative_state(expression))
                    continue
                states.append(unknown_global_state)
            if states and all(state == states[0] for state in states):
                return states[0]
            if saw_event:
                return unknown_global_state
            if binding in truthy_declaration_bindings:
                return "nonnative", True, False
            return unknown_global_state

        def resolve_global_event_state(
            value: object,
            origin: dict,
            *,
            depth: int,
            seen_bindings: frozenset[tuple[int, str]],
            seen_global_events: frozenset[int],
        ) -> tuple[str, bool | None, bool | None]:
            if depth > max_expression_depth or not isinstance(value, tuple):
                return unknown_global_state
            if (
                len(value) == 3
                and value[0] == "alias"
                and isinstance(value[1], tuple)
                and isinstance(value[2], dict)
            ):
                if resolve_constructor_binding(
                    value[1],
                    value[2],
                    depth=depth + 1,
                    seen=seen_bindings,
                    seen_global_events=seen_global_events,
                ):
                    return native_global_state
                return resolve_nonnative_binding_state(
                    value[1],
                    value[2],
                    depth=depth + 1,
                    seen=seen_bindings,
                )
            if (
                len(value) == 2
                and value[0] == "global_at"
                and isinstance(value[1], dict)
            ):
                return resolve_global_formdata_state(
                    value[1],
                    depth=depth + 1,
                    seen_bindings=seen_bindings,
                    seen_global_events=seen_global_events,
                )
            if (
                len(value) == 2
                and value[0] == "global_before"
                and isinstance(value[1], dict)
            ):
                return resolve_global_formdata_state(
                    value[1],
                    depth=depth + 1,
                    seen_bindings=seen_bindings,
                    seen_global_events=seen_global_events,
                    strictly_before=value[1],
                )
            if (
                len(value) == 4
                and value[0] == "branch_join"
                and isinstance(value[3], dict)
            ):
                left = resolve_global_event_state(
                    value[1],
                    value[3],
                    depth=depth + 1,
                    seen_bindings=seen_bindings,
                    seen_global_events=seen_global_events,
                )
                right = resolve_global_event_state(
                    value[2],
                    value[3],
                    depth=depth + 1,
                    seen_bindings=seen_bindings,
                    seen_global_events=seen_global_events,
                )
                return left if left == right else unknown_global_state
            if len(value) == 3 and value[0] == "nonnative":
                truth = value[1] if isinstance(value[1], bool) else None
                nullish = value[2] if isinstance(value[2], bool) else None
                return "nonnative", truth, nullish
            if (
                len(value) == 4
                and value[0] == "logical"
                and value[1] in {"&&=", "||=", "??="}
                and isinstance(value[3], dict)
            ):
                previous = resolve_global_formdata_state(
                    value[3],
                    depth=depth + 1,
                    seen_bindings=seen_bindings,
                    seen_global_events=seen_global_events,
                    strictly_before=value[3],
                )
                rhs = resolve_global_event_state(
                    value[2],
                    value[3],
                    depth=depth + 1,
                    seen_bindings=seen_bindings,
                    seen_global_events=seen_global_events,
                )
                operator = value[1]
                if operator == "||=":
                    if previous[1] is True:
                        return previous
                    if previous[1] is False:
                        return rhs
                elif operator == "??=":
                    if previous[2] is False:
                        return previous
                    if previous[2] is True:
                        return rhs
                else:
                    if previous[1] is False:
                        return previous
                    if previous[1] is True:
                        return rhs
                return unknown_global_state
            return unknown_global_state

        def resolve_global_formdata_state(
            node: dict,
            *,
            depth: int,
            seen_bindings: frozenset[tuple[int, str]],
            seen_global_events: frozenset[int],
            strictly_before: dict | None = None,
        ) -> tuple[str, bool | None, bool | None]:
            nonlocal expression_depth_cap_hit
            if depth > max_expression_depth:
                expression_depth_cap_hit = True
                return unknown_global_state

            strict_scope = (
                scopes.execution_scope(strictly_before)
                if strictly_before is not None
                else None
            )
            strict_position = (
                cls._location(strictly_before)
                if strictly_before is not None
                else None
            )
            states: list[tuple[str, bool | None, bool | None]] = []
            for cutoffs in execution_cutoffs(node):
                latest: tuple[int, tuple[int, int], object | None, dict] | None = None
                for rank, (execution_scope, cutoff) in enumerate(cutoffs):
                    candidates = global_constructor_events.get(execution_scope, ())
                    if (
                        strict_scope == execution_scope
                        and strict_position is not None
                    ):
                        index = bisect_left(
                            candidates,
                            strict_position,
                            key=lambda event: event[0],
                        )
                    else:
                        index = bisect_right(
                            candidates,
                            cutoff,
                            key=lambda event: event[0],
                        )
                    if index:
                        position, value, origin = candidates[index - 1]
                        current = (rank, position, value, origin)
                        if latest is None or current[:2] > latest[:2]:
                            latest = current
                if latest is None:
                    states.append(native_global_state)
                    continue

                _rank, _position, value, origin = latest
                origin_id = id(origin)
                if origin_id in seen_global_events:
                    states.append(unknown_global_state)
                    continue
                next_global_events = seen_global_events | {origin_id}
                states.append(
                    resolve_global_event_state(
                        value,
                        origin,
                        depth=depth + 1,
                        seen_bindings=seen_bindings,
                        seen_global_events=next_global_events,
                    )
                )
            if states and all(state == native_global_state for state in states):
                return native_global_state
            if states and all(state == states[0] for state in states):
                return states[0]
            return unknown_global_state

        def resolve_global_formdata(
            node: dict,
            *,
            depth: int,
            seen_bindings: frozenset[tuple[int, str]],
            seen_global_events: frozenset[int],
            strictly_before: dict | None = None,
        ) -> bool:
            return (
                resolve_global_formdata_state(
                    node,
                    depth=depth,
                    seen_bindings=seen_bindings,
                    seen_global_events=seen_global_events,
                    strictly_before=strictly_before,
                )[0]
                == "native"
            )

        def resolve_constructor_binding(
            binding: tuple[int, str],
            node: dict,
            *,
            depth: int,
            seen: frozenset[tuple[int, str]],
            seen_global_events: frozenset[int],
        ) -> bool:
            nonlocal expression_depth_cap_hit
            if depth > max_expression_depth:
                expression_depth_cap_hit = True
                return False
            if binding in seen:
                return False
            values, saw_event = active_event_values(
                binding,
                node,
                constructor_binding_events,
            )
            for value in values:
                if (
                    isinstance(value, tuple)
                    and len(value) == 2
                    and value[0] == "global_at"
                    and isinstance(value[1], dict)
                    and resolve_global_formdata(
                        value[1],
                        depth=depth + 1,
                        seen_bindings=seen | {binding},
                        seen_global_events=seen_global_events,
                    )
                ):
                    return True
                if (
                    isinstance(value, tuple)
                    and len(value) == 3
                    and value[0] == "alias"
                    and isinstance(value[1], tuple)
                    and isinstance(value[2], dict)
                    and resolve_constructor_binding(
                        value[1],
                        value[2],
                        depth=depth + 1,
                        seen=seen | {binding},
                        seen_global_events=seen_global_events,
                    )
                ):
                    return True
            return False if saw_event else False

        def is_formdata_allocation(
            node: object,
            *,
            expression_depth: int,
            seen_constructors: frozenset[tuple[int, str]] = frozenset(),
        ) -> bool:
            if not isinstance(node, dict) or node.get("type") != "NewExpression":
                return False
            callee = node.get("callee") or {}
            if direct_formdata_reference(callee):
                return resolve_global_formdata(
                    callee,
                    depth=expression_depth,
                    seen_bindings=seen_constructors,
                    seen_global_events=frozenset(),
                )
            if not isinstance(callee, dict) or callee.get("type") != "Identifier":
                return False
            name = str(callee.get("name") or "")
            binding = scopes.resolve(name, callee)
            return bool(
                binding is not None
                and resolve_constructor_binding(
                    binding,
                    node,
                    depth=expression_depth,
                    seen=seen_constructors,
                    seen_global_events=frozenset(),
                )
            )

        def literal_child(expression: dict, key: str) -> object:
            if expression.get("type") == "ArrayExpression":
                index = js_array_index(key)
                if index is None:
                    return killed
                elements = expression.get("elements") or []
                return elements[index] if 0 <= index < len(elements) else killed
            if expression.get("type") != "ObjectExpression":
                return killed
            for prop in reversed(expression.get("properties") or []):
                if (
                    not isinstance(prop, dict)
                    or prop.get("type") != "Property"
                    or prop.get("computed")
                ):
                    continue
                property_node = prop.get("key") or {}
                property_name = property_node.get("name") or property_node.get(
                    "value"
                )
                if str(property_name) == key:
                    return prop.get("value")
            return killed

        def exact_return_expression(definition: dict) -> dict | None:
            body = definition.get("body")
            if (
                definition.get("type") == "ArrowFunctionExpression"
                and isinstance(body, dict)
                and body.get("type") != "BlockStatement"
            ):
                return body
            statements = (
                body.get("body") or []
                if isinstance(body, dict) and body.get("type") == "BlockStatement"
                else []
            )
            if (
                len(statements) != 1
                or not isinstance(statements[0], dict)
                or statements[0].get("type") != "ReturnStatement"
            ):
                return None
            returned = statements[0].get("argument")
            return returned if isinstance(returned, dict) else None

        def resolve_formdata_path(
            binding: tuple[int, str],
            path: tuple[str, ...],
            node: dict,
            *,
            remaining_parameter_hops: int,
            binding_depth: int,
            expression_depth: int,
            seen_bindings: frozenset[tuple[int, str]],
            seen_functions: frozenset[int],
        ) -> tuple[int, int] | object:
            member_records = [
                (*record, consumed)
                for consumed in range(1, len(path) + 1)
                for record in active_event_records(
                    (binding, path[:consumed]),
                    node,
                    member_events,
                )
            ]
            root_records = active_event_records(
                binding,
                node,
                binding_events,
            )
            member_by_context: dict[
                int,
                tuple[int, int, tuple[int, int], Any, int],
            ] = {}
            for record in member_records:
                existing = member_by_context.get(record[0])
                if existing is None or record[1:3] > existing[1:3] or (
                    record[1:3] == existing[1:3]
                    and record[4] > existing[4]
                ):
                    member_by_context[record[0]] = record
            root_by_context = {
                record[0]: record
                for record in root_records
            }
            saw_event = bool(member_records or root_records)
            for context_index in sorted(
                set(member_by_context) | set(root_by_context)
            ):
                member_record = member_by_context.get(context_index)
                root_record = root_by_context.get(context_index)
                member_is_latest = bool(
                    member_record is not None
                    and (
                        root_record is None
                        or member_record[1:3] > root_record[1:3]
                    )
                )
                selected = member_record if member_is_latest else root_record
                if selected is None:
                    continue
                selected_path = (
                    path[member_record[4] :]
                    if member_is_latest and member_record is not None
                    else path
                )
                resolved = resolve_event_value(
                    selected[3],
                    selected_path,
                    node,
                    remaining_parameter_hops=remaining_parameter_hops,
                    binding_depth=binding_depth,
                    expression_depth=expression_depth + 1,
                    seen_bindings=seen_bindings,
                    seen_functions=seen_functions,
                )
                if resolved is not killed and resolved is not no_event:
                    return resolved
            return killed if saw_event else no_event

        def resolve_formdata_expression(
            expression: object,
            path: tuple[str, ...],
            node: dict,
            *,
            remaining_parameter_hops: int,
            binding_depth: int,
            expression_depth: int,
            seen_bindings: frozenset[tuple[int, str]],
            seen_functions: frozenset[int],
        ) -> tuple[int, int] | object:
            nonlocal expression_depth_cap_hit
            if expression_depth > max_expression_depth:
                expression_depth_cap_hit = True
                return killed
            if not isinstance(expression, dict):
                return killed
            if path:
                if expression.get("type") in {
                    "ObjectExpression",
                    "ArrayExpression",
                }:
                    child = literal_child(expression, path[0])
                    return resolve_formdata_expression(
                        child,
                        path[1:],
                        node,
                        remaining_parameter_hops=remaining_parameter_hops,
                        binding_depth=binding_depth,
                        expression_depth=expression_depth + 1,
                        seen_bindings=seen_bindings,
                        seen_functions=seen_functions,
                    )
                if expression.get("type") == "Identifier":
                    name = str(expression.get("name") or "")
                    binding = scopes.resolve(name, expression)
                    return (
                        resolve_formdata_path(
                            binding,
                            path,
                            expression,
                            remaining_parameter_hops=remaining_parameter_hops,
                            binding_depth=binding_depth,
                            expression_depth=expression_depth + 1,
                            seen_bindings=seen_bindings,
                            seen_functions=seen_functions,
                        )
                        if binding is not None
                        else killed
                    )
                if expression.get("type") == "MemberExpression":
                    member = member_binding_path(expression)
                    if member is not None:
                        binding, member_path = member
                        return resolve_formdata_path(
                            binding,
                            (*member_path, *path),
                            expression,
                            remaining_parameter_hops=remaining_parameter_hops,
                            binding_depth=binding_depth,
                            expression_depth=expression_depth + 1,
                            seen_bindings=seen_bindings,
                            seen_functions=seen_functions,
                        )
                return killed

            if is_formdata_allocation(
                expression,
                expression_depth=expression_depth,
            ):
                return cls._location(expression)
            if expression.get("type") == "Identifier":
                name = str(expression.get("name") or "")
                binding = scopes.resolve(name, expression)
                return (
                    resolve_formdata_binding(
                        binding,
                        expression,
                        remaining_parameter_hops=remaining_parameter_hops,
                        depth=binding_depth,
                        seen=seen_bindings,
                        expression_depth=expression_depth + 1,
                        seen_functions=seen_functions,
                    )
                    if binding is not None
                    else killed
                )
            if expression.get("type") == "MemberExpression":
                member = member_binding_path(expression)
                if member is None:
                    return killed
                binding, member_path = member
                return resolve_formdata_path(
                    binding,
                    member_path,
                    expression,
                    remaining_parameter_hops=remaining_parameter_hops,
                    binding_depth=binding_depth,
                    expression_depth=expression_depth + 1,
                    seen_bindings=seen_bindings,
                    seen_functions=seen_functions,
                )
            if expression.get("type") != "CallExpression":
                return killed
            definition = direct_call_definitions.get(id(expression))
            if definition is None or id(definition) in seen_functions:
                return killed
            returned = exact_return_expression(definition)
            if returned is None:
                return killed
            return resolve_formdata_expression(
                returned,
                (),
                returned,
                remaining_parameter_hops=remaining_parameter_hops,
                binding_depth=binding_depth,
                expression_depth=expression_depth + 1,
                seen_bindings=seen_bindings,
                seen_functions=seen_functions | {id(definition)},
            )

        def resolve_event_value(
            value: object,
            path: tuple[str, ...],
            node: dict,
            *,
            remaining_parameter_hops: int,
            binding_depth: int,
            expression_depth: int,
            seen_bindings: frozenset[tuple[int, str]],
            seen_functions: frozenset[int],
        ) -> tuple[int, int] | object:
            if not isinstance(value, tuple):
                return killed
            if (
                len(value) == 3
                and value[0] == "alias"
                and isinstance(value[1], tuple)
                and isinstance(value[2], dict)
            ):
                if path:
                    return resolve_formdata_path(
                        value[1],
                        path,
                        value[2],
                        remaining_parameter_hops=remaining_parameter_hops,
                        binding_depth=binding_depth + 1,
                        expression_depth=expression_depth,
                        seen_bindings=seen_bindings,
                        seen_functions=seen_functions,
                    )
                return resolve_formdata_binding(
                    value[1],
                    value[2],
                    remaining_parameter_hops=remaining_parameter_hops,
                    depth=binding_depth + 1,
                    seen=seen_bindings,
                    expression_depth=expression_depth,
                    seen_functions=seen_functions,
                )
            if (
                len(value) == 3
                and value[0] == "expression"
                and isinstance(value[1], dict)
                and isinstance(value[2], dict)
            ):
                return resolve_formdata_expression(
                    value[1],
                    path,
                    value[2],
                    remaining_parameter_hops=remaining_parameter_hops,
                    binding_depth=binding_depth,
                    expression_depth=expression_depth,
                    seen_bindings=seen_bindings,
                    seen_functions=seen_functions,
                )
            if (
                len(value) == 4
                and value[0] == "path_expression"
                and isinstance(value[1], dict)
                and isinstance(value[2], tuple)
                and isinstance(value[3], dict)
            ):
                return resolve_formdata_expression(
                    value[1],
                    (*value[2], *path),
                    value[3],
                    remaining_parameter_hops=remaining_parameter_hops,
                    binding_depth=binding_depth,
                    expression_depth=expression_depth,
                    seen_bindings=seen_bindings,
                    seen_functions=seen_functions,
                )
            return killed

        def resolve_formdata_binding(
            binding: tuple[int, str],
            node: dict,
            *,
            remaining_parameter_hops: int,
            depth: int,
            seen: frozenset[tuple[int, str]],
            expression_depth: int = 0,
            seen_functions: frozenset[int] = frozenset(),
        ) -> tuple[int, int] | object:
            nonlocal binding_alias_cap_hit, parameter_hop_cap_hit
            if depth > max_binding_alias_depth:
                binding_alias_cap_hit = True
                return killed
            if binding in seen:
                return killed
            next_seen = seen | {binding}
            active_values, saw_event = active_event_values(
                binding,
                node,
                binding_events,
            )
            for value in active_values:
                resolved = resolve_event_value(
                    value,
                    (),
                    node,
                    remaining_parameter_hops=remaining_parameter_hops,
                    binding_depth=depth,
                    expression_depth=expression_depth,
                    seen_bindings=next_seen,
                    seen_functions=seen_functions,
                )
                if resolved is not killed and resolved is not no_event:
                    return resolved
            if saw_event:
                return killed
            parameter_source = parameter_sources.get(binding)
            if parameter_source is None:
                return no_event
            if remaining_parameter_hops <= 0:
                parameter_hop_cap_hit = True
                return killed
            definition, parameter_index = parameter_source
            for call, called_definition, argument_offset in scopes.direct_call_edges:
                if called_definition is not definition:
                    continue
                arguments = call.get("arguments") or []
                argument_index = parameter_index + argument_offset
                if argument_index >= len(arguments):
                    continue
                argument = arguments[argument_index]
                if (
                    not isinstance(argument, dict)
                    or argument.get("type") == "SpreadElement"
                ):
                    continue
                resolved = resolve_formdata_expression(
                    argument,
                    (),
                    call,
                    remaining_parameter_hops=remaining_parameter_hops - 1,
                    binding_depth=depth + 1,
                    expression_depth=expression_depth + 1,
                    seen_bindings=next_seen,
                    seen_functions=seen_functions,
                )
                if resolved is not killed and resolved is not no_event:
                    return resolved
            return no_event

        proven: set[tuple[int, int]] = set()
        for constructor in constructors:
            if not is_formdata_allocation(
                constructor,
                expression_depth=0,
            ):
                continue
            site = cls._location(constructor)
            arguments = constructor.get("arguments") or []
            if arguments and isinstance(arguments[0], dict):
                form = arguments[0]
                if cls._inline_file_form_evidence(form):
                    proven.add(site)
                elif form.get("type") == "Identifier":
                    name = str(form.get("name") or "")
                    binding = scopes.resolve(name, constructor) or (-1, name)
                    active_values, _ = active_event_values(
                        binding,
                        constructor,
                        form_evidence_events,
                    )
                    if any(active_values):
                        proven.add(site)

        for call in append_calls:
            callee = call.get("callee") or {}
            if not isinstance(callee, dict) or callee.get("type") != "MemberExpression":
                continue
            if cls._member_name(callee) not in {"append", "set"}:
                continue
            arguments = call.get("arguments") or []
            if not cls._append_has_file_evidence(arguments):
                continue
            receiver = callee.get("object") or {}
            if not isinstance(receiver, dict):
                continue
            active_site = resolve_formdata_expression(
                receiver,
                (),
                call,
                remaining_parameter_hops=1,
                binding_depth=0,
                expression_depth=0,
                seen_bindings=frozenset(),
                seen_functions=frozenset(),
            )
            if isinstance(active_site, tuple):
                proven.add(active_site)

        incomplete_events: list[dict[str, Any]] = []
        if scopes.call_alias_cap_hit:
            incomplete_events.append(
                {
                    "component": cls.id,
                    "reason": "direct_call_alias_budget_exhausted",
                    "partial_results": True,
                    "alias_depth_limit": scopes._MAX_CALL_ALIAS_DEPTH,
                }
            )
        if scopes.call_context_cap_hit:
            incomplete_events.append(
                {
                    "component": cls.id,
                    "reason": "direct_call_context_budget_exhausted",
                    "partial_results": True,
                    "context_limit": scopes._MAX_CALL_CONTEXTS,
                    "per_function_context_limit": (
                        scopes._MAX_CALL_CONTEXTS_PER_FUNCTION
                    ),
                }
            )
        if binding_alias_cap_hit:
            incomplete_events.append(
                {
                    "component": cls.id,
                    "reason": "formdata_binding_alias_budget_exhausted",
                    "partial_results": True,
                    "alias_depth_limit": max_binding_alias_depth,
                    "parameter_hop_limit": 1,
                }
            )
        if parameter_hop_cap_hit:
            incomplete_events.append(
                {
                    "component": cls.id,
                    "reason": "formdata_parameter_hop_limit",
                    "partial_results": True,
                    "parameter_hop_limit": 1,
                }
            )
        if expression_depth_cap_hit:
            incomplete_events.append(
                {
                    "component": cls.id,
                    "reason": "formdata_expression_budget_exhausted",
                    "partial_results": True,
                    "expression_depth_limit": max_expression_depth,
                }
            )
        if effect_cap_hit:
            incomplete_events.append(
                {
                    "component": cls.id,
                    "reason": "formdata_constructor_effect_budget_exhausted",
                    "partial_results": True,
                    "effect_depth_limit": max_expression_depth,
                }
            )
        if incomplete_events:
            incomplete_log = context.metadata.setdefault(
                "analysis_incomplete",
                [],
            )
            if isinstance(incomplete_log, list):
                for event in incomplete_events:
                    if event not in incomplete_log:
                        incomplete_log.append(event)
        return proven

    @staticmethod
    def _member_name(node: object) -> str:
        if not isinstance(node, dict) or node.get("type") != "MemberExpression":
            return ""
        prop = node.get("property") or {}
        name = prop.get("value") if node.get("computed") else prop.get("name")
        return str(name or "")

    @classmethod
    def _inline_file_form_evidence(cls, node: dict) -> bool:
        if node.get("type") != "CallExpression":
            return False
        if cls._member_name(node.get("callee")) not in {"querySelector", "querySelectorAll"}:
            return False
        arguments = node.get("arguments") or []
        selector = (
            arguments[0].get("value")
            if arguments and isinstance(arguments[0], dict)
            else None
        )
        return (
            isinstance(selector, str)
            and "form" in selector.lower()
            and "input" in selector.lower()
            and "file" in selector.lower()
        )

    @staticmethod
    def _location(node: dict) -> tuple[int, int]:
        start = (node.get("loc") or {}).get("start", {})
        return int(start.get("line", 0)), int(start.get("column", 0))

    @classmethod
    def _append_has_file_evidence(cls, arguments: object) -> bool:
        if not isinstance(arguments, list) or len(arguments) < 2:
            return False
        field = arguments[0] if isinstance(arguments[0], dict) else {}
        value = arguments[1] if isinstance(arguments[1], dict) else {}

        if cls._node_is_file_value(value):
            return True
        field_value = field.get("value") if isinstance(field, dict) else None
        return (
            isinstance(field_value, str)
            and bool(_FILE_FIELD_HINT.search(field_value))
            and value.get("type") not in {"Literal", "TemplateLiteral"}
        )

    @classmethod
    def _node_is_file_value(cls, node: dict) -> bool:
        node_type = node.get("type")
        if node_type == "Identifier":
            return cls._name_has_file_token(str(node.get("name") or ""))
        if node_type == "MemberExpression":
            prop = node.get("property") or {}
            name = prop.get("name") if isinstance(prop, dict) else None
            if node.get("computed") and isinstance(prop, dict):
                name = prop.get("value")
            receiver = node.get("object") or {}
            return cls._name_has_file_token(str(name or "")) or (
                isinstance(receiver, dict) and cls._node_is_file_value(receiver)
            )
        if node_type == "NewExpression":
            callee = node.get("callee") or {}
            return isinstance(callee, dict) and callee.get("name") in {"Blob", "File"}
        if node_type in {"CallExpression", "ConditionalExpression", "LogicalExpression"}:
            return any(
                cls._node_is_file_value(value)
                for value in node.values()
                if isinstance(value, dict)
            )
        return False

    @staticmethod
    def _name_has_file_token(name: str) -> bool:
        separated = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "_", name)
        return bool(_FILE_VALUE_HINT.search(separated))

    @staticmethod
    def _values_look_upload(value_node: object) -> bool:
        """True if a value (a string, or an array of strings) looks like file extensions or MIME
        types -- used to tell an upload allow-list from a role/enum list for a generic key."""
        strs: list[str] = []
        if isinstance(value_node, dict):
            if value_node.get("type") == "ArrayExpression":
                for el in value_node.get("elements", []) or []:
                    if (
                        isinstance(el, dict)
                        and el.get("type") == "Literal"
                        and isinstance(el.get("value"), str)
                    ):
                        strs.append(el["value"])
            elif value_node.get("type") == "Literal" and isinstance(value_node.get("value"), str):
                strs.append(value_node["value"])
        if not strs:
            return False
        # DQ-D05/D02: a dotted extension (".jpg") or a MIME type ("image/png") is an unambiguous
        # upload signal on its own. A bare word that merely coincides with an extension ("zip" a ZIP
        # code, "doc" a content kind) is not -- require a MAJORITY of bare values to be extension-like
        # so a single collision does not flip a role/enum list into an upload allow-list.
        strong = any(
            _RE_UPLOAD_MIME.match(s.strip()) or _RE_UPLOAD_DOTEXT.match(s.strip()) for s in strs
        )
        if strong:
            return True
        # A 2-element list may tie (["jpg","image"] = 1 ext + 1 category word is still an upload
        # allow-list); a longer list needs a STRICT majority so a format/negotiation enum with a
        # couple of ext-colliding words (["json","xml","yaml","toml"]) does not flip.
        ext_like = sum(1 for s in strs if s.strip().lower().lstrip(".") in _COMMON_UPLOAD_EXTS)
        return ext_like * 2 > len(strs) if len(strs) > 2 else ext_like * 2 >= len(strs)

    @staticmethod
    def _file_input_object(obj: dict) -> int | None:
        """DQ-D02: return the line of a compiled/JSX file input -- an object with a `type:"file"`
        property AND a file-input-SPECIFIC attribute (accept/multiple/capture/webkitdirectory/
        onChange). Requiring a specific attribute (rather than a file-global upload surface) keeps a
        bare filesystem/config `{type:"file", path:...}` from being mis-reported as an input, even in
        a bundle that also uses FormData elsewhere."""
        has_type_file = False
        has_attr = False
        line = 0
        for p in obj.get("properties") or []:
            if not isinstance(p, dict) or p.get("type") != "Property":
                continue
            k = p.get("key", {})
            kn = (
                k.get("name") or (k.get("value") if isinstance(k.get("value"), str) else "") or ""
            ).lower()
            if kn == "type":
                v = p.get("value", {})
                if (
                    isinstance(v, dict)
                    and v.get("type") == "Literal"
                    and str(v.get("value")).lower() == "file"
                ):
                    has_type_file = True
                    line = (p.get("loc") or {}).get("start", {}).get("line", 0)
            elif kn in _FILE_INPUT_ATTRS:
                has_attr = True
        return line if (has_type_file and has_attr) else None

    def _walk(
        self,
        raw_ast: dict,
        seen: set[tuple[str, int, int]],
        context: AnalysisContext,
    ) -> Iterator[RuleResult]:
        if not isinstance(raw_ast, dict):
            return
        formdata_upload_sites = self._formdata_upload_sites(raw_ast, context)
        stack = [raw_ast]
        seen_nodes = 0
        while stack:
            node = stack.pop()
            seen_nodes += 1
            if seen_nodes > _MAX_WALK_NODES:
                context.metadata.setdefault("analysis_incomplete", []).append(
                    {
                        "component": self.id,
                        "reason": "ast_node_cap",
                        "processed": _MAX_WALK_NODES,
                        "limit": _MAX_WALK_NODES,
                    }
                )
                break
            if not isinstance(node, dict):
                continue
            ntype = node.get("type")

            if ntype == "NewExpression":
                if self._location(node) in formdata_upload_sites:
                    loc = (node.get("loc") or {}).get("start", {})
                    line = loc.get("line", 0)
                    column = loc.get("column", 0)
                    if ("formdata", line, column) not in seen:
                        seen.add(("formdata", line, column))
                        yield self._result(
                            "new FormData()",
                            "file_upload",
                            Severity.LOW,
                            Confidence.MEDIUM,
                            line,
                            column,
                            "FormData upload surface (programmatic multipart upload)",
                        )

            elif ntype == "ObjectExpression":
                # compiled/JSX file input: jsx("input", {type:"file", accept:..., onChange:...})
                fline = self._file_input_object(node)
                fcol = (node.get("loc") or {}).get("start", {}).get("column", 0)
                if fline is not None and ("file_input", fline, fcol) not in seen:
                    seen.add(("file_input", fline, fcol))
                    yield self._result(
                        'type: "file"',
                        "file_input",
                        Severity.INFO,
                        Confidence.MEDIUM,
                        fline,
                        0,
                        "File-upload input (compiled JSX / element props) -- upload surface",
                    )

            elif ntype == "VariableDeclarator":
                # DQ-D02: a generic `const/let/var allowedType(s) = [...]` carries its allow-list on
                # the declarator's init, not on the Identifier node, so corroborate it here by value.
                idn = node.get("id", {})
                if isinstance(idn, dict) and idn.get("type") == "Identifier":
                    nlow = (idn.get("name") or "").lower()
                    if nlow in _UPLOAD_GENERIC_KEYS and self._values_look_upload(node.get("init")):
                        loc = (idn.get("loc") or {}).get("start", {})
                        line = loc.get("line", 0)
                        column = loc.get("column", 0)
                        if ("clientval", line, column) not in seen:
                            seen.add(("clientval", line, column))
                            yield self._result(
                                str(idn.get("name") or ""),
                                "client_side_file_validation",
                                Severity.MEDIUM,
                                Confidence.MEDIUM,
                                line,
                                column,
                                f"Client-side file-type allow-list ('{idn.get('name')}') -- bypassable; "
                                f"verify the server re-validates the file type/extension (unrestricted-upload risk)",
                            )

            elif ntype in ("Property", "Identifier"):
                # a key/identifier that names a client-side extension/type allow-list
                name = None
                if ntype == "Property":
                    keyn = node.get("key", {})
                    name = keyn.get("name") or (
                        keyn.get("value") if isinstance(keyn.get("value"), str) else None
                    )
                else:
                    name = node.get("name")
                nlow = name.lower() if isinstance(name, str) else None
                emit = False
                if nlow in _UPLOAD_EXT_KEYS:
                    emit = True  # extension-specific name -> unambiguous
                elif nlow in _UPLOAD_GENERIC_KEYS:
                    # A file-global surface is not provenance for this property: unrelated bundles
                    # commonly contain role enums and FormData in different modules/scopes.
                    emit = ntype == "Property" and self._values_look_upload(node.get("value"))
                if emit:
                    loc = (node.get("loc") or {}).get("start", {})
                    line = loc.get("line", 0)
                    column = loc.get("column", 0)
                    if ("clientval", line, column) not in seen:
                        seen.add(("clientval", line, column))
                        yield self._result(
                            str(name or ""),
                            "client_side_file_validation",
                            Severity.MEDIUM,
                            Confidence.MEDIUM,
                            line,
                            column,
                            f"Client-side file-type allow-list ('{name}') -- bypassable; verify the "
                            f"server re-validates the file type/extension (unrestricted-upload risk)",
                        )

            for k, v in node.items():
                if k in ("loc", "range", "raw"):
                    continue
                if isinstance(v, dict):
                    stack.append(v)
                elif isinstance(v, list):
                    for item in v:
                        if isinstance(item, dict):
                            stack.append(item)

    def _result(
        self,
        value: str,
        value_type: str,
        severity: Severity,
        confidence: Confidence,
        line: int,
        column: int,
        description: str,
    ) -> RuleResult:
        return RuleResult(
            rule_id=self.id,
            category=self.category,
            severity=severity,
            confidence=confidence,
            title=f"Upload: {value}",
            description=description,
            extracted_value=value,
            value_type=value_type,
            line=line,
            column=column,
            ast_node_type="",
            tags=["file_upload", value_type],
        )
