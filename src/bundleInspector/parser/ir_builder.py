"""
Intermediate Representation (IR) builder.

Transforms AST into analysis-friendly structures.
"""

from __future__ import annotations

from collections.abc import Set as AbstractSet
from typing import Any, Literal

from bundleInspector.parser.js_string_codec import (
    AST_SOURCE_COORDINATE_METADATA_KEY,
    SourceOffsetKind,
    authoritative_ast_source_coordinate_space,
    decode_js_string_literal,
    decode_js_template_element,
)
from bundleInspector.parser.tree_sitter_backend import bulk_build_gc
from bundleInspector.storage.models import (
    DecodedSourceSpan,
    ExportDecl,
    FunctionCall,
    FunctionDef,
    GuardCondition,
    Identifier,
    ImportDecl,
    IntermediateRepresentation,
    StringLiteral,
)

# Node fields the generic child walk never descends into (positions, raw text, parser metadata).
_UNVISITED_CHILD_KEYS = frozenset({"loc", "range", "raw", AST_SOURCE_COORDINATE_METADATA_KEY})
# Handled-key set of a node whose handler visited no children itself.
_NO_HANDLED_KEYS: frozenset[str] = frozenset()
# Handled-key sets of a member expression / class field whose static name the handler counted.
_PROPERTY_HANDLED_KEYS: frozenset[str] = frozenset({"property"})
_KEY_HANDLED_KEYS: frozenset[str] = frozenset({"key"})


class IRBuilder:
    """
    Build Intermediate Representation from AST.

    Extracts strings, function calls, imports, and other
    structures useful for security analysis.

    Variable names (``Identifier`` references and bindings) and static property names are kept
    apart: a non-computed ``MemberExpression.property`` and the non-computed identifier key of a
    ``Property`` / ``MethodDefinition`` / ``PropertyDefinition`` only count into
    ``ir.property_names``. Neither table has a unique-name cap -- both grow with the AST, which is
    already larger -- and only the per-name occurrence sample of the variable table is bounded
    (``MAX_OCCURRENCES_PER_IDENTIFIER``), a benign memory bound that never makes the IR partial.
    """

    MAX_OCCURRENCES_PER_IDENTIFIER = 100
    # Bound AST traversal depth so a pathologically deep (obfuscated) AST degrades to a
    # partial IR instead of raising RecursionError -- which would otherwise drop the whole
    # asset's findings. Far above any real AST depth, safely below the interpreter limit.
    MAX_VISIT_DEPTH = 300

    def __init__(
        self,
        extract_strings: bool = True,
        extract_calls: bool = True,
        extract_imports: bool = True,
        build_call_graph: bool = True,
    ) -> None:
        # DQ-P13: honor the ParserConfig feature flags (were declared but never wired). Defaults True
        # preserve prior behavior (every extraction on, call graph built).
        self._extract_strings = extract_strings
        self._extract_calls = extract_calls
        self._extract_imports = extract_imports
        self._build_call_graph = build_call_graph
        self._current_ir: IntermediateRepresentation | None = None
        self._current_scope: str = "global"
        self._source_coordinate_space: Literal[
            "unicode_code_point",
            "utf16_code_unit",
            "estree_range",
        ] = "estree_range"

    @classmethod
    def from_parser_config(cls, parser_config: Any) -> IRBuilder:
        """DQ-P13: build an IRBuilder honoring a ParserConfig's feature flags (duck-typed)."""
        return cls(
            extract_strings=getattr(parser_config, "extract_strings", True),
            extract_calls=getattr(parser_config, "extract_calls", True),
            extract_imports=getattr(parser_config, "extract_imports", True),
            build_call_graph=getattr(parser_config, "build_call_graph", True),
        )

    def build(
        self,
        ast: dict[str, Any],
        file_url: str,
        file_hash: str,
    ) -> IntermediateRepresentation:
        """
        Build IR from AST.

        Args:
            ast: Parsed AST dictionary
            file_url: URL of the source file
            file_hash: Hash of the source file

        Returns:
            IntermediateRepresentation
        """
        self._current_ir = IntermediateRepresentation(
            file_url=file_url,
            file_hash=file_hash,
            raw_ast=ast,
        )
        authoritative_coordinates = authoritative_ast_source_coordinate_space(ast)
        self._source_coordinate_space = (
            authoritative_coordinates
            if authoritative_coordinates is not None
            else "estree_range"
        )

        self._current_scope = "global"
        # Dedup set so a per-node cap does not append the same note thousands of times.
        self._truncation_notes: set[str] = set()

        # Check if this is a partial/fallback parse
        if ast.get("partial") or ast.get("regex_fallback"):
            self._ir.partial = True
            self._ir.errors.append("Partial parse - some data may be missing")

        # Visit all nodes. The IR facts form no reference cycles, so automatic collections are
        # amortized for the duration of the build (see `bulk_build_gc`).
        with bulk_build_gc():
            self._visit(ast)
            if self._build_call_graph:
                self._finalize_call_graph()

        return self._current_ir

    @property
    def _ir(self) -> IntermediateRepresentation:
        """Return the IR initialized by ``build`` for visitor helpers."""

        if self._current_ir is None:
            raise RuntimeError("IRBuilder visitor used before build() initialized the IR")
        return self._current_ir

    def _note_truncation(self, reason: str) -> None:
        """Record that a hard analysis cap truncated the IR (DQ-C04).

        Marks the IR `partial` and appends a single deduped note so an INCOMPLETE analysis is no
        longer indistinguishable from a clean 0-finding result: `ir.partial` is honored by the
        taint detector (it abstains from `confirmed` on a partial IR) and is propagated to
        `asset.parse_errors` by the analysis path. Only a cap that loses whole AST subtrees calls
        this: the AST visit depth here, and the export-scope node budget
        (`parser.export_scopes`). The per-identifier occurrence sample is a benign memory bound
        that legitimate minified bundles exceed constantly, so it must NOT flip the whole IR to
        partial; the name tables themselves have no cap.
        """
        ir = self._current_ir
        if ir is None:
            return
        ir.partial = True
        if reason not in self._truncation_notes:
            self._truncation_notes.add(reason)
            ir.errors.append(reason)

    def _visit(self, node: Any) -> None:
        """Visit an AST node."""
        if not isinstance(node, dict):
            return

        # Instance-counter depth guard (holds across handler-mediated recursion too): a
        # pathologically deep AST degrades to a partial IR rather than raising RecursionError
        # and dropping the whole asset's findings.
        depth = getattr(self, "_visit_depth", 0) + 1
        if depth > self.MAX_VISIT_DEPTH:
            # A whole AST subtree (possibly incl. endpoint/secret/sink call nodes) is dropped here;
            # record it so the loss is not silent (DQ-C04).
            self._note_truncation(
                f"IR truncated: AST visit-depth cap ({self.MAX_VISIT_DEPTH}) exceeded"
            )
            return
        self._visit_depth = depth
        try:
            node_type = node.get("type", "")

            # Dispatch to specific handlers
            # Handlers may return a set of child keys they already visited
            # to prevent the generic loop from double-visiting them.
            handled_keys: AbstractSet[str] = _NO_HANDLED_KEYS
            handler = getattr(self, f"_visit_{node_type}", None)
            if handler:
                result = handler(node)
                if isinstance(result, (set, frozenset)):
                    handled_keys = result

            # Visit children (skip keys already handled by the specific visitor)
            for key, value in node.items():
                if key in _UNVISITED_CHILD_KEYS or key in handled_keys:
                    continue

                if isinstance(value, dict):
                    self._visit(value)
                elif isinstance(value, list):
                    for item in value:
                        if isinstance(item, dict):
                            self._visit(item)
        finally:
            self._visit_depth = depth - 1

    def _visit_Literal(self, node: dict) -> None:
        """Handle literal values."""
        value = node.get("value")

        if isinstance(value, str) and self._extract_strings:
            loc = node.get("loc", {})
            start = loc.get("start", {})
            end = loc.get("end", {})
            source_start, source_end = self._literal_source_range(node)
            raw = node.get("raw")
            decoded_spans: tuple[DecodedSourceSpan, ...] = ()
            provenance_version: Literal[1] | None = None
            if (
                isinstance(raw, str)
                and source_start is not None
                and source_end is not None
                and self._source_coordinate_space != "estree_range"
            ):
                offset_kind: SourceOffsetKind = (
                    "utf16"
                    if self._source_coordinate_space == "utf16_code_unit"
                    else "codepoint"
                )
                decoded = decode_js_string_literal(
                    raw,
                    source_start=source_start,
                    source_offset_kind=offset_kind,
                )
                if (
                    decoded.complete
                    and decoded.valid
                    and decoded.provenance_complete
                    and decoded.value == value
                ):
                    decoded_spans = decoded.source_spans
                    provenance_version = 1

            self._ir.string_literals.append(StringLiteral(
                value=value,
                raw=raw,
                line=start.get("line", 0),
                column=start.get("column", 0),
                end_line=end.get("line"),
                end_column=end.get("column"),
                context=self._get_parent_context(node),
                source_start=source_start,
                source_end=source_end,
                source_coordinate_space=(
                    self._source_coordinate_space if source_start is not None else None
                ),
                source_file_hash=self._ir.file_hash if provenance_version is not None else None,
                decoded_source_provenance_version=provenance_version,
                decoded_source_spans=decoded_spans,
            ))

    def _visit_TemplateLiteral(self, node: dict) -> None:
        """Handle template literals."""
        if not self._extract_strings:      # DQ-P13
            return
        # Extract quasis (static parts)
        for quasi in node.get("quasis", []):
            value = quasi.get("value", {})
            cooked = value.get("cooked", "")

            if cooked:
                loc = quasi.get("loc", {})
                start = loc.get("start", {})
                end = loc.get("end", {})
                source_start, source_end = self._literal_source_range(quasi)
                raw = value.get("raw")
                decoded_spans: tuple[DecodedSourceSpan, ...] = ()
                provenance_version: Literal[1] | None = None
                if (
                    isinstance(raw, str)
                    and source_start is not None
                    and source_end is not None
                    and self._source_coordinate_space != "estree_range"
                ):
                    offset_kind: SourceOffsetKind = (
                        "utf16"
                        if self._source_coordinate_space == "utf16_code_unit"
                        else "codepoint"
                    )
                    decoded = decode_js_template_element(
                        raw,
                        source_start=source_start + 1,
                        source_offset_kind=offset_kind,
                    )
                    if (
                        decoded.complete
                        and decoded.valid
                        and decoded.provenance_complete
                        and decoded.value == cooked
                    ):
                        decoded_spans = decoded.source_spans
                        provenance_version = 1

                self._ir.string_literals.append(StringLiteral(
                    value=cooked,
                    raw=raw,
                    line=start.get("line", 0),
                    column=start.get("column", 0),
                    end_line=end.get("line"),
                    end_column=end.get("column"),
                    context="TemplateLiteral",
                    source_start=source_start,
                    source_end=source_end,
                    source_coordinate_space=(
                        self._source_coordinate_space if source_start is not None else None
                    ),
                    source_file_hash=(
                        self._ir.file_hash if provenance_version is not None else None
                    ),
                    decoded_source_provenance_version=provenance_version,
                    decoded_source_spans=decoded_spans,
                ))

    def _visit_TaggedTemplateExpression(self, node: dict) -> set[str]:
        """Do not treat ``String.raw`` template text as a cooked runtime string."""

        if self._is_string_raw_tag(node.get("tag")):
            return {"quasi"}
        return set()

    @staticmethod
    def _is_string_raw_tag(node: Any) -> bool:
        path = IRBuilder._static_member_path(node)
        return path in {
            ("String", "raw"),
            ("globalThis", "String", "raw"),
            ("window", "String", "raw"),
            ("self", "String", "raw"),
            ("global", "String", "raw"),
        }

    @staticmethod
    def _static_member_path(
        node: Any,
        *,
        depth: int = 0,
    ) -> tuple[str, ...] | None:
        if not isinstance(node, dict) or depth > 8:
            return None
        node_type = node.get("type")
        if node_type == "ChainExpression":
            return IRBuilder._static_member_path(
                node.get("expression"),
                depth=depth + 1,
            )
        if node_type == "Identifier":
            name = node.get("name")
            return (name,) if isinstance(name, str) and name else None
        if node_type != "MemberExpression":
            return None
        object_path = IRBuilder._static_member_path(
            node.get("object"),
            depth=depth + 1,
        )
        property_node = node.get("property")
        if object_path is None or not isinstance(property_node, dict):
            return None
        if node.get("computed"):
            property_name = (
                property_node.get("value")
                if property_node.get("type") == "Literal"
                else None
            )
        else:
            property_name = (
                property_node.get("name")
                if property_node.get("type") == "Identifier"
                else None
            )
        if not isinstance(property_name, str) or not property_name:
            return None
        return (*object_path, property_name)

    @staticmethod
    def _literal_source_range(node: dict[str, Any]) -> tuple[int | None, int | None]:
        source_range = node.get("range")
        if (
            isinstance(source_range, (list, tuple))
            and len(source_range) == 2
            and isinstance(source_range[0], int)
            and not isinstance(source_range[0], bool)
            and isinstance(source_range[1], int)
            and not isinstance(source_range[1], bool)
            and source_range[0] >= 0
            and source_range[1] > source_range[0]
        ):
            return source_range[0], source_range[1]
        return None, None

    def _visit_CallExpression(self, node: dict) -> None:
        """Handle function calls."""
        callee = node.get("callee", {})
        # Esprima models a dynamic `import(x)` as CallExpression(callee.type=="Import") rather than
        # the canonical ImportExpression -> record it as the same dynamic-import so it is not lost
        # (DQ-P12). Children (arguments) are still visited by the generic walker.
        if isinstance(callee, dict) and callee.get("type") == "Import":
            args = node.get("arguments", []) or []
            src_node = args[0] if args and isinstance(args[0], dict) else {}
            source = ""
            if src_node.get("type") == "Literal":
                v = src_node.get("value", "")
                source = v if isinstance(v, str) else ""
            elif src_node.get("type") == "TemplateLiteral":
                quasis = src_node.get("quasis", [])
                expressions = src_node.get("expressions", [])
                if quasis and not expressions:
                    source = quasis[0].get("value", {}).get("cooked", "") or ""
            if source and self._extract_imports:      # DQ-P13
                start = (node.get("loc") or {}).get("start", {})
                self._ir.imports.append(ImportDecl(
                    source=source, specifiers=[], is_dynamic=True, line=start.get("line", 0),
                ))
            return
        callee_name = self._get_callee_name(callee)

        if callee_name and self._extract_calls:      # DQ-P13
            loc = node.get("loc", {})
            start = loc.get("start", {})

            self._ir.function_calls.append(FunctionCall(
                name=callee_name.split(".")[-1],  # Last part
                full_name=callee_name,
                arguments=node.get("arguments", []),
                scope=self._current_scope,
                line=start.get("line", 0),
                column=start.get("column", 0),
            ))

    def _visit_ImportDeclaration(self, node: dict) -> set:
        """Handle import declarations."""
        if node.get("importKind") == "type":
            return {"source", "specifiers"}
        source = node.get("source", {}).get("value", "")
        specifiers = []

        for spec in node.get("specifiers", []):
            if spec.get("importKind") == "type":
                continue
            spec_type = spec.get("type", "")
            if spec_type == "ImportDefaultSpecifier":
                local = spec.get("local", {}).get("name", "")
                if local:
                    specifiers.append(f"default as {local}")
            elif spec_type == "ImportNamespaceSpecifier":
                local = spec.get("local", {}).get("name", "")
                if local:
                    specifiers.append(f"* as {local}")
            elif spec_type == "ImportSpecifier":
                imported = spec.get("imported", {}).get("name", "")
                local = spec.get("local", {}).get("name", "")
                if imported:
                    if local and local != imported:
                        specifiers.append(f"{imported} as {local}")
                    else:
                        specifiers.append(imported)

        loc = node.get("loc", {})
        start = loc.get("start", {})

        if self._extract_imports:      # DQ-P13
            self._ir.imports.append(ImportDecl(
                source=source,
                specifiers=specifiers,
                is_dynamic=False,
                line=start.get("line", 0),
            ))

        return {"source"}

    def _visit_ImportExpression(self, node: dict) -> None:
        """Handle dynamic imports."""
        source_node = node.get("source", {})
        source = ""

        if source_node.get("type") == "Literal":
            source = source_node.get("value", "")
        elif source_node.get("type") == "TemplateLiteral":
            quasis = source_node.get("quasis", [])
            expressions = source_node.get("expressions", [])
            if quasis and not expressions:
                source = quasis[0].get("value", {}).get("cooked", "")

        if source and self._extract_imports:      # DQ-P13
            loc = node.get("loc", {})
            start = loc.get("start", {})

            self._ir.imports.append(ImportDecl(
                source=source,
                specifiers=[],
                is_dynamic=True,
                line=start.get("line", 0),
            ))

    def _visit_ExportDefaultDeclaration(self, node: dict) -> None:
        """Handle default exports."""
        if node.get("exportKind") == "type":
            return
        loc = node.get("loc", {})
        start = loc.get("start", {})

        self._ir.exports.append(ExportDecl(
            name="default",
            is_default=True,
            line=start.get("line", 0),
        ))

    def _visit_ExportNamedDeclaration(self, node: dict) -> None:
        """Handle named exports."""
        if node.get("exportKind") == "type":
            return
        loc = node.get("loc", {})
        start = loc.get("start", {})

        # Export from declaration
        declaration = node.get("declaration")
        if declaration:
            decl_type = declaration.get("type", "")
            if decl_type == "FunctionDeclaration":
                name = declaration.get("id", {}).get("name", "")
                if name:
                    self._ir.exports.append(ExportDecl(
                        name=name,
                        is_default=False,
                        line=start.get("line", 0),
                    ))
            elif decl_type == "VariableDeclaration":
                for decl in declaration.get("declarations", []):
                    name = decl.get("id", {}).get("name", "")
                    if name:
                        self._ir.exports.append(ExportDecl(
                            name=name,
                            is_default=False,
                            line=start.get("line", 0),
                        ))
            elif decl_type == "ClassDeclaration":
                name = declaration.get("id", {}).get("name", "")
                if name:
                    self._ir.exports.append(ExportDecl(
                        name=name,
                        is_default=False,
                        line=start.get("line", 0),
                    ))

        # Export specifiers
        for spec in node.get("specifiers", []):
            if spec.get("exportKind") == "type":
                continue
            exported = spec.get("exported", {}).get("name", "")
            if exported:
                self._ir.exports.append(ExportDecl(
                    name=exported,
                    is_default=False,
                    line=start.get("line", 0),
                ))

    def _visit_Identifier(self, node: dict) -> None:
        """Handle variable identifiers (static property names go to `_record_property_name`)."""
        name = node.get("name", "")
        if not name:
            return

        identifiers = self._ir.identifiers
        occurrences = identifiers.get(name)
        if occurrences is None:
            occurrences = identifiers[name] = []
        if len(occurrences) >= self.MAX_OCCURRENCES_PER_IDENTIFIER:
            return
        start = node.get("loc", {}).get("start", {})
        occurrences.append(Identifier(
            name=name,
            scope=self._current_scope,
            line=start.get("line", 0),
            column=start.get("column", 0),
        ))

    def _record_property_name(self, node: Any) -> bool:
        """Count a static property name; False when `node` is not one (the walk visits it then)."""
        if not isinstance(node, dict) or node.get("type") != "Identifier":
            return False
        name = node.get("name")
        if not isinstance(name, str) or not name:
            return False
        property_names = self._ir.property_names
        property_names[name] = property_names.get(name, 0) + 1
        return True

    def _visit_MemberExpression(self, node: dict) -> frozenset[str]:
        """`obj.name` names a property, not a variable: only `obj` is walked further."""
        if not node.get("computed") and self._record_property_name(node.get("property")):
            return _PROPERTY_HANDLED_KEYS
        return _NO_HANDLED_KEYS

    def _visit_PropertyDefinition(self, node: dict) -> frozenset[str]:
        """A class field's static key is a property name; its value is walked as usual."""
        if not node.get("computed") and self._record_property_name(node.get("key")):
            return _KEY_HANDLED_KEYS
        return _NO_HANDLED_KEYS

    def _visit_FunctionDeclaration(self, node: dict) -> set:
        """Handle function declarations. Returns handled keys to prevent double-visit."""
        old_scope = self._current_scope
        func_name = self._derive_function_name(node, "function")
        self._record_function_def(node, func_name)
        self._current_scope = f"function:{func_name}"

        # Visit params in function scope (F-21 fix)
        for param in node.get("params", []):
            self._visit(param)

        # Visit body in function scope
        body = node.get("body")
        if body:
            self._visit(body)

        self._current_scope = old_scope
        return {"body", "params"}

    def _visit_FunctionExpression(self, node: dict) -> set:
        """Handle function expressions. Returns handled keys to prevent double-visit."""
        old_scope = self._current_scope
        func_name = self._derive_function_name(node, "function_expr")
        self._record_function_def(node, func_name)
        self._current_scope = f"function:{func_name}"

        for param in node.get("params", []):
            self._visit(param)

        body = node.get("body")
        if body:
            self._visit(body)

        self._current_scope = old_scope
        return {"body", "params"}

    def _visit_ArrowFunctionExpression(self, node: dict) -> set:
        """Handle arrow functions. Returns handled keys to prevent double-visit."""
        old_scope = self._current_scope
        func_name = self._derive_function_name(node, "arrow")
        self._record_function_def(node, func_name)
        self._current_scope = f"function:{func_name}"

        for param in node.get("params", []):
            self._visit(param)

        body = node.get("body")
        if body:
            self._visit(body)

        self._current_scope = old_scope
        return {"body", "params"}

    def _visit_Property(self, node: dict) -> set:
        """Count a static key; handle object-literal methods and function-valued properties."""
        handled: set[str] = set()
        if not node.get("computed") and self._record_property_name(node.get("key")):
            handled.add("key")
        value = node.get("value")
        if not isinstance(value, dict):
            return handled
        if value.get("type") not in {"FunctionExpression", "ArrowFunctionExpression"}:
            return handled

        func_name = self._derive_member_name(node)
        if not func_name:
            return handled

        old_scope = self._current_scope
        self._record_function_def(value, func_name)
        self._current_scope = f"function:{func_name}"

        for param in value.get("params", []):
            self._visit(param)

        body = value.get("body")
        if body:
            self._visit(body)

        self._current_scope = old_scope
        return handled | {"value", "params"}

    def _visit_MethodDefinition(self, node: dict) -> set:
        """Count a static key; handle class methods with stable method-name scopes."""
        handled: set[str] = set()
        if not node.get("computed") and self._record_property_name(node.get("key")):
            handled.add("key")
        value = node.get("value")
        if not isinstance(value, dict):
            return handled

        func_name = self._derive_member_name(node)
        if not func_name:
            return handled

        old_scope = self._current_scope
        self._record_function_def(value, func_name)
        self._current_scope = f"function:{func_name}"

        for param in value.get("params", []):
            self._visit(param)

        body = value.get("body")
        if body:
            self._visit(body)

        self._current_scope = old_scope
        return handled | {"value", "params"}

    def _get_callee_name(self, callee: dict, _depth: int = 0) -> str:
        """Get full callee name from call expression."""
        callee_type = callee.get("type", "")

        if callee_type == "Identifier":
            name = callee.get("name", "")
            return name if isinstance(name, str) else ""

        elif callee_type == "MemberExpression":
            if _depth > self.MAX_VISIT_DEPTH:  # deep member chain -> degrade, don't RecursionError
                return "[deep]"
            object_node = callee.get("object", {})
            obj = self._get_callee_name(
                object_node if isinstance(object_node, dict) else {},
                _depth + 1,
            )
            prop = callee.get("property", {})
            if not isinstance(prop, dict):
                prop = {}

            if callee.get("computed"):
                # obj[prop] - can't determine statically
                prop_name = "[computed]"
            else:
                value = prop.get("name", "")
                prop_name = value if isinstance(value, str) else ""

            if obj and prop_name:
                return f"{obj}.{prop_name}"
            return prop_name

        return ""

    def _derive_function_name(self, node: dict, prefix: str) -> str:
        """Derive a stable function name for graph building."""
        identifier = (node.get("id") or {}).get("name")
        if isinstance(identifier, str) and identifier:
            return identifier

        loc = node.get("loc", {})
        start = loc.get("start", {})
        line = start.get("line", 0)
        return f"{prefix}@{line}"

    def _derive_member_name(self, node: dict) -> str:
        """Derive a stable method/property name for object/class members."""
        key = node.get("key")
        if isinstance(key, dict):
            key_type = key.get("type", "")
            if key_type == "Identifier":
                name = key.get("name", "")
                if isinstance(name, str) and name:
                    return name
            if key_type == "Literal":
                value = key.get("value")
                if isinstance(value, str) and value:
                    return value

        value = node.get("value")
        if isinstance(value, dict):
            prefix = "method"
            if value.get("type") == "ArrowFunctionExpression":
                prefix = "arrow"
            return self._derive_function_name(value, prefix)
        return ""

    # ---- enh1: client-side access-control guard extraction ----
    def _node_line_range(self, node: Any) -> tuple[int, int]:
        if not isinstance(node, dict):
            return (0, 0)
        loc = node.get("loc") or {}
        start_value = (loc.get("start") or {}).get("line", 0)
        start = start_value if isinstance(start_value, int) else 0
        end_value = (loc.get("end") or {}).get("line", start)
        end = end_value if isinstance(end_value, int) else start
        return (start, end)

    def _node_offset_range(self, node: Any) -> tuple[int, int]:
        """Absolute [start, end) char offsets from the node's `range`; (0, -1) if absent."""
        if not isinstance(node, dict):
            return (0, -1)
        rng = node.get("range")
        if isinstance(rng, (list, tuple)) and len(rng) >= 2:
            try:
                return (int(rng[0]), int(rng[1]))
            except (TypeError, ValueError):
                return (0, -1)
        return (0, -1)

    def _enclosing_func(self, line: int) -> FunctionDef | None:
        best: FunctionDef | None = None
        best_span = 0
        for fd in self._ir.function_defs:
            start_line = fd.line
            end_line = fd.end_line
            if start_line <= line <= end_line:
                if best is None or (end_line - start_line) < best_span:
                    best = fd
                    best_span = end_line - start_line
        return best

    def _enclosing_func_end(self, line: int) -> int:
        best = self._enclosing_func(line)
        return best.end_line if best else line + 100

    def _enclosing_func_end_offset(self, off: int) -> int:
        """End offset of the smallest function whose [start_offset, end_offset)
        contains char offset `off`. Offset-based (not line-based) so it works on
        minified single-line bundles, where every function shares line 1 and the
        line-based enclosing lookup collapses to "size 0" and picks the wrong
        function. Returns -1 if none contains `off` or offsets are unavailable."""
        if off < 0:
            return -1
        best_end = -1
        best_span: int | None = None
        for fd in self._ir.function_defs:
            start_offset = fd.start_offset
            end_offset = fd.end_offset
            if start_offset < 0 or end_offset < 0:
                continue
            if start_offset <= off < end_offset:
                span = end_offset - start_offset
                if best_span is None or span < best_span:
                    best_span = span
                    best_end = end_offset
        return best_end

    def _member_path(self, node: Any) -> str | None:
        parts: list[str] = []
        cur = node
        while isinstance(cur, dict) and cur.get("type") == "MemberExpression":
            prop = cur.get("property") or {}
            if not cur.get("computed") and prop.get("type") == "Identifier":
                name = prop.get("name")
                parts.append(name if isinstance(name, str) else "")
            elif cur.get("computed") and prop.get("type") == "Literal":
                parts.append(str(prop.get("value")))
            else:
                return None
            cur = cur.get("object")
        if isinstance(cur, dict) and cur.get("type") == "Identifier":
            root_name = cur.get("name")
            parts.append(root_name if isinstance(root_name, str) else "")
            return ".".join(reversed([p for p in parts if p]))
        return None

    def _collect_test_tokens(self, test: Any) -> list[str]:
        tokens: list[str] = []
        seen: set[str] = set()

        def add(tok: Any) -> None:
            if isinstance(tok, str) and tok and tok not in seen:
                seen.add(tok)
                tokens.append(tok)

        def walk(node: Any, _depth: int = 0) -> None:
            # Depth-guarded like _visit: a deeply nested guard test (e.g. a ~1500-deep
            # member/logical chain) must degrade, not raise RecursionError and drop the asset.
            if not isinstance(node, dict) or _depth > self.MAX_VISIT_DEPTH:
                return
            t = node.get("type")
            if t in ("FunctionExpression", "ArrowFunctionExpression", "FunctionDeclaration"):
                return
            if t == "Identifier":
                add(node.get("name"))
                return
            if t == "MemberExpression":
                prop = node.get("property") or {}
                if not node.get("computed") and prop.get("type") == "Identifier":
                    add(prop.get("name"))
                elif node.get("computed") and prop.get("type") == "Literal" and isinstance(prop.get("value"), str):
                    add(prop.get("value"))
                path = self._member_path(node)
                if path:
                    add(path)
                obj = node.get("object")
                if isinstance(obj, dict):
                    walk(obj, _depth + 1)
                if node.get("computed"):
                    walk(prop, _depth + 1)
                return
            if t == "CallExpression":
                walk(node.get("callee") or {}, _depth + 1)
                for arg in node.get("arguments", []):
                    if isinstance(arg, dict) and arg.get("type") == "Literal" and isinstance(arg.get("value"), str):
                        add(arg.get("value"))
                    else:
                        walk(arg, _depth + 1)
                return
            for v in node.values():
                if isinstance(v, dict):
                    walk(v, _depth + 1)
                elif isinstance(v, list):
                    for it in v:
                        if isinstance(it, dict):
                            walk(it, _depth + 1)

        walk(test)
        return tokens

    def _consequent_is_exit(self, node: Any) -> bool:
        if not isinstance(node, dict):
            return False
        t = node.get("type")
        if t in ("ReturnStatement", "ThrowStatement", "ContinueStatement", "BreakStatement"):
            return True
        if t == "BlockStatement":
            body = node.get("body", [])
            return bool(body) and self._consequent_is_exit(body[-1])
        return False

    def _is_negative_test(self, test: Any) -> bool:
        if not isinstance(test, dict):
            return False
        t = test.get("type")
        if t == "UnaryExpression" and test.get("operator") == "!":
            return True
        if t == "BinaryExpression":
            op = test.get("operator")
            if op in ("!==", "!="):
                return True
            if op in ("==", "==="):
                for side in (test.get("left"), test.get("right")):
                    if isinstance(side, dict) and side.get("type") == "Literal" and side.get("value") is False:
                        return True
        return False

    def _record_guard(
        self,
        tokens: list[str],
        guarded_start: int,
        guarded_end: int,
        test_start: int,
        test_end: int,
        node_kind: str,
        polarity: str,
        guarded_off: tuple[int, int] = (0, -1),
        test_off: tuple[int, int] = (0, -1),
    ) -> None:
        self._ir.guard_conditions.append(GuardCondition(
            scope=self._current_scope, node_kind=node_kind, polarity=polarity,
            guarded_start=guarded_start, guarded_end=guarded_end,
            test_start=test_start, test_end=test_end, test_start_line=test_start,
            guarded_start_off=guarded_off[0], guarded_end_off=guarded_off[1],
            test_start_off=test_off[0], test_end_off=test_off[1],
            tokens=list(tokens),
        ))

    def _visit_IfStatement(self, node: dict) -> None:
        test = node.get("test") or {}
        consequent = node.get("consequent") or {}
        tokens = self._collect_test_tokens(test)
        t_start, t_end = self._node_line_range(test)
        t_off = self._node_offset_range(test)
        if tokens:
            c_start, c_end = self._node_line_range(consequent)
            if c_start:
                self._record_guard(tokens, c_start, c_end, t_start, t_end, "if", "positive",
                                   self._node_offset_range(consequent), t_off)
            if self._consequent_is_exit(consequent) and self._is_negative_test(test):
                if_start, if_end = self._node_line_range(node)
                if_off_start, if_off_end = self._node_offset_range(node)
                func_off_end = self._enclosing_func_end_offset(if_off_start)
                operand = test.get("argument") if test.get("type") == "UnaryExpression" else test
                neg_tokens = self._collect_test_tokens(operand) or tokens
                self._record_guard(neg_tokens, if_end + 1, self._enclosing_func_end(if_start),
                                   t_start, t_end, "early_return", "negative_early_return",
                                   (if_off_end, func_off_end), t_off)
        return None

    def _visit_ConditionalExpression(self, node: dict) -> None:
        test = node.get("test") or {}
        tokens = self._collect_test_tokens(test)
        if tokens:
            consequent = node.get("consequent") or {}
            c_start, c_end = self._node_line_range(consequent)
            t_start, t_end = self._node_line_range(test)
            if c_start:
                self._record_guard(tokens, c_start, c_end, t_start, t_end, "ternary", "positive",
                                   self._node_offset_range(consequent), self._node_offset_range(test))
        return None

    def _visit_LogicalExpression(self, node: dict) -> None:
        if node.get("operator") == "&&":
            left = node.get("left") or {}
            right = node.get("right") or {}
            tokens = self._collect_test_tokens(left)
            if tokens:
                r_start, r_end = self._node_line_range(right)
                l_start, l_end = self._node_line_range(left)
                if r_start:
                    self._record_guard(tokens, r_start, r_end, l_start, l_end, "logical", "positive",
                                       self._node_offset_range(right), self._node_offset_range(left))
        return None

    def _record_function_def(self, node: dict, func_name: str) -> None:
        """Record a function definition for later call-graph use."""
        loc = node.get("loc", {})
        start = loc.get("start", {})
        end = loc.get("end", {})
        start_offset, end_offset = self._node_offset_range(node)
        self._ir.function_defs.append(FunctionDef(
            name=func_name,
            scope=f"function:{func_name}",
            line=start.get("line", 0),
            end_line=end.get("line", start.get("line", 0)),
            start_offset=start_offset,
            end_offset=end_offset,
        ))

    def _finalize_call_graph(self) -> None:
        """Build a simple intra-file call graph between known function scopes."""
        known_names = {func_def.name for func_def in self._ir.function_defs}
        call_graph: dict[str, set[str]] = {}

        for call in self._ir.function_calls:
            if call.scope == "global":
                continue
            callee = call.name
            if callee not in known_names:
                continue
            call_graph.setdefault(call.scope, set()).add(f"function:{callee}")

        self._ir.call_graph = {
            scope: sorted(targets)
            for scope, targets in call_graph.items()
        }

    def _get_parent_context(self, node: dict) -> str:
        """Get parent context for a node."""
        # This would require tracking parent nodes during traversal
        # For now, return empty
        return ""


def build_ir(
    ast: dict[str, Any],
    file_url: str,
    file_hash: str,
    extract_strings: bool = True,
    extract_calls: bool = True,
    extract_imports: bool = True,
    build_call_graph: bool = True,
) -> IntermediateRepresentation:
    """
    Convenience function to build IR.

    Args:
        ast: Parsed AST dictionary
        file_url: URL of the source file
        file_hash: Hash of the source file
        extract_strings / extract_calls / extract_imports / build_call_graph: DQ-P13 feature flags
            (default True = full extraction, call graph built)

    Returns:
        IntermediateRepresentation
    """
    builder = IRBuilder(
        extract_strings=extract_strings,
        extract_calls=extract_calls,
        extract_imports=extract_imports,
        build_call_graph=build_call_graph,
    )
    return builder.build(ast, file_url, file_hash)
