"""Occurrence-bound credential roles from the shared source syntax inventory."""

from __future__ import annotations

import hashlib
import re
from collections import defaultdict
from collections.abc import Iterator
from typing import Any

from bundleInspector.parser.js_string_codec import authoritative_ast_source_coordinate_space
from bundleInspector.rules.base import AnalysisContext
from bundleInspector.rules.source_syntax import (
    SourceSyntax,
    StringProjection,
    SyntaxBudgetExceeded,
    name,
    record_syntax_incomplete,
    source_syntax,
    span,
)
from bundleInspector.storage.models import Category, Finding, IntermediateRepresentation

_ROLES = {
    "csrf": "csrf", "csrftoken": "csrf", "xsrf": "csrf", "xsrftoken": "csrf",
    "session": "session", "sessionid": "session", "sessiontoken": "session",
    "auth": "authentication", "authorization": "authentication", "authtoken": "authentication",
    "accesstoken": "authentication", "bearertoken": "authentication",
    "password": "password", "passwd": "password", "pwd": "password",
    "apikey": "api_key", "secretkey": "private_key", "clientsecret": "private_key",
}
_FORM_FIELD = re.compile(r"(?:^|[?&])([A-Za-z_][A-Za-z0-9_-]{0,80})=$")


def _role(field: str) -> str | None:
    return _ROLES.get(re.sub(r"[^a-z0-9]", "", field.lower()))


def _value(facts: SourceSyntax, node: Any) -> StringProjection | None:
    facts.spend()
    if isinstance(node, dict) and node.get("type") == "CallExpression":
        callee = node.get("callee") or {}
        args = node.get("arguments") or []
        callee_name = name(callee) if callee.get("type") == "Identifier" else ""
        if callee_name in {"encodeURIComponent", "encodeURI"} and len(args) == 1:
            scope = facts.scopes[id(callee)]
            if scope.owner(callee_name) is None and (id(facts.root_scope), callee_name) not in facts.writes:
                return facts.project(args[0])
    return facts.project(node)


def _value_parts(facts: SourceSyntax, expression: Any) -> Iterator[StringProjection]:
    """Preserve each literal origin through a string composition, not equal values elsewhere."""
    pending = [(expression, 0)]
    while pending:
        facts.spend()
        node, depth = pending.pop()
        if not isinstance(node, dict) or depth > 24:
            continue
        projected = _value(facts, node)
        if projected is not None:
            yield projected
            continue
        kind = node.get("type")
        if kind == "Identifier":
            pending.append((facts.initializer(node), depth + 1))
        elif kind == "BinaryExpression" and node.get("operator") == "+":
            pending.extend((node.get(key), depth + 1) for key in ("right", "left"))
        elif kind == "TemplateLiteral":
            pending.extend((part, depth + 1) for part in node.get("expressions") or [])


def credential_source_context(
    findings: list[Finding], ir: IntermediateRepresentation, context: AnalysisContext,
) -> dict[str, tuple[dict[str, Any], ...]]:
    """Attach only exact source occurrences; names elsewhere on a line grant nothing.

    These facts describe declared use. They do not establish credential validity,
    reachability, a stable runtime value, or a reason to raise severity.
    """
    if not any(f.category == Category.SECRET for f in findings):
        return {}
    facts = source_syntax(ir, context)
    if facts is None or facts.dynamic_scope:
        return {}
    coordinate_space = authoritative_ast_source_coordinate_space(facts.root)
    by_range: dict[tuple[int, int], dict[str, Any]] = {}
    by_occurrence: dict[tuple[int, int, str], list[Finding]] = defaultdict(list)
    for finding in findings:
        if finding.category == Category.SECRET and finding.evidence.file_hash == context.file_hash:
            by_occurrence[(finding.evidence.line, finding.evidence.column, finding.extracted_value)].append(finding)
    output: dict[str, list[dict[str, Any]]] = defaultdict(list)

    def add(role: str | None, expression: Any, use: dict[str, Any], *, conditional: bool = False) -> None:
        if role is None:
            return
        use_span = span(use)
        if use_span is None:
            return
        for projected in _value_parts(facts, expression):
            add_projected(role, projected, use_span, conditional)

    def add_projected(role: str, projected: StringProjection, use_span: tuple[int, int], conditional: bool) -> None:
        for origin in projected.origins:
            facts.spend()
            literal = by_range.get(origin)
            if literal is None or literal.get("value") != projected.value:
                continue
            location = (literal.get("loc") or {}).get("start") or {}
            line, column = location.get("line"), location.get("column")
            if type(line) is not int or type(column) is not int or line < 1 or column < 0:
                continue
            columns = [column]
            if literal.get("raw") in (f'"{projected.value}"', f"'{projected.value}'"):
                columns.append(columns[0] + 1)  # Exact source-regex capture inside the opening quote.
            matches = [finding for column in columns for finding in by_occurrence.get((line, column, projected.value), ())]
            for finding in matches:
                fact = {
                    "role": role,
                    "basis": "conditional_table_projection" if conditional or projected.conditional else "syntax",
                    "source_start": origin[0], "source_end": origin[1],
                    "use_start": use_span[0], "use_end": use_span[1],
                    "coordinate_space": coordinate_space,
                    "subject_sha256": hashlib.sha256(projected.value.encode("utf-8", "surrogatepass")).hexdigest(),
                    "validity": "unverified", "execution": "unverified",
                }
                if fact not in output[finding.id]:
                    if len(output[finding.id]) >= 16 or sum(map(len, output.values())) >= 2048:
                        raise SyntaxBudgetExceeded("source_context_output_limit")
                    output[finding.id].append(fact)

    try:
        for node in facts.nodes_by_type.get("Literal", ()):
            facts.spend()
            if isinstance(node.get("value"), str):
                location = span(node)
                if location is not None:
                    by_range[location] = node
        relevant = (node for kind in ("VariableDeclarator", "Property", "AssignmentExpression", "BinaryExpression", "TemplateLiteral") for node in facts.nodes_by_type.get(kind, ()))
        for node in relevant:
            facts.spend()
            kind = node.get("type")
            if kind == "VariableDeclarator":
                add(_role(name(node.get("id"))), node.get("init"), node)
            elif kind == "Property" and node.get("kind", "init") == "init":
                projected_key = facts.project(node.get("key")) if node.get("computed") else None
                field = projected_key.value if projected_key else name(node.get("key")) if not node.get("computed") else ""
                add(_role(field), node.get("value"), node, conditional=bool(projected_key and projected_key.conditional))
            elif kind == "AssignmentExpression" and node.get("operator") == "=":
                left = node.get("left") or {}
                _, field, conditional = facts.member(left)
                add(_role(field or name(left)), node.get("right"), node, conditional=conditional)
            elif kind == "BinaryExpression" and node.get("operator") == "+":
                parent = facts.parents.get(id(node), {})
                if parent.get("type") == "BinaryExpression" and parent.get("operator") == "+":
                    continue
                pending: list[Any] = [node]
                parts = []
                while pending:
                    facts.spend()
                    part = pending.pop()
                    if isinstance(part, dict) and part.get("type") == "BinaryExpression" and part.get("operator") == "+":
                        pending.extend([part.get("right"), part.get("left")])
                    else:
                        parts.append(part)
                for prefix, expression in zip(parts, parts[1:], strict=False):
                    projected = facts.project(prefix)
                    field_match = _FORM_FIELD.search(projected.value) if projected else None
                    if field_match is not None:
                        add(_role(field_match.group(1)), expression, node, conditional=bool(projected and projected.conditional))
            elif kind == "TemplateLiteral":
                quasis, expressions = node.get("quasis") or [], node.get("expressions") or []
                for quasi, expression in zip(quasis, expressions, strict=False):
                    facts.spend()
                    prefix = (quasi.get("value") or {}).get("cooked")
                    field_match = _FORM_FIELD.search(prefix) if isinstance(prefix, str) else None
                    if field_match is not None:
                        add(_role(field_match.group(1)), expression, node)
    except SyntaxBudgetExceeded as error:
        record_syntax_incomplete(context, str(error))
        return {}
    return {identifier: tuple(rows) for identifier, rows in output.items()}
