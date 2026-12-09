"""Describe document-dependent URL definitions in a local source file."""

from __future__ import annotations

import json
import re
from collections.abc import Iterator
from itertools import islice
from typing import TYPE_CHECKING, Any

from bundleInspector.core.url_program import evaluate_url, resolve_document_url
from bundleInspector.rules.base import AnalysisContext
from bundleInspector.rules.source_syntax import (
    SourceSyntax,
    SyntaxBudgetExceeded,
    name,
    record_syntax_incomplete,
    source_syntax,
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
    from bundleInspector.rules.engine import RuleEngine

Program = dict[str, Any]
_GLOBALS = {"window", "globalThis", "self", "document", "location"}
_PARTS = {"href", "protocol", "host", "hostname", "port", "origin", "pathname", "search", "hash"}
_COMPARE = {">": "gt", ">=": "ge", "<": "lt", "<=": "le", "===": "eq", "!==": "ne"}
_OPERATORS = {value: op for op, value in _COMPARE.items()}
_NUMERIC_OPS = {"num", "len", "indexOf", "lastIndexOf", "add", "sub"}
_BASE_NAME = re.compile("base|url|root|endpoint|api|server|host|origin", re.I)


def _member(node: Program) -> str:
    key = node.get("property") or {}
    if node.get("optional") or (node.get("computed") and key.get("type") != "Literal"):
        return ""
    return name(key)


def _path(node: Program) -> tuple[Program, tuple[str, ...]]:
    keys: list[str] = []
    while node.get("type") == "MemberExpression" and len(keys) < 16:
        key = _member(node)
        if not key:
            return {}, ()
        keys.append(key)
        node = node.get("object") or {}
    if node.get("type") != "Identifier":
        return {}, ()
    return node, (name(node), *reversed(keys))


def _compile(root: Program, syntax: SourceSyntax) -> Program | None:
    remaining = 256
    text_budget = 8192
    has_location = False

    def visit(node: Program, depth: int = 0) -> Program:
        nonlocal remaining, text_budget, has_location
        remaining -= 1
        if remaining < 0 or depth > 40 or not isinstance(node, dict) or node.get("optional"):
            raise ValueError
        syntax.spend()
        kind = node.get("type")

        def child(value: Program) -> Program:
            return visit(value, depth + 1)

        if kind == "Literal":
            value = node.get("value")
            if type(value) is str and len(value) <= text_budget:
                text_budget -= len(value)
                return {"op": "lit", "text": value}
            if type(value) is int and abs(value) < 2**53:
                return {"op": "num", "value": value}
        if kind == "UnaryExpression" and node.get("operator") in {"+", "-"}:
            arg = child(node["argument"])
            if arg["op"] == "num":
                return {
                    "op": "num",
                    "value": -arg["value"] if node["operator"] == "-" else arg["value"],
                }
        if kind in {"Identifier", "MemberExpression"}:
            symbol, path = _path(node)
            if path and path[0] in _GLOBALS:
                if syntax.scopes[id(symbol)].owner(path[0]) is not None or syntax.has_direct_write(
                    node
                ):
                    raise ValueError
                if path in {("document", "URL"), ("document", "documentURI")}:
                    has_location = True
                    return {"op": "loc", "part": "href"}
                if path in {("window", "origin"), ("self", "origin")}:
                    has_location = True
                    return {"op": "loc", "part": "origin"}
                if (
                    path[-2:-1] == ("location",)
                    and path[-1] in _PARTS
                    and (len(path) == 2 or (len(path) == 3 and path[0] != "location"))
                ):
                    has_location = True
                    return {"op": "loc", "part": path[-1]}
            if kind == "Identifier" and path and path[0] not in _GLOBALS:
                initializer = syntax.initializer(node)
                if initializer:
                    return child(initializer)
            if kind == "MemberExpression":
                if _member(node) == "length":
                    return {"op": "len", "of": child(node["object"])}
                key = (node.get("property") or {}).get("value")
                if node.get("computed") and type(key) is int and key >= 0:
                    return {"op": "index", "index": key, "of": child(node["object"])}
        if kind == "BinaryExpression":
            operator = node["operator"]
            left, right = child(node["left"]), child(node["right"])
            if (
                operator in {"+", "-"}
                and left["op"] in _NUMERIC_OPS
                and right["op"] in _NUMERIC_OPS
            ):
                return {"op": "add" if operator == "+" else "sub", "left": left, "right": right}
            if operator == "+":
                items: list[Program] = []
                for part in (left, right):
                    items.extend(part["items"] if part["op"] == "concat" else [part])
                return {"op": "concat", "items": items}
            if operator in _COMPARE:
                return {"op": _COMPARE[operator], "left": left, "right": right}
        if kind == "TemplateLiteral":
            items = []
            for i, quasi in enumerate(node["quasis"]):
                value = quasi["value"]["cooked"]
                if type(value) is not str or len(value) > text_budget:
                    raise ValueError
                text_budget -= len(value)
                if value:
                    items.append({"op": "lit", "text": value})
                if i < len(node["expressions"]):
                    items.append(child(node["expressions"][i]))
            return {"op": "concat", "items": items}
        if kind == "ConditionalExpression":
            return {
                "op": "cond",
                "test": child(node["test"]),
                "then": child(node["consequent"]),
                "else": child(node["alternate"]),
            }
        if kind == "CallExpression":
            callee = node.get("callee") or {}
            if callee.get("type") != "MemberExpression":
                raise ValueError
            method, args = _member(callee), node.get("arguments", [])
            receiver = child(callee["object"])
            if method in {
                "substring",
                "slice",
                "substr",
                "indexOf",
                "lastIndexOf",
                "startsWith",
                "endsWith",
                "includes",
            }:
                if len(args) <= 2:
                    return {"op": method, "of": receiver, "args": [child(arg) for arg in args]}
            if method == "split" and len(args) == 1:
                sep = child(args[0])
                if sep["op"] == "lit" and sep["text"]:
                    return {"op": "split", "of": receiver, "sep": sep["text"]}
            if method == "replace" and len(args) == 2:
                pattern = args[0].get("regex")
                if pattern is None:
                    first = child(args[0])
                    if first["op"] != "lit":
                        raise ValueError
                    pattern = first["text"]
                elif (
                    isinstance(pattern, dict)
                    and isinstance(pattern.get("pattern"), str)
                    and isinstance(pattern.get("flags", ""), str)
                    and len(pattern["pattern"]) <= 1024
                ):
                    pattern = {"regex": pattern.get("pattern"), "flags": pattern.get("flags", "")}
                else:
                    raise ValueError
                second = child(args[1])
                if second["op"] == "lit":
                    return {
                        "op": "replace",
                        "of": receiver,
                        "pattern": pattern,
                        "with": second["text"],
                    }
            if method in {"toLowerCase", "toUpperCase"} and not args:
                return {"op": "lower" if method == "toLowerCase" else "upper", "of": receiver}
        raise ValueError

    try:
        compiled = visit(root)
        return compiled if has_location else None
    except (IndexError, KeyError, ValueError, TypeError):
        return None


def _display(p: Program) -> str:
    op = p["op"]
    if op == "loc":
        return f"location.{p['part']}"
    if op == "lit":
        return json.dumps(p["text"], ensure_ascii=False)
    if op == "num":
        return str(p["value"])
    if op in {"add", "sub"}:
        sign = "+" if op == "add" else "-"
        return f"({_display(p['left'])} {sign} {_display(p['right'])})"
    if op in _OPERATORS:
        return f"{_display(p['left'])} {_OPERATORS[op]} {_display(p['right'])}"
    if op == "cond":
        return f"({_display(p['test'])} ? {_display(p['then'])} : {_display(p['else'])})"
    if op == "concat":
        return " + ".join(_display(item) for item in p["items"])
    base = _display(p["of"])
    if op == "len":
        return base + ".length"
    if op == "index":
        return f"{base}[{p['index']}]"
    if op == "split":
        return f"{base}.split({json.dumps(p['sep'])})"
    if "args" in p:
        return f"{base}.{op}(" + ", ".join(_display(arg) for arg in p["args"]) + ")"
    if op == "replace":
        pattern = p["pattern"]
        if pattern == {"regex": r"^\/|\/$", "flags": "g"} and p["with"] == "":
            return base + '|trim("/")'
        text = (
            json.dumps(pattern)
            if isinstance(pattern, str)
            else "/" + pattern["regex"] + "/" + pattern["flags"]
        )
        return f"{base}.replace({text}, {json.dumps(p['with'])})"
    return base + (".toLowerCase()" if op == "lower" else ".toUpperCase()")


def _variants(p: Program) -> Iterator[tuple[str, tuple[tuple[str, bool], ...]]]:
    op = p["op"]
    if op == "cond":
        condition = _display(p["test"])
        for key, truth in (("then", True), ("else", False)):
            for text, choices in _variants(p[key]):
                yield text, ((condition, truth), *choices)
    elif op == "concat":
        rows: list[tuple[str, tuple[tuple[str, bool], ...]]] = [("", ())]
        for item in p["items"]:
            parts = list(islice(_variants(item), 9))
            rows = list(
                islice(((left + right, a + b) for left, a in rows for right, b in parts), 9)
            )
        yield from rows
    else:
        yield (p["text"] if op == "lit" else "${" + _display(p) + "}"), ()


def _template(p: Program) -> str:
    if p["op"] == "concat":
        return "".join(_template(item) for item in p["items"])
    if p["op"] == "cond":
        true_text = _template(p["then"])
        if true_text == '${location.pathname|trim("/")}/' and _template(p["else"]) == "":
            return "${contextPath}"
        return "${" + _display(p) + "}"
    return p["text"] if p["op"] == "lit" else "${" + _display(p) + "}"


def _normalize(template: str) -> str:
    return template.replace("${location.protocol}//${location.host}", "${location.origin}")


def _definitions(syntax: SourceSyntax) -> Iterator[tuple[Program, Program]]:
    for kind, target_key, value_key in (
        ("VariableDeclarator", "id", "init"),
        ("AssignmentExpression", "left", "right"),
        ("Property", "key", "value"),
    ):
        for node in syntax.nodes_by_type.get(kind, []):
            syntax.spend()
            if (kind == "AssignmentExpression" and node.get("operator") != "=") or (
                kind == "Property" and (node.get("computed") or node.get("kind") != "init")
            ):
                continue
            if node.get(target_key) and node.get(value_key):
                yield node[target_key], node[value_key]


def annotate_local_urls(
    ir: IntermediateRepresentation,
    context: AnalysisContext,
    findings: list[Finding],
    page_url: str | None,
    engine: RuleEngine,
) -> None:
    if page_url:
        for finding in findings:
            value = finding.extracted_value
            if (
                finding.value_type != "api_endpoint"
                or "{" in value
                or "}" in value
                or "decoded_payload" in finding.metadata
            ):
                continue
            endpoint_url = resolve_document_url(value, page_url)
            if endpoint_url:
                literal = bool(re.match(r"^https?://", value, re.I))
                finding.metadata["url_resolution"] = {
                    "template": value,
                    "resolution": "exact" if literal else "page_relative",
                    "absolute": [
                        {
                            "url": endpoint_url,
                            "page_url": page_url,
                            "basis": "literal" if literal else "page_url",
                            "confidence": "high",
                            "target_ids": [],
                        }
                    ],
                    "absolute_total": 1,
                }
    if not any(
        word in context.source_content
        for word in ("location", ".origin", "document.URL", "document.documentURI")
    ):
        return
    syntax = source_syntax(ir, context)
    if syntax is None:
        return
    definitions: list[Finding] = []
    try:
        for target, expr in _definitions(syntax):
            _, path = _path(target)
            if not path:
                continue
            program = _compile(expr, syntax)
            if not program:
                continue
            template = _normalize(_template(program))
            if "location." not in template or (
                "/" not in template and not _BASE_NAME.search(path[-1])
            ):
                continue
            choices = list(islice(_variants(program), 9))
            variants = [
                {
                    "id": f"V{i}",
                    "condition": " && ".join(c if v else f"!({c})" for c, v in tests),
                    "template": _normalize(text),
                }
                for i, (text, tests) in enumerate(choices[:8], 1)
            ]
            if len(choices) > 8:
                record_syntax_incomplete(context, "location_variants_truncated")
            selected: list[bool] = []
            concrete = evaluate_url(program, page_url, branches=selected) if page_url else None
            absolute: list[dict[str, Any]] = []
            if concrete:
                item: dict[str, Any] = {
                    "url": concrete,
                    "basis": "page_location",
                    "page_url": page_url,
                    "confidence": "high",
                    "target_ids": [],
                }
                for variant, (_, tests) in zip(variants, choices, strict=False):
                    if tests and [v for _, v in tests] == selected:
                        item["condition"] = variant["id"]
                        break
                absolute.append(item)
            # Expression evaluation describes the built-in Location and string methods.
            # An unimplemented operation remains symbolic in the report.
            confidence = Confidence.MEDIUM if page_url and not concrete else Confidence.HIGH
            start = (target.get("loc") or {}).get("start", {})
            line, col = start.get("line", 1), start.get("column", 0)
            snippet, lines = context.get_snippet(line, column=col)
            definitions.append(
                Finding(
                    rule_id="endpoint-extractor",
                    value_type="base_url",
                    category=Category.ENDPOINT,
                    severity=Severity.INFO,
                    confidence=confidence,
                    title="Document-based URL definition",
                    extracted_value=template,
                    evidence=Evidence(
                        file_url=context.file_url,
                        file_hash=context.file_hash,
                        line=line,
                        column=col,
                        snippet=snippet,
                        snippet_lines=lines,
                        snippet_column_offset=context.snippet_column_offset(line, col),
                        snippet_column_utf16=context.snippet_uses_utf16(line, col),
                    ),
                    metadata={
                        "definition_target": ".".join(path),
                        "is_first_party": context.is_first_party,
                        "url_resolution": {
                            "template": template,
                            "resolution": "location",
                            "program": program,
                            "variants": variants,
                            "variants_truncated": len(choices) > 8,
                            "absolute": absolute,
                            "absolute_total": len(absolute),
                        },
                    },
                )
            )
    except SyntaxBudgetExceeded as error:
        record_syntax_incomplete(context, str(error))
    finally:
        findings.extend(engine._apply_confidence_threshold(definitions, context))
