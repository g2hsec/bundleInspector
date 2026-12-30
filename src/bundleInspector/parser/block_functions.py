"""Function declarations inside a block of sloppy code (ECMAScript Annex B.3.2).

A function declared in a block belongs to that block. Browsers also give the surrounding function
(or script) a `var` of its name, which takes the function when the declaration is reached:

    { function load(u) { return fetch(u); } }
    load("/api/items");                          // sloppy code: a request; strict code: a ReferenceError

There is no such `var` in strict code, for an async or generator function, and where a `var` would
clash with a parameter or with a `let`, `const`, `class` or function on the way.
"""

from __future__ import annotations

from collections.abc import Iterable, Iterator
from typing import Any

Node = dict[str, Any]

_OTHER_CODE = frozenset({"FunctionExpression", "ArrowFunctionExpression", "ClassDeclaration", "ClassExpression"})
_SKIPPED_KEYS = frozenset({"loc", "range", "tokens", "comments"})


def block_function_vars(statements: Iterable[Any], parameters: Iterable[str] = ()) -> list[Node]:
    """The function declarations in blocks of one sloppy body that also bind a `var` of that body.

    ``statements`` are the statements of the function or script, ``parameters`` the names its
    parameters bind. A function declared directly in the body is bound there and not listed.
    """
    body = [item for item in _nodes(statements) if item.get("type") != "FunctionDeclaration"]
    names = frozenset(parameters).union(*map(_lexical_names, body))
    found: list[Node] = []
    # (code, the names a `var` declared in it would clash with)
    pending = [(statement, names) for statement in body]
    while pending:
        node, clashing = pending.pop()
        kind = node.get("type")
        if kind == "FunctionDeclaration":
            if (
                not node.get("async") and not node.get("generator")
                and not clashing.intersection(_pattern_names(node.get("id")))
            ):
                found.append(node)
            continue
        if kind in _OTHER_CODE:
            continue
        block = list(_nodes(_block_statements(node)))
        inner = clashing.union(*map(_lexical_names, block))
        if kind == "CatchClause" and (node.get("param") or {}).get("type") != "Identifier":
            # `catch (e) { var e }` is allowed, `catch ({e}) { var e }` is not.
            inner = inner.union(_pattern_names(node.get("param")))
        own = {id(item) for item in block if item.get("type") == "FunctionDeclaration"}
        # A function clashes with the names of the blocks around its own block.
        pending.extend((item, clashing) for item in block if id(item) in own)
        for key, value in node.items():
            if key in _SKIPPED_KEYS:
                continue
            for child in _nodes(value if isinstance(value, list) else (value,)):
                if child.get("type") == "SwitchCase":
                    pending.extend((item, inner) for item in _nodes(child.get("consequent")) if id(item) not in own)
                elif id(child) not in own:
                    pending.append((child, inner))
    return found


def _nodes(values: Any) -> Iterator[Node]:
    return (value for value in values or () if isinstance(value, dict))


def _block_statements(node: Node) -> Iterable[Any]:
    """The statements and loop heads whose lexical names belong to a node's own scope."""
    kind = node.get("type")
    if kind == "BlockStatement":
        return node.get("body") or ()
    if kind == "SwitchStatement":
        # The cases share one block.
        return [item for case in _nodes(node.get("cases")) for item in case.get("consequent") or ()]
    if kind in {"ForStatement", "ForInStatement", "ForOfStatement"}:
        return node.get("init"), node.get("left")
    return ()


def _lexical_names(statement: Node) -> set[str]:
    kind = statement.get("type")
    if kind in {"FunctionDeclaration", "ClassDeclaration"}:
        return _pattern_names(statement.get("id"))
    if kind == "VariableDeclaration" and statement.get("kind") != "var":
        return {name for item in _nodes(statement.get("declarations")) for name in _pattern_names(item.get("id"))}
    return set()


def _pattern_names(pattern: Any) -> set[str]:
    names: set[str] = set()
    pending = [pattern]
    while pending:
        node = pending.pop()
        if not isinstance(node, dict):
            continue
        kind = node.get("type")
        if kind == "Identifier":
            names.add(str(node.get("name") or ""))
        elif kind == "ObjectPattern":
            pending.extend(item.get("value") or item.get("argument") for item in _nodes(node.get("properties")))
        elif kind == "ArrayPattern":
            pending.extend(node.get("elements") or ())
        elif kind in {"AssignmentPattern", "RestElement"}:
            pending.append(node.get("left") or node.get("argument"))
    return names


def is_strict_body(statements: Iterable[Any]) -> bool:
    """Whether the directives at the start of a body contain `"use strict"`."""
    for statement in _nodes(statements):
        expression = statement.get("expression") or {}
        if statement.get("type") != "ExpressionStatement" or not isinstance(expression, dict):
            return False
        if expression.get("type") != "Literal" or not isinstance(expression.get("value"), str):
            return False
        if expression["value"] == "use strict":
            return True
    return False
