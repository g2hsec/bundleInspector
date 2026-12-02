"""WP-I I-11 (PARSE-01): prefix operators over TypeScript generic calls.

tree-sitter-typescript parses ``await client.post<void>(url, body)`` as a call whose callee is
``await client.post`` (and likewise ``!f<T>(x)``, ``typeof f<T>(x)``, ...): the prefix operator is
attached to the callee of every call that carries type arguments, also when further members or calls
are chained on that call. TypeScript applies the operator to the whole call/member chain. The ESTree
projection must therefore be ``AwaitExpression(CallExpression(...))`` exactly as for the same call
without type arguments, while every parenthesized or non-chain boundary keeps its own meaning.
"""

from __future__ import annotations

from typing import Any

import pytest

from bundleInspector.parser import tree_sitter_backend
from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.parser.tree_sitter_backend import LanguageHint

pytestmark = pytest.mark.skipif(
    not tree_sitter_backend.tree_sitter_available(),
    reason="tree-sitter grammars are not installed",
)

_IGNORED = {"range", "loc", "start", "end", "tsSyntax"}


def _shape(node: Any) -> Any:
    """Structure without positions or TypeScript wrapper annotations."""
    if isinstance(node, dict):
        return {
            key: _shape(value)
            for key, value in node.items()
            if key not in _IGNORED and not key.startswith("_")
        }
    if isinstance(node, list):
        return [_shape(item) for item in node]
    return node


def _expression(source: str, hint: LanguageHint | None = "typescript") -> dict[str, Any]:
    result = parse_js(source, language_hint=hint)
    assert result.success and result.ast is not None
    assert str(result.parser_used).startswith("tree-sitter-")
    body = result.ast["body"]
    statement = body[-1]
    if statement["type"] == "ExpressionStatement":
        return statement["expression"]
    function_body = statement["body"]["body"]
    return function_body[-1]["expression"]


def _in_async(expression: str) -> str:
    return f"async function run() {{ {expression}; }}"


@pytest.mark.parametrize("hint", ["typescript", "tsx", None])
def test_await_applies_to_the_generic_call_not_to_its_callee(hint: LanguageHint | None) -> None:
    generic = _expression(_in_async("await client.post<void>(url, body)"), hint)
    # Without a hint the plain call is valid JavaScript (esprima); compare with the same grammar.
    plain = _expression(_in_async("await client.post(url, body)"), hint or "typescript")

    assert generic["type"] == "AwaitExpression"
    assert generic["argument"]["type"] == "CallExpression"
    assert generic["argument"]["callee"]["type"] == "MemberExpression"
    assert _shape(generic) == _shape(plain)


def test_repaired_positions_match_the_non_generic_projection() -> None:
    source = _in_async("await client.post<void>(url, body)")
    expression = _expression(source)
    call = expression["argument"]
    await_start = source.index("await")
    call_start = source.index("client")
    call_end = source.index("(url, body)") + len("(url, body)")

    assert expression["range"] == [await_start, call_end]
    assert call["range"] == [call_start, call_end]
    assert call["callee"]["range"] == [call_start, source.index("<void>")]
    assert expression["loc"]["start"]["column"] == await_start
    assert call["loc"]["start"]["column"] == call_start


@pytest.mark.parametrize(
    "generic,plain",
    [
        ("await a.b<T>(x).then(y)", "await a.b(x).then(y)"),
        ("await a.b<T>(x).c<U>(y)", "await a.b(x).c(y)"),
        ("await f<T>(a)[0]", "await f(a)[0]"),
        ("await f<T>(a)?.x", "await f(a)?.x"),
        ("await a?.b<T>(x)", "await a?.b(x)"),
        ("await f<T>(a)<U>(b)", "await f(a)(b)"),
        ("await f<T>(a)`t`", "await f(a)`t`"),
        ("await f<T>(a)!.x", "await f(a)!.x"),
        ("await f<T>(a)!(b)", "await f(a)!(b)"),
        ("await await f<T>(a)", "await await f(a)"),
        ("!await f<T>(a)", "!await f(a)"),
        ("await (f)<T>(a)", "await (f)(a)"),
    ],
)
def test_the_operator_wraps_the_whole_postfix_chain(generic: str, plain: str) -> None:
    assert _shape(_expression(_in_async(generic))) == _shape(_expression(_in_async(plain)))


@pytest.mark.parametrize("operator", ["!", "-", "+", "~", "typeof ", "void ", "delete "])
def test_unary_operators_apply_to_the_generic_call(operator: str) -> None:
    generic = _expression(f"x = {operator}f<T>(a)")["right"]
    plain = _expression(f"x = {operator}f(a)")["right"]

    assert generic["type"] == "UnaryExpression"
    assert generic["operator"] == operator.strip()
    assert generic["argument"]["type"] == "CallExpression"
    assert _shape(generic) == _shape(plain)


@pytest.mark.parametrize(
    "generic,plain",
    [
        ("await f<T>(a) + 1", "await f(a) + 1"),
        ("(await f<T>(a)).x", "(await f(a)).x"),
        ("await f<T>(a) as X", "await f(a) as X"),
        ("x = await f<T>(a), g()", "x = await f(a), g()"),
        ("y = !f<T>(a) && g<U>(b)", "y = !f(a) && g(b)"),
    ],
)
def test_the_repair_stops_at_every_non_chain_boundary(generic: str, plain: str) -> None:
    assert _shape(_expression(_in_async(generic))) == _shape(_expression(_in_async(plain)))


@pytest.mark.parametrize(
    "source",
    [
        "(await f)<T>(a)",  # the parenthesized awaited value is the callee
        "(!f)<T>(a)",
    ],
)
def test_a_parenthesized_prefix_callee_keeps_its_meaning(source: str) -> None:
    expression = _expression(_in_async(source))

    assert expression["type"] == "CallExpression"
    assert expression["callee"]["type"] in {"AwaitExpression", "UnaryExpression"}


def test_calls_without_type_arguments_and_javascript_are_unchanged() -> None:
    assert _expression(_in_async("await f(a)"))["type"] == "AwaitExpression"
    # In JavaScript `f<T>(a)` is two comparisons; no type arguments exist to repair.
    comparison = _expression("async function run() { await f<T>(a); }", "javascript")
    assert comparison["type"] == "BinaryExpression"


def test_the_converter_keeps_no_repair_state_after_conversion() -> None:
    import tree_sitter

    source = _in_async("await a.b<T>(x).then(y); z = !f<U>(w)")
    root = tree_sitter.Parser(tree_sitter_backend._get_language("typescript")).parse(
        source.encode("utf-8")
    ).root_node
    converter = tree_sitter_backend._ESTreeConverter(source)
    program = converter.convert_root(root)

    assert program["type"] == "Program"
    assert converter._chain_start_bytes == {}
    assert converter._chain_prefixes == {}
    assert not converter.partial


def test_ir_sees_the_awaited_generic_request_call() -> None:
    source = (
        "async function save(body: Payload) {\n"
        "  await client.post<void>('/api/users', body);\n"
        "}\n"
    )
    result = parse_js(source, language_hint="typescript")
    assert result.success and result.ast is not None
    ir = build_ir(result.ast, "save.ts", "h")

    calls = [call for call in ir.function_calls if call.full_name == "client.post"]
    assert len(calls) == 1
    assert calls[0].line == 2


def test_recovery_trees_keep_the_grammar_projection() -> None:
    # A syntax error inside the generic call: no repair is attempted on an error subtree.
    result = parse_js(_in_async("await client.post<void>(url,"), language_hint="typescript")

    assert result.ast is not None
    assert result.partial is True
