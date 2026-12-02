"""Await's operand remains a complete expression in the JavaScript grammar."""

from __future__ import annotations

import pytest

from bundleInspector.parser import tree_sitter_backend as backend
from tests.test_parser.test_tree_sitter_backend import _iter_nodes


@pytest.mark.parametrize("hint", [None, "javascript", "jsx", "typescript", "tsx"])
@pytest.mark.parametrize(
    "source",
    [
        "async function run(){await (()=>{throw 1})()}",
        "const run=async function(){return await (fn)() + 1};",
        "const run=async()=>await (fn)().value;",
        "const value={async run(){return await (a,b)()}};",
        "class Value{async run(){await (fn)()['value']}}",
        "async function* run(){yield await (fn)()}",
        "const emoji='💡';async function run(){return await (fn)()}",
        "async function run(){const view=<span/>;return await (()=>view)()}",
        "async function run(){return {[await (fn)()](){}}}",
    ],
)
def test_async_parenthesized_operand_is_not_a_call_to_await(source, hint):
    result = backend.parse_tree_sitter(source, language_hint=hint)
    assert result is not None and result.success and result.ast is not None
    # TypeScript without JSX cannot parse the deliberately JSX-only fixture.
    if hint == "typescript" and "<span/>" in source:
        assert result.partial
        return
    assert not result.partial, result.errors
    nodes = _iter_nodes(result.ast)
    awaits = [node for node in nodes if node.get("type") == "AwaitExpression"]
    assert len(awaits) == 1
    argument = awaits[0]["argument"]
    assert argument["type"] in {"CallExpression", "MemberExpression"}
    assert source[awaits[0]["range"][0] : awaits[0]["range"][1]].startswith("await (")
    assert not [node for node in nodes if node.get("type") == "Identifier" and node.get("name") == "await"]


@pytest.mark.parametrize("hint", [None, "javascript", "jsx"])
def test_ordinary_await_identifier_outside_async_function_is_preserved(hint):
    source = "function ordinary(await){return await(1)}async function run(){await (()=>1)()}"
    result = backend.parse_tree_sitter(source, language_hint=hint)
    assert result is not None and result.success and result.ast is not None
    assert not result.partial, result.errors
    ordinary, asynchronous = result.ast["body"]
    assert ordinary["params"][0]["name"] == "await"
    assert ordinary["body"]["body"][0]["argument"]["callee"]["name"] == "await"
    assert asynchronous["body"]["body"][0]["expression"]["type"] == "AwaitExpression"


def test_non_async_nested_function_does_not_inherit_await_keyword_context():
    source = "async function outer(){function inner(await){return await(1)}return inner(x=>x)}"
    result = backend.parse_tree_sitter(source, language_hint="javascript")
    assert result is not None and result.ast is not None and not result.partial
    nodes = _iter_nodes(result.ast)
    assert not [node for node in nodes if node.get("type") == "AwaitExpression"]
    assert len([node for node in nodes if node.get("type") == "Identifier" and node.get("name") == "await"]) == 2


def test_ambiguous_await_remains_partial_when_alternate_grammar_cannot_parse(monkeypatch):
    original = backend._get_language
    attempts = 0

    def language(name):
        nonlocal attempts
        if name == "tsx":
            attempts += 1
            if attempts > 1:
                raise RuntimeError("authored alternate parse failure")
        return original(name)

    monkeypatch.setattr(backend, "_get_language", language)
    result = backend.parse_tree_sitter("async function run(){await (()=>1)()}")
    assert result is not None and result.ast is not None and result.partial
    assert "ambiguous_await_projection" in result.capability_gaps
    assert result.ast["body"][0]["type"] == "TreeSitterUnknownNode"
