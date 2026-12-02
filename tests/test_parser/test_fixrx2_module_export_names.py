"""FIX-RX2 item 6 (R3-01): reserved words and strings as module export names parse completely.

tree-sitter-javascript keeps the reserved word ``default`` of an import/export specifier and of
``export * as`` as an anonymous keyword token. The specifier converters handed it to the generic
converter, which has no handler for it: every Rollup/Vite/esbuild chunk tail ``export{x as default}``
was retained as an unsupported node and the whole parse was PARTIAL on the hinted javascript and
jsx paths, while esprima reads the same module completely (local analyze lost what remote scan
found); ``export * as default from`` silently lost its exported name on every path. Each shape must
now be complete on every hint, with specifiers equal to the unhinted (esprima) parse and to ESTree:
``Identifier{name: "default"}``; a string module export name is a ``Literal``.
"""

from __future__ import annotations

from typing import Any

import pytest

from bundleInspector.parser import tree_sitter_backend
from bundleInspector.parser.js_parser import parse_js

_HINTS = ["javascript", "jsx", "typescript", "tsx"]

# The R3-01 shapes and the Vite chunk tail; esprima 4.0.1 parses each of them, so the unhinted
# parse is the esprima oracle.
ESPRIMA_SHAPES = {
    "export_as_default": "const m=1;export{m as default};",
    "export_two_as_default": "const n=1,m=2;export{n as a,m as default};",
    "reexport_default": 'export{default}from"./x.js";',
    "reexport_default_as": 'export{default as Foo}from"./Foo.js";',
    "import_default_as": 'import{default as x}from"./x.js";x();',
    "vite_chunk_tail": 'const r={render(){return 1}};export{r as default};',
}
# ES2020/ES2022 names esprima 4.0.1 rejects (the unhinted path takes the structural backend).
STRUCTURAL_SHAPES = {
    "export_as_string": 'const x=1;export{x as "a-b"};',
    "import_string_as": 'import{"a-b" as y}from"./y.js";y();',
    "reexport_string": 'export{"a-b" as c}from"./z.js";',
    "reexport_string_to_string": 'export{"a-b" as "c-d"}from"./z.js";',
    "namespace_export_default": 'export*as default from"./m.js";',
    "namespace_export_string": 'export*as"ns-x"from"./m.js";',
}
SHAPES = {**ESPRIMA_SHAPES, **STRUCTURAL_SHAPES}


def _module_names(ast: dict[str, Any]) -> list[tuple[Any, ...]]:
    """(declaration, specifier, field, type, name, value, raw, range) of every module name."""
    names: list[tuple[Any, ...]] = []
    for node in ast.get("body") or []:
        if node.get("type") not in {
            "ImportDeclaration",
            "ExportNamedDeclaration",
            "ExportAllDeclaration",
        }:
            continue
        holders = [(node.get("type"), node)] + [
            (spec.get("type"), spec) for spec in node.get("specifiers") or []
        ]
        for holder_type, holder in holders:
            for field in ("imported", "local", "exported"):
                value = holder.get(field)
                if isinstance(value, dict):
                    names.append(
                        (
                            node.get("type"),
                            holder_type,
                            field,
                            value.get("type"),
                            value.get("name"),
                            value.get("value"),
                            value.get("raw"),
                            tuple(value.get("range") or ()),
                        )
                    )
    return names


@pytest.mark.parametrize("hint", _HINTS)
@pytest.mark.parametrize("name", sorted(SHAPES))
def test_module_export_names_parse_completely_on_every_hint(name: str, hint: str) -> None:
    result = parse_js(SHAPES[name], language_hint=hint)

    assert result.success
    assert result.partial is False, result.errors
    assert result.ast is not None
    assert not result.ast.get("partial")
    assert result.capability_gaps == ()


@pytest.mark.parametrize("hint", _HINTS)
@pytest.mark.parametrize("name", sorted(SHAPES))
def test_module_export_names_equal_the_unhinted_parse(name: str, hint: str) -> None:
    unhinted = parse_js(SHAPES[name])
    hinted = parse_js(SHAPES[name], language_hint=hint)

    expected_parser = "esprima" if name in ESPRIMA_SHAPES else "tree-sitter-javascript"
    assert unhinted.parser_used == expected_parser
    assert hinted.ast is not None and unhinted.ast is not None
    assert _module_names(hinted.ast) == _module_names(unhinted.ast)
    assert _module_names(hinted.ast)


@pytest.mark.parametrize("hint", ["javascript", "jsx"])
def test_module_export_names_follow_estree(hint: str) -> None:
    def names(source: str) -> list[tuple[Any, ...]]:
        result = parse_js(source, language_hint=hint)
        assert result.ast is not None and result.partial is False
        return [entry[1:] for entry in _module_names(result.ast)]

    assert names("const m=1;export{m as default};") == [
        ("ExportSpecifier", "local", "Identifier", "m", None, None, (17, 18)),
        ("ExportSpecifier", "exported", "Identifier", "default", None, None, (22, 29)),
    ]
    assert names('import{default as x}from"./x.js";') == [
        ("ImportSpecifier", "imported", "Identifier", "default", None, None, (7, 14)),
        ("ImportSpecifier", "local", "Identifier", "x", None, None, (18, 19)),
    ]
    assert names('export{default}from"./x.js";') == [
        ("ExportSpecifier", "local", "Identifier", "default", None, None, (7, 14)),
        ("ExportSpecifier", "exported", "Identifier", "default", None, None, (7, 14)),
    ]
    assert names('const x=1;export{x as "a-b"};') == [
        ("ExportSpecifier", "local", "Identifier", "x", None, None, (17, 18)),
        ("ExportSpecifier", "exported", "Literal", None, "a-b", '"a-b"', (22, 27)),
    ]
    assert names('export*as default from"./m.js";') == [
        ("ExportAllDeclaration", "exported", "Identifier", "default", None, None, (10, 17)),
    ]
    assert names('export*as"ns-x"from"./m.js";') == [
        ("ExportAllDeclaration", "exported", "Literal", None, "ns-x", '"ns-x"', (9, 15)),
    ]


# Reserved words in the other name positions: the grammar aliases them to name nodes the
# converters know (property identifiers, labels, meta properties). Complete on every hint, and,
# where esprima 4.0.1 parses the source, the same names at the same ranges.
KEYWORD_NAME_SOURCES = {
    "member_names": "o.default;o.class;o.if;o.new.delete;",
    "object_keys_methods_accessors": "var p={default:1,if:2,class(){},get new(){return 1},set in(v){}};",
    "pattern_keys": "var {default:d,if:i}=o;",
    "class_members": "class A{default(){}static if(){}get class(){return 1}}",
    "labels_and_jumps": "outer:for(;;){inner:while(1){break outer;continue inner;}}",
    "new_target": "function F(){return new.target}",
    "contextual_identifiers": "var async=1,of=2,get=3,set=4;async=of+get+set;",
}


def _names(ast: Any) -> list[tuple[Any, ...]]:
    found: list[tuple[Any, ...]] = []
    pending = [ast]
    while pending:
        current = pending.pop()
        if isinstance(current, list):
            pending.extend(reversed(current))
        elif isinstance(current, dict):
            if current.get("type") in {"Identifier", "PrivateIdentifier"}:
                found.append((current.get("type"), current.get("name"), tuple(current.get("range") or ())))
            for key, value in current.items():
                if key not in {"loc", "range"} and isinstance(value, (dict, list)):
                    pending.append(value)
    return sorted(found, key=lambda item: (item[2], item[1] or ""))


@pytest.mark.parametrize("hint", _HINTS)
@pytest.mark.parametrize("name", sorted(KEYWORD_NAME_SOURCES))
def test_reserved_words_in_other_name_positions_match_esprima(name: str, hint: str) -> None:
    source = KEYWORD_NAME_SOURCES[name]
    hinted = parse_js(source, language_hint=hint)
    unhinted = parse_js(source)

    assert hinted.partial is False, hinted.errors
    assert unhinted.parser_used == "esprima"
    assert _names(hinted.ast) == _names(unhinted.ast)


@pytest.mark.parametrize("hint", ["javascript", "jsx"])
def test_import_meta_and_private_names_are_complete(hint: str) -> None:
    result = parse_js(
        "class A{#delete=1;m(){return this.#delete}}const u=import.meta.url;o?.default;",
        language_hint=hint,
    )

    assert result.partial is False, result.errors
    meta = [
        node
        for node in _walk(result.ast)
        if node.get("type") == "MetaProperty"
    ]
    assert [(node["meta"]["name"], node["property"]["name"]) for node in meta] == [("import", "meta")]


def _walk(ast: Any) -> list[dict[str, Any]]:
    nodes: list[dict[str, Any]] = []
    pending = [ast]
    while pending:
        current = pending.pop()
        if isinstance(current, list):
            pending.extend(current)
        elif isinstance(current, dict):
            nodes.append(current)
            pending.extend(
                value
                for key, value in current.items()
                if key not in {"loc", "range"} and isinstance(value, (dict, list))
            )
    return nodes


@pytest.mark.parametrize(
    "source",
    [
        pytest.param("const x=1;export{x as new};", id="export_as_new"),
        pytest.param('import{if as i}from"./k.js";i();', id="import_if_as"),
    ],
)
def test_reserved_words_the_javascript_grammar_rejects_are_a_disclosed_syntax_error(
    source: str,
) -> None:
    # Only `default` is accepted by tree-sitter-javascript 0.25.0 in a specifier; any other
    # reserved word is a grammar ERROR there (the TypeScript grammars and esprima accept it). The
    # JavaScript-grammar projection must say so honestly - a syntax-error partial, never a silently
    # wrong complete AST. Since FIX-RX3 the hinted parse then takes the complete result of the
    # unhinted chain (what remote `scan` parses) and discloses the fallback on the AST.
    prepared = tree_sitter_backend.prepare_tree_sitter(source, language_hint="javascript")
    assert isinstance(prepared, tree_sitter_backend.TreeSitterPreparation)
    assert prepared.syntax_error is True
    grammar_projection = prepared.convert()

    assert grammar_projection.partial is True
    assert any("ERROR" in error for error in grammar_projection.errors)
    assert not any(
        "Unsupported Tree-sitter runtime node" in error for error in grammar_projection.errors
    )
    assert parse_js(source, language_hint="typescript").partial is False
    unhinted = parse_js(source)
    assert unhinted.partial is False
    hinted = parse_js(source, language_hint="javascript")
    assert hinted.partial is False
    assert hinted.parser_used == unhinted.parser_used
    assert hinted.ast is not None
    assert hinted.ast["parse_completeness"]["hinted_fallback"] == {
        "requested_language": "javascript",
        "reason": "hinted_syntax_error",
        "outcome": "unhinted_complete",
        "backend": unhinted.parser_used,
    }
