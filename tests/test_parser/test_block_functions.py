"""Which functions declared in a block sloppy code can also read outside it, as Node does."""

from __future__ import annotations

import pytest

from bundleInspector.parser.block_functions import block_function_vars, is_strict_body
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.parser.tree_sitter_backend import parse_tree_sitter
from tests.fixtures.node_requests import script_requests_in_node

# Bodies after which `f` is, or is not, the function a block declares.
BODIES = [
    "{function f(){}}",
    "if(1)function f(){}",
    "if(1){function f(){}}else{function f(){}}",
    "{function f(){}{function f(){}}}",
    "a:{function f(){}}",
    "switch(1){case 1:function f(){} break;default:{function f(){}}}",
    "switch(1){case 1:let g;case 2:{function f(){}}}",
    "try{throw 1}catch(f){{function f(){}}}",
    "for(let g of [1]){function f(){}}",
    "var f;{function f(){}}",
    # A `var f` in the block would clash with another `f` on the way.
    "{let f;{function f(){}}}",
    "{class f{} {function f(){}}}",
    "{const [f]=[1];{function f(){}}}",
    "{const {a:f=1}={};{function f(){}}}",
    "switch(1){case 1:let f;case 2:{function f(){}}}",
    "for(let f of [1]){{function f(){}}}",
    "for(let f=0;f<1;f++){function f(){}}",
    "try{throw {}}catch({f}){{function f(){}}}",
    # Only plain functions of this body.
    "{async function f(){}}",
    "{function* f(){}}",
    "(function(){{function f(){}}})()",
    "var g=()=>{{function f(){}}};g()",
    "({m(){{function f(){}}}}).m()",
]


@pytest.mark.parametrize("backend", ["esprima", "tree-sitter"])
def test_block_functions_that_the_code_around_them_reads(backend: str) -> None:
    kinds = script_requests_in_node([f"{body};fetch(typeof f)" for body in BODIES])
    found = {}
    for body in BODIES:
        parsed = parse_js(body) if backend == "esprima" else parse_tree_sitter(body, language_hint="javascript")
        assert parsed.success and parsed.ast is not None, body
        found[body] = "f" in {item["id"]["name"] for item in block_function_vars(parsed.ast["body"])}
    assert found == {body: kind == ["function"] for body, kind in zip(BODIES, kinds, strict=True)}
    assert any(found.values()) and not all(found.values())


def test_names_bound_by_the_body_itself() -> None:
    def names(source: str, *parameters: str) -> list[str]:
        parsed = parse_js(source)
        assert parsed.ast is not None
        return sorted(item["id"]["name"] for item in block_function_vars(parsed.ast["body"], parameters))

    assert names("{function f(){} function g(){}}") == ["f", "g"]
    assert names("{function f(){} function g(){}}", "f") == ["g"]
    # A function of the body is a `var` too, a `let` is not.
    assert names("function f(){} {function f(){}}") == ["f"]
    assert names("let f;{function f(){}}") == []


@pytest.mark.parametrize(("source", "strict"), [
    ('"use strict";x()', True),
    ('"a";"use strict";x()', True),
    ('x();"use strict"', False),
    ("x()", False),
    ("", False),
])
def test_strict_directives(source: str, strict: bool) -> None:
    parsed = parse_js(source)
    assert parsed.ast is not None
    assert is_strict_body(parsed.ast["body"]) is strict
