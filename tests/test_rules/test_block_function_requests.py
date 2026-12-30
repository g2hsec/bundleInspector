"""Requests through functions that sloppy code declares in a block and reads outside it.

Outside its block the name is a `var` that takes the function when the declaration is reached
(`parser.block_functions`). The expected URLs are the ones Node requests for the same script.
"""

from __future__ import annotations

import pytest

from tests.fixtures.node_requests import script_requests_in_node
from tests.fixtures.wpa_lane_support import analyze

SCRIPTS = [
    '{ function f(u){ return fetch(u); } } f("/api/x");',
    'if(1){ function f(u){ return fetch(u); } } f("/api/x");',
    'if(1) function f(u){ return fetch(u); } f("/api/x");',
    'switch(1){ case 1: function f(u){ return fetch(u); } } f("/api/x");',
    'function o(){ { function f(u){ return fetch(u); } } f("/api/x"); } o();',
    '{ function f(u){ return fetch(u); } f("/api/a"); } f("/api/b");',
    # The block's own variable changes, the one around it keeps the function.
    '{ function f(u){ return fetch(u); } f=null; } f("/api/x");',
    # The code after a call of the function runs.
    'var g; if(1){ function g(){} } g(); fetch("/api/keep");',
    'function o(){ var g; { function g(){} } g(); fetch("/api/keep"); } o();',
    # It replaces the native only once it is reached.
    'fetch("/api/before"); { function fetch(u){} } fetch("/api/no");',
    '{ function fetch(u){} } fetch("/api/no");',
    'function o(){ if(1){ function fetch(u){} } fetch("/api/no"); } o();',
    'if(!window.fetch){ function fetch(u){} } fetch("/api/x");',
    # Strict code reads the native outside the block.
    '"use strict"; { function fetch(u){} } fetch("/api/x");',
    'function o(){ "use strict"; { function fetch(u){} } fetch("/api/x"); } o();',
    'class A{ m(){ { function fetch(u){} } fetch("/api/x"); } } new A().m();',
    # `f` is the parameter, not the function of the block.
    '(function(f){ { function f(u){ return fetch("/api/inner"+u); } } f("/x"); })(function(u){ return fetch("/api/outer"+u); });',
]


def _requests(source: str) -> list[str]:
    results, _context = analyze(source, file_url="https://app.example/a.js")
    return [item.extracted_value for item in results if item.value_type == "api_endpoint" and "${" not in item.extracted_value]


def test_functions_of_blocks_request_what_node_requests() -> None:
    sent = script_requests_in_node(SCRIPTS)
    assert {source: _requests(source) for source in SCRIPTS} == dict(zip(SCRIPTS, sent, strict=True))


@pytest.mark.parametrize("source", [
    'import x from "y"; { function f(u){ return fetch(u); } } f("/api/x");',
    '"use strict"; { function f(u){ return fetch(u); } } f("/api/x");',
    '{ async function f(u){ return fetch(u); } } f("/api/x");',
])
def test_a_function_that_stays_in_its_block_is_not_called_outside(source: str) -> None:
    assert _requests(source) == []
