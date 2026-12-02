"""WP-L L-03: a tainted body passed to the Function constructor is a flow in every call form.

`new Function(code)()` and `Function(code)()` put the constructor call in callee position. The
callee of a call is evaluated first, so its own sinks and effects belong to the analysis; before
this fix a call/new-expression callee was never evaluated (the DOM sink indicator fired, the flow
did not). The last argument is the function body; constant bodies are never flows.
"""

from __future__ import annotations

import pytest

from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.rules.base import AnalysisContext, RuleResult
from bundleInspector.rules.detectors.taint import TaintFlowDetector


def _flows(source: str) -> list[RuleResult]:
    parsed = parse_js(source)
    assert parsed.success and parsed.ast is not None
    ir = build_ir(parsed.ast, "wpl-function.js", "wpl-function-hash")
    context = AnalysisContext(
        file_url="wpl-function.js",
        file_hash="wpl-function-hash",
        source_content=source,
    )
    return list(TaintFlowDetector().match(ir, context))


def _summary(source: str) -> list[tuple[str, bool]]:
    return [(flow.extracted_value, flow.metadata["confirmed"]) for flow in _flows(source)]


@pytest.mark.parametrize(
    ("source", "sink"),
    [
        # the acceptance probe: inline tainted argument, immediately invoked
        ('new Function(new URLSearchParams(location.search).get("expr"))();', "new Function()"),
        ("new Function(location.hash)();", "new Function()"),
        ("var code=location.hash;new Function(code)();", "new Function()"),
        ("(new Function(location.hash))();", "new Function()"),
        ("(0,new Function(location.hash))();", "new Function()"),
        ("new window.Function(location.hash)();", "new Function()"),
        # multi-argument form: the last argument is the body
        ('new Function("a",location.search)(1);', "new Function()"),
        ('new Function("a","b",location.hash.slice(1))(1,2);', "new Function()"),
        # without `new`
        ("Function(location.hash)();", "Function()"),
        ('Function("a","b",location.hash)(1,2);', "Function()"),
        ("window.Function(location.hash)();", "Function()"),
        ('globalThis.Function("return "+location.hash)();', "Function()"),
        # the same callee rule for another code sink
        ("eval(location.hash)();", "eval()"),
    ],
)
def test_tainted_function_body_in_callee_position_is_a_flow(source: str, sink: str) -> None:
    assert _summary(source) == [(f"URL/location -> {sink}", True)]


@pytest.mark.parametrize(
    "source",
    [
        'new Function("return 1")();',
        'new Function("a","b","return a+b")(1,2);',
        'Function("return this")();',
        'Function("a","return a")(1);',
        # a dynamic but untainted body is the sink indicator's business, not a flow
        "function run(code){return new Function(code)()}",
        # a shadowed `Function` is not the global constructor
        "function run(Function){Function(location.hash)()}",
        # an unknown factory result is not a code sink
        "var make=factory();make()(location.hash);",
    ],
)
def test_constant_untainted_or_shadowed_bodies_are_not_flows(source: str) -> None:
    assert _summary(source) == []


def test_already_detected_forms_are_unchanged() -> None:
    assert _summary("var f=new Function(location.hash);f();") == [
        ("URL/location -> new Function()", True)
    ]
    assert _summary("var f=Function(location.hash);") == [("URL/location -> Function()", True)]
    assert _summary('var f=new Function("a","b",location.hash);') == [
        ("URL/location -> new Function()", True)
    ]


def test_callee_call_is_evaluated_exactly_once() -> None:
    flows = _flows(
        "function make(){document.body.innerHTML=location.hash;return function(){}}\nmake()();\n"
    )

    assert [(flow.line, flow.extracted_value) for flow in flows] == [
        (1, "URL/location -> innerhtml=")
    ]


def test_effects_of_the_callee_call_apply_before_later_statements() -> None:
    # The inner call overwrites the tainted binding before the sink: no flow. Without evaluating
    # the callee the overwrite was invisible and a confirmed flow was reported.
    killed = (
        'var x=location.hash;function clean(){x="safe";return function(){}}\n'
        "clean()();\ndocument.body.innerHTML=x;\n"
    )
    kept = (
        "var x=location.hash;function keep(){return function(){}}\n"
        "keep()();\ndocument.body.innerHTML=x;\n"
    )

    assert _summary(killed) == []
    assert _summary(kept) == [("URL/location -> innerhtml=", True)]


def test_sanitizers_keep_their_code_sink_semantics() -> None:
    # an HTML sanitizer does not make a string safe to compile ...
    assert _summary("new Function(DOMPurify.sanitize(location.hash))();") == [
        ("URL/location -> new Function()", True)
    ]
    # ... a numeric conversion does
    assert _summary("new Function(String(Number(location.hash.slice(1))))();") == []
