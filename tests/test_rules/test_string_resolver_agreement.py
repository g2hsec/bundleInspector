"""The three request resolvers agree on String composition (F02 §7.2, §8.2, §8.3).

The source-ordered interpreter, the name-only resolver and the syntax index each resolve
their own operands; `rules.string_ops` decides what a String operation makes of them. Each
renders an unknown operand in its own notation, so values are compared with every
placeholder normalized.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest

from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.rules.base import AnalysisContext
from bundleInspector.rules.detectors.endpoints import EndpointDetector
from bundleInspector.rules.detectors.public_config import public_static_analysis
from bundleInspector.rules.source_syntax import source_syntax
from bundleInspector.storage.models import Confidence
from tests.fixtures.wpa_lane_support import ASSUMED_TAG, analyze

_FIXTURES = Path(__file__).resolve().parents[1] / "fixtures" / "request_reconstruction"
_PLACEHOLDER = re.compile(r"\$\{[^}]*\}")
_BASE = 'const b="https://api.example.com";'


def _normalized(value: str) -> str:
    return _PLACEHOLDER.sub("${}", value)


def _source(expression: str) -> str:
    return _BASE + f"function go(p){{return fetch({expression})}}go(x);"


def _prepared(source: str):
    parsed = parse_js(source)
    assert parsed.success and not parsed.partial and parsed.ast is not None
    context = AnalysisContext(file_url="agreement.js", file_hash="agreement", source_content=source)
    ir = build_ir(parsed.ast, context.file_url, context.file_hash)
    target = next(
        node["arguments"][0] for node in _nodes(parsed.ast)
        if node.get("type") == "CallExpression" and (node.get("callee") or {}).get("name") == "fetch"
    )
    return ir, context, target


def _nodes(node):
    stack = [node]
    while stack:
        current = stack.pop()
        if isinstance(current, dict):
            if "type" in current:
                yield current
            stack.extend(value for key, value in current.items() if key not in {"loc", "range"})
        elif isinstance(current, list):
            stack.extend(current)


def _interpreter(source: str) -> str:
    results, _ = analyze(source)
    (row,) = [item for item in results if item.value_type == "api_endpoint"]
    # The walk itself authenticated the request: no syntax projection stood in for it.
    assert ASSUMED_TAG not in row.tags and "projection_assumptions" not in row.metadata
    return row.extracted_value


def _syntax(source: str) -> str:
    ir, context, target = _prepared(source)
    facts = source_syntax(ir, context)
    assert facts is not None
    with facts.request_allowance():
        return facts.request_shape(target).value


def _name_only(source: str) -> str:
    ir, context, target = _prepared(source)
    detector = EndpointDetector()
    detector._string_builtin_source = (ir, context, public_static_analysis(ir, context))
    detector._string_builtin_states = {}
    constants = detector._build_constant_table(ir.raw_ast, {})
    bool_constants = detector._build_boolean_table(ir.raw_ast, constants)
    return detector._resolve_string_expr(target, constants, bool_constants, {}, allow_placeholders=True)


_TABLE = [
    ('"".concat(b,"/v1/items")', "https://api.example.com/v1/items"),
    ('b.concat("/v1")', "https://api.example.com/v1"),
    ('`${b}/v2`.concat("/x")', "https://api.example.com/v2/x"),
    ('"/api/fixed".concat()', "/api/fixed"),
    ('b.concat("/a/","/b/","c")', "https://api.example.com/a//b/c"),
    ('"".concat("/api/q/",p,"/items")', "/api/q/${}/items"),
    ('"".concat(b,"/n/",7,true)', "https://api.example.com/n/7true"),
    ('" /API/V1/Items ".trim().toLowerCase()', "/api/v1/items"),
    ('"https://api.example.com/v1/items".slice(23)', "/v1/items"),
    ('"/api/v1/old".replace("old","new")', "/api/v1/new"),
    ('"/api/".concat(p).trim()', "${}"),
]


@pytest.mark.parametrize(("expression", "expected"), _TABLE, ids=[row[0] for row in _TABLE])
def test_the_three_resolvers_agree(expression: str, expected: str) -> None:
    source = _source(expression)
    assert _normalized(_interpreter(source)) == expected
    assert _normalized(_syntax(source)) == expected
    assert _normalized(_name_only(source)) == expected


@pytest.mark.parametrize(
    "expression",
    ['String.prototype.concat.call(b,"/v2/","items")', 'String.prototype.concat.apply(b,["/v2/","items"])'],
    ids=["call", "apply"],
)
def test_borrowed_concat_is_resolved(expression: str) -> None:
    source = _BASE + f"fetch({expression});"
    assert _syntax(source) == "https://api.example.com/v2/items"
    assert _name_only(source) == "https://api.example.com/v2/items"
    results, _ = analyze(source)
    (row,) = [item for item in results if item.value_type == "api_endpoint"]
    assert row.extracted_value == "https://api.example.com/v2/items"


@pytest.mark.parametrize(
    "redefinition",
    [
        'String.prototype.concat=function(){return "/evil"};',
        'Object.defineProperty(String.prototype,"concat",{value:custom});',
    ],
    ids=["assignment", "define-property"],
)
def test_explicit_redefinition_leaves_the_target_dynamic(redefinition: str) -> None:
    source = redefinition + _source('"".concat("/api/a/",p,"/b")')
    assert _syntax(source) == "${dynamic}"
    # The name-only resolver leaves a call outside its model unresolved as a whole.
    assert _name_only(source) == ""
    results, _ = analyze(source)
    rows = [item for item in results if item.value_type == "api_endpoint"]
    assert rows and all(item.extracted_value == "${dynamic}" for item in rows)
    assert not any("analysis_assumptions" in item.metadata for item in rows)


def _state(source: str, receiver_kind: str) -> str:
    ir, context, _ = _prepared(source + "fetch(u);")
    facts = source_syntax(ir, context)
    assert facts is not None
    with facts.request_allowance():
        return facts.builtin_method_state("String", "concat", receiver_kind=receiver_kind)


@pytest.mark.parametrize(
    ("prelude", "primitive", "global_binding"),
    [
        ("", "intact", "intact"),
        # A computed global write cannot reach `%String.prototype%` through `"".concat` unless
        # the file can obtain that object (F02 §8.1).
        ("window[k]=1;", "intact", "possible"),
        ("window.String=Mine;", "intact", "replaced"),
        ("String.prototype.concat=f;", "replaced", "replaced"),
        ("String.prototype[k]=f;", "possible", "possible"),
        ("var P=String.prototype;", "possible", "possible"),
        ('"".__proto__.concat=f;', "possible", "possible"),
        ("Object.getPrototypeOf(s).concat=f;", "possible", "possible"),
        ("var TARGET='String';redefine(global[TARGET].prototype,key,value);", "possible", "possible"),
        ("eval(code);", "possible", "possible"),
        # An exposure whose members are only read changes nothing by itself; with a possible
        # write the primitive lookup is judged conservatively, as before (F02 §8.2 item 1).
        ("Object.getPrototypeOf(o).isPrototypeOf(t);var n=o.__proto__.name;", "intact", "intact"),
        ("window[k]=1;Object.getPrototypeOf(o).isPrototypeOf(t);", "possible", "possible"),
    ],
    ids=[
        "clean", "computed-global-write", "global-binding-write", "named-write", "computed-prototype-write",
        "escaped-prototype", "proto-written-through", "get-prototype-of-written-through", "core-js-redefine",
        "eval", "exposure-read-only", "exposure-read-with-computed-write",
    ],
)
def test_builtin_method_state_follows_the_exposure_rule(prelude: str, primitive: str, global_binding: str) -> None:
    assert _state(prelude, "primitive") == primitive
    assert _state(prelude, "global_binding") == global_binding


def test_iife_literal_argument_names_the_computed_global_key() -> None:
    # `w[l]` with `l` bound to "dataLayer" by the invocation writes `window.dataLayer`.
    source = "(function(w,l){w[l]=w[l]||[]})(window,'dataLayer');"
    ir, context, _ = _prepared(source + "fetch(u);")
    facts = source_syntax(ir, context)
    assert facts is not None
    with facts.request_allowance():
        assert [path for path, _ in facts._global_effect_index()["writes"]] == [("dataLayer",)]
        fetch = next(
            node for node in facts.nodes_by_type["CallExpression"]
            if (node.get("callee") or {}).get("name") == "fetch"
        )
        assert facts.callee_evidence(fetch["callee"])[0] == "none"


def _user_rows(source: str) -> list[tuple[str, str, Confidence]]:
    results, _ = analyze(source)
    return sorted(
        (item.extracted_value, str(item.metadata.get("method")), item.confidence)
        for item in results if item.value_type == "api_endpoint"
    )


def test_gtm_snippet_keeps_the_exact_user_urls() -> None:
    rows = _user_rows((_FIXTURES / "noise_gtm_corejs.js").read_text(encoding="utf-8"))
    assert [(value, method) for value, method, _ in rows] == [
        ("https://api.example.com/v1/lan001A05", "POST"),
        ("https://api.example.com/v1/prompt001A03", "POST"),
    ]


def test_core_js_redefine_is_an_assumed_value() -> None:
    source = (
        "var TARGET='String',KEY='at';function redefine(target,key,value){target[key]=value}"
        "redefine(global[TARGET].prototype,KEY,function(){});"
        + _BASE + 'function go(p){return fetch("".concat(b,"/v1/",p),{method:"POST"})}go(x);'
    )
    results, _ = analyze(source)
    (row,) = [item for item in results if item.value_type == "api_endpoint"]
    assert row.extracted_value == "https://api.example.com/v1/${...}"
    assert row.metadata["method"] == "POST"
    assert row.confidence == Confidence.MEDIUM
    assert row.metadata["analysis_assumptions"] == ["string_builtins_preserved"]
