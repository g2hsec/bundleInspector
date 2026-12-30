"""Authenticated-source reparse authority for every AST-backed detector."""

from __future__ import annotations

import copy
import json
import subprocess
import time
from collections import OrderedDict
from concurrent.futures import ThreadPoolExecutor
from threading import Lock
from typing import Any

import pytest

import bundleInspector.rules.detectors.endpoints as endpoints_module
import bundleInspector.rules.detectors.public_config as public_config_module
import bundleInspector.rules.detectors.sinks as sinks_module
import bundleInspector.rules.detectors.taint as taint_module
from bundleInspector.parser import ast_identity
from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.parser.js_string_codec import (
    attach_ast_source_coordinate_metadata,
    authoritative_ast_source_coordinate_space,
)
from bundleInspector.parser.language import LanguageHint
from bundleInspector.rules.base import AnalysisContext
from bundleInspector.rules.detectors.endpoints import EndpointDetector
from bundleInspector.rules.detectors.public_config import (
    _static_atob_values_from_analysis,
    public_static_analysis,
    source_bound_ir_view,
    static_atob_values,
)
from bundleInspector.rules.detectors.sinks import DomSinkDetector
from bundleInspector.rules.detectors.taint import TaintFlowDetector

_DECODED = "/api/admin-export"
_ENCODED = "L2FwaS9hZG1pbi1leHBvcnQ="
_FILE_HASH = "authenticated-source-fixture-hash"


@pytest.fixture(autouse=True)
def _trees_of_another_process(monkeypatch: pytest.MonkeyPatch) -> None:
    """No tree counts as one this process parsed, so every verdict here comes from a re-parse."""
    monkeypatch.setattr(ast_identity, "_MAX_PARSED_TREES", 0)
    monkeypatch.setattr(ast_identity, "_parsed", OrderedDict())


def _first_node(root: dict[str, Any], node_type: str) -> dict[str, Any]:
    pending: list[Any] = [root]
    seen: set[int] = set()
    while pending:
        current = pending.pop()
        if not isinstance(current, dict) or id(current) in seen:
            continue
        seen.add(id(current))
        if current.get("type") == node_type:
            return current
        for value in current.values():
            if isinstance(value, dict):
                pending.append(value)
            elif isinstance(value, list):
                pending.extend(item for item in value if isinstance(item, dict))
    raise AssertionError(f"missing {node_type}")


def _build(
    source: str,
    *,
    file_url: str = "fixture.js",
    language_hint: LanguageHint | None = None,
) -> tuple[Any, AnalysisContext]:
    parsed = parse_js(source, language_hint=language_hint)
    assert parsed.success
    assert not parsed.partial
    assert parsed.ast is not None
    ir = build_ir(parsed.ast, file_url, _FILE_HASH)
    return (
        ir,
        AnalysisContext(
            file_url=file_url,
            file_hash=_FILE_HASH,
            source_content=source,
        ),
    )


def _incomplete_events(context: AnalysisContext) -> list[dict[str, object]]:
    return [
        event
        for event in context.metadata.get("analysis_incomplete", [])
        if isinstance(event, dict)
    ]


def _assert_one_raw_free_event(
    context: AnalysisContext,
    reason: str,
    *protected: str,
    syntax_index_cause: str | None = None,
) -> None:
    events = _incomplete_events(context)
    # A syntax index refused for the same cause records why it has no root (F02 §6.2).
    expected = [reason] if syntax_index_cause is None else [
        reason, f"syntax_index_unavailable:{syntax_index_cause}",
    ]
    assert [event.get("reason") for event in events] == expected
    serialized = json.dumps(events, allow_nan=False, sort_keys=True)
    for value in protected:
        assert value not in serialized


def _synthetic_node(
    owner: dict[str, Any],
    node_type: str,
    **fields: Any,
) -> dict[str, Any]:
    return {
        "type": node_type,
        "range": list(owner["range"]),
        "loc": owner["loc"],
        "synthetic": True,
        **fields,
    }


def _reseal(ast: dict[str, Any], source: str) -> None:
    coordinate_space = authoritative_ast_source_coordinate_space(ast)
    assert coordinate_space is not None
    attach_ast_source_coordinate_metadata(ast, source, coordinate_space)


def _validated_stream_matches(
    live: Any,
    expected: Any,
    *,
    max_work: int = 4_000_000,
    max_bytes: int = 64 * 1024 * 1024,
) -> bool:
    fingerprint = public_config_module._authenticated_reparse_validated_stream_fingerprint
    live_result = fingerprint(
        live,
        max_work=max_work,
        max_bytes=max_bytes,
    )
    expected_result = fingerprint(
        expected,
        max_work=max_work,
        max_bytes=max_bytes,
    )
    return (
        live_result.reason is None
        and expected_result.reason is None
        and live_result == expected_result
    )


def test_resealed_arbitrary_jsx_projection_cannot_mint_endpoint() -> None:
    source = "const view=<Widget />;"
    parsed = parse_js(source, language_hint="tsx")
    assert parsed.ast is not None
    jsx = _first_node(parsed.ast, "JSXElement")
    callee = _synthetic_node(jsx, "Identifier", name="fetch")
    endpoint = _synthetic_node(
        jsx,
        "Literal",
        value="/admin",
        raw='"/admin"',
    )
    jsx["securityProjections"] = [
        _synthetic_node(
            jsx,
            "CallExpression",
            callee=callee,
            arguments=[endpoint],
            optional=False,
            projectionKind="jsx_security_semantics",
        )
    ]
    _reseal(parsed.ast, source)
    ir = build_ir(parsed.ast, "fixture.tsx", _FILE_HASH)
    context = AnalysisContext(
        file_url="fixture.tsx",
        file_hash=_FILE_HASH,
        source_content=source,
    )

    analysis = public_static_analysis(ir, context)
    endpoints = list(EndpointDetector().match(ir, context))

    assert analysis.source_binding_valid is False
    assert analysis.authority_valid is False
    assert source_bound_ir_view(ir, context, analysis=analysis) is None
    assert not any(result.extracted_value == "/admin" for result in endpoints)
    _assert_one_raw_free_event(
        context,
        "coordinate_ast_structure_invalid",
        "/admin",
        "fetch",
        syntax_index_cause="source_binding_invalid",
    )


def test_resealed_arbitrary_jsx_projection_cannot_mint_sink_or_taint() -> None:
    source = "const view=<Widget />;"
    parsed = parse_js(source, language_hint="tsx")
    assert parsed.ast is not None
    jsx = _first_node(parsed.ast, "JSXElement")

    def member(owner_name: str, property_name: str) -> dict[str, Any]:
        return _synthetic_node(
            jsx,
            "MemberExpression",
            object=_synthetic_node(jsx, "Identifier", name=owner_name),
            property=_synthetic_node(jsx, "Identifier", name=property_name),
            computed=False,
            optional=False,
        )

    jsx["securityProjections"] = [
        _synthetic_node(
            jsx,
            "AssignmentExpression",
            operator="=",
            left=member("element", "innerHTML"),
            right=member("location", "hash"),
            projectionKind="jsx_security_semantics",
        )
    ]
    _reseal(parsed.ast, source)
    ir = build_ir(parsed.ast, "fixture.tsx", _FILE_HASH)
    context = AnalysisContext(
        file_url="fixture.tsx",
        file_hash=_FILE_HASH,
        source_content=source,
    )

    analysis = public_static_analysis(ir, context)
    sinks = list(DomSinkDetector().match(ir, context))
    taint = list(TaintFlowDetector().match(ir, context))

    assert analysis.source_binding_valid is False
    assert sinks == []
    assert taint == []
    _assert_one_raw_free_event(
        context,
        "coordinate_ast_structure_invalid",
        "innerHTML",
        "location",
    )


def test_resealed_string_interior_graph_cannot_mint_endpoint() -> None:
    source = """const text='fetch("/admin")';"""
    parsed = parse_js(source)
    assert parsed.ast is not None
    call_start = source.index("fetch")
    literal_start = source.index('"')
    literal_end = source.index('"', literal_start + 1) + 1
    call_end = source.index(")", literal_end) + 1

    def location(start: int, end: int) -> dict[str, dict[str, int]]:
        return {
            "start": {"line": 1, "column": start},
            "end": {"line": 1, "column": end},
        }

    callee = {
        "type": "Identifier",
        "name": "fetch",
        "range": [call_start, call_start + len("fetch")],
        "loc": location(call_start, call_start + len("fetch")),
    }
    argument = {
        "type": "Literal",
        "value": "/admin",
        "raw": '"/admin"',
        "range": [literal_start, literal_end],
        "loc": location(literal_start, literal_end),
    }
    call = {
        "type": "CallExpression",
        "callee": callee,
        "arguments": [argument],
        "optional": False,
        "range": [call_start, call_end],
        "loc": location(call_start, call_end),
    }
    parsed.ast["body"] = [
        {
            "type": "ExpressionStatement",
            "expression": call,
            "range": [call_start, call_end],
            "loc": location(call_start, call_end),
        }
    ]
    _reseal(parsed.ast, source)
    ir = build_ir(parsed.ast, "fixture.js", _FILE_HASH)
    context = AnalysisContext(
        file_url="fixture.js",
        file_hash=_FILE_HASH,
        source_content=source,
    )

    analysis = public_static_analysis(ir, context)
    endpoints = list(EndpointDetector().match(ir, context))

    assert analysis.source_binding_valid is False
    assert endpoints == []
    _assert_one_raw_free_event(
        context,
        "coordinate_ast_structure_invalid",
        "/admin",
        "fetch",
        syntax_index_cause="source_binding_invalid",
    )


def test_resealed_duplicate_identity_cannot_become_call_argument() -> None:
    source = 'const path="/admin";fetch();'
    parsed = parse_js(source)
    assert parsed.ast is not None
    literal = next(
        node
        for node in _iter_nodes(parsed.ast)
        if node.get("type") == "Literal" and node.get("value") == "/admin"
    )
    call = _first_node(parsed.ast, "CallExpression")
    arguments = call.get("arguments")
    assert isinstance(arguments, list)
    arguments.append(literal)
    assert arguments[0] is literal
    _reseal(parsed.ast, source)
    ir = build_ir(parsed.ast, "fixture.js", _FILE_HASH)
    context = AnalysisContext(
        file_url="fixture.js",
        file_hash=_FILE_HASH,
        source_content=source,
    )

    analysis = public_static_analysis(ir, context)
    endpoints = list(EndpointDetector().match(ir, context))

    assert analysis.source_binding_valid is False
    assert endpoints == []
    _assert_one_raw_free_event(
        context, "coordinate_ast_structure_invalid", "/admin",
        syntax_index_cause="source_binding_invalid",
    )


def test_resealed_program_security_projection_field_is_rejected() -> None:
    source = f'fetch(atob("{_ENCODED}"));'
    parsed = parse_js(source)
    assert parsed.ast is not None
    parsed.ast["securityProjections"] = [None] * 8
    _reseal(parsed.ast, source)
    ir = build_ir(parsed.ast, "fixture.js", _FILE_HASH)
    context = AnalysisContext(
        file_url="fixture.js",
        file_hash=_FILE_HASH,
        source_content=source,
    )

    analysis = public_static_analysis(ir, context)
    endpoints = list(EndpointDetector().match(ir, context))

    assert analysis.source_binding_valid is False
    assert analysis.authority_valid is False
    assert endpoints == []
    _assert_one_raw_free_event(
        context,
        "coordinate_ast_structure_invalid",
        _ENCODED,
        _DECODED,
        syntax_index_cause="source_binding_invalid",
    )


def test_url_literal_call_suffix_remains_authenticated() -> None:
    source = 'fetch("https://api.example.test/admin");'
    ir, context = _build(source)

    analysis = public_static_analysis(ir, context)
    endpoints = [
        result.extracted_value
        for result in EndpointDetector().match(ir, context)
        if result.value_type == "api_endpoint"
    ]

    assert analysis.source_binding_valid is True
    assert analysis.authority_valid is True
    assert endpoints == ["https://api.example.test/admin"]
    assert _incomplete_events(context) == []


def test_parser_owned_language_precedes_conflicting_file_suffix() -> None:
    source = f'const value=atob("{_ENCODED}");fetch(value);'
    ir, context = _build(
        source,
        file_url="fixture.js",
        language_hint="typescript",
    )

    analysis = public_static_analysis(ir, context)
    endpoints = [
        result.extracted_value
        for result in EndpointDetector().match(ir, context)
        if result.value_type == "api_endpoint"
    ]

    assert analysis.source_binding_valid is True
    assert analysis.authority_valid is True
    assert [candidate.decoded_value for candidate in analysis.atob_candidates] == [_DECODED]
    assert endpoints == [_DECODED]
    assert _incomplete_events(context) == []


def test_utf16_parser_coordinates_match_codepoint_reparse_graph() -> None:
    source = f'const icon="\U0001f600";fetch(atob("{_ENCODED}"));'
    parsed = parse_js(source)
    assert parsed.ast is not None

    def utf16_offset(offset: int) -> int:
        return len(source[:offset].encode("utf-16-le")) // 2

    for node in _iter_nodes(parsed.ast):
        node_range = node.get("range")
        if (
            isinstance(node_range, list)
            and len(node_range) == 2
            and all(type(value) is int for value in node_range)
        ):
            node["range"] = [
                utf16_offset(node_range[0]),
                utf16_offset(node_range[1]),
            ]
        location = node.get("loc")
        if isinstance(location, dict):
            for edge in ("start", "end"):
                point = location.get(edge)
                if (
                    isinstance(point, dict)
                    and point.get("line") == 1
                    and type(point.get("column")) is int
                ):
                    point["column"] = utf16_offset(point["column"])
    attach_ast_source_coordinate_metadata(
        parsed.ast,
        source,
        "utf16_code_unit",
    )
    ir = build_ir(parsed.ast, "fixture.js", _FILE_HASH)
    context = AnalysisContext(
        file_url="fixture.js",
        file_hash=_FILE_HASH,
        source_content=source,
    )

    analysis = public_static_analysis(ir, context)
    endpoints = [
        result.extracted_value
        for result in EndpointDetector().match(ir, context)
        if result.value_type == "api_endpoint"
    ]

    assert analysis.source_binding_valid is True
    assert analysis.authority_valid is True
    assert endpoints == [_DECODED]
    assert _incomplete_events(context) == []


def test_dense_utf16_coordinate_index_is_built_once(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    source = "/*" + ("\U0001f600" * 1_000) + "*/" + ("void 0;" * 1_000)
    source += f'fetch(atob("{_ENCODED}"));'
    parsed = parse_js(source)
    assert parsed.ast is not None
    codepoint_to_utf16 = [0]
    utf16_units = 0
    for char in source:
        utf16_units += 2 if ord(char) > 0xFFFF else 1
        codepoint_to_utf16.append(utf16_units)

    for node in _iter_nodes(parsed.ast):
        node_range = node.get("range")
        if (
            isinstance(node_range, list)
            and len(node_range) == 2
            and all(type(value) is int for value in node_range)
        ):
            node["range"] = [
                codepoint_to_utf16[node_range[0]],
                codepoint_to_utf16[node_range[1]],
            ]
        location = node.get("loc")
        if isinstance(location, dict):
            for edge in ("start", "end"):
                point = location.get(edge)
                if (
                    isinstance(point, dict)
                    and point.get("line") == 1
                    and type(point.get("column")) is int
                ):
                    point["column"] = codepoint_to_utf16[point["column"]]
    attach_ast_source_coordinate_metadata(
        parsed.ast,
        source,
        "utf16_code_unit",
    )
    ir = build_ir(parsed.ast, "fixture.js", _FILE_HASH)
    context = AnalysisContext(
        file_url="fixture.js",
        file_hash=_FILE_HASH,
        source_content=source,
    )
    original_indexer = getattr(
        public_config_module,
        "_utf16_second_unit_offsets",
        lambda value: value,
    )
    index_builds = 0

    def counted_indexer(value: str) -> Any:
        nonlocal index_builds
        index_builds += 1
        return original_indexer(value)

    monkeypatch.setattr(
        public_config_module,
        "_utf16_second_unit_offsets",
        counted_indexer,
        raising=False,
    )

    analysis = public_static_analysis(ir, context)
    endpoints = [
        result.extracted_value
        for result in EndpointDetector().match(ir, context)
        if result.value_type == "api_endpoint"
    ]

    assert analysis.source_binding_valid is True
    assert analysis.authority_valid is True
    assert endpoints == [_DECODED]
    assert index_builds == 1
    assert _incomplete_events(context) == []


def _iter_nodes(root: dict[str, Any]) -> list[dict[str, Any]]:
    pending: list[Any] = [root]
    nodes: list[dict[str, Any]] = []
    seen: set[int] = set()
    while pending:
        current = pending.pop()
        if not isinstance(current, dict) or id(current) in seen:
            continue
        seen.add(id(current))
        nodes.append(current)
        for value in current.values():
            if isinstance(value, dict):
                pending.append(value)
            elif isinstance(value, list):
                pending.extend(item for item in value if isinstance(item, dict))
    return nodes


@pytest.mark.parametrize(
    "source",
    [
        rf'fetch(globalThis.\u0061tob("{_ENCODED}"));',
        rf'\u0066etch(atob("{_ENCODED}"));',
        rf'const \u0064ecode=atob;fetch(\u0064ecode("{_ENCODED}"));',
    ],
    ids=["escaped-atob", "escaped-fetch", "escaped-decoder-alias"],
)
def test_unicode_escaped_identifiers_retain_authenticated_endpoint(source: str) -> None:
    ir, context = _build(source)

    analysis = public_static_analysis(ir, context)
    endpoints = [
        result.extracted_value
        for result in EndpointDetector().match(ir, context)
        if result.value_type == "api_endpoint"
    ]

    assert analysis.source_binding_valid is True
    assert analysis.authority_valid is True
    assert [candidate.decoded_value for candidate in analysis.atob_candidates] == [_DECODED]
    assert endpoints == [_DECODED]
    assert _incomplete_events(context) == []


@pytest.mark.parametrize(
    "prefix",
    [
        "new Date;",
        "const value=new Date;",
        "new (Date);",
    ],
    ids=["statement", "initializer", "parenthesized-callee"],
)
def test_parenthesisless_new_retains_following_authenticated_endpoint(prefix: str) -> None:
    # Reparse authority is independent of constructor effects. Acquire the
    # native functions first so an unresolved Date binding cannot replace the
    # globals whose identities this parser control relies on.
    source = f'const send=fetch,nativeAtob=atob;{prefix}send(nativeAtob("{_ENCODED}"));'
    ir, context = _build(source)

    analysis = public_static_analysis(ir, context)
    endpoints = [
        result.extracted_value
        for result in EndpointDetector().match(ir, context)
        if result.value_type == "api_endpoint"
    ]

    assert analysis.source_binding_valid is True
    assert analysis.authority_valid is True
    assert endpoints == [_DECODED]
    assert _incomplete_events(context) == []


@pytest.mark.parametrize("prefix", ["new Date;", "const value=new Date;", "new (Date);"])
def test_parenthesisless_unknown_constructor_keeps_decoder_uncertainty(prefix: str) -> None:
    source = f'{prefix}fetch(atob("{_ENCODED}"));'
    ir, context = _build(source)
    analysis = public_static_analysis(ir, context)
    assert analysis.source_binding_valid is True
    assert analysis.authority_valid is True
    assert [
        (result.extracted_value, result.confidence.value)
        for result in EndpointDetector().match(ir, context)
        if result.value_type == "api_endpoint"
    ] == [("${dynamic}", "low")]
    assert [event["reason"] for event in _incomplete_events(context)] == [
        "static_atob_effect_authority_unresolved", "implicit_coercion_unresolved",
    ]


def test_parenthesisless_constructor_runtime_control_keeps_acquired_native_function() -> None:
    cases = [
        {"source": source, "replace": replace_constructor, "expected": expected}
        for prefix in ("new Date;", "const value=new Date;", "new (Date);")
        for source, replace_constructor, expected in (
            (f'{prefix}fetch(atob("{_ENCODED}"));', False, _DECODED),
            (f'{prefix}fetch(atob("{_ENCODED}"));', True, "/runtime"),
            (
                f'const send=fetch,nativeAtob=atob;{prefix}send(nativeAtob("{_ENCODED}"));',
                True, _DECODED,
            ),
        )
    ]
    driver = r"""
const vm=require('node:vm'),fs=require('node:fs'),out=[];
for(const item of JSON.parse(fs.readFileSync(0,'utf8'))){
 const calls=[],sandbox={fetch:value=>calls.push(value),atob};
 if(item.replace)sandbox.Date=function(){sandbox.atob=()=>'/runtime'};
 vm.runInNewContext(item.source,sandbox,{timeout:1000});out.push(calls);
}process.stdout.write(JSON.stringify(out));
"""
    done = subprocess.run(
        ["node", "-e", driver], input=json.dumps(cases),
        capture_output=True, text=True, check=True, timeout=10,
    )
    assert json.loads(done.stdout) == [[case["expected"]] for case in cases]


@pytest.mark.parametrize(
    ("source", "projection_count", "sink_value", "taint_value"),
    [
        (
            (
                "const input: string=location.hash;"
                "const view=<div dangerouslySetInnerHTML={{__html:input}}/>;"
            ),
            1,
            "innerHTML=",
            "URL/location -> innerhtml=",
        ),
        (
            # (an href whose start the value controls -- WP-Z Z-7: a bare `location.hash` is a
            # same-document fragment reference, not a script-injection URL)
            "const input: string=location.hash.slice(1);const view=<a href={input}/>;",
            1,
            "setAttribute(href)",
            "URL/location -> .setattribute(href)",
        ),
        ('const view=<a href="/admin"/>;', 0, None, None),
        (
            "const input: string=location.hash;const view=<Widget href={input}/>;",
            0,
            None,
            None,
        ),
    ],
    ids=[
        "intrinsic-dangerous-html",
        "intrinsic-dynamic-href",
        "intrinsic-literal-href",
        "component-dynamic-href",
    ],
)
def test_legitimate_jsx_projection_derivation_remains_authenticated(
    source: str,
    projection_count: int,
    sink_value: str | None,
    taint_value: str | None,
) -> None:
    parsed = parse_js(source, language_hint="tsx")
    assert parsed.ast is not None
    jsx = _first_node(parsed.ast, "JSXElement")
    projections = jsx.get("securityProjections")
    assert isinstance(projections, list)
    assert len(projections) == projection_count
    if projection_count:
        opening = jsx.get("openingElement")
        assert isinstance(opening, dict)
        attributes = opening.get("attributes")
        assert isinstance(attributes, list) and len(attributes) == 1
        attribute_value = attributes[0].get("value")
        assert isinstance(attribute_value, dict)
        expression = attribute_value.get("expression")
        assert isinstance(expression, dict)
        if expression.get("type") == "ObjectExpression":
            properties = expression.get("properties")
            assert isinstance(properties, list) and len(properties) == 1
            expression = properties[0].get("value")
        projection = projections[0]
        payload = (
            projection.get("right")
            if projection.get("type") == "AssignmentExpression"
            else projection.get("arguments", [])[-1]
        )
        assert payload is expression

    ir = build_ir(parsed.ast, "fixture.tsx", _FILE_HASH)
    context = AnalysisContext(
        file_url="fixture.tsx",
        file_hash=_FILE_HASH,
        source_content=source,
    )
    analysis = public_static_analysis(ir, context)
    sinks = [result.extracted_value for result in DomSinkDetector().match(ir, context)]
    taint = [result.extracted_value for result in TaintFlowDetector().match(ir, context)]

    assert analysis.source_binding_valid is True
    assert analysis.authority_valid is True
    assert (sink_value in sinks) is (sink_value is not None)
    assert (taint_value in taint) is (taint_value is not None)
    assert _incomplete_events(context) == []


def test_json_round_trip_legitimate_jsx_projection_remains_authenticated() -> None:
    source = (
        "const input: string=location.hash;"
        "const view=<div dangerouslySetInnerHTML={{__html:input}}/>;"
    )
    parsed = parse_js(source, language_hint="tsx")
    assert parsed.ast is not None
    restored_ast = json.loads(json.dumps(parsed.ast, allow_nan=False))
    ir = build_ir(restored_ast, "fixture.tsx", _FILE_HASH)
    context = AnalysisContext(
        file_url="fixture.tsx",
        file_hash=_FILE_HASH,
        source_content=source,
    )

    analysis = public_static_analysis(ir, context)
    source_view = source_bound_ir_view(ir, context, analysis=analysis)
    sinks = [result.extracted_value for result in DomSinkDetector().match(ir, context)]
    taint = [result.extracted_value for result in TaintFlowDetector().match(ir, context)]

    assert analysis.source_binding_valid is True
    assert analysis.authority_valid is True
    assert source_view is not None
    assert "innerHTML=" in sinks
    assert "URL/location -> innerhtml=" in taint
    assert _incomplete_events(context) == []


@pytest.mark.parametrize(
    "extra",
    ["", ";"],
    ids=["exact-source-byte-cap", "source-byte-cap-plus-one"],
)
def test_authenticated_reparse_source_byte_cap_is_exact_and_atomic(
    monkeypatch: pytest.MonkeyPatch,
    extra: str,
) -> None:
    baseline = f'fetch(atob("{_ENCODED}"));'
    source = baseline + extra
    monkeypatch.setattr(
        public_config_module,
        "_MAX_AUTHENTICATED_REPARSE_SOURCE_BYTES",
        len(baseline.encode("utf-8")),
        raising=False,
    )
    ir, context = _build(source)

    analysis = public_static_analysis(ir, context)
    endpoints = list(EndpointDetector().match(ir, context))
    list(DomSinkDetector().match(ir, context))
    list(TaintFlowDetector().match(ir, context))

    if not extra:
        assert analysis.source_binding_valid is True
        assert any(result.extracted_value == _DECODED for result in endpoints)
        assert _incomplete_events(context) == []
    else:
        # SHARED-01: the parser seal keeps the binding; only the advanced (decoding) facts are
        # withheld, so the decoded value never surfaces and the cap event preserves coverage.
        assert analysis.source_binding_valid is True
        assert analysis.authority_valid is False
        assert not any(result.extracted_value == _DECODED for result in endpoints)
        _assert_one_raw_free_event(
            context,
            "authenticated_reparse_source_cap",
            _ENCODED,
            _DECODED,
        )
        assert _incomplete_events(context)[0]["details"]["coverage_preserved"] is True


@pytest.mark.parametrize(
    ("work_delta", "expect_valid"),
    [(0, True), (-1, False)],
    ids=["exact-graph-work-cap", "graph-work-cap-minus-one"],
)
def test_authenticated_reparse_graph_work_cap_is_exact_and_atomic(
    monkeypatch: pytest.MonkeyPatch,
    work_delta: int,
    expect_valid: bool,
) -> None:
    source = f'fetch(atob("{_ENCODED}"));'
    parsed = parse_js(source)
    assert parsed.ast is not None
    semantic_work = public_config_module._authenticated_ast_semantic_digest(
        parsed.ast,
        source=source,
        max_work=1_000_000,
        exclude_root_authority_markers=True,
    ).work
    monkeypatch.setattr(
        public_config_module,
        "_MAX_AUTHENTICATED_REPARSE_GRAPH_WORK",
        semantic_work * 2 + work_delta,
    )
    ir = build_ir(parsed.ast, "fixture.js", _FILE_HASH)
    context = AnalysisContext(
        file_url="fixture.js",
        file_hash=_FILE_HASH,
        source_content=source,
    )

    analysis = public_static_analysis(ir, context)
    endpoints = list(EndpointDetector().match(ir, context))
    list(DomSinkDetector().match(ir, context))
    list(TaintFlowDetector().match(ir, context))

    # SHARED-01: the parser seal keeps the binding below the graph-work cap as well.
    assert analysis.source_binding_valid is True
    assert analysis.authority_valid is expect_valid
    if expect_valid:
        assert any(result.extracted_value == _DECODED for result in endpoints)
        assert _incomplete_events(context) == []
    else:
        assert not any(result.extracted_value == _DECODED for result in endpoints)
        _assert_one_raw_free_event(
            context,
            "authenticated_reparse_graph_work_cap",
            _ENCODED,
            _DECODED,
        )
        assert _incomplete_events(context)[0]["details"]["coverage_preserved"] is True


def test_authenticated_reparse_failure_is_atomic_and_raw_free(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    source = f'fetch(atob("{_ENCODED}"));'
    ir, context = _build(source)

    def fail_reparse(*args: Any, **kwargs: Any) -> Any:
        del args, kwargs
        raise RuntimeError("private parser failure with source")

    monkeypatch.setattr(
        public_config_module,
        "parse_js",
        fail_reparse,
        raising=False,
    )

    analysis = public_static_analysis(ir, context)
    endpoints = list(EndpointDetector().match(ir, context))

    assert analysis.source_binding_valid is False
    assert endpoints == []
    _assert_one_raw_free_event(
        context,
        "authenticated_reparse_failed",
        _ENCODED,
        _DECODED,
        "private parser failure",
        syntax_index_cause="source_binding_invalid",
    )


def test_authenticated_reparse_is_context_memoized_and_raw_free(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    source = (
        f'const input: string=location.hash;fetch(atob("{_ENCODED}"));'
        "const view=<a href={input}/>;"
    )
    ir, context = _build(
        source,
        file_url="fixture.tsx",
        language_hint="tsx",
    )
    original_parse_js = parse_js
    parse_calls = 0

    def counting_parse(*args: Any, **kwargs: Any) -> Any:
        nonlocal parse_calls
        parse_calls += 1
        return original_parse_js(*args, **kwargs)

    monkeypatch.setattr(
        public_config_module,
        "parse_js",
        counting_parse,
        raising=False,
    )

    first = public_static_analysis(ir, context)
    assert first.source_binding_valid is True
    context.__dict__.pop("_public_static_analysis_cache", None)
    second = public_static_analysis(ir, context)
    source_view = source_bound_ir_view(ir, context, analysis=second)
    list(EndpointDetector().match(ir, context))
    list(DomSinkDetector().match(ir, context))
    list(TaintFlowDetector().match(ir, context))

    assert second.source_binding_valid is True
    assert source_view is not None
    assert parse_calls == 1
    cached = repr(context.__dict__.get("_authenticated_source_reparse_cache"))
    assert _ENCODED not in cached
    assert _DECODED not in cached
    assert source not in cached


def test_public_static_analysis_cache_hit_revalidates_without_duplicate_snapshot(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    source = f'fetch(atob("{_ENCODED}"));'
    ir, context = _build(source)
    original_snapshot = public_config_module._authenticated_reparse_fast_snapshot
    original_stream = public_config_module._authenticated_reparse_validated_stream_fingerprint
    snapshot_calls = 0
    stream_calls = 0

    def counting_snapshot(*args: Any, **kwargs: Any) -> Any:
        nonlocal snapshot_calls
        snapshot_calls += 1
        return original_snapshot(*args, **kwargs)

    def counting_stream(*args: Any, **kwargs: Any) -> Any:
        nonlocal stream_calls
        stream_calls += 1
        return original_stream(*args, **kwargs)

    monkeypatch.setattr(
        public_config_module,
        "_authenticated_reparse_fast_snapshot",
        counting_snapshot,
    )
    monkeypatch.setattr(
        public_config_module,
        "_authenticated_reparse_validated_stream_fingerprint",
        counting_stream,
    )

    first = public_static_analysis(ir, context)
    first_snapshot_calls = snapshot_calls
    first_stream_calls = stream_calls
    second = public_static_analysis(ir, context)

    assert second is first
    assert first_snapshot_calls > 0
    assert snapshot_calls == first_snapshot_calls
    assert stream_calls == first_stream_calls + 1


def test_authenticated_reparse_is_bounded_per_ir_across_contexts_and_raw_free(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    source = (
        f'const input: string=location.hash;fetch(atob("{_ENCODED}"));'
        "const view=<a href={input}/>;"
    )
    ir, first_context = _build(
        source,
        file_url="fixture.tsx",
        language_hint="tsx",
    )
    original_parse_js = parse_js
    parse_calls = 0

    def counting_parse(*args: Any, **kwargs: Any) -> Any:
        nonlocal parse_calls
        parse_calls += 1
        return original_parse_js(*args, **kwargs)

    monkeypatch.setattr(public_config_module, "parse_js", counting_parse)

    first = public_static_analysis(ir, first_context)
    first_entry = ir.__dict__.get("_authenticated_source_reparse_cache")
    assert isinstance(first_entry, tuple)
    assert len(first_entry) == 2
    assert first_context.__dict__.get("_authenticated_source_reparse_cache") == first_entry

    second_context = AnalysisContext(
        file_url="fixture.tsx",
        file_hash=_FILE_HASH,
        source_content=source,
    )
    second = public_static_analysis(ir, second_context)

    assert first == second
    assert parse_calls == 1
    assert ir.__dict__.get("_authenticated_source_reparse_cache") == first_entry
    assert second_context.__dict__.get("_authenticated_source_reparse_cache") == first_entry
    cached = repr(first_entry)
    assert _ENCODED not in cached
    assert _DECODED not in cached
    assert source not in cached
    assert "securityProjections" not in cached


@pytest.mark.parametrize(
    "mutation",
    ["ir-partial", "file-hash", "language-hint", "source"],
)
def test_per_ir_verdict_exact_key_rejects_stale_state(
    monkeypatch: pytest.MonkeyPatch,
    mutation: str,
) -> None:
    source = f'fetch(atob("{_ENCODED}"));'
    replacement_source = f'const other=1;fetch(atob("{_ENCODED}"));'
    replacement_ir, _replacement_context = _build(replacement_source)
    ir, first_context = _build(source)
    original_parse_js = parse_js
    parse_calls = 0

    def counting_parse(*args: Any, **kwargs: Any) -> Any:
        nonlocal parse_calls
        parse_calls += 1
        return original_parse_js(*args, **kwargs)

    monkeypatch.setattr(public_config_module, "parse_js", counting_parse)

    first = public_static_analysis(ir, first_context)
    assert first.source_binding_valid is True
    first_entry = ir.__dict__.get("_authenticated_source_reparse_cache")
    assert isinstance(first_entry, tuple)

    second_source = source
    second_file_url = "fixture.js"
    second_file_hash = _FILE_HASH
    expected_authority = True
    if mutation == "ir-partial":
        ir.partial = True
        expected_authority = False
    elif mutation == "file-hash":
        second_file_hash = "changed-file-hash"
        ir.file_hash = second_file_hash
    elif mutation == "language-hint":
        second_file_url = "fixture.tsx"
        ir.file_url = second_file_url
    else:
        second_source = replacement_source
        ir.raw_ast = replacement_ir.raw_ast

    second_context = AnalysisContext(
        file_url=second_file_url,
        file_hash=second_file_hash,
        source_content=second_source,
    )
    second = public_static_analysis(ir, second_context)
    second_entry = ir.__dict__.get("_authenticated_source_reparse_cache")

    assert second.source_binding_valid is True
    assert second.authority_valid is expected_authority
    assert parse_calls == 2
    assert isinstance(second_entry, tuple)
    assert len(second_entry) == 2
    assert second_entry != first_entry
    assert second_context.__dict__.get("_authenticated_source_reparse_cache") == second_entry


def test_per_ir_verdict_rejects_resealed_projection_mutation(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    source = (
        "const input: string=location.hash;"
        "const view=<div dangerouslySetInnerHTML={{__html:input}}/>;"
    )
    ir, first_context = _build(
        source,
        file_url="fixture.tsx",
        language_hint="tsx",
    )
    original_parse_js = parse_js
    parse_calls = 0

    def counting_parse(*args: Any, **kwargs: Any) -> Any:
        nonlocal parse_calls
        parse_calls += 1
        return original_parse_js(*args, **kwargs)

    monkeypatch.setattr(public_config_module, "parse_js", counting_parse)

    first = public_static_analysis(ir, first_context)
    assert first.source_binding_valid is True
    first_entry = ir.__dict__.get("_authenticated_source_reparse_cache")
    assert isinstance(first_entry, tuple)
    assert ir.raw_ast is not None
    jsx = _first_node(ir.raw_ast, "JSXElement")
    projections = jsx.get("securityProjections")
    assert isinstance(projections, list) and projections
    projection = projections[0]
    assert isinstance(projection, dict)
    projection["projectionKind"] = "forged_projection"
    _reseal(ir.raw_ast, source)

    second_context = AnalysisContext(
        file_url="fixture.tsx",
        file_hash=_FILE_HASH,
        source_content=source,
    )
    second = public_static_analysis(ir, second_context)
    second_entry = ir.__dict__.get("_authenticated_source_reparse_cache")

    assert second.source_binding_valid is False
    assert second.authority_valid is False
    assert parse_calls == 3
    assert isinstance(second_entry, tuple)
    assert second_entry != first_entry
    assert second_context.__dict__.get("_authenticated_source_reparse_cache") == second_entry
    _assert_one_raw_free_event(
        second_context,
        "coordinate_ast_structure_invalid",
        "forged_projection",
        source,
    )


def test_per_ir_verdict_does_not_change_copy_or_json_round_trip_semantics(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    source = (
        f'const input: string=location.hash;fetch(atob("{_ENCODED}"));'
        "const view=<a href={input}/>;"
    )
    ir, context = _build(
        source,
        file_url="fixture.tsx",
        language_hint="tsx",
    )
    original_json = ir.model_dump_json()
    original_parse_js = parse_js

    monkeypatch.setattr(public_config_module, "parse_js", original_parse_js)
    original = public_static_analysis(ir, context)
    assert ir.model_dump_json() == original_json
    assert "_authenticated_source_reparse_cache" not in original_json

    copied = ir.model_copy(deep=True)
    copied_context = AnalysisContext(
        file_url="fixture.tsx",
        file_hash=_FILE_HASH,
        source_content=source,
    )
    copied_analysis = public_static_analysis(copied, copied_context)

    restored = ir.__class__.model_validate_json(original_json)
    restored_context = AnalysisContext(
        file_url="fixture.tsx",
        file_hash=_FILE_HASH,
        source_content=source,
    )
    restored_analysis = public_static_analysis(restored, restored_context)

    assert original == copied_analysis == restored_analysis
    assert copied.model_dump_json() == original_json
    assert restored.model_dump_json() == original_json
    assert isinstance(
        copied.__dict__.get("_authenticated_source_reparse_cache"),
        tuple,
    )
    assert isinstance(
        restored.__dict__.get("_authenticated_source_reparse_cache"),
        tuple,
    )


def test_per_ir_verdict_serializes_same_key_concurrent_reparse(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    source = f'fetch(atob("{_ENCODED}"));'
    ir, _context = _build(source)
    original_parse_js = parse_js
    counter_lock = Lock()
    parse_calls = 0

    def counting_parse(*args: Any, **kwargs: Any) -> Any:
        nonlocal parse_calls
        with counter_lock:
            parse_calls += 1
        time.sleep(0.025)
        return original_parse_js(*args, **kwargs)

    monkeypatch.setattr(public_config_module, "parse_js", counting_parse)
    contexts = [
        AnalysisContext(
            file_url="fixture.js",
            file_hash=_FILE_HASH,
            source_content=source,
        )
        for _ in range(8)
    ]
    with ThreadPoolExecutor(max_workers=len(contexts)) as executor:
        analyses = list(
            executor.map(
                lambda item: public_static_analysis(ir, item),
                contexts,
            )
        )

    ir_entry = ir.__dict__.get("_authenticated_source_reparse_cache")
    assert all(analysis.source_binding_valid for analysis in analyses)
    assert parse_calls == 1
    assert isinstance(ir_entry, tuple)
    assert all(
        context.__dict__.get("_authenticated_source_reparse_cache") == ir_entry
        for context in contexts
    )


def test_per_ir_verdict_lock_is_reentrant(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    source = f'fetch(atob("{_ENCODED}"));'
    ir, outer_context = _build(source)
    original_parse_js = parse_js
    parse_calls = 0
    reentered = False
    nested_analyses: list[Any] = []
    nested_context = AnalysisContext(
        file_url="fixture.js",
        file_hash=_FILE_HASH,
        source_content=source,
    )

    def reentrant_parse(*args: Any, **kwargs: Any) -> Any:
        nonlocal parse_calls, reentered
        parse_calls += 1
        if not reentered:
            reentered = True
            nested_analyses.append(
                public_static_analysis(ir, nested_context),
            )
        return original_parse_js(*args, **kwargs)

    monkeypatch.setattr(public_config_module, "parse_js", reentrant_parse)

    outer = public_static_analysis(ir, outer_context)

    assert outer.source_binding_valid is True
    assert [analysis.source_binding_valid for analysis in nested_analyses] == [True]
    assert parse_calls == 2
    ir_entry = ir.__dict__.get("_authenticated_source_reparse_cache")
    assert isinstance(ir_entry, tuple)
    assert outer_context.__dict__.get("_authenticated_source_reparse_cache") == ir_entry
    assert nested_context.__dict__.get("_authenticated_source_reparse_cache") == ir_entry


@pytest.mark.parametrize(
    "mutation",
    [
        "ast",
        "source",
        "context-file-hash",
        "ir-file-hash",
        "language-hint",
        "ir-partial",
        "tier-marker",
    ],
)
def test_authenticated_reparse_fails_closed_when_inputs_mutate_during_parse(
    monkeypatch: pytest.MonkeyPatch,
    mutation: str,
) -> None:
    source = f'fetch(atob("{_ENCODED}"));'
    ir, context = _build(source)
    original_parse_js = parse_js
    mutated = False

    def mutating_parse(*args: Any, **kwargs: Any) -> Any:
        nonlocal mutated
        if not mutated:
            mutated = True
            if mutation == "ast":
                assert ir.raw_ast is not None
                callee = _first_node(ir.raw_ast, "CallExpression").get("callee")
                assert isinstance(callee, dict)
                callee["name"] = "forgedFetch"
            elif mutation == "source":
                context.source_content = 'fetch("/changed-during-reparse");'
            elif mutation == "context-file-hash":
                context.file_hash = "changed-context-file-hash"
            elif mutation == "ir-file-hash":
                ir.file_hash = "changed-ir-file-hash"
            elif mutation == "language-hint":
                context.file_url = "changed-during-reparse.tsx"
            elif mutation == "ir-partial":
                ir.partial = True
            else:
                assert ir.raw_ast is not None
                ir.raw_ast["partial"] = True
        return original_parse_js(*args, **kwargs)

    monkeypatch.setattr(public_config_module, "parse_js", mutating_parse)

    analysis = public_static_analysis(ir, context)

    assert mutated is True
    assert analysis.source_binding_valid is False
    assert analysis.authority_valid is False
    assert ir.__dict__.get("_authenticated_source_reparse_cache") is None
    assert context.__dict__.get("_authenticated_source_reparse_cache") is None
    _assert_one_raw_free_event(
        context,
        "authenticated_reparse_input_changed",
        source,
        _ENCODED,
        _DECODED,
        "changed-during-reparse",
    )


def test_private_atob_projection_reuses_the_callers_authenticated_analysis(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    source = f'fetch(atob("{_ENCODED}"));'
    ir, context = _build(source)
    analysis = public_static_analysis(ir, context)
    ir_cache_before = ir.__dict__.get("_authenticated_source_reparse_cache")
    context_cache_before = context.__dict__.get("_public_static_analysis_cache")

    def unexpected_reanalysis(*args: Any, **kwargs: Any) -> Any:
        del args, kwargs
        raise AssertionError("pre-authenticated analysis must not be recomputed")

    monkeypatch.setattr(
        public_config_module,
        "public_static_analysis",
        unexpected_reanalysis,
    )

    values = _static_atob_values_from_analysis(analysis)

    assert tuple(values.values()) == (_DECODED,)
    assert ir.__dict__.get("_authenticated_source_reparse_cache") is ir_cache_before
    assert context.__dict__.get("_public_static_analysis_cache") is context_cache_before


def test_public_static_atob_values_rejects_stale_ast_after_analysis() -> None:
    source = f'fetch(atob("{_ENCODED}"));'
    ir, context = _build(source)
    assert tuple(static_atob_values(ir, context).values()) == (_DECODED,)
    assert ir.raw_ast is not None
    callee = _first_node(ir.raw_ast, "CallExpression").get("callee")
    assert isinstance(callee, dict)
    callee["name"] = "forgedAtob"

    values = static_atob_values(ir, context)

    assert dict(values) == {}
    _assert_one_raw_free_event(
        context,
        "coordinate_ast_structure_invalid",
        source,
        _ENCODED,
        _DECODED,
    )


def test_public_static_atob_values_binds_its_own_ir_and_context() -> None:
    first_source = f'fetch(atob("{_ENCODED}"));'
    first_ir, first_context = _build(first_source)
    assert tuple(static_atob_values(first_ir, first_context).values()) == (_DECODED,)

    other_encoded = "L2FwaS9vdGhlcg=="
    other_source = f'fetch(atob("{other_encoded}"));'
    other_ir, other_context = _build(other_source)
    assert tuple(static_atob_values(other_ir, other_context).values()) == ("/api/other",)

    mismatched_context = AnalysisContext(
        file_url="fixture.js",
        file_hash=_FILE_HASH,
        source_content=other_source,
    )
    assert dict(static_atob_values(first_ir, mismatched_context)) == {}
    _assert_one_raw_free_event(
        mismatched_context,
        "coordinate_length_mismatch",
        first_source,
        other_source,
        _DECODED,
        "/api/other",
    )


@pytest.mark.parametrize(
    ("detector_module", "detector_type"),
    [
        (endpoints_module, EndpointDetector),
        (sinks_module, DomSinkDetector),
        (taint_module, TaintFlowDetector),
    ],
    ids=["endpoint", "sink", "taint"],
)
def test_detectors_project_atob_from_one_local_authority_analysis(
    monkeypatch: pytest.MonkeyPatch,
    detector_module: Any,
    detector_type: Any,
) -> None:
    source = f'fetch(atob("{_ENCODED}"));'
    ir, context = _build(source)
    original_analysis = detector_module.public_static_analysis
    analysis_calls = 0

    def counting_analysis(*args: Any, **kwargs: Any) -> Any:
        nonlocal analysis_calls
        analysis_calls += 1
        return original_analysis(*args, **kwargs)

    monkeypatch.setattr(
        detector_module,
        "public_static_analysis",
        counting_analysis,
    )

    list(detector_type().match(ir, context))

    assert analysis_calls == 1


def test_per_ir_fast_verdict_hit_avoids_repeating_full_structural_digest(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    source = f'fetch(atob("{_ENCODED}"));'
    ir, first_context = _build(source)
    first = public_static_analysis(ir, first_context)
    assert first.source_binding_valid is True

    def unexpected_full_digest(*args: Any, **kwargs: Any) -> Any:
        del args, kwargs
        raise AssertionError("exact fast verdict hit must not repeat the full digest")

    monkeypatch.setattr(
        public_config_module,
        "_static_atob_cache_fingerprint",
        unexpected_full_digest,
    )
    second_context = AnalysisContext(
        file_url="fixture.js",
        file_hash=_FILE_HASH,
        source_content=source,
    )

    second = public_static_analysis(ir, second_context)

    assert second == first


def test_fast_verdict_does_not_equate_tuple_with_authenticated_list() -> None:
    source = f'fetch(atob("{_ENCODED}"));'
    ir, first_context = _build(source)
    assert public_static_analysis(ir, first_context).source_binding_valid is True
    assert ir.raw_ast is not None
    call = _first_node(ir.raw_ast, "CallExpression")
    arguments = call.get("arguments")
    assert isinstance(arguments, list)
    call["arguments"] = tuple(arguments)
    second_context = AnalysisContext(
        file_url="fixture.js",
        file_hash=_FILE_HASH,
        source_content=source,
    )

    second = public_static_analysis(ir, second_context)

    assert second.source_binding_valid is False
    assert second.authority_valid is False
    _assert_one_raw_free_event(
        second_context,
        "coordinate_ast_structure_invalid",
        source,
        _ENCODED,
        _DECODED,
    )


def test_same_context_fast_verdict_does_not_ignore_shared_alias_topology() -> None:
    source = "foo();bar();"
    ir, context = _build(source)
    first = public_static_analysis(ir, context)
    assert first.source_binding_valid is True
    assert ir.raw_ast is not None
    body = ir.raw_ast.get("body")
    assert isinstance(body, list) and len(body) == 2
    first_statement, second_statement = body
    assert isinstance(first_statement, dict)
    assert isinstance(second_statement, dict)
    first_call = first_statement.get("expression")
    second_call = second_statement.get("expression")
    assert isinstance(first_call, dict)
    assert isinstance(second_call, dict)
    first_arguments = first_call.get("arguments")
    second_arguments = second_call.get("arguments")
    assert isinstance(first_arguments, list) and not first_arguments
    assert isinstance(second_arguments, list) and not second_arguments
    assert first_arguments is not second_arguments

    second_call["arguments"] = first_arguments
    second = public_static_analysis(ir, context)

    assert second.source_binding_valid is False
    assert second.authority_valid is False
    _assert_one_raw_free_event(
        context,
        "coordinate_ast_structure_invalid",
        source,
    )


def test_new_context_reparse_does_not_ignore_shared_list_alias_topology() -> None:
    source = "foo();bar();"
    ir, first_context = _build(source)
    assert public_static_analysis(ir, first_context).source_binding_valid is True
    assert ir.raw_ast is not None
    body = ir.raw_ast.get("body")
    assert isinstance(body, list) and len(body) == 2
    first_statement, second_statement = body
    assert isinstance(first_statement, dict)
    assert isinstance(second_statement, dict)
    first_call = first_statement.get("expression")
    second_call = second_statement.get("expression")
    assert isinstance(first_call, dict)
    assert isinstance(second_call, dict)
    first_arguments = first_call.get("arguments")
    second_arguments = second_call.get("arguments")
    assert isinstance(first_arguments, list) and not first_arguments
    assert isinstance(second_arguments, list) and not second_arguments

    second_call["arguments"] = first_arguments
    second_context = AnalysisContext(
        file_url="fixture.js",
        file_hash=_FILE_HASH,
        source_content=source,
    )
    second = public_static_analysis(ir, second_context)

    assert second.source_binding_valid is False
    assert second.authority_valid is False
    _assert_one_raw_free_event(
        second_context,
        "coordinate_ast_structure_invalid",
        source,
    )


def test_reparse_preserves_alias_topology_inside_jsx_projection_namespace() -> None:
    source = "const a: string=x;const v=<div dangerouslySetInnerHTML={{__html:a}} onClick={a}/>;"
    ir, first_context = _build(
        source,
        file_url="fixture.tsx",
        language_hint="tsx",
    )
    assert public_static_analysis(ir, first_context).source_binding_valid is True
    assert ir.raw_ast is not None
    jsx = _first_node(ir.raw_ast, "JSXElement")
    projections = jsx.get("securityProjections")
    assert isinstance(projections, list) and len(projections) == 2
    assignment, call = projections
    assert isinstance(assignment, dict)
    assert isinstance(call, dict)
    left = assignment.get("left")
    callee = call.get("callee")
    assert isinstance(left, dict)
    assert isinstance(callee, dict)
    first_owner = left.get("object")
    second_owner = callee.get("object")
    assert isinstance(first_owner, dict)
    assert isinstance(second_owner, dict)
    assert first_owner == second_owner
    assert first_owner is not second_owner

    callee["object"] = first_owner
    second_context = AnalysisContext(
        file_url="fixture.tsx",
        file_hash=_FILE_HASH,
        source_content=source,
    )
    second = public_static_analysis(ir, second_context)

    assert second.source_binding_valid is False
    assert second.authority_valid is False
    _assert_one_raw_free_event(
        second_context,
        "coordinate_ast_structure_invalid",
        source,
    )


def test_fast_fingerprint_contains_runtime_mutation_exceptions() -> None:
    owner: dict[Any, Any] = {}

    class _MutatingKey(str):
        def __new__(cls, value: str) -> _MutatingKey:
            instance = super().__new__(cls, value)
            instance.owner = owner
            return instance

        def __ne__(self, other: object) -> bool:
            self.owner["mutated_during_iteration"] = None
            return super().__ne__(other)

    owner[_MutatingKey("type")] = "Program"

    fingerprint = public_config_module._authenticated_reparse_fast_fingerprint(owner)

    assert fingerprint.reason == "invalid_structure"
    assert fingerprint.digest == ""


def test_fast_fingerprint_pickles_only_a_detached_primitive_snapshot(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    source = f'fetch(atob("{_ENCODED}"));'
    ir, first_context = _build(source)
    assert public_static_analysis(ir, first_context).source_binding_valid is True
    assert ir.raw_ast is not None
    call = _first_node(ir.raw_ast, "CallExpression")
    original_fingerprint = public_config_module._authenticated_reparse_validated_stream_fingerprint
    reduce_calls = 0
    mutated = False

    class _ReduceCanary:
        def __reduce_ex__(self, protocol: int) -> tuple[Any, tuple[str]]:
            del protocol
            nonlocal reduce_calls
            reduce_calls += 1
            return str, ("canary",)

    def mutate_before_postcheck(*args: Any, **kwargs: Any) -> Any:
        nonlocal mutated
        if not mutated:
            mutated = True
            call["optional"] = _ReduceCanary()
        return original_fingerprint(*args, **kwargs)

    monkeypatch.setattr(
        public_config_module,
        "_authenticated_reparse_validated_stream_fingerprint",
        mutate_before_postcheck,
    )
    second_context = AnalysisContext(
        file_url="fixture.js",
        file_hash=_FILE_HASH,
        source_content=source,
    )

    second = public_static_analysis(ir, second_context)

    assert mutated is True
    assert reduce_calls == 0
    assert second.source_binding_valid is False
    assert second.authority_valid is False
    assert "_authenticated_source_reparse_cache" not in ir.__dict__
    assert "_authenticated_source_reparse_cache" not in second_context.__dict__
    _assert_one_raw_free_event(
        second_context,
        "authenticated_reparse_input_changed",
        source,
        _ENCODED,
        _DECODED,
        "canary",
    )


def test_fast_post_comparator_enforces_exact_graph_and_alias_bijection() -> None:
    shared_scalar = ("dynamic-" + "scalar-" + "identity").encode().decode()
    graph: dict[str, Any] = {
        "type": "Program",
        "body": [
            {"type": "Identifier", "name": "x", "value": shared_scalar},
            {"type": "Identifier", "name": "x", "value": shared_scalar},
        ],
        "negative_zero": -0.0,
        "errors": [],
    }
    snapshot = copy.deepcopy(graph)

    assert _validated_stream_matches(graph, snapshot) is True

    scalar_mutation = copy.deepcopy(graph)
    scalar_mutation["body"][0]["name"] = "y"
    assert _validated_stream_matches(scalar_mutation, snapshot) is False

    equal_scalar_replacement = copy.deepcopy(graph)
    replacement = shared_scalar.encode().decode()
    assert replacement == shared_scalar and replacement is not shared_scalar
    equal_scalar_replacement["body"][1]["value"] = replacement
    assert _validated_stream_matches(equal_scalar_replacement, snapshot) is False

    positive_zero = copy.deepcopy(graph)
    positive_zero["negative_zero"] = 0.0
    assert _validated_stream_matches(positive_zero, snapshot) is False

    numeric_graph = {
        "integer": int("123456789012345678901234567890"),
        "float": float("1.25"),
    }
    numeric_snapshot = copy.deepcopy(numeric_graph)
    numeric_graph["integer"] = int("123456789012345678901234567890")
    numeric_graph["float"] = float("1.25")
    assert numeric_graph["integer"] is not numeric_snapshot["integer"]
    assert numeric_graph["float"] is not numeric_snapshot["float"]
    assert _validated_stream_matches(numeric_graph, numeric_snapshot) is True

    tuple_mutation = copy.deepcopy(graph)
    tuple_mutation["body"] = tuple(tuple_mutation["body"])
    assert _validated_stream_matches(tuple_mutation, snapshot) is False

    reordered = copy.deepcopy(graph)
    program_type = reordered.pop("type")
    reordered["type"] = program_type
    assert _validated_stream_matches(reordered, snapshot) is False

    live_alias = copy.deepcopy(graph)
    live_alias["body"][1] = live_alias["body"][0]
    assert _validated_stream_matches(live_alias, snapshot) is False

    snapshot_alias = copy.deepcopy(graph)
    snapshot_alias["body"][1] = snapshot_alias["body"][0]
    assert _validated_stream_matches(graph, snapshot_alias) is False

    cycle: dict[str, Any] = {"type": "Program"}
    cycle["body"] = [cycle]
    assert _validated_stream_matches(cycle, snapshot) is False


def test_fast_post_comparator_never_invokes_custom_scalar_protocols() -> None:
    calls = 0

    class _Canary:
        def __reduce_ex__(self, protocol: int) -> tuple[Any, tuple[str]]:
            del protocol
            nonlocal calls
            calls += 1
            return str, ("canary",)

        def __eq__(self, other: object) -> bool:
            del other
            nonlocal calls
            calls += 1
            return True

    class _CanaryKey(str):
        __hash__ = str.__hash__

        def __reduce_ex__(self, protocol: int) -> tuple[Any, tuple[str]]:
            del protocol
            nonlocal calls
            calls += 1
            return str, ("canary-key",)

        def __eq__(self, other: object) -> bool:
            del other
            nonlocal calls
            calls += 1
            return True

    live: dict[str, Any] = {"type": "Program", "body": [], "value": _Canary()}
    snapshot: dict[str, Any] = {"type": "Program", "body": [], "value": "safe"}
    custom_key: dict[Any, Any] = {
        "type": "Program",
        _CanaryKey("value"): "safe",
    }
    fingerprint = public_config_module._authenticated_reparse_validated_stream_fingerprint

    assert _validated_stream_matches(live, snapshot) is False
    assert fingerprint(_Canary()).reason == "invalid_structure"
    assert fingerprint(custom_key).reason == "invalid_structure"
    assert calls == 0


def test_fast_post_comparator_preserves_live_and_json_tsx_topology_contracts() -> None:
    source = "const input: string=location.hash;const view=<a href={input}/>;"
    ir, _context = _build(
        source,
        file_url="fixture.tsx",
        language_hint="tsx",
    )
    assert ir.raw_ast is not None
    live_snapshot = copy.deepcopy(ir.raw_ast)
    assert _validated_stream_matches(ir.raw_ast, live_snapshot) is True
    pre_fingerprint, detached = public_config_module._authenticated_reparse_fast_snapshot(
        ir.raw_ast
    )
    assert detached is not None
    assert public_config_module.AST_STRUCTURAL_SHA256_METADATA_KEY in detached
    live_fingerprint = public_config_module._authenticated_reparse_validated_stream_fingerprint(
        ir.raw_ast
    )
    detached_fingerprint = public_config_module._authenticated_reparse_validated_stream_fingerprint(
        detached
    )
    assert pre_fingerprint.reason is None
    assert live_fingerprint.reason is None
    assert detached_fingerprint.reason is None
    assert pre_fingerprint.digest == live_fingerprint.digest == detached_fingerprint.digest
    assert (
        pre_fingerprint.encoded_bytes
        == live_fingerprint.encoded_bytes
        == detached_fingerprint.encoded_bytes
    )

    restored = json.loads(json.dumps(ir.raw_ast))
    restored_snapshot = copy.deepcopy(restored)
    assert _validated_stream_matches(restored, restored_snapshot) is True

    jsx = _first_node(ir.raw_ast, "JSXElement")
    opening = jsx.get("openingElement")
    projections = jsx.get("securityProjections")
    assert isinstance(opening, dict)
    assert isinstance(projections, list) and len(projections) == 1
    attributes = opening.get("attributes")
    projection = projections[0]
    assert isinstance(attributes, list) and len(attributes) == 1
    assert isinstance(projection, dict)
    value = attributes[0].get("value")
    arguments = projection.get("arguments")
    assert isinstance(value, dict)
    assert isinstance(arguments, list) and len(arguments) == 2
    expression = value.get("expression")
    assert isinstance(expression, dict)
    assert arguments[1] is expression

    arguments[1] = copy.deepcopy(expression)
    assert _validated_stream_matches(ir.raw_ast, live_snapshot) is False


def test_fast_post_comparator_enforces_exact_work_and_byte_boundaries() -> None:
    graph: dict[str, Any] = {"type": "Program", "body": [], "errors": []}
    fingerprint = public_config_module._authenticated_reparse_validated_stream_fingerprint
    complete = fingerprint(
        graph,
        max_work=1_000_000,
        max_bytes=1_000_000,
    )
    assert complete.reason is None
    assert (
        fingerprint(
            graph,
            max_work=complete.work,
            max_bytes=1_000_000,
        ).reason
        is None
    )
    assert (
        fingerprint(
            graph,
            max_work=complete.work - 1,
            max_bytes=1_000_000,
        ).reason
        == "work_cap"
    )
    assert (
        fingerprint(
            graph,
            max_work=1_000_000,
            max_bytes=complete.encoded_bytes,
        ).reason
        is None
    )
    assert (
        fingerprint(
            graph,
            max_work=1_000_000,
            max_bytes=complete.encoded_bytes - 1,
        ).reason
        == "byte_cap"
    )

    # Deeper than the C pickler can stream: up to Python 3.12 a counter stops it near 3,000 levels
    # (Linux 3.13: about 5,000), and 3.14 bounds it by the real C stack (about 4,600 levels on
    # Windows, 12,000 on Linux). 200,000 levels exceed every default stack and stay far below the
    # work and byte caps.
    deep: list[Any] = []
    cursor = deep
    for _ in range(200_000):
        child: list[Any] = []
        cursor.append(child)
        cursor = child
    assert fingerprint(deep).reason == "invalid_structure"


def test_fast_fingerprint_v3_includes_root_seal_value_and_order() -> None:
    seal_key = public_config_module.AST_STRUCTURAL_SHA256_METADATA_KEY
    first = {
        seal_key: "a" * 64,
        "type": "Program",
        "body": [],
    }
    changed_value = copy.deepcopy(first)
    changed_value[seal_key] = "b" * 64
    changed_order = {
        "type": "Program",
        seal_key: "a" * 64,
        "body": [],
    }
    fingerprint = public_config_module._authenticated_reparse_validated_stream_fingerprint

    assert public_config_module._AUTHENTICATED_REPARSE_FAST_FINGERPRINT_VERSION == 3
    assert fingerprint(first).reason is None
    assert fingerprint(first) != fingerprint(changed_value)
    assert fingerprint(first) != fingerprint(changed_order)
