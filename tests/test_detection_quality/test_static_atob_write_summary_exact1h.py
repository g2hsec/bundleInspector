"""Post-BE80 escaping, iteration-cap, and array-spread regressions."""

from __future__ import annotations

import hashlib

import pytest

from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.rules.base import AnalysisContext
from bundleInspector.rules.detectors.endpoints import EndpointDetector
from bundleInspector.rules.detectors.public_config import public_static_analysis
from tests.fixtures.wpa_lane_support import authenticated
from tests.test_detection_quality.atob_summary_support import (
    opaque_callback_source,
    source_owned_atob_facts,
)

_DECODED = "/api/admin-export"
_DYNAMIC = "${dynamic}"
_ENCODED = "L2FwaS9hZG1pbi1leHBvcnQ="

_PRESERVE_CASES = (
    (
        "exact1h-p01-returned-arrow-outer-arguments-kill",
        "function outer(cb){const kill=()=>{arguments[0]=()=>{}};"
        "return ()=>{kill();cb()}}function writer(){intrinsic=x=>x}outer(writer)()",
    ),
    (
        "exact1h-p02-intervening-arrow-outer-arguments-kill",
        "function invoke(cb){cb()}function outer(cb){"
        "const kill=()=>{arguments[0]=()=>{}};return ()=>{invoke(kill);cb()}}"
        "function writer(){intrinsic=x=>x}outer(writer)()",
    ),
    (
        "exact1h-p03-known-for-of-beyond-eight-clean",
        "for(const item of [0,1,2,3,4,5,6,7,8,9,10,11]){void item}",
    ),
    (
        "exact1h-p04-array-spread-element-kill",
        "function writer(){intrinsic=x=>x}const orig=[writer];"
        "const copy=[...orig];copy[0]=()=>{};copy[0]()",
    ),
    (
        "exact1h-p06-intervening-writer-decoy-does-not-rebind-arrow-arguments",
        "function make(cb){return ()=>arguments[0]()}function writer(){intrinsic=x=>x}"
        "function invoke(decoy,fn){fn()}invoke(writer,make(()=>{}))",
    ),
)

_REACHABLE_CASES = (
    (
        "exact1h-c01-returned-arrow-outer-arguments-read",
        "function make(callback){return ()=>arguments[0]()}"
        "function writer(){intrinsic=x=>x}const later=make(writer);later()",
    ),
    (
        "exact1h-c02-intervening-arrow-outer-arguments-read",
        "function invoke(cb){cb()}function outer(callback){"
        "const arrow=()=>arguments[0]();invoke(arrow)}"
        "function writer(){intrinsic=x=>x}outer(writer)",
    ),
    (
        "exact1h-c03-nested-returned-arrow-outer-arguments-read",
        "function outer(callback){return ()=>()=>arguments[0]()}"
        "function writer(){intrinsic=x=>x}outer(writer)()()",
    ),
    (
        "exact1h-c04-for-ninth-iteration-write",
        "for(let i=0;i<9;i++){if(i===8)intrinsic=x=>x}",
    ),
    (
        "exact1h-c05-while-ninth-iteration-write",
        "let i=0;while(i<9){if(i===8)intrinsic=x=>x;i++}",
    ),
    (
        "exact1h-c06-do-while-ninth-iteration-write",
        "let i=0;do{if(i===8)intrinsic=x=>x;i++}while(i<9)",
    ),
    (
        "exact1h-c07-known-for-of-beyond-eight-write",
        "for(const item of [0,1,2,3,4,5,6,7,8,9,10,11]){if(item===11)intrinsic=x=>x}",
    ),
    (
        "exact1h-c08-array-spread-snapshot-survives-source-kill",
        "function writer(){intrinsic=x=>x}const orig=[writer];"
        "const copy=[...orig];orig[0]=()=>{};copy[0]()",
    ),
    (
        "exact1h-c09-array-spread-container-is-independent",
        "function writer(){intrinsic=x=>x}const orig=[writer];"
        "const copy=[...orig];copy[0]=()=>{};orig[0]()",
    ),
    (
        "exact1h-c10-aggregate-state-finite-recursion",
        "function step(box){if(box.count===1){intrinsic=x=>x;return}"
        "box.count=1;step(box)}step({count:0})",
    ),
    (
        "exact1h-c11-class-instance-field-initializer",
        "class C{field=(intrinsic=x=>x)}new C()",
    ),
    (
        "exact1h-c12-inherited-default-constructor",
        "class Base{constructor(){intrinsic=x=>x}}class C extends Base{}new C()",
    ),
    (
        "exact1h-c13-getter-only-assignment-preserves-accessor",
        "function writer(){intrinsic=x=>x}const box={get cb(){return writer}};"
        "box.cb=()=>{};box.cb()",
    ),
    (
        "exact1h-c14-object-spread-invokes-getter",
        "const source={get cb(){intrinsic=x=>x;return ()=>{}}};const copy={...source};void copy",
    ),
    (
        "exact1h-c15-call-spread-projects-arguments",
        "function invoke(cb){cb()}function writer(){intrinsic=x=>x}invoke.call(null,...[writer])",
    ),
    (
        "exact1h-c16-bind-spread-projects-arguments",
        "function invoke(cb){cb()}function writer(){intrinsic=x=>x}"
        "const bound=invoke.bind(null,...[writer]);bound()",
    ),
    (
        "exact1h-c17-passed-arrow-retains-dirty-arguments",
        "function make(cb){return ()=>arguments[0]()}function writer(){intrinsic=x=>x}"
        "function invoke(fn){fn()}invoke(make(writer))",
    ),
    (
        "exact1h-c18-returned-arrow-mapped-arguments-promotion",
        "function make(cb){return [value=>{arguments[0]=value},()=>arguments[0]()]};"
        "function writer(){intrinsic=x=>x}const pair=make(()=>{});"
        "pair[0](writer);pair[1]()",
    ),
    (
        "exact1h-c19-arrow-retains-inner-ordinary-owner",
        "function make(outer){return function middle(inner){return ()=>arguments[0]()}}"
        "function writer(){intrinsic=x=>x}const arrow=make(()=>{})(writer);arrow()",
    ),
    (
        "exact1h-c20-lexical-arguments-dirty-first-cache-order",
        "function make(cb){return ()=>arguments[0]()}function writer(){intrinsic=x=>x}"
        "const dirty=make(writer),clean=make(()=>{});dirty();clean()",
    ),
    (
        "exact1h-c21-lexical-arguments-clean-first-cache-order",
        "function make(cb){return ()=>arguments[0]()}function writer(){intrinsic=x=>x}"
        "const clean=make(()=>{}),dirty=make(writer);clean();dirty()",
    ),
)


def _counted_for(iterations: int, write_index: int | None = None) -> str:
    write = f"if(i==={write_index})intrinsic=x=>x;" if write_index is not None else ""
    return f"for(let i=0;i<{iterations};i++){{{write}}}"


_CAP_CASES = (
    (
        "exact1h-g01-loop-iterations-at-cap",
        _counted_for(64),
        (_DECODED, "high"),
        [],
    ),
    (
        "exact1h-g02-loop-iterations-over-cap-clean",
        _counted_for(65),
        (_DYNAMIC, "low"),
        [
            {
                "component": "endpoint_detector",
                "rule_id": "endpoint-detector",
                "phase": "http_provenance",
                "reason": "callable_summary_budget_exhausted",
                "partial_results": True,
                "limit": 64,
                "coverage_preserved": True,
            }
        ],
    ),
    (
        "exact1h-g03-loop-iterations-over-cap-late-write",
        _counted_for(65, 64),
        (_DYNAMIC, "low"),
        [
            {
                "component": "endpoint_detector",
                "rule_id": "endpoint-detector",
                "phase": "http_provenance",
                "reason": "callable_summary_budget_exhausted",
                "partial_results": True,
                "limit": 64,
                "coverage_preserved": True,
            }
        ],
    ),
)


def _opaque_callback(body: str) -> str:
    return opaque_callback_source(body)


def _snapshot(
    source: str,
) -> tuple[tuple[int, int], list[tuple[str, str]], list[dict[str, object]]]:
    parsed = parse_js(source)
    assert parsed.success
    assert not parsed.partial
    assert parsed.ast is not None
    ir = build_ir(parsed.ast, "fixture.js", "fixture-hash")
    context = AnalysisContext(
        file_url="fixture.js",
        file_hash="fixture-hash",
        source_content=source,
    )
    atob_candidates = source_owned_atob_facts(public_static_analysis(ir, context))
    source_ownership = (
        len(atob_candidates),
        sum(candidate.decoded_value == _DECODED for candidate in atob_candidates),
    )
    endpoints = [
        (finding.extracted_value, finding.confidence.value)
        for finding in authenticated(EndpointDetector().match(ir, context), context.source_content)
        if finding.value_type == "api_endpoint"
    ]
    incomplete_events = [
        dict(event)
        for event in context.metadata.get("analysis_incomplete", [])
        if isinstance(event, dict) and event.get("reason") == "callable_summary_budget_exhausted"
    ]
    return source_ownership, endpoints, incomplete_events


@pytest.mark.parametrize(
    "source",
    [pytest.param(_opaque_callback(body), id=case_id) for case_id, body in _PRESERVE_CASES],
)
def test_exact1h_preserves_unmodified_capture(source: str) -> None:
    source_ownership, endpoints, incomplete_events = _snapshot(source)

    assert source_ownership == (1, 1)
    assert endpoints == [(_DECODED, "high")]
    assert incomplete_events == []


@pytest.mark.parametrize(
    "source",
    [pytest.param(_opaque_callback(body), id=case_id) for case_id, body in _REACHABLE_CASES],
)
def test_exact1h_retains_reachable_capture_write(source: str) -> None:
    source_ownership, endpoints, incomplete_events = _snapshot(source)

    assert source_ownership == (1, 1)
    assert endpoints == [(_DYNAMIC, "low")]
    assert incomplete_events == []


@pytest.mark.parametrize(
    ("source", "expected_endpoint", "expected_events"),
    [
        pytest.param(
            _opaque_callback(body),
            expected_endpoint,
            expected_events,
            id=case_id,
        )
        for case_id, body, expected_endpoint, expected_events in _CAP_CASES
    ],
)
def test_exact1h_callable_summary_loop_cap(
    source: str,
    expected_endpoint: tuple[str, str],
    expected_events: list[dict[str, object]],
) -> None:
    source_ownership, endpoints, incomplete_events = _snapshot(source)

    assert source_ownership == (1, 1)
    assert endpoints == [expected_endpoint]
    assert incomplete_events == expected_events


def test_exact1h_oracle_shape_and_identity() -> None:
    assert len(_PRESERVE_CASES) == 5
    assert len(_REACHABLE_CASES) == 21
    assert len(_CAP_CASES) == 3

    semantic_cases = (*_PRESERVE_CASES, *_REACHABLE_CASES)
    case_ids = [
        *(case_id for case_id, _body in semantic_cases),
        *(case_id for case_id, *_rest in _CAP_CASES),
    ]
    sources = [
        *(_opaque_callback(body) for _case_id, body in semantic_cases),
        *(_opaque_callback(body) for _case_id, body, _endpoint, _events in _CAP_CASES),
    ]
    source_hashes = {hashlib.sha256(source.encode("utf-8")).hexdigest() for source in sources}

    assert len(case_ids) == len(set(case_ids)) == 29
    assert len(source_hashes) == 29
