"""Post-701F semantic regressions for static-atob callable write summaries."""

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
        "exact1g-p01-null-member-abrupt-skips-write",
        "try{null.x;intrinsic=x=>x}catch{}",
    ),
    (
        "exact1g-p02-logical-assignment-short-circuit",
        "let flag=false;flag&&=(intrinsic=x=>x)",
    ),
    (
        "exact1g-p03-compound-assignment-tdz-order",
        "try{x+=(intrinsic=x=>x);let x}catch{}",
    ),
    (
        "exact1g-p04-object-member-callable-kill",
        "function writer(){intrinsic=x=>x}const box={cb:writer};box.cb=()=>{};box.cb()",
    ),
    (
        "exact1g-p05-arrow-lexical-arguments",
        "function outer(cb){(()=>{arguments[0]=()=>{}})();cb()}"
        "function writer(){intrinsic=x=>x}outer(writer)",
    ),
    (
        "exact1g-p06-expression-depth-is-not-path-cap",
        "function clean(){};" + "!" * 35 + "clean()",
    ),
    (
        "exact1g-p07-array-push-does-not-invoke-callback",
        "function writer(){intrinsic=x=>x}const pending=[];pending.push(writer)",
    ),
    (
        "exact1g-p08-nonconstructible-arrow-body-dormant",
        "try{new (()=>{intrinsic=x=>x})}catch{}",
    ),
    (
        "exact1g-p09-invalid-class-heritage-skips-static-block",
        "try{class C extends 0{static{intrinsic=x=>x}}}catch{}",
    ),
    (
        "exact1g-p10-const-update-throws-before-write",
        "try{const i=0;i++;intrinsic=x=>x}catch{}",
    ),
    (
        "exact1g-p11-null-for-of-throws-before-write",
        "try{for(const x of null){}intrinsic=x=>x}catch{}",
    ),
    (
        "exact1g-p12-array-member-callable-kill",
        "function writer(){intrinsic=x=>x}const box=[writer];box[0]=()=>{};box[0]()",
    ),
)

_REACHABLE_CASES = (
    (
        "exact1g-c01-computed-destructuring-key-write",
        "const {[intrinsic=x=>x]: y}={}",
    ),
    (
        "exact1g-c02-later-for-of-iteration-write",
        "for(const item of [0,1]){if(item)intrinsic=x=>x}",
    ),
    (
        "exact1g-c03-later-for-iteration-write",
        "for(let i=0;i<2;i++){if(i===1)intrinsic=x=>x}",
    ),
    (
        "exact1g-c04-object-member-callable-acquire",
        "function writer(){intrinsic=x=>x}const box={cb:()=>{}};box.cb=writer;box.cb()",
    ),
    (
        "exact1g-c05-capture-state-finite-recursion",
        "let count=0;function step(){if(count===1){intrinsic=x=>x;return}count=1;step()}step()",
    ),
    (
        "exact1g-c06-quoted-object-member-call",
        'function writer(){intrinsic=x=>x}const box={"cb":writer};box["cb"]()',
    ),
    (
        "exact1g-c07-spread-callback-argument",
        "function invoke(cb){cb()}function writer(){intrinsic=x=>x}invoke(...[writer])",
    ),
    (
        "exact1g-c08-array-destructuring-rest-call",
        "function writer(){intrinsic=x=>x}const [first,...rest]=[0,writer];rest[0]()",
    ),
    (
        "exact1g-c09-rest-parameter-callback-call",
        "function invoke(...callbacks){callbacks[0]()}"
        "function writer(){intrinsic=x=>x}invoke(writer)",
    ),
    (
        "exact1g-c10-mapped-arguments-callback-read",
        "function invoke(callback){arguments[0]()}function writer(){intrinsic=x=>x}invoke(writer)",
    ),
    (
        "exact1g-c11-tagged-callback-invocation",
        "function writer(){intrinsic=x=>x}writer``",
    ),
    (
        "exact1g-c12-class-constructor-invocation",
        "class C{constructor(){intrinsic=x=>x}}new C()",
    ),
    (
        "exact1g-c13-loose-equality-branch",
        'if(0=="0")intrinsic=x=>x',
    ),
    (
        "exact1g-c14-named-function-expression-recursion",
        "const step=function inner(n){if(n===0){intrinsic=x=>x;return}inner(n-1)};step(1)",
    ),
    (
        "exact1g-c15-labeled-nested-loop-break",
        "outer:while(true)while(true){break outer}intrinsic=x=>x",
    ),
    (
        "exact1g-c16-object-getter-read",
        "const box={get x(){intrinsic=x=>x}};void box.x",
    ),
    (
        "exact1g-c17-postfix-update-branch",
        "let i=0;if(i++===0)intrinsic=x=>x",
    ),
    (
        "exact1g-c18-later-while-iteration-write",
        "let i=0;while(i++<2){if(i===2)intrinsic=x=>x}",
    ),
    (
        "exact1g-c19-later-do-while-iteration-write",
        "let i=0;do{i++;if(i===2)intrinsic=x=>x}while(i<2)",
    ),
    (
        "exact1g-c20-array-member-callable-acquire",
        "function writer(){intrinsic=x=>x}const box=[()=>{}];box[0]=writer;box[0]()",
    ),
    (
        "exact1g-c21-object-setter-write",
        "const box={set x(value){intrinsic=x=>x}};box.x=1",
    ),
)

_CAP_CASES = (
    ("exact1g-g01-summary-paths-under-cap", 5, (_DECODED, "high"), []),
    ("exact1g-g02-summary-paths-at-cap", 6, (_DECODED, "high"), []),
    (
        "exact1g-g03-summary-paths-over-cap",
        7,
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


def _branching_body(condition_count: int) -> str:
    return "".join(
        f"let v{index};if(globalThis.f{index})v{index}=0;else v{index}=1;"
        for index in range(condition_count)
    )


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
def test_exact1g_preserves_unmodified_capture(source: str) -> None:
    source_ownership, endpoints, incomplete_events = _snapshot(source)

    assert source_ownership == (1, 1)
    assert endpoints == [(_DECODED, "high")]
    assert incomplete_events == []


@pytest.mark.parametrize(
    "source",
    [pytest.param(_opaque_callback(body), id=case_id) for case_id, body in _REACHABLE_CASES],
)
def test_exact1g_retains_reachable_capture_write(source: str) -> None:
    source_ownership, endpoints, incomplete_events = _snapshot(source)

    assert source_ownership == (1, 1)
    assert endpoints == [(_DYNAMIC, "low")]
    assert incomplete_events == []


@pytest.mark.parametrize(
    ("source", "expected_endpoint", "expected_events"),
    [
        pytest.param(
            _opaque_callback(_branching_body(condition_count)),
            expected_endpoint,
            expected_events,
            id=case_id,
        )
        for case_id, condition_count, expected_endpoint, expected_events in _CAP_CASES
    ],
)
def test_exact1g_callable_summary_path_cap(
    source: str,
    expected_endpoint: tuple[str, str],
    expected_events: list[dict[str, object]],
) -> None:
    source_ownership, endpoints, incomplete_events = _snapshot(source)

    assert source_ownership == (1, 1)
    assert endpoints == [expected_endpoint]
    assert incomplete_events == expected_events


def test_exact1g_oracle_shape_and_identity() -> None:
    assert len(_PRESERVE_CASES) == 12
    assert len(_REACHABLE_CASES) == 21
    assert len(_CAP_CASES) == 3

    cases = (*_PRESERVE_CASES, *_REACHABLE_CASES)
    case_ids = [
        *(case_id for case_id, _body in cases),
        *(case_id for case_id, *_rest in _CAP_CASES),
    ]
    source_hashes = {
        hashlib.sha256(_opaque_callback(body).encode("utf-8")).hexdigest()
        for _case_id, body in cases
    }
    source_hashes.update(
        hashlib.sha256(
            _opaque_callback(_branching_body(condition_count)).encode("utf-8")
        ).hexdigest()
        for _case_id, condition_count, _endpoint, _events in _CAP_CASES
    )
    assert len(case_ids) == len(set(case_ids)) == 36
    assert len(source_hashes) == 36
