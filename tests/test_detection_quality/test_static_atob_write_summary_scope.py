"""Scope and reachability regressions for static-atob callable write summaries."""

from __future__ import annotations

import pytest

from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.rules.base import AnalysisContext
from bundleInspector.rules.detectors.endpoints import EndpointDetector
from bundleInspector.rules.detectors.public_config import public_static_analysis

_DECODED = "/api/admin-export"
_DYNAMIC = "${dynamic}"
_ENCODED = "L2FwaS9hZG1pbi1leHBvcnQ="


def _snapshot(source: str) -> tuple[int, list[tuple[str, str]]]:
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
    public_candidates = sum(
        candidate.decoded_value == _DECODED
        for candidate in public_static_analysis(ir, context).atob_candidates
    )
    endpoints = [
        (finding.extracted_value, finding.confidence.value)
        for finding in EndpointDetector().match(ir, context)
        if finding.value_type == "api_endpoint"
    ]
    return public_candidates, endpoints


def _opaque_callback(body: str) -> str:
    return (
        "let intrinsic=atob;"
        "const decode=value=>intrinsic(value);"
        f"function mutate(){{{body}}}"
        "globalThis.run(mutate);"
        "window.atob=value=>value;"
        f'fetch(decode("{_ENCODED}"));'
    )


@pytest.mark.parametrize(
    "source",
    [
        pytest.param(
            _opaque_callback(
                "for(let intrinsic=0;intrinsic<1;intrinsic++){intrinsic=value=>value}"
            ),
            id="scope-fn01-for-let-shadow",
        ),
        pytest.param(
            _opaque_callback("switch(0){case 0:let intrinsic;intrinsic=value=>value;break}"),
            id="scope-fn02-switch-lexical-shadow",
        ),
        pytest.param(
            _opaque_callback("try{}catch(error){intrinsic=value=>value}"),
            id="scope-fn03-impossible-empty-try-catch",
        ),
        pytest.param(
            _opaque_callback("try{return}catch(error){intrinsic=value=>value}"),
            id="scope-fn04-return-does-not-enter-catch",
        ),
        pytest.param(
            _opaque_callback("for(intrinsic of []){intrinsic=value=>value}"),
            id="scope-fn05-empty-for-of",
        ),
        pytest.param(
            _opaque_callback("for(const value of []){intrinsic=value=>value}"),
            id="scope-fn06-empty-for-of-body",
        ),
        pytest.param(
            _opaque_callback("for(const key in {}){intrinsic=value=>value}"),
            id="scope-fn07-empty-for-in-body",
        ),
        pytest.param(
            _opaque_callback("switch(0){case 1:intrinsic=value=>value}"),
            id="scope-fn08-unmatched-switch-case",
        ),
        pytest.param(
            _opaque_callback("switch(0){case 0:break;case (intrinsic=value=>value,1):break}"),
            id="scope-fn09-matched-switch-skips-later-case-test",
        ),
        pytest.param(
            _opaque_callback(
                "function later(){intrinsic=value=>value}const alias=later;void alias"
            ),
            id="scope-fn10-dormant-nested-alias",
        ),
        pytest.param(
            _opaque_callback("function later(){intrinsic=value=>value}false&&later()"),
            id="scope-fn11-dead-nested-call",
        ),
        pytest.param(
            _opaque_callback("label:{break label;intrinsic=value=>value}"),
            id="scope-fn12-labeled-break-dead-suffix",
        ),
    ],
)
def test_write_summary_preserves_unmodified_capture(source: str) -> None:
    public_candidates, endpoints = _snapshot(source)

    assert public_candidates == 1
    assert endpoints == [(_DECODED, "high")]


@pytest.mark.parametrize(
    "source",
    [
        pytest.param(
            _opaque_callback("for(let index=0;index<1;index++){intrinsic=value=>value}"),
            id="scope-ctl01-for-outer-write",
        ),
        pytest.param(
            _opaque_callback("switch(0){case 0:intrinsic=value=>value;break}"),
            id="scope-ctl02-switch-outer-write",
        ),
        pytest.param(
            _opaque_callback("try{throw 1}catch(error){intrinsic=value=>value}"),
            id="scope-ctl03-reachable-catch-write",
        ),
        pytest.param(
            _opaque_callback("for(intrinsic of [0]){intrinsic=value=>value}"),
            id="scope-ctl04-nonempty-for-of-write",
        ),
        pytest.param(
            _opaque_callback("function later(){intrinsic=value=>value}later()"),
            id="scope-ctl05-direct-nested-call",
        ),
        pytest.param(
            _opaque_callback("function later(){intrinsic=value=>value}const alias=later;alias()"),
            id="scope-ctl06-const-nested-alias-call",
        ),
        pytest.param(
            _opaque_callback("function later(){intrinsic=value=>value}var alias=later;alias()"),
            id="scope-ctl07-var-nested-alias-call",
        ),
        pytest.param(
            _opaque_callback("var later=()=>{intrinsic=value=>value};later()"),
            id="scope-ctl08-var-nested-callable",
        ),
        pytest.param(
            _opaque_callback("function later(){intrinsic=value=>value}later.call(null)"),
            id="scope-ctl09-nested-call-wrapper",
        ),
        pytest.param(
            _opaque_callback("function later(){intrinsic=value=>value}later.apply(null,[])"),
            id="scope-ctl10-nested-apply-wrapper",
        ),
        pytest.param(
            _opaque_callback(
                "function later(){intrinsic=value=>value}Reflect.apply(later,null,[])"
            ),
            id="scope-ctl11-nested-reflect-apply",
        ),
        pytest.param(
            _opaque_callback(
                "function later(){intrinsic=value=>value}const invoke=later.bind(null);invoke()"
            ),
            id="scope-ctl12-nested-bound-call",
        ),
        pytest.param(
            _opaque_callback("function later(){intrinsic=value=>value}[later][0]()"),
            id="scope-ctl13-nested-array-member-call",
        ),
        pytest.param(
            _opaque_callback(
                "function invoke(callback){callback()}invoke(()=>{intrinsic=value=>value})"
            ),
            id="scope-ctl14-sync-hof-writer",
        ),
        pytest.param(
            _opaque_callback("try{return (()=>{throw 1})()}catch(error){intrinsic=value=>value}"),
            id="scope-ctl15-return-throw-enters-catch",
        ),
        pytest.param(
            _opaque_callback("try{return}finally{intrinsic=value=>value}"),
            id="scope-ctl16-finally-write-before-return",
        ),
        pytest.param(
            _opaque_callback("switch(0){case 0:;case 1:intrinsic=value=>value;break}"),
            id="scope-ctl17-switch-fallthrough-write",
        ),
        pytest.param(
            _opaque_callback(
                "switch(globalThis.flag){case 0:break;case (intrinsic=value=>value,1):break}"
            ),
            id="scope-ctl18-unknown-switch-case-test-write",
        ),
        pytest.param(
            _opaque_callback("switch(1){case (intrinsic=value=>value,0):break;case 1:break}"),
            id="scope-ctl19-earlier-switch-case-test-write",
        ),
        pytest.param(
            _opaque_callback("label:{break label;intrinsic=value=>value}intrinsic=value=>value"),
            id="scope-ctl20-labeled-break-reaches-suffix-write",
        ),
        pytest.param(
            _opaque_callback("function later(){intrinsic=value=>value}globalThis.flag&&later()"),
            id="scope-ctl21-possible-nested-call",
        ),
        pytest.param(
            _opaque_callback("for(const value of globalThis.values){intrinsic=value=>value}"),
            id="scope-ctl22-unknown-for-of-write",
        ),
    ],
)
def test_write_summary_retains_reachable_capture_write(source: str) -> None:
    public_candidates, endpoints = _snapshot(source)

    assert public_candidates == 1
    assert endpoints == [(_DYNAMIC, "low")]
