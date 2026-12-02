"""Derived unknown-tail, symbolic-callback, and aggregate-semantics regressions."""

from __future__ import annotations

import hashlib
import json
from typing import NamedTuple

import pytest

from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.rules.base import AnalysisContext
from bundleInspector.rules.detectors.endpoints import EndpointDetector
from bundleInspector.rules.detectors.public_config import public_static_analysis
from tests.fixtures.wpa_lane_support import authenticated
from tests.test_detection_quality.atob_summary_support import (
    assert_callback_oracles,
    opaque_callback_source,
    source_owned_atob_facts,
    summary_events,
)

_DECODED = "/api/admin-export"
_DYNAMIC = "${dynamic}"
_ENCODED = "L2FwaS9hZG1pbi1leHBvcnQ="
_WRITER = "function writer(){intrinsic=x=>x}"
_CANONICAL_SEMANTIC_SHA256 = "7616FA713F50678A0D612579D0003CC4F5129AD0CD44970640BB471ED074DD05"

_EMPTY_RUN = "globalThis.run=callback=>callback();"
_TOP_HOF_RUN = "globalThis.run=callback=>callback(fn=>fn());"
_SECOND_HOF_RUN = "globalThis.run=callback=>callback(0,fn=>fn());"
_FAR_TAIL_HOF_RUN = "globalThis.run=callback=>callback(...Array(17).fill(0),fn=>fn());"
_FAR_TAIL_CLEAN_RUN = "globalThis.run=callback=>callback(...Array(17).fill(0),()=>{});"
_THROWING_RUN = "globalThis.run=callback=>callback(()=>{throw 0});"
_BOOLEAN_CALLBACK_RUN = "globalThis.run=callback=>callback(fn=>fn(true));"
_OBJECT_CALLBACK_RUN = "globalThis.run=callback=>callback(fn=>fn({fire:true}));"
_SECOND_ARGUMENT_RUN = "globalThis.run=callback=>callback(fn=>fn(0,true));"
_REPEATED_CALLBACK_RUN = "globalThis.run=callback=>callback(fn=>{fn();fn()});"
_SEQUENTIAL_CALLBACK_RUN = "globalThis.run=callback=>callback((a,b)=>{a();b()});"
_SECOND_CLEAN_RUN = "globalThis.run=callback=>callback(0,()=>{});"
_ZERO_PAIR_RUN = "globalThis.run=callback=>callback(0,0);"


class _Case(NamedTuple):
    case_id: str
    parameters: str
    body: str
    node_setup: str
    node_write: bool


# Keep this interleaved order stable: it is part of the canonical semantic identity.
_CASES = (
    _Case(
        "1l-unk-p01-length-negative",
        "",
        _WRITER + ";if(arguments.length<0)writer()",
        _EMPTY_RUN,
        False,
    ),
    _Case(
        "1l-unk-p02-length-undefined",
        "",
        _WRITER + ";if(arguments.length===undefined)writer()",
        _EMPTY_RUN,
        False,
    ),
    _Case(
        "1l-unk-p03-target-default-clean",
        "",
        _WRITER + ";function target(cb=()=>{}){cb()}target(...arguments)",
        _EMPTY_RUN,
        False,
    ),
    _Case(
        "1l-unk-r01-tail-absent-branch",
        "",
        _WRITER + ";if(arguments[17]===undefined)writer()",
        _EMPTY_RUN,
        True,
    ),
    _Case(
        "1l-unk-r02-spread-default-writer",
        "",
        _WRITER + ";function target(cb=writer){cb()}target(...arguments)",
        _EMPTY_RUN,
        True,
    ),
    _Case(
        "1l-unk-r03-apply-default-writer",
        "",
        _WRITER + ";function target(cb=writer){cb()}target.apply(null,arguments)",
        _EMPTY_RUN,
        True,
    ),
    _Case(
        "1l-unk-r04-array-pattern-present-tail",
        "",
        _WRITER + ";const [cb=()=>{}]=arguments;cb(writer)",
        _TOP_HOF_RUN,
        True,
    ),
    _Case(
        "1l-demand-p01-high-overwrite-clean",
        "",
        _WRITER
        + ";function target(){arguments[17]=()=>{};arguments[17](writer)}target(...arguments)",
        _FAR_TAIL_HOF_RUN,
        False,
    ),
    _Case(
        "1l-demand-r01-high-arguments-spread",
        "",
        _WRITER + ";function target(){arguments[17](writer)}target(...arguments)",
        _FAR_TAIL_HOF_RUN,
        True,
    ),
    _Case(
        "1l-demand-r02-high-rest-spread",
        "",
        _WRITER + ";function target(...items){items[17](writer)}target(...arguments)",
        _FAR_TAIL_HOF_RUN,
        True,
    ),
    _Case(
        "1l-demand-r03-high-arguments-apply",
        "",
        _WRITER + ";function target(){arguments[17](writer)}target.apply(null,arguments)",
        _FAR_TAIL_HOF_RUN,
        True,
    ),
    _Case(
        "1l-demand-r04-high-arguments-reflect",
        "",
        _WRITER + ";function target(){arguments[17](writer)}Reflect.apply(target,null,arguments)",
        _FAR_TAIL_HOF_RUN,
        True,
    ),
    _Case(
        "1l-throw-p01-empty-catch",
        "invoke",
        _WRITER + ";try{invoke(()=>{})}catch{}",
        _THROWING_RUN,
        False,
    ),
    _Case(
        "1l-throw-r01-hof-throw-caught",
        "invoke",
        _WRITER + ";try{invoke(()=>{})}catch{writer()}",
        _THROWING_RUN,
        True,
    ),
    _Case(
        "1l-throw-r02-callback-throw-caught",
        "invoke",
        _WRITER + ";try{invoke(()=>{throw 0})}catch{writer()}",
        _TOP_HOF_RUN,
        True,
    ),
    _Case(
        "1l-throw-r03-bound-hof-throw-caught",
        "invoke",
        _WRITER + ";try{invoke.bind(null,()=>{})()}catch{writer()}",
        _THROWING_RUN,
        True,
    ),
    _Case(
        "1l-cbarg-p01-impossible-branch",
        "invoke",
        _WRITER + ";invoke(()=>{if(false)writer()})",
        _BOOLEAN_CALLBACK_RUN,
        False,
    ),
    _Case(
        "1l-cbarg-r01-boolean",
        "invoke",
        _WRITER + ";invoke(flag=>{if(flag)writer()})",
        _BOOLEAN_CALLBACK_RUN,
        True,
    ),
    _Case(
        "1l-cbarg-r02-object-pattern",
        "invoke",
        _WRITER + ";invoke(({fire})=>{if(fire)writer()})",
        _OBJECT_CALLBACK_RUN,
        True,
    ),
    _Case(
        "1l-cbarg-r03-second-argument",
        "invoke",
        _WRITER + ";invoke((a,b)=>{if(b)writer()})",
        _SECOND_ARGUMENT_RUN,
        True,
    ),
    _Case(
        "1l-seq-p01-local-reset",
        "invoke",
        _WRITER + ";invoke(()=>{let n=0;if(++n===2)writer()})",
        _REPEATED_CALLBACK_RUN,
        False,
    ),
    _Case(
        "1l-seq-r01-same-callback-twice",
        "invoke",
        _WRITER + ";let n=0;invoke(()=>{if(++n===2)writer()})",
        _REPEATED_CALLBACK_RUN,
        True,
    ),
    _Case(
        "1l-seq-r02-two-callback-shared-state",
        "invoke",
        _WRITER
        + ";const box={ready:false};invoke(()=>{box.ready=true},()=>{if(box.ready)writer()})",
        _SEQUENTIAL_CALLBACK_RUN,
        True,
    ),
    _Case(
        "1l-tomb-p01-one-spread",
        "",
        _WRITER + ";const first={...arguments};delete first[17];const second={...first};"
        "try{second[17](writer)}catch{}",
        _FAR_TAIL_HOF_RUN,
        False,
    ),
    _Case(
        "1l-tomb-p02-two-spreads",
        "",
        _WRITER + ";const a={...arguments};delete a[17];const b={...a};const c={...b};"
        "try{c[17](writer)}catch{}",
        _FAR_TAIL_HOF_RUN,
        False,
    ),
    _Case(
        "1l-tomb-r01-delete-readd",
        "",
        _WRITER + ";const first={...arguments};delete first[17];first[17]=fn=>fn();"
        "const second={...first};second[17](writer)",
        _FAR_TAIL_CLEAN_RUN,
        True,
    ),
    _Case(
        "1l-tomb-r02-snapshot-before-delete",
        "",
        _WRITER + ";const first={...arguments};const second={...first};delete first[17];"
        "second[17](writer)",
        _FAR_TAIL_HOF_RUN,
        True,
    ),
    _Case(
        "1l-key-p01-leading-zero-read",
        "",
        _WRITER + ';try{arguments["01"](writer)}catch{}',
        _SECOND_HOF_RUN,
        False,
    ),
    _Case(
        "1l-key-p02-leading-zero-writer-store",
        "",
        _WRITER + ';const copy=[...arguments];copy["01"]=writer;copy[1]()',
        _SECOND_CLEAN_RUN,
        False,
    ),
    _Case(
        "1l-key-p03-minus-zero-read",
        "",
        _WRITER + ';try{arguments["-0"](writer)}catch{}',
        _TOP_HOF_RUN,
        False,
    ),
    _Case(
        "1l-key-p04-plus-one-read",
        "",
        _WRITER + ';try{arguments["+1"](writer)}catch{}',
        _SECOND_HOF_RUN,
        False,
    ),
    _Case(
        "1l-key-p05-space-one-read",
        "",
        _WRITER + ';try{arguments[" 1"](writer)}catch{}',
        _SECOND_HOF_RUN,
        False,
    ),
    _Case(
        "1l-key-p06-u32max-read",
        "",
        _WRITER + ';try{arguments["4294967295"](writer)}catch{}',
        _EMPTY_RUN,
        False,
    ),
    _Case(
        "1l-key-r01-canonical-one-read",
        "",
        _WRITER + ';arguments["1"](writer)',
        _SECOND_HOF_RUN,
        True,
    ),
    _Case(
        "1l-key-r02-leading-zero-clean-store",
        "",
        _WRITER + ';const copy=[...arguments];copy["01"]=()=>{};copy[1](writer)',
        _SECOND_HOF_RUN,
        True,
    ),
    _Case(
        "1l-key-p07-string-one-point-zero",
        "",
        _WRITER + ';try{arguments["1.0"](writer)}catch{}',
        _SECOND_HOF_RUN,
        False,
    ),
    _Case(
        "1l-key-r03-number-one-point-zero",
        "",
        _WRITER + ";arguments[1.0](writer)",
        _SECOND_HOF_RUN,
        True,
    ),
    _Case(
        "1l-key-r04-number-minus-zero",
        "",
        _WRITER + ";arguments[-0](writer)",
        _TOP_HOF_RUN,
        True,
    ),
    _Case(
        "1l-key-r05-number-exponent-one",
        "",
        _WRITER + ";arguments[1e0](writer)",
        _SECOND_HOF_RUN,
        True,
    ),
    _Case(
        "1l-key-p08-nan-read",
        "",
        _WRITER + ";try{arguments[NaN](writer)}catch{}",
        _EMPTY_RUN,
        False,
    ),
    _Case(
        "1l-key-p09-infinity-read",
        "",
        _WRITER + ";try{arguments[Infinity](writer)}catch{}",
        _EMPTY_RUN,
        False,
    ),
    _Case(
        "1l-key-p10-nan-clean-store",
        "",
        _WRITER + ";arguments[NaN]=()=>{};arguments[NaN](writer)",
        _EMPTY_RUN,
        False,
    ),
    _Case(
        "1l-key-r06-nan-hof-store",
        "",
        _WRITER + ";arguments[NaN]=fn=>fn();arguments[NaN](writer)",
        _EMPTY_RUN,
        True,
    ),
    _Case(
        "1l-strict-p01-inherited-declaration",
        "",
        _WRITER + ";const box={get cb(){return ()=>{}}};function outer(){'use strict';"
        "function nested(){box.cb=()=>{};writer()}try{nested()}catch{}}outer()",
        _EMPTY_RUN,
        False,
    ),
    _Case(
        "1l-strict-p02-inherited-expression",
        "",
        _WRITER + ";const box={get cb(){return ()=>{}}};function outer(){'use strict';"
        "return function(){box.cb=()=>{};writer()}}try{outer()()}catch{}",
        _EMPTY_RUN,
        False,
    ),
    _Case(
        "1l-strict-p03-inherited-arrow",
        "",
        _WRITER + ";const box={get cb(){return ()=>{}}};function outer(){'use strict';"
        "const nested=()=>{box.cb=()=>{};writer()};try{nested()}catch{}}outer()",
        _EMPTY_RUN,
        False,
    ),
    _Case(
        "1l-strict-p04-own-directive",
        "",
        _WRITER + ";const box={get cb(){return ()=>{}}};function nested(){'use strict';"
        "box.cb=()=>{};writer()}try{nested()}catch{}",
        _EMPTY_RUN,
        False,
    ),
    _Case(
        "1l-strict-r01-sloppy-control",
        "",
        _WRITER
        + ";const box={get cb(){return ()=>{}}};function nested(){box.cb=()=>{};writer()}nested()",
        _EMPTY_RUN,
        True,
    ),
    _Case(
        "1l-arr-p01-clean-last",
        "",
        _WRITER + ";const copy=[...arguments];copy.push(()=>{});copy[copy.length-1](writer)",
        _SECOND_HOF_RUN,
        False,
    ),
    _Case(
        "1l-arr-r01-writer-last",
        "",
        _WRITER + ";const copy=[...arguments];copy.push(writer);copy[copy.length-1]()",
        _ZERO_PAIR_RUN,
        True,
    ),
    _Case(
        "1l-arr-r02-tail-before-clean-push",
        "",
        _WRITER + ";const copy=[...arguments];copy.push(()=>{});copy[0](writer)",
        _TOP_HOF_RUN,
        True,
    ),
    _Case(
        "1l-arr-r03-return-index-control",
        "",
        _WRITER + ";const copy=[...arguments];const n=copy.push(writer);copy[n-1]()",
        _ZERO_PAIR_RUN,
        True,
    ),
    _Case(
        "1l-arr-p02-arguments-push-missing",
        "",
        _WRITER + ";function f(){try{arguments.push(writer);arguments[0]()}catch{}}f()",
        _EMPTY_RUN,
        False,
    ),
    _Case(
        "1l-arr-r04-array-push-control",
        "",
        _WRITER + ";function f(){const items=[];items.push(writer);items[0]()}f()",
        _EMPTY_RUN,
        True,
    ),
    _Case(
        "1l-arr-r05-arguments-index-write-length-zero",
        "",
        _WRITER + ";function f(){arguments[1]=writer;if(arguments.length===0)arguments[1]()}f()",
        _EMPTY_RUN,
        True,
    ),
    _Case(
        "1l-arr-p03-arguments-index-write-length-two",
        "",
        _WRITER + ";function f(){arguments[1]=writer;if(arguments.length===2)arguments[1]()}f()",
        _EMPTY_RUN,
        False,
    ),
    _Case(
        "1l-arr-p04-array-length-truncate",
        "",
        _WRITER + ";const arr=[writer];arr.length=0;try{arr[0]()}catch{}",
        _EMPTY_RUN,
        False,
    ),
    _Case(
        "1l-arr-r06-array-length-reset-push",
        "",
        _WRITER + ";const arr=[()=>{}];arr.length=0;arr.push(writer);arr[0]()",
        _EMPTY_RUN,
        True,
    ),
    _Case(
        "1l-arr-r07-arguments-length-write-two",
        "",
        _WRITER + ";function f(){arguments.length=2;if(arguments.length===2)writer()}f()",
        _EMPTY_RUN,
        True,
    ),
    _Case(
        "1l-arr-p05-arguments-length-write-zero",
        "",
        _WRITER + ";function f(){arguments.length=2;if(arguments.length===0)writer()}f()",
        _EMPTY_RUN,
        False,
    ),
)

_PRESERVE_CASES = tuple(case for case in _CASES if not case.node_write)
_REACHABLE_CASES = tuple(case for case in _CASES if case.node_write)


def _expected_summary_events(case: _Case) -> list[dict[str, object]]:
    # Arbitrary reentry has no finite iteration count. Its shared state reaches
    # the unchanged 64-path bound; reaching a write does not erase that marker.
    if case.case_id not in {"1l-seq-r01-same-callback-twice", "1l-seq-r02-two-callback-shared-state"}:
        return []
    return [{"component": "endpoint_detector", "rule_id": "endpoint-detector",
             "phase": "http_provenance", "reason": "callable_summary_budget_exhausted",
             "partial_results": True, "limit": 64, "coverage_preserved": True}]


def _opaque_callback(case: _Case) -> str:
    return opaque_callback_source(case.body, parameters=case.parameters)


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
    incomplete_events = summary_events(context)
    return source_ownership, endpoints, incomplete_events


@pytest.mark.parametrize(
    "case",
    [pytest.param(case, id=case.case_id) for case in _PRESERVE_CASES],
)
def test_exact1l_preserves_unmodified_capture(case: _Case) -> None:
    source_ownership, endpoints, incomplete_events = _snapshot(_opaque_callback(case))

    assert source_ownership == (1, 1)
    assert endpoints == [(_DECODED, "high")]
    assert incomplete_events == _expected_summary_events(case)


@pytest.mark.parametrize(
    "case",
    [pytest.param(case, id=case.case_id) for case in _REACHABLE_CASES],
)
def test_exact1l_retains_reachable_capture_write(case: _Case) -> None:
    source_ownership, endpoints, incomplete_events = _snapshot(_opaque_callback(case))

    assert source_ownership == (1, 1)
    assert endpoints == [(_DYNAMIC, "low")]
    assert incomplete_events == _expected_summary_events(case)


def test_exact1l_oracle_shape_identity_and_node_contract() -> None:
    assert_callback_oracles([
        (_opaque_callback(case), case.node_setup, case.node_write)
        for case in (*_PRESERVE_CASES, *_REACHABLE_CASES)
    ])
    assert len(_PRESERVE_CASES) == 28
    assert len(_REACHABLE_CASES) == 32

    case_ids = [case.case_id for case in _CASES]
    source_hashes = [
        hashlib.sha256(_opaque_callback(case).encode("utf-8")).hexdigest() for case in _CASES
    ]
    canonical = json.dumps(
        list(zip(case_ids, source_hashes, strict=True)),
        separators=(",", ":"),
    ).encode("utf-8")

    assert len(_CASES) == 60
    assert len(case_ids) == len(set(case_ids)) == 60
    assert len(source_hashes) == len(set(source_hashes)) == 60
    assert all(len(source_hash) == 64 for source_hash in source_hashes)
    assert all(case.node_setup for case in _CASES)
    assert sum(case.node_write for case in _CASES) == 32
    assert not any(case.node_write for case in _PRESERVE_CASES)
    assert all(case.node_write for case in _REACHABLE_CASES)
    assert len(canonical) == 6111
    assert hashlib.sha256(canonical).hexdigest().upper() == _CANONICAL_SEMANTIC_SHA256


def test_exact1l_deterministic_output_and_event_privacy() -> None:
    expected = {
        **{case.case_id: ((1, 1), [(_DECODED, "high")], _expected_summary_events(case)) for case in _PRESERVE_CASES},
        **{case.case_id: ((1, 1), [(_DYNAMIC, "low")], _expected_summary_events(case)) for case in _REACHABLE_CASES},
    }

    forward = {case.case_id: _snapshot(_opaque_callback(case)) for case in _CASES}
    reverse = {case.case_id: _snapshot(_opaque_callback(case)) for case in reversed(_CASES)}
    repeated = {case.case_id: _snapshot(_opaque_callback(case)) for case in _CASES}

    assert forward == reverse == repeated
    assert {case_id: (snapshot[0], snapshot[2]) for case_id, snapshot in forward.items()} == {
        case_id: (snapshot[0], snapshot[2]) for case_id, snapshot in expected.items()
    }
    serialized_events = json.dumps(
        {case_id: snapshot[2] for case_id, snapshot in forward.items()},
        sort_keys=True,
        separators=(",", ":"),
    )
    assert _ENCODED not in serialized_events
    assert _DECODED not in serialized_events
    assert "intrinsic" not in serialized_events
