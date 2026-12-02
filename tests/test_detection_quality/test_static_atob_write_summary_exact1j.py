"""Derived arguments environments and unknown-arity callable summary regressions."""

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

_EMPTY_RUN = "globalThis.run=callback=>callback();"
_TOP_HOF_RUN = "globalThis.run=callback=>callback(fn=>fn());"
_TAIL_HOF_RUN = "globalThis.run=callback=>callback(0,fn=>fn());"
_FAR_TAIL_HOF_RUN = "globalThis.run=callback=>callback(...Array(17).fill(0),fn=>fn());"


class _Case(NamedTuple):
    case_id: str
    parameters: str
    body: str
    node_setup: str
    node_write: bool


_PRESERVE_CASES = (
    _Case(
        "exact1j-env-p01-tail-read-and-length-noninvoking",
        "",
        _WRITER + "void arguments[1];void arguments.length",
        _TAIL_HOF_RUN,
        False,
    ),
    _Case(
        "exact1j-env-p02-tail-overwrite-clean",
        "",
        _WRITER + "arguments[1]=()=>{};arguments[1](writer)",
        _TAIL_HOF_RUN,
        False,
    ),
    _Case(
        "exact1j-env-p03-tail-delete-before-call",
        "",
        _WRITER + "delete arguments[1];try{arguments[1](writer)}catch{}",
        _TAIL_HOF_RUN,
        False,
    ),
    _Case(
        "exact1j-env-p04-tail-delete-readd-clean",
        "",
        _WRITER + "delete arguments[1];arguments[1]=()=>{};arguments[1](writer)",
        _TAIL_HOF_RUN,
        False,
    ),
    _Case(
        "exact1j-env-p05-body-lexical-default-clean",
        "",
        "function invoke(cb=arguments[1]){try{void arguments}catch{}"
        "let arguments;cb()}invoke(undefined,()=>{})",
        _EMPTY_RUN,
        False,
    ),
    _Case(
        "exact1j-env-p06-object-snapshot-overwrite-clean",
        "",
        _WRITER + "const copy={...arguments};copy[1]=()=>{};copy[1](writer)",
        _TAIL_HOF_RUN,
        False,
    ),
    _Case(
        "exact1j-sym-p01-callback-free",
        "invoke",
        _WRITER + "invoke()",
        "globalThis.run=callback=>callback(fn=>{if(fn)fn()});",
        False,
    ),
    _Case(
        "exact1j-sym-p02-clean-callback",
        "invoke",
        _WRITER + "invoke(()=>{})",
        _TOP_HOF_RUN,
        False,
    ),
    _Case(
        "exact1j-sym-p03-unreachable-callback",
        "invoke",
        _WRITER + "if(false)invoke(writer)",
        _TOP_HOF_RUN,
        False,
    ),
)

_REACHABLE_CASES = (
    _Case(
        "exact1j-env-r01-body-lexical-default-writer",
        "",
        _WRITER + "function invoke(cb=arguments[1]){try{void arguments}catch{}"
        "let arguments;cb()}invoke(undefined,writer)",
        _EMPTY_RUN,
        True,
    ),
    _Case(
        "exact1j-env-r02-tail-direct-callback",
        "",
        _WRITER + "arguments[1](writer)",
        _TAIL_HOF_RUN,
        True,
    ),
    _Case(
        "exact1j-env-r03-tail-length-guard",
        "",
        _WRITER + "if(arguments.length>1)arguments[1](writer)",
        _TAIL_HOF_RUN,
        True,
    ),
    _Case(
        "exact1j-env-r04-tail-escaped-arrow",
        "",
        _WRITER + "globalThis.defer(()=>arguments[1](writer))",
        "globalThis.defer=fn=>fn();" + _TAIL_HOF_RUN,
        True,
    ),
    _Case(
        "exact1j-env-r05-far-tail-index17",
        "",
        _WRITER + "arguments[17](writer)",
        _FAR_TAIL_HOF_RUN,
        True,
    ),
    _Case(
        "exact1j-env-r06-array-snapshot-callback",
        "",
        _WRITER + "const copy=[...arguments];copy[1](writer)",
        _TAIL_HOF_RUN,
        True,
    ),
    _Case(
        "exact1j-env-r07-object-snapshot-callback",
        "",
        _WRITER + "const copy={...arguments};copy[1](writer)",
        _TAIL_HOF_RUN,
        True,
    ),
    _Case(
        "exact1j-env-r08-snapshot-before-original-overwrite",
        "",
        _WRITER + "const copy=[...arguments];arguments[1]=()=>{};copy[1](writer)",
        _TAIL_HOF_RUN,
        True,
    ),
    _Case(
        "exact1j-env-r09-local-hof-overwrites-tail",
        "",
        _WRITER + "arguments[1]=fn=>fn();arguments[1](writer)",
        _TAIL_HOF_RUN,
        True,
    ),
    _Case(
        "exact1j-env-r10-tail-delete-readd-local-hof",
        "",
        _WRITER + "delete arguments[1];arguments[1]=fn=>fn();arguments[1](writer)",
        _TAIL_HOF_RUN,
        True,
    ),
    _Case(
        "exact1j-sym-r01-direct",
        "invoke",
        _WRITER + "invoke(writer)",
        _TOP_HOF_RUN,
        True,
    ),
    _Case(
        "exact1j-sym-r02-alias",
        "invoke",
        _WRITER + "const call=invoke;call(writer)",
        _TOP_HOF_RUN,
        True,
    ),
    _Case(
        "exact1j-sym-r03-call",
        "invoke",
        _WRITER + "invoke.call(null,writer)",
        _TOP_HOF_RUN,
        True,
    ),
    _Case(
        "exact1j-sym-r04-apply",
        "invoke",
        _WRITER + "invoke.apply(null,[writer])",
        _TOP_HOF_RUN,
        True,
    ),
    _Case(
        "exact1j-sym-r05-reflect-apply",
        "invoke",
        _WRITER + "Reflect.apply(invoke,null,[writer])",
        _TOP_HOF_RUN,
        True,
    ),
    _Case(
        "exact1j-sym-r06-bind",
        "invoke",
        _WRITER + "invoke.bind(null,writer)()",
        _TOP_HOF_RUN,
        True,
    ),
    _Case(
        "exact1j-sym-r07-spread",
        "invoke",
        _WRITER + "invoke(...[writer])",
        _TOP_HOF_RUN,
        True,
    ),
    _Case(
        "exact1j-sym-r08-rest",
        "...invokers",
        _WRITER + "invokers[0](writer)",
        _TOP_HOF_RUN,
        True,
    ),
    _Case(
        "exact1j-sym-r09-default-control",
        "invoke=fn=>fn()",
        _WRITER + "invoke(writer)",
        _EMPTY_RUN,
        True,
    ),
    _Case(
        "exact1j-sym-r10-optional",
        "invoke",
        _WRITER + "invoke?.(writer)",
        _TOP_HOF_RUN,
        True,
    ),
    _Case(
        "exact1j-sym-r11-tagged-template",
        "invoke",
        _WRITER + "invoke`x${writer}`",
        "globalThis.run=callback=>callback((strings,fn)=>fn());",
        True,
    ),
    _Case(
        "exact1j-env-r11-tail-call-spread",
        "",
        _WRITER + "function invoke(hof){hof(writer)}invoke(...arguments)",
        _TOP_HOF_RUN,
        True,
    ),
    _Case(
        "exact1j-env-r12-tail-apply",
        "",
        _WRITER + "function invoke(hof){hof(writer)}invoke.apply(null,arguments)",
        _TOP_HOF_RUN,
        True,
    ),
    _Case(
        "exact1j-env-r13-tail-reflect-apply",
        "",
        _WRITER + "function invoke(hof){hof(writer)}Reflect.apply(invoke,null,arguments)",
        _TOP_HOF_RUN,
        True,
    ),
)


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
def test_exact1j_preserves_unmodified_capture(case: _Case) -> None:
    source_ownership, endpoints, incomplete_events = _snapshot(_opaque_callback(case))

    assert source_ownership == (1, 1)
    assert endpoints == [(_DECODED, "high")]
    assert incomplete_events == []


@pytest.mark.parametrize(
    "case",
    [pytest.param(case, id=case.case_id) for case in _REACHABLE_CASES],
)
def test_exact1j_retains_reachable_capture_write(case: _Case) -> None:
    source_ownership, endpoints, incomplete_events = _snapshot(_opaque_callback(case))

    assert source_ownership == (1, 1)
    assert endpoints == [(_DYNAMIC, "low")]
    assert incomplete_events == []


def test_exact1j_oracle_shape_identity_and_node_contract() -> None:
    assert_callback_oracles([
        (_opaque_callback(case), case.node_setup, case.node_write)
        for case in (*_PRESERVE_CASES, *_REACHABLE_CASES)
    ])
    assert len(_PRESERVE_CASES) == 9
    assert len(_REACHABLE_CASES) == 24

    semantic = (*_PRESERVE_CASES, *_REACHABLE_CASES)
    case_ids = [case.case_id for case in semantic]
    source_hashes = [
        hashlib.sha256(_opaque_callback(case).encode("utf-8")).hexdigest() for case in semantic
    ]

    assert len(semantic) == 33
    assert len(case_ids) == len(set(case_ids)) == 33
    assert len(source_hashes) == len(set(source_hashes)) == 33
    assert all(len(source_hash) == 64 for source_hash in source_hashes)
    assert all(case.node_setup for case in semantic)
    assert sum(case.node_write for case in semantic) == 24
    assert not any(case.node_write for case in _PRESERVE_CASES)
    assert all(case.node_write for case in _REACHABLE_CASES)


def test_exact1j_deterministic_output_and_event_privacy() -> None:
    expected = {
        **{case.case_id: ((1, 1), [(_DECODED, "high")], []) for case in _PRESERVE_CASES},
        **{case.case_id: ((1, 1), [(_DYNAMIC, "low")], []) for case in _REACHABLE_CASES},
    }
    semantic = (*_PRESERVE_CASES, *_REACHABLE_CASES)

    forward = {case.case_id: _snapshot(_opaque_callback(case)) for case in semantic}
    reverse = {case.case_id: _snapshot(_opaque_callback(case)) for case in reversed(semantic)}
    repeated = {case.case_id: _snapshot(_opaque_callback(case)) for case in semantic}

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
