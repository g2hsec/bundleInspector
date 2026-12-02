"""Parameter-expression and body-var environment separation regressions."""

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


class _Case(NamedTuple):
    case_id: str
    body: str
    node_setup: str
    node_write: bool


_PRESERVE_CASES = (
    _Case(
        "exact1k-sep-p01-var-capture-clean-original",
        _WRITER + "function invoke(cb=()=>{},saved=()=>cb()){var cb=writer;saved()}invoke()",
        _EMPTY_RUN,
        False,
    ),
    _Case(
        "exact1k-sep-p02-function-capture-clean-original",
        _WRITER + "function invoke(cb=()=>{},saved=()=>cb()){"
        "function cb(){writer()}saved()}invoke()",
        _EMPTY_RUN,
        False,
    ),
    _Case(
        "exact1k-sep-p03-returned-default-clean-original",
        _WRITER + "function invoke(cb=()=>{},saved=()=>cb()){var cb=writer;return saved}invoke()()",
        _EMPTY_RUN,
        False,
    ),
    _Case(
        "exact1k-sep-p04-object-pattern-default-clean-original",
        _WRITER + "function invoke({cb=()=>{},saved=()=>cb()}={}){var cb=writer;saved()}invoke()",
        _EMPTY_RUN,
        False,
    ),
    _Case(
        "exact1k-sep-p05-rest-default-clean-original",
        _WRITER + "function invoke(cb=()=>{},saved=()=>cb(),...rest){var cb=writer;saved()}"
        "invoke()",
        _EMPTY_RUN,
        False,
    ),
    _Case(
        "exact1k-sep-p06-computed-pattern-clean-original",
        _WRITER + 'let saved;function invoke(cb,{[(saved=()=>cb(),"x")]:ignored}){'
        "var cb=writer;saved()}invoke(()=>{},{x:0})",
        _EMPTY_RUN,
        False,
    ),
    _Case(
        "exact1k-ctrl-p01-direct-var-overwrite-clean",
        _WRITER + "function invoke(cb=writer,saved=()=>cb()){var cb=()=>{};cb()}invoke()",
        _EMPTY_RUN,
        False,
    ),
    _Case(
        "exact1k-ctrl-p02-plain-rest-no-expression-clean",
        _WRITER + "function invoke(cb,...rest){const saved=()=>cb();var cb=()=>{};saved()}"
        "invoke(writer)",
        _EMPTY_RUN,
        False,
    ),
    _Case(
        "exact1k-ctrl-p03-simple-function-shared-mapped-clean",
        _WRITER + "function invoke(cb){const saved=()=>arguments[0]();function cb(){}saved()}"
        "invoke(writer)",
        _EMPTY_RUN,
        False,
    ),
    _Case(
        "exact1k-ctrl-p04-duplicate-simple-function-shared-clean",
        _WRITER + "function invoke(cb,cb){function cb(){}arguments[1]()}invoke(()=>{},writer)",
        _EMPTY_RUN,
        False,
    ),
    _Case(
        "exact1k-ctrl-p05-body-let-shadows-default-outer-clean",
        _WRITER + "const cb=()=>{};function invoke(saved=()=>cb()){let cb=writer;saved()}invoke()",
        _EMPTY_RUN,
        False,
    ),
    _Case(
        "exact1k-ctrl-p06-body-const-tdz-blocks-outer-hof",
        _WRITER + "const hof=fn=>fn();function invoke(saved=()=>{}){try{hof(writer)}catch{}"
        "const hof=()=>{};saved()}invoke()",
        _EMPTY_RUN,
        False,
    ),
    _Case(
        "exact1k-ctrl-p07-nonstrict-default-arguments-unmapped",
        _WRITER + "function invoke(cb=()=>{},saved=()=>cb()){arguments[0]=writer;cb()}"
        "invoke(()=>{})",
        _EMPTY_RUN,
        False,
    ),
    _Case(
        "exact1k-ctrl-p08-object-identity-property-clean",
        _WRITER + "const box={cb:writer};function invoke(box={},saved=()=>box.cb()){var box;"
        "box.cb=()=>{};saved()}invoke(box)",
        _EMPTY_RUN,
        False,
    ),
)

_REACHABLE_CASES = (
    _Case(
        "exact1k-sep-r01-var-capture-writer-original",
        _WRITER + "function invoke(cb=writer,saved=()=>cb()){var cb=()=>{};saved()}invoke()",
        _EMPTY_RUN,
        True,
    ),
    _Case(
        "exact1k-sep-r02-function-capture-writer-original",
        _WRITER + "function invoke(cb=writer,saved=()=>cb()){function cb(){}saved()}invoke()",
        _EMPTY_RUN,
        True,
    ),
    _Case(
        "exact1k-sep-r03-returned-default-writer-original",
        _WRITER + "function invoke(cb=writer,saved=()=>cb()){var cb=()=>{};return saved}invoke()()",
        _EMPTY_RUN,
        True,
    ),
    _Case(
        "exact1k-sep-r04-nested-default-writer-original",
        _WRITER + "function invoke(cb=writer,make=()=>()=>cb()){var cb=()=>{};return make()}"
        "invoke()()",
        _EMPTY_RUN,
        True,
    ),
    _Case(
        "exact1k-sep-r05-array-pattern-default-writer-original",
        _WRITER + "function invoke([cb=writer,saved=()=>cb()]=[]){var cb=()=>{};saved()}invoke()",
        _EMPTY_RUN,
        True,
    ),
    _Case(
        "exact1k-sep-r06-computed-pattern-writer-original",
        _WRITER + 'let saved;function invoke(cb,{[(saved=()=>cb(),"x")]:ignored}){'
        "var cb=()=>{};saved()}invoke(writer,{x:0})",
        _EMPTY_RUN,
        True,
    ),
    _Case(
        "exact1k-ctrl-r01-direct-function-overwrite-writer",
        _WRITER + "function invoke(cb=()=>{},saved=()=>cb()){function cb(){writer()}cb()}invoke()",
        _EMPTY_RUN,
        True,
    ),
    _Case(
        "exact1k-ctrl-r02-initializerless-var-copies-writer",
        _WRITER + "function invoke(cb=writer,saved=()=>cb()){var cb;cb();saved()}invoke()",
        _EMPTY_RUN,
        True,
    ),
    _Case(
        "exact1k-ctrl-r03-plain-object-no-expression-writer",
        _WRITER + "function invoke({cb}){var cb=writer;cb()}invoke({cb:()=>{}})",
        _EMPTY_RUN,
        True,
    ),
    _Case(
        "exact1k-ctrl-r04-simple-var-shared-mapped-writer",
        _WRITER + "function invoke(cb){const saved=()=>arguments[0]();var cb=writer;saved()}"
        "invoke(()=>{})",
        _EMPTY_RUN,
        True,
    ),
    _Case(
        "exact1k-ctrl-r05-body-class-shadows-default-outer-writer",
        _WRITER + "const cb=writer;function invoke(saved=()=>cb()){class cb{}saved()}invoke()",
        _EMPTY_RUN,
        True,
    ),
    _Case(
        "exact1k-ctrl-r06-strict-default-arguments-unmapped-writer",
        _WRITER + 'function outer(){"use strict";function invoke(cb=()=>{},saved=()=>cb()){'
        "cb=()=>{};arguments[0]()}invoke(writer)}outer()",
        _EMPTY_RUN,
        True,
    ),
    _Case(
        "exact1k-ctrl-r07-object-identity-property-writer",
        _WRITER + "const box={cb:()=>{}};function invoke(box={},saved=()=>box.cb()){var box;"
        "box.cb=writer;saved()}invoke(box)",
        _EMPTY_RUN,
        True,
    ),
)


def _opaque_callback(case: _Case) -> str:
    return opaque_callback_source(case.body)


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
def test_exact1k_preserves_unmodified_capture(case: _Case) -> None:
    source_ownership, endpoints, incomplete_events = _snapshot(_opaque_callback(case))

    assert source_ownership == (1, 1)
    assert endpoints == [(_DECODED, "high")]
    assert incomplete_events == []


@pytest.mark.parametrize(
    "case",
    [pytest.param(case, id=case.case_id) for case in _REACHABLE_CASES],
)
def test_exact1k_retains_reachable_capture_write(case: _Case) -> None:
    source_ownership, endpoints, incomplete_events = _snapshot(_opaque_callback(case))

    assert source_ownership == (1, 1)
    assert endpoints == [(_DYNAMIC, "low")]
    assert incomplete_events == []


def test_exact1k_oracle_shape_identity_and_node_contract() -> None:
    assert_callback_oracles([
        (_opaque_callback(case), case.node_setup, case.node_write)
        for case in (*_PRESERVE_CASES, *_REACHABLE_CASES)
    ])
    assert len(_PRESERVE_CASES) == 14
    assert len(_REACHABLE_CASES) == 13

    semantic = (*_PRESERVE_CASES, *_REACHABLE_CASES)
    case_ids = [case.case_id for case in semantic]
    source_hashes = [
        hashlib.sha256(_opaque_callback(case).encode("utf-8")).hexdigest() for case in semantic
    ]

    assert len(semantic) == 27
    assert len(case_ids) == len(set(case_ids)) == 27
    assert len(source_hashes) == len(set(source_hashes)) == 27
    assert all(len(source_hash) == 64 for source_hash in source_hashes)
    assert all(case.node_setup for case in semantic)
    assert sum(case.node_write for case in semantic) == 13
    assert not any(case.node_write for case in _PRESERVE_CASES)
    assert all(case.node_write for case in _REACHABLE_CASES)


def test_exact1k_deterministic_output_and_event_privacy() -> None:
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
