"""Array control-flow, exact-Get, and bounded-key authority contracts."""

from __future__ import annotations

import hashlib
import json
import sys
from collections import Counter
from dataclasses import dataclass
from typing import Any

import pytest

from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.rules.base import AnalysisContext
from bundleInspector.rules.detectors import endpoints as endpoints_module
from bundleInspector.rules.detectors.endpoints import EndpointDetector
from bundleInspector.rules.detectors.public_config import public_static_analysis
from tests.fixtures.wpa_lane_support import authenticated

_DECODED = "/api/admin-export"
_DYNAMIC = "${dynamic}"
_SAFE = "/api/safe"
_ENCODED = "L2FwaS9hZG1pbi1leHBvcnQ="
_ARRAY_LIMIT = 4_096
_BIGINT_DIGIT_LIMIT = 1_024
_BOUNDARY_BIGINT = "9" * _BIGINT_DIGIT_LIMIT
_HUGE_BIGINT = "9" * (_BIGINT_DIGIT_LIMIT + 1)
_IDENTITY_DIGEST = "49481F6F4360503356BAFB0786F56B82FDFBD03EDDE518FCA8CF63CEB00A0F0E"
_TRACE_DIGEST = "EB3898EA3D76E3CE4DD8BD87FB818B62C0F1B89463FBDA6BE2A6FDE4FE5F00A0"


@dataclass(frozen=True, slots=True)
class _Scenario:
    mode: str
    expected_fetches: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class _Case:
    case_id: str
    family: str
    source: str
    expected_value: str
    expected_confidence: str
    scenarios: tuple[_Scenario, ...]
    cap_limit: int | None = None
    ambient_source: str = ""


@dataclass(frozen=True, slots=True)
class _PublicCandidate:
    decoded_value: str
    line: int
    column: int
    expression_range: tuple[int, int]
    result_expression_ranges: tuple[tuple[int, int], ...]
    source_start: int
    source_end: int
    composed: bool
    source_file_hash: str | None


_DEFAULT_DECODED = (_Scenario("default", (_DECODED,)),)
_DEFAULT_SAFE = (_Scenario("default", (_SAFE,)),)
_FLAG_DECODED_SAFE = (
    _Scenario("flag-false", (_DECODED,)),
    _Scenario("flag-true", (_SAFE,)),
)
_FLAG_SAFE_DECODED = (
    _Scenario("flag-false", (_SAFE,)),
    _Scenario("flag-true", (_DECODED,)),
)

_EXACT_SAFE_CASES = frozenset({
    "d6-loop-while-guaranteed-one", "d6-loop-for-guaranteed-one",
    "d6-control-scalar-array-correlation-safe", "d6-get-for-of-index-one-kill",
    "d6-bigint-pattern-exact-key-overwritten",
    "d6-bigint-boundary-infinity-collision-preserved",
})
_MUTABLE_DECODER_CASES = frozenset({
    "d6-get-array-pattern-throw-path-kills-intrinsic",
    "d6-get-array-pattern-normal-path-kills-intrinsic",
    "d6-get-for-of-throw-path-kills-intrinsic",
    "d6-get-for-of-normal-path-kills-intrinsic",
})


def _case(
    case_id: str,
    family: str,
    source: str,
    expected_value: str,
    scenarios: tuple[_Scenario, ...],
    *,
    cap_limit: int | None = None,
) -> _Case:
    # Use lexical scenario inputs and an explicit fallback string. The original
    # host properties could be getters that replace fetch or invoke callbacks;
    # the Node oracle's plain data slots did not establish that in source.
    ambient_source = source
    source = (
        'import{flag,maybe}from"fixture-controls";const send=fetch;'
        + source.replace("globalThis.flag", "flag")
        .replace("globalThis.safe", '"/api/safe"')
        .replace("globalThis.maybe", "maybe")
        .replace("fetch(", "send(").replace("fetch.apply", "send.apply")
    )
    if case_id in _EXACT_SAFE_CASES:
        expected_value = _SAFE
    confidence = "low" if expected_value == _DYNAMIC else "high"
    return _Case(
        case_id,
        family,
        source,
        expected_value,
        confidence,
        scenarios,
        cap_limit,
        ambient_source,
    )


def _array_source(statement: str) -> str:
    return (
        f'const endpoint=atob("{_ENCODED}");const a=[endpoint];'
        f"{statement}fetch(a[0]||globalThis.safe);"
    )


def _getter_source(body: str, use: str) -> str:
    return (
        "let intrinsic=atob;const decode=value=>intrinsic(value);const a=[];"
        f"Object.defineProperty(a,0,{{get(){{{body}}}}});a.length=1;"
        f'try{{{use}}}catch{{}}fetch(decode("{_ENCODED}"));'
    )


_CONTROL_FLOW_CASES = (
    _case(
        "d6-cfg-if-same-allocation-control",
        "control-flow",
        _array_source("if(globalThis.flag){a[0]=globalThis.safe}"),
        _DYNAMIC,
        _FLAG_DECODED_SAFE,
    ),
    _case(
        "d6-cfg-switch-same-allocation",
        "control-flow",
        _array_source(
            "switch(globalThis.flag){case true:a[0]=globalThis.safe;break;default:break}"
        ),
        _DYNAMIC,
        _FLAG_DECODED_SAFE,
    ),
    _case(
        "d6-cfg-conditional-same-allocation",
        "control-flow",
        _array_source("globalThis.flag?(a[0]=globalThis.safe):0;"),
        _DYNAMIC,
        _FLAG_DECODED_SAFE,
    ),
    _case(
        "d6-cfg-logical-and-same-allocation",
        "control-flow",
        _array_source("globalThis.flag&&(a[0]=globalThis.safe);"),
        _DYNAMIC,
        _FLAG_DECODED_SAFE,
    ),
    _case(
        "d6-cfg-logical-or-same-allocation",
        "control-flow",
        _array_source("globalThis.flag||(a[0]=globalThis.safe);"),
        _DYNAMIC,
        _FLAG_SAFE_DECODED,
    ),
    _case(
        "d6-cfg-logical-nullish-same-allocation",
        "control-flow",
        _array_source("globalThis.flag??(a[0]=globalThis.safe);"),
        _DYNAMIC,
        (
            _Scenario("flag-null", (_SAFE,)),
            _Scenario("flag-one", (_DECODED,)),
        ),
    ),
    _case(
        "d6-cfg-try-if-same-allocation",
        "control-flow",
        _array_source("try{if(globalThis.flag){a[0]=globalThis.safe}}catch{}"),
        _DYNAMIC,
        _FLAG_DECODED_SAFE,
    ),
    _case(
        "d6-cfg-try-catch-normal-or-throw",
        "control-flow",
        _array_source("try{globalThis.maybe();a[0]=globalThis.safe}catch{}"),
        _DYNAMIC,
        (
            _Scenario("maybe-return", (_SAFE,)),
            _Scenario("maybe-throw", (_DECODED,)),
        ),
    ),
    _case(
        "d6-cfg-finally-same-allocation",
        "control-flow",
        _array_source("try{}finally{if(globalThis.flag){a[0]=globalThis.safe}}"),
        _DYNAMIC,
        _FLAG_DECODED_SAFE,
    ),
)

_LOOP_CASES = (
    _case(
        "d6-loop-while-zero",
        "loop",
        _array_source("while(false){a[0]=globalThis.safe}"),
        _DECODED,
        _DEFAULT_DECODED,
    ),
    _case(
        "d6-loop-while-zero-or-one",
        "loop",
        _array_source("while(globalThis.flag){a[0]=globalThis.safe;break}"),
        _DYNAMIC,
        _FLAG_DECODED_SAFE,
    ),
    _case(
        "d6-loop-while-guaranteed-one",
        "loop",
        _array_source("while(true){a[0]=globalThis.safe;break}"),
        _DYNAMIC,
        _DEFAULT_SAFE,
    ),
    _case(
        "d6-loop-for-zero",
        "loop",
        _array_source("for(;false;){a[0]=globalThis.safe}"),
        _DECODED,
        _DEFAULT_DECODED,
    ),
    _case(
        "d6-loop-for-zero-or-one",
        "loop",
        _array_source("for(;globalThis.flag;){a[0]=globalThis.safe;break}"),
        _DYNAMIC,
        _FLAG_DECODED_SAFE,
    ),
    _case(
        "d6-loop-for-guaranteed-one",
        "loop",
        _array_source("for(;;){a[0]=globalThis.safe;break}"),
        _DYNAMIC,
        _DEFAULT_SAFE,
    ),
)

_CORRELATION_CASES = (
    _case(
        "d6-control-distinct-allocation-write",
        "correlation-control",
        (
            f'const endpoint=atob("{_ENCODED}");const a=[endpoint],b=[endpoint];'
            "if(globalThis.flag){b[0]=globalThis.safe}fetch(a[0]||globalThis.safe);"
        ),
        _DECODED,
        (
            _Scenario("flag-false", (_DECODED,)),
            _Scenario("flag-true", (_DECODED,)),
        ),
    ),
    _case(
        "d6-control-scalar-array-correlation-decoded",
        "correlation-control",
        (
            f'const endpoint=atob("{_ENCODED}");const a=[endpoint];let useArray=true;'
            "if(globalThis.flag){a[0]=globalThis.safe;useArray=false}"
            "fetch(useArray?a[0]:endpoint);"
        ),
        _DECODED,
        (
            _Scenario("flag-false", (_DECODED,)),
            _Scenario("flag-true", (_DECODED,)),
        ),
    ),
    _case(
        "d6-control-scalar-array-correlation-safe",
        "correlation-control",
        (
            f'const endpoint=atob("{_ENCODED}");const a=[endpoint];let useArray=true;'
            "if(globalThis.flag){a[0]=globalThis.safe;useArray=false}"
            "fetch(useArray?globalThis.safe:a[0]);"
        ),
        _DYNAMIC,
        (
            _Scenario("flag-false", (_SAFE,)),
            _Scenario("flag-true", (_SAFE,)),
        ),
    ),
)

_GETTER_CASES = (
    _case(
        "d6-get-array-pattern-throw-path-kills-intrinsic",
        "getter",
        _getter_source(
            "if(globalThis.flag){intrinsic=()=>'/api/safe';throw 0}return 0",
            "const [value]=a",
        ),
        _DYNAMIC,
        _FLAG_DECODED_SAFE,
    ),
    _case(
        "d6-get-array-pattern-normal-path-kills-intrinsic",
        "getter",
        _getter_source(
            "if(globalThis.flag)throw 0;intrinsic=()=>'/api/safe';return 0",
            "const [value]=a",
        ),
        _DYNAMIC,
        _FLAG_SAFE_DECODED,
    ),
    _case(
        "d6-get-for-of-throw-path-kills-intrinsic",
        "getter",
        _getter_source(
            "if(globalThis.flag){intrinsic=()=>'/api/safe';throw 0}return 0",
            "for(const value of a){break}",
        ),
        _DYNAMIC,
        _FLAG_DECODED_SAFE,
    ),
    _case(
        "d6-get-for-of-normal-path-kills-intrinsic",
        "getter",
        _getter_source(
            "if(globalThis.flag)throw 0;intrinsic=()=>'/api/safe';return 0",
            "for(const value of a){break}",
        ),
        _DYNAMIC,
        _FLAG_SAFE_DECODED,
    ),
    _case(
        "d6-get-for-of-index-one-kill",
        "getter",
        (
            f'let endpoint=atob("{_ENCODED}");const a=[0];'
            "Object.defineProperty(a,1,{get(){endpoint=globalThis.safe;return 1}});"
            "for(const value of a){void value}fetch(endpoint||globalThis.safe);"
        ),
        _DYNAMIC,
        _DEFAULT_SAFE,
    ),
    _case(
        "d6-get-for-of-index-one-promote",
        "getter",
        (
            f'const origin=atob("{_ENCODED}");let endpoint=globalThis.safe;const a=[0];'
            "Object.defineProperty(a,1,{get(){endpoint=origin;return 1}});"
            "for(const value of a){void value}fetch(endpoint||globalThis.safe);"
        ),
        _DECODED,
        _DEFAULT_DECODED,
    ),
)

_APPLY_CASES = (
    _case(
        "d6-apply-exact-array-at-limit",
        "apply-cap",
        (
            f'const endpoint=atob("{_ENCODED}");const a=[endpoint];'
            f"a.length={_ARRAY_LIMIT};fetch.apply(null,a);"
        ),
        _DECODED,
        _DEFAULT_DECODED,
    ),
    _case(
        "d6-apply-exact-array-over-limit",
        "apply-cap",
        (
            f'const endpoint=atob("{_ENCODED}");const a=[endpoint];'
            f"a.length={_ARRAY_LIMIT + 1};fetch.apply(null,a);"
        ),
        _DYNAMIC,
        _DEFAULT_DECODED,
        cap_limit=_ARRAY_LIMIT,
    ),
)

_DESCRIPTOR_CASES = tuple(
    _case(
        f"d6-length-unknown-{attribute}-normal-or-throw",
        "length-descriptor",
        (
            f'const endpoint=atob("{_ENCODED}");const a=[endpoint];try{{'
            f'Object.defineProperty(a,"length",{{value:0,{attribute}:globalThis.flag}})'
            "}catch{}fetch(a[0]||globalThis.safe);"
        ),
        _DYNAMIC,
        _FLAG_SAFE_DECODED,
    )
    for attribute in ("configurable", "enumerable")
)

_BIGINT_CASES = (
    _case(
        "d6-bigint-pattern-distinct-key-preserved",
        "bigint-key",
        (
            f'const endpoint=atob("{_ENCODED}");'
            'const target={"9007199254740992":endpoint};'
            "[target[9007199254740993n]]=[globalThis.safe];"
            'fetch(target["9007199254740992"]||globalThis.safe);'
        ),
        _DECODED,
        _DEFAULT_DECODED,
    ),
    _case(
        "d6-bigint-pattern-exact-key-overwritten",
        "bigint-key",
        (
            f'const endpoint=atob("{_ENCODED}");'
            'const target={"9007199254740993":endpoint};'
            "[target[9007199254740993n]]=[globalThis.safe];"
            'fetch(target["9007199254740993"]||globalThis.safe);'
        ),
        _DYNAMIC,
        _DEFAULT_SAFE,
    ),
    _case(
        "d6-bigint-boundary-target-exact",
        "bigint-key",
        (
            f'const endpoint=atob("{_ENCODED}");'
            f'const target={{"{_BOUNDARY_BIGINT}":endpoint,Infinity:globalThis.safe}};'
            f"fetch(target[{_BOUNDARY_BIGINT}n]||globalThis.safe);"
        ),
        _DECODED,
        _DEFAULT_DECODED,
    ),
    _case(
        "d6-bigint-boundary-infinity-collision-preserved",
        "bigint-key",
        (
            f'const endpoint=atob("{_ENCODED}");'
            f'const target={{"{_BOUNDARY_BIGINT}":globalThis.safe,Infinity:endpoint}};'
            f"fetch(target[{_BOUNDARY_BIGINT}n]||globalThis.safe);"
        ),
        _DYNAMIC,
        _DEFAULT_SAFE,
    ),
    _case(
        "d6-bigint-oversized-target-fails-closed",
        "bigint-key",
        (
            f'const endpoint=atob("{_ENCODED}");'
            f'const target={{"{_HUGE_BIGINT}":endpoint,Infinity:globalThis.safe}};'
            f"fetch(target[{_HUGE_BIGINT}n]||globalThis.safe);"
        ),
        _DYNAMIC,
        _DEFAULT_DECODED,
        cap_limit=_BIGINT_DIGIT_LIMIT,
    ),
    _case(
        "d6-bigint-oversized-infinity-collision-fails-closed",
        "bigint-key",
        (
            f'const endpoint=atob("{_ENCODED}");'
            f'const target={{"{_HUGE_BIGINT}":globalThis.safe,Infinity:endpoint}};'
            f"fetch(target[{_HUGE_BIGINT}n]||globalThis.safe);"
        ),
        _DYNAMIC,
        _DEFAULT_SAFE,
        cap_limit=_BIGINT_DIGIT_LIMIT,
    ),
)

_CASES = (
    *_CONTROL_FLOW_CASES,
    *_LOOP_CASES,
    *_CORRELATION_CASES,
    *_GETTER_CASES,
    *_APPLY_CASES,
    *_DESCRIPTOR_CASES,
    *_BIGINT_CASES,
)


def _public_candidate(
    *,
    column: int,
    expression_range: tuple[int, int],
    result_expression_range: tuple[int, int],
    source_start: int,
    source_end: int,
) -> _PublicCandidate:
    return _PublicCandidate(
        decoded_value=_DECODED,
        line=1,
        column=column,
        expression_range=expression_range,
        result_expression_ranges=(result_expression_range,),
        source_start=source_start,
        source_end=source_end,
        composed=False,
        source_file_hash="fixture-hash",
    )


def _expected_public_candidates(case: _Case) -> tuple[_PublicCandidate, ...]:
    if case.case_id in _MUTABLE_DECODER_CASES:
        # An executed getter can replace the captured decoder on one path.
        # No unconditional native decoding fact survives that join.
        return ()
    call_start = case.source.index(f'atob("{_ENCODED}")')
    call_end = call_start + len(f'atob("{_ENCODED}")')
    literal_start = call_start + len("atob(")
    return (_public_candidate(
        column=literal_start,
        expression_range=(call_start, call_end),
        result_expression_range=(call_start, call_end),
        source_start=literal_start,
        source_end=call_end - 1,
    ),)


def _budget_event(limit: int) -> dict[str, object]:
    return {
        "component": "endpoint_detector",
        "rule_id": "endpoint-detector",
        "phase": "http_provenance",
        "reason": "provenance_budget_exhausted",
        "partial_results": True,
        "limit": limit,
        "coverage_preserved": True,
    }


def _expected_events(case: _Case) -> tuple[dict[str, object], ...]:
    events: list[dict[str, object]] = []
    if case.case_id in _MUTABLE_DECODER_CASES:
        events.append({
            "component": "public_config_detector",
            "rule_id": "public-config-detector",
            "phase": "static_atob_authority",
            "reason": "static_atob_effect_authority_unresolved",
            "partial_results": True,
            "limit": 256,
        })
    if case.cap_limit is not None:
        events.append(_budget_event(case.cap_limit))
        if case.family == "bigint-key":
            events.append({
                **_budget_event(0), "reason": "member_update_semantics_unresolved",
            })
    if case.expected_value == _DYNAMIC:
        # A bounded array/decoder join no longer proves a primitive value.
        # Its later request conversion must retain the separate uncertainty.
        events.append({**_budget_event(0), "reason": "implicit_coercion_unresolved"})
    return tuple(events)


def _snapshot(
    source: str,
) -> tuple[
    tuple[_PublicCandidate, ...],
    tuple[tuple[str, str, int, int, tuple[tuple[int, int], ...]], ...],
    tuple[dict[str, object], ...],
]:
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
    public_candidates = tuple(
        _PublicCandidate(
            decoded_value=candidate.decoded_value,
            line=candidate.line,
            column=candidate.column,
            expression_range=candidate.expression_range,
            result_expression_ranges=candidate.result_expression_ranges,
            source_start=candidate.source_start,
            source_end=candidate.source_end,
            composed=candidate.composed,
            source_file_hash=candidate.source_file_hash,
        )
        for candidate in public_static_analysis(ir, context).atob_candidates
    )
    endpoint_rows: list[tuple[str, str, int, int, tuple[tuple[int, int], ...]]] = []
    for finding in authenticated(EndpointDetector().match(ir, context), context.source_content):
        if finding.value_type != "api_endpoint":
            continue
        raw_call_sites = finding.metadata.get("call_sites")
        call_sites = (
            tuple(
                (int(site[0]), int(site[1]))
                for site in raw_call_sites
                if isinstance(site, (list, tuple)) and len(site) == 2
            )
            if isinstance(raw_call_sites, list)
            else ()
        )
        endpoint_rows.append(
            (
                finding.extracted_value,
                finding.confidence.value,
                finding.line,
                finding.column,
                call_sites,
            )
        )
    events = tuple(
        dict(event)
        for event in context.metadata.get("analysis_incomplete", [])
        if isinstance(event, dict)
    )
    return public_candidates, tuple(endpoint_rows), events


def _expected_endpoint_rows(
    case: _Case,
) -> tuple[tuple[str, str, int, int, tuple[tuple[int, int], ...]], ...]:
    sink_column = case.source.rindex("send")
    return (
        (
            case.expected_value,
            case.expected_confidence,
            1,
            sink_column,
            ((1, sink_column),),
        ),
    )


_NODE_DRIVER = r"""
const vm = require("node:vm");
const source = process.argv[1];
const scenarios = JSON.parse(process.argv[2]);
(async () => {
const traces = [];
for (const scenario of scenarios) {
  const hits = [];
  const sandbox = {
    safe: "/api/safe",
    atob: value => Buffer.from(String(value), "base64").toString("binary"),
    fetch: value => {
      hits.push(String(value));
      return Promise.resolve();
    },
  };
  if (scenario === "flag-false") sandbox.flag = false;
  if (scenario === "flag-true") sandbox.flag = true;
  if (scenario === "flag-null") sandbox.flag = null;
  if (scenario === "flag-one") sandbox.flag = 1;
  if (scenario === "maybe-return") sandbox.maybe = () => 0;
  if (scenario === "maybe-throw") sandbox.maybe = () => { throw new Error("controlled"); };
  const context = vm.createContext(sandbox);
  const dependency = new vm.SyntheticModule(['flag', 'maybe'], function () {
    this.setExport('flag', sandbox.flag);
    this.setExport('maybe', sandbox.maybe);
  }, {context});
  const module = new vm.SourceTextModule(source, {context, identifier: 'fixture.js'});
  await module.link(specifier => {
    if (specifier !== 'fixture-controls') throw new Error(specifier);
    return dependency;
  });
  await module.evaluate({timeout: 2000});
  traces.push(hits);
}
process.stdout.write(JSON.stringify(traces));
})().catch(error => { console.error(error); process.exitCode = 1; });
"""


def _node_traces(case: _Case) -> tuple[tuple[str, ...], ...]:
    modes = json.dumps([scenario.mode for scenario in case.scenarios])
    try:
        completed = __import__("subprocess").run(
            [
                "node", "--experimental-vm-modules", "--no-warnings", "-e",
                _NODE_DRIVER, case.source, modes,
            ],
            check=False,
            capture_output=True,
            text=True,
            timeout=10,
        )
    except FileNotFoundError:
        pytest.skip("Node.js is required for the Endpoint runtime oracle")
    assert completed.returncode == 0, completed.stderr
    assert completed.stderr == ""
    result = json.loads(completed.stdout)
    assert isinstance(result, list)
    return tuple(tuple(str(value) for value in trace) for trace in result)


@pytest.mark.parametrize("case", [pytest.param(case, id=case.case_id) for case in _CASES])
def test_array_control_flow_public_semantics(case: _Case) -> None:
    public_candidates, endpoints, events = _snapshot(case.source)

    assert public_candidates == _expected_public_candidates(case)
    assert _ENCODED not in repr(public_candidates)
    assert case.source not in repr(public_candidates)
    assert endpoints == _expected_endpoint_rows(case)
    assert events == _expected_events(case)
    serialized_events = json.dumps(events, allow_nan=False, sort_keys=True)
    assert _ENCODED not in serialized_events
    assert _DECODED not in serialized_events
    assert _HUGE_BIGINT not in serialized_events


@pytest.mark.parametrize("case", [pytest.param(case, id=case.case_id) for case in _CASES])
def test_array_control_flow_fresh_node_oracle(case: _Case) -> None:
    expected = tuple(scenario.expected_fetches for scenario in case.scenarios)

    assert _node_traces(case) == expected


def test_original_ambient_condition_does_not_acquire_native_fetch_after_get() -> None:
    case = _CONTROL_FLOW_CASES[0]
    public_candidates, endpoints, events = _snapshot(case.ambient_source)
    assert len(public_candidates) == 1
    assert endpoints == ()
    assert "ambient_property_read_unresolved" in {event["reason"] for event in events}


def test_array_control_flow_identity_contract() -> None:
    assert len(_CASES) == 34
    assert Counter(case.family for case in _CASES) == {
        "control-flow": 9,
        "loop": 6,
        "correlation-control": 3,
        "getter": 6,
        "apply-cap": 2,
        "length-descriptor": 2,
        "bigint-key": 6,
    }
    assert len({case.case_id for case in _CASES}) == len(_CASES)
    # Preserve the identity of the original ambient-input fixtures as well.
    source_hashes = [
        hashlib.sha256(case.ambient_source.encode()).hexdigest() for case in _CASES
    ]
    assert len(set(source_hashes)) == len(_CASES)
    identity_payload = [
        [case.case_id, source_hash] for case, source_hash in zip(_CASES, source_hashes, strict=True)
    ]
    identity_digest = hashlib.sha256(
        json.dumps(identity_payload, separators=(",", ":")).encode()
    ).hexdigest()
    trace_payload = [
        [
            case.case_id,
            [[scenario.mode, list(scenario.expected_fetches)] for scenario in case.scenarios],
        ]
        for case in _CASES
    ]
    trace_digest = hashlib.sha256(
        json.dumps(trace_payload, separators=(",", ":")).encode()
    ).hexdigest()
    assert identity_digest.upper() == _IDENTITY_DIGEST
    assert trace_digest.upper() == _TRACE_DIGEST
    assert all("\n" not in case.source and "\r" not in case.source for case in _CASES)
    assert all(
        len(scenario.expected_fetches) == 1 for case in _CASES for scenario in case.scenarios
    )
    assert Counter(case.cap_limit for case in _CASES) == {
        None: 31,
        _ARRAY_LIMIT: 1,
        _BIGINT_DIGIT_LIMIT: 2,
    }
    assert Counter(case.expected_value for case in _CASES) == {
        _DYNAMIC: 20,
        _DECODED: 8,
        _SAFE: 6,
    }
    assert sum(len(case.scenarios) for case in _CASES) == 54
    assert len(_BOUNDARY_BIGINT) == _BIGINT_DIGIT_LIMIT
    assert len(_HUGE_BIGINT) == _BIGINT_DIGIT_LIMIT + 1


def test_array_control_flow_repeat_and_reverse_determinism() -> None:
    forward = {case.case_id: _snapshot(case.source) for case in _CASES}
    repeated = {case.case_id: _snapshot(case.source) for case in _CASES}
    reverse = {case.case_id: _snapshot(case.source) for case in reversed(_CASES)}

    assert repeated == forward
    assert reverse == forward


def _detector_context() -> tuple[EndpointDetector, AnalysisContext]:
    detector = EndpointDetector()
    context = AnalysisContext(
        file_url="fixture.js",
        file_hash="fixture-hash",
        source_content="",
    )
    detector._analysis_context = context
    detector._flow_has_static_arrays = True
    return detector, context


def _graph_env(
    detector: EndpointDetector,
    scalar_count: int,
    array_value: int,
    *,
    null_leaf_count: int,
    allocation: Any | None = None,
) -> tuple[list[dict[str, dict[str, Any]]], dict[str, Any]]:
    array = detector._flow_static_array(
        {"type": "ArrayExpression", "elements": []},
        [detector._flow_static_number(array_value)],
    )
    state = array.get("state")
    assert isinstance(state, dict)
    if allocation is not None:
        state[detector._FLOW_ARRAY_ALLOCATION_SLOT] = allocation
    scope: dict[str, dict[str, Any]] = {
        "array": array,
        "array_alias": array,
        **{f"scalar_{index}": detector._flow_static_number(0) for index in range(scalar_count)},
        **{f"null_leaf_{index}": detector._flow_static_null() for index in range(null_leaf_count)},
    }
    return [scope], array


def _graph_member(binding_name: str) -> dict[str, Any]:
    return {
        "type": "MemberExpression",
        "object": {"type": "Identifier", "name": binding_name},
        "property": {"type": "Literal", "value": 0, "raw": "0"},
        "computed": True,
        "optional": False,
    }


def _graph_leaf_alternatives(
    detector: EndpointDetector,
    binding: dict[str, Any],
) -> tuple[dict[str, Any], ...]:
    leaves: list[dict[str, Any]] = []
    pending = [binding]
    seen: set[int] = set()
    while pending:
        candidate = pending.pop()
        identity = id(candidate)
        assert identity not in seen
        seen.add(identity)
        if candidate.get("kind") == "path_union":
            alternatives = detector._flow_path_alternatives(candidate)
            assert alternatives
            pending.extend(reversed(alternatives))
        else:
            leaves.append(candidate)
    assert leaves
    return tuple(leaves)


def _assert_graph_read_is_dynamic_low(
    detector: EndpointDetector,
    exit_: endpoints_module._FlowStatementExit,
    binding_name: str,
) -> dict[str, Any]:
    projected_env = detector._flow_clone_env(exit_.env)
    array_binding = detector._flow_lookup(projected_env, binding_name)
    read, _receiver = detector._flow_eval_array_index_read_result(
        array_binding,
        0,
        projected_env,
        {},
        depth=0,
    )
    member = _graph_member(binding_name)
    assert read.outcomes == frozenset({"normal"})
    assert read.binding.get("block_flat_resolution") is True
    assert detector._flow_static_value(read.binding) is None
    assert not detector._flow_binding_is_definitely_nullish(read.binding)
    assert not detector._flow_binding_is_definitely_nonnullish(read.binding)
    assert detector._flow_binding_truthiness(read.binding) is None
    assert detector._flow_blocks_flat_expr(member, read.binding)
    assert detector._flow_url_details(member, read.binding) == {
        "url": _DYNAMIC,
        "url_confidence": "low",
        "notes": ["URL remained dynamic after source-ordered lexical resolution"],
    }
    for alternative in _graph_leaf_alternatives(detector, read.binding):
        assert alternative.get("block_flat_resolution") is True
        assert detector._flow_static_value(alternative) is None
        assert not detector._flow_binding_is_definitely_nullish(alternative)
        assert not detector._flow_binding_is_definitely_nonnullish(alternative)
        assert detector._flow_binding_truthiness(alternative) is None
    return read.binding


def _assert_graph_scope_preserved(
    detector: EndpointDetector,
    original_envs: tuple[list[dict[str, dict[str, Any]]], ...],
    projected: tuple[endpoints_module._FlowStatementExit, ...],
) -> None:
    assert len(projected) == len(original_envs)
    for original_env, projected_exit in zip(original_envs, projected, strict=True):
        assert len(projected_exit.env) == len(original_env)
        for original_scope, projected_scope in zip(
            original_env,
            projected_exit.env,
            strict=True,
        ):
            assert tuple(projected_scope) == tuple(original_scope)
            assert len(projected_scope) == len(original_scope)
            for name, original_binding in original_scope.items():
                if name in {"array", "array_alias"}:
                    continue
                assert detector._flow_states_equal(projected_scope[name], original_binding)


def _assert_graph_alias_topology(
    detector: EndpointDetector,
    exit_: endpoints_module._FlowStatementExit,
    original_allocation: Any,
) -> tuple[dict[str, Any], dict[str, Any]]:
    scope = exit_.env[0]
    main = scope["array"]
    alias = scope["array_alias"]
    main_state = main.get("state")
    alias_state = alias.get("state")
    assert isinstance(main_state, dict)
    assert isinstance(alias_state, dict)
    assert main_state is alias_state
    assert main_state[detector._FLOW_ARRAY_ALLOCATION_SLOT] is original_allocation
    assert alias_state[detector._FLOW_ARRAY_ALLOCATION_SLOT] is original_allocation
    return main_state, alias_state


@pytest.mark.parametrize(
    ("null_leaf_count", "visited_nodes", "mapping_expected", "cap_expected"),
    (
        pytest.param(1, _ARRAY_LIMIT, True, False, id="graph-exact-4096-nodes"),
        pytest.param(
            2,
            _ARRAY_LIMIT + 1,
            False,
            True,
            id="graph-4097-nodes-fails-closed",
        ),
    ),
)
def test_array_allocation_meet_graph_boundary(
    null_leaf_count: int,
    visited_nodes: int,
    mapping_expected: bool,
    cap_expected: bool,
) -> None:
    # The alias is the same object, so cycle-safe graph traversal still visits it once.
    assert 3 + 2 * 2_046 + null_leaf_count == visited_nodes
    mapping_detector, _mapping_context = _detector_context()
    mapping_env, _mapping_array = _graph_env(
        mapping_detector,
        2_046,
        1,
        null_leaf_count=null_leaf_count,
    )
    assert mapping_env[0]["array_alias"] is _mapping_array
    allocation_map = mapping_detector._flow_array_states_by_allocation(mapping_env)
    assert (allocation_map is not None) is mapping_expected

    detector, context = _detector_context()
    left_env, left_array = _graph_env(
        detector,
        2_046,
        1,
        null_leaf_count=null_leaf_count,
    )
    left_state = left_array.get("state")
    assert isinstance(left_state, dict)
    assert left_env[0]["array_alias"] is left_array
    allocation = left_state[detector._FLOW_ARRAY_ALLOCATION_SLOT]
    right_env, right_array = _graph_env(
        detector,
        2_046,
        2,
        null_leaf_count=null_leaf_count,
        allocation=allocation,
    )
    assert right_env[0]["array_alias"] is right_array
    exits = (
        endpoints_module._FlowStatementExit(endpoints_module._FLOW_NORMAL, left_env),
        endpoints_module._FlowStatementExit(endpoints_module._FLOW_NORMAL, right_env),
    )
    projected = detector._flow_meet_static_arrays(exits)
    _assert_graph_scope_preserved(detector, (left_env, right_env), projected)
    projected_states = tuple(
        _assert_graph_alias_topology(detector, projected_exit, allocation)
        for projected_exit in projected
    )
    read_bindings: list[dict[str, Any]] = []
    for projected_exit in projected:
        main_read = _assert_graph_read_is_dynamic_low(detector, projected_exit, "array")
        alias_read = _assert_graph_read_is_dynamic_low(detector, projected_exit, "array_alias")
        assert detector._flow_states_equal(main_read, alias_read)
        read_bindings.extend((main_read, alias_read))
    assert all(
        detector._flow_states_equal(read_bindings[0], binding) for binding in read_bindings[1:]
    )
    assert detector._flow_states_equal(projected_states[0][0], projected_states[1][0])
    assert detector._flow_states_equal(projected_states[0][1], projected_states[1][1])
    expected_events = [_budget_event(_ARRAY_LIMIT)] if cap_expected else []
    assert context.metadata.get("analysis_incomplete", []) == expected_events
    serialized_events = json.dumps(expected_events, allow_nan=False, sort_keys=True)
    assert len(serialized_events) < 256
    assert _ENCODED not in serialized_events
    assert _DECODED not in serialized_events
    assert _HUGE_BIGINT not in serialized_events


def test_cap_events_are_singleton_bounded_and_private() -> None:
    cap_cases = [case for case in _CASES if case.cap_limit is not None]
    assert [case.case_id for case in cap_cases] == [
        "d6-apply-exact-array-over-limit",
        "d6-bigint-oversized-target-fails-closed",
        "d6-bigint-oversized-infinity-collision-fails-closed",
    ]
    for case in cap_cases:
        assert case.cap_limit is not None
        _public, _endpoints, events = _snapshot(case.source)
        assert events == _expected_events(case)
        assert sum(event["reason"] == "provenance_budget_exhausted" for event in events) == 1
        assert len({event["reason"] for event in events}) == len(events)
        serialized = json.dumps(events, allow_nan=False, sort_keys=True)
        assert all(len(json.dumps(event, allow_nan=False, sort_keys=True)) < 256 for event in events)
        # One budget event plus ordered-Get and conversion uncertainty.
        assert len(events) <= 3
        assert len(serialized) < 768
        assert case.case_id not in serialized
        assert case.source not in serialized
        assert _ENCODED not in serialized
        assert _DECODED not in serialized
        assert _HUGE_BIGINT not in serialized


_CAP_SUBPROCESS_WORKER = r"""
import json
import sys
from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.rules.base import AnalysisContext
from bundleInspector.rules.detectors.endpoints import EndpointDetector
from bundleInspector.rules.detectors.public_config import public_static_analysis

result = []
for source in json.loads(sys.stdin.read()):
    parsed = parse_js(source)
    assert parsed.success and not parsed.partial and parsed.ast is not None
    ir = build_ir(parsed.ast, "fixture.js", "fixture-hash")
    context = AnalysisContext(
        file_url="fixture.js",
        file_hash="fixture-hash",
        source_content=source,
    )
    public_static_analysis(ir, context)
    endpoints = [
        [finding.extracted_value, finding.confidence.value]
        for finding in EndpointDetector().match(ir, context)
        if finding.value_type == "api_endpoint"
    ]
    result.append({
        "endpoints": endpoints,
        "events": context.metadata.get("analysis_incomplete", []),
    })
sys.stdout.write(json.dumps(result, allow_nan=False, sort_keys=True))
"""


def test_cap_cases_complete_in_bounded_clean_subprocess() -> None:
    cap_cases = [case for case in _CASES if case.cap_limit is not None]
    completed = __import__("subprocess").run(
        [sys.executable, "-c", _CAP_SUBPROCESS_WORKER],
        input=json.dumps([case.source for case in cap_cases]),
        check=False,
        capture_output=True,
        text=True,
        timeout=15,
    )
    assert completed.returncode == 0, completed.stderr
    assert completed.stderr == ""
    assert len(completed.stdout) < 2_048
    expected = [
        {
            "endpoints": [[case.expected_value, case.expected_confidence]],
            "events": list(_expected_events(case)),
        }
        for case in cap_cases
    ]
    assert json.loads(completed.stdout) == expected
