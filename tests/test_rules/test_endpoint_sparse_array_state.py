"""Legacy sparse-array property, descriptor, and consumer regression contracts."""

from __future__ import annotations

import hashlib
import json
import re
import subprocess
from dataclasses import dataclass
from typing import Any

import pytest

from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.rules.base import AnalysisContext
from bundleInspector.rules.detectors.endpoints import EndpointDetector
from bundleInspector.rules.detectors.public_config import public_static_analysis
from tests.fixtures.wpa_lane_support import authenticated

_DECODED = "/api/admin-export"
_DYNAMIC = "${dynamic}"
_SAFE = "/api/safe"
_AFTER = "/api/after"
_ENCODED = "L2FwaS9hZG1pbi1leHBvcnQ="
_INDEXED_LIMIT = 4_096


@dataclass(frozen=True, slots=True)
class _PublicCase:
    case_id: str
    source: str
    expected_endpoints: tuple[tuple[str, str], ...]
    expected_public: tuple[int, int]
    expected_incomplete: bool = False
    expected_extra_reasons: tuple[str, ...] = ()


def _literal_case(
    case_id: str, source: str, value: str, confidence: str, *, expected_incomplete: bool = False,
) -> _PublicCase:
    return _PublicCase(case_id, source, ((value, confidence),), (0, 0), expected_incomplete)


def _atob_case(case_id: str, source: str, value: str, confidence: str) -> _PublicCase:
    return _PublicCase(case_id, source, ((value, confidence),), (1, 1))


_KEY_CASES = (
    _literal_case(
        "d2-key-unknown-write",
        'const a=["/api/admin-export"];a[globalThis.key]=globalThis.safe;'
        "fetch(a[0]||globalThis.safe);",
        _DYNAMIC,
        "low",
        expected_incomplete=True,
    ),
    _literal_case(
        "d2-key-empty-write-control",
        'const a=["/api/admin-export"];a[""]=globalThis.safe;fetch(a[0]||globalThis.safe);',
        _DECODED,
        "high",
    ),
    _literal_case(
        "d2-key-unknown-delete",
        'const a=["/api/admin-export"];delete a[globalThis.key];fetch(a[0]||globalThis.safe);',
        _DYNAMIC,
        "low",
        expected_incomplete=True,
    ),
    _literal_case(
        "d2-key-empty-delete-control",
        'const a=["/api/admin-export"];delete a[""];fetch(a[0]||globalThis.safe);',
        _DECODED,
        "high",
    ),
    _PublicCase(
        "d2-key-unknown-update",
        'const a=["/api/admin-export"];a[globalThis.key]++;fetch(a[0]||globalThis.safe);',
        ((_DYNAMIC, "low"),),
        (0, 0),
        expected_incomplete=True,
    ),
    _PublicCase(
        "d2-key-unknown-update-captured-sink",
        'const send=fetch;const a=["/api/admin-export"];a[globalThis.key]++;send(a[0]||globalThis.safe);',
        ((_DYNAMIC, "low"),),
        (0, 0),
        expected_incomplete=True,
    ),
    _literal_case(
        "d2-key-empty-update-control",
        'const a=["/api/admin-export"];a[""]++;fetch(a[0]||globalThis.safe);',
        _DECODED,
        "high",
    ),
    _literal_case(
        "d2-key-unknown-read",
        'const a=["/api/admin-export"];a[""]="/api/admin-export";'
        "fetch(a[globalThis.key]||globalThis.safe);",
        _DYNAMIC,
        "low",
        expected_incomplete=True,
    ),
    _literal_case(
        "d2-key-empty-read-control",
        'const a=[];a[""]="/api/admin-export";fetch(a[""]||globalThis.safe);',
        _DECODED,
        "high",
    ),
    _PublicCase(
        "d2-key-unknown-call",
        'let endpoint="/api/admin-export";function writer(){endpoint=globalThis.safe}'
        'const a=[writer];a[""]=()=>{};try{a[globalThis.key]()}catch{}fetch(endpoint);',
        ((_DECODED, "medium"), (_DYNAMIC, "low")),
        (0, 0),
        expected_incomplete=True,
        expected_extra_reasons=("exposed_array_state_unresolved",),
    ),
    _literal_case(
        "d2-key-empty-call-control",
        'let endpoint="/api/admin-export";function writer(){endpoint=globalThis.safe}'
        'const a=[writer];a[""]=()=>{};a[""]();fetch(endpoint);',
        _DECODED,
        "high",
    ),
)

_ACCESSOR_CASES = (
    _atob_case(
        "d2-accessor-index-getter-only-sloppy",
        f'const endpoint=atob("{_ENCODED}");const a=[];'
        "Object.defineProperty(a,0,{get(){return endpoint}});"
        "a[0]=globalThis.safe;fetch(a[0]||globalThis.safe);",
        _DECODED,
        "high",
    ),
    _atob_case(
        "d2-accessor-ordinary-getter-only-sloppy",
        f'const endpoint=atob("{_ENCODED}");const a=[];'
        'Object.defineProperty(a,"slot",{get(){return endpoint}});'
        "a.slot=globalThis.safe;fetch(a.slot||globalThis.safe);",
        _DECODED,
        "high",
    ),
    _atob_case(
        "d2-accessor-index-setter-sloppy",
        f"let intrinsic=atob;const decode=x=>intrinsic(x);const a=[];"
        "Object.defineProperty(a,0,{set(v){intrinsic=x=>x}});"
        f'a[0]=0;fetch(decode("{_ENCODED}"));',
        _DYNAMIC,
        "low",
    ),
    _atob_case(
        "d2-accessor-ordinary-setter-sloppy",
        f"let intrinsic=atob;const decode=x=>intrinsic(x);const a=[];"
        'Object.defineProperty(a,"slot",{set(v){intrinsic=x=>x}});'
        f'a.slot=0;fetch(decode("{_ENCODED}"));',
        _DYNAMIC,
        "low",
    ),
)

_NUMBER_CASES = (
    _atob_case(
        "d2-number-1e6-fixed-equivalence",
        f'const a=[];a["0.000001"]=atob("{_ENCODED}");fetch(a[0.000001]||globalThis.safe);',
        _DECODED,
        "high",
    ),
    _atob_case(
        "d2-number-1e6-exponent-distinct",
        f'const a=[];a["1e-6"]=atob("{_ENCODED}");fetch(a[0.000001]||globalThis.safe);',
        _DYNAMIC,
        "low",
    ),
    _atob_case(
        "d2-number-1e7-exponent-equivalence",
        f'const a=[];a["1e-7"]=atob("{_ENCODED}");fetch(a[0.0000001]||globalThis.safe);',
        _DECODED,
        "high",
    ),
    _atob_case(
        "d2-number-1e7-decimal-distinct",
        f'const a=[];a["0.0000001"]=atob("{_ENCODED}");fetch(a[0.0000001]||globalThis.safe);',
        _DYNAMIC,
        "low",
    ),
    _atob_case(
        "d2-number-1e21-exponent-equivalence",
        f'const a=[];a["1e+21"]=atob("{_ENCODED}");fetch(a[1e21]||globalThis.safe);',
        _DECODED,
        "high",
    ),
    _atob_case(
        "d2-number-1e21-plus-required",
        f'const a=[];a["1e21"]=atob("{_ENCODED}");fetch(a[1e21]||globalThis.safe);',
        _DYNAMIC,
        "low",
    ),
    _atob_case(
        "d2-number-negative-zero-index",
        f'const a=[atob("{_ENCODED}")];fetch(a[-0]||globalThis.safe);',
        _DECODED,
        "high",
    ),
    _atob_case(
        "d2-number-string-negative-zero-distinct",
        f'const a=[];a["-0"]=atob("{_ENCODED}");fetch(a[-0]||globalThis.safe);',
        _DYNAMIC,
        "low",
    ),
    _atob_case(
        "d2-number-1e20-fixed-equivalence",
        f'const a=[];a["100000000000000000000"]=atob("{_ENCODED}");'
        "fetch(a[1e20]||globalThis.safe);",
        _DECODED,
        "high",
    ),
    _atob_case(
        "d2-number-1e20-exponent-distinct",
        f'const a=[];a["1e+20"]=atob("{_ENCODED}");fetch(a[1e20]||globalThis.safe);',
        _DYNAMIC,
        "low",
    ),
    _atob_case(
        "d2-number-rounded-fixed-equivalence",
        f'const a=[];a["1000000000000000100"]=atob("{_ENCODED}");'
        "fetch(a[1000000000000000100]||globalThis.safe);",
        _DECODED,
        "high",
    ),
    _atob_case(
        "d2-number-rounded-binary-distinct",
        f'const a=[];a["1000000000000000128"]=atob("{_ENCODED}");'
        "fetch(a[1000000000000000100]||globalThis.safe);",
        _DYNAMIC,
        "low",
    ),
)

_APPLY_CASES = (
    _atob_case(
        "d2-apply-append-target",
        f'const endpoint=atob("{_ENCODED}");function send(ignore,url){{'
        'fetch(url||globalThis.safe)}const a=["ignore"];a[1]=endpoint;send.apply(null,a);',
        _DECODED,
        "high",
    ),
    _atob_case(
        "d2-apply-append-control",
        f'const endpoint=atob("{_ENCODED}");function send(ignore,url){{'
        'fetch(url||globalThis.safe)}const a=["ignore"];a[1]=globalThis.safe;'
        "send.apply(null,a);void endpoint;",
        _DYNAMIC,
        "low",
    ),
    _atob_case(
        "d2-apply-shrink-removes-stale-node",
        f'const endpoint=atob("{_ENCODED}");function send(ignore,url){{'
        'fetch(url||globalThis.safe)}const a=["ignore",endpoint];a.length=1;send.apply(null,a);',
        _DYNAMIC,
        "low",
    ),
    _atob_case(
        "d2-apply-fetch-append-target",
        f'const a=[];a[0]=atob("{_ENCODED}");fetch.apply(null,a);',
        _DECODED,
        "high",
    ),
    _atob_case(
        "d2-apply-fetch-append-control",
        f'const endpoint=atob("{_ENCODED}");const a=[];a[0]=globalThis.safe;'
        "fetch.apply(null,a);void endpoint;",
        _DYNAMIC,
        "low",
    ),
)


def _getter_array(value: str) -> str:
    return (
        "let getterFirst=true;let getterExact=false;let getterReads=0;const a=[];"
        "Object.defineProperty(a,0,{get(){getterReads++;"
        f"getterExact=getterFirst;getterFirst=false;return {value}}}}});"
    )


_GETTER_CONSUMER_CASES = (
    _atob_case(
        "d2-get-array-pattern-target",
        f'const endpoint=atob("{_ENCODED}");'
        + _getter_array("endpoint")
        + "const [url]=a;fetch(getterExact?url:globalThis.safe);",
        _DECODED,
        "high",
    ),
    _atob_case(
        "d2-get-array-pattern-control",
        f'const endpoint=atob("{_ENCODED}");'
        + _getter_array("globalThis.safe")
        + "const [url]=a;fetch(getterExact?url:endpoint);void endpoint;",
        _DYNAMIC,
        "low",
    ),
    _atob_case(
        "d2-get-for-of-target",
        f'const endpoint=atob("{_ENCODED}");'
        + _getter_array("endpoint")
        + "let url;for(url of a){break}fetch(getterExact?url:globalThis.safe);",
        _DECODED,
        "high",
    ),
    _atob_case(
        "d2-get-for-of-control",
        f'const endpoint=atob("{_ENCODED}");'
        + _getter_array("globalThis.safe")
        + "let url;for(url of a){break}fetch(getterExact?url:endpoint);void endpoint;",
        _DYNAMIC,
        "low",
    ),
    _atob_case(
        "d2-get-apply-target",
        f'const endpoint=atob("{_ENCODED}");'
        + _getter_array("endpoint")
        + "let url;function send(value){url=value}send.apply(null,a);"
        "fetch(getterExact?url:globalThis.safe);",
        _DECODED,
        "high",
    ),
    _atob_case(
        "d2-get-apply-control",
        f'const endpoint=atob("{_ENCODED}");'
        + _getter_array("globalThis.safe")
        + "let url;function send(value){url=value}send.apply(null,a);"
        "fetch(getterExact?url:endpoint);void endpoint;",
        _DYNAMIC,
        "low",
    ),
)

_REST_CASES = (
    _atob_case(
        "d2-rest-bounded-target",
        f'const endpoint=atob("{_ENCODED}");const a=[0,endpoint];'
        "const [, ...rest]=a;fetch(rest[0]||globalThis.safe);",
        _DECODED,
        "high",
    ),
    _atob_case(
        "d2-rest-bounded-control",
        f'const endpoint=atob("{_ENCODED}");const a=[0,globalThis.safe];'
        "const [, ...rest]=a;fetch(rest[0]||globalThis.safe);void endpoint;",
        _DYNAMIC,
        "low",
    ),
)

_LENGTH_CASES = (
    _PublicCase(
        "d2-length-configurable-true-throws",
        'const a=[];Object.defineProperty(a,"length",{configurable:true});fetch("/api/after");',
        (),
        (0, 0),
    ),
    _PublicCase(
        "d2-length-enumerable-true-throws",
        'const a=[];Object.defineProperty(a,"length",{enumerable:true});fetch("/api/after");',
        (),
        (0, 0),
    ),
    _PublicCase(
        "d2-length-getter-throws",
        'const a=[];Object.defineProperty(a,"length",{get(){return 0}});fetch("/api/after");',
        (),
        (0, 0),
    ),
    _PublicCase(
        "d2-length-setter-throws",
        'const a=[];Object.defineProperty(a,"length",{set(value){void value}});'
        'fetch("/api/after");',
        (),
        (0, 0),
    ),
    _PublicCase(
        "d2-length-writable-false-to-true-throws",
        'const a=[];Object.defineProperty(a,"length",{writable:false});'
        'Object.defineProperty(a,"length",{writable:true});fetch("/api/after");',
        (),
        (0, 0),
    ),
    _literal_case(
        "d2-length-valid-control",
        'const a=[];Object.defineProperty(a,"length",'
        '{writable:false,configurable:false,enumerable:false});fetch("/api/after");',
        _AFTER,
        "high",
    ),
)

_CONVERSION_CASES = (
    _atob_case(
        "d2-convert-accessor-to-data-default-nonwritable",
        f'const endpoint=atob("{_ENCODED}");const a=[];'
        "Object.defineProperty(a,0,{get(){return globalThis.safe},configurable:true});"
        "Object.defineProperty(a,0,{value:endpoint});a[0]=globalThis.safe;"
        "fetch(a[0]||globalThis.safe);",
        _DECODED,
        "high",
    ),
    _atob_case(
        "d2-convert-accessor-to-data-writable-control",
        f'const endpoint=atob("{_ENCODED}");const a=[];'
        "Object.defineProperty(a,0,{get(){return globalThis.safe},configurable:true});"
        "Object.defineProperty(a,0,{value:endpoint,writable:true});a[0]=globalThis.safe;"
        "fetch(a[0]||globalThis.safe);",
        _DYNAMIC,
        "low",
    ),
)

_PUBLIC_CASES = (
    *_KEY_CASES,
    *_ACCESSOR_CASES,
    *_NUMBER_CASES,
    *_APPLY_CASES,
    *_GETTER_CONSUMER_CASES,
    *_REST_CASES,
    *_LENGTH_CASES,
    *_CONVERSION_CASES,
)


def _snapshot(
    source: str,
) -> tuple[tuple[int, int], tuple[tuple[str, str], ...], list[dict[str, Any]]]:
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
    candidates = public_static_analysis(ir, context).atob_candidates
    public_ownership = (
        len(candidates),
        sum(candidate.decoded_value == _DECODED for candidate in candidates),
    )
    endpoints = tuple(
        (finding.extracted_value, finding.confidence.value)
        for finding in authenticated(EndpointDetector().match(ir, context), context.source_content)
        if finding.value_type == "api_endpoint"
    )
    events = [
        dict(event)
        for event in context.metadata.get("analysis_incomplete", [])
        if isinstance(event, dict)
    ]
    return public_ownership, endpoints, events


# Original sources remain above. These profiles distinguish an ambient getter
# from the array operation being tested; the saved/lexical variants below keep
# checking the original array values after transport acquisition is explicit.
_A = "ambient_property_read_unresolved"
_M = "member_update_semantics_unresolved"
_I = "implicit_coercion_unresolved"
_E = "escaped_callback_graph_unresolved"
_S = "scalar_write_value_unresolved"
_X = "exposed_array_state_unresolved"
_RAW_EMPTY = {
    "d2-key-unknown-write", "d2-key-empty-write-control", "d2-key-unknown-delete",
    "d2-key-unknown-update", "d2-key-unknown-call",
    "d2-accessor-index-getter-only-sloppy", "d2-accessor-ordinary-getter-only-sloppy",
    "d2-apply-append-control", "d2-apply-shrink-removes-stale-node",
    "d2-apply-fetch-append-control", "d2-get-array-pattern-control",
    "d2-get-for-of-control", "d2-get-apply-control", "d2-rest-bounded-control",
    "d2-convert-accessor-to-data-default-nonwritable",
    "d2-convert-accessor-to-data-writable-control",
}
_SETTER_CASES = {"d2-accessor-index-setter-sloppy", "d2-accessor-ordinary-setter-sloppy"}
_DISTINCT_NUMBER_CASES = {
    "d2-number-1e6-exponent-distinct", "d2-number-1e7-decimal-distinct",
    "d2-number-1e21-plus-required", "d2-number-string-negative-zero-distinct",
    "d2-number-1e20-exponent-distinct", "d2-number-rounded-binary-distinct",
}
_RAW_REASONS = {
    **dict.fromkeys(("d2-key-unknown-write", "d2-key-unknown-delete", "d2-key-unknown-update"), (_A, _M)),
    **dict.fromkeys(("d2-key-empty-write-control", "d2-key-empty-call-control", "d2-accessor-index-getter-only-sloppy", "d2-accessor-ordinary-getter-only-sloppy", "d2-rest-bounded-control", "d2-convert-accessor-to-data-default-nonwritable", "d2-convert-accessor-to-data-writable-control"), (_A,)),
    "d2-key-unknown-update-captured-sink": (_A, _M, _I),
    "d2-key-unknown-read": (_A, _M, _I),
    "d2-key-unknown-call": (_A, _M, _E, _S, _X),
    **dict.fromkeys(_DISTINCT_NUMBER_CASES, (_A, _I)),
    "d2-apply-append-control": (_A, _E, _X),
    "d2-apply-shrink-removes-stale-node": (
        _A, _I, "dynamic_caller_arguments_unresolved", "partial_recovery_graph_budget_exhausted",
    ),
    "d2-apply-fetch-append-control": (_A, _X),
    **dict.fromkeys(("d2-get-array-pattern-control", "d2-get-for-of-control", "d2-get-apply-control"), (_S, _A)),
}
_LEXICAL_APPLY_CASES = {"d2-apply-shrink-removes-stale-node", "d2-apply-fetch-append-control"}


def _captured_source(case: _PublicCase) -> str:
    if case.case_id in _LEXICAL_APPLY_CASES:
        return "import {safe} from './inputs.js';" + case.source.replace("globalThis.safe", "safe")
    return "const earlyFetch=fetch;" + re.sub(r"(?<![\w$.])fetch\b", "earlyFetch", case.source)


def _expected_public_case(case: _PublicCase, *, captured: bool):
    name = case.case_id
    ownership = (0, 0) if name in _SETTER_CASES else case.expected_public
    endpoints = case.expected_endpoints
    reasons = _RAW_REASONS.get(name, ())
    if name in _SETTER_CASES:
        endpoints = ((_ENCODED, "high"),)
        return ownership, endpoints, [{
            "component": "public_config_detector", "rule_id": "public-config-detector",
            "phase": "static_atob_authority", "reason": "static_atob_effect_authority_unresolved",
            "partial_results": True, "limit": 256,
        }]
    if not captured and name in _RAW_EMPTY:
        endpoints = ()
    if captured:
        if name == "d2-key-unknown-call":
            endpoints = ((_DECODED, "high"), (_DYNAMIC, "low"))
        if name in _LEXICAL_APPLY_CASES:
            reasons = (_I,)
        elif name in _RAW_EMPTY and endpoints and endpoints[-1][0] == _DYNAMIC:
            reasons = (*reasons, _I)
    events = [{
        "component": "endpoint_detector", "rule_id": "endpoint-detector",
        "phase": "http_provenance", "reason": reason, "partial_results": True,
        "limit": 512 if reason == "partial_recovery_graph_budget_exhausted" else 0,
        "coverage_preserved": True,
    } for reason in reasons]
    return ownership, endpoints, events


@pytest.mark.parametrize("case", [pytest.param(case, id=case.case_id) for case in _PUBLIC_CASES])
@pytest.mark.parametrize("captured", [False, True], ids=["original", "captured-transport"])
def test_sparse_array_public_semantics(case: _PublicCase, captured: bool) -> None:
    source = _captured_source(case) if captured else case.source
    assert _snapshot(source) == _expected_public_case(case, captured=captured)


def test_sparse_array_original_and_control_runtime_values() -> None:
    payload = {case.case_id: {
        "original": case.source,
        "captured": _captured_source(case).replace("import {safe} from './inputs.js';", "const safe='/api/safe';"),
    } for case in _PUBLIC_CASES}
    driver = r"""
const vm=require('node:vm'),fs=require('node:fs'),out={};
for(const [name,variants] of Object.entries(JSON.parse(fs.readFileSync(0,'utf8')))){
 out[name]={};
 for(const [variant,source] of Object.entries(variants)){
  out[name][variant]=[];
  for(const key of ['0','','missing']){
   const calls=[],sandbox={key,safe:'/api/safe',atob,fetch:v=>calls.push(String(v))};
   try{vm.runInNewContext(source,sandbox,{timeout:1000})}catch{}
   out[name][variant].push(calls);
  }
 }
}
process.stdout.write(JSON.stringify(out));
"""
    completed = subprocess.run(
        ["node", "-e", driver], input=json.dumps(payload), text=True,
        capture_output=True, check=True, timeout=15,
    )
    observed = json.loads(completed.stdout)
    for case in _PUBLIC_CASES:
        actual = observed[case.case_id]
        assert actual["original"] == actual["captured"], case.case_id
        values = {value for calls in actual["original"] for value in calls}
        for captured in (False, True):
            _ownership, endpoints, _events = _expected_public_case(case, captured=captured)
            assert {value for value, confidence in endpoints if confidence == "high"} <= values, case.case_id


@pytest.mark.parametrize(
    ("value", "expected_text", "expected_index"),
    (
        pytest.param(0.000001, "0.000001", None, id="fixed-1e-6"),
        pytest.param(0.0000001, "1e-7", None, id="exponential-1e-7"),
        pytest.param(10**20, "100000000000000000000", None, id="fixed-1e20"),
        pytest.param(10**21, "1e+21", None, id="exponential-1e21"),
        pytest.param(
            1_000_000_000_000_000_128,
            "1000000000000000100",
            None,
            id="rounded-large-integer",
        ),
        pytest.param(-0.0, "0", 0, id="negative-zero"),
        pytest.param(1.0, "1", 1, id="integral-float"),
        pytest.param(4_294_967_294, "4294967294", 4_294_967_294, id="max-array-index"),
        pytest.param(4_294_967_295, "4294967295", None, id="u32-max-ordinary"),
        pytest.param("-0", "-0", None, id="string-negative-zero"),
    ),
)
def test_property_key_uses_ecmascript_number_spelling(
    value: object,
    expected_text: str,
    expected_index: int | None,
) -> None:
    key = EndpointDetector._flow_property_key(value)

    assert key is not None
    assert key.text == expected_text
    assert key.array_index == expected_index


def _detector_context() -> tuple[EndpointDetector, AnalysisContext]:
    detector = EndpointDetector()
    context = AnalysisContext(
        file_url="fixture.js",
        file_hash="fixture-hash",
        source_content="",
    )
    detector._analysis_context = context
    return detector, context


def _array(detector: EndpointDetector, size: int) -> dict[str, Any]:
    value = detector._flow_static_number(0)
    return detector._flow_static_array(
        {"type": "ArrayExpression", "elements": []},
        [value] * size,
    )


def _descriptor(detector: EndpointDetector, value: int) -> dict[str, Any]:
    return detector._flow_binding(
        "property_descriptor",
        state={
            "fields": {"value": detector._flow_static_number(value)},
            "uncertain": False,
        },
        declared=True,
    )


def _events(context: AnalysisContext) -> list[dict[str, Any]]:
    return [
        dict(event)
        for event in context.metadata.get("analysis_incomplete", [])
        if isinstance(event, dict)
    ]


def _indexed_event() -> dict[str, Any]:
    return {
        "component": "endpoint_detector",
        "rule_id": "endpoint-detector",
        "phase": "http_provenance",
        "reason": "provenance_budget_exhausted",
        "partial_results": True,
        "limit": _INDEXED_LIMIT,
        "coverage_preserved": True,
    }


def test_define_property_respects_sparse_index_cap_and_length() -> None:
    detector, context = _detector_context()
    under = _array(detector, _INDEXED_LIMIT - 1)
    under_state = under["state"]

    assert (
        detector._flow_apply_array_descriptor(
            under,
            str(_INDEXED_LIMIT - 1),
            _descriptor(detector, 7),
        )
        == "normal"
    )
    assert under_state["logical_length"] == _INDEXED_LIMIT
    assert len(under_state["indexed_entries"]) == _INDEXED_LIMIT
    assert _events(context) == []

    over = _array(detector, _INDEXED_LIMIT)
    over_state = over["state"]
    assert (
        detector._flow_apply_array_descriptor(
            over,
            str(_INDEXED_LIMIT),
            _descriptor(detector, 7),
        )
        == "unknown"
    )
    assert over_state["logical_length"] == _INDEXED_LIMIT + 1
    assert len(over_state["indexed_entries"]) == _INDEXED_LIMIT
    assert over_state["indexed_unknown"] is True
    assert _events(context) == [_indexed_event()]

    detector._flow_write_array_member(
        over_state,
        "length",
        detector._flow_static_number(0),
        guaranteed=True,
        delete=False,
    )
    assert over_state["logical_length"] == _INDEXED_LIMIT + 1
    assert over_state["indexed_unknown"] is True


@pytest.mark.parametrize(
    ("integrity", "expected_length", "expected_unknown"),
    (
        pytest.param("object_seal", _INDEXED_LIMIT + 1, True, id="seal-blocks-truncate"),
        pytest.param("object_freeze", _INDEXED_LIMIT + 1, True, id="freeze-blocks-truncate"),
        pytest.param("object_prevent_extensions", 0, False, id="prevent-extensions-control"),
        pytest.param(None, 0, False, id="plain-truncate-control"),
    ),
)
def test_integrity_preserves_dropped_index_authority(
    integrity: str | None,
    expected_length: int,
    expected_unknown: bool,
) -> None:
    detector, context = _detector_context()
    array = _array(detector, _INDEXED_LIMIT)
    state = array["state"]
    detector._flow_write_array_member(
        state,
        str(_INDEXED_LIMIT),
        detector._flow_static_number(7),
        guaranteed=True,
        delete=False,
    )
    for index in range(_INDEXED_LIMIT):
        detector._flow_write_array_member(
            state,
            str(index),
            detector._flow_static_number(0),
            guaranteed=True,
            delete=True,
        )
    assert state["indexed_entries"] == {}

    if integrity is not None:
        detector._flow_apply_object_integrity(integrity, [array])
    detector._flow_write_array_member(
        state,
        "length",
        detector._flow_static_number(0),
        guaranteed=True,
        delete=False,
    )

    assert state["logical_length"] == expected_length
    assert state["indexed_unknown"] is expected_unknown
    assert _events(context) == [_indexed_event()]


def test_sparse_array_d2_identity_contract() -> None:
    assert len(_PUBLIC_CASES) == 48
    assert len({case.case_id for case in _PUBLIC_CASES}) == 48
    assert len({hashlib.sha256(case.source.encode()).hexdigest() for case in _PUBLIC_CASES}) == 48
    assert [
        len(_KEY_CASES),
        len(_ACCESSOR_CASES),
        len(_NUMBER_CASES),
        len(_APPLY_CASES),
        len(_GETTER_CONSUMER_CASES),
        len(_REST_CASES),
        len(_LENGTH_CASES),
        len(_CONVERSION_CASES),
    ] == [11, 4, 12, 5, 6, 2, 6, 2]
