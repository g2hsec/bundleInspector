"""ECMAScript literal property-key coercion contracts for Endpoint flow state."""

from __future__ import annotations

import hashlib
import json
import shutil
import subprocess
from collections import Counter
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
_ENCODED = "L2FwaS9hZG1pbi1leHBvcnQ="


@dataclass(frozen=True, slots=True)
class _Case:
    case_id: str
    family: str
    source: str
    expected_endpoint: str
    expected_confidence: str
    expected_runtime: str


def _expected(runtime: str) -> tuple[str, str]:
    return (_DECODED, "high") if runtime == _DECODED else (_DYNAMIC, "low")


def _case(case_id: str, family: str, body: str, runtime: str) -> _Case:
    endpoint, confidence = _expected(runtime)
    source = f'const endpoint=atob("{_ENCODED}");{body}'
    return _Case(case_id, family, source, endpoint, confidence, runtime)


def _object_case(
    case_id: str,
    key_source: str,
    access_source: str,
    runtime: str,
    *,
    family: str = "object",
) -> _Case:
    endpoint, confidence = _expected(runtime)
    source = (
        f'const endpoint=atob("{_ENCODED}");'
        f"const value={{{key_source}:endpoint}};"
        f"fetch(value[{access_source}]||globalThis.safe);"
    )
    return _Case(case_id, family, source, endpoint, confidence, runtime)


def _class_static_case(
    case_id: str,
    key_source: str,
    access_source: str,
    runtime: str,
) -> _Case:
    endpoint, confidence = _expected(runtime)
    source = (
        f'const endpoint=atob("{_ENCODED}");'
        f"class Catalog{{static {key_source}=endpoint}}"
        f"fetch(Catalog[{access_source}]||globalThis.safe);"
    )
    return _Case(case_id, "class-static", source, endpoint, confidence, runtime)


_OBJECT_CASES = (
    _object_case("d3-object-boolean-target", "true", "true", _DECODED),
    _object_case("d3-object-boolean-python-case-control", '"True"', "true", _SAFE),
    _object_case("d3-object-integral-float-target", "1.0", "1", _DECODED),
    _object_case("d3-object-fixed-1e6-target", "1e-6", "1e-6", _DECODED),
    _object_case("d3-object-python-1e6-control", '"1e-06"', "1e-6", _SAFE),
    _object_case("d3-object-exponent-1e7-target", "1e-7", "1e-7", _DECODED),
    _object_case("d3-object-python-1e7-control", '"1e-07"', "1e-7", _SAFE),
    _object_case("d3-object-fixed-1e20-target", "1e20", "1e20", _DECODED),
    _object_case("d3-object-exponent-1e20-control", '"1e+20"', "1e20", _SAFE),
    _object_case("d3-object-exponent-1e21-target", "1e21", "1e21", _DECODED),
    _object_case(
        "d3-object-numeric-1e21-fixed-access-control",
        "1e21",
        '"1000000000000000000000"',
        _SAFE,
    ),
    _object_case(
        "d3-object-fixed-1e21-control",
        '"1000000000000000000000"',
        "1e21",
        _SAFE,
    ),
    _object_case(
        "d3-object-rounded-large-target",
        "1000000000000000128",
        '"1000000000000000100"',
        _DECODED,
    ),
    _object_case(
        "d3-object-binary-large-control",
        "1000000000000000128",
        '"1000000000000000128"',
        _SAFE,
    ),
    _object_case(
        "d3-object-max-array-index-target",
        "4294967294",
        '"4294967294"',
        _DECODED,
    ),
    _object_case(
        "d3-object-u32-max-ordinary-target",
        "4294967295",
        '"4294967295"',
        _DECODED,
    ),
)

_BIGINT_CASES = (
    _object_case(
        "d3-bigint-decimal-literal-target",
        "9007199254740993n",
        '"9007199254740993"',
        _DECODED,
        family="bigint",
    ),
    _object_case(
        "d3-bigint-decimal-access-target",
        '"9007199254740993"',
        "9007199254740993n",
        _DECODED,
        family="bigint",
    ),
    _object_case(
        "d3-bigint-hex-literal-target",
        "0x20000000000001n",
        '"9007199254740993"',
        _DECODED,
        family="bigint",
    ),
    _object_case(
        "d3-bigint-hex-access-target",
        '"9007199254740993"',
        "0x20000000000001n",
        _DECODED,
        family="bigint",
    ),
    _object_case(
        "d3-bigint-number-collision-control",
        '"9007199254740992"',
        "9007199254740993n",
        _SAFE,
        family="bigint",
    ),
    _object_case(
        "d3-number-rounded-integer-target",
        '"9007199254740992"',
        "9007199254740993",
        _DECODED,
        family="bigint",
    ),
    _object_case(
        "d3-bigint-computed-create-target",
        "[9007199254740993n]",
        '"9007199254740993"',
        _DECODED,
        family="bigint",
    ),
    _object_case(
        "d3-bigint-computed-create-collision-control",
        "[9007199254740993n]",
        '"9007199254740992"',
        _SAFE,
        family="bigint",
    ),
)

_CLASS_STATIC_CASES = (
    _class_static_case("d3-class-boolean-target", "true", "true", _DECODED),
    _class_static_case(
        "d3-class-boolean-python-case-control",
        '"True"',
        "true",
        _SAFE,
    ),
    _class_static_case("d3-class-integral-float-target", "1.0", "1", _DECODED),
    _class_static_case("d3-class-fixed-1e6-target", "1e-6", "1e-6", _DECODED),
    _class_static_case("d3-class-python-1e6-control", '"1e-06"', "1e-6", _SAFE),
    _class_static_case("d3-class-exponent-1e7-target", "1e-7", "1e-7", _DECODED),
    _class_static_case("d3-class-fixed-1e20-target", "1e20", "1e20", _DECODED),
    _class_static_case(
        "d3-class-exponent-1e20-control",
        "1e20",
        '"1e+20"',
        _SAFE,
    ),
    _class_static_case("d3-class-exponent-1e21-target", "1e21", "1e21", _DECODED),
    _class_static_case(
        "d3-class-rounded-large-target",
        "1000000000000000128",
        '"1000000000000000100"',
        _DECODED,
    ),
    _class_static_case(
        "d3-class-binary-large-control",
        "1000000000000000128",
        '"1000000000000000128"',
        _SAFE,
    ),
    _class_static_case(
        "d3-class-computed-bigint-target",
        "[9007199254740993n]",
        '"9007199254740993"',
        _DECODED,
    ),
    _class_static_case(
        "d3-class-computed-bigint-collision-control",
        "[9007199254740993n]",
        '"9007199254740992"',
        _SAFE,
    ),
)

_MEMBER_CAPTURE_CASES = (
    _case(
        "d3-member-bigint-write-target",
        "member-capture",
        "const value={};value[9007199254740993n]=endpoint;"
        'fetch(value["9007199254740993"]||globalThis.safe);',
        _DECODED,
    ),
    _case(
        "d3-member-bigint-write-collision-control",
        "member-capture",
        "const value={};value[9007199254740993n]=endpoint;"
        'fetch(value["9007199254740992"]||globalThis.safe);',
        _SAFE,
    ),
    _case(
        "d3-member-bigint-delete-target",
        "member-capture",
        'const value={"9007199254740993":endpoint};'
        "delete value[9007199254740993n];"
        'fetch(value["9007199254740993"]||globalThis.safe);',
        _SAFE,
    ),
    _case(
        "d3-member-bigint-delete-collision-control",
        "member-capture",
        'const value={"9007199254740992":endpoint};'
        "delete value[9007199254740993n];"
        'fetch(value["9007199254740992"]||globalThis.safe);',
        _DECODED,
    ),
    _case(
        "d3-member-bigint-update-target",
        "member-capture",
        'const value={"9007199254740993":endpoint};'
        "value[9007199254740993n]++;"
        'fetch(value["9007199254740993"]||globalThis.safe);',
        _SAFE,
    ),
    _case(
        "d3-member-bigint-update-collision-control",
        "member-capture",
        'const value={"9007199254740992":endpoint};'
        "value[9007199254740993n]++;"
        'fetch(value["9007199254740992"]||globalThis.safe);',
        _DECODED,
    ),
    _case(
        "d3-member-bigint-optional-call-target",
        "member-capture",
        'const value={"9007199254740993":()=>endpoint};'
        "fetch(value[9007199254740993n]?.()||globalThis.safe);",
        _DECODED,
    ),
    _case(
        "d3-member-bigint-optional-call-collision-control",
        "member-capture",
        'const value={"9007199254740992":()=>endpoint};'
        "fetch(value[9007199254740993n]?.()||globalThis.safe);",
        _SAFE,
    ),
)

_OBJECT_PATTERN_CASES = (
    _case(
        "d3-pattern-number-1e21-target",
        "object-pattern",
        'const value={"1e+21":endpoint};const {1e21:picked}=value;fetch(picked||globalThis.safe);',
        _DECODED,
    ),
    _case(
        "d3-pattern-number-1e21-collision-control",
        "object-pattern",
        'const value={"1000000000000000000000":endpoint};'
        "const {1e21:picked}=value;fetch(picked||globalThis.safe);",
        _SAFE,
    ),
    _case(
        "d3-pattern-bigint-assignment-target",
        "object-pattern",
        'const value={"9007199254740993":endpoint};let picked;'
        "({[9007199254740993n]:picked}=value);fetch(picked||globalThis.safe);",
        _DECODED,
    ),
    _case(
        "d3-pattern-bigint-assignment-collision-control",
        "object-pattern",
        'const value={"9007199254740992":endpoint};let picked;'
        "({[9007199254740993n]:picked}=value);fetch(picked||globalThis.safe);",
        _SAFE,
    ),
)

_OBJECT_INTRINSIC_CASES = (
    _case(
        "d3-object-assign-bigint-target",
        "object-intrinsic",
        "const value={};Object.assign(value,{[9007199254740993n]:endpoint});"
        'fetch(value["9007199254740993"]||globalThis.safe);',
        _DECODED,
    ),
    _case(
        "d3-object-assign-bigint-collision-control",
        "object-intrinsic",
        "const value={};Object.assign(value,{[9007199254740993n]:endpoint});"
        'fetch(value["9007199254740992"]||globalThis.safe);',
        _SAFE,
    ),
    _case(
        "d3-define-property-bigint-target",
        "object-intrinsic",
        "const value={};Object.defineProperty(value,9007199254740993n,{value:endpoint});"
        'fetch(value["9007199254740993"]||globalThis.safe);',
        _DECODED,
    ),
    _case(
        "d3-define-property-bigint-collision-control",
        "object-intrinsic",
        "const value={};Object.defineProperty(value,9007199254740993n,{value:endpoint});"
        'fetch(value["9007199254740992"]||globalThis.safe);',
        _SAFE,
    ),
    _case(
        "d3-reflect-set-bigint-target",
        "object-intrinsic",
        "const value={};Reflect.set(value,9007199254740993n,endpoint);"
        'fetch(value["9007199254740993"]||globalThis.safe);',
        _DECODED,
    ),
    _case(
        "d3-reflect-set-bigint-collision-control",
        "object-intrinsic",
        "const value={};Reflect.set(value,9007199254740993n,endpoint);"
        'fetch(value["9007199254740992"]||globalThis.safe);',
        _SAFE,
    ),
    _case(
        "d3-define-properties-number-1e21-target",
        "object-intrinsic",
        "const value={};Object.defineProperties(value,{1e21:{value:endpoint}});"
        'fetch(value["1e+21"]||globalThis.safe);',
        _DECODED,
    ),
    _case(
        "d3-define-properties-number-1e21-collision-control",
        "object-intrinsic",
        "const value={};Object.defineProperties(value,{1e21:{value:endpoint}});"
        'fetch(value["1000000000000000000000"]||globalThis.safe);',
        _SAFE,
    ),
)

_CLASS_METHOD_CASES = (
    _case(
        "d3-class-method-number-1e21-target",
        "class-method",
        "class Catalog{static 1e21(){return endpoint}}"
        'fetch(Catalog["1e+21"]?.()||globalThis.safe);',
        _DECODED,
    ),
    _case(
        "d3-class-method-number-1e21-collision-control",
        "class-method",
        "class Catalog{static 1e21(){return endpoint}}"
        'fetch(Catalog["1000000000000000000000"]?.()||globalThis.safe);',
        _SAFE,
    ),
    _case(
        "d3-class-method-number-string-control",
        "class-method",
        'class Catalog{static "1e+21"(){return endpoint}}'
        'fetch(Catalog["1e+21"]?.()||globalThis.safe);',
        _DECODED,
    ),
    _case(
        "d3-class-method-bigint-target",
        "class-method",
        "class Catalog{static [9007199254740993n](){return endpoint}}"
        'fetch(Catalog["9007199254740993"]?.()||globalThis.safe);',
        _DECODED,
    ),
    _case(
        "d3-class-method-bigint-collision-control",
        "class-method",
        "class Catalog{static [9007199254740993n](){return endpoint}}"
        'fetch(Catalog["9007199254740992"]?.()||globalThis.safe);',
        _SAFE,
    ),
    _case(
        "d3-class-method-bigint-string-control",
        "class-method",
        'class Catalog{static "9007199254740993"(){return endpoint}}'
        'fetch(Catalog["9007199254740993"]?.()||globalThis.safe);',
        _DECODED,
    ),
)

_CLASS_ACCESSOR_CASES = (
    _case(
        "d3-class-prototype-getter-number-1e21-target",
        "class-accessor",
        "class Catalog{get 1e21(){return endpoint}}"
        'fetch(Catalog.prototype["1e+21"]||globalThis.safe);',
        _DECODED,
    ),
    _case(
        "d3-class-prototype-getter-number-1e21-collision-control",
        "class-accessor",
        "class Catalog{get 1e21(){return endpoint}}"
        'fetch(Catalog.prototype["1000000000000000000000"]||globalThis.safe);',
        _SAFE,
    ),
    _case(
        "d3-class-prototype-getter-number-string-control",
        "class-accessor",
        'class Catalog{get "1e+21"(){return endpoint}}'
        'fetch(Catalog.prototype["1e+21"]||globalThis.safe);',
        _DECODED,
    ),
    _case(
        "d3-class-prototype-setter-number-1e21-overwrite-target",
        "class-accessor",
        'class Catalog{"1e+21"(){return endpoint}set 1e21(value){}}'
        'fetch(Catalog.prototype["1e+21"]?.()||globalThis.safe);',
        _SAFE,
    ),
    _case(
        "d3-class-prototype-setter-number-1e21-collision-control",
        "class-accessor",
        'class Catalog{"1000000000000000000000"(){return endpoint}set 1e21(value){}}'
        'fetch(Catalog.prototype["1000000000000000000000"]?.()||globalThis.safe);',
        _DECODED,
    ),
    _case(
        "d3-class-prototype-setter-number-string-control",
        "class-accessor",
        'class Catalog{"1e+21"(){return endpoint}set "1e+21"(value){}}'
        'fetch(Catalog.prototype["1e+21"]?.()||globalThis.safe);',
        _SAFE,
    ),
)

_ARRAY_PROPERTY_CASES = (
    _case(
        "d3-array-bigint-read-target",
        "array-property",
        'const value=[];value["9007199254740993"]=endpoint;'
        "fetch(value[9007199254740993n]||globalThis.safe);",
        _DECODED,
    ),
    _case(
        "d3-array-bigint-read-collision-control",
        "array-property",
        'const value=[];value["9007199254740992"]=endpoint;'
        "fetch(value[9007199254740993n]||globalThis.safe);",
        _SAFE,
    ),
    _case(
        "d3-array-bigint-write-target",
        "array-property",
        "const value=[];value[9007199254740993n]=endpoint;"
        'fetch(value["9007199254740993"]||globalThis.safe);',
        _DECODED,
    ),
    _case(
        "d3-array-bigint-write-collision-control",
        "array-property",
        "const value=[];value[9007199254740993n]=endpoint;"
        'fetch(value["9007199254740992"]||globalThis.safe);',
        _SAFE,
    ),
)

_OBJECT_COPY_CASES = (
    _case(
        "d3-object-getter-number-1e21-target",
        "object-copy",
        'const value={get 1e21(){return endpoint}};fetch(value["1e+21"]||globalThis.safe);',
        _DECODED,
    ),
    _case(
        "d3-object-getter-number-1e21-collision-control",
        "object-copy",
        "const value={get 1e21(){return endpoint}};"
        'fetch(value["1000000000000000000000"]||globalThis.safe);',
        _SAFE,
    ),
    _case(
        "d3-object-spread-number-1e21-target",
        "object-copy",
        "const source={1e21:endpoint};const value={...source};"
        'fetch(value["1e+21"]||globalThis.safe);',
        _DECODED,
    ),
    _case(
        "d3-object-spread-number-1e21-collision-control",
        "object-copy",
        "const source={1e21:endpoint};const value={...source};"
        'fetch(value["1000000000000000000000"]||globalThis.safe);',
        _SAFE,
    ),
)

_FOR_IN_CASES = (
    _case(
        "d3-for-in-number-1e21-target",
        "for-in",
        'const source={1e21:0};const value={"1e+21":endpoint};'
        "for(const key in source){fetch(value[key]||globalThis.safe)}",
        _DECODED,
    ),
    _case(
        "d3-for-in-number-1e21-collision-control",
        "for-in",
        'const source={1e21:0};const value={"1000000000000000000000":endpoint};'
        "for(const key in source){fetch(value[key]||globalThis.safe)}",
        _SAFE,
    ),
)

_CLASS_INSTANCE_CASES = (
    _case(
        "d3-class-instance-number-1e21-target",
        "class-instance",
        "class Catalog{1e21=endpoint}const value=new Catalog();"
        'fetch(value["1e+21"]||globalThis.safe);',
        _DECODED,
    ),
    _case(
        "d3-class-instance-number-1e21-collision-control",
        "class-instance",
        "class Catalog{1e21=endpoint}const value=new Catalog();"
        'fetch(value["1000000000000000000000"]||globalThis.safe);',
        _SAFE,
    ),
    _case(
        "d3-class-instance-number-string-control",
        "class-instance",
        'class Catalog{"1e+21"=endpoint}const value=new Catalog();'
        'fetch(value["1e+21"]||globalThis.safe);',
        _DECODED,
    ),
    _case(
        "d3-class-instance-bigint-target",
        "class-instance",
        "class Catalog{[9007199254740993n]=endpoint}const value=new Catalog();"
        'fetch(value["9007199254740993"]||globalThis.safe);',
        _DECODED,
    ),
    _case(
        "d3-class-instance-bigint-collision-control",
        "class-instance",
        "class Catalog{[9007199254740993n]=endpoint}const value=new Catalog();"
        'fetch(value["9007199254740992"]||globalThis.safe);',
        _SAFE,
    ),
    _case(
        "d3-class-instance-bigint-string-control",
        "class-instance",
        'class Catalog{"9007199254740993"=endpoint}const value=new Catalog();'
        'fetch(value["9007199254740993"]||globalThis.safe);',
        _DECODED,
    ),
)

_CASES = (
    *_OBJECT_CASES,
    *_BIGINT_CASES,
    *_CLASS_STATIC_CASES,
    *_MEMBER_CAPTURE_CASES,
    *_OBJECT_PATTERN_CASES,
    *_OBJECT_INTRINSIC_CASES,
    *_CLASS_METHOD_CASES,
    *_CLASS_ACCESSOR_CASES,
    *_ARRAY_PROPERTY_CASES,
    *_OBJECT_COPY_CASES,
    *_FOR_IN_CASES,
    *_CLASS_INSTANCE_CASES,
)


def _snapshot(source: str) -> tuple[tuple[int, int], tuple[tuple[str, str], ...], list[Any]]:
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
    events = list(context.metadata.get("analysis_incomplete", []))
    return public_ownership, endpoints, events


@pytest.mark.parametrize("case", [pytest.param(case, id=case.case_id) for case in _CASES])
def test_literal_property_key_semantics(case: _Case) -> None:
    public_ownership, endpoints, events = _snapshot(case.source)

    assert public_ownership == (1, 1)
    assert endpoints == ((case.expected_endpoint, case.expected_confidence),)
    # A missed key reaches globalThis.safe. That host read is not proof of a
    # primitive URL, so its Web IDL conversion may execute user code. Key
    # spelling, decoded ownership and the exact/dynamic endpoint remain checked.
    assert events == ([{
        "component": "endpoint_detector",
        "rule_id": "endpoint-detector",
        "phase": "http_provenance",
        "reason": reason,
        "partial_results": True,
        "limit": 0,
        "coverage_preserved": True,
    } for reason in ("ambient_property_read_unresolved", "implicit_coercion_unresolved")]
        if case.expected_runtime == _SAFE else [])


def test_literal_property_keys_match_javascript_values() -> None:
    node = shutil.which("node")
    if node is None:
        pytest.skip("Node is required for authored property-key fixtures")
    script = r"""
const vm=require('node:vm'),fs=require('node:fs');
const result=JSON.parse(fs.readFileSync(0,'utf8')).map(source=>{
 const calls=[],context={atob,fetch:value=>calls.push(String(value)),safe:'/api/safe'};
 vm.runInNewContext(source,context,{timeout:1000});return calls;
});process.stdout.write(JSON.stringify(result));
"""
    result = subprocess.run([node, "-e", script], input=json.dumps([case.source for case in _CASES]),
                            text=True, capture_output=True, check=True, timeout=30)
    assert json.loads(result.stdout) == [[case.expected_runtime] for case in _CASES]


@pytest.mark.parametrize("source", [
    "const target={};Reflect.set(target,0x20000000000001n,'/api/exact');fetch(target['9007199254740993']);",
    "let target={};const original=target;Reflect.set(target,9007199254740993n,(target={},'/api/exact'));fetch(original['9007199254740993']);",
    "const target={},receiver={};Reflect.set(target,9007199254740993n,'/api/exact',receiver);fetch(receiver['9007199254740993']);",
    "const target={};const set=Reflect.set;set(target,9007199254740993n,'/api/exact');fetch(target['9007199254740993']);",
])
def test_reflect_set_literal_bigint_keeps_argument_and_receiver_identity(source: str) -> None:
    assert _snapshot(source) == ((0, 0), (("/api/exact", "high"),), [])


def test_literal_property_key_d3_identity_contract() -> None:
    assert len(_CASES) == 85
    assert Counter(case.family for case in _CASES) == {
        "object": 16,
        "bigint": 8,
        "class-static": 13,
        "member-capture": 8,
        "object-pattern": 4,
        "object-intrinsic": 8,
        "class-method": 6,
        "class-accessor": 6,
        "array-property": 4,
        "object-copy": 4,
        "for-in": 2,
        "class-instance": 6,
    }
    assert len({case.case_id for case in _CASES}) == len(_CASES)
    assert len({hashlib.sha256(case.source.encode()).hexdigest() for case in _CASES}) == len(_CASES)
    assert Counter(case.expected_runtime for case in _CASES) == {
        _DECODED: 49,
        _SAFE: 36,
    }
