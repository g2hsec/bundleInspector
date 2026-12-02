"""Returned and bound callable projections for static browser ``atob`` authority."""

from __future__ import annotations

import pytest

from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.rules.base import AnalysisContext
from bundleInspector.rules.detectors.endpoints import EndpointDetector
from bundleInspector.rules.detectors.public_config import public_static_analysis
from tests.fixtures.wpa_lane_support import authenticated

_DECODED = "/api/admin-export"
_ENCODED = "L2FwaS9hZG1pbi1leHBvcnQ="
_OTHER_DECODED = "/api/secondary"
_OTHER_ENCODED = "L2FwaS9zZWNvbmRhcnk="


def _snapshot(source: str) -> tuple[list[str], list[str], list[str]]:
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
    decoded = [
        candidate.decoded_value for candidate in public_static_analysis(ir, context).atob_candidates
    ]
    endpoints = [
        finding.extracted_value
        for finding in authenticated(EndpointDetector().match(ir, context), context.source_content)
        if finding.value_type == "api_endpoint"
    ]
    reasons = [
        str(event.get("reason"))
        for event in context.metadata.get("analysis_incomplete", [])
        if isinstance(event, dict)
    ]
    return decoded, endpoints, reasons


@pytest.mark.parametrize(
    "source",
    [
        (
            "function make(value){return ()=>atob(value)}"
            f'const decode=make("{_ENCODED}");fetch(decode());'
        ),
        (
            "function make(value){return function(){return atob(value)}}"
            f'const decode=make("{_ENCODED}");fetch(decode());'
        ),
        (
            "function make(value){function decode(){return atob(value)}return decode}"
            f'const decode=make("{_ENCODED}");fetch(decode());'
        ),
        (
            "function decode(value){return atob(value)}"
            f'const bound=decode.bind(null,"{_ENCODED}");fetch(bound());'
        ),
        f'function decode(value){{return atob(value)}}fetch(decode.call(null,"{_ENCODED}"));',
        f'function decode(value){{return atob(value)}}fetch(decode.apply(null,["{_ENCODED}"]));',
        (
            "function decode(value){return atob(value)}"
            f'fetch(Reflect.apply(decode,null,["{_ENCODED}"]));'
        ),
    ],
    ids=[
        "returned-arrow",
        "returned-function",
        "returned-declaration",
        "helper-bind",
        "helper-call",
        "helper-apply",
        "helper-reflect-apply",
    ],
)
def test_exact_returned_and_bound_callables_preserve_creation_context(
    source: str,
) -> None:
    decoded, endpoints, reasons = _snapshot(source)

    assert decoded == [_DECODED]
    assert endpoints.count(_DECODED) == 1
    assert reasons == []


@pytest.mark.parametrize(
    "source",
    [
        (
            "function make(value){return ()=>atob(value)}"
            f'const decode=make("{_ENCODED}");window.atob=value=>value;fetch(decode());'
        ),
        (
            "function decode(value){return atob(value)}"
            f'let bound=decode.bind(null,"{_ENCODED}");bound=value=>value;fetch(bound());'
        ),
        (
            "function decode(value){return atob(value)}"
            "const args=globalThis.runtimeArgs;"
            "fetch(decode.apply(null,args));"
        ),
        (
            "function decode(value){return atob(value)}"
            "Function.prototype.bind=function(){return ()=>'/safe'};"
            f'const bound=decode.bind(null,"{_ENCODED}");fetch(bound());'
        ),
        (
            "function decode(value){return atob(value)}"
            "Function.prototype.apply=function(){return '/safe'};"
            f'fetch(decode.apply(null,["{_ENCODED}"]));'
        ),
    ],
    ids=[
        "intrinsic-mutation-after-capture",
        "bound-reassignment",
        "dynamic-apply-array",
        "bind-prototype-replacement",
        "apply-prototype-replacement",
    ],
)
def test_ambiguous_or_mutated_callable_projections_abstain(source: str) -> None:
    decoded, endpoints, _reasons = _snapshot(source)

    assert decoded == []
    assert _DECODED not in endpoints


@pytest.mark.parametrize(
    "source",
    [
        (
            "let make=function(value){return ()=>atob(value)};"
            f'const decode=make("{_ENCODED}");make=()=>()=>"/safe";fetch(decode());'
        ),
        (
            "let decode=function(value){return atob(value)};"
            f'const bound=decode.bind(null,"{_ENCODED}");'
            'decode=()=>"/safe";fetch(bound());'
        ),
        (
            "function decode(value){return atob(value)}"
            f'const bound=decode.bind(null,"{_ENCODED}");'
            'Function.prototype.bind=()=>()=>"/safe";fetch(bound());'
        ),
        f'const intrinsic=atob;window.atob=value=>value;fetch(intrinsic("{_ENCODED}"));',
        (
            "function make(intrinsic){return value=>intrinsic(value)}"
            f'const decode=make(atob);window.atob=value=>value;fetch(decode("{_ENCODED}"));'
        ),
        (
            "function make(){const intrinsic=atob;return value=>intrinsic(value)}"
            f'const decode=make();window.atob=value=>value;fetch(decode("{_ENCODED}"));'
        ),
        (
            "let decode=value=>atob(value);"
            "function capture(fn){return value=>fn(value)}"
            f'const bound=capture(decode);decode=()=>"/safe";fetch(bound("{_ENCODED}"));'
        ),
        (
            "function make(value){return ()=>atob(value)}"
            f'const decode=make?.("{_ENCODED}");fetch(decode());'
        ),
        (
            "function make(value){return ()=>atob(value)}"
            f'const decode=make("{_ENCODED}");fetch(decode?.());'
        ),
        (
            "function decode(value){return atob(value)}"
            f'const bound=decode.bind(null,"{_ENCODED}");fetch(bound?.());'
        ),
        (
            "function Maker(value){return ()=>atob(value)}"
            f'const decode=new Maker("{_ENCODED}");fetch(decode());'
        ),
        (
            "class Maker{constructor(value){return ()=>atob(value)}}"
            f'const decode=new Maker("{_ENCODED}");fetch(decode());'
        ),
        (
            "function Maker(value){return atob.bind(null,value)}"
            f'const decode=new Maker("{_ENCODED}");fetch(decode());'
        ),
        (
            "class Maker{constructor(value){return atob.bind(null,value)}}"
            f'const decode=new Maker("{_ENCODED}");fetch(decode());'
        ),
        (
            "function Maker(value){return atob.bind(null,value)}"
            f'const decode=new Maker("{_ENCODED}");'
            'atob.bind=()=>()=>"/safe";fetch(decode());'
        ),
        (
            "class Maker{constructor(value){return atob.bind(null,value)}}"
            f'const decode=new Maker("{_ENCODED}");'
            'Function.prototype.bind=()=>()=>"/safe";fetch(decode());'
        ),
        (
            "const original=atob.bind;atob.bind=()=>()=>'/safe';"
            "atob.bind=original;function Maker(value){return atob.bind(null,value)}"
            f'const decode=new Maker("{_ENCODED}");fetch(decode());'
        ),
        (
            "const original=Function.prototype.bind;"
            "Function.prototype.bind=()=>()=>'/safe';Function.prototype.bind=original;"
            "class Maker{constructor(value){return atob.bind(null,value)}}"
            f'const decode=new Maker("{_ENCODED}");fetch(decode());'
        ),
        (f'function decode(value){{return atob(value)}}fetch(decode(...["{_ENCODED}"]));'),
        (
            "function decode(value){return atob(value)}"
            f'fetch(decode.call(null,...["{_ENCODED}"]));'
        ),
        (
            "function decode(value){return atob(value)}"
            f'const args=["{_ENCODED}"];fetch(decode.apply(null,args));'
        ),
        (
            "function decode(value){return atob(value)}"
            f'const args=["{_ENCODED}"];fetch(Reflect.apply(decode,null,args));'
        ),
    ],
    ids=[
        "factory-reassigned-after-closure-capture",
        "helper-reassigned-after-bind-capture",
        "bound-helper-survives-later-bind-mutation",
        "intrinsic-alias-captured-before-global-mutation",
        "intrinsic-parameter-captured-before-global-mutation",
        "factory-local-intrinsic-captured-before-global-mutation",
        "helper-parameter-captured-before-reassignment",
        "optional-factory-creation",
        "optional-returned-closure-invocation",
        "optional-bound-helper-invocation",
        "legacy-constructor-returns-arrow",
        "class-constructor-returns-arrow",
        "legacy-constructor-returns-bound-intrinsic",
        "class-constructor-returns-bound-intrinsic",
        "legacy-bound-intrinsic-survives-later-own-bind-mutation",
        "class-bound-intrinsic-survives-later-prototype-bind-mutation",
        "legacy-bound-intrinsic-after-own-bind-restore",
        "class-bound-intrinsic-after-prototype-bind-restore",
        "helper-direct-static-spread",
        "helper-call-static-spread",
        "helper-apply-static-array-alias",
        "helper-reflect-apply-static-array-alias",
    ],
)
def test_callable_creation_snapshots_and_static_argument_forms(
    source: str,
) -> None:
    decoded, endpoints, reasons = _snapshot(source)

    assert decoded == [_DECODED]
    assert endpoints.count(_DECODED) == 1
    # Modeled own/prototype method writes preserve the previously bound target.
    assert reasons == []


def test_two_factory_instances_preserve_distinct_capture_frames() -> None:
    source = (
        "function make(value){return ()=>atob(value)}"
        f'const first=make("{_ENCODED}");'
        f'const second=make("{_OTHER_ENCODED}");'
        "fetch(first());fetch(second());"
    )
    decoded, endpoints, reasons = _snapshot(source)

    assert decoded == [_DECODED, _OTHER_DECODED]
    assert endpoints.count(_DECODED) == 1
    assert endpoints.count(_OTHER_DECODED) == 1
    assert reasons == []


def test_returned_closure_over_mutable_binding_observes_later_reassignment() -> None:
    source = (
        "let intrinsic=atob;"
        "function make(){return value=>intrinsic(value)}"
        "const decode=make();intrinsic=value=>value;"
        f'fetch(decode("{_ENCODED}"));'
    )
    decoded, endpoints, reasons = _snapshot(source)

    assert decoded == []
    assert _DECODED not in endpoints
    assert reasons == ["implicit_coercion_unresolved"]


@pytest.mark.parametrize(
    "source",
    [
        (
            "var intrinsic=atob;const decode=value=>intrinsic(value);"
            'eval("intrinsic=value=>value");window.atob=value=>value;'
            f'fetch(decode("{_ENCODED}"));'
        ),
        (
            "let intrinsic=atob;const decode=value=>intrinsic(value);"
            "globalThis.run(()=>{intrinsic=value=>value});"
            f'window.atob=value=>value;fetch(decode("{_ENCODED}"));'
        ),
        (
            "let intrinsic=atob;const decode=value=>intrinsic(value);"
            "function mutate(){intrinsic=value=>value}globalThis.run(mutate);"
            f'window.atob=value=>value;fetch(decode("{_ENCODED}"));'
        ),
    ],
    ids=[
        "exact-eval-mutates-live-capture",
        "escaped-arrow-may-mutate-live-capture",
        "escaped-function-may-mutate-live-capture",
    ],
)
def test_callable_capture_authority_requires_a_stable_live_binding(
    source: str, request: pytest.FixtureRequest,
) -> None:
    _decoded, endpoints, reasons = _snapshot(source)

    assert _DECODED not in endpoints
    assert reasons == ["static_atob_effect_authority_unresolved", *(
        ["implicit_coercion_unresolved"] if request.node.callspec.id == "exact-eval-mutates-live-capture"
        else ["ambient_property_read_unresolved", "escaped_callback_graph_unresolved"]
    )]


@pytest.mark.parametrize(
    "source",
    [
        (
            "atob.bind=()=>()=>'/safe';"
            "function Maker(value){return atob.bind(null,value)}"
            f'const decode=new Maker("{_ENCODED}");fetch(decode());'
        ),
        (
            "Function.prototype.bind=()=>()=>'/safe';"
            "class Maker{constructor(value){return atob.bind(null,value)}}"
            f'const decode=new Maker("{_ENCODED}");fetch(decode());'
        ),
        (
            "let helper=value=>atob(value);"
            "function make(){return value=>helper(value)}"
            "const decode=make();helper=value=>value;"
            f'fetch(decode("{_ENCODED}"));'
        ),
    ],
    ids=[
        "legacy-constructor-own-bind-mutated-before-creation",
        "class-constructor-prototype-bind-mutated-before-creation",
        "returned-closure-observes-live-helper-reassignment",
    ],
)
def test_constructor_bind_authority_and_free_helper_are_live_at_use(
    source: str, request: pytest.FixtureRequest,
) -> None:
    decoded, endpoints, reasons = _snapshot(source)

    assert decoded == []
    assert _DECODED not in endpoints
    live_helper = request.node.callspec.id == "returned-closure-observes-live-helper-reassignment"
    assert endpoints == (["${dynamic}"] if live_helper else ["/safe"])
    assert reasons == (["implicit_coercion_unresolved"] if live_helper else [])


@pytest.mark.parametrize(
    ("source", "expect_endpoint", "expected_reasons"),
    [
        (
            "const nativeAtob=window.atob;window.atob=value=>value;"
            f'window.atob=nativeAtob;fetch(atob("{_ENCODED}"));',
            True,
            [],
        ),
        (
            "const nativeAtob=self.atob;globalThis.atob=value=>value;"
            f'window.atob=nativeAtob;fetch(atob("{_ENCODED}"));',
            True,
            [],
        ),
        (
            "const nativeAtob=window.atob;function decode(value){return atob(value)}"
            "window.atob=value=>value;window.atob=nativeAtob;"
            f'fetch(decode("{_ENCODED}"));',
            True,
            [],
        ),
        (
            "const nativeAtob=window.atob;function restore(){window.atob=nativeAtob}"
            "window.atob=value=>value;restore();"
            f'fetch(atob("{_ENCODED}"));',
            True,
            [],
        ),
        (
            "const nativeAtob=window.atob;window.atob=value=>value;"
            'Object.defineProperty(window,"atob",{value:nativeAtob});'
            f'fetch(atob("{_ENCODED}"));',
            True,
            [],
        ),
        (
            "const nativeAtob=window.atob;window.atob=value=>value;"
            "Object.defineProperties(window,{atob:{value:nativeAtob}});"
            f'fetch(atob("{_ENCODED}"));',
            True,
            [],
        ),
        (
            "const nativeAtob=window.atob;window.atob=value=>value;"
            'Reflect.set(window,"atob",nativeAtob);'
            f'fetch(atob("{_ENCODED}"));',
            True,
            [],
        ),
        (
            "const nativeAtob=window.atob;window.atob=value=>value;"
            "Object.assign(window,{atob:nativeAtob});"
            f'fetch(atob("{_ENCODED}"));',
            True,
            [],
        ),
        (
            "const nativeAtob=window.atob;delete window.atob;window.atob=nativeAtob;"
            f'fetch(atob("{_ENCODED}"));',
            True,
            [],
        ),
        (
            'Object.defineProperty(window,"atob",{writable:false});'
            f'window.atob=value=>value;fetch(atob("{_ENCODED}"));',
            True,
            [],
        ),
        (
            'Object.defineProperty(window,"atob",{writable:false});'
            f'Reflect.set(window,"atob",value=>value);fetch(atob("{_ENCODED}"));',
            True,
            [],
        ),
        (
            'Object.defineProperty(window,"atob",{configurable:false});'
            f'delete window.atob;fetch(atob("{_ENCODED}"));',
            True,
            [],
        ),
        (
            "const nativeAtob=window.atob;"
            'Object.defineProperty(window,"atob",{value:value=>value,writable:false});'
            f'window.atob=nativeAtob;fetch(atob("{_ENCODED}"));',
            False,
            [],
        ),
        (
            "const nativeAtob=window.atob;window.atob=value=>value;"
            f'fetch(atob("{_ENCODED}"));window.atob=nativeAtob;',
            False,
            [],
        ),
        (
            "const nativeAtob=window.atob;window.atob=value=>value;"
            "const customAtob=window.atob;window.atob=nativeAtob;"
            f'window.atob=customAtob;fetch(atob("{_ENCODED}"));',
            False,
            [],
        ),
        (
            "const nativeAtob=window.atob;window.atob=value=>value;"
            "if(globalThis.flag){window.atob=nativeAtob}"
            f'fetch(atob("{_ENCODED}"));',
            False,
            ["static_atob_origin_ambiguous", "ambient_property_read_unresolved"],
        ),
    ],
    ids=[
        "assignment-direct-restore",
        "cross-host-global-slot-restore",
        "assignment-helper-restore",
        "invoked-helper-restore",
        "define-property-restore",
        "define-properties-restore",
        "reflect-set-restore",
        "object-assign-restore",
        "delete-then-restore",
        "nonwritable-assignment-is-ignored",
        "nonwritable-reflect-set-is-ignored",
        "nonconfigurable-delete-is-ignored",
        "nonwritable-custom-value-rejects-restore",
        "restore-after-use",
        "capture-after-mutation-remains-custom",
        "conditional-restore-is-ambiguous",
    ],
)
def test_global_atob_value_state_is_source_ordered(
    source: str,
    expect_endpoint: bool,
    expected_reasons: list[str],
) -> None:
    decoded, endpoints, reasons = _snapshot(source)

    assert (decoded == [_DECODED]) is expect_endpoint
    assert (endpoints.count(_DECODED) == 1) is expect_endpoint
    # An exact identity function returns the original encoded string. A global
    # condition can instead run a getter that revokes the later fetch lookup.
    assert endpoints == ([_DECODED] if expect_endpoint else [] if expected_reasons else [_ENCODED])
    assert reasons == expected_reasons


@pytest.mark.parametrize(
    "source",
    [
        f'function Maker(value){{return atob(value)}}new Maker("{_ENCODED}");',
        f'class Maker{{constructor(value){{return atob(value)}}}}new Maker("{_ENCODED}");',
    ],
    ids=["legacy-primitive-return", "class-primitive-return"],
)
def test_constructor_primitive_return_does_not_publish_outer_endpoint(source: str) -> None:
    decoded, endpoints, reasons = _snapshot(source)

    assert decoded == [_DECODED]
    assert _DECODED not in endpoints
    assert reasons == []


@pytest.mark.parametrize(
    "source",
    [
        (
            "function Maker(value){fetch(atob(value));return {kind:'result'}}"
            f'new Maker("{_ENCODED}");'
        ),
        (
            "class Maker{constructor(value){fetch(atob(value));return {kind:'result'}}}"
            f'new Maker("{_ENCODED}");'
        ),
    ],
    ids=["legacy-object-return-inner-effect", "class-object-return-inner-effect"],
)
def test_constructor_object_return_preserves_inner_typed_effect(source: str) -> None:
    decoded, endpoints, reasons = _snapshot(source)

    assert decoded == [_DECODED]
    assert endpoints.count(_DECODED) == 1
    assert reasons == []
