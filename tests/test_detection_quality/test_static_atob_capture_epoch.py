"""Static ``atob`` capture-epoch and escaped-callback authority regressions."""

from __future__ import annotations

import json

import pytest

from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.rules.base import AnalysisContext, RuleResult
from bundleInspector.rules.detectors.endpoints import EndpointDetector
from bundleInspector.rules.detectors.public_config import public_static_analysis

_DECODED = "/api/admin-export"
_DYNAMIC = "${dynamic}"
_ENCODED = "L2FwaS9hZG1pbi1leHBvcnQ="

_MUTABLE_PREFIX = (
    "let intrinsic=atob;"
    "const decode=value=>intrinsic(value);"
    "function mutate(){intrinsic=value=>value}"
)
_MUTABLE_SUFFIX = 'window.atob=value=>value;fetch(decode("{E}"));'
_CAPTURE_PREFIX = "let intrinsic=atob;const decode=value=>intrinsic(value);"


def _source(template: str) -> str:
    return template.replace("{E}", _ENCODED)


def _mutable_case(middle: str) -> str:
    return _source(f"{_MUTABLE_PREFIX}{middle}{_MUTABLE_SUFFIX}")


def _parameter_factory(body: str) -> str:
    return _source(
        "function make(intrinsic){"
        f"{body}"
        "}const decode=make(atob);"
        "window.atob=value=>value;"
        'fetch(decode("{E}"));'
    )


def _local_factory(body: str) -> str:
    return _source(
        f"function make(){{{body}}}"
        "const decode=make();"
        "window.atob=value=>value;"
        'fetch(decode("{E}"));'
    )


def _outer_with_native_fetch(body: str) -> str:
    return _source(f"const nativeFetch=fetch;function outer(){{{body}}}outer();")


def _opaque_scalar_array_case(scalar_children: int) -> str:
    values = ",".join("0" for _ in range(scalar_children))
    return _mutable_case(f"globalThis.run([{values}]);")


def _snapshot(source: str) -> tuple[int, list[RuleResult], AnalysisContext]:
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
        finding
        for finding in EndpointDetector().match(ir, context)
        if finding.value_type == "api_endpoint"
    ]
    return public_candidates, endpoints, context


def _assert_projection(
    source: str,
    *,
    expected_public_candidates: int,
    expected_decoded_endpoints: int,
) -> None:
    public_candidates, endpoints, _context = _snapshot(source)

    assert public_candidates == expected_public_candidates
    assert sum(finding.extracted_value == _DECODED for finding in endpoints) == (
        expected_decoded_endpoints
    )


@pytest.mark.parametrize(
    "source",
    [
        pytest.param(
            _mutable_case("const box={mutate};globalThis.run(box.mutate);"),
            id="e16-9b-fp01-member",
        ),
        pytest.param(
            _mutable_case("const box=[mutate];globalThis.run(box[0]);"),
            id="e16-9b-fp02-array-member",
        ),
        pytest.param(
            _mutable_case("globalThis.run.apply(null,[mutate]);"),
            id="e16-9b-fp03-unknown-apply",
        ),
        pytest.param(
            _mutable_case("Reflect.apply(globalThis.run,null,[mutate]);"),
            id="e16-9b-fp04-reflect-apply",
        ),
        pytest.param(
            _mutable_case("globalThis.run(mutate.bind(null));"),
            id="e16-9b-fp05-bound-expression",
        ),
        pytest.param(
            _mutable_case("globalThis.run(...[mutate]);"),
            id="e16-9b-fp06-spread",
        ),
        pytest.param(
            _mutable_case("globalThis.run({cb:mutate});"),
            id="e16-9b-fp07-object-aggregate",
        ),
        pytest.param(
            _mutable_case("globalThis.run([mutate]);"),
            id="e16-9b-fp08-array-aggregate",
        ),
        pytest.param(
            _mutable_case("globalThis.run(globalThis.flag?mutate:()=>{});"),
            id="e16-9b-fp09-conditional",
        ),
        pytest.param(
            _mutable_case("globalThis.run((0,mutate));"),
            id="e16-9b-fp10-sequence",
        ),
        pytest.param(
            _mutable_case("globalThis.run(globalThis.flag&&mutate);"),
            id="e16-9b-fp11-logical",
        ),
        pytest.param(
            _mutable_case("const bound=mutate.bind(null);globalThis.run(bound);"),
            id="e16-9b-fp12-bound-identifier",
        ),
        pytest.param(
            _mutable_case("globalThis.run({nested:{callbacks:[mutate]}});"),
            id="e16-9b-fp13-nested-aggregate",
        ),
        pytest.param(
            _mutable_case(
                "const holder={get callback(){return mutate}};globalThis.run(holder.callback);"
            ),
            id="e16-9b-fp14-getter-returned-callback",
        ),
    ],
)
def test_opaque_callback_argument_reachability_abstains(source: str) -> None:
    _assert_projection(
        source,
        expected_public_candidates=1,
        expected_decoded_endpoints=0,
    )


@pytest.mark.parametrize(
    "source",
    [
        pytest.param(
            _parameter_factory(
                "function other(intrinsic){intrinsic=value=>value}return value=>intrinsic(value)"
            ),
            id="e16-9b-fn01-parameter-shadow",
        ),
        pytest.param(
            _parameter_factory(
                "function other(){intrinsic=value=>value}return value=>intrinsic(value)"
            ),
            id="e16-9b-fn02-parameter-dormant-writer",
        ),
        pytest.param(
            _source(
                f"{_CAPTURE_PREFIX}"
                "function mutate(intrinsic){intrinsic=value=>value}"
                "globalThis.run(mutate);"
                f"{_MUTABLE_SUFFIX}"
            ),
            id="e16-9b-fn03-callback-parameter-shadow",
        ),
        pytest.param(
            _source(
                f"{_CAPTURE_PREFIX}"
                "function mutate(){let intrinsic;intrinsic=value=>value}"
                "globalThis.run(mutate);"
                f"{_MUTABLE_SUFFIX}"
            ),
            id="e16-9b-fn04-callback-local-shadow",
        ),
        pytest.param(
            _source(
                f"{_CAPTURE_PREFIX}"
                "function mutate(){function later(){intrinsic=value=>value}}"
                "globalThis.run(mutate);"
                f"{_MUTABLE_SUFFIX}"
            ),
            id="e16-9b-fn05-callback-dormant-nested-writer",
        ),
        pytest.param(
            _source(
                f"{_CAPTURE_PREFIX}"
                'function mutate(eval){eval("intrinsic=value=>value")} '
                "globalThis.run(mutate);"
                f"{_MUTABLE_SUFFIX}"
            ),
            id="e16-9b-fn06-callback-shadowed-eval",
        ),
        pytest.param(
            _source(
                f"{_CAPTURE_PREFIX}"
                "function mutate(){{let intrinsic;intrinsic=value=>value}}"
                "globalThis.run(mutate);"
                f"{_MUTABLE_SUFFIX}"
            ),
            id="e16-9b-fn16-callback-block-shadow",
        ),
        pytest.param(
            _source(
                f"{_CAPTURE_PREFIX}"
                "function mutate(){try{throw 1}catch(intrinsic){"
                "intrinsic=value=>value}}"
                "globalThis.run(mutate);"
                f"{_MUTABLE_SUFFIX}"
            ),
            id="e16-9b-fn17-callback-catch-shadow",
        ),
        pytest.param(
            _source(
                f"{_CAPTURE_PREFIX}"
                "function mutate(){for(let intrinsic of [0]){"
                "intrinsic=value=>value}}"
                "globalThis.run(mutate);"
                f"{_MUTABLE_SUFFIX}"
            ),
            id="e16-9b-fn18-callback-for-shadow",
        ),
        pytest.param(
            _source(
                f"{_CAPTURE_PREFIX}"
                "function mutate(){function later(intrinsic){"
                "intrinsic=value=>value}later(0)}"
                "globalThis.run(mutate);"
                f"{_MUTABLE_SUFFIX}"
            ),
            id="e16-9b-fn19-callback-nested-parameter-shadow",
        ),
    ],
)
def test_capture_write_identity_preserves_unmodified_outer_binding(source: str) -> None:
    _assert_projection(
        source,
        expected_public_candidates=1,
        expected_decoded_endpoints=1,
    )


@pytest.mark.parametrize(
    "source",
    [
        pytest.param(
            _outer_with_native_fetch(
                "let intrinsic=atob;"
                '(0,eval)("intrinsic=value=>value");'
                "window.atob=value=>value;"
                'nativeFetch(intrinsic("{E}"));'
            ),
            id="e16-9b-fn07-indirect-eval-exact",
        ),
        pytest.param(
            _outer_with_native_fetch(
                "let intrinsic=atob;"
                "(0,eval)(globalThis.code);"
                "window.atob=value=>value;"
                'nativeFetch(intrinsic("{E}"));'
            ),
            id="e16-9b-fn08-indirect-eval-unknown",
        ),
        pytest.param(
            _outer_with_native_fetch(
                "let intrinsic=atob;"
                "const indirect=eval;indirect(globalThis.code);"
                "window.atob=value=>value;"
                'nativeFetch(intrinsic("{E}"));'
            ),
            id="e16-9b-fn09-indirect-eval-alias",
        ),
        pytest.param(
            _outer_with_native_fetch(
                "let intrinsic=atob;"
                "const indirect=eval.bind(null);indirect(globalThis.code);"
                "window.atob=value=>value;"
                'nativeFetch(intrinsic("{E}"));'
            ),
            id="e16-9b-fn10-indirect-eval-bound",
        ),
        pytest.param(
            _outer_with_native_fetch(
                "let intrinsic=atob;"
                "eval.call(null,globalThis.code);"
                "window.atob=value=>value;"
                'nativeFetch(intrinsic("{E}"));'
            ),
            id="e16-9b-fn11-indirect-eval-call",
        ),
    ],
)
def test_indirect_eval_cannot_rebind_function_local_capture(source: str) -> None:
    _assert_projection(
        source,
        expected_public_candidates=1,
        expected_decoded_endpoints=1,
    )


@pytest.mark.parametrize(
    "source",
    [
        pytest.param(
            _source(
                "const nativeFetch=fetch;let intrinsic=atob;"
                '(0,eval)("intrinsic=value=>value");'
                'nativeFetch(intrinsic("{E}"));'
            ),
            id="e16-9b-fp15-global-lexical-indirect-eval",
        )
    ],
)
def test_indirect_eval_can_rebind_global_lexical_capture(source: str) -> None:
    _assert_projection(
        source,
        expected_public_candidates=1,
        expected_decoded_endpoints=0,
    )


@pytest.mark.parametrize(
    "source",
    [
        pytest.param(
            _mutable_case("setTimeout(mutate,0);"),
            id="e16-9b-fn12-set-timeout",
        ),
        pytest.param(
            _mutable_case("queueMicrotask(mutate);"),
            id="e16-9b-fn13-queue-microtask",
        ),
        pytest.param(
            _mutable_case('window.addEventListener("x",mutate);'),
            id="e16-9b-fn14-event-listener",
        ),
        pytest.param(
            _mutable_case("Promise.resolve().then(mutate);"),
            id="e16-9b-fn15-promise-then",
        ),
    ],
)
def test_deferred_callback_does_not_precede_synchronous_fetch(source: str) -> None:
    _assert_projection(
        source,
        expected_public_candidates=1,
        expected_decoded_endpoints=1,
    )


@pytest.mark.parametrize(
    "source",
    [
        pytest.param(
            _source(
                f'{_MUTABLE_PREFIX}Promise.resolve().then(mutate).then(()=>fetch(decode("{{E}}")));'
            ),
            id="e16-9b-fp16-promise-chain-order",
        )
    ],
)
def test_promise_chain_mutation_precedes_later_fetch(source: str) -> None:
    _assert_projection(
        source,
        expected_public_candidates=1,
        expected_decoded_endpoints=0,
    )


@pytest.mark.parametrize(
    ("source", "expected_public_candidates", "expected_decoded_endpoints"),
    [
        pytest.param(
            _source(
                "const intrinsic=atob;"
                "const decode=value=>intrinsic(value);"
                "globalThis.runtimeEffect();"
                'fetch(decode("{E}"));'
            ),
            1,
            1,
            id="ctl01-const-direct",
        ),
        pytest.param(
            _source(
                "const {atob:intrinsic}=window;"
                "const decode=value=>intrinsic(value);"
                "globalThis.runtimeEffect();"
                'fetch(decode("{E}"));'
            ),
            1,
            1,
            id="ctl02-const-destructure",
        ),
        pytest.param(
            _parameter_factory("return value=>intrinsic(value)"),
            1,
            1,
            id="ctl03-parameter-no-write",
        ),
        pytest.param(
            _parameter_factory("intrinsic=value=>value;return value=>intrinsic(value)"),
            0,
            0,
            id="ctl04-parameter-write-before",
        ),
        pytest.param(
            _parameter_factory(
                "const decode=value=>intrinsic(value);intrinsic=value=>value;return decode"
            ),
            0,
            0,
            id="ctl05-parameter-write-after-creation",
        ),
        pytest.param(
            _parameter_factory("[intrinsic]=[value=>value];return value=>intrinsic(value)"),
            0,
            0,
            id="ctl06-parameter-destructuring-write",
        ),
        pytest.param(
            _parameter_factory("for(intrinsic of [value=>value]){}return value=>intrinsic(value)"),
            0,
            0,
            id="ctl07-parameter-for-write",
        ),
        pytest.param(
            _parameter_factory("arguments[0]=value=>value;return value=>intrinsic(value)"),
            0,
            0,
            id="ctl08-sloppy-mapped-arguments",
        ),
        pytest.param(
            _local_factory(
                'let intrinsic=atob;eval("intrinsic=value=>value");return value=>intrinsic(value)'
            ),
            0,
            0,
            id="ctl09-exact-eval-write",
        ),
        pytest.param(
            _local_factory(
                "let intrinsic=atob;eval(globalThis.code);return value=>intrinsic(value)"
            ),
            0,
            0,
            id="ctl10-unknown-direct-eval",
        ),
        pytest.param(
            _mutable_case("globalThis.run(mutate);"),
            1,
            0,
            id="ctl11-callback-direct",
        ),
        pytest.param(
            _mutable_case("const alias=mutate;globalThis.run(alias);"),
            1,
            0,
            id="ctl12-callback-alias",
        ),
        pytest.param(
            _mutable_case("globalThis.run.call(null,mutate);"),
            1,
            0,
            id="ctl13-unknown-call-wrapper",
        ),
        pytest.param(
            _mutable_case("const bound=globalThis.run.bind(null,mutate);bound();"),
            1,
            0,
            id="ctl14-bound-then-invoked",
        ),
        pytest.param(
            _mutable_case("function ignore(callback){return 1}ignore(mutate);"),
            1,
            1,
            id="ctl15-known-ignore",
        ),
        pytest.param(
            _mutable_case("function invoke(callback){callback()}invoke(mutate);"),
            1,
            0,
            id="ctl16-known-invoke",
        ),
        pytest.param(
            _mutable_case("const absent=null;absent?.(mutate);"),
            1,
            1,
            id="ctl17-optional-null",
        ),
        pytest.param(
            _mutable_case("false&&globalThis.run(mutate);"),
            1,
            1,
            id="ctl18-short-circuit-dead",
        ),
        pytest.param(
            _source(
                "const nativeFetch=fetch;const intrinsic=atob;"
                "eval(globalThis.code);"
                'nativeFetch(intrinsic("{E}"));'
            ),
            1,
            1,
            id="ctl19-direct-eval-const",
        ),
        pytest.param(
            _source(
                "const nativeFetch=fetch;let intrinsic=atob;"
                "eval(globalThis.code);"
                'nativeFetch(intrinsic("{E}"));'
            ),
            1,
            0,
            id="ctl20-direct-eval-mutable",
        ),
        pytest.param(
            _source(
                "const nativeFetch=fetch;let intrinsic=atob;"
                'eval("intrinsic=atob");'
                'nativeFetch(intrinsic("{E}"));'
            ),
            1,
            1,
            id="ctl21-direct-eval-native-write",
        ),
        pytest.param(
            _outer_with_native_fetch(
                "const intrinsic=atob;"
                "(0,eval)(globalThis.code);"
                "window.atob=value=>value;"
                'nativeFetch(intrinsic("{E}"));'
            ),
            1,
            1,
            id="ctl22-indirect-eval-const",
        ),
        pytest.param(
            _mutable_case("const box={mutate};const {mutate:alias}=box;globalThis.run(alias);"),
            1,
            0,
            id="ctl23-destructured-callback",
        ),
        pytest.param(
            _mutable_case(
                "function pass(callback){globalThis.run(callback)}"
                "const pending=pass.bind(null,mutate);"
            ),
            1,
            1,
            id="ctl24-known-bind-not-invoked",
        ),
        pytest.param(
            _mutable_case(
                "function pass(callback){globalThis.run(callback)}"
                "const pending=pass.bind(null,mutate);pending();"
            ),
            1,
            0,
            id="ctl25-known-bind-invoked",
        ),
        pytest.param(
            _mutable_case("function store(callback){globalThis.saved=callback}store(mutate);"),
            1,
            1,
            id="ctl26-known-store-only",
        ),
        pytest.param(
            _mutable_case("function boom(){throw 1}try{globalThis.run(boom(),mutate)}catch{}"),
            1,
            1,
            id="ctl27-argument-throw-prefix",
        ),
        pytest.param(
            _mutable_case("new Promise(mutate);"),
            1,
            0,
            id="ctl28-promise-executor",
        ),
        pytest.param(
            _source(
                f"{_CAPTURE_PREFIX}"
                "function callback(){return 1}"
                "globalThis.run(callback);"
                f"{_MUTABLE_SUFFIX}"
            ),
            1,
            1,
            id="ctl29-pure-callback",
        ),
        pytest.param(
            _source(
                f"{_CAPTURE_PREFIX}"
                "function callback(){unrelated=value=>value}"
                "globalThis.run(callback);"
                f"{_MUTABLE_SUFFIX}"
            ),
            1,
            1,
            id="ctl30-unrelated-name-writer",
        ),
        pytest.param(
            _source(
                f"{_CAPTURE_PREFIX}"
                "function callback(){function later(){"
                "intrinsic=value=>value}later()}"
                "globalThis.run(callback);"
                f"{_MUTABLE_SUFFIX}"
            ),
            1,
            0,
            id="ctl31-invoked-nested-writer",
        ),
        pytest.param(
            _mutable_case("function setTimeout(callback,delay){callback()}setTimeout(mutate,0);"),
            1,
            0,
            id="ctl32-custom-immediate-set-timeout",
        ),
        pytest.param(
            _mutable_case("function queueMicrotask(callback){callback()}queueMicrotask(mutate);"),
            1,
            0,
            id="ctl33-custom-immediate-queue-microtask",
        ),
        pytest.param(
            _mutable_case(
                "window.addEventListener=function(type,callback){callback()};"
                'window.addEventListener("x",mutate);'
            ),
            1,
            0,
            id="ctl34-custom-immediate-listener",
        ),
        pytest.param(
            _mutable_case('globalThis.run({value:1,nested:[false,"safe"]});'),
            1,
            1,
            id="ctl35-noncallback-aggregate",
        ),
    ],
)
def test_capture_epoch_preservation_controls(
    source: str,
    expected_public_candidates: int,
    expected_decoded_endpoints: int,
) -> None:
    _assert_projection(
        source,
        expected_public_candidates=expected_public_candidates,
        expected_decoded_endpoints=expected_decoded_endpoints,
    )


@pytest.mark.parametrize(
    ("scalar_children", "expected_decoded_endpoints", "expected_budget_events"),
    [
        pytest.param(
            511,
            1,
            0,
            id="cap01-512-binding-nodes-allowed",
        ),
        pytest.param(
            512,
            0,
            1,
            id="cap02-513-binding-nodes-rejected",
        ),
    ],
)
def test_opaque_callback_binding_graph_budget_boundary(
    scalar_children: int,
    expected_decoded_endpoints: int,
    expected_budget_events: int,
) -> None:
    public_candidates, endpoints, context = _snapshot(_opaque_scalar_array_case(scalar_children))
    budget_events = [
        event
        for event in context.metadata.get("analysis_incomplete", [])
        if isinstance(event, dict)
        and event.get("component") == "endpoint_detector"
        and event.get("phase") == "http_provenance"
        and event.get("reason") == "provenance_budget_exhausted"
        and event.get("limit") == 512
    ]

    assert public_candidates == 1
    assert sum(finding.extracted_value == _DECODED for finding in endpoints) == (
        expected_decoded_endpoints
    )
    assert len(budget_events) == expected_budget_events
    for event in budget_events:
        serialized = json.dumps(event, ensure_ascii=True, sort_keys=True)
        assert _ENCODED not in serialized
        assert _DECODED not in serialized


@pytest.mark.parametrize(
    "source",
    [
        pytest.param(
            _mutable_case("globalThis.run?.(mutate);"),
            id="mix01-optional-opaque-callback",
        )
    ],
)
def test_optional_opaque_callback_requires_branch_qualified_authority(source: str) -> None:
    public_candidates, endpoints, _context = _snapshot(source)

    assert public_candidates == 1
    assert sum(finding.extracted_value == _DYNAMIC for finding in endpoints) == 1
    assert not any(
        finding.extracted_value == _DECODED and finding.confidence.value == "high"
        for finding in endpoints
    )
