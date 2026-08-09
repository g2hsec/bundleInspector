"""Adversarial generalization checks for static-atob callable write summaries."""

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


def _snapshot(source: str) -> tuple[tuple[int, int], list[tuple[str, str]]]:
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
    atob_candidates = public_static_analysis(ir, context).atob_candidates
    public_ownership = (
        len(atob_candidates),
        sum(candidate.decoded_value == _DECODED for candidate in atob_candidates),
    )
    endpoints = [
        (finding.extracted_value, finding.confidence.value)
        for finding in EndpointDetector().match(ir, context)
        if finding.value_type == "api_endpoint"
    ]
    return public_ownership, endpoints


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
                "function writer(){intrinsic=value=>value}let alias=writer;alias=()=>{};alias()"
            ),
            id="adv-p01-overwritten-writer-alias",
        ),
        pytest.param(
            _opaque_callback(
                "function invoke(callback){callback()}"
                "function local(intrinsic){intrinsic=value=>value}"
                "invoke(()=>local(0))"
            ),
            id="adv-p02-hof-parameter-shadow",
        ),
        pytest.param(
            _opaque_callback("outer:{inner:{break outer}intrinsic=value=>value}"),
            id="adv-p03-targeted-outer-break",
        ),
        pytest.param(
            _opaque_callback("try{}finally{return}intrinsic=value=>value"),
            id="adv-p04-finally-return-kills-suffix",
        ),
        pytest.param(
            _opaque_callback("switch(1){default:intrinsic=value=>value;case 1:break}"),
            id="adv-p05-default-before-later-match",
        ),
        pytest.param(
            _opaque_callback("function later(value=(intrinsic=x=>x)){}later(0)"),
            id="adv-p06-default-parameter-supplied",
        ),
        pytest.param(
            _opaque_callback("class Holder{method(){intrinsic=value=>value}}void Holder"),
            id="adv-p07-class-method-dormant",
        ),
        pytest.param(
            _opaque_callback("alias();let alias=()=>{intrinsic=x=>x}"),
            id="adv-p08-tdz-call-before-arrow-initializer",
        ),
        pytest.param(
            _opaque_callback(
                "function writer(){intrinsic=x=>x}"
                "function invoke(callback){callback()}"
                "const Reflect={apply(){}};Reflect.apply(invoke,null,[writer])"
            ),
            id="adv-p09-shadowed-reflect-apply",
        ),
        pytest.param(
            _opaque_callback("for(;true;intrinsic=x=>x){break}"),
            id="adv-p10-for-update-skipped-by-break",
        ),
        pytest.param(
            _opaque_callback("for(;true;intrinsic=x=>x){return}"),
            id="adv-p11-for-update-skipped-by-return",
        ),
        pytest.param(
            _opaque_callback("do{break}while(intrinsic=x=>x)"),
            id="adv-p12-do-test-skipped-by-break",
        ),
        pytest.param(
            _opaque_callback("do{return}while(intrinsic=x=>x)"),
            id="adv-p13-do-test-skipped-by-return",
        ),
        pytest.param(
            _opaque_callback("do{return}while(false);intrinsic=x=>x"),
            id="adv-p14-do-return-kills-suffix",
        ),
        pytest.param(
            _opaque_callback("for(let intrinsic of (intrinsic=x=>x,[])){}"),
            id="adv-p15-for-of-lexical-head-tdz",
        ),
        pytest.param(
            _opaque_callback("for(let intrinsic in (intrinsic=x=>x,{})){}"),
            id="adv-p16-for-in-lexical-head-tdz",
        ),
        pytest.param(
            _opaque_callback("function boom(){throw 1}try{false&&boom()}catch{intrinsic=x=>x}"),
            id="adv-p17-dead-logical-call-no-catch",
        ),
        pytest.param(
            _opaque_callback("function boom(){throw 1}try{return;boom()}catch{intrinsic=x=>x}"),
            id="adv-p18-dead-suffix-call-no-catch",
        ),
        pytest.param(
            _opaque_callback("0??(intrinsic=x=>x)"),
            id="adv-p19-nonnullish-zero-skips-rhs",
        ),
        pytest.param(
            _opaque_callback("function boom(){throw 1}try{boom(),(intrinsic=x=>x)}catch{}"),
            id="adv-p20-sequence-throw-skips-write",
        ),
        pytest.param(
            _opaque_callback(
                "function boom(){throw 1}function use(a,b){}try{use(boom(),intrinsic=x=>x)}catch{}"
            ),
            id="adv-p21-earlier-call-argument-throw-skips-write",
        ),
        pytest.param(
            _opaque_callback("function boom(){throw 1}try{boom()+(intrinsic=x=>x)}catch{}"),
            id="adv-p22-binary-left-throw-skips-right-write",
        ),
        pytest.param(
            _opaque_callback("function boom(){throw 1}try{for(boom();;intrinsic=x=>x){}}catch{}"),
            id="adv-p23-for-init-throw-skips-update-write",
        ),
        pytest.param(
            _opaque_callback("function boom(){throw 1}try{for(;boom();intrinsic=x=>x){}}catch{}"),
            id="adv-p24-for-test-throw-skips-update-write",
        ),
        pytest.param(
            _opaque_callback(
                "function boom(){throw 1}"
                "try{switch(globalThis.flag){case boom():break;"
                "case (intrinsic=x=>x,1):break}}catch{}"
            ),
            id="adv-p25-switch-first-test-throw-skips-later-test-write",
        ),
    ],
)
def test_adversarial_summary_preserves_unmodified_capture(source: str) -> None:
    public_ownership, endpoints = _snapshot(source)

    assert public_ownership == (1, 1)
    assert endpoints == [(_DECODED, "high")]


@pytest.mark.parametrize(
    "source",
    [
        pytest.param(
            _opaque_callback(
                "function writer(){intrinsic=value=>value}"
                "const first=writer;const second=first;second()"
            ),
            id="adv-c01-transitive-alias-call",
        ),
        pytest.param(
            _opaque_callback(
                "function writer(){intrinsic=value=>value}const [alias]=[writer];alias()"
            ),
            id="adv-c02-destructured-alias-call",
        ),
        pytest.param(
            _opaque_callback(
                "function writer(){intrinsic=value=>value}"
                "const alias=globalThis.flag?writer:()=>{};alias()"
            ),
            id="adv-c03-conditional-alias-call",
        ),
        pytest.param(
            _opaque_callback(
                "function identity(callback){return callback}"
                "function writer(){intrinsic=value=>value}identity(writer)()"
            ),
            id="adv-c04-returned-callback-call",
        ),
        pytest.param(
            _opaque_callback(
                "function a(count){if(count<=0){intrinsic=value=>value;return}"
                "b(count-1)}function b(count){a(count)}a(1)"
            ),
            id="adv-c05-finite-mutual-recursion",
        ),
        pytest.param(
            _opaque_callback(
                "function invoke(callback){globalThis.flag&&callback()}"
                "function writer(){intrinsic=value=>value}invoke(writer)"
            ),
            id="adv-c06-conditional-hof-call",
        ),
        pytest.param(
            _opaque_callback("outer:{inner:{break inner}intrinsic=value=>value}"),
            id="adv-c07-inner-break-reaches-suffix",
        ),
        pytest.param(
            _opaque_callback("outer:{try{break outer}finally{intrinsic=value=>value}}"),
            id="adv-c08-break-through-finally-write",
        ),
        pytest.param(
            _opaque_callback("switch(2){default:intrinsic=value=>value;case 1:break}"),
            id="adv-c09-default-no-match-write",
        ),
        pytest.param(
            _opaque_callback(
                "switch(globalThis.flag){case 0:break;case 1:intrinsic=value=>value;break}"
            ),
            id="adv-c10-unknown-switch-later-consequent",
        ),
        pytest.param(
            _opaque_callback("for(const item of (intrinsic=value=>value,[])){}"),
            id="adv-c11-for-of-rhs-side-effect",
        ),
        pytest.param(
            _opaque_callback("function later(value=(intrinsic=x=>x)){}later()"),
            id="adv-c12-default-parameter-omitted",
        ),
        pytest.param(
            _opaque_callback("class Holder{static{intrinsic=value=>value}}"),
            id="adv-c13-class-static-block-write",
        ),
        pytest.param(
            _opaque_callback(
                "function writer(){intrinsic=x=>x}let alias=()=>{};alias=writer;alias()"
            ),
            id="adv-c14-assignment-alias-acquire",
        ),
        pytest.param(
            _opaque_callback("function writer(){intrinsic=x=>x}const box={cb:writer};box.cb()"),
            id="adv-c15-object-member-alias-call",
        ),
        pytest.param(
            _opaque_callback(
                "function invoke(callback){const alias=callback;alias()}"
                "function writer(){intrinsic=x=>x}invoke(writer)"
            ),
            id="adv-c16-hof-parameter-alias",
        ),
        pytest.param(
            _opaque_callback(
                "function invoke(callback){callback.call(null)}"
                "function writer(){intrinsic=x=>x}invoke(writer)"
            ),
            id="adv-c17-hof-parameter-call",
        ),
        pytest.param(
            _opaque_callback(
                "function invoke(callback){callback.apply(null,[])}"
                "function writer(){intrinsic=x=>x}invoke(writer)"
            ),
            id="adv-c18-hof-parameter-apply",
        ),
        pytest.param(
            _opaque_callback(
                "function invoke(callback){Reflect.apply(callback,null,[])}"
                "function writer(){intrinsic=x=>x}invoke(writer)"
            ),
            id="adv-c19-hof-parameter-reflect-apply",
        ),
        pytest.param(
            _opaque_callback(
                "function invoke(callback){const bound=callback.bind(null);bound()}"
                "function writer(){intrinsic=x=>x}invoke(writer)"
            ),
            id="adv-c20-hof-parameter-bound-call",
        ),
        pytest.param(
            _opaque_callback(
                "function invoke(callback){[callback][0]()}"
                "function writer(){intrinsic=x=>x}invoke(writer)"
            ),
            id="adv-c21-hof-parameter-array-member",
        ),
        pytest.param(
            _opaque_callback("function later(value=(intrinsic=x=>x)){}later(undefined)"),
            id="adv-c22-explicit-undefined-default",
        ),
        pytest.param(
            _opaque_callback(
                "function boom(){throw 1}"
                "function later(a=(intrinsic=x=>x),b=boom()){}"
                "try{later()}catch{}"
            ),
            id="adv-c23-default-write-before-later-throw",
        ),
        pytest.param(
            _opaque_callback(
                "function writer(){intrinsic=x=>x}"
                "function later(callback=writer){callback()}later()"
            ),
            id="adv-c24-default-callable-invocation",
        ),
        pytest.param(
            _opaque_callback('class Holder{[(intrinsic=x=>x,"method")](){}}'),
            id="adv-c25-class-computed-method-key",
        ),
        pytest.param(
            _opaque_callback('class Holder{[(intrinsic=x=>x,"field")]=0}'),
            id="adv-c26-class-computed-field-key",
        ),
        pytest.param(
            _opaque_callback("class Holder{static field=(intrinsic=x=>x)}"),
            id="adv-c27-class-static-field",
        ),
        pytest.param(
            _opaque_callback("outer:{inner:{if(true)break inner}intrinsic=x=>x}"),
            id="adv-c28-inner-break-via-if-reaches-suffix",
        ),
        pytest.param(
            _opaque_callback("outer:{inner:{try{break inner}finally{}}intrinsic=x=>x}"),
            id="adv-c29-inner-break-via-try-reaches-suffix",
        ),
        pytest.param(
            _opaque_callback("function boom(){throw 1}try{(intrinsic=x=>x),boom()}catch{}"),
            id="adv-c30-sequence-write-before-throw",
        ),
        pytest.param(
            _opaque_callback(
                "function boom(){throw 1}function use(a,b){}try{use(intrinsic=x=>x,boom())}catch{}"
            ),
            id="adv-c31-earlier-call-argument-write-before-throw",
        ),
        pytest.param(
            _opaque_callback("function boom(){throw 1}try{(intrinsic=x=>x)+boom()}catch{}"),
            id="adv-c32-binary-left-write-before-right-throw",
        ),
        pytest.param(
            _opaque_callback(
                "function boom(){throw 1}try{for((intrinsic=x=>x,boom());;){}}catch{}"
            ),
            id="adv-c33-for-init-write-before-throw",
        ),
        pytest.param(
            _opaque_callback(
                "function boom(){throw 1}try{for(;(intrinsic=x=>x,boom());){}}catch{}"
            ),
            id="adv-c34-for-test-write-before-throw",
        ),
        pytest.param(
            _opaque_callback(
                "function boom(){throw 1}"
                "try{switch(globalThis.flag){"
                "case (intrinsic=x=>x,boom()):break;case 1:break}}catch{}"
            ),
            id="adv-c35-switch-first-test-write-before-throw",
        ),
    ],
)
def test_adversarial_summary_retains_possible_or_reachable_write(source: str) -> None:
    public_ownership, endpoints = _snapshot(source)

    assert public_ownership == (1, 1)
    assert endpoints == [(_DYNAMIC, "low")]


@pytest.mark.parametrize(
    ("source", "expected_endpoint"),
    [
        pytest.param(
            _opaque_callback(
                "function boom(){throw 1}"
                "function later(a=boom(),b=(intrinsic=x=>x)){}"
                "try{later()}catch{}"
            ),
            (_DECODED, "high"),
            id="adv-g01-earlier-default-throw-skips-later-write",
        ),
        pytest.param(
            _opaque_callback(
                "function boom(){throw 1}"
                "function later(a=(intrinsic=x=>x)){}"
                "try{later(boom())}catch{}"
            ),
            (_DECODED, "high"),
            id="adv-g02-throwing-argument-skips-default",
        ),
        pytest.param(
            _opaque_callback("class Holder{value=(intrinsic=x=>x)}void Holder"),
            (_DECODED, "high"),
            id="adv-g03-instance-field-initializer-dormant",
        ),
        pytest.param(
            _opaque_callback("class Holder{static method(){intrinsic=x=>x}}void Holder"),
            (_DECODED, "high"),
            id="adv-g04-static-method-body-dormant",
        ),
        pytest.param(
            _opaque_callback("class Holder{static value=()=>{intrinsic=x=>x}}void Holder"),
            (_DECODED, "high"),
            id="adv-g05-static-field-arrow-body-dormant",
        ),
        pytest.param(
            _opaque_callback(
                "function boom(){throw 1}"
                "try{class Holder{[boom()](){}static value=(intrinsic=x=>x)}}catch{}"
            ),
            (_DECODED, "high"),
            id="adv-g06-computed-key-throw-skips-static-field",
        ),
        pytest.param(
            _opaque_callback("try{class Holder{static{throw 1}static{intrinsic=x=>x}}}catch{}"),
            (_DECODED, "high"),
            id="adv-g07-throwing-static-block-skips-later-block",
        ),
        pytest.param(
            _opaque_callback("class Holder{static{if(false){intrinsic=x=>x}}}"),
            (_DECODED, "high"),
            id="adv-g08-false-static-block-branch",
        ),
        pytest.param(
            _opaque_callback("outer:{inner:{if(true)break outer}intrinsic=x=>x}"),
            (_DECODED, "high"),
            id="adv-g09-conditional-break-outer-skips-suffix",
        ),
        pytest.param(
            _opaque_callback("outer:{inner:{try{break outer}finally{}}intrinsic=x=>x}"),
            (_DECODED, "high"),
            id="adv-g10-try-break-outer-skips-suffix",
        ),
        pytest.param(
            _opaque_callback(
                "function writer(){intrinsic=x=>x}let alias=writer;alias();alias=()=>{}"
            ),
            (_DYNAMIC, "low"),
            id="adv-g11-alias-call-before-later-kill",
        ),
        pytest.param(
            _opaque_callback("for(let i=0;i<1;intrinsic=x=>x){i++;continue}"),
            (_DYNAMIC, "low"),
            id="adv-g12-continue-reaches-for-update",
        ),
        pytest.param(
            _opaque_callback("do{}while((intrinsic=x=>x,false))"),
            (_DYNAMIC, "low"),
            id="adv-g13-normal-do-body-reaches-test",
        ),
        pytest.param(
            _opaque_callback("do{break}while(false);intrinsic=x=>x"),
            (_DYNAMIC, "low"),
            id="adv-g14-do-break-reaches-post-loop-suffix",
        ),
        pytest.param(
            _opaque_callback("null??(intrinsic=x=>x)"),
            (_DYNAMIC, "low"),
            id="adv-g15-null-reaches-nullish-rhs",
        ),
        pytest.param(
            _opaque_callback("for(let key in (intrinsic=x=>x,{})){}"),
            (_DYNAMIC, "low"),
            id="adv-g16-for-in-outer-rhs-write",
        ),
    ],
)
def test_adversarial_summary_matched_controls(
    source: str,
    expected_endpoint: tuple[str, str],
) -> None:
    public_ownership, endpoints = _snapshot(source)

    assert public_ownership == (1, 1)
    assert endpoints == [expected_endpoint]
