"""Runtime authority for call/apply/bind lookup, mutation, and capture order."""

from __future__ import annotations

import json
import subprocess
from dataclasses import dataclass

import pytest

from bundleInspector.config import Config
from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.rules.base import AnalysisContext
from bundleInspector.rules.detectors.public_config import public_static_analysis
from bundleInspector.rules.engine import RuleEngine
from bundleInspector.storage.models import Category, Finding
from tests.fixtures.wpa_lane_support import authenticated

_DECODED = "/api/admin-export"
_ENCODED = "L2FwaS9hZG1pbi1leHBvcnQ="
_DECODED_OTHER = "/api/other"
_ENCODED_OTHER = "L2FwaS9vdGhlcg=="
_DYNAMIC = "${dynamic}"
_CALL = "function(_receiver,value){return value}"
_APPLY = "function(_receiver,args){return args[0]}"
_BIND = "function(){return function(value){return value}}"
_REFLECT_APPLY = "function(_target,_receiver,args){return args[0]}"

_NODE_DRIVER = r"""
const vm = require("node:vm");
const source = process.argv[1];
const out = { fetched: [], error: null };
const context = vm.createContext({
  nativeAtob: globalThis.atob,
  fetch: value => out.fetched.push(value),
});
vm.runInContext(
  'globalThis.atob=function(value){return nativeAtob(value)}',
  context,
);
try {
  vm.runInContext(source, context);
} catch (error) {
  out.error = error.name;
}
process.stdout.write(JSON.stringify(out));
"""


@dataclass(frozen=True)
class _CallableCase:
    name: str
    source: str
    runtime_fetched: tuple[str, ...]
    executes_native_atob: bool
    candidate_count: int | None = None
    endpoint_count: int | None = None
    potential_count: int | None = None
    expected_candidates: tuple[str, ...] | None = None
    expected_endpoints: tuple[str, ...] | None = None
    expected_potentials: tuple[str, ...] | None = None
    expected_event_reasons: tuple[str, ...] = ()


_CASES = (
    _CallableCase(
        "M01-stable-prototype-apply-assignment",
        (
            f"const p=Function.prototype,o=p.apply;p.apply={_APPLY};"
            f'try{{fetch(atob.apply(null,["{_ENCODED}"]))}}finally{{p.apply=o}}'
        ),
        (_ENCODED,),
        False,
    ),
    _CallableCase(
        "M02-prototype-chain-call-define-property",
        (
            "const p0=Function.prototype,p=p0,o=p.call;"
            f'Object.defineProperty(p,"call",{{value:{_CALL},writable:true,configurable:true}});'
            f'try{{fetch(atob.call(null,"{_ENCODED}"))}}finally{{p.call=o}}'
        ),
        (_ENCODED,),
        False,
    ),
    _CallableCase(
        "M03-sequence-prototype-bind-define-properties",
        (
            "const p=(0,Function.prototype),o=p.bind;"
            f"Object.defineProperties(p,{{bind:{{value:{_BIND},writable:true,configurable:true}}}});"
            f'try{{fetch(atob.bind(null)("{_ENCODED}"))}}finally{{p.bind=o}}'
        ),
        (_ENCODED,),
        False,
    ),
    _CallableCase(
        "M04-conditional-prototype-reflect-set",
        (
            "const p=true?Function.prototype:Function.prototype,o=p.apply;"
            f'Reflect.set(p,"apply",{_APPLY});'
            f'try{{fetch(atob.apply(null,["{_ENCODED}"]))}}finally{{p.apply=o}}'
        ),
        (_ENCODED,),
        False,
    ),
    _CallableCase(
        "M05-object-held-prototype-object-assign",
        (
            "const box={p:Function.prototype},o=box.p.call;"
            f"Object.assign(box.p,{{call:{_CALL}}});"
            f'try{{fetch(atob.call(null,"{_ENCODED}"))}}finally{{box.p.call=o}}'
        ),
        (_ENCODED,),
        False,
    ),
    _CallableCase(
        "M06-array-held-prototype-delete",
        (
            "const box=[Function.prototype],o=box[0].bind;delete box[0].bind;"
            f'try{{fetch(atob.bind(null)("{_ENCODED}"))}}catch(error){{}}'
            "finally{box[0].bind=o}"
        ),
        (),
        False,
    ),
    _CallableCase(
        "M07-destructured-prototype-update",
        (
            "const {prototype:p}=Function,o=p.apply;p.apply++;"
            f'try{{fetch(atob.apply(null,["{_ENCODED}"]))}}catch(error){{}}'
            "finally{p.apply=o}"
        ),
        (),
        False,
        expected_event_reasons=('ambient_property_read_unresolved', 'member_update_semantics_unresolved', 'exposed_array_state_unresolved'),
    ),
    _CallableCase(
        "M08-computed-prototype-call-assignment",
        (
            'const p=Function["prototype"],o=p.call;'
            f'p["call"]={_CALL};'
            f'try{{fetch(atob.call(null,"{_ENCODED}"))}}finally{{p.call=o}}'
        ),
        (_ENCODED,),
        False,
    ),
    _CallableCase(
        "M09-parameter-prototype-bind-assignment",
        (
            "const o=Function.prototype.bind;"
            f"function poison(p){{p.bind={_BIND}}}poison(Function.prototype);"
            f'try{{fetch(atob.bind(null)("{_ENCODED}"))}}'
            "finally{Function.prototype.bind=o}"
        ),
        (_ENCODED,),
        False,
    ),
    _CallableCase(
        "R01-direct-reflect-alias-assignment-control",
        (
            f"const R=Reflect,o=R.apply;R.apply={_REFLECT_APPLY};"
            f'try{{fetch(Reflect.apply(atob,null,["{_ENCODED}"]))}}finally{{R.apply=o}}'
        ),
        (_ENCODED,),
        False,
    ),
    _CallableCase(
        "R02-conditional-reflect-alias-assignment",
        (
            f"const R=true?Reflect:Reflect,o=Reflect.apply;R.apply={_REFLECT_APPLY};"
            f'try{{fetch(Reflect.apply(atob,null,["{_ENCODED}"]))}}'
            "finally{Reflect.apply=o}"
        ),
        (_ENCODED,),
        False,
    ),
    _CallableCase(
        "R03-reflect-define-properties",
        (
            "const o=Reflect.apply;"
            f"Object.defineProperties(Reflect,{{apply:{{value:{_REFLECT_APPLY},"
            "writable:true,configurable:true}});"
            f'try{{fetch(Reflect.apply(atob,null,["{_ENCODED}"]))}}'
            "finally{Reflect.apply=o}"
        ),
        (_ENCODED,),
        False,
    ),
    _CallableCase(
        "R04-direct-reflect-set-alias-control",
        (
            "const o=Function.prototype.call,set=Reflect.set;"
            f'set(Function.prototype,"call",{_CALL});'
            f'try{{fetch(atob.call(null,"{_ENCODED}"))}}'
            "finally{Function.prototype.call=o}"
        ),
        (_ENCODED,),
        False,
    ),
    _CallableCase(
        "R05-conditional-reflect-set-alias",
        (
            "const o=Function.prototype.call,set=true?Reflect.set:Reflect.set;"
            f'set(Function.prototype,"call",{_CALL});'
            f'try{{fetch(atob.call(null,"{_ENCODED}"))}}'
            "finally{Function.prototype.call=o}"
        ),
        (_ENCODED,),
        False,
    ),
    _CallableCase(
        "R06-object-held-reflect-set-alias",
        (
            "const o=Function.prototype.call,box={set:Reflect.set};"
            f'box.set(Function.prototype,"call",{_CALL});'
            f'try{{fetch(atob.call(null,"{_ENCODED}"))}}'
            "finally{Function.prototype.call=o}"
        ),
        (_ENCODED,),
        False,
    ),
    _CallableCase(
        "R07-parameter-reflect-set-alias",
        (
            "const o=Function.prototype.call;"
            f'function poison(set){{set(Function.prototype,"call",{_CALL})}}'
            "poison(Reflect.set);"
            f'try{{fetch(atob.call(null,"{_ENCODED}"))}}'
            "finally{Function.prototype.call=o}"
        ),
        (_ENCODED,),
        False,
        expected_event_reasons=('callable_summary_semantics_unresolved',),
    ),
    _CallableCase(
        "I01-object-held-native-reflect-apply",
        f'const box={{invoke:Reflect.apply}};fetch(box.invoke(atob,null,["{_ENCODED}"]));',
        (_DECODED,),
        True,
    ),
    _CallableCase(
        "I02-parameter-native-reflect-apply",
        (
            f'function run(invoke){{return invoke(atob,null,["{_ENCODED}"])}}'
            "fetch(run(Reflect.apply));"
        ),
        (_DECODED,),
        True,
    ),
    _CallableCase(
        "I03-destructured-native-reflect-apply-control",
        (f'const {{apply:invoke}}=Reflect;fetch(invoke(atob,null,["{_ENCODED}"]));'),
        (_DECODED,),
        True,
    ),
    _CallableCase(
        "I04-captured-native-reflect-apply-before-mutation",
        (
            "const invoke=Reflect.apply,o=Reflect.apply;"
            f"Reflect.apply={_REFLECT_APPLY};"
            f'try{{fetch(invoke(atob,null,["{_ENCODED}"]))}}finally{{Reflect.apply=o}}'
        ),
        (_DECODED,),
        True,
        expected_event_reasons=('ambient_property_read_unresolved',),
    ),
    _CallableCase(
        "T01-call-mutation-after-acquisition-control",
        (
            "const p=Function.prototype,o=p.call;"
            f'try{{fetch(atob.call((p.call={_CALL},null),"{_ENCODED}"))}}'
            "finally{p.call=o}"
        ),
        (_DECODED,),
        True,
    ),
    _CallableCase(
        "T02-call-computed-key-mutation-before-acquisition",
        (
            "const p=Function.prototype,o=p.call;"
            f'try{{fetch(atob[(p.call={_CALL},"call")](null,"{_ENCODED}"))}}'
            "finally{p.call=o}"
        ),
        (_ENCODED,),
        False,
    ),
    _CallableCase(
        "T03-bind-mutation-after-acquisition-control",
        (
            "const p=Function.prototype,o=p.bind;"
            f'try{{fetch(atob.bind((p.bind={_BIND},null))("{_ENCODED}"))}}'
            "finally{p.bind=o}"
        ),
        (_DECODED,),
        True,
    ),
    _CallableCase(
        "T04-bind-computed-key-mutation-before-acquisition",
        (
            "const p=Function.prototype,o=p.bind;"
            f'try{{fetch(atob[(p.bind={_BIND},"bind")](null)("{_ENCODED}"))}}'
            "finally{p.bind=o}"
        ),
        (_ENCODED,),
        False,
    ),
    _CallableCase(
        "T05-reflect-mutation-after-acquisition-control",
        (
            "const R=Reflect,o=R.apply;"
            f'try{{fetch(R.apply(atob,null,[(R.apply={_REFLECT_APPLY},"{_ENCODED}")]))}}'
            "finally{R.apply=o}"
        ),
        (_DECODED,),
        True,
        expected_event_reasons=('ambient_property_read_unresolved',),
    ),
    _CallableCase(
        "T06-reflect-computed-key-mutation-before-acquisition",
        (
            "const R=Reflect,o=R.apply;"
            f'try{{fetch(R[(R.apply={_REFLECT_APPLY},"apply")](atob,null,["{_ENCODED}"]))}}'
            "finally{R.apply=o}"
        ),
        (_ENCODED,),
        False,
    ),
    _CallableCase(
        "H01-helper-callee-base-apply-mutation",
        (
            "const o=Function.prototype.apply;"
            f"function poison(){{Function.prototype.apply={_APPLY}}}"
            f'try{{fetch((poison(),atob).apply(null,["{_ENCODED}"]))}}'
            "finally{Function.prototype.apply=o}"
        ),
        (_ENCODED,),
        False,
    ),
    _CallableCase(
        "H02-helper-callee-base-call-mutation",
        (
            "const o=Function.prototype.call;"
            f"function poison(){{Function.prototype.call={_CALL}}}"
            f'try{{fetch((poison(),atob).call(null,"{_ENCODED}"))}}'
            "finally{Function.prototype.call=o}"
        ),
        (_ENCODED,),
        False,
    ),
    _CallableCase(
        "H03-helper-callee-base-bind-mutation",
        (
            "const o=Function.prototype.bind;"
            f"function poison(){{Function.prototype.bind={_BIND}}}"
            f'try{{fetch((poison(),atob).bind(null)("{_ENCODED}"))}}'
            "finally{Function.prototype.bind=o}"
        ),
        (_ENCODED,),
        False,
    ),
    _CallableCase(
        "H04-helper-computed-apply-mutation",
        (
            "const o=Function.prototype.apply;"
            f"function poison(){{Function.prototype.apply={_APPLY}}}"
            f'try{{fetch(atob[(poison(),"apply")](null,["{_ENCODED}"]))}}'
            "finally{Function.prototype.apply=o}"
        ),
        (_ENCODED,),
        False,
    ),
    _CallableCase(
        "H05-helper-computed-call-mutation",
        (
            "const o=Function.prototype.call;"
            f"function poison(){{Function.prototype.call={_CALL}}}"
            f'try{{fetch(atob[(poison(),"call")](null,"{_ENCODED}"))}}'
            "finally{Function.prototype.call=o}"
        ),
        (_ENCODED,),
        False,
    ),
    _CallableCase(
        "H06-helper-computed-bind-mutation",
        (
            "const o=Function.prototype.bind;"
            f"function poison(){{Function.prototype.bind={_BIND}}}"
            f'try{{fetch(atob[(poison(),"bind")](null)("{_ENCODED}"))}}'
            "finally{Function.prototype.bind=o}"
        ),
        (_ENCODED,),
        False,
    ),
    _CallableCase(
        "A01-function-apply-argument-sequence-mutation",
        (
            "const o=Function.prototype.apply;"
            f"try{{fetch(atob.apply(null,(Function.prototype.apply={_APPLY},"
            f'["{_ENCODED}"])))}}finally{{Function.prototype.apply=o}}'
        ),
        (_DECODED,),
        True,
        expected_event_reasons=('ambient_property_read_unresolved',),
    ),
    _CallableCase(
        "A02-reflect-apply-argument-sequence-mutation",
        (
            "const o=Reflect.apply;"
            f"try{{fetch(Reflect.apply(atob,null,(Reflect.apply={_REFLECT_APPLY},"
            f'["{_ENCODED}"])))}}finally{{Reflect.apply=o}}'
        ),
        (_DECODED,),
        True,
        expected_event_reasons=('ambient_property_read_unresolved',),
    ),
    _CallableCase(
        "A03-argument-mutation-affects-only-next-call",
        (
            "const o=Function.prototype.apply;"
            f"try{{fetch(atob.apply(null,(Function.prototype.apply={_APPLY},"
            f'["{_ENCODED}"])));fetch(atob.apply(null,["{_ENCODED}"]))}}'
            "finally{Function.prototype.apply=o}"
        ),
        (_DECODED, _ENCODED),
        True,
        candidate_count=1,
        potential_count=1,
    ),
    _CallableCase(
        "A04-custom-lookup-survives-argument-restore",
        (
            "const o=Function.prototype.apply;"
            f"function poison(){{Function.prototype.apply={_APPLY}}}"
            f"try{{fetch((poison(),atob).apply((Function.prototype.apply=o,null),"
            f'["{_ENCODED}"]))}}finally{{Function.prototype.apply=o}}'
        ),
        (_ENCODED,),
        False,
    ),
    _CallableCase(
        "MC01-first-native-second-custom",
        (
            "const o=Function.prototype.apply;"
            f"function poison(){{Function.prototype.apply={_APPLY}}}"
            f'try{{fetch(atob.apply(null,["{_ENCODED}"]));poison();'
            f'fetch(atob.apply(null,["{_ENCODED}"]))}}finally{{Function.prototype.apply=o}}'
        ),
        (_DECODED, _ENCODED),
        True,
        candidate_count=1,
        potential_count=1,
    ),
    _CallableCase(
        "P01-captured-atob-apply-via-call",
        f'const invoke=atob.apply;fetch(invoke.call(atob,null,["{_ENCODED}"]));',
        (_DECODED,),
        True,
    ),
    _CallableCase(
        "P02-captured-atob-apply-via-bound-call",
        (
            "const invoke=atob.apply;"
            f'const decode=invoke.bind(atob,null,["{_ENCODED}"]);fetch(decode());'
        ),
        (_DECODED,),
        True,
    ),
    _CallableCase(
        "P03-inline-atob-apply-bind",
        f'fetch(atob.apply.bind(atob)(null,["{_ENCODED}"]));',
        (_DECODED,),
        True,
    ),
    _CallableCase(
        "P04-captured-atob-apply-persists-after-mutation",
        (
            "const invoke=atob.apply,o=Function.prototype.apply;"
            f"Function.prototype.apply={_APPLY};"
            f'try{{fetch(invoke.call(atob,null,["{_ENCODED}"]))}}'
            "finally{Function.prototype.apply=o}"
        ),
        (_DECODED,),
        True,
        expected_event_reasons=('ambient_property_read_unresolved',),
    ),
    _CallableCase(
        "P05-custom-apply-before-capture",
        (
            "const o=Function.prototype.apply;"
            'Function.prototype.apply=function(_receiver,args){void args[0];return "not-an-endpoint"};'
            "try{const invoke=atob.apply;"
            f'const decode=invoke.bind(atob,null,["{_ENCODED}"]);decode()}}'
            "finally{Function.prototype.apply=o}"
        ),
        (),
        False,
    ),
    _CallableCase(
        "P06-lookalike-apply-owner",
        (
            'const holder={apply:function(_receiver,args){void args[0];return "not-an-endpoint"}};'
            "const invoke=holder.apply;"
            f'const decode=invoke.bind(atob,null,["{_ENCODED}"]);decode();'
        ),
        (),
        False,
    ),
    _CallableCase(
        "P07-bound-apply-result-reassigned",
        (
            "const invoke=atob.apply;"
            f'let decode=invoke.bind(atob,null,["{_ENCODED}"]);'
            'decode=()=>"not-an-endpoint";decode();'
        ),
        (),
        False,
    ),
    _CallableCase(
        "P08-bound-apply-vector-also-used-raw",
        (
            f'const args=["{_ENCODED}"],invoke=atob.apply;'
            "const decode=invoke.bind(atob,null,args);"
            "void args[0];fetch(decode());"
        ),
        (_DECODED,),
        True,
        candidate_count=1,
        endpoint_count=1,
        potential_count=1,
    ),
    _CallableCase(
        "P09-two-hop-atob-receiver-alias",
        (
            "const invoke=atob.apply,a=atob,b=a;"
            f'const decode=invoke.bind(b,null,["{_ENCODED}"]);fetch(decode());'
        ),
        (_DECODED,),
        True,
    ),
    _CallableCase(
        "P10-bound-decoder-stable-alias",
        (
            "const invoke=atob.apply;"
            f'const decode=invoke.bind(atob,null,["{_ENCODED}"]);'
            "const d=decode;fetch(d());"
        ),
        (_DECODED,),
        True,
    ),
    _CallableCase(
        "P11-bound-decoder-sequence-invocation",
        (
            "const invoke=atob.apply;"
            f'const decode=invoke.bind(atob,null,["{_ENCODED}"]);fetch((0,decode)());'
        ),
        (_DECODED,),
        True,
    ),
    _CallableCase(
        "P12-atob-receiver-alias-reassigned",
        (
            "const invoke=atob.apply;let receiver=atob;"
            'receiver=()=>"not-an-endpoint";'
            f'const decode=invoke.bind(receiver,null,["{_ENCODED}"]);decode();'
        ),
        (),
        False,
    ),
    _CallableCase(
        "P13-bound-decoder-alias-reassigned",
        (
            "const invoke=atob.apply;"
            f'const decode=invoke.bind(atob,null,["{_ENCODED}"]);'
            'let d=decode;d=()=>"not-an-endpoint";d();'
        ),
        (),
        False,
    ),
    _CallableCase(
        "P14-unrelated-sequence-callee",
        (
            "const invoke=atob.apply;"
            f'const decode=invoke.bind(atob,null,["{_ENCODED}"]);'
            'const other=()=>"not-an-endpoint";(0,other)();'
        ),
        (),
        False,
    ),
    _CallableCase(
        "P15-ambiguous-decoder-selection",
        (
            "const invoke=atob.apply;"
            f'const decode=invoke.bind(atob,null,["{_ENCODED}"]);'
            'const d=globalThis.pick?decode:()=>"not-an-endpoint";d();'
        ),
        (),
        False,
        expected_event_reasons=('ambient_property_read_unresolved',),
    ),
    _CallableCase(
        "P16-sequence-atob-receiver",
        (
            "const invoke=atob.apply;"
            f'const decode=invoke.bind((0,atob),null,["{_ENCODED}"]);fetch(decode());'
        ),
        (_DECODED,),
        True,
    ),
    _CallableCase(
        "P17-direct-reflect-apply-invocation",
        (
            "const invoke=atob.apply;"
            f'const decode=invoke.bind(atob,null,["{_ENCODED}"]);'
            "fetch(Reflect.apply(decode,null,[]));"
        ),
        (_DECODED,),
        True,
    ),
    _CallableCase(
        "P18-captured-reflect-apply-invocation",
        (
            "const invoke=atob.apply,reflectApply=Reflect.apply;"
            f'const decode=invoke.bind(atob,null,["{_ENCODED}"]);'
            "fetch(reflectApply(decode,null,[]));"
        ),
        (_DECODED,),
        True,
    ),
    _CallableCase(
        "P19-sole-parameter-forwarder",
        (
            "const invoke=atob.apply;"
            f'const decode=invoke.bind(atob,null,["{_ENCODED}"]);'
            "function run(fn){return fn()}fetch(run(decode));"
        ),
        (_DECODED,),
        True,
    ),
    _CallableCase(
        "P20-statically-true-if-invocation",
        (
            "const invoke=atob.apply;"
            f'const decode=invoke.bind(atob,null,["{_ENCODED}"]);'
            "if(true){fetch(decode())}"
        ),
        (_DECODED,),
        True,
    ),
    _CallableCase(
        "P21-statically-true-logical-invocation",
        (
            "const invoke=atob.apply;"
            f'const decode=invoke.bind(atob,null,["{_ENCODED}"]);true&&fetch(decode());'
        ),
        (_DECODED,),
        True,
    ),
    _CallableCase(
        "P22-statically-true-conditional-invocation",
        (
            "const invoke=atob.apply;"
            f'const decode=invoke.bind(atob,null,["{_ENCODED}"]);'
            "true?fetch(decode()):void 0;"
        ),
        (_DECODED,),
        True,
    ),
    _CallableCase(
        "P23-unknown-if-invocation-control",
        (
            "const send=fetch,invoke=atob.apply;"
            f'const decode=invoke.bind(atob,null,["{_ENCODED}"]);'
            "if(globalThis.pick){send(decode())}"
        ),
        (),
        False,
        candidate_count=1,
        # An unknown activation does not make the URL unknown on the taken path.
        expected_endpoints=(_DECODED,),
        expected_event_reasons=('ambient_property_read_unresolved',),
    ),
    _CallableCase(
        "P24-unknown-logical-invocation-control",
        (
            "const send=fetch,invoke=atob.apply;"
            f'const decode=invoke.bind(atob,null,["{_ENCODED}"]);'
            "globalThis.pick&&send(decode());"
        ),
        (),
        False,
        candidate_count=1,
        expected_endpoints=(_DECODED,),
        expected_event_reasons=('ambient_property_read_unresolved',),
    ),
    _CallableCase(
        "P25-unknown-conditional-invocation-control",
        (
            "const send=fetch,invoke=atob.apply;"
            f'const decode=invoke.bind(atob,null,["{_ENCODED}"]);'
            "globalThis.pick?send(decode()):void 0;"
        ),
        (),
        False,
        candidate_count=1,
        expected_endpoints=(_DECODED,),
        expected_event_reasons=('ambient_property_read_unresolved',),
    ),
    _CallableCase(
        "P26-mutated-reflect-apply-alias-control",
        (
            "const invoke=atob.apply;let reflectApply=Reflect.apply;"
            f'const decode=invoke.bind(atob,null,["{_ENCODED}"]);'
            'reflectApply=()=>"not-an-endpoint";reflectApply(decode,null,[]);'
        ),
        (),
        False,
    ),
    _CallableCase(
        "P27-multiple-forwarder-invocations-control",
        (
            "const invoke=atob.apply;"
            f'const decode=invoke.bind(atob,null,["{_ENCODED}"]);'
            'function run(fn){return fn()}fetch(run(decode));run(()=>"not-an-endpoint");'
        ),
        (_DECODED,),
        True,
        potential_count=1,
    ),
    _CallableCase(
        "V01-post-bind-direct-assignment",
        (
            f'const args=["{_ENCODED}"],invoke=atob.apply;'
            "const decode=invoke.bind(atob,null,args);"
            f'args[0]="{_ENCODED_OTHER}";fetch(decode());'
        ),
        (_DECODED_OTHER,),
        True,
        expected_candidates=(_DECODED_OTHER,),
        expected_endpoints=(_DECODED_OTHER,),
        expected_potentials=(_ENCODED,),
    ),
    _CallableCase(
        "V02-post-bind-delete",
        (
            f'const args=["{_ENCODED}"],invoke=atob.apply;'
            "const decode=invoke.bind(atob,null,args);delete args[0];"
            "try{fetch(decode())}catch(error){}"
        ),
        (),
        False,
    ),
    _CallableCase(
        "V03-post-bind-native-fill",
        (
            f'const args=["{_ENCODED}"],invoke=atob.apply;'
            "const decode=invoke.bind(atob,null,args);"
            f'args.fill("{_ENCODED_OTHER}");fetch(decode());'
        ),
        (_DECODED_OTHER,),
        True,
        expected_candidates=(_DECODED_OTHER,),
        expected_endpoints=(_DECODED_OTHER,),
        expected_potentials=(_ENCODED,),
        expected_event_reasons=('exposed_array_state_unresolved',),
    ),
    _CallableCase(
        "V04-post-bind-nonempty-push-control",
        (
            f'const args=["{_ENCODED}"],invoke=atob.apply;'
            "const decode=invoke.bind(atob,null,args);"
            f'args.push("{_ENCODED_OTHER}");fetch(decode());'
        ),
        (_DECODED,),
        True,
        expected_potentials=(_ENCODED_OTHER,),
    ),
    _CallableCase(
        "V05-post-bind-alias-assignment",
        (
            f'const args=["{_ENCODED}"],alias=args,invoke=atob.apply;'
            "const decode=invoke.bind(atob,null,args);"
            f'alias[0]="{_ENCODED_OTHER}";fetch(decode());'
        ),
        (_DECODED_OTHER,),
        True,
        expected_candidates=(_DECODED_OTHER,),
        expected_endpoints=(_DECODED_OTHER,),
        expected_potentials=(_ENCODED,),
    ),
    _CallableCase(
        "V06-post-bind-parameter-assignment",
        (
            f'const args=["{_ENCODED}"],invoke=atob.apply;'
            "const decode=invoke.bind(atob,null,args);"
            f'function change(value){{value[0]="{_ENCODED_OTHER}"}}'
            "change(args);fetch(decode());"
        ),
        (_DECODED_OTHER,),
        True,
        expected_candidates=(_DECODED_OTHER,),
        expected_endpoints=(_DECODED_OTHER,),
        expected_potentials=(_ENCODED,),
    ),
    _CallableCase(
        "V07-post-bind-unknown-conditional-assignment",
        (
            f'const args=["{_ENCODED}"],invoke=atob.apply;'
            "const decode=invoke.bind(atob,null,args);"
            f'if(globalThis.pick){{args[0]="{_ENCODED_OTHER}"}}fetch(decode());'
        ),
        (_DECODED,),
        True,
        expected_candidates=(),
        expected_endpoints=(),
        expected_potentials=(_ENCODED, _ENCODED_OTHER),
        expected_event_reasons=('static_atob_origin_ambiguous', 'ambient_property_read_unresolved'),
    ),
    _CallableCase(
        "V08-post-bind-statically-true-assignment",
        (
            f'const args=["{_ENCODED}"],invoke=atob.apply;'
            "const decode=invoke.bind(atob,null,args);"
            f'if(true){{args[0]="{_ENCODED_OTHER}"}}fetch(decode());'
        ),
        (_DECODED_OTHER,),
        True,
        expected_candidates=(_DECODED_OTHER,),
        expected_endpoints=(_DECODED_OTHER,),
        expected_potentials=(_ENCODED,),
    ),
    _CallableCase(
        "V09-post-bind-statically-false-assignment-control",
        (
            f'const args=["{_ENCODED}"],invoke=atob.apply;'
            "const decode=invoke.bind(atob,null,args);"
            f'if(false){{args[0]="{_ENCODED_OTHER}"}}fetch(decode());'
        ),
        (_DECODED,),
        True,
        expected_potentials=(_ENCODED_OTHER,),
    ),
    _CallableCase(
        "V10-pre-bind-direct-assignment",
        (
            f'const args=["{_ENCODED}"],invoke=atob.apply;'
            f'args[0]="{_ENCODED_OTHER}";'
            "const decode=invoke.bind(atob,null,args);fetch(decode());"
        ),
        (_DECODED_OTHER,),
        True,
        expected_candidates=(_DECODED_OTHER,),
        expected_endpoints=(_DECODED_OTHER,),
        expected_potentials=(_ENCODED,),
    ),
    _CallableCase(
        "V11-post-decode-assignment-control",
        (
            f'const args=["{_ENCODED}"],invoke=atob.apply;'
            "const decode=invoke.bind(atob,null,args);fetch(decode());"
            f'args[0]="{_ENCODED_OTHER}";'
        ),
        (_DECODED,),
        True,
        expected_potentials=(_ENCODED_OTHER,),
    ),
    _CallableCase(
        "V12-two-calls-with-intervening-assignment",
        (
            f'const args=["{_ENCODED}"],invoke=atob.apply;'
            "const decode=invoke.bind(atob,null,args);fetch(decode());"
            f'args[0]="{_ENCODED_OTHER}";fetch(decode());'
        ),
        (_DECODED, _DECODED_OTHER),
        True,
        expected_candidates=(_DECODED, _DECODED_OTHER),
        expected_endpoints=(_DECODED, _DECODED_OTHER),
        expected_potentials=(),
    ),
    _CallableCase(
        "V13-vector-binding-reassignment-control",
        (
            f'let args=["{_ENCODED}"];const invoke=atob.apply;'
            "const decode=invoke.bind(atob,null,args);"
            f'args=["{_ENCODED_OTHER}"];fetch(decode());'
        ),
        (_DECODED,),
        True,
        expected_potentials=(_ENCODED_OTHER,),
    ),
    _CallableCase(
        "V14-vector-alias-reassignment-control",
        (
            f'const args=["{_ENCODED}"];let alias=args;const invoke=atob.apply;'
            "const decode=invoke.bind(atob,null,args);"
            f'alias=["{_ENCODED_OTHER}"];fetch(decode());'
        ),
        (_DECODED,),
        True,
        expected_potentials=(_ENCODED_OTHER,),
    ),
    _CallableCase(
        "V15-empty-vector-native-push",
        (
            "const args=[],invoke=atob.apply;"
            "const decode=invoke.bind(atob,null,args);"
            f'args.push("{_ENCODED_OTHER}");fetch(decode());'
        ),
        (_DECODED_OTHER,),
        True,
        expected_candidates=(_DECODED_OTHER,),
        expected_endpoints=(_DECODED_OTHER,),
        expected_potentials=(),
    ),
    _CallableCase(
        "V16-push-then-shift",
        (
            f'const args=["{_ENCODED}"],invoke=atob.apply;'
            "const decode=invoke.bind(atob,null,args);"
            f'args.push("{_ENCODED_OTHER}");args.shift();fetch(decode());'
        ),
        (_DECODED_OTHER,),
        True,
        expected_candidates=(_DECODED_OTHER,),
        expected_endpoints=(_DECODED_OTHER,),
        expected_potentials=(_ENCODED,),
    ),
    _CallableCase(
        "V17-post-bind-reflect-set",
        (
            f'const args=["{_ENCODED}"],invoke=atob.apply;'
            "const decode=invoke.bind(atob,null,args);"
            f'Reflect.set(args,0,"{_ENCODED_OTHER}");fetch(decode());'
        ),
        (_DECODED_OTHER,),
        True,
        expected_candidates=(_DECODED_OTHER,),
        expected_endpoints=(_DECODED_OTHER,),
        expected_potentials=(_ENCODED,),
    ),
    _CallableCase(
        "V18-post-bind-object-assign",
        (
            f'const args=["{_ENCODED}"],invoke=atob.apply;'
            "const decode=invoke.bind(atob,null,args);"
            f'Object.assign(args,{{0:"{_ENCODED_OTHER}"}});fetch(decode());'
        ),
        (_DECODED_OTHER,),
        True,
        expected_candidates=(_DECODED_OTHER,),
        expected_endpoints=(_DECODED_OTHER,),
        expected_potentials=(_ENCODED,),
    ),
    _CallableCase(
        "V19-post-bind-define-property",
        (
            f'const args=["{_ENCODED}"],invoke=atob.apply;'
            "const decode=invoke.bind(atob,null,args);"
            f'Object.defineProperty(args,"0",{{value:"{_ENCODED_OTHER}"}});fetch(decode());'
        ),
        (_DECODED_OTHER,),
        True,
        expected_candidates=(_DECODED_OTHER,),
        expected_endpoints=(_DECODED_OTHER,),
        expected_potentials=(_ENCODED,),
    ),
    _CallableCase(
        "V20-post-bind-zero-length",
        (
            f'const args=["{_ENCODED}"],invoke=atob.apply;'
            "const decode=invoke.bind(atob,null,args);args.length=0;"
            "try{fetch(decode())}catch(error){}"
        ),
        (),
        False,
    ),
    _CallableCase(
        "V21-own-custom-fill-control",
        (
            f'const args=["{_ENCODED}"],invoke=atob.apply;'
            "args.fill=function(value){void value;return this};"
            "const decode=invoke.bind(atob,null,args);"
            f'args.fill("{_ENCODED_OTHER}");fetch(decode());'
        ),
        (_DECODED,),
        True,
        # Returning the whole receiver is a separate raw carrier use. The
        # native decoder's occurrence proof cannot erase that custom return.
        expected_potentials=(_ENCODED_OTHER, _ENCODED),
    ),
    _CallableCase(
        "V22-prototype-custom-fill-control",
        (
            "const original=Array.prototype.fill;"
            "Array.prototype.fill=function(value){void value;return this};"
            "try{"
            f'const args=["{_ENCODED}"],invoke=atob.apply;'
            "const decode=invoke.bind(atob,null,args);"
            f'args.fill("{_ENCODED_OTHER}");fetch(decode())'
            "}finally{Array.prototype.fill=original}"
        ),
        (_DECODED,),
        True,
        expected_potentials=(_ENCODED_OTHER, _ENCODED),
    ),
    _CallableCase(
        "V23-own-custom-push-control",
        (
            f'const args=["{_ENCODED}"],invoke=atob.apply;'
            "args.push=function(value){void value;return this.length};"
            "const decode=invoke.bind(atob,null,args);"
            f'args.push("{_ENCODED_OTHER}");fetch(decode());'
        ),
        (_DECODED,),
        True,
        expected_potentials=(_ENCODED_OTHER,),
    ),
    _CallableCase(
        "V24-prototype-custom-push-control",
        (
            "const original=Array.prototype.push;"
            "Array.prototype.push=function(value){void value;return this.length};"
            "try{"
            f'const args=["{_ENCODED}"],invoke=atob.apply;'
            "const decode=invoke.bind(atob,null,args);"
            f'args.push("{_ENCODED_OTHER}");fetch(decode())'
            "}finally{Array.prototype.push=original}"
        ),
        (_DECODED,),
        True,
        expected_potentials=(_ENCODED_OTHER,),
    ),
    _CallableCase(
        "V25-own-custom-shift-control",
        (
            f'const args=["{_ENCODED}"],invoke=atob.apply;'
            "args.shift=function(){return this[0]};"
            "const decode=invoke.bind(atob,null,args);"
            f'args.push("{_ENCODED_OTHER}");args.shift();fetch(decode());'
        ),
        (_DECODED,),
        True,
        # This custom method also reads and returns the encoded cell itself.
        expected_potentials=(_ENCODED_OTHER, _ENCODED),
    ),
    _CallableCase(
        "V26-prototype-custom-shift-control",
        (
            "const original=Array.prototype.shift;"
            "Array.prototype.shift=function(){return this[0]};"
            "try{"
            f'const args=["{_ENCODED}"],invoke=atob.apply;'
            "const decode=invoke.bind(atob,null,args);"
            f'args.push("{_ENCODED_OTHER}");args.shift();fetch(decode())'
            "}finally{Array.prototype.shift=original}"
        ),
        (_DECODED,),
        True,
        expected_potentials=(_ENCODED_OTHER, _ENCODED),
    ),
    _CallableCase(
        "V27-opaque-vector-escape-control",
        (
            f'const args=["{_ENCODED}"],invoke=atob.apply;'
            "const decode=invoke.bind(atob,null,args);"
            "globalThis.mutate?.(args);fetch(decode());"
        ),
        (_DECODED,),
        True,
        expected_candidates=(),
        expected_endpoints=(),
        expected_potentials=(_ENCODED,),
        expected_event_reasons=('static_atob_origin_ambiguous', 'ambient_property_read_unresolved', 'exposed_array_state_unresolved'),
    ),
    _CallableCase(
        "G01-computed-global-function-prototype",
        (
            'const p=globalThis["Function"]["prototype"],o=p.apply;'
            f"p.apply={_APPLY};"
            f'try{{fetch(atob.apply(null,["{_ENCODED}"]))}}finally{{p.apply=o}}'
        ),
        (_ENCODED,),
        False,
        expected_event_reasons=('ambient_property_read_unresolved', 'escaped_callback_graph_unresolved', 'member_update_semantics_unresolved', 'exposed_array_state_unresolved'),
        expected_endpoints=(),
    ),
    _CallableCase(
        "C01-post-call-mutation-control",
        (
            "const p=Function.prototype,o=p.apply;"
            f'try{{fetch(atob.apply(null,["{_ENCODED}"]));p.apply={_APPLY}}}'
            "finally{p.apply=o}"
        ),
        (_DECODED,),
        True,
        expected_event_reasons=('ambient_property_read_unresolved',),
    ),
    _CallableCase(
        "C02-dormant-mutation-control",
        (
            "const p=Function.prototype;"
            f"if(false){{p.call={_CALL}}}"
            f'fetch(atob.call(null,"{_ENCODED}"));'
        ),
        (_DECODED,),
        True,
    ),
    _CallableCase(
        "C03-rebound-away-control",
        (f'let p=Function.prototype;p={{}};p.bind={_BIND};fetch(atob.bind(null)("{_ENCODED}"));'),
        (_DECODED,),
        True,
    ),
    _CallableCase(
        "C04-native-method-restore",
        (
            "const p=Function.prototype,o=p.call;"
            f"Function.prototype.call={_CALL};Function.prototype.call=o;"
            f'fetch(atob.call(null,"{_ENCODED}"));'
        ),
        (_DECODED,),
        True,
    ),
    _CallableCase(
        "C05-shadowed-function-lookalike-control",
        (
            f"const Function={{prototype:{{}}}};Function.prototype.apply={_APPLY};"
            f'fetch(atob.apply(null,["{_ENCODED}"]));'
        ),
        (_DECODED,),
        True,
        expected_event_reasons=('ambient_property_read_unresolved',),
    ),
)


def _run_node(case: _CallableCase) -> dict[str, object]:
    completed = subprocess.run(
        ["node", "-e", _NODE_DRIVER, case.source],
        check=True,
        capture_output=True,
        text=True,
        timeout=5,
    )
    assert completed.stderr == ""
    value = json.loads(completed.stdout)
    assert isinstance(value, dict)
    return value


def _potential_secrets(findings: list[Finding]) -> tuple[str, ...]:
    return tuple(
        finding.extracted_value
        for finding in findings
        if finding.category is Category.SECRET and finding.value_type == "potential_secret"
    )


def _scanner_snapshot(
    source: str,
    *,
    reverse_rule_order: bool,
) -> tuple[tuple[str, ...], tuple[str, ...], tuple[str, ...], tuple[object, ...]]:
    parsed = parse_js(source)
    assert parsed.success
    assert not parsed.partial
    assert parsed.ast is not None
    ir = build_ir(parsed.ast, "callable-method.js", "callable-method-hash")
    context = AnalysisContext(
        file_url="callable-method.js",
        file_hash="callable-method-hash",
        source_content=source,
    )
    candidates = tuple(
        candidate.decoded_value for candidate in public_static_analysis(ir, context).atob_candidates
    )
    engine = RuleEngine(Config().rules)
    engine.register_defaults()
    if reverse_rule_order:
        engine.rules.reverse()
    findings = authenticated(engine.analyze(ir, context), context.source_content)
    endpoints = tuple(
        finding.extracted_value for finding in findings if finding.value_type == "api_endpoint"
    )
    events = context.metadata.get("analysis_incomplete", [])
    assert isinstance(events, list)
    return candidates, endpoints, _potential_secrets(findings), tuple(events)


@pytest.mark.parametrize("case", _CASES, ids=lambda case: case.name)
def test_callable_method_node_authority(case: _CallableCase) -> None:
    result = _run_node(case)

    assert result == {
        "fetched": list(case.runtime_fetched),
        "error": None,
    }


@pytest.mark.parametrize("reverse_rule_order", [False, True], ids=["forward", "reverse"])
@pytest.mark.parametrize("case", _CASES, ids=lambda case: case.name)
def test_callable_method_scanner_matches_runtime(
    case: _CallableCase,
    reverse_rule_order: bool,
) -> None:
    candidates, endpoints, potentials, events = _scanner_snapshot(
        case.source,
        reverse_rule_order=reverse_rule_order,
    )

    candidate_count = (
        int(case.executes_native_atob) if case.candidate_count is None else case.candidate_count
    )
    potential_count = (
        int(not case.executes_native_atob) if case.potential_count is None else case.potential_count
    )
    expected_candidates = (
        (_DECODED,) * candidate_count
        if case.expected_candidates is None
        else case.expected_candidates
    )
    expected_endpoints = (
        case.expected_endpoints
        if case.expected_endpoints is not None
        else case.runtime_fetched
        if case.endpoint_count is None
        else (_DECODED,) * case.endpoint_count
    )
    expected_potentials = (
        (_ENCODED,) * potential_count
        if case.expected_potentials is None
        else case.expected_potentials
    )
    assert candidates == expected_candidates
    assert endpoints == expected_endpoints
    assert potentials == expected_potentials
    assert all(isinstance(event, dict) for event in events)
    assert tuple(event.get("reason") for event in events) == case.expected_event_reasons


@pytest.mark.parametrize("case", tuple(case for case in _CASES if case.name.startswith(("P23-", "P24-", "P25-"))), ids=lambda case: case.name)
def test_ambient_condition_cannot_keep_an_uncaptured_global_transport(case: _CallableCase) -> None:
    # The conditional controls save fetch before the host Get. Keep the
    # original unsaved variants as negative tests of that distinct authority.
    source = case.source.replace("const send=fetch,invoke=atob.apply;", "const invoke=atob.apply;").replace("send(", "fetch(")
    candidates, endpoints, potentials, events = _scanner_snapshot(source, reverse_rule_order=False)
    assert candidates == (_DECODED,)
    assert endpoints == ()
    assert potentials == (_ENCODED,)
    assert any(event.get("reason") == "ambient_property_read_unresolved" for event in events)
