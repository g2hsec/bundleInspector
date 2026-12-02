"""Derived boundaries for static-atob callable write summaries."""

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
)

_DECODED = "/api/admin-export"
_DYNAMIC = "${dynamic}"
_ENCODED = "L2FwaS9hZG1pbi1leHBvcnQ="
_WRITER = "function writer(){intrinsic=x=>x}"


class _Case(NamedTuple):
    case_id: str
    body: str
    node_setup: str = ""


class _CapCase(NamedTuple):
    case_id: str
    body: str
    node_write: bool
    limit: int
    node_setup: str = ""


def _array_literal(size: int) -> str:
    return "[" + ",".join(str(index) for index in range(size)) + "]"


def _object_literal(size: int) -> str:
    return "{" + ",".join(f"k{index}:{index}" for index in range(size)) + "}"


def _nested_aggregate(depth: int) -> tuple[str, str]:
    literal = "{count:0}"
    for _index in range(depth):
        literal = "{a:" + literal + "}"
    return literal, ".a" * depth


def _nested_write(depth: int) -> str:
    literal, path = _nested_aggregate(depth)
    return (
        f"function step(box){{const leaf=box{path};"
        "if(leaf.count===1){intrinsic=x=>x;return}"
        f"leaf.count=1;step(box)}}step({literal})"
    )


def _nested_clean(depth: int) -> str:
    literal, path = _nested_aggregate(depth)
    return (
        f"function step(box){{const leaf=box{path};"
        "if(leaf.count===1)return;if(leaf.count===2)intrinsic=x=>x;"
        f"leaf.count=1;step(box)}}step({literal})"
    )


def _linked_aggregate(depth: int) -> str:
    links = "cursor.a={};cursor=cursor.a;" * depth
    return (
        "function build(){const root={};let cursor=root;"
        f"{links}cursor.count=0;return root}}const root=build();"
    )


def _linked_write(depth: int) -> str:
    return (
        _linked_aggregate(depth)
        + "function step(box){let leaf=box;"
        + f"for(let i=0;i<{depth};i++)leaf=leaf.a;"
        + "if(leaf.count===1){intrinsic=x=>x;return}"
        + "leaf.count=1;step(box)}step(root)"
    )


def _linked_clean(depth: int) -> str:
    return (
        _linked_aggregate(depth)
        + "function step(box){let leaf=box;"
        + f"for(let i=0;i<{depth};i++)leaf=leaf.a;"
        + "if(leaf.count===1)return;if(leaf.count===2)intrinsic=x=>x;"
        + "leaf.count=1;step(box)}step(root)"
    )


_PRESERVE_CASES = (
    _Case(
        "exact1i-arg-p01-duplicate-first-index-unmapped",
        "function invoke(cb,cb){cb=writer;arguments[0]()}" + _WRITER + "invoke(()=>{},()=>{})",
    ),
    _Case(
        "exact1i-arg-p02-extra-index-does-not-alias-formal",
        _WRITER + "function invoke(cb){arguments[1]=writer;cb()}invoke(()=>{},()=>{})",
    ),
    _Case(
        "exact1i-arg-p03-delete-readd-does-not-remap",
        _WRITER + "function f(cb){delete arguments[0];arguments[0]=writer;cb()}f(()=>{})",
    ),
    _Case(
        "exact1i-arg-p04-rest-array-does-not-alias-arguments",
        _WRITER + "function invoke(...items){items[0]=writer;arguments[0]()}invoke(()=>{})",
    ),
    _Case(
        "exact1i-arg-p05-supplied-default-skips-arguments-extra-index",
        "function invoke(cb=arguments[1]){cb()}" + _WRITER + "invoke(()=>{},writer)",
    ),
    _Case(
        "exact1i-arg-p06-delete-then-formal-write-keeps-index-absent",
        _WRITER + "function f(cb){delete arguments[0];cb=writer;arguments[0]()}"
        "try{f(()=>{})}catch{}",
    ),
    _Case(
        "exact1i-arg-p07-supplied-default-arrow-skips-own-arguments",
        _WRITER + "function make(cb=()=>arguments[1]()){return cb}make(()=>{},writer)()",
    ),
    _Case(
        "exact1i-spread-p01-array-null-abrupt-skips-suffix",
        "try{[...null,intrinsic=x=>x]}catch{}",
    ),
    _Case(
        "exact1i-spread-p02-object-abrupt-skips-later-getter",
        "const source={get a(){throw 0},"
        "get b(){intrinsic=x=>x;return 1}};try{({...source})}catch{}",
    ),
    _Case(
        "exact1i-spread-p03-inherited-getter-is-not-copied",
        "class Source{get cb(){intrinsic=x=>x}}void({...new Source})",
    ),
    _Case(
        "exact1i-spread-p04-object-spread-array-copy-kill",
        _WRITER + "const arr=[writer];const copy={...arr};copy[0]=()=>{};copy[0]()",
    ),
    _Case(
        "exact1i-spread-p05-object-spread-arguments-copy-kill",
        "function invoke(cb){const copy={...arguments};copy[0]=()=>{};copy[0]()}"
        + _WRITER
        + "invoke(writer)",
    ),
    _Case(
        "exact1i-spread-p06-symbol-iterator-getter-typeerror-skips-suffix",
        "const bad={get [Symbol.iterator](){return 1}};try{[...bad,intrinsic=x=>x]}catch{}",
    ),
    _Case(
        "exact1i-spread-p07-array-noniterable-skips-later-call",
        _WRITER + "try{[...{},writer()]}catch{}",
    ),
    _Case(
        "exact1i-spread-p08-object-getter-value-snapshots-source-receiver",
        _WRITER + "const source={cb:()=>{},get selected(){return this.cb}};"
        "const copy={...source};copy.cb=writer;copy.selected()",
    ),
    _Case(
        "exact1i-spread-p09-array-custom-generator-yields-clean",
        _WRITER + "const source={*[Symbol.iterator](){yield ()=>{}}};[...source][0]()",
    ),
    _Case(
        "exact1i-accessor-p01-strict-getter-only-write-throws-before-call",
        _WRITER + "const box={get cb(){return ()=>{}}};"
        "function strict(){'use strict';box.cb=()=>{};writer()}"
        "try{strict()}catch{}",
    ),
    _Case(
        "exact1i-callkey-p01-nested-closure-chain-clean",
        "function make(next){return ()=>next()}function step(fn){fn()}"
        + _WRITER
        + "const clean=make(()=>{}),chain=make(()=>step(clean));step(chain)",
    ),
    _Case(
        "exact1i-heap-p01-cyclic-unreachable-state",
        "function step(box){if(box.count===1)return;"
        "if(box.count===2)intrinsic=x=>x;box.self=box;box.count=1;step(box)}"
        "step({count:0})",
    ),
    _Case("exact1i-heap-p02-key-depth-32-clean", _linked_clean(32)),
    _Case(
        "exact1i-class-p01-base-field-abrupt-skips-constructor",
        "class C{field=(()=>{throw 0})();constructor(){intrinsic=x=>x}}try{new C}catch{}",
    ),
    _Case(
        "exact1i-class-p02-derived-without-super-skips-fields",
        "class Base{}class D extends Base{field=(intrinsic=x=>x);constructor(){}}try{new D}catch{}",
    ),
    _Case(
        "exact1i-class-p03-base-runs-before-derived-field",
        "let ready=false;class Base{constructor(){if(ready)intrinsic=x=>x}}"
        "class D extends Base{field=(ready=true)}new D",
    ),
    _Case(
        "exact1i-class-p04-throwing-super-skips-derived-field",
        "class Base{constructor(){throw 0}}"
        "class D extends Base{field=(intrinsic=x=>x)}try{new D}catch{}",
    ),
    _Case(
        "exact1i-class-p05-extends-null-return-skips-field",
        "class C extends null{field=(intrinsic=x=>x);constructor(){return {}}}new C()",
    ),
    _Case(
        "exact1i-class-p06-bound-class-ordinary-call",
        "class C{constructor(){intrinsic=x=>x}}const B=C.bind(null);try{B()}catch{}",
    ),
    _Case(
        "exact1i-class-p07-derived-return-before-super-skips-field",
        "class B{}class C extends B{field=(intrinsic=x=>x);constructor(){return {}}}new C()",
    ),
    _Case(
        "exact1i-class-p08-derived-throw-before-super-skips-field",
        "class B{}class C extends B{field=(intrinsic=x=>x);"
        "constructor(){throw 1}}try{new C()}catch{}",
    ),
    _Case(
        "exact1i-class-p09-derived-primitive-return-before-super-skips-field",
        "class B{}class C extends B{field=(intrinsic=x=>x);"
        "constructor(){return 1}}try{new C()}catch{}",
    ),
    _Case(
        "exact1i-wrap-p01-apply-array-abrupt-before-invocation",
        _WRITER + "function invoke(cb){cb()}function boom(){throw 0}"
        "try{invoke.apply(null,[writer,...boom()])}catch{}",
    ),
    _Case(
        "exact1i-wrap-p02-call-spread-noniterable-skips-callee",
        "function invoke(){intrinsic=x=>x}try{invoke(...{})}catch{}",
    ),
    _Case(
        "exact1i-wrap-p03-apply-array-like-zero-length",
        _WRITER + "function invoke(cb){if(cb)cb()}invoke.apply(null,{0:writer,length:0})",
    ),
    _Case(
        "exact1i-wrap-p04-reflect-apply-array-like-zero-length",
        _WRITER + "function invoke(cb){if(cb)cb()}Reflect.apply(invoke,null,{0:writer,length:0})",
    ),
    _Case(
        "exact1i-wrap-p05-call-custom-generator-spread-clean",
        _WRITER + "function invoke(cb){cb()}"
        "const source={*[Symbol.iterator](){yield ()=>{}}};invoke(...source)",
    ),
    _Case(
        "exact1i-forof-p01-exact-work-at-limit-clean",
        f"for(const x of {_array_literal(64)}){{void x}}",
    ),
    _Case(
        "exact1i-forof-p02-over-cardinality-break-at-63",
        f"for(const x of {_array_literal(65)}){{if(x===63)break}}",
    ),
    _Case(
        "exact1i-forof-p03-opaque-work-fixed-point-clean",
        "for(const value of globalThis.runtimeItems){void 0}",
        f"globalThis.runtimeItems={_array_literal(3)};",
    ),
    _Case(
        "exact1i-forof-p04-known-string-one-iteration-control",
        'let i=0;for(const x of "a"){if(i===1)intrinsic=x=>x;i++}',
    ),
    _Case(
        "exact1i-forof-p05-noniterable-abrupt-skips-body",
        _WRITER + "try{for(const x of {}){writer()}}catch{}",
    ),
    _Case(
        "exact1i-forof-p06-per-iteration-cell-first-clean",
        _WRITER + "const f=[];for(let x of [()=>{},writer])f.push(()=>x());f[0]()",
    ),
    _Case(
        "exact1i-forin-p01-exact-work-at-limit-clean",
        f"for(const k in {_object_literal(64)}){{void k}}",
    ),
    _Case(
        "exact1i-forin-p02-over-cardinality-break-at-k63",
        f"for(const k in {_object_literal(65)}){{if(k==='k63')break}}",
    ),
    _Case(
        "exact1i-forin-p03-opaque-work-fixed-point-clean",
        "for(const key in globalThis.runtimeObject){void 0}",
        f"globalThis.runtimeObject={_object_literal(3)};",
    ),
    _Case(
        "exact1i-forin-p04-known-array-one-key-control",
        "let i=0;for(const k in [0]){if(i===1)intrinsic=x=>x;i++}",
    ),
    _Case(
        "exact1i-for-p01-per-iteration-cell-second-one",
        _WRITER + "const f=[];for(let i=0;i<2;i++)f.push(()=>{if(i===0)writer()});f[1]()",
    ),
    _Case(
        "exact1i-coercion-p01-callable-relational-loop-is-zero-trip",
        "function f(cb){for(;cb<1;cb++){intrinsic=x=>x}}f(()=>{})",
    ),
    _Case(
        "exact1i-coercion-p02-callable-relational-if-is-false",
        "function f(cb){if(cb<1)intrinsic=x=>x}f(()=>{})",
    ),
)

_REACHABLE_CASES = (
    _Case(
        "exact1i-arg-r01-strict-argument-write-does-not-kill-formal",
        _WRITER + 'function invoke(cb){"use strict";arguments[0]=()=>{};cb()}invoke(writer)',
    ),
    _Case(
        "exact1i-arg-r02-strict-formal-write-does-not-kill-snapshot",
        _WRITER + 'function invoke(cb){"use strict";cb=()=>{};arguments[0]()}invoke(writer)',
    ),
    _Case(
        "exact1i-arg-r03-default-parameter-is-unmapped",
        _WRITER + "function invoke(cb=()=>{}){arguments[0]=()=>{};cb()}invoke(writer)",
    ),
    _Case(
        "exact1i-arg-r04-rest-parameter-is-unmapped",
        _WRITER + "function invoke(...items){arguments[0]=()=>{};items[0]()}invoke(writer)",
    ),
    _Case(
        "exact1i-arg-r05-duplicate-last-index-is-mapped",
        "function invoke(cb,cb){cb=writer;arguments[1]()}" + _WRITER + "invoke(()=>{},()=>{})",
    ),
    _Case(
        "exact1i-arg-r06-formal-arguments-shadows-implicit-object",
        _WRITER + "function invoke(arguments){arguments[0]()}invoke([writer])",
    ),
    _Case(
        "exact1i-arg-r07-escaped-arrow-owns-extra-index",
        _WRITER + "function make(first){return ()=>arguments[1]()}make(0,writer)()",
    ),
    _Case(
        "exact1i-arg-r08-delete-disconnect-preserves-formal",
        _WRITER + "function invoke(cb){delete arguments[0];arguments[0]=()=>{};cb()}invoke(writer)",
    ),
    _Case(
        "exact1i-arg-r09-spread-snapshot-survives-mapped-kill",
        _WRITER + "function invoke(cb){const snap=[...arguments];"
        "arguments[0]=()=>{};snap[0]()}invoke(writer)",
    ),
    _Case(
        "exact1i-arg-r10-escaped-strict-arguments-owner",
        _WRITER + 'function make(cb){"use strict";return ()=>arguments[0]()}make(writer)()',
    ),
    _Case(
        "exact1i-arg-r11-escaped-nonsimple-arguments-owner",
        _WRITER + "function make(cb=()=>{}){return ()=>arguments[0]()}make(writer)()",
    ),
    _Case(
        "exact1i-arg-r12-default-initializer-reads-extra-index",
        "function invoke(cb=arguments[1]){cb()}" + _WRITER + "invoke(undefined,writer)",
    ),
    _Case(
        "exact1i-arg-r13-returned-default-arrow-owns-arguments",
        _WRITER + "function make(cb=()=>arguments[1]()){return cb}make(undefined,writer)()",
    ),
    _Case(
        "exact1i-spread-r01-array-prefix-precedes-null-abrupt",
        "try{[(intrinsic=x=>x),...null]}catch{}",
    ),
    _Case(
        "exact1i-spread-r02-array-spread-is-shallow",
        _WRITER + "const inner={cb:()=>{}};const source=[inner];const copy=[...source];"
        "copy[0].cb=writer;source[0].cb()",
    ),
    _Case(
        "exact1i-spread-r03-object-accessor-value-snapshot",
        _WRITER + "let selected=writer;const source={get cb(){return selected}};"
        "const copy={...source};selected=()=>{};copy.cb()",
    ),
    _Case(
        "exact1i-spread-r04-object-spread-is-shallow",
        _WRITER + "const inner={cb:()=>{}};const source={inner};const copy={...source};"
        "copy.inner.cb=writer;source.inner.cb()",
    ),
    _Case(
        "exact1i-spread-r05-object-getter-order-before-abrupt",
        "const source={get a(){intrinsic=x=>x;return 1},get b(){throw 0}};"
        "try{({...source})}catch{}",
    ),
    _Case(
        "exact1i-spread-r06-object-spread-array-index",
        _WRITER + "const arr=[writer];const copy={...arr};copy[0]()",
    ),
    _Case(
        "exact1i-spread-r07-object-spread-arguments-index",
        "function invoke(cb){const copy={...arguments};copy[0]()}" + _WRITER + "invoke(writer)",
    ),
    _Case(
        "exact1i-spread-r08-symbol-iterator-getter-before-typeerror",
        "const bad={get [Symbol.iterator](){intrinsic=x=>x;return 1}};try{[...bad]}catch{}",
    ),
    _Case(
        "exact1i-spread-r09-array-prefix-call-precedes-noniterable",
        _WRITER + "try{[writer(),...{}]}catch{}",
    ),
    _Case(
        "exact1i-spread-r10-object-getter-this-source-receiver",
        _WRITER + "const source={cb:writer,get selected(){return this.cb}};"
        "const copy={...source};copy.selected()",
    ),
    _Case(
        "exact1i-spread-r11-array-custom-generator-yields-writer",
        _WRITER + "const source={*[Symbol.iterator](){yield writer}};[...source][0]()",
    ),
    _Case(
        "exact1i-accessor-r01-strict-setter-allows-following-call",
        _WRITER + "const box={get cb(){return ()=>{}},set cb(value){}};"
        "function strict(){'use strict';box.cb=()=>{};writer()}strict()",
    ),
    _Case(
        "exact1i-callkey-r01-nested-closure-chain-dirty",
        "function make(next){return ()=>next()}function step(fn){fn()}"
        + _WRITER
        + "const dirty=make(writer),chain=make(()=>step(dirty));step(chain)",
    ),
    _Case(
        "exact1i-heap-r01-self-cycle-state-transition",
        "function step(box){if(box.count===1){intrinsic=x=>x;return}"
        "box.self=box;box.count=1;step(box)}step({count:0})",
    ),
    _Case(
        "exact1i-heap-r02-nested-back-cycle-state-transition",
        "function step(box){const inner=box.inner;"
        "if(inner.count===1){intrinsic=x=>x;return}"
        "inner.back=box;inner.count=1;step(box)}step({inner:{count:0}})",
    ),
    _Case(
        "exact1i-heap-r03-nested-state-clean-first-cache-order",
        "function step(box){if(box.inner.count===1){"
        "if(box.inner.fire)intrinsic=x=>x;return}box.inner.count=1;step(box)}"
        "step({inner:{count:0,fire:false}});step({inner:{count:0,fire:true}})",
    ),
    _Case("exact1i-heap-r04-key-depth-eight-control", _nested_write(8)),
    _Case("exact1i-heap-r05-key-depth-nine-root-regression", _nested_write(9)),
    _Case("exact1i-heap-r06-key-depth-32-write", _linked_write(32)),
    _Case(
        "exact1i-class-r01-base-field-precedes-constructor-body",
        "let ready=false;class C{field=(ready=true);constructor(){if(ready)intrinsic=x=>x}}new C",
    ),
    _Case(
        "exact1i-class-r02-explicit-derived-field-follows-super",
        "let ready=false;class Base{}class D extends Base{field=(ready=true);"
        "constructor(){super();if(ready)intrinsic=x=>x}}new D",
    ),
    _Case(
        "exact1i-class-r03-default-derived-forwards-arguments",
        _WRITER + "class Base{constructor(cb){cb()}}class D extends Base{}new D(writer)",
    ),
    _Case(
        "exact1i-class-r04-explicit-derived-spread-forwards",
        _WRITER + "class Base{constructor(cb){cb()}}"
        "class D extends Base{constructor(...args){super(...args)}}new D(writer)",
    ),
    _Case(
        "exact1i-class-r05-multilevel-field-order",
        "let stage=0;class A{a=(stage=1)}"
        "class B extends A{b=(stage===1?stage=2:0)}"
        "class C extends B{c=(stage===2?intrinsic=x=>x:0)}new C",
    ),
    _Case(
        "exact1i-class-r06-extends-null-explicit-write-return-object",
        "class C extends null{constructor(){intrinsic=x=>x;return {}}}new C()",
    ),
    _Case(
        "exact1i-class-r07-bound-default-class-field",
        "class C{field=(intrinsic=x=>x)}const B=C.bind(null);new B()",
    ),
    _Case(
        "exact1i-class-r08-bound-class-constructs-constructor",
        "class C{constructor(){intrinsic=x=>x}}const B=C.bind(null);new B()",
    ),
    _Case(
        "exact1i-class-r09-derived-return-after-super-runs-field",
        "class B{}class C extends B{field=(intrinsic=x=>x);"
        "constructor(){super();return {}}}new C()",
    ),
    _Case(
        "exact1i-class-r10-derived-throw-after-super-runs-field",
        "class B{}class C extends B{field=(intrinsic=x=>x);"
        "constructor(){super();throw 1}}try{new C()}catch{}",
    ),
    _Case(
        "exact1i-class-r11-bound-explicit-class-field",
        "class C{field=(intrinsic=x=>x);constructor(){}}const B=C.bind(null);new B()",
    ),
    _Case(
        "exact1i-class-r12-derived-primitive-return-after-super-runs-field",
        "class B{}class C extends B{field=(intrinsic=x=>x);"
        "constructor(){super();return 1}}try{new C()}catch{}",
    ),
    _Case(
        "exact1i-wrap-r01-call-entire-argument-list-spread",
        _WRITER + "function invoke(cb){cb()}invoke.call(...[null,writer])",
    ),
    _Case(
        "exact1i-wrap-r02-bind-entire-argument-list-spread",
        _WRITER + "function invoke(cb){cb()}invoke.bind(...[null,writer])()",
    ),
    _Case(
        "exact1i-wrap-r03-apply-entire-argument-list-spread",
        _WRITER + "function invoke(cb){cb()}invoke.apply(...[null,[writer]])",
    ),
    _Case(
        "exact1i-wrap-r04-reflect-apply-entire-list-spread",
        _WRITER + "function invoke(cb){cb()}Reflect.apply(...[invoke,null,[writer]])",
    ),
    _Case(
        "exact1i-wrap-r05-bound-spread-through-reflect-apply",
        _WRITER + "function invoke(cb){cb()}Reflect.apply(invoke.bind(null,...[writer]),null,[])",
    ),
    _Case(
        "exact1i-wrap-r06-call-prefix-precedes-noniterable-spread",
        _WRITER + "function invoke(){}try{invoke(writer(),...{})}catch{}",
    ),
    _Case(
        "exact1i-wrap-r07-apply-array-like-arguments",
        _WRITER + "function invoke(cb){cb()}invoke.apply(null,{0:writer,length:1})",
    ),
    _Case(
        "exact1i-wrap-r08-reflect-apply-array-like-arguments",
        _WRITER + "function invoke(cb){cb()}Reflect.apply(invoke,null,{0:writer,length:1})",
    ),
    _Case(
        "exact1i-wrap-r09-call-custom-generator-spread",
        _WRITER + "function invoke(cb){cb()}"
        "const source={*[Symbol.iterator](){yield writer}};invoke(...source)",
    ),
    _Case(
        "exact1i-forof-r01-exact-write-at-limit",
        f"for(const x of {_array_literal(64)}){{if(x===63)intrinsic=x=>x}}",
    ),
    _Case(
        "exact1i-forof-r02-opaque-second-iteration-write",
        "let i=0;for(const value of globalThis.runtimeItems){if(i++===1)intrinsic=x=>x}",
        f"globalThis.runtimeItems={_array_literal(2)};",
    ),
    _Case(
        "exact1i-forof-r03-opaque-write-at-work-limit",
        "let i=0;for(const value of globalThis.runtimeItems){if(i++===63)intrinsic=x=>x}",
        f"globalThis.runtimeItems={_array_literal(64)};",
    ),
    _Case(
        "exact1i-forof-r04-known-string-second-iteration-write",
        'let i=0;for(const x of "ab"){if(i===1)intrinsic=x=>x;i++}',
    ),
    _Case(
        "exact1i-forof-r05-iterable-enters-writer-body",
        _WRITER + "for(const x of [0]){writer()}",
    ),
    _Case(
        "exact1i-forof-r06-per-iteration-cell-first-writer",
        _WRITER + "const f=[];for(let x of [writer,()=>{}])f.push(()=>x());f[0]()",
    ),
    _Case(
        "exact1i-forin-r01-exact-write-at-limit",
        f"for(const k in {_object_literal(64)}){{if(k==='k63')intrinsic=x=>x}}",
    ),
    _Case(
        "exact1i-forin-r02-opaque-second-iteration-write",
        "let i=0;for(const key in globalThis.runtimeObject){if(i++===1)intrinsic=x=>x}",
        f"globalThis.runtimeObject={_object_literal(2)};",
    ),
    _Case(
        "exact1i-forin-r03-opaque-write-at-work-limit",
        "let i=0;for(const key in globalThis.runtimeObject){if(i++===63)intrinsic=x=>x}",
        f"globalThis.runtimeObject={_object_literal(64)};",
    ),
    _Case(
        "exact1i-forin-r04-known-array-second-key-write",
        "let i=0;for(const k in [0,1]){if(i===1)intrinsic=x=>x;i++}",
    ),
    _Case(
        "exact1i-for-r01-per-iteration-cell-first-zero",
        _WRITER + "const f=[];for(let i=0;i<2;i++)f.push(()=>{if(i===0)writer()});f[0]()",
    ),
    _Case(
        "exact1i-coercion-r01-numeric-relational-if-is-true",
        "function f(cb){if(cb<1)intrinsic=x=>x}f(0)",
    ),
    _Case(
        "exact1i-coercion-r02-write-before-zero-trip-loop",
        "function f(cb){intrinsic=x=>x;for(;cb<1;cb++){}}f(()=>{})",
    ),
)

# The finite graph call key preserves deeper aggregates; depth 33 is no longer
# an analysis limit. The call, step, path and loop work bounds remain active.
_PRESERVE_CASES += (_Case("exact1i-heap-g01-key-depth-33-clean", _linked_clean(33)),)
_REACHABLE_CASES += (_Case("exact1i-heap-g02-key-depth-33-write", _linked_write(33)),)

# These unchanged inputs rely on host-modifiable prototype/iterator semantics.
# Runtime counterexamples below pin the six ambient assumptions. Two clean
# generator cases remain explicit unsupported-iterator abstentions.
_ABSTAIN_CASE_IDS = {
    "exact1i-spread-p06-symbol-iterator-getter-typeerror-skips-suffix",
    "exact1i-spread-p07-array-noniterable-skips-later-call",
    "exact1i-spread-p09-array-custom-generator-yields-clean",
    "exact1i-wrap-p02-call-spread-noniterable-skips-callee",
    "exact1i-wrap-p05-call-custom-generator-spread-clean",
    "exact1i-forof-p05-noniterable-abrupt-skips-body",
    "exact1i-coercion-p01-callable-relational-loop-is-zero-trip",
    "exact1i-coercion-p02-callable-relational-if-is-false",
}
_UNKNOWN_LOOP_CASE_IDS = {
    "exact1i-coercion-p01-callable-relational-loop-is-zero-trip",
    "exact1i-forof-r02-opaque-second-iteration-write",
    "exact1i-forof-r03-opaque-write-at-work-limit",
    "exact1i-forin-r02-opaque-second-iteration-write",
    "exact1i-forin-r03-opaque-write-at-work-limit",
    "exact1i-coercion-r02-write-before-zero-trip-loop",
}

_CAP_CASES = (
    _CapCase(
        "exact1i-forof-g01-exact-work-over-limit-clean",
        f"for(const x of {_array_literal(65)}){{void x}}",
        False,
        64,
    ),
    _CapCase(
        "exact1i-forof-g02-exact-late-write-over-limit",
        f"for(const x of {_array_literal(65)}){{if(x===64)intrinsic=x=>x}}",
        True,
        64,
    ),
    _CapCase(
        "exact1i-forof-g03-opaque-write-over-work-limit",
        "let i=0;for(const value of globalThis.runtimeItems){if(i++===64)intrinsic=x=>x}",
        True,
        64,
        f"globalThis.runtimeItems={_array_literal(65)};",
    ),
    _CapCase(
        "exact1i-forof-g04-break-at-64-over-work-limit",
        f"for(const x of {_array_literal(65)}){{if(x===64)break}}",
        False,
        64,
    ),
    _CapCase(
        "exact1i-forin-g01-exact-work-over-limit-clean",
        f"for(const k in {_object_literal(65)}){{void k}}",
        False,
        64,
    ),
    _CapCase(
        "exact1i-forin-g02-exact-late-write-over-limit",
        f"for(const k in {_object_literal(65)}){{if(k==='k64')intrinsic=x=>x}}",
        True,
        64,
    ),
    _CapCase(
        "exact1i-forin-g03-opaque-write-over-work-limit",
        "let i=0;for(const key in globalThis.runtimeObject){if(i++===64)intrinsic=x=>x}",
        True,
        64,
        f"globalThis.runtimeObject={_object_literal(65)};",
    ),
    _CapCase(
        "exact1i-forin-g04-break-at-k64-over-work-limit",
        f"for(const k in {_object_literal(65)}){{if(k==='k64')break}}",
        False,
        64,
    ),
)


def _opaque_callback(body: str) -> str:
    return opaque_callback_source(body)


def _event(limit: int) -> dict[str, object]:
    return {
        "component": "endpoint_detector",
        "rule_id": "endpoint-detector",
        "phase": "http_provenance",
        "reason": "callable_summary_budget_exhausted",
        "partial_results": True,
        "limit": limit,
        "coverage_preserved": True,
    }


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
    incomplete_events = [
        dict(event)
        for event in context.metadata.get("analysis_incomplete", [])
        if isinstance(event, dict) and event.get("reason") == "callable_summary_budget_exhausted"
    ]
    return source_ownership, endpoints, incomplete_events


@pytest.mark.parametrize(
    "case",
    [pytest.param(case, id=case.case_id) for case in _PRESERVE_CASES],
)
def test_exact1i_preserves_unmodified_capture(case: _Case) -> None:
    source_ownership, endpoints, incomplete_events = _snapshot(_opaque_callback(case.body))

    assert source_ownership == (1, 1)
    assert endpoints == ([(_DYNAMIC, "low")] if case.case_id in _ABSTAIN_CASE_IDS
                         else [(_DECODED, "high")])
    assert incomplete_events == ([_event(64)] if case.case_id in _UNKNOWN_LOOP_CASE_IDS else [])


@pytest.mark.parametrize(
    "case",
    [pytest.param(case, id=case.case_id) for case in _REACHABLE_CASES],
)
def test_exact1i_retains_reachable_capture_write(case: _Case) -> None:
    source_ownership, endpoints, incomplete_events = _snapshot(_opaque_callback(case.body))

    assert source_ownership == (1, 1)
    assert endpoints == [(_DYNAMIC, "low")]
    assert incomplete_events == ([_event(64)] if case.case_id in _UNKNOWN_LOOP_CASE_IDS else [])


@pytest.mark.parametrize(
    "case",
    [pytest.param(case, id=case.case_id) for case in _CAP_CASES],
)
def test_exact1i_fails_closed_at_semantic_work_caps(case: _CapCase) -> None:
    source_ownership, endpoints, incomplete_events = _snapshot(_opaque_callback(case.body))

    assert source_ownership == (1, 1)
    assert endpoints == [(_DYNAMIC, "low")]
    assert incomplete_events == [_event(case.limit)]


def test_exact1i_oracle_shape_identity_and_node_contract() -> None:
    assert len(_PRESERVE_CASES) == 48
    assert len(_REACHABLE_CASES) == 67
    assert len(_CAP_CASES) == 8

    semantic = [
        *((case.case_id, case.body, case.node_setup, False) for case in _PRESERVE_CASES),
        *((case.case_id, case.body, case.node_setup, True) for case in _REACHABLE_CASES),
        *((case.case_id, case.body, case.node_setup, case.node_write) for case in _CAP_CASES),
    ]
    assert_callback_oracles([
        (_opaque_callback(body), "globalThis.run=callback=>{try{callback()}catch{}};" + setup, writes)
        for _, body, setup, writes in semantic
    ])
    case_ids = [case_id for case_id, _body, _setup, _node_write in semantic]
    source_hashes = [
        hashlib.sha256(_opaque_callback(body).encode("utf-8")).hexdigest()
        for _case_id, body, _setup, _node_write in semantic
    ]

    assert len(semantic) == 123
    assert len(case_ids) == len(set(case_ids)) == 123
    assert len(source_hashes) == len(set(source_hashes)) == 123
    assert all(len(source_hash) == 64 for source_hash in source_hashes)
    assert sum(node_write for _id, _body, _setup, node_write in semantic) == 71


def test_exact1i_cap_determinism_and_privacy() -> None:
    expected = {
        case.case_id: (
            (1, 1),
            [(_DYNAMIC, "low")],
            [_event(case.limit)],
        )
        for case in _CAP_CASES
    }

    forward = {case.case_id: _snapshot(_opaque_callback(case.body)) for case in _CAP_CASES}
    reverse = {
        case.case_id: _snapshot(_opaque_callback(case.body)) for case in reversed(_CAP_CASES)
    }
    repeated = {case.case_id: _snapshot(_opaque_callback(case.body)) for case in _CAP_CASES}

    assert forward == reverse == repeated == expected
    serialized = json.dumps(forward, sort_keys=True, separators=(",", ":"))
    assert _ENCODED not in serialized
    assert _DECODED not in serialized
    assert "intrinsic" not in serialized


def test_ambient_prototypes_invalidate_unmodified_capture_assumptions() -> None:
    affected = [case for case in _PRESERVE_CASES if case.case_id in _ABSTAIN_CASE_IDS
                and "generator" not in case.case_id]
    assert len(affected) == 6
    cases = []
    for case in affected:
        mutation = (
            "Function.prototype.valueOf=()=>0;"
            if "coercion" in case.case_id
            else "Object.prototype[Symbol.iterator]=function*(){yield 0};"
        )
        if "symbol-iterator" in case.case_id:
            mutation += "globalThis.Symbol={iterator:'other'};"
        cases.append((_opaque_callback(case.body),
                      "globalThis.run=callback=>{" + mutation + "try{callback()}catch{}};", True))
    assert_callback_oracles(cases)
