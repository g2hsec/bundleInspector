"""Exact bound decoder identity survives immutable aliases and active branches."""

from __future__ import annotations

import pytest

from tests.test_detection_quality.test_static_atob_reflect_prebind_ownership import (
    BOUND,
    OLD,
    _snapshot,
)


@pytest.mark.parametrize("reverse", [False, True])
@pytest.mark.parametrize("suffix", [
    "const a=decode,b=a;fetch(b());",
    "fetch((0,decode)());",
    "if(true){fetch(decode())}",
    "if(false){}else{fetch(decode())}",
    "true&&fetch(decode());",
    "false||fetch(decode());",
    "true?fetch(decode()):void 0;",
    "const reflectApply=Reflect.apply;fetch(reflectApply(decode,null,[]));",
    "function run(fn){return fn()}fetch(run(decode));",
    "const run=fn=>fn();fetch(run(decode));",
    "function run(fn){const call=fn;return call()}fetch(run(decode));",
])
def test_exact_bound_alias_consumption_is_not_a_raw_secret(suffix, reverse):
    assert _snapshot(BOUND + suffix, reverse) == (["/api/admin-export"], ["/api/admin-export"], [])


@pytest.mark.parametrize("reverse", [False, True])
@pytest.mark.parametrize("suffix", [
    "let a=decode;fetch(a());",
    "const a=decode;globalThis.pick&&fetch(a());",
    "if(false){fetch(decode())}",
    "const a=()=>'/api/custom';fetch(a());",
    "fetch((globalThis.effect(),decode)());",
    "const reflectApply=(_fn,_receiver,args)=>args[0];fetch(reflectApply(decode,null,[]));",
    "const Reflect={apply:()=>'/api/custom'};const reflectApply=Reflect.apply;fetch(reflectApply(decode,null,[]));",
    "function run(fn){return fn()}fetch(run(decode));run(()=>'/api/custom');",
    "function run(fn){fn=()=>'/api/custom';return fn()}fetch(run(decode));",
    "function run(fn){arguments[0]=()=>'/api/custom';return fn()}fetch(run(decode));",
    "function run(fn){globalThis.saved=fn;return fn()}fetch(run(decode));",
    "function run(fn){return ()=>fn()}fetch(run(decode)());",
])
def test_unproven_bound_alias_consumption_keeps_the_raw_candidate(suffix, reverse):
    assert _snapshot(BOUND + suffix, reverse)[2] == [OLD]


@pytest.mark.parametrize("reverse", [False, True])
def test_sequence_native_receiver_keeps_its_exact_capture(reverse):
    source = BOUND.replace(".bind(atob,", ".bind((0,atob),") + "fetch(decode());"
    assert _snapshot(source, reverse) == (["/api/admin-export"], ["/api/admin-export"], [])
