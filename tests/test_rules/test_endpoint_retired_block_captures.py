"""Closed block cells retain their final value only when no closure can rebind them."""

from __future__ import annotations

import json
import subprocess

import pytest

from bundleInspector.rules.detectors import endpoints as endpoint_module
from tests.test_rules.test_endpoint_capture_runtime_authority import _scanner_snapshot

_EXACT = {
    "late-const": ('let f;{f=()=>fetch(x);const x="/late"}f();', ("/late",)),
    "late-let": ('let f;{f=()=>fetch(x);let x="/late"}f();', ("/late",)),
    "final-let": ('let f;{let x="/stale";f=()=>fetch(x);x="/after"}f();', ("/after",)),
    "two-readers": (
        'let f,g;{let x="/stale";f=()=>fetch(x);g=()=>fetch(x+"/g");x="/after"}f();g();',
        ("/after", "/after/g"),
    ),
    "late-generator": (
        'let g;{g=function*(){yield 0;fetch(x)};let x="/late"}const it=g();it.next();it.next();',
        ("/late",),
    ),
    "aggregate": ('let box;{let x="/after";box={a:[()=>fetch(x)]}}box.a[0]();', ("/after",)),
    "caller-shadow": ('let f;{let x="/after";f=()=>fetch(x)}{let x="/wrong";f()}', ("/after",)),
    "nested-owner": (
        'let f;{const x="/wrong";{let x="/after";f=()=>fetch(x)}}f();', ("/after",),
    ),
    "uninitialized": (
        'let f;try{{f=()=>fetch(x);throw 1;let x="/dead"}}catch{}try{f()}catch{}', (),
    ),
    "returned": ('function make(){{let x="/after";return ()=>fetch(x)}}make()();', ("/after",)),
    "thrown": ('try{{let x="/after";throw ()=>fetch(x)}}catch(f){f()}', ("/after",)),
    "heap-alias": (
        'const box={url:"/stale"};let f;{const alias=box;f=()=>fetch(alias.url)}box.url="/after";f();',
        ("/after",),
    ),
    "loop-instances": (
        'const out=[];for(let i=0;i<2;i++){let x="/p"+i;out.push(()=>fetch(x))}out[0]();out[1]();',
        ("/p0", "/p1"),
    ),
    "recursive-reader": (
        'let f;{let x="/after";function read(n){if(n)return read(n-1);fetch(x)}f=read}f(2);',
        ("/after",),
    ),
    "recursive-writer-live": (
        'let x="/stale";function put(n){if(n)return put(n-1);x="/after"}put(2);fetch(x);',
        ("/after",),
    ),
}

_WRITABLE = {
    "sibling-writer": (
        'let f,set;{let x="/stale";f=()=>fetch(x);set=()=>{x="/after"}}set();f();', ("/after",),
    ),
    "same-writer": ('let f;{let x="/stale";f=()=>{x="/after";fetch(x)}}f();', ("/after",)),
    "nested-writer": (
        'let f,set;{let x="/stale";f=()=>fetch(x);set=()=>()=>{x="/after"}}set()();f();', ("/after",),
    ),
    "destructure-writer": (
        'let f,set;{let x="/stale";f=()=>fetch(x);set=()=>{[x]=["/after"]}}set();f();', ("/after",),
    ),
    "eval-writer": (
        'let f,set;{let x="/stale";f=()=>fetch(x);set=()=>eval("x=\'/after\'")}set();f();', ("/after",),
    ),
    "getter-writer": (
        'let f,box;{let x="/stale";f=()=>fetch(x);box={get value(){x="/after"}}}box.value;f();',
        ("/after",),
    ),
    "prefix-before-missing-cell": (
        'let f,set;{let x="/stale";f=()=>{fetch("/prefix");fetch(x)};set=()=>{x="/after"}}set();f();',
        ("/prefix", "/after"),
    ),
}


@pytest.mark.parametrize("name", _EXACT)
def test_retired_readonly_cell_uses_final_path_value(name: str) -> None:
    source, expected = _EXACT[name]
    endpoints, events = _scanner_snapshot(source)
    assert endpoints == tuple(sorted((value, "high") for value in expected))
    assert events == ()


@pytest.mark.parametrize("name", _WRITABLE)
def test_future_writable_capture_never_restores_stale_value(name: str) -> None:
    endpoints, _events = _scanner_snapshot(_WRITABLE[name][0])
    assert ("/stale", "high") not in endpoints


def test_unavailable_body_preserves_its_completed_prefix() -> None:
    endpoints, events = _scanner_snapshot(_WRITABLE["prefix-before-missing-cell"][0])
    assert endpoints == (("/prefix", "high"),)
    assert events


def test_recursive_budget_does_not_keep_pre_call_state(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(endpoint_module, "_MAX_RESOLVE_DEPTH", 3)
    source = 'const send=fetch;let x="/stale";function put(n){if(n)return put(n-1);x="/after"}put(5);send(x);'
    endpoints, events = _scanner_snapshot(source)
    assert ("/stale", "high") not in endpoints
    assert any(event["reason"] == "resolver_budget_exhausted" for event in events)


def test_authored_retirement_cases_match_node() -> None:
    cases = {**_EXACT, **_WRITABLE}
    script = """
const vm=require('node:vm'),fs=require('node:fs'),out={};
for(const [name,source] of Object.entries(JSON.parse(fs.readFileSync(0,'utf8')))){
 const values=[];vm.runInNewContext(source,{fetch:x=>values.push(x)},{timeout:1000});out[name]=values;
}process.stdout.write(JSON.stringify(out));
"""
    done = subprocess.run(
        ["node", "-e", script], input=json.dumps({name: case[0] for name, case in cases.items()}),
        capture_output=True, text=True, check=True, timeout=10,
    )
    assert json.loads(done.stdout) == {name: list(case[1]) for name, case in cases.items()}
