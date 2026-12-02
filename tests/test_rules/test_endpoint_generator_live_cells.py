"""A suspended generator keeps live cells and object aliases across resumptions."""

from __future__ import annotations

import json
import subprocess

import pytest

from tests.test_rules.test_endpoint_capture_runtime_authority import _scanner_snapshot

_CASES = {
    "before-first-next": (
        'let x="/old";function* g(){fetch(x)}const it=g();x="/new";it.next();',
        ("/new",),
    ),
    "between-next": (
        'let x="/old";function* g(){yield 0;fetch(x)}const it=g();it.next();x="/new";it.next();',
        ("/new",),
    ),
    "writeback": (
        'let x="/old";function* g(){x="/new";yield 0}const it=g();it.next();fetch(x);',
        ("/new",),
    ),
    "local-persists": (
        'function* g(){let x="/one";yield 0;x="/two";yield 0;fetch(x)}'
        'const it=g();it.next();it.next();it.next();',
        ("/two",),
    ),
    "local-alias": (
        'const box={url:"/old"};function* g(){const alias=box;yield 0;fetch(alias.url)}'
        'const it=g();it.next();box.url="/new";it.next();',
        ("/new",),
    ),
    "parameter-alias": (
        'const box={url:"/old"};function* g(p){yield 0;fetch(p.url)}'
        'const it=g(box);it.next();box.url="/new";it.next();',
        ("/new",),
    ),
    "parameter-alias-before-next": (
        'const box={url:"/old"};function* g(p){fetch(p.url)}'
        'const it=g(box);box.url="/new";it.next();',
        ("/new",),
    ),
    "parameter-getter-once": (
        'let n=0;const box={get url(){n++;return "/value"}};'
        'function* g({url}){yield 0;fetch(url)}const it=g(box);'
        'it.next();it.next();if(n===1)fetch("/once");else fetch("/twice");',
        ("/value", "/once"),
    ),
    "callback-writeback": (
        'let x="/old";function put(){x="/new"}function* g(){put();yield 0}'
        'const it=g();it.next();fetch(x);',
        ("/new",),
    ),
    "finally-writeback": (
        'let x="/old";function* g(){try{yield 0}finally{x="/new"}}'
        'const it=g();it.next();it.return();fetch(x);',
        ("/new",),
    ),
    "shadowed-caller": (
        'let x="/outer";function* g(){yield 0;fetch(x)}const it=g();it.next();'
        '{let x="/wrong";it.next()}',
        ("/outer",),
    ),
    "two-instances": (
        'function* g(x){yield 0;fetch(x)}const a=g("/a"),b=g("/b");'
        'a.next();b.next();b.next();a.next();',
        ("/b", "/a"),
    ),
    "parameter-primitive-snapshot": (
        'let x="/argument";function* g(p){yield 0;fetch(p)}const it=g(x);'
        'x="/changed";it.next();it.next();',
        ("/argument",),
    ),
    "local-alias-after-rebind": (
        'let box={url:"/old-object"};function* g(){const alias=box;yield 0;fetch(alias.url)}'
        'const it=g();it.next();box={url:"/new-object"};it.next();',
        ("/old-object",),
    ),
    "parameter-default-once": (
        'let n=0;function make(){n++;return "/value"}function* g(p=make()){yield 0;fetch(p)}'
        'const it=g();if(n===1)fetch("/created");it.next();it.next();'
        'if(n===1)fetch("/once");else fetch("/twice");',
        ("/created", "/value", "/once"),
    ),
    "throw-writeback": (
        'let x="/old";function* g(){x="/new";throw 1}const it=g();'
        'try{it.next()}catch{}fetch(x);',
        ("/new",),
    ),
    "throw-expression-writeback": (
        'let x="/old";function boom(){x="/new";throw 1}function* g(){yield boom()}'
        'const it=g();try{it.next()}catch{}fetch(x);',
        ("/new",),
    ),
    "finally-throw-writeback": (
        'let x="/old";function* g(){try{yield 0}finally{x="/new";throw 1}}'
        'const it=g();it.next();try{it.return()}catch{}fetch(x);',
        ("/new",),
    ),
    "spread-writeback": (
        'let x="/old";function* g(){x="/new";yield 0}const it=g();[...it];fetch(x);',
        ("/new",),
    ),
    "for-of-writeback": (
        'let x="/old";function* g(){x="/new";yield 0}const it=g();for(const p of it){}fetch(x);',
        ("/new",),
    ),
    "for-of-interleaved": (
        'let x="/before";function* g(){yield "/first";fetch(x);yield "/second"}'
        'for(const p of g()){fetch(p);x="/after"}',
        ("/first", "/after", "/second"),
    ),
    "for-of-break-close": (
        'function* g(){try{yield "/first";fetch("/dead")}finally{fetch("/closed")}}'
        'for(const p of g()){fetch(p);break}',
        ("/first", "/closed"),
    ),
    "for-of-continue": (
        'function* g(){yield "/first";yield "/second"}'
        'for(const p of g()){if(p==="/first")continue;fetch(p)}',
        ("/second",),
    ),
    "for-of-return-close": (
        'function* g(){try{yield 1;fetch("/dead")}finally{fetch("/closed")}}'
        'function run(){for(const p of g()){return "/returned"}}fetch(run());',
        ("/closed", "/returned"),
    ),
    "for-of-throw-precedence": (
        'function* g(){try{yield 1}finally{throw "/close-error"}}'
        'try{for(const p of g()){throw "/body-error"}}catch(e){fetch(e)}',
        ("/body-error",),
    ),
    "for-of-close-error": (
        'function* g(){try{yield 1}finally{throw "/close-error"}}'
        'try{for(const p of g()){break}}catch(e){fetch(e)}',
        ("/close-error",),
    ),
    "yielded-heap-writer": (
        'function* g(){const box={url:"/stale"};yield ()=>{box.url="/after"};fetch(box.url)}'
        'const it=g();const set=it.next().value;set();it.next();',
        ("/after",),
    ),
    "yielded-heap-reader-return": (
        'function* g(){const box={url:"/stale"};yield ()=>box;fetch(box.url)}'
        'const it=g();const get=it.next().value;get().url="/after";it.next();',
        ("/after",),
    ),
    "yielded-readonly-scalar": (
        'function* g(){const x="/safe";yield ()=>x;fetch(x)}'
        'const it=g();const get=it.next().value;get();it.next();',
        ("/safe",),
    ),
}


@pytest.mark.parametrize("name", _CASES)
def test_generator_keeps_runtime_cell_and_alias_ownership(name: str) -> None:
    source, expected = _CASES[name]
    endpoints, events = _scanner_snapshot(source)
    assert endpoints == tuple(sorted((value, "high") for value in expected))
    assert events == ()


def test_authored_generator_cases_match_node() -> None:
    script = """
const vm=require('node:vm'),fs=require('node:fs'),out={};
for(const [name,source] of Object.entries(JSON.parse(fs.readFileSync(0,'utf8')))){
 const values=[];vm.runInNewContext(source,{fetch:x=>values.push(x)},{timeout:1000});out[name]=values;
}process.stdout.write(JSON.stringify(out));
"""
    done = subprocess.run(
        ["node", "-e", script], input=json.dumps({name: case[0] for name, case in _CASES.items()}),
        capture_output=True, text=True, check=True, timeout=10,
    )
    assert json.loads(done.stdout) == {name: list(case[1]) for name, case in _CASES.items()}


@pytest.mark.parametrize("source", [
    'function make(){let x="/stale";function* g(){yield 0;fetch(x)}return {it:g(),set(){x="/after"}}}'
    'const box=make();box.it.next();box.set();box.it.next();',
    'function* g(){let x="/stale";yield ()=>{x="/after"};fetch(x)}'
    'const it=g();const set=it.next().value;set();it.next();',
    'const send=fetch;let x="/stale";function* g(){while(true){x="/after";yield 1;break}}'
    'for(const p of g()){}send(x);',
    'const send=fetch;let x="/stale";function* g(){while(true){x="/after";yield 1;break}}'
    'g().next();send(x);',
])
def test_unavailable_mutable_capture_cannot_restore_a_stale_path(source: str) -> None:
    endpoints, events = _scanner_snapshot(source)
    assert ("/stale", "high") not in endpoints
    assert events
