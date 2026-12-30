"""Common code shapes after which a real request must stay in the results.

A statement the analysis wrongly calls "never completes" hides every request behind it, without any
sign in the report. Each live source below sends the request in Node (`requests_in_node`), and each
dead one does not; the detector must agree.
"""

from __future__ import annotations

import pytest

from tests.fixtures.node_requests import requests_in_node
from tests.fixtures.wpa_lane_support import analyze

KEEP = "/api/keep"

# Pending, settled and possibly failing promises.
PROMISES = [
    'async function f(){await new Promise(r=>setTimeout(r,100));fetch("/api/keep")} f();',
    'const sleep=ms=>new Promise(r=>setTimeout(r,ms));async function f(){await sleep(9);fetch("/api/keep")} f();',
    'class A{async f(){await new Promise(r=>setTimeout(r,100));fetch("/api/keep")}} new A().f();',
    'btn.onclick=async()=>{await new Promise(r=>setTimeout(r,100));fetch("/api/keep")};',
    '(async()=>{await new Promise(requestAnimationFrame);fetch("/api/keep")})();',
    'new Promise(r=>r()).then(()=>{fetch("/api/keep")});',
    'function f(p){new Promise(r=>{r(p)}).then(()=>{fetch("/api/keep")})} f(q);',
    'function f(p){new Promise(r=>{p.m();r(1)}).then(()=>{fetch("/api/keep")})} f(q);',
    'function f(p){new Promise((r,j)=>{p.on("x",r);p.on("e",j)}).then(()=>{fetch("/api/keep")})} f(q);',
    'function load(){return new Promise((r,j)=>{const s=document.createElement("script");s.onload=r;s.onerror=j;'
    'document.head.appendChild(s)})} load().then(()=>{fetch("/api/keep",{method:"POST"})});',
    'new Promise(function(r){document.addEventListener("DOMContentLoaded",r)}).then(function(){fetch("/api/keep")});',
    'new Promise(function(){setTimeout(arguments[0],5)}).then(()=>{fetch("/api/keep")});',
    'new Promise(function(){g.apply(null,arguments)}).then(()=>{fetch("/api/keep")});',
    'new Promise((...a)=>{setTimeout(a[0],5)}).then(()=>{fetch("/api/keep")});',
    'function ex(r){setTimeout(r,5)} new Promise(ex).then(()=>{fetch("/api/keep")});',
    'new Promise(ext).then(()=>{fetch("/api/keep")});',
    'let done;const p=new Promise(r=>{done=r});done();p.then(()=>{fetch("/api/keep")});',
    'new Promise(r=>setTimeout(r,1)).finally(()=>{fetch("/api/keep")});',
    'Promise.resolve().then(()=>new Promise(r=>setTimeout(r,5))).then(()=>{fetch("/api/keep")});',
    'fetch("/api/a").then(r=>new Promise(q=>q(r))).then(()=>{fetch("/api/keep")});',
    '(async()=>{const [a]=await Promise.all([new Promise(r=>{img.onload=r}),g()]);fetch("/api/keep")})();',
    '(async()=>{for(let i=0;i<3;i++){await new Promise(r=>setTimeout(r,9));const r=await fetch("/api/keep");'
    'if(r.ok)return r}})();',
    'new Promise((r,j)=>{x?r(1):j(2)}).then(()=>{fetch("/api/keep")});',
    'new Promise((r,j)=>{x?j(1):r(2)}).catch(()=>{fetch("/api/keep")});',
    'new Promise(()=>{if(x)throw 1}).catch(()=>{fetch("/api/keep")});',
    'new Promise((r,j)=>{setTimeout(j,1)}).catch(()=>{fetch("/api/keep")});',
    'new Promise(()=>{throw 1}).catch(()=>{fetch("/api/keep")});',
    'function f(p){Promise.resolve(p).catch(()=>{fetch("/api/keep")})} f(Promise.reject(1));',
    'function f(p){Promise.resolve(p).then(z,()=>{fetch("/api/keep")})} f(Promise.reject(1));',
    'function f(p){new Promise(r=>{r(p)}).catch(()=>{fetch("/api/keep")})} f(Promise.reject(1));',
    'function f(g){Promise.resolve(1).then(()=>g()).catch(()=>{fetch("/api/keep")})} f(()=>Promise.reject(1));',
]

# Names whose value the analysis cannot spell are not `undefined`.
BINDINGS = [
    'async function load(){let [a,b]=await Promise.all([x(),y()]);a.json();await fetch("/api/keep")} load();',
    'function f(e){let{a:t,...r}=e;r.go();fetch("/api/keep")} f({a:1,go(){}});',
    'function f(e){var [a=1,,b]=e;b.go();fetch("/api/keep")} f([1,2,{go(){}}]);',
    'function f(e){for(let t of e){t.abort();fetch("/api/keep")}} f([q]);',
    'function f(e){for(var k in e){k.trim();fetch("/api/keep")}} f({k:1});',
    'function f(a,b={}){var a;a.go();fetch("/api/keep")} f(q);',
    'function f(o){var t;for(var i=0;i<2;i++){if(t){t.abort();fetch("/api/keep")}t=g()}} f();',
    'function f(){let b=new B();fetch("/api/keep")}class B{} f();',
    '!function(){class A{go(){g.x();fetch("/api/keep")}}const g=n(1);new A().go()}();',
    '!function(){class A{go(){g.x();fetch("/api/keep")}}const g=n(1);e.x=A}();',
    'function h(a){const f=a.x();if(!f)return;fetch("/api/keep/"+f)} e.onclick=function(u){h(u)};',
]

# State another member, iteration or callee may have changed.
STATE = [
    'class P{#a;get a(){return this.#a}load(x){this.#a=x;fetch("/api/keep")}} new P().load("1");',
    'class Q{constructor(){this.closed=false} async send(){if(this.closed)return;const r=await fetch("/api/keep");'
    'return r.json()} close(){this.closed=true}} new Q().send();',
    'class Q{constructor(){this.closed=false} async send(){if(this.closed)return;const r=await fetch("/api/keep");'
    'return r.json()} close(){this.closed=true}} e.Q=Q;',
    'function flush(m){var r=[];for(var i=0;i<m.length;i++){r.push(m[i])} if(!r.length)return;'
    'fetch("/api/keep",{method:"POST",body:JSON.stringify(r)})} flush([1]);',
    'function s(m){const r=[];r.push(...m);if(!r.length)return;fetch("/api/keep")} s([1]);',
    'function s(m){let q="";for(const k in m){q+=k+"="+m[k]+"&"} if(!q)return;fetch("/api/keep?"+q)} s({a:1});',
]

# Code that really never runs stays out of the results.
DEAD = [
    'new Promise(()=>{}).then(()=>{fetch("/api/keep")});',
    '(async()=>{await new Promise(()=>{});fetch("/api/keep")})();',
    'new Promise(()=>{throw 1}).then(()=>{fetch("/api/keep")});',
    'new Promise(()=>{if(x)throw 1;throw 2}).then(()=>{fetch("/api/keep")});',
    'Promise.reject(1).then(()=>{fetch("/api/keep")});',
    'Promise.resolve(1).then(z,()=>{fetch("/api/keep")});',
    '!function(){new B();class B{} fetch("/api/keep")}();',
    '!function(){class B{} B();fetch("/api/keep")}();',
    '!function(){"use strict";const a={get x(){return 1}};a.x=2;fetch("/api/keep")}();',
    '!function(){var a;a();fetch("/api/keep")}();',
    '!function(){let a;a.go();fetch("/api/keep")}();',
    # Every branch leaves the function or the loop.
    'function f(a){if(a){return 1}else{return 2}fetch("/api/keep")} f(1);f(0);',
    'function f(a){if(a===1){return 1}else if(a){return 2}else{throw 3}fetch("/api/keep")} f(1);f(2);',
    'function f(a){try{return a()}catch(e){return 1}fetch("/api/keep")} f(1);',
    'function f(a){try{a()}finally{return}fetch("/api/keep")} f(1);',
    'function f(a){for(const i of a){if(i){break}else{continue}fetch("/api/keep")}} f([0,1]);',
    'function f(){{return}fetch("/api/keep")} f();',
]
# One path runs what follows.
PASSABLE = [
    'function f(a){q:if(a){break q}else{return}fetch("/api/keep")} f(1);',
    'function f(a){try{return a()}catch(e){}fetch("/api/keep")} f(1);',
    'function f(a){if(a){return}else if(a===1){return}fetch("/api/keep")} f(0);',
    'function f(a){switch(a){case 1:{break}default:return}fetch("/api/keep")} f(1);',
    'function f(a){while(a){if(a){break}else{return}}fetch("/api/keep")} f(1);',
    'function f(a){if(a)return h();else return 2;function h(){return fetch("/api/keep")}} f(1);',
]

# Live sources whose request needs a caller the source does not hold.
_NOT_OBSERVED = {
    '!function(){class A{go(){g.x();fetch("/api/keep")}}const g=n(1);e.x=A}();',
    STATE[2],
}


def _requests(source: str) -> list[str]:
    results, _context = analyze(source, file_url="https://app.example/a.js")
    return [item.extracted_value for item in results if item.value_type == "api_endpoint"]


@pytest.mark.parametrize("source", [*PROMISES, *BINDINGS, *STATE, *PASSABLE])
def test_a_request_behind_a_completing_statement_is_reported(source: str) -> None:
    assert any(value.startswith(KEEP) for value in _requests(source)), source


@pytest.mark.parametrize("source", DEAD)
def test_a_request_behind_a_statement_that_never_completes_is_not_reported(source: str) -> None:
    assert _requests(source) == []


def test_the_examples_behave_that_way_in_node() -> None:
    live = [*PROMISES, *BINDINGS, *STATE, *PASSABLE]
    observed = requests_in_node([*live, *DEAD])
    silent = {source for source, rows in zip(live, observed[:len(live)], strict=True) if not any(KEEP in url for _, url, _ in rows)}
    assert silent == _NOT_OBSERVED
    assert not any(observed[len(live):])


def test_the_order_of_uncalled_methods_does_not_change_the_result() -> None:
    # Method names carry line and column; an added comment must not decide which one runs first.
    source = STATE[2]
    assert _requests(source) == _requests("/*" + "x" * 90 + "*/" + source) == [KEEP]


@pytest.mark.parametrize(
    ("source", "expected"),
    [
        ('var q="/api";for(var k in {a:1,b:2}){q+="/"+k}fetch(q+"/keep");', ["/api/a/b/keep"]),
        ('var q="/api/keep";for(var i in {b:1,2:1,1:1})q+="/"+i;fetch(q);', ["/api/keep/1/2/b"]),
        ('var q="/api";for(var k in {}){q+="/"+k}fetch(q+"/keep");', ["/api/keep"]),
        ('var u={a:"/api/a",b:"/api/keep"};for(const i in u)fetch(u[i]);', ["/api/a", "/api/keep"]),
        ('var u=["/api/a","/api/keep"];for(var i in u){fetch(u[i])}', ["/api/a", "/api/keep"]),
        ('var o={a:1,b:2},q="/api/keep";delete o.a;for(var i in o)q+="/"+i;fetch(q);', ["/api/keep/b"]),
        ('for(var i in {a:1,b:1}){fetch("/api/keep/"+i);break}', ["/api/keep/a"]),
        ('var i;for(i in {a:1,b:1});fetch("/api/keep/"+i);', ["/api/keep/b"]),
        ('class U{#url="/api/a";url="/api/b";go(){fetch(this.#url)}} new U().go();', ["/api/a"]),
    ],
)
def test_known_keys_and_private_names_give_the_exact_url(source: str, expected: list[str]) -> None:
    assert _requests(source) == expected
    assert [url for _, url, _ in requests_in_node([source])[0]] == expected


@pytest.mark.parametrize(
    "source",
    [
        'function s(p){var q="";for(var k in p){q+="&"+k+"="+p[k]} fetch("/api/keep?a=1"+q)}',
        'var q="";for(var k in o){q+="&"+k} fetch("/api/keep?a=1"+q);',
        "var q='';for(var k in {" + ",".join(f"k{i}:1" for i in range(80)) + "}){q+='&'+k} fetch('/api/keep?a=1'+q);",
    ],
)
def test_text_added_in_a_loop_over_unlisted_keys_is_a_placeholder(source: str) -> None:
    # The value without the loop's text is a URL the script never requests.
    assert _requests(source) == ["/api/keep?a=1${...}"]


@pytest.mark.parametrize(
    "source",
    [
        'function f(m){var r=[];r.push("a","b");fetch("/api/keep",{method:"POST",body:JSON.stringify({ids:r})})} f();',
        'function f(m){var r=[];m.forEach(function(x){r.push(x.id)});axios.post("/api/keep",{ids:r})} f([{id:1}]);',
        'function f(m){var r=[];r.unshift(m);axios.post("/api/keep",{ids:r})} f(1);',
        'function f(m){var r=[];r.splice(0,0,m);axios.post("/api/keep",{ids:r})} f(1);',
    ],
)
def test_an_array_filled_by_a_method_is_never_an_empty_body(source: str) -> None:
    results, _context = analyze(source, file_url="https://app.example/a.js")
    (request,) = [item for item in results if item.value_type == "api_endpoint"]
    body = request.metadata["request_reconstruction"]["body"]
    assert body["text"] == '{"ids":"{{r}}"}'
    ((_, _, sent),) = requests_in_node([source])[0]
    assert sent is not None and '"ids":[]' not in sent


@pytest.mark.parametrize(("source", "expected"), [
    (
        'function fill(a,b){a.forEach(x=>b.push(x.id))}function f(m){var r=[];fill(m,r);axios.post("/api/keep",{ids:r})}'
        ' f([{id:1}]);',
        '{"ids":"{{r}}"}',
    ),
    ('function add(o){o.a=1}function f(){var r={};add(r);axios.post("/api/keep",r)} f();', '{"a":1}'),
    ('function add(o){o.a=1}function f(){var r={};add(r);axios.post("/api/keep",{q:r})} f();', '{"q":{"a":1}}'),
    ('function f(){var r={};g(r);axios.post("/api/keep",{q:r},r.a=1)} f();', '{"q":"{{r}}"}'),
    ('function f(m){var r={b:1};_.merge(r,m);axios.post("/api/keep",r)} f({c:2});', "{{r}}"),
])
def test_an_object_that_a_function_fills_is_never_an_empty_body(source: str, expected: str) -> None:
    results, _context = analyze(source, file_url="https://app.example/a.js")
    (request,) = [item for item in results if item.value_type == "api_endpoint"]
    assert request.metadata["request_reconstruction"]["body"]["text"] == expected
    ((_, _, sent),) = requests_in_node(["var _={merge:Object.assign};" + source])[0]
    assert sent is not None and "{}" not in sent and "[]" not in sent


@pytest.mark.parametrize(("source", "expected"), [
    # The call that sends the request, and one that runs after it, fill nothing.
    ('function send(u,d){axios.post(u,d)}function f(){var d={};send("/api/keep",d)} f();', "{}"),
    ('function f(){var r=[];axios.post("/api/keep",{ids:r});g(r)} f();', '{"ids":[]}'),
])
def test_an_empty_object_that_nothing_fills_is_sent_empty(source: str, expected: str) -> None:
    results, _context = analyze(source, file_url="https://app.example/a.js")
    (request,) = [item for item in results if item.value_type == "api_endpoint"]
    assert request.metadata["request_reconstruction"]["body"]["text"] == expected


def test_an_array_that_is_only_read_keeps_its_value() -> None:
    results, _context = analyze(
        'function f(){var r=["a"];r.map(String);r.slice(0);axios.post("/api/keep",{ids:r})} f();',
        file_url="https://app.example/a.js",
    )
    (request,) = [item for item in results if item.value_type == "api_endpoint"]
    assert request.metadata["request_reconstruction"]["body"]["text"] == '{"ids":["a"]}'
