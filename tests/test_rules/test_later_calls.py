"""Requests that only a later call of a function sends, with arguments the first one did not have.

`onTab("home"); tabs.on("change", onTab)`: the file calls the function with one value, the page
calls it again with others. Reading the function with the first value alone proved the branches of
the others unreachable. Each source below is run in Node with the event the page fires.
"""

from __future__ import annotations

from typing import Any

import pytest

from tests.fixtures.node_requests import requests_in_node
from tests.fixtures.wpa_lane_support import analyze

KEEP = "/api/keep"

# The code a function runs with `t`: only "orders" sends the request.
BRANCHES = [
    't==="orders"&&fetch("/api/keep")',
    'if(t==="orders")return fetch("/api/keep");noop()',
    'if(t!=="orders")return;const u="/api/keep";fetch(u)',
    't!=="orders"?noop():fetch("/api/keep")',
    'switch(t){case"orders":fetch("/api/keep");break;case"home":noop()}',
    'const k=String(t).trim();if(k==="orders"){noop();fetch("/api/keep")}',
    'const r={orders(){fetch("/api/keep")},home(){}};r[t]()',
    'try{if(t!=="orders")throw 1;fetch("/api/keep")}catch(e){}',
    'for(const c of t==="orders"?[1]:[]){fetch("/api/keep")}',
]
# How the program defines the function, calls it with "home" and lets the page call it again. The
# page calls every handler with "orders", on an object whose `id` is "orders".
CALLS = {
    "handler": 'function go(t){@}go("home");btn.onclick=go',
    "listener": 'const go=t=>{@};go("home");tabs.on("change",go)',
    "async": 'async function go(t){@}go("home");tabs.on("change",go)',
    "argument": 'function go(t){@}go("home");btn.onclick=function(){go("orders")}',
    "receiver": 'function go(t){@}go("home");btn.onclick=function(){go(this.id)}',
    "registered": 'function go(t){@}function on(e){go(e)}function init(){go("home");btn.onclick=on}init()',
    "inner": 'function run(t){@}function go(t){run(t)}go("home");tabs.on("change",t=>go(t))',
    "object": 'const o={go(t){@}};o.go("home");btn.onclick=()=>o.go("orders")',
    "own": 'const app={init(){this.go("home");btn.onclick=()=>this.go("orders")},go(t){@}};app.init()',
    "self": 'const app={init(){var s=this;s.go("home");btn.onclick=function(){s.go("orders")}},go(t){@}};app.init()',
    "class": 'class A{go(t){@}}const a=new A;a.go("home");btn.onclick=()=>a.go("orders")',
    "static": 'class A{static go(t){@}}A.go("home");btn.onclick=()=>A.go("orders")',
    "bound": 'class A{constructor(){this.go("home");btn.onclick=this.on.bind(this)}on(t){this.go(t)}go(t){@}}new A',
    "prototype": 'function A(){}A.prototype.go=function(t){@};var a=new A;a.go("home");btn.onclick=function(t){a.go(t)}',
    "extended": 'function A(){}Object.assign(A.prototype,{go(t){@}});const a=new A;a.go("home");tabs.on("x",t=>a.go(t))',
    "made": 'function make(){return{go(t){@}}}const a=make();a.go("home");btn.onclick=()=>a.go("orders")',
    "constructed": 'class A{constructor(t){this.t=t;this.run()}run(){const t=this.t;@}}new A("home");btn.onclick=()=>new A("orders")',
    "options": 'function go(o){const t=o&&o.t;@}go({t:"home"});btn.onclick=()=>go({t:"orders"})',
    "published": 'function go(t){@}go("home");window.api={go}',
    "timer": 'function go(t){@}go("home");setTimeout(go,5,"orders")',
    "each": 'function go(t){@}go("home");tabs.each(go)',
}
FORMS = {
    "program": "{};",
    "function": "(function(){{{}}})();",
    "module": "(self.webpackChunk=self.webpackChunk||[]).push([[1],{{10:(e,x,r)=>{{{}}}}}]);",
}
EXPORTED = [
    'function f(a){if(a==="orders")fetch("/api/keep")}f("home");export{f};',
    'export function f(a){if(a==="orders")fetch("/api/keep")}f("home");',
    'export const f=a=>{if(a==="orders")fetch("/api/keep")};f("home");',
    'export const o={f(a){if(a==="orders")fetch("/api/keep")}};o.f("home");',
    'export class A{f(a){if(a==="orders")fetch("/api/keep")}}new A().f("home");',
    'function f(a){if(a==="orders")fetch("/api/keep")}f("home");export default f;',
    'function f(a){if(a==="orders")fetch("/api/keep")}f("home");export default{methods:{f}};',
    'function f(a){if(a==="orders")fetch("/api/keep")}f("home");module.exports={f};',
]
# The first call finds a state that skips the request; the program or a handler changes it afterwards.
STATES = [
    '(function(){class A{constructor(){this.t=null}set(v){this.t=v}load(){if(!this.t)return;fetch("/api/keep")}}const a=new A;a.load();btn.onclick=()=>{a.set(1);a.load()}})();',
    '(function(){class A{constructor(){this.t=null;btn.onclick=()=>{this.t=1;this.load()};this.load()}load(){if(!this.t)return;fetch("/api/keep")}}new A})();',
    '(function(){function A(){this.t=null;var s=this;btn.onclick=function(){s.t=1;s.load()};this.load()}A.prototype.load=function(){if(!this.t)return;fetch("/api/keep")};new A})();',
    '(function(){var app={t:null,init(){this.load();btn.onclick=()=>{this.t=1;this.load()}},load(){if(!this.t)return;fetch("/api/keep")}};app.init()})();',
    '(function(){var app={t:null,init(){app.load();btn.onclick=function(){app.t=1;app.load()}},load(){if(!app.t)return;fetch("/api/keep")}};app.init()})();',
    'class A{t=null;constructor(){this.load();btn.onclick=()=>{this.t=1;this.load()}}load(){if(!this.t)return;fetch("/api/keep")}}new A;',
    'class A{#t=null;constructor(){this.load();btn.onclick=()=>{this.#t=1;this.load()}}load(){if(!this.#t)return;fetch("/api/keep")}}new A;',
    'class A{#t;constructor(){this.load();btn.onclick=this.on.bind(this)}on(){this.#t=1;this.load()}load(){this.#t&&fetch("/api/keep")}}new A;',
    'class A{constructor(){this.t=null;this.load()}on(){this.t=1;this.load()}load(){this.t&&fetch("/api/keep")}}window.a=new A;',
    'const a={t:null,on(){this.t=1;this.load()},load(){this.t&&fetch("/api/keep")}};a.load();btn.onclick=()=>a.on();',
    'class A{constructor(){this.busy=true;this.load();this.busy=false}load(){if(this.busy)return;fetch("/api/keep")}}const a=new A;btn.onclick=()=>a.load();',
    'class A{constructor(){this.busy=true;this.load();this.busy=false;btn.onclick=()=>this.load()}load(){if(this.busy)return;fetch("/api/keep")}}new A;',
    '(function(){let busy=true;function load(){if(busy)return;fetch("/api/keep")}load();busy=false;btn.onclick=load})();',
    '(function(){let busy=true;function load(){if(busy)return;fetch("/api/keep")}load();busy=false;btn.onclick=()=>load()})();',
    'let busy=true;function load(){if(busy)return;fetch("/api/keep")}load();busy=false;btn.onclick=load;',
    '(function(){const s={busy:true};function load(){if(s.busy)return;fetch("/api/keep")}load();s.busy=false;btn.onclick=load})();',
    '(function(){let c;function send(){c&&fetch("/api/keep")}send();c=create();btn.onclick=send})();',
    '(function(){var ready;function send(){if(!ready)return;fetch("/api/keep")}send();$(function(){ready=true;send()})})();',
    '(function(){let c={};function send(){c.x&&fetch("/api/keep")}send();c.x=create();btn.onclick=send})();',
    # The state is read through another name of the object, or through a function made earlier.
    '(function(){let t=null;const ok=(()=>()=>t)();function load(){if(!ok())return;fetch("/api/keep")}load();btn.onclick=()=>{t=1;load()}})();',
    '(function(){let t=null;const mk=()=>()=>t;const ok=mk();function load(){if(!ok())return;fetch("/api/keep")}load();btn.onclick=()=>{t=1;load()}})();',
    '(function(){let t=null;const s=(()=>({ok:()=>t,set(v){t=v}}))();function load(){if(!s.ok())return;fetch("/api/keep")}load();btn.onclick=()=>{s.set(1);load()}})();',
    '(function(){const s=(()=>{let t=null;return{ok:()=>t,set(v){t=v}}})();function load(){if(!s.ok())return;fetch("/api/keep")}load();btn.onclick=()=>{s.set(1);load()}})();',
    '(function(){const st=((v)=>({get:()=>v,set:x=>{v=x}}));const u=st(null);function load(){if(!u.get())return;fetch("/api/keep")}load();btn.onclick=()=>{u.set(1);load()}})();',
    '(function(){let t=null;const api={get ok(){return t}};function load(){if(!api.ok)return;fetch("/api/keep")}load();btn.onclick=()=>{t=1;load()}})();',
    '(function(){let t=null;const ok=function(){return!!t};const is=ok;function load(){if(!is())return;fetch("/api/keep")}load();btn.onclick=()=>{t=1;load()}})();',
    '(function(){let t=null;const ok=ok0.bind(null);function ok0(){return!!t}function load(){if(!ok())return;fetch("/api/keep")}load();btn.onclick=()=>{t=1;load()}})();',
    '(function(){let t=null;const ok=wrap(()=>t);function wrap(f){return()=>!!f()}function load(){if(!ok())return;fetch("/api/keep")}load();btn.onclick=()=>{t=1;load()}})();',
    '(function(){let t=null;const m=new Map([["ok",()=>t]]);function load(){if(!m.get("ok")())return;fetch("/api/keep")}load();btn.onclick=()=>{t=1;load()}})();',
    '(function(){let o={t:null};const c=o;function load(){if(!c.t)return;fetch("/api/keep")}load();btn.onclick=()=>{o.t=1;load()}})();',
    '(function(){let o={t:null};const{a}={a:o};function load(){if(!a.t)return;fetch("/api/keep")}load();btn.onclick=()=>{o.t=1;load()}})();',
    '(function(){let o={t:null};const c=pick(o);function pick(x){return x}function load(){if(!c.t)return;fetch("/api/keep")}load();btn.onclick=()=>{o.t=1;load()}})();',
    '(function(){let o={t:null};const c={...{o}};function load(){if(!c.o.t)return;fetch("/api/keep")}load();btn.onclick=()=>{o.t=1;load()}})();',
    '(function(){class S{#t=null;get ok(){return this.#t}set ok(v){this.#t=v}}const s=new S;function load(){if(!s.ok)return;fetch("/api/keep")}load();btn.onclick=()=>{s.ok=1;load()}})();',
    '(function(){class S{constructor(){this.t=null}get ok(){return this.t}login(v){this.t=v}}const s=new S;function load(){s.ok&&fetch("/api/keep")}load();btn.onclick=()=>{s.login(1);load()}})();',
]
# Nothing outside the program can reach these requests, whatever happens later. (What `String(t)`
# and a member with a computed name give is unknown to the walk, so it reports those two.)
DEAD = [
    *[
        f'(function(){{function go(t){{{branch}}}go("home");go("other")}})();'
        for branch in BRANCHES if "String(t)" not in branch and "r[t]" not in branch
    ],
    '(function(){let n=0;function f(){n++;if(false){fetch("/api/dead")}g(n)}f();btn.onclick=f})();',
    '(function(){const DEBUG=false;let n=0;function f(){n++;if(DEBUG){fetch("/api/dead")}g(n)}f();btn.onclick=f})();',
    '(function(){let n=0;const c={debug:false};function f(){n++;if(c.debug){fetch("/api/dead")}}f();btn.onclick=f})();',
    '(function(){let n=0;function f(){n++;return;fetch("/api/dead")}f();btn.onclick=f})();',
    '(function(){let n=0;function f(){n++;throw new Error("x");fetch("/api/dead")}try{f()}catch(e){}btn.onclick=f})();',
    '(function(){let n=0;function f(m){n++;if(m==="x"){fetch("/api/dead")}g(n)}f("y")})();',
    '(function(){function go(t){if(t==="orders")fetch("/api/dead")}go("home");btn.onclick=function(){g("orders")}})();',
    # The function never runs again after the change.
    '(function(){let busy=true;function load(){if(busy)return;fetch("/api/dead")}load();busy=false;btn.onclick=()=>g(1)})();',
    '(function(){class A{constructor(){this.busy=true;this.load();this.busy=false}load(){if(this.busy)return;fetch("/api/dead")}}new A})();',
    # A copy taken before the change keeps the old value.
    '(function(){let on=false;const snap=on;function load(){if(!snap)return;fetch("/api/dead")}load();btn.onclick=()=>{on=1;load()}})();',
    '(function(){let on=false;const snap=!!on;function load(){if(!snap)return;fetch("/api/dead")}load();btn.onclick=()=>{on=1;load()}})();',
    '(function(){const cfg={debug:false};const snap=cfg.debug;cfg.list=[];function load(){if(!snap)return;fetch("/api/dead")}load();btn.onclick=()=>{cfg.list.push(1);load()}})();',
    '(function(){let n=0;const DEV=isDev();function isDev(){return false}function load(){n++;if(!DEV)return;fetch("/api/dead")}load();btn.onclick=load})();',
]
PAGE = (
    "var H=[],btn={set onclick(f){H.push(f)}},tabs={on(n,f){H.push(f)},each(f){H.push(f)}},noop=()=>{},g=()=>{};"
    "var create=()=>1,$=f=>{H.push(f)},window={set api(o){H.push(o.go)},set a(o){H.push(()=>o.on())}},setTimeout=(f,n,t)=>H.push(()=>f(t));"
    "var self={webpackChunk:{push(c){c[1][10]({},{},{})}}};"
)
FIRE = 'for(const f of H)try{f.call({id:"orders"},"orders")}catch(e){}'


def _urls(source: str) -> list[Any]:
    results, _context = analyze(source, file_url="https://app.example/a.js")
    return [item.extracted_value for item in results if item.value_type == "api_endpoint"]


def _sources() -> dict[str, str]:
    return {
        f"{call}-{number}-{form}": FORMS[form].format(code.replace("@", branch))
        for form in FORMS for call, code in CALLS.items() for number, branch in enumerate(BRANCHES)
    }


@pytest.mark.parametrize("call", CALLS)
@pytest.mark.parametrize("form", FORMS)
def test_a_branch_that_a_later_call_takes_is_reported(form: str, call: str) -> None:
    lost = [
        source for name, source in _sources().items()
        if name.startswith(f"{call}-") and name.endswith(f"-{form}") and KEEP not in _urls(source)
    ]
    assert lost == []


@pytest.mark.parametrize("source", STATES)
def test_a_later_call_finds_the_state_set_after_the_first(source: str) -> None:
    assert _urls(source) == [KEEP]


@pytest.mark.parametrize("source", EXPORTED)
def test_an_importer_can_pass_other_arguments(source: str) -> None:
    assert _urls(source) == [KEEP]


@pytest.mark.parametrize("source", DEAD)
def test_a_branch_no_call_takes_stays_out(source: str) -> None:
    assert _urls(source) == []


def test_the_examples_send_these_requests_in_node() -> None:
    sources = [*_sources().values(), *STATES]
    observed = requests_in_node([PAGE + source + ";" + FIRE for source in sources])
    assert [source for source, rows in zip(sources, observed, strict=True) if KEEP not in [row[1] for row in rows]] == []
    dead = requests_in_node([PAGE + source + FIRE for source in DEAD])
    assert dead == [[] for _source in DEAD]
