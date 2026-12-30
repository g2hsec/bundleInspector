"""Requests that depend on state another function, script or callback of the program gives.

`let token = null; export const set = v => { token = v }; export const load = () => { if (!token)
return; fetch(...) }` sends its request once `set` ran. Reading every function with the values the
top-level code left called such requests unreachable and dropped them without a sign. Each source
below is run in Node together with the code a page or an importer supplies.
"""

from __future__ import annotations

import re
from typing import Any

import pytest

from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.rules.base import AnalysisContext
from bundleInspector.rules.detectors import endpoints
from tests.fixtures.node_requests import requests_in_node
from tests.fixtures.wpa_lane_support import analyze

KEEP = "/api/keep"
CLIENT = 'axios.create({baseURL:"https://a.example"})'

# (source, code of the page or importer that runs with it)
GUARDS = [
    ('let r=null;const o=v=>{r=v},i=()=>{if(!r)return;return fetch("/api/keep",{headers:{A:r}})};'
     "export{o as set,i as load};", "o(1);i();"),
    ('var t=false;function on(){t=true}function load(){if(!t)return;fetch("/api/keep")}', "on();load();"),
    ('var t=false;function on(){t=true}function load(){if(!t)return;fetch("/api/keep")}load();', "on();load();"),
    ('let c={e:false};export function on(){c.e=true}export function load(){if(!c.e)return;fetch("/api/keep")}',
     "on();load();"),
    ('let q=[];export function add(v){q.push(v)}export function flush(){if(!q.length)return;fetch("/api/keep")}',
     "add(1);flush();"),
    ('let q=[];export function add(v){q.push(v)}export function flush(){for(const x of q){fetch("/api/keep")}}',
     "add(1);flush();"),
    ('let c={};export function set(k,v){c[k]=v}export function load(){if(c.token){fetch("/api/keep")}}',
     'set("token",1);load();'),
    ('const c={};export function setup(o){Object.assign(c,o)}export function load(){if(!c.key)return;fetch("/api/keep")}',
     "setup({key:1});load();"),
    ('let c={};export function setup(o){c={...c,...o}}export function load(){if(!c.key)return;fetch("/api/keep")}',
     "setup({key:1});load();"),
    ('let c={t:null};export function login(){return fetch("/api/login").then(r=>{c.t=r.token})}'
     'export function load(){if(!c.t)return;return fetch("/api/keep")}', "login().then(load);"),
    ('let u=null;onAuthStateChanged(auth,x=>{u=x});async function save(){if(!u)return;await fetch("/api/keep")}'
     "btn.onclick=save;", "setTimeout(()=>setTimeout(save));"),
    ('let m="list";export function init(o){m=o.b}export function go(){if(m==="grid")fetch("/api/keep")}',
     'init({b:"grid"});go();'),
    ('class A{static t=null;static set(v){A.t=v}static load(){if(!A.t)return;return fetch("/api/keep")}}export{A};',
     "A.set(1);A.load();"),
    ('class A{static t=null;static set(v){this.t=v}static load(){if(!this.t)return;return fetch("/api/keep")}}'
     "export{A};", "A.set(1);A.load();"),
    # the state is set by the code that imports the object, or by another script of the page
    ('export const s={token:null};export function load(){if(!s.token)return;return fetch("/api/keep")}',
     "s.token=1;load();"),
    ('const s={on:{beta:false}};export default s;export function load(){if(s.on.beta)fetch("/api/keep")}',
     "s.on.beta=true;load();"),
    ('var user=null;function load(){if(!user)return;fetch("/api/keep")}', "user=1;load();"),
    ('var App={user:null};function load(){if(!App.user)return;fetch("/api/keep")}', "App.user=1;load();"),
]

# (source after `SETTER`, page code): ways the request's function can learn the state.
SETTER = "let t=null;export const set=v=>{t=v};"
READERS = [
    ('export function load(){const o={t};if(!o.t)return;fetch("/api/keep")}',
     "load();"),
    ('export function load(){return function(){if(!t)return;fetch("/api/keep")}}',
     "load()();"),
    ('function C(){const ok=()=>t;const load=()=>{if(!ok())return;fetch("/api/keep")};return{load}}export{C};',
     "C().load();"),
    ('const f=function g(){return t};const h={load(){if(!f())return;fetch("/api/keep")}};export{h};',
     "h.load();"),
    ('class A{get ok(){return t}load(){if(!t)return;fetch("/api/keep")}}export{A};',
     "new A().load();"),
    ('let ok;ok=()=>t;export function load(){if(!ok())return;fetch("/api/keep")}',
     "load();"),
    ('class A{get ok(){return t}load(){if(!this.ok)return;fetch("/api/keep")}}export{A};',
     "new A().load();"),
    ('const h={ok(){return t},load(){if(!this.ok())return;fetch("/api/keep")}};export{h};',
     "h.load();"),
    ('const h={ok(){return t}};export function load(){if(!h.ok())return;fetch("/api/keep")}',
     "load();"),
    ('class A{static ok(){return t}}export function load(){if(!A.ok())return;fetch("/api/keep")}',
     "load();"),
    ('const ok=(()=>()=>t)();export function load(){if(!ok())return;fetch("/api/keep")}',
     "load();"),
    ('function P(){}P.prototype.ok=function(){return t};P.prototype.load=function(){if(!this.ok())return;fetch("/api/keep")};export{P};',
     "new P().load();"),
    ('function P(){this.ok=()=>t;this.load=()=>{if(!this.ok())return;fetch("/api/keep")}}export{P};',
     "new P().load();"),
    ('class P{}Object.assign(P.prototype,{ok(){return t}});export function load(){if(!new P().ok())return;fetch("/api/keep")}',
     "load();"),
    ('const{ok}=(()=>({ok:()=>t}))();export function load(){if(!ok())return;fetch("/api/keep")}',
     "load();"),
    ('const h={};h.ok=function(){return t};export function load(){if(!h.ok())return;fetch("/api/keep")}',
     "load();"),
    ('const ok=useCallback(()=>t);export function load(){if(!ok())return;fetch("/api/keep")}', None),
    ('export default{computed:{ok(){return t}},methods:{load(){if(!this.ok)return;fetch("/api/keep")}}};', None),
    ('const ok=async()=>t;export async function load(){if(!(await ok()))return;fetch("/api/keep")}', "load();"),
]

# A function that changes its own state and runs again later: retries, click counts, debouncing.
REPEATED = [
    'let n=0;function poll(){n++;if(n<3){setTimeout(poll,1000);return}fetch("/api/keep")}poll();',
    'let c=0;btn.onclick=()=>{c++;if(c>=5)fetch("/api/keep")};',
    'let last=null;el.onscroll=()=>{const n=Date.now();if(last&&n-last>5)fetch("/api/keep");last=n};',
    'let t=null;const f=async()=>{if(!t){t=setTimeout(f,5);return}await fetch("/api/keep")};f();',
    'let n=0;const h=setInterval(()=>{if(++n>3){clearInterval(h);fetch("/api/keep")}},1000);',
    'let n=0;const h=setInterval(function(){n+=1;if(n===3){clearInterval(h);fetch("/api/keep")}},1000);',
    'const retry=async(k=0)=>{if(k<3)return retry(k+1);fetch("/api/keep")};retry();',
    'let first=true;function sync(){if(first){first=false;return}fetch("/api/keep")}sync();store.subscribe(sync);',
    'let first=true;function sync(){if(first){first=false;return}fetch("/api/keep")}sync();sync();',
    'let open=false;function toggle(){open=!open;if(!open)fetch("/api/keep")}btn.onclick=toggle;',
    'let open=false;const toggle=()=>{if(open){fetch("/api/keep")}open=!open};btn.addEventListener("click",toggle);',
    'let q=[];function add(x){q.push(x);if(q.length>=10){fetch("/api/keep");q=[]}}btn.onclick=()=>add(1);',
    'let s=0;const step=()=>{switch(s){case 0:s=1;break;case 1:fetch("/api/keep");s=2;break}};btn.onclick=step;',
    'const st={n:0};btn.onclick=()=>{st.n++;if(st.n>2)fetch("/api/keep")};',
    'class A{constructor(){this.n=0;btn.onclick=()=>this.hit()}hit(){this.n++;if(this.n>2)fetch("/api/keep")}}new A();',
    'function A(){this.n=0}A.prototype.hit=function(){this.n++;if(this.n>2)fetch("/api/keep")};var a=new A();a.hit();btn.onclick=function(){a.hit()};',
    'let x=0;function a(){x=1}function b(){if(x===1)fetch("/api/keep")}b();btn.onclick=a;setInterval(b,5);',
]

# `this` of a callback is what its caller passes.
JQUERY = "const box={checked:true,value:'a'};var $=()=>({each(f){f.call(box,0,box)}});"
CALLBACKS = [
    ('function f(){var t=false;$(".x").each(function(){if(this.checked)t=true});if(!t)return;fetch("/api/keep")}',
     "f();"),
    ('function f(){"use strict";var t=false;$(".x").each(function(){if(this.checked)t=true});if(t)fetch("/api/keep")}',
     "f();"),
    ('function f(){var t=false;$(".x").each(function(){this.checked&&(t=true)});if(!t)return;fetch("/api/keep")}',
     "f();"),
    ('function f(){var t=false;$(".x").each(function(){var s=this;if("a"===s.value)t=true});if(t)fetch("/api/keep")}',
     "f();"),
]

# Members that opaque code or another script adds to an object, a class or its prototype.
EXTERNAL = (
    "const on=function(){return this};function EventEmitter(){this.on=on}"
    "const mix=c=>{(c.prototype||c).on=on;c.on=on;return c},extend=(a,b)=>{(a.prototype||a).on=on};"
)
EXTENDED = [
    ('function P(){EventEmitter.call(this);this.on("a",1);fetch("/api/keep")}new P();', ""),
    ('function P(){EventEmitter.call(this)}P.prototype.go=function(){this.on("a",1);fetch("/api/keep")};new P().go();', ""),
    ('class P{constructor(){mix(this)}go(){this.on("a",1);fetch("/api/keep")}}new P().go();', ""),
    ('class P{go(){this.on("a",1);fetch("/api/keep")}}var p=new P();mix(p);p.go();', ""),
    ('class P{go(){this.on("a",1);fetch("/api/keep")}}mix(P);new P().go();', ""),
    ('class P{go(){this.on("a",1);fetch("/api/keep")}}mix(P.prototype);new P().go();', ""),
    ('class P{static go(){P.on("a",1);fetch("/api/keep")}}mix(P);P.go();', ""),
    ('let P=class{go(){this.on("a",1);fetch("/api/keep")}};P=mix(P)||P;new P().go();', ""),
    ('function P(){}P.prototype.go=function(){this.on();fetch("/api/keep")};extend(P,EventEmitter);new P().go();', ""),
    ('class P{go(){this.on("a",1);fetch("/api/keep")}}["on","off"].forEach(k=>{P.prototype[k]=function(){}});new P().go();', ""),
    ('var o={go(){this.on("a",1);fetch("/api/keep")}};mix(o);o.go();', ""),
    ('class P{go(){this.on("a");fetch("/api/keep")}}function start(){new P().go()}', "P.prototype.on=on;start();"),
    ('function P(){}P.prototype.go=function(){this.on("a");fetch("/api/keep")};function start(){new P().go()}',
     "P.prototype.on=on;start();"),
    ('if(typeof NS=="undefined")var NS={on:on};NS.on();fetch("/api/keep");', ""),
]

# (source, page code, URL): a class seen from its own methods has what was stored in it later.
CLASSES = [
    ('class P{go(){return fetch(P.u)}}P.u="/api/keep";new P().go();', "", KEEP),
    ('class P{static u="/x";go(){return fetch(P.u)}}P.u="/api/keep";new P().go();', "", KEEP),
    ('class P{static go(){return fetch(P.u)}}P.u="/api/keep";P.go();', "", KEEP),
    ('class P{static set(u){P.u=u}static go(){return fetch(P.u)}}P.set("/api/keep");P.go();', "", KEEP),
    ('class P{static go(){P.on("a",1);fetch("/api/keep")}}P.on=function(){};P.go();', "", KEEP),
    ('class P{fix(){const p=new P();p.j(1);fetch("/api/keep")}}P.prototype.j=function(){};new P().fix();', "", KEEP),
    ('class P{go(){return P.http.get("/keep")}}P.http=' + CLIENT + ";new P().go();", "", "https://a.example/keep"),
    ('const P=class Q{go(){return fetch(Q.u)}};P.u="/api/keep";new P().go();', "", KEEP),
    ('export class P{go(){return fetch(P.u)}}P.u="/api/keep";', "new P().go();", KEEP),
    ('class P{go(){return fetch(P.u)}}P.u="/api/keep";export default P;', "new P().go();", KEEP),
    ('class P{static go(){fetch(this.u)}}P.u="/api/keep";export{P};', "P.go();", KEEP),
    ('class P{go(){fetch(this.u)}}P.prototype.u="/api/keep";export{P};', "new P().go();", KEEP),
    ('let P=(()=>{class P{go(){fetch(P.u)}}P.u="/api/keep";return P})();export{P};', "new P().go();", KEEP),
    ('class P{static get(){if(!P._i)P._i=new P();return P._i}constructor(){this.b="/api"}go(){return fetch(this.b+"/keep")}}'
     "function run(){P.get().go()}", "run();", KEEP),
]

# (source, page code, URL): a value the file stores once, before the function that reads it runs.
STORED = [
    ("let c;export function init(){c=" + CLIENT + '}export function load(){return c.get("/keep")}',
     "init();load();", "https://a.example/keep"),
    ("const s={};function api(){if(!s.c)s.c=" + CLIENT + ';return s.c}export function load(){return api().get("/keep")}',
     "load();", "https://a.example/keep"),
    ("const s={c:null};function api(){return s.c??=" + CLIENT + '}export function load(){return api().get("/keep")}',
     "load();", "https://a.example/keep"),
    ('const s={base:""};export function init(){s.base="/api"}export function run(){fetch(s.base+"/keep")}',
     "init();run();", KEEP),
    ('let b;export function init(){b="/api"}export function go(){fetch(b+"/keep")}', "init();go();", KEEP),
    ('let b="/api";export function init(o){b=o.b}export function go(){fetch(b+"/keep")}', "go();", KEEP),
    ('const s={t:null,base:"/api"};export function login(t){s.t=t}export function run(){fetch(s.base+"/keep")}',
     "run();", KEEP),
]

# Nothing in the program or outside it can open these guards.
DEAD = [
    'const c={e:false};export function load(){if(!c.e)return;fetch("/api/keep")}',
    'let t=null;export function load(){if(!t)return;fetch("/api/keep")}',
    'var DEBUG=false;function load(){if(DEBUG)fetch("/api/keep")}',
    'const s={user:null};export const load=()=>{if(s.user)fetch("/api/keep")};',
    'let q=[];export function flush(){if(!q.length)return;fetch("/api/keep")}',
    '(function(){var App={};App.init();fetch("/api/keep")})();',
    '(function(){let on=false;function set(){on=true}if(on)fetch("/api/keep");btn.onclick=set})();',
    '(function(){let on=false;function load(){if(on)fetch("/api/keep")}load();btn.onclick=load})();',
]


def _rows(source: str) -> list[Any]:
    results, _context = analyze(source, file_url="https://app.example/a.js")
    return [item for item in results if item.value_type == "api_endpoint"]


def _exported(source: str) -> str:
    """The module body as a bundler writes it: exports are members of the parameter ``x``."""
    source = re.sub(r"export (async )?function (\w+)", lambda found: f"x.{found[2]}={found[2]};{found[1] or ''}function {found[2]}", source)
    source = re.sub(r"export const (\w+)=", r"const \1=x.\1=", source)
    return re.sub(r"export\{(\w+)\};?", r"x.\1=\1;", source)


def _script(source: str) -> str:
    """The module body as a function body: Node's side of the comparison."""
    source = re.sub(r"export\s*\{[^}]*\};?", "", source)
    source = re.sub(r"export default (?=\w+;)", "void ", source)
    return re.sub(r"export (?=const|let|class|function|async)", "", source)


@pytest.mark.parametrize("source", [
    *[source for source, _page in [*GUARDS, *CALLBACKS, *EXTENDED]], *[SETTER + source for source, _page in READERS],
])
def test_a_request_behind_state_that_code_elsewhere_sets_is_reported(source: str) -> None:
    assert KEEP in [item.extracted_value for item in _rows(source)], source


@pytest.mark.parametrize("source", [SETTER + source for source, _page in READERS])
def test_the_same_code_inside_a_bundle_module_reports_the_request(source: str) -> None:
    body = _exported(source).replace("export default", "x.D=")
    wrapped = "(self.webpackChunk=self.webpackChunk||[]).push([[1],{10:(e,x,n)=>{" + body + "}}]);"
    assert KEEP in [item.extracted_value for item in _rows(wrapped)]


@pytest.mark.parametrize("source", REPEATED)
@pytest.mark.parametrize(
    "form",
    ["{}", "(function(){{{}}})();", "(self.webpackChunk=self.webpackChunk||[]).push([[1],{{10:(e,x,r)=>{{{}}}}}]);"],
    ids=["program", "function", "module"],
)
def test_a_later_run_of_the_same_function_reaches_the_request(source: str, form: str) -> None:
    assert KEEP in [item.extracted_value for item in _rows(form.format(source))]


@pytest.mark.parametrize(("source", "url"), [(source, url) for source, _page, url in [*CLASSES, *STORED]])
def test_a_value_stored_before_the_request_builds_its_url(source: str, url: str) -> None:
    (row,) = _rows(source)
    assert (row.extracted_value, row.confidence.value) == (url, "high")


@pytest.mark.parametrize("source", DEAD)
def test_a_guard_nothing_opens_keeps_the_request_out(source: str) -> None:
    assert _rows(source) == []


def test_the_examples_send_these_requests_in_node() -> None:
    preludes = [(GUARDS, ""), (CALLBACKS, JQUERY), (EXTENDED, EXTERNAL)]
    cases = [
        (source, prelude + _script(source) + page, KEEP) for group, prelude in preludes for source, page in group
    ] + [(source, _script(source) + page, url) for source, page, url in [*CLASSES, *STORED]] + [
        (source, _script(SETTER + source) + "set(1);" + page, KEEP) for source, page in READERS if page is not None
    ]
    observed = requests_in_node([script for _source, script, _url in cases])
    missing = [
        source for (source, _script_text, url), rows in zip(cases, observed, strict=True)
        if url not in [row[1] for row in rows]
    ]
    assert missing == []


def test_a_header_whose_value_arrives_later_is_a_placeholder() -> None:
    source = (
        'const s={token:null};export function login(t){s.token=t}'
        'export function run(){fetch("/api/keep",{headers:{Authorization:"Bearer "+s.token}})}'
    )
    (row,) = _rows(source)
    headers = row.metadata["request_reconstruction"]["headers"]
    assert [(item["name"], item["value"]) for item in headers if item["name"] == "Authorization"] == [
        ("Authorization", "Bearer {{s.token}}"),
    ]
    assert row.confidence.value == "high"


def test_a_second_visit_never_weakens_a_request() -> None:
    # The request site reads a name another function changes to an unknown value: the exact
    # result of the first visit stays, and the guard's request is added.
    source = (
        'let base="/api",on=false;export function init(o){base=o.base;on=o.on}'
        'export function a(){fetch(base+"/first")}export function b(){if(!on)return;fetch("/api/keep")}'
    )
    assert [(row.extracted_value, row.confidence.value) for row in _rows(source)] == [
        ("/api/first", "high"), (KEEP, "high"),
    ]


def test_the_state_of_one_file_does_not_reach_the_next() -> None:
    detector = endpoints.EndpointDetector()

    def urls(source: str) -> list[str]:
        ast = parse_js(source).ast
        assert ast is not None
        context = AnalysisContext(file_url="https://app.example/a.js", file_hash="h", source_content=source)
        results = detector.match(build_ir(ast, context.file_url, context.file_hash), context)
        return [item.extracted_value for item in results if item.value_type == "api_endpoint"]

    first = 'var user=null;function load(){if(!user)return;fetch("/api/keep")}'
    assert [urls(first), urls(DEAD[1]), urls(first)] == [[KEEP], [], [KEEP]]


_LOOPS = [
    'var t;while(n()){if(t){fetch("/api/keep")}t=1}',
    'let first=true;for(const x of l){if(!first)fetch("/api/keep");first=false}',
    'var t;function s(){if(!t)return;fetch("/api/keep")}while(n()){s();t=1}',
    'let t=null;export const set=v=>{t=v};export function load(){if(![1].some(()=>t))return;fetch("/api/keep")}',
    'let t=null;export const set=v=>{t=v};const ok=()=>!!t;export const load=()=>{if(!ok())return;fetch("/api/keep")};',
]


@pytest.mark.parametrize("source", [
    *[source for source, _page in GUARDS], *_LOOPS, *[SETTER + source for source, _page in READERS],
])
def test_a_smaller_work_allowance_never_loses_the_request(source: str, monkeypatch: pytest.MonkeyPatch) -> None:
    # The walk can stop before the second visit, inside it, or between two passes of a loop. What
    # it had not decided is then reported with less confidence, never dropped.
    confidences = set()
    for allowance in (60, 150, 300, 450, 600, 800, 1_000, 1_300, 1_800, 2_600):
        monkeypatch.setattr(endpoints, "_MAX_HTTP_FLOW_WORK", allowance)
        rows = {item.extracted_value: item.confidence.value for item in _rows(source)}
        assert KEEP in rows, allowance
        confidences.add(rows[KEEP])
    assert "medium" in confidences


def test_an_exhausted_walk_keeps_unrelated_negatives(monkeypatch: pytest.MonkeyPatch) -> None:
    # `on` never changes, so its request stays out although the walk stops early.
    monkeypatch.setattr(endpoints, "_MAX_HTTP_FLOW_WORK", 700)
    source = (
        'const on=false;if(on){fetch("/api/dead")}let t=null;export const set=v=>{t=v};'
        'export function load(){if(!t)return;fetch("/api/keep")}'
        + "".join(f'export function f{i}(o){{return o.a+{i}}}' for i in range(40))
    )
    results, context = analyze(source, file_url="https://app.example/a.js")
    assert "provenance_work_budget_exhausted" in [
        event["reason"] for event in context.metadata["analysis_incomplete"]
    ]
    assert [item.extracted_value for item in results if item.value_type == "api_endpoint"] == [KEEP]


def test_a_walk_that_ends_during_the_second_visit_keeps_the_first(monkeypatch: pytest.MonkeyPatch) -> None:
    def stop(*_args: Any, **_kwargs: Any) -> None:
        raise endpoints._FlowWorkBudgetExhausted

    monkeypatch.setattr(endpoints.EndpointDetector, "_flow_open_deferred_state", stop)
    results, context = analyze(
        'let on=false;export function set(){on=true}export function a(){fetch("/api/first")}'
        'export function b(){if(!on)return;fetch("/api/keep")}',
        file_url="https://app.example/a.js",
    )
    assert {
        item.extracted_value: item.confidence.value for item in results if item.value_type == "api_endpoint"
    } == {"/api/first": "high", KEEP: "medium"}
    (event,) = context.metadata["analysis_incomplete"]
    assert (event["reason"], event["coverage_preserved"]) == ("deferred_state_unresolved", True)
