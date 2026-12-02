"""Host exposure must remain sound after exported objects and cells change."""

from __future__ import annotations

import hashlib
import json
import shutil
import subprocess

import pytest

from bundleInspector.config import Config
from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.rules.base import AnalysisContext
from bundleInspector.rules.engine import RuleEngine

_JOIN = "if(flag){let marker=1;}else{let marker=2;}"
_CASES = {
    "unrelated-own-arguments-control": (
        "const send=fetch;function run(){document.addEventListener('tick',()=>0);"
        + _JOIN + "opaque();send('/api/control')}run();"
    ),
    "unrelated-arguments-live-heap": (
        "const send=fetch;function run(){const box={url:'/api/before'};"
        "document.addEventListener('tick',()=>{box.url='/api/after'});"
        + _JOIN + "opaque();send(box.url);send('/api/control')}run();"
    ),
    "unrelated-arguments-linked-scalar": (
        "const send=fetch;function trigger(){opaque()}function run(){let url='/api/before';"
        "document.addEventListener('tick',()=>{url='/api/after'});"
        + _JOIN + "trigger();send(url);send('/api/control')}run();"
    ),
    "actual-implicit-arguments-capture": (
        "const send=fetch,box={url:'/api/before'};function run(){"
        "document.addEventListener('tick',()=>{arguments[0].url='/api/after'});"
        + _JOIN + "opaque();send(box.url);send('/api/control')}run(box);"
    ),
    "actual-lost-parameter-capture": (
        "const send=fetch,box={url:'/api/before'};function make(o){return ()=>{o.url='/api/after'}}"
        "const callback=make(box);function run(){document.addEventListener('tick',callback);"
        + _JOIN + "opaque();send(box.url);send('/api/control')}run();"
    ),
    "actual-projected-nested-capture": (
        "const send=fetch,box={url:'/api/before'};function make(o){return function(){"
        "document.addEventListener('tick',()=>{o.url='/api/after'});"
        + _JOIN + "opaque();send(box.url);send('/api/control')}}make(box)();"
    ),
    "detached-readonly-heap": (
        "const send=fetch;function make(){const box={url:'/api/before'};"
        "return {read:()=>box.url,write:()=>{box.url='/api/after'}}}const pair=make();"
        "function run(){document.addEventListener('tick',pair.write);"
        + _JOIN + "opaque();send(pair.read());send('/api/control')}run();"
    ),
    "detached-readonly-array": (
        "const send=fetch;function make(){const box=['/api/before'];"
        "return {read:()=>box[0],write:()=>{box[0]='/api/after'}}}const pair=make();"
        "function run(){document.addEventListener('tick',pair.write);"
        + _JOIN + "opaque();send(pair.read());send('/api/control')}run();"
    ),
    "lost-direct-doc-value": (
        "const send=fetch,box={url:'/api/before'};function make(o){return function(){"
        "document.addEventListener('tick',()=>0);" + _JOIN
        + "document.slot=o;opaque();send(box.url);send('/api/control')}}make(box)();"
    ),
    "lost-direct-opaque-value": (
        "const send=fetch,box={url:'/api/before'};function make(o){return function(){"
        "document.addEventListener('tick',()=>0);" + _JOIN
        + "opaque(o);send(box.url);send('/api/control')}}make(box)();"
    ),
    "linked-readonly-heap-alias": (
        "const send=fetch;function trigger(){opaque()}function run(){const box={url:'/api/before'};"
        "function make(){const held=box;return ()=>{held.url='/api/after'}}"
        "document.addEventListener('tick',make());" + _JOIN
        + "trigger();send(box.url);send('/api/control')}run();"
    ),
    "unrelated-lost-parameter-unused": (
        "const send=fetch,box={url:'/api/before'};function make(o){return function(){"
        "if(false){void o;}document.addEventListener('tick',()=>0);" + _JOIN
        + "opaque();send('/api/control')}}make(box)();"
    ),
    "mapped-arguments-ambient-store": (
        "const send=fetch;function run(url){window.savedArgs=arguments;"
        "document.addEventListener('tick',()=>{window.savedArgs[0]='/api/after'});"
        + _JOIN + "opaque();send(url);send('/api/control')}run('/api/before');"
    ),
    "mapped-arguments-native-slot-store": (
        "const send=fetch;function run(url){window.fetch=arguments;"
        "document.addEventListener('tick',()=>{window.fetch[0]='/api/after'});"
        + _JOIN + "opaque();send(url);send('/api/control')}run('/api/before');"
    ),
}


def _mapped_store(store, alias):
    return (
        "const send=fetch;function run(url){" + store
        + "document.addEventListener('tick',()=>{" + alias + "[0]='/api/after'});"
        + _JOIN + "opaque();send(url);send('/api/control')}run('/api/before');"
    )


_CASES.update({
    "mapped-nested-object-native": _mapped_store(
        "window.fetch={saved:arguments};", "window.fetch.saved"
    ),
    "mapped-nested-object-ambient": _mapped_store(
        "window.savedArgs={saved:arguments};", "window.savedArgs.saved"
    ),
    "mapped-nested-array-native": _mapped_store(
        "window.fetch=[arguments];", "window.fetch[0]"
    ),
    "mapped-nested-array-ambient": _mapped_store(
        "window.savedArgs=[arguments];", "window.savedArgs[0]"
    ),
    "mapped-descriptor-direct-native": _mapped_store(
        "Object.defineProperty(window,'fetch',{value:arguments,configurable:true});", "window.fetch"
    ),
    "mapped-descriptor-nested-native": _mapped_store(
        "Object.defineProperty(window,'fetch',{value:{saved:arguments},configurable:true});", "window.fetch.saved"
    ),
    "mapped-descriptor-nested-ambient": _mapped_store(
        "Object.defineProperty(window,'savedArgs',{value:{saved:arguments},configurable:true});", "window.savedArgs.saved"
    ),
    "mapped-object-getter-native": _mapped_store(
        "const args=arguments;window.fetch={get saved(){return args}};", "window.fetch.saved"
    ),
    "mapped-object-getter-ambient": _mapped_store(
        "const args=arguments;window.savedArgs={get saved(){return args}};", "window.savedArgs.saved"
    ),
    "mapped-descriptor-getter-native": _mapped_store(
        "Object.defineProperty(window,'fetch',{get:()=>arguments,configurable:true});", "window.fetch"
    ),
    "mapped-closure-native": _mapped_store(
        "window.fetch=()=>arguments;", "window.fetch()"
    ),
    "mapped-closure-ambient": _mapped_store(
        "window.savedArgs=()=>arguments;", "window.savedArgs()"
    ),
    "safe-container-global-control": _mapped_store(
        "window.fetch={saved:['/api/unrelated']};", "window.fetch.saved"
    ),
    "safe-getter-global-control": _mapped_store(
        "window.fetch={get saved(){return ['/api/unrelated']}};", "window.fetch.saved"
    ),
    "safe-closure-global-control": _mapped_store(
        "window.fetch=()=>['/api/unrelated'];", "window.fetch()"
    ),
    "late-marker-in-exported-object": _mapped_store(
        "let holder={};window.savedArgs=holder;holder.saved=arguments;holder=null;",
        "window.savedArgs.saved"
    ),
    "late-marker-in-exported-closure": _mapped_store(
        "let x=null;window.savedArgs=()=>x;x=arguments;", "window.savedArgs()"
    ),
})


def _branched_registration(source):
    source = source.replace(_JOIN, "")
    start = source.index("document.addEventListener(")
    first = source.index("(", start)
    depth = 1
    end = first + 1
    while depth:
        if source[end] == "(":
            depth += 1
        elif source[end] == ")":
            depth -= 1
        end += 1
    call = source[start:end] + ";"
    return "const choice=flag;" + source[:start] + "if(choice){" + call + "}else{" + call + "}" + source[end+1:]


_CASES = {name: _branched_registration(source) for name, source in _CASES.items()}


# These additions retain the same callback join while varying when and where
# an already-exported graph gains the previously unavailable arguments edge.
_CASES.update({
    name: _branched_registration(_mapped_store(store, alias))
    for name, store, alias in (
        (
            "late-object-native-slot",
            "let holder={};window.fetch=holder;holder.saved=arguments;holder=null;",
            "window.fetch.saved",
        ),
        (
            "late-object-descriptor-slot",
            "let holder={};Object.defineProperty(window,'savedArgs',"
            "{value:holder,configurable:true});holder.saved=arguments;holder=null;",
            "window.savedArgs.saved",
        ),
        (
            "late-object-joined-insertion",
            "let holder={};window.savedArgs=holder;"
            "if(flag){holder.saved=arguments}else{holder.saved=arguments}holder=null;",
            "window.savedArgs.saved",
        ),
        (
            "late-closure-native-slot",
            "let x=null;window.fetch=()=>x;x=arguments;",
            "window.fetch()",
        ),
        (
            "late-closure-returned-cell",
            "function install(){let x=null;window.savedArgs=()=>x;"
            "return value=>{x=value}}const set=install();set(arguments);",
            "window.savedArgs()",
        ),
    )
})
_CASES["late-object-after-listener-join"] = (
    "const choice=flag,send=fetch;function run(url){let holder={};window.savedArgs=holder;"
    "if(choice){document.addEventListener('tick',()=>{window.savedArgs.saved[0]='/api/after'})}"
    "else{document.addEventListener('tick',()=>{window.savedArgs.saved[0]='/api/after'})}"
    "holder.saved=arguments;holder=null;opaque();send(url);send('/api/control')}"
    "run('/api/before');"
)
_CASES["zero-arguments-caller-reachability"] = (
    "const send=fetch,box={url:'/api/before'};function empty(){opaque(arguments)}"
    "function caller(o){empty();send(o.url)}caller(box);"
)
_CASES["opaque-caller-object-with-listener"] = _branched_registration(
    "const send=fetch,box={url:'/api/before'};"
    "function run(o){document.addEventListener('tick',()=>0);"
    + _JOIN + "opaque();send(o.url);send('/api/control')}run(box);"
)
_CASES["opaque-caller-object"] = (
    "const send=fetch,box={url:'/api/before'};function run(o){opaque();send(o.url);"
    "send('/api/control')}run(box);"
)
_CASES["opaque-caller-extra-object-argument"] = (
    "const send=fetch,box={url:'/api/before'};function run(){opaque();send(box.url);"
    "send('/api/control')}run(box);"
)
_CASES["opaque-caller-chain-arguments"] = (
    "const send=fetch,box={url:'/api/before'};function empty(){opaque()}"
    "function caller(o){empty();send(o.url);send('/api/control')}caller(box);"
)
_CASES["opaque-caller-strong-overwrite"] = (
    "const send=fetch,box={url:'/api/before'};function run(o){opaque();"
    "o={url:'/api/overwritten'};send(o.url);send('/api/control')}run(box);"
)
_CASES["opaque-caller-scalar-slot-copy"] = (
    "const send=fetch;function run(url){opaque();send(url);send('/api/control')}"
    "run('/api/before');"
)
_CASES["strict-opaque-caller-object"] = (
    "const send=fetch,box={url:'/api/before'};function run(o){'use strict';"
    "opaque();send(o.url);send('/api/control')}run(box);"
)
_CASES["opaque-caller-reassigned-parameter"] = (
    "const send=fetch,old={url:'/api/original'};function run(p){"
    "p={url:'/api/rebound'};opaque();send(old.url);send(p.url);send('/api/control')}run(old);"
)
_CASES["opaque-caller-reassigned-default-parameter"] = (
    "const send=fetch,old={url:'/api/original'};function run(p=null){"
    "p={url:'/api/rebound'};opaque();send(old.url);send(p.url);send('/api/control')}run(old);"
)
_CASES["opaque-caller-destructured-parameter"] = (
    "const send=fetch,box={url:'/api/before'};function run({p}){opaque();"
    "send(p.url);send('/api/control')}run({p:box});"
)
_CASES["opaque-caller-default-helper-continuity"] = (
    "const send=fetch,box={url:'/api/before'};function pure(x){return x}"
    "function run(a=pure(1),o){opaque();send(o.url);send(box.url);"
    "send('/api/control')}run(undefined,box);"
)
_CASES["opaque-caller-class-instance"] = (
    "class C{constructor(){this.url='/api/before'}}const send=fetch;"
    "function run(o){opaque();send(o.url);send('/api/control')}run(new C());"
)
_CASES["opaque-caller-nested-class-instance"] = (
    "class C{constructor(){this.url='/api/before'}}const send=fetch;"
    "function run(o){opaque();send(o.child.url);send('/api/control')}run({child:new C()});"
)
_CASES["opaque-caller-escaped-strict-hex"] = (
    "const send=fetch,box={url:'/api/before'};"
    r"function run(o){'use\x20strict';opaque();send(o.url);"
    "send('/api/control')}run(box);"
)
_CASES["opaque-caller-parenthesized-strict"] = (
    "const send=fetch,box={url:'/api/before'};"
    "function run(o){('use strict');opaque();send(o.url);send('/api/control')}run(box);"
)
for _name in (
    "safe-container-global-control", "safe-getter-global-control", "safe-closure-global-control",
):
    _CASES["strict-" + _name] = _CASES[_name].replace(
        "function run(url){", "function run(url){'use strict';", 1,
    )

_SAFE_CASES = {
    "unrelated-own-arguments-control",
    "unrelated-lost-parameter-unused",
    "safe-container-global-control",
    "safe-getter-global-control",
    "safe-closure-global-control",
    "strict-safe-container-global-control",
    "strict-safe-getter-global-control",
    "strict-safe-closure-global-control",
    "opaque-caller-strong-overwrite",
    "opaque-caller-scalar-slot-copy",
    "strict-opaque-caller-object",
}
_HISTORICAL_PRECISION_CONTROLS = {
    "unrelated-own-arguments-control": {"/api/control"},
    "unrelated-arguments-live-heap": {"/api/control"},
    "unrelated-arguments-linked-scalar": {"/api/control"},
    "detached-readonly-heap": {"/api/control"},
    "detached-readonly-array": {"/api/control"},
    "lost-direct-doc-value": {"/api/control"},
    "linked-readonly-heap-alias": {"/api/control"},
    "unrelated-lost-parameter-unused": {"/api/control"},
    "safe-container-global-control": {"/api/control"},
    "safe-getter-global-control": {"/api/control"},
    "safe-closure-global-control": {"/api/control"},
    "strict-safe-container-global-control": {"/api/before", "/api/control"},
    "strict-safe-getter-global-control": {"/api/before", "/api/control"},
    "strict-safe-closure-global-control": {"/api/before", "/api/control"},
    # Unsupported typed-heap exposure may terminate analysis before this call.
    "opaque-caller-class-instance": {"/api/control"},
    "opaque-caller-nested-class-instance": {"/api/control"},
}
_EXACT_CONTROLS = {
    "opaque-caller-object": {"/api/control"},
    "opaque-caller-extra-object-argument": {"/api/control"},
    "opaque-caller-chain-arguments": {"/api/control"},
    "opaque-caller-strong-overwrite": {"/api/overwritten", "/api/control"},
    "opaque-caller-scalar-slot-copy": {"/api/before", "/api/control"},
    "strict-opaque-caller-object": {"/api/before", "/api/control"},
    "opaque-caller-reassigned-parameter": {"/api/control"},
    "opaque-caller-reassigned-default-parameter": {"/api/control"},
    "opaque-caller-destructured-parameter": {"/api/control"},
    "opaque-caller-default-helper-continuity": {"/api/control"},
    "opaque-caller-escaped-strict-hex": {"/api/control"},
    "opaque-caller-parenthesized-strict": {"/api/control"},
}


def _expected_calls(name):
    if name == "opaque-caller-strong-overwrite":
        return ["/api/overwritten", "/api/control"]
    if name == "opaque-caller-reassigned-parameter":
        return ["/api/original", "/api/after", "/api/control"]
    if name == "opaque-caller-reassigned-default-parameter":
        return ["/api/after", "/api/rebound", "/api/control"]
    if name == "opaque-caller-default-helper-continuity":
        return ["/api/after", "/api/after", "/api/control"]
    if name in {"unrelated-own-arguments-control", "unrelated-lost-parameter-unused"}:
        return ["/api/control"]
    if name in _SAFE_CASES:
        return ["/api/before", "/api/control"]
    if name == "zero-arguments-caller-reachability":
        return ["/api/after"]
    return ["/api/after", "/api/control"]


def _run_oracle():
    executable = shutil.which("node")
    if executable is None:
        pytest.skip("Node is required for the authored host lifetime oracle")
    script = r"""
const vm=require('node:vm'),fs=require('node:fs'),out={};
for(const [name,source] of Object.entries(JSON.parse(fs.readFileSync(0,'utf8')))){
 out[name]=[];
 for(const flag of [false,true]){
  const calls=[],listeners=[],document={addEventListener(type,cb){listeners.push(cb)}};
  const sandbox={flag,fetch:x=>calls.push(String(x)),document,
   opaque:function opaque(value){
     if(name==='opaque-caller-scalar-slot-copy'){
       sandbox.opaque.caller.arguments[0]='/api/after';
     }else if(name==='opaque-caller-chain-arguments'){
       sandbox.opaque.caller.caller.arguments[0].url='/api/after';
     }else if(name==='opaque-caller-destructured-parameter'){
       sandbox.opaque.caller.arguments[0].p.url='/api/after';
     }else if(name==='opaque-caller-default-helper-continuity'){
       sandbox.opaque.caller.arguments[1].url='/api/after';
     }else if(name==='opaque-caller-nested-class-instance'){
       sandbox.opaque.caller.arguments[0].child.url='/api/after';
     }else if(name.startsWith('opaque-caller-') || name==='strict-opaque-caller-object'){
       const caller=sandbox.opaque.caller;
       if(caller)caller.arguments[0].url='/api/after';
     }else if(name==='zero-arguments-caller-reachability'){
       value.callee.caller.arguments[0].url='/api/after';
     }else if(typeof value==='function'){value()}else if(value){value.url='/api/after'}
     if(document.slot)document.slot.url='/api/after';
     for(const cb of [...listeners])cb();
   }};
  sandbox.window=sandbox;sandbox.self=sandbox;
  vm.runInNewContext(source,sandbox,{timeout:1000});
  out[name].push({flag,calls});
 }
}
process.stdout.write(JSON.stringify(out));
"""
    result = subprocess.run(
        [executable, "-e", script], input=json.dumps(_CASES), text=True,
        capture_output=True, check=True, timeout=15,
    )
    return json.loads(result.stdout)


def _analyze(name, source):
    parsed = parse_js(source)
    assert parsed.success and not parsed.partial and parsed.ast is not None
    ir = build_ir(parsed.ast, name + ".js", hashlib.sha256(source.encode()).hexdigest())
    context = AnalysisContext(ir.file_url, ir.file_hash, source)
    engine = RuleEngine(Config().rules)
    engine.register_defaults()
    findings = engine.analyze(ir, context)
    endpoints = {(row.extracted_value, row.confidence.value) for row in findings
                 if row.value_type == "api_endpoint"}
    return endpoints, context.metadata.get("analysis_incomplete", [])


@pytest.fixture(scope="module")
def oracle():
    return _run_oracle()


@pytest.fixture(scope="module")
def results():
    # Analyze each authored fixture once; separate semantic and precision tests
    # make a conservative absence distinguishable from a stale HIGH result.
    return {name: _analyze(name, source) for name, source in _CASES.items()}


@pytest.mark.parametrize("name", _CASES)
def test_exported_lifetime_cannot_keep_stale_high_url(name, oracle, results):
    expected = _expected_calls(name)
    assert [row["calls"] for row in oracle[name]] == [expected, expected]
    actual, incomplete = results[name]
    exact = {value for value, confidence in actual if confidence == "high"}
    assert exact <= set(expected), (name, actual, incomplete)
    if name in {"opaque-caller-class-instance", "opaque-caller-nested-class-instance"}:
        assert any(
            row.get("reason") == "dynamic_caller_arguments_unresolved"
            and row.get("partial_results") is True
            for row in incomplete
        )


@pytest.mark.parametrize("name", _EXACT_CONTROLS)
def test_unrelated_authority_keeps_exact_control_endpoint(name, oracle, results):
    actual, incomplete = results[name]
    expected = _EXACT_CONTROLS[name]
    assert all(expected.issubset(row["calls"]) for row in oracle[name])
    exact = {value for value, confidence in actual if confidence == "high"}
    assert expected <= exact, (name, actual, incomplete)
