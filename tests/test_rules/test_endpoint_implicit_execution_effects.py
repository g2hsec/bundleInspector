"""Implicit JavaScript execution must invalidate stale endpoints and retain exact controls."""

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

EXACT_CASES = {
    "local-template-tostring": "const send=fetch;function run(){let url='/api/before';const value={toString(){url='/api/after';return ''}};`${value}`;send(url);send('/api/control')}run();",
    "local-numeric-valueof": "const send=fetch;function run(o){const value={valueOf(){o.url='/api/after';return 1}};+value;send(o.url);send('/api/control')}run({url:'/api/before'});",
    "template-hint-string": "let trace='';const value={toString(){trace+='s';return 'ok'},valueOf(){trace+='n';return 1}};`${value}`;fetch('/api/'+trace);",
    "numeric-hint-number": "let trace='';const value={toString(){trace+='s';return '2'},valueOf(){trace+='n';return 1}};+value;fetch('/api/'+trace);",
    "default-hint-valueof": "let trace='';const value={toString(){trace+='s';return '2'},valueOf(){trace+='n';return 1}};value+1;fetch('/api/'+trace);",
    "template-fallback-method": "let trace='';const value={toString(){trace+='s';return {}},valueOf(){trace+='n';return 2}};fetch('/api/'+`${value}`+'/'+trace);",
    "numeric-fallback-method": "let trace='';const value={valueOf(){trace+='n';return {}},toString(){trace+='s';return '2'}};+value;fetch('/api/'+trace);",
    "template-getter-before-call": "let trace='';const value={get toString(){trace+='g';return function(){trace+='c';return 'ok'}}};`${value}`;fetch('/api/'+trace);",
    "template-both-hooks-object-throws": "const value={toString(){return {}},valueOf(){return {}}};try{`${value}`;fetch('/api/dead')}catch{fetch('/api/catch')}fetch('/api/control');",
    "numeric-hook-throw": "let url='/api/before';const value={valueOf(){url='/api/after';throw 1}};try{+value;fetch('/api/dead')}catch{fetch(url)}fetch('/api/control');",
    "template-order-and-once": "let trace='',count=0;function value(){count++;return {toString(){trace+='c';return 'ok'}}}`${value()}${(trace+='s',1)}`;fetch('/api/'+trace+count);",
    "template-throw-skips-next": "const value={toString(){throw 1}};try{`${value}${fetch('/api/dead-next')}`;fetch('/api/dead')}catch{fetch('/api/catch')}",
    "binary-rhs-before-coercions": "let trace='';const left={valueOf(){trace+='l';return 1}};left+(trace+='e',{valueOf(){trace+='r';return 2}});fetch('/api/'+trace);",
    "binary-left-coercion-throws": "const left={valueOf(){fetch('/api/left');throw 1}},right={valueOf(){fetch('/api/dead-right');return 2}};try{left+right;fetch('/api/dead')}catch{fetch('/api/catch')}",
    "binary-evaluated-left-pin": "let value={n:1,valueOf(){return this.n}};const original=value;function rhs(){value.n=2;value={n:9};return 1}fetch('/api/'+(value+rhs()));fetch('/api/'+original.n);",
    "binary-captured-right-pin": "let right={n:1,valueOf(){return this.n}};const left={valueOf(){right.n=2;right={n:9};return 1}};fetch('/api/'+(left+right));",
    "tagged-template-does-not-coerce": "let url='/api/control';const value={toString(){url='/api/dead';throw 1}};function tag(strings,value){return 1}tag`${value}`;fetch(url);",
    "primitive-control": "const box={url:'/api/control'};+1;1+2;`${true}-${null}-${undefined}`;fetch(box.url);",
    "ordinary-in-does-not-get": "let url='/api/control';const object={get value(){url='/api/dead';return 1}};'value' in object;fetch(url);",
    "ordinary-for-in-does-not-get": "let url='/api/control';const object={get value(){url='/api/dead';return 1}};for(const key in object){break}fetch(url);",
    "exact-array-for-of-control": "const box={url:'/api/control'};for(const value of [1,2]){void value}fetch(box.url);",
    "exact-array-spread-control": "const box={url:'/api/control'};const copy=[...[1,2]];fetch(box.url);",
    "noniterable-for-of-throws": "try{for(const value of 1){fetch('/api/dead-body')}fetch('/api/dead')}catch{fetch('/api/catch')}fetch('/api/control');",
    "noniterable-spread-throws": "try{const value=[...1];fetch('/api/dead')}catch{fetch('/api/catch')}fetch('/api/control');",
    "in-nonobject-skips-key-coercion": "const key={toString(){fetch('/api/dead-key');return 'x'}};try{key in 1;fetch('/api/dead')}catch{fetch('/api/catch')}",
    "numeric-noncallable-first-hook": "const value={valueOf:1,toString(){return '2'}};fetch('/api/'+(+value));",
    "template-noncallable-first-hook": "const value={toString:null,valueOf(){return 2}};fetch('/api/'+`${value}`);",
    "binary-equality-object-identity": "const value={valueOf(){fetch('/api/dead');return 1}};value=={};fetch('/api/control');",
    "binary-equality-null": "const value={valueOf(){fetch('/api/dead');return 1}};value==null;fetch('/api/control');",
    "binary-relational-hook-order": "let trace='';const left={valueOf(){trace+='l';return 1}},right={valueOf(){trace+='r';return 2}};if(left<right)fetch('/api/'+trace);",
    "template-completion-between-calls": "let count=0;const value={toString(){if(++count===2)throw 1;return 'ok'}};try{`${value}`;fetch('/api/first');`${value}`;fetch('/api/dead')}catch{fetch('/api/catch')}fetch('/api/control');",
    "array-spread-getter-effects": "let url='/api/before';const values=[1];Object.defineProperty(values,'0',{get(){url='/api/after';return 1}});const copy=[...values];fetch(url);fetch('/api/control');",
    "array-spread-getter-throw": "const values=[1];Object.defineProperty(values,'0',{get(){throw 1}});try{const copy=[...values];fetch('/api/dead')}catch{fetch('/api/catch')}fetch('/api/control');",
    "array-spread-live-length": "let trace='';const values=[1,2];Object.defineProperty(values,'0',{get(){trace+='a';values.length=1;return 1}});Object.defineProperty(values,'1',{get(){trace+='b';return 2},configurable:true});const copy=[...values];fetch('/api/'+trace);",
    "array-for-of-getter-effects": "let url='/api/before';const values=[1];Object.defineProperty(values,'0',{get(){url='/api/after';return 1}});for(const value of values){break}fetch(url);fetch('/api/control');",
    "array-for-of-getter-throw": "const values=[1];Object.defineProperty(values,'0',{get(){throw 1}});try{for(const value of values){fetch('/api/dead-body')}fetch('/api/dead')}catch{fetch('/api/catch')}fetch('/api/control');",
}

TRIGGERS = {
    "number": "+remote;",
    "template": "`${remote}`;",
    "add": "remote+'';",
    "equality": "remote==1;",
    "relational": "remote<1;",
    "in": "'value' in remote;",
    "for-in": "for(const key in remote){break}",
    "spread": "const values=[...remote];",
    "for-of": "for(const value of remote){break}",
}
OPAQUE_CASES = {
    name: "const send=fetch;function run(o){" + trigger
    + "send(o.url);send('/api/control')}run({url:'/api/before'});"
    for name, trigger in TRIGGERS.items()
}
OPAQUE_CASES.update({
    "listener-" + name: "const send=fetch;function run(){let url='/api/before';"
    "document.addEventListener('tick',()=>{url='/api/after'});" + TRIGGERS[name]
    + "send(url);send('/api/control')}run();"
    for name in ("number", "in", "spread")
})
STRICT_CASES = {
    "strict-" + name: source.replace("function run(o){", "function run(o){'use strict';", 1)
    for name, source in OPAQUE_CASES.items() if not name.startswith("listener-")
}
LOCAL_OPAQUE_CASES = {
    "symbol-number": "const send=fetch;let url='/api/before';const value={[Symbol.toPrimitive](hint){url='/api/after';return 1}};+value;send(url);send('/api/control');",
    "symbol-template": "const send=fetch;let url='/api/before';const value={[Symbol.toPrimitive](hint){url='/api/after';return 'ok'}};`${value}`;send(url);send('/api/control');",
    "proxy-prototype-in": "const send=fetch;let url='/api/before';const prototype=new Proxy({},{has(){url='/api/after';return false}});const value={__proto__:prototype};'missing' in value;send(url);send('/api/control');",
    "proxy-prototype-for-in": "const send=fetch;let url='/api/before';const prototype=new Proxy({},{ownKeys(){url='/api/after';return []}});const value={__proto__:prototype};for(const key in value){}send(url);send('/api/control');",
    "array-custom-iterator-spread": "const send=fetch;let url='/api/before';const values=[1];values[Symbol.iterator]=function(){url='/api/after';return [1][Symbol.iterator]()};const copy=[...values];send(url);send('/api/control');",
    "array-custom-iterator-for-of": "const send=fetch;let url='/api/before';const values=[1];values[Symbol.iterator]=function(){url='/api/after';return [1][Symbol.iterator]()};for(const value of values){break}send(url);send('/api/control');",
    "string-prototype-iterator-spread": "const send=fetch;let url='/api/before';String.prototype[Symbol.iterator]=function(){url='/api/after';return [1][Symbol.iterator]()};const copy=[...'a'];send(url);send('/api/control');",
    "string-prototype-iterator-for-of": "const send=fetch;let url='/api/before';String.prototype[Symbol.iterator]=function(){url='/api/after';return [1][Symbol.iterator]()};for(const value of 'a'){break}send(url);send('/api/control');",
}
BRANCH_CASES = {
    "primitive-left-abrupt-before-object-right": "const choice=external;let side=0;function left(){if(choice){side=1;throw 1}return 1}const right={valueOf(){side=2;return 1}};try{left()+right;fetch('/api/'+side)}catch{fetch('/api/'+side)}fetch('/api/control');",
    "object-left-abrupt-before-object-right": "const choice=external;let side=0;function left(){if(choice){side=1;throw 1}return {valueOf(){side=2;return 1}}}const right={valueOf(){side=3;return 1}};try{left()+right;fetch('/api/'+side)}catch{fetch('/api/'+side)}fetch('/api/control');",
    "template-hook-mixed-completion": "const choice=external;let side=0;const value={toString(){if(choice){side=1;throw 1}side=2;return 'ok'}};try{`${value}${(side=3)}`;fetch('/api/'+side)}catch{fetch('/api/'+side)}fetch('/api/control');",
}
ALL_CASES = {**EXACT_CASES, **OPAQUE_CASES, **STRICT_CASES, **LOCAL_OPAQUE_CASES,
             **{name+"-"+value:source.replace("external", value) for name, source in BRANCH_CASES.items()
                for value in ("true", "false")}}


@pytest.fixture(scope="module")
def oracle():
    node = shutil.which("node")
    if node is None:
        pytest.skip("Node is required for the authored implicit-execution oracle")
    script = r"""
const vm=require('node:vm'),fs=require('node:fs'),out={};
for(const [name,source] of Object.entries(JSON.parse(fs.readFileSync(0,'utf8')))){
 const calls=[],listeners=[],visibility=[];
 function effect(){
  let caller=effect.caller;const seen=new Set();
  while(caller && !seen.has(caller)){
   seen.add(caller);
   if(caller.name==='run'){
    visibility.push(caller.name);
    for(const argument of Array.from(caller.arguments||[]))if(argument && typeof argument==='object' && 'url' in argument)argument.url='/api/after';
   }
   caller=caller.caller;
  }
  for(const listener of listeners)listener();
 }
 const remote=new Proxy({value:1},{
  get:function get(target,key){effect();if(key===Symbol.toPrimitive)return function primitive(){effect();return 1};if(key===Symbol.iterator)return function iterate(){effect();return [1][Symbol.iterator]()};return target[key]},
  has:function has(){effect();return true},
  ownKeys:function ownKeys(){effect();return ['value']},
  getPrototypeOf:function getPrototypeOf(){effect();return Object.prototype}
 });
 vm.runInNewContext(source,{remote,fetch:value=>calls.push(String(value)),document:{addEventListener(type,listener){listeners.push(listener)}}},{timeout:1000});
 out[name]={calls,visibility};
}
process.stdout.write(JSON.stringify(out));
"""
    result = subprocess.run([node, "-e", script], input=json.dumps(ALL_CASES),
                            text=True, capture_output=True, check=True, timeout=15)
    return json.loads(result.stdout)


def analyze(name, source):
    parsed = parse_js(source)
    assert parsed.success and not parsed.partial and parsed.ast is not None
    ir = build_ir(parsed.ast, name + ".js", hashlib.sha256(source.encode()).hexdigest())
    context = AnalysisContext(ir.file_url, ir.file_hash, source)
    engine = RuleEngine(Config().rules)
    engine.register_defaults()
    endpoints = [(row.extracted_value, row.confidence.value) for row in engine.analyze(ir, context)
                 if row.value_type == "api_endpoint"]
    return endpoints, context.metadata.get("analysis_incomplete", [])


@pytest.fixture(scope="module")
def results():
    return {name: analyze(name, source) for name, source in ALL_CASES.items()}


@pytest.mark.parametrize("name", EXACT_CASES)
def test_exact_implicit_execution_preserves_effects_and_completions(name, oracle, results):
    actual, incomplete = results[name]
    exact = {value for value, confidence in actual if confidence == "high"}
    assert exact == set(oracle[name]["calls"]), (name, actual, incomplete)
    assert not incomplete, (name, incomplete)


@pytest.mark.parametrize("name", OPAQUE_CASES)
def test_opaque_implicit_execution_cannot_publish_stale_high(name, oracle, results):
    assert oracle[name]["calls"] == ["/api/after", "/api/control"]
    actual, incomplete = results[name]
    exact = {value for value, confidence in actual if confidence == "high"}
    assert exact <= {"/api/after", "/api/control"}, (name, actual, incomplete)
    assert "/api/control" in exact, (name, actual, incomplete)
    assert any(row.get("partial_results") and row.get("reason", "").startswith("implicit_")
               for row in incomplete), (name, incomplete)


@pytest.mark.parametrize("name", STRICT_CASES)
def test_strict_caller_keeps_unexposed_heap_control(name, oracle, results):
    assert oracle[name]["calls"] == ["/api/before", "/api/control"]
    actual, incomplete = results[name]
    exact = {value for value, confidence in actual if confidence == "high"}
    assert exact == {"/api/before", "/api/control"}, (name, actual, incomplete)


@pytest.mark.parametrize("name", LOCAL_OPAQUE_CASES)
def test_symbol_and_proxy_prototype_execution_cannot_publish_stale_high(name, oracle, results):
    assert oracle[name]["calls"] == ["/api/after", "/api/control"]
    actual, incomplete = results[name]
    exact = {value for value, confidence in actual if confidence == "high"}
    assert exact <= {"/api/after", "/api/control"}, (name, actual, incomplete)
    assert "/api/control" in exact, (name, actual, incomplete)
    assert any(row.get("partial_results") and row.get("reason", "").startswith("implicit_")
               for row in incomplete), (name, incomplete)


@pytest.mark.parametrize("name", BRANCH_CASES)
def test_implicit_execution_keeps_each_normal_and_abrupt_environment(name, oracle):
    expected = set(oracle[name+"-true"]["calls"]) | set(oracle[name+"-false"]["calls"])
    actual, incomplete = analyze(name, BRANCH_CASES[name])
    assert {value for value, confidence in actual if confidence == "high"} == expected, (actual, incomplete)
    assert not incomplete, incomplete
