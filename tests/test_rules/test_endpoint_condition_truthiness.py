"""JavaScript Boolean conversion controls branches without invoking object hooks."""

from __future__ import annotations

import json
import shutil
import subprocess

import pytest

from bundleInspector.config import Config
from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.rules.base import AnalysisContext
from bundleInspector.rules.detectors.endpoints import EndpointDetector
from bundleInspector.rules.engine import RuleEngine

_CONDITIONS = {
    "array": "[]",
    "object": "({})",
    "not-array": "![]",
    "double-not-array": "!![]",
    "double-not-object": "!!({})",
    "not-zero": "!0",
    "not-negative-zero": "!(-0)",
    "double-not-one": "!!1",
    "double-not-nan": "!!(0/0)",
    "double-not-infinity": "!!(1/0)",
    "not-empty-string": "!''",
    "not-nonempty-string": "!'0'",
    "not-null": "!null",
    "not-undefined": "!undefined",
    "function-value": "(function(){})",
    "native-function-value": "fetch",
    "class-value": "(class {})",
}
_SOURCES = {
    f"{statement}-{name}": (
        "const a=['/api/first','/api/second'];"
        f"{statement}({condition}){{a.shift();{'break;' if statement == 'while' else ''}}}"
        "fetch(a[0]);"
    )
    for statement in ("if", "while")
    for name, condition in _CONDITIONS.items()
}
_SOURCES.update({
    "object-hooks-unused": (
        "const value={valueOf(){throw 0},toString(){throw 0}};"
        "if(!!value)fetch('/api/truthy');else fetch('/api/dead');"
    ),
    "getter-once": (
        "let calls=0;const holder={get value(){calls++;return []}};"
        "if(!!holder.value)fetch('/api/'+calls);"
    ),
    "normal-throw-union": (
        "try{const value=flag?(()=>{throw 0})():[];"
        "if(!!value)fetch('/api/normal');else fetch('/api/dead')}"
        "catch{fetch('/api/caught')}"
    ),
    "truthy-falsy-union": (
        "const value=flag?[]:null;"
        "if(!!value)fetch('/api/truthy');else fetch('/api/falsy');"
    ),
    "tdz-throws-before-negation": (
        "{try{!value;fetch('/api/dead')}catch{fetch('/api/caught')}let value=[]}"
    ),
    "rotating-decoder": (
        "function data(){var a=['7junk','11junk','5junk'];data=()=>a;return data()}"
        "function decode(i){var a=data();decode=function(i){return a[i]};return decode(i)}"
        "(function(get,target){var a=get();while(!![]){try{"
        "var v=parseInt(decode(0))*2+parseInt(decode(1));if(v===target)break;"
        "else a.push(a.shift())}catch{a.push(a.shift())}}})(data,17);"
        "fetch('/api/'+decode(0));"
    ),
    "conditional-array": "fetch([]?'/api/truthy':'/api/dead');",
    "conditional-function": "fetch((()=>0)?'/api/truthy':'/api/dead');",
    "conditional-native-feature": (
        "const name=window.addEventListener?'addEventListener':'attachEvent';"
        "fetch('/api/'+name);"
    ),
    "conditional-native-null-override": (
        "window.addEventListener=null;"
        "const name=window.addEventListener?'addEventListener':'attachEvent';"
        "fetch('/api/'+name);"
    ),
    "conditional-getter-once": (
        "let calls=0;const holder={get value(){calls++;return fetch}};"
        "const value=holder.value?'/api/yes':'/api/dead';fetch(value+'/'+calls);"
    ),
    "conditional-getter-throws": (
        "const holder={get value(){throw 0}};"
        "try{fetch(holder.value?'/api/dead1':'/api/dead2')}catch{fetch('/api/caught')}"
    ),
    "native-feature-deferred-xhr": (
        "const name=window.addEventListener?'addEventListener':'attachEvent';"
        "const listen=window[name];"
        "listen('message',()=>{const xhr=new XMLHttpRequest();xhr.open('POST','/api/listener')});"
    ),
    "nullable-native-condition": (
        "const value=flag?fetch:null;"
        "if(value)fetch('/api/truthy');else fetch('/api/falsy');"
    ),
    "readonly-native-override": (
        "Object.defineProperty(window,'addEventListener',{value:window.addEventListener,writable:false});"
        "window.addEventListener=null;"
        "fetch(window.addEventListener?'/api/preserved':'/api/dead');"
    ),
    "saved-native-listener-override": (
        "const listen=window.addEventListener;window.addEventListener=null;"
        "listen('message',()=>{const xhr=new XMLHttpRequest();xhr.open('GET','/api/saved')});"
    ),
    "primitive-write-then-native-restore": (
        "const send=fetch;const replacement=null;window.fetch=replacement;"
        "send(window.fetch?'/api/dead':'/api/replaced');"
        "window.fetch=send;fetch('/api/restored');"
    ),
})
_SOURCES.update({
    f"noncallable-native-{name}": (
        f"const send=fetch;window.fetch={value};"
        "try{window.fetch(send('/api/argument'));send('/api/dead')}"
        "catch{send('/api/caught')}send('/api/after');"
    )
    for name, value in {
        "null": "null", "undefined": "undefined", "false": "false", "zero": "0", "empty": "''",
    }.items()
})


@pytest.fixture(scope="module")
def oracle():
    executable = shutil.which("node")
    if executable is None:
        pytest.skip("Node is required for the Boolean conversion oracle")
    script = """
const vm=require('node:vm'),fs=require('node:fs'),out={};
for(const [name,source] of Object.entries(JSON.parse(fs.readFileSync(0,'utf8')))){
  const observed=new Set();
  for(const flag of [false,true]){
    const calls=[],pending=[],sandbox={flag,fetch:value=>calls.push(String(value)),
      addEventListener:(name,callback)=>pending.push(callback),
      XMLHttpRequest:function(){this.open=(method,url)=>calls.push(String(url))}};
    sandbox.window=sandbox;
    vm.runInNewContext(source,sandbox,{timeout:1000});
    pending.forEach(callback=>callback({}));
    calls.forEach(value=>observed.add(value));
  }
  out[name]=[...observed];
}
process.stdout.write(JSON.stringify(out));
"""
    result = subprocess.run(
        [executable, "-e", script], input=json.dumps(_SOURCES),
        text=True, capture_output=True, check=True, timeout=10,
    )
    return json.loads(result.stdout)


@pytest.mark.parametrize("whole_engine", [False, True])
@pytest.mark.parametrize("name", _SOURCES)
def test_boolean_conditions_preserve_values_effects_and_completions(name, whole_engine, oracle):
    source = _SOURCES[name]
    parsed = parse_js(source)
    assert parsed.success and not parsed.partial and parsed.ast is not None
    ir = build_ir(parsed.ast, "condition-truthiness.js", "condition-truthiness")
    context = AnalysisContext(ir.file_url, ir.file_hash, source)
    if whole_engine:
        engine = RuleEngine(Config().rules)
        engine.register_defaults()
        findings = engine.analyze(ir, context)
    else:
        findings = list(EndpointDetector().match(ir, context))
    actual = [(row.extracted_value, row.confidence.value) for row in findings if row.value_type == "api_endpoint"]
    assert set(actual) == {(value, "high") for value in oracle[name]}


def test_discarded_falsy_union_tail_cannot_become_definitely_truthy():
    detector = EndpointDetector()
    objects = [detector._flow_binding("static_object", state={"identity": index}) for index in range(40)]
    union = detector._flow_path_union([*objects, detector._flow_binding("static_null")])
    assert union["kind"] == "path_union" and union["state"]["truncated"]
    assert detector._flow_binding_truthiness(union) is None


@pytest.mark.parametrize("state", [None, {}, {"alternatives": []}, {"alternatives": "invalid"}, {
    "alternatives": [{"kind": "static_object"}, None],
}])
def test_incomplete_union_metadata_cannot_prove_object_truthiness(state):
    assert EndpointDetector()._flow_binding_truthiness({"kind": "path_union", "state": state}) is None
