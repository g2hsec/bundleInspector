"""Opaque calls can reach writes through readonly closures without preserving stale callables."""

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

_CASES = {
    "captured-fetch-writer": (
        "let parser=fetch;function make(){const cb=()=>parser=x=>0;return ()=>cb()}"
        "opaque(make());parser('/api/stale');",
        [], [],
    ),
    "captured-scalar-writer": (
        "let url='/api/stale';function make(){const cb=()=>url='/api/after';return ()=>cb()}"
        "opaque(make());fetch(url);",
        ["/api/after"], [("${dynamic}", "low")],
    ),
    "captured-constructor-writer": (
        "let Constructor=XMLHttpRequest;function make(){"
        "const cb=()=>Constructor=class{open(){}send(){}};return ()=>cb()}"
        "opaque(make());const xhr=new Constructor();xhr.open('GET','/api/stale');xhr.send();",
        [], [],
    ),
    "saved-native-snapshot": (
        "let parser=fetch;const saved=parser;"
        "function make(){const cb=()=>parser=x=>0;return ()=>cb()}"
        "opaque(make());saved('/api/saved');parser('/api/stale');",
        ["/api/saved"], [("/api/saved", "high")],
    ),
    "unwritten-callable-control": (
        "let parser=fetch;function make(){const cb=()=>{};return ()=>cb()}"
        "opaque(make());parser('/api/native');",
        ["/api/native"], [("/api/native", "high")],
    ),
    "shadowed-parameter-control": (
        "let parser=fetch;function make(){const cb=parser=>parser=x=>0;return ()=>cb()}"
        "opaque(make());parser('/api/native');",
        ["/api/native"], [("/api/native", "high")],
    ),
    "retained-global-slot-replacement": (
        "function make(){const w=window;return ()=>w.fetch('/api/unreachable')}"
        "const read=make();window.fetch=x=>0;read();",
        [], [],
    ),
    "direct-global-alias-replacement": (
        "const w=window;window.fetch=x=>0;w.fetch('/api/unreachable');",
        [], [],
    ),
    "caller-eval-array-alias": (
        "const native=fetch;function make(){const a=['/api/stale'];return {a,read:()=>a[0]}}"
        "const p=make();eval(\"p.a[0]='/api/after'\");native(p.read());",
        ["/api/after"], [("${dynamic}", "low")],
    ),
    "caller-eval-returned-array": (
        "const native=fetch;function make(){const a=['/api/stale'];return ()=>a}"
        "const read=make();eval(\"read()[0]='/api/after'\");native(read()[0]);",
        ["/api/after"], [("${dynamic}", "low")],
    ),
    "caller-eval-unresolved-source": (
        "const native=fetch;function make(){const a=['/api/stale'];return {a,read:()=>a[0]}}"
        "const p=make();eval(code);native(p.read());",
        ["/api/after"], [("${dynamic}", "low")],
    ),
    "pure-eval-control": (
        "function make(){const x='/api/value';return ()=>x}const read=make();"
        "eval('var unrelated=1');fetch(read());",
        ["/api/value"], [("/api/value", "high")],
    ),
    "eval-shadowed-root-control": (
        "const native=fetch;function make(){const a=['/api/value'];return {a,read:()=>a[0]}}"
        "const p=make();{const p={a:['/api/old']};eval(\"p.a[0]='/api/after'\");}native(p.read());",
        ["/api/value"], [("/api/value", "high")],
    ),
    "eval-mutable-parse-int-alias": (
        "const native=fetch;let read=parseInt;eval(\"read=()=>93\");native('/api/'+read('42'));",
        ["/api/93"], [("${dynamic}", "low")],
    ),
    "eval-mutable-fetch-alias": (
        "let read=fetch;eval(\"read=()=>93\");read('/api/stale');",
        [], [],
    ),
    "eval-mutable-constructor-alias": (
        "let Constructor=XMLHttpRequest;eval(\"Constructor=class{open(){}send(){}}\");"
        "const xhr=new Constructor();xhr.open('GET','/api/stale');xhr.send();",
        [], [],
    ),
    "eval-saved-callable-control": (
        "const native=fetch;let read=parseInt;const saved=read;"
        "eval(\"read=()=>93\");native('/api/'+saved('42'));",
        ["/api/42"], [("/api/42", "high")],
    ),
    "eval-shadowed-callable-control": (
        "const native=fetch;let read=parseInt;{let read=()=>17;eval(\"read=()=>93\");}"
        "native('/api/'+read('42'));",
        ["/api/42"], [("/api/42", "high")],
    ),
    "indirect-eval-global-array": (
        "const native=fetch;function make(){const a=['/api/stale'];return {a,read:()=>a[0]}}"
        "const p=make();(0,eval)(\"p.a[0]='/api/after'\");native(p.read());",
        ["/api/after"], [("${dynamic}", "low")],
    ),
    "indirect-eval-unresolved-global-array": (
        "const native=fetch;function make(){const a=['/api/stale'];return {a,read:()=>a[0]}}"
        "const p=make();(0,eval)(globalThis.code);native(p.read());",
        ["/api/after"], [("${dynamic}", "low")],
    ),
    "indirect-eval-local-array-control": (
        "function run(){const native=fetch;const a=['/api/local'];"
        "(0,eval)(localEvalCode);native(a[0]);}run();",
        ["/api/local"], [("/api/local", "high")],
    ),
}


@pytest.fixture(scope="module")
def oracle():
    executable = shutil.which("node")
    if executable is None:
        pytest.skip("Node is required for the retained exposure oracle")
    script = """
const vm=require('node:vm'),fs=require('node:fs'),out={};
for(const [name,source] of Object.entries(JSON.parse(fs.readFileSync(0,'utf8')))){
    const calls=[];
    function XMLHttpRequest(){}
    XMLHttpRequest.prototype.open=function(method,url){calls.push(String(url))};
    XMLHttpRequest.prototype.send=function(){};
    const sandbox={fetch:value=>calls.push(String(value)),XMLHttpRequest,opaque:fn=>fn(),
        code:"p.a[0]='/api/after'",localEvalCode:"window.unrelated=1"};
    sandbox.window=sandbox;sandbox.self=sandbox;
    vm.runInNewContext(source,sandbox,{timeout:1000});
    out[name]=calls;
}
process.stdout.write(JSON.stringify(out));
"""
    result = subprocess.run(
        [executable, "-e", script],
        input=json.dumps({name: case[0] for name, case in _CASES.items()}),
        text=True, capture_output=True, check=True, timeout=10,
    )
    return json.loads(result.stdout)


@pytest.mark.parametrize("whole_engine", [False, True])
@pytest.mark.parametrize("name", _CASES)
def test_retained_callback_exposure_revokes_only_written_live_cells(name, whole_engine, oracle):
    source, native_calls, expected = _CASES[name]
    assert oracle[name] == native_calls
    parsed = parse_js(source)
    assert parsed.success and not parsed.partial and parsed.ast is not None
    ir = build_ir(parsed.ast, "retained-exposure.js", "retained-exposure")
    context = AnalysisContext(ir.file_url, ir.file_hash, source)
    if whole_engine:
        engine = RuleEngine(Config().rules)
        engine.register_defaults()
        findings = engine.analyze(ir, context)
    else:
        findings = list(EndpointDetector().match(ir, context))
    actual = [
        (row.extracted_value, row.confidence.value)
        for row in findings if row.value_type == "api_endpoint"
    ]
    assert actual == expected
