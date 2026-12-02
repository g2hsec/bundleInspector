"""Opaque callback/eval writes cannot retain stale exact scalar endpoint values."""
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

# Save the native function in opaque-global receiver fixtures so these cases
# isolate captured scalar writes even when the callback runner can replace global slots.
CASES = {
    "callback-string": ('const savedNativeFetch=fetch;let url="/api/top";globalThis.run(()=>url="/api/bottom");savedNativeFetch(url);', "/api/bottom", True),
    "callback-number": ('const savedNativeFetch=fetch;let n=1;globalThis.run(()=>n=2);savedNativeFetch(n===1?"/api/top":"/api/bottom");', "/api/bottom", True),
    "callback-bool": ('const savedNativeFetch=fetch;let flag=true;globalThis.run(()=>flag=false);savedNativeFetch(flag?"/api/top":"/api/bottom");', "/api/bottom", True),
    "callback-parameter": ('const savedNativeFetch=fetch;function scan(url){globalThis.run(()=>url="/api/bottom");savedNativeFetch(url)}scan("/api/top");', "/api/bottom", True),
    "callback-array": ('const savedNativeFetch=fetch;let url="/api/top";globalThis.run([()=>url="/api/bottom"]);savedNativeFetch(url);', "/api/bottom", True),
    "callback-object": ('const savedNativeFetch=fetch;let url="/api/top";globalThis.run({fn:()=>url="/api/bottom"});savedNativeFetch(url);', "/api/bottom", True),
    "callback-bound": ('const savedNativeFetch=fetch;let url="/api/top";function change(){url="/api/bottom"}globalThis.run(change.bind(null));savedNativeFetch(url);', "/api/bottom", True),
    "mutable-copy-of-const": ('const savedNativeFetch=fetch;const original="/api/top";let url=original;globalThis.run(()=>url="/api/bottom");savedNativeFetch(url);', "/api/bottom", True),
    "capture-scope-control": ('const savedNativeFetch=fetch;let url="/api/top";const change=()=>url="/api/bottom";{let url="/api/local";globalThis.run(change);savedNativeFetch(url)}', "/api/local", False),
    "shadowed-parameter-control": ('const savedNativeFetch=fetch;let url="/api/top";globalThis.run(function(url){url="/api/bottom"});savedNativeFetch(url);', "/api/top", False),
    "dead-write-control": ('const savedNativeFetch=fetch;let url="/api/top";globalThis.run(()=>{if(false)url="/api/bottom"});savedNativeFetch(url);', "/api/top", False),
    "const-write-control": ('const savedNativeFetch=fetch;const url="/api/top";try{globalThis.run(()=>url="/api/bottom")}catch{}savedNativeFetch(url);', "/api/top", False),
    "unescaped-control": ('const savedNativeFetch=fetch;let url="/api/top";function change(){url="/api/bottom"}globalThis.run(()=>{});savedNativeFetch(url);', "/api/top", False),
    "deferred-control": ('let url="/api/top";setTimeout(()=>url="/api/bottom",0);fetch(url);', "/api/top", False),
    "direct-eval-string": ('let url="/api/top";eval(\'url="/api/bottom"\');fetch(url);', "/api/bottom", True),
    "direct-eval-parameter": ('function scan(url){eval(\'url="/api/bottom"\');fetch(url)}scan("/api/top");', "/api/bottom", False),
    "indirect-eval-global": ('let url="/api/top";(0,eval)(\'url="/api/bottom"\');fetch(url);', "/api/bottom", True),
    "indirect-eval-local-control": ('let url="/api/global";function scan(){let url="/api/top";(0,eval)(\'url="/api/bottom"\');fetch(url)}scan();', "/api/top", False),
    "strict-eval-local-control": ('let url="/api/top";eval(\'"use strict";var url="/api/bottom"\');fetch(url);', "/api/top", False),
    "eval-var-redeclaration": ('var url="/api/top";eval(\'var url="/api/bottom"\');fetch(url);', "/api/bottom", True),
    "eval-var-parameter-redeclaration": ('function scan(url){eval(\'var url="/api/bottom"\');fetch(url)}scan("/api/top");', "/api/bottom", False),
    "indirect-eval-var-redeclaration": ('var url="/api/top";(0,eval)(\'var url="/api/bottom"\');fetch(url);', "/api/bottom", True),
    "strict-caller-eval-local-control": ('"use strict";var url="/api/top";eval(\'var url="/api/bottom"\');fetch(url);', "/api/top", False),
    "indirect-eval-var-local-control": ('var url="/api/global";function scan(){let url="/api/top";(0,eval)(\'var url="/api/bottom"\');fetch(url)}scan();', "/api/top", False),
    "eval-dead-write-control": ('let url="/api/top";eval(\'if(false)url="/api/bottom"\');fetch(url);', "/api/top", False),
    "tdz-control": ('const savedNativeFetch=fetch;try{globalThis.run(()=>url="/api/bottom");savedNativeFetch(url);let url="/api/top"}catch{savedNativeFetch("/api/caught")}', "/api/caught", False),
}


@pytest.fixture(scope="module")
def oracle():
    executable = shutil.which("node")
    if executable is None:
        pytest.skip("Node is required for the scalar-write oracle")
    script = '''const vm=require("node:vm");const cases=JSON.parse(require("node:fs").readFileSync(0,"utf8"));const out={};for(const [name,source]of Object.entries(cases)){const calls=[];vm.runInNewContext(source,{run:v=>(typeof v==="function"?v:Array.isArray(v)?v[0]:v.fn)(),fetch:v=>calls.push(String(v)),setTimeout:()=>{}},{timeout:1000});out[name]=calls}process.stdout.write(JSON.stringify(out));'''
    result = subprocess.run([executable, "-e", script], input=json.dumps({name: row[0] for name, row in CASES.items()}),
                            capture_output=True, text=True, check=True, timeout=10)
    return json.loads(result.stdout)


@pytest.mark.parametrize("name", CASES)
def test_escaped_scalar_authority_matches_native_effect_boundary(name, oracle):
    source, expected_runtime, uncertain = CASES[name]
    assert oracle[name] == [expected_runtime]
    parsed = parse_js(source)
    assert parsed.success and not parsed.partial and parsed.ast is not None
    ir = build_ir(parsed.ast, "escaped-scalar.js", "escaped-scalar")
    for whole_engine in (False, True):
        context = AnalysisContext(ir.file_url, ir.file_hash, source)
        if whole_engine:
            engine = RuleEngine(Config().rules)
            engine.register_defaults()
            rows = engine.analyze(ir, context)
        else:
            rows = list(EndpointDetector().match(ir, context))
        actual = [(row.extracted_value, row.confidence.value) for row in rows if row.value_type == "api_endpoint"]
        expected = [("${dynamic}", "low")] if uncertain else [(expected_runtime, "high")]
        if name in {"callback-number", "callback-bool"}:
            # The opaque runner may invoke the callback or skip it. Both literal
            # arms remain bounded possible targets; neither is an exact value.
            expected = [("/api/top", "medium"), ("/api/bottom", "medium")]
        assert actual == expected, (name, whole_engine, context.metadata.get("analysis_incomplete"))
        scalar_events = [event for event in context.metadata.get("analysis_incomplete", [])
                         if event["reason"] == "scalar_write_value_unresolved"]
        if uncertain:
            assert len(scalar_events) == 1
            assert scalar_events[0]["limit"] == 0


@pytest.mark.parametrize("name", ["callback-number", "callback-bool"])
def test_opaque_runner_can_keep_the_other_literal_arm(name):
    executable = shutil.which("node")
    if executable is None:
        pytest.skip("Node is required for the scalar-write oracle")
    script = r'''
const vm=require('node:vm');const calls=[];
vm.runInNewContext(process.argv[1],{run:()=>{},fetch:value=>calls.push(String(value))},{timeout:1000});
process.stdout.write(JSON.stringify(calls));
'''
    result = subprocess.run([executable, "-e", script, CASES[name][0]], check=True,
                            capture_output=True, text=True, timeout=5)
    assert json.loads(result.stdout) == ["/api/top"]
