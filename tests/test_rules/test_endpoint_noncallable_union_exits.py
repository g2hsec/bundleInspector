"""A noncallable alternative throws after arguments without running the callable body."""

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
    "fetch-undefined": (
        "let call;if(flag)call=fetch;try{call('/api/native')}catch{fetch('/api/caught')}",
        [["/api/caught"], ["/api/native"]],
        [("/api/native", "high"), ("/api/caught", "high")],
    ),
    "fetch-null": (
        "const call=flag?fetch:null;try{call('/api/native')}catch{fetch('/api/caught')}",
        [["/api/caught"], ["/api/native"]],
        [("/api/native", "high"), ("/api/caught", "high")],
    ),
    "fetch-zero": (
        "const call=flag?fetch:0;try{call('/api/native')}catch{fetch('/api/caught')}",
        [["/api/caught"], ["/api/native"]],
        [("/api/native", "high"), ("/api/caught", "high")],
    ),
    "custom-undefined": (
        "let url='/api/before';function local(){url='/api/body';fetch('/api/local')}"
        "const call=flag?local:undefined;try{call(url='/api/argument')}catch{fetch(url)}",
        [["/api/argument"], ["/api/local"]],
        [("/api/local", "high"), ("/api/argument", "high")],
    ),
    "post-argument-state": (
        "let url='/api/before';const call=flag?fetch:null;"
        "try{call((url='/api/argument','/api/native'))}catch{fetch(url)}",
        [["/api/argument"], ["/api/native"]],
        [("/api/native", "high"), ("/api/argument", "high")],
    ),
    "getter-argument": (
        "const argument={get url(){fetch('/api/getter');return '/api/native'}};"
        "const call=flag?fetch:undefined;try{call(argument.url)}catch{fetch('/api/caught')}",
        [["/api/getter", "/api/caught"], ["/api/getter", "/api/native"]],
        [("/api/getter", "high"), ("/api/native", "high"), ("/api/caught", "high")],
    ),
    "optional-nullish": (
        "const call=flag?fetch:undefined;"
        "try{call?.((fetch('/api/argument'),'/api/native'))}catch{fetch('/api/caught')}",
        [[], ["/api/argument", "/api/native"]],
        [("/api/native", "high"), ("/api/argument", "high")],
    ),
    "optional-nonnull": (
        "const call=flag?fetch:0;"
        "try{call?.((fetch('/api/argument'),'/api/native'))}catch{fetch('/api/caught')}",
        [["/api/argument", "/api/caught"], ["/api/argument", "/api/native"]],
        [("/api/native", "high"), ("/api/argument", "high"), ("/api/caught", "high")],
    ),
    "definite-null": (
        "const call=null;try{call(fetch('/api/argument'))}catch{fetch('/api/caught')}",
        [["/api/argument", "/api/caught"], ["/api/argument", "/api/caught"]],
        [("/api/argument", "high"), ("/api/caught", "high")],
    ),
    "definite-undefined": (
        "let call;try{call(fetch('/api/argument'))}catch{fetch('/api/caught')}",
        [["/api/argument", "/api/caught"], ["/api/argument", "/api/caught"]],
        [("/api/argument", "high"), ("/api/caught", "high")],
    ),
    "nullish-member-base": (
        "const target=null;try{target.call(fetch('/api/unreachable'))}catch{fetch('/api/caught')}",
        [["/api/caught"], ["/api/caught"]],
        [("/api/caught", "high")],
    ),
    "unknown-union-control": (
        "const call=flag?fetch:external;call('/api/native');",
        [[], ["/api/native"]],
        [],  # An opaque callable alternative keeps the native endpoint unproven.
    ),
    "custom-union-control": (
        "function local(){fetch('/api/local')}const call=flag?fetch:local;call('/api/native');",
        [["/api/local"], ["/api/native"]],
        [("/api/local", "high"), ("/api/native", "medium")],
    ),
    "exact-native-control": (
        "try{fetch('/api/native')}catch{fetch('/api/unreachable')}",
        [["/api/native"], ["/api/native"]],
        [("/api/native", "high")],
    ),
}


@pytest.fixture(scope="module")
def oracle():
    executable = shutil.which("node")
    if executable is None:
        pytest.skip("Node is required for the noncallable union oracle")
    script = """
const vm=require("node:vm"),fs=require("node:fs"),out={};
for(const [name,source] of Object.entries(JSON.parse(fs.readFileSync(0,"utf8")))){
    out[name]=[false,true].map(flag=>{
        const calls=[];
        vm.runInNewContext(source,{flag,external(){},fetch:value=>{
            calls.push(String(value));
        }},{timeout:1000});
        return calls;
    });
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
def test_noncallable_union_preserves_post_argument_throw_exit(name, whole_engine, oracle):
    source, native_calls, expected = _CASES[name]
    assert oracle[name] == native_calls
    parsed = parse_js(source)
    assert parsed.success and not parsed.partial and parsed.ast is not None
    ir = build_ir(parsed.ast, "noncallable-union.js", "noncallable-union")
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
    assert sorted(actual) == sorted(expected)
