"""Native event-listener aliases preserve deferred closure state."""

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

_PRELUDE = (
    "function data(){var a=['/api/value'];data=()=>a;return data()}"
    "function decode(i){var a=data();decode=function(i){return a[i]};return decode(i)}"
    "decode(0);const read=decode;const listen=window.addEventListener;let other;"
)
_EXPRESSIONS = {
    "global-member": "window.addEventListener",
    "bare-alias": "listen",
    "sequence-alias": "(0,listen)",
    "conditional-alias": "(flag?listen:listen)",
    "logical-alias": "(true&&listen)",
    "returned-alias": "(()=>listen)()",
    "assigned-alias": "(other=listen)",
}
_SOURCES = {
    f"{mode}-{name}": prefix + _PRELUDE + expression + "('message',()=>read(0));fetch(read(0));"
    for mode, prefix in (("ordinary", ""), ("strict", "'use strict';"))
    for name, expression in _EXPRESSIONS.items()
}
_SOURCES["primitive-event-and-option-unions"] = (
    _PRELUDE + "listen(flag?'message':'click',()=>read(0),flag?false:null);fetch(read(0));"
)


@pytest.fixture(scope="module")
def oracle():
    executable = shutil.which("node")
    if executable is None:
        pytest.skip("Node is required for the deferred closure oracle")
    # Model only Web IDL's global receiver substitution and deferred registration.
    # Browser validation of the receiver rule is recorded separately.
    script = """
const vm=require('node:vm'),fs=require('node:fs'),out={};
for(const [name,source] of Object.entries(JSON.parse(fs.readFileSync(0,'utf8')))){
  const observed=new Set();
  for(const flag of [false,true]){
    const calls=[],pending=[],context=vm.createContext({flag,pending,fetch:x=>calls.push(String(x))});
    vm.runInContext(`window=globalThis;addEventListener=function(name,callback){
      if(this!==globalThis)throw new TypeError('receiver');pending.push(callback);
    }`,context);
    vm.runInContext(source,context,{timeout:1000});
    pending.forEach(callback=>callback({}));calls.forEach(x=>observed.add(x));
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


def _analyze(source, whole_engine):
    parsed = parse_js(source)
    assert parsed.success and not parsed.partial and parsed.ast is not None
    ir = build_ir(parsed.ast, "deferred-alias.js", "deferred-alias")
    context = AnalysisContext(ir.file_url, ir.file_hash, source)
    if whole_engine:
        engine = RuleEngine(Config().rules)
        engine.register_defaults()
        findings = engine.analyze(ir, context)
    else:
        findings = list(EndpointDetector().match(ir, context))
    return {(row.extracted_value, row.confidence.value) for row in findings
            if row.value_type == "api_endpoint"}, context.metadata


@pytest.mark.parametrize("whole_engine", [False, True])
@pytest.mark.parametrize("name", _SOURCES)
def test_native_listener_alias_keeps_deferred_capture(name, whole_engine, oracle):
    actual, metadata = _analyze(_SOURCES[name], whole_engine)
    assert actual == {(value, "high") for value in oracle[name]}
    assert "deferred_callback_conversion_unresolved" not in {
        row.get("reason") for row in metadata.get("analysis_incomplete", [])
    }


@pytest.mark.parametrize("whole_engine", [False, True])
@pytest.mark.parametrize("call", [
    "const holder={listen};holder.listen('message',()=>read(0));",
    "listen({toString(){data()[0]='/api/changed';return 'message'}},()=>read(0));",
    "listen('message',()=>read(0),{get capture(){data()[0]='/api/changed';return false}});",
])
def test_receiver_and_observable_options_keep_conservative_barrier(call, whole_engine):
    actual, metadata = _analyze(_PRELUDE + call + "fetch(read(0));", whole_engine)
    assert ("/api/value", "high") not in actual
    assert "deferred_callback_conversion_unresolved" in {
        row.get("reason") for row in metadata.get("analysis_incomplete", [])
    }
