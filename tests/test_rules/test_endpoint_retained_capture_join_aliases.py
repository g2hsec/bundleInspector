"""Branch joins cannot turn retained closure heap aliases into stale snapshots."""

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


def _source(heap: str, join: str, detached_reader: bool) -> str:
    initial = "['/api/before',0]" if heap == "array" else "{url:'/api/before',other:0}"
    value_key = "0" if heap == "array" else "'url'"
    other_key = "1" if heap == "array" else "'other'"
    joins = {
        "changed-if": f"if(flag)a[{other_key}]=1;",
        "changed-logical": f"flag&&(a[{other_key}]=1);",
        "equal-if": f"if(flag)a[{other_key}]=1;else a[{other_key}]=1;",
        "noop-if": "if(flag){}",
        "caught-throw": "try{if(flag)throw 0}catch{}",
    }
    reader = "read()" if detached_reader else "p.read()"
    return (
        f"function make(){{const a={initial};return {{a,read:()=>a[{value_key}]}}}}"
        "const p=make();const a=p.a;const read=p.read;"
        f"{joins[join]}a[{value_key}]='/api/after';fetch({reader});"
    )


_CASES = {
    f"{heap}/{join}/{reader}": _source(heap, join, reader == "detached")
    for heap in ("array", "object")
    for join in ("changed-if", "changed-logical", "equal-if", "noop-if", "caught-throw")
    for reader in ("member", "detached")
}


@pytest.fixture(scope="module")
def oracle():
    node = shutil.which("node")
    if node is None:
        pytest.skip("Node is required for the retained alias join oracle")
    script = """
const vm=require('node:vm'),fs=require('node:fs'),out={};
for(const [name,source] of Object.entries(JSON.parse(fs.readFileSync(0,'utf8')))){
  const values=new Set();
  for(const flag of [false,true]){
    vm.runInNewContext(source,{flag,fetch:x=>values.add(String(x))},{timeout:1000});
  }
  out[name]=[...values];
}
process.stdout.write(JSON.stringify(out));
"""
    completed = subprocess.run(
        [node, "-e", script], input=json.dumps(_CASES), text=True,
        capture_output=True, check=True, timeout=10,
    )
    return json.loads(completed.stdout)


@pytest.mark.parametrize("whole_engine", [False, True])
@pytest.mark.parametrize("name", _CASES)
def test_retained_heap_capture_after_join_never_uses_a_stale_value(name, whole_engine, oracle):
    source = _CASES[name]
    parsed = parse_js(source)
    assert parsed.success and not parsed.partial and parsed.ast is not None
    ir = build_ir(parsed.ast, "retained-capture-join.js", "retained-capture-join")
    context = AnalysisContext(ir.file_url, ir.file_hash, source)
    if whole_engine:
        engine = RuleEngine(Config().rules)
        engine.register_defaults()
        findings = engine.analyze(ir, context)
    else:
        findings = list(EndpointDetector().match(ir, context))
    endpoints = [row for row in findings if row.value_type == "api_endpoint"]
    runtime_values = set(oracle[name])
    assert runtime_values == {"/api/after"}
    assert endpoints
    assert all(
        row.confidence.value != "high" or row.extracted_value in runtime_values
        for row in endpoints
    )
    if "/equal-if/" in name or "/noop-if/" in name or "/caught-throw/" in name:
        assert {(row.extracted_value, row.confidence.value) for row in endpoints} == {
            ("/api/after", "high")
        }
