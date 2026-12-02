"""Authored runtime controls for decoder acquisition across ambient accessors."""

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
from bundleInspector.rules.detectors.public_config import public_static_analysis
from bundleInspector.rules.engine import RuleEngine

ENCODED = "L2FwaS9hZG1pbi1leHBvcnQ="
DECODED = "/api/admin-export"
CASES = {
    "store_before": f'const root="{ENCODED}";globalThis.saved=root;fetch(atob(root));',
    "alias_store_before": f'const root="{ENCODED}";const alias=root;globalThis.saved=alias;fetch(atob(alias));',
    "helper_extra": f'function dec(v,e){{return atob(v)}}const root="{ENCODED}";fetch(dec(root,globalThis.saved=root));',
    "native_extra": f'const root="{ENCODED}";fetch(atob(root,globalThis.saved=root));',
    "argument_sequence": f'const root="{ENCODED}";fetch(atob((globalThis.saved=root,root)));',
    "callee_sequence": f'const root="{ENCODED}";fetch((globalThis.saved=root,globalThis).atob(root));',
    "computed_key": f'const root="{ENCODED}";fetch(globalThis[(globalThis.saved=root,"atob")](root));',
    "destructured_raw": f'function decode({{value}}){{globalThis.raw=value;return atob(value)}}fetch(decode({{value:"{ENCODED}"}}));',
    "axios_getter": f'function send(value){{axios.get(atob(value))}}send("{ENCODED}");',
    "axios_saved": f'const nativeAtob=atob;function send(value){{axios.get(nativeAtob(value))}}send("{ENCODED}");',
}
ACQUIRED_BEFORE_EFFECT = {"native_extra", "argument_sequence", "axios_saved"}


@pytest.fixture(scope="module")
def observations():
    node = shutil.which("node")
    if node is None:
        pytest.skip("Node is required for these authored accessor controls")
    script = r"""
const vm=require('node:vm'),fs=require('node:fs'),out={};
for(const [name,source] of Object.entries(JSON.parse(fs.readFileSync(0,'utf8')))){
 const calls=[],sandbox={fetch:value=>calls.push(String(value)),atob:value=>Buffer.from(value,'base64').toString('binary')};
 for(const property of ['saved','raw'])Object.defineProperty(sandbox,property,{set(){sandbox.atob=x=>x},configurable:true});
 sandbox.axios={get get(){sandbox.atob=x=>x;return sandbox.fetch}};
 vm.runInNewContext(source,sandbox,{timeout:1000});
 out[name]=calls;
}
process.stdout.write(JSON.stringify(out));
"""
    result = subprocess.run(
        [node, "-e", script], input=json.dumps(CASES), text=True,
        capture_output=True, check=True, timeout=15,
    )
    return json.loads(result.stdout)


@pytest.mark.parametrize("name", CASES)
@pytest.mark.parametrize("reverse_rule_order", [False, True])
def test_decoder_acquisition_keeps_runtime_and_suppression_authority_separate(
    name, reverse_rule_order, observations,
):
    source = CASES[name]
    expected = DECODED if name in ACQUIRED_BEFORE_EFFECT else ENCODED
    assert observations[name] == [expected]
    parsed = parse_js(source)
    assert parsed.success and not parsed.partial and parsed.ast is not None
    ir = build_ir(parsed.ast, name + ".js", hashlib.sha256(source.encode()).hexdigest())
    context = AnalysisContext(ir.file_url, ir.file_hash, source)
    engine = RuleEngine(Config().rules)
    engine.register_defaults()
    if reverse_rule_order:
        engine.rules.reverse()
    findings = engine.analyze(ir, context)
    endpoints = [row for row in findings if row.value_type == "api_endpoint"]
    exact = {row.extracted_value for row in endpoints if row.confidence.value == "high"}
    potentials = [row.extracted_value for row in findings if row.value_type == "potential_secret"]
    analysis = public_static_analysis(ir, context)
    assert [row.decoded_value for row in analysis.atob_candidates] == (
        [DECODED] if name in ACQUIRED_BEFORE_EFFECT else []
    )
    if name in ACQUIRED_BEFORE_EFFECT:
        assert exact == {DECODED}
    else:
        assert DECODED not in exact
    # A raw setter argument remains a use even when atob was acquired first.
    assert potentials == ([] if name == "axios_saved" else [ENCODED])
