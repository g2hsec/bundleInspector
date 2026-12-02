"""Exact native vector transfers never erase independent raw occurrences."""

from __future__ import annotations

import json
import shutil
import subprocess
from collections import Counter

import pytest

from bundleInspector.config import Config
from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.rules.base import AnalysisContext
from bundleInspector.rules.engine import RuleEngine

OLD = "L2FwaS9hZG1pbi1leHBvcnQ="
NEW = "L2FwaS9vdGhlcg=="
OLD_URL = "/api/admin-export"
NEW_URL = "/api/other"
PREFIX = f'const args=["{OLD}"],invoke=atob.apply;const decode=invoke.bind(atob,null,args);'
PUSH = f'args.push("{NEW}");'
FILL = f'args.fill("{NEW}");'
FETCH = "fetch(decode());"

RAW_CASES = {
    "fill-raw-read-after": (PREFIX + FILL + FETCH + "globalThis.raw=args[0];", NEW_URL, NEW),
    "shift-raw-read-before-move": (
        PREFIX + PUSH + "globalThis.raw=args[1];args.shift();" + FETCH, NEW_URL, NEW,
    ),
    "vector-escape-after": (PREFIX + FILL + FETCH + "globalThis.raw=args;", NEW_URL, NEW),
    "alias-read-after": (
        PREFIX + FILL + FETCH + "const alias=args;globalThis.raw=alias[0];", NEW_URL, NEW,
    ),
    "consumed-fill-result": (
        PREFIX + f'globalThis.raw=args.fill("{NEW}");' + FETCH, NEW_URL, NEW,
    ),
    "consumed-push-result": (
        PREFIX + f'const count=args.push("{NEW}");' + FETCH, OLD_URL, OLD,
    ),
    "consumed-shift-result": (
        PREFIX + PUSH + "const removed=args.shift();" + FETCH, NEW_URL, NEW,
    ),
    "after-use-native-operation": (
        PREFIX + FILL + FETCH + 'args.push("unrelated");', NEW_URL, NEW,
    ),
    "bound-decoder-escape": (
        PREFIX + FILL + FETCH + "globalThis.exposed=decode;", NEW_URL, NEW,
    ),
    "own-return-this-policy": (
        f'const args=["{OLD}"],invoke=atob.apply;'
        "args.fill=function(value){void value;return this};"
        "const decode=invoke.bind(atob,null,args);" + FILL + FETCH, OLD_URL, OLD,
    ),
    "prototype-return-this-policy": (
        "const original=Array.prototype.fill;"
        "Array.prototype.fill=function(value){void value;return this};try{"
        + PREFIX + FILL + FETCH + "}finally{Array.prototype.fill=original}", OLD_URL, OLD,
    ),
    "own-return-element-policy": (
        f'const args=["{OLD}"],invoke=atob.apply;args.shift=function(){{return this[0]}};'
        "const decode=invoke.bind(atob,null,args);" + PUSH + "args.shift();" + FETCH, OLD_URL, OLD,
    ),
    "prototype-return-element-policy": (
        "const original=Array.prototype.shift;Array.prototype.shift=function(){return this[0]};try{"
        + PREFIX + PUSH + "args.shift();" + FETCH + "}finally{Array.prototype.shift=original}", OLD_URL, OLD,
    ),
    "selected-method-replaced": (
        f'const args=["{OLD}"],invoke=atob.apply;'
        "args.push=function(value){void value;return this.length};"
        "const decode=invoke.bind(atob,null,args);args.push=function(value){void value;return this[0]};"
        + PUSH + FETCH, OLD_URL, OLD,
    ),
}


def _scan(source: str, reverse: bool):
    parsed = parse_js(source)
    assert parsed.success and not parsed.partial and parsed.ast is not None
    ir = build_ir(parsed.ast, "vector-transfer.js", "vector-transfer")
    context = AnalysisContext(ir.file_url, ir.file_hash, source)
    engine = RuleEngine(Config().rules)
    engine.register_defaults()
    if reverse:
        engine.rules.reverse()
    findings = engine.analyze(ir, context)
    return findings, context


@pytest.fixture(scope="module")
def runtime():
    executable = shutil.which("node")
    if executable is None:
        pytest.skip("Node is required for vector transfer ownership controls")
    script = '''const vm=require("node:vm"),fs=require("node:fs"),out={};
for(const [name,source]of Object.entries(JSON.parse(fs.readFileSync(0,"utf8")))){
const fetched=[],sandbox={fetch:value=>fetched.push(value),atob:globalThis.atob};
vm.runInNewContext(source,sandbox,{timeout:1000});out[name]=fetched;
}process.stdout.write(JSON.stringify(out));'''
    completed = subprocess.run(
        [executable, "-e", script], input=json.dumps({name: row[0] for name, row in RAW_CASES.items()}),
        capture_output=True, text=True, check=True, timeout=10,
    )
    return json.loads(completed.stdout)


@pytest.mark.parametrize("reverse", [False, True], ids=["forward", "reverse"])
@pytest.mark.parametrize("name", RAW_CASES)
def test_raw_use_or_unproved_transfer_retains_the_exact_encoded_origin(name, reverse, runtime):
    source, decoded, raw_origin = RAW_CASES[name]
    assert runtime[name] == [decoded]
    findings, _context = _scan(source, reverse)
    assert raw_origin in {
        finding.extracted_value for finding in findings if finding.value_type == "potential_secret"
    }


@pytest.mark.parametrize("reverse", [False, True], ids=["forward", "reverse"])
@pytest.mark.parametrize("independent", [f'globalThis.raw="{OLD}";', f'const other=["{OLD}"];globalThis.raw=other;'])
def test_equal_valued_independent_occurrence_is_not_transferred(independent, reverse):
    findings, _context = _scan(PREFIX + PUSH + FETCH + independent, reverse)
    potentials = Counter(
        finding.extracted_value for finding in findings if finding.value_type == "potential_secret"
    )
    assert potentials == Counter({OLD: 1, NEW: 1})
    assert [finding.extracted_value for finding in findings if finding.value_type == "api_endpoint"] == [OLD_URL]
