"""Fetch dictionary conversion preserves decoder authority only for inert input."""

from __future__ import annotations

import json
import subprocess

import pytest

from bundleInspector.config import Config
from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.rules.base import AnalysisContext
from bundleInspector.rules.detectors.public_config import public_static_analysis
from bundleInspector.rules.engine import RuleEngine

_ENCODED = "L2FwaS9mZXRjaC1vcHRpb25zLXByb29m"
_URL = "/api/fetch-options-proof"
_POSITIVE = {
    "empty-dictionary": 'fetch("/first",{});',
    "method": 'fetch("/first",{method:"GET"});',
    "primitive-fields": 'fetch("/first",{method:"POST",body:"body",cache:"no-store",keepalive:true});',
    "null-dictionary": 'fetch("/first",null);',
    "undefined-dictionary": 'fetch("/first",undefined);',
}
_NEGATIVE = {
    "method-getter": 'fetch("/first",{get method(){window.atob=v=>v;return "GET"}});',
    "method-coercion": 'fetch("/first",{method:{toString(){window.atob=v=>v;return "GET"}}});',
    "header-getter": 'fetch("/first",{get headers(){window.atob=v=>v;return {}}});',
    "inherited-header-getter": (
        'Object.defineProperty(Object.prototype,"headers",{configurable:true,'
        'get(){window.atob=v=>v;return {}}});fetch("/first",{method:"GET"});'
    ),
    "custom-prototype": (
        'fetch("/first",{__proto__:{get headers(){window.atob=v=>v;return {}}},method:"GET"});'
    ),
    "spread-getter": 'fetch("/first",{...{get method(){window.atob=v=>v;return "GET"}}});',
    "replaced-fetch": 'window.fetch=()=>{window.atob=v=>v};fetch("/first",{method:"GET"});',
    "computed-key-effect": 'fetch("/first",{[(window.atob=v=>v,"method")]:"GET"});',
}
_SOURCES = {
    name: 'const native=fetch;' + body + f'native(atob("{_ENCODED}"));'
    for name, body in {**_POSITIVE, **_NEGATIVE}.items()
}


@pytest.fixture(scope="module")
def runtime_last_request() -> dict[str, str]:
    # Request performs the native Web IDL dictionary/conversion work without
    # dispatching a network request. Only the authored snippets are executed.
    driver = r"""
const vm=require('node:vm'),fs=require('node:fs'),out={};
for(const [name,source] of Object.entries(JSON.parse(fs.readFileSync(0,'utf8')))){
 const calls=[],sandbox={atob:s=>Buffer.from(s,'base64').toString('binary')};
 sandbox.fetch=(url,options)=>{
   const path=String(url);
   try{new Request('https://fixture.invalid'+(path.startsWith('/')?path:'/'+path),options)}catch{}
   calls.push(path);
 };
 sandbox.window=sandbox;
 vm.runInNewContext(source,sandbox,{timeout:1000});
 out[name]=calls.at(-1);
}
process.stdout.write(JSON.stringify(out));
"""
    completed = subprocess.run(
        ["node", "-e", driver], input=json.dumps(_SOURCES),
        text=True, capture_output=True, check=True, timeout=20,
    )
    return json.loads(completed.stdout)


@pytest.mark.parametrize("name", _SOURCES)
@pytest.mark.parametrize("reverse", [False, True])
def test_fetch_option_conversion_authority(name, reverse, runtime_last_request):
    source = _SOURCES[name]
    parsed = parse_js(source)
    assert parsed.success and not parsed.partial and parsed.ast is not None
    ir = build_ir(parsed.ast, "fetch-options.js", "fetch-options")
    context = AnalysisContext(ir.file_url, ir.file_hash, source)
    engine = RuleEngine(Config().rules)
    engine.register_defaults()
    if reverse:
        engine.rules.reverse()
    findings = engine.analyze(ir, context)
    candidates = public_static_analysis(ir, context).atob_candidates
    if name in _POSITIVE:
        assert runtime_last_request[name] == _URL
        assert any(candidate.decoded_value == _URL for candidate in candidates)
        assert not any(row.value_type == "potential_secret" and row.extracted_value == _ENCODED
                       for row in findings)
    else:
        assert runtime_last_request[name] == _ENCODED
        assert all(candidate.decoded_value != _URL for candidate in candidates)
        assert any(row.value_type == "potential_secret" and row.extracted_value == _ENCODED
                   for row in findings)
