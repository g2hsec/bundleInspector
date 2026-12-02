"""Native parseInt values, authority, and coercion order at the endpoint boundary."""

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
from tests.fixtures.wpa_lane_support import authenticated

_EXPRESSIONS = {
    "decimal-prefix": 'parseInt("42tail")',
    "whitespace-sign": 'parseInt("\\uFEFF\\u00a0\\u2028 -42tail",10)',
    "not-js-whitespace": 'parseInt("\\u008542",10)',
    "hex-default": 'parseInt("+0XfF")',
    "hex-explicit": 'parseInt("-0xff!",16)',
    "hex-decimal": 'parseInt("0xff",10)',
    "no-binary-prefix": 'parseInt("0b11")',
    "no-octal-default": 'parseInt("077")',
    "radix-two": 'parseInt("1012",2)',
    "radix-thirty-six": 'parseInt("zZ!",36)',
    "invalid-first-digit": 'parseInt("2",2)',
    "invalid-empty-prefix": 'parseInt("-0x",16)',
    "no-unicode-digits": 'parseInt("１２",10)',
    "empty": 'parseInt("")',
    "missing": "parseInt()",
    "boolean-string": "parseInt(true,36)",
    "null-string": "parseInt(null,36)",
    "number-scientific": "parseInt(1e21)",
    "number-small-scientific": "parseInt(1e-7)",
    "number-small-decimal": "parseInt(1e-6)",
    "number-negative-zero": "1/parseInt(-0)",
    "string-negative-zero": '1/parseInt("-0")',
    "radix-string": 'parseInt("ff"," 0x10 ")',
    "radix-fraction": 'parseInt("10",2.9)',
    "radix-wrap": 'parseInt("10",4294967298)',
    "radix-negative-wrap": 'parseInt("10",-4294967294)',
    "radix-invalid": 'parseInt("10",37)',
    "radix-infinity": 'parseInt("0x10",1/0)',
    "number-rounding": 'parseInt("9007199254740993",10)',
    "hex-rounding": 'parseInt("20000000000001",16)',
    "overflow": 'parseInt("' + "9" * 400 + '")',
    "long-leading-zeroes": 'parseInt("' + "0" * 4096 + '42tail")',
    "long-overflow": 'parseInt("' + "9" * 4096 + '")',
    "decimal-permitted-rounding-agrees": 'parseInt("100000000000000000001")',
}
_SOURCES = {
    name: f'const n={expression};fetch("/api/"+n);'
    for name, expression in _EXPRESSIONS.items()
}
_SOURCES.update({
    "global-hosts": 'fetch("/api/"+window.parseInt("12")+"/"+self.parseInt("13")+"/"+globalThis.parseInt("14"));',
    "saved-alias": 'const saved=parseInt;window.parseInt=custom;fetch("/api/"+saved("42"));',
    "destructured-alias": 'const {parseInt:read}=window;fetch("/api/"+read("42"));',
    "lexical-shadow": '{const parseInt=()=>93;fetch("/api/"+parseInt("42"));}',
    "parameter-shadow": 'function run(parseInt){fetch("/api/"+parseInt("42"))}run(()=>93);',
    "callee-before-arguments": 'fetch("/api/"+parseInt((window.parseInt=custom,"42"),10));',
    "saved-after-exposure": 'const savedFetch=fetch,saved=parseInt;mutateGlobal(window);savedFetch("/api/"+saved("42"));',
    "const-callback-control": 'const read=parseInt;mutate(()=>{let read=custom});fetch("/api/"+read("42"));',
    "argument-before-coercion": 'let trace="";const value={toString(){trace+="S";return "12"}};const radix={valueOf(){trace+="R";return 10}};const n=parseInt((trace+="A",value),(trace+="B",radix),(trace+="E",0));fetch("/api/"+trace+"/"+n);',
    "string-conversion-throws": 'let trace="";try{parseInt({toString(){trace+="S";throw 0}},{valueOf(){trace+="R";return 10}},(trace+="E",0));fetch("/api/dead")}catch{fetch("/api/"+trace)}',
    "radix-conversion-throws": 'let trace="";try{parseInt({toString(){trace+="S";return "12"}},{valueOf(){trace+="R";throw 0}});fetch("/api/dead")}catch{fetch("/api/"+trace)}',
    "radix-after-empty-string": 'let trace="";const n=parseInt("",{valueOf(){trace="R";return 10}});fetch("/api/"+trace+"/"+n);',
    "coercion-shared-object": 'const radix={valueOf(){return 2}};const value={toString(){radix.valueOf=()=>10;return "12"}};fetch("/api/"+parseInt(value,radix));',
    "bigint-radix": 'try{parseInt("12",2n);fetch("/api/dead")}catch{fetch("/api/caught")}',
    "not-constructor": 'try{new parseInt(fetch("/api/argument"));fetch("/api/dead")}catch{fetch("/api/caught")}',
    "call-wrapper": 'fetch("/api/"+parseInt.call(null,"42"));',
    "apply-wrapper": 'fetch("/api/"+parseInt.apply(null,["42",10]));',
    "bound-wrapper": 'const read=parseInt.bind(null,"42");fetch("/api/"+read(10));',
    "optional-native": 'fetch("/api/"+parseInt?.("42"));',
    "argument-throws": 'try{parseInt((()=>{throw 0})(),fetch("/api/dead-argument"));fetch("/api/dead")}catch{fetch("/api/caught")}',
    "ordinary-hook-fallback": 'const value={toString(){return {}},valueOf(){return "42"}};fetch("/api/"+parseInt(value));',
    "ordinary-hooks-nonprimitive": 'try{parseInt({toString(){return {}},valueOf(){return {}}});fetch("/api/dead")}catch{fetch("/api/caught")}',
    "getter-hook": 'let trace="";const value={get toString(){trace+="G";return ()=>"42"}};const n=parseInt(value);fetch("/api/"+trace+"/"+n);',
    "const-callback-other-scope": 'const savedFetch=fetch,read=parseInt;{let read=custom;mutate(()=>{read=custom})}savedFetch("/api/"+read("42"));',
})
_UNCERTAIN = {
    "global-overwrite": 'window.parseInt=custom;fetch("/api/"+parseInt("42"));',
    "bare-overwrite": 'parseInt=custom;fetch("/api/"+globalThis.parseInt("42"));',
    "escaped-writer": 'let read=parseInt;mutate(()=>{read=custom});fetch("/api/"+read("42"));',
    "unknown-conversion": 'const savedFetch=fetch;const n=parseInt(runtimeValue,10);savedFetch("/api/"+n);',
    "decimal-permitted-rounding-differs": 'fetch("/api/"+parseInt("100000000000000008193"));',
    "radix-permitted-approximation": 'fetch("/api/"+parseInt("zzzzzzzzzzzz",36));',
    "bigint-string-opaque": 'fetch("/api/"+parseInt(42n));',
    "opaque-apply-effects": 'const savedFetch=fetch,read=parseInt.bind(null,"42",10);let url="/api/before";const args={get length(){url="/api/after";return 0}};const n=read.apply(null,args);savedFetch(url+"/"+n);',
    "spread-effects": 'const savedFetch=fetch,read=parseInt;let url="/api/before";const extras={[Symbol.iterator](){url="/api/after";return [][Symbol.iterator]()}};const n=read("42",10,...extras);savedFetch(url+"/"+n);',
}
_METHOD_MUTATIONS = {
    "saved-call": 'read.call=()=>93;const n=read.call(null,"42");',
    "saved-apply": 'read.apply=()=>93;const n=read.apply(null,["42"]);',
    "saved-bind": 'read.bind=()=>()=>93;const n=read.bind(null,"42")();',
    "second-alias": 'const second=parseInt;read.call=()=>93;const n=second.call(null,"42");',
    "global-restore": 'read.call=()=>93;window.parseInt=read;const n=window.parseInt.call(null,"42");',
    "global-property": 'read.call=()=>93;const n=globalThis.parseInt.call(null,"42");',
    "opaque-function": 'mutateParser(read);const n=read.call(null,"42");',
    "opaque-container": 'mutateContainer({read});const n=read.call(null,"42");',
    "function-prototype": 'Function.prototype.call=()=>93;const n=read.call(null,"42");',
}
_METHOD_SOURCES = {
    name: 'const savedFetch=fetch,read=parseInt;' + body
    + 'savedFetch("/api/method/"+n);savedFetch("/api/direct/"+read("42"));'
    for name, body in _METHOD_MUTATIONS.items()
}
_METHOD_SOURCES.update({
    name: 'const savedFetch=fetch,read=parseInt.bind(null,"42");' + body
    + 'savedFetch("/api/method/"+read.call(null));savedFetch("/api/direct/"+read());'
    for name, body in {
        "bound-own-method": 'read.call=()=>93;',
        "bound-exposed-method": 'mutateParser(read);',
    }.items()
})
_SAVED_BOUND = (
    'const savedFetch=fetch,read=parseInt,prior=read.bind(null,"42");'
    'read.bind=()=>()=>93;savedFetch("/api/"+prior());'
)


@pytest.fixture(scope="module")
def oracle():
    node = shutil.which("node")
    if node is None:
        pytest.skip("Node is required for the native parseInt semantic oracle")
    script = """
const vm=require('node:vm'),fs=require('node:fs'),out={};
const sources=JSON.parse(fs.readFileSync(0,'utf8'));
for(const [name,source] of Object.entries(sources)){
    const calls=[];
    const sandbox={fetch:value=>calls.push(String(value)),custom:()=>93,
        mutate:callback=>callback(),mutateGlobal:host=>{host.parseInt=()=>93},
        mutateParser:parser=>{parser.call=()=>93},
        mutateContainer:holder=>{holder.read.call=()=>93},
        runtimeValue:{toString(){return '12'}}};
    sandbox.window=sandbox;sandbox.self=sandbox;
    vm.createContext(sandbox);
    vm.runInContext('window.parseInt=parseInt;globalThis.parseInt=parseInt;',sandbox);
    vm.runInContext(source,sandbox,{timeout:1000});
    out[name]=calls;
}
process.stdout.write(JSON.stringify(out));
"""
    completed = subprocess.run(
        [node, "-e", script], input=json.dumps({
            **_SOURCES, **_UNCERTAIN, **_METHOD_SOURCES, "saved-bound": _SAVED_BOUND,
        }),
        text=True, capture_output=True, check=True, timeout=10,
    )
    return json.loads(completed.stdout)


def _analyze(source: str, whole_engine: bool):
    parsed = parse_js(source)
    assert parsed.success and not parsed.partial and parsed.ast is not None
    ir = build_ir(parsed.ast, "parse-int.js", "parse-int")
    context = AnalysisContext(ir.file_url, ir.file_hash, source)
    if whole_engine:
        engine = RuleEngine(Config().rules)
        engine.register_defaults()
        findings = authenticated(engine.analyze(ir, context), context.source_content)
    else:
        findings = list(authenticated(EndpointDetector().match(ir, context), context.source_content))
    return [row for row in findings if row.value_type == "api_endpoint"], context


@pytest.mark.parametrize("name", _SOURCES)
def test_native_parse_int_matches_javascript_values_and_order(name, oracle):
    for whole_engine in (False, True):
        findings, context = _analyze(_SOURCES[name], whole_engine)
        assert [row.extracted_value for row in findings] == oracle[name], (name, whole_engine)
        assert context.metadata.get("analysis_incomplete", []) == ([{
            "component": "endpoint_detector", "rule_id": "endpoint-detector",
            "phase": "http_provenance", "reason": "escaped_callback_graph_unresolved",
            "partial_results": True, "limit": 0,
            "coverage_preserved": True,
        }] if name == "const-callback-other-scope" else [])


@pytest.mark.parametrize("name", _UNCERTAIN)
def test_native_parse_int_never_invents_authority_after_unresolved_effects(name, oracle):
    assert oracle[name]
    for whole_engine in (False, True):
        findings, context = _analyze(_UNCERTAIN[name], whole_engine)
        assert findings and all("${" in row.extracted_value for row in findings)
        assert all(row.extracted_value not in {"/api/42", "/api/12"} for row in findings)
        # The unresolved parse result is a slot. A target without literal text is low
        # confidence; the literal prefix followed by the slot is medium, the same as the
        # equivalent template literal. Neither spells a parsed number.
        assert all(row.extracted_value in {"${dynamic}", "/api/${...}"} for row in findings)
        if name not in {"global-overwrite", "bare-overwrite"}:
            assert all(
                row.confidence.value == ("low" if row.extracted_value == "${dynamic}" else "medium")
                for row in findings
            )
            assert context.metadata.get("analysis_incomplete")


@pytest.mark.parametrize("name", _METHOD_SOURCES)
def test_native_parse_int_method_mutations_do_not_replace_direct_call(name, oracle):
    assert oracle[name] == ["/api/method/93", "/api/direct/42"]
    for whole_engine in (False, True):
        findings, _context = _analyze(_METHOD_SOURCES[name], whole_engine)
        assert len(findings) == 2
        if name == "function-prototype":
            assert findings[0].extracted_value == "/api/method/93"
            assert findings[0].confidence.value == "high"
        else:
            assert "${" in findings[0].extracted_value
        assert findings[0].extracted_value != "/api/method/42"
        assert findings[1].extracted_value == "/api/direct/42"
        assert findings[1].confidence.value == "high"


def test_native_parse_int_saved_bound_callable_survives_method_mutation(oracle):
    assert oracle["saved-bound"] == ["/api/42"]
    for whole_engine in (False, True):
        findings, _context = _analyze(_SAVED_BOUND, whole_engine)
        assert [row.extracted_value for row in findings] == oracle["saved-bound"]
