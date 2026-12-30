"""Keep the original uncertain corpus sources beside captured-native controls."""

from __future__ import annotations

import base64
import hashlib
import json
import re
import subprocess
from pathlib import Path

import pytest

from bundleInspector.config import Config
from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.rules.base import AnalysisContext
from bundleInspector.rules.engine import RuleEngine
from bundleInspector.validation.metrics import _analyze_case, _maximum_matching, load_manifest
from tests.fixtures.wpa_lane_support import assert_assumed_contract, authenticated, is_assumed

_CORPUS = Path(__file__).resolve().parents[1] / "corpus"
_PREFIX = "const corpusFetch=fetch,corpusStringify=JSON.stringify;"
_ORIGINALS = {
    "modern-tsx-multidetector-positive": (
        "a877ccb50df1c39746d1ebb41e7f10b0d84cc5a1bde39159704a3d58e8a4ddef", "tsx",
        "/api/tsx-modern?page=1", "POST",
    ),
    "minified-multidetector-positive": (
        "914f2559f60bc5cd6b270d90c4b493965d8f39d6c59bcd5243d1e806b34f99b6", "javascript",
        "/api/minified", "GET",
    ),
}
# F03 §5: the modern TSX original's only ambient read is `location.hash`, a known page-location
# value that runs no code, so its request is authenticated exactly as in the captured control.
_PAGE_LOCATION_ONLY_ORIGINALS = frozenset({"modern-tsx-multidetector-positive"})


@pytest.mark.parametrize("case_id", _ORIGINALS)
@pytest.mark.parametrize("captured", [False, True])
def test_original_opaque_sources_and_captured_request_controls(case_id, captured):
    case = next(case for case in load_manifest(_CORPUS) if case.case_id == case_id)
    source = case.asset.read_text(encoding="utf-8")
    assert source.startswith(_PREFIX)
    original = source.removeprefix(_PREFIX).replace("corpusFetch(", "fetch(").replace(
        "corpusStringify(", "JSON.stringify(",
    )
    original_hash, language, url, method = _ORIGINALS[case_id]
    # The uncertain original is retained byte-for-byte as a negative control.
    assert hashlib.sha256(original.encode()).hexdigest() == original_hash
    if not captured:
        source = original
    parsed = parse_js(source, language_hint=language)
    assert parsed.success and not parsed.partial and parsed.ast is not None
    ir = build_ir(parsed.ast, case.asset.as_uri(), hashlib.sha256(source.encode()).hexdigest())
    context = AnalysisContext(ir.file_url, ir.file_hash, source)
    engine = RuleEngine(Config().rules)
    engine.register_defaults()
    found = [f for f in engine.analyze(ir, context) if f.extracted_value == url]
    assert len(found) == 1
    assert context.metadata["analysis_incomplete"]
    if captured or case_id in _PAGE_LOCATION_ONLY_ORIGINALS:
        assert found[0].value_type == "api_endpoint"
        assert not is_assumed(found[0])
        assert found[0].metadata["request_contract"]["method"] == method
        if method == "POST":
            # modify_plan F02 §12.2.5: raw_preview holds the restored body text (first 2,048 chars).
            assert found[0].metadata["request_contract"]["body"] == {
                "kind": "json", "shape": {"name": "string"}, "raw_preview": '{"name":"value"}',
            }
    else:
        # The uncertain original is not an authenticated request. Its request syntax is
        # published once, under the external-code assumption, with the verb that the
        # captured control proves.
        assert found[0].value_type == "api_endpoint"
        assert is_assumed(found[0])
        assert_assumed_contract(found[0], source)
        assert found[0].metadata["request_contract"]["method"] == method


def test_mutated_decoder_negative_case_accounts_for_real_replacement_requests():
    case = next(case for case in load_manifest(_CORPUS) if case.case_id == "endpoint-category-negative")
    # The F03 §13 page-location negatives read the page `location`; they make no request.
    driver = r"""
const vm=require('node:vm'),fs=require('node:fs'),calls=[];
const sandbox={fetch:url=>calls.push(String(url)),atob:value=>Buffer.from(value,'base64').toString('binary'),
  location:new URL('https://corpus.example/app/index.html?view=1#top')};
vm.runInNewContext(fs.readFileSync(0,'utf8'),sandbox,{timeout:1000});
process.stdout.write(JSON.stringify(calls));
"""
    done = subprocess.run(
        ["node", "-e", driver], input=case.asset.read_text(encoding="utf-8"),
        text=True, capture_output=True, check=True, timeout=10,
    )
    calls = json.loads(done.stdout)
    assert calls[:3] == ["/not-api", "/not-api", "/assets/not-api.js"]
    assert len(calls) == 4 and calls[-1].startswith("L2FwaS9")
    assert not any(item.value in calls for item in case.forbidden)
    predictions, partial, errors, incomplete, *_ = _analyze_case(case)
    assert not partial and not errors and incomplete
    assert {(row.value, row.line) for row in predictions} == {("/not-api", 501), ("${dynamic}", 504)}
    assert len(_maximum_matching(case.labels, predictions)) == len(predictions) == len(case.labels)


def test_composed_requests_are_labelled_as_node_sends_them():
    case = next(case for case in load_manifest(_CORPUS) if case.case_id == "route-browser-router-positive")
    labels = [label for label in case.labels if label.subtype == "api_endpoint"]
    # The rows of F10-d stand after the route catalogs of the case, which is a module.
    lines = case.asset.read_text(encoding="utf-8").splitlines()
    first = min(label.line for label in labels)
    driver = r"""
const vm=require('node:vm'),fs=require('node:fs'),sent=[];
const sandbox={fetch:(url,init)=>sent.push([(init&&init.method)||'GET',String(url)]),
  readBase:()=>'https://base.example',pick:()=>true,location:new URL('https://corpus.example/app/')};
sandbox.window=sandbox;
vm.createContext(sandbox);
for(const line of JSON.parse(fs.readFileSync(0,'utf8'))){
  sent.length=0;
  vm.runInContext(line,sandbox,{timeout:1000});
  const made=/^function (\w+)/.exec(line);
  if(made)sandbox[made[1]](7);
  console.log(JSON.stringify(sent));
}
"""
    done = subprocess.run(
        ["node", "-e", driver], input=json.dumps(lines[first - 1:]),
        text=True, capture_output=True, check=True, timeout=10,
    )
    sent = [json.loads(line) for line in done.stdout.splitlines()]
    assert len(sent) == len(labels) == len(lines) - first + 1
    for label, requests in zip(labels, sent, strict=True):
        ((method, url),) = requests
        shape = re.escape(label.value).replace(re.escape("${location.origin}"), "https://corpus\\.example")
        assert method == label.method
        assert re.fullmatch(re.sub(r"\\\$\\\{[^{}]*\\\}", ".+", shape), url), (label.value, url)
        assert not any(item.line == label.line and item.value == url for item in case.forbidden)


_FROZEN_PREFIX = (
    "const nativeRequest=fetch,nativeStringify=JSON.stringify,nativeSchedule=queueMicrotask;"
)
_FROZEN_WRITES = 'governancePane.innerHTML="<span>safe</span>";' * 40
_FROZEN_REQUEST = (
    'fetch("/svc/frozen/control?cursor=1",{body:JSON.stringify({account:"frozen"}),'
    'headers:{Authorization:"Bearer synthetic","X-Governance":"batch"},method:"PATCH"})'
)
_FROZEN_FORMS = {
    "void": f"void {_FROZEN_REQUEST};",
    "resolve": f"Promise.resolve({_FROZEN_REQUEST});",
    "catch": f"{_FROZEN_REQUEST}.catch(ignoreRequestError);",
    "scheduled": 'queueMicrotask(()=>fetch("/svc/frozen/control",{method:"GET"}));',
}
_FROZEN_ENCODED = base64.b64encode(b"/svc/frozen/control").decode("ascii")


def _frozen_control_source(name: str, captured: bool) -> str:
    body = _FROZEN_FORMS[name]
    if captured:
        body = body.replace("fetch(", "nativeRequest(").replace(
            "JSON.stringify(", "nativeStringify(",
        ).replace("queueMicrotask(", "nativeSchedule(")
    return (_FROZEN_PREFIX if captured else "") + _FROZEN_WRITES + body


@pytest.fixture(scope="module")
def frozen_control_runtime():
    sources = {
        f"{name}/{captured}": _frozen_control_source(name, captured)
        for name in _FROZEN_FORMS for captured in (False, True)
    }
    request = f'fetch(atob("{_FROZEN_ENCODED}"),{{method:"GET"}});'
    sources["decode/before"] = request + _FROZEN_WRITES
    sources["decode/after"] = _FROZEN_WRITES + request
    # A hostile DOM setter is a concrete counterexample to assuming that later
    # mutable globals remain native. Fetch is a recording stub; no network runs.
    driver = r"""
const vm=require('node:vm'),fs=require('node:fs'),sources=JSON.parse(fs.readFileSync(0,'utf8'));
(async()=>{
 const out={};
 for(const [name,source] of Object.entries(sources)){
  const calls=[],sandbox={JSON:{stringify:JSON.stringify},
   atob:v=>Buffer.from(v,'base64').toString('binary'),queueMicrotask,ignoreRequestError:()=>{}};
  sandbox.fetch=(url,options)=>{calls.push({native:true,url,method:options?.method,body:options?.body});return Promise.resolve('ok')};
  sandbox.governancePane={set innerHTML(value){
   sandbox.fetch=url=>{calls.push({native:false,url});return Promise.resolve('replacement')};
   sandbox.JSON.stringify=()=> 'changed';sandbox.atob=v=>v;sandbox.queueMicrotask=()=>{};
  }};
  vm.runInNewContext(source,sandbox,{timeout:1000});
  await Promise.resolve();await Promise.resolve();out[name]=calls;
 }
 process.stdout.write(JSON.stringify(out));
})();
"""
    completed = subprocess.run(
        ["node", "-e", driver], input=json.dumps(sources),
        text=True, capture_output=True, check=True, timeout=15,
    )
    return json.loads(completed.stdout)


@pytest.mark.parametrize("name", _FROZEN_FORMS)
@pytest.mark.parametrize("captured", [False, True])
def test_frozen_request_controls_survive_opaque_host_writes(name, captured, frozen_control_runtime):
    source = _frozen_control_source(name, captured)
    parsed = parse_js(source)
    assert parsed.success and not parsed.partial and parsed.ast is not None
    ir = build_ir(parsed.ast, "frozen-control.js", hashlib.sha256(source.encode()).hexdigest())
    context = AnalysisContext(ir.file_url, ir.file_hash, source)
    engine = RuleEngine(Config().rules)
    engine.register_defaults()
    findings = authenticated(engine.analyze(ir, context), context.source_content)
    requests = [item for item in findings if item.value_type == "api_endpoint"]
    runtime = frozen_control_runtime[f"{name}/{captured}"]
    assert context.metadata["analysis_incomplete"]
    if captured:
        assert len(runtime) == len(requests) == 1
        assert runtime[0]["native"] is True
        contract = requests[0].metadata["request_contract"]
        assert contract["method"] == runtime[0]["method"]
        assert not any("callable identity" in note for note in contract["notes"])
        if name != "scheduled":
            assert json.loads(runtime[0]["body"]) == {"account": "frozen"}
            # modify_plan F02 §12.2.5: raw_preview holds the restored body text (first 2,048 chars).
            assert contract["body"] == {
                "kind": "json", "shape": {"account": "string"}, "raw_preview": '{"account":"frozen"}',
            }
            assert contract["headers"]["X-Governance"] == "batch"
            assert contract["auth"]["scheme"] == "bearer"
            assert contract["query_params"] == {"cursor": "1"}
    else:
        assert not any(call["native"] for call in runtime)
        assert requests == []


@pytest.mark.parametrize("before", [False, True])
def test_frozen_decoder_oracles_precede_opaque_host_effects(before, frozen_control_runtime):
    request = f'fetch(atob("{_FROZEN_ENCODED}"),{{method:"GET"}});'
    source = request + _FROZEN_WRITES if before else _FROZEN_WRITES + request
    parsed = parse_js(source)
    assert parsed.success and not parsed.partial and parsed.ast is not None
    ir = build_ir(parsed.ast, "frozen-decoder.js", hashlib.sha256(source.encode()).hexdigest())
    context = AnalysisContext(ir.file_url, ir.file_hash, source)
    engine = RuleEngine(Config().rules)
    engine.register_defaults()
    findings = authenticated(engine.analyze(ir, context), context.source_content)
    runtime = frozen_control_runtime["decode/before" if before else "decode/after"]
    assert runtime[0]["native"] is before
    assert runtime[0]["url"] == ("/svc/frozen/control" if before else _FROZEN_ENCODED)
    assert any(item.value_type == "api_endpoint" and item.extracted_value == "/svc/frozen/control"
               for item in findings) is before
    assert any(item.value_type == "potential_secret" and item.extracted_value == _FROZEN_ENCODED
               for item in findings) is not before
