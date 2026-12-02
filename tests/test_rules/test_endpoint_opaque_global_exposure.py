"""Opaque code may mutate globals and values reachable through their stored accessors."""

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

_GLOBAL_PAYLOADS = {
    "window": ("", "window"),
    "self": ("", "self"),
    "globalThis": ("", "globalThis"),
    "alias": ("const exposed=window;", "exposed"),
    "object": ("", "{root:window}"),
    "array": ("", "[globalThis]"),
    "cycle": ("const exposed={root:self};exposed.cycle=exposed;", "exposed"),
    "frozen-wrapper": ("const exposed=Object.freeze({root:window});", "exposed"),
    "union": ("", "flag?window:{root:globalThis}"),
    "getter": ("const exposed={get root(){return window}};", "exposed"),
    "callback": ("", "()=>window"),
    "bound-callback": ("const expose=()=>window;", "expose.bind(null)"),
}
_GLOBAL_USES = """
const first=new XMLHttpRequest();first.open("POST","/api/opaque-xhr");
fetch("/api/opaque-fetch");
const second=new self.XMLHttpRequest();second.open("GET","/api/opaque-xhr-qualified");
window.fetch("/api/opaque-fetch-qualified");
"""
_SOURCES = {
    name: prefix + f"mutate({payload});" + _GLOBAL_USES
    for name, (prefix, payload) in _GLOBAL_PAYLOADS.items()
}
_SOURCES.update({
    "saved-natives": """
        const savedFetch=fetch;const SavedXHR=XMLHttpRequest;
        mutate(window);
        savedFetch("/api/saved-fetch");
        const xhr=new SavedXHR();xhr.open("POST","/api/saved-xhr");
    """,
    "unrelated-scalar": 'let url="/api/local";mutateLocal("value");fetch(url);',
    "bare-call-native-alias": """
        let decode=atob;mutateLocal("value");fetch(decode("L2FwaS9sb2NhbA=="));
    """,
    "unrelated-object": 'const local={value:1};mutateLocal(local);fetch("/api/local");',
    "local-shadow": """
        const window={value:1};mutateLocal(window);
        const xhr=new XMLHttpRequest();xhr.open("POST","/api/local");
    """,
    "stored-array-getter": """
        const savedFetch=fetch;const child=["/api/stale"];
        Object.defineProperty(window,"fetch",{
            configurable:true,get(){return child}
        });
        readGetter(globalThis);savedFetch(child[0]);
    """,
    "stored-scalar-writer": """
        const savedFetch=fetch;let url="/api/stale";
        Object.defineProperty(window,"fetch",{
            configurable:true,get(){url="/api/changed";return 1}
        });
        readGetter(globalThis);savedFetch(url);
    """,
    "receiver-scalar-writer": """
        const savedFetch=fetch;let url="/api/stale";
        Object.defineProperty(window,"fetch",{
            configurable:true,get(){url="/api/changed";return 1}
        });
        globalThis.readGetter();savedFetch(url);
    """,
    "global-axios-alias": """
        const savedAxios=axios;mutate(window);savedAxios.get("/api/opaque-axios");
    """,
    "axios-client-alias": """
        const client=axios.create();const alias=client;
        mutateAxios(client);alias.get("/api/opaque-axios");
    """,
    "nested-axios-client": """
        const client=axios.create();const wrapper={root:client};wrapper.self=wrapper;
        mutateAxios(wrapper);client.get("/api/opaque-axios");
    """,
})


@pytest.fixture(scope="module")
def oracle():
    executable = shutil.which("node")
    if executable is None:
        pytest.skip("Node is required for the opaque global exposure oracle")
    script = """
const vm=require("node:vm"),fs=require("node:fs"),out={};
const sources=JSON.parse(fs.readFileSync(0,"utf8"));
for(const [name,source] of Object.entries(sources)){
    const native=[],custom=[];
    function NativeXHR(){}
    NativeXHR.prototype.open=function(method,url){native.push(["xhr",method,String(url)])};
    function CustomXHR(){}
    CustomXHR.prototype.open=function(method,url){custom.push(["xhr",method,String(url)])};
    const nativeFetch=url=>native.push(["fetch",String(url)]);
    const customFetch=url=>custom.push(["fetch",String(url)]);
    const nativeGet=url=>native.push(["axios",String(url)]);
    const customGet=url=>custom.push(["axios",String(url)]);
    const sandbox={
        flag:true,fetch:nativeFetch,XMLHttpRequest:NativeXHR,
        atob:value=>Buffer.from(value,"base64").toString("binary"),
        axios:{get:nativeGet,create(){return {get:nativeGet}}},
        mutate(value){
            if(typeof value==="function")value=value();
            const host=value.root||value[0]||value;
            host.fetch=customFetch;host.XMLHttpRequest=CustomXHR;
            if(host.axios)host.axios.get=customGet;
        },
        mutateLocal(value){if(typeof value==="object")value.value=2},
        mutateAxios(value){(value.root||value).get=customGet},
        readGetter(host=this){
            const value=host.fetch;
            if(Array.isArray(value))value[0]="/api/changed";
        }
    };
    sandbox.window=sandbox;sandbox.self=sandbox;
    vm.runInNewContext(source,sandbox,{timeout:1000});
    out[name]={native,custom};
}
process.stdout.write(JSON.stringify(out));
"""
    completed = subprocess.run(
        [executable, "-e", script], input=json.dumps(_SOURCES),
        text=True, capture_output=True, check=True, timeout=10,
    )
    return json.loads(completed.stdout)


def _analyze(name: str, whole_engine: bool):
    source = _SOURCES[name]
    parsed = parse_js(source)
    assert parsed.success and not parsed.partial and parsed.ast is not None
    ir = build_ir(parsed.ast, "opaque-global.js", "opaque-global")
    context = AnalysisContext(ir.file_url, ir.file_hash, source)
    if whole_engine:
        engine = RuleEngine(Config().rules)
        engine.register_defaults()
        findings = authenticated(engine.analyze(ir, context), context.source_content)
    else:
        findings = list(authenticated(EndpointDetector().match(ir, context), context.source_content))
    return [finding for finding in findings if finding.value_type == "api_endpoint"], context


@pytest.mark.parametrize("whole_engine", [False, True])
@pytest.mark.parametrize("name", _GLOBAL_PAYLOADS)
def test_exposed_global_revokes_bare_and_qualified_native_slots(name, whole_engine, oracle):
    assert oracle[name]["native"] == []
    assert len(oracle[name]["custom"]) == 4
    findings, _context = _analyze(name, whole_engine)
    assert findings == []


@pytest.mark.parametrize("whole_engine", [False, True])
def test_global_slot_replacement_preserves_saved_native_function_values(whole_engine, oracle):
    # The oracle replaces slots only; it does not mutate the saved constructor's prototype.
    assert oracle["saved-natives"]["native"] == [
        ["fetch", "/api/saved-fetch"], ["xhr", "POST", "/api/saved-xhr"],
    ]
    findings, _context = _analyze("saved-natives", whole_engine)
    assert [(row.extracted_value, row.confidence.value) for row in findings] == [
        ("/api/saved-fetch", "high"), ("/api/saved-xhr", "high"),
    ]


@pytest.mark.parametrize("whole_engine", [False, True])
@pytest.mark.parametrize(
    "name", ["unrelated-scalar", "bare-call-native-alias", "unrelated-object", "local-shadow"],
)
def test_unexposed_native_slots_and_local_values_remain_exact(name, whole_engine, oracle):
    assert len(oracle[name]["native"]) == 1
    assert oracle[name]["native"][0][-1] == "/api/local"
    findings, _context = _analyze(name, whole_engine)
    assert [(row.extracted_value, row.confidence.value) for row in findings] == [
        ("/api/local", "high"),
    ]


@pytest.mark.parametrize("whole_engine", [False, True])
@pytest.mark.parametrize(
    ("name", "reason"),
    [
        ("stored-array-getter", "exposed_array_state_unresolved"),
        ("stored-scalar-writer", "scalar_write_value_unresolved"),
        ("receiver-scalar-writer", "scalar_write_value_unresolved"),
    ],
)
def test_global_accessor_children_cannot_retain_stale_alias_values(
    name, reason, whole_engine, oracle,
):
    assert oracle[name]["native"] == [["fetch", "/api/changed"]]
    findings, context = _analyze(name, whole_engine)
    assert [(row.extracted_value, row.confidence.value) for row in findings] == [
        ("${dynamic}", "low"),
    ]
    assert reason in [event["reason"] for event in context.metadata["analysis_incomplete"]]


@pytest.mark.parametrize("whole_engine", [False, True])
@pytest.mark.parametrize(
    "name", ["global-axios-alias", "axios-client-alias", "nested-axios-client"],
)
def test_exposed_mutable_axios_state_cannot_keep_saved_alias_methods(name, whole_engine, oracle):
    assert oracle[name]["native"] == []
    assert oracle[name]["custom"] == [["axios", "/api/opaque-axios"]]
    findings, _context = _analyze(name, whole_engine)
    assert findings == []
