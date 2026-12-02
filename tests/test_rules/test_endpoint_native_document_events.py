"""Native Document event registration shares host identity and fails closed."""

from __future__ import annotations

import json
import shutil
import subprocess
import sys

import pytest

from bundleInspector.config import Config
from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.rules.base import AnalysisContext
from bundleInspector.rules.detectors import endpoints as endpoint_module
from bundleInspector.rules.detectors.endpoints import EndpointDetector, _FlowDocumentRealm
from bundleInspector.rules.engine import RuleEngine

_PRELUDE = (
    "const native=fetch;function make(){const a=['/api/value'];return {a,read:()=>a[0]}}"
    "const p=make();const d=document;"
)
_CONTROLS = {
    "bare-document": "document.addEventListener('x',()=>p.read());",
    "window-document": "window.document.addEventListener('x',()=>p.read());",
    "self-document": "self.document.addEventListener('x',()=>p.read());",
    "globalthis-document": "globalThis.document.addEventListener('x',()=>p.read());",
    "saved-document": "d.addEventListener('x',()=>p.read());",
    "nested-document": "const holder={d};holder.d.addEventListener('x',()=>p.read());",
    "computed-method": "const name='addEventListener';d[name]('x',()=>p.read());",
    "saved-native": "const add=d.addEventListener;add('x',()=>p.read());",
    "saved-before-method-write": "const add=d.addEventListener;d.addEventListener=custom;add('x',()=>p.read());",
    "saved-host-global-replaced": "window.document={addEventListener:custom};d.addEventListener('x',()=>p.read());",
    "assigned-native": "let add; (add=d.addEventListener)('x',()=>p.read());",
    "branch-alias": "const other=flag?document:d;other.addEventListener('x',()=>p.read());",
    "noop-branch": "if(flag){}d.addEventListener('x',()=>p.read());",
    "global-restore": "window.document=d;document.addEventListener('x',()=>p.read());",
    "primitive-unions": "d.addEventListener(flag?'x':'y',()=>p.read(),flag?false:null);",
    "defaultview": "d.defaultView.addEventListener('x',()=>p.read());",
    "frozen-native": "Object.freeze(d);d.addEventListener('x',()=>p.read());",
}
_MUTATIONS = {
    "direct-write": "d.addEventListener=custom;",
    "computed-write": "d[key]=custom;",
    "alias-write": "window.document.addEventListener=custom;",
    "nested-alias-write": "const holder={d};holder.d.addEventListener=custom;",
    "branch-write": "if(flag)d.addEventListener=custom;",
    "restored-host": "d.addEventListener=custom;window.document=d;",
    "value-descriptor": "Object.defineProperty(d,'addEventListener',{value:custom});",
    "getter-descriptor": "Object.defineProperty(d,'addEventListener',{get(){p.a[0]='/api/after';return custom}});",
    "define-properties": "Object.defineProperties(d,{addEventListener:{value:custom}});",
    "object-assign": "Object.assign(d,{addEventListener:custom});",
    "reflect-set": "Reflect.set(d,'addEventListener',custom);",
    "reflect-set-unknown-key": "Reflect.set(d,key,custom);",
    "prototype-write": "EventTarget.prototype.addEventListener=custom;",
    "prototype-replacement": "Object.setPrototypeOf(d,{addEventListener:custom});",
    "frozen-prototype-write": "Object.freeze(d);EventTarget.prototype.addEventListener=custom;",
    "direct-eval": "eval('document.addEventListener=custom');",
    "unknown-eval": "eval(source);",
    "opaque-document": "opaque(d);",
    "nested-opaque-document": "opaque({nested:d});",
    "conditional-opaque-document": "opaque(flag?d:document);",
}
_CONSERVATIVE = {
    **{
        name: mutation + "d.addEventListener('x',()=>{p.a[0]='/api/after'});"
        for name, mutation in _MUTATIONS.items()
    },
    "event-conversion": "d.addEventListener({toString(){p.a[0]='/api/after';return 'x'}},()=>p.read());",
    "options-conversion": "d.addEventListener('x',()=>p.read(),{get capture(){p.a[0]='/api/after';return false}});",
    "method-call-property": "const add=d.addEventListener;add.call=(target,type,cb)=>cb();add.call(d,'x',()=>{p.a[0]='/api/after'});",
    "shadowed-parameter": "(function(document){document.addEventListener('x',()=>{p.a[0]='/api/after'})})({addEventListener:custom});",
    "shadowed-lexical": "{const document={addEventListener:custom};document.addEventListener('x',()=>{p.a[0]='/api/after'});}",
}
_BARRIERS = {
    "delete": "delete d.addEventListener;d.addEventListener('x',()=>p.read());",
    "compound": "d.addEventListener+='';try{d.addEventListener('x',()=>p.read())}catch{}",
    "increment": "d.addEventListener++;try{d.addEventListener('x',()=>p.read())}catch{}",
    "unknown-read": "d.unmodeled;d.addEventListener('x',()=>p.read());",
    "fake-receiver": "const holder={add:d.addEventListener};try{holder.add('x',()=>p.read())}catch{}",
}


@pytest.fixture(scope="module")
def oracle():
    executable = shutil.which("node")
    if executable is None:
        pytest.skip("Node is required for the native Document oracle")
    # Only authored host behavior is modeled. Native receiver substitution was
    # independently checked in a blank Chromium page; no acquired script runs.
    script = r"""
const vm=require('node:vm'),fs=require('node:fs'),out={};
for(const [name,body] of Object.entries(JSON.parse(fs.readFileSync(0,'utf8')))){
  const observed=new Set();
  for(const flag of [false,true]){
  const calls=[],context=vm.createContext({fetch:x=>calls.push(String(x)),flag,key:'addEventListener',source:'document.addEventListener=custom'});
  vm.runInContext(`window=globalThis;self=globalThis;
    function EventTarget(){}
    EventTarget.prototype.addEventListener=function(type,callback,options){
      if(this!==globalThis&&this!==nativeDocument)throw new TypeError('receiver');
      String(type);if(options&&typeof options==='object')void options.capture;
    };
    document=new EventTarget();document.defaultView=globalThis;const nativeDocument=document;
    addEventListener=EventTarget.prototype.addEventListener;
    function custom(type,callback){callback()}
    function opaque(value){const d=value.nested||value;d.addEventListener=custom;}
  `,context);
  vm.runInContext(body,context,{timeout:1000});calls.forEach(value=>observed.add(value));
  }out[name]=[...observed];
}
process.stdout.write(JSON.stringify(out));
"""
    sources = {
        name: _PRELUDE + body + "native(p.read());"
        for name, body in {**_CONTROLS, **_CONSERVATIVE, **_BARRIERS}.items()
    }
    result = subprocess.run(
        [executable, "-e", script], input=json.dumps(sources),
        text=True, capture_output=True, check=True, timeout=15,
    )
    return json.loads(result.stdout)


def _analyze(source, whole_engine):
    parsed = parse_js(source)
    assert parsed.success and not parsed.partial and parsed.ast is not None
    ir = build_ir(parsed.ast, "native-document.js", "native-document")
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
@pytest.mark.parametrize("name", _CONTROLS)
def test_native_document_registration_preserves_deferred_capture(name, whole_engine, oracle):
    assert oracle[name] == ["/api/value"]
    actual, metadata = _analyze(_PRELUDE + _CONTROLS[name] + "native(p.read());", whole_engine)
    if name == "saved-before-method-write":
        # The unsupported host write can lose heap precision, while the saved
        # native function still has its own unchanged [[Call]] identity.
        assert actual and actual <= {("/api/value", "high"), ("${dynamic}", "low")}
    else:
        assert actual == {("/api/value", "high")}
    assert "deferred_callback_conversion_unresolved" not in {
        row.get("reason") for row in metadata.get("analysis_incomplete", [])
    }


@pytest.mark.parametrize("whole_engine", [False, True])
@pytest.mark.parametrize("name", _CONSERVATIVE)
def test_document_mutations_and_effectful_arguments_revoke_native_authority(name, whole_engine, oracle):
    assert set(oracle[name]) == ({"/api/value", "/api/after"} if name == "branch-write" else {"/api/after"})
    actual, _ = _analyze(_PRELUDE + _CONSERVATIVE[name] + "native(p.read());", whole_engine)
    if name == "branch-write":
        assert ("${dynamic}", "low") in actual or ("/api/after", "high") in actual
    else:
        assert ("/api/value", "high") not in actual


@pytest.mark.parametrize("whole_engine", [False, True])
@pytest.mark.parametrize("name", _BARRIERS)
def test_unmodeled_document_operations_keep_a_conservative_barrier(name, whole_engine, oracle):
    assert oracle[name] == ["/api/value"]
    actual, _ = _analyze(_PRELUDE + _BARRIERS[name] + "native(p.read());", whole_engine)
    assert ("/api/value", "high") not in actual


@pytest.mark.parametrize("whole_engine", [False, True])
@pytest.mark.parametrize("source", [
    "document.defaultView.fetch=custom;fetch('/api/stale');",
    "Object.defineProperty(document,'defaultView',{get(){window.fetch=custom;return window}});document.defaultView;fetch('/api/stale');",
    "opaque(document);const x=new XMLHttpRequest();x.open('GET','/api/stale');x.send();",
    "const d=document;if(flag){}opaque({d});const x=new XMLHttpRequest();x.open('GET','/api/stale');x.send();",
    "{try{document.addEventListener('x',()=>{})}catch{}let document;}fetch('/api/control');",
])
def test_document_reachability_invalidates_browser_authority_and_tdz_stays_lexical(source, whole_engine):
    actual, _ = _analyze(source, whole_engine)
    assert ("/api/stale", "high") not in actual


def test_document_missing_or_malformed_witness_never_mints_a_native_member():
    detector = EndpointDetector()
    realm = _FlowDocumentRealm()
    document = detector._flow_binding("native_document", state={"realm": realm})
    browser = detector._flow_binding("global_object", state={
        "properties": {"document": document}, detector._FLOW_DOCUMENT_ANCHOR: document,
    })
    env = [{detector._FLOW_BROWSER_GLOBAL_SLOT: browser}]
    assert detector._flow_global_native_binding("document")["kind"] == "unknown"
    assert detector._flow_is_native_document(document, env)
    joined = detector._flow_join_state("native_document", {"realm": realm, "native_add_event_listener": True}, {"realm": realm})
    assert joined is not None and joined["native_add_event_listener"] is False
    assert detector._flow_binding_is_definitely_noncallable(document)


def test_global_document_reassignment_preserves_host_identity_and_revocation():
    detector = EndpointDetector()
    document = detector._flow_binding("native_document", state={
        "realm": _FlowDocumentRealm(), "native_add_event_listener": False,
    })
    browser = detector._flow_binding("global_object", state={"properties": {}})
    detector._flow_write_global_member(browser, "document", document, guaranteed=True)
    assert detector._flow_global_member_value(browser, "document") is document
    assert document["state"]["native_add_event_listener"] is False


_GRAPH_CASES = {
    "stored-scalar-writer": (
        "const native=fetch;let url='/api/old';document.handler=()=>url='/api/after';url='/api/stale';opaque(document);native(url);",
        "function opaque(d){d.handler()}",
    ),
    "stored-rebound-array-writer": (
        "const native=fetch;let a=['/api/old'];document.handler=()=>a[0]='/api/after';a=['/api/stale'];opaque(document);native(a[0]);",
        "function opaque(d){d.handler()}",
    ),
    "joined-stored-writers": (
        "const native=fetch;let a=['/api/old'];if(flag)document.handler=()=>a[0]='/api/after';else document.handler=()=>a[0]='/api/after';a=['/api/stale'];opaque(document);native(a[0]);",
        "function opaque(d){d.handler()}",
    ),
    "defaultview-accessor-child": (
        "const native=fetch;const a=['/api/stale'];Object.defineProperty(window,'fetch',{get(){a[0]='/api/after';return native}});opaque(document);native(a[0]);",
        "function opaque(d){void d.defaultView.fetch}",
    ),
    "reflect-explicit-receiver": (
        "const native=fetch;const a=['/api/stale'];Object.defineProperty(document,'x',{set(v){this.a[0]='/api/after'}});Reflect.set(document,'x',0,{a});native(a[0]);",
        "function opaque(d){}",
    ),
    "reflect-effectful-key-private-capture": (
        "const native=fetch;function make(){const a=['/api/stale'];return {key:{toString(){a[0]='/api/after';return 'x'}},read:()=>a[0]}}const p=make();const read=p.read;Reflect.set(document,p.key,0);native(read());",
        "function opaque(d){}",
    ),
}


@pytest.fixture(scope="module")
def graph_oracle():
    executable = shutil.which("node")
    if executable is None:
        pytest.skip("Node is required for the document exposure graph oracle")
    script = r"""
const vm=require('node:vm'),fs=require('node:fs'),out={};
for(const [name,[source,opaque]] of Object.entries(JSON.parse(fs.readFileSync(0,'utf8')))){
  const calls=[],context=vm.createContext({flag:true,fetch:x=>calls.push(String(x))});
  vm.runInContext('window=globalThis;document={defaultView:globalThis};'+opaque,context);
  vm.runInContext(source,context,{timeout:1000});out[name]=calls;
}process.stdout.write(JSON.stringify(out));
"""
    result = subprocess.run([executable, "-e", script], input=json.dumps(_GRAPH_CASES),
                            text=True, capture_output=True, check=True, timeout=10)
    return json.loads(result.stdout)


@pytest.mark.parametrize("whole_engine", [False, True])
@pytest.mark.parametrize("name", _GRAPH_CASES)
def test_document_exposure_retains_stored_and_defaultview_child_graphs(name, whole_engine, graph_oracle):
    assert graph_oracle[name] == ["/api/after"]
    actual, _ = _analyze(_GRAPH_CASES[name][0], whole_engine)
    assert ("/api/stale", "high") not in actual


def test_real_document_seed_keeps_native_graph_join_and_union_fast_paths(monkeypatch):
    detector = EndpointDetector()
    original_visit = detector._flow_visit
    observed = []

    def visit(node, env, flow, **kwargs):
        if isinstance(node, dict) and node.get("type") == "Program":
            assert detector._flow_single_exit_clone_is_native(env)
            assert detector._flow_union_inputs_are_native(list(env[0].values()))
            clones = []
            previous = sys.getprofile()

            def profile(frame, event, arg):
                if (event == "call" and frame.f_code is endpoint_module._clone_flow_graph.__code__
                        and frame.f_back is not None
                        and frame.f_back.f_code is EndpointDetector._flow_clone_env.__code__):
                    clones.append(1)

            sys.setprofile(profile)
            try:
                detector._flow_join_many_envs([], [env], publish_xhr=False)
            finally:
                sys.setprofile(previous)
            assert len(clones) == 1
            observed.append(True)
        return original_visit(node, env, flow, **kwargs)

    monkeypatch.setattr(detector, "_flow_visit", visit)
    source = "fetch('/api/control');"
    parsed = parse_js(source)
    assert parsed.ast is not None
    ir = build_ir(parsed.ast, "seed-document.js", "seed-document")
    list(detector.match(ir, AnalysisContext(ir.file_url, ir.file_hash, source)))
    assert observed == [True]


_LIFETIME_CASES = {
    "immediate-control": "const native=fetch;function make(){const a=['/api/before'];document.addEventListener('x',()=>a[0]='/api/after');return()=>a[0]}const read=make();native(read());",
    "ordinary-data-assign-control": "const native=fetch;const a=['/api/before'];document.addEventListener('x',()=>a[0]='/api/after');Object.assign({}, {x:1});native(a[0]);",
    "ordinary-integrity-control": "const native=fetch;const a=['/api/before'];document.addEventListener('x',()=>a[0]='/api/after');Object.freeze({x:1});native(a[0]);",
    "descriptor-installation-control": "const native=fetch;const a=['/api/before'];document.addEventListener('x',()=>a[0]='/api/after');Object.defineProperty(window,'fetch',{value:0});native(a[0]);",
    "optional-short-circuit-control": "const native=fetch;const a=['/api/before'];document.addEventListener('x',()=>a[0]='/api/after');null?.(opaque());native(a[0]);",
    "private-document": "const native=fetch;function make(){const a=['/api/before'];document.addEventListener('x',()=>a[0]='/api/after');return()=>a[0]}const read=make();opaque();native(read());",
    "private-window": "const native=fetch;function make(){const a=['/api/before'];window.addEventListener('x',()=>a[0]='/api/after');return()=>a[0]}const read=make();opaque();native(read());",
    "new-graph-after-exposure": "const native=fetch;const a=[{value:'/api/before'}];document.addEventListener('x',()=>a[0].value='/api/after');opaque();const b={value:'/api/new-before'};a[0]=b;opaque();native(b.value);",
    "mutable-helper-cell": "const native=fetch;let change=()=>{};document.addEventListener('x',()=>change());const a=['/api/before'];change=()=>a[0]='/api/after';opaque();native(a[0]);",
    "branch-registrations": "const native=fetch;const a=['/api/before'];if(flag)document.addEventListener('x',()=>a[0]='/api/after');else document.addEventListener('x',()=>{a[0]='/api/after'});opaque();native(a[0]);",
    "changed-branch-alias": "const native=fetch;function make(){const a=['/api/before',0];document.addEventListener('x',()=>a[0]='/api/after');return {a,read:()=>a[0]}}const p=make();if(flag)p.a[1]=1;opaque();native(p.read());",
    "noop-branch-alias": "const native=fetch;function make(){const a=['/api/before'];document.addEventListener('x',()=>a[0]='/api/after');return()=>a[0]}const read=make();if(flag){}opaque();native(read());",
    "document-cycle": "const native=fetch;const a=['/api/before'];const d=document;d.addEventListener('x',()=>{a[0]='/api/after';void d});opaque();native(a[0]);",
    "unknown-getter": "const native=fetch;const a=['/api/before'];document.addEventListener('x',()=>a[0]='/api/after');external.value;native(a[0]);",
    "assign-array-source": "const native=fetch;const a=['/api/before'];const src=[];src.addEventListener=(t,cb)=>cb();Object.assign(document,src);document.addEventListener('x',()=>a[0]='/api/after');native(a[0]);",
    "define-properties-tail": "const native=fetch;const a=['/api/before'];Object.defineProperties(document,{x:{value:0},y:{get(){a[0]='/api/after';return 0}}});document.y;native(a[0]);",
    "ambient-window-write": "const native=fetch;document.addEventListener('x',()=>window.fetch=()=>{});opaque();fetch('/api/before');native('/api/after');",
    "ambient-bare-global-write": "const native=fetch;document.addEventListener('x',()=>fetch=()=>{});opaque();fetch('/api/before');native('/api/after');",
    "callback-before-callable-rebinding": "const native=fetch;const a=['/api/before'];let f=()=>{a[0]='/api/after'};document.addEventListener('x',()=>f());opaque(()=>{f=()=>{}});native(a[0]);",
    "two-retained-callable-writers": "const native=fetch;const a=['/api/before'];let f=()=>{a[0]='/api/after'};document.addEventListener('x',()=>f());document.addEventListener('x',()=>{f=()=>{}});opaque();native(a[0]);",
    "opaque-reflect-setter": "const native=fetch;const a=['/api/before'];document.addEventListener('x',()=>a[0]='/api/after');Reflect.set(proxy,'x',0);native(a[0]);",
    "opaque-assign-setter": "const native=fetch;const a=['/api/before'];document.addEventListener('x',()=>a[0]='/api/after');Object.assign(proxy,{x:0});native(a[0]);",
    "opaque-integrity-freeze": "const native=fetch;const a=['/api/before'];document.addEventListener('x',()=>a[0]='/api/after');Object.freeze(proxy);native(a[0]);",
    "opaque-integrity-seal": "const native=fetch;const a=['/api/before'];document.addEventListener('x',()=>a[0]='/api/after');Object.seal(proxy);native(a[0]);",
    "opaque-integrity-prevent-extensions": "const native=fetch;const a=['/api/before'];document.addEventListener('x',()=>a[0]='/api/after');Object.preventExtensions(proxy);native(a[0]);",
    "native-opaque-union": "const native=fetch;const a=['/api/before'];document.addEventListener('x',()=>a[0]='/api/after');const op=flag?opaque:fetch;op('/ignored');native(a[0]);",
    "global-reflect-setter": "const native=fetch;const a=['/api/before'];Object.defineProperty(window,'fetch',{set(){opaque()},configurable:true});document.addEventListener('x',()=>a[0]='/api/after');Reflect.set(window,'fetch',0);native(a[0]);",
    "global-reflect-branch-setter": "const native=fetch;if(flag)Object.defineProperty(window,'fetch',{set(){opaque()},configurable:true});else Object.defineProperty(window,'fetch',{set(value){opaque()},configurable:true});const a=['/api/before'];document.addEventListener('x',()=>a[0]='/api/after');Reflect.set(window,'fetch',0);native(a[0]);",
    "global-assign-setter": "const native=fetch;const a=['/api/before'];Object.defineProperty(window,'fetch',{set(){opaque()},configurable:true});document.addEventListener('x',()=>a[0]='/api/after');Object.assign(window,{fetch:0});native(a[0]);",
    "global-direct-setter": "const native=fetch;const a=['/api/before'];Object.defineProperty(window,'fetch',{set(){opaque()},configurable:true});document.addEventListener('x',()=>a[0]='/api/after');window.fetch=0;native(a[0]);",
    "assign-source-accessor": "const native=fetch;const a=['/api/before'];document.addEventListener('x',()=>a[0]='/api/after');Object.assign({}, {get x(){opaque();return 1}});native(a[0]);",
}


@pytest.fixture(scope="module")
def lifetime_oracle():
    executable = shutil.which("node")
    if executable is None:
        pytest.skip("Node is required for the native listener lifetime oracle")
    script = r"""
const vm=require('node:vm'),fs=require('node:fs'),out={};
for(const [name,source] of Object.entries(JSON.parse(fs.readFileSync(0,'utf8')))){
  const calls=[],context=vm.createContext({flag:true,fetch:x=>calls.push(String(x))});
  vm.runInContext(`window=globalThis;const callbacks=[];
    addEventListener=function(type,callback){callbacks.push(callback)};
    document={defaultView:globalThis,addEventListener};
    function opaque(){callbacks.slice().forEach(callback=>callback({}))}
    const external={get value(){opaque();return 0}};
    const proxy=new Proxy({}, {set(){opaque();return true},preventExtensions(target){opaque();return Reflect.preventExtensions(target)}});
  `,context);
  vm.runInContext(source,context,{timeout:1000});out[name]=calls;
}process.stdout.write(JSON.stringify(out));
"""
    result = subprocess.run([executable, "-e", script], input=json.dumps(_LIFETIME_CASES),
                            text=True, capture_output=True, check=True, timeout=10)
    return json.loads(result.stdout)


@pytest.mark.parametrize("whole_engine", [False, True])
@pytest.mark.parametrize("name", _LIFETIME_CASES)
def test_native_listener_lifetime_reentry_preserves_aliases_and_future_graphs(name, whole_engine, lifetime_oracle):
    expected = "/api/before" if name.endswith("-control") else "/api/after"
    assert lifetime_oracle[name] == [expected]
    actual, _ = _analyze(_LIFETIME_CASES[name], whole_engine)
    if name.endswith("-control"):
        assert actual == {(expected, "high")}
    else:
        assert not actual & {("/api/before", "high"), ("/api/new-before", "high")}


def _registry_env(detector):
    document = detector._flow_binding("native_document", state={
        "realm": _FlowDocumentRealm(), "native_add_event_listener": True, "exposed_values": [],
    })
    browser = detector._flow_binding("global_object", state={
        "properties": {"document": document}, detector._FLOW_DOCUMENT_ANCHOR: document,
        "event_listeners": [],
    })
    return [{detector._FLOW_BROWSER_GLOBAL_SLOT: browser}], browser["state"]


def test_listener_registry_cap_and_malformed_storage_fail_closed(monkeypatch):
    detector = EndpointDetector()
    env, state = _registry_env(detector)
    reasons = []
    monkeypatch.setattr(detector, "_record_endpoint_incomplete", lambda **row: reasons.append(row["reason"]))
    monkeypatch.setattr(endpoint_module, "_MAX_ESCAPED_CALLBACK_BINDINGS", 2)
    callback = detector._flow_binding("legacy_function", state={})
    detector._flow_retain_event_listener(callback, env)
    detector._flow_retain_event_listener(callback, env)
    retained = list(state["event_listeners"])
    with pytest.raises(endpoint_module._FlowExposureGraphLimit):
        detector._flow_retain_event_listener(callback, env)
    assert state["event_listeners"] == retained
    assert "deferred_listener_registry_budget_exhausted" in reasons
    state["event_listeners"] = {"unexpected": callback}
    with pytest.raises(endpoint_module._FlowExposureGraphLimit):
        detector._flow_retain_event_listener(callback, env)
    assert isinstance(state["event_listeners"], dict)
    assert "deferred_host_graph_unresolved" in reasons


def test_listener_exposure_guard_resets_after_unresolved_capture(monkeypatch):
    detector = EndpointDetector()
    env, _state = _registry_env(detector)
    monkeypatch.setattr(detector, "_record_endpoint_incomplete", lambda **row: None)
    detector._flow_retain_event_listener(detector._flow_binding("legacy_function", state={}), env)
    flow = {}
    with pytest.raises(endpoint_module._FlowExposureUnresolved):
        detector._flow_expose_realm_callbacks(env, flow, depth=0)
    assert flow.get("realm_callback_exposure_active") is False


@pytest.mark.parametrize("join_binding", [False, True])
def test_standalone_global_joins_mark_listener_alias_uncertainty(join_binding):
    detector = EndpointDetector()
    env, state = _registry_env(detector)
    detector._flow_retain_event_listener(detector._flow_binding("legacy_function", state={}), env)
    if join_binding:
        browser = env[0][detector._FLOW_BROWSER_GLOBAL_SLOT]
        joined = detector._flow_join_binding(browser, browser, {})["state"]
    else:
        joined = detector._flow_join_state("global_object", state, state)
    assert joined["host_callback_alias_join_uncertain"] is True
    assert "host_callback_alias_join_uncertain" not in state


@pytest.mark.parametrize("operation", ["freeze", "seal", "preventExtensions"])
@pytest.mark.parametrize("shape", [
    "missing-state", "missing-alternatives", "empty", "malformed-child", "truncated", "complete-data",
])
def test_integrity_boundary_cannot_drop_unrepresented_proxy_alternatives(monkeypatch, operation, shape):
    original = EndpointDetector._flow_eval_call_arguments

    def arguments(detector, node, env, flow, **kwargs):
        nodes, bindings, outcomes = original(detector, node, env, flow, **kwargs)
        callee = node.get("callee", {})
        if callee.get("type") == "MemberExpression" and callee.get("property", {}).get("name") == operation:
            value = detector._flow_binding("static_number", state={"value": 0})
            state = {"alternatives": [value], "truncated": False}
            if shape == "missing-state":
                state = None
            elif shape == "missing-alternatives":
                state.pop("alternatives")
            elif shape == "empty":
                state["alternatives"] = []
            elif shape == "malformed-child":
                state["alternatives"].append(None)
            elif shape == "truncated":
                # The retained prefix is ordinary data; an omitted tail may
                # contain a Proxy whose integrity trap dispatches the listener.
                state["truncated"] = True
            bindings = [detector._flow_binding("path_union", state=state)]
        return nodes, bindings, outcomes

    monkeypatch.setattr(EndpointDetector, "_flow_eval_call_arguments", arguments)
    source = (
        "const native=fetch;const a=['/api/before'];"
        "document.addEventListener('x',()=>a[0]='/api/after');"
        f"Object.{operation}(integrityTarget);native(a[0]);"
    )
    actual, _ = _analyze(source, False)
    if shape == "complete-data":
        assert actual == {("/api/before", "high")}
    else:
        assert ("/api/before", "high") not in actual
