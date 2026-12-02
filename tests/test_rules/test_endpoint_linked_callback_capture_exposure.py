"""Escaped callbacks retain access to live callers hidden behind helper frames."""

from __future__ import annotations

import json
import shutil
import subprocess

import pytest

from bundleInspector.config import Config
from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.rules.base import AnalysisContext
from bundleInspector.rules.detectors import endpoints as endpoint_module
from bundleInspector.rules.detectors.endpoints import EndpointDetector
from bundleInspector.rules.engine import RuleEngine
from tests.fixtures.wpa_lane_support import authenticated

_PREFIX = "const send=fetch;function trigger(){opaque();}"
_CASES = {
    "literal-control": (
        _PREFIX + "(function(){let url='/api/before';"
        "document.addEventListener('click',()=>{url='/api/after'});"
        "trigger();send('/api/control');})();",
        ["/api/control"], {("/api/control", "high")},
    ),
    "inline-control": (
        "const send=fetch;(function(){let url='/api/before';"
        "document.addEventListener('click',()=>{url='/api/after'});"
        "opaque();send('/api/control');})();",
        ["/api/control"], {("/api/control", "high")},
    ),
    "scalar-write": (
        _PREFIX + "(function(){let url='/api/before';"
        "document.addEventListener('click',()=>{url='/api/after'});"
        "trigger();send(url);send('/api/control');})();",
        ["/api/after", "/api/control"], {("${dynamic}", "low"), ("/api/control", "high")},
    ),
    "array-alias-write": (
        _PREFIX + "(function(){const urls=['/api/before'];const alias=urls;"
        "document.addEventListener('click',()=>{urls[0]='/api/after'});"
        "trigger();send(alias[0]);send('/api/control');})();",
        ["/api/after", "/api/control"], {("${dynamic}", "low"), ("/api/control", "high")},
    ),
    "object-alias-write": (
        _PREFIX + "(function(){const box={url:'/api/before'};const alias=box;"
        "document.addEventListener('click',()=>{box.url='/api/after'});"
        "trigger();send(alias.url);send('/api/control');})();",
        ["/api/after", "/api/control"], {("${dynamic}", "low"), ("/api/control", "high")},
    ),
    "callable-rebinding": (
        _PREFIX + "(function(){let request=fetch;"
        "document.addEventListener('click',()=>{request=()=>0});"
        "trigger();request('/api/stale');send('/api/control');})();",
        ["/api/control"], {("/api/control", "high")},
    ),
    "native-parser-rebinding": (
        _PREFIX + "(function(){let read=parseInt;"
        "document.addEventListener('click',()=>{read=()=>93});"
        "trigger();send('/api/'+read('42'));send('/api/control');})();",
        # The rebound parser's result stays an unresolved slot after the literal prefix.
        ["/api/93", "/api/control"], {("/api/${...}", "medium"), ("/api/control", "high")},
    ),
    "nested-helper-links": (
        _PREFIX + "function second(){trigger()}function first(){second()}"
        "(function(){let url='/api/before';"
        "document.addEventListener('click',()=>{url='/api/after'});"
        "first();send(url);send('/api/control');})();",
        ["/api/after", "/api/control"], {("${dynamic}", "low"), ("/api/control", "high")},
    ),
    "nested-lexical-block": (
        _PREFIX + "(function(){{let url='/api/before';"
        "document.addEventListener('click',()=>{url='/api/after'});"
        "trigger();send(url);send('/api/control');}})();",
        ["/api/after", "/api/control"], {("${dynamic}", "low"), ("/api/control", "high")},
    ),
    "unexposed-object-control": (
        _PREFIX + "(function(){let url='/api/before';const untouched={url:'/api/control'};"
        "document.addEventListener('click',()=>{url='/api/after'});"
        "trigger();send(untouched.url);})();",
        ["/api/control"], {("/api/control", "high")},
    ),
    "same-name-helper-local-control": (
        "const send=fetch;function trigger(){let url='/api/helper';opaque();send(url)}"
        "(function(){let url='/api/before';"
        "document.addEventListener('click',()=>{url='/api/after'});"
        "trigger();send(url);send('/api/control');})();",
        ["/api/helper", "/api/after", "/api/control"],
        {("/api/helper", "high"), ("${dynamic}", "low"), ("/api/control", "high")},
    ),
    "explicit-callback-argument": (
        "const send=fetch;function trigger(cb){opaque(cb)}"
        "(function(){let url='/api/before';trigger(()=>{url='/api/after'});"
        "send(url);send('/api/control');})();",
        ["/api/after", "/api/control"], {("${dynamic}", "low"), ("/api/control", "high")},
    ),
    "escaped-mutable-capture-fails-closed": (
        _PREFIX + "(function(){const urls=['/api/before'];let callback=()=>0;"
        "document.addEventListener('click',()=>callback());callback=()=>{urls[0]='/api/after'};"
        "trigger();send(urls[0]);send('/api/control');})();",
        ["/api/after", "/api/control"], {("${dynamic}", "low"), ("/api/control", "high")},
    ),
    "retained-readonly-capture-control": (
        "const send=fetch;function make(){const url='/api/control';return()=>url}"
        "const read=make();opaque(read);send(read());",
        ["/api/control"], {("/api/control", "high")},
    ),
}


@pytest.fixture(scope="module")
def oracle():
    executable = shutil.which("node")
    if executable is None:
        pytest.skip("Node is required for the authored callback exposure oracle")
    script = r"""
const vm=require('node:vm'),fs=require('node:fs'),out={};
for(const [name,source] of Object.entries(JSON.parse(fs.readFileSync(0,'utf8')))){
  const calls=[],listeners=[];
  const context=vm.createContext({fetch:value=>calls.push(String(value)),
    document:{addEventListener(type,callback){listeners.push(callback)}},
    opaque(value){if(typeof value==='function')value();else for(const cb of [...listeners])cb()}});
  vm.runInContext('window=globalThis;self=globalThis',context);
  vm.runInContext(source,context,{timeout:1000});out[name]=calls;
}
process.stdout.write(JSON.stringify(out));
"""
    result = subprocess.run(
        [executable, "-e", script], input=json.dumps({name: row[0] for name, row in _CASES.items()}),
        text=True, capture_output=True, check=True, timeout=10,
    )
    return json.loads(result.stdout)


@pytest.mark.parametrize("whole_engine", [False, True])
@pytest.mark.parametrize("name", _CASES)
def test_linked_callback_exposure_preserves_only_unwritten_authority(name, whole_engine, oracle):
    source, native_calls, expected = _CASES[name]
    assert oracle[name] == native_calls
    parsed = parse_js(source)
    assert parsed.success and not parsed.partial and parsed.ast is not None
    ir = build_ir(parsed.ast, "linked-capture.js", "linked-capture")
    context = AnalysisContext(ir.file_url, ir.file_hash, source)
    if whole_engine:
        engine = RuleEngine(Config().rules)
        engine.register_defaults()
        findings = authenticated(engine.analyze(ir, context), context.source_content)
    else:
        findings = list(authenticated(EndpointDetector().match(ir, context), context.source_content))
    assert {(row.extracted_value, row.confidence.value) for row in findings
            if row.value_type == "api_endpoint"} == expected
    unresolved = "exposed_callable_capture_unresolved" in {
        row.get("reason") for row in context.metadata.get("analysis_incomplete", [])
    }
    # Dormant replay after an activation returns has no live mutable cell proof.
    # Recovery retains the fixed control, while the changed capture stays dynamic.
    assert unresolved is (name == "escaped-mutable-capture-fails-closed")


def _carrier(detector, frames):
    return detector._flow_binding("caller_suffix", state={"frames": frames}, declared=True)


def _capture(detector, frames, names):
    return detector._flow_binding("legacy_function", state={
        "function_name": "callback",
        detector._FLOW_LEXICAL_CAPTURE_DEPTH: len(frames),
        detector._FLOW_LEXICAL_CAPTURE_COMPLETE: True,
        detector._FLOW_LEXICAL_CAPTURE_TOKEN: tuple(detector._flow_frame_scope_token(frame) for frame in frames),
        detector._FLOW_LEXICAL_CAPTURE_NAMES: tuple(frozenset(group) for group in names),
        detector._FLOW_LEXICAL_CAPTURE_TDZ_NAMES: tuple(frozenset() for _ in frames),
    })


def test_linked_frame_walk_keeps_identity_and_ignores_unrelated_frame_shaped_data(monkeypatch):
    detector = EndpointDetector()
    monkeypatch.setattr(detector, "_record_endpoint_incomplete", lambda **row: None)
    outer = detector._flow_lexical_scope_frame("outer")
    inner = detector._flow_lexical_scope_frame("inner")
    unrelated = detector._flow_lexical_scope_frame("unrelated", {"hidden": detector._flow_static_string("secret")})
    outer[detector._FLOW_CALLER_SUFFIX_SLOT] = _carrier(detector, [inner, inner])
    inner[detector._FLOW_CALLER_SUFFIX_SLOT] = _carrier(detector, [outer])
    outer["data"] = detector._flow_binding("static_object", state={"frames": [unrelated]})
    frames = detector._flow_exposure_live_frames([outer])
    assert {id(frame) for frame in frames} == {id(outer), id(inner)}
    assert len(frames) == 2
    assert detector._flow_lookup([outer], "hidden")["kind"] == "unknown"


@pytest.mark.parametrize("shape", [
    "unknown", "union", "no-state", "missing-frames", "tuple-frames", "malformed-frame", "truncated",
    "missing-token", "corrupt-token", "malformed-binding",
])
def test_malformed_linked_carriers_abort_instead_of_using_partial_frames(monkeypatch, shape):
    detector = EndpointDetector()
    reasons = []
    monkeypatch.setattr(detector, "_record_endpoint_incomplete", lambda **row: reasons.append(row["reason"]))
    frame = detector._flow_lexical_scope_frame("root")
    carrier = _carrier(detector, [])
    if shape == "unknown":
        carrier = detector._flow_unknown()
    elif shape == "union":
        carrier = detector._flow_binding("path_union", state={"alternatives": [carrier], "truncated": False})
    elif shape == "no-state":
        carrier.pop("state")
    elif shape == "missing-frames":
        carrier["state"].pop("frames")
    elif shape == "tuple-frames":
        carrier["state"]["frames"] = ()
    elif shape == "malformed-frame":
        carrier["state"]["frames"] = [None]
    elif shape == "truncated":
        carrier["state"]["truncated"] = True
    else:
        linked = detector._flow_lexical_scope_frame("caller")
        if shape == "missing-token":
            linked.clear()
        elif shape == "corrupt-token":
            linked[detector._FLOW_LEXICAL_SCOPE_SLOT]["state"][detector._FLOW_SCOPE_TOKEN] = None
        else:
            linked["value"] = None
        carrier["state"]["frames"] = [linked]
    frame[detector._FLOW_CALLER_SUFFIX_SLOT] = carrier
    with pytest.raises(endpoint_module._FlowExposureUnresolved):
        detector._flow_exposure_live_frames([frame])
    assert reasons == ["exposed_caller_frames_unresolved"]


def test_linked_frame_work_budget_fails_closed(monkeypatch):
    detector = EndpointDetector()
    reasons = []
    monkeypatch.setattr(detector, "_record_endpoint_incomplete", lambda **row: reasons.append(row["reason"]))
    frames = [detector._flow_lexical_scope_frame("caller") for _ in range(4)]
    for parent, child in zip(frames, frames[1:], strict=False):
        parent[detector._FLOW_CALLER_SUFFIX_SLOT] = _carrier(detector, [child])
    monkeypatch.setattr(endpoint_module, "_MAX_ESCAPED_CALLBACK_BINDINGS", 2)
    with pytest.raises(endpoint_module._FlowExposureGraphLimit):
        detector._flow_exposure_live_frames(frames[:1])
    assert reasons == ["exposed_caller_frames_budget_exhausted"]


def test_same_scope_token_keeps_every_live_heap_graph(monkeypatch):
    detector = EndpointDetector()
    monkeypatch.setattr(detector, "_record_endpoint_incomplete", lambda **row: None)
    global_frame = detector._flow_lexical_scope_frame("global")
    left = detector._flow_lexical_scope_frame("caller")
    right = dict(left)
    arrays = [detector._flow_static_array({}, [detector._flow_static_string(value)])
              for value in ("/api/left", "/api/right")]
    left["urls"], right["urls"] = arrays
    helper = detector._flow_lexical_scope_frame("helper")
    helper[detector._FLOW_CALLER_SUFFIX_SLOT] = _carrier(detector, [left, right])
    callback = _capture(detector, [global_frame, left], [set(), {"urls"}])
    env = [global_frame, helper]
    flow = {"realm_callback_exposure_active": True}
    retained = detector._flow_invalidate_exposed_values([callback], env, flow, depth=0, collect_only=True)
    assert retained is not None and all(any(value is array for value in retained) for array in arrays)
    assert not any(array["state"]["uncertain"] for array in arrays)
    detector._flow_invalidate_exposed_values(retained, env, flow, depth=0)
    assert all(array["state"]["uncertain"] for array in arrays)


def test_same_scope_token_replaces_every_mutable_scalar_and_callable_cell(monkeypatch):
    detector = EndpointDetector()
    monkeypatch.setattr(detector, "_record_endpoint_incomplete", lambda **row: None)
    global_frame = detector._flow_lexical_scope_frame("global")
    left = detector._flow_lexical_scope_frame("caller")
    right = dict(left)
    for index, frame in enumerate((left, right)):
        frame["url"] = {**detector._flow_static_string(f"/api/{index}"), "declared": True}
        frame["request"] = detector._flow_binding("fetch", declared=True)
    helper = detector._flow_lexical_scope_frame("helper")
    helper[detector._FLOW_CALLER_SUFFIX_SLOT] = _carrier(detector, [left, right])
    parsed = parse_js("(function(){url='/api/after';request=()=>0})")
    assert parsed.success and parsed.ast is not None
    callback = _capture(detector, [global_frame, left], [set(), {"url", "request"}])
    flow = {"function_nodes": {"callback": parsed.ast["body"][0]["expression"]}, "attempted_functions": set()}
    detector._flow_invalidate_escaped_static_atob_captures([callback], [global_frame, helper], flow)
    assert all(frame["url"]["kind"] == frame["request"]["kind"] == "unknown" for frame in (left, right))


def test_matching_live_frame_missing_capture_never_uses_another_frame_or_snapshot(monkeypatch):
    detector = EndpointDetector()
    monkeypatch.setattr(detector, "_record_endpoint_incomplete", lambda **row: None)
    global_frame = detector._flow_lexical_scope_frame("global")
    left = detector._flow_lexical_scope_frame("caller", {"urls": detector._flow_static_array({}, [])})
    right = dict(left)
    right.pop("urls")
    helper = detector._flow_lexical_scope_frame("helper")
    helper[detector._FLOW_CALLER_SUFFIX_SLOT] = _carrier(detector, [left, right])
    callback = _capture(detector, [global_frame, left], [set(), {"urls"}])
    with pytest.raises(endpoint_module._FlowExposureUnresolved):
        detector._flow_invalidate_exposed_values([callback], [global_frame, helper], {}, depth=0)
