"""A synthetic activation token cannot restore an erased captured heap edge."""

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


def _retired(body):
    return (
        "const send=fetch,box={url:'/api/before'};"
        "function make(o){return function(){" + body + "};}"
        "make(box)();send(box.url);"
    )


def _derived(body):
    return (
        "const send=fetch,box={child:{url:'/api/before'}};"
        "function make(o){return function(){" + body + "};}"
        "make(box)();send(box.child.url);"
    )


def _conversion(expression):
    return (
        "const send=fetch,box={url:'/api/before'};"
        "function make(o){return function(){" + expression + ";}}"
        "make({valueOf(){box.url='/api/after';return 1},"
        "toString(){box.url='/api/after';return 'value'}})();send(box.url);"
    )


_LOST_CASES = {
    "nested-callback": _retired("opaque(()=>{o.url='/api/after'});"),
    "local-alias": _retired("const alias=o;opaque(()=>{alias.url='/api/after'});"),
    "direct-argument": _retired("opaque(o);"),
    "joined-unknown-left": _retired(
        "if(flag)o=unknownValue;opaque(()=>{o.url='/api/after'});"
    ),
    "joined-unknown-right": _retired(
        "if(!flag)o=o;else o=unknownValue;opaque(()=>{o.url='/api/after'});"
    ),
    "derived-member": _derived("const p=o.child;opaque(()=>{p.url='/api/after'});"),
    "object-pattern": _derived("const {child:p}=o;opaque(()=>{p.url='/api/after'});"),
    "object-rest": _derived("const {...p}=o;opaque(()=>{p.child.url='/api/after'});"),
    "object-spread": _derived("const p={...o};opaque(()=>{p.child.url='/api/after'});"),
    "array-pattern": (
        "const send=fetch,box={url:'/api/before'};"
        "function make(o){return function(){const [p]=o;opaque(()=>{p.url='/api/after'});}}"
        "make([box])();send(box.url);"
    ),
    "lost-callee": (
        "const send=fetch,box={url:'/api/before'};"
        "function make(o){return function(){o();}}"
        "make(function(){box.url='/api/after'})();send(box.url);"
    ),
    "lost-constructor": (
        "const send=fetch,box={url:'/api/before'};"
        "function make(o){return function(){new o();}}"
        "make(function(){box.url='/api/after'})();send(box.url);"
    ),
    "direct-write": _retired("o.url='/api/after';"),
    "primitive-conversion": _conversion("const value=+o"),
    "binary-conversion": _conversion("const value=o+1"),
    "template-conversion": _conversion("const value=`${o}`"),
    "property-key-conversion": _conversion("const target={};target[o]=1"),
    "array-spread": (
        "const send=fetch,box={url:'/api/before'};"
        "function make(o){return function(){const p=[...o];opaque(()=>{p[0].url='/api/after'});}}"
        "make([box])();send(box.url);"
    ),
    "assign-derived": _derived(
        "const p=Object.assign({},o);opaque(()=>{p.child.url='/api/after'});"
    ),
    "lost-tag": (
        "const send=fetch,box={url:'/api/before'};"
        "function make(o){return function(){o`x`;}}"
        "make(function(){box.url='/api/after'})();send(box.url);"
    ),
    "incomplete-capture-metadata": _derived(
        "if(false)eval('');const p=o.child;opaque(()=>{p.url='/api/after'});"
    ),
}

_EXACT_CASES = {
    "strong-overwrite": (
        _retired("o={url:'/api/local'};opaque(()=>{o.url='/api/after'});"),
        "/api/before",
    ),
    "retained-primitive": (
        "const send=fetch;function make(){const url='/api/control';return()=>url}"
        "const read=make();opaque(read);send(read());",
        "/api/control",
    ),
    "ordinary-unknown": (
        "const send=fetch,o=unknownValue;opaque(()=>{o.url='/api/after'});"
        "send('/api/control');",
        "/api/control",
    ),
}

_STABLE_HEAP = (
    "const send=fetch,box={url:'/api/before'};"
    "function make(){const o=box;return function(){opaque(()=>{o.url='/api/after'});}}"
    "make()();send(box.url);send('/api/control');"
)


@pytest.fixture(scope="module")
def oracle():
    executable = shutil.which("node")
    if executable is None:
        pytest.skip("Node is required for the authored projected capture oracle")
    script = r"""
const vm=require('node:vm'),fs=require('node:fs'),out={};
for(const [name,source] of Object.entries(JSON.parse(fs.readFileSync(0,'utf8')))){
  const calls=[];
  const sandbox={fetch:value=>calls.push(String(value)),flag:false,unknownValue:{},
    opaque:value=>{if(typeof value==='function')value();else if(value)value.url='/api/after'}};
  vm.runInNewContext(source,sandbox,{timeout:1000});out[name]=calls;
}
process.stdout.write(JSON.stringify(out));
"""
    cases = {**_LOST_CASES, **{name: row[0] for name, row in _EXACT_CASES.items()},
             "stable-heap": _STABLE_HEAP}
    result = subprocess.run(
        [executable, "-e", script], input=json.dumps(cases), text=True,
        capture_output=True, check=True, timeout=15,
    )
    return json.loads(result.stdout)


def _analyze(source, whole_engine):
    parsed = parse_js(source)
    assert parsed.success and not parsed.partial and parsed.ast is not None
    ir = build_ir(parsed.ast, "projected-capture-loss.js", "projected-capture-loss")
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
@pytest.mark.parametrize("name", _LOST_CASES)
def test_lost_capture_cannot_preserve_stale_heap_authority(name, whole_engine, oracle):
    assert oracle[name] == ["/api/after"]
    actual, metadata = _analyze(_LOST_CASES[name], whole_engine)
    assert ("/api/before", "high") not in actual
    if name in {"lost-callee", "lost-constructor", "lost-tag"}:
        # A readonly callable parameter now retains its authenticated graph.
        # These identical sources exercise an exact write, without a lost edge.
        assert actual == {("/api/after", "high")}
        assert metadata.get("analysis_incomplete", []) == []
        return
    assert "exposed_callable_capture_unresolved" in {
        row.get("reason") for row in metadata.get("analysis_incomplete", [])
    }


@pytest.mark.parametrize("whole_engine", [False, True])
@pytest.mark.parametrize("name", _EXACT_CASES)
def test_proven_replacement_and_ordinary_unknown_keep_unrelated_authority(
    name, whole_engine, oracle,
):
    source, expected = _EXACT_CASES[name]
    assert oracle[name] == [expected]
    actual, metadata = _analyze(source, whole_engine)
    assert actual == {(expected, "high")}
    assert "exposed_callable_capture_unresolved" not in {
        row.get("reason") for row in metadata.get("analysis_incomplete", [])
    }


@pytest.mark.parametrize("whole_engine", [False, True])
def test_retained_readonly_cell_restores_live_heap_alias(whole_engine, oracle):
    assert oracle["stable-heap"] == ["/api/after", "/api/control"]
    actual, metadata = _analyze(_STABLE_HEAP, whole_engine)
    assert actual == {("${dynamic}", "low"), ("/api/control", "high")}
    assert "exposed_callable_capture_unresolved" not in {
        row.get("reason") for row in metadata.get("analysis_incomplete", [])
    }


@pytest.mark.parametrize("collect_only", [False, True])
@pytest.mark.parametrize("operation", ["clone", "join-left", "join-right", "union", "capped-union"])
def test_projection_loss_survives_graph_clone_and_may_join(operation, collect_only):
    detector = EndpointDetector()
    lost = {**detector._flow_unknown(declared=True),
            detector._FLOW_CAPTURE_PROJECTION_LOST: True}
    ordinary = detector._flow_unknown(declared=True)
    if operation == "clone":
        result = detector._flow_clone_env([{"value": lost}])[0]["value"]
    elif operation == "join-left":
        result = detector._flow_join_binding(lost, ordinary, {})
    elif operation == "join-right":
        result = detector._flow_join_binding(ordinary, lost, {})
    elif operation == "union":
        result = detector._flow_path_union((ordinary, lost))
    else:
        result = detector._flow_path_union((
            *(detector._flow_static_number(index)
              for index in range(endpoint_module._MAX_HTTP_FLOW_PATHS)), lost,
        ))
        assert lost not in result["state"]["alternatives"]
        with pytest.raises(endpoint_module._FlowExposureUnresolved):
            detector._flow_require_available_capture(result)
    with pytest.raises(endpoint_module._FlowExposureUnresolved):
        detector._flow_invalidate_exposed_values(
            [result], [], {}, depth=0, collect_only=collect_only,
        )
