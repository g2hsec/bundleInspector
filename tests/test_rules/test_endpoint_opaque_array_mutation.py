"""Opaque calls cannot preserve stale indexed values through an exposed array."""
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

CASES = {
    "rotation": ('const a=["/api/first","/api/second"];a.push(a.shift());fetch(a[0]);', "/api/second", False),
    "argument": ('const a=["/api/first"];mutate(a);fetch(a[0]);', "/api/changed", True),
    "alias": ('const a=["/api/first"];const alias=a;mutate(a);fetch(alias[0]);', "/api/changed", True),
    "frozen-control": ('const a=["/api/first"];Object.freeze(a);mutate(a);fetch(a[0]);', "/api/first", False),
    "known-helper-control": ('const a=["/api/first"];a.shift=function(){return 1};a.shift();fetch(a[0]);', "/api/first", False),
    "nested-array-alias": ('const child=["/api/first"];const outer=[child];mutateNested(outer);fetch(child[0]);', "/api/changed", True),
    "object-wrapper-alias": ('const child=["/api/first"];const outer={child};mutateNested(outer);fetch(child[0]);', "/api/changed", True),
    "frozen-outer-array": ('const child=["/api/first"];const outer=[child];Object.freeze(outer);mutateNested(outer);fetch(child[0]);', "/api/changed", True),
    "frozen-array-property": ('const child=["/api/first"];const outer=[];outer.child=child;Object.freeze(outer);mutateNested(outer);fetch(child[0]);', "/api/changed", True),
    "frozen-outer-object-child": ('const child={url:"/api/first"};const outer=[child];Object.freeze(outer);mutateObject(outer);fetch(child.url);', "/api/changed", True),
    "cycle-alias": ('const child=["/api/first"];const outer=[child];outer[1]=outer;mutateNested(outer);fetch(child[0]);', "/api/changed", True),
    "path-union-wrapper": ('const child=["/api/first"];const outer=pick?{child}:[child];mutateNested(outer);fetch(child[0]);', "/api/changed", True),
    "deep-frozen-control": ('const child=["/api/first"];const outer=[child];Object.freeze(child);Object.freeze(outer);mutateNested(outer);fetch(child[0]);', "/api/first", False),
    "getter-returned-alias": ('const child=["/api/first"];const outer={get child(){return child}};mutateNested(outer);fetch(child[0]);', "/api/changed", True),
    "frozen-getter-returned-alias": ('const child=["/api/first"];const outer={get child(){return child}};Object.freeze(outer);mutateNested(outer);fetch(child[0]);', "/api/changed", True),
    "method-returned-alias": ('const child=["/api/first"];const outer={getChild(){return child}};mutateReturned(outer);fetch(child[0]);', "/api/changed", True),
    "callback-returned-alias": ('const child=["/api/first"];mutateCallback(()=>child);fetch(child[0]);', "/api/changed", True),
    "deep-frozen-getter-control": ('const child=["/api/first"];const outer={get child(){return child}};Object.freeze(child);Object.freeze(outer);mutateNested(outer);fetch(child[0]);', "/api/first", False),
    "known-parameter-mutation": ('const child=["/api/first"];function change(value){value[0]="/api/changed"}change(child);fetch(child[0]);', "/api/changed", False),
    "known-receiver-parameter-alias": ('const child=["/api/first"];const box={child,change(value){this.child[0]="/api/changed";value[1]=value[0]}};box.change(child);fetch(child[1]);', "/api/changed", False),
    "known-returned-alias": ('const child=["/api/first"];function identity(value){return value}const alias=identity(child);alias[0]="/api/changed";fetch(child[0]);', "/api/changed", False),
    "known-abrupt-parameter-mutation": ('const child=["/api/first"];function change(value){value[0]="/api/changed";throw 1}try{change(child)}catch{}fetch(child[0]);', "/api/changed", False),
}


@pytest.fixture(scope="module")
def oracle():
    executable = shutil.which("node")
    if executable is None:
        pytest.skip("Node is required for the array mutation oracle")
    script = '''const vm=require("node:vm"),fs=require("node:fs");const cases=JSON.parse(fs.readFileSync(0,"utf8")),out={};for(const [name,source]of Object.entries(cases)){const calls=[];vm.runInNewContext(source,{pick:true,mutate:a=>{a[0]="/api/changed"},mutateNested:a=>{(a.child||a[0])[0]="/api/changed"},mutateObject:a=>{a[0].url="/api/changed"},mutateReturned:a=>{a.getChild()[0]="/api/changed"},mutateCallback:cb=>{cb()[0]="/api/changed"},fetch:v=>calls.push(String(v))},{timeout:1000});out[name]=calls}process.stdout.write(JSON.stringify(out));'''
    result = subprocess.run(
        [executable, "-e", script], input=json.dumps({name: row[0] for name, row in CASES.items()}),
        text=True, capture_output=True, check=True, timeout=10,
    )
    return json.loads(result.stdout)


@pytest.mark.parametrize("name", CASES)
def test_opaque_array_mutation_drops_only_unproved_values(name, oracle):
    source, runtime_value, uncertain = CASES[name]
    assert oracle[name] == [runtime_value]
    parsed = parse_js(source)
    assert parsed.success and not parsed.partial and parsed.ast is not None
    ir = build_ir(parsed.ast, "opaque-array.js", "opaque-array")
    for whole_engine in (False, True):
        context = AnalysisContext(ir.file_url, ir.file_hash, source)
        if whole_engine:
            engine = RuleEngine(Config().rules)
            engine.register_defaults()
            rows = authenticated(engine.analyze(ir, context), context.source_content)
        else:
            rows = list(authenticated(EndpointDetector().match(ir, context), context.source_content))
        actual = [(row.extracted_value, row.confidence.value) for row in rows if row.value_type == "api_endpoint"]
        assert actual == ([("${dynamic}", "low")] if uncertain else [(runtime_value, "high")]), (
            name, whole_engine, context.metadata.get("analysis_incomplete"),
        )
        reasons = [event["reason"] for event in context.metadata.get("analysis_incomplete", [])]
        # Frozen object descriptors still use the existing conservative object
        # Put model; the separately frozen captured array remains exact.
        expected_exposure_event = uncertain or name == "deep-frozen-getter-control"
        assert reasons.count("exposed_array_state_unresolved") == int(expected_exposure_event)


def test_escaped_getter_with_retained_array_capture_revokes_exact_alias():
    source = (
        'function make(){const child=["/api/first"];return {child,getChild(){return child}}}'
        'const box=make();mutateReturned(box);fetch(box.child[0]);'
    )
    executable = shutil.which("node")
    if executable is None:
        pytest.skip("Node is required for the array mutation oracle")
    result = subprocess.run(
        [executable, "-e", 'const vm=require("node:vm"),fs=require("node:fs"),calls=[];'
         'vm.runInNewContext(fs.readFileSync(0,"utf8"),{'
         'mutateReturned:a=>{a.getChild()[0]="/api/changed"},fetch:v=>calls.push(v)},'
         '{timeout:1000});process.stdout.write(JSON.stringify(calls));'],
        input=source, text=True, capture_output=True, check=True, timeout=10,
    )
    assert json.loads(result.stdout) == ["/api/changed"]
    parsed = parse_js(source)
    assert parsed.success and not parsed.partial and parsed.ast is not None
    ir = build_ir(parsed.ast, "escaped-capture.js", "escaped-capture")
    for whole_engine in (False, True):
        context = AnalysisContext(ir.file_url, ir.file_hash, source)
        if whole_engine:
            engine = RuleEngine(Config().rules)
            engine.register_defaults()
            rows = authenticated(engine.analyze(ir, context), context.source_content)
        else:
            rows = list(authenticated(EndpointDetector().match(ir, context), context.source_content))
        assert [
            (row.extracted_value, row.confidence.value)
            for row in rows if row.value_type == "api_endpoint"
        ] == [("${dynamic}", "low")]
        assert [event["reason"] for event in context.metadata["analysis_incomplete"]] == [
            "exposed_array_state_unresolved",
            "ambient_property_read_unresolved",
            "implicit_coercion_unresolved",
        ]


@pytest.mark.parametrize("work", [511, 512, 513])
@pytest.mark.parametrize("through_helper", [False, True])
def test_exposed_graph_work_boundary_never_leaves_unvisited_alias_authority(work, through_helper):
    # One outer Array, each scalar entry, the child Array and its scalar value
    # each consume one work unit. The child's value is visited last. Through a
    # sloppy helper, its reflectively reachable callable consumes one more unit;
    # supplied/current parameter aliases still share one array graph.
    padding = ",".join("0" for _ in range(work - 3))
    mutation = "function visit(value){mutateLast(value)}visit(outer);" if through_helper else "mutateLast(outer);"
    source = (
        'fetch("/api/before");const child=["/api/first"];'
        f'const outer=[{padding},child];Object.freeze(outer);'
        + mutation + "fetch(child[0]);"
    )
    executable = shutil.which("node")
    if executable is None:
        pytest.skip("Node is required for the array mutation oracle")
    result = subprocess.run(
        [executable, "-e", 'const vm=require("node:vm"),fs=require("node:fs"),out=[];'
         'vm.runInNewContext(fs.readFileSync(0,"utf8"),'
         '{mutateLast:a=>{a[a.length-1][0]="/api/changed"},fetch:v=>out.push(String(v))});'
         'process.stdout.write(JSON.stringify(out));'],
        input=source, text=True, capture_output=True, check=True, timeout=10,
    )
    assert json.loads(result.stdout) == ["/api/before", "/api/changed"]
    parsed = parse_js(source)
    assert parsed.success and not parsed.partial and parsed.ast is not None
    ir = build_ir(parsed.ast, "opaque-array-bound.js", "opaque-array-bound")
    for whole_engine in (False, True):
        context = AnalysisContext(ir.file_url, ir.file_hash, source)
        if whole_engine:
            engine = RuleEngine(Config().rules)
            engine.register_defaults()
            rows = authenticated(engine.analyze(ir, context), context.source_content)
        else:
            rows = list(authenticated(EndpointDetector().match(ir, context), context.source_content))
        endpoints = [(row.extracted_value, row.confidence.value) for row in rows if row.value_type == "api_endpoint"]
        budget_events = [event for event in context.metadata.get("analysis_incomplete", [])
                         if event["component"] == "endpoint_detector"
                         and event["reason"] == "provenance_budget_exhausted" and event["limit"] == 512]
        if work + int(through_helper) > 512:
            assert endpoints == [("/api/before", "high")]
            prefix_rows = [row for row in rows if row.value_type == "api_endpoint"]
            positions = [row.evidence if whole_engine else row for row in prefix_rows]
            assert [(position.line, position.column) for position in positions] == [(1, 0)]
            assert len(budget_events) == 1
        else:
            assert endpoints == [("/api/before", "high"), ("${dynamic}", "low")]
            assert budget_events == []
