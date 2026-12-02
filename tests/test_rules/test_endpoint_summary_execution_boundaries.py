"""Callback summaries preserve parameter cells and abrupt execution order."""

from __future__ import annotations

import json
import shutil
import subprocess

import pytest

from bundleInspector.parser.js_parser import parse_js
from bundleInspector.rules.detectors.endpoints import (
    EndpointDetector,
    _FlowCallableWriteInterpreter,
)
from tests.test_detection_quality.atob_summary_support import (
    ENCODED,
    assert_callback_oracles,
    opaque_callback_source,
)
from tests.test_detection_quality.test_semantic_occurrence_secret_suppression import _run


@pytest.mark.parametrize(("body", "writes"), [
    ("function writer(){intrinsic=x=>x}function f(cb=()=>{},saved=()=>cb()){"
     "var cb=writer;saved()}f()", False),
    ("function writer(){intrinsic=x=>x}function f(cb=()=>{},saved=()=>cb()){"
     "function cb(){writer()}saved()}f()", False),
    ("function writer(){intrinsic=x=>x}function f(cb=()=>{},saved=()=>cb()){"
     "var cb=writer;return saved}f()()", False),
    ("function writer(){intrinsic=x=>x}function f(cb=writer,saved=()=>cb()){"
     "var cb;cb()}f()", True),
    ("function writer(){intrinsic=x=>x}function f(cb,...rest){"
     "const saved=()=>cb();var cb=writer;saved()}f(()=>{})", True),
    ("try{[...null,intrinsic=x=>x]}catch{}", False),
    ("try{[...undefined,intrinsic=x=>x]}catch{}", False),
    ("try{[...null]}catch{intrinsic=x=>x}", True),
    ("const box={get value(){return 1}};function f(){'use strict';"
     "box.value=2;intrinsic=x=>x}try{f()}catch{}", False),
    ("const box={get value(){return 1}};function f(){"
     "box.value=2;intrinsic=x=>x}f()", True),
    ("const box={get value(){return 1}};function f(){'use strict';"
     "function nested(){box.value=2;intrinsic=x=>x}nested()}try{f()}catch{}", False),
    ("class B{}class D extends B{field=(intrinsic=x=>x);constructor(){}}"
     "try{new D}catch{}", False),
    ("class B{}class D extends B{field=(intrinsic=x=>x);constructor(){return {}}}new D", False),
    ("class B{}class D extends B{field=(intrinsic=x=>x);constructor(){super()}}new D", True),
    ("class B{constructor(){throw 1}}class D extends B{field=(intrinsic=x=>x)}"
     "try{new D}catch{}", False),
    ("class C{field=(intrinsic=x=>x)}const D=C.bind(null);new D", True),
    ("class C{constructor(){intrinsic=x=>x}}const D=C.bind(null);try{D()}catch{}", False),
    ("class C extends null{constructor(){intrinsic=x=>x;return {}}}new C", True),
    ("class B{}class D extends B{constructor(){try{void this}catch{intrinsic=x=>x}"
     "return {}}}new D", True),
    ("let i=0;for(const value of 'ab'){if(i++===1)intrinsic=x=>x}", True),
    ("let saved;for(let i=0;i<2;i++){if(i===0)saved=()=>i}"
     "if(saved()===0)intrinsic=x=>x", True),
    ("let saved;for(let i=0;i<2;i++){if(i===0)saved=()=>i}"
     "if(saved()===2)intrinsic=x=>x", False),
    ("const calls=[];for(const value of [false,true])calls.push(()=>value);"
     "if(calls[0]())intrinsic=x=>x", False),
    ("const calls=[];for(const value of [true,false])calls.push(()=>value);"
     "if(calls[0]())intrinsic=x=>x", True),
    ("function writer(){intrinsic=x=>x}const source={cb:writer,get selected(){return this.cb}};"
     "const copy={...source};copy.selected()", True),
    ("function writer(){intrinsic=x=>x}function f(cb){cb()}"
     "f.apply(null,{0:writer,length:1})", True),
    ("function writer(){intrinsic=x=>x}function f(cb){if(cb)cb()}"
     "f.apply(null,{0:writer,length:0})", False),
    ("function writer(){intrinsic=x=>x}function f(){arguments[1]=writer;"
     "if(arguments.length===0)arguments[1]()}f()", True),
    ("function writer(){intrinsic=x=>x}function f(){arguments[1]=writer;"
     "if(arguments.length===2)arguments[1]()}f()", False),
    ("function f(){arguments.length=2;if(arguments.length===2)intrinsic=x=>x}f()", True),
    ("function f(){arguments.length=2;if(arguments.length===0)intrinsic=x=>x}f()", False),
    ("function writer(){intrinsic=x=>x}function f(){"
     "try{arguments.push(writer);arguments[0]()}catch{}}f()", False),
    ("function writer(){intrinsic=x=>x}const arr=[writer];arr.length=0;"
     "try{arr[0]()}catch{}", False),
    ("function writer(){intrinsic=x=>x}const arr=[()=>{}];arr.length=0;"
     "arr.push(writer);arr[0]()", True),
    ("const arr=[];try{arr.length=-1;intrinsic=x=>x}catch{}", False),
    ("const arr=[];try{arr.length=1.5;intrinsic=x=>x}catch{}", False),
    ("function writer(){intrinsic=x=>x}try{arguments[NaN](writer)}catch{}", False),
    ("function writer(){intrinsic=x=>x}try{arguments[Infinity](writer)}catch{}", False),
    ("function writer(){intrinsic=x=>x}arguments[NaN]=fn=>fn();arguments[NaN](writer)", True),
    ("let NaN='selected';const object={};object[NaN]=()=>{intrinsic=x=>x};"
     "object.selected()", True),
])
def test_authored_callback_summary_matches_execution(body: str, writes: bool) -> None:
    node = shutil.which("node")
    if node is None:
        pytest.skip("Node is required for the authored callback oracle")
    source = opaque_callback_source(body)
    oracle = r"""
const vm=require('node:vm'),fs=require('node:fs'),calls=[];
const sandbox={fetch:x=>calls.push(String(x)),atob:x=>Buffer.from(x,'base64').toString('binary')};
sandbox.window=sandbox;sandbox.run=fn=>fn();
vm.runInNewContext(fs.readFileSync(0,'utf8'),sandbox,{timeout:1000});
process.stdout.write(JSON.stringify(calls));
"""
    result = subprocess.run(
        [node, "-e", oracle], input=source, text=True, capture_output=True,
        check=True, timeout=10,
    )
    assert json.loads(result.stdout) == [ENCODED if writes else "/api/admin-export"]
    parsed = parse_js("function mutate(){" + body + "}")
    assert parsed.success and parsed.ast is not None
    summary = _FlowCallableWriteInterpreter(EndpointDetector(), parsed.ast["body"][0]).run()
    assert ("intrinsic" in summary.free_writes) is writes
    assert not summary.unknown_free_write
    findings, _, _ = _run(source)
    exact = [row.extracted_value for row in findings if row.value_type == "api_endpoint"]
    assert ("/api/admin-export" in exact) is not writes


@pytest.mark.parametrize(("body", "host", "writes"), [
    ("invoke(flag=>{if(flag)intrinsic=x=>x})", "fn=>fn(true)", True),
    ("invoke(({fire})=>{if(fire)intrinsic=x=>x})", "fn=>fn({fire:true})", True),
    ("invoke((a,b)=>{if(b)intrinsic=x=>x})", "fn=>fn(0,true)", True),
    ("try{invoke.bind(null,()=>{})()}catch{intrinsic=x=>x}",
     "()=>{throw 0}", True),
    ("let n=0;invoke(()=>{if(++n===2)intrinsic=x=>x})", "fn=>{fn();fn()}", True),
    ("const box={ready:false};invoke(()=>{box.ready=true},"
     "()=>{if(box.ready)intrinsic=x=>x})", "(first,second)=>{first();second()}", True),
    ("invoke(()=>{let n=0;if(++n===2)intrinsic=x=>x})", "fn=>{fn();fn()}", False),
    ("invoke(()=>{if(false)intrinsic=x=>x})", "fn=>fn(true)", False),
])
def test_external_callback_arguments_and_reentry(
    body: str, host: str, writes: bool,
) -> None:
    node = shutil.which("node")
    if node is None:
        pytest.skip("Node is required for the authored callback oracle")
    source = opaque_callback_source(body, parameters="invoke")
    oracle = (
        "const vm=require('node:vm'),fs=require('node:fs'),calls=[];"
        "const sandbox={fetch:x=>calls.push(String(x)),"
        "atob:x=>Buffer.from(x,'base64').toString('binary')};"
        f"sandbox.window=sandbox;sandbox.run=callback=>callback({host});"
        "vm.runInNewContext(fs.readFileSync(0,'utf8'),sandbox,{timeout:1000});"
        "process.stdout.write(JSON.stringify(calls));"
    )
    result = subprocess.run(
        [node, "-e", oracle], input=source, text=True, capture_output=True,
        check=True, timeout=10,
    )
    assert json.loads(result.stdout) == [ENCODED if writes else "/api/admin-export"]
    parsed = parse_js("function mutate(invoke){" + body + "}")
    assert parsed.success and parsed.ast is not None
    summary = _FlowCallableWriteInterpreter(EndpointDetector(), parsed.ast["body"][0]).run()
    assert ("intrinsic" in summary.free_writes) is writes
    if not writes:
        assert not summary.unknown_free_write
    findings, _, _ = _run(source)
    exact = [row.extracted_value for row in findings if row.value_type == "api_endpoint"]
    assert ("/api/admin-export" in exact) is not writes


def test_saved_unknown_length_index_does_not_follow_later_pushes() -> None:
    body = (
        "const items=[...arguments];items.push(()=>{intrinsic=x=>x});"
        "const index=items.length-1;items.push(()=>{});items[index]()"
    )
    source = opaque_callback_source(body)
    assert_callback_oracles([(source, "globalThis.run=callback=>callback();", True)])
    findings, context, _ = _run(source)
    assert not any(row.value_type == "api_endpoint" and row.extracted_value == "/api/admin-export"
                   for row in findings)
    assert any(event["reason"] == "callable_summary_semantics_unresolved"
               for event in context.metadata["analysis_incomplete"])
