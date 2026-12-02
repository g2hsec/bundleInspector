"""Await cannot carry a current global decoder value into a later continuation."""

from __future__ import annotations

import json
import shutil
import subprocess

import pytest

from tests.test_detection_quality import test_static_atob_execution_authority_v2 as support


@pytest.mark.parametrize("awaited", ["Promise.resolve()", "1", "Promise.reject(1)"])
@pytest.mark.parametrize("captured", [False, True], ids=["global", "captured"])
def test_await_does_not_reuse_a_global_decoder_before_the_callers_write(awaited, captured):
    prefix = "const decode=atob;" if captured else ""
    decoder = "decode" if captured else "atob"
    source = prefix + (
        f"async function run(v){{try{{await {awaited}}}catch{{}}fetch({decoder}(v))}}"
        f'run("{support._ENCODED}");atob=()=>"/changed";'
    )
    analysis, endpoints, _secrets, _events = support._d5a14_projection_snapshot(source)
    assert [candidate.encoded_value for candidate in analysis.atob_candidates] == ([support._ENCODED] if captured else [])
    if captured:
        assert endpoints == [support._DECODED]
    else:
        assert support._DECODED not in endpoints
        assert "${dynamic}" in endpoints

    node = shutil.which("node")
    assert node is not None, "Node is required for the authored await oracle"
    script = r"""
const vm=require('node:vm');let data='';process.stdin.on('data',x=>data+=x);
process.stdin.on('end',async()=>{const calls=[];
 vm.runInNewContext(JSON.parse(data),{atob,fetch:x=>calls.push(String(x))},{timeout:1000});
 await new Promise(resolve=>setImmediate(resolve));process.stdout.write(JSON.stringify(calls));
});
"""
    result = subprocess.run([node, "-e", script], input=json.dumps(source), capture_output=True, text=True, check=True)
    assert json.loads(result.stdout) == [support._DECODED if captured else "/changed"]


@pytest.mark.parametrize(
    ("body", "expected"),
    [
        ("value='/sync';await 1;value='/later';", {"/sync"}),
        ("await 1;value='/later';", {"/initial"}),
        ("value='/sync';await 1;value='/middle';await 2;value='/later';", {"/sync"}),
        ("if(flag){await 1;value='/later'}else{value='/sync'}", {"/initial", "/sync"}),
        ("try{if(flag){value='/a';await 1}else{value='/b';await 2}}catch{value='/a';return}value='/later';", {"/a", "/b"}),
        ("value='/sync';await new Promise(()=>{});value='/unreachable';", {"/sync"}),
    ],
)
def test_caller_observes_only_the_synchronous_async_prefix(body, expected):
    source = "import {flag} from './inputs.js';let value='/initial';async function run(){" + body + "}run();fetch(value);"
    _analysis, endpoints, _secrets, _events = support._d5a14_projection_snapshot(source)
    assert set(endpoints) == expected

    node = shutil.which("node")
    assert node is not None
    script = r"""
const vm=require('node:vm');let data='';process.stdin.on('data',x=>data+=x);
process.stdin.on('end',async()=>{const source=JSON.parse(data).replace("import {flag} from './inputs.js';",''),rows=[];
 for(const flag of [false,true]){const calls=[];vm.runInNewContext(source,{flag,fetch:x=>calls.push(String(x))},{timeout:1000});
 await new Promise(resolve=>setImmediate(resolve));rows.push(...calls)}
 process.stdout.write(JSON.stringify(rows));
});
"""
    result = subprocess.run([node, "-e", script], input=json.dumps(source), capture_output=True, text=True, check=True)
    assert set(json.loads(result.stdout)) == expected


def test_throwing_await_operand_has_no_suspension_boundary():
    source = "async function run(){try{await (()=>{throw 1})()}catch{fetch('/caught')}}run();fetch('/after');"
    _analysis, endpoints, _secrets, _events = support._d5a14_projection_snapshot(source)
    assert endpoints == ["/caught", "/after"]
