"""Opaque callbacks retain live transitive callable captures, including globals."""

from __future__ import annotations

import json
import subprocess

import pytest

from tests.test_rules.test_endpoint_retained_readonly_captures import _endpoints

_PREFIX = "const observedFetch=fetch;"
_MUTATING = {
    "global-function": "let url='/api/stale';function write(){url='/api/changed'}globalThis.run(()=>write());observedFetch(url);",
    "global-const-function": "let url='/api/stale';const write=()=>url='/api/changed';globalThis.run(()=>write());observedFetch(url);",
    "global-transitive": "let url='/api/stale';function write(){url='/api/changed'}function middle(){write()}globalThis.run(()=>middle());observedFetch(url);",
    "local-function": "(()=>{let url='/api/stale';function write(){url='/api/changed'}globalThis.run(()=>write());observedFetch(url)})();",
    "local-to-global": "let url='/api/stale';function write(){url='/api/changed'}(()=>{globalThis.run(()=>write())})();observedFetch(url);",
    "bound-global": "let url='/api/stale';function write(){url='/api/changed'}const bound=write.bind(null);globalThis.run(()=>bound());observedFetch(url);",
    "object-member": "let url='/api/stale';const owner={write(){url='/api/changed'}};globalThis.run(()=>owner.write());observedFetch(url);",
    "array-element": "let url='/api/stale';const owner=[()=>url='/api/changed'];globalThis.run(()=>owner[0]());observedFetch(url);",
}
_READONLY = {
    "global-reader": "const url='/api/stable';function read(){return url}globalThis.run(()=>read());observedFetch(url);",
    "mutable-unwritten-cell": "let url='/api/stable';function read(){return url}globalThis.run(()=>read());observedFetch(url);",
    "shadowed-owner": "let url='/api/stable';function write(){let url='/api/local';return url}globalThis.run(()=>write());observedFetch(url);",
    "unrelated-function": "let url='/api/stable';function write(){url='/api/unrelated'}function read(){return 1}globalThis.run(()=>read());observedFetch(url);",
}


@pytest.fixture(scope="module")
def oracle():
    driver = r"""
const vm=require('node:vm'),fs=require('node:fs'),out={};
for(const [name,source] of Object.entries(JSON.parse(fs.readFileSync(0,'utf8')))){
 const calls=[],context={fetch:value=>calls.push(String(value)),run:callback=>callback()};
 vm.runInNewContext(source,context,{timeout:1000});
 out[name]=calls;
}
process.stdout.write(JSON.stringify(out));
"""
    result = subprocess.run(
        ["node", "-e", driver],
        input=json.dumps({name: _PREFIX + source for name, source in (_MUTATING | _READONLY).items()}),
        capture_output=True, text=True, check=True, timeout=15,
    )
    return json.loads(result.stdout)


@pytest.mark.parametrize("whole_engine", [False, True])
@pytest.mark.parametrize("name", _MUTATING)
def test_transitive_escaped_writer_revokes_previous_scalar(name, whole_engine, oracle):
    assert oracle[name] == ["/api/changed"]
    findings = _endpoints(_PREFIX + _MUTATING[name], whole_engine)
    assert ("/api/stale", "high") not in findings
    assert findings == [("${dynamic}", "low")]


@pytest.mark.parametrize("whole_engine", [False, True])
@pytest.mark.parametrize("name", _READONLY)
def test_transitive_readonly_capture_preserves_unwritten_cell(name, whole_engine, oracle):
    assert oracle[name] == ["/api/stable"]
    assert _endpoints(_PREFIX + _READONLY[name], whole_engine) == [("/api/stable", "high")]
