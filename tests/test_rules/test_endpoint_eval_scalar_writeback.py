"""Authenticated literal eval assignments update the actual local lexical cell."""

from __future__ import annotations

import json
import subprocess

import pytest

from tests.test_rules.test_endpoint_capture_runtime_authority import _scanner_snapshot

CASES = {
    "parameter": ("function run(url){eval(\"url='/after'\");fetch(url)}run('/before');", ["/after"]),
    "parameter-var": ("function run(url){eval(\"var url='/after'\");fetch(url)}run('/before');", ["/after"]),
    "strict-parameter": ("function run(url){'use strict';eval(\"url='/after'\");fetch(url)}run('/before');", ["/after"]),
    "strict-var-is-local": ("function run(url){'use strict';eval(\"var url='/after'\");fetch(url)}run('/before');", ["/before"]),
    "local-let": ("function run(){let url='/before';eval(\"url='/after'\");fetch(url)}run();", ["/after"]),
    "block-owner": ("function run(url){{let url='/block';eval(\"url='/after'\");fetch(url)}fetch(url)}run('/outer');", ["/after", "/outer"]),
    "object-parameter-rebind": ("const value={url:'/before'};function run(url){eval(\"url='/after'\");fetch(url)}run(value);fetch(value.url);", ["/after", "/before"]),
    "const-throws": ("function run(){const url='/before';try{eval(\"url='/wrong'\");fetch('/wrong')}catch{fetch(url)}}run();", ["/before"]),
    "tdz-throws": ("function run(){try{eval(\"url='/wrong'\");fetch('/wrong')}catch{fetch('/caught')}let url='/later'}run();", ["/caught"]),
    "outer-live-cell": ("function run(){let url='/before';function write(){eval(\"url='/after'\")}write();fetch(url)}run();", ["/after"]),
    "number": ("function run(n){eval('n=3');fetch('/n/'+n)}run(1);", ["/n/3"]),
    "boolean": ("function run(flag){eval('flag=false');fetch(flag?'/wrong':'/after')}run(true);", ["/after"]),
}


@pytest.mark.parametrize("source,expected", CASES.values(), ids=CASES)
def test_literal_eval_local_writeback(source: str, expected: list[str]) -> None:
    rows, events = _scanner_snapshot(source)
    assert sorted(value for value, _confidence in rows) == sorted(expected)
    assert all(confidence == "high" for _value, confidence in rows)
    assert events == ()


def test_literal_eval_node_oracle() -> None:
    script = r'''
const vm=require('node:vm');const cases=JSON.parse(process.argv[1]);const result={};
for(const [name,[source]] of Object.entries(cases)){
 const calls=[];vm.runInNewContext(source,{fetch:value=>calls.push(String(value))},{timeout:1000});result[name]=calls;
}
process.stdout.write(JSON.stringify(result));
'''
    result = subprocess.run(["node", "-e", script, json.dumps(CASES)], check=True, capture_output=True, text=True, timeout=10)
    assert json.loads(result.stdout) == {name: expected for name, (_source, expected) in CASES.items()}
