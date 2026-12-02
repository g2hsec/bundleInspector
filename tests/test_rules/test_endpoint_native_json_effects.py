"""JSON serialization keeps primitive results and exposes callback effects."""

from __future__ import annotations

import json
import shutil
import subprocess

import pytest

from tests.test_rules.test_endpoint_provenance import _analyze

CASES = {
    "plain-body": "fetch('/api/control',{method:'PUT',body:JSON.stringify({replacement:true})});",
    "aliased-body": "const stringify=JSON.stringify;fetch('/api/control',{method:'PUT',body:stringify({replacement:true})});",
    "helper-body": "const stringify=JSON.stringify;function body(){return stringify({replacement:true})}fetch('/api/control',{method:'PUT',body:body()});",
    "reflected-body": "fetch('/api/control',{method:'PUT',body:Reflect.apply(JSON.stringify,null,[{replacement:true}])});",
    "own-method-with-plain-prototype": "const options={method:'PUT',__proto__:{method:'POST'}};fetch('/api/control',options);",
    "getter": "const send=fetch;let url='/api/before';const value={get item(){url='/api/after';return 1}};const body=JSON.stringify(value);send(url,{method:'PUT',body});send('/api/control');",
    "to-json": "const send=fetch;let url='/api/before';const value={toJSON(){url='/api/after';return 1}};const body=JSON.stringify(value);send(url,{method:'PUT',body});send('/api/control');",
    "replacer": "const send=fetch;let url='/api/before';const body=JSON.stringify({value:1},function(key,value){url='/api/after';return value});send(url,{method:'PUT',body});send('/api/control');",
    "space-conversion": "const send=fetch;let url='/api/before';const gap=new Number(1);gap.valueOf=function(){url='/api/after';return 1};const body=JSON.stringify({value:1},null,gap);send(url,{method:'PUT',body});send('/api/control');",
    "prototype-getter": "const send=fetch;let url='/api/before';const options={method:'PUT',__proto__:{get headers(){url='/api/after';return {}}}};send('/api/control',options);send(url);",
}


@pytest.fixture(scope="module")
def runtime():
    node = shutil.which("node")
    if node is None:
        pytest.skip("Node is required for the authored native-conversion oracle")
    script = r"""
const vm=require('node:vm'),fs=require('node:fs'),out={};
for(const [name,source] of Object.entries(JSON.parse(fs.readFileSync(0,'utf8')))){
 const calls=[];
 const fetch=(url,options)=>{const request=new Request(new URL(String(url),'https://example.test'),options);calls.push([String(url),request.method]);};
 vm.runInNewContext(source,{fetch},{timeout:1000});out[name]=calls;
}
process.stdout.write(JSON.stringify(out));
"""
    result = subprocess.run([node, "-e", script], input=json.dumps(CASES), text=True,
                            capture_output=True, check=True, timeout=15)
    return json.loads(result.stdout)


@pytest.mark.parametrize("name", CASES)
def test_json_results_and_native_options_preserve_only_proven_values(name, runtime):
    findings, context = _analyze(CASES[name])
    by_url = {row.extracted_value: row for row in findings}
    exact = {row.extracted_value for row in findings if row.confidence.value == "high"}
    assert "/api/control" in exact
    if name in {"plain-body", "aliased-body", "helper-body", "reflected-body", "own-method-with-plain-prototype"}:
        assert runtime[name] == [["/api/control", "PUT"]]
        assert by_url["/api/control"].metadata["method"] == "PUT"
        assert context.metadata.get("analysis_incomplete", []) == []
        if name != "own-method-with-plain-prototype":
            assert by_url["/api/control"].metadata["request_contract"]["body"]["shape"] == {"replacement": "boolean"}
    else:
        assert "/api/before" not in {row[0] for row in runtime[name]}
        assert "/api/before" not in exact
        assert context.metadata.get("analysis_incomplete", [])
