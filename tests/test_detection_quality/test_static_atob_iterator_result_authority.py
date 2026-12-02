"""Native iterator result reads require an unchanged, private result object."""

from __future__ import annotations

import json
import shutil
import subprocess

import pytest

from bundleInspector.storage.models import Category
from tests.test_detection_quality import test_static_atob_execution_authority_v2 as support


def _source(body: str, *, asynchronous: bool = False) -> str:
    declaration = ("async " if asynchronous else "") + "function* maker(v){return ()=>fetch(atob(v))}"
    creation = f'maker("{support._ENCODED}").next()'
    if asynchronous:
        return declaration + creation + ".then(r=>{" + body + "});fetch('/after');"
    return declaration + "const r=" + creation + ";" + body + "fetch('/after');"


_CONTROLS = (
    ("direct", "r.value();", True, (support._DECODED,)),
    ("alias", "const alias=r;alias.value();", True, (support._DECODED,)),
    ("replace", "r.value=()=>fetch('/custom');r.value();", False, ("/custom",)),
    ("alias-replace", "const alias=r;alias.value=()=>fetch('/custom');r.value();", False, ("/custom",)),
    ("descriptor", "Object.defineProperty(r,'value',{get(){atob=()=>'/changed';return ()=>fetch('/custom')}});r.value();", False, ("/custom",)),
    ("escape", "opaque(r);r.value();", False, ("/custom",)),
    ("delete", "delete r.value;try{r.value()}catch{fetch('/caught')}", False, ("/caught",)),
)


@pytest.mark.parametrize("asynchronous", [False, True], ids=["sync", "async"])
@pytest.mark.parametrize(("name", "body", "native", "expected"), _CONTROLS, ids=[row[0] for row in _CONTROLS])
def test_iterator_result_has_own_data_only_while_private(name, body, native, expected, asynchronous):
    source = _source(body, asynchronous=asynchronous)
    analysis, endpoints, _secrets, _events = support._d5a14_projection_snapshot(source)
    assert [candidate.encoded_value for candidate in analysis.atob_candidates] == (
        [support._ENCODED] if native else []
    ), name
    findings, _ = support._engine_snapshot(source, target_type="api_endpoint")
    raw = [finding.extracted_value for finding in findings if finding.category is Category.SECRET]
    assert raw == ([] if native else [support._ENCODED])
    if native:
        assert sorted(endpoints) == sorted([support._DECODED, "/after"])
    else:
        assert support._DECODED not in endpoints

    node = shutil.which("node")
    assert node is not None, "Node is required for the authored iterator oracle"
    script = r"""
const vm=require('node:vm');let data='';process.stdin.on('data',x=>data+=x);
process.stdin.on('end',async()=>{
 const calls=[];const sandbox={atob,fetch:x=>calls.push(String(x)),opaque:r=>{r.value=()=>sandbox.fetch('/custom')}};
 vm.runInNewContext(JSON.parse(data),sandbox,{timeout:1000});
 await new Promise(resolve=>setImmediate(resolve));process.stdout.write(JSON.stringify(calls));
});
"""
    result = subprocess.run([node, "-e", script], input=json.dumps(source), capture_output=True, text=True, check=True)
    assert json.loads(result.stdout) == (["/after", *expected] if asynchronous else [*expected, "/after"])
