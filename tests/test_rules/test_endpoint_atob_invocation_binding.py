"""A shared decoder body cannot borrow another invocation's accepted value."""

from __future__ import annotations

import base64
import json
import shutil
import subprocess

import pytest

from tests.test_detection_quality.test_semantic_occurrence_secret_suppression import _run

_FIRST = "/api/first-request"
_SECOND = "/api/second-request"


def _source(depth: int, *, replace: bool = False) -> str:
    first = base64.b64encode(_FIRST.encode()).decode()
    second = base64.b64encode(_SECOND.encode()).decode()
    functions = ["function d0(v){return atob(v)}"]
    functions.extend(
        f"function d{index}(v){{return d{index - 1}(v)}}" for index in range(1, depth + 1)
    )
    return (
        "const send=fetch;" + "".join(functions)
        + f'const unused=d{depth}("{first}");'
        + ("window.atob=()=>'/api/custom-request';" if replace else "")
        + f'send(d{depth}("{second}"));'
    )


@pytest.mark.parametrize("depth", [1, 14, 15, 16])
@pytest.mark.parametrize("replace", [False, True])
@pytest.mark.parametrize("reverse_rule_order", [False, True])
def test_shared_decoder_value_is_bound_to_current_input(
    depth: int, replace: bool, reverse_rule_order: bool,
) -> None:
    node = shutil.which("node")
    if node is None:
        pytest.skip("Node is required for the authored invocation oracle")
    source = _source(depth, replace=replace)
    oracle = subprocess.run(
        [node, "-e", """
const vm=require('node:vm'),fs=require('node:fs'),calls=[];
const context={fetch:x=>calls.push(String(x)),atob:x=>Buffer.from(x,'base64').toString('binary')};
context.window=context;
vm.runInNewContext(fs.readFileSync(0,'utf8'),context,{timeout:1000});
process.stdout.write(JSON.stringify(calls));
"""], input=source, text=True, capture_output=True, check=True, timeout=10,
    )
    expected = ["/api/custom-request" if replace else _SECOND]
    assert json.loads(oracle.stdout) == expected
    findings, _context, _ir = _run(source, reverse_rule_order=reverse_rule_order)
    endpoints = [row.extracted_value for row in findings if row.value_type == "api_endpoint"]
    assert _FIRST not in endpoints
    if replace:
        assert _SECOND not in endpoints
    else:
        assert endpoints == expected
