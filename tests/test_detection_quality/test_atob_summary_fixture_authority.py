"""The callback fixture executes the same private lexical scope as its oracle."""

from __future__ import annotations

import json
import shutil
import subprocess

import pytest

from bundleInspector.rules.detectors.public_config import public_static_analysis
from tests.test_detection_quality.atob_summary_support import ENCODED, opaque_callback_source
from tests.test_detection_quality.test_semantic_occurrence_secret_suppression import _run


@pytest.mark.parametrize("write", [False, True])
def test_private_callback_cell_and_saved_transport_survive_only_unrelated_writes(write: bool) -> None:
    node = shutil.which("node")
    if node is None:
        pytest.skip("Node is required for the authored callback fixture oracle")
    body = "intrinsic=value=>value;" if write else "if(false)intrinsic=value=>value;"
    source = opaque_callback_source(body)
    script = r"""
const vm=require('node:vm'),fs=require('node:fs'),calls=[];
const sandbox={fetch:value=>calls.push(String(value)),atob:value=>Buffer.from(value,'base64').toString('binary')};
sandbox.window=sandbox;
sandbox.run=callback=>{sandbox.fetch=()=>calls.push('/replaced');callback();};
vm.runInNewContext(fs.readFileSync(0,'utf8'),sandbox,{timeout:1000});
process.stdout.write(JSON.stringify(calls));
"""
    result = subprocess.run(
        [node, "-e", script], input=source, text=True, capture_output=True,
        check=True, timeout=10,
    )
    expected = ENCODED if write else "/api/admin-export"
    assert json.loads(result.stdout) == [expected]
    findings, context, ir = _run(source)
    endpoints = [row.extracted_value for row in findings if row.value_type == "api_endpoint"]
    analysis = public_static_analysis(ir, context)
    if write:
        assert "/api/admin-export" not in endpoints
        assert analysis.atob_candidates == ()
        assert len(analysis._degraded_atob_candidates) == 1
    else:
        assert endpoints == ["/api/admin-export"]


def test_unpinned_global_transport_does_not_have_the_private_fixture_contract() -> None:
    source = (
        'let intrinsic=atob;const decode=value=>intrinsic(value);'
        'function mutate(){if(false)intrinsic=value=>value}globalThis.run(mutate);'
        f'window.atob=value=>value;fetch(decode("{ENCODED}"));'
    )
    findings, _, _ = _run(source)
    assert not any(row.value_type == "api_endpoint" and row.extracted_value == "/api/admin-export" for row in findings)
