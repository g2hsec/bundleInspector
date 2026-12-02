"""An unavailable lexical owner must still shadow names in the caller."""

from __future__ import annotations

import json
import subprocess

import pytest

from bundleInspector.rules.detectors.endpoints import EndpointDetector
from tests.test_rules.test_endpoint_capture_runtime_authority import _scanner_snapshot

_CASES = {
    "sibling-empty": (
        'let target="/outer";let f,set;{let target="/inner";'
        'f=()=>fetch(target);set=()=>{target="/after"}}{let y=0;f()}'
    ),
    "sibling-shadow": (
        'let target="/outer";let f,set;{let target="/inner";'
        'f=()=>fetch(target);set=()=>{target="/after"}}{let target="/caller";f()}'
    ),
    "sibling-completed-prefix": (
        'let target="/outer";let f,set;{let target="/inner";'
        'f=()=>{fetch("/prefix");fetch(target)};set=()=>{target="/after"}}{let y=0;f()}'
    ),
    "missing-frame": (
        'let target="/outer";let f,set;{let target="/inner";'
        'f=()=>fetch(target);set=()=>{target="/after"}}f()'
    ),
}


@pytest.mark.parametrize("name", _CASES)
def test_unavailable_owner_never_resolves_through_a_sibling_frame(name: str) -> None:
    endpoints, events = _scanner_snapshot(_CASES[name])
    assert endpoints == ((("/prefix", "high"),) if name == "sibling-completed-prefix" else ())
    assert "exposed_callable_capture_unresolved" in {event["reason"] for event in events}


@pytest.mark.parametrize("sibling", ["let y=0;", 'let target="/caller";'])
def test_retirement_budget_failure_cannot_restore_outer_value(
    monkeypatch: pytest.MonkeyPatch, sibling: str,
) -> None:
    monkeypatch.setattr(
        EndpointDetector, "_flow_retired_block_capture_names", lambda *_args: frozenset(),
    )
    source = (
        'let target="/outer";let f;{let target="/inner";f=()=>fetch(target)}'
        "{" + sibling + "f()}"
    )
    endpoints, events = _scanner_snapshot(source)
    assert endpoints == ()
    assert "exposed_callable_capture_unresolved" in {event["reason"] for event in events}


def test_matching_outer_owner_survives_an_unrelated_caller_frame(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        EndpointDetector, "_flow_retired_block_capture_names", lambda *_args: frozenset(),
    )
    source = 'let target="/outer";let f;{let unrelated=0;f=()=>fetch(target)}{let y=0;f()}'
    assert _scanner_snapshot(source) == ((("/outer", "high"),), ())


def test_authored_missing_owner_runtime_controls() -> None:
    worker = r"""
const vm=require('node:vm'),fs=require('node:fs'),out={};
for(const [name,source] of Object.entries(JSON.parse(fs.readFileSync(0,'utf8')))){
 const calls=[];vm.runInNewContext(source,{fetch:value=>calls.push(value)},{timeout:1000});
 out[name]=calls;
}process.stdout.write(JSON.stringify(out));
"""
    done = subprocess.run(
        ["node", "-e", worker], input=json.dumps(_CASES),
        text=True, capture_output=True, check=True, timeout=10,
    )
    assert json.loads(done.stdout) == {
        name: ["/prefix", "/inner"] if name == "sibling-completed-prefix" else ["/inner"]
        for name in _CASES
    }
