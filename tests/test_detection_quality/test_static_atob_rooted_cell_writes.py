"""An invoked callback cannot reuse a decoder value from before its write."""

from __future__ import annotations

import json
import shutil
import subprocess

import pytest

from tests.test_detection_quality.test_static_atob_capture_epoch import (
    _DECODED,
    _ENCODED,
    _snapshot,
)

_CASES = {
    "callback": ("function invoke(callback){callback()}invoke(mutate);", False),
    "nested-callback": (
        "function invoke(callback){function inner(fn){fn()}inner(callback)}invoke(mutate);", False,
    ),
    "callback-call": ("function invoke(callback){callback.call(null)}invoke(mutate);", False),
    "custom-timer": ("function setTimeout(callback){callback()}setTimeout(mutate);", False),
    "custom-microtask": ("function queueMicrotask(callback){callback()}queueMicrotask(mutate);", False),
    "ignored": ("function ignore(callback){return 1}ignore(mutate);", True),
    "dormant": ("function invoke(callback){callback()}const saved=invoke;", True),
    "shadowed": (
        "function invoke(callback){callback()}"
        "invoke(function(intrinsic){intrinsic=value=>value});", True,
    ),
    "restored": (
        "function invoke(callback){callback()}invoke(mutate);intrinsic=atob;", True,
    ),
}


def _source(middle: str) -> str:
    return (
        "let intrinsic=atob;const decode=value=>intrinsic(value);"
        "function mutate(){intrinsic=value=>value}"
        + middle
        + f'window.atob=value=>value;fetch(decode("{_ENCODED}"));'
    )


@pytest.mark.parametrize("middle,native", _CASES.values(), ids=_CASES)
def test_rooted_callback_cell_write_cannot_publish_stale_native_result(
    middle: str, native: bool,
) -> None:
    public, endpoints, context = _snapshot(_source(middle))
    assert public == int(native)
    assert sum(result.extracted_value == _DECODED for result in endpoints) == int(native)
    if not native:
        assert any(
            event.get("reason") == "static_atob_effect_authority_unresolved"
            for event in context.metadata.get("analysis_incomplete", [])
        )


def test_rooted_callback_cell_write_runtime_oracle() -> None:
    node = shutil.which("node")
    assert node is not None
    rows = [{"source": _source(middle), "expected": [_DECODED if native else _ENCODED]}
            for middle, native in _CASES.values()]
    script = """
const vm=require('node:vm');const rows=JSON.parse(process.argv[1]);
for(const row of rows){const seen=[];const context={atob,fetch:value=>seen.push(value)};
context.window=context;vm.runInNewContext(row.source,context,{timeout:1000});
if(JSON.stringify(seen)!==JSON.stringify(row.expected))throw new Error(JSON.stringify({seen,row}));}
console.log(JSON.stringify({verified:rows.length}));
"""
    result = subprocess.run([node, "-e", script, json.dumps(rows)], capture_output=True, text=True, timeout=15)
    assert result.returncode == 0, result.stderr
    assert json.loads(result.stdout) == {"verified": len(rows)}
