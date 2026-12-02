"""Normal typeof and logical-not results never perform user conversions."""

from __future__ import annotations

import json
import subprocess

import pytest

from tests.test_detection_quality.test_static_atob_execution_authority_v2 import (
    _DECODED,
    _ENCODED,
    _authority_endpoint_snapshot,
)


@pytest.mark.parametrize("expression", ["typeof input", "!input", "!!input"])
@pytest.mark.parametrize("helper", [False, True], ids=["direct", "returned"])
def test_unary_primitive_result_keeps_later_native_decoder(expression: str, helper: bool) -> None:
    middle = f"function read(){{return {expression}}}fetch(read());" if helper else f"fetch({expression});"
    source = 'import {input} from "fixture";' + middle + f'fetch(atob("{_ENCODED}"));'
    decoded, endpoints, events = _authority_endpoint_snapshot(source)
    assert decoded == [_DECODED]
    assert endpoints == ["${dynamic}", _DECODED]
    assert events == []


@pytest.mark.parametrize("operator", ["typeof ", "!", "!!"])
def test_unary_result_keeps_operand_effects_and_throws(operator: str) -> None:
    source = (
        "const holder={get value(){window.atob=value=>value;return {}}};"
        f'fetch({operator}holder.value);fetch(atob("{_ENCODED}"));'
    )
    decoded, endpoints, _events = _authority_endpoint_snapshot(source)
    assert decoded == []
    assert endpoints[-1] == _ENCODED
    assert _DECODED not in endpoints
    source = (
        "const send=fetch;const holder={get value(){send('/operand');throw 0}};"
        f"try{{send({operator}holder.value);send('/unreachable')}}catch{{send('/caught')}}"
    )
    _decoded, endpoints, events = _authority_endpoint_snapshot(source)
    assert endpoints == ["/operand", "/caught"]
    assert events == []


def test_typeof_tdz_and_unresolvable_binding_remain_distinct() -> None:
    _decoded, endpoints, events = _authority_endpoint_snapshot(
        "try{fetch(typeof late)}catch{fetch('/tdz')}let late;fetch(typeof absent);"
    )
    # The host may already define absent; its typeof result remains primitive.
    assert endpoints == ["/tdz", "${dynamic}"]
    assert events == []


def test_unary_unknown_input_runtime_never_invokes_its_conversion_hooks() -> None:
    script = """
const vm=require('node:vm');const observed=[];
for(const expression of ['typeof input','!input','!!input']){
 const seen=[],context=vm.createContext({atob,fetch:value=>seen.push(String(value))});
 vm.runInContext("const input={toString(){atob=value=>value;throw 0},valueOf(){throw 0}};"+
   `function read(){return ${expression}}fetch(read());fetch(atob(${JSON.stringify(process.argv[1])}));`,context);
 observed.push(seen);
}
process.stdout.write(JSON.stringify(observed));
"""
    result = subprocess.run(["node", "-e", script, _ENCODED], capture_output=True, text=True, timeout=10)
    assert result.returncode == 0, result.stderr
    assert json.loads(result.stdout) == [["object", _DECODED], ["false", _DECODED], ["true", _DECODED]]
