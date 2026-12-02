"""A rejected native decoder fact does not erase an evaluated custom method."""

from __future__ import annotations

import json
import subprocess

import pytest

from tests.test_detection_quality.test_static_atob_execution_authority_v2 import (
    _authority_endpoint_snapshot,
)

_ENCODED = "L2FwaS9hZG1pbi1leHBvcnQ="


_CUSTOM_RETURN_SOURCES = (
    f'atob.call=()=>"/safe";fetch(atob.call(null,"{_ENCODED}"));',
    f'const decoder=atob;decoder.call=()=>"/safe";fetch(decoder.call(null,"{_ENCODED}"));',
    f'atob["call"]=function(){{return "/safe"}};fetch(atob.call(null,"{_ENCODED}"));',
    f'atob.bind=()=>()=>"/safe";fetch(atob.bind(null,"{_ENCODED}")());',
    f'atob.call=()=>"/safe";const fn=atob.call;fetch(fn(null,"{_ENCODED}"));',
    f'Object.defineProperty(atob,"call",{{value:()=>"/safe"}});fetch(atob.call(null,"{_ENCODED}"));',
    f'Object.defineProperty(atob,"bind",{{value:()=>()=>"/safe"}});fetch(atob.bind(null)("{_ENCODED}"));',
    f'Object.defineProperty(atob,"call",{{value:()=>"/safe"}});atob.call=()=>"/wrong";fetch(atob.call(null,"{_ENCODED}"));',
    f'atob.call=()=>"/safe";Object.seal(atob);delete atob.call;fetch(atob.call(null,"{_ENCODED}"));',
    f'atob.call=()=>"/wrong";Object.seal(atob);atob.call=()=>"/safe";delete atob.call;fetch(atob.call(null,"{_ENCODED}"));',
    f'atob.call=()=>"/safe";Object.freeze(atob);atob.call=()=>"/wrong";fetch(atob.call(null,"{_ENCODED}"));',
)


@pytest.mark.parametrize("source", _CUSTOM_RETURN_SOURCES)
def test_custom_method_keeps_its_own_return_value(source: str) -> None:
    facts, endpoints, events = _authority_endpoint_snapshot(source, target_type="api_endpoint")
    assert facts == []
    assert endpoints == ["/safe"]
    assert events == []


@pytest.mark.parametrize("setup", [
    'atob.call=()=>"/safe";delete atob.call;',
    'delete atob.call;',
    'Object.defineProperty(atob,"call",{value:()=>"/safe",configurable:true});delete atob.call;',
])
def test_delete_own_method_restores_inherited_decoder(setup: str) -> None:
    facts, endpoints, events = _authority_endpoint_snapshot(
        setup + f'fetch(atob.call(null,"{_ENCODED}"));', target_type="api_endpoint",
    )
    assert facts == ["/api/admin-export"]
    assert endpoints == facts
    assert events == []


@pytest.mark.parametrize("integrity", ["freeze", "seal", "preventExtensions"])
def test_nonextensible_native_cannot_gain_an_own_method(integrity: str) -> None:
    source = f'Object.{integrity}(atob);atob.call=()=>"/wrong";fetch(atob.call(null,"{_ENCODED}"));'
    facts, endpoints, events = _authority_endpoint_snapshot(source, target_type="api_endpoint")
    assert facts == ["/api/admin-export"]
    assert endpoints == facts
    assert events == []


def test_authored_custom_method_sources_match_runtime() -> None:
    program = r"""
const vm = require('node:vm');
const sources = JSON.parse(require('node:fs').readFileSync(0, 'utf8'));
const rows = sources.map(source => {
  const values = [];
  const sandbox = vm.createContext({
    record: value => values.push(String(value)),
    decode: value => atob(value),
  });
  vm.runInContext(`globalThis.window=globalThis;globalThis.self=globalThis;
    globalThis.atob=function(value){'use strict';
      if(this!=null&&this!==globalThis)throw new TypeError('receiver');
      return decode(value)};
    globalThis.fetch=value=>record(value);`, sandbox);
  vm.runInContext(source, sandbox, {timeout: 1000});
  return values;
});
process.stdout.write(JSON.stringify(rows));
"""
    run = subprocess.run(
        ["node", "-e", program], input=json.dumps(_CUSTOM_RETURN_SOURCES),
        text=True, capture_output=True, check=True, timeout=20,
    )
    assert json.loads(run.stdout) == [["/safe"] for _ in _CUSTOM_RETURN_SOURCES]


@pytest.mark.parametrize("source", [
    f'atob.call=()=>{{throw 1}};try{{fetch(atob.call(null,"{_ENCODED}"))}}catch{{fetch("/caught")}}',
    f'atob.bind=()=>{{throw 1}};try{{fetch(atob.bind(null,"{_ENCODED}")())}}catch{{fetch("/caught")}}',
])
def test_abrupt_custom_method_does_not_invent_a_native_result(source: str) -> None:
    facts, endpoints, events = _authority_endpoint_snapshot(source, target_type="api_endpoint")
    assert facts == []
    assert endpoints == ["/caught"]
    assert events == []
