"""A callback stored on the host remains reachable through opaque host reads."""

from __future__ import annotations

import json
import subprocess

import pytest

from tests.test_rules.test_endpoint_capture_runtime_authority import _scanner_snapshot

_INSTALLERS = {
    "define": 'Object.defineProperty(globalThis,"mutate",{value:writer,configurable:true});',
    "defines": 'Object.defineProperties(globalThis,{mutate:{value:writer,configurable:true}});',
    "nonconfigurable-delete": (
        'Object.defineProperty(globalThis,"mutate",{value:writer,configurable:false});'
        'delete globalThis.mutate;'
    ),
    "assign": 'Object.assign(globalThis,{mutate:writer});',
    "reflect": 'Reflect.set(globalThis,"mutate",writer);',
}


def _source(install: str, *, scoped: bool = True) -> str:
    body = (
        'const send=fetch;let url="/stale";'
        'const writer=()=>{url="/after"};send("/prefix");'
        + install + 'void globalThis.trigger;send(url);'
    )
    return '(function(){' + body + '})();' if scoped else body


@pytest.mark.parametrize("name", _INSTALLERS)
@pytest.mark.parametrize("scoped", [False, True])
def test_host_property_callback_cannot_preserve_stale_cell(name: str, scoped: bool) -> None:
    endpoints, _events = _scanner_snapshot(_source(_INSTALLERS[name], scoped=scoped))
    assert ("/prefix", "high") in endpoints
    assert ("/stale", "high") not in endpoints


def test_successful_delete_removes_the_only_host_reference() -> None:
    endpoints, events = _scanner_snapshot(_source(_INSTALLERS["define"] + 'delete globalThis.mutate;'))
    assert endpoints == (("/prefix", "high"), ("/stale", "high"))
    # The private cell is safe. The unrelated host Get still has an unknown
    # callback/native graph even after the one known callback was deleted.
    assert events == tuple({
        "component": "endpoint_detector", "rule_id": "endpoint-detector",
        "phase": "http_provenance", "reason": reason,
        "partial_results": True, "limit": 0,
        "coverage_preserved": True,
    } for reason in ("escaped_callback_graph_unresolved", "ambient_property_read_unresolved"))


def test_host_getter_runtime_reenters_installed_callbacks() -> None:
    sources = [_source(value, scoped=scoped) for value in _INSTALLERS.values() for scoped in (False, True)]
    sources.append(_source(_INSTALLERS["define"] + 'delete globalThis.mutate;'))
    program = r"""
const vm=require('node:vm'),fs=require('node:fs');
const out=JSON.parse(fs.readFileSync(0,'utf8')).map(source=>{
  const values=[],context=vm.createContext({record:value=>values.push(value)});
  vm.runInContext(`globalThis.fetch=value=>record(value);
    Object.defineProperty(globalThis,'trigger',{get(){
      if(typeof globalThis.mutate==='function')globalThis.mutate();return 0;
    }});`,context);
  vm.runInContext(source,context,{timeout:1000});return values;
});process.stdout.write(JSON.stringify(out));
"""
    run = subprocess.run(
        ["node", "-e", program], input=json.dumps(sources),
        text=True, capture_output=True, check=True, timeout=20,
    )
    assert json.loads(run.stdout) == [
        *([["/prefix", "/after"]] * (len(sources) - 1)), ["/prefix", "/stale"],
    ]
