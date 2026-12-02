"""Plain lexical writes cannot invent effects or erase prior opaque effects."""

from __future__ import annotations

import json
import subprocess

import pytest

from tests.test_detection_quality.test_static_atob_callable_method_runtime_authority import (
    _scanner_snapshot,
)

_E = "L2FwaS9hZG1pbi1leHBvcnQ="
_D = "/api/admin-export"
_PREFIXES = {
    "or": "let d=0;d||=atob;",
    "and": "let d=1;d&&=atob;",
    "nullish": "let d=null;d??=atob;",
    "if": "let d=0;if(true){d=atob}",
    "else": "let d=0;if(false){}else{d=atob}",
    "switch": "let d=0;switch(0){case 0:d=atob;break}",
    "sequence": "let d=0;(d||=atob,0);",
    "declaration": "let d=0;const selected=(d||=atob);",
    "nested": "let d=0;{d||=atob}",
    "restore": "const nativeAtob=atob,send=fetch;let d=nativeAtob;globalThis.run();d=nativeAtob;",
}
_OPAQUE = {
    "or": "let d=atob;globalThis.run();d||=atob;",
    "and": "let d=atob;globalThis.run();d&&=atob;",
    "nullish": "let d=atob;globalThis.run();d??=atob;",
    "conditional-restore": "let d=atob;globalThis.run();if(globalThis.flag){d=atob}",
}


@pytest.mark.parametrize("reverse", [False, True])
@pytest.mark.parametrize("name", _PREFIXES)
def test_plain_lexical_writes_preserve_public_native_authority(name, reverse):
    sink = "send" if name == "restore" else "fetch"
    source = _PREFIXES[name] + f'{sink}(d("{_E}"));'
    candidates, endpoints, potentials, events = _scanner_snapshot(source, reverse_rule_order=reverse)
    assert candidates == (_D,)
    assert endpoints == (_D,)
    assert potentials == ()
    # Replacing the lexical decoder restores this value proof. Earlier opaque
    # host effects remain explicitly partial in the separate endpoint pass.
    assert tuple(event["reason"] for event in events) == (
        ("ambient_property_read_unresolved", "escaped_callback_graph_unresolved", "scalar_write_value_unresolved")
        if name == "restore" else ()
    )


@pytest.mark.parametrize("reverse", [False, True])
@pytest.mark.parametrize("name", _OPAQUE)
def test_logical_and_conditional_writes_do_not_clear_prior_opaque_effects(name, reverse):
    source = _OPAQUE[name] + f'fetch(d("{_E}"));'
    candidates, _endpoints, potentials, events = _scanner_snapshot(source, reverse_rule_order=reverse)
    assert candidates == ()
    assert potentials == (_E,)
    assert "static_atob_effect_authority_unresolved" in {event["reason"] for event in events}


def test_authored_lexical_sources_have_expected_node_execution():
    sources = {
        name: prefix + f'{"send" if name == "restore" else "fetch"}(d("{_E}"));'
        for name, prefix in _PREFIXES.items()
    }
    script = """
const vm=require('node:vm'),fs=require('node:fs'),result={};
for(const [name,source] of Object.entries(JSON.parse(fs.readFileSync(0,'utf8')))){
 const values=[],context=vm.createContext({atob,fetch:x=>values.push(x)});
 context.run=()=>vm.runInContext('d=x=>x;atob=x=>x;fetch=()=>{}',context);
 vm.runInContext(source,context,{timeout:1000});result[name]=values;
}process.stdout.write(JSON.stringify(result));
"""
    done = subprocess.run(["node", "-e", script], input=json.dumps(sources), capture_output=True, text=True, check=True, timeout=10)
    assert json.loads(done.stdout) == {name: [_D] for name in sources}
