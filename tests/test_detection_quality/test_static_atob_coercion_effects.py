"""Implicit coercion may replace a native decoder before the next invocation."""

from __future__ import annotations

import json
import subprocess

import pytest

from tests.test_detection_quality.test_static_atob_lexical_write_effects import (
    _D,
    _E,
    _scanner_snapshot,
)

_COERCING = {
    "compound": "x+=1;",
    "update": "x++;",
    "binary-unused": "x+1;",
    "binary-assigned": "const ignored=x+1;",
    "numeric": "x-1;",
    "equality": "x==1;",
    "relational": "x<1;",
    "unary": "+x;",
    "template": "`${x}`;",
    "computed-property": "({[x]:1});",
    "computed-pattern": "const {[x]:ignored}={a:1};",
    "membership-key": "x in {};",
}
_INERT = {
    "truthiness": "!x;",
    "strict-equality": "x===1;",
    "typeof": "typeof x;",
    "void": "void x;",
    "logical-or": "x||0;",
    "storage": "const y=x;",
}


def _source(operation: str, *, captured: bool = False) -> str:
    prefix = "const decode=atob,send=fetch;" if captured else ""
    return (
        prefix
        + "let x={valueOf(){globalThis.atob=v=>v;return 1},"
        + "toString(){globalThis.atob=v=>v;return 'a'}};"
        + operation
        + (f'send(decode("{_E}"));' if captured else f'fetch(atob("{_E}"));')
    )


@pytest.mark.parametrize("reverse", [False, True])
@pytest.mark.parametrize("name", _COERCING)
def test_coercion_cannot_publish_a_stale_decoded_value(name: str, reverse: bool) -> None:
    candidates, endpoints, potentials, events = _scanner_snapshot(
        _source(_COERCING[name]), reverse_rule_order=reverse,
    )
    assert candidates == ()
    assert _D not in endpoints
    assert potentials == (_E,)
    assert "static_atob_effect_authority_unresolved" in {event["reason"] for event in events}


@pytest.mark.parametrize("reverse", [False, True])
@pytest.mark.parametrize("name", _INERT)
def test_noncoercing_operators_keep_native_authority(name: str, reverse: bool) -> None:
    candidates, endpoints, potentials, events = _scanner_snapshot(
        _source(_INERT[name]), reverse_rule_order=reverse,
    )
    assert candidates == (_D,)
    assert endpoints == (_D,)
    assert potentials == ()
    assert events == ()


@pytest.mark.parametrize("reverse", [False, True])
@pytest.mark.parametrize("name", _COERCING)
def test_captured_native_body_survives_global_replacement(name: str, reverse: bool) -> None:
    candidates, endpoints, potentials, _events = _scanner_snapshot(
        _source(_COERCING[name], captured=True), reverse_rule_order=reverse,
    )
    assert candidates == (_D,)
    assert endpoints == (_D,)
    assert potentials == ()


@pytest.mark.parametrize("reverse", [False, True])
@pytest.mark.parametrize(("expression", "attempted"), [
    (f'`${{x}}${{atob("{_E}")}}`', True),
    (f'({{[x]:atob("{_E}")}})', True),
    (f'const {{[x]:value=atob("{_E}")}}={{}}', False),
])
def test_conversion_precedes_later_interpolation_and_property_values(
    expression: str, attempted: bool, reverse: bool,
) -> None:
    source = "const x={toString(){globalThis.atob=v=>v;return 'a'}};" + expression + ";"
    candidates, endpoints, potentials, events = _scanner_snapshot(source, reverse_rule_order=reverse)
    assert candidates == ()
    assert endpoints == ()
    assert potentials == (_E,)
    # The destructuring default is not projected by the public analyzer at all;
    # the other two forms attempt decoding and report the unresolved effect.
    assert ("static_atob_effect_authority_unresolved" in {event["reason"] for event in events}) is attempted


@pytest.mark.parametrize("reverse", [False, True])
def test_tagged_template_does_not_coerce_its_substitution(reverse: bool) -> None:
    source = "function tag(){return 0};" + _source("tag`${x}`;")
    candidates, endpoints, potentials, events = _scanner_snapshot(source, reverse_rule_order=reverse)
    assert candidates == (_D,)
    assert endpoints == (_D,)
    assert potentials == ()
    assert events == ()


def test_authored_coercions_match_node_execution() -> None:
    sources = {name: _source(operation) for name, operation in {**_COERCING, **_INERT}.items()}
    sources.update({name + "-captured": _source(operation, captured=True) for name, operation in _COERCING.items()})
    script = """
const vm=require('node:vm'),fs=require('node:fs'),out={};
for(const [name,source] of Object.entries(JSON.parse(fs.readFileSync(0,'utf8')))){
 const values=[],context=vm.createContext({atob,fetch:x=>values.push(x)});
 vm.runInContext(source,context,{timeout:1000});out[name]=values;
}process.stdout.write(JSON.stringify(out));
"""
    done = subprocess.run(
        ["node", "-e", script], input=json.dumps(sources), capture_output=True,
        text=True, check=True, timeout=10,
    )
    assert json.loads(done.stdout) == {
        name: [_E if name in _COERCING else _D] for name in sources
    }
