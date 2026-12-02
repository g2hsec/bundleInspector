"""Narrow bound-decoder ownership preserves custom wrappers and independent raw uses."""

from __future__ import annotations

import json
import subprocess

import pytest

from bundleInspector.config import Config
from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.rules.base import AnalysisContext
from bundleInspector.rules.detectors.public_config import public_static_analysis
from bundleInspector.rules.engine import RuleEngine

OLD = "L2FwaS9hZG1pbi1leHBvcnQ="
NEW = "L2FwaS9vdGhlcg=="
BOUND = f'const invoke=atob.apply;const decode=invoke.bind(atob,null,["{OLD}"]);'
ARRAY = f'const args=["{OLD}"],invoke=atob.apply;'
CAPTURE = 'const decode=invoke.bind(atob,null,args);fetch(decode());'
CUSTOM_WRAPPERS = (
    'Reflect.apply=()=>"/api/custom";',
    'Object.defineProperty(Reflect,"apply",{get(){return ()=>"/api/custom"}});',
    'const Reflect={apply:()=>"/api/custom"};',
)
NODE_DRIVER = r"""
const vm=require('node:vm'),fetched=[];
const context=vm.createContext({atob:globalThis.atob,fetch:value=>fetched.push(value)});
vm.runInContext(process.argv[1],context);
process.stdout.write(JSON.stringify(fetched));
"""


def _snapshot(source: str, reverse: bool) -> tuple[list[str], list[str], list[str]]:
    parsed = parse_js(source)
    assert parsed.success and not parsed.partial and parsed.ast is not None
    ir = build_ir(parsed.ast, "reflect-prebind-ownership.js", "reflect-prebind-ownership")
    context = AnalysisContext(ir.file_url, ir.file_hash, source)
    candidates = [row.decoded_value for row in public_static_analysis(ir, context).atob_candidates]
    engine = RuleEngine(Config().rules)
    engine.register_defaults()
    if reverse:
        engine.rules.reverse()
    findings = engine.analyze(ir, context)
    return (
        candidates,
        [row.extracted_value for row in findings if row.value_type == "api_endpoint"],
        [row.extracted_value for row in findings if row.value_type == "potential_secret"],
    )


@pytest.mark.parametrize("wrapper", CUSTOM_WRAPPERS, ids=["replaced", "accessor", "shadowed"])
def test_custom_reflect_wrapper_runtime_does_not_execute_decoder(wrapper: str) -> None:
    source = BOUND + wrapper + 'fetch(Reflect.apply(decode,null,[]));'
    result = subprocess.run(
        ["node", "-e", NODE_DRIVER, source], check=True, capture_output=True, text=True, timeout=5,
    )
    assert json.loads(result.stdout) == ["/api/custom"]


@pytest.mark.parametrize("reverse", [False, True], ids=["forward", "reverse"])
@pytest.mark.parametrize("wrapper", CUSTOM_WRAPPERS, ids=["replaced", "accessor", "shadowed"])
def test_custom_reflect_wrapper_cannot_authorize_decoded_origin(wrapper: str, reverse: bool) -> None:
    candidates, endpoints, potentials = _snapshot(
        BOUND + wrapper + 'fetch(Reflect.apply(decode,null,[]));', reverse,
    )
    assert candidates == []
    assert "/api/admin-export" not in endpoints
    assert potentials == [OLD]


@pytest.mark.parametrize("reverse", [False, True], ids=["forward", "reverse"])
@pytest.mark.parametrize(
    "expression",
    [
        "Reflect.apply(decode,{},[])",
        "Reflect.apply(decode,/receiver/,[])",
        "Reflect.apply(decode,null,[0])",
        "Reflect.apply?.(decode,null,[])",
        "Reflect.apply(...[decode,null,[]])",
    ],
    ids=["nonnull-receiver", "regexp-receiver", "extra-argument", "optional", "spread"],
)
def test_unsupported_reflect_shape_does_not_grant_raw_ownership(expression: str, reverse: bool) -> None:
    _candidates, _endpoints, potentials = _snapshot(BOUND + f"fetch({expression});", reverse)
    assert potentials == [OLD]


@pytest.mark.parametrize("reverse", [False, True], ids=["forward", "reverse"])
def test_additional_bound_callable_reference_remains_outside_exact_wrapper_proof(reverse: bool) -> None:
    _candidates, _endpoints, potentials = _snapshot(
        BOUND + "const alias=decode;fetch(Reflect.apply(decode,null,[]));", reverse,
    )
    assert potentials == [OLD]


@pytest.mark.parametrize("reverse", [False, True], ids=["forward", "reverse"])
def test_reflect_wrapper_preserves_independent_raw_array_read(reverse: bool) -> None:
    candidates, endpoints, potentials = _snapshot(
        ARRAY + "const decode=invoke.bind(atob,null,args);"
        "fetch(Reflect.apply(decode,null,[]));globalThis.consumeRaw(args[0]);", reverse,
    )
    assert candidates == ["/api/admin-export"]
    assert endpoints == ["/api/admin-export"]
    assert potentials == [OLD]


@pytest.mark.parametrize("reverse", [False, True], ids=["forward", "reverse"])
@pytest.mark.parametrize(
    "body,expected_raw",
    [
        (f'const raw=args[0];args[0]="{NEW}";' + CAPTURE + "globalThis.consumeRaw(raw);", {OLD, NEW}),
        (f'args[0]="{NEW}";const raw=args[0];' + CAPTURE + "globalThis.consumeRaw(raw);", {OLD, NEW}),
        (f'args[0]="{NEW}";' + CAPTURE + "globalThis.consumeRaw(args);", {OLD, NEW}),
        # Overwriting the slot after its exact consumption does not read NEW.
        (f'args[0]="{NEW}";' + CAPTURE + 'args[0]="/unrelated";', {OLD}),
    ],
    ids=["old-slot-read", "replacement-read", "array-escape", "later-overwrite"],
)
def test_prebind_replacement_preserves_all_other_array_uses(body: str, expected_raw: set[str], reverse: bool) -> None:
    candidates, endpoints, potentials = _snapshot(ARRAY + body, reverse)
    assert candidates == ["/api/other"]
    assert endpoints == ["/api/other"]
    assert set(potentials) == expected_raw
