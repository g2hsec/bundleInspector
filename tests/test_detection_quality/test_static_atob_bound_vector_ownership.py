"""Exact decoder ownership does not erase independent uses of encoded vector data."""

from __future__ import annotations

import pytest

from bundleInspector.config import Config
from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.rules.base import AnalysisContext
from bundleInspector.rules.detectors.public_config import public_static_analysis
from bundleInspector.rules.engine import RuleEngine

OLD = "L2FwaS9hZG1pbi1leHBvcnQ="
NEW = "L2FwaS9vdGhlcg=="
PREFIX = f'const args=["{OLD}"],invoke=atob.apply;const decode=invoke.bind(atob,null,args);'


def _snapshot(source: str, reverse: bool) -> tuple[list[str], list[str], list[str]]:
    parsed = parse_js(source)
    assert parsed.success and not parsed.partial and parsed.ast is not None
    ir = build_ir(parsed.ast, "vector-ownership.js", "vector-ownership")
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


@pytest.mark.parametrize("reverse", [False, True], ids=["forward", "reverse"])
@pytest.mark.parametrize(
    "after",
    [
        "globalThis.consumeRaw(args[0]);",
        "globalThis.consumeRaw(args);",
        "const alias=args;globalThis.consumeRaw(alias[0]);",
        'args[globalThis.slot]="/unrelated";',
    ],
    ids=["raw-member-read", "opaque-array-escape", "raw-alias-read", "unknown-member-write"],
)
def test_replacement_remains_raw_when_vector_has_an_independent_use(after: str, reverse: bool) -> None:
    candidates, endpoints, potentials = _snapshot(
        PREFIX + f'args[0]="{NEW}";fetch(decode());' + after, reverse,
    )
    assert candidates == ["/api/other"]
    assert endpoints == ["/api/other"]
    assert set(potentials) == {OLD, NEW}


@pytest.mark.parametrize("reverse", [False, True], ids=["forward", "reverse"])
def test_assignment_value_consumed_raw_is_not_owned_by_decoder(reverse: bool) -> None:
    _candidates, _endpoints, potentials = _snapshot(
        PREFIX + f'const raw=(args[0]="{NEW}");fetch(decode());globalThis.consumeRaw(raw);',
        reverse,
    )
    assert set(potentials) == {OLD, NEW}


@pytest.mark.parametrize("reverse", [False, True], ids=["forward", "reverse"])
def test_immutable_native_receiver_aliases_preserve_independent_raw_vector_read(reverse: bool) -> None:
    candidates, endpoints, potentials = _snapshot(
        f'const args=["{OLD}"],invoke=atob.apply,a=atob,b=a;'
        'const decode=invoke.bind(b,null,args);fetch(decode());globalThis.consumeRaw(args[0]);',
        reverse,
    )
    assert candidates == ["/api/admin-export"]
    assert endpoints == ["/api/admin-export"]
    assert potentials == [OLD]
