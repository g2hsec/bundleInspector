"""Runtime authority for detached native ``Array.prototype.join`` calls."""

from __future__ import annotations

import json
import subprocess
from dataclasses import dataclass

import pytest

from bundleInspector.config import Config
from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.rules.base import AnalysisContext
from bundleInspector.rules.detectors.public_config import public_static_analysis
from bundleInspector.rules.engine import RuleEngine
from bundleInspector.storage.models import Category, Finding
from tests.fixtures.wpa_lane_support import authenticated

_DECODED = "/api/admin-export"
_ENCODED = "L2FwaS9hZG1pbi1leHBvcnQ="

_NODE_DRIVER = r"""
const vm = require("node:vm");
const source = process.argv[1];
const out = { fetched: [], error: null, effect: null };
const context = vm.createContext({
  Buffer,
  fetch: value => out.fetched.push(value),
});
vm.runInContext(
  'globalThis.atob=function(value){return Buffer.from(String(value),"base64").toString("latin1")}',
  context,
);
try {
  vm.runInContext(source, context);
} catch (error) {
  out.error = error.name;
}
out.effect = context.effect ?? null;
process.stdout.write(JSON.stringify(out));
"""


@dataclass(frozen=True)
class _JoinCase:
    name: str
    source: str
    runtime_fetched: tuple[str, ...]
    runtime_error: str | None
    candidate_count: int
    endpoints: tuple[str, ...]
    potential_count: int
    effect: int | None = None


_CASES = (
    _JoinCase(
        "unbound-sequence",
        (
            'function decode(box){(0,box.join)("");return atob(box[0])}'
            f'fetch(decode(["{_ENCODED}"]));'
        ),
        (),
        "TypeError",
        0,
        (),
        1,
    ),
    _JoinCase(
        "local-capture",
        (
            'function decode(box){const fn=box.join;fn("");return atob(box[0])}'
            f'fetch(decode(["{_ENCODED}"]));'
        ),
        (),
        "TypeError",
        0,
        (),
        1,
    ),
    _JoinCase(
        "capture-alias-chain",
        (
            "function decode(box){const fn=box.join;const alias=fn;"
            'alias("");return atob(box[0])}'
            f'fetch(decode(["{_ENCODED}"]));'
        ),
        (),
        "TypeError",
        0,
        (),
        1,
    ),
    _JoinCase(
        "parameter-forward",
        (
            'function invoke(fn){fn("")}'
            "function decode(box){invoke(box.join);return atob(box[0])}"
            f'fetch(decode(["{_ENCODED}"]));'
        ),
        (),
        "TypeError",
        0,
        (),
        1,
    ),
    _JoinCase(
        "direct-receiver",
        (f'function decode(box){{box.join("");return atob(box[0])}}fetch(decode(["{_ENCODED}"]));'),
        (_DECODED,),
        None,
        1,
        (_DECODED,),
        1,
    ),
    _JoinCase(
        "parenthesized-direct-receiver",
        (
            'function decode(box){(box.join)("");return atob(box[0])}'
            f'fetch(decode(["{_ENCODED}"]));'
        ),
        (_DECODED,),
        None,
        1,
        (_DECODED,),
        1,
    ),
    _JoinCase(
        "direct-method-call-receiver",
        (
            'function decode(box){box.join.call([],"");return atob(box[0])}'
            f'fetch(decode(["{_ENCODED}"]));'
        ),
        (_DECODED,),
        None,
        1,
        (_DECODED,),
        0,
    ),
    _JoinCase(
        "captured-method-call-receiver",
        (
            'function decode(box){const fn=box.join;fn.call([],"");'
            "return atob(box[0])}"
            f'fetch(decode(["{_ENCODED}"]));'
        ),
        (_DECODED,),
        None,
        1,
        (_DECODED,),
        0,
    ),
    _JoinCase(
        "bound-array-receiver",
        (
            'function decode(box){const fn=box.join.bind([]);fn("");'
            "return atob(box[0])}"
            f'fetch(decode(["{_ENCODED}"]));'
        ),
        (_DECODED,),
        None,
        1,
        (_DECODED,),
        0,
    ),
    _JoinCase(
        "own-custom-before-capture",
        (
            'function decode(box){box.join=function(){return ""};'
            'const fn=box.join;fn("");return atob(box[0])}'
            f'fetch(decode(["{_ENCODED}"]));'
        ),
        (_DECODED,),
        None,
        0,
        (_DECODED,),
        1,
    ),
    _JoinCase(
        "prototype-custom-before-capture",
        (
            'Array.prototype.join=function(){return ""};'
            'function decode(box){const fn=box.join;fn("");return atob(box[0])}'
            f'fetch(decode(["{_ENCODED}"]));'
        ),
        (_DECODED,),
        None,
        0,
        (_DECODED,),
        1,
    ),
    _JoinCase(
        "native-capture-before-own-mutation",
        (
            'function decode(box){const fn=box.join;box.join=function(){return ""};'
            'fn("");return atob(box[0])}'
            f'fetch(decode(["{_ENCODED}"]));'
        ),
        (),
        "TypeError",
        0,
        (),
        1,
    ),
    _JoinCase(
        "custom-capture-before-restore",
        (
            'function decode(box){box.join=function(){return ""};'
            'const fn=box.join;delete box.join;fn("");return atob(box[0])}'
            f'fetch(decode(["{_ENCODED}"]));'
        ),
        (_DECODED,),
        None,
        0,
        (_DECODED,),
        1,
    ),
    _JoinCase(
        "caught-before-atob",
        (
            'function decode(box){try{(0,box.join)("")}catch(error){}'
            "return atob(box[0])}"
            f'fetch(decode(["{_ENCODED}"]));'
        ),
        (_DECODED,),
        None,
        0,
        (_DECODED,),
        1,
    ),
    _JoinCase(
        "same-try-atob-is-dead",
        (
            'function decode(box){try{(0,box.join)("");return atob(box[0])}'
            'catch(error){return "caught"}}'
            f'fetch(decode(["{_ENCODED}"]));'
        ),
        ("caught",),
        None,
        0,
        ("caught",),
        1,
    ),
    _JoinCase(
        "rethrow-keeps-later-atob-dead",
        (
            'function decode(box){try{(0,box.join)("")}catch(error){throw error}'
            "return atob(box[0])}"
            f'try{{fetch(decode(["{_ENCODED}"]))}}catch(error){{}}'
        ),
        (),
        None,
        0,
        (),
        1,
    ),
    _JoinCase(
        "finally-return-executes-atob",
        (
            'function decode(box){try{(0,box.join)("")}'
            "finally{return atob(box[0])}}"
            f'fetch(decode(["{_ENCODED}"]));'
        ),
        (_DECODED,),
        None,
        0,
        (_DECODED,),
        1,
    ),
    _JoinCase(
        "argument-side-effect-precedes-throw",
        (
            "let seen=0;function decode(box){(0,box.join)(seen=1);"
            "return atob(box[0])}"
            f'try{{fetch(decode(["{_ENCODED}"]))}}catch(error){{}}'
            "globalThis.effect=seen;"
        ),
        (),
        None,
        0,
        (),
        1,
        effect=1,
    ),
    _JoinCase(
        "mixed-invocation-frames",
        (
            'function decode(box){const fn=box.join;fn("");return atob(box[0])}'
            f'try{{decode(["{_ENCODED}"])}}catch(error){{}}'
            f'fetch(decode({{0:"{_ENCODED}",join(){{return ""}}}}));'
        ),
        (_DECODED,),
        None,
        0,
        ("${dynamic}",),
        2,
    ),
)


def _expected_events(case: _JoinCase) -> tuple[dict[str, object], ...]:
    if case.name in {
        "direct-receiver", "parenthesized-direct-receiver", "direct-method-call-receiver",
        "captured-method-call-receiver", "bound-array-receiver",
    }:
        return ()
    # Endpoint execution and public decoded-origin authority are separate proofs.
    # The latter still abstains on custom method writes and caught detached calls;
    # their original encoded occurrence must survive even if an endpoint is exact.
    events: list[dict[str, object]] = [{
        "component": "public_config_detector", "rule_id": "public-config-detector",
        "phase": "static_atob_authority", "reason": "static_atob_effect_authority_unresolved",
        "partial_results": True, "limit": 256,
    }]
    if case.name == "argument-side-effect-precedes-throw":
        events.append({
            "component": "endpoint_detector", "rule_id": "endpoint-detector",
            "phase": "http_provenance", "reason": "ambient_property_write_unresolved",
            "partial_results": True, "limit": 0,
            "coverage_preserved": True,
        })
    if case.name == "mixed-invocation-frames":
        events.extend(({
            "component": "public_config_detector", "rule_id": "public-config-detector",
            "phase": "static_atob_execution", "reason": "static_atob_origin_ambiguous",
            "partial_results": True, "limit": 256,
        }, {
            "component": "semantic_evidence", "phase": "occurrence_classification",
            "reason": "call_context_ambiguous", "partial_results": True,
        }))
    return tuple(events)


def _run_node(case: _JoinCase) -> dict[str, object]:
    completed = subprocess.run(
        ["node", "-e", _NODE_DRIVER, case.source],
        check=True,
        capture_output=True,
        text=True,
        timeout=5,
    )
    assert completed.stderr == ""
    value = json.loads(completed.stdout)
    assert isinstance(value, dict)
    return value


def _potential_secrets(findings: list[Finding]) -> tuple[str, ...]:
    return tuple(
        finding.extracted_value
        for finding in findings
        if finding.category is Category.SECRET and finding.value_type == "potential_secret"
    )


def _scanner_snapshot(
    source: str,
    *,
    reverse_rule_order: bool,
) -> tuple[tuple[str, ...], tuple[str, ...], tuple[str, ...], tuple[object, ...]]:
    parsed = parse_js(source)
    assert parsed.success
    assert not parsed.partial
    assert parsed.ast is not None
    ir = build_ir(parsed.ast, "detached-array-join.js", "detached-array-join-hash")
    context = AnalysisContext(
        file_url="detached-array-join.js",
        file_hash="detached-array-join-hash",
        source_content=source,
    )
    candidates = tuple(
        candidate.decoded_value for candidate in public_static_analysis(ir, context).atob_candidates
    )
    engine = RuleEngine(Config().rules)
    engine.register_defaults()
    if reverse_rule_order:
        engine.rules.reverse()
    findings = authenticated(engine.analyze(ir, context), context.source_content)
    endpoints = tuple(
        finding.extracted_value for finding in findings if finding.value_type == "api_endpoint"
    )
    events = context.metadata.get("analysis_incomplete", [])
    assert isinstance(events, list)
    return candidates, endpoints, _potential_secrets(findings), tuple(events)


@pytest.mark.parametrize("case", _CASES, ids=lambda case: case.name)
def test_detached_array_join_node_authority(case: _JoinCase) -> None:
    result = _run_node(case)

    assert result == {
        "fetched": list(case.runtime_fetched),
        "error": case.runtime_error,
        "effect": case.effect,
    }


@pytest.mark.parametrize("reverse_rule_order", [False, True], ids=["forward", "reverse"])
@pytest.mark.parametrize("case", _CASES, ids=lambda case: case.name)
def test_detached_array_join_scanner_preserves_evidence_and_reports_abstention(
    case: _JoinCase,
    reverse_rule_order: bool,
) -> None:
    candidates, endpoints, potentials, events = _scanner_snapshot(
        case.source,
        reverse_rule_order=reverse_rule_order,
    )

    assert candidates == (_DECODED,) * case.candidate_count
    assert endpoints == case.endpoints
    assert potentials == (_ENCODED,) * case.potential_count
    assert events == _expected_events(case)
