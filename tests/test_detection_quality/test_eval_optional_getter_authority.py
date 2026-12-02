"""Eval's unknown global getters must not become caller-neutral native authority."""

from __future__ import annotations

import json

import pytest

from tests.test_detection_quality import test_static_atob_execution_authority_v2 as fixtures

_OPTIONAL_READ = "const value=globalThis.config?.name ?? '/safe'"


def _source(body: str) -> str:
    return f'eval({json.dumps(body)});fetch(atob("{fixtures._ENCODED}"));'


@pytest.mark.parametrize("body", [
    _OPTIONAL_READ,
    "let value=globalThis.config?.name ?? '/safe'",
    "const value=globalThis?.config?.name ?? '/safe'",
    "const value=(globalThis.config?.name) ?? '/safe'",
    "const value=window.config?.name ?? '/safe'",
    "const value=self.config.name ?? '/safe'",
], ids=["const", "let", "optional-host", "parenthesized", "window", "self-plain"])
def test_unknown_eval_global_read_preserves_parser_getter_uncertainty(body):
    analysis, endpoints, events = fixtures._scalar_atob_cfg_analysis_snapshot(_source(body))

    assert analysis.atob_candidates == ()
    assert analysis.caller_neutral_eval_expression_ranges == ()
    assert fixtures._DECODED not in endpoints
    assert [event["reason"] for event in events] == ["static_atob_origin_ambiguous"]


@pytest.mark.parametrize("body", [
    "const config={name:'value'};const value=config?.name ?? '/safe'",
    "const config=null;const value=config?.[globalThis.atob=()=>'/changed'] ?? '/safe'",
    "const value=0 ?? (globalThis.atob=()=>'/changed')",
    "const value=false ?? (globalThis.atob=()=>'/changed')",
    "const value='' ?? (globalThis.atob=()=>'/changed')",
    "const value=true || globalThis.config?.name",
    "const value=false && globalThis.config?.name",
], ids=["local-data", "null-skips-key", "zero", "false", "empty", "or-skips", "and-skips"])
def test_safe_eval_optional_and_nullish_short_circuit_keeps_native_authority(body):
    source = _source(body)
    analysis, endpoints, events = fixtures._scalar_atob_cfg_analysis_snapshot(source)

    assert [candidate.decoded_value for candidate in analysis.atob_candidates] == [fixtures._DECODED]
    assert endpoints == [fixtures._DECODED]
    assert events == []
    assert fixtures._d5a14_node_fetch_oracle(source, mode="none") == [fixtures._DECODED]


@pytest.mark.parametrize("setup", [
    'Object.defineProperty(globalThis,"config",{get(){'
    'globalThis.atob=()=>"/api/getter-effect";return {name:"value"}}});',
    'globalThis.config={get name(){globalThis.atob=()=>"/api/getter-effect";return "value"}};',
], ids=["global-getter", "optional-member-getter"])
def test_runtime_optional_global_read_can_replace_atob_before_later_use(setup):
    source = _source(_OPTIONAL_READ)
    analysis, endpoints, _events = fixtures._scalar_atob_cfg_analysis_snapshot(source)

    assert analysis.atob_candidates == ()
    assert fixtures._DECODED not in endpoints
    assert fixtures._d5a14_node_fetch_oracle(
        "globalThis.config=null;" + source, mode="none",
    ) == [fixtures._DECODED]
    assert fixtures._d5a14_node_fetch_oracle(setup + source, mode="none") == ["/api/getter-effect"]


def test_eval_getter_uncertainty_does_not_retroactively_remove_earlier_native_use():
    before = f'fetch(atob("{fixtures._ENCODED}"));'
    source = before + _source(_OPTIONAL_READ)
    analysis, endpoints, events = fixtures._scalar_atob_cfg_analysis_snapshot(source)

    assert [candidate.decoded_value for candidate in analysis.atob_candidates] == [fixtures._DECODED]
    assert endpoints.count(fixtures._DECODED) == 1
    assert [event["reason"] for event in events] == ["static_atob_origin_ambiguous"]
    setup = (
        'Object.defineProperty(globalThis,"config",{get(){'
        'globalThis.atob=()=>"/api/getter-effect";return null}});'
    )
    assert fixtures._d5a14_node_fetch_oracle(setup + source, mode="none") == [
        fixtures._DECODED, "/api/getter-effect",
    ]
