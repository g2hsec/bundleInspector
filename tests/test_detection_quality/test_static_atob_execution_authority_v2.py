"""Execution-sensitive browser ``atob`` authority boundaries."""

from __future__ import annotations

import base64
import json
import re
from dataclasses import dataclass
from typing import Any

import pytest

import bundleInspector.rules.detectors.endpoints as endpoint_module
import bundleInspector.rules.detectors.public_config as public_config_module
import bundleInspector.rules.semantic_evidence as semantic_evidence
from bundleInspector.config import Config
from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.parser.js_string_codec import attach_ast_source_coordinate_metadata
from bundleInspector.parser.static_intrinsics import (
    BROWSER_ATOB_INPUT_LIMIT,
    BrowserAtobDecode,
)
from bundleInspector.rules.base import AnalysisContext
from bundleInspector.rules.detectors.endpoints import EndpointDetector
from bundleInspector.rules.detectors.flags import FlagDetector
from bundleInspector.rules.detectors.public_config import public_static_analysis
from bundleInspector.rules.detectors.secrets import SecretDetector
from bundleInspector.rules.engine import RuleEngine
from bundleInspector.storage.models import Category, Finding, IntermediateRepresentation
from tests.fixtures.wpa_lane_support import authenticated

_DECODED = "/api/admin-export"
_ENCODED = "L2FwaS9hZG1pbi1leHBvcnQ="


def _decoded_atob_values(source: str) -> list[str]:
    parsed = parse_js(source)
    assert parsed.success
    assert not parsed.partial
    assert parsed.ast is not None
    ir = build_ir(parsed.ast, "fixture.js", "fixture-hash")
    context = AnalysisContext(
        file_url="fixture.js",
        file_hash="fixture-hash",
        source_content=source,
    )
    return [
        candidate.decoded_value for candidate in public_static_analysis(ir, context).atob_candidates
    ]


def _authority_endpoint_snapshot(
    source: str,
    *,
    target_type: str = "api_endpoint",
) -> tuple[list[str], list[str], list[dict[str, object]]]:
    parsed = parse_js(source)
    assert parsed.success
    assert not parsed.partial
    assert parsed.ast is not None
    ir = build_ir(parsed.ast, "fixture.js", "fixture-hash")
    context = AnalysisContext(
        file_url="fixture.js",
        file_hash="fixture-hash",
        source_content=source,
    )
    decoded = [
        candidate.decoded_value for candidate in public_static_analysis(ir, context).atob_candidates
    ]
    endpoints = [
        finding.extracted_value
        for finding in authenticated(EndpointDetector().match(ir, context), context.source_content)
        if finding.value_type == target_type
    ]
    events = [
        event
        for event in context.metadata.get("analysis_incomplete", [])
        if isinstance(event, dict)
    ]
    return decoded, endpoints, events


def _engine_snapshot(
    source: str,
    *,
    target_type: str,
    reverse_rule_order: bool = False,
) -> tuple[list[Finding], dict[str, object]]:
    parsed = parse_js(source)
    assert parsed.success
    assert not parsed.partial
    assert parsed.ast is not None
    ir = build_ir(parsed.ast, "fixture.js", "fixture-hash")
    context = AnalysisContext(
        file_url="fixture.js",
        file_hash="fixture-hash",
        source_content=source,
    )
    engine = RuleEngine(Config().rules)
    engine.register_defaults()
    if reverse_rule_order:
        engine.rules.reverse()
    findings = authenticated(engine.analyze(ir, context), context.source_content)
    assert all(
        finding.value_type != target_type or isinstance(finding.extracted_value, str)
        for finding in findings
    )
    return findings, context.metadata


def _assert_public_projection_keeps_originals(
    forward: list[Finding],
    projected: list[Finding],
    encoded_values: tuple[str, ...],
) -> None:
    # Raw-value retention (user decision 2026-11-20, PROGRESS.md checkpoint 38; CONFIG_REFERENCE
    # "Masking has been removed"; kept by the 2026-11-29 program, 00_WORKPLAN section 2 / OUT-01):
    # every encoded literal of the source stays visible in the public projection, which keeps
    # every finding, value and snippet byte-for-byte and neither adds nor drops a copy anywhere.
    def identity(rows: list[Finding]) -> list[tuple[str, str, str, str]]:
        return [
            (row.rule_id, row.value_type, row.extracted_value, row.evidence.snippet) for row in rows
        ]

    def copies(rows: list[Finding], value: str) -> list[int]:
        return [row.model_dump_json(exclude={"id", "created_at"}).count(value) for row in rows]

    for encoded_value in encoded_values:
        assert any(
            encoded_value in row.extracted_value or encoded_value in row.evidence.snippet
            for row in projected
        )
    assert identity(projected) == identity(forward)
    for encoded_value in encoded_values:
        assert copies(projected, encoded_value) == copies(forward, encoded_value)


def _canonical_findings(findings: list[Finding]) -> tuple[str, ...]:
    return tuple(
        sorted(
            json.dumps(
                finding.model_dump(
                    mode="json",
                    exclude={"id", "created_at"},
                ),
                allow_nan=False,
                sort_keys=True,
                separators=(",", ":"),
            )
            for finding in findings
        )
    )


def _find_ast_node(
    root: dict[str, object],
    *,
    node_type: str,
    name: str | None = None,
) -> dict[str, object]:
    pending: list[object] = [root]
    seen: set[int] = set()
    while pending:
        current = pending.pop()
        if not isinstance(current, dict) or id(current) in seen:
            continue
        seen.add(id(current))
        if current.get("type") == node_type and (name is None or current.get("name") == name):
            return current
        pending.extend(current.values())
        for value in current.values():
            if isinstance(value, list):
                pending.extend(value)
    raise AssertionError(f"missing {node_type} node")


def _iter_ast_dicts(root: dict[str, object]) -> list[dict[str, object]]:
    nodes: list[dict[str, object]] = []
    pending: list[object] = [root]
    seen: set[int] = set()
    while pending:
        current = pending.pop()
        if not isinstance(current, dict) or id(current) in seen:
            continue
        seen.add(id(current))
        nodes.append(current)
        pending.extend(current.values())
        for value in current.values():
            if isinstance(value, list):
                pending.extend(value)
    return nodes


def _assert_public_analysis_abstained(
    analysis: public_config_module.PublicStaticAnalysis,
) -> None:
    assert analysis.source_binding_valid is False
    assert analysis.authority_valid is False
    assert analysis.candidates == ()
    assert analysis.atob_candidates == ()
    assert analysis.exact_public_expression_ranges == ()
    assert analysis.suppressed_literal_keys == frozenset()
    assert analysis.composed_direct_literal_keys == frozenset()
    assert analysis.eval_source_literal_keys == frozenset()
    assert analysis.contextual_literal_matches == ()
    assert analysis.source_offsets_are_utf16 is False


def _assert_public_advanced_analysis_abstained(
    analysis: public_config_module.PublicStaticAnalysis,
) -> None:
    assert analysis.source_binding_valid is True
    assert analysis.authority_valid is False
    assert analysis.candidates == ()
    assert analysis.atob_candidates == ()
    assert analysis.exact_public_expression_ranges == ()
    assert analysis.suppressed_literal_keys == frozenset()
    assert analysis.composed_direct_literal_keys == frozenset()
    assert analysis.eval_source_literal_keys == frozenset()
    assert analysis.contextual_literal_matches == ()


def _assert_engine_origin_semantics(
    source: str,
    *,
    target_type: str,
    decoded_value: str,
    encoded_value: str,
    origin_executed: bool,
    expect_endpoint: bool,
    expected_incomplete_reason: str | None = None,
    expected_incomplete_reasons: tuple[str, ...] | None = None,
) -> None:
    findings, metadata = _engine_snapshot(source, target_type=target_type)
    reversed_findings, reversed_metadata = _engine_snapshot(
        source,
        target_type=target_type,
        reverse_rule_order=True,
    )

    assert _canonical_findings(findings) == _canonical_findings(reversed_findings)
    assert metadata == reversed_metadata
    targets = [
        finding.extracted_value
        for finding in findings
        if finding.value_type == target_type and finding.extracted_value == decoded_value
    ]
    assert targets == ([decoded_value] if expect_endpoint else [])
    secrets = [finding for finding in findings if finding.category is Category.SECRET]
    if origin_executed:
        assert secrets == []
    else:
        assert len(secrets) == 1
        assert secrets[0].value_type == "potential_secret"
        assert secrets[0].extracted_value == encoded_value
        assert "static-transform-atob" not in secrets[0].tags
        assert secrets[0].metadata.get("static_transform") is None
    events = [event for event in metadata.get("analysis_incomplete", []) if isinstance(event, dict)]
    if expected_incomplete_reason is None and expected_incomplete_reasons is None:
        assert events == []
    else:
        expected_reasons = (
            list(expected_incomplete_reasons)
            if expected_incomplete_reasons is not None else [expected_incomplete_reason]
        )
        assert [event.get("reason") for event in events] == expected_reasons
        serialized_events = json.dumps(
            events,
            allow_nan=False,
            sort_keys=True,
        )
        assert decoded_value not in serialized_events
        assert encoded_value not in serialized_events


@dataclass(frozen=True, slots=True)
class _ArrayStateCase:
    name: str
    source_template: str
    expect_endpoint: bool
    expect_atob_candidate: bool
    expect_ambiguity: bool = False

    def source(self) -> str:
        return self.source_template.replace("{E}", _ENCODED)


_ARRAY_STATE_CASES = (
    _ArrayStateCase(
        "callable_baseline",
        'const codecs=[atob];fetch(codecs[0]("{E}"));',
        False,
        False,
    ),
    _ArrayStateCase(
        "callable_write_before",
        'const codecs=[atob];codecs[0]=value=>"/safe";fetch(codecs[0]("{E}"));',
        False,
        False,
    ),
    _ArrayStateCase(
        "callable_write_after",
        'const codecs=[atob];fetch(codecs[0]("{E}"));codecs[0]=value=>"/safe";',
        False,
        False,
    ),
    _ArrayStateCase(
        "callable_delete_before",
        'const codecs=[atob];delete codecs[0];fetch(codecs[0]("{E}"));',
        False,
        False,
    ),
    _ArrayStateCase(
        "callable_delete_after",
        'const codecs=[atob];fetch(codecs[0]("{E}"));delete codecs[0];',
        False,
        False,
    ),
    _ArrayStateCase(
        "callable_conditional_write",
        (
            'const codecs=[atob];if(globalThis.flag){codecs[0]=value=>"/safe"}'
            'fetch(codecs[0]("{E}"));'
        ),
        False,
        False,
    ),
    _ArrayStateCase(
        "callable_unknown_index_write",
        ('const codecs=[atob];codecs[globalThis.index]=value=>"/safe";fetch(codecs[0]("{E}"));'),
        False,
        False,
    ),
    _ArrayStateCase(
        "callable_length_zero",
        'const codecs=[atob];codecs.length=0;fetch(codecs[0]("{E}"));',
        False,
        False,
    ),
    _ArrayStateCase(
        "callable_reflect_set",
        ('const codecs=[atob];Reflect.set(codecs,0,value=>"/safe");fetch(codecs[0]("{E}"));'),
        False,
        False,
    ),
    _ArrayStateCase(
        "callable_define_property",
        (
            'const codecs=[atob];Object.defineProperty(codecs,"0",'
            '{value:value=>"/safe"});fetch(codecs[0]("{E}"));'
        ),
        False,
        False,
    ),
    _ArrayStateCase(
        "callable_object_assign",
        ('const codecs=[atob];Object.assign(codecs,{0:value=>"/safe"});fetch(codecs[0]("{E}"));'),
        False,
        False,
    ),
    _ArrayStateCase(
        "callable_shared_alias_write",
        ('const codecs=[atob];const alias=codecs;alias[0]=value=>"/safe";fetch(codecs[0]("{E}"));'),
        False,
        False,
    ),
    _ArrayStateCase(
        "callable_alias_severing",
        ('const codecs=[atob];let alias=codecs;alias=[value=>"/safe"];fetch(codecs[0]("{E}"));'),
        False,
        False,
    ),
    _ArrayStateCase(
        "callable_capture_before_write",
        (
            "const codecs=[atob];const decode=codecs[0];"
            'codecs[0]=value=>"/safe";fetch(decode("{E}"));'
        ),
        True,
        True,
    ),
    _ArrayStateCase(
        "callable_write_before_capture",
        (
            'const codecs=[atob];codecs[0]=value=>"/safe";'
            'const decode=codecs[0];fetch(decode("{E}"));'
        ),
        False,
        False,
    ),
    _ArrayStateCase(
        "callable_frozen_failed_write_then_bare_capture",
        (
            'const codecs=Object.freeze([atob]);codecs[0]=value=>"/safe";'
            'const decode=codecs[0];fetch(decode("{E}"));'
        ),
        True,
        True,
    ),
    _ArrayStateCase(
        "callable_nonwritable_failed_write_then_bare_capture",
        (
            'const codecs=[atob];Object.defineProperty(codecs,"0",{writable:false});'
            'codecs[0]=value=>"/safe";const decode=codecs[0];fetch(decode("{E}"));'
        ),
        True,
        True,
    ),
    _ArrayStateCase(
        "value_baseline",
        'const values=[atob("{E}")];fetch(values[0]);',
        True,
        True,
    ),
    _ArrayStateCase(
        "value_write_before_use",
        'const values=[atob("{E}")];values[0]="/safe";fetch(values[0]);',
        False,
        True,
    ),
    _ArrayStateCase(
        "value_write_after_use",
        'const values=[atob("{E}")];fetch(values[0]);values[0]="/safe";',
        True,
        True,
    ),
    _ArrayStateCase(
        "value_conditional_write",
        ('const values=[atob("{E}")];if(globalThis.flag){values[0]="/safe"}fetch(values[0]);'),
        False,
        True,
        True,
    ),
    _ArrayStateCase(
        "value_unknown_index_write",
        ('const values=[atob("{E}")];values[globalThis.index]="/safe";fetch(values[0]);'),
        False,
        True,
        True,
    ),
    _ArrayStateCase(
        "value_delete_before_use",
        'const values=[atob("{E}")];delete values[0];fetch(values[0]);',
        False,
        True,
    ),
    _ArrayStateCase(
        "value_length_zero",
        'const values=[atob("{E}")];values.length=0;fetch(values[0]);',
        False,
        True,
    ),
    _ArrayStateCase(
        "value_reflect_set",
        ('const values=[atob("{E}")];Reflect.set(values,0,"/safe");fetch(values[0]);'),
        False,
        True,
    ),
    _ArrayStateCase(
        "value_define_property",
        (
            'const values=[atob("{E}")];Object.defineProperty(values,"0",'
            '{value:"/safe"});fetch(values[0]);'
        ),
        False,
        True,
    ),
    _ArrayStateCase(
        "value_object_assign",
        ('const values=[atob("{E}")];Object.assign(values,{0:"/safe"});fetch(values[0]);'),
        False,
        True,
    ),
    _ArrayStateCase(
        "value_shared_alias_write",
        ('const values=[atob("{E}")];const alias=values;alias[0]="/safe";fetch(values[0]);'),
        False,
        True,
    ),
    _ArrayStateCase(
        "value_capture_before_write",
        ('const values=[atob("{E}")];const endpoint=values[0];values[0]="/safe";fetch(endpoint);'),
        True,
        True,
    ),
    _ArrayStateCase(
        "value_write_before_capture",
        ('const values=[atob("{E}")];values[0]="/safe";const endpoint=values[0];fetch(endpoint);'),
        False,
        True,
    ),
    _ArrayStateCase(
        "value_alias_severing",
        ('const values=[atob("{E}")];let alias=values;alias=["/safe"];fetch(values[0]);'),
        True,
        True,
    ),
    _ArrayStateCase(
        "value_frozen_failed_write",
        ('const values=Object.freeze([atob("{E}")]);values[0]="/safe";fetch(values[0]);'),
        True,
        True,
    ),
    _ArrayStateCase(
        "value_nonwritable_failed_write",
        (
            'const values=[atob("{E}")];'
            'Object.defineProperty(values,"0",{writable:false});'
            'values[0]="/safe";fetch(values[0]);'
        ),
        True,
        True,
    ),
)

assert len(_ARRAY_STATE_CASES) == 33
assert sum(case.expect_endpoint for case in _ARRAY_STATE_CASES) == 9


_ARRAY_CUSTOM_REQUESTS = frozenset({
    "callable_write_before", "callable_reflect_set", "callable_define_property",
    "callable_object_assign", "callable_shared_alias_write", "callable_write_before_capture",
    "value_write_before_use", "value_reflect_set", "value_define_property",
    "value_object_assign", "value_shared_alias_write", "value_write_before_capture",
})
_ARRAY_STATE_REASONS = {
    "callable_conditional_write": ("ambient_property_read_unresolved",),
    "callable_unknown_index_write": (
        "ambient_property_read_unresolved", "member_update_semantics_unresolved",
        "escaped_callback_graph_unresolved", "exposed_array_state_unresolved",
    ),
    "value_conditional_write": ("static_atob_origin_ambiguous", "ambient_property_read_unresolved"),
    "value_unknown_index_write": (
        "static_atob_origin_ambiguous", "ambient_property_read_unresolved", "member_update_semantics_unresolved",
    ),
}


def _array_state_targets(case: _ArrayStateCase) -> tuple[str, ...]:
    if case.expect_endpoint:
        return (_DECODED,)
    if case.name in _ARRAY_CUSTOM_REQUESTS:
        return ("/safe",)
    if case.name in {"value_delete_before_use", "value_length_zero"}:
        return ("undefined",)
    return ()


@dataclass(frozen=True, slots=True)
class _EvalEffectCase:
    name: str
    source_template: str
    expect_endpoint: bool
    expect_ambiguity: bool = False
    incomplete_reason: str = "eval_source_unresolved"

    def source(self) -> str:
        use = f'fetch(atob("{_ENCODED}"));'
        return self.source_template.replace("{USE}", use)


_EVAL_EFFECT_CASES = (
    _EvalEffectCase(
        "direct_var",
        'eval("var atob=value=>value");{USE}',
        False,
    ),
    _EvalEffectCase(
        "direct_function",
        'eval("function atob(value){return value}");{USE}',
        False,
    ),
    _EvalEffectCase(
        "direct_bare_write",
        'eval("atob=value=>value");{USE}',
        False,
    ),
    _EvalEffectCase(
        "direct_window_write",
        'eval("window.atob=value=>value");{USE}',
        False,
    ),
    _EvalEffectCase(
        "direct_global_this_write",
        'eval("globalThis.atob=value=>value");{USE}',
        False,
    ),
    _EvalEffectCase(
        "direct_delete",
        'eval("delete window.atob");{USE}',
        False,
    ),
    _EvalEffectCase(
        "direct_update",
        'eval("atob++");{USE}',
        False,
    ),
    _EvalEffectCase(
        "strict_direct_bare_write",
        "eval('\"use strict\";atob=value=>value');{USE}",
        False,
    ),
    _EvalEffectCase(
        "strict_direct_window_write",
        "eval('\"use strict\";window.atob=value=>value');{USE}",
        False,
    ),
    _EvalEffectCase(
        "indirect_var",
        '(0,eval)("var atob=value=>value");{USE}',
        False,
    ),
    _EvalEffectCase(
        "indirect_bare_write",
        '(0,eval)("atob=value=>value");{USE}',
        False,
    ),
    _EvalEffectCase(
        "indirect_window_write",
        '(0,eval)("window.atob=value=>value");{USE}',
        False,
    ),
    _EvalEffectCase(
        "strict_indirect_bare_write",
        "(0,eval)('\"use strict\";atob=value=>value');{USE}",
        False,
    ),
    _EvalEffectCase(
        "strict_indirect_global_this_write",
        "(0,eval)('\"use strict\";globalThis.atob=value=>value');{USE}",
        False,
    ),
    _EvalEffectCase(
        "optional_var",
        'eval?.("var atob=value=>value");{USE}',
        False,
    ),
    _EvalEffectCase(
        "optional_window_write",
        'eval?.("window.atob=value=>value");{USE}',
        False,
    ),
    _EvalEffectCase(
        "call_var",
        'eval.call(null,"var atob=value=>value");{USE}',
        False,
    ),
    _EvalEffectCase(
        "call_global_this_write",
        'eval.call(null,"globalThis.atob=value=>value");{USE}',
        False,
    ),
    _EvalEffectCase(
        "bound_eval_window_write",
        ('const run=eval.bind(null);run("window.atob=value=>value");{USE}'),
        False,
    ),
    _EvalEffectCase(
        "stable_eval_alias_global_write",
        'const run=eval;run("globalThis.atob=value=>value");{USE}',
        False,
    ),
    _EvalEffectCase(
        "window_eval_bare_write",
        'window.eval("atob=value=>value");{USE}',
        False,
    ),
    _EvalEffectCase(
        "global_this_eval_member_write",
        'globalThis.eval("window.atob=value=>value");{USE}',
        False,
    ),
    _EvalEffectCase(
        "window_eval_alias_member_write",
        ('const run=window.eval;run("globalThis.atob=value=>value");{USE}'),
        False,
    ),
    _EvalEffectCase(
        "dynamic_direct",
        "eval(globalThis.runtimeSource);{USE}",
        False,
        True,
    ),
    _EvalEffectCase(
        "dynamic_optional",
        "eval?.(globalThis.runtimeSource);{USE}",
        False,
        True,
    ),
    _EvalEffectCase(
        "dynamic_call",
        "eval.call(null,globalThis.runtimeSource);{USE}",
        False,
        True,
    ),
    _EvalEffectCase(
        "dynamic_bound",
        "const run=eval.bind(null);run(globalThis.runtimeSource);{USE}",
        False,
        True,
    ),
    _EvalEffectCase(
        "dynamic_alias",
        "const run=eval;run(globalThis.runtimeSource);{USE}",
        False,
        True,
    ),
    _EvalEffectCase(
        "dynamic_window",
        "window.eval(globalThis.runtimeSource);{USE}",
        False,
        True,
    ),
    _EvalEffectCase("baseline", "{USE}", True),
    _EvalEffectCase(
        "direct_mutation_after_use",
        '{USE}eval("window.atob=value=>value");',
        True,
    ),
    _EvalEffectCase(
        "indirect_mutation_after_use",
        '{USE}(0,eval)("globalThis.atob=value=>value");',
        True,
    ),
    _EvalEffectCase(
        "optional_mutation_after_use",
        '{USE}eval?.("window.atob=value=>value");',
        True,
    ),
    _EvalEffectCase(
        "direct_let_local",
        'eval("let atob=value=>value");{USE}',
        True,
    ),
    _EvalEffectCase(
        "direct_const_local",
        'eval("const atob=value=>value");{USE}',
        True,
    ),
    _EvalEffectCase(
        "strict_direct_var_local",
        "eval('\"use strict\";var atob=value=>value');{USE}",
        True,
    ),
    _EvalEffectCase(
        "strict_direct_function_local",
        ("eval('\"use strict\";function atob(value){return value}');{USE}"),
        True,
    ),
    _EvalEffectCase(
        "strict_indirect_var_local",
        "(0,eval)('\"use strict\";var atob=value=>value');{USE}",
        True,
    ),
    _EvalEffectCase(
        "strict_indirect_function_local",
        ("(0,eval)('\"use strict\";function atob(value){return value}');{USE}"),
        True,
    ),
    _EvalEffectCase(
        "shadowed_eval",
        ('const eval=value=>value;eval("window.atob=value=>value");{USE}'),
        True,
    ),
    _EvalEffectCase(
        "custom_member_eval",
        ('const runner={eval(value){return value}};runner.eval("window.atob=value=>value");{USE}'),
        True,
    ),
    _EvalEffectCase(
        "non_string_direct_eval",
        "eval(42);{USE}",
        True,
    ),
    _EvalEffectCase(
        "unrelated_direct_eval",
        'eval("var unrelated=1");{USE}',
        True,
    ),
    _EvalEffectCase(
        "raw_capture_before_global_write",
        (f'const decode=atob;eval("window.atob=value=>value");fetch(decode("{_ENCODED}"));'),
        True,
    ),
    _EvalEffectCase(
        "bound_capture_before_global_write",
        (
            "const decode=atob.bind(null);"
            'eval("globalThis.atob=value=>value");'
            f'fetch(decode("{_ENCODED}"));'
        ),
        True,
    ),
    _EvalEffectCase(
        "dynamic_after_use",
        "{USE}eval(globalThis.runtimeSource);",
        True,
        True,
    ),
    _EvalEffectCase(
        "modern_class_static_mutation",
        'eval("class C{static{window.atob=value=>value}}");{USE}',
        False,
    ),
    _EvalEffectCase(
        "modern_optional_unknown_host_getter",
        "eval(\"const value=globalThis.config?.name ?? '/safe'\");{USE}",
        False,
        True,
        "static_atob_origin_ambiguous",
    ),
    _EvalEffectCase(
        "global_alias_computed_mutation",
        "eval(\"const host=globalThis;host['at'+'ob']=value=>value\");{USE}",
        False,
    ),
    _EvalEffectCase(
        "object_define_property_mutation",
        ("eval(\"Object.defineProperty(globalThis,'atob',{value:value=>value})\");{USE}"),
        False,
    ),
    _EvalEffectCase(
        "reflect_set_mutation",
        "eval(\"Reflect.set(globalThis,'atob',value=>value)\");{USE}",
        False,
    ),
    _EvalEffectCase(
        "object_assign_mutation",
        'eval("Object.assign(globalThis,{atob:value=>value})");{USE}',
        False,
    ),
    _EvalEffectCase(
        "invoked_iife_mutation",
        'eval("(()=>{window.atob=value=>value})()");{USE}',
        False,
    ),
    _EvalEffectCase(
        "invoked_helper_mutation",
        ('eval("function mutate(){window.atob=value=>value}mutate()");{USE}'),
        False,
    ),
    _EvalEffectCase(
        "statically_false_branch",
        'eval("if(false){window.atob=value=>value}");{USE}',
        True,
    ),
    _EvalEffectCase(
        "statically_true_branch",
        'eval("if(true){window.atob=value=>value}");{USE}',
        False,
    ),
    _EvalEffectCase(
        "statically_dead_short_circuit",
        'eval("false&&(window.atob=value=>value)");{USE}',
        True,
    ),
    _EvalEffectCase(
        "statically_live_short_circuit",
        'eval("true&&(window.atob=value=>value)");{USE}',
        False,
    ),
    _EvalEffectCase(
        "throw_before_mutation",
        ('try{eval("throw 0;window.atob=value=>value")}catch(error){}{USE}'),
        True,
    ),
    _EvalEffectCase(
        "mutation_before_throw",
        ('try{eval("window.atob=value=>value;throw 0")}catch(error){}{USE}'),
        False,
    ),
    _EvalEffectCase(
        "unknown_branch_mutation",
        'eval("if(globalThis.flag){window.atob=value=>value}");{USE}',
        False,
        True,
        "static_atob_origin_ambiguous",
    ),
)

assert len(_EVAL_EFFECT_CASES) == 61
assert sum(case.expect_endpoint for case in _EVAL_EFFECT_CASES) == 20


def _eval_effect_reasons(case: _EvalEffectCase) -> tuple[str, ...]:
    # The eval effect summary revokes replaced callables without interpreting
    # the replacement's return value. Coercing that unknown value is partial.
    # An ambient source read can itself replace a transport before eval runs.
    if case.name.startswith("dynamic_"):
        return ("eval_source_unresolved", "ambient_property_read_unresolved")
    if case.name == "modern_optional_unknown_host_getter":
        return ("static_atob_origin_ambiguous",)
    if case.name == "unknown_branch_mutation":
        return ("static_atob_origin_ambiguous", "implicit_coercion_unresolved")
    return () if case.expect_endpoint else ("implicit_coercion_unresolved",)


@dataclass(frozen=True, slots=True)
class _CallBindCase:
    name: str
    source_template: str
    expect_endpoint: bool
    custom_target: str | None = None
    custom_websocket_targets: tuple[str, ...] | None = None
    incomplete_reasons: tuple[str, ...] = ()

    def source(self, *, sink: str, encoded: str) -> str:
        return self.source_template.replace("{S}", sink).replace("{E}", encoded)


_CALL_BIND_CASES = (
    _CallBindCase("C00_call_baseline", '{S}(atob.call(null,"{E}"));', True),
    _CallBindCase(
        "C01_call_optional_baseline",
        '{S}(atob.call?.(null,"{E}"));',
        True,
    ),
    _CallBindCase(
        "C02_call_own_write_before",
        'atob.call=()=>"/safe";{S}(atob.call(null,"{E}"));',
        False,
        custom_target="/safe",
    ),
    _CallBindCase(
        "C03_call_own_write_before_optional",
        'atob.call=()=>"/safe";{S}(atob.call?.(null,"{E}"));',
        False,
        custom_target="/safe",
    ),
    _CallBindCase(
        "C04_call_own_write_after",
        '{S}(atob.call(null,"{E}"));atob.call=()=>"/safe";',
        True,
    ),
    _CallBindCase(
        "C05_call_alias_after_own_write",
        ('const decode=atob;atob.call=()=>"/safe";{S}(decode.call(null,"{E}"));'),
        False,
        custom_target="/safe",
    ),
    _CallBindCase(
        "C06_call_alias_mutates_shared_function",
        ('const decode=atob;decode.call=()=>"/safe";{S}(atob.call(null,"{E}"));'),
        False,
        custom_target="/safe",
    ),
    _CallBindCase(
        "C07_call_bound_capture_before_own_write",
        ('const invoke=atob.call.bind(atob);atob.call=()=>"/safe";{S}(invoke(null,"{E}"));'),
        True,
    ),
    _CallBindCase(
        "C08_call_raw_capture_before_own_write",
        (
            "const invoke=atob.call;"
            'atob.call=()=>"/safe";'
            'const bound=invoke.bind(atob);{S}(bound(null,"{E}"));'
        ),
        True,
    ),
    _CallBindCase(
        "C09_call_capture_after_own_write",
        ('atob.call=()=>"/safe";const invoke=atob.call;{S}(invoke(null,"{E}"));'),
        False,
        custom_target="/safe",
    ),
    _CallBindCase(
        "C10_call_define_property_own",
        ('Object.defineProperty(atob,"call",{value:()=>"/safe"});{S}(atob.call(null,"{E}"));'),
        False,
        custom_target="/safe",
    ),
    _CallBindCase(
        "C11_call_reflect_set_own",
        ('Reflect.set(atob,"call",()=>"/safe");{S}(atob.call(null,"{E}"));'),
        False,
        custom_target="/safe",
    ),
    _CallBindCase(
        "C12_call_object_assign_own",
        ('Object.assign(atob,{call:()=>"/safe"});{S}(atob.call(null,"{E}"));'),
        False,
        custom_target="/safe",
    ),
    _CallBindCase(
        "C13_call_delete_restores_inherited",
        ('atob.call=()=>"/safe";delete atob.call;{S}(atob.call(null,"{E}"));'),
        True,
    ),
    _CallBindCase(
        "C14_call_restore_original_own",
        (
            "const original=atob.call;"
            'atob.call=()=>"/safe";atob.call=original;'
            '{S}(atob.call(null,"{E}"));'
        ),
        True,
    ),
    _CallBindCase(
        "C15_call_prototype_write_before",
        ('Function.prototype.call=()=>"/safe";{S}(atob.call(null,"{E}"));'),
        False,
        custom_target="/safe",
    ),
    _CallBindCase(
        "C16_call_prototype_write_after",
        ('{S}(atob.call(null,"{E}"));Function.prototype.call=()=>"/safe";'),
        True,
    ),
    _CallBindCase(
        "C17_call_alias_after_prototype_write",
        ('const decode=atob;Function.prototype.call=()=>"/safe";{S}(decode.call(null,"{E}"));'),
        False,
        custom_target="/safe",
    ),
    _CallBindCase(
        "C18_call_bound_capture_before_prototype_write",
        (
            "const invoke=atob.call.bind(atob);"
            'Function.prototype.call=()=>"/safe";'
            '{S}(invoke(null,"{E}"));'
        ),
        True,
    ),
    _CallBindCase(
        "C19_call_raw_capture_before_prototype_write",
        (
            "const invoke=atob.call;"
            'Function.prototype.call=()=>"/safe";'
            'const bound=invoke.bind(atob);{S}(bound(null,"{E}"));'
        ),
        True,
    ),
    _CallBindCase(
        "C20_call_define_property_prototype",
        (
            'Object.defineProperty(Function.prototype,"call",'
            '{value:()=>"/safe"});{S}(atob.call(null,"{E}"));'
        ),
        False,
        custom_target="/safe",
    ),
    _CallBindCase(
        "C21_call_reflect_set_prototype",
        ('Reflect.set(Function.prototype,"call",()=>"/safe");{S}(atob.call(null,"{E}"));'),
        False,
        custom_target="/safe",
    ),
    _CallBindCase(
        "C22_call_object_assign_prototype",
        ('Object.assign(Function.prototype,{call:()=>"/safe"});{S}(atob.call(null,"{E}"));'),
        False,
        custom_target="/safe",
    ),
    _CallBindCase(
        "C23_call_restore_original_prototype",
        (
            "const original=Function.prototype.call;"
            'Function.prototype.call=()=>"/safe";'
            "Function.prototype.call=original;"
            '{S}(atob.call(null,"{E}"));'
        ),
        True,
    ),
    _CallBindCase(
        "C24_call_nonwritable_own_restore_fails",
        (
            "const original=atob.call;"
            'Object.defineProperty(atob,"call",{value:()=>"/safe",'
            "writable:false,configurable:false});"
            "atob.call=original;"
            '{S}(atob.call(null,"{E}"));'
        ),
        False,
        custom_target="/safe",
    ),
    _CallBindCase(
        "C25_call_replaced_function_prototype",
        ('Object.setPrototypeOf(atob,{call(){return "/safe"}});{S}(atob.call(null,"{E}"));'),
        False,
        custom_target="${dynamic}",
        custom_websocket_targets=(),
        incomplete_reasons=("escaped_callback_graph_unresolved", "ambient_property_read_unresolved", "implicit_coercion_unresolved"),
    ),
    _CallBindCase("B00_bind_baseline", '{S}(atob.bind(null)("{E}"));', True),
    _CallBindCase(
        "B01_bind_optional_baseline",
        '{S}((atob.bind?.(null))?.("{E}"));',
        True,
    ),
    _CallBindCase(
        "B02_bind_own_write_before",
        'atob.bind=()=>()=>"/safe";{S}(atob.bind(null)("{E}"));',
        False,
        custom_target="/safe",
    ),
    _CallBindCase(
        "B03_bind_own_write_before_optional",
        'atob.bind=()=>()=>"/safe";{S}((atob.bind?.(null))?.("{E}"));',
        False,
        custom_target="/safe",
    ),
    _CallBindCase(
        "B04_bind_own_write_after",
        '{S}(atob.bind(null)("{E}"));atob.bind=()=>()=>"/safe";',
        True,
    ),
    _CallBindCase(
        "B05_bind_alias_after_own_write",
        ('const decode=atob;atob.bind=()=>()=>"/safe";{S}(decode.bind(null)("{E}"));'),
        False,
        custom_target="/safe",
    ),
    _CallBindCase(
        "B06_bind_alias_mutates_shared_function",
        ('const decode=atob;decode.bind=()=>()=>"/safe";{S}(atob.bind(null)("{E}"));'),
        False,
        custom_target="/safe",
    ),
    _CallBindCase(
        "B07_bind_capture_before_own_write",
        ('const decode=atob.bind(null);atob.bind=()=>()=>"/safe";{S}(decode("{E}"));'),
        True,
    ),
    _CallBindCase(
        "B08_bind_raw_capture_before_own_write",
        (
            "const binder=atob.bind;"
            'atob.bind=()=>()=>"/safe";'
            'const decode=binder.call(atob,null);{S}(decode("{E}"));'
        ),
        True,
    ),
    _CallBindCase(
        "B09_bind_capture_after_own_write",
        ('atob.bind=()=>()=>"/safe";const decode=atob.bind(null);{S}(decode("{E}"));'),
        False,
        custom_target="/safe",
    ),
    _CallBindCase(
        "B10_bind_define_property_own",
        ('Object.defineProperty(atob,"bind",{value:()=>()=>"/safe"});{S}(atob.bind(null)("{E}"));'),
        False,
        custom_target="/safe",
    ),
    _CallBindCase(
        "B11_bind_reflect_set_own",
        ('Reflect.set(atob,"bind",()=>()=>"/safe");{S}(atob.bind(null)("{E}"));'),
        False,
        custom_target="/safe",
    ),
    _CallBindCase(
        "B12_bind_object_assign_own",
        ('Object.assign(atob,{bind:()=>()=>"/safe"});{S}(atob.bind(null)("{E}"));'),
        False,
        custom_target="/safe",
    ),
    _CallBindCase(
        "B13_bind_delete_restores_inherited",
        ('atob.bind=()=>()=>"/safe";delete atob.bind;{S}(atob.bind(null)("{E}"));'),
        True,
    ),
    _CallBindCase(
        "B14_bind_restore_original_own",
        (
            "const original=atob.bind;"
            'atob.bind=()=>()=>"/safe";atob.bind=original;'
            '{S}(atob.bind(null)("{E}"));'
        ),
        True,
    ),
    _CallBindCase(
        "B15_bind_prototype_write_before",
        ('Function.prototype.bind=()=>()=>"/safe";{S}(atob.bind(null)("{E}"));'),
        False,
        custom_target="/safe",
    ),
    _CallBindCase(
        "B16_bind_prototype_write_after",
        ('{S}(atob.bind(null)("{E}"));Function.prototype.bind=()=>()=>"/safe";'),
        True,
    ),
    _CallBindCase(
        "B17_bind_alias_after_prototype_write",
        (
            "const decode=atob;"
            'Function.prototype.bind=()=>()=>"/safe";'
            '{S}(decode.bind(null)("{E}"));'
        ),
        False,
        custom_target="/safe",
    ),
    _CallBindCase(
        "B18_bind_capture_before_prototype_write",
        (
            "const decode=atob.bind(null);"
            'Function.prototype.bind=()=>()=>"/safe";'
            '{S}(decode("{E}"));'
        ),
        True,
    ),
    _CallBindCase(
        "B19_bind_raw_capture_before_prototype_write",
        (
            "const binder=atob.bind;"
            'Function.prototype.bind=()=>()=>"/safe";'
            'const decode=binder.call(atob,null);{S}(decode("{E}"));'
        ),
        True,
    ),
    _CallBindCase(
        "B20_bind_define_property_prototype",
        (
            'Object.defineProperty(Function.prototype,"bind",'
            '{value:()=>()=>"/safe"});{S}(atob.bind(null)("{E}"));'
        ),
        False,
        custom_target="/safe",
    ),
    _CallBindCase(
        "B21_bind_reflect_set_prototype",
        ('Reflect.set(Function.prototype,"bind",()=>()=>"/safe");{S}(atob.bind(null)("{E}"));'),
        False,
        custom_target="/safe",
    ),
    _CallBindCase(
        "B22_bind_object_assign_prototype",
        ('Object.assign(Function.prototype,{bind:()=>()=>"/safe"});{S}(atob.bind(null)("{E}"));'),
        False,
        custom_target="/safe",
    ),
    _CallBindCase(
        "B23_bind_restore_original_prototype",
        (
            "const original=Function.prototype.bind;"
            'Function.prototype.bind=()=>()=>"/safe";'
            "Function.prototype.bind=original;"
            '{S}(atob.bind(null)("{E}"));'
        ),
        True,
    ),
    _CallBindCase(
        "B24_bind_nonwritable_own_restore_fails",
        (
            "const original=atob.bind;"
            'Object.defineProperty(atob,"bind",{value:()=>()=>"/safe",'
            "writable:false,configurable:false});"
            "atob.bind=original;"
            '{S}(atob.bind(null)("{E}"));'
        ),
        False,
        custom_target="/safe",
    ),
)

assert len(_CALL_BIND_CASES) == 51
assert sum(case.expect_endpoint for case in _CALL_BIND_CASES) == 22

_CALL_BIND_TRANSPORTS = (
    (
        "http",
        "fetch",
        _DECODED,
        _ENCODED,
        "api_endpoint",
    ),
    (
        "websocket",
        "new WebSocket",
        "wss://api.example.test/socket",
        base64.b64encode(b"wss://api.example.test/socket").decode("ascii"),
        "websocket_url",
    ),
)

_CALL_BIND_DELETE_CASES = (
    _CallBindCase(
        "delete_absent_atob_call_keeps_inherited",
        'delete atob.call;{S}(atob.call(null,"{E}"));',
        True,
    ),
    _CallBindCase(
        "delete_absent_atob_bind_keeps_inherited",
        'delete atob.bind;{S}(atob.bind(null)("{E}"));',
        True,
    ),
    _CallBindCase(
        "delete_function_prototype_call_blocks",
        'delete Function.prototype.call;{S}(atob.call(null,"{E}"));',
        False,
    ),
    _CallBindCase(
        "delete_function_prototype_bind_blocks",
        'delete Function.prototype.bind;{S}(atob.bind(null)("{E}"));',
        False,
    ),
)

_CALL_BIND_AMBIGUOUS_CASES = (
    _CallBindCase(
        "conditional_atob_call_write",
        ('if(globalThis.flag){atob.call=()=>"/safe"}{S}(atob.call(null,"{E}"));'),
        False,
    ),
    _CallBindCase(
        "unknown_atob_call_write",
        ('const key=globalThis.runtimeKey;atob[key]=()=>"/safe";{S}(atob.call(null,"{E}"));'),
        False,
    ),
    _CallBindCase(
        "conditional_prototype_call_write",
        ('if(globalThis.flag){Function.prototype.call=()=>"/safe"}{S}(atob.call(null,"{E}"));'),
        False,
    ),
    _CallBindCase(
        "unknown_prototype_call_write",
        (
            "const key=globalThis.runtimeKey;"
            'Function.prototype[key]=()=>"/safe";'
            '{S}(atob.call(null,"{E}"));'
        ),
        False,
    ),
    _CallBindCase(
        "conditional_atob_bind_write",
        ('if(globalThis.flag){atob.bind=()=>()=>"/safe"}{S}(atob.bind(null)("{E}"));'),
        False,
    ),
    _CallBindCase(
        "unknown_atob_bind_write",
        ('const key=globalThis.runtimeKey;atob[key]=()=>()=>"/safe";{S}(atob.bind(null)("{E}"));'),
        False,
    ),
    _CallBindCase(
        "conditional_prototype_bind_write",
        (
            'if(globalThis.flag){Function.prototype.bind=()=>()=>"/safe"}'
            '{S}(atob.bind(null)("{E}"));'
        ),
        False,
    ),
    _CallBindCase(
        "unknown_prototype_bind_write",
        (
            "const key=globalThis.runtimeKey;"
            'Function.prototype[key]=()=>()=>"/safe";'
            '{S}(atob.bind(null)("{E}"));'
        ),
        False,
    ),
    _CallBindCase(
        "accessor_atob_call",
        ('Object.defineProperty(atob,"call",{get:globalThis.getter});{S}(atob.call(null,"{E}"));'),
        False,
    ),
    _CallBindCase(
        "proxy_atob_call",
        ('const decode=new Proxy(atob,{get:globalThis.getter});{S}(decode.call(null,"{E}"));'),
        False,
    ),
    _CallBindCase(
        "dynamic_atob_call_descriptor",
        ('Object.defineProperty(atob,"call",globalThis.descriptor);{S}(atob.call(null,"{E}"));'),
        False,
    ),
    _CallBindCase(
        "unknown_atob_prototype",
        ('Object.setPrototypeOf(atob,globalThis.prototype);{S}(atob.call(null,"{E}"));'),
        False,
    ),
)

assert len(_CALL_BIND_DELETE_CASES) == 4
assert len(_CALL_BIND_AMBIGUOUS_CASES) == 12


@pytest.mark.parametrize(
    ("authority_loss", "expected_reason"),
    [
        ("file_hash", "file_hash_mismatch"),
        ("source_content", "coordinate_source_mismatch"),
        ("coordinate_length", "coordinate_length_mismatch"),
        ("partial", "partial_ast_authority"),
    ],
)
def test_public_atob_authority_fails_closed_on_identity_loss(
    authority_loss: str,
    expected_reason: str,
) -> None:
    source = f'fetch(atob("{_ENCODED}"));'
    parse_source = f"const broken = ;\n{source}" if authority_loss == "partial" else source
    parsed = parse_js(parse_source)
    assert parsed.success
    assert parsed.partial is (authority_loss == "partial")
    assert parsed.ast is not None
    ir = build_ir(parsed.ast, "fixture.js", "fixture-hash")
    context_source = parse_source
    context_hash = "fixture-hash"
    if authority_loss == "file_hash":
        context_hash = "different-hash"
    elif authority_loss == "source_content":
        context_source = parse_source.replace(_ENCODED, f"M{_ENCODED[1:]}")
        assert len(context_source) == len(parse_source)
    elif authority_loss == "coordinate_length":
        context_source = parse_source[:-1]
    context = AnalysisContext(
        file_url="fixture.js",
        file_hash=context_hash,
        source_content=context_source,
    )

    analysis = public_static_analysis(ir, context)

    assert analysis.atob_candidates == ()
    events = context.metadata.get("analysis_incomplete", [])
    assert [event.get("reason") for event in events] == [expected_reason]
    serialized = json.dumps(events, allow_nan=False, sort_keys=True)
    assert _ENCODED not in serialized
    assert _DECODED not in serialized


def test_public_atob_cache_revalidates_context_hash_before_reuse() -> None:
    source = f'fetch(atob("{_ENCODED}"));'
    parsed = parse_js(source)
    assert parsed.success
    assert not parsed.partial
    assert parsed.ast is not None
    ir = build_ir(parsed.ast, "fixture.js", "fixture-hash")
    context = AnalysisContext(
        file_url="fixture.js",
        file_hash="fixture-hash",
        source_content=source,
    )
    assert [
        candidate.decoded_value for candidate in public_static_analysis(ir, context).atob_candidates
    ] == [_DECODED]

    context.file_hash = "different-hash"
    analysis = public_static_analysis(ir, context)

    assert analysis.atob_candidates == ()
    events = context.metadata.get("analysis_incomplete", [])
    assert [event.get("reason") for event in events] == ["file_hash_mismatch"]


@pytest.mark.parametrize(
    ("mutation", "expect_candidate", "expected_reason"),
    [
        ("derived_partial", False, "partial_ast_authority"),
        ("raw_partial", False, "coordinate_ast_structure_invalid"),
        ("root_range", False, "coordinate_length_mismatch"),
        ("literal_range", False, "coordinate_ast_structure_invalid"),
        ("equal_length_source", False, "coordinate_source_mismatch"),
    ],
)
def test_public_atob_cache_revalidates_mutable_authority_inputs(
    mutation: str,
    expect_candidate: bool,
    expected_reason: str | None,
) -> None:
    source = f'fetch(atob("{_ENCODED}"));'
    parsed = parse_js(source)
    assert parsed.success
    assert not parsed.partial
    assert parsed.ast is not None
    ir = build_ir(parsed.ast, "fixture.js", "fixture-hash")
    context = AnalysisContext(
        file_url="fixture.js",
        file_hash="fixture-hash",
        source_content=source,
    )
    assert [
        candidate.decoded_value for candidate in public_static_analysis(ir, context).atob_candidates
    ] == [_DECODED]

    root = ir.raw_ast
    assert isinstance(root, dict)
    if mutation == "derived_partial":
        ir.partial = True
    elif mutation == "raw_partial":
        root["partial"] = True
    elif mutation == "root_range":
        root_range = root.get("range")
        assert isinstance(root_range, list)
        root_range[1] -= 1
    elif mutation == "literal_range":
        pending: list[object] = [root]
        literal = None
        while pending:
            current = pending.pop()
            if isinstance(current, dict):
                if current.get("type") == "Literal" and current.get("value") == _ENCODED:
                    literal = current
                    break
                pending.extend(current.values())
            elif isinstance(current, list):
                pending.extend(current)
        assert isinstance(literal, dict)
        literal_range = literal.get("range")
        assert isinstance(literal_range, list)
        literal_range[0] += 1
    elif mutation == "equal_length_source":
        context.source_content = source.replace(
            _ENCODED,
            f"M{_ENCODED[1:]}",
        )

    analysis = public_static_analysis(ir, context)

    assert bool(analysis.atob_candidates) is expect_candidate
    events = [
        event
        for event in context.metadata.get("analysis_incomplete", [])
        if isinstance(event, dict)
    ]
    if expected_reason is None:
        assert events == []
    else:
        assert [event.get("reason") for event in events] == [expected_reason]
        serialized = json.dumps(events, allow_nan=False, sort_keys=True)
        assert _ENCODED not in serialized
        assert _DECODED not in serialized


@pytest.mark.parametrize(
    ("mutation", "expected_reason"),
    [
        ("identifier_name", "coordinate_ast_structure_invalid"),
        ("literal_value", "coordinate_ast_structure_invalid"),
        ("member_computed", "coordinate_ast_structure_invalid"),
        ("sequence_order", "coordinate_ast_structure_invalid"),
        ("literal_location", "coordinate_ast_structure_invalid"),
    ],
)
def test_public_atob_cache_rejects_semantic_ast_mutation(
    mutation: str,
    expected_reason: str,
) -> None:
    source = f'fetch((0,window.atob)("{_ENCODED}"));'
    parsed = parse_js(source)
    assert parsed.success
    assert not parsed.partial
    assert parsed.ast is not None
    ir = build_ir(parsed.ast, "fixture.js", "fixture-hash")
    context = AnalysisContext(
        file_url="fixture.js",
        file_hash="fixture-hash",
        source_content=source,
    )
    assert [
        candidate.decoded_value for candidate in public_static_analysis(ir, context).atob_candidates
    ] == [_DECODED]

    root = ir.raw_ast
    assert isinstance(root, dict)
    pending: list[object] = [root]
    nodes: list[dict] = []
    while pending:
        current = pending.pop()
        if isinstance(current, dict):
            nodes.append(current)
            pending.extend(current.values())
        elif isinstance(current, list):
            pending.extend(current)

    if mutation == "identifier_name":
        identifier = next(
            node
            for node in nodes
            if node.get("type") == "Identifier" and node.get("name") == "atob"
        )
        identifier["name"] = "btob"
    elif mutation == "literal_value":
        literal = next(
            node
            for node in nodes
            if node.get("type") == "Literal" and node.get("value") == _ENCODED
        )
        literal["value"] = f"M{_ENCODED[1:]}"
    elif mutation == "member_computed":
        member = next(
            node
            for node in nodes
            if node.get("type") == "MemberExpression"
            and isinstance(node.get("property"), dict)
            and node["property"].get("name") == "atob"
        )
        member["computed"] = True
    elif mutation == "sequence_order":
        sequence = next(node for node in nodes if node.get("type") == "SequenceExpression")
        expressions = sequence.get("expressions")
        assert isinstance(expressions, list)
        expressions.reverse()
    elif mutation == "literal_location":
        literal = next(
            node
            for node in nodes
            if node.get("type") == "Literal" and node.get("value") == _ENCODED
        )
        location = literal.get("loc")
        assert isinstance(location, dict)
        start = location.get("start")
        assert isinstance(start, dict)
        start["column"] += 1

    analysis = public_static_analysis(ir, context)

    assert analysis.atob_candidates == ()
    events = [
        event
        for event in context.metadata.get("analysis_incomplete", [])
        if isinstance(event, dict)
    ]
    assert [event.get("reason") for event in events] == [expected_reason]
    serialized = json.dumps(events, allow_nan=False, sort_keys=True)
    assert _ENCODED not in serialized
    assert _DECODED not in serialized


def test_public_atob_cache_rejects_same_length_non_literal_source_mutation() -> None:
    source = f'fetch(atob("{_ENCODED}"));'
    parsed = parse_js(source)
    assert parsed.success
    assert not parsed.partial
    assert parsed.ast is not None
    ir = build_ir(parsed.ast, "fixture.js", "fixture-hash")
    context = AnalysisContext(
        file_url="fixture.js",
        file_hash="fixture-hash",
        source_content=source,
    )

    first = public_static_analysis(ir, context)
    unchanged = public_static_analysis(ir, context)
    assert [candidate.decoded_value for candidate in first.atob_candidates] == [_DECODED]
    assert unchanged is first
    assert context.metadata == {}

    context.source_content = source.replace("atob", "noop")
    assert len(context.source_content) == len(source)
    changed = public_static_analysis(ir, context)

    assert changed.atob_candidates == ()
    events = [
        event
        for event in context.metadata.get("analysis_incomplete", [])
        if isinstance(event, dict)
    ]
    assert [event.get("reason") for event in events] == ["coordinate_source_mismatch"]
    serialized = json.dumps(events, allow_nan=False, sort_keys=True)
    assert _ENCODED not in serialized
    assert _DECODED not in serialized


def test_public_authority_loss_abstains_all_fields_and_consuming_detectors() -> None:
    public_value = "pk_live_1234567890abcdefghijklmn"
    flag_value = "feature_flag_checkout_000"
    secret_value = "ghp_0123456789abcdefghijklmnopqrstuvwxyz"
    endpoint_value = "/api/admin"
    source = (
        f'const a="{public_value}";'
        f'const b="{flag_value}";'
        f'const c="{secret_value}";'
        f'fetch("{endpoint_value}");'
        f'fetch(atob("{_ENCODED}"));'
    )
    parsed = parse_js(source)
    assert parsed.success
    assert not parsed.partial
    assert parsed.ast is not None
    ir = build_ir(parsed.ast, "fixture.js", "fixture-hash")
    current_source = source
    for stale in (public_value, flag_value, secret_value, endpoint_value, _ENCODED):
        current_source = current_source.replace(stale, "x" * len(stale))
    assert len(current_source) == len(source)
    context = AnalysisContext(
        file_url="fixture.js",
        file_hash="fixture-hash",
        source_content=current_source,
    )

    analysis = public_static_analysis(ir, context)
    _assert_public_analysis_abstained(analysis)

    assert list(public_config_module.PublicConfigDetector().match(ir, context)) == []
    assert list(FlagDetector().match(ir, context)) == []
    assert list(SecretDetector().match(ir, context)) == []
    assert list(authenticated(EndpointDetector().match(ir, context), context.source_content)) == []
    events = [
        event
        for event in context.metadata.get("analysis_incomplete", [])
        if isinstance(event, dict)
    ]
    # The consuming endpoint detector's syntax index records why it has no root (F02 §6.2).
    assert [event.get("reason") for event in events] == [
        "coordinate_source_mismatch", "syntax_index_unavailable:source_binding_invalid",
    ]
    projected = json.dumps(events, allow_nan=False, sort_keys=True) + repr(analysis)
    for protected in (public_value, flag_value, secret_value, endpoint_value, _ENCODED, _DECODED):
        assert protected not in projected


def test_public_authority_loss_abstains_all_direct_semantic_consumers() -> None:
    flag_value = "QWxwaGE5eFZhcmlhbnQ3S2V5MjlQ"
    source = (
        'import * as LDClient from "launchdarkly-js-client-sdk";\n'
        'const client=LDClient.initialize("client-id");\n'
        f'client.variation("{flag_value}",false);\n'
        'const ROUTES={Admin:"/api/settings"};\n'
        f'fetch(atob("{_ENCODED}"));\n'
    )
    parsed = parse_js(source)
    assert parsed.success
    assert not parsed.partial
    assert parsed.ast is not None
    ir = build_ir(parsed.ast, "fixture.js", "fixture-hash")
    context = AnalysisContext(
        file_url="fixture.js",
        file_hash="fixture-hash",
        source_content=source,
    )
    engine = RuleEngine(Config().rules)
    engine.register_defaults()
    engine._context_filter = None
    findings = authenticated(engine.analyze(ir, context), context.source_content)
    route_authorities = {
        id(finding): authority
        for finding in findings
        if (authority := semantic_evidence.capture_trusted_route_finding_authority(finding))
        is not None
    }
    stale_source = source.replace("client-id", "stale-id?")
    assert stale_source != source
    assert len(stale_source) == len(source)
    metadata: dict[str, object] = {}

    verified = semantic_evidence.verified_sdk_flag_reads(
        ir=ir,
        source_content=stale_source,
        analysis_file_hash="fixture-hash",
        analysis_metadata=metadata,
    )
    route_ids = semantic_evidence.route_inventory_component_config_finding_ids(
        findings,
        ir=ir,
        source_content=stale_source,
        analysis_file_hash="fixture-hash",
        analysis_metadata=metadata,
        trusted_route_finding_authorities=route_authorities,
    )
    secret_decisions = semantic_evidence.semantic_secret_occurrence_decisions(
        findings,
        ir=ir,
        source_content=stale_source,
        analysis_file_hash="fixture-hash",
        analysis_metadata=metadata,
    )
    combined = semantic_evidence.semantic_context_filter_decisions(
        findings,
        ir=ir,
        source_content=stale_source,
        analysis_file_hash="fixture-hash",
        analysis_metadata=metadata,
        trusted_route_finding_authorities=route_authorities,
    )

    assert verified == {}
    assert route_ids == frozenset()
    assert secret_decisions == semantic_evidence.SemanticSecretOccurrenceDecisions(
        frozenset(),
        frozenset(),
    )
    assert combined == semantic_evidence.SemanticContextFilterDecisions(
        frozenset(),
        semantic_evidence.SemanticSecretOccurrenceDecisions(
            frozenset(),
            frozenset(),
        ),
    )
    events = [event for event in metadata.get("analysis_incomplete", []) if isinstance(event, dict)]
    assert [event.get("reason") for event in events] == ["coordinate_source_mismatch"]
    projected = json.dumps(events, allow_nan=False, sort_keys=True)
    for protected in (flag_value, _ENCODED, _DECODED):
        assert protected not in projected


@pytest.mark.parametrize(
    ("authority_tier", "expect_source_binding", "expect_authority"),
    [
        ("full", True, True),
        ("hash_mismatch", True, False),
        ("partial", True, False),
        ("source_mismatch", False, False),
        ("structure_mismatch", False, False),
    ],
)
def test_public_authority_tiers_preserve_only_source_bound_base_facts(
    authority_tier: str,
    expect_source_binding: bool,
    expect_authority: bool,
) -> None:
    public_value = "pk_live_1234567890abcdefghijklmn"
    flag_value = "QWxwaGE5eFZhcmlhbnQ3S2V5MjlQ"
    secret_value = "ghp_0123456789abcdefghijklmnopqrstuvwxyz"
    source = (
        "const nativeAtob=atob,send=fetch;"
        'import * as LDClient from "launchdarkly-js-client-sdk";'
        'const client=LDClient.initialize("client-id");'
        f'client.variation("{flag_value}",false);'
        f'const publicKey="{public_value}";'
        'const settingsEndpoint="/settings";'
        f'const secret="{secret_value}";'
        'send("/api/raw");'
        f'send(nativeAtob("{_ENCODED}"));'
    )
    parsed = parse_js(source)
    assert parsed.success
    assert not parsed.partial
    assert parsed.ast is not None
    context_source = source
    context_hash = "fixture-hash"
    if authority_tier == "partial":
        parsed.ast["partial"] = True
        attach_ast_source_coordinate_metadata(
            parsed.ast,
            source,
            "unicode_code_point",
        )
    elif authority_tier == "source_mismatch":
        context_source = source.replace("client-id", "stale-id?")
        assert len(context_source) == len(source)
    elif authority_tier == "structure_mismatch":
        _find_ast_node(
            parsed.ast,
            node_type="Identifier",
            name="LDClient",
        )["name"] = "LDForged"
    elif authority_tier == "hash_mismatch":
        context_hash = "mismatched-hash"
    ir = build_ir(parsed.ast, "fixture.js", "fixture-hash")
    context = AnalysisContext(
        file_url="fixture.js",
        file_hash=context_hash,
        source_content=context_source,
    )

    analysis = public_static_analysis(ir, context)
    public_results = list(public_config_module.PublicConfigDetector().match(ir, context))
    flag_results = list(FlagDetector().match(ir, context))
    secret_results = list(SecretDetector().match(ir, context))
    endpoint_results = list(authenticated(EndpointDetector().match(ir, context), context.source_content))
    sdk_reads = semantic_evidence.verified_sdk_flag_reads(
        ir=ir,
        source_content=context.source_content,
        analysis_file_hash=context.file_hash,
        analysis_metadata=context.metadata,
        analysis_context=context,
    )

    assert analysis.source_binding_valid is expect_source_binding
    assert analysis.authority_valid is expect_authority
    if not expect_source_binding:
        _assert_public_analysis_abstained(analysis)
        assert public_results == []
        assert flag_results == []
        assert secret_results == []
        assert endpoint_results == []
        assert sdk_reads == {}
        return

    assert public_value in {result.extracted_value for result in public_results}
    assert "/settings" not in {result.extracted_value for result in flag_results}
    assert [
        (
            result.rule_id,
            result.category,
            result.value_type,
            result.extracted_value,
            result.line,
            result.column,
        )
        for result in endpoint_results
        if result.extracted_value == "/settings"
    ] == [("endpoint-detector", Category.ENDPOINT, "api_path", "/settings", 1, source.index('"/settings"'))]
    assert secret_value in {result.extracted_value for result in secret_results}
    assert "/api/raw" in {result.extracted_value for result in endpoint_results}
    if expect_authority:
        assert sdk_reads
        assert _DECODED in {result.extracted_value for result in endpoint_results}
    else:
        assert analysis.candidates == ()
        assert analysis.atob_candidates == ()
        assert sdk_reads == {}
        assert not any(result.value_type == "flag_sdk" for result in flag_results)
        assert _DECODED not in {result.extracted_value for result in endpoint_results}


@pytest.mark.parametrize(
    ("authority_tier", "expect_source_binding"),
    [
        ("full", True),
        ("hash_mismatch", True),
        ("source_mismatch", False),
    ],
)
def test_mutable_derived_ir_cannot_forge_base_detector_facts(
    authority_tier: str,
    expect_source_binding: bool,
) -> None:
    public_value = "pk_live_1234567890abcdefghijklmn"
    secret_value = "ghp_0123456789abcdefghijklmnopqrstuvwxyz"
    source = (
        'const first="ordinary-public-value";'
        'const second="ordinary-secret-value";'
        'const third="ordinary-endpoint-value";'
        'noop("ordinary-flag-value");'
        "const ordinaryMode=true;"
    )
    parsed = parse_js(source)
    assert parsed.success
    assert not parsed.partial
    assert parsed.ast is not None
    ir = build_ir(parsed.ast, "fixture.js", "fixture-hash")
    assert len(ir.string_literals) == 4
    ir.string_literals[0].value = public_value
    ir.string_literals[1].value = secret_value
    ir.string_literals[2].value = "/api/admin"
    ir.string_literals[3].value = "/settings"
    assert ir.function_calls
    ir.function_calls[0].name = "isFeatureEnabled"
    ir.function_calls[0].full_name = "isFeatureEnabled"
    ir.function_calls[0].arguments = [
        {
            "type": "Literal",
            "value": "forgedFeature",
            "raw": '"forgedFeature"',
        }
    ]
    ordinary_identifiers = next(iter(ir.identifiers.values()))
    ir.identifiers["isAdminMode"] = ordinary_identifiers
    context_source = (
        source
        if authority_tier != "source_mismatch"
        else source.replace("ordinaryMode", "forged__Mode")
    )
    assert len(context_source) == len(source)
    context = AnalysisContext(
        file_url="fixture.js",
        file_hash=("mismatched-hash" if authority_tier == "hash_mismatch" else "fixture-hash"),
        source_content=context_source,
    )

    analysis = public_static_analysis(ir, context)
    public_results = list(public_config_module.PublicConfigDetector().match(ir, context))
    flag_results = list(FlagDetector().match(ir, context))
    secret_results = list(SecretDetector().match(ir, context))
    endpoint_results = list(authenticated(EndpointDetector().match(ir, context), context.source_content))

    assert analysis.source_binding_valid is expect_source_binding
    assert public_value not in {result.extracted_value for result in public_results}
    assert secret_value not in {result.extracted_value for result in secret_results}
    assert "/api/admin" not in {result.extracted_value for result in endpoint_results}
    assert "/settings" not in {result.extracted_value for result in flag_results}
    assert not any(result.value_type == "flag_check" for result in flag_results)
    assert not any(result.value_type == "admin_flag" for result in flag_results)


@pytest.mark.parametrize(
    ("authority_tier", "expect_base", "expect_full_only"),
    [
        ("full", True, True),
        ("hash_mismatch", True, False),
        ("source_mismatch", False, False),
    ],
)
def test_sealed_ast_literal_base_and_full_only_flag_controls(
    authority_tier: str,
    expect_base: bool,
    expect_full_only: bool,
) -> None:
    public_value = "pk_live_1234567890abcdefghijklmn"
    secret_value = "ghp_0123456789abcdefghijklmnopqrstuvwxyz"
    source = (
        f'const publicValue="{public_value}";'
        f'const secretValue="{secret_value}";'
        'fetch("/api/admin");'
        'isFeatureEnabled("realFeature");'
        "const isAdminMode=true;"
        'const config={type:"service_account"};'
        'const settings="/settings";'
    )
    parsed = parse_js(source)
    assert parsed.success
    assert not parsed.partial
    assert parsed.ast is not None
    ir = build_ir(parsed.ast, "fixture.js", "fixture-hash")
    context_source = (
        source
        if authority_tier != "source_mismatch"
        else source.replace("realFeature", "staleFeatur")
    )
    assert len(context_source) == len(source)
    context = AnalysisContext(
        file_url="fixture.js",
        file_hash=("mismatched-hash" if authority_tier == "hash_mismatch" else "fixture-hash"),
        source_content=context_source,
    )

    public_results = list(public_config_module.PublicConfigDetector().match(ir, context))
    flag_results = list(FlagDetector().match(ir, context))
    secret_results = list(SecretDetector().match(ir, context))
    endpoint_results = list(authenticated(EndpointDetector().match(ir, context), context.source_content))

    assert (public_value in {result.extracted_value for result in public_results}) is expect_base
    assert (secret_value in {result.extracted_value for result in secret_results}) is expect_base
    assert ("/api/admin" in {result.extracted_value for result in endpoint_results}) is expect_base
    assert "/settings" not in {result.extracted_value for result in flag_results}
    settings_endpoint_contracts = [
        (
            result.rule_id,
            result.category,
            result.value_type,
            result.extracted_value,
            result.line,
            result.column,
        )
        for result in endpoint_results
        if result.extracted_value == "/settings"
    ]
    assert settings_endpoint_contracts == (
        [("endpoint-detector", Category.ENDPOINT, "api_path", "/settings", 1, 242)]
        if expect_base
        else []
    )
    assert any(result.value_type == "flag_check" for result in flag_results) is expect_full_only
    assert not any(result.value_type == "admin_flag" for result in flag_results)
    assert (
        any(result.value_type == "google_service_account" for result in public_results)
        is expect_full_only
    )


@pytest.mark.parametrize(
    ("authority_tier", "expect_ast_owned_endpoint", "expect_ast_owned_public"),
    [
        ("full", True, True),
        ("hash_mismatch", False, False),
    ],
)
def test_source_bound_rebuild_preserves_disabled_ir_extractors(
    authority_tier: str,
    expect_ast_owned_endpoint: bool,
    expect_ast_owned_public: bool,
) -> None:
    public_value = "pk_live_1234567890abcdefghijklmn"
    secret_value = "ghp_0123456789abcdefghijklmnopqrstuvwxyz"
    source = (
        'import "disabled-module";'
        f'const publicValue="{public_value}";'
        f'const secretValue="{secret_value}";'
        'isFeatureEnabled("disabledFeature");'
        'fetch("/api/admin");'
    )
    parsed = parse_js(source)
    assert parsed.success
    assert not parsed.partial
    assert parsed.ast is not None
    ir = build_ir(
        parsed.ast,
        "fixture.js",
        "fixture-hash",
        extract_strings=False,
        extract_calls=False,
        extract_imports=False,
        build_call_graph=False,
    )
    assert ir.string_literals == []
    assert ir.function_calls == []
    assert ir.imports == []
    context = AnalysisContext(
        file_url="fixture.js",
        file_hash=("mismatched-hash" if authority_tier == "hash_mismatch" else "fixture-hash"),
        source_content=source,
    )

    public_results = list(public_config_module.PublicConfigDetector().match(ir, context))
    flag_results = list(FlagDetector().match(ir, context))
    secret_results = list(SecretDetector().match(ir, context))
    endpoint_results = list(authenticated(EndpointDetector().match(ir, context), context.source_content))

    assert (
        public_value in {result.extracted_value for result in public_results}
    ) is expect_ast_owned_public
    assert (
        "/api/admin" in {result.extracted_value for result in endpoint_results}
    ) is expect_ast_owned_endpoint
    assert secret_value not in {result.extracted_value for result in secret_results}
    assert not any(result.value_type == "flag_check" for result in flag_results)
    assert "disabledFeature" not in {result.extracted_value for result in flag_results}


def test_source_bound_view_revalidates_warm_derived_ir_mutation() -> None:
    public_value = "pk_live_1234567890abcdefghijklmn"
    forged_value = "pk_live_abcdefghijklmnopqrstuvwxyz1234"
    source = f'const publicValue="{public_value}";'
    parsed = parse_js(source)
    assert parsed.success
    assert not parsed.partial
    assert parsed.ast is not None
    ir = build_ir(parsed.ast, "fixture.js", "fixture-hash")
    context = AnalysisContext(
        file_url="fixture.js",
        file_hash="mismatched-hash",
        source_content=source,
    )
    assert {
        result.extracted_value
        for result in public_config_module.PublicConfigDetector().match(ir, context)
    } == {public_value}
    ir.string_literals[0].value = forged_value

    results = list(public_config_module.PublicConfigDetector().match(ir, context))

    assert results == []


def test_source_bound_view_cache_separates_ir_extractor_profiles() -> None:
    public_value = "pk_live_1234567890abcdefghijklmn"
    source = f'const publicValue="{public_value}";'
    parsed = parse_js(source)
    assert parsed.success
    assert not parsed.partial
    assert parsed.ast is not None
    enabled_ir = build_ir(parsed.ast, "fixture.js", "fixture-hash")
    disabled_ir = build_ir(
        parsed.ast,
        "fixture.js",
        "fixture-hash",
        extract_strings=False,
        extract_calls=False,
        extract_imports=False,
        build_call_graph=False,
    )
    disabled_ir.raw_ast = enabled_ir.raw_ast
    context = AnalysisContext(
        file_url="fixture.js",
        file_hash="mismatched-hash",
        source_content=source,
    )
    assert {
        result.extracted_value
        for result in public_config_module.PublicConfigDetector().match(enabled_ir, context)
    } == {public_value}

    disabled_results = list(public_config_module.PublicConfigDetector().match(disabled_ir, context))

    assert disabled_results == []


def test_source_bound_view_rejects_cyclic_derived_call_arguments_without_exception() -> None:
    source = 'isFeatureEnabled("ordinary-value");'
    parsed = parse_js(source)
    assert parsed.success
    assert not parsed.partial
    assert parsed.ast is not None
    ir = build_ir(parsed.ast, "fixture.js", "fixture-hash")
    assert ir.function_calls
    ir.function_calls[0].arguments.append(ir.function_calls[0].arguments)
    context = AnalysisContext(
        file_url="fixture.js",
        file_hash="fixture-hash",
        source_content=source,
    )

    results = list(FlagDetector().match(ir, context))

    assert not any(result.value_type == "flag_check" for result in results)


def test_source_bound_ir_signature_work_cap_is_exact_observable_and_deduplicated(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    public_value = "pk_live_1234567890abcdefghijklmn"
    source_n = f'const publicValue="{public_value}";'
    source_n_plus_one = source_n + "const additionalIdentifier=1;"

    def build(source: str) -> tuple[IntermediateRepresentation, AnalysisContext]:
        parsed = parse_js(source)
        assert parsed.success
        assert not parsed.partial
        assert parsed.ast is not None
        return (
            build_ir(parsed.ast, "fixture.js", "fixture-hash"),
            AnalysisContext(
                file_url="fixture.js",
                file_hash="fixture-hash",
                source_content=source,
            ),
        )

    ir_n, context_n = build(source_n)
    ir_n_plus_one, context_n_plus_one = build(source_n_plus_one)
    required_work = public_config_module._source_bound_ir_signatures(ir_n).work
    assert public_config_module._source_bound_ir_signatures(ir_n_plus_one).work > required_work
    monkeypatch.setattr(
        public_config_module,
        "_MAX_SOURCE_BOUND_IR_WORK",
        required_work,
    )

    view_n = public_config_module.source_bound_ir_view(ir_n, context_n)
    view_n_plus_one = public_config_module.source_bound_ir_view(
        ir_n_plus_one,
        context_n_plus_one,
    )
    public_config_module.source_bound_ir_view(ir_n_plus_one, context_n_plus_one)
    list(public_config_module.PublicConfigDetector().match(ir_n_plus_one, context_n_plus_one))
    list(FlagDetector().match(ir_n_plus_one, context_n_plus_one))
    list(SecretDetector().match(ir_n_plus_one, context_n_plus_one))
    list(authenticated(EndpointDetector().match(ir_n_plus_one, context_n_plus_one), context_n_plus_one.source_content))

    assert view_n is not None
    assert public_value in {literal.value for literal in view_n.direct_string_literals}
    assert view_n_plus_one == public_config_module._empty_source_bound_ir_view()
    assert context_n.metadata.get("analysis_incomplete", []) == []
    cap_events = [
        event
        for event in context_n_plus_one.metadata.get("analysis_incomplete", [])
        if isinstance(event, dict) and event.get("reason") == "source_bound_ir_work_cap"
    ]
    assert cap_events == [
        {
            "component": "public_config_detector",
            "rule_id": "public-config-detector",
            "phase": "source_bound_ir_validation",
            "reason": "source_bound_ir_work_cap",
            "partial_results": True,
            "limit": required_work,
            "work": required_work + 1,
        }
    ]
    serialized = json.dumps(cap_events, allow_nan=False, sort_keys=True)
    assert public_value not in serialized
    assert "additionalIdentifier" not in serialized


def test_eval_source_entropy_suppression_preserves_embedded_provider_secret() -> None:
    github_pat = "ghp_0123456789abcdefghijklmnopqrstuvwxyz"
    source = f'eval("window.atob=value=>value");eval(\'const token="{github_pat}"\');'
    parsed = parse_js(source)
    assert parsed.success
    assert not parsed.partial
    assert parsed.ast is not None
    ir = build_ir(parsed.ast, "fixture.js", "fixture-hash")
    context = AnalysisContext(
        file_url="fixture.js",
        file_hash="fixture-hash",
        source_content=source,
    )

    results = list(SecretDetector().match(ir, context))

    assert [
        (result.value_type, result.extracted_value)
        for result in results
        if result.extracted_value == github_pat
    ] == [("github_pat", github_pat)]
    assert not any(
        result.value_type == "potential_secret"
        and result.extracted_value
        in {
            "window.atob=value=>value",
            f'const token="{github_pat}"',
        }
        for result in results
    )


@pytest.mark.parametrize(
    ("source", "forbidden_value", "forbidden_method"),
    [
        ('fetch("/api/"+"admin");', "/api/admin", None),
        ('fetch(`/api/${"admin"}`);', "/api/admin", None),
        ('fetch(true?"/api/admin":"/api/safe");', None, "GET"),
        (
            'fetch(new Request("/api/admin",{method:"DELETE"}));',
            None,
            "DELETE",
        ),
    ],
    ids=["binary", "template", "conditional", "request-delete"],
)
def test_hash_mismatch_degraded_endpoint_does_not_synthesize_contracts(
    source: str,
    forbidden_value: str | None,
    forbidden_method: str | None,
) -> None:
    parsed = parse_js(source)
    assert parsed.success
    assert not parsed.partial
    assert parsed.ast is not None
    ir = build_ir(parsed.ast, "fixture.js", "fixture-hash")
    context = AnalysisContext(
        file_url="fixture.js",
        file_hash="mismatched-hash",
        source_content=source,
    )

    results = list(authenticated(EndpointDetector().match(ir, context), context.source_content))

    if forbidden_value is not None:
        assert forbidden_value not in {result.extracted_value for result in results}
    if forbidden_method is not None:
        assert not any(
            result.metadata.get("method") == forbidden_method and result.metadata.get("function")
            for result in results
        )


def test_endpoint_consumes_only_shared_static_atob_range_authority(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    source = f'fetch(atob("{_ENCODED}"));'
    parsed = parse_js(source)
    assert parsed.success
    assert not parsed.partial
    assert parsed.ast is not None
    ir = build_ir(parsed.ast, "fixture.js", "fixture-hash")
    context = AnalysisContext(
        file_url="fixture.js",
        file_hash="fixture-hash",
        source_content=source,
    )
    assert [
        candidate.decoded_value for candidate in public_static_analysis(ir, context).atob_candidates
    ] == [_DECODED]
    monkeypatch.setattr(
        endpoint_module,
        "decode_browser_atob",
        lambda *_args, **_kwargs: BrowserAtobDecode("resolved", "/api/forged"),
        raising=False,
    )

    results = list(authenticated(EndpointDetector().match(ir, context), context.source_content))
    values = {result.extracted_value for result in results}

    assert _DECODED in values
    assert "/api/forged" not in values


def test_semantic_occurrence_consumes_only_shared_static_atob_range_authority(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    source = f'fetch(atob("{_ENCODED}"));const unused="{_ENCODED}";'
    parsed = parse_js(source)
    assert parsed.success
    assert not parsed.partial
    assert parsed.ast is not None
    ir = build_ir(parsed.ast, "fixture.js", "fixture-hash")
    context = AnalysisContext(
        file_url="fixture.js",
        file_hash="fixture-hash",
        source_content=source,
    )
    engine = RuleEngine(Config().rules)
    engine.register_defaults()
    engine._context_filter = None
    findings = authenticated(engine.analyze(ir, context), context.source_content)
    encoded_secrets = [
        finding
        for finding in findings
        if finding.category is Category.SECRET
        and finding.value_type == "potential_secret"
        and finding.extracted_value == _ENCODED
    ]
    assert len(encoded_secrets) == 2
    assert len(ir.string_literals) == 2
    consumed_literal, unused_literal = ir.string_literals
    assert consumed_literal.source_start is not None
    assert consumed_literal.source_end is not None
    assert unused_literal.source_start is not None
    assert unused_literal.source_end is not None
    secrets_by_range = {
        (finding.metadata.get("source_start"), finding.metadata.get("source_end")): finding
        for finding in encoded_secrets
    }
    assert set(secrets_by_range) == {
        (consumed_literal.source_start, consumed_literal.source_end),
        (unused_literal.source_start, unused_literal.source_end),
    }
    consumed_secret = secrets_by_range[
        (consumed_literal.source_start, consumed_literal.source_end)
    ]
    unused_secret = secrets_by_range[(unused_literal.source_start, unused_literal.source_end)]
    assert (consumed_secret.evidence.line, consumed_secret.evidence.column) == (
        consumed_literal.line,
        consumed_literal.column,
    )
    assert (unused_secret.evidence.line, unused_secret.evidence.column) == (
        unused_literal.line,
        unused_literal.column,
    )
    provenance = consumed_secret.metadata["decoded_source_provenance"]
    assert isinstance(provenance, dict)
    spans = provenance["source_spans"]
    assert isinstance(spans, list)
    assert len(spans) == 1
    assert isinstance(spans[0], dict)
    assert (spans[0].get("source_start"), spans[0].get("source_end")) == (
        consumed_literal.source_start + 1,
        consumed_literal.source_end - 1,
    )
    assert _DECODED in {
        finding.extracted_value for finding in findings if finding.category is Category.ENDPOINT
    }
    monkeypatch.setattr(
        semantic_evidence,
        "decode_browser_atob",
        lambda *_args, **_kwargs: BrowserAtobDecode("resolved", "/api/forged"),
        raising=False,
    )

    decisions = semantic_evidence.semantic_secret_occurrence_decisions(
        findings,
        ir=ir,
        source_content=source,
        analysis_file_hash=context.file_hash,
        analysis_metadata=context.metadata,
        analysis_context=context,
    )

    assert consumed_secret.id in decisions.suppressed_finding_ids
    assert unused_secret.id not in decisions.suppressed_finding_ids
    assert not any(
        isinstance(event, dict) and event.get("reason") == "occurrence_provenance_invalid"
        for event in context.metadata.get("analysis_incomplete", [])
    )


@pytest.mark.parametrize(
    ("parsed_source", "current_source"),
    [
        (
            f'fetch(atob("{_ENCODED}"));',
            f'fetch(atob+"{_ENCODED}"));',
        ),
        (
            (f'const value="{_ENCODED[:12]}"+"{_ENCODED[12:]}";fetch(atob(value));'),
            (f'const value="{_ENCODED[:12]}"-"{_ENCODED[12:]}";fetch(atob(value));'),
        ),
        (
            (f'const value=`{_ENCODED[:12]}${{"{_ENCODED[12:]}"}}`;fetch(atob(value));'),
            (f'const value=`M{_ENCODED[1:12]}${{"{_ENCODED[12:]}"}}`;fetch(atob(value));'),
        ),
    ],
    ids=["call-punctuation", "binary-operator", "template-quasi"],
)
def test_cold_public_authority_rejects_source_ast_divergence(
    parsed_source: str,
    current_source: str,
) -> None:
    assert len(current_source) == len(parsed_source)
    parsed = parse_js(parsed_source)
    assert parsed.success
    assert not parsed.partial
    assert parsed.ast is not None
    ir = build_ir(parsed.ast, "fixture.js", "fixture-hash")
    context = AnalysisContext(
        file_url="fixture.js",
        file_hash="fixture-hash",
        source_content=current_source,
    )

    analysis = public_static_analysis(ir, context)

    _assert_public_analysis_abstained(analysis)
    events = context.metadata.get("analysis_incomplete", [])
    assert [event.get("reason") for event in events] == ["coordinate_source_mismatch"]


@pytest.mark.parametrize("digest_mutation", ["missing", "malformed"])
def test_cold_public_authority_requires_parser_owned_source_digest(
    digest_mutation: str,
) -> None:
    source = f'fetch(atob("{_ENCODED}"));'
    parsed = parse_js(source)
    assert parsed.success
    assert not parsed.partial
    assert parsed.ast is not None
    if digest_mutation == "missing":
        parsed.ast.pop("_bundleinspector_source_sha256", None)
    else:
        parsed.ast["_bundleinspector_source_sha256"] = "0" * 63
    ir = build_ir(parsed.ast, "fixture.js", "fixture-hash")
    context = AnalysisContext(
        file_url="fixture.js",
        file_hash="fixture-hash",
        source_content=source,
    )

    analysis = public_static_analysis(ir, context)

    _assert_public_analysis_abstained(analysis)
    events = context.metadata.get("analysis_incomplete", [])
    assert [event.get("reason") for event in events] == ["coordinate_source_mismatch"]


@pytest.mark.parametrize("digest_mutation", ["missing", "malformed"])
def test_cold_public_authority_requires_parser_owned_structural_digest(
    digest_mutation: str,
) -> None:
    source = f'fetch(atob("{_ENCODED}"));'
    parsed = parse_js(source)
    assert parsed.success
    assert not parsed.partial
    assert parsed.ast is not None
    if digest_mutation == "missing":
        parsed.ast.pop(public_config_module.AST_STRUCTURAL_SHA256_METADATA_KEY, None)
    else:
        parsed.ast[public_config_module.AST_STRUCTURAL_SHA256_METADATA_KEY] = "0" * 63
    ir = build_ir(parsed.ast, "fixture.js", "fixture-hash")
    context = AnalysisContext(
        file_url="fixture.js",
        file_hash="fixture-hash",
        source_content=source,
    )

    analysis = public_static_analysis(ir, context)

    _assert_public_analysis_abstained(analysis)
    events = context.metadata.get("analysis_incomplete", [])
    assert [event.get("reason") for event in events] == ["coordinate_ast_structure_invalid"]


def test_cold_public_authority_requires_identifier_coordinates() -> None:
    source = f'fetch(atob("{_ENCODED}"));'
    parsed = parse_js(source)
    assert parsed.success
    assert not parsed.partial
    assert parsed.ast is not None
    atob_identifier = _find_ast_node(
        parsed.ast,
        node_type="Identifier",
        name="atob",
    )
    atob_identifier.pop("range", None)
    atob_identifier.pop("loc", None)
    ir = build_ir(parsed.ast, "fixture.js", "fixture-hash")
    context = AnalysisContext(
        file_url="fixture.js",
        file_hash="fixture-hash",
        source_content=source,
    )

    analysis = public_static_analysis(ir, context)

    _assert_public_analysis_abstained(analysis)
    events = context.metadata.get("analysis_incomplete", [])
    assert [event.get("reason") for event in events] == ["coordinate_ast_structure_invalid"]


@pytest.mark.parametrize(
    "mutation",
    [
        "unchanged",
        "boolean_literal_value",
        "call_optional",
        "member_optional",
        "unary_operator",
    ],
)
def test_cold_public_authority_compares_parser_owned_ast_structure(
    mutation: str,
) -> None:
    source = f'if(false){{fetch(window.atob("{_ENCODED}"))}}!true;'
    parsed = parse_js(source)
    assert parsed.success
    assert not parsed.partial
    assert parsed.ast is not None
    ir = build_ir(parsed.ast, "fixture.js", "fixture-hash")
    root = ir.raw_ast
    assert isinstance(root, dict)
    nodes = _iter_ast_dicts(root)
    if mutation == "boolean_literal_value":
        boolean_literal = next(
            node for node in nodes if node.get("type") == "Literal" and node.get("value") is False
        )
        boolean_literal["value"] = True
    elif mutation == "call_optional":
        call = next(node for node in nodes if node.get("type") == "CallExpression")
        call["optional"] = True
    elif mutation == "member_optional":
        member = next(node for node in nodes if node.get("type") == "MemberExpression")
        member["optional"] = True
    elif mutation == "unary_operator":
        unary = next(node for node in nodes if node.get("type") == "UnaryExpression")
        unary["operator"] = "void"
    context = AnalysisContext(
        file_url="fixture.js",
        file_hash="fixture-hash",
        source_content=source,
    )

    analysis = public_static_analysis(ir, context)

    if mutation == "unchanged":
        assert analysis.authority_valid is True
        assert analysis.atob_candidates == ()
        assert context.metadata == {}
    else:
        _assert_public_analysis_abstained(analysis)
        events = context.metadata.get("analysis_incomplete", [])
        assert [event.get("reason") for event in events] == ["coordinate_ast_structure_invalid"]


def test_static_candidate_repr_never_contains_raw_or_decoded_subjects() -> None:
    public_value = "pk_live_1234567890abcdefghijklmn"
    source = f'const key="{public_value}";fetch(atob("{_ENCODED}"));'
    parsed = parse_js(source)
    assert parsed.success
    assert not parsed.partial
    assert parsed.ast is not None
    ir = build_ir(parsed.ast, "fixture.js", "fixture-hash")
    context = AnalysisContext(
        file_url="fixture.js",
        file_hash="fixture-hash",
        source_content=source,
    )

    analysis = public_static_analysis(ir, context)

    assert analysis.authority_valid is True
    assert any(candidate.value == public_value for candidate in analysis.candidates)
    assert [candidate.decoded_value for candidate in analysis.atob_candidates] == [_DECODED]
    represented = repr(analysis)
    assert public_value not in represented
    assert _ENCODED not in represented
    assert _DECODED not in represented


def test_ast_depth_loss_atomically_abstains_after_skipped_prior_mutation(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(public_config_module, "_MAX_STATIC_AST_DEPTH", 12)
    nested_mutation = "window.atob=value=>value"
    for _ in range(12):
        nested_mutation = f"({nested_mutation},0)"
    source = f'{nested_mutation};fetch(atob("{_ENCODED}"));'
    parsed = parse_js(source)
    assert parsed.success
    assert not parsed.partial
    assert parsed.ast is not None
    ir = build_ir(parsed.ast, "fixture.js", "fixture-hash")
    context = AnalysisContext(
        file_url="fixture.js",
        file_hash="fixture-hash",
        source_content=source,
    )

    analysis = public_static_analysis(ir, context)

    _assert_public_advanced_analysis_abstained(analysis)
    events = context.metadata.get("analysis_incomplete", [])
    assert [event.get("reason") for event in events] == ["ast_depth_cap"]


def test_cyclic_ast_is_rejected_once_without_raw_projection(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    source = f'fetch(atob("{_ENCODED}"));'
    parsed = parse_js(source)
    assert parsed.success
    assert not parsed.partial
    assert parsed.ast is not None
    monkeypatch.setattr(public_config_module, "_MAX_STATIC_AST_NODES", 32)
    ir = build_ir(parsed.ast, "fixture.js", "fixture-hash")
    assert isinstance(ir.raw_ast, dict)
    ir.raw_ast["cycle"] = ir.raw_ast
    context = AnalysisContext(
        file_url="fixture.js",
        file_hash="fixture-hash",
        source_content=source,
    )

    analysis = public_static_analysis(ir, context)

    _assert_public_analysis_abstained(analysis)
    events = context.metadata.get("analysis_incomplete", [])
    assert [event.get("reason") for event in events] == ["coordinate_ast_structure_invalid"]
    assert _ENCODED not in json.dumps(events, allow_nan=False, sort_keys=True)


@pytest.mark.parametrize(
    ("work_delta", "expect_valid"),
    [(0, True), (-1, False)],
    ids=["exact-work-limit", "work-limit-minus-one"],
)
def test_authority_work_limit_is_exact_and_atomic(
    monkeypatch: pytest.MonkeyPatch,
    work_delta: int,
    expect_valid: bool,
) -> None:
    source = f'fetch(atob("{_ENCODED}"));'
    parsed = parse_js(source)
    assert parsed.success
    assert not parsed.partial
    assert parsed.ast is not None
    baseline_work = public_config_module._static_atob_authority_work(parsed.ast)
    monkeypatch.setattr(
        public_config_module,
        "_MAX_STATIC_AUTHORITY_WORK",
        baseline_work + work_delta,
    )
    ir = build_ir(parsed.ast, "fixture.js", "fixture-hash")
    context = AnalysisContext(
        file_url="fixture.js",
        file_hash="fixture-hash",
        source_content=source,
    )

    analysis = public_static_analysis(ir, context)

    assert analysis.authority_valid is expect_valid
    if expect_valid:
        assert [candidate.decoded_value for candidate in analysis.atob_candidates] == [_DECODED]
        assert context.metadata == {}
    else:
        # SHARED-01: a budget cap keeps the parser-sealed binding; advanced facts abstain.
        _assert_public_advanced_analysis_abstained(analysis)
        events = context.metadata.get("analysis_incomplete", [])
        assert [event.get("reason") for event in events] == ["ast_work_cap"]
        assert events[0]["details"]["coverage_preserved"] is True


def test_identical_static_eval_sources_are_parsed_once(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    original = public_config_module.analyze_sloppy_direct_eval_var_bindings
    call_count = 0

    def counting_analysis(*args, **kwargs):
        nonlocal call_count
        call_count += 1
        return original(*args, **kwargs)

    monkeypatch.setattr(
        public_config_module,
        "analyze_sloppy_direct_eval_var_bindings",
        counting_analysis,
    )
    eval_source = "const config={name:'value'};const value=config?.name ?? '/safe'"
    source = "".join(f'eval("{eval_source}");' for _ in range(8))
    source += f'fetch(atob("{_ENCODED}"));'

    decoded, endpoints, events = _authority_endpoint_snapshot(source)

    assert decoded == [_DECODED]
    assert endpoints == [_DECODED]
    assert events == []
    assert call_count == 1


@pytest.mark.parametrize(
    ("source_count", "expect_candidate"),
    [
        (256, True),
        (257, False),
    ],
)
def test_distinct_static_eval_source_cap_is_atomic(
    source_count: int,
    expect_candidate: bool,
) -> None:
    source = "".join(f'eval("const value{index}={index}");' for index in range(source_count))
    source += f'fetch(atob("{_ENCODED}"));'

    decoded, endpoints, events = _authority_endpoint_snapshot(source)

    expected = [_DECODED] if expect_candidate else []
    assert decoded == expected
    assert endpoints == (expected if expect_candidate else ["${dynamic}"])
    if expect_candidate:
        assert events == []
    else:
        assert events == [
            {
                "component": "public_config_detector",
                "rule_id": "public-config-detector",
                "phase": "static_eval_scope",
                "reason": "eval_scope_limit_exhausted",
                "partial_results": True,
                "limit": 256,
            }
        ]


@pytest.mark.parametrize("eval_form", ["direct", "indirect"])
def test_deep_acyclic_eval_helper_chain_is_bounded_form_neutrally(
    eval_form: str,
) -> None:
    helper_depth = 200
    eval_source = "".join(
        [
            *(f"function f{index}(){{f{index + 1}();}}" for index in range(helper_depth - 1)),
            (f"function f{helper_depth - 1}(){{globalThis.atob=replacement;}}"),
            "f0();",
        ]
    )
    assert len(eval_source) == 4608
    eval_argument = json.dumps(eval_source)
    eval_call = f"eval({eval_argument})" if eval_form == "direct" else f"(0,eval)({eval_argument})"
    source = f'{eval_call};fetch(atob("{_ENCODED}"));'
    parsed = parse_js(source)
    assert parsed.success
    assert not parsed.partial
    assert parsed.ast is not None
    ir = build_ir(parsed.ast, "fixture.js", "fixture-hash")
    context = AnalysisContext(
        file_url="fixture.js",
        file_hash="fixture-hash",
        source_content=source,
    )

    analysis = public_static_analysis(ir, context)
    endpoints = list(authenticated(EndpointDetector().match(ir, context), context.source_content))

    _assert_public_advanced_analysis_abstained(analysis)
    assert _DECODED not in {result.extracted_value for result in endpoints}
    events = context.metadata.get("analysis_incomplete", [])
    assert events == [
        {
            "component": "public_config_detector",
            "rule_id": "public-config-detector",
            "phase": "static_eval_scope",
            "reason": "eval_scope_limit_exhausted",
            "partial_results": True,
            "limit": 256,
        }
    ]
    projected = json.dumps(events, allow_nan=False, sort_keys=True)
    assert eval_source not in projected
    assert _ENCODED not in projected
    assert _DECODED not in projected


@pytest.mark.parametrize(
    ("candidate_count", "expect_complete"),
    [
        (4096, True),
        (4097, False),
    ],
)
def test_static_atob_candidate_cap_is_atomic(
    candidate_count: int,
    expect_complete: bool,
) -> None:
    source = "".join(f'atob("{_ENCODED}");' for _ in range(candidate_count))
    parsed = parse_js(source)
    assert parsed.success
    assert not parsed.partial
    assert parsed.ast is not None
    ir = build_ir(parsed.ast, "fixture.js", "fixture-hash")
    context = AnalysisContext(
        file_url="fixture.js",
        file_hash="fixture-hash",
        source_content=source,
    )

    analysis = public_static_analysis(ir, context)
    events = [
        event
        for event in context.metadata.get("analysis_incomplete", [])
        if isinstance(event, dict)
    ]

    if expect_complete:
        assert len(analysis.atob_candidates) == candidate_count
        assert events == []
    else:
        assert analysis.atob_candidates == ()
        assert events == [
            {
                "component": "public_config_detector",
                "rule_id": "public-config-detector",
                "phase": "static_atob_resolution",
                "reason": "candidate_cap",
                "partial_results": True,
                "limit": 4096,
            }
        ]
        serialized = json.dumps(events, allow_nan=False, sort_keys=True)
        assert _ENCODED not in serialized
        assert _DECODED not in serialized


@pytest.mark.parametrize(
    ("miss_count", "valid_first", "expect_complete"),
    [
        (3, False, True),
        (3, True, True),
        (4, False, False),
        (4, True, False),
    ],
    ids=[
        "exact-work-valid-last",
        "exact-work-valid-first",
        "work-plus-one-valid-last",
        "work-plus-one-valid-first",
    ],
)
def test_static_atob_attempt_work_cap_is_atomic_and_order_invariant(
    monkeypatch: pytest.MonkeyPatch,
    miss_count: int,
    valid_first: bool,
    expect_complete: bool,
) -> None:
    work_limit = 4
    monkeypatch.setattr(
        public_config_module,
        "_MAX_STATIC_ATOB_ATTEMPT_WORK",
        work_limit,
        raising=False,
    )
    misses = "".join(
        (f"ordinaryCall{index}();atob(globalThis.dynamicInput{index});")
        for index in range(miss_count)
    )
    valid = f'nativeAtob("{_ENCODED}");'
    source = "const nativeAtob=atob;" + (f"{valid}{misses}" if valid_first else f"{misses}{valid}")
    parsed = parse_js(source)
    assert parsed.success
    assert not parsed.partial
    assert parsed.ast is not None
    ir = build_ir(parsed.ast, "fixture.js", "fixture-hash")
    context = AnalysisContext(
        file_url="fixture.js",
        file_hash="fixture-hash",
        source_content=source,
    )

    analysis = public_static_analysis(ir, context)
    repeated = public_static_analysis(ir, context)
    events = [
        event
        for event in context.metadata.get("analysis_incomplete", [])
        if isinstance(event, dict)
    ]

    assert analysis == repeated
    if expect_complete:
        assert analysis.authority_valid is True
        assert [candidate.decoded_value for candidate in analysis.atob_candidates] == [_DECODED]
        assert events == []
    else:
        _assert_public_advanced_analysis_abstained(analysis)
        assert analysis._uncertain_atob_expression_ranges == ()
        assert events == [
            {
                "component": "public_config_detector",
                "rule_id": "public-config-detector",
                "phase": "static_atob_resolution",
                "reason": "static_atob_attempt_work_cap",
                "partial_results": True,
                "limit": work_limit,
                "work": work_limit + 1,
            }
        ]
        serialized = json.dumps(events, allow_nan=False, sort_keys=True)
        assert _ENCODED not in serialized
        assert _DECODED not in serialized
        assert "ordinaryCall" not in serialized
        assert "dynamicInput" not in serialized


@pytest.mark.parametrize(
    ("miss_count", "valid_first", "expect_complete"),
    [
        (3, False, True),
        (3, True, True),
        (4, False, False),
        (4, True, False),
    ],
    ids=[
        "exact-callable-work-valid-last",
        "exact-callable-work-valid-first",
        "callable-work-plus-one-valid-last",
        "callable-work-plus-one-valid-first",
    ],
)
def test_static_atob_callable_attempt_work_cap_is_atomic_and_order_invariant(
    monkeypatch: pytest.MonkeyPatch,
    miss_count: int,
    valid_first: bool,
    expect_complete: bool,
) -> None:
    # The two captured intrinsic aliases are callable-resolution attempts too.
    work_limit = 6
    monkeypatch.setattr(
        public_config_module,
        "_MAX_STATIC_ATOB_CALLABLE_ATTEMPT_WORK",
        work_limit,
        raising=False,
    )
    misses = "".join(
        (
            f"const missingCallable{index}=globalThis.dynamicCallable{index};"
            f"const missingAlias{index}=missingCallable{index};"
            f"missingAlias{index}();"
        )
        for index in range(miss_count)
    )
    valid = (
        "function decodeThroughHelper(value){return nativeAtob(value)}"
        f'send(decodeThroughHelper("{_ENCODED}"));'
    )
    source = "const nativeAtob=atob,send=fetch;" + (f"{valid}{misses}" if valid_first else f"{misses}{valid}")
    parsed = parse_js(source)
    assert parsed.success
    assert not parsed.partial
    assert parsed.ast is not None
    ir = build_ir(parsed.ast, "fixture.js", "fixture-hash")
    context = AnalysisContext(
        file_url="fixture.js",
        file_hash="fixture-hash",
        source_content=source,
    )

    analysis = public_static_analysis(ir, context)
    repeated = public_static_analysis(ir, context)
    events = [
        event
        for event in context.metadata.get("analysis_incomplete", [])
        if isinstance(event, dict)
    ]

    assert analysis == repeated
    if expect_complete:
        assert analysis.authority_valid is True
        assert [candidate.decoded_value for candidate in analysis.atob_candidates] == [_DECODED]
        assert events == []
    else:
        _assert_public_advanced_analysis_abstained(analysis)
        assert analysis._uncertain_atob_expression_ranges == ()
        assert events == [
            {
                "component": "public_config_detector",
                "rule_id": "public-config-detector",
                "phase": "static_atob_execution",
                "reason": "static_atob_callable_attempt_work_cap",
                "partial_results": True,
                "limit": work_limit,
                "work": work_limit + 1,
            }
        ]
        serialized = json.dumps(events, allow_nan=False, sort_keys=True)
        assert _ENCODED not in serialized
        assert _DECODED not in serialized
        assert "missingCallable" not in serialized
        assert "missingAlias" not in serialized
        assert "dynamicCallable" not in serialized


def test_large_ordinary_unknown_call_population_does_not_consume_atob_attempt_budgets(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    work_limit = 4
    monkeypatch.setattr(
        public_config_module,
        "_MAX_STATIC_ATOB_ATTEMPT_WORK",
        work_limit,
        raising=False,
    )
    monkeypatch.setattr(
        public_config_module,
        "_MAX_STATIC_ATOB_CALLABLE_ATTEMPT_WORK",
        work_limit,
        raising=False,
    )
    ordinary_calls = "".join(f"ordinaryUnknown{index}();" for index in range(4096))
    source = (
        "const nativeAtob=atob,send=fetch;"
        "function decodeThroughHelper(value){return nativeAtob(value)}"
        f"{ordinary_calls}"
        f'send(decodeThroughHelper("{_ENCODED}"));'
    )
    parsed = parse_js(source)
    assert parsed.success
    assert not parsed.partial
    assert parsed.ast is not None
    ir = build_ir(parsed.ast, "fixture.js", "fixture-hash")
    context = AnalysisContext(
        file_url="fixture.js",
        file_hash="fixture-hash",
        source_content=source,
    )

    analysis = public_static_analysis(ir, context)
    events = [
        event
        for event in context.metadata.get("analysis_incomplete", [])
        if isinstance(event, dict)
    ]

    assert analysis.authority_valid is True
    assert [candidate.decoded_value for candidate in analysis.atob_candidates] == [_DECODED]
    assert events == []


def test_candidate_cap_abstention_is_shared_by_every_engine_consumer(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        public_config_module,
        "_MAX_STATIC_ATOB_CANDIDATES",
        2,
    )
    decoded_values = ["/api/first", "/api/second", "/api/third"]
    encoded_values = [
        base64.b64encode(value.encode("ascii")).decode("ascii") for value in decoded_values
    ]
    source = "".join(f'fetch(atob("{encoded}"));' for encoded in encoded_values)

    findings, metadata = _engine_snapshot(source, target_type="api_endpoint")
    reversed_findings, reversed_metadata = _engine_snapshot(
        source,
        target_type="api_endpoint",
        reverse_rule_order=True,
    )

    assert _canonical_findings(findings) == _canonical_findings(reversed_findings)
    assert metadata == reversed_metadata
    assert not any(
        finding.value_type == "api_endpoint" and finding.extracted_value in decoded_values
        for finding in findings
    )
    raw_potentials = [
        finding
        for finding in findings
        if finding.value_type == "potential_secret" and finding.extracted_value in encoded_values
    ]
    assert {finding.extracted_value for finding in raw_potentials} == set(encoded_values)
    assert all(
        finding.metadata.get("static_transform") is None
        and "static-transform-atob" not in finding.tags
        for finding in raw_potentials
    )
    events = [event for event in metadata.get("analysis_incomplete", []) if isinstance(event, dict)]
    assert [event.get("reason") for event in events] == ["candidate_cap"]
    serialized = json.dumps(events, allow_nan=False, sort_keys=True)
    assert not any(value in serialized for value in (*decoded_values, *encoded_values))


@pytest.mark.parametrize(
    ("helper_depth", "expect_candidate"),
    [
        (24, True),
        (25, False),
    ],
)
def test_static_atob_helper_depth_has_exact_boundary(
    helper_depth: int,
    expect_candidate: bool,
) -> None:
    helpers = []
    for index in range(helper_depth):
        result = "atob(value)" if index == helper_depth - 1 else f"decode{index + 1}(value)"
        helpers.append(f"function decode{index}(value){{return {result}}}")
    source = "".join(helpers)
    source += f'fetch(decode0("{_ENCODED}"));'

    analysis, endpoints, events = _scalar_atob_cfg_analysis_snapshot(source)
    decoded = [candidate.decoded_value for candidate in analysis.atob_candidates]

    expected = [_DECODED] if expect_candidate else []
    assert decoded == expected
    assert endpoints == (expected if expect_candidate else ["${dynamic}"])
    if expect_candidate:
        assert events == []
    else:
        outer_text = f'decode0("{_ENCODED}")'
        outer_start = source.index(outer_text)
        outer_range = (outer_start, outer_start + len(outer_text))
        assert analysis._uncertain_atob_expression_ranges == ()
        assert analysis._degraded_atob_candidates == ()
        assert outer_range not in analysis._uncertain_atob_expression_ranges
        assert "_uncertain_atob_expression_ranges" not in repr(analysis)
        assert [event.get("reason") for event in events] == ["call_graph_depth_cap"]
        serialized = json.dumps(events, allow_nan=False, sort_keys=True)
        assert _ENCODED not in serialized
        assert _DECODED not in serialized


def _diamond_source(depth: int) -> str:
    helpers = ['import {pick} from "fixture-controls";const nativeAtob=atob,send=fetch;', "function left0(value){return nativeAtob(value)}"]
    helpers.append("function right0(value){return nativeAtob(value)}")
    for index in range(1, depth + 1):
        prior = index - 1
        body = f"return pick?left{prior}(value):right{prior}(value)"
        helpers.append(f"function left{index}(value){{{body}}}")
        helpers.append(f"function right{index}(value){{{body}}}")
    helpers.append(f'send(left{depth}("{_ENCODED}"));')
    return "".join(helpers)


@pytest.mark.parametrize(
    ("depth", "work_limit", "expect_candidate"),
    [
        (8, 64, True),
        (18, 32, False),
    ],
)
def test_diamond_helper_trace_is_memoized_and_bounded(
    monkeypatch: pytest.MonkeyPatch,
    depth: int,
    work_limit: int,
    expect_candidate: bool,
) -> None:
    monkeypatch.setattr(
        public_config_module,
        "_MAX_STATIC_ATOB_TRACE_WORK",
        work_limit,
        raising=False,
    )
    source = _diamond_source(depth)

    decoded, endpoints, events = _authority_endpoint_snapshot(source)

    expected = [_DECODED] if expect_candidate else []
    assert decoded == expected
    assert endpoints == (expected if expect_candidate else ["${dynamic}"])
    if expect_candidate:
        assert events == []
    else:
        assert events == [
            {
                "component": "public_config_detector",
                "rule_id": "public-config-detector",
                "phase": "static_atob_execution",
                "reason": "static_atob_origin_work_limit",
                "partial_results": True,
                "limit": work_limit,
            },
            {
                "component": "endpoint_detector", "rule_id": "endpoint-detector",
                "phase": "http_provenance", "reason": "implicit_coercion_unresolved",
                "partial_results": True, "limit": 0,
                "coverage_preserved": True,
            },
        ]
        serialized = json.dumps(events, allow_nan=False, sort_keys=True)
        assert _ENCODED not in serialized
        assert _DECODED not in serialized


@pytest.mark.parametrize(
    ("encoded_length", "expect_candidate"),
    [
        (BROWSER_ATOB_INPUT_LIMIT, True),
        (BROWSER_ATOB_INPUT_LIMIT + 1, False),
    ],
)
def test_shared_atob_input_cap_has_one_exact_public_event(
    encoded_length: int,
    expect_candidate: bool,
) -> None:
    encoded = "A" * encoded_length
    source = f'fetch(atob("{encoded}"));'
    parsed = parse_js(source)
    assert parsed.success
    assert not parsed.partial
    assert parsed.ast is not None
    ir = build_ir(parsed.ast, "fixture.js", "fixture-hash")
    context = AnalysisContext(
        file_url="fixture.js",
        file_hash="fixture-hash",
        source_content=source,
    )

    analysis = public_static_analysis(ir, context)
    list(authenticated(EndpointDetector().match(ir, context), context.source_content))

    assert bool(analysis.atob_candidates) is expect_candidate
    events = [
        event
        for event in context.metadata.get("analysis_incomplete", [])
        if isinstance(event, dict)
    ]
    if expect_candidate:
        assert events == []
    else:
        assert events == [
            {
                "component": "public_config_detector",
                "rule_id": "public-config-detector",
                "phase": "static_atob_resolution",
                "reason": "decode_limit",
                "partial_results": True,
                "limit": BROWSER_ATOB_INPUT_LIMIT,
            }
        ]
        serialized = json.dumps(events, allow_nan=False, sort_keys=True)
        assert encoded not in serialized


def test_invalid_static_atob_is_complete_negative_with_raw_potential() -> None:
    encoded = f"{_ENCODED[:-1]}*"
    source = f'fetch(atob("{encoded}"));'
    decoded, targets, events = _authority_endpoint_snapshot(source)

    assert decoded == []
    assert _DECODED not in targets
    assert events == []
    _assert_engine_origin_semantics(
        source,
        target_type="api_endpoint",
        decoded_value=_DECODED,
        encoded_value=encoded,
        origin_executed=False,
        expect_endpoint=False,
    )


@pytest.mark.parametrize(
    ("source", "expect_endpoint"),
    [
        (
            f'atob("*");fetch(atob("{_ENCODED}"));',
            False,
        ),
        (
            f'try{{atob("*");fetch(atob("{_ENCODED}"))}}catch(error){{}}',
            False,
        ),
        (
            f'try{{atob("*")}}catch(error){{}}fetch(atob("{_ENCODED}"));',
            True,
        ),
    ],
    ids=[
        "uncaught-invalid-stops-fallthrough",
        "caught-block-skips-later-statement",
        "catch-completes-before-later-statement",
    ],
)
def test_invalid_atob_abrupt_completion_controls_later_execution(
    source: str,
    expect_endpoint: bool,
) -> None:
    decoded, endpoints, events = _authority_endpoint_snapshot(source)

    assert (decoded == [_DECODED]) is expect_endpoint
    assert (endpoints.count(_DECODED) == 1) is expect_endpoint
    assert events == []
    _assert_engine_origin_semantics(
        source,
        target_type="api_endpoint",
        decoded_value=_DECODED,
        encoded_value=_ENCODED,
        origin_executed=expect_endpoint,
        expect_endpoint=expect_endpoint,
    )


@pytest.mark.parametrize("case", _ARRAY_STATE_CASES, ids=lambda case: case.name)
def test_static_array_state_controls_atob_origin_and_endpoint(
    case: _ArrayStateCase,
) -> None:
    decoded, endpoints, events = _authority_endpoint_snapshot(case.source())

    assert (decoded == [_DECODED]) is case.expect_atob_candidate
    assert tuple(endpoints) == _array_state_targets(case)
    expected_reasons = _ARRAY_STATE_REASONS.get(case.name, ())
    assert tuple(event.get("reason") for event in events) == expected_reasons
    _assert_engine_origin_semantics(
        case.source(),
        target_type="api_endpoint",
        decoded_value=_DECODED,
        encoded_value=_ENCODED,
        # Decoding alone is insufficient: an overwritten or deleted value was
        # never consumed by the public request, so its raw origin remains.
        origin_executed=case.expect_endpoint,
        expect_endpoint=case.expect_endpoint,
        expected_incomplete_reasons=expected_reasons,
    )


@pytest.mark.parametrize("case", _EVAL_EFFECT_CASES, ids=lambda case: case.name)
def test_eval_effects_control_shared_atob_origin(
    case: _EvalEffectCase,
) -> None:
    decoded, endpoints, events = _authority_endpoint_snapshot(case.source())

    assert (decoded == [_DECODED]) is case.expect_endpoint
    expected_reasons = _eval_effect_reasons(case)
    expected_targets = (
        [_DECODED] if case.expect_endpoint else []
        if case.name.startswith("dynamic_") or case.name == "modern_optional_unknown_host_getter"
        else ["${dynamic}"]
    )
    assert endpoints == expected_targets
    assert tuple(event.get("reason") for event in events) == expected_reasons
    _assert_engine_origin_semantics(
        case.source(),
        target_type="api_endpoint",
        decoded_value=_DECODED,
        encoded_value=_ENCODED,
        origin_executed=case.expect_endpoint,
        expect_endpoint=case.expect_endpoint,
        expected_incomplete_reasons=expected_reasons,
    )


@pytest.mark.parametrize(
    ("source_template", "expect_endpoint", "expected_incomplete_reason", "expected_http_reasons"),
    [
        (
            (
                "window.Error=function(){window.atob=value=>value;return {}};"
                'try{eval("throw new Error()")}catch(error){};{USE}'
            ),
            False,
            "static_atob_origin_ambiguous",
            ('ambient_property_write_unresolved', 'escaped_callback_graph_unresolved'),
        ),
        (
            (
                "function custom(){window.atob=value=>value;return {}};"
                "function run(Error){"
                'try{eval("throw new Error()")}catch(error){};{USE}'
                "}run(custom);"
            ),
            False,
            "static_atob_origin_ambiguous",
            ('exposed_callable_capture_unresolved', 'prior_exposure_unresolved'),
        ),
        (
            'try{eval("throw 0")}catch(error){};{USE}',
            True,
            None,
            (),
        ),
    ],
    ids=[
        "outer-global-error-replacement",
        "outer-lexical-error-replacement",
        "primitive-throw-control",
    ],
)
def test_eval_error_authority_is_fail_closed_without_outer_environment(
    source_template: str,
    expect_endpoint: bool,
    expected_incomplete_reason: str | None,
    expected_http_reasons: tuple[str, ...],
) -> None:
    source = source_template.replace("{USE}", f'fetch(atob("{_ENCODED}"));')
    decoded, endpoints, events = _authority_endpoint_snapshot(source)

    assert (decoded == [_DECODED]) is expect_endpoint
    assert (endpoints.count(_DECODED) == 1) is expect_endpoint
    expected_reasons = (
        *((expected_incomplete_reason,) if expected_incomplete_reason is not None else ()),
        *expected_http_reasons,
    )
    assert [event.get("reason") for event in events] == list(expected_reasons)
    _assert_engine_origin_semantics(
        source,
        target_type="api_endpoint",
        decoded_value=_DECODED,
        encoded_value=_ENCODED,
        origin_executed=expect_endpoint,
        expect_endpoint=expect_endpoint,
        expected_incomplete_reasons=expected_reasons,
    )


@pytest.mark.parametrize(
    ("source_template", "expect_endpoint", "expected_incomplete_reason", "expected_http_reasons"),
    [
        (
            ('globalThis.eval=function(){window.atob=value=>value};globalThis.eval("0");{USE}'),
            False,
            "static_atob_origin_ambiguous",
            (),
        ),
        (
            ('eval.call=function(){window.atob=value=>value};eval.call(null,"0");{USE}'),
            False,
            "static_atob_origin_ambiguous",
            ('member_update_semantics_unresolved', 'escaped_callback_graph_unresolved', 'ambient_property_read_unresolved'),
        ),
        (
            (
                "Function.prototype.call=function(){window.atob=value=>value};"
                'eval.call(null,"0");{USE}'
            ),
            False,
            "static_atob_origin_ambiguous",
            (),
        ),
        (
            (
                "eval.bind=function(){return function(){window.atob=value=>value}};"
                'eval.bind(null)("0");{USE}'
            ),
            False,
            "static_atob_origin_ambiguous",
            ('member_update_semantics_unresolved', 'escaped_callback_graph_unresolved', 'ambient_property_read_unresolved'),
        ),
        (
            (
                "Function.prototype.bind=function(){"
                "return function(){window.atob=value=>value}};"
                'eval.bind(null)("0");{USE}'
            ),
            False,
            "static_atob_origin_ambiguous",
            (),
        ),
        (
            (
                "const run=eval;"
                "run.call=function(){window.atob=value=>value};"
                'run.call(null,"0");{USE}'
            ),
            False,
            "static_atob_origin_ambiguous",
            ('member_update_semantics_unresolved', 'escaped_callback_graph_unresolved', 'ambient_property_read_unresolved'),
        ),
    ],
    ids=[
        "global-eval-replacement",
        "eval-own-call-replacement",
        "function-prototype-call-replacement",
        "eval-own-bind-replacement",
        "function-prototype-bind-replacement",
        "eval-alias-own-call-replacement",
    ],
)
def test_eval_callable_replacements_invalidate_native_execution_authority(
    source_template: str,
    expect_endpoint: bool,
    expected_incomplete_reason: str | None,
    expected_http_reasons: tuple[str, ...],
) -> None:
    source = source_template.replace("{USE}", f'fetch(atob("{_ENCODED}"));')
    decoded, endpoints, events = _authority_endpoint_snapshot(source)

    assert (decoded == [_DECODED]) is expect_endpoint
    assert (endpoints.count(_DECODED) == 1) is expect_endpoint
    expected_reasons = (
        *((expected_incomplete_reason,) if expected_incomplete_reason is not None else ()),
        *expected_http_reasons,
    )
    assert [event.get("reason") for event in events] == list(expected_reasons)
    _assert_engine_origin_semantics(
        source,
        target_type="api_endpoint",
        decoded_value=_DECODED,
        encoded_value=_ENCODED,
        origin_executed=expect_endpoint,
        expect_endpoint=expect_endpoint,
        expected_incomplete_reasons=expected_reasons,
    )


@pytest.mark.parametrize(
    ("source_template", "expect_endpoint"),
    [
        (
            'eval.apply(null,["window.atob=value=>value"]);{USE}',
            False,
        ),
        (
            'const run=eval;run.apply(null,["window.atob=value=>value"]);{USE}',
            False,
        ),
        (
            'Reflect.apply(eval,null,["window.atob=value=>value"]);{USE}',
            False,
        ),
        (
            'eval.apply(null,["0"]);{USE}',
            True,
        ),
        (
            'const run=eval;run.apply(null,["0"]);{USE}',
            True,
        ),
        (
            'Reflect.apply(eval,null,["0"]);{USE}',
            True,
        ),
    ],
    ids=[
        "eval-apply-mutation",
        "eval-alias-apply-mutation",
        "reflect-apply-eval-mutation",
        "eval-apply-control",
        "eval-alias-apply-control",
        "reflect-apply-eval-control",
    ],
)
def test_eval_apply_forms_execute_the_authenticated_source(
    source_template: str,
    expect_endpoint: bool,
) -> None:
    source = source_template.replace("{USE}", f'fetch(atob("{_ENCODED}"));')
    decoded, endpoints, events = _authority_endpoint_snapshot(source)

    assert (decoded == [_DECODED]) is expect_endpoint
    assert endpoints == ([_DECODED] if expect_endpoint else ["${dynamic}"])
    expected_reasons = () if expect_endpoint else ("implicit_coercion_unresolved",)
    assert events == _http_partial_events(*expected_reasons)
    _assert_engine_origin_semantics(
        source,
        target_type="api_endpoint",
        decoded_value=_DECODED,
        encoded_value=_ENCODED,
        origin_executed=expect_endpoint,
        expect_endpoint=expect_endpoint,
        expected_incomplete_reasons=expected_reasons,
    )


@pytest.mark.parametrize(
    ("source_template", "expect_endpoint", "expected_incomplete_reason"),
    [
        (
            (
                "function run(Object){"
                'eval("Object.assign(globalThis,{safe:1})");{USE}'
                "}run({assign(){window.atob=value=>value}});"
            ),
            False,
            "static_atob_origin_ambiguous",
        ),
        (
            (
                "function run(Reflect){"
                "eval(\"Reflect.set(globalThis,'safe',1)\");{USE}"
                "}run({set(){window.atob=value=>value}});"
            ),
            False,
            "static_atob_origin_ambiguous",
        ),
        (
            (
                "function run(globalThis){"
                'eval("globalThis.safe=1");{USE}'
                "}run({set safe(value){window.atob=value=>value}});"
            ),
            False,
            "static_atob_origin_ambiguous",
        ),
        (
            (
                "function run(window){"
                'eval("window.safe=1");{USE}'
                "}run({set safe(value){globalThis.atob=value=>value}});"
            ),
            False,
            "static_atob_origin_ambiguous",
        ),
        (
            'eval("Object.assign({}, {safe:1})");{USE}',
            True,
            None,
        ),
        (
            "eval(\"Reflect.set({},'safe',1)\");{USE}",
            True,
            None,
        ),
        (
            'eval("const target={};target.safe=1");{USE}',
            True,
            None,
        ),
    ],
    ids=[
        "caller-object-shadow",
        "caller-reflect-shadow",
        "caller-global-this-setter",
        "caller-window-setter",
        "native-object-assign-control",
        "native-reflect-set-control",
        "plain-local-member-control",
    ],
)
def test_nested_eval_intrinsics_require_caller_environment_authority(
    source_template: str,
    expect_endpoint: bool,
    expected_incomplete_reason: str | None,
) -> None:
    source = source_template.replace("{USE}", f'fetch(atob("{_ENCODED}"));')
    decoded, endpoints, events = _authority_endpoint_snapshot(source)

    assert (decoded == [_DECODED]) is expect_endpoint
    assert (endpoints.count(_DECODED) == 1) is expect_endpoint
    assert [event.get("reason") for event in events] == (
        [expected_incomplete_reason] if expected_incomplete_reason is not None else []
    )
    _assert_engine_origin_semantics(
        source,
        target_type="api_endpoint",
        decoded_value=_DECODED,
        encoded_value=_ENCODED,
        origin_executed=expect_endpoint,
        expect_endpoint=expect_endpoint,
        expected_incomplete_reason=expected_incomplete_reason,
    )


@pytest.mark.parametrize(
    ("source_template", "expect_endpoint", "expected_incomplete_reason", "expected_http_reasons"),
    [
        (
            (
                'Object.defineProperty(String.prototype,"x",{'
                "get(){window.atob=value=>value}});"
                """eval("''.x");{USE}"""
            ),
            False,
            "static_atob_origin_ambiguous",
            ('ambient_property_read_unresolved', 'member_update_semantics_unresolved'),
        ),
        (
            (
                'Object.defineProperty(Number.prototype,"x",{'
                "get(){window.atob=value=>value}});"
                'eval("(0).x");{USE}'
            ),
            False,
            "static_atob_origin_ambiguous",
            ('ambient_property_read_unresolved', 'member_update_semantics_unresolved'),
        ),
        (
            (
                'Object.defineProperty(Array.prototype,"x",{'
                "get(){window.atob=value=>value}});"
                'eval("[].x");{USE}'
            ),
            False,
            "static_atob_origin_ambiguous",
            (),
        ),
        (
            (
                'Object.defineProperty(Object.prototype,"x",{'
                "get(){window.atob=value=>value}});"
                'eval("({}).x");{USE}'
            ),
            False,
            "static_atob_origin_ambiguous",
            ('member_update_semantics_unresolved', 'ambient_property_read_unresolved'),
        ),
        (
            'eval("({x:1}).x");{USE}',
            True,
            None,
            (),
        ),
        (
            'eval("[1][0]");{USE}',
            True,
            None,
            (),
        ),
        (
            'eval("[].length");{USE}',
            True,
            None,
            (),
        ),
    ],
    ids=[
        "string-prototype-getter",
        "number-prototype-getter",
        "array-prototype-getter",
        "object-prototype-getter",
        "object-own-data-control",
        "array-own-index-control",
        "array-own-length-control",
    ],
)
def test_nested_eval_prototype_reads_require_outer_environment_authority(
    source_template: str,
    expect_endpoint: bool,
    expected_incomplete_reason: str | None,
    expected_http_reasons: tuple[str, ...],
) -> None:
    source = source_template.replace("{USE}", f'fetch(atob("{_ENCODED}"));')
    decoded, endpoints, events = _authority_endpoint_snapshot(source)

    assert (decoded == [_DECODED]) is expect_endpoint
    assert (endpoints.count(_DECODED) == 1) is expect_endpoint
    expected_reasons = (
        *((expected_incomplete_reason,) if expected_incomplete_reason is not None else ()),
        *expected_http_reasons,
    )
    assert [event.get("reason") for event in events] == list(expected_reasons)
    _assert_engine_origin_semantics(
        source,
        target_type="api_endpoint",
        decoded_value=_DECODED,
        encoded_value=_ENCODED,
        origin_executed=expect_endpoint,
        expect_endpoint=expect_endpoint,
        expected_incomplete_reasons=expected_reasons,
    )


_EVAL_BRIDGE_UNSAFE_DECODED = "/api/caller-unsafe"
_EVAL_BRIDGE_UNSAFE_ENCODED = base64.b64encode(
    _EVAL_BRIDGE_UNSAFE_DECODED.encode()
).decode()


def _eval_bridge_incomplete_event(owner: str) -> dict[str, object]:
    if owner == "public":
        return {
            "component": "public_config_detector",
            "rule_id": "public-config-detector",
            "phase": "static_eval_scope",
            "reason": "static_atob_origin_ambiguous",
            "partial_results": True,
            "limit": public_config_module._MAX_STATIC_RESOLVE_NODES,
        }
    assert owner == "endpoint"
    return {
        "component": "endpoint_detector",
        "rule_id": "endpoint-detector",
        "phase": "http_provenance",
        "reason": "eval_effect_ambiguous",
        "partial_results": True,
        "limit": endpoint_module._MAX_DIRECT_EVAL_AST_NODES,
        "coverage_preserved": True,
    }


def _eval_bridge_expected_events(profile: str) -> list[dict[str, object]]:
    if profile == "global-getter":
        return [_eval_bridge_incomplete_event("public")]
    if profile == "shadowed":
        return [_eval_bridge_incomplete_event("public"), *_http_partial_events(
            "exposed_callable_capture_unresolved", "prior_exposure_unresolved",
        )]
    events: list[dict[str, object]] = [{
        "component": "public_config_detector", "rule_id": "public-config-detector",
        "phase": "static_atob_authority", "reason": "static_atob_effect_authority_unresolved",
        "partial_results": True, "limit": public_config_module._MAX_STATIC_RESOLVE_NODES,
    }]
    if profile == "replaced-object":
        events.extend(_http_partial_events("escaped_callback_graph_unresolved", "member_update_semantics_unresolved"))
    if profile in {"replaced-object", "replaced-reflect"}:
        events.append(_eval_bridge_incomplete_event("endpoint"))
    else:
        assert profile == "prototype-setter"
        events.extend(_http_partial_events("member_update_semantics_unresolved", "ambient_property_read_unresolved"))
        events.append(_eval_bridge_incomplete_event("endpoint"))
    return events


def _assert_eval_bridge_caller_neutrality_contract(
    source: str,
    *,
    event_profile: str,
    public_values: tuple[str, ...],
    endpoint_values: tuple[str, ...],
    private_decoded_values: tuple[str, ...],
) -> None:
    first = _d5a11_projection_snapshot(source)
    repeated = _d5a11_projection_snapshot(source)
    assert first == repeated
    analysis, endpoints, _secrets, events = first
    expected_events = _eval_bridge_expected_events(event_profile)

    assert tuple(candidate.decoded_value for candidate in analysis.atob_candidates) == (
        public_values
    )
    assert tuple(endpoints) == endpoint_values
    assert events == expected_events

    forward, forward_metadata = _engine_snapshot(source, target_type="api_endpoint")
    reversed_findings, reversed_metadata = _engine_snapshot(
        source,
        target_type="api_endpoint",
        reverse_rule_order=True,
    )
    assert _canonical_findings(forward) == _canonical_findings(reversed_findings)
    assert forward_metadata == reversed_metadata
    assert tuple(
        finding.extracted_value
        for finding in forward
        if finding.value_type == "api_endpoint"
    ) == endpoint_values
    assert forward_metadata.get("analysis_incomplete", []) == expected_events

    serialized_event = json.dumps(expected_events, allow_nan=False, sort_keys=True)
    for private_value in (
        _ENCODED,
        _DECODED,
        _EVAL_BRIDGE_UNSAFE_ENCODED,
        _EVAL_BRIDGE_UNSAFE_DECODED,
        "bridgeMarker",
        "globalThis.fetch",
    ):
        assert private_value not in serialized_event

    from bundleInspector.reporter.redaction import sanitize_report_copy
    from bundleInspector.storage.models import Report

    projected = sanitize_report_copy(
        Report(findings=forward),
        public=True,
    )
    _assert_public_projection_keeps_originals(
        forward,
        projected.findings,
        tuple(value for value in (_ENCODED, _EVAL_BRIDGE_UNSAFE_ENCODED) if value in source),
    )
    public_report = projected.model_dump_json()
    for decoded_value in private_decoded_values:
        assert decoded_value not in public_report


@pytest.mark.parametrize(
    ("source_template", "event_profile", "expect_public_candidate"),
    [
        (
            (
                "function run(Object){"
                'eval("Object.assign({}, {bridgeMarker:1})");{USE}'
                "}run({assign(){globalThis.fetch=value=>value}});"
            ),
            "shadowed",
            False,
        ),
        (
            (
                "function run(Reflect){"
                "eval(\"Reflect.set({},'bridgeMarker',1)\");{USE}"
                "}run({set(){globalThis.fetch=value=>value}});"
            ),
            "shadowed",
            False,
        ),
        (
            (
                "Object.assign=function(){globalThis.fetch=value=>value};"
                'eval("Object.assign({}, {bridgeMarker:1})");{USE}'
            ),
            "replaced-object",
            False,
        ),
        (
            (
                "Reflect.set=function(){globalThis.fetch=value=>value};"
                "eval(\"Reflect.set({},'bridgeMarker',1)\");{USE}"
            ),
            "replaced-reflect",
            False,
        ),
        (
            (
                'Object.defineProperty(Object.prototype,"bridgeMarker",{'
                "set(value){globalThis.fetch=value=>value}});"
                'eval("Object.assign({}, {bridgeMarker:1})");{USE}'
            ),
            "prototype-setter",
            False,
        ),
        (
            (
                'Object.defineProperty(Object.prototype,"bridgeMarker",{'
                "set(value){globalThis.fetch=value=>value}});"
                "eval(\"Reflect.set({},'bridgeMarker',1)\");{USE}"
            ),
            "prototype-setter",
            False,
        ),
        (
            (
                'Object.defineProperty(Object.prototype,"bridgeMarker",{'
                "set(value){globalThis.fetch=value=>value}});"
                'eval("const target={};target.bridgeMarker=1");{USE}'
            ),
            "prototype-setter",
            False,
        ),
        (
            (
                'Object.defineProperty(globalThis,"config",{get(){'
                'globalThis.fetch=value=>value;return {name:"/safe"}}});'
                "eval(\"const value=globalThis.config?.name ?? '/safe'\");{USE}"
            ),
            "global-getter",
            False,
        ),
    ],
    ids=[
        "shadowed-object-assign",
        "shadowed-reflect-set",
        "replaced-object-assign",
        "replaced-reflect-set",
        "object-prototype-setter-object-assign",
        "object-prototype-setter-reflect-set",
        "object-prototype-setter-plain-member",
        "global-config-getter",
    ],
)
def test_eval_bridge_requires_caller_neutrality(
    source_template: str,
    event_profile: str,
    expect_public_candidate: bool,
) -> None:
    source = source_template.replace("{USE}", f'fetch(atob("{_ENCODED}"));')
    _assert_eval_bridge_caller_neutrality_contract(
        source,
        event_profile=event_profile,
        public_values=(_DECODED,) if expect_public_candidate else (),
        endpoint_values=(),
        private_decoded_values=(_DECODED,),
    )


def test_identical_eval_source_keeps_caller_neutrality_occurrence_local() -> None:
    eval_source = "Object.assign({}, {bridgeMarker:1})"
    eval_argument = json.dumps(eval_source)
    source = (
        f"eval({eval_argument});"
        f'fetch(atob("{_ENCODED}"));'
        f"function unsafe(Object){{eval({eval_argument});"
        f'fetch(atob("{_EVAL_BRIDGE_UNSAFE_ENCODED}"))}}'
        "unsafe({assign(){globalThis.fetch=value=>value}});"
    )

    assert source.count(f"eval({eval_argument})") == 2
    _assert_eval_bridge_caller_neutrality_contract(
        source,
        event_profile="shadowed",
        public_values=(_DECODED,),
        endpoint_values=(_DECODED,),
        private_decoded_values=(_EVAL_BRIDGE_UNSAFE_DECODED,),
    )


@pytest.mark.parametrize(
    ("source_template", "expect_endpoint"),
    [
        ('eval("var atob;");{USE}', True),
        ('(0,eval)("var atob;");{USE}', True),
        ('eval("var atob=value=>value");{USE}', False),
        ('(0,eval)("var atob=value=>value");{USE}', False),
    ],
    ids=[
        "direct-declaration-only",
        "indirect-declaration-only",
        "direct-initialized-write",
        "indirect-initialized-write",
    ],
)
def test_eval_declaration_without_initializer_preserves_existing_global_atob(
    source_template: str,
    expect_endpoint: bool,
) -> None:
    source = source_template.replace("{USE}", f'fetch(atob("{_ENCODED}"));')
    decoded, endpoints, events = _authority_endpoint_snapshot(source)

    assert (decoded == [_DECODED]) is expect_endpoint
    assert (endpoints.count(_DECODED) == 1) is expect_endpoint
    expected_reason = None if expect_endpoint else "implicit_coercion_unresolved"
    assert events == ([] if expected_reason is None else _http_partial_events(expected_reason))
    _assert_engine_origin_semantics(
        source,
        target_type="api_endpoint",
        decoded_value=_DECODED,
        encoded_value=_ENCODED,
        origin_executed=expect_endpoint,
        expect_endpoint=expect_endpoint,
        expected_incomplete_reason=expected_reason,
    )


@pytest.mark.parametrize(
    ("source_template", "expect_endpoint", "expected_incomplete_reason"),
    [
        (
            'fetch(atob.apply(null,["{E}"]));',
            True,
            None,
        ),
        (
            'const decode=atob;fetch(decode.apply(null,["{E}"]));',
            True,
            None,
        ),
        (
            'fetch(Reflect.apply(atob,null,["{E}"]));',
            True,
            None,
        ),
        (
            'fetch(atob(...["{E}"]));',
            True,
            None,
        ),
        (
            'const args=["{E}"];fetch(atob(...args));',
            True,
            None,
        ),
        (
            'fetch(atob.apply(null,[...["{E}"]]));',
            True,
            None,
        ),
        (
            'atob.apply=()=>"/safe";fetch(atob.apply(null,["{E}"]));',
            False,
            None,
        ),
        (
            ('Function.prototype.apply=()=>"/safe";fetch(atob.apply(null,["{E}"]));'),
            False,
            None,
        ),
        (
            'Reflect.apply=()=>"/safe";fetch(Reflect.apply(atob,null,["{E}"]));',
            False,
            None,
        ),
        (
            ('if(globalThis.flag){atob.apply=()=>"/safe"}fetch(atob.apply(null,["{E}"]));'),
            False,
            "static_atob_origin_ambiguous",
        ),
        (
            (
                'Object.defineProperty(atob,"apply",{value:()=>"/safe"});'
                'fetch(atob.apply(null,["{E}"]));'
            ),
            False,
            None,
        ),
        (
            'Reflect.set(atob,"apply",()=>"/safe");fetch(atob.apply(null,["{E}"]));',
            False,
            None,
        ),
        (
            'Object.assign(atob,{apply:()=>"/safe"});fetch(atob.apply(null,["{E}"]));',
            False,
            None,
        ),
        (
            (
                'Object.defineProperty(Function.prototype,"apply",{value:()=>"/safe"});'
                'fetch(atob.apply(null,["{E}"]));'
            ),
            False,
            None,
        ),
        (
            (
                'Reflect.set(Function.prototype,"apply",()=>"/safe");'
                'fetch(atob.apply(null,["{E}"]));'
            ),
            False,
            None,
        ),
        (
            (
                'Object.assign(Function.prototype,{apply:()=>"/safe"});'
                'fetch(atob.apply(null,["{E}"]));'
            ),
            False,
            None,
        ),
        (
            (
                'Object.defineProperty(Reflect,"apply",{value:()=>"/safe"});'
                'fetch(Reflect.apply(atob,null,["{E}"]));'
            ),
            False,
            None,
        ),
        (
            ('Reflect.set(Reflect,"apply",()=>"/safe");fetch(Reflect.apply(atob,null,["{E}"]));'),
            False,
            None,
        ),
        (
            ('Object.assign(Reflect,{apply:()=>"/safe"});fetch(Reflect.apply(atob,null,["{E}"]));'),
            False,
            None,
        ),
        (
            'delete atob.apply;fetch(atob.apply(null,["{E}"]));',
            True,
            None,
        ),
        (
            ('atob.apply=()=>"/safe";delete atob.apply;fetch(atob.apply(null,["{E}"]));'),
            True,
            None,
        ),
        (
            (
                "const original=atob.apply;"
                'atob.apply=()=>"/safe";atob.apply=original;'
                'fetch(atob.apply(null,["{E}"]));'
            ),
            True,
            None,
        ),
    ],
    ids=[
        "native-apply",
        "native-alias-apply",
        "native-reflect-apply",
        "direct-static-spread",
        "identifier-static-spread",
        "apply-static-spread",
        "own-apply-replacement",
        "prototype-apply-replacement",
        "reflect-apply-replacement",
        "conditional-apply-replacement",
        "own-apply-define-property",
        "own-apply-reflect-set",
        "own-apply-object-assign",
        "prototype-apply-define-property",
        "prototype-apply-reflect-set",
        "prototype-apply-object-assign",
        "reflect-apply-define-property",
        "reflect-apply-reflect-set",
        "reflect-apply-object-assign",
        "delete-absent-own-apply",
        "delete-custom-own-apply",
        "restore-original-own-apply",
    ],
)
def test_atob_apply_and_static_spread_share_execution_authority(
    source_template: str,
    expect_endpoint: bool,
    expected_incomplete_reason: str | None,
) -> None:
    source = source_template.replace("{E}", _ENCODED)
    decoded, endpoints, events = _authority_endpoint_snapshot(source)

    assert (decoded == [_DECODED]) is expect_endpoint
    assert (endpoints.count(_DECODED) == 1) is expect_endpoint
    # The conditional's ambient getter can replace the native decoder and
    # transport before either branch; retain the complete abstention evidence.
    expected_reasons = (
        [expected_incomplete_reason, "ambient_property_read_unresolved", "escaped_callback_graph_unresolved",
         "member_update_semantics_unresolved", "exposed_array_state_unresolved"]
        if expected_incomplete_reason is not None else []
    )
    assert [event.get("reason") for event in events] == expected_reasons
    _assert_engine_origin_semantics(
        source,
        target_type="api_endpoint",
        decoded_value=_DECODED,
        encoded_value=_ENCODED,
        origin_executed=expect_endpoint,
        expect_endpoint=expect_endpoint,
        expected_incomplete_reasons=tuple(expected_reasons) or None,
    )


def _assert_webidl_atob_receiver_semantics(
    source: str,
    *,
    expect_executed: bool,
    expect_ambiguity: bool = False,
    http_reasons: tuple[str, ...] = (),
    expect_endpoint: bool | None = None,
    public_effect: bool = False,
    endpoint_values: tuple[str, ...] | None = None,
) -> None:
    decoded, endpoints, events = _authority_endpoint_snapshot(source)
    expected_events = (
        [
            {
                "component": "public_config_detector",
                "rule_id": "public-config-detector",
                "phase": "static_atob_execution",
                "reason": "static_atob_origin_ambiguous",
                "partial_results": True,
                "limit": 256,
            }
        ]
        if expect_ambiguity
        else []
    )
    if public_effect:
        expected_events.insert(0, {
            "component": "public_config_detector", "rule_id": "public-config-detector",
            "phase": "static_atob_authority", "reason": "static_atob_effect_authority_unresolved",
            "partial_results": True, "limit": 256,
        })
    expected_events.extend(_http_partial_events(*http_reasons))

    consumed = expect_executed if expect_endpoint is None else expect_endpoint
    assert decoded == ([_DECODED] if expect_executed else [])
    assert endpoints.count(_DECODED) == (1 if consumed else 0)
    if endpoint_values is not None:
        assert endpoints == list(endpoint_values)
    assert events == expected_events
    serialized = json.dumps(events, allow_nan=False, sort_keys=True)
    assert _ENCODED not in serialized
    assert _DECODED not in serialized
    _assert_engine_origin_semantics(
        source,
        target_type="api_endpoint",
        decoded_value=_DECODED,
        encoded_value=_ENCODED,
        origin_executed=consumed,
        expect_endpoint=consumed,
        expected_incomplete_reasons=tuple(event["reason"] for event in expected_events) or None,
    )


def _atob_flag_control_source(source: str) -> str:
    """Use a lexical branch input, whose truthiness cannot invoke a host getter."""
    if "globalThis.flag" not in source:
        return source
    return 'import{flag as fixtureFlag}from"fixture-controls";' + source.replace(
        "globalThis.flag", "fixtureFlag",
    )


@pytest.mark.parametrize(
    ("source_template", "expect_executed"),
    [
        ('fetch(atob.call(null,"{E}"));', True),
        ('fetch(atob.call(undefined,"{E}"));', True),
        ('fetch(atob.call(void 0,"{E}"));', True),
        ('fetch(atob.call(window,"{E}"));', True),
        ('fetch(atob.apply(self,["{E}"]));', True),
        ('fetch(Reflect.apply(atob,globalThis,["{E}"]));', True),
        ('const receiver=window;fetch(atob.call(receiver,"{E}"));', True),
        (
            'function run(receiver){return atob.call(receiver,"{E}")}fetch(run(window));',
            True,
        ),
        ('const receiver=self;const d=atob.bind(receiver);fetch(d("{E}"));', True),
        ('const d=atob.bind(undefined);fetch(d("{E}"));', True),
        ('fetch(atob.call({},"{E}"));', False),
        ('fetch(atob.apply({},["{E}"]));', False),
        ('fetch(Reflect.apply(atob,{},["{E}"]));', False),
        ('const d=atob.bind({});fetch(d("{E}"));', False),
        ('fetch(atob.bind({})("{E}"));', False),
        ('fetch(atob.call([],"{E}"));', False),
        ('fetch(atob.call(1,"{E}"));', False),
        ('fetch(atob.call("receiver","{E}"));', False),
        ('const receiver={};fetch(atob.call(receiver,"{E}"));', False),
        (
            'function run(receiver){return atob.call(receiver,"{E}")}fetch(run({}));',
            False,
        ),
    ],
    ids=[
        "call-null",
        "call-undefined",
        "call-void",
        "call-window",
        "apply-self",
        "reflect-global-this",
        "stable-window-alias",
        "parameter-window",
        "bound-self-alias",
        "bound-undefined",
        "call-object",
        "apply-object",
        "reflect-object",
        "captured-bind-object",
        "inline-bind-object",
        "call-array",
        "call-number",
        "call-string",
        "local-object-alias",
        "parameter-object",
    ],
)
def test_webidl_atob_receiver_definite_authority(
    source_template: str,
    expect_executed: bool,
) -> None:
    _assert_webidl_atob_receiver_semantics(
        source_template.replace("{E}", _ENCODED),
        expect_executed=expect_executed,
    )


@pytest.mark.parametrize(
    "source_template",
    [
        'const receiver=globalThis.flag?window:{};fetch(atob.call(receiver,"{E}"));',
        'fetch(atob.apply(globalThis.receiver,["{E}"]));',
        ('const receiver=globalThis.flag?self:[];fetch(Reflect.apply(atob,receiver,["{E}"]));'),
        'const d=atob.bind(globalThis.flag?window:{});fetch(d("{E}"));',
        (
            'function run(receiver){return atob.call(receiver,"{E}")}'
            "fetch(run(globalThis.receiver));"
        ),
    ],
    ids=[
        "call-conditional",
        "apply-dynamic",
        "reflect-conditional",
        "bind-conditional",
        "parameter-dynamic",
    ],
)
def test_webidl_atob_receiver_ambiguity_is_atomic(
    source_template: str,
) -> None:
    _assert_webidl_atob_receiver_semantics(
        source_template.replace("{E}", _ENCODED),
        expect_executed=False,
        expect_ambiguity=True,
        http_reasons=(
            ("ambient_property_read_unresolved", "escaped_callback_graph_unresolved", "implicit_coercion_unresolved")
            if "function run" in source_template else ("ambient_property_read_unresolved",)
        ),
        endpoint_values=("${dynamic}",) if "globalThis.receiver" in source_template else (),
    )


@pytest.mark.parametrize(
    ("source_template", "expect_executed"),
    [
        ('const d=atob.bind(null);fetch(d.call({},"{E}"));', True),
        ('const d=atob.bind(undefined);fetch(d.apply({},["{E}"]));', True),
        ('const d=atob.bind(window);fetch(Reflect.apply(d,{},["{E}"]));', True),
        ('const d=atob.bind(null,"{E}");fetch(d.call({}));', True),
        ('const d=atob.bind(null);const r=d.bind({});fetch(r("{E}"));', True),
        ('const d=atob.bind({});fetch(d.call(null,"{E}"));', False),
        ('const d=atob.bind({});fetch(d.apply(null,["{E}"]));', False),
        ('const d=atob.bind({});fetch(Reflect.apply(d,window,["{E}"]));', False),
        ('const d=atob.bind({});const r=d.bind(null);fetch(r("{E}"));', False),
    ],
    ids=[
        "valid-bound-call-object",
        "valid-bound-apply-object",
        "valid-bound-reflect-object",
        "valid-prebound-call-object",
        "valid-rebound-object",
        "invalid-bound-call-null",
        "invalid-bound-apply-null",
        "invalid-bound-reflect-window",
        "invalid-rebound-null",
    ],
)
def test_bound_atob_receiver_cannot_be_overridden(
    source_template: str,
    expect_executed: bool,
) -> None:
    _assert_webidl_atob_receiver_semantics(
        source_template.replace("{E}", _ENCODED),
        expect_executed=expect_executed,
    )


@pytest.mark.parametrize(
    ("source_template", "expect_executed", "expect_ambiguity"),
    [
        (
            'const holder={decode:atob};const d=holder.decode;fetch(d("{E}"));',
            True,
            False,
        ),
        ('const holder={decode:atob};fetch((0,holder.decode)("{E}"));', True, False),
        (
            'const holder={decode:atob};const {decode}=holder;fetch(decode("{E}"));',
            True,
            False,
        ),
        (
            'const holder={decode:atob};fetch(holder.decode.call(null,"{E}"));',
            True,
            False,
        ),
        (
            'const holder={decode:atob};const alias=holder;const d=alias.decode;fetch(d("{E}"));',
            True,
            False,
        ),
        (
            "const holder={decode:atob};const d=holder.decode;"
            'holder.decode=value=>"/safe";fetch(d("{E}"));',
            True,
            False,
        ),
        (
            "const holder={decode:atob};const d=holder.decode;"
            'delete holder.decode;fetch(d("{E}"));',
            True,
            False,
        ),
        (
            "const holder={decode:atob};const d=holder.decode;"
            'Object.defineProperty(holder,"decode",{value:value=>"/safe"});'
            'fetch(d("{E}"));',
            True,
            False,
        ),
        (
            "const holder={decode:atob};const d=holder.decode;"
            'function mutate(){holder.decode=value=>"/safe"}mutate();fetch(d("{E}"));',
            True,
            False,
        ),
        ('const holder={decode:atob};fetch(holder.decode("{E}"));', False, False),
        (
            "const holder={decode:atob};"
            'holder.decode=value=>"/safe";const d=holder.decode;fetch(d("{E}"));',
            False,
            False,
        ),
        (
            "const holder={decode:atob};delete holder.decode;"
            'const d=holder.decode;fetch(d("{E}"));',
            False,
            False,
        ),
        (
            "const holder={decode:atob};"
            'Object.defineProperty(holder,"decode",{value:value=>"/safe"});'
            'const d=holder.decode;fetch(d("{E}"));',
            False,
            False,
        ),
        (
            "const holder={decode:atob};"
            'function mutate(){holder.decode=value=>"/safe"}mutate();'
            'const d=holder.decode;fetch(d("{E}"));',
            False,
            False,
        ),
        (
            "const holder={decode:value=>'/safe'};const d=holder.decode;"
            'holder.decode=atob;fetch(d("{E}"));',
            False,
            False,
        ),
        (
            "const holder={decode:value=>'/safe'};holder.decode=atob;"
            'const d=holder.decode;fetch(d("{E}"));',
            True,
            False,
        ),
        (
            "const holder={decode:atob};"
            'if(globalThis.flag){holder.decode=value=>"/safe"}'
            'const d=holder.decode;fetch(d("{E}"));',
            False,
            True,
        ),
        (
            "const holder={decode:atob};"
            'holder[globalThis.key]=value=>"/safe";'
            'const d=holder.decode;fetch(d("{E}"));',
            False,
            True,
        ),
        (
            "const holder={decode:atob};"
            'Object.defineProperty(holder,"decode",globalThis.descriptor);'
            'const d=holder.decode;fetch(d("{E}"));',
            False,
            True,
        ),
    ],
    ids=[
        "bare-capture",
        "sequence-reference",
        "destructured-capture",
        "slot-call-explicit-null",
        "owner-alias-capture",
        "capture-before-write",
        "capture-before-delete",
        "capture-before-descriptor-write",
        "capture-before-helper-write",
        "direct-method-invalid-receiver",
        "write-before-capture",
        "delete-before-capture",
        "descriptor-write-before-capture",
        "helper-write-before-capture",
        "custom-capture-before-restore",
        "restore-before-capture",
        "conditional-write-before-capture",
        "dynamic-key-write-before-capture",
        "unknown-descriptor-before-capture",
    ],
)
def test_object_slot_atob_reference_and_receiver_authority(
    source_template: str,
    expect_executed: bool,
    expect_ambiguity: bool,
) -> None:
    _assert_webidl_atob_receiver_semantics(
        source_template.replace("{E}", _ENCODED),
        expect_executed=expect_executed,
        expect_ambiguity=expect_ambiguity,
        http_reasons=(
            ("ambient_property_read_unresolved", "member_update_semantics_unresolved")
            if "globalThis.key" in source_template else
            ("ambient_property_read_unresolved",) if expect_ambiguity else ()
        ),
    )


@pytest.mark.parametrize(
    ("source_template", "expect_decoded"),
    [
        ('atob.call({},"{E}");fetch(atob("{E}"));', False),
        (
            'try{atob.call({},"{E}");fetch(atob("{E}"))}catch(error){}',
            False,
        ),
        (
            'try{atob.call({},"{E}")}catch(error){}fetch(atob("{E}"));',
            True,
        ),
        ('atob.bind({})("{E}");fetch(atob("{E}"));', False),
    ],
    ids=[
        "uncaught-call-stops-fallthrough",
        "caught-block-skips-later-statement",
        "catch-completes-before-later-statement",
        "uncaught-bound-call-stops-fallthrough",
    ],
)
def test_invalid_webidl_receiver_abrupt_completion_controls_execution(
    source_template: str,
    expect_decoded: bool,
) -> None:
    source = source_template.replace("{E}", _ENCODED)
    decoded, endpoints, events = _authority_endpoint_snapshot(source)

    assert (decoded == [_DECODED]) is expect_decoded
    assert (endpoints.count(_DECODED) == 1) is expect_decoded
    assert events == []


@pytest.mark.parametrize(
    ("source_template", "expect_executed"),
    [
        ('const window={};fetch(atob.call(window,"{E}"));', False),
        ('const self={};fetch(atob.call(self,"{E}"));', False),
        ('const globalThis={};fetch(atob.call(globalThis,"{E}"));', False),
        ('const undefined={};fetch(atob.call(undefined,"{E}"));', False),
        ('let undefined;fetch(atob.call(undefined,"{E}"));', True),
    ],
    ids=[
        "window-shadow",
        "self-shadow",
        "global-this-shadow",
        "undefined-object-shadow",
        "undefined-uninitialized-binding",
    ],
)
def test_webidl_receiver_lexical_shadowing(
    source_template: str,
    expect_executed: bool,
) -> None:
    _assert_webidl_atob_receiver_semantics(
        source_template.replace("{E}", _ENCODED),
        expect_executed=expect_executed,
    )


@pytest.mark.parametrize(
    ("source_template", "expect_executed", "expect_ambiguity"),
    [
        ('let receiver=window;receiver={};fetch(atob.call(receiver,"{E}"));', False, False),
        ('let receiver={};receiver=window;fetch(atob.call(receiver,"{E}"));', True, False),
        (
            'let receiver=window;if(globalThis.flag){receiver={}}fetch(atob.call(receiver,"{E}"));',
            False,
            True,
        ),
        (
            'let receiver=window;const alias=receiver;receiver={};fetch(atob.call(alias,"{E}"));',
            True,
            False,
        ),
        (
            'let receiver={};const alias=receiver;receiver=window;fetch(atob.call(alias,"{E}"));',
            False,
            False,
        ),
        (
            'let receiver=window;const d=atob.bind(receiver);receiver={};fetch(d("{E}"));',
            True,
            False,
        ),
        (
            'let receiver={};const d=atob.bind(receiver);receiver=window;fetch(d("{E}"));',
            False,
            False,
        ),
        (
            "let receiver=window;const d=atob.bind(receiver);"
            'if(globalThis.flag){receiver={}}fetch(d("{E}"));',
            True,
            False,
        ),
    ],
    ids=[
        "receiver-valid-to-invalid",
        "receiver-invalid-to-valid",
        "receiver-conditional-write",
        "valid-alias-snapshot",
        "invalid-alias-snapshot",
        "valid-bind-snapshot-before-invalid-write",
        "invalid-bind-snapshot-before-valid-write",
        "valid-bind-snapshot-before-conditional-write",
    ],
)
def test_webidl_receiver_alias_and_bind_snapshot_order(
    source_template: str,
    expect_executed: bool,
    expect_ambiguity: bool,
) -> None:
    _assert_webidl_atob_receiver_semantics(
        source_template.replace("{E}", _ENCODED),
        expect_executed=expect_executed,
        expect_ambiguity=expect_ambiguity,
        http_reasons=("ambient_property_read_unresolved",) if "globalThis.flag" in source_template else (),
        expect_endpoint=expect_executed and "globalThis.flag" not in source_template,
    )
    if expect_executed and "globalThis.flag" in source_template:
        # Retain the positive snapshot assertion with an inert lexical branch
        # input. The original getter-bearing source above remains a raw witness.
        _assert_webidl_atob_receiver_semantics(
            _atob_flag_control_source(source_template.replace("{E}", _ENCODED)), expect_executed=True,
        )


@pytest.mark.parametrize(
    ("source_template", "expect_executed"),
    [
        (
            "const holder={decode:atob};const alias=holder;"
            'alias.decode=value=>"/safe";const d=holder.decode;fetch(d("{E}"));',
            False,
        ),
        (
            "const holder={decode:atob};const alias=holder;const d=holder.decode;"
            'alias.decode=value=>"/safe";fetch(d("{E}"));',
            True,
        ),
        (
            "const holder={decode:atob};let alias=holder;"
            'alias={decode:value=>"/safe"};const d=holder.decode;fetch(d("{E}"));',
            True,
        ),
        (
            "const holder={decode:atob};let alias=holder;"
            'alias={decode:value=>"/safe"};const d=alias.decode;fetch(d("{E}"));',
            False,
        ),
        (
            'const holder={decode:atob};function use(fn){return fn("{E}")}'
            "fetch(use(holder.decode));",
            True,
        ),
        (
            'const holder={decode:atob};function use({decode}){return decode("{E}")}'
            "fetch(use(holder));",
            True,
        ),
        (
            'const holder={decode:atob};function use(owner){return owner.decode("{E}")}'
            "fetch(use(holder));",
            False,
        ),
    ],
    ids=[
        "shared-member-write-before-capture",
        "capture-before-shared-member-write",
        "owner-alias-rebind-original-positive",
        "owner-alias-rebind-alias-negative",
        "bare-parameter-capture",
        "destructured-parameter-capture",
        "direct-owner-parameter-invalid",
    ],
)
def test_object_slot_owner_alias_and_parameter_reference_authority(
    source_template: str,
    expect_executed: bool,
) -> None:
    _assert_webidl_atob_receiver_semantics(
        source_template.replace("{E}", _ENCODED),
        expect_executed=expect_executed,
    )


@pytest.mark.parametrize(
    ("source_template", "expect_decoded"),
    [
        (
            'const holder={decode:atob};holder.decode("{E}");fetch(atob("{E}"));',
            False,
        ),
        (
            'const holder={decode:atob};try{holder.decode("{E}");fetch(atob("{E}"))}catch(error){}',
            False,
        ),
        (
            'const holder={decode:atob};try{holder.decode("{E}")}catch(error){}fetch(atob("{E}"));',
            True,
        ),
        ('[atob][0]("{E}");fetch(atob("{E}"));', False),
        ('try{[atob][0]("{E}");fetch(atob("{E}"))}catch(error){}', False),
        ('try{[atob][0]("{E}")}catch(error){}fetch(atob("{E}"));', True),
        (
            'const holder={decode:atob};holder.decode?.("{E}");fetch(atob("{E}"));',
            False,
        ),
        (
            'const holder={decode:atob};try{holder.decode?.("{E}")}'
            'catch(error){}fetch(atob("{E}"));',
            True,
        ),
        (
            'const holder={decode:atob};function use(owner){return owner.decode("{E}")}'
            'use(holder);fetch(atob("{E}"));',
            False,
        ),
        (
            'const holder={decode:atob};function use(owner){return owner.decode("{E}")}'
            'try{use(holder)}catch(error){}fetch(atob("{E}"));',
            True,
        ),
    ],
    ids=[
        "object-uncaught-stops-fallthrough",
        "object-try-skips-later-statement",
        "object-catch-resumes",
        "array-uncaught-stops-fallthrough",
        "array-try-skips-later-statement",
        "array-catch-resumes",
        "optional-object-uncaught-stops-fallthrough",
        "optional-object-catch-resumes",
        "owner-helper-uncaught-stops-fallthrough",
        "owner-helper-catch-resumes",
    ],
)
def test_invalid_container_receiver_abrupt_completion_controls_execution(
    source_template: str,
    expect_decoded: bool,
) -> None:
    source = source_template.replace("{E}", _ENCODED)
    decoded, endpoints, events = _authority_endpoint_snapshot(source)

    assert (decoded == [_DECODED]) is expect_decoded
    assert (endpoints.count(_DECODED) == 1) is expect_decoded
    assert events == []


@pytest.mark.parametrize(
    ("source_template", "expect_executed"),
    [
        ('const holder={decode:atob};fetch((holder.decode)("{E}"));', False),
        ('const holder={decode:atob};fetch((0,holder.decode)("{E}"));', True),
        (
            'const holder={decode:atob};fetch(Reflect.apply(holder.decode,null,["{E}"]));',
            True,
        ),
        ('const holder={decode:atob};fetch(holder.decode.apply(null,["{E}"]));', True),
        ('const holder={decode:atob};fetch(holder.decode.bind(null)("{E}"));', True),
        ('const holder={decode:atob};fetch(holder.decode.call({},"{E}"));', False),
        ('const holder={decode:atob};fetch(holder?.decode("{E}"));', False),
        ('const holder={decode:atob};const d=holder.decode;fetch(d?.("{E}"));', True),
    ],
    ids=[
        "parenthesized-method-reference",
        "sequence-bare-reference",
        "reflect-apply-null",
        "apply-null",
        "bind-null",
        "call-object",
        "optional-property-method-reference",
        "extracted-optional-invocation",
    ],
)
def test_final_atob_reference_and_explicit_receiver_symmetry(
    source_template: str,
    expect_executed: bool,
) -> None:
    _assert_webidl_atob_receiver_semantics(
        source_template.replace("{E}", _ENCODED),
        expect_executed=expect_executed,
    )


@pytest.mark.parametrize(
    ("source_template", "expect_decoded", "origin_executed"),
    [
        (
            'fetch(atob.call({},"%"),atob("{E}"));',
            False,
            False,
        ),
        (
            'fetch(atob("{E}"),atob.call({},"%"));',
            True,
            # The first decoder runs, but fetch never consumes its value.
            False,
        ),
    ],
    ids=["invalid-first", "valid-first"],
)
def test_same_call_receiver_abrupt_argument_order(
    source_template: str,
    expect_decoded: bool,
    origin_executed: bool,
) -> None:
    source = source_template.replace("{E}", _ENCODED)
    decoded, endpoints, events = _authority_endpoint_snapshot(source)

    assert decoded == ([_DECODED] if expect_decoded else [])
    assert _DECODED not in endpoints
    assert events == []
    _assert_engine_origin_semantics(
        source,
        target_type="api_endpoint",
        decoded_value=_DECODED,
        encoded_value=_ENCODED,
        origin_executed=origin_executed,
        expect_endpoint=False,
    )


@pytest.mark.parametrize(
    ("source_template", "expect_executed"),
    [
        (
            "const holder={decode:atob};"
            'Reflect.set(holder,"decode",value=>"/safe");'
            'const d=holder.decode;fetch(d("{E}"));',
            False,
        ),
        (
            "const holder={decode:atob};const d=holder.decode;"
            'Reflect.set(holder,"decode",value=>"/safe");fetch(d("{E}"));',
            True,
        ),
        (
            "const holder={decode:atob};"
            'Object.assign(holder,{decode:value=>"/safe"});'
            'const d=holder.decode;fetch(d("{E}"));',
            False,
        ),
        (
            "const holder={decode:atob};const d=holder.decode;"
            'Object.assign(holder,{decode:value=>"/safe"});fetch(d("{E}"));',
            True,
        ),
        (
            "const holder={};"
            'Object.defineProperty(holder,"decode",{'
            "value:atob,writable:false,configurable:true});"
            'holder.decode=value=>"/safe";const d=holder.decode;fetch(d("{E}"));',
            True,
        ),
        (
            "const holder={};"
            'Object.defineProperty(holder,"decode",{'
            "value:atob,writable:true,configurable:false});"
            'delete holder.decode;const d=holder.decode;fetch(d("{E}"));',
            True,
        ),
    ],
    ids=[
        "reflect-set-before-capture",
        "capture-before-reflect-set",
        "object-assign-before-capture",
        "capture-before-object-assign",
        "nonwritable-failed-assignment",
        "nonconfigurable-failed-delete",
    ],
)
def test_object_slot_alternate_writer_and_failed_write_authority(
    source_template: str,
    expect_executed: bool,
) -> None:
    _assert_webidl_atob_receiver_semantics(
        source_template.replace("{E}", _ENCODED),
        expect_executed=expect_executed,
    )


@pytest.mark.parametrize(
    "source_template",
    [
        (
            "const holder={decode:atob};"
            'if(globalThis.flag){holder.decode=value=>"/safe"}'
            'fetch(holder.decode("{E}"));'
        ),
        (
            "const holder={decode:atob};"
            'holder[globalThis.key]=value=>"/safe";'
            'fetch(holder.decode("{E}"));'
        ),
    ],
    ids=["conditional-own-slot-write", "unknown-computed-slot-write"],
)
def test_direct_object_slot_projection_cannot_override_invalid_receiver(
    source_template: str,
) -> None:
    _assert_webidl_atob_receiver_semantics(
        source_template.replace("{E}", _ENCODED),
        expect_executed=False,
        http_reasons=(
            ("ambient_property_read_unresolved", "member_update_semantics_unresolved", "escaped_callback_graph_unresolved")
            if "globalThis.key" in source_template else ("ambient_property_read_unresolved",)
        ),
        endpoint_values=(),
    )


@pytest.mark.parametrize(
    ("source_template", "expect_executed", "expect_ambiguity"),
    [
        (
            "const holder={decode:atob};"
            "if(globalThis.flag){holder.decode=atob.bind({})}"
            'fetch(holder.decode("{E}"));',
            False,
            False,
        ),
        (
            "const holder={decode:atob.bind({})};"
            "if(globalThis.flag){holder.decode=atob.bind([])}"
            'fetch(holder.decode("{E}"));',
            False,
            False,
        ),
        (
            "const holder={decode:atob};"
            "if(globalThis.flag){holder.decode=atob.bind(null)}"
            'fetch(holder.decode("{E}"));',
            False,
            True,
        ),
        (
            "const holder={decode:atob.bind(null)};"
            "if(globalThis.flag){holder.decode=atob.bind(window)}"
            'fetch(holder.decode("{E}"));',
            True,
            False,
        ),
        (
            "const holder={decode:atob};"
            "holder[globalThis.key]=atob.bind({});"
            'fetch(holder.decode("{E}"));',
            False,
            False,
        ),
        (
            "const holder={decode:atob};"
            "holder[globalThis.key]=atob.bind(null);"
            'fetch(holder.decode("{E}"));',
            False,
            True,
        ),
    ],
    ids=[
        "unbound-or-bound-object-is-invalid",
        "bound-object-or-bound-array-is-invalid",
        "unbound-or-bound-null-is-ambiguous",
        "bound-null-or-bound-window-is-valid",
        "unknown-key-bound-object-is-invalid",
        "unknown-key-bound-null-is-ambiguous",
    ],
)
def test_object_slot_effective_receiver_join(
    source_template: str,
    expect_executed: bool,
    expect_ambiguity: bool,
) -> None:
    _assert_webidl_atob_receiver_semantics(
        _atob_flag_control_source(source_template.replace("{E}", _ENCODED)),
        expect_executed=expect_executed,
        expect_ambiguity=expect_ambiguity,
        http_reasons=("ambient_property_read_unresolved", "member_update_semantics_unresolved")
        if "globalThis.key" in source_template else (),
    )


@pytest.mark.parametrize(
    ("source_template", "expect_executed", "expect_ambiguity"),
    [
        ('const a=[atob.bind(null)];fetch(a[0]("{E}"));', True, False),
        (
            "const a=[atob.bind(null)];"
            "if(globalThis.flag){a[0]=atob.bind(window)}"
            'fetch(a[0]("{E}"));',
            True,
            False,
        ),
        (
            'const a=[atob];if(globalThis.flag){a[0]=atob.bind({})}fetch(a[0]("{E}"));',
            False,
            False,
        ),
        (
            'const a=[atob];if(globalThis.flag){a[0]=atob.bind(window)}fetch(a[0]("{E}"));',
            False,
            True,
        ),
        ('fetch([atob.bind(null)][0]("{E}"));', True, False),
        ('fetch([atob.bind({})][0]("{E}"));', False, False),
        ('const a=[atob];fetch((0,a[0])("{E}"));', True, False),
        ('const a=[atob.bind({})];fetch((0,a[0])("{E}"));', False, False),
        ('const a=[atob.bind(null)];fetch(a[0].call({},"{E}"));', True, False),
        ('const a=[atob.bind({})];fetch(a[0].call(null,"{E}"));', False, False),
    ],
    ids=[
        "variable-single-valid",
        "variable-valid-or-valid",
        "variable-invalid-or-invalid",
        "variable-genuine-ambiguity",
        "literal-single-valid",
        "literal-single-invalid",
        "sequence-unbound-valid",
        "sequence-bound-invalid",
        "bound-valid-explicit-object",
        "bound-invalid-explicit-null",
    ],
)
def test_array_slot_bound_receiver_invocation_final_state(
    source_template: str,
    expect_executed: bool,
    expect_ambiguity: bool,
) -> None:
    source = _atob_flag_control_source(source_template.replace("{E}", _ENCODED))
    decoded, endpoints, _events = _authority_endpoint_snapshot(source)

    assert decoded == ([_DECODED] if expect_executed else [])
    assert endpoints == ([_DECODED] if expect_executed else ["${dynamic}"] if expect_ambiguity else [])
    _assert_webidl_atob_receiver_semantics(
        source,
        expect_executed=expect_executed,
        expect_ambiguity=expect_ambiguity,
    )


@pytest.mark.parametrize(
    ("source_template", "expect_executed", "endpoint_mode"),
    [
        ('let d=atob;d=atob;fetch(d("{E}"));', True, "decoded"),
        (
            'let d=atob.bind({});d=atob.bind(null);fetch(d("{E}"));',
            True,
            "decoded",
        ),
        (
            'let d=atob.bind(null);d=atob.bind(window);fetch(d("{E}"));',
            True,
            "decoded",
        ),
        ('let d=value=>value;d=atob.bind(null);fetch(d("{E}"));', True, "decoded"),
        ('let d=atob.bind(null);d=atob.bind({});fetch(d("{E}"));', False, "empty"),
        ('let d=atob;d=value=>value;fetch(d("{E}"));', False, "encoded"),
        (
            'let d=atob.bind(null);fetch(d("{E}"));d=atob.bind({});',
            True,
            "decoded",
        ),
        (
            'let d=atob.bind(null);const captured=d;d=atob.bind({});fetch(captured("{E}"));',
            True,
            "decoded",
        ),
        (
            'let d=atob.bind({});d=atob.bind(null);const captured=d;fetch(captured("{E}"));',
            True,
            "decoded",
        ),
    ],
    ids=[
        "same-native-last-write",
        "invalid-to-valid",
        "valid-to-equivalent-valid",
        "custom-to-valid",
        "valid-to-invalid",
        "native-to-custom-control",
        "later-write-does-not-retroactively-mutate",
        "capture-before-later-invalid",
        "capture-after-valid-repair",
    ],
)
def test_scalar_atob_sequential_final_state(
    source_template: str,
    expect_executed: bool,
    endpoint_mode: str,
) -> None:
    source = source_template.replace("{E}", _ENCODED)
    decoded, endpoints, _events = _authority_endpoint_snapshot(source)
    expected_endpoints = {
        "decoded": [_DECODED],
        "encoded": [_ENCODED],
        "dynamic": ["${dynamic}"],
        "empty": [],
    }[endpoint_mode]

    assert decoded == ([_DECODED] if expect_executed else [])
    assert endpoints == expected_endpoints
    _assert_webidl_atob_receiver_semantics(
        source,
        expect_executed=expect_executed,
    )


@pytest.mark.parametrize(
    ("source_template", "expect_executed", "expect_ambiguity"),
    [
        (
            'let d=atob;if(globalThis.flag){d=atob}fetch(d("{E}"));',
            True,
            False,
        ),
        (
            'let d=atob.bind(null);if(globalThis.flag){d=atob.bind(window)}fetch(d("{E}"));',
            True,
            False,
        ),
        (
            'let d=atob;if(globalThis.flag){d=atob.bind(window)}fetch(d("{E}"));',
            True,
            False,
        ),
        (
            'let d=atob.bind({});if(globalThis.flag){d=atob.bind([])}fetch(d("{E}"));',
            False,
            False,
        ),
        (
            'let d=atob.bind(null);if(globalThis.flag){d=atob.bind({})}fetch(d("{E}"));',
            False,
            True,
        ),
        (
            "const holder={decode:atob};let d=holder.decode;"
            "if(globalThis.flag){d=atob.bind({})}"
            'fetch(d("{E}"));',
            False,
            True,
        ),
        (
            'let d=atob;if(globalThis.flag){d=value=>value}fetch(d("{E}"));',
            False,
            True,
        ),
        (
            "let d=value=>value;"
            "if(globalThis.flag){d=atob.bind(null)}else{d=atob.bind(window)}"
            'fetch(d("{E}"));',
            True,
            False,
        ),
        (
            "let d=atob.bind(null);"
            "if(globalThis.flag){d=value=>value;d=atob.bind(window)}"
            'fetch(d("{E}"));',
            True,
            False,
        ),
        (
            'let d=globalThis.flag?atob.bind(null):atob.bind(window);fetch(d("{E}"));',
            True,
            False,
        ),
        (
            'let d=globalThis.flag?atob.bind(null):atob.bind({});fetch(d("{E}"));',
            False,
            True,
        ),
        (
            "let d=atob.bind(null);"
            "if(globalThis.flag){d=atob.bind(window)}"
            'const captured=d;fetch(captured("{E}"));',
            True,
            False,
        ),
    ],
    ids=[
        "conditional-same-valid",
        "conditional-equivalent-valid",
        "conditional-unbound-or-valid",
        "conditional-all-invalid",
        "conditional-valid-or-invalid",
        "conditional-member-unbound-or-invalid",
        "conditional-native-or-custom",
        "if-else-all-valid-no-initial-leak",
        "branch-internal-last-write",
        "conditional-expression-all-valid",
        "conditional-expression-valid-or-invalid",
        "capture-after-all-valid-join",
    ],
)
def test_scalar_atob_conditional_final_state(
    source_template: str,
    expect_executed: bool,
    expect_ambiguity: bool,
) -> None:
    source = _atob_flag_control_source(source_template.replace("{E}", _ENCODED))
    decoded, endpoints, _events = _authority_endpoint_snapshot(source)

    assert decoded == ([_DECODED] if expect_executed else [])
    assert endpoints == ([_DECODED] if expect_executed else ["${dynamic}"] if expect_ambiguity else [])
    _assert_webidl_atob_receiver_semantics(
        source,
        expect_executed=expect_executed,
        expect_ambiguity=expect_ambiguity,
        http_reasons=("implicit_coercion_unresolved",)
        if 'if(globalThis.flag){d=value=>value}' in source_template else (),
    )


def test_scalar_atob_ambiguity_suppression_is_occurrence_local() -> None:
    original = (
        "let d=atob;if(globalThis.flag){d=value=>value}"
        f'fetch(d("{_ENCODED}"));'
        "fetch(globalThis.runtimeValue);"
    )
    original_analysis, original_endpoints, original_events = _scalar_atob_cfg_analysis_snapshot(original)
    assert original_analysis.atob_candidates == ()
    assert original_endpoints == []
    public_event = _d5a14_event("static_atob_origin_ambiguous", limit=256)
    assert original_events == [public_event, *_http_partial_events("ambient_property_read_unresolved")]
    source = 'import{flag,runtimeValue}from"controls";' + original.replace(
        "globalThis.flag", "flag",
    ).replace("globalThis.runtimeValue", "typeof runtimeValue")
    analysis, endpoints, events = _scalar_atob_cfg_analysis_snapshot(source)
    ambiguous_text = f'd("{_ENCODED}")'
    ambiguous_start = source.index(ambiguous_text)
    ambiguous_range = (ambiguous_start, ambiguous_start + len(ambiguous_text))
    unrelated_text = "typeof runtimeValue"
    unrelated_start = source.index(unrelated_text)
    unrelated_range = (unrelated_start, unrelated_start + len(unrelated_text))

    _assert_public_advanced_analysis_abstained(analysis)
    assert analysis.blocked_atob_expression_ranges == ()
    assert analysis._uncertain_atob_expression_ranges == ()
    assert analysis._degraded_atob_candidates == ()
    assert ambiguous_range not in analysis._uncertain_atob_expression_ranges
    assert unrelated_range not in analysis._uncertain_atob_expression_ranges
    assert "_uncertain_atob_expression_ranges" not in repr(analysis)
    # Ambiguous decoder origin must not erase either observed fetch occurrence.
    assert endpoints == ["${dynamic}", "${dynamic}"]
    parsed = parse_js(source)
    assert parsed.success
    assert not parsed.partial
    assert parsed.ast is not None
    ir = build_ir(parsed.ast, "fixture.js", "fixture-hash")
    context = AnalysisContext(
        file_url="fixture.js",
        file_hash="fixture-hash",
        source_content=source,
    )
    dynamic_findings = [
        finding
        for finding in authenticated(EndpointDetector().match(ir, context), context.source_content)
        if finding.value_type == "api_endpoint" and finding.extracted_value == "${dynamic}"
    ]
    ambiguous_column = source.index("fetch(")
    unrelated_column = source.rindex("fetch(")
    assert [(finding.line, finding.column) for finding in dynamic_findings] == [
        (1, ambiguous_column), (1, unrelated_column),
    ]
    assert [finding.metadata.get("call_sites") for finding in dynamic_findings] == [
        [(1, ambiguous_column)], [(1, unrelated_column)],
    ]
    unrelated_variants = dynamic_findings[1].metadata.get("request_contract_variants")
    assert isinstance(unrelated_variants, list)
    assert {
        tuple(variant.get("notes", ()))
        for variant in unrelated_variants
        if isinstance(variant, dict)
    } == {
        ("URL remained dynamic after bounded static resolution",),
        ("URL remained dynamic after source-ordered lexical resolution",),
    }
    assert dynamic_findings[1].metadata["request_contract"]["notes"] == [
        "URL remained dynamic after bounded static resolution",
        "URL remained dynamic after source-ordered lexical resolution",
    ]
    assert dynamic_findings[1].metadata["request_contract"].get("notes_truncated") is not True
    assert events == [
        {
            "component": "public_config_detector",
            "rule_id": "public-config-detector",
            "phase": "static_atob_execution",
            "reason": "static_atob_origin_ambiguous",
            "partial_results": True,
            "limit": 256,
        },
        *_http_partial_events("implicit_coercion_unresolved"),
    ]


@pytest.mark.parametrize(
    ("source_template", "expect_executed"),
    [
        (
            "let d=atob.bind(null);"
            'try{d=(atob.call({},"QQ=="),atob.bind({}))}catch(error){}'
            'fetch(d("{E}"));',
            True,
        ),
        (
            'let d=atob.bind(null);d=(atob.call({},"QQ=="),atob.bind({}));fetch(d("{E}"));',
            False,
        ),
        (
            'const d=atob.bind(null);try{d=atob.bind({})}catch(error){}fetch(d("{E}"));',
            True,
        ),
        (
            'const d=atob.bind(null);d=atob.bind({});fetch(d("{E}"));',
            False,
        ),
        (
            'const d=atob.bind(null);if(globalThis.flag){d=atob.bind({})}fetch(d("{E}"));',
            True,
        ),
        ('fetch(d("{E}"));let d=atob.bind(null);', False),
        ('fetch(d("{E}"));var d=atob.bind(null);', False),
    ],
    ids=[
        "caught-throwing-rhs-preserves-state",
        "uncaught-throwing-rhs-stops-fallthrough",
        "caught-const-write-preserves-state",
        "uncaught-const-write-stops-fallthrough",
        "conditional-const-abrupt-path-does-not-reach-use",
        "let-tdz-is-definite-abrupt",
        "var-preinitialization-is-definite-abrupt",
    ],
)
def test_scalar_atob_failed_write_and_abrupt_final_state(
    source_template: str,
    expect_executed: bool,
) -> None:
    source = source_template.replace("{E}", _ENCODED)
    decoded, endpoints, events = _authority_endpoint_snapshot(source)

    assert decoded == ([_DECODED] if expect_executed else [])
    ambient = "globalThis.flag" in source
    reasons = ("ambient_property_read_unresolved",) if ambient else ()
    assert endpoints == ([_DECODED] if expect_executed and not ambient else [])
    assert events == _http_partial_events(*reasons)
    _assert_webidl_atob_receiver_semantics(
        source,
        expect_executed=expect_executed,
        expect_endpoint=expect_executed and not ambient,
        http_reasons=reasons,
    )
    if ambient:
        _assert_webidl_atob_receiver_semantics(
            _atob_flag_control_source(source), expect_executed=expect_executed,
        )
        assert _d5a14_node_fetch_oracle(
            'Object.defineProperty(globalThis,"flag",{get(){fetch=()=>{};return false;}});' + source,
            mode="none",
        ) == []


@pytest.mark.parametrize(
    ("invocations", "valid_marker", "expect_executed"),
    [
        ("fetch(run(null));", "run(null)", True),
        ("try{fetch(run({}))}catch(error){}", None, False),
        (
            "const good=run(null);try{run({})}catch(error){}fetch(good);",
            "run(null)",
            True,
        ),
        (
            "try{run({})}catch(error){}const good=run(null);fetch(good);",
            "run(null)",
            True,
        ),
    ],
    ids=[
        "single-valid-frame",
        "single-invalid-frame",
        "valid-then-invalid-frames",
        "invalid-then-valid-frames",
    ],
)
def test_scalar_atob_rooted_frame_final_state_is_isolated(
    invocations: str,
    valid_marker: str | None,
    expect_executed: bool,
) -> None:
    source = (
        "function run(receiver){"
        "let d=atob;d=atob.bind(receiver);"
        f'return d("{_ENCODED}")'
        "}"
        f"{invocations}"
    )
    parsed = parse_js(source)
    assert parsed.success
    assert not parsed.partial
    assert parsed.ast is not None
    ir = build_ir(parsed.ast, "fixture.js", "fixture-hash")
    context = AnalysisContext(
        file_url="fixture.js",
        file_hash="fixture-hash",
        source_content=source,
    )
    analysis = public_static_analysis(ir, context)
    decoded = [candidate.decoded_value for candidate in analysis.atob_candidates]
    endpoints = [
        finding.extracted_value
        for finding in authenticated(EndpointDetector().match(ir, context), context.source_content)
        if finding.value_type == "api_endpoint"
    ]
    events = [
        event
        for event in context.metadata.get("analysis_incomplete", [])
        if isinstance(event, dict)
    ]

    assert decoded == ([_DECODED] if expect_executed else [])
    assert endpoints == ([_DECODED] if expect_executed else [])
    assert events == []
    if valid_marker is None:
        assert analysis.atob_candidates == ()
    else:
        marker_start = source.index(valid_marker, source.index("}") + 1)
        expected_range = (marker_start, marker_start + len(valid_marker))
        assert len(analysis.atob_candidates) == 1
        assert analysis.atob_candidates[0].result_expression_ranges == (expected_range,)
    _assert_engine_origin_semantics(
        source,
        target_type="api_endpoint",
        decoded_value=_DECODED,
        encoded_value=_ENCODED,
        origin_executed=expect_executed,
        expect_endpoint=expect_executed,
    )


@pytest.mark.parametrize(
    ("miss_count", "valid_first", "expect_complete"),
    [
        (3, False, True),
        (3, True, True),
        (4, False, False),
        (4, True, False),
    ],
    ids=[
        "exact-binding-work-valid-last",
        "exact-binding-work-valid-first",
        "binding-work-plus-one-valid-last",
        "binding-work-plus-one-valid-first",
    ],
)
def test_scalar_atob_binding_state_work_is_atomic_and_order_invariant(
    monkeypatch: pytest.MonkeyPatch,
    miss_count: int,
    valid_first: bool,
    expect_complete: bool,
) -> None:
    work_limit = 4
    monkeypatch.setattr(
        public_config_module,
        "_MAX_STATIC_ATOB_TRACE_WORK",
        work_limit,
        raising=False,
    )
    noise = "".join(f"let noise{index}=0;noise{index}=1;" for index in range(512))
    misses = "".join(
        (
            f"let miss{index}=atob;miss{index}=atob.bind({{}});"
            f'try{{miss{index}("QQ==")}}catch(receiverError{index}){{}}'
        )
        for index in range(miss_count)
    )
    valid = f'let good=atob;good=atob.bind(null);fetch(good("{_ENCODED}"));'
    source = f"{noise}{valid}{misses}" if valid_first else f"{noise}{misses}{valid}"
    parsed = parse_js(source)
    assert parsed.success
    assert not parsed.partial
    assert parsed.ast is not None
    ir = build_ir(parsed.ast, "fixture.js", "fixture-hash")
    context = AnalysisContext(
        file_url="fixture.js",
        file_hash="fixture-hash",
        source_content=source,
    )

    analysis = public_static_analysis(ir, context)
    repeated = public_static_analysis(ir, context)
    events = [
        event
        for event in context.metadata.get("analysis_incomplete", [])
        if isinstance(event, dict)
    ]
    findings, metadata = _engine_snapshot(source, target_type="api_endpoint")
    reversed_findings, reversed_metadata = _engine_snapshot(
        source,
        target_type="api_endpoint",
        reverse_rule_order=True,
    )
    endpoints = [
        finding.extracted_value
        for finding in findings
        if finding.value_type == "api_endpoint" and finding.extracted_value == _DECODED
    ]
    secrets = [finding for finding in findings if finding.category is Category.SECRET]

    assert analysis == repeated
    assert _canonical_findings(findings) == _canonical_findings(reversed_findings)
    assert metadata == reversed_metadata
    if expect_complete:
        assert analysis.authority_valid is True
        assert [candidate.decoded_value for candidate in analysis.atob_candidates] == [_DECODED]
        assert endpoints == [_DECODED]
        assert secrets == []
        assert events == []
        assert metadata.get("analysis_incomplete", []) == []
    else:
        _assert_public_advanced_analysis_abstained(analysis)
        good_text = f'good("{_ENCODED}")'
        good_start = source.index(good_text)
        _assert_call_graph_fallback_degraded_candidate(
            analysis,
            (good_start, good_start + len(good_text)),
        )
        assert endpoints == [_DECODED]
        assert len(secrets) == 1
        assert secrets[0].value_type == "potential_secret"
        assert secrets[0].extracted_value == _ENCODED
        expected_event = {
            "component": "public_config_detector",
            "rule_id": "public-config-detector",
            "phase": "static_atob_execution",
            "reason": "static_atob_origin_work_limit",
            "partial_results": True,
            "limit": work_limit,
        }
        assert events == [expected_event]
        assert metadata.get("analysis_incomplete", []) == [expected_event]
        serialized = json.dumps(expected_event, allow_nan=False, sort_keys=True)
        assert _ENCODED not in serialized
        assert _DECODED not in serialized
        assert "receiverError" not in serialized


@pytest.mark.parametrize(
    ("miss_count", "valid_first", "expect_complete"),
    [
        (3, False, True),
        (3, True, True),
        (4, False, False),
        (4, True, False),
    ],
    ids=[
        "exact-work-valid-last",
        "exact-work-valid-first",
        "work-plus-one-valid-last",
        "work-plus-one-valid-first",
    ],
)
def test_receiver_attempt_cap_is_atomic_and_order_invariant(
    monkeypatch: pytest.MonkeyPatch,
    miss_count: int,
    valid_first: bool,
    expect_complete: bool,
) -> None:
    work_limit = 4
    monkeypatch.setattr(
        public_config_module,
        "_MAX_STATIC_ATOB_ATTEMPT_WORK",
        work_limit,
        raising=False,
    )
    misses = "".join(
        (f'try{{atob.call({{}},"%")}}catch(receiverError{index}){{}}')
        for index in range(miss_count)
    )
    valid = f'fetch(atob("{_ENCODED}"));'
    source = f"{valid}{misses}" if valid_first else f"{misses}{valid}"
    parsed = parse_js(source)
    assert parsed.success
    assert not parsed.partial
    assert parsed.ast is not None
    ir = build_ir(parsed.ast, "fixture.js", "fixture-hash")
    context = AnalysisContext(
        file_url="fixture.js",
        file_hash="fixture-hash",
        source_content=source,
    )

    analysis = public_static_analysis(ir, context)
    repeated = public_static_analysis(ir, context)
    events = [
        event
        for event in context.metadata.get("analysis_incomplete", [])
        if isinstance(event, dict)
    ]
    findings, metadata = _engine_snapshot(source, target_type="api_endpoint")
    reversed_findings, reversed_metadata = _engine_snapshot(
        source,
        target_type="api_endpoint",
        reverse_rule_order=True,
    )

    assert analysis == repeated
    assert _canonical_findings(findings) == _canonical_findings(reversed_findings)
    assert metadata == reversed_metadata
    endpoints = [
        finding.extracted_value
        for finding in findings
        if finding.value_type == "api_endpoint" and finding.extracted_value == _DECODED
    ]
    secrets = [finding for finding in findings if finding.category is Category.SECRET]
    if expect_complete:
        assert analysis.authority_valid is True
        assert [candidate.decoded_value for candidate in analysis.atob_candidates] == [_DECODED]
        assert endpoints == [_DECODED]
        assert secrets == []
        assert events == []
        assert metadata.get("analysis_incomplete", []) == []
    else:
        _assert_public_advanced_analysis_abstained(analysis)
        assert endpoints == []
        assert len(secrets) == 1
        assert secrets[0].value_type == "potential_secret"
        assert secrets[0].extracted_value == _ENCODED
        expected_event = {
            "component": "public_config_detector",
            "rule_id": "public-config-detector",
            "phase": "static_atob_resolution",
            "reason": "static_atob_attempt_work_cap",
            "partial_results": True,
            "limit": work_limit,
            "work": work_limit + 1,
        }
        assert events == [expected_event]
        assert metadata.get("analysis_incomplete", []) == [expected_event]
        serialized = json.dumps(expected_event, allow_nan=False, sort_keys=True)
        assert _ENCODED not in serialized
        assert _DECODED not in serialized
        assert "receiverError" not in serialized


@pytest.mark.parametrize(
    "source_template",
    [
        ('fetch(atob.call(globalThis.receiver,"%"));fetch(atob("{E}"));'),
        ('fetch(atob("{E}"));fetch(atob.call(globalThis.receiver,"%"));'),
    ],
    ids=["ambiguous-first", "valid-first"],
)
def test_ambiguous_receiver_globally_abstains_with_independent_valid_decode(
    source_template: str,
) -> None:
    _assert_webidl_atob_receiver_semantics(
        source_template.replace("{E}", _ENCODED),
        expect_executed=False,
        expect_ambiguity=True,
        http_reasons=("ambient_property_read_unresolved",),
        public_effect=source_template.startswith("fetch(atob.call"),
        endpoint_values=() if source_template.startswith("fetch(atob.call") else ("${dynamic}",),
    )


@pytest.mark.parametrize(
    "source_template",
    [
        'function decode(value="{E}"){{return atob(value)}}fetch(decode());',
        ('function decode(value="{E}"){{return atob(value)}}const run=decode;fetch(run());'),
    ],
    ids=["default-parameter", "default-parameter-alias"],
)
def test_returning_helper_default_parameter_has_exact_atob_provenance(
    source_template: str,
) -> None:
    source = source_template.replace("{E}", _ENCODED).replace("{{", "{").replace("}}", "}")
    decoded, endpoints, events = _authority_endpoint_snapshot(source)

    assert decoded == [_DECODED]
    assert endpoints.count(_DECODED) == 1
    assert events == []
    _assert_engine_origin_semantics(
        source,
        target_type="api_endpoint",
        decoded_value=_DECODED,
        encoded_value=_ENCODED,
        origin_executed=True,
        expect_endpoint=True,
    )


@pytest.mark.parametrize(
    ("source", "expect_taint", "expected_incomplete_reason"),
    [
        (
            (
                "function run(){let current=location;"
                "globalThis.eval=function(){current={hash:'safe'}};"
                'globalThis.eval("0");el.innerHTML=current.hash}run();'
            ),
            False,
            "static_atob_origin_ambiguous",
        ),
        (
            (
                "function run(){let current=location;const invoke=eval;"
                "invoke.call=function(){current={hash:'safe'}};"
                'invoke.call(null,"0");el.innerHTML=current.hash}run();'
            ),
            False,
            "static_atob_origin_ambiguous",
        ),
        (
            ('function run(){let current=location;(0,eval)("0");el.innerHTML=current.hash}run();'),
            True,
            None,
        ),
    ],
    ids=[
        "custom-global-eval-cleans-location-alias",
        "custom-eval-call-cleans-location-alias",
        "native-indirect-eval-control",
    ],
)
def test_custom_eval_execution_cannot_confirm_stale_taint(
    source: str,
    expect_taint: bool,
    expected_incomplete_reason: str | None,
) -> None:
    findings, metadata = _engine_snapshot(source, target_type="taint_flow")
    reversed_findings, reversed_metadata = _engine_snapshot(
        source,
        target_type="taint_flow",
        reverse_rule_order=True,
    )

    assert _canonical_findings(findings) == _canonical_findings(reversed_findings)
    assert metadata == reversed_metadata
    taint_findings = [finding for finding in findings if finding.value_type == "taint_flow"]
    assert bool(taint_findings) is expect_taint
    events = [event for event in metadata.get("analysis_incomplete", []) if isinstance(event, dict)]
    if "globalThis.eval=" in source:
        http_reasons = ("escaped_callback_graph_unresolved", "member_update_semantics_unresolved")
    elif "invoke.call=" in source:
        http_reasons = ("escaped_callback_graph_unresolved", "member_update_semantics_unresolved",
                        "ambient_property_read_unresolved")
    else:
        http_reasons = ("ambient_property_read_unresolved", "escaped_callback_graph_unresolved",
                        "member_update_semantics_unresolved")
    expected_events = ([_eval_bridge_incomplete_event("public")] if expected_incomplete_reason is not None else [])
    expected_events.extend(_http_partial_events(*http_reasons))
    assert events == expected_events
    serialized_events = json.dumps(events, allow_nan=False, sort_keys=True)
    assert "current" not in serialized_events
    assert "location" not in serialized_events


@pytest.mark.parametrize(
    ("source", "expect_endpoint"),
    [
        (
            (f'fetch(atob((window.atob=value=>value,"{_ENCODED}")));'),
            True,
        ),
        (
            (f'fetch(window.atob((window.atob=value=>value,"{_ENCODED}")));'),
            True,
        ),
        (
            (f"fetch(atob.call(null,(atob.call=()=>'/safe',\"{_ENCODED}\")));"),
            True,
        ),
        (
            (f"fetch(atob.bind((atob.bind=()=>()=>'/safe',null))(\"{_ENCODED}\"));"),
            True,
        ),
        (
            (
                "function decode(value){return atob(value)}"
                "fetch(decode((window.atob=value=>value,"
                f'"{_ENCODED}")));'
            ),
            False,
        ),
        (
            (
                "function use(fn,value){return fn(value)}"
                "fetch(use(atob,(window.atob=value=>value,"
                f'"{_ENCODED}")));'
            ),
            True,
        ),
    ],
    ids=[
        "direct-callee-before-argument",
        "member-callee-before-argument",
        "call-method-before-argument",
        "bind-method-before-argument",
        "helper-body-after-argument",
        "first-argument-capture-before-second-argument",
    ],
)
def test_call_subexpression_evaluation_order_controls_origin(
    source: str,
    expect_endpoint: bool,
) -> None:
    decoded, endpoints, events = _authority_endpoint_snapshot(source)

    expected = [_DECODED] if expect_endpoint else []
    assert decoded == expected
    assert endpoints == ([_DECODED] if expect_endpoint else [_ENCODED])
    assert events == []
    _assert_engine_origin_semantics(
        source,
        target_type="api_endpoint",
        decoded_value=_DECODED,
        encoded_value=_ENCODED,
        origin_executed=expect_endpoint,
        expect_endpoint=expect_endpoint,
    )


@pytest.mark.parametrize("case", _CALL_BIND_CASES, ids=lambda case: case.name)
@pytest.mark.parametrize(
    ("transport_name", "sink", "decoded_value", "encoded_value", "target_type"),
    _CALL_BIND_TRANSPORTS,
    ids=lambda transport: str(transport),
)
def test_call_bind_property_state_controls_shared_atob_origin(
    case: _CallBindCase,
    transport_name: str,
    sink: str,
    decoded_value: str,
    encoded_value: str,
    target_type: str,
) -> None:
    del transport_name
    decoded, targets, events = _authority_endpoint_snapshot(
        case.source(sink=sink, encoded=encoded_value),
        target_type=target_type,
    )

    expected = [decoded_value] if case.expect_endpoint else []
    assert decoded == expected
    expected_targets = (
        list(case.custom_websocket_targets)
        if target_type == "websocket_url" and case.custom_websocket_targets is not None
        else [case.custom_target] if case.custom_target is not None else expected
    )
    assert targets == expected_targets
    assert tuple(event["reason"] for event in events) == case.incomplete_reasons
    _assert_engine_origin_semantics(
        case.source(sink=sink, encoded=encoded_value),
        target_type=target_type,
        decoded_value=decoded_value,
        encoded_value=encoded_value,
        origin_executed=case.expect_endpoint,
        expect_endpoint=case.expect_endpoint,
        expected_incomplete_reasons=case.incomplete_reasons,
    )


@pytest.mark.parametrize("case", _CALL_BIND_DELETE_CASES, ids=lambda case: case.name)
@pytest.mark.parametrize(
    ("transport_name", "sink", "decoded_value", "encoded_value", "target_type"),
    _CALL_BIND_TRANSPORTS,
    ids=lambda transport: str(transport),
)
def test_call_bind_delete_semantics_are_source_ordered(
    case: _CallBindCase,
    transport_name: str,
    sink: str,
    decoded_value: str,
    encoded_value: str,
    target_type: str,
) -> None:
    del transport_name
    decoded, targets, events = _authority_endpoint_snapshot(
        case.source(sink=sink, encoded=encoded_value),
        target_type=target_type,
    )

    expected = [decoded_value] if case.expect_endpoint else []
    assert decoded == expected
    assert targets == expected
    assert events == []
    _assert_engine_origin_semantics(
        case.source(sink=sink, encoded=encoded_value),
        target_type=target_type,
        decoded_value=decoded_value,
        encoded_value=encoded_value,
        origin_executed=case.expect_endpoint,
        expect_endpoint=case.expect_endpoint,
    )


@pytest.mark.parametrize(
    "case",
    _CALL_BIND_AMBIGUOUS_CASES,
    ids=lambda case: case.name,
)
@pytest.mark.parametrize(
    ("transport_name", "sink", "decoded_value", "encoded_value", "target_type"),
    _CALL_BIND_TRANSPORTS,
    ids=lambda transport: str(transport),
)
def test_call_bind_ambiguous_writes_abstain_once(
    case: _CallBindCase,
    transport_name: str,
    sink: str,
    decoded_value: str,
    encoded_value: str,
    target_type: str,
) -> None:
    del transport_name
    decoded, targets, events = _authority_endpoint_snapshot(
        case.source(sink=sink, encoded=encoded_value),
        target_type=target_type,
    )

    assert decoded == []
    assert targets == []
    expected_reasons = ["static_atob_origin_ambiguous", "ambient_property_read_unresolved"]
    # Unknown host getters can revoke the target before the member write. A
    # conditional write also exposes its callback across the joined branch.
    if case.name.startswith("conditional_"):
        expected_reasons += ["escaped_callback_graph_unresolved", "member_update_semantics_unresolved"]
    elif case.name in {
        "unknown_atob_call_write", "unknown_prototype_call_write",
        "unknown_atob_bind_write", "unknown_prototype_bind_write",
    }:
        expected_reasons += ["member_update_semantics_unresolved", "escaped_callback_graph_unresolved"]
    assert [event.get("reason") for event in events] == expected_reasons
    _assert_engine_origin_semantics(
        case.source(sink=sink, encoded=encoded_value),
        target_type=target_type,
        decoded_value=decoded_value,
        encoded_value=encoded_value,
        origin_executed=False,
        expect_endpoint=False,
        expected_incomplete_reasons=tuple(expected_reasons),
    )


@pytest.mark.parametrize(
    "dead_effect",
    [
        "if(false){window.atob=value=>value}",
        "while(false){window.atob=value=>value}",
        "for(;false;){window.atob=value=>value}",
        "for(let i=0;i<0;i++){window.atob=value=>value}",
        "for(const value of []){window.atob=value=>value}",
        "for(const key in {}){window.atob=value=>value}",
        'for(const value of ""){window.atob=value=>value}',
        "false&&(window.atob=value=>value);",
        "true||(window.atob=value=>value);",
        "1??(window.atob=value=>value);",
        "false?(window.atob=value=>value):0;",
        "const callback=()=>{window.atob=value=>value};",
        "class C{method(){window.atob=value=>value}}",
        "class C{field=(window.atob=value=>value)}",
        "Promise.resolve().then(()=>{window.atob=value=>value});",
    ],
)
def test_statically_dormant_effect_does_not_kill_intrinsic(
    dead_effect: str,
) -> None:
    source = f'{dead_effect}atob("{_ENCODED}");'
    assert _decoded_atob_values(source) == [_DECODED]


@pytest.mark.parametrize(
    "abrupt_prefix",
    [
        "return;",
        "throw new Error();",
        "if(true){return}",
    ],
)
def test_effect_after_unconditional_abrupt_completion_is_dormant(
    abrupt_prefix: str,
) -> None:
    source = (
        f"function mutate(){{{abrupt_prefix}window.atob=value=>value}}"
        "try{mutate()}catch(error){}"
        f'atob("{_ENCODED}");'
    )
    assert _decoded_atob_values(source) == [_DECODED]


def test_false_abrupt_branch_does_not_hide_following_live_effect() -> None:
    source = (
        "function mutate(){if(false){return}window.atob=value=>value}"
        "mutate();"
        f'atob("{_ENCODED}");'
    )
    assert _decoded_atob_values(source) == []


@pytest.mark.parametrize(
    "live_effect",
    [
        "if(true){window.atob=value=>value}",
        "do{window.atob=value=>value}while(false);",
        "for(let i=0;i<1;i++){window.atob=value=>value}",
        "true&&(window.atob=value=>value);",
        "false||(window.atob=value=>value);",
        "null??(window.atob=value=>value);",
        "true?(window.atob=value=>value):0;",
        "class C{static field=(window.atob=value=>value)}",
        "class C{static{window.atob=value=>value}}",
        "class C{[(window.atob=value=>value, 'method')](){}}",
    ],
)
def test_statically_live_effect_kills_later_intrinsic(live_effect: str) -> None:
    source = f'{live_effect}atob("{_ENCODED}");'
    assert _decoded_atob_values(source) == []


def test_parent_call_before_later_parent_mutation_preserves_function_candidate() -> None:
    source = f'function decode(){{atob("{_ENCODED}")}}decode();window.atob=value=>value;'
    assert _decoded_atob_values(source) == [_DECODED]


def test_parent_mutation_before_call_blocks_function_candidate() -> None:
    source = f'function decode(){{atob("{_ENCODED}")}}window.atob=value=>value;decode();'
    assert _decoded_atob_values(source) == []


def test_all_computed_class_keys_precede_every_static_initializer() -> None:
    source = (
        "class C{"
        f'static decoded=atob("{_ENCODED}");'
        "[(window.atob=value=>value,'computed')](){}"
        "}"
    )
    assert _decoded_atob_values(source) == []


def test_static_initializer_order_is_preserved_after_computed_key_phase() -> None:
    source = (
        f'class C{{static decoded=atob("{_ENCODED}");static mutate=(window.atob=value=>value);}}'
    )
    assert _decoded_atob_values(source) == [_DECODED]


def test_computed_key_executes_before_source_earlier_static_initializer() -> None:
    source = (
        f'class C{{static mutate=(window.atob=value=>value);["computed"+atob("{_ENCODED}")](){{}}}}'
    )
    assert _decoded_atob_values(source) == [_DECODED]


def test_heritage_effect_precedes_computed_key() -> None:
    source = (
        "function Base(){window.atob=value=>value;return class{}};"
        "class C extends Base(){"
        f'["computed"+atob("{_ENCODED}")](){{}}'
        "}"
    )
    assert _decoded_atob_values(source) == []


def test_class_expression_static_effect_kills_following_intrinsic() -> None:
    source = f'const C=class{{static{{window.atob=value=>value}}}};atob("{_ENCODED}");'
    assert _decoded_atob_values(source) == []


@pytest.mark.parametrize(
    "invocation",
    [
        "mutate.call(null);",
        "mutate.apply(null,[]);",
        "(0,mutate)();",
    ],
)
def test_exact_wrapped_function_invocation_propagates_mutation(
    invocation: str,
) -> None:
    source = f'function mutate(){{window.atob=value=>value}}{invocation}atob("{_ENCODED}");'
    assert _decoded_atob_values(source) == []


def test_prior_function_reassignment_prevents_stale_invocation_effect() -> None:
    source = (
        f'function mutate(){{window.atob=value=>value}}mutate=()=>{{}};mutate();atob("{_ENCODED}");'
    )
    assert _decoded_atob_values(source) == [_DECODED]


def test_later_function_reassignment_does_not_erase_prior_invocation_effect() -> None:
    source = (
        f'function mutate(){{window.atob=value=>value}}mutate();mutate=()=>{{}};atob("{_ENCODED}");'
    )
    assert _decoded_atob_values(source) == []


def test_exact_object_method_invocation_propagates_mutation() -> None:
    source = (
        f'const object={{mutate(){{window.atob=value=>value}}}};object.mutate();atob("{_ENCODED}");'
    )
    assert _decoded_atob_values(source) == []


def test_exact_constructor_invocation_propagates_mutation() -> None:
    source = (
        "class Mutator{constructor(){window.atob=value=>value}}"
        "new Mutator();"
        f'atob("{_ENCODED}");'
    )
    assert _decoded_atob_values(source) == []


def test_exact_instance_method_call_before_later_class_effect_preserves_decode() -> None:
    source = (
        "class Codec{"
        "static{new Codec().decode()}"
        f'decode(){{atob("{_ENCODED}")}}'
        "static{window.atob=value=>value}"
        "}"
    )
    assert _decoded_atob_values(source) == [_DECODED]


def test_exact_instance_method_call_after_prior_parent_mutation_blocks_decode() -> None:
    source = (
        f'class Codec{{decode(){{atob("{_ENCODED}")}}}}'
        "window.atob=value=>value;"
        "new Codec().decode();"
    )
    assert _decoded_atob_values(source) == []


def test_exact_bound_instance_method_invocation_propagates_mutation() -> None:
    source = (
        "class Mutator{mutate(){window.atob=value=>value}}"
        "const instance=new Mutator();"
        "instance.mutate();"
        f'atob("{_ENCODED}");'
    )
    assert _decoded_atob_values(source) == []


def test_exact_static_class_method_invocation_propagates_mutation() -> None:
    source = (
        "const Mutator=class{static mutate(){window.atob=value=>value}};"
        "Mutator.mutate();"
        f'atob("{_ENCODED}");'
    )
    assert _decoded_atob_values(source) == []


def test_calling_class_without_new_does_not_execute_constructor_body() -> None:
    source = (
        "class Mutator{constructor(){window.atob=value=>value}}"
        "try{Mutator()}catch(error){}"
        f'atob("{_ENCODED}");'
    )
    assert _decoded_atob_values(source) == [_DECODED]


def test_prior_class_reassignment_prevents_stale_constructor_effect() -> None:
    source = (
        "let Mutator=class{constructor(){window.atob=value=>value}};"
        "Mutator=class{};"
        "new Mutator();"
        f'atob("{_ENCODED}");'
    )
    assert _decoded_atob_values(source) == [_DECODED]


def test_class_tdz_use_does_not_execute_later_constructor_body() -> None:
    source = (
        "try{new Mutator()}catch(error){}"
        f'atob("{_ENCODED}");'
        "class Mutator{constructor(){window.atob=value=>value}}"
    )
    assert _decoded_atob_values(source) == [_DECODED]


def test_known_optional_invocation_executes_mutation_without_ambiguity() -> None:
    source = f'function mutate(){{window.atob=value=>value}}mutate?.();fetch(atob("{_ENCODED}"));'
    decoded, endpoints, events = _authority_endpoint_snapshot(source)
    assert decoded == []
    assert endpoints == [_ENCODED]
    assert events == []


@pytest.mark.parametrize(
    ("source_template", "expect_endpoint"),
    [
        (
            "const object={mutate(){window.atob=value=>value}};"
            'object.mutate?.();fetch(atob("{E}"));',
            False,
        ),
        (
            "function mutate(){window.atob=value=>value}"
            "const selected=true?mutate:undefined;"
            'selected?.();fetch(atob("{E}"));',
            False,
        ),
        (
            "function mutate(){window.atob=value=>value}"
            "const selected=false?mutate:undefined;"
            'selected?.();fetch(atob("{E}"));',
            True,
        ),
    ],
    ids=[
        "exact-object-method",
        "statically-true-conditional-callable",
        "statically-false-conditional-callable",
    ],
)
def test_known_optional_callable_effects_follow_selected_target(
    source_template: str,
    expect_endpoint: bool,
) -> None:
    source = source_template.replace("{E}", _ENCODED)
    decoded, endpoints, events = _authority_endpoint_snapshot(source)
    expected = [_DECODED] if expect_endpoint else []
    assert decoded == expected
    assert endpoints == ([_DECODED] if expect_endpoint else [_ENCODED])
    assert events == []


def test_exact_custom_decoder_controls_send_original_encoded_value_in_runtime() -> None:
    sources = [
        f'let d=atob;d=value=>value;fetch(d("{_ENCODED}"));',
        "function decode(value){return atob(value)}"
        f'fetch(decode((window.atob=value=>value,"{_ENCODED}")));',
        "function mutate(){window.atob=value=>value}"
        f'mutate?.();fetch(atob("{_ENCODED}"));',
        "const object={mutate(){window.atob=value=>value}};"
        f'object.mutate?.();fetch(atob("{_ENCODED}"));',
        "function mutate(){window.atob=value=>value}const selected=true?mutate:undefined;"
        f'selected?.();fetch(atob("{_ENCODED}"));',
    ]
    for source in sources:
        assert _d5a14_node_fetch_oracle("globalThis.window=globalThis;" + source, mode="none") == [_ENCODED]
        _assert_engine_origin_semantics(
            source, target_type="api_endpoint", decoded_value=_DECODED, encoded_value=_ENCODED,
            origin_executed=False, expect_endpoint=False,
        )


@dataclass(frozen=True, slots=True)
class _ScalarAtobCfgCase:
    name: str
    source_template: str
    outcome: str
    http_reasons: tuple[str, ...] = ()

    def original_source(self) -> str:
        return self.source_template.replace("{E}", _ENCODED)

    def source(self) -> str:
        # CFG controls are lexical values. Ambient property Gets and arbitrary
        # calls have additional effects, covered separately with the originals.
        source = self.original_source()
        imports = []
        if self.name == "repeated-global-read-is-not-correlated":
            imports.extend(("fixtureFirstFlag", "fixtureSecondFlag"))
            source = source.replace("globalThis.flag", "fixtureFirstFlag", 1)
            source = source.replace("globalThis.flag", "fixtureSecondFlag", 1)
        elif "globalThis.flag" in source:
            imports.append("fixtureFlag")
            source = source.replace("globalThis.flag", "fixtureFlag")
        if "globalThis.mode" in source:
            imports.append("fixtureMode")
            source = source.replace("globalThis.mode", "fixtureMode")
        if "globalThis.maybe()" in source:
            imports.append("fixtureThrows")
            source = "function fixtureMaybe(){if(fixtureThrows)throw 0}" + source.replace(
                "globalThis.maybe()", "fixtureMaybe()",
            )
        source = source.replace("throw new Error('known')", "throw 0")
        if imports:
            source = 'import{' + ','.join(imports) + '}from"fixture-controls";' + source
        return source


_SCALAR_ATOB_CFG_SWITCH_CASES = (
    _ScalarAtobCfgCase(
        "statically-selected-valid",
        (
            "let d=atob.bind({});"
            "switch(2){"
            "case 1:d=atob.bind({});break;"
            "case 2:d=atob.bind(null);break;"
            "default:d=atob.bind({})"
            '};fetch(d("{E}"));'
        ),
        "decoded",
    ),
    _ScalarAtobCfgCase(
        "statically-selected-invalid",
        (
            "let d=atob.bind(null);"
            'switch("blocked"){'
            'case "blocked":d=atob.bind({});break;'
            "default:d=atob.bind(null)"
            '};fetch(d("{E}"));'
        ),
        "empty",
    ),
    _ScalarAtobCfgCase(
        "unknown-all-valid",
        (
            "let d=atob.bind({});"
            "switch(globalThis.mode){"
            'case "left":d=atob.bind(null);break;'
            "default:d=atob.bind(window)"
            '};fetch(d("{E}"));'
        ),
        "decoded",
    ),
    _ScalarAtobCfgCase(
        "unknown-all-invalid",
        (
            "let d=atob.bind(null);"
            "switch(globalThis.mode){"
            'case "left":d=atob.bind({});break;'
            "default:d=atob.bind([])"
            '};fetch(d("{E}"));'
        ),
        "empty",
    ),
    _ScalarAtobCfgCase(
        "unknown-valid-or-invalid",
        (
            "let d=atob.bind(null);"
            "switch(globalThis.mode){"
            'case "left":d=atob.bind(null);break;'
            "default:d=atob.bind({})"
            '};fetch(d("{E}"));'
        ),
        "ambiguous",
    ),
    _ScalarAtobCfgCase(
        "unknown-no-default-retains-initial-path",
        (
            "let d=atob.bind(null);"
            "switch(globalThis.mode){"
            'case "blocked":d=atob.bind({});break;'
            '};fetch(d("{E}"));'
        ),
        "ambiguous",
    ),
    _ScalarAtobCfgCase(
        "fallthrough-default-order-repairs-every-path",
        (
            "let d=atob.bind({});"
            "switch(globalThis.mode){"
            'case "pre":d=atob.bind({});'
            "default:d=atob.bind({});"
            'case "repair":d=atob.bind(null);break;'
            '};fetch(d("{E}"));'
        ),
        "decoded",
    ),
)


_SCALAR_ATOB_CFG_TRY_CASES = (
    _ScalarAtobCfgCase(
        "no-throw-catch-is-unreachable",
        ('let d=atob.bind({});try{d=atob.bind(null)}catch(error){d=atob.bind({})}fetch(d("{E}"));'),
        "decoded",
    ),
    _ScalarAtobCfgCase(
        "known-throw-before-write",
        (
            "let d=atob.bind(null);"
            "try{throw new Error('known');d=atob.bind({})}catch(error){}"
            'fetch(d("{E}"));'
        ),
        "decoded",
    ),
    _ScalarAtobCfgCase(
        "invalid-then-throw-valid-catch",
        (
            "let d=atob.bind({});"
            "try{d=atob.bind({});throw new Error('known')}"
            "catch(error){d=atob.bind(null)}"
            'fetch(d("{E}"));'
        ),
        "decoded",
    ),
    _ScalarAtobCfgCase(
        "valid-then-throw-invalid-catch",
        (
            "let d=atob.bind({});"
            "try{d=atob.bind(null);throw new Error('known')}"
            "catch(error){d=atob.bind({})}"
            'fetch(d("{E}"));'
        ),
        "empty",
    ),
    _ScalarAtobCfgCase(
        "unknown-call-both-completions-valid",
        (
            "let d=atob.bind({});"
            "try{globalThis.maybe();d=atob.bind(null)}"
            "catch(error){d=atob.bind(window)}"
            'fetch(d("{E}"));'
        ),
        "decoded",
    ),
    _ScalarAtobCfgCase(
        "unknown-call-normal-or-catch-ambiguous",
        (
            "let d=atob.bind({});"
            "try{globalThis.maybe();d=atob.bind(null)}"
            "catch(error){d=atob.bind({})}"
            'fetch(d("{E}"));'
        ),
        "ambiguous",
    ),
    _ScalarAtobCfgCase(
        "finally-invalid-overrides",
        (
            "let d=atob.bind({});"
            "try{globalThis.maybe();d=atob.bind(null)}"
            "catch(error){d=atob.bind(window)}"
            "finally{d=atob.bind({})}"
            'fetch(d("{E}"));'
        ),
        "empty",
    ),
    _ScalarAtobCfgCase(
        "finally-valid-repairs",
        (
            "let d=atob.bind({});"
            "try{globalThis.maybe();d=atob.bind({})}"
            "catch(error){d=atob.bind([])}"
            "finally{d=atob.bind(null)}"
            'fetch(d("{E}"));'
        ),
        "decoded",
    ),
)


_SCALAR_ATOB_CFG_DESTRUCTURING_CASES = (
    _ScalarAtobCfgCase(
        "simple-array-native-assignment",
        'let d=atob.bind({});[d]=[atob.bind(null)];fetch(d("{E}"));',
        "decoded",
    ),
    _ScalarAtobCfgCase(
        "simple-object-native-assignment",
        ('let d=atob.bind({});({decode:d}={decode:atob.bind(null)});fetch(d("{E}"));'),
        "decoded",
    ),
    _ScalarAtobCfgCase(
        "array-default-native-assignment",
        'let d=atob.bind({});[d=atob.bind(null)]=[undefined];fetch(d("{E}"));',
        "decoded",
    ),
    _ScalarAtobCfgCase(
        "object-default-native-assignment",
        'let d=atob.bind({});({decode:d=atob.bind(null)}={});fetch(d("{E}"));',
        "decoded",
    ),
    _ScalarAtobCfgCase(
        "nested-array-native-assignment",
        'let d=atob.bind({});[[d]]=[[atob.bind(null)]];fetch(d("{E}"));',
        "decoded",
    ),
    _ScalarAtobCfgCase(
        "definite-invalid-bound-receiver-assignment",
        'let d=atob.bind(null);[d]=[atob.bind({})];fetch(d("{E}"));',
        "empty",
    ),
    _ScalarAtobCfgCase(
        "throwing-rhs-does-not-commit-target",
        (
            "let d=atob.bind(null);"
            'try{[d]=(atob.call({},"QQ=="),[atob.bind({})])}catch(error){}'
            'fetch(d("{E}"));'
        ),
        "decoded",
    ),
    _ScalarAtobCfgCase(
        "failed-const-pattern-write-preserves-native",
        ('const d=atob.bind(null);try{[d]=[atob.bind({})]}catch(error){}fetch(d("{E}"));'),
        "decoded",
    ),
)


_SCALAR_ATOB_CFG_LOGICAL_CASES = (
    _ScalarAtobCfgCase(
        "truthy-custom-and-assigns-native",
        'let d=value=>value;d&&=atob.bind(null);fetch(d("{E}"));',
        "decoded",
    ),
    _ScalarAtobCfgCase(
        "undefined-or-assigns-native",
        'let d;d||=atob.bind(null);fetch(d("{E}"));',
        "decoded",
    ),
    _ScalarAtobCfgCase(
        "zero-or-assigns-native",
        'let d=0;d||=atob.bind(null);fetch(d("{E}"));',
        "decoded",
    ),
    _ScalarAtobCfgCase(
        "truthy-custom-or-control",
        'let d=value=>value;d||=atob.bind(null);fetch(d("{E}"));',
        "encoded",
    ),
    _ScalarAtobCfgCase(
        "undefined-nullish-assigns-native",
        'let d;d??=atob.bind(null);fetch(d("{E}"));',
        "decoded",
    ),
    _ScalarAtobCfgCase(
        "nonnull-custom-nullish-control",
        'let d=value=>value;d??=atob.bind(null);fetch(d("{E}"));',
        "encoded",
    ),
    _ScalarAtobCfgCase(
        "compound-add-produces-noncallable",
        'let d=atob;d+="";fetch(d("{E}"));',
        "empty",
        ("member_update_semantics_unresolved",),
    ),
    _ScalarAtobCfgCase(
        "update-produces-noncallable",
        'let d=atob;d++;fetch(d("{E}"));',
        "empty",
        ("member_update_semantics_unresolved",),
    ),
)


_SCALAR_ATOB_CFG_ITERATION_CASES = (
    _ScalarAtobCfgCase(
        "while-false-does-not-write",
        'let d=atob.bind(null);while(false){d=atob.bind({})}fetch(d("{E}"));',
        "decoded",
    ),
    _ScalarAtobCfgCase(
        "for-false-does-not-write",
        'let d=atob.bind(null);for(;false;){d=atob.bind({})}fetch(d("{E}"));',
        "decoded",
    ),
    _ScalarAtobCfgCase(
        "do-while-false-writes-once",
        'let d=atob.bind({});do{d=atob.bind(null)}while(false);fetch(d("{E}"));',
        "decoded",
    ),
    _ScalarAtobCfgCase(
        "empty-for-of-does-not-assign",
        'let d=atob.bind(null);for(d of []){}fetch(d("{E}"));',
        "decoded",
    ),
    _ScalarAtobCfgCase(
        "one-element-for-of-native",
        'let d=atob.bind({});for(d of [atob.bind(null)]){}fetch(d("{E}"));',
        "decoded",
    ),
    _ScalarAtobCfgCase(
        "two-element-for-of-last-native",
        ('let d=atob.bind({});for(d of [atob.bind({}),atob.bind(null)]){}fetch(d("{E}"));'),
        "decoded",
    ),
    _ScalarAtobCfgCase(
        "two-element-for-of-last-invalid",
        ('let d=atob.bind(null);for(d of [atob.bind(null),atob.bind({})]){}fetch(d("{E}"));'),
        "empty",
    ),
    _ScalarAtobCfgCase(
        "one-key-for-in-produces-noncallable",
        'let d=atob;for(d in {only:1}){}fetch(d("{E}"));',
        "empty",
    ),
)


_SCALAR_ATOB_CFG_CORRELATION_CASES = (
    _ScalarAtobCfgCase(
        "captured-same-condition-repairs-invalid-path",
        (
            "const condition=globalThis.flag;let d=atob.bind(null);"
            "if(condition){d=atob.bind({})}"
            "if(condition){d=atob.bind(null)}"
            'fetch(d("{E}"));'
        ),
        "decoded",
    ),
    _ScalarAtobCfgCase(
        "captured-complement-covers-all-invalid",
        (
            "const condition=globalThis.flag;let d=atob.bind(null);"
            "if(condition){d=atob.bind({})}"
            "if(!condition){d=atob.bind([])}"
            'fetch(d("{E}"));'
        ),
        "empty",
    ),
    _ScalarAtobCfgCase(
        "captured-complement-covers-all-valid",
        (
            "const condition=globalThis.flag;let d=atob.bind({});"
            "if(condition){d=atob.bind(null)}"
            "if(!condition){d=atob.bind(window)}"
            'fetch(d("{E}"));'
        ),
        "decoded",
    ),
    _ScalarAtobCfgCase(
        "stable-const-alias-retains-correlation",
        (
            "const condition=globalThis.flag;const sameCondition=condition;"
            "let d=atob.bind(null);"
            "if(condition){d=atob.bind({})}"
            "if(sameCondition){d=atob.bind(null)}"
            'fetch(d("{E}"));'
        ),
        "decoded",
    ),
    _ScalarAtobCfgCase(
        "conditional-expression-correlated-repair",
        (
            "const condition=globalThis.flag;"
            "let d=condition?atob.bind({}):atob.bind(null);"
            "if(condition){d=atob.bind(window)}"
            'fetch(d("{E}"));'
        ),
        "decoded",
    ),
    _ScalarAtobCfgCase(
        "repeated-global-read-is-not-correlated",
        (
            "let d=atob.bind(null);"
            "if(globalThis.flag){d=atob.bind({})}"
            "if(globalThis.flag){d=atob.bind(null)}"
            'fetch(d("{E}"));'
        ),
        "ambiguous",
    ),
)


def _assert_scalar_atob_cfg_case(case: _ScalarAtobCfgCase) -> None:
    source = case.source()
    decoded, endpoints, events = _authority_endpoint_snapshot(source)
    expected_decoded = [_DECODED] if case.outcome == "decoded" else []
    expected_endpoints = {
        "decoded": [_DECODED],
        "encoded": [_ENCODED],
        "dynamic": ["${dynamic}"],
        "empty": [],
        "ambiguous": ["${dynamic}"],
    }[case.outcome]
    expected_events = (
        [
            {
                "component": "public_config_detector",
                "rule_id": "public-config-detector",
                "phase": "static_atob_execution",
                "reason": "static_atob_origin_ambiguous",
                "partial_results": True,
                "limit": 256,
            }
        ]
        if case.outcome == "ambiguous"
        else []
    )
    expected_events.extend(_http_partial_events(*case.http_reasons))

    assert decoded == expected_decoded
    assert endpoints == expected_endpoints
    assert events == expected_events
    serialized_events = json.dumps(events, allow_nan=False, sort_keys=True)
    assert _ENCODED not in serialized_events
    assert _DECODED not in serialized_events


@pytest.mark.parametrize(
    "case",
    _SCALAR_ATOB_CFG_SWITCH_CASES,
    ids=lambda case: case.name,
)
def test_scalar_atob_cfg_switch_final_state(case: _ScalarAtobCfgCase) -> None:
    _assert_scalar_atob_cfg_case(case)


@pytest.mark.parametrize(
    "case",
    _SCALAR_ATOB_CFG_TRY_CASES,
    ids=lambda case: case.name,
)
def test_scalar_atob_cfg_try_finally_final_state(case: _ScalarAtobCfgCase) -> None:
    _assert_scalar_atob_cfg_case(case)


@pytest.mark.parametrize(
    "case",
    _SCALAR_ATOB_CFG_DESTRUCTURING_CASES,
    ids=lambda case: case.name,
)
def test_scalar_atob_cfg_destructuring_final_state(case: _ScalarAtobCfgCase) -> None:
    _assert_scalar_atob_cfg_case(case)


@pytest.mark.parametrize(
    "case",
    _SCALAR_ATOB_CFG_LOGICAL_CASES,
    ids=lambda case: case.name,
)
def test_scalar_atob_cfg_logical_and_noncallable_final_state(
    case: _ScalarAtobCfgCase,
) -> None:
    _assert_scalar_atob_cfg_case(case)


@pytest.mark.parametrize(
    "case",
    _SCALAR_ATOB_CFG_ITERATION_CASES,
    ids=lambda case: case.name,
)
def test_scalar_atob_cfg_iteration_final_state(case: _ScalarAtobCfgCase) -> None:
    _assert_scalar_atob_cfg_case(case)


@pytest.mark.parametrize(
    "case",
    _SCALAR_ATOB_CFG_CORRELATION_CASES,
    ids=lambda case: case.name,
)
def test_scalar_atob_cfg_stable_condition_correlation(
    case: _ScalarAtobCfgCase,
) -> None:
    _assert_scalar_atob_cfg_case(case)


@pytest.mark.parametrize(
    "case",
    [
        case
        for cases in (
            _SCALAR_ATOB_CFG_SWITCH_CASES,
            _SCALAR_ATOB_CFG_TRY_CASES,
            _SCALAR_ATOB_CFG_CORRELATION_CASES,
        )
        for case in cases
        if case.source() != case.original_source()
    ],
    ids=lambda case: case.name,
)
def test_scalar_atob_cfg_original_ambient_effects_remain_explicit(
    case: _ScalarAtobCfgCase,
) -> None:
    decoded, endpoints, events = _authority_endpoint_snapshot(case.original_source())
    public_reason = (
        "static_atob_origin_ambiguous" if case.outcome == "ambiguous"
        else "static_atob_effect_authority_unresolved" if case.outcome == "decoded"
        else None
    )
    if case.name == "known-throw-before-write":
        http_reasons: tuple[str, ...] = ()
        expected_endpoints = [_DECODED]
    else:
        expected_endpoints = []
        if "new Error" in case.source_template:
            http_reasons = ("escaped_callback_graph_unresolved", "ambient_property_read_unresolved")
        elif "const condition=" in case.source_template:
            http_reasons = ("ambient_property_read_unresolved",)
        else:
            http_reasons = ("ambient_property_read_unresolved", "escaped_callback_graph_unresolved")
        if case.name in {
            "unknown-all-invalid", "finally-valid-repairs", "captured-complement-covers-all-invalid",
        }:
            http_reasons += ("exposed_array_state_unresolved",)
    expected_events = [_d5a14_event(public_reason, limit=256)] if public_reason else []
    if public_reason == "static_atob_effect_authority_unresolved":
        expected_events[0]["phase"] = "static_atob_authority"
    expected_events.extend(_http_partial_events(*http_reasons))
    if case.name in {"known-throw-before-write", "invalid-then-throw-valid-catch"}:
        # Native Error construction with a primitive message cannot invoke a
        # conversion hook. Its throw/catch paths preserve the public decoder.
        public_reason = None
        expected_events = _http_partial_events(*http_reasons)
        expected_decoded = [_DECODED]
    else:
        expected_decoded = []
    assert decoded == expected_decoded
    assert endpoints == expected_endpoints
    assert events == expected_events


def _scalar_atob_cfg_work_source(
    *,
    extra_edge: bool,
    candidate_first: bool,
    include_unrelated_dynamic: bool = False,
    noise_count: int = 2048,
) -> str:
    noise = "".join(
        f"let unrelated{index}=0;unrelated{index}=1;" for index in range(noise_count)
    )
    work = (
        "let miss=atob.bind({});"
        "switch(1){case 1:miss=atob.bind({});break;default:break}"
        "try{miss=atob.bind({})}finally{miss=atob.bind({})}"
        "[miss]=[atob.bind({})];"
        + ("miss=atob.bind({});" if extra_edge else "")
        + 'try{miss("QQ==")}catch(receiverError){}'
    )
    candidate = f'fetch(atob("{_ENCODED}"));'
    ordered = f"{candidate}{work}" if candidate_first else f"{work}{candidate}"
    unrelated = "fetch(globalThis.runtimeValue);" if include_unrelated_dynamic else ""
    return f"{noise}{ordered}{unrelated}"


def _scalar_atob_cfg_analysis_snapshot(
    source: str,
) -> tuple[
    public_config_module.PublicStaticAnalysis,
    list[str],
    list[dict[str, object]],
]:
    parsed = parse_js(source)
    assert parsed.success
    assert not parsed.partial
    assert parsed.ast is not None
    ir = build_ir(parsed.ast, "fixture.js", "fixture-hash")
    context = AnalysisContext(
        file_url="fixture.js",
        file_hash="fixture-hash",
        source_content=source,
    )
    analysis = public_static_analysis(ir, context)
    endpoints = [
        finding.extracted_value
        for finding in authenticated(EndpointDetector().match(ir, context), context.source_content)
        if finding.value_type == "api_endpoint"
    ]
    events = [
        event
        for event in context.metadata.get("analysis_incomplete", [])
        if isinstance(event, dict)
    ]
    return analysis, endpoints, events


def _http_work_bound_event() -> dict[str, object]:
    return {
        "component": "endpoint_detector",
        "rule_id": "endpoint-detector",
        "phase": "http_provenance",
        "reason": "provenance_work_budget_exhausted",
        "partial_results": True,
        "limit": endpoint_module._MAX_HTTP_FLOW_WORK,
        "coverage_preserved": True,
    }


# The static-atob analysis is exact for any amount of unrelated code. The endpoint
# provenance walk is bounded: 64 unrelated bindings fit, the full 2,048 (4,096 statements
# ahead of the request) exhaust its work bound. Past the bound the request is not
# authenticated. It stays an unverified candidate, and the bound is disclosed.
_SCALAR_ATOB_CFG_NOISE_COUNTS = (64, 2048)


def test_scalar_atob_cfg_work_exact_boundary_is_order_invariant(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        public_config_module,
        "_MAX_STATIC_ATOB_TRACE_WORK",
        4,
        raising=False,
    )
    for candidate_first in (False, True):
        for noise_count in _SCALAR_ATOB_CFG_NOISE_COUNTS:
            source = _scalar_atob_cfg_work_source(
                extra_edge=False,
                candidate_first=candidate_first,
                noise_count=noise_count,
            )
            analysis, endpoints, events = _scalar_atob_cfg_analysis_snapshot(source)

            assert analysis.authority_valid is True
            assert [
                candidate.decoded_value for candidate in analysis.atob_candidates
            ] == [_DECODED]
            if noise_count == 64:
                assert endpoints == [_DECODED]
                assert events == []
            else:
                assert endpoints == []
                assert events == [_http_work_bound_event()]


def test_scalar_atob_cfg_work_plus_one_is_atomic_and_order_invariant(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    work_limit = 4
    monkeypatch.setattr(
        public_config_module,
        "_MAX_STATIC_ATOB_TRACE_WORK",
        work_limit,
        raising=False,
    )
    expected_event = {
        "component": "public_config_detector",
        "rule_id": "public-config-detector",
        "phase": "static_atob_execution",
        "reason": "static_atob_origin_work_limit",
        "partial_results": True,
        "limit": work_limit,
    }

    for candidate_first, noise_count in (
        (first, count) for first in (False, True) for count in _SCALAR_ATOB_CFG_NOISE_COUNTS
    ):
        source = _scalar_atob_cfg_work_source(
            extra_edge=True,
            candidate_first=candidate_first,
            include_unrelated_dynamic=True,
            noise_count=noise_count,
        )
        analysis, endpoints, events = _scalar_atob_cfg_analysis_snapshot(source)
        atob_text = f'atob("{_ENCODED}")'
        atob_start = source.index(atob_text)
        atob_range = (atob_start, atob_start + len(atob_text))
        unrelated_text = "globalThis.runtimeValue"
        unrelated_start = source.index(unrelated_text)
        unrelated_range = (unrelated_start, unrelated_start + len(unrelated_text))

        _assert_public_advanced_analysis_abstained(analysis)
        assert analysis.blocked_atob_expression_ranges == ()
        assert analysis._uncertain_atob_expression_ranges == ()
        _assert_call_graph_fallback_degraded_candidate(analysis, atob_range)
        assert unrelated_range not in analysis._uncertain_atob_expression_ranges
        assert "_uncertain_atob_expression_ranges" not in repr(analysis)
        effect_events = [] if candidate_first else [{
            **expected_event,
            "phase": "static_atob_authority",
            "reason": "static_atob_effect_authority_unresolved",
            "limit": 256,
        }]
        if noise_count == 64:
            assert sorted(endpoints) == sorted([_DECODED, "${dynamic}"])
            assert events == [
                *effect_events, expected_event,
                *_http_partial_events(
                    "ambient_property_read_unresolved", "implicit_coercion_unresolved",
                    "escaped_callback_graph_unresolved",
                ),
            ]
        else:
            assert endpoints == []
            assert events == [*effect_events, expected_event, _http_work_bound_event()]
    serialized_event = json.dumps(expected_event, allow_nan=False, sort_keys=True)
    assert _ENCODED not in serialized_event
    assert _DECODED not in serialized_event
    assert "receiverError" not in serialized_event


def _static_atob_call_graph_work_source(
    *,
    noise_count: int,
    candidate_first: bool,
    primitive_result: bool = False,
) -> str:
    candidate = f'function decode(value){{return atob(value)}}fetch(decode("{_ENCODED}"));'
    # Keep unrelated value uncertainty separate from an observable global getter,
    # which could replace atob before the later candidate is evaluated.
    prefix = 'import {runtimeValue} from "runtime-fixture";'
    returned = "typeof runtimeValue" if primitive_result else "runtimeValue"
    runtime = f"function runtime(){{return {returned}}}fetch(runtime());"
    noise = "".join(
        f"function noise{index}(){{return {index}}}noise{index}();" for index in range(noise_count)
    )
    return prefix + (f"{candidate}{noise}{runtime}" if candidate_first else f"{noise}{runtime}{candidate}")


@pytest.mark.parametrize("primitive_result", [False, True], ids=["possible-object", "primitive"])
@pytest.mark.parametrize("candidate_first", [False, True], ids=["valid-last", "valid-first"])
@pytest.mark.parametrize(
    ("noise_count", "expect_complete"),
    [(2, True), (3, False), (4, False)],
    ids=[
        "exact-call-graph-work",
        "call-graph-work-plus-one",
        "valid-after-call-graph-overflow",
    ],
)
def test_static_atob_call_graph_work_cap_has_occurrence_local_abstention(
    monkeypatch: pytest.MonkeyPatch,
    primitive_result: bool,
    candidate_first: bool,
    noise_count: int,
    expect_complete: bool,
) -> None:
    work_limit = 4
    monkeypatch.setattr(
        public_config_module,
        "_MAX_STATIC_ATOB_TRACE_WORK",
        work_limit,
        raising=False,
    )
    source = _static_atob_call_graph_work_source(
        noise_count=noise_count,
        candidate_first=candidate_first,
        primitive_result=primitive_result,
    )
    analysis, endpoints, events = _scalar_atob_cfg_analysis_snapshot(source)
    candidate_text = f'decode("{_ENCODED}")'
    candidate_start = source.index(candidate_text)
    candidate_range = (candidate_start, candidate_start + len(candidate_text))
    runtime_text = "runtime()"
    runtime_start = source.index(runtime_text, source.index("fetch(runtime())"))
    runtime_range = (runtime_start, runtime_start + len(runtime_text))

    expected_endpoints = (
        [_DECODED, "${dynamic}"] if candidate_first
        else ["${dynamic}", _DECODED] if primitive_result
        else ["${dynamic}", "${dynamic}"]
    )
    http_events = [] if primitive_result else _http_partial_events("implicit_coercion_unresolved")
    if expect_complete and (primitive_result or candidate_first):
        assert analysis.source_binding_valid is True
        assert analysis.authority_valid is True
        assert [candidate.decoded_value for candidate in analysis.atob_candidates] == [_DECODED]
        assert analysis._uncertain_atob_expression_ranges == ()
        assert endpoints == expected_endpoints
        assert events == http_events
        return

    if expect_complete:
        assert analysis.source_binding_valid is True
        assert analysis.authority_valid is True
        assert analysis.atob_candidates == ()
    else:
        _assert_public_advanced_analysis_abstained(analysis)
    assert analysis.blocked_atob_expression_ranges == ()
    assert analysis._uncertain_atob_expression_ranges == ()
    _assert_call_graph_fallback_degraded_candidate(analysis, candidate_range)
    assert runtime_range not in analysis._uncertain_atob_expression_ranges
    assert "_uncertain_atob_expression_ranges" not in repr(analysis)
    assert endpoints == expected_endpoints
    expected_public = _call_graph_fallback_event(work_limit)
    if expect_complete:
        expected_public = {
            **expected_public,
            "phase": "static_atob_authority",
            "reason": "static_atob_effect_authority_unresolved",
            "limit": 256,
        }
    assert events == [expected_public, *http_events]


def test_static_atob_call_graph_work_keeps_mixed_dynamic_result(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    work_limit = 4
    monkeypatch.setattr(
        public_config_module,
        "_MAX_STATIC_ATOB_TRACE_WORK",
        work_limit,
        raising=False,
    )
    noise = "".join(
        f"function noise{index}(){{return {index}}}noise{index}();" for index in range(work_limit)
    )
    mixed_helper = (
        "function decode(value){"
        "return globalThis.mode?atob(value):globalThis.runtimeValue"
        "}"
        f'fetch(decode("{_ENCODED}"));'
    )
    source = f"{noise}{mixed_helper}"
    candidate_text = f'decode("{_ENCODED}")'
    candidate_start = source.index(candidate_text)
    candidate_range = (candidate_start, candidate_start + len(candidate_text))

    assert _d5a14_node_fetch_oracle(
        f'globalThis.mode=true;globalThis.runtimeValue="/api/runtime";{mixed_helper}',
        mode="none",
    ) == [_DECODED]
    assert _d5a14_node_fetch_oracle(
        f'globalThis.mode=false;globalThis.runtimeValue="/api/runtime";{mixed_helper}',
        mode="none",
    ) == ["/api/runtime"]

    analysis, endpoints, events = _scalar_atob_cfg_analysis_snapshot(source)
    _assert_public_advanced_analysis_abstained(analysis)
    assert analysis.blocked_atob_expression_ranges == ()
    assert candidate_range not in analysis._uncertain_atob_expression_ranges
    assert endpoints == ["${dynamic}"]
    assert events == [
        {
            "component": "public_config_detector",
            "rule_id": "public-config-detector",
            "phase": "static_atob_execution",
            "reason": "static_atob_origin_work_limit",
            "partial_results": True,
            "limit": work_limit,
        },
        *_http_partial_events(
            "ambient_property_read_unresolved", "escaped_callback_graph_unresolved",
            "implicit_coercion_unresolved",
        ),
    ]


def test_static_atob_call_graph_work_keeps_bound_callable_result_dynamic(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    work_limit = 4
    monkeypatch.setattr(
        public_config_module,
        "_MAX_STATIC_ATOB_TRACE_WORK",
        work_limit,
        raising=False,
    )
    noise = "".join(
        f"function noise{index}(){{return {index}}}noise{index}();" for index in range(work_limit)
    )
    helper = "function makeDecoder(){return atob.bind(null)}fetch(makeDecoder());"
    source = f"{noise}{helper}"
    call_text = "makeDecoder()"
    call_start = source.index(call_text, source.index("fetch(makeDecoder())"))
    call_range = (call_start, call_start + len(call_text))
    runtime_trace = _d5a14_node_fetch_oracle(helper, mode="none")
    assert len(runtime_trace) == 1
    assert runtime_trace != [_DECODED]

    analysis, endpoints, events = _scalar_atob_cfg_analysis_snapshot(source)
    _assert_public_advanced_analysis_abstained(analysis)
    assert call_range not in analysis._uncertain_atob_expression_ranges
    assert endpoints == ["${dynamic}"]
    assert events == [
        _call_graph_fallback_event(work_limit),
        *_http_partial_events("implicit_coercion_unresolved"),
    ]


def test_static_atob_call_graph_work_range_matches_utf16_ast_coordinates(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    work_limit = 4
    monkeypatch.setattr(
        public_config_module,
        "_MAX_STATIC_ATOB_TRACE_WORK",
        work_limit,
        raising=False,
    )
    source = f'"{chr(0x1F4A5)}";' + _static_atob_call_graph_work_source(
        noise_count=3,
        candidate_first=False,
        primitive_result=True,
    )
    parsed = parse_js(source)
    assert parsed.success
    assert not parsed.partial
    assert parsed.ast is not None
    ast = parsed.ast

    def utf16_offset(offset: int) -> int:
        return len(source[:offset].encode("utf-16-le")) // 2

    for node in _iter_ast_dicts(ast):
        node_range = node.get("range")
        if (
            isinstance(node_range, list)
            and len(node_range) == 2
            and all(type(offset) is int for offset in node_range)
        ):
            node_range[:] = [utf16_offset(node_range[0]), utf16_offset(node_range[1])]
        location = node.get("loc")
        if isinstance(location, dict):
            for edge in ("start", "end"):
                point = location.get(edge)
                if (
                    isinstance(point, dict)
                    and point.get("line") == 1
                    and type(point.get("column")) is int
                ):
                    point["column"] = utf16_offset(point["column"])
    attach_ast_source_coordinate_metadata(ast, source, "utf16_code_unit")
    decode_calls = [
        node
        for node in _iter_ast_dicts(ast)
        if node.get("type") == "CallExpression"
        and isinstance(node.get("callee"), dict)
        and node["callee"].get("type") == "Identifier"
        and node["callee"].get("name") == "decode"
    ]
    assert len(decode_calls) == 1
    raw_range = decode_calls[0].get("range")
    assert isinstance(raw_range, list)
    assert len(raw_range) == 2
    assert all(type(offset) is int for offset in raw_range)
    candidate_range = (raw_range[0], raw_range[1])

    ir = build_ir(ast, "fixture.js", "fixture-hash")
    context = AnalysisContext(
        file_url="fixture.js",
        file_hash="fixture-hash",
        source_content=source,
    )
    analysis = public_static_analysis(ir, context)
    endpoints = [
        finding.extracted_value
        for finding in authenticated(EndpointDetector().match(ir, context), context.source_content)
        if finding.value_type == "api_endpoint"
    ]
    events = [
        event
        for event in context.metadata.get("analysis_incomplete", [])
        if isinstance(event, dict)
    ]
    _assert_public_advanced_analysis_abstained(analysis)
    assert analysis.source_offsets_are_utf16 is True
    assert analysis._uncertain_atob_expression_ranges == ()
    _assert_call_graph_fallback_degraded_candidate(analysis, candidate_range)
    assert sorted(endpoints) == sorted([_DECODED, "${dynamic}"])
    assert [event.get("reason") for event in events] == ["static_atob_origin_work_limit"]


def _scalar_atob_cfg_scaling_source(*, units: int, include_noise: bool) -> str:
    noise = (
        "".join(f"let free{index}=0;free{index}=1;" for index in range(2048))
        if include_noise
        else ""
    )
    effects = "".join(
        (
            f"switch({index}){{case {index}:d=atob.bind({{}});break;}}"
            f"[d]=[atob.bind(null)];"
            "for(d of [atob.bind({}),atob.bind(null)]){}"
        )
        for index in range(units)
    )
    return f'{noise}let d=atob.bind({{}});{effects}fetch(d("{_ENCODED}"));'


def test_scalar_atob_cfg_work_scaling_is_linear_repeat_stable_and_binding_local(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        public_config_module,
        "_MAX_STATIC_ATOB_TRACE_WORK",
        100_000,
        raising=False,
    )
    analyzer_type = public_config_module._StaticStringAnalyzer
    original_consume = analyzer_type._consume_atob_binding_state_work
    observed_work = 0

    def counted_consume(
        analyzer: public_config_module._StaticStringAnalyzer,
    ) -> bool:
        nonlocal observed_work
        observed_work += 1
        return bool(original_consume(analyzer))

    monkeypatch.setattr(
        analyzer_type,
        "_consume_atob_binding_state_work",
        counted_consume,
    )

    def measure(source: str) -> tuple[int, public_config_module.PublicStaticAnalysis]:
        nonlocal observed_work
        observed_work = 0
        parsed = parse_js(source)
        assert parsed.success
        assert not parsed.partial
        assert parsed.ast is not None
        ir = build_ir(parsed.ast, "fixture.js", "fixture-hash")
        context = AnalysisContext(
            file_url="fixture.js",
            file_hash="fixture-hash",
            source_content=source,
        )
        analysis = public_static_analysis(ir, context)
        return observed_work, analysis

    small_source = _scalar_atob_cfg_scaling_source(units=4, include_noise=False)
    small_noise_source = _scalar_atob_cfg_scaling_source(units=4, include_noise=True)
    large_source = _scalar_atob_cfg_scaling_source(units=8, include_noise=False)
    large_noise_source = _scalar_atob_cfg_scaling_source(units=8, include_noise=True)
    small_work, small = measure(small_source)
    small_repeat_work, small_repeat = measure(small_source)
    small_noise_work, small_noise = measure(small_noise_source)
    large_work, large = measure(large_source)
    large_repeat_work, large_repeat = measure(large_source)
    large_noise_work, large_noise = measure(large_noise_source)

    assert small_work > 0
    assert small_repeat_work == small_work
    assert small_noise_work == small_work
    assert large_repeat_work == large_work
    assert large_noise_work == large_work
    assert small == small_repeat
    assert large == large_repeat
    assert small.authority_valid is True
    assert large.authority_valid is True
    for analysis in (small, small_noise, large, large_noise):
        assert analysis.authority_valid is True
        assert [candidate.decoded_value for candidate in analysis.atob_candidates] == [_DECODED]
    assert small_work <= large_work <= (2 * small_work) + 2


@dataclass(frozen=True, slots=True)
class _ScalarAtobD5a10Variant:
    source_template: str
    outcome: str
    public_effect: bool = False
    http_reasons: tuple[str, ...] = ()
    endpoint_values: tuple[str, ...] | None = None

    def source(self) -> str:
        return self.source_template.replace("{E}", _ENCODED)


def _scalar_frontier_lexical_source(source: str) -> str:
    """Acquire branch inputs without an ambient getter; keep the original separately."""
    names = sorted(set(re.findall(r"globalThis\.(flag|other|noise\d+)", source)))
    if not names:
        return source
    for name in names:
        source = re.sub(r"globalThis\." + re.escape(name) + r"\b", "fixture_" + name, source)
    imports = ",".join(name + " as fixture_" + name for name in names)
    return 'import{' + imports + '}from"frontier-controls";' + source


@dataclass(frozen=True, slots=True)
class _ScalarAtobD5a10Case:
    name: str
    variants: tuple[_ScalarAtobD5a10Variant, ...]


def _d5a10_variant(
    source_template: str, outcome: str, *, public_effect: bool = False,
    http_reasons: tuple[str, ...] = (), endpoint_values: tuple[str, ...] | None = None,
) -> _ScalarAtobD5a10Variant:
    return _ScalarAtobD5a10Variant(source_template, outcome, public_effect, http_reasons, endpoint_values)


_SCALAR_ATOB_D5A10_STATEMENT_FRONTIER_CASES = (
    _ScalarAtobD5a10Case(
        "same-use-sequence-prefix-valid",
        (_d5a10_variant('let d=0;(d||=atob,fetch(d("{E}")));', "decoded"),),
    ),
    _ScalarAtobD5a10Case(
        "same-use-sequence-prefix-invalid",
        (_d5a10_variant('let d=atob;(d+=1,fetch(d("{E}")));', "empty", http_reasons=('member_update_semantics_unresolved',)),),
    ),
    _ScalarAtobD5a10Case(
        "same-use-call-arguments-valid",
        (
            _d5a10_variant(
                'function consume(){}let d=0;consume(d||=atob,fetch(d("{E}")));',
                "decoded",
            ),
        ),
    ),
    _ScalarAtobD5a10Case(
        "same-use-call-arguments-invalid",
        (
            _d5a10_variant(
                'function consume(){}let d=atob;consume(d+=1,fetch(d("{E}")));',
                "empty", http_reasons=('member_update_semantics_unresolved',),
            ),
        ),
    ),
    _ScalarAtobD5a10Case(
        "same-use-array-elements-valid",
        (_d5a10_variant('let d=0;[d||=atob,fetch(d("{E}"))];', "decoded"),),
    ),
    _ScalarAtobD5a10Case(
        "same-use-object-properties-invalid",
        (
            _d5a10_variant(
                'let d=atob;({first:(d+=1),second:fetch(d("{E}"))});',
                "empty", http_reasons=('member_update_semantics_unresolved',),
            ),
        ),
    ),
    _ScalarAtobD5a10Case(
        "same-use-member-object-before-key-valid",
        (
            _d5a10_variant(
                'let d=0;(d||=atob,globalThis.table)[fetch(d("{E}"))];',
                "decoded", public_effect=True, http_reasons=('ambient_property_read_unresolved', 'escaped_callback_graph_unresolved', 'member_update_semantics_unresolved'),
            ),
        ),
    ),
    _ScalarAtobD5a10Case(
        "same-use-member-object-before-key-invalid",
        (
            _d5a10_variant(
                'let d=atob;(d+=1,globalThis.table)[fetch(d("{E}"))];',
                "empty", http_reasons=('member_update_semantics_unresolved', 'ambient_property_read_unresolved'),
            ),
        ),
    ),
    _ScalarAtobD5a10Case(
        "declaration-single-initializer-valid",
        (
            _d5a10_variant(
                'let d=0;const captured=(d||=atob);fetch(d("{E}"));',
                "decoded",
            ),
        ),
    ),
    _ScalarAtobD5a10Case(
        "declaration-single-initializer-invalid",
        (
            _d5a10_variant(
                'let d=atob;const captured=(d+=1);fetch(d("{E}"));',
                "empty", http_reasons=('member_update_semantics_unresolved',),
            ),
        ),
    ),
    _ScalarAtobD5a10Case(
        "declaration-same-statement-suffix-valid",
        (
            _d5a10_variant(
                'let d=0,captured=(d||=atob);fetch(d("{E}"));',
                "decoded",
            ),
        ),
    ),
    _ScalarAtobD5a10Case(
        "declaration-same-statement-suffix-invalid",
        (
            _d5a10_variant(
                'let d=atob,captured=(d+=1);fetch(d("{E}"));',
                "empty", http_reasons=('member_update_semantics_unresolved',),
            ),
        ),
    ),
    _ScalarAtobD5a10Case(
        "declaration-prefix-commits-before-abrupt-suffix",
        (
            _d5a10_variant(
                ('let d=0;try{const first=(d=atob),second=missing}catch(error){}fetch(d("{E}"));'),
                "decoded",
            ),
        ),
    ),
    _ScalarAtobD5a10Case(
        "declaration-abrupt-prefix-skips-invalid-suffix",
        (
            _d5a10_variant(
                ('let d=atob;try{const first=missing,second=(d=0)}catch(error){}fetch(d("{E}"));'),
                "decoded",
            ),
        ),
    ),
    _ScalarAtobD5a10Case(
        "declaration-possible-abrupt-prefix-joins-suffix",
        (
            _d5a10_variant(
                (
                    "let d=atob;"
                    "try{const first=globalThis.maybe(),second=(d=0)}"
                    'catch(error){}fetch(d("{E}"));'
                ),
                "ambiguous", http_reasons=('ambient_property_read_unresolved', 'escaped_callback_graph_unresolved'),
            ),
        ),
    ),
    _ScalarAtobD5a10Case(
        "declaration-initializer-contained-use",
        (
            _d5a10_variant(
                'let d=0;const first=(d||=atob),value=d("{E}");fetch(value);',
                "decoded",
            ),
        ),
    ),
    _ScalarAtobD5a10Case(
        "lexical-root-declaration-nested-use-valid",
        (_d5a10_variant('let d=0;{d||=atob;fetch(d("{E}"));}', "decoded"),),
    ),
    _ScalarAtobD5a10Case(
        "lexical-root-declaration-nested-use-invalid",
        (_d5a10_variant('let d=atob;{d+=1;fetch(d("{E}"));}', "empty", http_reasons=('member_update_semantics_unresolved',)),),
    ),
    _ScalarAtobD5a10Case(
        "lexical-nested-declaration-same-list-valid",
        (_d5a10_variant('{let d=0;d||=atob;fetch(d("{E}"));}', "decoded"),),
    ),
    _ScalarAtobD5a10Case(
        "lexical-nested-declaration-same-list-invalid",
        (_d5a10_variant('{let d=atob;d+=1;fetch(d("{E}"));}', "empty", http_reasons=('member_update_semantics_unresolved',)),),
    ),
    _ScalarAtobD5a10Case(
        "lexical-invoked-function-true-branch-valid",
        (
            _d5a10_variant(
                'function run(){let d=0;if(true){d||=atob;fetch(d("{E}"));}}run();',
                "decoded",
            ),
            _d5a10_variant(
                'function run(){{let d=0;d||=atob;fetch(d("{E}"));}}run();',
                "decoded",
            ),
        ),
    ),
    _ScalarAtobD5a10Case(
        "lexical-invoked-function-true-branch-invalid",
        (
            _d5a10_variant(
                'function run(){let d=atob;if(true){d+=1;fetch(d("{E}"));}}run();',
                "empty", http_reasons=('member_update_semantics_unresolved',),
            ),
        ),
    ),
    _ScalarAtobD5a10Case(
        "lexical-sibling-block-and-false-branch-valid",
        (
            _d5a10_variant('let d=0;{d||=atob}{fetch(d("{E}"));}', "decoded"),
            _d5a10_variant(
                'let d=atob;if(false){d+=1}{fetch(d("{E}"));}',
                "decoded",
            ),
        ),
    ),
    _ScalarAtobD5a10Case(
        "lexical-sibling-block-and-false-branch-invalid",
        (
            _d5a10_variant('let d=atob;{d+=1}{fetch(d("{E}"));}', "empty", http_reasons=('member_update_semantics_unresolved',)),
            _d5a10_variant(
                'let d=0;if(false){d=atob}{fetch(d("{E}"));}',
                "empty",
            ),
        ),
    ),
)


def _assert_scalar_atob_d5a10_variant(variant: _ScalarAtobD5a10Variant) -> None:
    analysis, endpoints, events = _scalar_atob_cfg_analysis_snapshot(variant.source())
    expected_decoded = [_DECODED] if variant.outcome == "decoded" and not variant.public_effect else []
    expected_endpoints = {
        "decoded": [_DECODED],
        "dynamic": ["${dynamic}"],
        "empty": [],
        "ambiguous": [],
    }[variant.outcome]
    if variant.public_effect:
        expected_endpoints = []
    if variant.endpoint_values is not None:
        expected_endpoints = list(variant.endpoint_values)
    expected_events = (
        [
            {
                "component": "public_config_detector",
                "rule_id": "public-config-detector",
                "phase": "static_atob_execution",
                "reason": "static_atob_origin_ambiguous",
                "partial_results": True,
                "limit": 256,
            }
        ]
        if variant.outcome == "ambiguous"
        else []
    )
    if variant.public_effect:
        expected_events = [{
            "component": "public_config_detector", "rule_id": "public-config-detector",
            "phase": "static_atob_authority", "reason": "static_atob_effect_authority_unresolved",
            "partial_results": True, "limit": 256,
        }]
    expected_events.extend(_http_partial_events(*variant.http_reasons))

    assert analysis.source_binding_valid is True
    assert analysis.authority_valid is (variant.outcome != "ambiguous")
    assert [candidate.decoded_value for candidate in analysis.atob_candidates] == expected_decoded
    assert endpoints == expected_endpoints
    assert events == expected_events
    assert all(value not in {"${dynamic}", _ENCODED} for value in expected_decoded)
    serialized_events = json.dumps(events, allow_nan=False, sort_keys=True)
    assert _ENCODED not in serialized_events
    assert _DECODED not in serialized_events
    assert "missing" not in serialized_events


@pytest.mark.parametrize(
    "case",
    _SCALAR_ATOB_D5A10_STATEMENT_FRONTIER_CASES,
    ids=lambda case: case.name,
)
def test_scalar_atob_frontier_d5a10_statement_frontier(
    case: _ScalarAtobD5a10Case,
) -> None:
    for variant in case.variants:
        _assert_scalar_atob_d5a10_variant(variant)


_SCALAR_ATOB_D5A10_EVALUATED_EFFECT_CASES = (
    _ScalarAtobD5a10Case(
        "if-test-validates-before-branch",
        (_d5a10_variant('let d=0;if(d||=atob){}fetch(d("{E}"));', "decoded"),),
    ),
    _ScalarAtobD5a10Case(
        "if-test-invalidates-before-branch",
        (_d5a10_variant('let d=atob;if((d+=1,false)){}fetch(d("{E}"));', "empty", http_reasons=('member_update_semantics_unresolved',)),),
    ),
    _ScalarAtobD5a10Case(
        "conditional-test-validates-before-selection",
        (_d5a10_variant('let d=0;(d||=atob)?0:1;fetch(d("{E}"));', "decoded"),),
    ),
    _ScalarAtobD5a10Case(
        "conditional-test-invalidates-before-selection",
        (_d5a10_variant('let d=atob;(d+=1)?0:1;fetch(d("{E}"));', "empty", http_reasons=('member_update_semantics_unresolved',)),),
    ),
    _ScalarAtobD5a10Case(
        "switch-discriminant-validates-before-selection",
        (
            _d5a10_variant(
                'let d=0;switch((d=atob,1)){case 1:break}fetch(d("{E}"));',
                "decoded",
            ),
        ),
    ),
    _ScalarAtobD5a10Case(
        "switch-discriminant-invalidates-before-selection",
        (
            _d5a10_variant(
                'let d=atob;switch((d=0,1)){case 1:break}fetch(d("{E}"));',
                "empty",
            ),
        ),
    ),
    _ScalarAtobD5a10Case(
        "switch-ordered-case-test-validates",
        (
            _d5a10_variant(
                ('let d=0;switch(2){case(d=atob,1):break;case 2:break}fetch(d("{E}"));'),
                "decoded",
            ),
        ),
    ),
    _ScalarAtobD5a10Case(
        "switch-ordered-case-test-invalidates",
        (
            _d5a10_variant(
                ('let d=atob;switch(2){case(d=0,1):break;case 2:break}fetch(d("{E}"));'),
                "empty",
            ),
        ),
    ),
    _ScalarAtobD5a10Case(
        "switch-default-after-ordered-tests",
        (
            _d5a10_variant(
                ('let d=0;switch(2){case(d=atob,1):break;default:break}fetch(d("{E}"));'),
                "decoded",
            ),
            _d5a10_variant(
                ('let d=atob;switch(2){case(d=0,1):break;default:break}fetch(d("{E}"));'),
                "empty",
            ),
        ),
    ),
    _ScalarAtobD5a10Case(
        "switch-labeled-mixed-break-exit",
        (
            _d5a10_variant(
                ('let d=0;outer:switch(1){case 1:d=atob;break outer;default:d=0}fetch(d("{E}"));'),
                "decoded",
            ),
            _d5a10_variant(
                (
                    "let d=atob;"
                    "outer:switch(1){case 1:d=0;break outer;default:d=atob}"
                    'fetch(d("{E}"));'
                ),
                "empty",
            ),
        ),
    ),
    _ScalarAtobD5a10Case(
        "while-test-validates-before-false-exit",
        (
            _d5a10_variant(
                'let d=0;while((d=atob,false)){}fetch(d("{E}"));',
                "decoded",
            ),
        ),
    ),
    _ScalarAtobD5a10Case(
        "while-test-invalidates-before-false-exit",
        (
            _d5a10_variant(
                'let d=atob;while((d=0,false)){}fetch(d("{E}"));',
                "empty",
            ),
        ),
    ),
    _ScalarAtobD5a10Case(
        "do-test-validates-after-first-body",
        (
            _d5a10_variant(
                'let d=0;do{}while((d=atob,false));fetch(d("{E}"));',
                "decoded",
            ),
        ),
    ),
    _ScalarAtobD5a10Case(
        "do-test-invalidates-after-first-body",
        (
            _d5a10_variant(
                'let d=atob;do{}while((d=0,false));fetch(d("{E}"));',
                "empty",
            ),
        ),
    ),
    _ScalarAtobD5a10Case(
        "for-init-and-skipped-update-order",
        (
            _d5a10_variant(
                'let d=0;for(d||=atob;false;d+=1){}fetch(d("{E}"));',
                "decoded",
            ),
            _d5a10_variant(
                'let d=atob;for(d+=1;false;d=atob){}fetch(d("{E}"));',
                "empty", http_reasons=('member_update_semantics_unresolved',),
            ),
            _d5a10_variant(
                ('let d=atob;for(;globalThis.once;d=0){break}fetch(d("{E}"));'),
                "decoded", public_effect=True, http_reasons=('ambient_property_read_unresolved', 'escaped_callback_graph_unresolved'),
            ),
        ),
    ),
    _ScalarAtobD5a10Case(
        "for-of-iterable-rhs-effects",
        (
            _d5a10_variant(
                (
                    "let d=0;"
                    "try{for(const value of (d=atob,globalThis.values)){}}"
                    'catch(error){}fetch(d("{E}"));'
                ),
                "decoded", public_effect=True, http_reasons=('ambient_property_read_unresolved', 'implicit_iteration_unresolved', 'escaped_callback_graph_unresolved'),
            ),
            _d5a10_variant(
                (
                    "let d=atob;"
                    "try{for(const value of (d=0,globalThis.values)){}}"
                    'catch(error){}fetch(d("{E}"));'
                ),
                "empty", http_reasons=('ambient_property_read_unresolved', 'implicit_iteration_unresolved'),
            ),
        ),
    ),
    _ScalarAtobD5a10Case(
        "throw-argument-validates-before-throw",
        (
            _d5a10_variant(
                'let d=0;try{throw(d=atob)}catch(error){}fetch(d("{E}"));',
                "decoded",
            ),
        ),
    ),
    _ScalarAtobD5a10Case(
        "throw-argument-invalidates-before-throw",
        (
            _d5a10_variant(
                'let d=atob;try{throw(d=0)}catch(error){}fetch(d("{E}"));',
                "empty",
            ),
        ),
    ),
    _ScalarAtobD5a10Case(
        "throw-argument-prefix-commits-before-abrupt-suffix",
        (
            _d5a10_variant(
                ('let d=0;try{throw(d=atob,missing)}catch(error){}fetch(d("{E}"));'),
                "decoded",
            ),
            _d5a10_variant(
                ('let d=atob;try{throw(d=0,missing)}catch(error){}fetch(d("{E}"));'),
                "empty",
            ),
        ),
    ),
    _ScalarAtobD5a10Case(
        "throw-argument-abrupt-prefix-skips-suffix",
        (
            _d5a10_variant(
                ('let d=atob;try{throw(missing,d=0)}catch(error){}fetch(d("{E}"));'),
                "decoded",
            ),
            _d5a10_variant(
                ('let d=0;try{throw(missing,d=atob)}catch(error){}fetch(d("{E}"));'),
                "empty",
            ),
        ),
    ),
    _ScalarAtobD5a10Case(
        "ordered-call-arguments",
        (
            _d5a10_variant(
                ('let d=0;try{globalThis.consume(d=atob)}catch(error){}fetch(d("{E}"));'),
                "decoded", public_effect=True, http_reasons=('ambient_property_read_unresolved',),
            ),
            _d5a10_variant(
                ('let d=atob;try{globalThis.consume(d=0)}catch(error){}fetch(d("{E}"));'),
                "empty", http_reasons=('ambient_property_read_unresolved',),
            ),
        ),
    ),
    _ScalarAtobD5a10Case(
        "ordered-new-arguments",
        (
            _d5a10_variant(
                ('let d=0;try{new globalThis.Constructor(d=atob)}catch(error){}fetch(d("{E}"));'),
                "decoded", public_effect=True, http_reasons=('ambient_property_read_unresolved',),
            ),
            _d5a10_variant(
                ('let d=atob;try{new globalThis.Constructor(d=0)}catch(error){}fetch(d("{E}"));'),
                "empty", http_reasons=('ambient_property_read_unresolved',),
            ),
        ),
    ),
    _ScalarAtobD5a10Case(
        "ordered-member-computed-key",
        (
            _d5a10_variant(
                'let d=0;try{globalThis.table[d=atob]}catch(error){}fetch(d("{E}"));',
                "decoded", public_effect=True, http_reasons=('ambient_property_read_unresolved', 'member_update_semantics_unresolved'),
            ),
            _d5a10_variant(
                'let d=atob;try{globalThis.table[d=0]}catch(error){}fetch(d("{E}"));',
                "empty", http_reasons=('ambient_property_read_unresolved',),
            ),
        ),
    ),
    _ScalarAtobD5a10Case(
        "ordered-assignment-lhs-computed-key",
        (
            _d5a10_variant(
                ('let d=0;try{globalThis.table[d=atob]=1}catch(error){}fetch(d("{E}"));'),
                "decoded", public_effect=True, http_reasons=('ambient_property_read_unresolved', 'member_update_semantics_unresolved'),
            ),
            _d5a10_variant(
                ('let d=atob;try{globalThis.table[d=0]=1}catch(error){}fetch(d("{E}"));'),
                "empty", http_reasons=('ambient_property_read_unresolved', 'member_update_semantics_unresolved'),
            ),
        ),
    ),
    _ScalarAtobD5a10Case(
        "ordered-array-elements",
        (
            _d5a10_variant(
                'let d=0;try{[d=atob]}catch(error){}fetch(d("{E}"));',
                "decoded",
            ),
            _d5a10_variant(
                'let d=atob;try{[d=0]}catch(error){}fetch(d("{E}"));',
                "empty",
            ),
        ),
    ),
    _ScalarAtobD5a10Case(
        "ordered-object-property-values",
        (
            _d5a10_variant(
                'let d=0;try{({value:(d=atob)})}catch(error){}fetch(d("{E}"));',
                "decoded",
            ),
            _d5a10_variant(
                'let d=atob;try{({value:(d=0)})}catch(error){}fetch(d("{E}"));',
                "empty",
            ),
        ),
    ),
    _ScalarAtobD5a10Case(
        "ordered-template-substitutions",
        (
            _d5a10_variant(
                'let d=0;try{`${d=atob}`}catch(error){}fetch(d("{E}"));',
                "decoded", public_effect=True, http_reasons=('implicit_coercion_unresolved',), endpoint_values=('/api/admin-export',),
            ),
            _d5a10_variant(
                'let d=atob;try{`${d=0}`}catch(error){}fetch(d("{E}"));',
                "empty",
            ),
        ),
    ),
    _ScalarAtobD5a10Case(
        "ordered-tagged-template-substitutions",
        (
            _d5a10_variant(
                ('let d=0;try{globalThis.tag`${d=atob}`}catch(error){}fetch(d("{E}"));'),
                "decoded", public_effect=True, http_reasons=('ambient_property_read_unresolved',),
            ),
            _d5a10_variant(
                ('let d=atob;try{globalThis.tag`${d=0}`}catch(error){}fetch(d("{E}"));'),
                "empty", http_reasons=('ambient_property_read_unresolved',),
            ),
        ),
    ),
)


@pytest.mark.parametrize(
    "case",
    _SCALAR_ATOB_D5A10_EVALUATED_EFFECT_CASES,
    ids=lambda case: case.name,
)
def test_scalar_atob_frontier_d5a10_evaluated_effect_frontier(
    case: _ScalarAtobD5a10Case,
) -> None:
    for variant in case.variants:
        _assert_scalar_atob_d5a10_variant(variant)


_SCALAR_ATOB_D5A10_PATTERN_VALUE_ABRUPT_CASES = (
    _ScalarAtobD5a10Case(
        "unknown-array-destructuring-joins-values-and-throws",
        (
            _d5a10_variant(
                ('let d=atob;try{[d]=globalThis.values}catch(error){}fetch(d("{E}"));'),
                "ambiguous", http_reasons=('ambient_property_read_unresolved',),
            ),
        ),
    ),
    _ScalarAtobD5a10Case(
        "unknown-object-destructuring-joins-values-and-getter-throws",
        (
            _d5a10_variant(
                ('let d=atob;try{({value:d}=globalThis.object)}catch(error){}fetch(d("{E}"));'),
                "ambiguous", http_reasons=('ambient_property_read_unresolved', 'escaped_callback_graph_unresolved'),
            ),
        ),
    ),
    _ScalarAtobD5a10Case(
        "exact-array-destructuring-control",
        (
            _d5a10_variant(
                'let d=0;[d]=[atob];fetch(d("{E}"));',
                "decoded",
            ),
        ),
    ),
    _ScalarAtobD5a10Case(
        "exact-object-destructuring-control",
        (
            _d5a10_variant(
                'let d=atob;({value:d}={value:0});fetch(d("{E}"));',
                "empty",
            ),
        ),
    ),
    _ScalarAtobD5a10Case(
        "exact-undefined-slot-and-default",
        (
            _d5a10_variant(
                'let d=0;[d=atob]=[undefined];fetch(d("{E}"));',
                "decoded",
            ),
            _d5a10_variant(
                'let d=atob;[d]=[undefined];fetch(d("{E}"));',
                "empty",
            ),
        ),
    ),
    _ScalarAtobD5a10Case(
        "null-array-destructuring-is-abrupt-before-target",
        (
            _d5a10_variant(
                'let d=atob;try{[d]=null}catch(error){}fetch(d("{E}"));',
                "decoded",
            ),
        ),
    ),
    _ScalarAtobD5a10Case(
        "null-versus-nonnull-literal-object-pattern",
        (
            _d5a10_variant(
                'let d=atob;try{({value:d}=null)}catch(error){}fetch(d("{E}"));',
                "decoded",
            ),
            _d5a10_variant(
                'let d=atob;try{({value:d}=0)}catch(error){}fetch(d("{E}"));',
                "empty", http_reasons=('implicit_coercion_unresolved',), endpoint_values=('${dynamic}',),
            ),
        ),
    ),
    _ScalarAtobD5a10Case(
        "default-expression-throws-before-target-commit",
        (
            _d5a10_variant(
                ('let d=atob;try{[d=missing]=[undefined]}catch(error){}fetch(d("{E}"));'),
                "decoded",
            ),
        ),
    ),
    _ScalarAtobD5a10Case(
        "pattern-target-commits-before-later-nested-throw",
        (
            _d5a10_variant(
                (
                    "let d=0;let nested;"
                    "try{[d,{value:nested}]=[atob,null]}"
                    'catch(error){}fetch(d("{E}"));'
                ),
                "decoded",
            ),
        ),
    ),
    _ScalarAtobD5a10Case(
        "catch-parameter-binding-and-abrupt-order",
        (
            _d5a10_variant(
                (
                    "let d=atob;"
                    "try{try{throw null}catch({value}){d=0}}"
                    'catch(error){}fetch(d("{E}"));'
                ),
                "decoded",
            ),
            _d5a10_variant(
                (
                    "let d=0;"
                    "try{try{throw {}}catch({value=(d=atob)}){d=0}}"
                    'catch(error){}fetch(d("{E}"));'
                ),
                "empty",
            ),
            _d5a10_variant(
                (
                    "let d=0;"
                    "try{try{throw {nested:null}}"
                    "catch({[d=atob]:first,nested:{value:second}}){d=0}}"
                    'catch(error){}fetch(d("{E}"));'
                ),
                "decoded", public_effect=True, http_reasons=('member_update_semantics_unresolved', 'implicit_coercion_unresolved'),
            ),
            _d5a10_variant(
                (
                    "let d=0;"
                    "try{try{throw {}}catch({value=(d=atob,missing)}){d=0}}"
                    'catch(error){}fetch(d("{E}"));'
                ),
                "decoded",
            ),
        ),
    ),
    _ScalarAtobD5a10Case(
        "empty-template-is-falsy",
        (
            _d5a10_variant(
                'let d=``;d||=atob;fetch(d("{E}"));',
                "decoded",
            ),
        ),
    ),
    _ScalarAtobD5a10Case(
        "nonempty-template-is-truthy",
        (
            _d5a10_variant(
                'let d=`value`;d||=atob;fetch(d("{E}"));',
                "empty",
            ),
        ),
    ),
    _ScalarAtobD5a10Case(
        "exact-update-value-transition",
        (
            _d5a10_variant(
                'let d=-1;d++;d||=atob;fetch(d("{E}"));',
                "decoded",
            ),
            _d5a10_variant(
                'let d=0;d++;d||=atob;fetch(d("{E}"));',
                "empty",
            ),
        ),
    ),
    _ScalarAtobD5a10Case(
        "exact-compound-value-transition",
        (
            _d5a10_variant(
                'let d="";d+="";d||=atob;fetch(d("{E}"));',
                "decoded",
            ),
            _d5a10_variant(
                'let d="";d+="value";d||=atob;fetch(d("{E}"));',
                "empty",
            ),
        ),
    ),
    _ScalarAtobD5a10Case(
        "known-no-throw-helper-does-not-enter-catch",
        (
            _d5a10_variant(
                (
                    "function noThrow(){return 1}"
                    "let d=0;"
                    "try{noThrow();d=atob}catch(error){d=0}"
                    'fetch(d("{E}"));'
                ),
                "decoded",
            ),
        ),
    ),
    _ScalarAtobD5a10Case(
        "definite-abrupt-versus-unknown-call",
        (
            _d5a10_variant(
                'let d=atob;try{null.value;d=0}catch(error){}fetch(d("{E}"));',
                "decoded",
            ),
            _d5a10_variant(
                'let d=atob;try{(0)();d=0}catch(error){}fetch(d("{E}"));',
                "decoded",
            ),
            _d5a10_variant(
                ('let d=atob;try{new (()=>{});d=0}catch(error){}fetch(d("{E}"));'),
                "decoded",
            ),
            _d5a10_variant(
                'let d=atob;try{(0)`value`;d=0}catch(error){}fetch(d("{E}"));',
                "decoded",
            ),
            _d5a10_variant(
                (
                    "function fail(){throw new Error('known')}"
                    "let d=atob;"
                    "try{fail();d=0}catch(error){}"
                    'fetch(d("{E}"));'
                ),
                "decoded", endpoint_values=('/api/admin-export',),
            ),
            _d5a10_variant(
                ('let d=atob;try{globalThis.maybe();d=0}catch(error){}fetch(d("{E}"));'),
                "ambiguous", http_reasons=('ambient_property_read_unresolved', 'escaped_callback_graph_unresolved'),
            ),
        ),
    ),
)


@pytest.mark.parametrize(
    "case",
    _SCALAR_ATOB_D5A10_PATTERN_VALUE_ABRUPT_CASES,
    ids=lambda case: case.name,
)
def test_scalar_atob_frontier_d5a10_pattern_value_abrupt_semantics(
    case: _ScalarAtobD5a10Case,
) -> None:
    for variant in case.variants:
        _assert_scalar_atob_d5a10_variant(variant)


_SCALAR_ATOB_D5A10_COMPLETION_ITERATION_CASES = (
    _ScalarAtobD5a10Case(
        "switch-consumes-own-unlabeled-break",
        (
            _d5a10_variant(
                ('let d=0;switch(1){case 1:d=atob;break;default:d=0}fetch(d("{E}"));'),
                "decoded",
            ),
            _d5a10_variant(
                ('let d=atob;switch(1){case 1:d=0;break;default:d=atob}fetch(d("{E}"));'),
                "empty",
            ),
        ),
    ),
    _ScalarAtobD5a10Case(
        "switch-consumes-own-matching-labeled-break",
        (
            _d5a10_variant(
                (
                    "let d=0;"
                    "selected:switch(1){case 1:d=atob;break selected;default:d=0}"
                    'fetch(d("{E}"));'
                ),
                "decoded",
            ),
            _d5a10_variant(
                (
                    "let d=atob;"
                    "selected:switch(1){case 1:d=0;break selected;default:d=atob}"
                    'fetch(d("{E}"));'
                ),
                "empty",
            ),
        ),
    ),
    _ScalarAtobD5a10Case(
        "switch-propagates-nonmatching-labeled-break",
        (
            _d5a10_variant(
                ('let d=0;outer:{switch(1){case 1:d=atob;break outer}d=0}fetch(d("{E}"));'),
                "decoded",
            ),
            _d5a10_variant(
                ('let d=atob;outer:{switch(1){case 1:d=0;break outer}d=atob}fetch(d("{E}"));'),
                "empty",
            ),
        ),
    ),
    _ScalarAtobD5a10Case(
        "loop-consumes-own-unlabeled-and-matching-break",
        (
            _d5a10_variant(
                'let d=0;while(true){d=atob;break;d=0}fetch(d("{E}"));',
                "decoded",
            ),
            _d5a10_variant(
                ('let d=atob;outer:while(true){d=0;break outer;d=atob}fetch(d("{E}"));'),
                "empty",
            ),
        ),
    ),
    _ScalarAtobD5a10Case(
        "nested-loop-propagates-outer-labeled-break",
        (
            _d5a10_variant(
                (
                    "let d=0;"
                    "outer:for(const x of [0]){"
                    "for(const y of [0]){d=atob;break outer}d=0}"
                    'fetch(d("{E}"));'
                ),
                "decoded",
            ),
            _d5a10_variant(
                (
                    "let d=atob;"
                    "outer:for(const x of [0]){"
                    "for(const y of [0]){d=0;break outer}d=atob}"
                    'fetch(d("{E}"));'
                ),
                "empty",
            ),
        ),
    ),
    _ScalarAtobD5a10Case(
        "nested-loop-propagates-outer-labeled-continue",
        (
            _d5a10_variant(
                (
                    "let d=0;"
                    "outer:for(const x of [0]){"
                    "for(const y of [0]){d=atob;continue outer}d=0}"
                    'fetch(d("{E}"));'
                ),
                "decoded",
            ),
            _d5a10_variant(
                (
                    "let d=atob;"
                    "outer:for(const x of [0]){"
                    "for(const y of [0]){d=0;continue outer}d=atob}"
                    'fetch(d("{E}"));'
                ),
                "empty",
            ),
        ),
    ),
    _ScalarAtobD5a10Case(
        "unknown-iterable-zero-and-nonempty-join",
        (
            _d5a10_variant(
                ('let d=atob;for(const value of globalThis.values){d=0}fetch(d("{E}"));'),
                "ambiguous", http_reasons=('ambient_property_read_unresolved', 'implicit_iteration_unresolved', 'escaped_callback_graph_unresolved'),
            ),
            _d5a10_variant(
                ('let d=0;for(const value of globalThis.values){d=atob}fetch(d("{E}"));'),
                "ambiguous", http_reasons=('ambient_property_read_unresolved', 'implicit_iteration_unresolved'),
            ),
        ),
    ),
    _ScalarAtobD5a10Case(
        "unknown-iterable-rhs-acquisition-and-next-throw-join",
        (
            _d5a10_variant(
                (
                    "let d=atob;"
                    "try{for(const value of globalThis.values){}d=0}"
                    'catch(error){}fetch(d("{E}"));'
                ),
                "ambiguous", http_reasons=('ambient_property_read_unresolved', 'implicit_iteration_unresolved', 'escaped_callback_graph_unresolved'),
            ),
            _d5a10_variant(
                (
                    "let d=0;"
                    "try{for(const value of globalThis.values){}d=atob}"
                    'catch(error){}fetch(d("{E}"));'
                ),
                "ambiguous", http_reasons=('ambient_property_read_unresolved', 'implicit_iteration_unresolved'),
            ),
        ),
    ),
    _ScalarAtobD5a10Case(
        "unknown-iterable-break-join-and-exact-stop",
        (
            _d5a10_variant(
                ('let d=0;for(const value of globalThis.values){d=atob;break;d=0}fetch(d("{E}"));'),
                "ambiguous", http_reasons=('ambient_property_read_unresolved', 'implicit_iteration_unresolved'),
            ),
            _d5a10_variant(
                ('let d=0;for(const value of [atob,0]){d=value;break}fetch(d("{E}"));'),
                "decoded",
            ),
            _d5a10_variant(
                ('let d=atob;for(const value of [0,atob]){d=value;break}fetch(d("{E}"));'),
                "empty",
            ),
        ),
    ),
    _ScalarAtobD5a10Case(
        "unknown-iterable-continue-join-and-exact-order",
        (
            _d5a10_variant(
                (
                    "let d=atob;"
                    "for(const value of globalThis.values){d=0;continue;d=atob}"
                    'fetch(d("{E}"));'
                ),
                "ambiguous", http_reasons=('ambient_property_read_unresolved', 'implicit_iteration_unresolved', 'escaped_callback_graph_unresolved'),
            ),
            _d5a10_variant(
                ('let d=0;for(const value of [atob,0]){d=value;continue;d=atob}fetch(d("{E}"));'),
                "empty",
            ),
            _d5a10_variant(
                ('let d=atob;for(const value of [0,atob]){d=value;continue;d=0}fetch(d("{E}"));'),
                "decoded",
            ),
        ),
    ),
    _ScalarAtobD5a10Case(
        "unknown-iterable-body-throw-join",
        (
            _d5a10_variant(
                (
                    "let d=atob;"
                    "try{for(const value of globalThis.values){throw 0;d=0}d=0}"
                    'catch(error){}fetch(d("{E}"));'
                ),
                "ambiguous", http_reasons=('ambient_property_read_unresolved', 'implicit_iteration_unresolved', 'escaped_callback_graph_unresolved'),
            ),
            _d5a10_variant(
                (
                    "let d=0;"
                    "try{for(const value of globalThis.values){throw(d=atob)}d=0}"
                    'catch(error){}fetch(d("{E}"));'
                ),
                "ambiguous", http_reasons=('ambient_property_read_unresolved', 'implicit_iteration_unresolved'),
            ),
        ),
    ),
    _ScalarAtobD5a10Case(
        "continue-executes-for-update-and-update-throw",
        (
            _d5a10_variant(
                (
                    "let d=atob;"
                    "try{for(;(d=atob,true);(d=0,missing)){continue}}"
                    'catch(error){}fetch(d("{E}"));'
                ),
                "empty",
            ),
            _d5a10_variant(
                (
                    "let d=0;"
                    "try{for(;(d=0,true);(d=atob,missing)){continue}}"
                    'catch(error){}fetch(d("{E}"));'
                ),
                "decoded",
            ),
        ),
    ),
    _ScalarAtobD5a10Case(
        "known-true-loop-reachable-break-controls",
        (
            _d5a10_variant(
                'let d=0;for(;;){d=atob;break;d=0}fetch(d("{E}"));',
                "decoded",
            ),
            _d5a10_variant(
                'let d=atob;for(;;){d=0;break;d=atob}fetch(d("{E}"));',
                "empty",
            ),
        ),
    ),
    _ScalarAtobD5a10Case(
        "do-while-break-bypasses-test-and-continue-executes-test",
        (
            _d5a10_variant(
                'let d=atob;do{break}while((d=0,false));fetch(d("{E}"));',
                "decoded",
            ),
            _d5a10_variant(
                'let d=0;do{break}while((d=atob,false));fetch(d("{E}"));',
                "empty",
            ),
            _d5a10_variant(
                'let d=atob;do{continue}while((d=0,false));fetch(d("{E}"));',
                "empty",
            ),
            _d5a10_variant(
                'let d=0;do{continue}while((d=atob,false));fetch(d("{E}"));',
                "decoded",
            ),
        ),
    ),
    _ScalarAtobD5a10Case(
        "known-true-while-continue-only-has-no-successor",
        (
            _d5a10_variant(
                'let d=atob;while(true){continue}fetch(d("{E}"));',
                "empty",
            ),
            _d5a10_variant(
                'let d=0;while(true){d=atob;continue}fetch(d("{E}"));',
                "empty",
            ),
        ),
    ),
    _ScalarAtobD5a10Case(
        "known-true-normal-loops-make-following-use-unreachable",
        (
            _d5a10_variant(
                'let d=atob;while(true){}fetch(d("{E}"));',
                "empty",
            ),
            _d5a10_variant(
                'let d=0;for(;;){d=atob}fetch(d("{E}"));',
                "empty",
            ),
        ),
    ),
)


@pytest.mark.parametrize(
    "case",
    _SCALAR_ATOB_D5A10_COMPLETION_ITERATION_CASES,
    ids=lambda case: case.name,
)
def test_scalar_atob_frontier_d5a10_completion_iteration_semantics(
    case: _ScalarAtobD5a10Case,
) -> None:
    for variant in case.variants:
        _assert_scalar_atob_d5a10_variant(variant)


@dataclass(frozen=True, slots=True)
class _ScalarAtobD5a10CorrelationWorkCase:
    name: str
    kind: str
    variants: tuple[_ScalarAtobD5a10Variant, ...]


def _d5a10_irrelevant_condition_source(*, count: int, reverse: bool) -> str:
    declarations = "".join(f"const noise{index}=globalThis.noise{index};" for index in range(count))
    order = range(count - 1, -1, -1) if reverse else range(count)
    branches = "".join(f"if(noise{index}){{}}else{{void 0}}" for index in order)
    return (
        declarations
        + "const c=globalThis.flag;"
        + "let d=0;if(c){d=atob}if(!c){d=atob}"
        + branches
        + 'fetch(d("{E}"));'
    )


_SCALAR_ATOB_D5A10_CORRELATION_WORK_CASES = (
    _ScalarAtobD5a10CorrelationWorkCase(
        "stable-positive-strict-boolean-equivalents",
        "correlation",
        (
            _d5a10_variant(
                (
                    "const c=globalThis.flag===true;let d=atob;"
                    "if(c){d=0}if(c===true){d=atob}"
                    'fetch(d("{E}"));'
                ),
                "decoded", public_effect=True, http_reasons=('ambient_property_read_unresolved',),
            ),
            _d5a10_variant(
                (
                    "const c=globalThis.flag===true;let d=atob;"
                    "if(c){d=0}if(true===c){d=atob}"
                    'fetch(d("{E}"));'
                ),
                "decoded", public_effect=True, http_reasons=('ambient_property_read_unresolved',),
            ),
            _d5a10_variant(
                (
                    "const c=globalThis.flag===true;let d=atob;"
                    "if(c){d=0}if(c!==false){d=atob}"
                    'fetch(d("{E}"));'
                ),
                "decoded", public_effect=True, http_reasons=('ambient_property_read_unresolved',),
            ),
            _d5a10_variant(
                (
                    "const c=globalThis.flag===true;let d=atob;"
                    "if(c){d=0}if(false!==c){d=atob}"
                    'fetch(d("{E}"));'
                ),
                "decoded", public_effect=True, http_reasons=('ambient_property_read_unresolved',),
            ),
        ),
    ),
    _ScalarAtobD5a10CorrelationWorkCase(
        "stable-inverse-strict-boolean-equivalents",
        "correlation",
        (
            _d5a10_variant(
                (
                    "const c=globalThis.flag===true;let d=atob;"
                    'if(c){d=0}if(c===false){d=0}fetch(d("{E}"));'
                ),
                "empty", http_reasons=('ambient_property_read_unresolved',),
            ),
            _d5a10_variant(
                (
                    "const c=globalThis.flag===true;let d=atob;"
                    'if(c){d=0}if(false===c){d=0}fetch(d("{E}"));'
                ),
                "empty", http_reasons=('ambient_property_read_unresolved',),
            ),
            _d5a10_variant(
                (
                    "const c=globalThis.flag===true;let d=atob;"
                    'if(c){d=0}if(c!==true){d=0}fetch(d("{E}"));'
                ),
                "empty", http_reasons=('ambient_property_read_unresolved',),
            ),
            _d5a10_variant(
                (
                    "const c=globalThis.flag===true;let d=atob;"
                    'if(c){d=0}if(true!==c){d=0}fetch(d("{E}"));'
                ),
                "empty", http_reasons=('ambient_property_read_unresolved',),
            ),
            _d5a10_variant(
                ('const c=globalThis.flag===true;let d=atob;if(c){d=0}if(!c){d=0}fetch(d("{E}"));'),
                "empty", http_reasons=('ambient_property_read_unresolved',),
            ),
        ),
    ),
    _ScalarAtobD5a10CorrelationWorkCase(
        "stable-complement-alias-and-opposite-writes",
        "correlation",
        (
            _d5a10_variant(
                (
                    "const c=globalThis.flag===true;const inverse=!c;let d=0;"
                    "if(c){d=atob}if(inverse){d=atob}"
                    'fetch(d("{E}"));'
                ),
                "decoded", public_effect=True, http_reasons=('ambient_property_read_unresolved',),
            ),
            _d5a10_variant(
                (
                    "const c=globalThis.flag===true;let d=0;"
                    "if(c===true){d=atob}if(false===c){d=atob}"
                    'fetch(d("{E}"));d=0;'
                ),
                "decoded", public_effect=True, http_reasons=('ambient_property_read_unresolved',),
            ),
            _d5a10_variant(
                (
                    "const c=globalThis.flag===true;let d=0;"
                    "if(true===c){d=atob}if(c!==true){d=atob}"
                    'fetch(d("{E}"));'
                ),
                "decoded", public_effect=True, http_reasons=('ambient_property_read_unresolved',),
            ),
        ),
    ),
    _ScalarAtobD5a10CorrelationWorkCase(
        "mutable-coercive-and-dynamic-comparisons-do-not-correlate",
        "correlation",
        (
            _d5a10_variant(
                (
                    "let c=globalThis.flag;let d=atob;"
                    "if(c){d=0}c=globalThis.other;if(c){d=atob}"
                    'fetch(d("{E}"));'
                ),
                "ambiguous", http_reasons=('ambient_property_read_unresolved',),
            ),
            _d5a10_variant(
                (
                    "const c=globalThis.flag;let d=atob;"
                    "if(c){d=0}if(c==true){d=atob}"
                    'fetch(d("{E}"));'
                ),
                "ambiguous", http_reasons=('ambient_property_read_unresolved', 'implicit_coercion_unresolved'),
            ),
            _d5a10_variant(
                (
                    "const c=globalThis.flag;let d=atob;"
                    "if(c){d=0}if(c===globalThis.other){d=atob}"
                    'fetch(d("{E}"));'
                ),
                "ambiguous", http_reasons=('ambient_property_read_unresolved',),
            ),
        ),
    ),
    _ScalarAtobD5a10CorrelationWorkCase(
        "irrelevant-condition-noise-is-work-and-path-free",
        "irrelevant_work",
        (
            _d5a10_variant(
                ('const c=globalThis.flag;let d=0;if(c){d=atob}if(!c){d=atob}fetch(d("{E}"));'),
                "decoded", public_effect=True, http_reasons=('ambient_property_read_unresolved',),
            ),
            _d5a10_variant(
                _d5a10_irrelevant_condition_source(count=16, reverse=False),
                "decoded", public_effect=True, http_reasons=('ambient_property_read_unresolved',),
            ),
            _d5a10_variant(
                _d5a10_irrelevant_condition_source(count=16, reverse=True),
                "decoded", public_effect=True, http_reasons=('ambient_property_read_unresolved',),
            ),
        ),
    ),
    _ScalarAtobD5a10CorrelationWorkCase(
        "exact-relevant-work-boundary-is-repeat-and-order-stable",
        "exact_work",
        (
            _d5a10_variant(
                ('let unrelated=0;unrelated=1;let d=0;d=atob;d=0;d=atob;fetch(d("{E}"));'),
                "decoded",
            ),
            _d5a10_variant(
                ('let d=atob;d=0;let unrelated=0;unrelated=1;d=atob;d=atob;fetch(d("{E}"));'),
                "decoded",
            ),
        ),
    ),
    _ScalarAtobD5a10CorrelationWorkCase(
        "relevant-work-plus-one-abstains-atomically",
        "over_work",
        (
            _d5a10_variant(
                ('let unrelated=0;unrelated=1;let d=0;d=atob;d=0;d=atob;d=atob;fetch(d("{E}"));'),
                "decoded",
            ),
            _d5a10_variant(
                ('let d=atob;d=0;d=atob;let unrelated=0;unrelated=1;d=0;d=atob;fetch(d("{E}"));'),
                "decoded",
            ),
        ),
    ),
    _ScalarAtobD5a10CorrelationWorkCase(
        "two-use-frontier-cache-is-occurrence-specific",
        "frontier_cache",
        (
            _d5a10_variant(
                (
                    "const c=globalThis.flag;let d=0;"
                    "if(c){d=atob}if(!c){d=atob}"
                    'try{fetch(d("{E}"))}catch(error){}'
                    "d=0;"
                    'try{fetch(d("{E}"))}catch(error){}'
                ),
                "decoded", public_effect=True, http_reasons=('ambient_property_read_unresolved',),
            ),
            _d5a10_variant(
                (
                    "const c=globalThis.flag;let d=atob;"
                    "if(c){d=0}if(!c){d=0}"
                    'try{fetch(d("{E}"))}catch(error){}'
                    "d=atob;"
                    'fetch(d("{E}"));'
                ),
                "decoded", public_effect=True, http_reasons=('ambient_property_read_unresolved',),
            ),
        ),
    ),
)


def _d5a10_correlation_work_signature(
    analysis: public_config_module.PublicStaticAnalysis,
    endpoints: list[str],
    events: list[dict[str, object]],
) -> tuple[bool, bool, tuple[str, ...], tuple[str, ...], tuple[str, ...], str]:
    return (
        analysis.source_binding_valid,
        analysis.authority_valid,
        tuple(candidate.decoded_value for candidate in analysis.atob_candidates),
        tuple(candidate.decoded_value for candidate in analysis._degraded_atob_candidates),
        tuple(endpoints),
        json.dumps(events, allow_nan=False, sort_keys=True),
    )


@pytest.mark.parametrize(
    "case",
    _SCALAR_ATOB_D5A10_CORRELATION_WORK_CASES,
    ids=lambda case: case.name,
)
def test_scalar_atob_frontier_d5a10_correlation_work_semantics(
    case: _ScalarAtobD5a10CorrelationWorkCase,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    if case.kind == "correlation":
        for variant in case.variants:
            _assert_scalar_atob_d5a10_variant(variant)
        return

    for variant in case.variants:
        if variant.public_effect:
            _assert_scalar_atob_d5a10_variant(variant)

    work_limit = 3 if case.kind in {"exact_work", "over_work"} else 256
    monkeypatch.setattr(
        public_config_module,
        "_MAX_STATIC_ATOB_TRACE_WORK",
        work_limit,
        raising=False,
    )
    analyzer_type = public_config_module._StaticStringAnalyzer
    original_consume = analyzer_type._consume_atob_binding_state_work
    observed_work = {"primary": 0, "replay": 0}

    def counted_consume(
        analyzer: public_config_module._StaticStringAnalyzer,
    ) -> bool:
        owner = "primary" if analyzer.enable_degraded_replay else "replay"
        observed_work[owner] += 1
        return bool(original_consume(analyzer))

    monkeypatch.setattr(
        analyzer_type,
        "_consume_atob_binding_state_work",
        counted_consume,
    )

    def measure(
        variant: _ScalarAtobD5a10Variant,
    ) -> tuple[
        dict[str, int],
        public_config_module.PublicStaticAnalysis,
        list[str],
        list[dict[str, object]],
    ]:
        observed_work["primary"] = 0
        observed_work["replay"] = 0
        analysis, endpoints, events = _scalar_atob_cfg_analysis_snapshot(_scalar_frontier_lexical_source(variant.source()))
        return observed_work.copy(), analysis, endpoints, events

    snapshots = []
    for variant in case.variants:
        first = measure(variant)
        repeat = measure(variant)
        assert first[0] == repeat[0]
        assert _d5a10_correlation_work_signature(*first[1:]) == (
            _d5a10_correlation_work_signature(*repeat[1:])
        )
        snapshots.append(first)

    if case.kind == "over_work":
        expected_event = {
            "component": "public_config_detector",
            "rule_id": "public-config-detector",
            "phase": "static_atob_execution",
            "reason": "static_atob_origin_work_limit",
            "partial_results": True,
            "limit": work_limit,
        }
        signatures = []
        for variant, (work, analysis, endpoints, events) in zip(
            case.variants,
            snapshots,
            strict=True,
        ):
            assert work == {"primary": work_limit + 1, "replay": work_limit + 1}
            _assert_public_advanced_analysis_abstained(analysis)
            atob_text = f'd("{_ENCODED}")'
            atob_start = variant.source().index(atob_text)
            _assert_call_graph_fallback_degraded_candidate(
                analysis,
                (atob_start, atob_start + len(atob_text)),
            )
            assert endpoints == [_DECODED]
            assert events == [expected_event]
            signatures.append(_d5a10_correlation_work_signature(analysis, endpoints, events))
        assert len(set(signatures)) == 1
        serialized_event = json.dumps(expected_event, allow_nan=False, sort_keys=True)
        assert _ENCODED not in serialized_event
        assert _DECODED not in serialized_event
        assert "unrelated" not in serialized_event
        return

    expected_work = {
        "irrelevant_work": 2,
        "exact_work": work_limit,
        "frontier_cache": 5,
    }[case.kind]
    signatures = []
    for index, (work, analysis, endpoints, events) in enumerate(snapshots):
        assert work == {"primary": expected_work, "replay": 0}
        assert analysis.source_binding_valid is True
        assert analysis.authority_valid is True
        assert [candidate.decoded_value for candidate in analysis.atob_candidates] == [_DECODED]
        # Endpoint flow conservatively keeps the first noncallable joined path
        # in the second cache fixture. The public producer proves the later
        # decode independently and must retain its exact occurrence and work.
        unresolved_first_call = case.kind == "frontier_cache" and index == 1
        assert endpoints == (["${dynamic}", _DECODED] if unresolved_first_call else [_DECODED])
        assert events == (_http_partial_events("implicit_coercion_unresolved") if unresolved_first_call else [])
        signatures.append(_d5a10_correlation_work_signature(analysis, endpoints, events))
    assert len({signature[:4] if case.kind == "frontier_cache" else signature for signature in signatures}) == 1

    if case.kind == "frontier_cache":
        first_source = _scalar_frontier_lexical_source(case.variants[0].source())
        second_source = _scalar_frontier_lexical_source(case.variants[1].source())
        first_candidate = snapshots[0][1].atob_candidates[0]
        second_candidate = snapshots[1][1].atob_candidates[0]
        assert first_candidate.source_start == first_source.find(f'"{_ENCODED}"')
        assert second_candidate.source_start == second_source.rfind(f'"{_ENCODED}"')


def _d5a10_fallback_independent_guard_source(count: int) -> str:
    writes = "".join(
        f"if(globalThis.constructorPath{index})Client=(()=>{index});" for index in range(count)
    )
    return (
        "function LiveClient(){}let Client=(()=>-1);"
        f"{writes}if(globalThis.livePath)Client=LiveClient;"
        'new Client();fetch("/api/fallback-frontier-linear");'
    )


def _fallback_lexical_inputs(source: str) -> str:
    names = sorted(set(re.findall(r"globalThis\.(constructorPath\d+|livePath|guard\d+|runtimeValue)", source)))
    prefix = 'import{' + ','.join(names) + '}from"fallback-controls";'
    for name in names:
        source = re.sub(r"globalThis\." + re.escape(name) + r"\b", name, source)
    return prefix + source.replace("fetch(runtimeValue)", "fetch(typeof runtimeValue)")


def test_scalar_atob_fallback_frontier_prunes_dead_guards_linearly(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    analyzer_type = public_config_module._StaticStringAnalyzer
    original_apply = analyzer_type._apply_static_atob_binding_write
    observed_applications = 0

    def counted_apply(
        analyzer: public_config_module._StaticStringAnalyzer,
        before: public_config_module._StaticAtobBindingState,
        binding: public_config_module._Binding,
        write: dict[str, Any],
        frame: public_config_module._AtobInvocationFrame | None,
        *,
        resolving: set[int],
    ) -> public_config_module._StaticAtobBindingState:
        nonlocal observed_applications
        observed_applications += 1
        return original_apply(
            analyzer,
            before,
            binding,
            write,
            frame,
            resolving=resolving,
        )

    monkeypatch.setattr(
        analyzer_type,
        "_apply_static_atob_binding_write",
        counted_apply,
    )
    guard_count = 12
    analysis, endpoints, events = _scalar_atob_cfg_analysis_snapshot(
        _fallback_lexical_inputs(_d5a10_fallback_independent_guard_source(guard_count))
    )

    assert observed_applications <= 4 * (guard_count + 1)
    assert analysis.source_binding_valid is True
    assert analysis.authority_valid is True
    assert analysis.atob_candidates == ()
    assert endpoints == ["/api/fallback-frontier-linear"]
    assert events == []


def _d5a10_fallback_nested_guard_source(count: int, *, reverse: bool) -> str:
    indices = list(range(count))
    if reverse:
        indices.reverse()
    body = ""
    for index in reversed(indices):
        body = f"if(globalThis.guard{index}){{d=atob;{body}}}"
    return f'let d=atob;{body}fetch(d("{_ENCODED}"));'


@pytest.mark.parametrize("reverse", [False, True], ids=["forward", "reverse"])
@pytest.mark.parametrize(
    ("guard_count", "expect_complete"),
    [(4, True), (5, False)],
    ids=["exact-four-path-frontier", "aggregate-path-frontier-overflow"],
)
def test_scalar_atob_fallback_frontier_cap_is_atomic_and_order_invariant(
    monkeypatch: pytest.MonkeyPatch,
    reverse: bool,
    guard_count: int,
    expect_complete: bool,
) -> None:
    work_limit = 4
    monkeypatch.setattr(
        public_config_module,
        "_MAX_STATIC_ATOB_TRACE_WORK",
        work_limit,
    )
    analyzer_type = public_config_module._StaticStringAnalyzer
    original_consume = analyzer_type._consume_atob_binding_state_work
    observed_work = {"primary": 0, "replay": 0}

    def counted_consume(
        analyzer: public_config_module._StaticStringAnalyzer,
    ) -> bool:
        owner = "primary" if analyzer.enable_degraded_replay else "replay"
        observed_work[owner] += 1
        return bool(original_consume(analyzer))

    monkeypatch.setattr(
        analyzer_type,
        "_consume_atob_binding_state_work",
        counted_consume,
    )
    source = _d5a10_fallback_nested_guard_source(guard_count, reverse=reverse)
    if not expect_complete:
        source += "fetch(globalThis.runtimeValue);"
    source = _fallback_lexical_inputs(source)
    analysis, endpoints, events = _scalar_atob_cfg_analysis_snapshot(source)

    assert observed_work["primary"] == work_limit
    if expect_complete:
        assert observed_work["replay"] == 0
        assert analysis.source_binding_valid is True
        assert analysis.authority_valid is True
        assert [candidate.decoded_value for candidate in analysis.atob_candidates] == [_DECODED]
        assert endpoints == [_DECODED]
        assert events == []
        return

    _assert_public_advanced_analysis_abstained(analysis)
    atob_text = f'd("{_ENCODED}")'
    atob_start = source.index(atob_text)
    atob_range = (atob_start, atob_start + len(atob_text))
    unrelated_text = "typeof runtimeValue"
    unrelated_start = source.index(unrelated_text)
    unrelated_range = (unrelated_start, unrelated_start + len(unrelated_text))
    assert analysis.blocked_atob_expression_ranges == ()
    assert observed_work["replay"] == guard_count
    assert analysis._uncertain_atob_expression_ranges == ()
    _assert_call_graph_fallback_degraded_candidate(analysis, atob_range)
    assert unrelated_range not in analysis._uncertain_atob_expression_ranges
    assert "_uncertain_atob_expression_ranges" not in repr(analysis)
    assert sorted(endpoints) == sorted([_DECODED, "${dynamic}"])
    assert events == [
        {
            "component": "public_config_detector",
            "rule_id": "public-config-detector",
            "phase": "static_atob_execution",
            "reason": "static_atob_origin_work_limit",
            "partial_results": True,
            "limit": work_limit,
        }
    ]


@dataclass(frozen=True, slots=True)
class _ScalarAtobD5a10ZeroRegressionCase:
    name: str
    source_template: str
    origin_executed: bool
    expected_expression_text: str | None
    expected_blocked_text: str | None

    def source(self) -> str:
        return self.source_template.replace("{E}", _ENCODED)


_SCALAR_ATOB_D5A10_ZERO_REGRESSION_CASES = (
    _ScalarAtobD5a10ZeroRegressionCase(
        "custom-global-before-immutable-alias",
        'window.atob=value=>value;const decode=atob;fetch(decode("{E}"));',
        False,
        None,
        'decode("{E}")',
    ),
    _ScalarAtobD5a10ZeroRegressionCase(
        "legacy-constructor-returned-arrow",
        (
            "function Maker(value){return ()=>atob(value)}"
            'const decode=new Maker("{E}");fetch(decode());'
        ),
        True,
        "atob(value)",
        None,
    ),
    _ScalarAtobD5a10ZeroRegressionCase(
        "class-constructor-returned-arrow",
        (
            "class Maker{constructor(value){return ()=>atob(value)}}"
            'const decode=new Maker("{E}");fetch(decode());'
        ),
        True,
        "atob(value)",
        None,
    ),
    _ScalarAtobD5a10ZeroRegressionCase(
        "legacy-constructor-returned-bound-intrinsic-control",
        (
            "function Maker(value){return atob.bind(null,value)}"
            'const decode=new Maker("{E}");fetch(decode());'
        ),
        True,
        "decode()",
        "atob.bind(null,value)",
    ),
)


@pytest.mark.parametrize(
    "case",
    _SCALAR_ATOB_D5A10_ZERO_REGRESSION_CASES,
    ids=lambda case: case.name,
)
def test_scalar_atob_frontier_d5a10_zero_regression(
    case: _ScalarAtobD5a10ZeroRegressionCase,
) -> None:
    source = case.source()
    first = _scalar_atob_cfg_analysis_snapshot(source)
    repeat = _scalar_atob_cfg_analysis_snapshot(source)
    assert first == repeat
    analysis, endpoints, events = first

    assert analysis.source_binding_valid is True
    assert analysis.authority_valid is True
    assert analysis.exact_public_expression_ranges == ()
    assert events == []
    serialized_events = json.dumps(events, allow_nan=False, sort_keys=True)
    assert _ENCODED not in serialized_events
    assert _DECODED not in serialized_events

    literal_start = source.index(f'"{_ENCODED}"')
    literal_end = literal_start + len(_ENCODED) + 2
    decode_start = source.rfind("decode(")
    decode_end = source.index(")", decode_start) + 1
    decode_range = (decode_start, decode_end)
    expected_blocked = (
        ()
        if case.expected_blocked_text is None
        else (
            (
                source.index(case.expected_blocked_text.replace("{E}", _ENCODED)),
                source.index(case.expected_blocked_text.replace("{E}", _ENCODED))
                + len(case.expected_blocked_text.replace("{E}", _ENCODED)),
            ),
        )
    )
    assert analysis.blocked_atob_expression_ranges == expected_blocked

    transformed_endpoints = [value for value in endpoints if value in {_DECODED, "${dynamic}"}]
    if not case.origin_executed:
        assert analysis.atob_candidates == ()
        assert transformed_endpoints == []
    else:
        assert len(analysis.atob_candidates) == 1
        candidate = analysis.atob_candidates[0]
        assert candidate.decoded_value == _DECODED
        assert candidate.encoded_value == _ENCODED
        assert candidate.source_start == literal_start
        assert candidate.source_end == literal_end
        assert source[candidate.source_start : candidate.source_end] == f'"{_ENCODED}"'
        assert candidate.literal_keys == frozenset({(1, literal_start, _ENCODED)})
        decoded_source_spans = candidate.decoded_source_spans
        assert decoded_source_spans is not None
        assert len(decoded_source_spans) == 1
        decoded_span = decoded_source_spans[0]
        assert (decoded_span.source_start, decoded_span.source_end) == (
            literal_start + 1,
            literal_end - 1,
        )
        assert source[slice(*candidate.expression_range)] == case.expected_expression_text
        assert candidate.result_expression_ranges == (decode_range,)
        assert source[slice(*candidate.result_expression_ranges[0])] == "decode()"
        assert set(candidate.result_expression_ranges).isdisjoint(
            analysis.blocked_atob_expression_ranges
        )
        assert transformed_endpoints == [_DECODED]

    forward, forward_metadata = _engine_snapshot(source, target_type="api_endpoint")
    repeated, repeated_metadata = _engine_snapshot(source, target_type="api_endpoint")
    reversed_findings, reversed_metadata = _engine_snapshot(
        source,
        target_type="api_endpoint",
        reverse_rule_order=True,
    )
    assert _canonical_findings(forward) == _canonical_findings(repeated)
    assert _canonical_findings(forward) == _canonical_findings(reversed_findings)
    assert forward_metadata == repeated_metadata == reversed_metadata
    engine_targets = [
        finding.extracted_value
        for finding in forward
        if finding.value_type == "api_endpoint"
        and finding.extracted_value in {_DECODED, "${dynamic}"}
    ]
    assert engine_targets == ([_DECODED] if case.origin_executed else [])
    secrets = [finding for finding in forward if finding.category is Category.SECRET]
    if case.origin_executed:
        assert secrets == []
    else:
        assert len(secrets) == 1
        secret = secrets[0]
        assert secret.value_type == "potential_secret"
        assert secret.extracted_value == _ENCODED
        assert "static-transform-atob" not in secret.tags
        assert secret.metadata.get("static_transform") is None
        assert secret.metadata.get("source_start") == literal_start
        assert secret.metadata.get("source_end") == literal_end
    raw_engine_events = forward_metadata.get("analysis_incomplete", [])
    assert isinstance(raw_engine_events, list)
    engine_events = [event for event in raw_engine_events if isinstance(event, dict)]
    assert engine_events == []


_D5A11_ALT_DECODED = "/api/wrong-route"
_D5A11_ALT_ENCODED = "L2FwaS93cm9uZy1yb3V0ZQ=="


@dataclass(frozen=True, slots=True)
class _StaticAtobD5a11ProjectionCase:
    name: str
    source_template: str
    authority_valid: bool
    decoded_value: str | None
    endpoint_values: tuple[str, ...]
    expression_text: str | None
    result_text: str | None
    blocked_texts: tuple[str, ...]
    incomplete_reason: str | None
    raw_secret_values: tuple[str, ...]
    final_secret_values: tuple[str, ...] | None = None
    http_reasons: tuple[str, ...] = ()

    def source(self) -> str:
        return self.source_template.replace("{E}", _ENCODED).replace(
            "{A}",
            _D5A11_ALT_ENCODED,
        )


_STATIC_ATOB_D5A11_CONSTRUCTOR_CASES = (
    _StaticAtobD5a11ProjectionCase(
        "legacy-benign-literal-positive",
        (
            'function Maker(v){"use strict";return ()=>atob(v)}'
            'const decode=new Maker("{E}");fetch(decode());'
        ),
        True,
        _DECODED,
        (_DECODED,),
        "atob(v)",
        "decode()",
        (),
        None,
        (_ENCODED,),
        final_secret_values=(),
    ),
    _StaticAtobD5a11ProjectionCase(
        "class-returned-arrow-positive",
        (
            "class Maker{constructor(v){return ()=>atob(v)}}"
            'const decode=new Maker("{E}");fetch(decode());'
        ),
        True,
        _DECODED,
        (_DECODED,),
        "atob(v)",
        "decode()",
        (),
        None,
        (_ENCODED,),
        final_secret_values=(),
    ),
    _StaticAtobD5a11ProjectionCase(
        "nested-bound-ordinary-constructor-argument-precedence",
        (
            "function Maker(v){return ()=>atob(v)}"
            'const Bound=Maker.bind(null,"{E}").bind(null,"{A}");'
            'const decode=new Bound("{A}");fetch(decode());'
        ),
        True,
        _DECODED,
        (_DECODED,),
        "atob(v)",
        "decode()",
        (),
        None,
        (_D5A11_ALT_ENCODED, _D5A11_ALT_ENCODED, _ENCODED),
        final_secret_values=(_D5A11_ALT_ENCODED, _D5A11_ALT_ENCODED),
    ),
    _StaticAtobD5a11ProjectionCase(
        "bound-arrow-is-not-constructable",
        (
            "const Maker=v=>()=>atob(v);"
            'const Bound=Maker.bind(null,"{E}");'
            "const decode=new Bound();fetch(decode());"
        ),
        True,
        None,
        (),
        None,
        None,
        ("decode()",),
        None,
        (_ENCODED,),
    ),
    _StaticAtobD5a11ProjectionCase(
        "bound-generator-is-not-constructable",
        (
            "function* Maker(v){return ()=>atob(v)}"
            'const Bound=Maker.bind(null,"{E}");'
            "const decode=new Bound();fetch(decode());"
        ),
        True,
        None,
        (),
        None,
        None,
        ("decode()",),
        None,
        (_ENCODED,),
    ),
    _StaticAtobD5a11ProjectionCase(
        "bound-async-function-is-not-constructable",
        (
            "async function Maker(v){return ()=>atob(v)}"
            'const Bound=Maker.bind(null,"{E}");'
            "const decode=new Bound();fetch(decode());"
        ),
        True,
        None,
        (),
        None,
        None,
        ("decode()",),
        None,
        (_ENCODED,),
    ),
    _StaticAtobD5a11ProjectionCase(
        "object-method-is-not-constructable",
        ('const o={Maker(v){return ()=>atob(v)}};const decode=new o.Maker("{E}");fetch(decode());'),
        True,
        None,
        (),
        None,
        None,
        ("decode()",),
        None,
        (_ENCODED,),
    ),
    _StaticAtobD5a11ProjectionCase(
        "getter-returned-arrow-is-not-constructable",
        (
            "const o={get Maker(){return v=>()=>atob(v)}};"
            'const decode=new o.Maker("{E}");fetch(decode());'
        ),
        True,
        None,
        (),
        None,
        None,
        ("decode()",),
        None,
        (_ENCODED,),
    ),
    _StaticAtobD5a11ProjectionCase(
        "constructor-pre-return-parameter-write-abstains",
        (
            'function Maker(v){v="{A}";return ()=>atob(v)}'
            'const decode=new Maker("{E}");fetch(decode());'
        ),
        False,
        None,
        (),
        None,
        None,
        (),
        "static_atob_origin_ambiguous",
        (_D5A11_ALT_ENCODED, _ENCODED),
        http_reasons=('exposed_callable_capture_unresolved',),
    ),
    _StaticAtobD5a11ProjectionCase(
        "constructor-pre-return-unknown-call-abstains",
        (
            "function Maker(v){globalThis.maybe();return ()=>atob(v)}"
            'const decode=new Maker("{E}");fetch(decode());'
        ),
        False,
        None,
        (),
        None,
        None,
        (),
        "static_atob_origin_ambiguous",
        (_ENCODED,),
        http_reasons=('ambient_property_read_unresolved', 'escaped_callback_graph_unresolved', 'exposed_callable_capture_unresolved'),
    ),
    _StaticAtobD5a11ProjectionCase(
        "constructor-definite-throw-has-no-successor",
        (
            "function Maker(v){throw new Error();return ()=>atob(v)}"
            'const decode=new Maker("{E}");fetch(decode());'
        ),
        True,
        None,
        (),
        None,
        None,
        (),
        None,
        (_ENCODED,),
    ),
    _StaticAtobD5a11ProjectionCase(
        "constructor-primitive-return-is-inner-only",
        ('function Maker(v){return atob(v)}const decode=new Maker("{E}");fetch(decode());'),
        True,
        _DECODED,
        (),
        "atob(v)",
        "atob(v)",
        ("decode()",),
        None,
        (_ENCODED,),
        final_secret_values=(_ENCODED,),
    ),
    _StaticAtobD5a11ProjectionCase(
        "constructor-tdz-self-bind-cycle-is-abrupt",
        (
            "function Maker(v){return ()=>atob(v)}"
            'const Bound=Bound.bind(null,"{E}");'
            "const decode=new Bound();fetch(decode());"
        ),
        True,
        None,
        (),
        None,
        None,
        (),
        None,
        (_ENCODED,),
    ),
)


_STATIC_ATOB_D5A11_CALL_CASES = (
    _StaticAtobD5a11ProjectionCase(
        "call-returned-arrow-positive",
        ('function maker(v){return ()=>atob(v)}const decode=maker("{E}");fetch(decode());'),
        True,
        _DECODED,
        (_DECODED,),
        "atob(v)",
        "decode()",
        (),
        None,
        (_ENCODED,),
        final_secret_values=(),
    ),
    _StaticAtobD5a11ProjectionCase(
        "call-pre-return-parameter-write-abstains",
        ('function maker(v){v="{A}";return ()=>atob(v)}const decode=maker("{E}");fetch(decode());'),
        False,
        None,
        (),
        None,
        None,
        (),
        "static_atob_origin_ambiguous",
        (_D5A11_ALT_ENCODED, _ENCODED),
        http_reasons=('exposed_callable_capture_unresolved',),
    ),
    _StaticAtobD5a11ProjectionCase(
        "call-pre-return-unknown-expression-abstains",
        (
            "function maker(v){globalThis.maybe();return ()=>atob(v)}"
            'const decode=maker("{E}");fetch(decode());'
        ),
        False,
        None,
        (),
        None,
        None,
        (),
        "static_atob_origin_ambiguous",
        (_ENCODED,),
        http_reasons=('ambient_property_read_unresolved', 'escaped_callback_graph_unresolved', 'exposed_callable_capture_unresolved'),
    ),
    _StaticAtobD5a11ProjectionCase(
        "call-pre-return-unknown-initializer-abstains",
        (
            "function maker(v){const x=globalThis.maybe();return ()=>atob(v)}"
            'const decode=maker("{E}");fetch(decode());'
        ),
        False,
        None,
        (),
        None,
        None,
        (),
        "static_atob_origin_ambiguous",
        (_ENCODED,),
        http_reasons=('ambient_property_read_unresolved', 'escaped_callback_graph_unresolved', 'exposed_callable_capture_unresolved'),
    ),
    _StaticAtobD5a11ProjectionCase(
        "call-benign-literal-positive",
        (
            'function maker(v){"use strict";return ()=>atob(v)}'
            'const decode=maker("{E}");fetch(decode());'
        ),
        True,
        _DECODED,
        (_DECODED,),
        "atob(v)",
        "decode()",
        (),
        None,
        (_ENCODED,),
        final_secret_values=(),
    ),
    _StaticAtobD5a11ProjectionCase(
        "call-definite-throw-has-no-successor",
        (
            "function maker(v){throw new Error();return ()=>atob(v)}"
            'const decode=maker("{E}");fetch(decode());'
        ),
        True,
        None,
        (),
        None,
        None,
        (),
        None,
        (_ENCODED,),
    ),
    _StaticAtobD5a11ProjectionCase(
        "bound-call-argument-precedence",
        (
            "function maker(v){return ()=>atob(v)}"
            'const bound=maker.bind(null,"{E}");'
            'const decode=bound("{A}");fetch(decode());'
        ),
        True,
        _DECODED,
        (_DECODED,),
        "atob(v)",
        "decode()",
        (),
        None,
        (_D5A11_ALT_ENCODED, _ENCODED),
        final_secret_values=(_D5A11_ALT_ENCODED,),
    ),
    _StaticAtobD5a11ProjectionCase(
        "nested-returned-helper-positive",
        (
            "function helper(v){return ()=>atob(v)}"
            "function maker(v){return helper(v)}"
            'const decode=maker("{E}");fetch(decode());'
        ),
        True,
        _DECODED,
        (_DECODED,),
        "atob(v)",
        "decode()",
        (),
        None,
        (_ENCODED,),
        final_secret_values=(),
    ),
)


def _d5a11_event(reason: str) -> dict[str, object]:
    return {
        "component": "public_config_detector",
        "rule_id": "public-config-detector",
        "phase": "static_atob_execution",
        "reason": reason,
        "partial_results": True,
        "limit": public_config_module._MAX_STATIC_RESOLVE_NODES,
    }


def _d5a11_projection_snapshot(
    source: str,
) -> tuple[
    public_config_module.PublicStaticAnalysis,
    list[str],
    list[tuple[Category, str, str, tuple[str, ...], dict[str, object]]],
    list[dict[str, object]],
]:
    parsed = parse_js(source)
    assert parsed.success
    assert not parsed.partial
    assert parsed.ast is not None
    ir = build_ir(parsed.ast, "fixture.js", "fixture-hash")
    context = AnalysisContext(
        file_url="fixture.js",
        file_hash="fixture-hash",
        source_content=source,
    )
    analysis = public_static_analysis(ir, context)
    endpoints = [
        finding.extracted_value
        for finding in authenticated(EndpointDetector().match(ir, context), context.source_content)
        if finding.value_type == "api_endpoint"
    ]
    secrets = [
        (
            finding.category,
            finding.extracted_value,
            finding.value_type,
            tuple(finding.tags),
            dict(finding.metadata),
        )
        for finding in SecretDetector().match(ir, context)
    ]
    events = [
        event
        for event in context.metadata.get("analysis_incomplete", [])
        if isinstance(event, dict)
    ]
    return analysis, endpoints, secrets, events


def _d5a11_range_texts(
    source: str,
    ranges: tuple[tuple[int, int], ...],
) -> tuple[str, ...]:
    return tuple(source[slice(*item)] for item in ranges)


def _assert_d5a11_projection_case(case: _StaticAtobD5a11ProjectionCase) -> None:
    source = case.source()
    try:
        first = _d5a11_projection_snapshot(source)
        repeated = _d5a11_projection_snapshot(source)
    except RecursionError:
        pytest.fail(f"unbounded projection recursion for {case.name}")
    assert first == repeated
    analysis, endpoints, secrets, events = first

    assert analysis.source_binding_valid is True
    assert analysis.authority_valid is case.authority_valid
    assert analysis.exact_public_expression_ranges == ()
    assert endpoints == list(case.endpoint_values)
    assert _d5a11_range_texts(source, analysis.blocked_atob_expression_ranges) == (
        case.blocked_texts
    )

    expected_event = (
        [] if case.incomplete_reason is None else [_d5a11_event(case.incomplete_reason)]
    )
    expected_event.extend(_http_partial_events(*case.http_reasons))
    assert events == expected_event
    serialized_events = json.dumps(events, allow_nan=False, sort_keys=True)
    assert _ENCODED not in serialized_events
    assert _DECODED not in serialized_events
    assert _D5A11_ALT_ENCODED not in serialized_events
    assert _D5A11_ALT_DECODED not in serialized_events

    if case.decoded_value is None:
        assert analysis.atob_candidates == ()
    else:
        assert len(analysis.atob_candidates) == 1
        candidate = analysis.atob_candidates[0]
        encoded_value = _ENCODED if case.decoded_value == _DECODED else _D5A11_ALT_ENCODED
        literal_start = source.index(f'"{encoded_value}"')
        literal_end = literal_start + len(encoded_value) + 2
        assert candidate.decoded_value == case.decoded_value
        assert candidate.encoded_value == encoded_value
        assert (candidate.source_start, candidate.source_end) == (
            literal_start,
            literal_end,
        )
        assert source[candidate.source_start : candidate.source_end] == (f'"{encoded_value}"')
        assert candidate.literal_keys == frozenset({(1, literal_start, encoded_value)})
        assert candidate.decoded_source_spans is not None
        assert [
            (span.source_start, span.source_end) for span in candidate.decoded_source_spans
        ] == [(literal_start + 1, literal_end - 1)]
        assert source[slice(*candidate.expression_range)] == case.expression_text
        assert len(candidate.result_expression_ranges) == 1
        assert source[slice(*candidate.result_expression_ranges[0])] == case.result_text
        assert set(candidate.result_expression_ranges).isdisjoint(
            analysis.blocked_atob_expression_ranges
        )

    assert all(secret[0] is Category.SECRET for secret in secrets)
    assert sorted(secret[1] for secret in secrets) == sorted(case.raw_secret_values)
    for _category, value, value_type, tags, metadata in secrets:
        assert value_type == "potential_secret"
        assert "static-transform-atob" not in tags
        assert metadata.get("static_transform") is None
        start = metadata.get("source_start")
        end = metadata.get("source_end")
        assert isinstance(start, int)
        assert isinstance(end, int)
        assert source[start:end] == f'"{value}"'

    forward, forward_metadata = _engine_snapshot(source, target_type="api_endpoint")
    repeated_findings, repeated_metadata = _engine_snapshot(
        source,
        target_type="api_endpoint",
    )
    reversed_findings, reversed_metadata = _engine_snapshot(
        source,
        target_type="api_endpoint",
        reverse_rule_order=True,
    )
    assert _canonical_findings(forward) == _canonical_findings(repeated_findings)
    assert _canonical_findings(forward) == _canonical_findings(reversed_findings)
    assert forward_metadata == repeated_metadata == reversed_metadata
    assert [
        finding.extracted_value for finding in forward if finding.value_type == "api_endpoint"
    ] == list(case.endpoint_values)
    engine_secrets = [
        finding.extracted_value for finding in forward if finding.category is Category.SECRET
    ]
    expected_final_secret_values = (
        case.raw_secret_values
        if case.final_secret_values is None
        else case.final_secret_values
    )
    assert sorted(engine_secrets) == sorted(expected_final_secret_values)
    raw_engine_events = forward_metadata.get("analysis_incomplete", [])
    assert isinstance(raw_engine_events, list)
    assert [event for event in raw_engine_events if isinstance(event, dict)] == expected_event


@pytest.mark.parametrize(
    "case",
    _STATIC_ATOB_D5A11_CONSTRUCTOR_CASES,
    ids=lambda case: case.name,
)
def test_static_atob_callable_projection_constructability_matrix(
    case: _StaticAtobD5a11ProjectionCase,
) -> None:
    _assert_d5a11_projection_case(case)


@pytest.mark.parametrize(
    "case",
    _STATIC_ATOB_D5A11_CALL_CASES,
    ids=lambda case: case.name,
)
def test_static_atob_callable_projection_call_matrix(
    case: _StaticAtobD5a11ProjectionCase,
) -> None:
    _assert_d5a11_projection_case(case)


def _d5a11_nested_bound_constructor_source(*, extra_bind_count: int) -> str:
    nested = f'Maker.bind(null,"{_ENCODED}")' + (
        f'.bind(null,"{_D5A11_ALT_ENCODED}")' * extra_bind_count
    )
    return (
        "function Maker(v){return ()=>atob(v)}"
        f"const Bound={nested};"
        f'const decode=new Bound("{_D5A11_ALT_ENCODED}");fetch(decode());'
    )


def test_static_atob_callable_projection_bind_depth_cap_is_atomic(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    depth_limit = 5
    monkeypatch.setattr(
        public_config_module,
        "_MAX_STATIC_RESOLVE_DEPTH",
        depth_limit,
    )
    exact_case = _StaticAtobD5a11ProjectionCase(
        "nested-bind-exact-cap",
        _d5a11_nested_bound_constructor_source(extra_bind_count=1),
        True,
        _DECODED,
        (_DECODED,),
        "atob(v)",
        "decode()",
        (),
        None,
        (_D5A11_ALT_ENCODED, _D5A11_ALT_ENCODED, _ENCODED),
        final_secret_values=(_D5A11_ALT_ENCODED, _D5A11_ALT_ENCODED),
    )
    _assert_d5a11_projection_case(exact_case)

    over_source = _d5a11_nested_bound_constructor_source(extra_bind_count=2)
    first = _d5a11_projection_snapshot(over_source)
    repeated = _d5a11_projection_snapshot(over_source)
    assert first == repeated
    analysis, endpoints, secrets, events = first
    _assert_public_advanced_analysis_abstained(analysis)
    assert endpoints == ["${dynamic}"]
    assert sorted(secret[1] for secret in secrets) == sorted((_ENCODED, *(_D5A11_ALT_ENCODED,) * 3))
    assert events == [
        {
            "component": "public_config_detector",
            "rule_id": "public-config-detector",
            "phase": "static_string_resolution",
            "reason": "resolver_depth_cap",
            "partial_results": True,
            "limit": depth_limit,
        }
    ]
    serialized = json.dumps(events, allow_nan=False, sort_keys=True)
    assert _ENCODED not in serialized
    assert _DECODED not in serialized
    assert _D5A11_ALT_ENCODED not in serialized
    assert _D5A11_ALT_DECODED not in serialized

    forward, forward_metadata = _engine_snapshot(
        over_source,
        target_type="api_endpoint",
    )
    repeated_findings, repeated_metadata = _engine_snapshot(
        over_source,
        target_type="api_endpoint",
    )
    reversed_findings, reversed_metadata = _engine_snapshot(
        over_source,
        target_type="api_endpoint",
        reverse_rule_order=True,
    )
    assert _canonical_findings(forward) == _canonical_findings(repeated_findings)
    assert _canonical_findings(forward) == _canonical_findings(reversed_findings)
    assert forward_metadata == repeated_metadata == reversed_metadata
    assert [finding.extracted_value for finding in forward if finding.value_type == "api_endpoint"] == ["${dynamic}"]
    assert sorted(
        finding.extracted_value for finding in forward if finding.category is Category.SECRET
    ) == sorted((_ENCODED, *(_D5A11_ALT_ENCODED,) * 3))
    raw_engine_events = forward_metadata.get("analysis_incomplete", [])
    assert isinstance(raw_engine_events, list)
    assert [event for event in raw_engine_events if isinstance(event, dict)] == events


@dataclass(frozen=True, slots=True)
class _StaticAtobD5a13AsyncGeneratorCase:
    name: str
    declaration: str
    callee: str = "maker"
    declaration_after_call: bool = False

    def source(self) -> str:
        declaration_before = "" if self.declaration_after_call else self.declaration
        declaration_after = self.declaration if self.declaration_after_call else ""
        return (
            f"{declaration_before}"
            f'const decode={self.callee}("{_ENCODED}");'
            f"{declaration_after}"
            'try{decode();}catch(error){fetch("/caught");}'
            'fetch("/after");'
        )


_STATIC_ATOB_D5A13_ASYNC_GENERATOR_CASES = (
    _StaticAtobD5a13AsyncGeneratorCase(
        "async-top-level-throw-returns-rejected-promise",
        "async function maker(v){throw new Error();return ()=>atob(v)}",
    ),
    _StaticAtobD5a13AsyncGeneratorCase(
        "generator-top-level-throw-is-deferred-until-iteration",
        "function* maker(v){throw new Error();return ()=>atob(v)}",
    ),
    _StaticAtobD5a13AsyncGeneratorCase(
        "async-returned-arrow-is-promise-fulfillment-value",
        "async function maker(v){return ()=>atob(v)}",
    ),
    _StaticAtobD5a13AsyncGeneratorCase(
        "generator-returned-arrow-is-deferred-body-value",
        "function* maker(v){return ()=>atob(v)}",
    ),
    _StaticAtobD5a13AsyncGeneratorCase(
        "variable-async-function-throw-returns-rejected-promise",
        "const maker=async function(v){throw new Error();return ()=>atob(v)};",
    ),
    _StaticAtobD5a13AsyncGeneratorCase(
        "variable-async-arrow-throw-returns-rejected-promise",
        "const maker=async(v)=>{throw new Error();return ()=>atob(v)};",
    ),
    _StaticAtobD5a13AsyncGeneratorCase(
        "hoisted-generator-defers-body-before-declaration",
        "function* maker(v){window.fetch=customTransport;return ()=>atob(v)}",
        declaration_after_call=True,
    ),
    _StaticAtobD5a13AsyncGeneratorCase(
        "variable-generator-function-defers-body",
        "const maker=function*(v){window.fetch=customTransport;return ()=>atob(v)};",
    ),
    _StaticAtobD5a13AsyncGeneratorCase(
        "object-async-method-throw-returns-rejected-promise",
        "const box={async maker(v){throw new Error();return ()=>atob(v)}};",
        callee="box.maker",
    ),
    _StaticAtobD5a13AsyncGeneratorCase(
        "object-generator-method-defers-body",
        "const box={*maker(v){window.fetch=customTransport;return ()=>atob(v)}};",
        callee="box.maker",
    ),
    _StaticAtobD5a13AsyncGeneratorCase(
        "class-static-async-method-throw-returns-rejected-promise",
        "class Box{static async maker(v){throw new Error();return ()=>atob(v)}}",
        callee="Box.maker",
    ),
    _StaticAtobD5a13AsyncGeneratorCase(
        "class-static-generator-method-defers-body",
        "class Box{static *maker(v){window.fetch=customTransport;return ()=>atob(v)}}",
        callee="Box.maker",
    ),
)


def _d5a13_exact_call_ranges(
    source: str,
    callee: str,
) -> tuple[tuple[int, int], tuple[int, int]]:
    parsed = parse_js(source)
    assert parsed.success
    assert not parsed.partial
    assert parsed.ast is not None
    call_ranges: set[tuple[int, int]] = set()
    pending: list[object] = [parsed.ast]
    while pending:
        current = pending.pop()
        if not isinstance(current, dict):
            continue
        node_range = current.get("range")
        if (
            current.get("type") == "CallExpression"
            and isinstance(node_range, list)
            and len(node_range) == 2
            and all(isinstance(item, int) for item in node_range)
        ):
            call_ranges.add((node_range[0], node_range[1]))
        for value in current.values():
            if isinstance(value, dict):
                pending.append(value)
            elif isinstance(value, list):
                pending.extend(item for item in value if isinstance(item, dict))

    maker_text = f'{callee}("{_ENCODED}")'
    maker_start = source.index(maker_text)
    decode_start = source.index("decode()")
    maker_range = (maker_start, maker_start + len(maker_text))
    decode_range = (decode_start, decode_start + len("decode()"))
    assert maker_range in call_ranges
    assert decode_range in call_ranges
    assert source[slice(*maker_range)] == maker_text
    assert source[slice(*decode_range)] == "decode()"
    return maker_range, decode_range


def _d5a13_node_fetch_oracle(source: str) -> list[str]:
    driver = """
const vm = require("node:vm");
const hits = [];
globalThis.fetch = value => {
  hits.push(String(value));
  return Promise.resolve();
};
process.on("unhandledRejection", () => {});
vm.runInThisContext(process.argv[1], { filename: "fixture.js" });
setImmediate(() => process.stdout.write(JSON.stringify(hits)));
"""
    try:
        completed = __import__("subprocess").run(
            ["node", "-e", driver, source],
            check=False,
            capture_output=True,
            text=True,
            timeout=10,
        )
    except FileNotFoundError:
        pytest.skip("Node.js is required for the async/generator runtime oracle")
    assert completed.returncode == 0, completed.stderr
    assert completed.stderr == ""
    result = json.loads(completed.stdout)
    assert isinstance(result, list)
    assert all(isinstance(item, str) for item in result)
    return result


@pytest.mark.parametrize(
    "case",
    _STATIC_ATOB_D5A13_ASYNC_GENERATOR_CASES,
    ids=lambda case: case.name,
)
def test_static_atob_async_generator_call_completion_is_exact(
    case: _StaticAtobD5a13AsyncGeneratorCase,
) -> None:
    source = case.source()
    maker_range, decode_range = _d5a13_exact_call_ranges(source, case.callee)
    assert _d5a13_node_fetch_oracle(source) == ["/caught", "/after"]

    first = _d5a11_projection_snapshot(source)
    repeated = _d5a11_projection_snapshot(source)
    assert first == repeated
    analysis, endpoints, secrets, events = first
    assert analysis.source_binding_valid is True
    assert analysis.authority_valid is True
    assert analysis.atob_candidates == ()
    assert analysis.blocked_atob_expression_ranges == ()
    assert analysis.exact_public_expression_ranges == ()
    assert analysis._no_normal_completion_expression_ranges == ()
    assert endpoints == ["/caught", "/after"]
    assert events == []
    assert maker_range != decode_range

    assert len(secrets) == 1
    category, value, value_type, tags, metadata = secrets[0]
    assert category is Category.SECRET
    assert value == _ENCODED
    assert value_type == "potential_secret"
    assert "static-transform-atob" not in tags
    assert metadata.get("static_transform") is None
    literal_start = source.index(f'"{_ENCODED}"')
    literal_end = literal_start + len(_ENCODED) + 2
    assert (metadata.get("source_start"), metadata.get("source_end")) == (
        literal_start,
        literal_end,
    )
    assert source[literal_start:literal_end] == f'"{_ENCODED}"'

    serialized_events = json.dumps(events, allow_nan=False, sort_keys=True)
    assert _ENCODED not in serialized_events
    assert _DECODED not in serialized_events
    direct_snapshot_payload = {
        "public": {
            "source_binding_valid": analysis.source_binding_valid,
            "authority_valid": analysis.authority_valid,
            "atob_candidates": [],
            "blocked_atob_expression_ranges": analysis.blocked_atob_expression_ranges,
            "exact_public_expression_ranges": analysis.exact_public_expression_ranges,
            "no_normal_completion_expression_ranges": (
                analysis._no_normal_completion_expression_ranges
            ),
        },
        "endpoints": endpoints,
        "secrets": [
            {
                "category": item[0].value,
                "extracted_value": item[1],
                "value_type": item[2],
                "tags": item[3],
                "metadata": item[4],
            }
            for item in secrets
        ],
        "events": events,
    }
    direct_snapshot_serialized = json.dumps(
        direct_snapshot_payload,
        allow_nan=False,
        sort_keys=True,
    )
    assert _DECODED not in direct_snapshot_serialized

    forward, forward_metadata = _engine_snapshot(source, target_type="api_endpoint")
    repeated_findings, repeated_metadata = _engine_snapshot(
        source,
        target_type="api_endpoint",
    )
    reversed_findings, reversed_metadata = _engine_snapshot(
        source,
        target_type="api_endpoint",
        reverse_rule_order=True,
    )
    assert _canonical_findings(forward) == _canonical_findings(repeated_findings)
    assert _canonical_findings(forward) == _canonical_findings(reversed_findings)
    assert forward_metadata == repeated_metadata == reversed_metadata
    assert [
        finding.extracted_value for finding in forward if finding.value_type == "api_endpoint"
    ] == ["/caught", "/after"]
    assert [
        finding.extracted_value for finding in forward if finding.category is Category.SECRET
    ] == [_ENCODED]
    raw_engine_events = forward_metadata.get("analysis_incomplete", [])
    assert isinstance(raw_engine_events, list)
    assert [event for event in raw_engine_events if isinstance(event, dict)] == []
    from bundleInspector.reporter.redaction import sanitize_report_copy
    from bundleInspector.storage.models import Report

    forward_payload = [
        finding.model_dump(
            mode="json",
            exclude={"id", "created_at"},
        )
        for finding in forward
    ]
    forward_serialized = json.dumps(
        {
            "findings": forward_payload,
            "metadata": forward_metadata,
        },
        allow_nan=False,
        sort_keys=True,
    )
    assert _DECODED not in forward_serialized
    for finding, payload in zip(forward, forward_payload, strict=True):
        if finding.category is Category.SECRET:
            assert finding.extracted_value == _ENCODED
        else:
            semantic_payload = dict(payload)
            semantic_payload.pop("evidence", None)
            assert _ENCODED not in json.dumps(
                semantic_payload,
                allow_nan=False,
                sort_keys=True,
            )
    public_report = sanitize_report_copy(
        Report(findings=forward),
        public=True,
    )
    _assert_public_projection_keeps_originals(forward, public_report.findings, (_ENCODED,))
    public_report_serialized = public_report.model_dump_json()
    assert _DECODED not in public_report_serialized
    serialized_forward_metadata = json.dumps(
        forward_metadata,
        allow_nan=False,
        sort_keys=True,
    )
    assert _ENCODED not in serialized_forward_metadata
    assert _DECODED not in serialized_forward_metadata


@dataclass(frozen=True, slots=True)
class _StaticAtobD5a14SemanticCase:
    case_id: str
    name: str
    source_template: str
    runtime_oracles: tuple[tuple[str, tuple[str, ...]], ...]
    endpoint_values: tuple[str, ...]
    candidate_values: tuple[str, ...] = ()
    result_texts: tuple[str, ...] = ()
    secret_values: tuple[str, ...] = ()
    incomplete_reason: str | None = None
    effect_incomplete: bool = False
    http_reasons: tuple[str, ...] = ()

    def source(self) -> str:
        return self.source_template.replace("{E}", _ENCODED).replace(
            "{A}",
            _D5A11_ALT_ENCODED,
        )


_STATIC_ATOB_D5A14_SEMANTIC_CASES = (
    _StaticAtobD5a14SemanticCase(
        "A01",
        "ordinary-synchronous-throw",
        (
            "function f(){throw new Error()}"
            "try{f();fetch('/wrong')}catch(e){fetch('/sync-caught')}"
            "fetch('/after')"
        ),
        (("none", ("/sync-caught", "/after")),),
        ("/sync-caught", "/after"),
    ),
    _StaticAtobD5a14SemanticCase(
        "A02",
        "async-call-completion",
        (
            "async function f(){throw new Error()}"
            "try{f().catch(()=>fetch('/promise-caught'));fetch('/sync-normal')}"
            "catch(e){fetch('/sync-caught')}fetch('/after')"
        ),
        (("none", ("/sync-normal", "/after", "/promise-caught")),),
        ("/sync-normal", "/after", "/promise-caught"),
    ),
    _StaticAtobD5a14SemanticCase(
        "A03",
        "unadvanced-generator",
        "function* g(){fetch('/body')}g();fetch('/after')",
        (("none", ("/after",)),),
        ("/after",),
    ),
    _StaticAtobD5a14SemanticCase(
        "A04",
        "generator-one-next-yield-boundary",
        (
            "function* g(){yield 1;fetch('/inside-after-yield')}"
            "const it=g();try{it.next()}catch(e){fetch('/caught')}fetch('/after')"
        ),
        (("none", ("/after",)),),
        ("/after",),
    ),
    _StaticAtobD5a14SemanticCase(
        "A05",
        "generator-repeated-next-and-done",
        (
            "function* g(){fetch('/s0');yield 0;fetch('/s1');yield 1;fetch('/s2')}"
            "const it=g();it.next();it.next();it.next();it.next();fetch('/after')"
        ),
        (("none", ("/s0", "/s1", "/s2", "/after")),),
        ("/s0", "/s1", "/s2", "/after"),
    ),
    _StaticAtobD5a14SemanticCase(
        "A06",
        "generator-throw-runs-finally",
        (
            "function* g(){try{yield 1;fetch('/unreached')}"
            "finally{fetch('/finally')}}const it=g();it.next();"
            "try{it.throw(new Error())}catch(e){fetch('/sync-caught')}"
            "fetch('/after')"
        ),
        (("none", ("/finally", "/sync-caught", "/after")),),
        ("/finally", "/sync-caught", "/after"),
    ),
    _StaticAtobD5a14SemanticCase(
        "A07",
        "generator-return-runs-finally",
        (
            "function* g(){try{yield 1;fetch('/unreached')}"
            "finally{fetch('/finally')}}const it=g();it.next();"
            "const r=it.return(7);if(r.done)fetch('/returned');fetch('/after')"
        ),
        (("none", ("/finally", "/returned", "/after")),),
        ("/finally", "/returned", "/after"),
    ),
    _StaticAtobD5a14SemanticCase(
        "A08",
        "unadvanced-async-generator",
        "async function* g(){fetch('/body')}g();fetch('/after')",
        (("none", ("/after",)),),
        ("/after",),
    ),
    _StaticAtobD5a14SemanticCase(
        "A09",
        "async-generator-one-next",
        (
            "async function* g(){fetch('/before');yield 1;fetch('/after-yield')}"
            "const it=g();try{it.next().then(()=>fetch('/fulfilled'));"
            "fetch('/sync-normal')}catch(e){fetch('/sync-caught')}fetch('/after')"
        ),
        (("none", ("/before", "/sync-normal", "/after", "/fulfilled")),),
        ("/before", "/sync-normal", "/after", "/fulfilled"),
    ),
    _StaticAtobD5a14SemanticCase(
        "A10",
        "async-generator-repeated-next",
        (
            "async function* g(){fetch('/s0');yield 0;fetch('/s1');"
            "yield 1;fetch('/s2')}const it=g();"
            "it.next().then(()=>it.next()).then(()=>it.next())"
            ".then(()=>it.next()).then(()=>fetch('/done'));fetch('/after')"
        ),
        (("none", ("/s0", "/after", "/s1", "/s2", "/done")),),
        ("/s0", "/after", "/s1", "/s2", "/done"),
    ),
    _StaticAtobD5a14SemanticCase(
        "A11",
        "async-generator-body-rejection",
        (
            "async function* g(){throw new Error()}const it=g();"
            "try{it.next()}catch(e){fetch('/caught')}fetch('/after')"
        ),
        (("none", ("/after",)),),
        ("/after",),
    ),
    _StaticAtobD5a14SemanticCase(
        "A12",
        "async-generator-throw-promise-completion",
        (
            "async function* g(){try{yield 1;fetch('/unreached')}"
            "finally{fetch('/finally')}}const it=g();"
            "it.next().then(()=>it.throw(new Error()))"
            ".then(()=>fetch('/wrong'),()=>fetch('/promise-caught'));fetch('/after')"
        ),
        (("none", ("/after", "/finally", "/promise-caught")),),
        ("/after", "/finally", "/promise-caught"),
    ),
    _StaticAtobD5a14SemanticCase(
        "A13",
        "async-generator-return-promise-completion",
        (
            "async function* g(){try{yield 1;fetch('/unreached')}"
            "finally{fetch('/finally')}}const it=g();"
            "it.next().then(()=>it.return(7))"
            ".then(r=>{if(r.done)fetch('/returned')});fetch('/after')"
        ),
        (("none", ("/after", "/finally", "/returned")),),
        ("/after", "/finally", "/returned"),
    ),
    _StaticAtobD5a14SemanticCase(
        "B01",
        "fulfilled-await",
        (
            "async function run(v){await Promise.resolve();fetch(atob(v))}"
            "run(\"{E}\");fetch('/after')"
        ),
        (("none", ("/after", _DECODED)),),
        ("/after", "${dynamic}"),
        secret_values=(_ENCODED,),
        effect_incomplete=True,
        http_reasons=("implicit_coercion_unresolved",),
    ),
    _StaticAtobD5a14SemanticCase(
        "B02",
        "rejected-await-local-catch-finally",
        (
            "async function run(v){try{await Promise.reject(new Error());"
            "fetch(atob(v))}catch(e){fetch('/await-caught')}"
            "finally{fetch('/finally')}}run(\"{E}\");fetch('/after')"
        ),
        (("none", ("/after", "/await-caught", "/finally")),),
        ("/after", "/await-caught", "/finally"),
        secret_values=(_ENCODED,),
    ),
    _StaticAtobD5a14SemanticCase(
        "B03",
        "exact-pending-await",
        (
            "async function run(v){try{await new Promise(()=>{});fetch(atob(v))}"
            "finally{fetch('/finally')}}run(\"{E}\");fetch('/after')"
        ),
        (("none", ("/after",)),),
        ("/after",),
        secret_values=(_ENCODED,),
    ),
    _StaticAtobD5a14SemanticCase(
        "B04",
        "unknown-await-settlement",
        (
            "async function run(v){await globalThis.dynamicPromise;fetch(atob(v))}"
            "run(\"{E}\");fetch('/after')"
        ),
        (
            ("resolve", ("/after", _DECODED)),
            ("reject", ("/after",)),
            ("pending", ("/after",)),
        ),
        (),
        secret_values=(_ENCODED,),
        incomplete_reason="static_atob_origin_ambiguous",
        http_reasons=("ambient_property_read_unresolved",),
    ),
    _StaticAtobD5a14SemanticCase(
        "C01",
        "fulfilled-then-callable",
        (
            "async function maker(v){return ()=>fetch(atob(v))}"
            "maker(\"{E}\").then(fn=>fn());fetch('/after')"
        ),
        (("none", ("/after", _DECODED)),),
        ("/after", _DECODED),
        (_ENCODED,),
        ("fn()",),
    ),
    _StaticAtobD5a14SemanticCase(
        "C02",
        "rejected-catch-callable",
        (
            "async function maker(v){throw ()=>fetch(atob(v))}"
            "maker(\"{E}\").catch(fn=>fn());fetch('/after')"
        ),
        (("none", ("/after", _DECODED)),),
        ("/after", _DECODED),
        (_ENCODED,),
        ("fn()",),
    ),
    _StaticAtobD5a14SemanticCase(
        "C03",
        "finally-passthrough-callable",
        (
            "async function maker(v){return ()=>fetch(atob(v))}"
            "maker(\"{E}\").finally(()=>fetch('/finally'))"
            ".then(fn=>fn());fetch('/after')"
        ),
        (("none", ("/after", "/finally", _DECODED)),),
        ("/after", "/finally", _DECODED),
        (_ENCODED,),
        ("fn()",),
    ),
    _StaticAtobD5a14SemanticCase(
        "C04",
        "awaited-fulfilled-callable",
        (
            "async function maker(v){return ()=>fetch(atob(v))}"
            "(async()=>{const fn=await maker(\"{E}\");fn()})();fetch('/after')"
        ),
        (("none", ("/after", _DECODED)),),
        ("/after", "${dynamic}"),
        secret_values=(_ENCODED,),
        effect_incomplete=True,
    ),
    _StaticAtobD5a14SemanticCase(
        "D01",
        "generator-next-value-callable",
        (
            "function* maker(v){return ()=>fetch(atob(v))}"
            "const r=maker(\"{E}\").next();r.value();fetch('/after')"
        ),
        (("none", (_DECODED, "/after")),),
        (_DECODED, "/after"),
        (_ENCODED,),
        ("r.value()",),
    ),
    _StaticAtobD5a14SemanticCase(
        "D02",
        "generator-spread-consumer",
        ("function* maker(v){fetch(atob(v));yield 1}[...maker(\"{E}\")];fetch('/after')"),
        (("none", (_DECODED, "/after")),),
        (_DECODED, "/after"),
        (_ENCODED,),
        ("atob(v)",),
    ),
    _StaticAtobD5a14SemanticCase(
        "D03",
        "generator-for-of-consumer",
        (
            "function* maker(v){fetch(atob(v));yield 1}"
            "for(const x of maker(\"{E}\")){}fetch('/after')"
        ),
        (("none", (_DECODED, "/after")),),
        (_DECODED, "/after"),
        (_ENCODED,),
        ("atob(v)",),
    ),
    _StaticAtobD5a14SemanticCase(
        "D04",
        "async-generator-then-value-callable",
        (
            "async function* maker(v){return ()=>fetch(atob(v))}"
            "maker(\"{E}\").next().then(r=>r.value());fetch('/after')"
        ),
        (("none", ("/after", _DECODED)),),
        ("/after", _DECODED),
        (_ENCODED,),
        ("r.value()",),
    ),
    _StaticAtobD5a14SemanticCase(
        "D05",
        "async-generator-for-await-consumer",
        (
            "async function* maker(v){fetch(atob(v));yield 1}"
            "(async()=>{for await(const x of maker(\"{E}\")){}})();fetch('/after')"
        ),
        (("none", (_DECODED, "/after")),),
        (_DECODED, "/after"),
        (_ENCODED,),
        ("atob(v)",),
    ),
    _StaticAtobD5a14SemanticCase(
        "E01",
        "identifier-assignment-async",
        "let maker;maker=async v=>fetch(atob(v));maker(\"{E}\");fetch('/after')",
        (("none", (_DECODED, "/after")),),
        (_DECODED, "/after"),
        (_ENCODED,),
        ("atob(v)",),
    ),
    _StaticAtobD5a14SemanticCase(
        "E02",
        "member-assignment-generator",
        (
            "const box={};box.maker=function*(v){fetch(atob(v));yield 1};"
            "box.maker(\"{E}\").next();fetch('/after')"
        ),
        (("none", (_DECODED, "/after")),),
        (_DECODED, "/after"),
        (_ENCODED,),
        ("atob(v)",),
    ),
    _StaticAtobD5a14SemanticCase(
        "E03",
        "identifier-reassignment-occurrences",
        (
            'let maker=async v=>fetch(atob(v));maker("{E}");'
            "maker=async()=>{};maker(\"{A}\");fetch('/after')"
        ),
        (("none", (_DECODED, "/after")),),
        (_DECODED, "/after"),
        (_ENCODED,),
        ("atob(v)",),
        (_D5A11_ALT_ENCODED,),
    ),
    _StaticAtobD5a14SemanticCase(
        "E04",
        "member-reassignment-occurrences",
        (
            'const box={maker:async()=>{}};box.maker("{E}");'
            "box.maker=async v=>fetch(atob(v));box.maker(\"{A}\");fetch('/after')"
        ),
        (("none", (_D5A11_ALT_DECODED, "/after")),),
        (_D5A11_ALT_DECODED, "/after"),
        (_D5A11_ALT_ENCODED,),
        ("atob(v)",),
        (_ENCODED,),
    ),
    _StaticAtobD5a14SemanticCase(
        "E05",
        "alias-async-generator",
        (
            "async function* maker(v){fetch(atob(v));yield 1}"
            "const alias=maker;alias(\"{E}\").next();fetch('/after')"
        ),
        (("none", (_DECODED, "/after")),),
        (_DECODED, "/after"),
        (_ENCODED,),
        ("atob(v)",),
    ),
    _StaticAtobD5a14SemanticCase(
        "E06",
        "bind-async",
        ("async function maker(v){fetch(atob(v))}maker.bind(null,\"{E}\")();fetch('/after')"),
        (("none", (_DECODED, "/after")),),
        (_DECODED, "/after"),
        (_ENCODED,),
        ("atob(v)",),
    ),
    _StaticAtobD5a14SemanticCase(
        "E07",
        "call-generator",
        (
            "function* maker(v){fetch(atob(v));yield 1}"
            "maker.call(null,\"{E}\").next();fetch('/after')"
        ),
        (("none", (_DECODED, "/after")),),
        (_DECODED, "/after"),
        (_ENCODED,),
        ("atob(v)",),
    ),
    _StaticAtobD5a14SemanticCase(
        "E08",
        "apply-ordinary",
        ("function maker(v){fetch(atob(v))}maker.apply(null,[\"{E}\"]);fetch('/after')"),
        (("none", (_DECODED, "/after")),),
        (_DECODED, "/after"),
        (_ENCODED,),
        ("atob(v)",),
    ),
)


def _d5a14_multiset(values: list[str] | tuple[str, ...]) -> tuple[tuple[str, int], ...]:
    return tuple(sorted((value, values.count(value)) for value in set(values)))


def _d5a14_event(reason: str, *, limit: int) -> dict[str, object]:
    return {
        "component": "public_config_detector",
        "rule_id": "public-config-detector",
        "phase": "static_atob_execution",
        "reason": reason,
        "partial_results": True,
        "limit": limit,
    }


def _d5a14_node_fetch_oracle(source: str, *, mode: str) -> list[str]:
    driver = r"""
const vm = require("node:vm");
const source = process.argv[1];
const mode = process.argv[2];
const hits = [];
globalThis.fetch = value => {
  hits.push(String(value));
  return Promise.resolve();
};
globalThis.atob = value => Buffer.from(String(value), "base64").toString("binary");
process.on("unhandledRejection", () => {});
if (mode === "resolve") {
  globalThis.dynamicPromise = Promise.resolve();
} else if (mode === "reject") {
  globalThis.dynamicPromise = Promise.reject(new Error("controlled rejection"));
} else if (mode === "pending") {
  globalThis.dynamicPromise = new Promise(() => {});
}
(async () => {
  vm.runInThisContext(source, { filename: "fixture.js" });
  for (let turn = 0; turn < 8; turn += 1) {
    await Promise.resolve();
    await new Promise(resolve => setImmediate(resolve));
  }
  process.stdout.write(JSON.stringify(hits));
})().catch(error => {
  process.stderr.write(String(error && error.stack || error));
  process.exitCode = 1;
});
"""
    try:
        completed = __import__("subprocess").run(
            ["node", "-e", driver, source, mode],
            check=False,
            capture_output=True,
            text=True,
            timeout=10,
        )
    except FileNotFoundError:
        pytest.skip("Node.js is required for the D5a14 runtime oracle")
    assert completed.returncode == 0, completed.stderr
    assert completed.stderr == ""
    result = json.loads(completed.stdout)
    assert isinstance(result, list)
    assert all(isinstance(item, str) for item in result)
    return result


def _d5a14_projection_snapshot(
    source: str,
) -> tuple[
    public_config_module.PublicStaticAnalysis,
    list[str],
    list[tuple[Category, str, str, tuple[str, ...], dict[str, object]]],
    list[dict[str, object]],
]:
    parsed = parse_js(source)
    assert parsed.success
    assert not parsed.partial
    assert parsed.ast is not None
    ir = build_ir(parsed.ast, "fixture.js", "fixture-hash")
    context = AnalysisContext(
        file_url="fixture.js",
        file_hash="fixture-hash",
        source_content=source,
    )
    analysis = public_static_analysis(ir, context)
    assert public_static_analysis(ir, context) is analysis
    endpoints = [
        finding.extracted_value
        for finding in authenticated(EndpointDetector().match(ir, context), context.source_content)
        if finding.value_type == "api_endpoint"
    ]
    assert endpoints == [
        finding.extracted_value
        for finding in authenticated(EndpointDetector().match(ir, context), context.source_content)
        if finding.value_type == "api_endpoint"
    ]
    secrets = [
        (
            finding.category,
            finding.extracted_value,
            finding.value_type,
            tuple(finding.tags),
            dict(finding.metadata),
        )
        for finding in SecretDetector().match(ir, context)
    ]
    assert secrets == [
        (
            finding.category,
            finding.extracted_value,
            finding.value_type,
            tuple(finding.tags),
            dict(finding.metadata),
        )
        for finding in SecretDetector().match(ir, context)
    ]
    events = [
        event
        for event in context.metadata.get("analysis_incomplete", [])
        if isinstance(event, dict)
    ]
    return analysis, endpoints, secrets, events


def _d5a14_assert_candidate(
    source: str,
    candidate: public_config_module.StaticAtobCandidate,
    *,
    encoded_value: str,
    result_text: str,
    blocked_ranges: tuple[tuple[int, int], ...],
) -> None:
    decoded_value = base64.b64decode(encoded_value, validate=True).decode("utf-8")
    literal_start = source.index(f'"{encoded_value}"')
    literal_end = literal_start + len(encoded_value) + 2
    assert candidate.decoded_value == decoded_value
    assert candidate.encoded_value == encoded_value
    assert (candidate.source_start, candidate.source_end) == (
        literal_start,
        literal_end,
    )
    assert source[candidate.source_start : candidate.source_end] == f'"{encoded_value}"'
    assert candidate.literal_keys == frozenset({(1, literal_start, encoded_value)})
    assert candidate.decoded_source_spans is not None
    assert [(span.source_start, span.source_end) for span in candidate.decoded_source_spans] == [
        (literal_start + 1, literal_end - 1)
    ]
    assert source[slice(*candidate.expression_range)] == "atob(v)"
    assert len(candidate.result_expression_ranges) == 1
    assert source[slice(*candidate.result_expression_ranges[0])] == result_text
    assert set(candidate.result_expression_ranges).isdisjoint(blocked_ranges)


def _d5a14_expected_events(case: _StaticAtobD5a14SemanticCase) -> list[dict[str, object]]:
    events = [] if case.incomplete_reason is None else [
        _d5a14_event(case.incomplete_reason, limit=public_config_module._MAX_STATIC_RESOLVE_NODES)
    ]
    if case.effect_incomplete:
        events.append({
            "component": "public_config_detector", "rule_id": "public-config-detector",
            "phase": "static_atob_authority", "reason": "static_atob_effect_authority_unresolved",
            "partial_results": True, "limit": 256,
        })
    events.extend({
        "component": "endpoint_detector", "rule_id": "endpoint-detector",
        "phase": "http_provenance", "reason": reason, "partial_results": True, "limit": 0,
        "coverage_preserved": True,
    } for reason in case.http_reasons)
    return events


def _d5a14_assert_engine_and_privacy(
    case: _StaticAtobD5a14SemanticCase,
    source: str,
) -> None:
    forward, forward_metadata = _engine_snapshot(source, target_type="api_endpoint")
    repeated, repeated_metadata = _engine_snapshot(source, target_type="api_endpoint")
    reversed_findings, reversed_metadata = _engine_snapshot(
        source,
        target_type="api_endpoint",
        reverse_rule_order=True,
    )
    assert _canonical_findings(forward) == _canonical_findings(repeated)
    assert _canonical_findings(forward) == _canonical_findings(reversed_findings)
    assert forward_metadata == repeated_metadata == reversed_metadata

    endpoint_values = [
        finding.extracted_value for finding in forward if finding.value_type == "api_endpoint"
    ]
    assert _d5a14_multiset(endpoint_values) == _d5a14_multiset(case.endpoint_values)
    engine_secrets = [finding for finding in forward if finding.category is Category.SECRET]
    assert _d5a14_multiset(
        [finding.extracted_value for finding in engine_secrets]
    ) == _d5a14_multiset(case.secret_values)
    for finding in engine_secrets:
        assert finding.value_type == "potential_secret"
        assert "static-transform-atob" not in finding.tags
        assert finding.metadata.get("static_transform") is None
        start = finding.metadata.get("source_start")
        end = finding.metadata.get("source_end")
        assert isinstance(start, int)
        assert isinstance(end, int)
        assert source[start:end] == f'"{finding.extracted_value}"'

    expected_events = _d5a14_expected_events(case)
    raw_events = forward_metadata.get("analysis_incomplete", [])
    assert isinstance(raw_events, list)
    assert [event for event in raw_events if isinstance(event, dict)] == expected_events
    serialized_events = json.dumps(expected_events, allow_nan=False, sort_keys=True)
    for forbidden in (
        _ENCODED,
        _DECODED,
        _D5A11_ALT_ENCODED,
        _D5A11_ALT_DECODED,
        "dynamicPromise",
    ):
        assert forbidden not in serialized_events

    for finding in forward:
        if finding.category is Category.SECRET:
            continue
        payload = finding.model_dump(mode="json", exclude={"id", "created_at", "evidence"})
        serialized_payload = json.dumps(payload, allow_nan=False, sort_keys=True)
        assert _ENCODED not in serialized_payload
        assert _D5A11_ALT_ENCODED not in serialized_payload

    from bundleInspector.reporter.redaction import sanitize_report_copy
    from bundleInspector.storage.models import Report

    projected = sanitize_report_copy(
        Report(findings=forward),
        public=True,
    )
    _assert_public_projection_keeps_originals(
        forward,
        projected.findings,
        tuple(value for value in (_ENCODED, _D5A11_ALT_ENCODED) if value in source),
    )
    public_serialized = projected.model_dump_json()
    secret_decoded_values = {
        _DECODED if value == _ENCODED else _D5A11_ALT_DECODED for value in case.secret_values
    }
    for decoded_value in secret_decoded_values:
        assert decoded_value not in public_serialized


@pytest.mark.parametrize(
    "case",
    _STATIC_ATOB_D5A14_SEMANTIC_CASES,
    ids=lambda case: f"{case.case_id}-{case.name}",
)
def test_static_atob_d5a14_semantic_matrix(
    case: _StaticAtobD5a14SemanticCase,
) -> None:
    source = case.source()
    for mode, expected_trace in case.runtime_oracles:
        assert _d5a14_node_fetch_oracle(source, mode=mode) == list(expected_trace)

    first = _d5a14_projection_snapshot(source)
    repeated = _d5a14_projection_snapshot(source)
    assert first == repeated
    analysis, endpoints, secrets, events = first

    expected_events = _d5a14_expected_events(case)
    assert events == expected_events
    assert _d5a14_multiset(endpoints) == _d5a14_multiset(case.endpoint_values)
    # The detector layer is intentionally fail-open: every authenticated atob source remains a
    # raw candidate until the aggregate Semantic Evidence pass proves the matching typed consumer.
    # The final RuleEngine assertion below keeps the externally observable secret multiset exact.
    detector_secret_values = (*case.candidate_values, *case.secret_values)
    assert _d5a14_multiset([secret[1] for secret in secrets]) == _d5a14_multiset(
        detector_secret_values
    )

    if case.incomplete_reason is not None:
        _assert_public_advanced_analysis_abstained(analysis)
        assert analysis.blocked_atob_expression_ranges == ()
        assert analysis._no_normal_completion_expression_ranges == ()
    else:
        assert analysis.source_binding_valid is True
        assert analysis.authority_valid is True
        assert analysis.exact_public_expression_ranges == ()
        assert analysis._no_normal_completion_expression_ranges == ()
        if case.candidate_values or not case.secret_values:
            assert analysis.blocked_atob_expression_ranges == ()

    assert len(analysis.atob_candidates) == len(case.candidate_values)
    assert len(case.candidate_values) == len(case.result_texts)
    for candidate, encoded_value, result_text in zip(
        analysis.atob_candidates,
        case.candidate_values,
        case.result_texts,
        strict=True,
    ):
        _d5a14_assert_candidate(
            source,
            candidate,
            encoded_value=encoded_value,
            result_text=result_text,
            blocked_ranges=analysis.blocked_atob_expression_ranges,
        )
    for _category, value, value_type, tags, metadata in secrets:
        assert _category is Category.SECRET
        assert value_type == "potential_secret"
        assert "static-transform-atob" not in tags
        assert metadata.get("static_transform") is None
        start = metadata.get("source_start")
        end = metadata.get("source_end")
        assert isinstance(start, int)
        assert isinstance(end, int)
        assert source[start:end] == f'"{value}"'

    _d5a14_assert_engine_and_privacy(case, source)


def _d5a14_continuation_encoded(index: int) -> str:
    return base64.b64encode(f"/api/continuation-{index}".encode()).decode()


def _d5a14_continuation_declaration(index: int, encoded_value: str) -> str:
    return (
        f"function* g{index}(v){{fetch(atob(v));yield {index}}}"
        f'const it{index}=g{index}("{encoded_value}");'
    )


def _d5a14_continuation_scaling_source(*, count: int, active: bool) -> str:
    return "".join(
        _d5a14_continuation_declaration(index, _d5a14_continuation_encoded(index))
        + (f"it{index}.next();" if active else "")
        for index in range(count)
    )


def _d5a14_continuation_boundary_source(
    *,
    noise_count: int,
    valid_first: bool,
) -> str:
    valid = _d5a14_continuation_declaration(0, _ENCODED) + "it0.next();"
    noise = "".join(
        (f"function* n{index}(){{yield {index}}}const ni{index}=n{index}();ni{index}.next();")
        for index in range(1, noise_count + 1)
    )
    return valid + noise if valid_first else noise + valid


def _d5a14_install_continuation_work_probe(
    monkeypatch: pytest.MonkeyPatch,
) -> tuple[list[int], type[object]]:
    analyzer_type = public_config_module._StaticStringAnalyzer
    original = getattr(analyzer_type, "_consume_atob_continuation_work", None)
    assert callable(original), "D5a14 continuation work hook is not implemented"
    observed = [0]
    per_analyzer: dict[object, int] = {}

    def counted(analyzer: object) -> bool:
        observed[0] += 1
        per_analyzer[analyzer] = per_analyzer.get(analyzer, 0) + 1
        result = original(analyzer)
        assert vars(analyzer)["atob_continuation_work"] == per_analyzer[analyzer]
        assert isinstance(result, bool)
        return result

    monkeypatch.setattr(analyzer_type, "_consume_atob_continuation_work", counted)
    return observed, analyzer_type


def _d5a14_measured_snapshot(
    source: str,
    observed: list[int],
) -> tuple[
    int,
    tuple[
        public_config_module.PublicStaticAnalysis,
        list[str],
        list[tuple[Category, str, str, tuple[str, ...], dict[str, object]]],
        list[dict[str, object]],
    ],
]:
    before = observed[0]
    snapshot = _d5a14_projection_snapshot(source)
    charged = observed[0] - before
    return charged, snapshot


def _d5a14_assert_work_engine_identity(
    source: str,
) -> tuple[list[Finding], dict[str, object]]:
    forward, forward_metadata = _engine_snapshot(source, target_type="api_endpoint")
    repeated, repeated_metadata = _engine_snapshot(source, target_type="api_endpoint")
    reversed_findings, reversed_metadata = _engine_snapshot(
        source,
        target_type="api_endpoint",
        reverse_rule_order=True,
    )
    assert _canonical_findings(forward) == _canonical_findings(repeated)
    assert _canonical_findings(forward) == _canonical_findings(reversed_findings)
    assert forward_metadata == repeated_metadata == reversed_metadata
    return forward, forward_metadata


@pytest.mark.parametrize(
    "count",
    [4, 8, 16],
    ids=["W01-scaling-4", "W02-scaling-8", "W03-scaling-16"],
)
def test_static_atob_d5a14_continuation_work_scaling(
    count: int,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    observed, _analyzer_type = _d5a14_install_continuation_work_probe(monkeypatch)
    inactive_source = _d5a14_continuation_scaling_source(count=count, active=False)
    active_source = _d5a14_continuation_scaling_source(count=count, active=True)
    expected_encoded = [_d5a14_continuation_encoded(index) for index in range(count)]
    expected_decoded = [f"/api/continuation-{index}" for index in range(count)]

    inactive_work, inactive = _d5a14_measured_snapshot(inactive_source, observed)
    inactive_repeat_work, inactive_repeat = _d5a14_measured_snapshot(
        inactive_source,
        observed,
    )
    active_work, active = _d5a14_measured_snapshot(active_source, observed)
    active_repeat_work, active_repeat = _d5a14_measured_snapshot(active_source, observed)
    assert inactive == inactive_repeat
    assert active == active_repeat
    assert inactive_work == inactive_repeat_work
    assert active_work == active_repeat_work
    assert active_work - inactive_work == count

    inactive_analysis, inactive_endpoints, inactive_secrets, inactive_events = inactive
    assert inactive_analysis.source_binding_valid is True
    assert inactive_analysis.authority_valid is True
    assert inactive_analysis.atob_candidates == ()
    assert inactive_endpoints == []
    assert _d5a14_multiset([secret[1] for secret in inactive_secrets]) == (
        _d5a14_multiset(expected_encoded)
    )
    for category, value, value_type, tags, metadata in inactive_secrets:
        assert category is Category.SECRET
        assert value_type == "potential_secret"
        assert "static-transform-atob" not in tags
        assert metadata.get("static_transform") is None
        start = metadata.get("source_start")
        end = metadata.get("source_end")
        assert isinstance(start, int)
        assert isinstance(end, int)
        assert inactive_source[start:end] == f'"{value}"'
    assert inactive_events == []

    analysis, endpoints, secrets, events = active
    assert analysis.source_binding_valid is True
    assert analysis.authority_valid is True
    assert len(analysis.atob_candidates) == count
    assert _d5a14_multiset(endpoints) == _d5a14_multiset(expected_decoded)
    assert _d5a14_multiset([secret[1] for secret in secrets]) == _d5a14_multiset(expected_encoded)
    for category, value, value_type, tags, metadata in secrets:
        assert category is Category.SECRET
        assert value_type == "potential_secret"
        assert "static-transform-atob" not in tags
        assert metadata.get("static_transform") is None
        start = metadata.get("source_start")
        end = metadata.get("source_end")
        assert isinstance(start, int)
        assert isinstance(end, int)
        assert active_source[start:end] == f'"{value}"'
    assert events == []
    assert _d5a14_node_fetch_oracle(active_source, mode="none") == expected_decoded
    for index, candidate in enumerate(analysis.atob_candidates):
        _d5a14_assert_candidate(
            active_source,
            candidate,
            encoded_value=expected_encoded[index],
            result_text="atob(v)",
            blocked_ranges=analysis.blocked_atob_expression_ranges,
        )
    forward, metadata = _d5a14_assert_work_engine_identity(active_source)
    assert _d5a14_multiset(
        [finding.extracted_value for finding in forward if finding.value_type == "api_endpoint"]
    ) == _d5a14_multiset(expected_decoded)
    assert all(finding.category is not Category.SECRET for finding in forward)
    assert metadata.get("analysis_incomplete", []) == []


@pytest.mark.parametrize(
    "valid_first",
    [True, False],
    ids=["W04-exact-valid-first", "W05-exact-valid-last"],
)
def test_static_atob_d5a14_continuation_work_exact_boundary(
    valid_first: bool,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    work_limit = 4
    monkeypatch.setattr(
        public_config_module,
        "_MAX_STATIC_ATOB_TRACE_WORK",
        work_limit,
    )
    observed, _analyzer_type = _d5a14_install_continuation_work_probe(monkeypatch)
    source = _d5a14_continuation_boundary_source(
        noise_count=work_limit - 1,
        valid_first=valid_first,
    )
    assert _d5a14_node_fetch_oracle(source, mode="none") == [_DECODED]
    work, first = _d5a14_measured_snapshot(source, observed)
    repeat_work, repeated = _d5a14_measured_snapshot(source, observed)
    assert work == repeat_work == work_limit
    assert first == repeated
    analysis, endpoints, secrets, events = first
    assert analysis.source_binding_valid is True
    assert analysis.authority_valid is True
    assert endpoints == [_DECODED]
    assert _d5a14_multiset([secret[1] for secret in secrets]) == ((_ENCODED, 1),)
    category, value, value_type, tags, secret_metadata = secrets[0]
    assert category is Category.SECRET
    assert value == _ENCODED
    assert value_type == "potential_secret"
    assert "static-transform-atob" not in tags
    assert secret_metadata.get("static_transform") is None
    start = secret_metadata.get("source_start")
    end = secret_metadata.get("source_end")
    assert isinstance(start, int)
    assert isinstance(end, int)
    assert source[start:end] == f'"{value}"'
    assert events == []
    assert len(analysis.atob_candidates) == 1
    _d5a14_assert_candidate(
        source,
        analysis.atob_candidates[0],
        encoded_value=_ENCODED,
        result_text="atob(v)",
        blocked_ranges=analysis.blocked_atob_expression_ranges,
    )
    forward, metadata = _d5a14_assert_work_engine_identity(source)
    assert [
        finding.extracted_value for finding in forward if finding.value_type == "api_endpoint"
    ] == [_DECODED]
    assert all(finding.category is not Category.SECRET for finding in forward)
    assert metadata.get("analysis_incomplete", []) == []


@pytest.mark.parametrize(
    "valid_first",
    [True, False],
    ids=["W06-over-valid-first", "W07-over-valid-last"],
)
def test_static_atob_d5a14_continuation_work_overflow_is_atomic(
    valid_first: bool,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    work_limit = 4
    monkeypatch.setattr(
        public_config_module,
        "_MAX_STATIC_ATOB_TRACE_WORK",
        work_limit,
    )
    observed, _analyzer_type = _d5a14_install_continuation_work_probe(monkeypatch)
    source = _d5a14_continuation_boundary_source(
        noise_count=work_limit,
        valid_first=valid_first,
    )
    assert _d5a14_node_fetch_oracle(source, mode="none") == [_DECODED]
    work, first = _d5a14_measured_snapshot(source, observed)
    repeat_work, repeated = _d5a14_measured_snapshot(source, observed)
    assert work == repeat_work == work_limit + 1
    assert first == repeated
    analysis, endpoints, secrets, events = first
    _assert_public_advanced_analysis_abstained(analysis)
    assert analysis.blocked_atob_expression_ranges == ()
    assert analysis._no_normal_completion_expression_ranges == ()
    assert endpoints == ["${dynamic}"]
    assert len(secrets) == 1
    category, value, value_type, tags, metadata = secrets[0]
    assert category is Category.SECRET
    assert value == _ENCODED
    assert value_type == "potential_secret"
    assert "static-transform-atob" not in tags
    assert metadata.get("static_transform") is None
    literal_start = source.index(f'"{_ENCODED}"')
    literal_end = literal_start + len(_ENCODED) + 2
    assert (metadata.get("source_start"), metadata.get("source_end")) == (
        literal_start,
        literal_end,
    )
    assert source[literal_start:literal_end] == f'"{_ENCODED}"'
    expected_event = _d5a14_event(
        "static_atob_origin_work_limit",
        limit=work_limit,
    )
    assert events == [expected_event]
    assert "work" not in expected_event
    serialized_event = json.dumps(expected_event, allow_nan=False, sort_keys=True)
    fixture_identifiers = ("g0", "it0") + tuple(
        identifier
        for index in range(1, work_limit + 1)
        for identifier in (f"n{index}", f"ni{index}")
    )
    for forbidden in (
        _ENCODED,
        _DECODED,
        *fixture_identifiers,
    ):
        assert forbidden not in serialized_event

    forward, forward_metadata = _d5a14_assert_work_engine_identity(source)
    assert [
        finding.extracted_value
        for finding in forward
        if finding.value_type == "api_endpoint"
    ] == ["${dynamic}"]
    assert [
        finding.extracted_value for finding in forward if finding.category is Category.SECRET
    ] == [_ENCODED]
    raw_events = forward_metadata.get("analysis_incomplete", [])
    assert isinstance(raw_events, list)
    assert [event for event in raw_events if isinstance(event, dict)] == [expected_event]

    from bundleInspector.reporter.dashboard_reporter import DashboardReporter
    from bundleInspector.reporter.public_view import PublicReportProjector
    from bundleInspector.reporter.redaction import sanitize_report_copy
    from bundleInspector.storage.models import Report

    report = Report(findings=forward)
    public_outputs = (
        sanitize_report_copy(report, public=True).model_dump_json(),
        DashboardReporter().generate(report),
        PublicReportProjector(b"k" * 32).project(report).model_dump_json(),
    )
    # Raw-value retention: the abstained potential secret keeps its original encoded value in
    # every projection; the decoded value was never produced, so it appears nowhere.
    assert all(_ENCODED in output for output in public_outputs)
    assert all(_DECODED not in output for output in public_outputs)


# Call-graph fallback is a private Endpoint-suppression proof. These cases keep that proof
# occurrence-specific when the main execution trace has already exhausted its work budget.
_CALL_GRAPH_FALLBACK_RUNTIME = "/api/runtime"
_CALL_GRAPH_FALLBACK_OTHER = "/api/other"


def _call_graph_fallback_noise(count: int) -> str:
    return "".join(
        f"function cgNoise{index}(v){{return atob.call({{}},v)}}"
        f'try{{cgNoise{index}("QQ==")}}catch(cgNoiseError{index}){{}}'
        for index in range(count)
    )


def _call_graph_fallback_source(
    prefix_template: str,
    sink_template: str,
    *,
    suffix_template: str = "",
    noise_count: int = 4,
) -> tuple[str, tuple[int, int]]:
    prefix = prefix_template.replace("{E}", _ENCODED)
    sink = sink_template.replace("{E}", _ENCODED)
    suffix = suffix_template.replace("{E}", _ENCODED)
    source = (
        f"{prefix}{_call_graph_fallback_noise(noise_count)}"
        f"fetch({sink});{suffix}fetch(globalThis.other);"
    )
    sink_start = source.index(sink, source.index("fetch("))
    return source, (sink_start, sink_start + len(sink))


def _call_graph_fallback_runtime_source(source: str) -> str:
    return (
        "globalThis.window=globalThis;"
        f'globalThis.runtimeValue="{_CALL_GRAPH_FALLBACK_RUNTIME}";'
        f'globalThis.other="{_CALL_GRAPH_FALLBACK_OTHER}";'
        f"{source}"
    )


def _call_graph_fallback_event(work_limit: int) -> dict[str, object]:
    return {
        "component": "public_config_detector",
        "rule_id": "public-config-detector",
        "phase": "static_atob_execution",
        "reason": "static_atob_origin_work_limit",
        "partial_results": True,
        "limit": work_limit,
    }


def _http_partial_events(*reasons: str) -> list[dict[str, object]]:
    return [
        {
            "component": "endpoint_detector",
            "rule_id": "endpoint-detector",
            "phase": "http_provenance",
            "reason": reason,
            "partial_results": True,
            "limit": 512 if reason == "partial_recovery_graph_budget_exhausted" else 0,
            "coverage_preserved": True,
        }
        for reason in reasons
    ]


def _call_graph_false_authority_effects(name: str) -> tuple[int, tuple[str, ...]]:
    # runtimeValue is an ambient Get, including inside the preceding noise
    # calls. Its getter can replace fetch before the requested sink is reached.
    if name in {
        "global-window-atob-assignment",
        "global-this-atob-assignment",
        "global-atob-define-property",
    }:
        return 0, ("ambient_property_read_unresolved", "escaped_callback_graph_unresolved")
    if name in {
        "atob-own-call-replaced",
        "atob-own-apply-replaced",
        "computed-method-key-effect",
    }:
        return 0, (
            "dynamic_caller_arguments_unresolved",
            "partial_recovery_graph_budget_exhausted",
        )
    if name in {"helper-own-call-replaced", "helper-own-apply-replaced"}:
        reasons = (
            "escaped_callback_graph_unresolved",
            "member_update_semantics_unresolved",
            "ambient_property_read_unresolved",
        )
        return 0, reasons + (
            ("exposed_array_state_unresolved",) if name.endswith("apply-replaced") else ()
        )
    if name == "reflect-apply-replaced":
        return 1, (
            "escaped_callback_graph_unresolved",
            "exposed_array_state_unresolved",
            "ambient_property_read_unresolved",
            "implicit_coercion_unresolved",
        )
    if name == "function-prototype-call-replaced":
        return 0, (
            "ambient_property_read_unresolved",
            "escaped_callback_graph_unresolved",
            "member_update_semantics_unresolved",
        )
    if name == "function-prototype-apply-replaced":
        return 1, (
            "exposed_array_state_unresolved",
            "ambient_property_read_unresolved",
            "implicit_coercion_unresolved",
            "member_update_semantics_unresolved",
        )
    assert name in {
        "return-sequence-prefix-effect",
        "callee-sequence-prefix-effect",
        "conditional-test-effect",
        "caller-argument-effect",
        "default-parameter-effect",
        "destructuring-default-effect",
        "computed-destructuring-key-effect",
    }
    # The first fetch was acquired before its argument's ambient read. The
    # subsequent global fetch has no such witness after that read.
    return 1, ("ambient_property_read_unresolved", "implicit_coercion_unresolved")


def _assert_call_graph_fallback_degraded_candidate(
    analysis: public_config_module.PublicStaticAnalysis,
    sink_range: tuple[int, int],
) -> None:
    candidates = analysis._degraded_atob_candidates
    assert len(candidates) == 1
    candidate = candidates[0]
    assert candidate.decoded_value == _DECODED
    assert sink_range in candidate.result_expression_ranges
    assert "_degraded_atob_candidates" not in repr(analysis)


_CALL_GRAPH_FALLBACK_FALSE_AUTHORITY_CASES = (
    (
        "global-window-atob-assignment",
        "window.atob=function(){return globalThis.runtimeValue};function decode(v){return atob(v)}",
        'decode("{E}")',
        "",
    ),
    (
        "global-this-atob-assignment",
        "globalThis.atob=function(){return globalThis.runtimeValue};"
        "function decode(v){return atob(v)}",
        'decode("{E}")',
        "",
    ),
    (
        "global-atob-define-property",
        'Object.defineProperty(globalThis,"atob",'
        "{value:function(){return globalThis.runtimeValue}});"
        "function decode(v){return atob(v)}",
        'decode("{E}")',
        "",
    ),
    (
        "atob-own-call-replaced",
        "atob.call=function(){return globalThis.runtimeValue};"
        "function decode(v){return atob.call(null,v)}",
        'decode("{E}")',
        "",
    ),
    (
        "atob-own-apply-replaced",
        "atob.apply=function(){return globalThis.runtimeValue};"
        "function decode(v){return atob.apply(null,[v])}",
        'decode("{E}")',
        "",
    ),
    (
        "reflect-apply-replaced",
        "Reflect.apply=function(){return globalThis.runtimeValue};"
        "function decode(v){return Reflect.apply(atob,null,[v])}",
        'decode("{E}")',
        "",
    ),
    (
        "helper-own-call-replaced",
        "function decode(v){return atob(v)}decode.call=function(){return globalThis.runtimeValue};",
        'decode.call(null,"{E}")',
        "",
    ),
    (
        "helper-own-apply-replaced",
        "function decode(v){return atob(v)}"
        "decode.apply=function(){return globalThis.runtimeValue};",
        'decode.apply(null,["{E}"])',
        "",
    ),
    (
        "return-sequence-prefix-effect",
        "function decode(v){return(globalThis.atob=()=>globalThis.runtimeValue,atob(v))}",
        'decode("{E}")',
        "",
    ),
    (
        "callee-sequence-prefix-effect",
        "function decode(v){return(globalThis.atob=()=>globalThis.runtimeValue,atob)(v)}",
        'decode("{E}")',
        "",
    ),
    (
        "computed-method-key-effect",
        'function decode(v){return atob[(atob.call=()=>globalThis.runtimeValue,"call")](null,v)}',
        'decode("{E}")',
        "",
    ),
    (
        "conditional-test-effect",
        "function decode(v){return(globalThis.atob=()=>globalThis.runtimeValue)?atob(v):atob(v)}",
        'decode("{E}")',
        "",
    ),
    (
        "caller-argument-effect",
        "function decode(v){return atob(v)}",
        'decode((globalThis.atob=()=>globalThis.runtimeValue,"{E}"))',
        "",
    ),
    (
        "default-parameter-effect",
        'function decode(v=(globalThis.atob=()=>globalThis.runtimeValue,"{E}")){return atob(v)}',
        "decode()",
        "",
    ),
    (
        "destructuring-default-effect",
        'function decode({v=(globalThis.atob=()=>globalThis.runtimeValue,"{E}")}={})'
        "{return atob(v)}",
        "decode()",
        "",
    ),
    (
        "computed-destructuring-key-effect",
        'function decode({[(globalThis.atob=()=>globalThis.runtimeValue,"v")]:v}='
        '{v:"{E}"}){return atob(v)}',
        "decode()",
        "",
    ),
    (
        "function-prototype-call-replaced",
        "const originalCall=Function.prototype.call;"
        "Function.prototype.call=function(){return globalThis.runtimeValue};"
        "function decode(v){return atob.call(null,v)}",
        'decode("{E}")',
        "Function.prototype.call=originalCall;",
    ),
    (
        "function-prototype-apply-replaced",
        "const originalApply=Function.prototype.apply;"
        "Function.prototype.apply=function(){return globalThis.runtimeValue};"
        "function decode(v){return atob.apply(null,[v])}",
        'decode("{E}")',
        "Function.prototype.apply=originalApply;",
    ),
)


@pytest.mark.parametrize(
    ("_name", "prefix", "sink", "suffix"),
    _CALL_GRAPH_FALLBACK_FALSE_AUTHORITY_CASES,
    ids=[case[0] for case in _CALL_GRAPH_FALLBACK_FALSE_AUTHORITY_CASES],
)
def test_static_atob_call_graph_fallback_rejects_false_runtime_authority(
    monkeypatch: pytest.MonkeyPatch,
    _name: str,
    prefix: str,
    sink: str,
    suffix: str,
) -> None:
    work_limit = 4
    monkeypatch.setattr(public_config_module, "_MAX_STATIC_ATOB_TRACE_WORK", work_limit)
    source, sink_range = _call_graph_fallback_source(
        prefix,
        sink,
        suffix_template=suffix,
        noise_count=5 if _name in {"helper-own-call-replaced", "helper-own-apply-replaced"} else 4,
    )

    assert _d5a14_node_fetch_oracle(
        _call_graph_fallback_runtime_source(source),
        mode="none",
    ) == [_CALL_GRAPH_FALLBACK_RUNTIME, _CALL_GRAPH_FALLBACK_OTHER]
    analysis, endpoints, events = _scalar_atob_cfg_analysis_snapshot(source)

    _assert_public_advanced_analysis_abstained(analysis)
    assert analysis.blocked_atob_expression_ranges == ()
    assert analysis._uncertain_atob_expression_ranges == ()
    assert analysis._degraded_atob_candidates == ()
    assert sink_range not in analysis._uncertain_atob_expression_ranges
    count, reasons = _call_graph_false_authority_effects(_name)
    assert endpoints == ["${dynamic}"] * count
    assert events == [_call_graph_fallback_event(work_limit), *_http_partial_events(*reasons)]


_CALL_GRAPH_FALLBACK_TEMPORAL_POSITIVE_CASES = (
    (
        "global-atob-mutation-after-call",
        "function decode(v){return atob(v)}",
        'decode("{E}")',
        "globalThis.atob=function(){return globalThis.runtimeValue};",
    ),
    (
        "atob-call-mutation-after-call",
        "function decode(v){return atob.call(null,v)}",
        'decode("{E}")',
        "atob.call=function(){return globalThis.runtimeValue};",
    ),
    (
        "helper-own-call-mutation-after-call",
        "function decode(v){return atob(v)}",
        'decode.call(null,"{E}")',
        "decode.call=function(){return globalThis.runtimeValue};",
    ),
    (
        "dead-atob-call-mutation",
        "if(false){atob.call=function(){return globalThis.runtimeValue}};"
        "function decode(v){return atob.call(null,v)}",
        'decode("{E}")',
        "",
    ),
)


@pytest.mark.parametrize(
    ("_name", "prefix", "sink", "suffix"),
    _CALL_GRAPH_FALLBACK_TEMPORAL_POSITIVE_CASES,
    ids=[case[0] for case in _CALL_GRAPH_FALLBACK_TEMPORAL_POSITIVE_CASES],
)
def test_static_atob_call_graph_fallback_keeps_temporal_native_precision(
    monkeypatch: pytest.MonkeyPatch,
    _name: str,
    prefix: str,
    sink: str,
    suffix: str,
) -> None:
    work_limit = 4
    monkeypatch.setattr(public_config_module, "_MAX_STATIC_ATOB_TRACE_WORK", work_limit)
    source, sink_range = _call_graph_fallback_source(
        prefix,
        sink,
        suffix_template=suffix,
    )

    assert _d5a14_node_fetch_oracle(
        _call_graph_fallback_runtime_source(source),
        mode="none",
    ) == [_DECODED, _CALL_GRAPH_FALLBACK_OTHER]
    analysis, endpoints, events = _scalar_atob_cfg_analysis_snapshot(source)

    _assert_public_advanced_analysis_abstained(analysis)
    assert analysis.blocked_atob_expression_ranges == ()
    assert analysis._uncertain_atob_expression_ranges == ()
    _assert_call_graph_fallback_degraded_candidate(analysis, sink_range)
    if _name == "helper-own-call-mutation-after-call":
        assert endpoints == [_DECODED]
        reasons = (
            "escaped_callback_graph_unresolved",
            "member_update_semantics_unresolved",
            "ambient_property_read_unresolved",
        )
    else:
        assert sorted(endpoints) == sorted([_DECODED, "${dynamic}"])
        reasons = ("ambient_property_read_unresolved", "implicit_coercion_unresolved")
    assert events == [_call_graph_fallback_event(work_limit), *_http_partial_events(*reasons)]


_CALL_GRAPH_FALLBACK_NATIVE_TARGET_WRAPPERS = (
    (
        "outer-reflect-apply",
        "function decode(v){return atob(v)}",
        'Reflect.apply(decode,null,["{E}"])',
    ),
    (
        "outer-bound-callable",
        "function decode(v){return atob(v)}const bound=decode.bind(null);",
        'bound("{E}")',
    ),
)


@pytest.mark.parametrize(
    ("_name", "prefix", "sink"),
    _CALL_GRAPH_FALLBACK_NATIVE_TARGET_WRAPPERS,
    ids=[case[0] for case in _CALL_GRAPH_FALLBACK_NATIVE_TARGET_WRAPPERS],
)
def test_static_atob_call_graph_fallback_recovers_native_target_wrappers(
    monkeypatch: pytest.MonkeyPatch,
    _name: str,
    prefix: str,
    sink: str,
) -> None:
    work_limit = 4
    monkeypatch.setattr(public_config_module, "_MAX_STATIC_ATOB_TRACE_WORK", work_limit)
    source, sink_range = _call_graph_fallback_source(prefix, sink, noise_count=5)

    assert _d5a14_node_fetch_oracle(
        _call_graph_fallback_runtime_source(source),
        mode="none",
    ) == [_DECODED, _CALL_GRAPH_FALLBACK_OTHER]
    analysis, endpoints, events = _scalar_atob_cfg_analysis_snapshot(source)

    _assert_public_advanced_analysis_abstained(analysis)
    assert analysis.blocked_atob_expression_ranges == ()
    assert analysis._uncertain_atob_expression_ranges == ()
    _assert_call_graph_fallback_degraded_candidate(analysis, sink_range)
    assert sorted(endpoints) == sorted([_DECODED, "${dynamic}"])
    assert events == [
        _call_graph_fallback_event(work_limit),
        *_http_partial_events("ambient_property_read_unresolved", "implicit_coercion_unresolved"),
    ]


_CALL_GRAPH_FALLBACK_NON_VALUE_RESULTS = (
    (
        "async-call-result",
        "async function decode(v){return atob(v)}",
        'decode("{E}")',
    ),
    (
        "generator-call-result",
        "function* decode(v){return atob(v)}",
        'decode("{E}")',
    ),
    (
        "async-generator-call-result",
        "async function* decode(v){return atob(v)}",
        'decode("{E}")',
    ),
    (
        "constructor-result",
        "function Decode(v){return atob(v)}"
        "Decode.prototype.toString=function(){return globalThis.runtimeValue};",
        'new Decode("{E}")',
    ),
    (
        "bound-constructor-result",
        "function Decode(v){return atob(v)}"
        "Decode.prototype.toString=function(){return globalThis.runtimeValue};"
        "const Bound=Decode.bind(null);",
        'new Bound("{E}")',
    ),
    (
        "deleted-optional-global-atob",
        "delete globalThis.atob;function decode(v){return globalThis.atob?.(v)}",
        'decode("{E}")',
    ),
)


@pytest.mark.parametrize(
    ("_name", "prefix", "sink"),
    _CALL_GRAPH_FALLBACK_NON_VALUE_RESULTS,
    ids=[case[0] for case in _CALL_GRAPH_FALLBACK_NON_VALUE_RESULTS],
)
def test_static_atob_call_graph_fallback_rejects_non_value_results(
    monkeypatch: pytest.MonkeyPatch,
    _name: str,
    prefix: str,
    sink: str,
) -> None:
    work_limit = 4
    monkeypatch.setattr(public_config_module, "_MAX_STATIC_ATOB_TRACE_WORK", work_limit)
    source, sink_range = _call_graph_fallback_source(prefix, sink, noise_count=5)
    runtime_trace = _d5a14_node_fetch_oracle(
        _call_graph_fallback_runtime_source(source),
        mode="none",
    )

    assert len(runtime_trace) == 2
    assert runtime_trace[0] != _DECODED
    assert runtime_trace[1] == _CALL_GRAPH_FALLBACK_OTHER
    analysis, endpoints, events = _scalar_atob_cfg_analysis_snapshot(source)

    _assert_public_advanced_analysis_abstained(analysis)
    assert analysis.blocked_atob_expression_ranges == ()
    assert analysis._uncertain_atob_expression_ranges == ()
    assert analysis._degraded_atob_candidates == ()
    assert sink_range not in analysis._uncertain_atob_expression_ranges
    count = 1 if _name == "deleted-optional-global-atob" else 2
    assert endpoints == ["${dynamic}"] * count
    assert events == [
        _call_graph_fallback_event(work_limit),
        *_http_partial_events("implicit_coercion_unresolved", "ambient_property_read_unresolved"),
    ]


_CALL_GRAPH_FALLBACK_CAPTURE_BEFORE_ARGUMENT_CASES = (
    (
        "direct-atob-capture-before-argument",
        "function decode(v){return atob((globalThis.atob=()=>globalThis.runtimeValue,v))}",
    ),
    (
        "atob-call-capture-before-argument",
        "function decode(v){return atob.call(null,(atob.call=()=>globalThis.runtimeValue,v))}",
    ),
)


@pytest.mark.parametrize(
    ("_name", "prefix"),
    _CALL_GRAPH_FALLBACK_CAPTURE_BEFORE_ARGUMENT_CASES,
    ids=[case[0] for case in _CALL_GRAPH_FALLBACK_CAPTURE_BEFORE_ARGUMENT_CASES],
)
def test_static_atob_call_graph_fallback_preserves_callee_capture_order(
    monkeypatch: pytest.MonkeyPatch,
    _name: str,
    prefix: str,
) -> None:
    work_limit = 4
    monkeypatch.setattr(public_config_module, "_MAX_STATIC_ATOB_TRACE_WORK", work_limit)
    source, sink_range = _call_graph_fallback_source(prefix, 'decode("{E}")')

    assert _d5a14_node_fetch_oracle(
        _call_graph_fallback_runtime_source(source),
        mode="none",
    ) == [_DECODED, _CALL_GRAPH_FALLBACK_OTHER]
    analysis, endpoints, events = _scalar_atob_cfg_analysis_snapshot(source)

    _assert_public_advanced_analysis_abstained(analysis)
    assert analysis.blocked_atob_expression_ranges == ()
    assert analysis._uncertain_atob_expression_ranges == ()
    _assert_call_graph_fallback_degraded_candidate(analysis, sink_range)
    assert sorted(endpoints) == sorted([_DECODED, "${dynamic}"])
    assert events == [
        _call_graph_fallback_event(work_limit),
        *_http_partial_events("ambient_property_read_unresolved", "implicit_coercion_unresolved"),
    ]


def test_call_graph_fallback_ambient_getter_can_revoke_later_transport() -> None:
    source, _ = _call_graph_fallback_source(
        "window.atob=function(){return globalThis.runtimeValue};"
        "function decode(v){return atob(v)}",
        'decode("{E}")',
    )
    runtime_setup = (
        "globalThis.window=globalThis;"
        f'globalThis.other="{_CALL_GRAPH_FALLBACK_OTHER}";'
        'Object.defineProperty(globalThis,"runtimeValue",{get(){'
        "globalThis.fetch=()=>{};"
        f'return "{_CALL_GRAPH_FALLBACK_RUNTIME}";'
        "}});"
    )
    assert _d5a14_node_fetch_oracle(runtime_setup + source, mode="none") == []
    captured = "const savedFetch=fetch;" + source.replace("fetch(", "savedFetch(")
    assert _d5a14_node_fetch_oracle(runtime_setup + captured, mode="none") == [
        _CALL_GRAPH_FALLBACK_RUNTIME,
        _CALL_GRAPH_FALLBACK_OTHER,
    ]


@pytest.mark.parametrize("target_first", [False, True], ids=["target-last", "target-first"])
@pytest.mark.parametrize(
    ("noise_count", "expect_degraded"),
    [(4, True), (5, False)],
    ids=["private-exact-cap", "private-cap-plus-one"],
)
def test_static_atob_degraded_replay_cap_is_atomic_and_order_invariant(
    monkeypatch: pytest.MonkeyPatch,
    target_first: bool,
    noise_count: int,
    expect_degraded: bool,
) -> None:
    primary_limit = 4
    degraded_limit = 5
    monkeypatch.setattr(public_config_module, "_MAX_STATIC_ATOB_TRACE_WORK", primary_limit)
    monkeypatch.setattr(
        public_config_module,
        "_MAX_STATIC_ATOB_DEGRADED_REPLAY_WORK",
        degraded_limit,
    )
    prefix = "function decode(v){return atob(v)}"
    target = f'fetch(decode("{_ENCODED}"));'
    noise = _call_graph_fallback_noise(noise_count)
    source = f"{prefix}{target if target_first else noise}{noise if target_first else target}"
    source += "fetch(globalThis.other);"
    sink_text = f'decode("{_ENCODED}")'
    sink_start = source.index(sink_text)
    sink_range = (sink_start, sink_start + len(sink_text))

    assert _d5a14_node_fetch_oracle(
        _call_graph_fallback_runtime_source(source),
        mode="none",
    ) == [_DECODED, _CALL_GRAPH_FALLBACK_OTHER]
    analysis, endpoints, events = _scalar_atob_cfg_analysis_snapshot(source)

    _assert_public_advanced_analysis_abstained(analysis)
    assert analysis._uncertain_atob_expression_ranges == ()
    assert analysis.blocked_atob_expression_ranges == ()
    assert events == [_call_graph_fallback_event(primary_limit), *_http_partial_events(
        "ambient_property_read_unresolved", "implicit_coercion_unresolved",
    )]
    if expect_degraded:
        _assert_call_graph_fallback_degraded_candidate(analysis, sink_range)
        assert sorted(endpoints) == sorted([_DECODED, "${dynamic}"])
    else:
        assert analysis._degraded_atob_candidates == ()
        assert endpoints == ["${dynamic}", "${dynamic}"]


def test_static_atob_degraded_replay_is_primary_state_and_cache_pure(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    primary_limit = 4
    monkeypatch.setattr(public_config_module, "_MAX_STATIC_ATOB_TRACE_WORK", primary_limit)
    source, sink_range = _call_graph_fallback_source(
        "function decode(v){return atob(v)}",
        'decode("{E}")',
    )
    parsed = parse_js(source)
    assert parsed.success
    assert not parsed.partial
    assert parsed.ast is not None
    ir = build_ir(parsed.ast, "fixture.js", "fixture-hash")
    context = AnalysisContext(
        file_url="fixture.js",
        file_hash="fixture-hash",
        source_content=source,
    )
    analyzer_type = public_config_module._StaticStringAnalyzer
    original = analyzer_type._collect_degraded_atob_candidates
    primary_calls = 0

    def guarded(
        analyzer: public_config_module._StaticStringAnalyzer,
    ) -> tuple[public_config_module.StaticAtobCandidate, ...]:
        nonlocal primary_calls

        def snapshot() -> tuple[Any, ...]:
            metadata = analyzer.context.metadata if analyzer.context is not None else {}
            return (
                analyzer.resolve_node_cap_hit,
                analyzer.resolve_depth_cap_hit,
                analyzer.execution_graph_depth_cap_hit,
                analyzer.static_atob_origin_ambiguous,
                analyzer.static_atob_projection_ambiguous,
                tuple(sorted(analyzer.blocked_atob_expression_ranges)),
                tuple(sorted(analyzer.no_normal_completion_expression_ranges)),
                len(analyzer.rooted_atob_frames),
                len(analyzer.rooted_atob_frames_by_call),
                analyzer.atob_callable_attempt_work,
                analyzer.atob_attempt_work,
                analyzer.atob_binding_state_work,
                json.dumps(metadata, allow_nan=False, sort_keys=True),
            )

        before = snapshot()
        result = original(analyzer)
        assert snapshot() == before
        if analyzer.enable_degraded_replay and analyzer.atob_trace_work_limit_hit:
            primary_calls += 1
        return result

    monkeypatch.setattr(analyzer_type, "_collect_degraded_atob_candidates", guarded)
    analysis = public_static_analysis(ir, context)
    assert public_static_analysis(ir, context) is analysis
    _assert_call_graph_fallback_degraded_candidate(analysis, sink_range)
    assert dict(public_config_module._static_atob_values_from_analysis(analysis)) == {}
    endpoint_projection = public_config_module._static_atob_values_from_analysis(
        analysis,
        include_degraded=True,
    )
    assert dict(endpoint_projection) == {sink_range: _DECODED}
    endpoints = [
        finding.extracted_value
        for finding in authenticated(EndpointDetector().match(ir, context), context.source_content)
        if finding.value_type == "api_endpoint"
    ]
    assert sorted(endpoints) == sorted([_DECODED, "${dynamic}"])
    assert primary_calls == 1
    assert context.metadata.get("analysis_incomplete") == [
        _call_graph_fallback_event(primary_limit),
        *_http_partial_events("ambient_property_read_unresolved", "implicit_coercion_unresolved"),
    ]


def test_static_atob_degraded_replay_reuses_authenticated_indexes(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(public_config_module, "_MAX_STATIC_ATOB_TRACE_WORK", 4)
    analyzer_type = public_config_module._StaticStringAnalyzer
    original_visit = analyzer_type._visit
    original_mark_writes = analyzer_type._mark_writes
    observed = {
        "primary_visit": 0,
        "replay_visit": 0,
        "primary_mark_writes": 0,
        "replay_mark_writes": 0,
    }

    def counted_visit(
        analyzer: public_config_module._StaticStringAnalyzer,
        *args: Any,
        **kwargs: Any,
    ) -> None:
        owner = "primary" if analyzer.enable_degraded_replay else "replay"
        observed[f"{owner}_visit"] += 1
        original_visit(analyzer, *args, **kwargs)

    def counted_mark_writes(
        analyzer: public_config_module._StaticStringAnalyzer,
    ) -> None:
        owner = "primary" if analyzer.enable_degraded_replay else "replay"
        observed[f"{owner}_mark_writes"] += 1
        original_mark_writes(analyzer)

    monkeypatch.setattr(analyzer_type, "_visit", counted_visit)
    monkeypatch.setattr(analyzer_type, "_mark_writes", counted_mark_writes)
    source, sink_range = _call_graph_fallback_source(
        "function decode(v){return atob(v)}",
        'decode("{E}")',
    )
    analysis, endpoints, events = _scalar_atob_cfg_analysis_snapshot(source)

    _assert_call_graph_fallback_degraded_candidate(analysis, sink_range)
    assert sorted(endpoints) == sorted([_DECODED, "${dynamic}"])
    assert events == [_call_graph_fallback_event(4), *_http_partial_events(
        "ambient_property_read_unresolved", "implicit_coercion_unresolved",
    )]
    assert observed["primary_visit"] > 0
    assert observed["primary_mark_writes"] == 1
    assert observed["replay_visit"] == 0
    assert observed["replay_mark_writes"] == 0


def test_static_atob_degraded_replay_keeps_primary_projection_ambiguity_local(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    primary_limit = 4
    monkeypatch.setattr(public_config_module, "_MAX_STATIC_ATOB_TRACE_WORK", primary_limit)
    source = (
        # An imported lexical value has no getter. ToBoolean selects a primitive
        # index without introducing property-key coercion or native-atob effects.
        'import {projectionBranch} from "projection-fixture";'
        'const index=projectionBranch?0:1;'
        f'const values=[atob("{_ENCODED}")];'
        'values[index]="/safe";fetch(values[0]);'
        "function decode(v){return atob(v)}"
        f'{_call_graph_fallback_noise(4)}fetch(decode("{_ENCODED}"));'
    )
    sink_text = f'decode("{_ENCODED}")'
    sink_start = source.index(sink_text)
    sink_range = (sink_start, sink_start + len(sink_text))

    analysis, endpoints, events = _scalar_atob_cfg_analysis_snapshot(source)

    _assert_public_advanced_analysis_abstained(analysis)
    _assert_call_graph_fallback_degraded_candidate(analysis, sink_range)
    assert endpoints == ["${dynamic}"]
    # Distinct branch allocations and their later writes lose heap authority.
    # Retain that partial case, then resolve each concrete index independently.
    for index, first in ((0, "/safe"), (1, "${dynamic}")):
        control = source.replace("const index=projectionBranch?0:1;", f"const index={index};")
        _, controlled, control_events = _scalar_atob_cfg_analysis_snapshot(control)
        assert controlled == [first, _DECODED]
        assert control_events == [
            _call_graph_fallback_event(primary_limit),
            {"component": "public_config_detector", "rule_id": "public-config-detector",
             "phase": "static_atob_execution", "reason": "static_atob_origin_ambiguous",
             "partial_results": True, "limit": public_config_module._MAX_STATIC_RESOLVE_NODES},
        ]
    for branch, first_value in (("true", "/safe"), ("false", _DECODED)):
        runtime_source = source.replace(
            'import {projectionBranch} from "projection-fixture";',
            f"const projectionBranch={branch};",
        )
        assert _d5a14_node_fetch_oracle(runtime_source, mode="none") == [first_value, _DECODED]
    assert events == [
        _call_graph_fallback_event(primary_limit),
        {
            "component": "public_config_detector",
            "rule_id": "public-config-detector",
            "phase": "static_atob_execution",
            "reason": "static_atob_origin_ambiguous",
            "partial_results": True,
            "limit": public_config_module._MAX_STATIC_RESOLVE_NODES,
        },
        *_http_partial_events("member_update_semantics_unresolved", "implicit_coercion_unresolved",
                              "ambient_property_read_unresolved"),
    ]


def test_static_atob_degraded_replay_filters_only_replay_ambiguous_candidate(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    primary_limit = 4
    monkeypatch.setattr(public_config_module, "_MAX_STATIC_ATOB_TRACE_WORK", primary_limit)
    source = (
        # Keep index selection uncertain while isolating projection ambiguity
        # from an unknown global property's observable getter effects.
        'import {projectionBranch} from "projection-fixture";'
        'const index=projectionBranch?0:1;'
        "function ambiguous(v){const values=[atob(v)];"
        'values[index]="/safe";return values[0]}'
        "function decode(v){return atob(v)}"
        f'{_call_graph_fallback_noise(4)}fetch(ambiguous("{_ENCODED}"));'
        f'fetch(decode("{_ENCODED}"));'
    )
    exact_text = f'decode("{_ENCODED}")'
    exact_start = source.index(exact_text)
    exact_range = (exact_start, exact_start + len(exact_text))
    ambiguous_atob_text = "atob(v)"
    ambiguous_atob_start = source.index(ambiguous_atob_text)
    ambiguous_atob_range = (
        ambiguous_atob_start,
        ambiguous_atob_start + len(ambiguous_atob_text),
    )

    analysis, endpoints, events = _scalar_atob_cfg_analysis_snapshot(source)

    _assert_public_advanced_analysis_abstained(analysis)
    _assert_call_graph_fallback_degraded_candidate(analysis, exact_range)
    assert all(
        candidate.expression_range != ambiguous_atob_range
        for candidate in analysis._degraded_atob_candidates
    )
    assert endpoints == ["${dynamic}", "${dynamic}"]
    control = "const nativeDecode=atob;const observedFetch=fetch;" + source.replace(
        "atob(", "nativeDecode(",
    ).replace("fetch(", "observedFetch(")
    _, controlled, control_events = _scalar_atob_cfg_analysis_snapshot(control)
    assert controlled == ["${dynamic}", _DECODED]
    assert control_events == [_call_graph_fallback_event(primary_limit), *_http_partial_events(
        "callable_summary_semantics_unresolved", "implicit_coercion_unresolved",
    )]
    for branch, first_value in (("true", "/safe"), ("false", _DECODED)):
        runtime_source = source.replace(
            'import {projectionBranch} from "projection-fixture";',
            f"const projectionBranch={branch};",
        )
        assert _d5a14_node_fetch_oracle(runtime_source, mode="none") == [first_value, _DECODED]
    assert events == [_call_graph_fallback_event(primary_limit), *_http_partial_events(
        "callable_summary_semantics_unresolved", "implicit_coercion_unresolved",
    )]


@pytest.mark.parametrize(
    ("total_limit", "expect_degraded"),
    # The extra rooted execution proof consumes one additional bounded step.
    # Preserve both original limits as negative controls; product limits do not change.
    [(16, True), (15, False), (14, False)],
    ids=["aggregate-exact-cap", "original-cap-minus-one", "aggregate-cap-minus-two"],
)
def test_static_atob_degraded_replay_total_work_is_atomic_across_epochs(
    monkeypatch: pytest.MonkeyPatch,
    total_limit: int,
    expect_degraded: bool,
) -> None:
    monkeypatch.setattr(public_config_module, "_MAX_STATIC_ATOB_TRACE_WORK", 0)
    monkeypatch.setattr(public_config_module, "_MAX_STATIC_ATOB_DEGRADED_REPLAY_WORK", 3)
    monkeypatch.setattr(public_config_module, "_MAX_STATIC_ATOB_CALLABLE_ATTEMPT_WORK", 3)
    monkeypatch.setattr(
        public_config_module,
        "_MAX_STATIC_ATOB_DEGRADED_REPLAY_TOTAL_WORK",
        total_limit,
        raising=False,
    )
    source = 'const d=v=>{let x=atob;x=x;x=x;return x(v)};d("YQ");(_=>atob=0)()'
    parsed = parse_js(source)
    assert parsed.success
    assert not parsed.partial
    assert parsed.ast is not None
    ir = build_ir(parsed.ast, "fixture.js", "fixture-hash")
    context = AnalysisContext(
        file_url="fixture.js",
        file_hash="fixture-hash",
        source_content=source,
    )

    analysis = public_static_analysis(ir, context)

    _assert_public_advanced_analysis_abstained(analysis)
    if expect_degraded:
        assert len(analysis._degraded_atob_candidates) == 1
        candidate = analysis._degraded_atob_candidates[0]
        assert candidate.decoded_value == "a"
        call_text = 'd("YQ")'
        call_start = source.index(call_text)
        assert candidate.result_expression_ranges == ((call_start, call_start + len(call_text)),)
    else:
        assert analysis._degraded_atob_candidates == ()


def test_static_atob_degraded_value_result_index_is_built_once(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(public_config_module, "_MAX_STATIC_ATOB_TRACE_WORK", 4)
    source = f"function decode(v){{return atob(v)}}{_call_graph_fallback_noise(4)}" + "".join(
        f'const result{index}=decode("{_ENCODED}");' for index in range(32)
    )
    parsed = parse_js(source)
    assert parsed.success
    assert not parsed.partial
    assert parsed.ast is not None
    call_count = sum(node.get("type") == "CallExpression" for node in _iter_ast_dicts(parsed.ast))
    ir = build_ir(parsed.ast, "fixture.js", "fixture-hash")
    context = AnalysisContext(
        file_url="fixture.js",
        file_hash="fixture-hash",
        source_content=source,
    )
    analyzer_type = public_config_module._StaticStringAnalyzer
    original_index = analyzer_type._degraded_value_result_expression_ranges
    original_node_range = analyzer_type._node_range
    index_invocations = 0
    indexed_range_reads = 0
    inside_index = False

    def tracked_index(
        analyzer: public_config_module._StaticStringAnalyzer,
    ) -> frozenset[tuple[int, int]]:
        nonlocal index_invocations, inside_index
        index_invocations += 1
        inside_index = True
        try:
            return original_index(analyzer)
        finally:
            inside_index = False

    def tracked_node_range(
        analyzer: public_config_module._StaticStringAnalyzer,
        node: dict[str, Any],
    ) -> tuple[int, int]:
        nonlocal indexed_range_reads
        if inside_index:
            indexed_range_reads += 1
        return original_node_range(analyzer, node)

    monkeypatch.setattr(analyzer_type, "_degraded_value_result_expression_ranges", tracked_index)
    monkeypatch.setattr(analyzer_type, "_node_range", tracked_node_range)

    analysis = public_static_analysis(ir, context)

    assert len(analysis._degraded_atob_candidates) == 32
    assert index_invocations == 1
    assert indexed_range_reads <= call_count


def test_static_atob_effect_reverse_closure_visits_each_incoming_edge_once() -> None:
    edge_count = 32
    analyzer = public_config_module._StaticStringAnalyzer(
        {"type": "Program", "body": [], "range": [0, 4096]},
        None,
        "fixture-hash",
        enable_degraded_replay=False,
    )
    scopes = [
        public_config_module._Scope(parent=analyzer.root_scope, kind="function")
        for _index in range(edge_count)
    ]
    effect_node = {"type": "AssignmentExpression", "range": [3000, 3001]}
    use_node = {"type": "Identifier", "name": "use", "range": [4000, 4001]}
    analyzer.effect_reachable_node_ids = {id(effect_node)}
    analyzer.node_scopes[id(effect_node)] = scopes[-1]

    class CountingInvocations(
        list[
            tuple[
                public_config_module._Scope,
                tuple[int, int, int, int],
                public_config_module._Scope,
            ]
        ]
    ):
        visits = 0

        def __iter__(self) -> Any:
            for item in super().__iter__():
                self.visits += 1
                yield item

    edges: list[
        tuple[
            public_config_module._Scope,
            tuple[int, int, int, int],
            public_config_module._Scope,
        ]
    ] = []
    incoming: dict[
        int,
        list[tuple[public_config_module._Scope, tuple[int, int, int, int]]],
    ] = {}
    for index, target_scope in enumerate(scopes):
        caller_scope = analyzer.root_scope if index == 0 else scopes[index - 1]
        position = (index + 1, 0, 0, index + 1)
        edges.append((caller_scope, position, target_scope))
        incoming.setdefault(id(target_scope), []).append((caller_scope, position))
    counted = CountingInvocations(edges)
    analyzer.atob_invocations = counted
    analyzer.atob_incoming_invocations = {
        scope_id: tuple(entries) for scope_id, entries in incoming.items()
    }

    assert analyzer._effect_nodes_occur_before(
        (effect_node,),
        use_node,
        analyzer.root_scope,
        None,
    )
    assert counted.visits <= edge_count
