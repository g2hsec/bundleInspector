"""Nested eval facts keep independent node identities and original source slices."""

from __future__ import annotations

import base64
import json
from contextlib import nullcontext
from dataclasses import replace
from types import SimpleNamespace

import pytest

from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.parser.js_string_codec import decode_js_string_literal
from bundleInspector.rules.base import AnalysisContext
from bundleInspector.rules.detectors import public_config as public_module
from bundleInspector.rules.detectors.public_config import (
    public_static_analysis,
    qualified_static_atob_projections,
)
from bundleInspector.rules.eval_projection import (
    EvalAtobProjectionV1,
    EvalProjectionBudget,
    EvalProjectionWorkLimit,
    _materialize_eval_region,
    _registered_eval_snapshot,
    _snapshot_has_projection,
)
from bundleInspector.storage.static_facts_cache import StaticAnalysisFacts, encode_static_facts

_VALUE = "/api/admin-export"
_ENCODED = base64.b64encode(_VALUE.encode()).decode()
_BODY = f'fetch(atob("{_ENCODED}"))'


def _inputs(source: str):
    parsed = parse_js(source)
    assert parsed.success and not parsed.partial and parsed.ast is not None
    ir = build_ir(parsed.ast, "qualified-eval.js", "qualified-eval-hash")
    context = AnalysisContext(file_url=ir.file_url, file_hash=ir.file_hash, source_content=source)
    return ir, context


def _snapshot(source: str):
    ir, context = _inputs(source)
    analysis = public_static_analysis(ir, context)
    projections = qualified_static_atob_projections(ir, context)
    return ir, context, analysis, projections


@pytest.mark.parametrize(
    "source",
    [
        f"eval({json.dumps(_BODY)});",
        f"(0,eval)({json.dumps(_BODY)});",
        f"eval?.({json.dumps(_BODY)});",
        f"eval({json.dumps(f'const decoded=atob({_ENCODED!r})')});",
        f"fetch(eval({json.dumps(f'atob({_ENCODED!r})')}));",
        f"eval({json.dumps(_BODY + ';window.atob=value=>value')});",
        "function run(){const atob=value=>value;(0,eval)(" + json.dumps(_BODY) + ")}run();",
        "function run(){const atob=value=>value;eval?.(" + json.dumps(_BODY) + ")}run();",
    ],
    ids=[
        "direct", "indirect", "optional", "without-consumer", "completion",
        "before-inner-mutation", "indirect-ignores-local-shadow", "optional-ignores-local-shadow",
    ],
)
def test_one_level_native_eval_produces_only_qualified_facts(source: str) -> None:
    ir, context, analysis, projections = _snapshot(source)

    assert analysis.atob_candidates == ()
    assert [projection.decoded_value for projection in projections] == [_VALUE]
    projection = projections[0]
    assert type(projection) is EvalAtobProjectionV1
    assert not hasattr(projection, "expression_range")
    assert not hasattr(projection, "literal_keys")
    assert projection.source_file_hash == ir.file_hash
    assert projection.decoded_source_spans
    snapshot = _registered_eval_snapshot(analysis, ir, context)
    assert snapshot is not None and _snapshot_has_projection(snapshot, projection)
    assert projection.call._region is projection.region._identity
    assert all(node._region is projection.region._identity for node in projection.result_nodes)
    assert all(
        0 <= part.value_range[0] < part.value_range[1] <= len(projection.region.program_source)
        for part in projection.outer_literal_slices
    )
    rebuilt = ""
    for span in projection.decoded_source_spans:
        raw = source[span.source_start:span.source_end]
        rebuilt += raw if span.kind == "identity" else decode_js_string_literal(f'"{raw}"').value
    assert rebuilt == _ENCODED


@pytest.mark.parametrize(
    "source",
    [
        "function run(){const atob=value=>value;eval(" + json.dumps(_BODY) + ")}run();",
        "window.atob=value=>value;eval(" + json.dumps(_BODY) + ");",
        "eval(" + json.dumps("const atob=value=>value;" + _BODY) + ");",
        "eval(" + json.dumps("window.atob=value=>value;" + _BODY) + ");",
        "opaque();eval(" + json.dumps(_BODY) + ");",
        "window.fetch=()=>{window.atob=value=>value};eval(" + json.dumps(_BODY + ";" + _BODY) + ");",
        "function run(){const window={atob:value=>value};eval(" + json.dumps(_BODY.replace("atob", "window.atob")) + ")}run();",
        "const eval=value=>value;eval(" + json.dumps(_BODY) + ");",
        "globalThis.eval=value=>value;eval(" + json.dumps(_BODY) + ");",
        "function unused(){eval(" + json.dumps(_BODY) + ")}",
        "function run(){eval(" + json.dumps(_BODY) + ")}[0].forEach(run);",
        "eval(" + json.dumps(_BODY) + ",window.atob=value=>value);",
        "function run(source){eval(source)}run(" + json.dumps(_BODY) + ");",
    ],
    ids=[
        "direct-local-shadow", "outer-decoder-mutation", "inner-local-shadow",
        "inner-decoder-mutation", "opaque-prefix", "outer-fetch-replacement",
        "direct-host-shadow", "local-eval-shadow", "global-eval-replacement",
        "dormant", "unsupported-callback", "argument-effect", "unadapted-source-binding",
    ],
)
def test_nested_projection_does_not_invent_live_native_authority(source: str) -> None:
    _ir, _context, analysis, projections = _snapshot(source)

    assert analysis.atob_candidates == ()
    assert projections == ()


def test_nested_escape_requires_a_separate_wire_recipe() -> None:
    body = _BODY.replace(_ENCODED[0], "\\x" + format(ord(_ENCODED[0]), "02x"), 1)
    _ir, _context, _analysis, projections = _snapshot(f"eval({json.dumps(body)});")
    assert projections == ()


def test_outer_escape_keeps_one_layer_source_recipe() -> None:
    source = f"eval({json.dumps(_BODY)});".replace(_ENCODED[0], "\\u" + format(ord(_ENCODED[0]), "04x"), 1)
    _ir, _context, _analysis, projections = _snapshot(source)
    assert [projection.decoded_value for projection in projections] == [_VALUE]
    assert any(span.kind == "escape" for span in projections[0].decoded_source_spans)


def test_projection_identity_is_bound_to_the_native_context_and_snapshot() -> None:
    source = f"eval({json.dumps(_BODY)});"
    ir, context, analysis, projections = _snapshot(source)
    snapshot = _registered_eval_snapshot(analysis, ir, context)
    assert snapshot is not None and len(projections) == 1
    assert not _snapshot_has_projection(snapshot, replace(projections[0]))
    other = AnalysisContext(file_url=ir.file_url, file_hash=ir.file_hash, source_content=source)
    other.__dict__["_public_static_analysis_cache"] = context.__dict__["_public_static_analysis_cache"]
    assert _registered_eval_snapshot(analysis, ir, other) is None
    assert qualified_static_atob_projections(ir, context)[0] is projections[0]
    context.source_content = "function unrelated(){}"
    assert qualified_static_atob_projections(ir, context) == ()


def test_copied_snapshot_cannot_replace_registered_native_projections() -> None:
    ir, context, analysis, projections = _snapshot(f"eval({json.dumps(_BODY)});")
    snapshot = _registered_eval_snapshot(analysis, ir, context)
    assert snapshot is not None
    forged = replace(snapshot, projections=(replace(projections[0], decoded_value="/wrong"),))
    changed = replace(analysis, _eval_projection_snapshot=forged)
    key, _native = context.__dict__["_public_static_analysis_cache"]
    context.__dict__["_public_static_analysis_cache"] = (key, changed)

    assert _registered_eval_snapshot(changed, ir, context) is None
    assert [projection.decoded_value for projection in qualified_static_atob_projections(ir, context)] == [_VALUE]


def test_equal_text_in_a_new_source_object_rebuilds_native_identity() -> None:
    ir, context, _analysis, projections = _snapshot(f"eval({json.dumps(_BODY)});")
    old_source = context.source_content
    context.source_content = old_source.encode().decode()
    assert context.source_content == old_source and context.source_content is not old_source

    repeated = qualified_static_atob_projections(ir, context)

    assert [projection.decoded_value for projection in repeated] == [_VALUE]
    assert repeated[0] is not projections[0]
    assert repeated[0].region is not projections[0].region
    assert repeated[0].call.ast_range == projections[0].call.ast_range


@pytest.mark.parametrize("prefix", ["'😀';", ""])
@pytest.mark.parametrize("inner_prefix", ["'😀';", ""])
def test_nested_coordinates_are_converted_before_outer_source_mapping(prefix, inner_prefix) -> None:
    source = prefix + f"eval({json.dumps(inner_prefix + _BODY, ensure_ascii=False)});"
    _ir, _context, _analysis, projections = _snapshot(source)

    assert len(projections) == 1
    projection = projections[0]
    assert projection.source_start == source.index(_ENCODED)
    assert projection.source_end == projection.source_start + len(_ENCODED)
    assert source[projection.source_start:projection.source_end] == _ENCODED


@pytest.mark.parametrize("delta", [0, -1], ids=["exact-budget", "one-short"])
def test_nested_projection_uses_one_atomic_parent_budget(monkeypatch, delta) -> None:
    source = f"eval({json.dumps(_BODY)});"
    ir, context, analysis, projections = _snapshot(source)
    snapshot = _registered_eval_snapshot(analysis, ir, context)
    assert snapshot is not None and projections
    monkeypatch.setattr(public_module, "_MAX_STATIC_ATOB_DEGRADED_REPLAY_TOTAL_WORK", snapshot.work + delta)

    _ir, limited_context, limited_analysis, limited = _snapshot(source)

    assert limited_analysis.atob_candidates == ()
    if delta == 0:
        assert [projection.decoded_value for projection in limited] == [_VALUE]
    else:
        assert limited == ()
        assert any(
            event.get("reason") == "eval_projection_work_limit"
            and event.get("limit") == snapshot.work - 1
            for event in limited_context.metadata.get("analysis_incomplete", [])
        )


def test_neutral_fact_hit_rebuilds_qualified_identity_without_serializing_it(monkeypatch) -> None:
    source = f"eval({json.dumps(_BODY)});"
    ir, _context, analysis, projections = _snapshot(source)
    facts = StaticAnalysisFacts(
        candidates=analysis.candidates,
        atob_candidates=analysis.atob_candidates,
        blocked_atob_expression_ranges=analysis.blocked_atob_expression_ranges,
        no_normal_completion_expression_ranges=analysis._no_normal_completion_expression_ranges,
        no_normal_completion_barriers=analysis._no_normal_completion_barriers,
        caller_neutral_eval_expression_ranges=analysis.caller_neutral_eval_expression_ranges,
        eval_source_literal_keys=analysis.eval_source_literal_keys,
        source_offsets_are_utf16=analysis.source_offsets_are_utf16,
    )
    assert facts.eval_source_literal_keys
    payload = encode_static_facts(facts, ast_digest="a" * 64, file_hash=ir.file_hash)
    assert "_eval_projection_snapshot" not in payload.ast["facts"]
    assert payload.ast["facts"]["atob_candidates"] == ()
    monkeypatch.setattr(public_module, "static_facts_session", lambda *_args: nullcontext(
        SimpleNamespace(facts=facts, publish=lambda _facts: None),
    ))

    _warm_ir, _warm_context, warm_analysis, warm = _snapshot(source)

    assert warm_analysis.atob_candidates == ()
    assert [projection.decoded_value for projection in warm] == [_VALUE]
    assert warm[0].region is not projections[0].region
    assert warm[0].execution is not projections[0].execution


def test_later_outer_decoder_mutation_does_not_reuse_first_eval_execution() -> None:
    source = f"eval({json.dumps(_BODY)});window.atob=value=>value;eval({json.dumps(_BODY)});"
    _ir, _context, _analysis, projections = _snapshot(source)

    assert [projection.decoded_value for projection in projections] == [_VALUE]
    assert projections[0].region.outer_call_source_range[0] == 0


@pytest.mark.parametrize("source", ["const message='ordinary';", "eval(\"'ordinary'\");"], ids=["no-eval", "no-atob"])
def test_neutral_fact_hit_without_nested_atob_reuses_existing_analysis_work(monkeypatch, source) -> None:
    _ir, _context, analysis, projections = _snapshot(source)
    assert projections == ()
    facts = StaticAnalysisFacts(
        candidates=analysis.candidates,
        atob_candidates=analysis.atob_candidates,
        blocked_atob_expression_ranges=analysis.blocked_atob_expression_ranges,
        no_normal_completion_expression_ranges=analysis._no_normal_completion_expression_ranges,
        no_normal_completion_barriers=analysis._no_normal_completion_barriers,
        caller_neutral_eval_expression_ranges=analysis.caller_neutral_eval_expression_ranges,
        eval_source_literal_keys=analysis.eval_source_literal_keys,
        source_offsets_are_utf16=analysis.source_offsets_are_utf16,
    )
    assert bool(facts.eval_source_literal_keys) is source.startswith("eval")
    monkeypatch.setattr(public_module, "static_facts_session", lambda *_args: nullcontext(
        SimpleNamespace(facts=facts, publish=lambda _facts: None),
    ))

    def unexpected_analysis(_self):
        pytest.fail("neutral facts without a nested atob must reuse prior analyzer work")

    monkeypatch.setattr(public_module._StaticStringAnalyzer, "analyze", unexpected_analysis)

    _warm_ir, _warm_context, warm_analysis, warm = _snapshot(source)

    assert warm == ()
    assert warm_analysis.candidates == analysis.candidates
    assert warm_analysis.eval_source_literal_keys == analysis.eval_source_literal_keys


def test_rematerialized_program_keeps_exact_qualified_node_identity_and_isolates_mutation() -> None:
    _ir, _context, _analysis, projections = _snapshot(f"eval({json.dumps(_BODY)});")
    projection = projections[0]
    first = _materialize_eval_region(projection.region, EvalProjectionBudget(100_000))
    assert first is not None
    program, references = first
    assert tuple(references.values()) == projection.region.nodes
    assert any(reference is projection.call for reference in references.values())
    program["body"].clear()

    second = _materialize_eval_region(projection.region, EvalProjectionBudget(100_000))

    assert second is not None and second[0] is not program and second[0]["body"]
    assert tuple(second[1].values()) == projection.region.nodes


@pytest.mark.parametrize("mismatch", ["source", "region", "ordinal", "range", "count"])
def test_rematerialized_program_rejects_mismatched_source_or_node_identity(mismatch) -> None:
    _ir, _context, _analysis, projections = _snapshot(f"eval({json.dumps(_BODY)});")
    region = projections[0].region
    if mismatch == "source":
        region = replace(region, program_source="0", outer_literal_key=(*region.outer_literal_key[:2], "0"))
    elif mismatch == "count":
        region = replace(region, nodes=region.nodes[:-1])
    else:
        changes = {"region": {"_region": object()}, "ordinal": {"ordinal": 1}, "range": {"ast_range": (0, 0)}}
        first = replace(region.nodes[0], **changes[mismatch])
        region = replace(region, nodes=(first, *region.nodes[1:]))

    assert _materialize_eval_region(region, EvalProjectionBudget(100_000)) is None


def test_rematerialization_uses_the_callers_shared_budget() -> None:
    _ir, _context, _analysis, projections = _snapshot(f"eval({json.dumps(_BODY)});")
    region = projections[0].region
    measured = EvalProjectionBudget(100_000)
    assert _materialize_eval_region(region, measured) is not None
    assert _materialize_eval_region(region, EvalProjectionBudget(measured.work)) is not None
    with pytest.raises(EvalProjectionWorkLimit):
        _materialize_eval_region(region, EvalProjectionBudget(measured.work - 1))
