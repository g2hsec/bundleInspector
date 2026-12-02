"""Slot ownership records are native source identities, separate from neutral facts."""

from __future__ import annotations

from contextlib import nullcontext
from copy import copy
from dataclasses import replace
from types import MappingProxyType, SimpleNamespace

import pytest

from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.rules.base import AnalysisContext
from bundleInspector.rules.detectors import public_config as public_module
from bundleInspector.rules.detectors.public_config import (
    StaticAtobVectorOwnershipProof,
    public_static_analysis,
    static_atob_vector_ownership_proof,
)
from bundleInspector.storage.static_facts_cache import StaticAnalysisFacts
from tests.test_detection_quality.test_static_atob_callable_method_runtime_authority import _CASES

_VECTOR_CASES = tuple(case for case in _CASES if case.name.split("-")[0] in {
    "V03", "V04", "V15", "V16", "V23", "V24",
})


def _inputs(source: str):
    parsed = parse_js(source)
    assert parsed.success and not parsed.partial and parsed.ast is not None
    ir = build_ir(parsed.ast, "vector-producer.js", "vector-producer")
    return ir, AnalysisContext(ir.file_url, ir.file_hash, source)


@pytest.mark.parametrize("case", _VECTOR_CASES, ids=lambda case: case.name)
def test_native_ledger_proof_retains_exact_slot_origin_and_selected_method(case) -> None:
    ir, context = _inputs(case.source)
    analysis = public_static_analysis(ir, context)
    assert len(analysis.atob_candidates) == 1
    candidate = analysis.atob_candidates[0]
    proof = static_atob_vector_ownership_proof(ir, context, candidate)
    assert type(proof) is StaticAtobVectorOwnershipProof
    assert proof.candidate is candidate
    assert proof.origin_node.get("value") == candidate.encoded_value
    assert proof.operations[-1].after_origins[0] is proof.origin_node
    assert [operation.epoch for operation in proof.operations] == list(range(len(proof.operations)))
    assert all(reference.get("type") == "Identifier" for reference in proof.receiver_references)
    if case.name.startswith(("V23", "V24")):
        assert proof.operations[0].selected_method_node.get("type") == "FunctionExpression"
        assert proof.operations[0].before_origins == proof.operations[0].after_origins
    else:
        assert all(operation.selected_method_node is None for operation in proof.operations)
    if case.name.startswith("V23"):
        assert len(proof.receiver_references) == 2
    assert static_atob_vector_ownership_proof(ir, context, candidate) is proof


@pytest.mark.parametrize("case", _VECTOR_CASES, ids=lambda case: case.name)
def test_neutral_fact_reuse_rebuilds_native_vector_proof(monkeypatch, case) -> None:
    ir, context = _inputs(case.source)
    first = public_static_analysis(ir, context)
    facts = StaticAnalysisFacts(
        candidates=first.candidates, atob_candidates=first.atob_candidates,
        blocked_atob_expression_ranges=first.blocked_atob_expression_ranges,
        no_normal_completion_expression_ranges=first._no_normal_completion_expression_ranges,
        no_normal_completion_barriers=first._no_normal_completion_barriers,
        caller_neutral_eval_expression_ranges=first.caller_neutral_eval_expression_ranges,
        eval_source_literal_keys=first.eval_source_literal_keys,
        source_offsets_are_utf16=first.source_offsets_are_utf16,
    )
    monkeypatch.setattr(public_module, "static_facts_session", lambda *_args: nullcontext(
        SimpleNamespace(facts=facts, publish=lambda _facts: None),
    ))
    fresh = AnalysisContext(ir.file_url, ir.file_hash, case.source)
    analysis = public_static_analysis(ir, fresh)
    candidate = analysis.atob_candidates[0]
    assert candidate is not first.atob_candidates[0]
    assert static_atob_vector_ownership_proof(ir, fresh, candidate) is not None
    assert static_atob_vector_ownership_proof(ir, fresh, first.atob_candidates[0]) is None


@pytest.mark.parametrize("change", ["candidate-copy", "analysis-copy", "context-copy", "source", "ast"])
def test_proof_cannot_cross_current_analysis_identity(change: str) -> None:
    case = _VECTOR_CASES[0]
    ir, context = _inputs(case.source)
    analysis = public_static_analysis(ir, context)
    candidate = analysis.atob_candidates[0]
    assert static_atob_vector_ownership_proof(ir, context, candidate) is not None
    if change == "candidate-copy":
        candidate = replace(candidate)
    elif change == "analysis-copy":
        cache = context.__dict__["_public_static_analysis_cache"]
        context.__dict__["_public_static_analysis_cache"] = (cache[0], replace(analysis))
    elif change == "context-copy":
        context = copy(context)
        context.__dict__ = context.__dict__.copy()
    elif change == "source":
        context.source_content += " "
    else:
        ir.raw_ast = dict(ir.raw_ast)
    assert static_atob_vector_ownership_proof(ir, context, candidate) is None


@pytest.mark.parametrize("case", tuple(case for case in _CASES if case.name.split("-")[0] in {
    "V21", "V22", "V25", "V26",
}), ids=lambda case: case.name)
def test_receiver_returning_custom_methods_never_receive_an_ownership_operation(case) -> None:
    ir, context = _inputs(case.source)
    analysis = public_static_analysis(ir, context)
    for candidate in analysis.atob_candidates:
        proof = static_atob_vector_ownership_proof(ir, context, candidate)
        if proof is not None:
            assert all(operation.selected_method_node is None for operation in proof.operations)


def test_optional_proof_budget_exhaustion_preserves_candidates_and_reports_partial(monkeypatch) -> None:
    source = _VECTOR_CASES[0].source
    ir, context = _inputs(source)
    expected = public_static_analysis(ir, context).atob_candidates
    monkeypatch.setattr(public_module, "_MAX_STATIC_ATOB_VECTOR_OWNERSHIP_WORK", 0)
    fresh = AnalysisContext(ir.file_url, ir.file_hash, source)
    analysis = public_static_analysis(ir, fresh)
    assert analysis.atob_candidates == expected
    assert all(static_atob_vector_ownership_proof(ir, fresh, candidate) is None
               for candidate in analysis.atob_candidates)
    assert any(event.get("reason") == "vector_ownership_work_cap"
               for event in fresh.metadata.get("analysis_incomplete", []))


def test_same_context_proof_lookup_uses_authenticated_fast_cache(monkeypatch) -> None:
    ir, context = _inputs(_VECTOR_CASES[0].source)
    candidate = public_static_analysis(ir, context).atob_candidates[0]
    proof = static_atob_vector_ownership_proof(ir, context, candidate)
    assert proof is not None

    validated = public_module._validated_public_static_analysis_fast_cache_hit
    hits = []

    def observe_fast_hit(*args, **kwargs):
        result = validated(*args, **kwargs)
        hits.append(result)
        return result

    monkeypatch.setattr(public_module, "_validated_public_static_analysis_fast_cache_hit", observe_fast_hit)
    assert static_atob_vector_ownership_proof(ir, context, candidate) is proof
    assert hits == [context.__dict__["_public_static_analysis_cache"][1]]


def test_equal_text_slots_keep_distinct_origin_nodes() -> None:
    source = _VECTOR_CASES[0].source.replace("L2FwaS9vdGhlcg==", "L2FwaS9hZG1pbi1leHBvcnQ=")
    ir, context = _inputs(source)
    candidate = public_static_analysis(ir, context).atob_candidates[0]
    proof = static_atob_vector_ownership_proof(ir, context, candidate)
    assert proof is not None
    operation = proof.operations[0]
    assert operation.before_origins[0].get("value") == operation.after_origins[0].get("value")
    assert operation.before_origins[0] is not operation.after_origins[0]
    assert operation.call_node["arguments"][0] is proof.origin_node


def test_same_context_budget_change_revokes_previous_proof(monkeypatch) -> None:
    ir, context = _inputs(_VECTOR_CASES[0].source)
    candidate = public_static_analysis(ir, context).atob_candidates[0]
    assert static_atob_vector_ownership_proof(ir, context, candidate) is not None
    monkeypatch.setattr(public_module, "_MAX_STATIC_ATOB_VECTOR_OWNERSHIP_WORK", 0)
    assert static_atob_vector_ownership_proof(ir, context, candidate) is None
    assert public_static_analysis(ir, context).atob_candidates == (candidate,)


def test_registered_lookup_uses_identity_index_without_scanning_candidate_inventory(monkeypatch) -> None:
    ir, context = _inputs(_VECTOR_CASES[0].source)
    analysis = public_static_analysis(ir, context)
    candidate = analysis.atob_candidates[0]
    proof = static_atob_vector_ownership_proof(ir, context, candidate)
    registration = context.__dict__["_static_atob_vector_registration"]
    assert isinstance(registration.proofs_by_candidate, MappingProxyType)
    assert registration.proofs_by_candidate[id(candidate)] is proof

    class NoIteration(tuple):
        def __iter__(self):
            raise AssertionError("candidate lookup must not scan the inventory")

    # Keep the registered native objects; instrument only iteration of the
    # already authenticated inventory to isolate the lookup cost contract.
    object.__setattr__(analysis, "atob_candidates", NoIteration(analysis.atob_candidates))
    monkeypatch.setattr(public_module, "public_static_analysis", lambda *_args: analysis)
    for _ in range(128):
        assert static_atob_vector_ownership_proof(ir, context, candidate) is proof
    assert static_atob_vector_ownership_proof(ir, context, replace(candidate)) is None
