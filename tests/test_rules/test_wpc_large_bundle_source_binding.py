"""SHARED-01: a budget cap of the heavy source-binding proof must not erase large bundles.

The synthetic bundle below has more than ``_MAX_STATIC_AST_NODES`` (100,000) AST nodes, so the
authenticated-reparse binding proof stops at a budget. The parser's own source seal still binds the
AST to the exact input, so the analysis degrades (no advanced static facts) instead of dropping every
site; tampered/foreign inputs stay unbound. Credential-shaped values are synthetic fragments.
"""

from __future__ import annotations

import copy
import hashlib
from typing import Any

import pytest

import bundleInspector.rules.detectors.public_config as public_config_module
from bundleInspector.core.admission_dimensions import capture_ast_node_count
from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.parser.js_string_codec import (
    AST_SOURCE_COORDINATE_METADATA_KEY,
    AST_SOURCE_SHA256_METADATA_KEY,
    AST_STRUCTURAL_SHA256_METADATA_KEY,
    canonical_ast_structural_digest,
)
from bundleInspector.rules.base import AnalysisContext
from bundleInspector.rules.detectors.public_config import (
    public_static_analysis,
    source_bound_ir_view,
)
from bundleInspector.rules.detectors.secrets import SecretDetector
from bundleInspector.storage.models import IntermediateRepresentation

_STRIPE_LIVE = "sk" + "_live_" + "51Mz3kLQ8hRt7Yb2VxNcP4sDf9GjKw6Ea"
_GITHUB_PAT = "gh" + "p_" + "R8xvT2mQ9pL4kZ7wY3nB6cF1hJ5sD0aG2eUi"
_FILLER_ELEMENTS = 105_000  # > _MAX_STATIC_AST_NODES numeric Literal nodes
_BUDGET_REASONS = {
    "ast_work_cap",
    "ast_node_cap",
    "authenticated_reparse_source_cap",
    "authenticated_reparse_graph_work_cap",
}


def _large_source() -> str:
    filler = ",".join("0" for _ in range(_FILLER_ELEMENTS))
    return (
        f"var table=[{filler}];\n"
        f'var __k="{_STRIPE_LIVE}";\n'
        f'var __gh="{_GITHUB_PAT}";\n'
    )


@pytest.fixture(scope="module")
def large_bundle() -> tuple[str, dict[str, Any]]:
    source = _large_source()
    parsed = parse_js(source)
    assert parsed.success
    assert not parsed.partial
    assert isinstance(parsed.ast, dict)
    return source, parsed.ast


def _ir_and_context(
    ast: dict[str, Any],
    source: str,
) -> tuple[IntermediateRepresentation, AnalysisContext]:
    ir = build_ir(ast, "large-bundle.js", "large-bundle-hash")
    context = AnalysisContext(
        file_url="large-bundle.js",
        file_hash="large-bundle-hash",
        source_content=source,
    )
    return ir, context


def _events(context: AnalysisContext) -> list[dict[str, Any]]:
    return [
        event
        for event in context.metadata.get("analysis_incomplete", [])
        if isinstance(event, dict) and event.get("component") == "public_config_detector"
    ]


def test_sealed_large_bundle_keeps_binding_and_surfaces_canary_secrets(
    large_bundle: tuple[str, dict[str, Any]],
) -> None:
    source, ast = large_bundle
    ir, context = _ir_and_context(ast, source)

    analysis = public_static_analysis(ir, context)
    assert analysis.source_binding_valid is True
    assert analysis.authority_valid is False  # advanced static facts are not claimed
    assert analysis.candidates == ()
    binding_events = [e for e in _events(context) if e.get("phase") == "static_atob_authority"]
    assert len(binding_events) == 1
    assert binding_events[0]["reason"] in _BUDGET_REASONS
    assert binding_events[0]["details"] == {"coverage_preserved": True, "structure_verified": True}

    view = source_bound_ir_view(ir, context, analysis=analysis)
    assert view is not None
    assert {_STRIPE_LIVE, _GITHUB_PAT} <= {literal.value for literal in view.direct_string_literals}

    results = list(SecretDetector().match(ir, context))
    found = {(result.value_type, result.extracted_value) for result in results}
    assert ("stripe_secret_key", _STRIPE_LIVE) in found
    assert ("github_pat", _GITHUB_PAT) in found


def test_changed_source_text_is_not_bound_by_the_seal(
    large_bundle: tuple[str, dict[str, Any]],
) -> None:
    source, ast = large_bundle
    tampered = source.replace(_STRIPE_LIVE, _STRIPE_LIVE[:-1] + "B")
    assert len(tampered) == len(source) and tampered != source
    ir, context = _ir_and_context(ast, tampered)

    analysis = public_static_analysis(ir, context)

    assert analysis.source_binding_valid is False
    assert source_bound_ir_view(ir, context, analysis=analysis) is None
    assert list(SecretDetector().match(ir, context)) == []
    assert all("details" not in event for event in _events(context))


def test_forged_seal_digest_is_not_trusted(
    large_bundle: tuple[str, dict[str, Any]],
) -> None:
    source, ast = large_bundle
    forged = dict(ast)
    forged[AST_SOURCE_SHA256_METADATA_KEY] = "0" * 64
    ir, context = _ir_and_context(forged, source)

    analysis = public_static_analysis(ir, context)

    assert analysis.source_binding_valid is False
    assert list(SecretDetector().match(ir, context)) == []


@pytest.mark.parametrize(
    "mutation",
    ["missing_seal", "bad_seal_format", "missing_coordinates", "length_mismatch", "not_program"],
)
def test_parser_seal_helper_fails_closed(
    large_bundle: tuple[str, dict[str, Any]],
    mutation: str,
) -> None:
    source, ast = large_bundle
    candidate = dict(ast)
    if mutation == "missing_seal":
        candidate.pop(AST_SOURCE_SHA256_METADATA_KEY)
    elif mutation == "bad_seal_format":
        candidate[AST_SOURCE_SHA256_METADATA_KEY] = "XYZ"
    elif mutation == "missing_coordinates":
        candidate.pop(AST_SOURCE_COORDINATE_METADATA_KEY)
    elif mutation == "length_mismatch":
        coordinates = copy.deepcopy(candidate[AST_SOURCE_COORDINATE_METADATA_KEY])
        coordinates["unicode_code_point_length"] += 1
        candidate[AST_SOURCE_COORDINATE_METADATA_KEY] = coordinates
    else:
        candidate["type"] = "Module"
    ir, context = _ir_and_context(candidate, source)
    own_ast = ir.raw_ast
    assert isinstance(own_ast, dict)
    digest = hashlib.sha256(
        source.encode("utf-8", errors="surrogatepass")
    ).hexdigest()

    assert (
        public_config_module._parser_sealed_coordinate_space(
            own_ast, ir=ir, context=context, source_digest=digest,
        )
        is None
    )


def test_parser_seal_helper_requires_the_irs_own_ast_and_file_hash(
    large_bundle: tuple[str, dict[str, Any]],
) -> None:
    source, ast = large_bundle
    ir, context = _ir_and_context(ast, source)
    own_ast = ir.raw_ast
    assert isinstance(own_ast, dict)
    digest = hashlib.sha256(
        source.encode("utf-8", errors="surrogatepass")
    ).hexdigest()

    assert public_config_module._parser_sealed_coordinate_space(
        own_ast, ir=ir, context=context, source_digest=digest,
    ) in {"unicode_code_point", "utf16_code_unit"}
    assert public_config_module._parser_sealed_coordinate_space(
        dict(own_ast), ir=ir, context=context, source_digest=digest,
    ) is None
    other_hash = AnalysisContext(
        file_url="large-bundle.js", file_hash="other-hash", source_content=source,
    )
    assert public_config_module._parser_sealed_coordinate_space(
        own_ast, ir=ir, context=other_hash, source_digest=digest,
    ) is None
    assert public_config_module._parser_sealed_coordinate_space(
        own_ast, ir=ir, context=None, source_digest=digest,
    ) is None


def test_non_budget_binding_failures_stay_unbound() -> None:
    """A genuine mismatch reason is never rescued by the seal (only budget reasons are)."""
    assert public_config_module._SOURCE_BINDING_BUDGET_REASONS == frozenset(_BUDGET_REASONS)
    for genuine in (
        "coordinate_source_mismatch",
        "coordinate_ast_structure_invalid",
        "coordinate_length_mismatch",
        "authenticated_reparse_input_changed",
        "authenticated_reparse_failed",
    ):
        assert genuine not in public_config_module._SOURCE_BINDING_BUDGET_REASONS


def _small_call_heavy_ir() -> tuple[IntermediateRepresentation, AnalysisContext]:
    source = (
        'outer(middle(inner(leaf("a"),leaf("b")),inner(leaf("c"))),middle(inner(leaf("d"))));'
        f'const token="{_GITHUB_PAT}";'
    )
    parsed = parse_js(source)
    assert parsed.success and not parsed.partial and isinstance(parsed.ast, dict)
    return _ir_and_context(parsed.ast, source)


def test_view_shallow_signatures_rescue_call_digest_cap_with_identical_output(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    reference_ir, reference_context = _small_call_heavy_ir()
    reference = source_bound_ir_view(reference_ir, reference_context)
    assert reference is not None

    ir, context = _small_call_heavy_ir()
    full_work = public_config_module._source_bound_ir_signatures(ir).work
    shallow_work = public_config_module._source_bound_ir_signatures(
        ir, shallow_call_arguments=True,
    ).work
    assert shallow_work < full_work
    monkeypatch.setattr(public_config_module, "_MAX_SOURCE_BOUND_IR_WORK", full_work - 1)

    view = source_bound_ir_view(ir, context)

    assert view is not None
    assert [literal.value for literal in view.direct_string_literals] == [
        literal.value for literal in reference.direct_string_literals
    ]
    assert [(call.full_name, call.line, call.column) for call in view.function_calls] == [
        (call.full_name, call.line, call.column) for call in reference.function_calls
    ]
    assert not [e for e in _events(context) if e.get("reason") == "source_bound_ir_work_cap"]
    results = {(r.value_type, r.extracted_value) for r in SecretDetector().match(ir, context)}
    assert ("github_pat", _GITHUB_PAT) in results


def test_view_still_caps_when_even_shallow_signatures_exceed_the_budget(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ir, context = _small_call_heavy_ir()
    shallow_work = public_config_module._source_bound_ir_signatures(
        ir, shallow_call_arguments=True,
    ).work
    monkeypatch.setattr(public_config_module, "_MAX_SOURCE_BOUND_IR_WORK", shallow_work - 1)

    view = source_bound_ir_view(ir, context)

    assert view == public_config_module._empty_source_bound_ir_view()
    cap_events = [e for e in _events(context) if e.get("reason") == "source_bound_ir_work_cap"]
    assert len(cap_events) == 1
    assert cap_events[0]["limit"] == shallow_work - 1


def test_sealed_analysis_and_view_are_computed_once_per_context(
    large_bundle: tuple[str, dict[str, Any]],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """All consumers of one engine run share one binding proof and one rebuilt view."""
    from bundleInspector.rules.detectors.flags import FlagDetector

    source, ast = large_bundle
    ir, context = _ir_and_context(ast, source)
    binding_calls = 0
    rebuild_calls = 0
    original_binding = public_config_module._static_source_binding_reason
    original_build_ir = public_config_module.build_ir

    def counting_binding(*args: Any, **kwargs: Any) -> str | None:
        nonlocal binding_calls
        binding_calls += 1
        return original_binding(*args, **kwargs)

    def counting_build_ir(*args: Any, **kwargs: Any) -> IntermediateRepresentation:
        nonlocal rebuild_calls
        rebuild_calls += 1
        return original_build_ir(*args, **kwargs)

    monkeypatch.setattr(public_config_module, "_static_source_binding_reason", counting_binding)
    monkeypatch.setattr(public_config_module, "build_ir", counting_build_ir)

    first = public_static_analysis(ir, context)
    views = [source_bound_ir_view(ir, context, analysis=first) for _ in range(3)]
    secrets = list(SecretDetector().match(ir, context))
    list(FlagDetector().match(ir, context))

    assert first._sealed_binding is True
    assert public_static_analysis(ir, context) is first
    assert views[0] is views[1] is views[2]
    assert source_bound_ir_view(ir, context) is views[0]
    assert binding_calls == 1
    assert rebuild_calls == 1
    assert any(result.extracted_value == _STRIPE_LIVE for result in secrets)
    binding_events = [e for e in _events(context) if e.get("phase") == "static_atob_authority"]
    assert len(binding_events) == 1  # reuse never duplicates telemetry


def test_sealed_cache_is_not_reused_for_changed_source_text(
    large_bundle: tuple[str, dict[str, Any]],
) -> None:
    source, ast = large_bundle
    ir, context = _ir_and_context(ast, source)
    assert public_static_analysis(ir, context)._sealed_binding is True

    context.source_content = source.replace(_GITHUB_PAT, _GITHUB_PAT[:-1] + "x")
    changed = public_static_analysis(ir, context)

    assert changed.source_binding_valid is False
    assert source_bound_ir_view(ir, context) is None


class _StrSubclass(str):
    pass


_SHARED_LIST = [1, 2]
_FLAT_SUPPORTED_PAYLOADS = [
    {},
    {"type": "IRIdentifier", "name": "x", "scope": "global", "line": 1, "column": 0},
    {"value": "", "flag": True, "other": False, "nothing": None, "negative": -7},
    {"unicode": "caf\u00e9 \u4e2d\u6587 \U0001f600", "surrogate": "\ud800tail"},
    {"len63": "a" * 63, "len64": "b" * 64, "len65": "c" * 65, "len200": "d" * 200},
    {"k" * 63: 1, "k" * 64: 2, "k" * 300: 3, "\u00e9" * 40: 4},
    {"big": 10**70, "huge": -(10**200), "zero": 0},
    {"b": [], "a": {}, "c": [[], [1, [2, "x"]]]},
    {"arguments": [{"type": "Literal", "range": [3, 9], "value": "/api"}, {"python_type": "int"}]},
    {"identifiers": [["name", "0" * 64], ["other", "invalid:1"]], "partial": False},
]
_FLAT_FALLBACK_PAYLOADS = {
    "float": {"value": 1.5},
    "tuple": {"value": (1, 2)},
    "str_subclass_value": {"value": _StrSubclass("x")},
    "str_subclass_key": {_StrSubclass("key"): 1},
    "shared_container": {"a": _SHARED_LIST, "b": _SHARED_LIST},
    "too_deep": {"a": [[[[1]]]]},
    "root_seal_key": {AST_STRUCTURAL_SHA256_METADATA_KEY: "0" * 64, "type": "Program"},
    "non_str_key": {1: "x"},
    "object": {"value": object()},
}


@pytest.mark.parametrize("payload", _FLAT_SUPPORTED_PAYLOADS)
def test_flat_signature_digest_is_byte_and_work_identical_to_the_generic_digest(
    payload: dict[str, Any],
) -> None:
    generic = canonical_ast_structural_digest(payload, max_work=None)
    assert generic.reason is None
    flat = public_config_module._exact_flat_structural_digest(payload, max_work=generic.work)
    assert flat == (generic.sha256, generic.work)
    # One unit below the exact work: the fast path declines and the generic digest caps.
    assert public_config_module._exact_flat_structural_digest(
        payload, max_work=generic.work - 1,
    ) is None
    assert canonical_ast_structural_digest(payload, max_work=generic.work - 1).reason == "work_cap"


@pytest.mark.parametrize(
    "payload", list(_FLAT_FALLBACK_PAYLOADS.values()), ids=list(_FLAT_FALLBACK_PAYLOADS),
)
def test_flat_signature_digest_defers_everything_else_to_the_generic_digest(
    payload: dict[Any, Any],
) -> None:
    assert public_config_module._exact_flat_structural_digest(payload, max_work=10**9) is None


def test_flat_signature_digest_never_bypasses_an_active_ast_count_capture() -> None:
    payload = {"type": "IRIdentifier", "name": "x"}
    with capture_ast_node_count():
        assert public_config_module._exact_flat_structural_digest(payload, max_work=10**9) is None
    assert public_config_module._exact_flat_structural_digest(payload, max_work=10**9) is not None


@pytest.mark.parametrize("shallow", [False, True], ids=["full", "shallow"])
def test_fast_ir_signatures_equal_the_generic_signatures(
    large_bundle: tuple[str, dict[str, Any]],
    monkeypatch: pytest.MonkeyPatch,
    shallow: bool,
) -> None:
    source, ast = large_bundle
    ir, _ = _ir_and_context(ast, source)
    call_ir, _ = _small_call_heavy_ir()
    fast = [
        public_config_module._source_bound_ir_signatures(item, shallow_call_arguments=shallow)
        for item in (ir, call_ir)
    ]
    monkeypatch.setattr(
        public_config_module, "_exact_flat_structural_digest", lambda payload, *, max_work: None,
    )
    generic = [
        public_config_module._source_bound_ir_signatures(item, shallow_call_arguments=shallow)
        for item in (ir, call_ir)
    ]
    assert fast == generic
    assert all(result.fingerprint is not None for result in fast)


def test_sealed_reuse_revalidates_an_in_place_ast_mutation(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Reuse is as strict as the normal cache: an edited AST is recomputed and then rejected."""
    monkeypatch.setattr(public_config_module, "_MAX_STATIC_AST_NODES", 20)
    source = f'var values=[{",".join(str(n) for n in range(40))}];var __k="{_STRIPE_LIVE}";'
    parsed = parse_js(source)
    assert parsed.success and isinstance(parsed.ast, dict)
    ir, context = _ir_and_context(parsed.ast, source)
    first = public_static_analysis(ir, context)
    assert first._sealed_binding is True
    cached = context.__dict__[public_config_module._SEALED_BINDING_CACHE_ATTRIBUTE]
    assert cached[2].reason is None  # small AST: complete fast graph fingerprint
    assert public_static_analysis(ir, context) is first

    assert isinstance(ir.raw_ast, dict)
    ir.raw_ast["body"].append(copy.deepcopy(ir.raw_ast["body"][-1]))
    mutated = public_static_analysis(ir, context)

    assert mutated is not first
    assert mutated.source_binding_valid is False
    assert source_bound_ir_view(ir, context) is None
