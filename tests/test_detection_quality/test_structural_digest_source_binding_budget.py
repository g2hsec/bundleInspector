"""Keep the structural-digest budget distinct from IR and reparse graph caps."""

from __future__ import annotations

import json

import pytest

import bundleInspector.rules.detectors.public_config as public_config_module
from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.parser.js_string_codec import (
    AST_STRUCTURAL_SHA256_METADATA_KEY,
    canonical_ast_structural_digest,
)
from bundleInspector.rules.base import AnalysisContext
from bundleInspector.rules.detectors.endpoints import EndpointDetector
from bundleInspector.rules.detectors.public_config import public_static_analysis
from tests.fixtures.wpa_lane_support import authenticated


@pytest.mark.parametrize("partial_ir", [False, True], ids=["complete-ir", "partial-ir"])
@pytest.mark.parametrize(
    ("work_delta", "expect_bound"),
    [(0, True), (-1, False)],
    ids=["exact-structural-cap", "structural-cap-minus-one"],
)
def test_structural_digest_budget_controls_source_binding_before_endpoint_emission(
    monkeypatch: pytest.MonkeyPatch,
    partial_ir: bool,
    work_delta: int,
    expect_bound: bool,
) -> None:
    endpoint = "https://fixture.invalid/api/wp00/c0"
    # This small fixture isolates the C0 failure branch; it is not the 1 MiB cohort.
    source = f'fetch("{endpoint}", {{method: "POST"}});'
    parsed = parse_js(source, language_hint="javascript")
    assert parsed.success and not parsed.partial and parsed.ast is not None
    ir = build_ir(parsed.ast, "file:///structural-budget.js", "structural-budget-fixture")
    ir.partial = partial_ir
    context = AnalysisContext(
        file_url=ir.file_url,
        file_hash=ir.file_hash,
        source_content=source,
    )
    structural = canonical_ast_structural_digest(ir.raw_ast)
    assert structural.reason is None
    assert structural.sha256 == parsed.ast[AST_STRUCTURAL_SHA256_METADATA_KEY]
    limit = structural.work + work_delta
    # Lower only this test's detector budget; keep the parser seal and source intact.
    assert limit < public_config_module._MAX_STATIC_AUTHORITY_WORK
    monkeypatch.setattr(public_config_module, "_MAX_STATIC_AUTHORITY_WORK", limit)
    fingerprint = public_config_module._static_atob_cache_fingerprint(ir.raw_ast)
    assert fingerprint.reason == (None if expect_bound else "ast_work_cap")

    analysis = public_static_analysis(ir, context)
    matches = list(authenticated(EndpointDetector().match(ir, context), context.source_content))

    assert [call.full_name for call in ir.function_calls] == ["fetch"]
    assert ir.function_calls[0].arguments[0]["value"] == endpoint
    assert ir.partial is partial_ir
    assert canonical_ast_structural_digest(ir.raw_ast) == structural
    # SHARED-01: the structural-digest budget no longer erases a parser-sealed binding.
    assert analysis.source_binding_valid is True
    assert analysis.authority_valid is (expect_bound and not partial_ir)
    events = context.metadata.get("analysis_incomplete", [])
    assert [
        match.extracted_value for match in matches if match.value_type == "api_endpoint"
    ] == [endpoint]
    if expect_bound:
        assert [event["reason"] for event in events] == (
            ["partial_ast_authority"] if partial_ir else []
        )
    else:
        assert len(events) == 1
        assert events[0]["phase"] == "static_atob_authority"
        assert events[0]["reason"] == "ast_work_cap"
        assert events[0]["limit"] == limit
        assert events[0]["details"] == {"coverage_preserved": True, "structure_verified": True}
        # The shared analysis is reused without duplicate events or raw source in telemetry.
        assert public_static_analysis(ir, context) is analysis
        assert len(context.metadata["analysis_incomplete"]) == 1
        assert endpoint not in json.dumps(events)
        assert source not in json.dumps(events)
