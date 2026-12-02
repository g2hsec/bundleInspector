"""WP-L L-05: the public verifier is the single source-binding authority of the sink and taint detectors.

`public_static_analysis` keeps a budget-capped binding valid (degraded, disclosed by its own
coverage-preserving event) when the parser seals bind the AST to the current source. A binding it
refuses - changed source, an AST edited after parsing, stripped or inconsistent seals, a foreign
file hash - must never be analyzed by a detector, even when the refusal carries a budget reason.
"""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

import pytest

from bundleInspector.config import Config
from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.parser.js_string_codec import (
    AST_SOURCE_COORDINATE_METADATA_KEY,
    AST_SOURCE_SHA256_METADATA_KEY,
    AST_STRUCTURAL_SHA256_METADATA_KEY,
)
from bundleInspector.rules.base import AnalysisContext
from bundleInspector.rules.detectors import public_config as public_config_module
from bundleInspector.rules.detectors import sinks as sinks_module
from bundleInspector.rules.detectors import taint as taint_module
from bundleInspector.rules.detectors.public_config import public_static_analysis
from bundleInspector.rules.detectors.sinks import DomSinkDetector
from bundleInspector.rules.detectors.taint import TaintFlowDetector
from bundleInspector.rules.engine import RuleEngine

_SOURCE = "let value=location.hash;el.innerHTML=value;"
_FILE = "wpl-binding.js"
_HASH = "wpl-binding-hash"


def _append_statement(ast: dict[str, Any]) -> None:
    ast["body"].append(dict(ast["body"][1]))


def _strip_structural_seal(ast: dict[str, Any]) -> None:
    ast.pop(AST_STRUCTURAL_SHA256_METADATA_KEY)


def _forge_source_seal(ast: dict[str, Any]) -> None:
    ast[AST_SOURCE_SHA256_METADATA_KEY] = "0" * 64


def _break_coordinates(ast: dict[str, Any]) -> None:
    ast[AST_SOURCE_COORDINATE_METADATA_KEY] = {
        **ast[AST_SOURCE_COORDINATE_METADATA_KEY],
        "unicode_code_point_length": 1,
    }


def _run(
    *,
    edit: Callable[[dict[str, Any]], None] | None = None,
    current: str = _SOURCE,
    context_hash: str = _HASH,
) -> tuple[bool, list[str], list[tuple[str, bool]], list[dict[str, Any]]]:
    """(public verdict, sink values, (flow value, confirmed), events) for one shared context."""
    parsed = parse_js(_SOURCE)
    assert parsed.success and parsed.ast is not None
    if edit is not None:
        edit(parsed.ast)
    ir = build_ir(parsed.ast, _FILE, _HASH)
    context = AnalysisContext(file_url=_FILE, file_hash=context_hash, source_content=current)
    sinks = [finding.extracted_value for finding in DomSinkDetector().match(ir, context)]
    flows = [
        (finding.extracted_value, finding.metadata["confirmed"])
        for finding in TaintFlowDetector().match(ir, context)
    ]
    events = [
        event
        for event in context.metadata.get("analysis_incomplete", [])
        if isinstance(event, dict)
    ]
    return public_static_analysis(ir, context).source_binding_valid, sinks, flows, events


def test_budget_capped_sealed_binding_is_analyzed_with_one_public_event(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(public_config_module, "_MAX_STATIC_AST_NODES", 5)

    valid, sinks, flows, events = _run()

    assert valid is True
    assert sinks == ["innerHTML="]
    assert flows == [("URL/location -> innerhtml=", True)]
    assert [(event["component"], event["reason"]) for event in events] == [
        ("public_config_detector", "ast_node_cap")
    ]
    assert events[0]["coverage_preserved"] is True
    assert events[0]["limit"] == 5


@pytest.mark.parametrize(
    ("edit", "current", "context_hash", "reason"),
    [
        # A budget reason is recorded, but the AST no longer matches the parser's structural
        # seal: on the merged state both detectors analyzed this refused binding.
        (_append_statement, _SOURCE, _HASH, "ast_node_cap"),
        (None, _SOURCE.replace("hash", "path"), _HASH, "coordinate_source_mismatch"),
        (_forge_source_seal, _SOURCE, _HASH, "coordinate_source_mismatch"),
        (_strip_structural_seal, _SOURCE, _HASH, "coordinate_ast_structure_invalid"),
        (_break_coordinates, _SOURCE, _HASH, "coordinate_length_mismatch"),
    ],
    ids=[
        "ast-edited-after-parse",
        "changed-source",
        "forged-source-seal",
        "stripped-structural-seal",
        "inconsistent-coordinates",
    ],
)
def test_refused_binding_is_never_analyzed(
    monkeypatch: pytest.MonkeyPatch,
    edit: Callable[[dict[str, Any]], None] | None,
    current: str,
    context_hash: str,
    reason: str,
) -> None:
    monkeypatch.setattr(public_config_module, "_MAX_STATIC_AST_NODES", 5)

    valid, sinks, flows, events = _run(edit=edit, current=current, context_hash=context_hash)

    assert valid is False
    assert sinks == []
    assert flows == []
    assert [(event["component"], event["reason"]) for event in events] == [
        ("public_config_detector", reason)
    ]
    assert "coverage_preserved" not in events[0]


def test_foreign_file_hash_with_a_budget_reason_stays_silent(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(public_config_module, "_MAX_STATIC_AST_NODES", 5)

    valid, sinks, flows, events = _run(context_hash="another-file-hash")

    # The parser seal does not bind an IR of another file version: no direct-syntax fallback.
    assert valid is False
    assert sinks == []
    assert flows == []
    assert [event["component"] for event in events] == ["public_config_detector"]
    assert "coverage_preserved" not in events[0]


def test_detectors_expose_no_binding_fallback_or_event() -> None:
    for module in (sinks_module, taint_module):
        assert not hasattr(module, "_budget_limited_source_binding")
        assert not hasattr(module, "_record_source_binding_unverified")
    assert not hasattr(sinks_module, "_SOURCE_BINDING_BUDGET_REASONS")


def test_rule_engine_records_exactly_one_binding_event_for_a_capped_bundle(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(public_config_module, "_MAX_STATIC_AST_NODES", 5)
    parsed = parse_js(_SOURCE)
    assert parsed.ast is not None
    ir = build_ir(parsed.ast, _FILE, _HASH)
    context = AnalysisContext(file_url=_FILE, file_hash=_HASH, source_content=_SOURCE)
    engine = RuleEngine(Config().rules)
    engine.register_defaults()

    findings = engine.analyze(ir, context)

    assert sorted(finding.value_type for finding in findings if finding.category.value == "sink") == [
        "dom_html_sink",
        "taint_flow",
    ]
    events = [
        event
        for event in context.metadata.get("analysis_incomplete", [])
        if isinstance(event, dict)
    ]
    binding_events = [
        event for event in events if event.get("phase") == "static_atob_authority"
    ]
    assert [(event["component"], event["reason"]) for event in binding_events] == [
        ("public_config_detector", "ast_node_cap")
    ]
    assert binding_events[0]["coverage_preserved"] is True
    assert not [event for event in events if event.get("reason") == "source_binding_unverified"]
