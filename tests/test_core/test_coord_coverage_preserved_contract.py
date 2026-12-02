"""Coordinator integration lock: the coverage_preserved contract between producers and classifier.

00_WORKPLAN 2.2: a detector event whose affected sites are still surfaced sets the
``coverage_preserved`` flag; the promoted completeness issue (whose details ARE the event) is
then an analysis note, not coverage loss. The public-config degraded binding (SHARED-01) must
use the same canonical top-level key that the endpoint detector and every merge path use.
"""

from __future__ import annotations

from bundleInspector.core.completeness_semantics import (
    ANALYSIS_NOTE,
    COVERAGE_LOSS,
    coverage_class,
    merge_coverage_preserved,
)
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.rules.base import AnalysisContext
from bundleInspector.rules.detectors import public_config as public_config_module
from bundleInspector.storage.models import CompletenessIssue
from tests.test_rules.test_wpc_large_bundle_source_binding import (
    _BUDGET_REASONS,
    _events,
    _ir_and_context,
    _large_source,
)


def _issue(event: dict[str, object]) -> CompletenessIssue:
    # Same shape the local CLI and the orchestrator promote: details=event.
    return CompletenessIssue(
        code="rule_analysis_incomplete",
        stage="analyze",
        message="Rule analysis was incomplete",
        affected_count=1,
        details=event,
    )


def test_degraded_binding_event_is_an_analysis_note_after_promotion() -> None:
    source = _large_source()
    parsed = parse_js(source)
    assert parsed.success and not parsed.partial and isinstance(parsed.ast, dict)
    ir, context = _ir_and_context(parsed.ast, source)
    analysis = public_config_module.public_static_analysis(ir, context)
    assert analysis.source_binding_valid is True
    binding_events = [e for e in _events(context) if e.get("phase") == "static_atob_authority"]
    assert len(binding_events) == 1
    event = binding_events[0]
    assert event["reason"] in _BUDGET_REASONS
    assert event["coverage_preserved"] is True
    assert event["details"] == {"coverage_preserved": True, "structure_verified": True}
    assert coverage_class(_issue(dict(event))) == ANALYSIS_NOTE
    # Merging two preserved occurrences stays preserved; a plain occurrence turns it into loss.
    assert merge_coverage_preserved(event, dict(event)) is True
    plain = {key: value for key, value in event.items() if key != "coverage_preserved"}
    assert merge_coverage_preserved(event, plain) is False


def test_unflagged_public_config_event_stays_coverage_loss() -> None:
    context = AnalysisContext(file_url="f.js", file_hash="h", source_content="x")
    public_config_module._record_public_incomplete(
        context, phase="static_atob_authority", reason="ast_node_cap", limit=1,
    )
    (event,) = context.metadata["analysis_incomplete"]
    assert "coverage_preserved" not in event and "details" not in event
    assert coverage_class(_issue(dict(event))) == COVERAGE_LOSS


def test_flagged_recorder_emits_canonical_and_nested_forms() -> None:
    context = AnalysisContext(file_url="f.js", file_hash="h", source_content="x")
    public_config_module._record_public_incomplete(
        context,
        phase="static_atob_authority",
        reason="ast_work_cap",
        limit=7,
        coverage_preserved=True,
        structure_verified=False,
    )
    (event,) = context.metadata["analysis_incomplete"]
    assert event["coverage_preserved"] is True
    assert event["details"] == {"coverage_preserved": True, "structure_verified": False}
    assert coverage_class(_issue(dict(event))) == ANALYSIS_NOTE
