"""WP-H CMP-01/CMP-03: coverage loss versus analysis notes."""

from __future__ import annotations

import asyncio
import io
from pathlib import Path
from typing import Any

import pytest
from rich.console import Console

import bundleInspector.cli as cli_module
from bundleInspector.config import Config
from bundleInspector.core.asset_analyzer import AssetAnalyzer
from bundleInspector.core.completeness_semantics import (
    ANALYSIS_NOTE,
    COVERAGE_LOSS,
    PRECISION_NOTE_REASONS,
    coverage_class,
    coverage_signal,
    merge_coverage_preserved,
)
from bundleInspector.reporter.dashboard_viewmodel import build_view_model
from bundleInspector.rules.detectors.debug import DebugDetector
from bundleInspector.storage.models import (
    AnalysisCompleteness,
    CompletenessIssue,
    CompletenessStatus,
    Report,
)


def _event_issue(component: str, reason: str, *, code: str = "rule_analysis_incomplete",
                 **extra: Any) -> CompletenessIssue:
    return CompletenessIssue(
        code=code,
        stage="analyze",
        message=f"Rule analysis was incomplete ({component}: {reason})",
        affected_count=1,
        details={"component": component, "reason": reason, "partial_results": True, **extra},
    )


def _correlation_issue(capped_passes: dict[str, int]) -> CompletenessIssue:
    return CompletenessIssue(
        code="correlation_graph_truncated",
        stage="correlate",
        message="Correlation analysis reached one or more deterministic graph caps",
        affected_count=16,
        details={"capped_passes": capped_passes, "truncated_candidates": 16,
                 "truncated_candidates_lower_bound": 16, "truncated_candidates_unknown": 0},
    )


# Reason codes the 2026-11-29 audit proved to drop items (sites blocked / literals marked dead /
# whole detectors returning nothing / flows dropped). None may ever be an analysis note by reason.
_AUDITED_LOSS_REASONS = [
    ("endpoint_detector", reason) for reason in (
        "ambient_property_read_unresolved", "member_update_semantics_unresolved",
        "exposed_array_state_unresolved", "ambient_property_write_unresolved",
        "escaped_callback_graph_unresolved", "implicit_coercion_unresolved",
        "implicit_retained_graph_unresolved", "provenance_budget_exhausted",
        "partial_recovery_graph_budget_exhausted", "partial_recovery_completion_budget_exhausted",
        "scalar_write_value_unresolved", "json_stringify_effects_unresolved",
        "exposed_callable_capture_unresolved", "callable_summary_budget_exhausted",
        "dynamic_caller_arguments_unresolved", "prior_exposure_unresolved",
        "callable_summary_semantics_unresolved", "provenance_recursion_exhausted",
    )
] + [
    ("public_config_detector", reason) for reason in (
        "static_atob_effect_authority_unresolved", "ast_node_cap", "eval_source_unresolved",
        "ast_work_cap", "static_atob_origin_ambiguous", "source_bound_ir_work_cap",
    )
] + [
    ("taint_detector", "taint_recursive_summary_incomplete"),
    ("taint_detector", "eval_source_unresolved"),
    ("route_detector", "route_catalog_dynamic_mutation"),
    ("source_syntax", "syntax_node_inventory"),
    ("virtual_source", "diagnostic_cap"),
    ("intermediate_representation", "truncated"),
]


# ------------------------------------------------------------------ classification rules


@pytest.mark.parametrize(("component", "reason"), _AUDITED_LOSS_REASONS)
def test_audited_item_dropping_reasons_are_coverage_loss_without_the_detector_flag(
    component: str, reason: str,
) -> None:
    assert (component, reason) not in PRECISION_NOTE_REASONS
    assert coverage_class(_event_issue(component, reason)) == COVERAGE_LOSS
    assert coverage_class(_event_issue(component, reason, coverage_preserved=False)) == COVERAGE_LOSS
    assert coverage_class(_event_issue(component, reason, coverage_preserved="true")) == COVERAGE_LOSS


@pytest.mark.parametrize(("component", "reason"), _AUDITED_LOSS_REASONS)
def test_detector_coverage_preserved_flag_makes_any_reason_an_analysis_note(
    component: str, reason: str,
) -> None:
    issue = _event_issue(component, reason, coverage_preserved=True)
    assert coverage_class(issue) == ANALYSIS_NOTE


@pytest.mark.parametrize(
    ("code", "component", "reason"),
    [
        ("finding_enrichment_failed", "asset_enrichment", "failed"),
        ("virtual_source_analysis_incomplete", "virtual_source_enrichment", "failed"),
        ("virtual_source_analysis_incomplete", "virtual_source_provenance", "occurrence_cap"),
        # F02-7/F02-9 (modify_plan README §5.2): the finding is kept; reconstruction values stay placeholders.
        ("rule_analysis_incomplete", "endpoint_detector", "request_reconstruction_budget_exhausted"),
        # F10-a: one request component that failed is a placeholder; the finding is kept.
        ("rule_analysis_incomplete", "endpoint_detector", "request_reconstruction_component_failed"),
    ],
)
def test_verified_precision_only_reasons_are_analysis_notes(
    code: str, component: str, reason: str,
) -> None:
    assert PRECISION_NOTE_REASONS[(component, reason)]
    assert coverage_class(_event_issue(component, reason, code=code)) == ANALYSIS_NOTE


def test_allowlist_is_exactly_the_verified_entries_with_justifications() -> None:
    assert set(PRECISION_NOTE_REASONS) == {
        ("asset_enrichment", "failed"),
        ("virtual_source_enrichment", "failed"),
        ("virtual_source_provenance", "occurrence_cap"),
        # FIX-R3A (R3-06): the rule engine's record of what `rules.min_confidence` removed.
        ("rule_engine", "confidence_threshold_filtered"),
        # F02-7/F02-9 (modify_plan README §5.2): request reconstruction allowance, precision only.
        ("endpoint_detector", "request_reconstruction_budget_exhausted"),
        # F10-a: a failed request component becomes its fallback, precision only.
        ("endpoint_detector", "request_reconstruction_component_failed"),
    }
    assert all(len(text) > 40 for text in PRECISION_NOTE_REASONS.values())


@pytest.mark.parametrize(
    "code",
    ["static_http_terminal", "degraded_parse", "sourcemap_resolution_failed", "ir_truncated",
     "local_sourcemap_missing", "report_persistence_failed", "headless_max_pages_reached",
     "unknown_future_code"],
)
def test_non_detector_issues_stay_coverage_loss_even_if_they_claim_preservation(code: str) -> None:
    issue = CompletenessIssue(code=code, stage="crawl", message="m", affected_count=1,
                              details={"coverage_preserved": True, "component": "asset_enrichment",
                                       "reason": "failed"})
    assert coverage_class(issue) == COVERAGE_LOSS


def test_correlation_truncation_is_a_note_only_for_the_same_file_clique() -> None:
    assert coverage_class(_correlation_issue({"_add_same_file_edges": 3})) == ANALYSIS_NOTE
    assert coverage_class(_correlation_issue({"_add_config_edges": 1})) == COVERAGE_LOSS
    assert coverage_class(
        _correlation_issue({"_add_same_file_edges": 1, "_add_import_edges": 1})
    ) == COVERAGE_LOSS
    assert coverage_class(_correlation_issue({})) == COVERAGE_LOSS


def test_classification_accepts_json_dicts_and_tolerates_malformed_details() -> None:
    issue = _event_issue("endpoint_detector", "provenance_budget_exhausted", coverage_preserved=True)
    assert coverage_class(issue.model_dump(mode="json")) == ANALYSIS_NOTE
    assert coverage_class({"code": "rule_analysis_incomplete", "details": None}) == COVERAGE_LOSS
    assert coverage_class({"code": "rule_analysis_incomplete", "details": ["x"]}) == COVERAGE_LOSS
    assert coverage_class({}) == COVERAGE_LOSS


def test_asset_aggregate_is_a_note_only_when_its_producer_flagged_it() -> None:
    flagged = CompletenessIssue(code="asset_analysis_incomplete", stage="analyze", message="m",
                                details={"coverage_preserved": True})
    plain = CompletenessIssue(code="asset_analysis_incomplete", stage="analyze", message="m")
    downgraded = CompletenessIssue(code="asset_analysis_incomplete", stage="analyze", message="m",
                                   details={"coverage_preserved": False})
    assert coverage_class(flagged) == ANALYSIS_NOTE
    assert coverage_class(plain) == COVERAGE_LOSS
    assert coverage_class(downgraded) == COVERAGE_LOSS


def test_merge_preserves_coverage_only_when_every_occurrence_did() -> None:
    assert merge_coverage_preserved({"coverage_preserved": True}, {"coverage_preserved": True})
    assert not merge_coverage_preserved({"coverage_preserved": True}, {})
    assert not merge_coverage_preserved({"coverage_preserved": True}, None)
    assert not merge_coverage_preserved({}, {"coverage_preserved": True})


# ------------------------------------------------------------------ signal


def _completeness(status: CompletenessStatus, *issues: CompletenessIssue) -> AnalysisCompleteness:
    return AnalysisCompleteness(status=status, issues=list(issues))


def test_signal_states() -> None:
    note = _event_issue("asset_enrichment", "failed", code="finding_enrichment_failed")
    loss = _event_issue("public_config_detector", "ast_node_cap")

    clean = coverage_signal(_completeness(CompletenessStatus.COMPLETE))
    notes_only = coverage_signal(_completeness(CompletenessStatus.PARTIAL, note, note))
    mixed = coverage_signal(_completeness(CompletenessStatus.PARTIAL, note, loss))
    unexplained = coverage_signal(_completeness(CompletenessStatus.PARTIAL))
    failed = coverage_signal(_completeness(CompletenessStatus.FAILED, note))
    cancelled = coverage_signal(_completeness(CompletenessStatus.CANCELLED))

    assert (clean.state, clean.summary_text()) == ("complete", "Coverage: complete")
    assert notes_only.state == "complete"
    assert notes_only.summary_text() == "Coverage: complete · 2 analysis notes"
    assert mixed.state == "loss"
    assert (mixed.loss_issue_count, mixed.note_issue_count) == (1, 1)
    assert mixed.loss_codes == ("rule_analysis_incomplete",)
    assert mixed.summary_text() == "Coverage loss: 1 issue (rule_analysis_incomplete)"
    assert mixed.issue_classes == (ANALYSIS_NOTE, COVERAGE_LOSS)
    assert unexplained.state == "loss"
    assert unexplained.summary_text() == "Coverage loss: analysis status is partial"
    assert failed.state == cancelled.state == "loss"


def test_signal_from_json_completeness_matches_the_model() -> None:
    completeness = _completeness(
        CompletenessStatus.PARTIAL,
        _event_issue("endpoint_detector", "provenance_budget_exhausted", coverage_preserved=True),
        _correlation_issue({"_add_same_file_edges": 1}),
    )
    from_model = coverage_signal(completeness)
    from_json = coverage_signal(completeness.model_dump(mode="json"))
    assert from_model == from_json
    assert from_model.state == "complete"
    assert from_model.to_dict() == {
        "state": "complete", "status": "partial", "loss_issue_count": 0, "note_issue_count": 2,
        "loss_codes": [], "note_codes": ["correlation_graph_truncated", "rule_analysis_incomplete"],
    }


# ------------------------------------------------------------------ end to end (local analysis)


def _analyze(tmp_path: Path, name: str, source: str) -> Report:
    path = tmp_path / f"{name}.js"
    path.write_text(source, encoding="utf-8")
    config = Config(cache_dir=tmp_path / f"cache-{name}", job_id=f"wph-{name}")
    config.parser.beautify = False
    config.parser.resolve_sourcemaps = False
    report = asyncio.run(cli_module._run_local_analysis(
        paths=[str(path)], recursive=False, include_json=False, verbose=False, quiet=True,
        config=config,
    ))
    assert isinstance(report, Report)
    return report


# Seven lines whose analysis records no incompleteness event of its own, so each test controls
# exactly which completeness issue appears.
_SEVEN_LINES = "\n".join([
    'const API = "/api/v1/items";',
    "export function list() {",
    "  return fetch(API);",
    "}",
    "export function remove() {",
    '  return fetch("/api/v1/items/1", { method: "DELETE" });',
    "}",
])


def test_seven_line_fixture_is_clean_without_injected_events(tmp_path: Path) -> None:
    report = _analyze(tmp_path, "seven-clean", _SEVEN_LINES)

    assert report.completeness.status is CompletenessStatus.COMPLETE
    assert report.completeness.issues == []
    assert {finding.metadata.get("method") for finding in report.findings} == {"GET", "DELETE"}


def _summary(report: Report, monkeypatch: pytest.MonkeyPatch) -> str:
    buffer = io.StringIO()
    monkeypatch.setattr(cli_module, "console", Console(file=buffer, width=240, color_system=None))
    cli_module._print_summary(report)
    return buffer.getvalue()


def _flag_debug_detector_events(monkeypatch: pytest.MonkeyPatch, *reasons: str) -> None:
    """Simulate the WP-A/B contract: a detector records uncertainty while sites stay surfaced."""
    original = DebugDetector.match

    def flagged(self: DebugDetector, ir: Any, context: Any) -> Any:
        for reason in reasons:
            context.metadata.setdefault("analysis_incomplete", []).append({
                "component": "debug_detector", "reason": reason,
                "partial_results": True, "coverage_preserved": True,
            })
        yield from original(self, ir, context)

    monkeypatch.setattr(DebugDetector, "match", flagged)


def test_seven_line_file_with_only_precision_notes_shows_coverage_complete(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    _flag_debug_detector_events(monkeypatch, "wph_fixture_uncertainty", "wph_fixture_budget")
    report = _analyze(tmp_path, "seven-notes", _SEVEN_LINES)

    assert report.findings
    assert report.completeness.status is CompletenessStatus.PARTIAL
    assert all(issue.details["coverage_preserved"] is True
               for issue in report.completeness.issues)
    assert len(report.completeness.issues) == 2
    signal = coverage_signal(report.completeness)
    assert signal.state == "complete" and signal.note_issue_count == 2
    output = _summary(report, monkeypatch)
    assert "Coverage" in output and "complete" in output and "2 analysis notes" in output
    assert "coverage loss" not in output


def test_enrichment_failure_is_an_analysis_note_once_the_asset_aggregate_is_flagged(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    def failing_annotation(self: AssetAnalyzer, *args: object, **kwargs: object) -> None:
        raise RuntimeError("fixture enrichment failure")

    monkeypatch.setattr(AssetAnalyzer, "_annotate_finding_metadata", failing_annotation)
    report = _analyze(tmp_path, "seven-enrichment", _SEVEN_LINES)

    issues = {issue.code: issue for issue in report.completeness.issues}
    assert set(issues) == {"finding_enrichment_failed", "asset_analysis_incomplete"}
    assert coverage_class(issues["finding_enrichment_failed"]) == ANALYSIS_NOTE
    # WP-I I-03: the aggregate's only contribution is the enrichment summary, itself an analysis
    # note, so its producer flags it (`asset_aggregate_issue_details`) and coverage stays complete.
    assert issues["asset_analysis_incomplete"].details == {"coverage_preserved": True}
    assert coverage_class(issues["asset_analysis_incomplete"]) == ANALYSIS_NOTE
    signal = coverage_signal(report.completeness)
    assert signal.state == "complete" and signal.loss_codes == ()


def test_merged_occurrence_without_the_flag_turns_the_issue_into_coverage_loss(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    original = DebugDetector.match

    def flagged_once(self: DebugDetector, ir: Any, context: Any) -> Any:
        preserved = "first" in context.file_url
        event: dict[str, object] = {
            "component": "debug_detector", "reason": "wph_fixture_uncertainty",
            "partial_results": True,
        }
        if preserved:
            event["coverage_preserved"] = True
        context.metadata.setdefault("analysis_incomplete", []).append(event)
        yield from original(self, ir, context)

    monkeypatch.setattr(DebugDetector, "match", flagged_once)
    folder = tmp_path / "pair"
    folder.mkdir()
    (folder / "first.js").write_text(_SEVEN_LINES, encoding="utf-8")
    (folder / "second.js").write_text("fetch('/api/other');\n", encoding="utf-8")
    config = Config(cache_dir=tmp_path / "cache-pair", job_id="wph-pair")
    config.parser.beautify = False
    config.parser.resolve_sourcemaps = False
    report = asyncio.run(cli_module._run_local_analysis(
        paths=[str(folder)], recursive=True, include_json=False, verbose=False, quiet=True,
        config=config,
    ))

    issue = next(issue for issue in report.completeness.issues
                 if issue.details.get("reason") == "wph_fixture_uncertainty")
    assert issue.affected_count == 2
    # Whichever file is merged first, the merged issue must not claim preserved coverage.
    assert issue.details.get("coverage_preserved") is not True
    assert coverage_class(issue) == COVERAGE_LOSS


def test_same_file_clique_no_longer_marks_a_local_report_partial(tmp_path: Path) -> None:
    report = _analyze(tmp_path, "clique", "\n".join(f'fetch("/api/c-{i}");' for i in range(14)))

    assert report.completeness.status is CompletenessStatus.COMPLETE
    assert coverage_signal(report.completeness).summary_text() == "Coverage: complete"


def test_real_correlation_cap_shows_coverage_loss_in_the_console(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    report = _analyze(
        tmp_path, "cap", "\n".join(f'fetch("https://api.example.com/v{i}");' for i in range(9)),
    )

    signal = coverage_signal(report.completeness)
    assert signal.state == "loss" and signal.loss_codes == ("correlation_graph_truncated",)
    output = _summary(report, monkeypatch)
    assert "coverage loss" in output and "correlation_graph_truncated" in output


# ------------------------------------------------------------------ dashboard view model


def test_view_model_carries_an_index_aligned_signal_without_touching_issue_objects() -> None:
    note = _event_issue("asset_enrichment", "failed", code="finding_enrichment_failed")
    loss = _event_issue("taint_detector", "eval_source_unresolved")
    report = Report(completeness=_completeness(CompletenessStatus.PARTIAL, loss, note))

    coverage = build_view_model(report)["coverage"]

    assert coverage["issues"] == [issue.model_dump(mode="json", exclude_none=True)
                                  for issue in report.completeness.issues]
    assert coverage["issue_classes"] == [COVERAGE_LOSS, ANALYSIS_NOTE]
    assert coverage["signal"]["state"] == "loss"
    assert coverage["signal"]["loss_issue_count"] == 1
    assert coverage["status"] == "partial"


def test_view_model_signal_for_a_clean_report() -> None:
    coverage = build_view_model(Report())["coverage"]
    assert coverage["issue_classes"] == []
    assert coverage["signal"]["state"] == "complete"
