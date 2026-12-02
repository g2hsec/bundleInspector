"""WP-I I-04: the correlation-quality marker follows the completeness projection (CMP-02).

A same-file clique cap is implied by file grouping and is not correlation coverage loss. WP-H stopped
reporting it as ``correlation_graph_truncated`` in the completeness projection; the persisted
correlation-quality marker (MCP views, dashboard secondary banner, pipeline cap contract) must agree:
``complete`` for same-file-only caps, and for mixed caps exactly the truncation counts of the
completeness issue.
"""

from __future__ import annotations

from typing import Any

from bundleInspector.core.correlation_quality import (
    correlation_quality_marker,
    mark_correlation_quality,
)
from bundleInspector.core.report_finalizer import correlation_graph_completeness_issue
from bundleInspector.correlator.graph import CorrelationGraph, Correlator
from bundleInspector.reporter.dashboard_viewmodel import build_view_model
from bundleInspector.storage.models import (
    Category,
    Confidence,
    Evidence,
    Finding,
    Report,
    Severity,
)
from bundleInspector.validation import pipeline_metrics

_SEVERITIES = (Severity.INFO, Severity.HIGH, Severity.LOW, Severity.CRITICAL, Severity.MEDIUM)
_TRUNCATION = (
    "truncated_candidates",
    "truncated_candidates_lower_bound",
    "truncated_candidates_unknown",
)


def _finding(
    finding_id: str,
    file_url: str,
    *,
    category: Category = Category.FLAG,
    value: str = "same",
    value_type: str = "test",
    severity: Severity = Severity.MEDIUM,
) -> Finding:
    return Finding(
        id=finding_id,
        rule_id=f"rule-{finding_id}",
        category=category,
        severity=severity,
        confidence=Confidence.HIGH,
        title=f"Finding {finding_id}",
        description="",
        evidence=Evidence(file_url=file_url, file_hash=f"hash:{file_url}", line=10, column=0),
        extracted_value=value,
        value_type=value_type,
    )


def _same_file_findings(count: int) -> list[Finding]:
    return [
        _finding(f"f{index:02d}", "file:///big.js", severity=_SEVERITIES[index % len(_SEVERITIES)])
        for index in range(count)
    ]


def _shared_origin_endpoints(count: int) -> list[Finding]:
    return [
        _finding(
            f"ep{index:02d}", f"file:///ep{index}.js", category=Category.ENDPOINT,
            value=f"https://api.example.com/v1/item{index}", value_type="api_endpoint",
        )
        for index in range(count)
    ]


def _marker(graph: CorrelationGraph) -> dict[str, Any]:
    report = Report()
    mark_correlation_quality(report, graph)
    marker = correlation_quality_marker(report)
    assert marker is not None
    return marker


def test_same_file_only_cap_is_complete_with_exact_attempt_counters() -> None:
    graph = Correlator().correlate(_same_file_findings(12))
    assert graph.telemetry["capped_passes"] == {"_add_same_file_edges": 1}
    assert correlation_graph_completeness_issue(graph) is None

    marker = _marker(graph)

    assert marker["state"] == "complete"
    assert marker["reason_code"] == "correlation_analysis_complete"
    assert all(marker[key] == 0 for key in _TRUNCATION)
    # Emission accounting is still the exact graph total.
    for key in ("candidate_attempts", "emitted", "duplicate_dropped"):
        assert marker[key] == graph.telemetry[key]


def test_dashboard_has_no_truncated_correlation_banner_for_a_same_file_cap() -> None:
    graph = Correlator().correlate(_same_file_findings(12))
    report = Report(findings=_same_file_findings(12))

    mark_correlation_quality(report, graph)

    assert build_view_model(report)["correlation_quality"]["state"] == "complete"


def test_mixed_caps_report_exactly_the_completeness_issue_truncation() -> None:
    graph = Correlator().correlate(_same_file_findings(12) + _shared_origin_endpoints(9))
    issue = correlation_graph_completeness_issue(graph)
    assert issue is not None
    assert graph.telemetry["truncated_candidates"] == 16 + 6

    marker = _marker(graph)

    assert marker["state"] == "truncated"
    assert marker["reason_code"] == "correlation_graph_truncated"
    assert {key: marker[key] for key in _TRUNCATION} == {key: issue.details[key] for key in _TRUNCATION}
    assert marker["truncated_candidates_lower_bound"] == issue.affected_count == 6


def test_marker_and_issue_satisfy_the_pipeline_cap_contract() -> None:
    graph = Correlator().correlate(_same_file_findings(12) + _shared_origin_endpoints(9))
    issue = correlation_graph_completeness_issue(graph)
    assert issue is not None
    report = Report()
    mark_correlation_quality(report, graph)
    failures = pipeline_metrics._Failures()

    digest = pipeline_metrics._verify_correlation_cap_contract(
        report, [issue.model_dump(mode="json")], failures, lane="i04",
    )

    assert failures.count == 0
    assert digest is not None


def test_caps_without_implied_passes_keep_the_historical_marker() -> None:
    graph = CorrelationGraph()
    graph.telemetry.update({
        "candidate_attempts": 4,
        "emitted": 3,
        "duplicate_dropped": 1,
        "capped_passes": {"_add_import_edges": 2, "_add_runtime_edges": 1},
        "truncated_candidates": 7,
        "truncated_candidates_lower_bound": 9,
        "truncated_candidates_unknown": 2,
    })

    marker = _marker(graph)

    assert marker == {
        "revision": "correlation-quality-v1",
        "state": "truncated",
        "reason_code": "correlation_graph_truncated",
        "candidate_attempts": 4,
        "emitted": 3,
        "duplicate_dropped": 1,
        "truncated_candidates": 7,
        "truncated_candidates_lower_bound": 9,
        "truncated_candidates_unknown": 2,
    }


def test_inconsistent_implied_stats_never_under_report_the_real_cap() -> None:
    graph = CorrelationGraph()
    graph.telemetry.update({
        "candidate_attempts": 2,
        "emitted": 2,
        "duplicate_dropped": 0,
        "capped_passes": {"_add_same_file_edges": 1, "_add_transitive_import_edges": 1},
        "truncated_candidates": 3,
        "truncated_candidates_lower_bound": 5,
        "truncated_candidates_unknown": 2,
        "passes": {"_add_same_file_edges": {
            "truncated_candidates": 3,
            "truncated_candidates_lower_bound": 9,
            "truncated_candidates_unknown": 0,
        }},
    })

    marker = _marker(graph)

    assert marker["state"] == "truncated"
    assert (
        marker["truncated_candidates"],
        marker["truncated_candidates_lower_bound"],
        marker["truncated_candidates_unknown"],
    ) == (3, 5, 2)


def test_telemetry_contradiction_still_fails_closed() -> None:
    graph = CorrelationGraph()
    graph.telemetry.update({
        "capped_passes": {"_add_same_file_edges": 1},
        "truncated_candidates": 0,
        "truncated_candidates_lower_bound": 0,
        "truncated_candidates_unknown": 0,
    })
    report = Report()

    mark_correlation_quality(report, graph)

    marker = correlation_quality_marker(report)
    assert marker is not None
    assert marker["state"] == "unavailable"
    assert marker["reason_code"] == "correlation_quality_invalid"
