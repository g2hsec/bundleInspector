"""WP-H CMP-02: same-file clique truncation is implied, not correlation coverage loss.

The graph telemetry keeps recording the same-file cap exactly (it is a fact about emitted edges);
only the completeness projection stops reporting it as ``correlation_graph_truncated``.
"""

from __future__ import annotations

from bundleInspector.core.report_finalizer import (
    IMPLIED_RELATION_PASSES,
    correlation_graph_completeness_issue,
)
from bundleInspector.correlator.graph import CorrelationGraph, Correlator
from bundleInspector.storage.models import (
    Category,
    Confidence,
    EdgeType,
    Evidence,
    Finding,
    Severity,
)

_SEVERITIES = (Severity.INFO, Severity.HIGH, Severity.LOW, Severity.CRITICAL, Severity.MEDIUM)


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


def _same_file_findings(count: int, file_url: str = "file:///big.js") -> list[Finding]:
    return [
        _finding(f"f{index:02d}", file_url, severity=_SEVERITIES[index % len(_SEVERITIES)])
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


def test_same_file_pass_is_the_only_implied_relation_pass() -> None:
    assert IMPLIED_RELATION_PASSES == frozenset({"_add_same_file_edges"})


def test_large_file_clique_keeps_exact_telemetry_but_produces_no_issue() -> None:
    graph = Correlator().correlate(_same_file_findings(12))

    # The telemetry still states the fact: 66 possible pairs, 50 emitted, 16 not materialized.
    assert graph.telemetry["capped_passes"] == {"_add_same_file_edges": 1}
    assert graph.telemetry["truncated_candidates"] == 16
    assert len([edge for edge in graph.edges if edge.edge_type == EdgeType.SAME_FILE]) == 50
    # ...but the clique is implied by file grouping, so it is not reported as coverage loss.
    assert correlation_graph_completeness_issue(graph) is None


def test_other_pass_caps_still_produce_correlation_truncation() -> None:
    graph = Correlator().correlate(_shared_origin_endpoints(9))

    issue = correlation_graph_completeness_issue(graph)

    assert issue is not None
    assert issue.code == "correlation_graph_truncated"
    assert issue.details == {
        "capped_passes": {"_add_config_edges": 1},
        "truncated_candidates": 36 - 30,
        "truncated_candidates_lower_bound": 36 - 30,
        "truncated_candidates_unknown": 0,
    }
    assert issue.affected_count == 6


def test_mixed_graph_reports_only_the_real_cap_with_exact_counts() -> None:
    graph = Correlator().correlate(_same_file_findings(12) + _shared_origin_endpoints(9))
    assert set(graph.telemetry["capped_passes"]) == {"_add_same_file_edges", "_add_config_edges"}
    assert graph.telemetry["truncated_candidates"] == 16 + 6

    issue = correlation_graph_completeness_issue(graph)

    assert issue is not None
    assert issue.details["capped_passes"] == {"_add_config_edges": 1}
    assert issue.details["truncated_candidates"] == 6
    assert issue.details["truncated_candidates_lower_bound"] == 6
    assert issue.affected_count == 6


def test_issue_without_implied_passes_is_identical_to_the_historical_projection() -> None:
    graph = CorrelationGraph()
    graph.telemetry.update({
        "capped_passes": {"_add_import_edges": 2, "_add_runtime_edges": 1},
        "truncated_candidates": 7,
        "truncated_candidates_lower_bound": 9,
        "truncated_candidates_unknown": 2,
    })

    issue = correlation_graph_completeness_issue(graph)

    assert issue is not None
    assert issue.model_dump(mode="json") == {
        "code": "correlation_graph_truncated",
        "stage": "correlate",
        "message": "Correlation analysis reached one or more deterministic graph caps",
        "retryable": False,
        "affected_count": 9,
        "details": {
            "capped_passes": {"_add_import_edges": 2, "_add_runtime_edges": 1},
            "truncated_candidates": 7,
            "truncated_candidates_lower_bound": 9,
            "truncated_candidates_unknown": 2,
        },
    }


def test_missing_implied_pass_stats_never_reduce_the_reported_loss() -> None:
    graph = CorrelationGraph()
    graph.telemetry.update({
        "capped_passes": {"_add_same_file_edges": 1, "_add_import_edges": 1},
        "truncated_candidates": 20,
        "truncated_candidates_lower_bound": 21,
        "truncated_candidates_unknown": 1,
        "passes": {},
    })

    issue = correlation_graph_completeness_issue(graph)

    assert issue is not None
    assert issue.details["capped_passes"] == {"_add_import_edges": 1}
    assert issue.details["truncated_candidates"] == 20
    assert issue.affected_count == 21


def test_consistent_implied_counts_are_subtracted_exactly() -> None:
    graph = CorrelationGraph()
    graph.telemetry.update({
        "capped_passes": {"_add_same_file_edges": 1, "_add_transitive_import_edges": 1},
        "truncated_candidates": 13,
        "truncated_candidates_lower_bound": 15,
        "truncated_candidates_unknown": 2,
        "passes": {"_add_same_file_edges": {
            "truncated_candidates": 10,
            "truncated_candidates_lower_bound": 10,
            "truncated_candidates_unknown": 0,
        }},
    })

    issue = correlation_graph_completeness_issue(graph)

    assert issue is not None
    assert issue.details == {
        "capped_passes": {"_add_transitive_import_edges": 1},
        "truncated_candidates": 3,
        "truncated_candidates_lower_bound": 5,
        "truncated_candidates_unknown": 2,
    }


def test_inconsistent_implied_counts_are_not_subtracted() -> None:
    graph = CorrelationGraph()
    graph.telemetry.update({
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

    issue = correlation_graph_completeness_issue(graph)

    assert issue is not None
    assert issue.details["capped_passes"] == {"_add_transitive_import_edges": 1}
    assert (issue.details["truncated_candidates"], issue.details["truncated_candidates_lower_bound"],
            issue.details["truncated_candidates_unknown"]) == (3, 5, 2)
