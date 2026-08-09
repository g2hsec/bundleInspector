from __future__ import annotations

import pytest

from bundleInspector.core.correlation_quality import (
    correlation_quality_marker,
    ensure_correlation_quality_marker,
    mark_correlation_quality,
)
from bundleInspector.core.report_finalizer import finalize_report
from bundleInspector.correlator.graph import CorrelationGraph
from bundleInspector.reporter.dashboard_viewmodel import build_view_model
from bundleInspector.storage.models import Report


def test_complete_correlation_graph_persists_closed_raw_free_quality() -> None:
    graph = CorrelationGraph()
    graph.telemetry.update(
        {
            "candidate_attempts": 7,
            "emitted": 5,
            "duplicate_dropped": 2,
        }
    )
    report = Report()

    mark_correlation_quality(report, graph)
    marker = correlation_quality_marker(report)

    assert marker == {
        "revision": "correlation-quality-v1",
        "state": "complete",
        "reason_code": "correlation_analysis_complete",
        "candidate_attempts": 7,
        "emitted": 5,
        "duplicate_dropped": 2,
        "truncated_candidates": 0,
        "truncated_candidates_lower_bound": 0,
        "truncated_candidates_unknown": 0,
    }
    assert build_view_model(report)["correlation_quality"] == {
        key: value for key, value in marker.items() if key != "revision"
    }


def test_capped_correlation_graph_persists_explicit_truncation() -> None:
    graph = CorrelationGraph()
    graph.telemetry.update(
        {
            "candidate_attempts": 4,
            "emitted": 3,
            "duplicate_dropped": 1,
            "capped_passes": {"_add_same_file_edges": 1},
            "truncated_candidates": 9,
            "truncated_candidates_lower_bound": 9,
            "truncated_candidates_unknown": 0,
        }
    )
    report = Report()

    mark_correlation_quality(report, graph)
    marker = correlation_quality_marker(report)

    assert marker is not None
    assert marker["state"] == "truncated"
    assert marker["reason_code"] == "correlation_graph_truncated"
    assert marker["truncated_candidates_lower_bound"] == 9


def test_mixed_exact_and_unknown_truncation_matches_lower_bound() -> None:
    report = Report(
        config={
            "correlation_quality": {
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
        }
    )

    marker = correlation_quality_marker(report)

    assert marker is not None
    assert marker["truncated_candidates"] == 7
    assert marker["truncated_candidates_unknown"] == 2
    assert marker["truncated_candidates_lower_bound"] == 9


@pytest.mark.parametrize(
    ("exact", "unknown", "lower_bound"),
    (
        (6, 2, 9),
        (8, 2, 9),
    ),
)
def test_mismatched_truncation_components_fail_closed(
    exact: int,
    unknown: int,
    lower_bound: int,
) -> None:
    report = Report(
        config={
            "correlation_quality": {
                "revision": "correlation-quality-v1",
                "state": "truncated",
                "reason_code": "correlation_graph_truncated",
                "candidate_attempts": 4,
                "emitted": 3,
                "duplicate_dropped": 1,
                "truncated_candidates": exact,
                "truncated_candidates_lower_bound": lower_bound,
                "truncated_candidates_unknown": unknown,
            }
        }
    )

    assert correlation_quality_marker(report) is None

    ensure_correlation_quality_marker(report)

    assert correlation_quality_marker(report) == {
        "revision": "correlation-quality-v1",
        "state": "unavailable",
        "reason_code": "correlation_quality_invalid",
        "candidate_attempts": None,
        "emitted": None,
        "duplicate_dropped": None,
        "truncated_candidates": None,
        "truncated_candidates_lower_bound": None,
        "truncated_candidates_unknown": None,
    }


def test_finalizer_marks_legacy_correlation_quality_unavailable() -> None:
    report = Report()

    finalize_report(report)

    assert correlation_quality_marker(report) == {
        "revision": "correlation-quality-v1",
        "state": "unavailable",
        "reason_code": "legacy_resume_correlation_quality_unknown",
        "candidate_attempts": None,
        "emitted": None,
        "duplicate_dropped": None,
        "truncated_candidates": None,
        "truncated_candidates_lower_bound": None,
        "truncated_candidates_unknown": None,
    }
