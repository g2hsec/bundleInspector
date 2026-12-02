"""Closed, raw-free correlation quality markers persisted with every report."""

from __future__ import annotations

from typing import Literal, cast

from bundleInspector.correlator.graph import CorrelationGraph
from bundleInspector.storage.models import Report

CORRELATION_QUALITY_CONFIG_KEY = "correlation_quality"
CORRELATION_QUALITY_REVISION = "correlation-quality-v1"
MAX_IJSON_INTEGER = (1 << 53) - 1

CorrelationQualityState = Literal["complete", "truncated", "unavailable"]
CorrelationQualityReason = Literal[
    "correlation_analysis_complete",
    "correlation_graph_truncated",
    "legacy_resume_correlation_quality_unknown",
    "correlation_quality_invalid",
]

_TRUNCATION_KEYS = (
    "truncated_candidates",
    "truncated_candidates_lower_bound",
    "truncated_candidates_unknown",
)
_COUNTER_KEYS = (
    "candidate_attempts",
    "emitted",
    "duplicate_dropped",
    *_TRUNCATION_KEYS,
)
_REASONS_BY_STATE: dict[CorrelationQualityState, frozenset[str]] = {
    "complete": frozenset({"correlation_analysis_complete"}),
    "truncated": frozenset({"correlation_graph_truncated"}),
    "unavailable": frozenset(
        {
            "legacy_resume_correlation_quality_unknown",
            "correlation_quality_invalid",
        }
    ),
}


def _counter(value: object) -> int | None:
    if (
        isinstance(value, bool)
        or not isinstance(value, int)
        or value < 0
        or value > MAX_IJSON_INTEGER
    ):
        return None
    return value


def _validated_marker(
    value: object,
) -> dict[str, object] | None:
    if not isinstance(value, dict) or set(value) != {
        "revision",
        "state",
        "reason_code",
        *_COUNTER_KEYS,
    }:
        return None
    if value.get("revision") != CORRELATION_QUALITY_REVISION:
        return None
    state = value.get("state")
    reason = value.get("reason_code")
    if (
        not isinstance(state, str)
        or state not in _REASONS_BY_STATE
        or not isinstance(reason, str)
        or reason not in _REASONS_BY_STATE[cast(CorrelationQualityState, state)]
    ):
        return None

    if state == "unavailable":
        if any(value.get(key) is not None for key in _COUNTER_KEYS):
            return None
        return {
            "revision": CORRELATION_QUALITY_REVISION,
            "state": state,
            "reason_code": reason,
            **dict.fromkeys(_COUNTER_KEYS),
        }

    counters: dict[str, int] = {}
    for key in _COUNTER_KEYS:
        parsed = _counter(value.get(key))
        if parsed is None:
            return None
        counters[key] = parsed
    if counters["candidate_attempts"] != (
        counters["emitted"] + counters["duplicate_dropped"]
    ):
        return None
    truncated = counters["truncated_candidates_lower_bound"] > 0
    if (
        counters["truncated_candidates"]
        + counters["truncated_candidates_unknown"]
        != counters["truncated_candidates_lower_bound"]
    ):
        return None
    if (state == "truncated") is not truncated:
        return None
    if state == "complete" and any(
        counters[key]
        for key in (
            "truncated_candidates",
            "truncated_candidates_lower_bound",
            "truncated_candidates_unknown",
        )
    ):
        return None
    return {
        "revision": CORRELATION_QUALITY_REVISION,
        "state": state,
        "reason_code": reason,
        **counters,
    }


def _write_marker(report: Report, marker: dict[str, object]) -> None:
    config = report.config if isinstance(report.config, dict) else {}
    report.config = {**config, CORRELATION_QUALITY_CONFIG_KEY: marker}


def mark_correlation_quality_unavailable(
    report: Report,
    *,
    reason_code: Literal[
        "legacy_resume_correlation_quality_unknown",
        "correlation_quality_invalid",
    ],
) -> None:
    """Persist an explicit unavailable marker without carrying graph or finding text."""

    _write_marker(
        report,
        {
            "revision": CORRELATION_QUALITY_REVISION,
            "state": "unavailable",
            "reason_code": reason_code,
            **dict.fromkeys(_COUNTER_KEYS),
        },
    )


def mark_correlation_quality(report: Report, graph: CorrelationGraph) -> None:
    """Persist the exact bounded aggregate quality counters of a completed graph.

    The truncation counters and the ``truncated`` state follow the completeness projection
    (``core.report_finalizer.correlation_graph_completeness_issue``): caps of the implied-relation
    passes (``completeness_semantics.IMPLIED_RELATION_PASSES``, the same-file clique) are not lost
    correlation coverage (CMP-02), so they never make the marker ``truncated`` and their exact
    per-pass truncation counts are subtracted. Marker and completeness issue therefore always
    describe the same truncation. The attempt/emission counters stay the graph totals.
    """

    # Imported here: the finalizer module itself imports this one.
    from bundleInspector.core.report_finalizer import correlation_graph_completeness_issue

    telemetry = graph.telemetry
    counters = {key: _counter(telemetry.get(key)) for key in _COUNTER_KEYS}
    capped_passes = telemetry.get("capped_passes")
    if (
        any(value is None for value in counters.values())
        or not isinstance(capped_passes, dict)
        or any(
            not isinstance(name, str)
            or isinstance(count, bool)
            or not isinstance(count, int)
            or count <= 0
            for name, count in capped_passes.items()
        )
    ):
        mark_correlation_quality_unavailable(
            report,
            reason_code="correlation_quality_invalid",
        )
        return
    concrete = cast(dict[str, int], counters)
    if bool(capped_passes) is not (
        concrete["truncated_candidates_lower_bound"] > 0
    ):
        mark_correlation_quality_unavailable(
            report,
            reason_code="correlation_quality_invalid",
        )
        return
    issue = correlation_graph_completeness_issue(graph)
    for key in _TRUNCATION_KEYS:
        projected = _counter(issue.details.get(key)) if issue is not None else 0
        if projected is None:
            mark_correlation_quality_unavailable(
                report,
                reason_code="correlation_quality_invalid",
            )
            return
        concrete[key] = projected
    truncated = issue is not None
    marker = {
        "revision": CORRELATION_QUALITY_REVISION,
        "state": "truncated" if truncated else "complete",
        "reason_code": (
            "correlation_graph_truncated"
            if truncated
            else "correlation_analysis_complete"
        ),
        **concrete,
    }
    validated = _validated_marker(marker)
    if validated is None:
        mark_correlation_quality_unavailable(
            report,
            reason_code="correlation_quality_invalid",
        )
        return
    _write_marker(report, validated)


def correlation_quality_marker(report: Report) -> dict[str, object] | None:
    """Return a validated correlation marker, or ``None`` for absent/malformed state."""

    config = report.config if isinstance(report.config, dict) else {}
    return _validated_marker(config.get(CORRELATION_QUALITY_CONFIG_KEY))


def ensure_correlation_quality_marker(report: Report) -> None:
    """Repair legacy or malformed reports to an explicit unavailable state."""

    if correlation_quality_marker(report) is not None:
        return
    config = report.config if isinstance(report.config, dict) else {}
    mark_correlation_quality_unavailable(
        report,
        reason_code=(
            "correlation_quality_invalid"
            if CORRELATION_QUALITY_CONFIG_KEY in config
            else "legacy_resume_correlation_quality_unknown"
        ),
    )
