"""Canonical, non-destructive report finalization shared by every scan mode.

Detection and correlation are already complete when this function runs. It adds canonical
presentation metadata and provisions the persisted random dashboard/MCP join context before storage.
Keeping that work in one idempotent function makes the returned report, persisted MCP snapshot, and
dashboard describe the same findings without changing detector output or dropping records.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, Literal

from bundleInspector.core.completeness_limits import (
    HEADLESS_RUNTIME_OBSERVATION_LIMIT_CODE,
    HEADLESS_RUNTIME_OBSERVATION_LIMIT_MESSAGE,
    MAX_COMPLETENESS_COUNTER,
    MAX_COMPLETENESS_STATUS_CODES,
    MAX_HEADLESS_RUNTIME_REQUEST_OBSERVATIONS,
    MAX_HEADLESS_RUNTIME_WEBSOCKET_OBSERVATIONS,
)
from bundleInspector.core.correlation_quality import ensure_correlation_quality_marker
from bundleInspector.core.download_surface import annotate_download_surfaces
from bundleInspector.core.fp_annotate import annotate_false_positives
from bundleInspector.core.report_context import (
    dashboard_join_references,
    provision_dashboard_join_context,
)
from bundleInspector.core.triage import apply_effective_triage
from bundleInspector.core.vendor import classify_vendor_file
from bundleInspector.correlator.graph import CorrelationGraph
from bundleInspector.storage.models import CompletenessIssue, CompletenessStatus, Report

if TYPE_CHECKING:
    from bundleInspector.core.canonical_decision_adapter_dual_run import (
        CanonicalDecisionAdapterDualRunRequestV1,
        CanonicalDecisionAdapterDualRunResultV1,
    )

FINALIZATION_CONFIG_KEY = "report_finalization"
FINALIZATION_REVISION = "canonical-post-analysis-annotations-v6"
REPORT_PERSISTENCE_FAILED_CODE = "report_persistence_failed"
REPORT_PERSISTENCE_FAILED_MESSAGE = "Canonical report persistence was unavailable"
REPORT_MCP_PUBLICATION_UNAVAILABLE_CODE = "report_mcp_publication_unavailable"
REPORT_MCP_PUBLICATION_UNAVAILABLE_MESSAGE = (
    "MCP publication is unavailable for ownerless report storage"
)
_CLASSIFIER_METADATA_KEYS = ("third_party_file", "likely_fp", "fp_reason", "fp_reason_code")
_MAX_COLLECTOR_COUNTER = MAX_COMPLETENESS_COUNTER
_MAX_COLLECTOR_RAW_CODE_CHARS = 4096
_MAX_COLLECTOR_TELEMETRY_RECORDS = MAX_COMPLETENESS_STATUS_CODES
_COLLECTOR_PHASES = frozenset({"static", "headless", "manifest"})
BUILTIN_COLLECTOR_TERMINAL_CODES = frozenset({
    "browser_response_too_large",
    "crawl_terminal_failure",
    "headless_link_navigation_http_terminal",
    "headless_link_navigation_policy_blocked",
    "headless_navigation_http_terminal",
    "manifest_access_denied",
    "manifest_redirect_limit_exceeded",
    "manifest_redirect_not_followed",
    "manifest_request_policy_blocked",
    "manifest_response_too_large",
    "navigation_policy_blocked",
    "static_http_terminal",
    "static_redirect_limit_exceeded",
    "static_redirect_not_followed",
    "static_request_policy_blocked",
    "static_response_too_large",
})
BUILTIN_COLLECTOR_CAP_CODES = frozenset({
    "static_max_pages_reached",
    "static_page_link_limit",
    "headless_route_discovery_limit",
    "headless_route_exploration_limit",
    "headless_interactive_element_limit",
    "headless_max_pages_reached",
    "headless_page_link_limit",
    "headless_browser_link_limit",
    HEADLESS_RUNTIME_OBSERVATION_LIMIT_CODE,
    "crawl_cap_reached",
    "collector_cap_invalid",
})
GENERIC_COLLECTOR_TERMINAL_CODE = "collector_telemetry"
GENERIC_EXTERNAL_COLLECTOR_CAP_CODE = "external_collector_cap"
_SAFE_TERMINAL_CODES = frozenset({
    *BUILTIN_COLLECTOR_TERMINAL_CODES,
    GENERIC_COLLECTOR_TERMINAL_CODE,
    "collector_telemetry_invalid",
})
_EXTERNAL_CAP_CODE = re.compile(r"^collector_cap_external_[0-9a-f]{64}$")


def correlation_graph_completeness_issue(
    graph: CorrelationGraph,
) -> CompletenessIssue | None:
    """Project deterministic correlation-cap telemetry into one canonical issue."""
    capped_passes = graph.telemetry.get("capped_passes", {})
    if not isinstance(capped_passes, dict) or not capped_passes:
        return None
    return CompletenessIssue(
        code="correlation_graph_truncated",
        stage="correlate",
        message="Correlation analysis reached one or more deterministic graph caps",
        affected_count=int(
            graph.telemetry.get("truncated_candidates_lower_bound", 0)
        ),
        details={
            "capped_passes": dict(sorted(capped_passes.items())),
            "truncated_candidates": int(
                graph.telemetry.get("truncated_candidates", 0)
            ),
            "truncated_candidates_lower_bound": int(
                graph.telemetry.get("truncated_candidates_lower_bound", 0)
            ),
            "truncated_candidates_unknown": int(
                graph.telemetry.get("truncated_candidates_unknown", 0)
            ),
        },
    )
_CAP_CODE_VERSION_KEY = "_collector_cap_code_version"
_CAP_DETAIL_KEYS = frozenset({
    "phase",
    "event_count",
    "discovered",
    "retained",
    "dropped",
    "resumable_frontier",
    "recovery_class",
    _CAP_CODE_VERSION_KEY,
    "truncated",
    "truncated_candidates_lower_bound",
    "truncated_candidates_unknown",
})
_CAP_REQUIRED_DETAIL_KEYS = frozenset({
    "phase",
    "event_count",
    "discovered",
    "retained",
    "dropped",
    "resumable_frontier",
    "recovery_class",
})
_RUNTIME_OBSERVATION_LIMIT_DETAIL_KEYS = frozenset({
    "request_limit",
    "websocket_limit",
    "truncated",
})
_INVALID_COLLECTOR_TELEMETRY_MESSAGE = (
    "Collector telemetry did not match its declared contract"
)


@dataclass(frozen=True)
class ReportFinalizationResult:
    vendor_findings: int
    likely_false_positives: int
    download_surfaces: int
    effective_adjustments: int
    canonical_decision_dual_run: CanonicalDecisionAdapterDualRunResultV1 | None = field(
        default=None,
        repr=False,
        compare=False,
    )


def _bounded_nonnegative_int(value: Any) -> int | None:
    if (
        not isinstance(value, int)
        or isinstance(value, bool)
        or value < 0
        or value > _MAX_COLLECTOR_COUNTER
    ):
        return None
    return value


def _bounded_sum(first: int, second: int) -> int:
    return min(_MAX_COLLECTOR_COUNTER, max(0, first) + max(0, second))


def is_closed_runtime_observation_limit_issue(issue: object) -> bool:
    """Return whether *issue* is exactly the trusted runtime-loss producer shape."""
    details = getattr(issue, "details", None)
    affected_count = getattr(issue, "affected_count", None)
    return (
        getattr(issue, "code", None) == HEADLESS_RUNTIME_OBSERVATION_LIMIT_CODE
        and getattr(issue, "stage", None) == "crawl"
        and getattr(issue, "message", None) == HEADLESS_RUNTIME_OBSERVATION_LIMIT_MESSAGE
        and getattr(issue, "retryable", None) is False
        and isinstance(affected_count, int)
        and not isinstance(affected_count, bool)
        and 1 <= affected_count <= MAX_COMPLETENESS_COUNTER
        and isinstance(details, dict)
        and set(details) == _RUNTIME_OBSERVATION_LIMIT_DETAIL_KEYS
        and details.get("request_limit") == MAX_HEADLESS_RUNTIME_REQUEST_OBSERVATIONS
        and not isinstance(details.get("request_limit"), bool)
        and details.get("websocket_limit")
        == MAX_HEADLESS_RUNTIME_WEBSOCKET_OBSERVATIONS
        and not isinstance(details.get("websocket_limit"), bool)
        and details.get("truncated") is True
    )


def _invalid_collector_telemetry_issue() -> CompletenessIssue:
    return CompletenessIssue(
        code="collector_telemetry_invalid",
        stage="crawl",
        message=_INVALID_COLLECTOR_TELEMETRY_MESSAGE,
        retryable=False,
        affected_count=1,
        details={},
    )


def canonical_collector_terminal_code(value: Any) -> str | None:
    """Return a fixed persisted identity for one extension-facing terminal code."""
    if (
        not isinstance(value, str)
        or not value
        or len(value) > _MAX_COLLECTOR_RAW_CODE_CHARS
    ):
        return None
    if value in _SAFE_TERMINAL_CODES:
        return value
    return GENERIC_COLLECTOR_TERMINAL_CODE


def _terminal_issue_projection(issue: CompletenessIssue) -> CompletenessIssue | None:
    details = issue.details
    phase = details.get("phase")
    affected = _bounded_nonnegative_int(issue.affected_count)
    if (
        issue.stage != "crawl"
        or issue.retryable
        or phase not in _COLLECTOR_PHASES
        or affected is None
        or affected == 0
    ):
        return None

    current_message = (
        f"Crawl phase {phase!r} lost coverage because one or more requests "
        "were terminally rejected"
    )
    statuses: list[int]
    if set(details) == {"phase", "failure_count", "status_codes"}:
        failure_count = _bounded_nonnegative_int(details.get("failure_count"))
        raw_statuses = details.get("status_codes")
        if (
            issue.message != current_message
            or failure_count != affected
            or not isinstance(raw_statuses, list)
            or len(raw_statuses) > _MAX_COLLECTOR_TELEMETRY_RECORDS
        ):
            return None
        statuses = []
        for raw_status in raw_statuses:
            status = _bounded_nonnegative_int(raw_status)
            if status is None:
                return None
            statuses.append(status)
    elif set(details) == {"phase", "reason"}:
        reason = details.get("reason")
        legacy_message = (
            f"Crawl phase {phase!r} lost coverage because a request was "
            "terminally rejected"
        )
        if (
            issue.message != legacy_message
            or affected != 1
            or not isinstance(reason, str)
            or len(reason) > 160
        ):
            return None
        statuses = []
    else:
        return None

    code = canonical_collector_terminal_code(issue.code)
    return CompletenessIssue(
        code=code or "collector_telemetry_invalid",
        stage="crawl",
        message=current_message,
        retryable=False,
        affected_count=affected,
        details={
            "phase": phase,
            "failure_count": affected,
            "status_codes": sorted(set(statuses)),
        },
    )


def normalize_collector_terminal_issues(
    issues: Iterable[CompletenessIssue],
) -> list[CompletenessIssue]:
    """Canonicalize exact terminal producer shapes and merge privacy-preserving fan-in."""
    normalized: list[CompletenessIssue] = []
    terminal_indexes: dict[tuple[str, str], int] = {}
    for issue in issues:
        candidate = _terminal_issue_projection(issue)
        if candidate is None:
            normalized.append(issue.model_copy(deep=True))
            continue
        phase = str(candidate.details["phase"])
        key = (candidate.code, phase)
        existing_index = terminal_indexes.get(key)
        if existing_index is None:
            terminal_indexes[key] = len(normalized)
            normalized.append(candidate)
            continue
        existing = normalized[existing_index]
        affected = _bounded_sum(existing.affected_count, candidate.affected_count)
        existing.affected_count = affected
        existing.details["failure_count"] = affected
        existing.details["status_codes"] = sorted({
            *existing.details.get("status_codes", []),
            *candidate.details.get("status_codes", []),
        })[:_MAX_COLLECTOR_TELEMETRY_RECORDS]
    return normalized


def _cap_issue_shape(issue: CompletenessIssue) -> tuple[str, str] | None:
    details = issue.details
    if (
        issue.stage != "crawl"
        or not _CAP_REQUIRED_DETAIL_KEYS.issubset(details)
        or not set(details).issubset(_CAP_DETAIL_KEYS)
    ):
        return None
    phase = details.get("phase")
    recovery_class = details.get("recovery_class")
    if (
        not isinstance(phase, str)
        or not phase
        or len(phase) > 80
        or issue.message
        != f"Crawl phase {phase!r} reached a deterministic collection cap"
        or recovery_class not in {"permanent_loss", "retryable_frontier"}
        or details.get("resumable_frontier") is not issue.retryable
        or (issue.retryable and recovery_class != "retryable_frontier")
        or (not issue.retryable and recovery_class != "permanent_loss")
    ):
        return None
    counters: dict[str, int] = {}
    for name in ("event_count", "discovered", "retained", "dropped"):
        value = _bounded_nonnegative_int(details.get(name))
        if value is None:
            return None
        counters[name] = value
    affected = _bounded_nonnegative_int(issue.affected_count)
    if (
        affected is None
        or affected != counters["dropped"]
        or counters["event_count"] == 0
        or counters["retained"] + counters["dropped"] > counters["discovered"]
    ):
        return None
    raw_version = details.get(_CAP_CODE_VERSION_KEY)
    if raw_version is not None and (
        not isinstance(raw_version, int)
        or isinstance(raw_version, bool)
        or raw_version != 1
    ):
        return None
    truncation_keys = {
        "truncated",
        "truncated_candidates_lower_bound",
        "truncated_candidates_unknown",
    }.intersection(details)
    if truncation_keys:
        lower_bound = _bounded_nonnegative_int(
            details.get("truncated_candidates_lower_bound")
        )
        unknown = _bounded_nonnegative_int(
            details.get("truncated_candidates_unknown")
        )
        if (
            issue.retryable
            or truncation_keys
            != {
                "truncated",
                "truncated_candidates_lower_bound",
                "truncated_candidates_unknown",
            }
            or details.get("truncated") is not True
            or not unknown
            or lower_bound is None
            or (
                lower_bound != counters["dropped"]
                if raw_version is not None
                else not (1 <= lower_bound <= counters["dropped"])
            )
        ):
            return None
    return phase, str(recovery_class)


def _report_cap_code(code: str, *, exact_cap_shape: bool) -> str:
    if code in BUILTIN_COLLECTOR_CAP_CODES:
        return code
    if code == GENERIC_EXTERNAL_COLLECTOR_CAP_CODE or _EXTERNAL_CAP_CODE.fullmatch(code):
        return GENERIC_EXTERNAL_COLLECTOR_CAP_CODE
    if exact_cap_shape and 0 < len(code) <= _MAX_COLLECTOR_RAW_CODE_CHARS:
        return GENERIC_EXTERNAL_COLLECTOR_CAP_CODE
    return code


def normalize_report_completeness_issues(
    issues: Iterable[CompletenessIssue],
) -> list[CompletenessIssue]:
    """Return the canonical output view while retaining private cap identity internally."""
    terminal_safe = normalize_collector_terminal_issues(issues)
    normalized: list[CompletenessIssue] = []
    cap_indexes: dict[tuple[str, str, str, bool], int] = {}
    for issue in terminal_safe:
        if (
            issue.code == HEADLESS_RUNTIME_OBSERVATION_LIMIT_CODE
            and not is_closed_runtime_observation_limit_issue(issue)
        ):
            normalized.append(_invalid_collector_telemetry_issue())
            continue
        cap_shape = _cap_issue_shape(issue)
        code = _report_cap_code(issue.code, exact_cap_shape=cap_shape is not None)
        candidate = issue.model_copy(deep=True, update={"code": code})
        if cap_shape is None:
            normalized.append(candidate)
            continue
        candidate.details.pop(_CAP_CODE_VERSION_KEY, None)
        phase, recovery_class = cap_shape
        key = (candidate.code, phase, recovery_class, candidate.retryable)
        existing_index = cap_indexes.get(key)
        if existing_index is None:
            cap_indexes[key] = len(normalized)
            normalized.append(candidate)
            continue
        existing = normalized[existing_index]
        event_count = _bounded_sum(
            int(existing.details["event_count"]),
            int(candidate.details["event_count"]),
        )
        dropped = _bounded_sum(
            int(existing.details["dropped"]),
            int(candidate.details["dropped"]),
        )
        retained = min(
            _bounded_sum(
                int(existing.details["retained"]),
                int(candidate.details["retained"]),
            ),
            _MAX_COLLECTOR_COUNTER - dropped,
        )
        discovered = max(
            retained + dropped,
            _bounded_sum(
                int(existing.details["discovered"]),
                int(candidate.details["discovered"]),
            ),
        )
        existing.affected_count = dropped
        existing.details.update({
            "event_count": event_count,
            "discovered": discovered,
            "retained": retained,
            "dropped": dropped,
        })
        if existing.details.get("truncated") or candidate.details.get("truncated"):
            existing.details["truncated"] = True
            existing.details["truncated_candidates_lower_bound"] = min(
                dropped,
                _bounded_sum(
                    int(existing.details.get("truncated_candidates_lower_bound", 0)),
                    int(candidate.details.get("truncated_candidates_lower_bound", 0)),
                ),
            )
            existing.details["truncated_candidates_unknown"] = max(
                1,
                _bounded_sum(
                    int(existing.details.get("truncated_candidates_unknown", 0)),
                    int(candidate.details.get("truncated_candidates_unknown", 0)),
                ),
            )
    return normalized


def normalize_report_completeness(report: Report) -> None:
    """Canonicalize collector completeness evidence in place at an output boundary."""
    report.completeness.issues = normalize_report_completeness_issues(
        report.completeness.issues
    )


def finalize_report(
    report: Report,
    *,
    provision_join_context: bool = True,
    canonical_decision_dual_run: CanonicalDecisionAdapterDualRunRequestV1 | None = None,
) -> ReportFinalizationResult:
    """Apply canonical additive annotations in place and mark the snapshot as finalized.

    The operation is deliberately idempotent.  Re-running it for a resumed report or immediately
    before export reproduces the same metadata, join references, and marker; it never changes
    finding/asset/correlation/cluster membership or raw finding scores. Equivalent exact collector
    completeness rows may be canonicalized and consolidated without dropping affected counts.
    External conversion can disable join provisioning because its input is not trusted persisted
    state.
    """
    ensure_correlation_quality_marker(report)
    normalize_report_completeness(report)
    vendor_findings = 0
    for finding in report.findings:
        metadata = finding.metadata if isinstance(finding.metadata, dict) else {}
        for key in _CLASSIFIER_METADATA_KEYS:
            metadata.pop(key, None)
        finding.metadata = metadata
        try:
            vendor = classify_vendor_file(finding.evidence.file_url or "")
        except Exception:
            vendor = None
        if vendor:
            metadata["third_party_file"] = vendor
            vendor_findings += 1

    likely_false_positives = annotate_false_positives(report)
    download_count = annotate_download_surfaces(report)
    effective_adjustments = sum(apply_effective_triage(finding) for finding in report.findings)
    if provision_join_context:
        provision_dashboard_join_context(report)
    else:
        # This mode is used only for external presentation conversion. Excluded Pydantic fields can
        # still be supplied in untrusted input, so they must be discarded rather than mistaken for
        # FindingStore-issued trusted state.
        report.dashboard_join_context = None
        for finding in report.findings:
            finding.dashboard_join_context = None
    canonical = dashboard_join_references(report) is not None
    config = report.config if isinstance(report.config, dict) else {}
    config[FINALIZATION_CONFIG_KEY] = {
        "state": "canonical" if canonical else "presentation_only",
        "revision": FINALIZATION_REVISION,
    }
    report.config = config
    dual_run_result = None
    if canonical_decision_dual_run is not None:
        from bundleInspector.core.canonical_decision_adapter_dual_run import (
            build_canonical_decision_adapter_dual_run,
        )

        dual_run_result = build_canonical_decision_adapter_dual_run(
            canonical_decision_dual_run
        )
    return ReportFinalizationResult(
        vendor_findings=vendor_findings,
        likely_false_positives=likely_false_positives,
        download_surfaces=download_count,
        effective_adjustments=effective_adjustments,
        canonical_decision_dual_run=dual_run_result,
    )


def is_canonical_report(report: Report) -> bool:
    marker = report.config.get(FINALIZATION_CONFIG_KEY)
    return (
        isinstance(marker, dict)
        and marker
        == {
            "state": "canonical",
            "revision": FINALIZATION_REVISION,
        }
        and dashboard_join_references(report) is not None
    )


def finalize_report_for_output(report: Report) -> ReportFinalizationResult:
    """Refresh annotations without minting references for a presentation-only snapshot."""
    preserve_join_context = is_canonical_report(report)
    return finalize_report(report, provision_join_context=preserve_join_context)


def mark_report_presentation_only(
    report: Report,
    *,
    reason: Literal["persistence_failed", "mcp_publication_unavailable"],
) -> ReportFinalizationResult:
    """Remove join authority and append one fixed, idempotent publication-loss issue."""
    if reason == "persistence_failed":
        code = REPORT_PERSISTENCE_FAILED_CODE
        message = REPORT_PERSISTENCE_FAILED_MESSAGE
        retryable = True
    else:
        code = REPORT_MCP_PUBLICATION_UNAVAILABLE_CODE
        message = REPORT_MCP_PUBLICATION_UNAVAILABLE_MESSAGE
        retryable = False

    result = finalize_report(report, provision_join_context=False)
    publication_codes = {
        REPORT_PERSISTENCE_FAILED_CODE,
        REPORT_MCP_PUBLICATION_UNAVAILABLE_CODE,
    }
    report.completeness.issues = [
        issue for issue in report.completeness.issues if issue.code not in publication_codes
    ]
    report.completeness.issues.append(
        CompletenessIssue(
            code=code,
            stage="report",
            message=message,
            retryable=retryable,
            affected_count=1,
            details={},
        )
    )
    if report.completeness.status is CompletenessStatus.COMPLETE:
        report.completeness.status = CompletenessStatus.PARTIAL
    return result
