"""Canonical, non-destructive report finalization shared by every scan mode.

Detection and correlation are already complete when this function runs. It adds canonical
presentation metadata and provisions the persisted random dashboard/MCP join context before storage.
Keeping that work in one idempotent function makes the returned report, persisted MCP snapshot, and
dashboard describe the same findings without changing detector output or dropping records.
"""

from __future__ import annotations

import re
import warnings
from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, Literal, cast

from bundleInspector.core.completeness_limits import (
    HEADLESS_RUNTIME_OBSERVATION_LIMIT_CODE,
    HEADLESS_RUNTIME_OBSERVATION_LIMIT_MESSAGE,
    MAX_COMPLETENESS_COUNTER,
    MAX_COMPLETENESS_STATUS_CODES,
    MAX_HEADLESS_RUNTIME_REQUEST_OBSERVATIONS,
    MAX_HEADLESS_RUNTIME_WEBSOCKET_OBSERVATIONS,
)
from bundleInspector.core.completeness_semantics import IMPLIED_RELATION_PASSES
from bundleInspector.core.correlation_quality import ensure_correlation_quality_marker
from bundleInspector.core.download_surface import annotate_download_surfaces
from bundleInspector.core.fp_annotate import annotate_false_positives
from bundleInspector.core.report_context import (
    dashboard_join_references,
    provision_dashboard_join_context,
    supports_streamed_join_provisioning,
)
from bundleInspector.core.triage import apply_effective_triage
from bundleInspector.core.vendor import classify_vendor_file
from bundleInspector.correlator.graph import CorrelationGraph
from bundleInspector.storage.models import CompletenessIssue, CompletenessStatus, Finding, Report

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
# Coverage loss of a multi-target scan's merged report (F01 §9.5): one target's sub-job failed,
# or its input could not be scanned at all. Each issue names its target in `details.target_id`.
MULTI_TARGET_TARGET_FAILED_CODE = "multi_target_target_failed"
MULTI_TARGET_TARGET_BLOCKED_CODE = "multi_target_target_blocked"
MULTI_TARGET_ISSUE_CODES = frozenset({
    MULTI_TARGET_TARGET_FAILED_CODE,
    MULTI_TARGET_TARGET_BLOCKED_CODE,
})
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
    "headless_response_body_admission_cap",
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
# A multi-target merge stamps every sub-job issue with the target it came from (F01 §9.5). The
# exact producer shapes below accept that one extra key, and issues of different targets never
# consolidate into one row.
TARGET_ID_DETAIL_KEY = "target_id"
_TARGET_ID_RE = re.compile(r"t-[0-9a-f]{12}\Z")

# OUT-01: raw-value retention is a deliberate product decision (2026-11-20); the legacy masking
# options stay accepted for configuration compatibility but must never be silently ignored.
LEGACY_MASKING_WARNING_PREFIX = "Legacy masking options are no longer supported"
_DEFAULT_SECRET_VISIBLE_CHARS = 4


def _has_legacy_field_mask(finding: Finding) -> bool:
    metadata = finding.metadata if isinstance(finding.metadata, dict) else {}
    masked_fields = metadata.get("masked_fields")
    return isinstance(masked_fields, dict) and bool(masked_fields)


def legacy_masking_options(
    report: Report,
    findings: Iterable[Finding] | None = None,
) -> tuple[str, ...]:
    """Return the ignored legacy masking options that apply to ``report``.

    Configuration options come from the report's embedded ``rules`` settings, so every scan mode
    and every stored-report render derives the same answer. Custom-rule field masks
    (``extract.fields.<name>.mask``) are evidenced by the ``masked_fields`` metadata that the custom
    rule engine attaches to the findings it produced; ``findings`` defaults to ``report.findings``
    and is scanned only when the report was produced with a custom rules file.
    """
    config = report.config if isinstance(report.config, dict) else {}
    rules = config.get("rules")
    if not isinstance(rules, dict):
        return ()
    options: list[str] = []
    if rules.get("mask_secrets") is True:
        options.append("rules.mask_secrets=true")
    visible_chars = rules.get("secret_visible_chars")
    if (
        isinstance(visible_chars, int)
        and not isinstance(visible_chars, bool)
        and visible_chars != _DEFAULT_SECRET_VISIBLE_CHARS
    ):
        options.append(f"rules.secret_visible_chars={visible_chars}")
    if rules.get("custom_rules_file"):
        rows = report.findings if findings is None else findings
        masked = sum(1 for finding in rows if _has_legacy_field_mask(finding))
        if masked:
            options.append(f"custom-rule extract.fields.*.mask on {masked} finding(s)")
    return tuple(options)


def legacy_masking_warning(options: Iterable[str]) -> str:
    """Render the single report/console warning for ignored legacy masking options."""
    return (
        f"{LEGACY_MASKING_WARNING_PREFIX} and were ignored ({', '.join(options)}): reports contain "
        "original values; do not upload SARIF/JSON/HTML to shared systems without review"
    )


def apply_legacy_masking_warning(
    report: Report,
    findings: Iterable[Finding] | None = None,
) -> str | None:
    """Idempotently keep exactly one current legacy-masking entry in ``report.warnings``.

    Returns the warning text when any legacy masking option applies, else ``None``. A stale entry
    from an earlier finalization is replaced, so re-finalizing never duplicates the warning.
    """
    options = legacy_masking_options(report, findings)
    warning = legacy_masking_warning(options) if options else None
    retained = [
        entry for entry in report.warnings
        if not (isinstance(entry, str) and entry.startswith(LEGACY_MASKING_WARNING_PREFIX))
    ]
    if warning is not None:
        retained.append(warning)
    if retained != report.warnings:
        report.warnings = retained
    return warning


class LegacyMaskingOptionWarning(UserWarning):
    """A reporter was constructed with a legacy masking option, which has no effect (OUT-01)."""


def reporter_legacy_masking_options(
    reporter: str, mask_secrets: object, secret_visible_chars: object,
) -> tuple[str, ...]:
    """Return the ignored legacy masking arguments of one direct reporter construction.

    A truthy ``mask_secrets`` requests masking; any ``secret_visible_chars`` other than the integer
    default (including a non-integer value) is a masking setting too. Both are ignored by every
    reporter, so neither may pass silently (the configuration path is covered by
    :func:`legacy_masking_options`).
    """
    arguments: list[str] = []
    if mask_secrets:
        arguments.append(f"mask_secrets={mask_secrets!r}")
    if not (
        type(secret_visible_chars) is int
        and secret_visible_chars == _DEFAULT_SECRET_VISIBLE_CHARS
    ):
        arguments.append(f"secret_visible_chars={secret_visible_chars!r}")
    return (f"{reporter}({', '.join(arguments)})",) if arguments else ()


def warn_reporter_legacy_masking_options(
    reporter: str, mask_secrets: object, secret_visible_chars: object, *, stacklevel: int = 3,
) -> None:
    """Emit one :class:`LegacyMaskingOptionWarning` for ignored reporter masking arguments.

    The text is the OUT-01 report/console warning. Reporter output and the reporter's attributes
    stay unchanged; ``stacklevel`` defaults to the caller of the reporter's ``__init__``.
    """
    options = reporter_legacy_masking_options(reporter, mask_secrets, secret_visible_chars)
    if options:
        warnings.warn(
            legacy_masking_warning(options), LegacyMaskingOptionWarning, stacklevel=stacklevel,
        )


# CMP-02: caps of IMPLIED_RELATION_PASSES (see core.completeness_semantics) are not lost
# correlation coverage. The graph telemetry still records them exactly; only the completeness
# projection below excludes them.
_TRUNCATION_COUNTERS = (
    "truncated_candidates",
    "truncated_candidates_lower_bound",
    "truncated_candidates_unknown",
)


def _graph_counter(source: object, name: str) -> int:
    value = source.get(name, 0) if isinstance(source, dict) else 0
    return value if isinstance(value, int) and not isinstance(value, bool) and value > 0 else 0


def correlation_graph_completeness_issue(
    graph: CorrelationGraph,
) -> CompletenessIssue | None:
    """Project deterministic correlation-cap telemetry into one canonical issue.

    Caps of :data:`IMPLIED_RELATION_PASSES` are excluded: they never produce the issue on their own
    and their exact per-pass truncation counts are subtracted from the reported totals.
    """
    telemetry = graph.telemetry
    capped_passes = telemetry.get("capped_passes", {})
    if not isinstance(capped_passes, dict) or not capped_passes:
        return None
    reported = {
        name: count for name, count in capped_passes.items()
        if name not in IMPLIED_RELATION_PASSES
    }
    if not reported:
        return None
    totals = {name: int(telemetry.get(name, 0)) for name in _TRUNCATION_COUNTERS}
    if len(reported) != len(capped_passes):
        passes = telemetry.get("passes", {})
        for implied in sorted(IMPLIED_RELATION_PASSES.intersection(capped_passes)):
            stats = passes.get(implied) if isinstance(passes, dict) else None
            deltas = {name: _graph_counter(stats, name) for name in _TRUNCATION_COUNTERS}
            # Subtract only self-consistent per-pass counts that fit inside the totals; missing or
            # inconsistent stats leave the full (over-reported, never under-reported) totals.
            if (
                deltas["truncated_candidates"] + deltas["truncated_candidates_unknown"]
                == deltas["truncated_candidates_lower_bound"]
                and all(deltas[name] <= totals[name] for name in _TRUNCATION_COUNTERS)
            ):
                for name in _TRUNCATION_COUNTERS:
                    totals[name] -= deltas[name]
    return CompletenessIssue(
        code="correlation_graph_truncated",
        stage="correlate",
        message="Correlation analysis reached one or more deterministic graph caps",
        affected_count=totals["truncated_candidates_lower_bound"],
        details={
            "capped_passes": dict(sorted(reported.items())),
            "truncated_candidates": totals["truncated_candidates"],
            "truncated_candidates_lower_bound": totals["truncated_candidates_lower_bound"],
            "truncated_candidates_unknown": totals["truncated_candidates_unknown"],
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
    TARGET_ID_DETAIL_KEY,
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


def _detail_target_id(details: dict[str, Any]) -> tuple[bool, str | None]:
    """``(valid, target id)`` of the optional ``details.target_id`` a multi-target merge adds."""
    if TARGET_ID_DETAIL_KEY not in details:
        return True, None
    value = details[TARGET_ID_DETAIL_KEY]
    if isinstance(value, str) and _TARGET_ID_RE.fullmatch(value):
        return True, value
    return False, None


def _producer_detail_keys(details: dict[str, Any]) -> set[str]:
    """The detail keys a collector producer wrote: all but a merge-stamped target id."""
    return set(details) - {TARGET_ID_DETAIL_KEY}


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
        and _detail_target_id(details)[0]
        and _producer_detail_keys(details) == _RUNTIME_OBSERVATION_LIMIT_DETAIL_KEYS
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
    target_valid, target_id = _detail_target_id(details)
    if (
        issue.stage != "crawl"
        or issue.retryable
        or phase not in _COLLECTOR_PHASES
        or affected is None
        or affected == 0
        or not target_valid
    ):
        return None
    producer_keys = _producer_detail_keys(details)

    current_message = (
        f"Crawl phase {phase!r} lost coverage because one or more requests "
        "were terminally rejected"
    )
    statuses: list[int]
    if producer_keys == {"phase", "failure_count", "status_codes"}:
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
    elif producer_keys == {"phase", "reason"}:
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
    projected_details: dict[str, Any] = {
        "phase": phase,
        "failure_count": affected,
        "status_codes": sorted(set(statuses)),
    }
    if target_id is not None:
        projected_details[TARGET_ID_DETAIL_KEY] = target_id
    return CompletenessIssue(
        code=code or "collector_telemetry_invalid",
        stage="crawl",
        message=current_message,
        retryable=False,
        affected_count=affected,
        details=projected_details,
    )


def normalize_collector_terminal_issues(
    issues: Iterable[CompletenessIssue],
) -> list[CompletenessIssue]:
    """Canonicalize exact terminal producer shapes and merge privacy-preserving fan-in."""
    normalized: list[CompletenessIssue] = []
    terminal_indexes: dict[tuple[str, str, str], int] = {}
    for issue in issues:
        candidate = _terminal_issue_projection(issue)
        if candidate is None:
            normalized.append(issue.model_copy(deep=True))
            continue
        phase = str(candidate.details["phase"])
        key = (candidate.code, phase, str(candidate.details.get(TARGET_ID_DETAIL_KEY, "")))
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
        or not _detail_target_id(details)[0]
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
    cap_indexes: dict[tuple[str, str, str, bool, str], int] = {}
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
        key = (
            candidate.code,
            phase,
            recovery_class,
            candidate.retryable,
            str(candidate.details.get(TARGET_ID_DETAIL_KEY, "")),
        )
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


def _annotate_vendor_finding(finding: Finding) -> int:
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
        return 1
    return 0


@dataclass(slots=True)
class _FindingAnnotationRow:
    # These existing heuristics consume only a findings iterable. This bounded
    # adapter avoids constructing report state or join context for each row.
    findings: tuple[Finding, ...]


def _finalize_finding_annotations(finding: Finding) -> tuple[int, int, int, int]:
    vendor_count = _annotate_vendor_finding(finding)
    row = cast(Report, _FindingAnnotationRow((finding,)))
    return (
        vendor_count,
        annotate_false_positives(row),
        annotate_download_surfaces(row),
        int(apply_effective_triage(finding)),
    )


def _mark_report_finalized(report: Report, *, canonical: bool) -> None:
    config = report.config if isinstance(report.config, dict) else {}
    config[FINALIZATION_CONFIG_KEY] = {
        "state": "canonical" if canonical else "presentation_only",
        "revision": FINALIZATION_REVISION,
    }
    report.config = config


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
    apply_legacy_masking_warning(report)
    vendor_findings = 0
    for finding in report.findings:
        vendor_findings += _annotate_vendor_finding(finding)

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
    _mark_report_finalized(report, canonical=canonical)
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


_JOURNAL_FINALIZATION_HOOKS = {
    name: globals()[name]
    for name in (
        "ensure_correlation_quality_marker", "normalize_report_completeness",
        "normalize_report_completeness_issues", "normalize_collector_terminal_issues",
        "_annotate_vendor_finding", "_finalize_finding_annotations", "_mark_report_finalized",
        "classify_vendor_file", "annotate_false_positives", "annotate_download_surfaces",
        "apply_effective_triage", "provision_dashboard_join_context", "dashboard_join_references",
        "finalize_report", "finalize_report_for_output", "supports_streamed_join_provisioning",
    )
}
_NATIVE_COMPUTE_SUMMARY = Report.compute_summary


def supports_journal_report_finalization() -> bool:
    """Use streamed finalization only while its shared native hooks remain unchanged."""
    return (
        all(globals().get(name) is expected for name, expected in _JOURNAL_FINALIZATION_HOOKS.items())
        and Report.compute_summary is _NATIVE_COMPUTE_SUMMARY
        and supports_streamed_join_provisioning()
    )
