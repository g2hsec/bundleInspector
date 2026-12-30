"""Coverage-loss versus analysis-note semantics for report completeness issues (CMP-01..03).

``AnalysisCompleteness.status`` keeps its contract: any recorded issue makes a report ``partial``.
That status cannot tell a user whether findings may be missing. This module adds an additive,
presentation-level classification of every :class:`CompletenessIssue`:

* ``analysis_note`` -- the issue records uncertainty or a bounded sample while every affected item
  is still surfaced, so it does not mean lost coverage;
* ``coverage_loss`` -- items may be missing from every output (caps/budgets that drop items, parse
  failures, collector terminal/retryable failures, download/resume/sourcemap failures, ...).

Classification is fail-safe: an issue is a note only when one of the rules below proves it.

1. A detector-event issue whose details carry ``coverage_preserved: True``. Detectors set this key
   on an ``analysis_incomplete`` event only when every affected site is still surfaced (for
   example as a lane-B request-site candidate or a lane-C literal clue).
2. A detector-event issue whose ``(component, reason)`` is in :data:`PRECISION_NOTE_REASONS`. Each
   entry was verified against the producing code; the justification is kept next to the entry.
   Reasons of detectors that erase sites when they record uncertainty (for example the endpoint
   provenance walk, the public-config source-binding caps that make several detectors return no
   findings, taint abstentions) are deliberately absent: without ``coverage_preserved`` they are
   coverage loss.
3. A ``correlation_graph_truncated`` issue whose only capped pass is the same-file clique pass.
   That clique is fully implied by file grouping (CMP-02); the completeness projection
   (``core.report_finalizer.correlation_graph_completeness_issue``) no longer reports it, and this
   rule keeps reports produced before that change from claiming lost coverage.
4. The per-asset aggregate ``asset_analysis_incomplete`` when its producer flagged it
   ``coverage_preserved`` because every event behind it is itself an analysis note.
5. A report-level issue whose code is in :data:`NOTE_CODES` (each verified against its producer).

Everything else, including any unknown code, is coverage loss.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from typing import Any, Final, Literal

from bundleInspector.core.informational_events import (
    CONFIDENCE_THRESHOLD_COMPONENT as _CONFIDENCE_THRESHOLD_COMPONENT,
)
from bundleInspector.core.informational_events import (
    CONFIDENCE_THRESHOLD_REASON as _CONFIDENCE_THRESHOLD_REASON,
)
from bundleInspector.storage.models import (
    AnalysisCompleteness,
    CompletenessIssue,
    CompletenessStatus,
)

CoverageClass = Literal["coverage_loss", "analysis_note"]
CoverageState = Literal["complete", "loss"]

COVERAGE_LOSS: Final[CoverageClass] = "coverage_loss"
ANALYSIS_NOTE: Final[CoverageClass] = "analysis_note"

COVERAGE_PRESERVED_KEY: Final = "coverage_preserved"
CORRELATION_TRUNCATED_CODE: Final = "correlation_graph_truncated"
# Correlation passes whose cap only omits relations that a grouping every consumer can recompute
# already implies (the same-file pass relates every pair of findings of one file; its 50-pair
# sample is a presentation bound, not lost correlation coverage).
IMPLIED_RELATION_PASSES: Final[frozenset[str]] = frozenset({"_add_same_file_edges"})

# Issue codes whose details are one promoted detector/analyzer ``analysis_incomplete`` event
# (``component`` + ``reason``), see the ``_promote_analysis_events`` producers.
DETECTOR_EVENT_CODES: Final[frozenset[str]] = frozenset({
    "rule_analysis_incomplete",
    "custom_rule_analysis_incomplete",
    "virtual_source_analysis_incomplete",
    "finding_enrichment_failed",
})
# The event of a script whose text alone was analyzed (``parser.text_mode``), and its issue code.
TEXT_ANALYSIS_COMPONENT: Final = "text_analysis"
TEXT_ANALYSIS_CODE: Final = "asset_analyzed_as_text"
_TEXT_ANALYSIS_CAUSES: Final[Mapping[str, str]] = {
    "memory_limit": "its full analysis reached the memory limit",
    "time_limit": "its full analysis reached the time limit",
    "worker_lost": "its worker process ended during the full analysis",
    "input_size": "its full analysis needs more memory than the limit allows",
}


def analysis_event_issue(event: Mapping[str, Any]) -> tuple[str, str]:
    """The issue code and message that every producer promotes an ``analysis_incomplete`` event to."""
    component = str(event.get("component", "rule"))
    reason = str(event.get("reason", "analysis_cap"))
    if component == "asset_enrichment":
        return "finding_enrichment_failed", "Finding source metadata could not be fully enriched"
    if component == "intermediate_representation":
        return "ir_truncated", "Intermediate representation was truncated by an analysis cap"
    if component == TEXT_ANALYSIS_COMPONENT:
        cause = _TEXT_ANALYSIS_CAUSES.get(reason, reason)
        return TEXT_ANALYSIS_CODE, (
            f"A JavaScript file was analyzed as text only: {cause}. "
            "Secrets, URLs and paths in its strings are reported, requests and data flows are not"
        )
    if component.startswith("custom_rule"):
        code = "custom_rule_analysis_incomplete"
    elif component.startswith("virtual_source"):
        code = "virtual_source_analysis_incomplete"
    else:
        code = "rule_analysis_incomplete"
    return code, f"Rule analysis was incomplete ({component}: {reason})"


# Aggregate per-asset issue ("A JavaScript asset was not fully analyzed"). It carries no event of
# its own and may stand for parser errors or IR truncation, so it is coverage loss unless its
# producer flags ``coverage_preserved`` -- a producer may do so only when every contribution behind
# the aggregate is itself an analysis note. (The local legacy, local isolated and remote producers
# must adopt the flag together to keep their completeness parity.)
ASSET_AGGREGATE_CODE: Final = "asset_analysis_incomplete"

# The rule engine's record of the findings the configured `rules.min_confidence` removed (R3-06):
# an informational event (``core.informational_events``), never a status or verdict input.
CONFIDENCE_THRESHOLD_COMPONENT: Final = _CONFIDENCE_THRESHOLD_COMPONENT
CONFIDENCE_THRESHOLD_REASON: Final = _CONFIDENCE_THRESHOLD_REASON
# Lanes a threshold note counts: A = authenticated requests (`api_endpoint`, `websocket_url`),
# B = unverified request-site candidates, C = HTTP location clues, `other` = every other finding.
THRESHOLD_LANES: Final[tuple[str, ...]] = ("lane_a", "lane_b", "lane_c", "other")

# (component, reason) -> why the issue is an analysis note, not lost coverage.
PRECISION_NOTE_REASONS: Final[Mapping[tuple[str, str], str]] = {
    ("asset_enrichment", "failed"): (
        "core.asset_analyzer secures the extracted findings before enrichment; a failure while "
        "annotating metadata or applying line/source maps only degrades that metadata and never "
        "discards the findings"
    ),
    ("virtual_source_enrichment", "failed"): (
        "core.asset_analyzer returns every finding of the sourcesContent virtual source even when "
        "best-effort metadata annotation fails"
    ),
    ("virtual_source_provenance", "occurrence_cap"): (
        "the finding is kept; only its displayed source_occurrences sample is bounded while "
        "source_occurrences_total keeps the exact occurrence count"
    ),
    ("endpoint_detector", "request_reconstruction_budget_exhausted"): (
        "rules.detectors.endpoints.EndpointDetector._attach_request_reconstruction records it for "
        "a finding that is still published with its request_contract method, URL, headers and "
        "body kind and shape; only restored values beyond the per-request allowance (the "
        "request_reconstruction values and the body raw_preview) stay named placeholders or absent"
    ),
    ("endpoint_detector", "request_reconstruction_component_failed"): (
        "rules.request_reconstruction.RequestSite._guard replaces one request component it could "
        "not build with its fallback; the finding and its request_contract are still published"
    ),
    (CONFIDENCE_THRESHOLD_COMPONENT, CONFIDENCE_THRESHOLD_REASON): (
        "rules.engine.RuleEngine._apply_confidence_threshold removes only findings below the "
        "user's configured rules.min_confidence, on purpose; the event counts every removed "
        "finding per rule, category and lane, and the analysis itself lost nothing"
    ),
}


# A pipeline checkpoint that could not be stored (core.orchestrator, cli). The run continues on the
# same in-memory state and reports every item; only a later resume repeats work.
CHECKPOINT_PERSISTENCE_FAILED_CODE: Final = "checkpoint_persistence_failed"
# A native HTML / SARIF output whose disposable index exceeded its byte limit; the ordinary renderer
# wrote that output (reporter.command_output, cli scan / analyze / publish / render).
OUTPUT_INDEX_LIMIT_CODE: Final = "report_output_index_limit"

# Report-level issue code -> why every finding is still reported.
NOTE_CODES: Final[Mapping[str, str]] = {
    "ast_persistence_skipped_large": "The parsed AST is available for analysis and is rebuilt on resume.",
    "first_party_limits_bypassed": (
        "core.collection_limits: first-party, in-scope assets were collected beyond the default "
        "size, redirect and pacing limits (crawler.first_party_unbounded); the note counts what "
        "those limits would otherwise have left out, and nothing was lost"
    ),
    "server_info_incomplete": (
        "core.server_info: identifying the servers lost something; every script was collected and "
        "analyzed as without it, and no finding depends on it"
    ),
    "report_file_metadata_elided": (
        "storage.analysis_finding_journal keeps every finding and records this only when another "
        "finding of the file in the same finding set carries the file-level metadata a record had no "
        "room for (otherwise: analysis_file_metadata_dropped, a loss)"
    ),
    CHECKPOINT_PERSISTENCE_FAILED_CODE: (
        "core.orchestrator (scan) and cli (local analyze) continue from their in-memory state when a "
        "checkpoint cannot be stored; every output is produced from that state, only resumability is lost"
    ),
    OUTPUT_INDEX_LIMIT_CODE: (
        "reporter.command_output (scan / analyze output) and cli publish / render: when a native HTML or "
        "SARIF output index exceeds its byte limit, the ordinary renderer writes the complete output of "
        "the same report; the issue exists only in that output, and nothing is left out of it"
    ),
}


def _field(item: object, name: str) -> Any:
    """Read one field from a model or from its JSON (mapping) form."""
    if isinstance(item, Mapping):
        return item.get(name)
    return getattr(item, name, None)


def _details(issue: CompletenessIssue | Mapping[str, Any]) -> Mapping[str, Any]:
    details = _field(issue, "details")
    return details if isinstance(details, Mapping) else {}


def coverage_class(issue: CompletenessIssue | Mapping[str, Any]) -> CoverageClass:
    """Classify one completeness issue (a model or its JSON dict) as loss or note."""
    code = _field(issue, "code")
    details = _details(issue)
    if code in DETECTOR_EVENT_CODES:
        if details.get(COVERAGE_PRESERVED_KEY) is True:
            return ANALYSIS_NOTE
        component = details.get("component")
        reason = details.get("reason")
        if (
            isinstance(component, str)
            and isinstance(reason, str)
            and (component, reason) in PRECISION_NOTE_REASONS
        ):
            return ANALYSIS_NOTE
        return COVERAGE_LOSS
    if code == ASSET_AGGREGATE_CODE:
        return ANALYSIS_NOTE if details.get(COVERAGE_PRESERVED_KEY) is True else COVERAGE_LOSS
    if code in NOTE_CODES:
        return ANALYSIS_NOTE
    if code == CORRELATION_TRUNCATED_CODE:
        capped = details.get("capped_passes")
        if isinstance(capped, Mapping) and capped and set(capped) <= IMPLIED_RELATION_PASSES:
            return ANALYSIS_NOTE
        return COVERAGE_LOSS
    return COVERAGE_LOSS


def finding_lane(finding: object) -> str:
    """The lane of :data:`THRESHOLD_LANES` a finding belongs to."""
    from bundleInspector.core.finding_semantics import (
        GRAPHQL_DOCUMENT_VALUE_TYPES,
        HTTP_LOCATION_CLUE_VALUE_TYPES,
        NETWORK_REQUEST_VALUE_TYPES,
        is_decoded_string_clue,
    )

    category = getattr(_field(finding, "category"), "value", _field(finding, "category"))
    value_type = _field(finding, "value_type")
    if category != "endpoint" or not isinstance(value_type, str):
        return "other"
    metadata = _field(finding, "metadata")
    if value_type == "base_url" or is_decoded_string_clue(metadata):
        # A decoded `code` payload's request keeps its own lane (F04 §9.2).
        return "lane_c"
    if value_type in NETWORK_REQUEST_VALUE_TYPES:
        return "lane_a"
    if value_type == "request_site_candidate":
        return "lane_b"
    if value_type in HTTP_LOCATION_CLUE_VALUE_TYPES or value_type in GRAPHQL_DOCUMENT_VALUE_TYPES:
        return "lane_c"
    return "other"


def _count_mapping(value: object) -> dict[str, int]:
    if not isinstance(value, Mapping):
        return {}
    return {
        str(key): count for key, count in value.items()
        if isinstance(count, int) and not isinstance(count, bool) and count > 0
    }


@dataclass(frozen=True, slots=True)
class ConfidenceThresholdSummary:
    """What ``rules.min_confidence`` removed across a report (its threshold notes, summed)."""

    min_confidence: tuple[str, ...]
    filtered_count: int
    issue_count: int
    by_lane: Mapping[str, int]
    by_category: Mapping[str, int]
    by_rule: Mapping[str, int]

    def to_dict(self) -> dict[str, Any]:
        return {
            "min_confidence": list(self.min_confidence),
            "filtered_count": self.filtered_count,
            "issue_count": self.issue_count,
            "by_lane": dict(self.by_lane),
            "by_category": dict(self.by_category),
            "by_rule": dict(self.by_rule),
        }

    def summary_text(self) -> str:
        """One-line, plain-text console summary."""
        lanes = " · ".join(
            f"{lane.replace('_', ' ')} {self.by_lane[lane]}" for lane in THRESHOLD_LANES
            if self.by_lane.get(lane)
        )
        threshold = "/".join(self.min_confidence) or "?"
        noun = "result" if self.filtered_count == 1 else "results"
        return (
            f"{self.filtered_count} {noun} below rules.min_confidence={threshold} not reported"
            + (f" ({lanes})" if lanes else "")
        )


def is_confidence_threshold_issue(issue: CompletenessIssue | Mapping[str, Any]) -> bool:
    """Whether a completeness issue is the rule engine's confidence-threshold note."""
    details = _details(issue)
    return (
        _field(issue, "code") == "rule_analysis_incomplete"
        and details.get("component") == CONFIDENCE_THRESHOLD_COMPONENT
        and details.get("reason") == CONFIDENCE_THRESHOLD_REASON
    )


def confidence_threshold_summary(
    completeness: AnalysisCompleteness | Mapping[str, Any],
) -> ConfidenceThresholdSummary | None:
    """Sum the confidence-threshold notes of a report, or None when it has none."""
    thresholds: set[str] = set()
    filtered = issues = 0
    by_lane: dict[str, int] = {}
    by_category: dict[str, int] = {}
    by_rule: dict[str, int] = {}
    for issue in _issues(completeness):
        if not is_confidence_threshold_issue(issue):
            continue
        details = _details(issue)
        count = details.get("filtered_count")
        if not isinstance(count, int) or isinstance(count, bool) or count <= 0:
            continue
        issues += 1
        filtered += count
        threshold = details.get("min_confidence")
        if isinstance(threshold, str) and threshold:
            thresholds.add(threshold)
        for target, key in (
            (by_lane, "filtered_by_lane"),
            (by_category, "filtered_by_category"),
            (by_rule, "filtered_by_rule"),
        ):
            for name, value in _count_mapping(details.get(key)).items():
                target[name] = target.get(name, 0) + value
    if not issues:
        return None
    return ConfidenceThresholdSummary(
        min_confidence=tuple(sorted(thresholds)),
        filtered_count=filtered,
        issue_count=issues,
        by_lane=dict(sorted(by_lane.items())),
        by_category=dict(sorted(by_category.items())),
        by_rule=dict(sorted(by_rule.items())),
    )


def merge_coverage_preserved(existing: Mapping[str, Any], incoming: Mapping[str, Any] | None) -> bool:
    """Return the combined ``coverage_preserved`` value of two merged occurrences of one issue.

    Coverage is preserved for a merged issue only when it is preserved for every occurrence.
    """
    return (
        existing.get(COVERAGE_PRESERVED_KEY) is True
        and incoming is not None
        and incoming.get(COVERAGE_PRESERVED_KEY) is True
    )


@dataclass(frozen=True, slots=True)
class CoverageSignal:
    """Additive coverage summary derived from an :class:`AnalysisCompleteness`."""

    state: CoverageState
    status: str
    loss_issue_count: int
    note_issue_count: int
    loss_codes: tuple[str, ...]
    note_codes: tuple[str, ...]
    issue_classes: tuple[CoverageClass, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "state": self.state,
            "status": self.status,
            "loss_issue_count": self.loss_issue_count,
            "note_issue_count": self.note_issue_count,
            "loss_codes": list(self.loss_codes),
            "note_codes": list(self.note_codes),
        }

    def summary_text(self) -> str:
        """One-line, plain-text console/report summary."""
        if self.state == "complete":
            if not self.note_issue_count:
                return "Coverage: complete"
            return (
                f"Coverage: complete · {self.note_issue_count} analysis "
                f"note{'s' if self.note_issue_count != 1 else ''}"
            )
        if self.loss_issue_count:
            return (
                f"Coverage loss: {self.loss_issue_count} "
                f"issue{'s' if self.loss_issue_count != 1 else ''} "
                f"({', '.join(self.loss_codes)})"
            )
        return f"Coverage loss: analysis status is {self.status}"


def _status_value(completeness: AnalysisCompleteness | Mapping[str, Any]) -> str:
    status = _field(completeness, "status")
    if isinstance(status, CompletenessStatus):
        return status.value
    return status if isinstance(status, str) and status else CompletenessStatus.COMPLETE.value


def _issues(
    completeness: AnalysisCompleteness | Mapping[str, Any],
) -> list[CompletenessIssue | Mapping[str, Any]]:
    issues = _field(completeness, "issues")
    if not isinstance(issues, Iterable) or isinstance(issues, (str, bytes, Mapping)):
        return []
    return [issue for issue in issues if isinstance(issue, (CompletenessIssue, Mapping))]


def coverage_signal(completeness: AnalysisCompleteness | Mapping[str, Any]) -> CoverageSignal:
    """Derive the additive coverage signal.

    Coverage is complete when no issue is coverage loss and the run itself finished: a ``failed``
    or ``cancelled`` status, or a ``partial`` status without any recorded issue, is coverage loss.
    """
    status = _status_value(completeness)
    issues = _issues(completeness)
    classes = tuple(coverage_class(issue) for issue in issues)
    loss_codes = sorted({
        str(_field(issue, "code")) for issue, kind in zip(issues, classes, strict=True)
        if kind == COVERAGE_LOSS
    })
    note_codes = sorted({
        str(_field(issue, "code")) for issue, kind in zip(issues, classes, strict=True)
        if kind == ANALYSIS_NOTE
    })
    loss_count = sum(1 for kind in classes if kind == COVERAGE_LOSS)
    note_count = len(classes) - loss_count
    finished = status == CompletenessStatus.COMPLETE.value or (
        status == CompletenessStatus.PARTIAL.value and bool(issues)
    )
    state: CoverageState = "complete" if finished and not loss_count else "loss"
    return CoverageSignal(
        state=state,
        status=status,
        loss_issue_count=loss_count,
        note_issue_count=note_count,
        loss_codes=tuple(loss_codes),
        note_codes=tuple(note_codes),
        issue_classes=classes,
    )
