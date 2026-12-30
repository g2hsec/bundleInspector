"""Merge the reports of a multi-target scan's per-target sub-jobs into one report (F01 §9).

Each target of a multi-target scan runs as its own sub-job through the unchanged single-target
pipeline (design B, F01 §5.2). This module turns the sub-jobs' reports into the one report the
scan returns:

* assets merge on ``(url, content_hash)``; ``target_ids`` is the union of the targets that loaded
  the asset and ``first_party_target_ids`` the targets for which it was first-party (§9.2);
* findings merge on :func:`core.finding_identity.finding_merge_key`; each keeps its first target's
  values and records what differs per target in ``metadata.target_contexts`` and
  ``metadata.target_scores`` (§9.3); identical ``absolute[]`` URL items union their
  ``target_ids``;
* correlations and clusters keep every sub-job's, renumbered ``"{target_id}:{id}"`` (§9.4);
* every sub-job completeness issue is stamped with ``details.target_id``, and a failed or blocked
  target adds a coverage-loss issue of its own (§9.5);
* the merged report is finalized, fitted into the projection budget (fairly per target, §9.6) and
  summarized (§9.7).

The result depends only on the plan's target order, never on the order in which sub-jobs
finished.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Final
from urllib.parse import urlsplit

from bundleInspector.core.correlation_quality import (
    CORRELATION_QUALITY_CONFIG_KEY,
    CORRELATION_QUALITY_REVISION,
    MAX_IJSON_INTEGER,
    correlation_quality_marker,
    ensure_correlation_quality_marker,
)
from bundleInspector.core.finding_identity import FindingMergeKey, finding_merge_key
from bundleInspector.core.informational_events import status_issues
from bundleInspector.core.report_budget import (
    FILE_METADATA_REF_KEY,
    file_level_metadata,
    fit_report_for_projection,
)
from bundleInspector.core.report_finalizer import (
    FINALIZATION_CONFIG_KEY,
    LEGACY_MASKING_WARNING_PREFIX,
    MULTI_TARGET_TARGET_BLOCKED_CODE,
    MULTI_TARGET_TARGET_FAILED_CODE,
    REPORT_MCP_PUBLICATION_UNAVAILABLE_CODE,
    REPORT_PERSISTENCE_FAILED_CODE,
    TARGET_ID_DETAIL_KEY,
    finalize_report,
    normalize_report_completeness,
)
from bundleInspector.core.resume_policy import RESUME_SIGNATURE_KEY
from bundleInspector.core.runtime_observation import (
    RUNTIME_OBSERVATION_CONFIG_KEY,
    RuntimeObservationState,
    mark_runtime_observation,
    runtime_observation_marker,
)
from bundleInspector.core.targets import MAX_FINAL_URLS, TargetPlan, TargetSpec, TargetStatus
from bundleInspector.storage.models import (
    AnalysisCompleteness,
    AssetProvenance,
    Cluster,
    CompletenessIssue,
    CompletenessStatus,
    Confidence,
    Correlation,
    Finding,
    JSAsset,
    Report,
    RiskTier,
    ScanTarget,
    ServerInfoReport,
    Severity,
)

MULTI_TARGET_CONFIG_KEY: Final = "multi_target"
# Per-target lists kept on a merged finding: at most this many entries, then `<name>_truncated`.
MAX_TARGET_CONTEXTS: Final = 64
# F-02 §13.2: an `absolute[]` list holds at most this many URL items; `absolute_total` counts all.
MAX_ABSOLUTE_URLS: Final = 16
# The finding metadata containers whose `absolute[]` URL items carry `target_ids` (F-02 / F-03).
_ABSOLUTE_URL_CONTAINERS: Final = (("request_reconstruction", "url"), ("url_resolution",))
# A sub-job's own report-storage outcome describes that sub-job, not the merged report, which is
# stored (and, if that fails, disclosed) by the multi-target run itself.
_SUB_JOB_STORAGE_CODES: Final = frozenset({
    REPORT_PERSISTENCE_FAILED_CODE,
    REPORT_MCP_PUBLICATION_UNAVAILABLE_CODE,
})
# The persisted correlation-quality counters (`core.correlation_quality`); a merge sums them.
_CORRELATION_COUNTERS: Final = (
    "candidate_attempts",
    "emitted",
    "duplicate_dropped",
    "truncated_candidates",
    "truncated_candidates_lower_bound",
    "truncated_candidates_unknown",
)
_SEVERITY_RANK: Final = {severity: rank for rank, severity in enumerate(Severity)}
_CONFIDENCE_RANK: Final = {confidence: rank for rank, confidence in enumerate(Confidence)}
_TIER_RANK: Final = {tier: rank for rank, tier in enumerate(RiskTier)}

# Called with the merged report and each target's final page URLs before the report is finalized.
# F-02 §13.2 resolves a relative endpoint against the page that ran its script; a script whose
# provenance records no document URL falls back to its target's final URLs through this hook.
PageUrlFallback = Callable[[Report, Mapping[str, tuple[str, ...]]], None]


@dataclass(frozen=True)
class SubJobOutcome:
    """What one target's sub-job produced: its report, or why it produced none."""

    status: TargetStatus
    report: Report | None = None
    sub_job_id: str | None = None
    status_reason: str | None = None
    started_at: datetime | None = None
    completed_at: datetime | None = None
    duration_seconds: float = 0.0


# `status_reason` of a target whose sub-job finished but collected nothing because its crawl failed.
COLLECTION_FAILED_REASON: Final = "collection_failed"


def report_target_status(report: Report) -> TargetStatus:
    """The status of the target whose sub-job produced ``report``.

    ``complete`` when its analysis is complete; ``failed`` when its crawl did not complete and
    collected nothing (an unreachable target: nothing of it was scanned); else ``partial``.
    """
    completeness = report.completeness
    issues = status_issues(completeness.issues)
    if completeness.status == CompletenessStatus.COMPLETE and not issues:
        return "complete"
    if not report.assets and any(issue.stage == "crawl" for issue in issues):
        return "failed"
    return "partial"


def _is_http_url(value: object) -> bool:
    if not isinstance(value, str) or not value:
        return False
    try:
        parsed = urlsplit(value)
    except ValueError:
        return False
    return parsed.scheme.lower() in {"http", "https"} and bool(parsed.netloc)


def _page_url(load_context: str, initiator: str) -> str:
    # F-02 §13.2: the document URL is the load context, else the initiator.
    return load_context or initiator


def target_final_urls(spec: TargetSpec, report: Report) -> list[str]:
    """The page URLs ``spec``'s sub-job actually reached (D2): document URLs, never scripts.

    They are the http(s) load contexts (else initiators) of the report's assets and of their
    provenance. Entries that were reached come first in entry order, then the rest sorted; at
    most ``MAX_FINAL_URLS``.
    """
    observed: set[str] = set()
    for asset in report.assets:
        pages = [_page_url(asset.load_context, asset.initiator)]
        pages.extend(_page_url(item.load_context, item.initiator) for item in asset.provenance)
        observed.update(page for page in pages if _is_http_url(page))
    # A dynamic import's initiator is the importing script; a script URL is never a page.
    observed.difference_update(asset.url for asset in report.assets)
    entries = [url for url in dict.fromkeys(spec.entry_urls) if url in observed]
    rest = sorted(observed.difference(entries))
    return [*entries, *rest][:MAX_FINAL_URLS]


def _provenance_key(item: AssetProvenance) -> tuple[str, str, str, str, str]:
    return (
        item.url,
        item.initiator,
        item.load_context,
        item.method.value,
        json.dumps(item.model_dump(mode="json"), sort_keys=True, separators=(",", ":")),
    )


def _union_provenance(
    current: Iterable[AssetProvenance], incoming: Iterable[AssetProvenance],
) -> list[AssetProvenance]:
    unique: dict[tuple[str, str, str, str, str], AssetProvenance] = {}
    for item in (*current, *incoming):
        unique.setdefault(_provenance_key(item), item.model_copy(deep=True))
    return [unique[key] for key in sorted(unique)]


def _derived_id(target_id: str, original: str) -> str:
    """A portable id for an object whose original id another target already uses."""
    return f"{target_id}-{hashlib.sha256(original.encode('utf-8', 'surrogatepass')).hexdigest()[:32]}"


def _higher(rank: Mapping[Any, int], current: Any, incoming: Any) -> Any:
    """The higher of two ranked values (rank 0 is the highest); ``None`` ranks lowest."""
    if incoming is None:
        return current
    if current is None:
        return incoming
    return incoming if rank.get(incoming, len(rank)) < rank.get(current, len(rank)) else current


def _absolute_item_identity(item: Mapping[str, Any]) -> str:
    return json.dumps(
        {key: value for key, value in item.items() if key != "target_ids"},
        sort_keys=True, separators=(",", ":"), default=str,
    )


def _absolute_container(metadata: Mapping[str, Any], path: tuple[str, ...]) -> dict[str, Any] | None:
    value: Any = metadata
    for name in path:
        value = value.get(name) if isinstance(value, dict) else None
    if isinstance(value, dict) and isinstance(value.get("absolute"), list):
        return value
    return None


def _item_targets(item: Mapping[str, Any]) -> set[str]:
    value = item.get("target_ids")
    return {entry for entry in value if isinstance(entry, str)} if isinstance(value, list) else set()


def _stamp_absolute_targets(metadata: Mapping[str, Any], target_id: str) -> None:
    """Record ``target_id`` on every ``absolute[]`` URL item of one target's finding copy."""
    for path in _ABSOLUTE_URL_CONTAINERS:
        container = _absolute_container(metadata, path)
        if container is None:
            continue
        for item in container["absolute"]:
            if isinstance(item, dict):
                item["target_ids"] = sorted({*_item_targets(item), target_id})


def _merge_absolute_targets(merged: Mapping[str, Any], incoming: Mapping[str, Any]) -> None:
    """Union identical ``absolute[]`` items' ``target_ids``; append new items up to the cap.

    ``absolute_total`` stays at least every distinct item seen and at least either side's own
    total (each side may already have counted items over the cap).
    """
    for path in _ABSOLUTE_URL_CONTAINERS:
        base = _absolute_container(merged, path)
        other = _absolute_container(incoming, path)
        if base is None or other is None:
            continue
        items: list[Any] = base["absolute"]
        by_identity = {
            _absolute_item_identity(item): item for item in items if isinstance(item, dict)
        }
        for item in other["absolute"]:
            if not isinstance(item, dict):
                continue
            identity = _absolute_item_identity(item)
            existing = by_identity.get(identity)
            if existing is not None:
                existing["target_ids"] = sorted(_item_targets(existing) | _item_targets(item))
                continue
            by_identity[identity] = item
            if len(items) < MAX_ABSOLUTE_URLS:
                items.append(item)
        totals = [
            value for value in (base.get("absolute_total"), other.get("absolute_total"))
            if isinstance(value, int) and not isinstance(value, bool)
        ]
        if "absolute_total" in base or totals:
            base["absolute_total"] = max([*totals, len(by_identity)])


@dataclass
class _MergedFinding:
    finding: Finding
    contexts: list[dict[str, Any]] = field(default_factory=list)
    scores: list[dict[str, Any]] = field(default_factory=list)
    additional_cluster_ids: list[str] = field(default_factory=list)

    def has_target(self, target_id: str) -> bool:
        return any(context["target_id"] == target_id for context in self.contexts)


def _asset_lookup(report: Report) -> tuple[dict[tuple[str, str], JSAsset], dict[str, JSAsset]]:
    by_identity: dict[tuple[str, str], JSAsset] = {}
    by_url: dict[str, JSAsset] = {}
    for asset in report.assets:
        by_identity.setdefault((asset.url, asset.content_hash), asset)
        if asset.normalized_hash:
            by_identity.setdefault((asset.url, asset.normalized_hash), asset)
        by_url.setdefault(asset.url, asset)
    return by_identity, by_url


def _score(target_id: str, finding: Finding) -> dict[str, Any]:
    return {
        "target_id": target_id,
        "severity": finding.severity.value,
        "confidence": finding.confidence.value,
        "risk_tier": finding.risk_tier.value if finding.risk_tier is not None else None,
        "risk_score": finding.risk_score,
    }


def _bounded(entries: list[dict[str, Any]], name: str, metadata: dict[str, Any]) -> None:
    metadata[name] = [dict(entry) for entry in entries[:MAX_TARGET_CONTEXTS]]
    if len(entries) > MAX_TARGET_CONTEXTS:
        metadata[f"{name}_truncated"] = True


class _ReportMerger:
    """Accumulates sub-job reports in plan order."""

    def __init__(self) -> None:
        self.assets: list[JSAsset] = []
        self._asset_index: dict[tuple[str, str], int] = {}
        self._asset_ids: set[str] = set()
        self.findings: list[_MergedFinding] = []
        self._finding_index: dict[FindingMergeKey, int] = {}
        self._finding_ids: set[str] = set()
        self.correlations: list[Correlation] = []
        self.clusters: list[Cluster] = []
        self.issues: list[CompletenessIssue] = []
        self.errors: list[str] = []
        self.warnings: list[str] = []
        self.statuses: list[CompletenessStatus] = []
        self.correlation_markers: list[dict[str, object] | None] = []
        self.runtime_markers: list[dict[str, object] | None] = []

    # -- targets without a report ---------------------------------------------------------------

    def target_issue(self, spec: TargetSpec, *, failed: bool, reason: str | None) -> None:
        details: dict[str, Any] = {TARGET_ID_DETAIL_KEY: spec.id}
        if reason:
            details["reason"] = reason
        self.issues.append(CompletenessIssue(
            code=MULTI_TARGET_TARGET_FAILED_CODE if failed else MULTI_TARGET_TARGET_BLOCKED_CODE,
            stage="collect",
            message=(
                "A target's sub-job failed, so its coverage is missing from the report"
                if failed else
                "A target input is not a scannable http(s) URL, so it was not scanned"
            ),
            retryable=failed,
            affected_count=max(1, len(spec.entry_urls)),
            details=details,
        ))

    # -- one sub-job report ---------------------------------------------------------------------

    def add(self, spec: TargetSpec, report: Report) -> None:
        tid = spec.id
        self._add_assets(tid, report.assets)
        finding_ids = self._add_findings(tid, report)
        self._add_correlations(tid, report.correlations, finding_ids)
        self._add_clusters(tid, report.clusters, finding_ids)
        for issue in report.completeness.issues:
            if issue.code in _SUB_JOB_STORAGE_CODES:
                continue
            stamped = issue.model_copy(deep=True)
            stamped.details = {**stamped.details, TARGET_ID_DETAIL_KEY: tid}
            self.issues.append(stamped)
        self.errors.extend(f"[{spec.label}] {entry}" for entry in report.errors)
        self.warnings.extend(
            f"[{spec.label}] {entry}" for entry in report.warnings
            # Finalization re-derives this warning from the merged configuration.
            if not entry.startswith(LEGACY_MASKING_WARNING_PREFIX)
        )
        self.statuses.append(
            CompletenessStatus.COMPLETE if report_target_status(report) == "complete"
            else CompletenessStatus.PARTIAL
        )
        self.correlation_markers.append(correlation_quality_marker(report))
        self.runtime_markers.append(runtime_observation_marker(report))

    def _add_assets(self, tid: str, assets: Sequence[JSAsset]) -> None:
        for asset in assets:
            key = (asset.url, asset.content_hash)
            index = self._asset_index.get(key)
            if index is None:
                asset_id = asset.id
                if asset_id in self._asset_ids:
                    asset_id = _derived_id(tid, asset.id)
                self._asset_ids.add(asset_id)
                first_party = [tid] if asset.is_first_party else []
                self._asset_index[key] = len(self.assets)
                self.assets.append(asset.model_copy(update={
                    "id": asset_id,
                    "target_ids": [tid],
                    "first_party_target_ids": first_party,
                    "is_first_party": bool(first_party),
                    "provenance": _union_provenance((), asset.provenance),
                    "headers": dict(asset.headers),
                }))
                continue
            merged = self.assets[index]
            merged.target_ids = sorted({*merged.target_ids, tid})
            if asset.is_first_party:
                merged.first_party_target_ids = sorted({*merged.first_party_target_ids, tid})
            merged.is_first_party = bool(merged.first_party_target_ids)
            merged.provenance = _union_provenance(merged.provenance, asset.provenance)
            if not merged.content and asset.content:
                merged.content = asset.content
            if merged.sourcemap_content is None and asset.sourcemap_content is not None:
                merged.sourcemap_content = asset.sourcemap_content

    def _add_findings(self, tid: str, report: Report) -> dict[str, str]:
        """Merge one report's findings; return its finding id -> merged finding id."""
        by_identity, by_url = _asset_lookup(report)
        ids: dict[str, str] = {}
        file_values = file_level_metadata(report.findings)
        for finding in report.findings:
            asset = by_identity.get((finding.evidence.file_url, finding.evidence.file_hash))
            if asset is None:
                asset = by_url.get(finding.evidence.file_url)
            first_party = finding.metadata.get("is_first_party")
            context = {
                "target_id": tid,
                "load_context": asset.load_context if asset is not None else "",
                "initiator": asset.initiator if asset is not None else "",
                "is_first_party": (
                    first_party if isinstance(first_party, bool)
                    else asset.is_first_party if asset is not None else None
                ),
            }
            # Every copy holds its file's values again (the same objects, never changed); the merged
            # report keeps them once per file (`_fit_merged_report`).
            values = file_values.get(finding.id, {})
            copy = finding.model_copy(update={"metadata": {
                key: value for key, value in finding.metadata.items()
                if key not in values and not (values and key == FILE_METADATA_REF_KEY)
            }}).model_copy(deep=True)
            copy.metadata.update(values)
            copy.dashboard_join_context = None
            _stamp_absolute_targets(copy.metadata, tid)
            correlation_ids = [f"{tid}:{value}" for value in finding.correlation_ids]
            cluster_id = f"{tid}:{finding.cluster_id}" if finding.cluster_id else None
            key = finding_merge_key(finding)
            index = self._finding_index.get(key)
            if index is None:
                if copy.id in self._finding_ids:
                    copy.id = _derived_id(tid, finding.id)
                self._finding_ids.add(copy.id)
                copy.target_ids = [tid]
                copy.correlation_ids = list(dict.fromkeys(correlation_ids))
                copy.cluster_id = cluster_id
                self._finding_index[key] = len(self.findings)
                self.findings.append(_MergedFinding(copy, [context], [_score(tid, finding)]))
                ids[finding.id] = copy.id
                continue
            entry = self.findings[index]
            merged = entry.finding
            ids[finding.id] = merged.id
            merged.target_ids = sorted({*merged.target_ids, tid})
            merged.correlation_ids = list(dict.fromkeys([*merged.correlation_ids, *correlation_ids]))
            if cluster_id is not None and cluster_id != merged.cluster_id:
                if merged.cluster_id is None:
                    merged.cluster_id = cluster_id
                elif cluster_id not in entry.additional_cluster_ids:
                    entry.additional_cluster_ids.append(cluster_id)
            merged.severity = _higher(_SEVERITY_RANK, merged.severity, finding.severity)
            merged.confidence = _higher(_CONFIDENCE_RANK, merged.confidence, finding.confidence)
            merged.risk_tier = _higher(_TIER_RANK, merged.risk_tier, finding.risk_tier)
            merged.risk_score = max(merged.risk_score, finding.risk_score)
            merged.impact_score = max(merged.impact_score, finding.impact_score)
            merged.likelihood_score = max(merged.likelihood_score, finding.likelihood_score)
            _merge_absolute_targets(merged.metadata, copy.metadata)
            if not entry.has_target(tid):
                entry.contexts.append(context)
                entry.scores.append(_score(tid, finding))
        return ids

    def _add_correlations(
        self, tid: str, correlations: Sequence[Correlation], finding_ids: Mapping[str, str],
    ) -> None:
        for correlation in correlations:
            copy = correlation.model_copy(deep=True)
            copy.id = f"{tid}:{correlation.id}"
            copy.source_finding_id = finding_ids.get(
                correlation.source_finding_id, correlation.source_finding_id,
            )
            copy.target_finding_id = finding_ids.get(
                correlation.target_finding_id, correlation.target_finding_id,
            )
            self.correlations.append(copy)

    def _add_clusters(
        self, tid: str, clusters: Sequence[Cluster], finding_ids: Mapping[str, str],
    ) -> None:
        for cluster in clusters:
            copy = cluster.model_copy(deep=True)
            copy.id = f"{tid}:{cluster.id}"
            copy.finding_ids = list(dict.fromkeys(
                finding_ids.get(value, value) for value in cluster.finding_ids
            ))
            self.clusters.append(copy)

    # -- result ---------------------------------------------------------------------------------

    def merged_findings(self) -> list[Finding]:
        findings: list[Finding] = []
        for entry in self.findings:
            finding = entry.finding
            metadata = finding.metadata
            _bounded(entry.contexts, "target_contexts", metadata)
            distinct_scores = {
                (score["severity"], score["confidence"], score["risk_tier"], score["risk_score"])
                for score in entry.scores
            }
            if len(distinct_scores) > 1:
                _bounded(entry.scores, "target_scores", metadata)
            if entry.additional_cluster_ids:
                metadata["additional_cluster_ids"] = list(entry.additional_cluster_ids)
            findings.append(finding)
        return findings


def _counter_value(marker: Mapping[str, object], name: str) -> int:
    value = marker.get(name)
    return value if isinstance(value, int) and not isinstance(value, bool) else 0


def _merged_correlation_quality(report: Report, markers: Sequence[dict[str, object] | None]) -> None:
    """Sum the sub-jobs' correlation counters; an unknown or unavailable one makes it unavailable."""
    unavailable = next(
        (marker for marker in markers if marker is not None and marker["state"] == "unavailable"),
        None,
    )
    if unavailable is not None or any(marker is None for marker in markers):
        report.config[CORRELATION_QUALITY_CONFIG_KEY] = {
            "revision": CORRELATION_QUALITY_REVISION,
            "state": "unavailable",
            "reason_code": (
                unavailable["reason_code"] if unavailable is not None
                else "correlation_quality_invalid"
            ),
            **dict.fromkeys(_CORRELATION_COUNTERS),
        }
    else:
        totals = {
            name: sum(_counter_value(marker, name) for marker in markers if marker is not None)
            for name in _CORRELATION_COUNTERS
        }
        truncated = totals["truncated_candidates_lower_bound"] > 0
        report.config[CORRELATION_QUALITY_CONFIG_KEY] = {
            "revision": CORRELATION_QUALITY_REVISION,
            "state": "truncated" if truncated else "complete",
            "reason_code": (
                "correlation_graph_truncated" if truncated else "correlation_analysis_complete"
            ),
            **totals,
        }
    # Validates the marker written above: a total beyond the exact I-JSON integer range is
    # replaced by an explicit `unavailable` marker.
    ensure_correlation_quality_marker(report)


def _merged_runtime_observation(report: Report, markers: Sequence[dict[str, object] | None]) -> None:
    """The sub-jobs' runtime evidence: ``collected`` only when every sub-job collected it."""
    count = min(
        MAX_IJSON_INTEGER,
        sum(_counter_value(marker, "observed_request_count") for marker in markers if marker),
    )
    states = {marker["state"] for marker in markers if marker is not None}
    reasons = {marker["reason_code"] for marker in markers if marker is not None}
    state: RuntimeObservationState
    if any(marker is None for marker in markers):
        state, reason = "partial", "legacy_resume_runtime_observation_unknown"
    elif states == {"collected"}:
        state, reason = "collected", "collector_evidence_complete"
    elif states <= {"not_collected"}:
        state, count = "not_collected", 0
        reason = (
            "analysis_mode_local" if reasons == {"analysis_mode_local"}
            else "collector_evidence_unavailable"
        )
    else:
        state, reason = "partial", "collector_evidence_incomplete"
    mark_runtime_observation(report, state=state, observed_request_count=count, reason_code=reason)


_PER_RUN_CONFIG_KEYS: Final = frozenset({
    RESUME_SIGNATURE_KEY,
    FINALIZATION_CONFIG_KEY,
    CORRELATION_QUALITY_CONFIG_KEY,
    RUNTIME_OBSERVATION_CONFIG_KEY,
    MULTI_TARGET_CONFIG_KEY,
})
_OUTCOME_STATUSES: Final = frozenset({"complete", "partial", "failed"})


def _check_outcome(spec: TargetSpec, outcome: SubJobOutcome | None) -> SubJobOutcome:
    if outcome is None:
        raise ValueError(f"target {spec.id} has no sub-job outcome")
    if outcome.status not in _OUTCOME_STATUSES:
        raise ValueError(f"target {spec.id} has an invalid sub-job status {outcome.status!r}")
    if outcome.report is None and outcome.status != "failed":
        raise ValueError(f"target {spec.id}: only a failed sub-job has no report")
    return outcome


def merge_reports(
    plan: TargetPlan,
    outcomes: Mapping[str, SubJobOutcome],
    *,
    job_id: str,
    config: Mapping[str, Any],
    concurrency: int = 1,
    started_at: datetime | None = None,
    page_url_fallback: PageUrlFallback | None = None,
) -> Report:
    """Merge ``plan``'s sub-job outcomes (keyed by target id) into one finalized report.

    ``config`` is the multi-target run's own report configuration (``Config.to_report_dict()``);
    the merge adds ``multi_target: {mode, concurrency, targets, sub_jobs}`` and the merged quality
    markers. Every runnable target needs an outcome; blocked targets need none. Sub-job reports
    are not modified.
    """
    merger = _ReportMerger()
    targets: list[ScanTarget] = []
    final_urls: dict[str, tuple[str, ...]] = {}
    sub_jobs: list[str] = []
    for spec in plan.targets:
        if spec.blocked:
            targets.append(spec.to_scan_target(status="blocked", status_reason=spec.blocked_reason))
            merger.target_issue(spec, failed=False, reason=spec.blocked_reason)
            continue
        outcome = _check_outcome(spec, outcomes.get(spec.id))
        if outcome.sub_job_id is not None:
            sub_jobs.append(outcome.sub_job_id)
        urls = target_final_urls(spec, outcome.report) if outcome.report is not None else []
        final_urls[spec.id] = tuple(urls)
        targets.append(spec.to_scan_target(
            status=outcome.status,
            status_reason=outcome.status_reason,
            sub_job_id=outcome.sub_job_id,
            final_urls=urls,
            started_at=outcome.started_at,
            completed_at=outcome.completed_at,
            duration_seconds=outcome.duration_seconds,
        ))
        if outcome.status == "failed":
            merger.target_issue(spec, failed=True, reason=outcome.status_reason)
        if outcome.report is not None:
            # A failed sub-job's own report (an unreachable target) still says why it failed.
            merger.add(spec, outcome.report)

    completed_at = datetime.now(timezone.utc)
    created_at = started_at or completed_at
    report_config = {
        key: value for key, value in config.items() if key not in _PER_RUN_CONFIG_KEYS
    }
    report_config[MULTI_TARGET_CONFIG_KEY] = {
        "mode": plan.mode,
        "concurrency": concurrency,
        "targets": [spec.id for spec in plan.targets],
        "sub_jobs": sub_jobs,
    }
    partial = (
        bool(status_issues(merger.issues))
        or any(status != CompletenessStatus.COMPLETE for status in merger.statuses)
    )
    report = Report(
        job_id=job_id,
        created_at=created_at,
        completed_at=completed_at,
        duration_seconds=max(0.0, (completed_at - created_at).total_seconds()),
        seed_urls=plan.seed_urls,
        targets=targets,
        config=report_config,
        assets=merger.assets,
        findings=merger.merged_findings(),
        correlations=merger.correlations,
        clusters=merger.clusters,
        errors=list(dict.fromkeys(merger.errors)),
        warnings=list(dict.fromkeys([*plan.warnings, *merger.warnings])),
        completeness=AnalysisCompleteness(
            status=CompletenessStatus.PARTIAL if partial else CompletenessStatus.COMPLETE,
            issues=merger.issues,
        ),
        server_info=_merged_server_info(plan, outcomes, config),
    )
    _merged_correlation_quality(report, merger.correlation_markers)
    _merged_runtime_observation(report, merger.runtime_markers)
    if page_url_fallback is not None:
        page_url_fallback(report, final_urls)
    finalize_report(report)
    report.compute_summary()
    _fit_merged_report(report)
    return report


def _merged_server_info(
    plan: TargetPlan, outcomes: Mapping[str, SubJobOutcome], config: Mapping[str, Any],
) -> ServerInfoReport | None:
    """Judge the merged evidence again. A failure costs this field only."""
    from bundleInspector.core.server_info.report import merge_server_info

    try:
        return merge_server_info([
            (spec.id, outcome.report.server_info) for spec in plan.targets
            if (outcome := outcomes.get(spec.id)) is not None and outcome.report is not None
        ], min_level=config.get("server_info", {}).get("min_level", "low"))
    except Exception:
        return ServerInfoReport(state="partial", reason_code="internal_error")


def _fit_merged_report(report: Report) -> None:
    """Give the merged report its stored form within the projection budget (fairly per target, F01 §9.6)."""
    def record_issue(**issue: Any) -> None:
        report.completeness.issues.append(CompletenessIssue(stage="report", **issue))

    _findings, fit = fit_report_for_projection(report, report.findings, record_issue)
    if fit.changed:
        normalize_report_completeness(report)
        if status_issues(report.completeness.issues):
            report.completeness.status = CompletenessStatus.PARTIAL


__all__ = [
    "COLLECTION_FAILED_REASON",
    "MAX_TARGET_CONTEXTS",
    "MULTI_TARGET_CONFIG_KEY",
    "PageUrlFallback",
    "SubJobOutcome",
    "merge_reports",
    "report_target_status",
    "target_final_urls",
]
