"""Typed publication admission and raw-free failure artifacts.

This module is the one-way boundary between a raw analysis ``Report`` and channel renderers.
Renderers receive either a nominal sanitized snapshot or a closed Tier-C failure view; the latter
is intentionally incapable of carrying report, finding, source, dashboard, or MCP authority.
"""

from __future__ import annotations

import json
import uuid
from dataclasses import dataclass, replace
from datetime import datetime, timezone
from enum import Enum
from html import escape
from typing import Literal

from bundleInspector.reporter.redaction_spill import RedactionResourceEnvelopeV2
from bundleInspector.storage.models import Category, Confidence, Report, RiskTier, Severity


class PublicationState(str, Enum):
    """State of one report-publication attempt."""

    NOT_STARTED = "not_started"
    PLANNING = "planning"
    SANITIZING = "sanitizing"
    COMMITTING = "committing"
    COMPLETE = "complete"
    DEGRADED = "degraded"
    FAILED = "failed"
    CANCELLED = "cancelled"


class PublicationPhase(str, Enum):
    """The last phase entered by a publication attempt."""

    PLANNING = "planning"
    SANITIZING = "sanitizing"
    COMMITTING = "committing"
    RENDERING = "rendering"
    COMPLETE = "complete"


class PublicationTier(str, Enum):
    """Publication authority tier from the reliability design."""

    A = "A"
    B = "B"
    C = "C"


class PublicationFailureCode(str, Enum):
    """Closed, raw-free failure codes suitable for logs and Tier-C artifacts."""

    SECRET_PATTERN_BUDGET_BYTES = "secret_pattern_budget_bytes"
    SECRET_PATTERN_BUDGET_COUNT = "secret_pattern_budget_count"
    SECRET_PATTERN_BUDGET_SCALAR = "secret_pattern_budget_scalar"
    SECRET_PATTERN_BUDGET_UTF8 = "secret_pattern_budget_utf8"
    REPORT_SANITIZATION_FAILED = "report_sanitization_failed"
    REPORT_PERSISTENCE_FAILED = "report_persistence_failed"
    REPORT_PERSISTENCE_UNAVAILABLE = "report_persistence_unavailable"
    OUTPUT_RENDER_FAILED = "output_render_failed"
    REDACTION_INDEX_EXHAUSTED = "redaction_index_exhausted"
    REDACTION_PATTERN_EXHAUSTED = "redaction_pattern_exhausted"
    REDACTION_SPILL_EXHAUSTED = "redaction_spill_exhausted"
    REDACTION_SPILL_INTEGRITY = "redaction_spill_integrity"
    REDACTION_VARIANT_EXHAUSTED = "redaction_variant_exhausted"
    CHECKPOINT_UNAVAILABLE = "checkpoint_unavailable"
    CHECKPOINT_INTEGRITY = "checkpoint_integrity"
    CHECKPOINT_NOT_TERMINAL = "checkpoint_not_terminal"
    PUBLICATION_BINDING_MISMATCH = "publication_binding_mismatch"


AnalysisPublicationState = Literal[
    "complete",
    "partial",
    "failed",
    "cancelled",
    "legacy_unknown",
]

_SNAPSHOT_TOKEN = object()
_FAILURE_MESSAGE = "Analysis complete; report publication failed"
_DEGRADED_MESSAGE = "Analysis complete; canonical report publication failed"
_BUDGET_CODES = {
    "bytes": PublicationFailureCode.SECRET_PATTERN_BUDGET_BYTES,
    "count": PublicationFailureCode.SECRET_PATTERN_BUDGET_COUNT,
    "scalar": PublicationFailureCode.SECRET_PATTERN_BUDGET_SCALAR,
    "utf8": PublicationFailureCode.SECRET_PATTERN_BUDGET_UTF8,
}


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _analysis_state(report: Report) -> AnalysisPublicationState:
    status = getattr(report.completeness.status, "value", report.completeness.status)
    if status in {"complete", "partial", "failed", "cancelled"}:
        return status
    return "legacy_unknown"


@dataclass(frozen=True, slots=True)
class PublicationAttemptManifestV1:
    """Additive, raw-free state for one publication attempt."""

    schema_version: int
    attempt_id: str
    analysis_state: AnalysisPublicationState
    publication_state: PublicationState
    phase: PublicationPhase
    tier: PublicationTier | None
    retryable: bool
    error_code: PublicationFailureCode | None
    asset_count: int
    finding_count: int
    canonical: bool
    created_at: str
    updated_at: str
    job_id: str | None = None
    owner_ref: str | None = None
    checkpoint_generation: str | None = None
    analysis_revision: str | None = None
    completeness_digest: str | None = None
    redaction_profile_revision: str | None = None
    report_schema_revision: str | None = None
    requested_formats: tuple[str, ...] = ()
    committed_report_id: str | None = None

    def transition(
        self,
        *,
        state: PublicationState,
        phase: PublicationPhase,
        tier: PublicationTier | None = None,
        retryable: bool = False,
        error_code: PublicationFailureCode | None = None,
        canonical: bool = False,
    ) -> PublicationAttemptManifestV1:
        return replace(
            self,
            publication_state=state,
            phase=phase,
            tier=tier,
            retryable=retryable,
            error_code=error_code,
            canonical=canonical,
            updated_at=_utc_now(),
        )


@dataclass(frozen=True, slots=True)
class PublicationFailureViewV1:
    """Closed Tier-C view; it contains no raw report-bearing field by construction."""

    manifest: PublicationAttemptManifestV1

    def __post_init__(self) -> None:
        if (
            self.manifest.publication_state is not PublicationState.FAILED
            or self.manifest.tier is not PublicationTier.C
            or self.manifest.canonical
            or self.manifest.error_code is None
        ):
            raise ValueError("Tier-C failure view requires a failed non-canonical manifest")

    def to_payload(self, *, requested_format: str) -> dict[str, object]:
        """Return the complete allowlisted artifact payload."""
        if requested_format not in {"html", "json", "sarif"}:
            raise ValueError("unsupported Tier-C artifact format")
        manifest = self.manifest
        return {
            "artifact_kind": "bundleinspector_publication_failure",
            "schema_version": 1,
            "requested_format": requested_format,
            "message": _FAILURE_MESSAGE,
            "analysis": {
                "state": manifest.analysis_state,
                "asset_count": manifest.asset_count,
                "finding_count": manifest.finding_count,
            },
            "publication": {
                "attempt_id": manifest.attempt_id,
                "state": manifest.publication_state.value,
                "phase": manifest.phase.value,
                "tier": manifest.tier.value,
                "retryable": manifest.retryable,
                "error_code": manifest.error_code.value,
                "created_at": manifest.created_at,
                "updated_at": manifest.updated_at,
            },
            "authority": {
                "canonical_report": False,
                "dashboard": False,
                "mcp": False,
                "source": False,
                "findings": False,
            },
        }


@dataclass(frozen=True, slots=True)
class DegradedClassificationCountV1:
    """Closed classification-only aggregate; no finding identity or text can enter it."""

    category: Category
    severity: Severity
    confidence: Confidence
    risk_tier: RiskTier | None
    count: int

    def __post_init__(self) -> None:
        if (
            type(self.category) is not Category
            or type(self.severity) is not Severity
            or type(self.confidence) is not Confidence
            or (self.risk_tier is not None and type(self.risk_tier) is not RiskTier)
            or type(self.count) is not int
            or self.count <= 0
        ):
            raise ValueError("Tier-B classification count must use closed enums and a count")


_TIER_B_OMITTED_SECTIONS = (
    "assets",
    "clusters",
    "config",
    "correlations",
    "errors",
    "findings",
    "seed_urls",
    "warnings",
)


@dataclass(frozen=True, slots=True)
class PublicationDegradedViewV1:
    """Closed Tier-B view with classification counts and typed sensitive-section omissions."""

    manifest: PublicationAttemptManifestV1
    classification_counts: tuple[DegradedClassificationCountV1, ...]
    completeness_issue_count: int
    retryable_issue_count: int
    omitted_sections: tuple[str, ...] = _TIER_B_OMITTED_SECTIONS

    def __post_init__(self) -> None:
        if (
            self.manifest.publication_state is not PublicationState.DEGRADED
            or self.manifest.tier is not PublicationTier.B
            or self.manifest.canonical
            or self.manifest.error_code is None
            or self.omitted_sections != _TIER_B_OMITTED_SECTIONS
            or type(self.completeness_issue_count) is not int
            or type(self.retryable_issue_count) is not int
            or not 0 <= self.retryable_issue_count <= self.completeness_issue_count
        ):
            raise ValueError("Tier-B view requires a degraded non-canonical closed manifest")

    def to_payload(self, *, requested_format: str) -> dict[str, object]:
        if requested_format not in {"html", "json", "sarif"}:
            raise ValueError("unsupported Tier-B artifact format")
        manifest = self.manifest
        return {
            "artifact_kind": "bundleinspector_publication_degraded",
            "schema_version": 1,
            "requested_format": requested_format,
            "message": _DEGRADED_MESSAGE,
            "analysis": {
                "state": manifest.analysis_state,
                "asset_count": manifest.asset_count,
                "finding_count": manifest.finding_count,
                "completeness_issue_count": self.completeness_issue_count,
                "retryable_issue_count": self.retryable_issue_count,
                "classification_counts": [
                    {
                        "category": item.category.value,
                        "severity": item.severity.value,
                        "confidence": item.confidence.value,
                        "risk_tier": item.risk_tier.value if item.risk_tier is not None else None,
                        "count": item.count,
                    }
                    for item in self.classification_counts
                ],
            },
            "publication": {
                "attempt_id": manifest.attempt_id,
                "state": manifest.publication_state.value,
                "phase": manifest.phase.value,
                "tier": manifest.tier.value,
                "retryable": manifest.retryable,
                "error_code": manifest.error_code.value,
                "created_at": manifest.created_at,
                "updated_at": manifest.updated_at,
                "omitted_sections": list(self.omitted_sections),
            },
            "authority": {
                "canonical_report": False,
                "dashboard": False,
                "mcp": False,
                "source": False,
                "findings": False,
            },
        }


class SanitizedReportSnapshotV1:
    """Nominal proof that a report crossed the sanitization boundary exactly once."""

    __slots__ = (
        "_report",
        "_secret_group_refs",
        "manifest",
        "visible_chars",
        "include_raw_assets",
    )

    def __init__(
        self,
        *,
        _token: object,
        report: Report,
        manifest: PublicationAttemptManifestV1,
        secret_group_refs: tuple[tuple[str, str], ...],
        visible_chars: int,
        include_raw_assets: bool,
    ) -> None:
        if _token is not _SNAPSHOT_TOKEN:
            raise TypeError("SanitizedReportSnapshotV1 must be constructed by publication admission")
        self._report = report.model_copy(deep=True)
        self._secret_group_refs = secret_group_refs
        self.manifest = manifest
        self.visible_chars = visible_chars
        self.include_raw_assets = include_raw_assets

    def report_copy(self) -> Report:
        """Return an isolated admitted report for a pure renderer projection."""
        return self._report.model_copy(deep=True)

    def secret_group_refs_for(self, report: Report) -> dict[int, str]:
        """Project raw-derived, report-local opaque group IDs onto a filtered report copy."""
        refs_by_id = dict(self._secret_group_refs)
        return {
            index: refs_by_id[finding.id]
            for index, finding in enumerate(report.findings)
            if finding.id in refs_by_id
        }

    def project(self, admitted_report: Report) -> SanitizedReportSnapshotV1:
        """Create a filtered/finalized projection without reopening sanitization."""
        return SanitizedReportSnapshotV1(
            _token=_SNAPSHOT_TOKEN,
            report=admitted_report,
            manifest=self.manifest,
            secret_group_refs=self._secret_group_refs,
            visible_chars=self.visible_chars,
            include_raw_assets=self.include_raw_assets,
        )

    def matches_profile(self, *, visible_chars: int, include_raw_assets: bool) -> bool:
        return (
            self.visible_chars == visible_chars
            and self.include_raw_assets is include_raw_assets
        )


PublicationResultV1 = (
    SanitizedReportSnapshotV1 | PublicationDegradedViewV1 | PublicationFailureViewV1
)


def _secret_group_refs(report: Report) -> tuple[tuple[str, str], ...]:
    """Derive opaque grouping while raw values are still inside the admission boundary."""
    raw_groups: dict[tuple[str, bytes], str] = {}
    refs: list[tuple[str, str]] = []
    next_ordinal = 1
    for finding in report.findings:
        if finding.category != Category.SECRET:
            continue
        raw = finding.extracted_value
        family = finding.value_type or finding.rule_id
        raw_is_available = (
            type(raw) is str
            and raw != ""
            and not (type(finding.masked_value) is str and finding.masked_value == raw)
        )
        if raw_is_available:
            key = (family, raw.encode("utf-8", errors="surrogatepass"))
            group_id = raw_groups.get(key)
            if group_id is None:
                group_id = f"sv-{next_ordinal:06d}"
                next_ordinal += 1
                raw_groups[key] = group_id
        else:
            group_id = f"sv-{next_ordinal:06d}"
            next_ordinal += 1
        refs.append((finding.id, group_id))
    raw_groups.clear()
    return tuple(refs)


def publication_attempt_for(report: Report) -> PublicationAttemptManifestV1 | None:
    candidate = report._publication_attempt_v1
    return candidate if isinstance(candidate, PublicationAttemptManifestV1) else None


def publication_result_for(report: Report) -> PublicationResultV1 | None:
    candidate = report._publication_result_v1
    if isinstance(
        candidate,
        (SanitizedReportSnapshotV1, PublicationDegradedViewV1, PublicationFailureViewV1),
    ):
        return candidate
    return None


def begin_publication_attempt(report: Report) -> PublicationAttemptManifestV1:
    existing = publication_attempt_for(report)
    if existing is not None:
        return existing
    now = _utc_now()
    attempt = PublicationAttemptManifestV1(
        schema_version=1,
        attempt_id=str(uuid.uuid4()),
        analysis_state=_analysis_state(report),
        publication_state=PublicationState.PLANNING,
        phase=PublicationPhase.PLANNING,
        tier=None,
        retryable=False,
        error_code=None,
        asset_count=len(report.assets),
        finding_count=len(report.findings),
        canonical=False,
        created_at=now,
        updated_at=now,
    )
    report._publication_attempt_v1 = attempt
    return attempt


def bind_publication_attempt(
    report: Report,
    *,
    attempt_id: str,
    job_id: str,
    owner_ref: str,
    checkpoint_generation: str,
    analysis_revision: str,
    completeness_digest: str,
    redaction_profile_revision: str,
    report_schema_revision: str,
    requested_formats: tuple[str, ...],
    created_at: str | None = None,
) -> PublicationAttemptManifestV1:
    """Start one publication attempt bound to an exact authenticated analysis generation."""
    now = created_at or _utc_now()
    attempt = PublicationAttemptManifestV1(
        schema_version=1,
        attempt_id=attempt_id,
        analysis_state=_analysis_state(report),
        publication_state=PublicationState.PLANNING,
        phase=PublicationPhase.PLANNING,
        tier=None,
        retryable=False,
        error_code=None,
        asset_count=len(report.assets),
        finding_count=len(report.findings),
        canonical=False,
        created_at=now,
        updated_at=now,
        job_id=job_id,
        owner_ref=owner_ref,
        checkpoint_generation=checkpoint_generation,
        analysis_revision=analysis_revision,
        completeness_digest=completeness_digest,
        redaction_profile_revision=redaction_profile_revision,
        report_schema_revision=report_schema_revision,
        requested_formats=requested_formats,
    )
    report._publication_attempt_v1 = attempt
    report._publication_result_v1 = None
    return attempt


def mark_publication_phase(
    report: Report,
    phase: PublicationPhase,
) -> PublicationAttemptManifestV1:
    state = {
        PublicationPhase.PLANNING: PublicationState.PLANNING,
        PublicationPhase.SANITIZING: PublicationState.SANITIZING,
        PublicationPhase.COMMITTING: PublicationState.COMMITTING,
        PublicationPhase.RENDERING: PublicationState.COMMITTING,
        PublicationPhase.COMPLETE: PublicationState.COMPLETE,
    }[phase]
    attempt = begin_publication_attempt(report).transition(state=state, phase=phase)
    report._publication_attempt_v1 = attempt
    return attempt


def _failure_code(
    exc: BaseException | None,
    *,
    phase: PublicationPhase,
    fallback: PublicationFailureCode | None,
) -> PublicationFailureCode:
    if fallback is not None:
        return fallback
    kind = getattr(exc, "kind", None)
    if type(exc).__name__ == "SecretPatternBudgetExceeded" and kind in _BUDGET_CODES:
        return _BUDGET_CODES[kind]
    if phase is PublicationPhase.SANITIZING:
        return PublicationFailureCode.REPORT_SANITIZATION_FAILED
    if phase is PublicationPhase.RENDERING:
        return PublicationFailureCode.OUTPUT_RENDER_FAILED
    return PublicationFailureCode.REPORT_PERSISTENCE_FAILED


def fail_publication_attempt(
    report: Report,
    *,
    phase: PublicationPhase,
    exc: BaseException | None = None,
    error_code: PublicationFailureCode | None = None,
    retryable: bool = True,
) -> PublicationFailureViewV1:
    attempt = begin_publication_attempt(report).transition(
        state=PublicationState.FAILED,
        phase=phase,
        tier=PublicationTier.C,
        retryable=retryable,
        error_code=_failure_code(exc, phase=phase, fallback=error_code),
        canonical=False,
    )
    view = PublicationFailureViewV1(manifest=attempt)
    report._publication_attempt_v1 = attempt
    report._publication_result_v1 = view
    return view


def raw_free_publication_failure(
    *,
    attempt_id: str,
    error_code: PublicationFailureCode,
    retryable: bool,
    analysis_state: AnalysisPublicationState = "legacy_unknown",
    phase: PublicationPhase = PublicationPhase.PLANNING,
    asset_count: int = 0,
    finding_count: int = 0,
) -> PublicationFailureViewV1:
    """Build Tier C without constructing or traversing a raw ``Report``."""
    now = _utc_now()
    return PublicationFailureViewV1(
        manifest=PublicationAttemptManifestV1(
            schema_version=1,
            attempt_id=attempt_id,
            analysis_state=analysis_state,
            publication_state=PublicationState.FAILED,
            phase=phase,
            tier=PublicationTier.C,
            retryable=retryable,
            error_code=error_code,
            asset_count=max(0, asset_count),
            finding_count=max(0, finding_count),
            canonical=False,
            created_at=now,
            updated_at=now,
        )
    )


def _degraded_failure_code(exc: BaseException) -> PublicationFailureCode:
    return {
        "entries": PublicationFailureCode.REDACTION_INDEX_EXHAUSTED,
        "integrity": PublicationFailureCode.REDACTION_SPILL_INTEGRITY,
        "pattern": PublicationFailureCode.REDACTION_PATTERN_EXHAUSTED,
        "scalar": PublicationFailureCode.SECRET_PATTERN_BUDGET_SCALAR,
        "spill": PublicationFailureCode.REDACTION_SPILL_EXHAUSTED,
        "variant": PublicationFailureCode.REDACTION_VARIANT_EXHAUSTED,
        "wall": PublicationFailureCode.REPORT_SANITIZATION_FAILED,
    }.get(getattr(exc, "kind", None), PublicationFailureCode.REPORT_SANITIZATION_FAILED)


def degrade_publication_attempt(
    report: Report,
    *,
    phase: PublicationPhase,
    exc: BaseException,
) -> PublicationDegradedViewV1:
    """Construct Tier B by reading only closed enums, booleans, and bounded counts."""
    counts: dict[tuple[Category, Severity, Confidence, RiskTier | None], int] = {}
    for finding in report.findings:
        category = finding.category
        severity = finding.severity
        confidence = finding.confidence
        risk_tier = finding.risk_tier
        if (
            type(category) is not Category
            or type(severity) is not Severity
            or type(confidence) is not Confidence
            or (risk_tier is not None and type(risk_tier) is not RiskTier)
        ):
            continue
        key = (category, severity, confidence, risk_tier)
        counts[key] = counts.get(key, 0) + 1
    classification_counts = tuple(
        DegradedClassificationCountV1(
            category=category,
            severity=severity,
            confidence=confidence,
            risk_tier=risk_tier,
            count=count,
        )
        for (category, severity, confidence, risk_tier), count in sorted(
            counts.items(),
            key=lambda item: tuple(
                value.value if isinstance(value, Enum) else "" for value in item[0]
            ),
        )
    )
    issues = report.completeness.issues
    attempt = begin_publication_attempt(report).transition(
        state=PublicationState.DEGRADED,
        phase=phase,
        tier=PublicationTier.B,
        retryable=True,
        error_code=_degraded_failure_code(exc),
        canonical=False,
    )
    view = PublicationDegradedViewV1(
        manifest=attempt,
        classification_counts=classification_counts,
        completeness_issue_count=len(issues),
        retryable_issue_count=sum(issue.retryable is True for issue in issues),
    )
    report._publication_attempt_v1 = attempt
    report._publication_result_v1 = view
    return view


def complete_sanitized_publication(
    raw_report: Report,
    sanitized_report: Report,
    *,
    visible_chars: int = 4,
    include_raw_assets: bool = False,
) -> SanitizedReportSnapshotV1:
    """Seal the sanitizer result after its canonical commit succeeds."""
    from bundleInspector.core.report_finalizer import is_canonical_report

    canonical = is_canonical_report(raw_report)
    attempt = begin_publication_attempt(raw_report).transition(
        state=PublicationState.COMPLETE,
        phase=PublicationPhase.COMPLETE,
        tier=PublicationTier.A if canonical else None,
        canonical=canonical,
    )
    if canonical:
        attempt = replace(attempt, committed_report_id=sanitized_report.id)
    snapshot = SanitizedReportSnapshotV1(
        _token=_SNAPSHOT_TOKEN,
        report=sanitized_report,
        manifest=attempt,
        secret_group_refs=_secret_group_refs(raw_report),
        visible_chars=visible_chars,
        include_raw_assets=include_raw_assets,
    )
    raw_report._publication_attempt_v1 = attempt
    raw_report._publication_result_v1 = snapshot
    return snapshot


def sanitize_report_snapshot(
    report: Report,
    *,
    visible_chars: int = 4,
    include_raw_assets: bool = False,
    resource_envelope: RedactionResourceEnvelopeV2 | None = None,
) -> PublicationResultV1:
    """Compatibility admission outside renderers for reports not produced by the new store path."""
    from bundleInspector.reporter.redaction import sanitize_report_copy

    mark_publication_phase(report, PublicationPhase.SANITIZING)
    try:
        sanitizer_options: dict[str, object] = {
            "visible_chars": visible_chars,
            "include_raw_assets": include_raw_assets,
            "honor_existing_mask": False,
        }
        if resource_envelope is not None:
            sanitizer_options["resource_envelope"] = resource_envelope
        sanitized = sanitize_report_copy(report, **sanitizer_options)
        return complete_sanitized_publication(
            report,
            sanitized,
            visible_chars=visible_chars,
            include_raw_assets=include_raw_assets,
        )
    except Exception as exc:
        from bundleInspector.reporter.redaction_spill import RedactionResourceExhausted

        if isinstance(exc, RedactionResourceExhausted):
            return degrade_publication_attempt(
                report,
                phase=PublicationPhase.SANITIZING,
                exc=exc,
            )
        fail_publication_attempt(
            report,
            phase=PublicationPhase.SANITIZING,
            exc=exc,
        )
        raise


def render_tier_c_artifact(view: PublicationFailureViewV1, *, output_format: str) -> str:
    """Render a bounded allowlisted Tier-C artifact without touching a Report or sanitizer."""
    payload = view.to_payload(requested_format=output_format)
    payload_json = json.dumps(payload, ensure_ascii=True, indent=2, sort_keys=True)
    if output_format != "html":
        return payload_json

    publication = payload["publication"]
    analysis = payload["analysis"]
    if not isinstance(publication, dict) or not isinstance(analysis, dict):
        raise AssertionError("closed Tier-C payload shape changed")
    embedded = payload_json.replace("<", "\\u003c")
    return (
        "<!doctype html>\n"
        '<html lang="en"><head><meta charset="utf-8">'
        "<title>BundleInspector publication failure</title></head><body>"
        f"<h1>{escape(_FAILURE_MESSAGE)}</h1>"
        "<p>This artifact is non-canonical and contains no report findings or source data.</p>"
        "<dl>"
        f"<dt>Analysis</dt><dd>{escape(str(analysis['state']))}</dd>"
        f"<dt>Publication</dt><dd>{escape(str(publication['state']))}</dd>"
        f"<dt>Failure code</dt><dd>{escape(str(publication['error_code']))}</dd>"
        f"<dt>Attempt</dt><dd>{escape(str(publication['attempt_id']))}</dd>"
        "</dl>"
        '<script id="bundleInspector-publication-failure" type="application/json">'
        f"{embedded}</script></body></html>\n"
    )


def render_tier_b_artifact(view: PublicationDegradedViewV1, *, output_format: str) -> str:
    """Render a closed Tier-B artifact without a report, source, finding, or sanitizer."""
    payload = view.to_payload(requested_format=output_format)
    payload_json = json.dumps(payload, ensure_ascii=True, indent=2, sort_keys=True)
    if output_format != "html":
        return payload_json
    publication = payload["publication"]
    analysis = payload["analysis"]
    if not isinstance(publication, dict) or not isinstance(analysis, dict):
        raise AssertionError("closed Tier-B payload shape changed")
    embedded = payload_json.replace("<", "\\u003c")
    return (
        "<!doctype html>\n"
        '<html lang="en"><head><meta charset="utf-8">'
        "<title>BundleInspector degraded publication</title></head><body>"
        f"<h1>{escape(_DEGRADED_MESSAGE)}</h1>"
        "<p>Sensitive report sections were omitted. This artifact is non-canonical.</p>"
        "<dl>"
        f"<dt>Analysis</dt><dd>{escape(str(analysis['state']))}</dd>"
        f"<dt>Publication</dt><dd>{escape(str(publication['state']))}</dd>"
        f"<dt>Failure code</dt><dd>{escape(str(publication['error_code']))}</dd>"
        f"<dt>Attempt</dt><dd>{escape(str(publication['attempt_id']))}</dd>"
        "</dl>"
        '<script id="bundleInspector-publication-degraded" type="application/json">'
        f"{embedded}</script></body></html>\n"
    )


__all__ = [
    "PublicationAttemptManifestV1",
    "DegradedClassificationCountV1",
    "PublicationDegradedViewV1",
    "PublicationFailureCode",
    "PublicationFailureViewV1",
    "PublicationPhase",
    "PublicationResultV1",
    "PublicationState",
    "PublicationTier",
    "SanitizedReportSnapshotV1",
    "begin_publication_attempt",
    "bind_publication_attempt",
    "complete_sanitized_publication",
    "degrade_publication_attempt",
    "fail_publication_attempt",
    "mark_publication_phase",
    "publication_result_for",
    "raw_free_publication_failure",
    "render_tier_b_artifact",
    "render_tier_c_artifact",
    "sanitize_report_snapshot",
]
