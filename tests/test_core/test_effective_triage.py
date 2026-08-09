from __future__ import annotations

import json

import pytest

from bundleInspector.cli import _apply_fail_on_gate, _apply_output_filters
from bundleInspector.config import Config
from bundleInspector.core.report_finalizer import finalize_report
from bundleInspector.core.triage import (
    apply_effective_triage,
    finding_effective_risk_score,
    finding_effective_risk_tier,
    finding_effective_severity,
    finding_is_noise,
)
from bundleInspector.reporter.dashboard_viewmodel import build_view_model
from bundleInspector.reporter.public_view import PublicReportProjector
from bundleInspector.reporter.sarif_reporter import SARIFReporter
from bundleInspector.storage.models import (
    Category,
    Confidence,
    Evidence,
    Finding,
    Report,
    RiskTier,
    Severity,
)


def _finding(
    *,
    severity: Severity = Severity.CRITICAL,
    confidence: Confidence = Confidence.HIGH,
    risk_tier: RiskTier = RiskTier.P0,
    risk_score: float = 9.0,
    metadata: dict[str, object] | None = None,
) -> Finding:
    return Finding(
        rule_id="triage-test",
        category=Category.ENDPOINT,
        severity=severity,
        confidence=confidence,
        title="Triage evidence",
        evidence=Evidence(file_url="https://example.test/app.js", file_hash="h", line=1),
        extracted_value="/api/items",
        value_type="endpoint",
        risk_tier=risk_tier,
        risk_score=risk_score,
        metadata=metadata or {},
    )


def test_noise_is_demoted_additively_without_mutating_raw_priority() -> None:
    finding = _finding(metadata={"likely_fp": True})

    assert apply_effective_triage(finding) is True

    assert finding.severity is Severity.CRITICAL
    assert finding.risk_tier is RiskTier.P0
    assert finding.risk_score == 9.0
    assert finding_is_noise(finding) is True
    assert finding_effective_severity(finding) == "info"
    assert finding_effective_risk_tier(finding) == "P3"
    assert finding_effective_risk_score(finding) == 0.0
    assert finding.metadata["raw_severity"] == "critical"
    assert finding.metadata["raw_risk_tier"] == "P0"
    assert finding.metadata["raw_risk_score"] == 9.0
    assert finding.metadata["triage_reasons"] == ["likely_false_positive"]


def test_confirmation_overrides_every_noise_marker_and_preserves_priority() -> None:
    finding = _finding(
        metadata={
            "confirmed": True,
            "likely_fp": True,
            "third_party_file": "vendor-library",
        }
    )

    assert apply_effective_triage(finding) is False
    assert finding_is_noise(finding) is False
    assert finding_effective_severity(finding) == "critical"
    assert finding_effective_risk_tier(finding) == "P0"
    assert finding_effective_risk_score(finding) == 9.0
    assert finding.metadata["effective_noise"] is False


def test_unconfirmed_low_confidence_priority_is_bounded() -> None:
    finding = _finding(
        severity=Severity.HIGH,
        confidence=Confidence.LOW,
        risk_tier=RiskTier.P1,
        risk_score=8.25,
    )

    apply_effective_triage(finding)

    assert finding_effective_severity(finding) == "medium"
    assert finding_effective_risk_tier(finding) == "P2"
    assert finding_effective_risk_score(finding) == 4.99
    assert finding.metadata["triage_reasons"] == ["low_confidence"]


def test_derived_priority_ignores_stale_effective_metadata_and_non_boolean_flags() -> None:
    finding = _finding(
        metadata={
            "likely_fp": "false",
            "confirmed": "false",
            "effective_severity": "critical",
            "effective_risk_tier": "P0",
            "effective_risk_score": 99.0,
        }
    )

    assert finding_is_noise(finding) is False
    assert finding_effective_severity(finding) == "critical"
    assert finding_effective_risk_tier(finding) == "P0"
    assert finding_effective_risk_score(finding) == 9.0

    finding.metadata["likely_fp"] = True
    assert finding_effective_severity(finding) == "info"
    assert finding_effective_risk_tier(finding) == "P3"
    assert finding_effective_risk_score(finding) == 0.0


def test_finalization_and_all_public_operational_views_share_effective_priority() -> None:
    finding = _finding()
    finding.evidence.file_url = "https://cdn.example/jquery.min.js"
    report = Report(job_id="job", findings=[finding])

    first = finalize_report(report)
    finalized = report.model_dump(mode="json")
    second = finalize_report(report)

    assert first == second
    assert report.model_dump(mode="json") == finalized
    assert first.effective_adjustments == 1

    view_model = build_view_model(report)
    assert view_model["rollups"]["severity_split"] == [
        {"sev": "info", "first_party": 0, "demoted": 1, "total": 1},
    ]
    assert view_model["fragments"]["0"]["raw_severity"] == "critical"
    assert view_model["fragments"]["0"]["effective_severity"] == "info"

    public = PublicReportProjector(b"k" * 32).project(report, limit=10)
    assert public.summary.findings_by_severity["critical"] == 0
    assert public.summary.findings_by_severity["info"] == 1
    projected = public.findings[0]
    assert projected.severity == "info"
    assert projected.raw_severity == "critical"
    assert projected.risk_score == 0.0
    assert projected.raw_risk_score == 9.0

    sarif = json.loads(SARIFReporter().generate(report))
    sarif_result = sarif["runs"][0]["results"][0]
    assert sarif_result["level"] == "note"
    assert sarif_result["properties"]["riskTier"] == "P3"
    assert sarif_result["properties"]["riskScore"] == 0.0
    assert sarif_result["properties"]["rawSeverity"] == "critical"
    assert sarif_result["properties"]["rawRiskTier"] == "P0"
    assert sarif_result["properties"]["rawRiskScore"] == 9.0


def test_fail_on_uses_effective_severity_but_confirmed_evidence_still_fails() -> None:
    noise = Report(job_id="noise", findings=[_finding(metadata={"likely_fp": True})])
    _apply_fail_on_gate(noise, "high")

    uncertain = Report(
        job_id="uncertain",
        findings=[
            _finding(
                severity=Severity.HIGH,
                confidence=Confidence.LOW,
                risk_tier=RiskTier.P1,
            )
        ],
    )
    _apply_fail_on_gate(uncertain, "high")
    with pytest.raises(SystemExit, match="2"):
        _apply_fail_on_gate(uncertain, "medium")

    confirmed = Report(job_id="confirmed", findings=[_finding(metadata={"confirmed": True})])
    with pytest.raises(SystemExit, match="2"):
        _apply_fail_on_gate(confirmed, "high")


def test_output_filter_uses_effective_severity_and_tier() -> None:
    noise = _finding(metadata={"likely_fp": True})
    actionable = _finding(
        severity=Severity.HIGH,
        risk_tier=RiskTier.P1,
        risk_score=7.0,
    )
    report = Report(job_id="filter", findings=[noise, actionable])
    config = Config()
    config.output.min_severity = "high"
    config.output.min_risk_tier = "P1"

    rendered = _apply_output_filters(report, config)

    assert report.findings == [noise, actionable]
    assert rendered.findings == [actionable]
