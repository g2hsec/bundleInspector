"""Canonical raw-versus-effective finding triage."""

from __future__ import annotations

from bundleInspector.storage.models import Confidence, Finding, RiskTier

_SEVERITY_STEP_DOWN = {
    "critical": "high",
    "high": "medium",
    "medium": "low",
    "low": "info",
    "info": "info",
}
_RISK_VALUES = frozenset(tier.value for tier in RiskTier)


def finding_is_noise(finding: Finding) -> bool:
    """Return the cross-channel noise decision, with confirmed evidence taking precedence."""
    metadata = finding.metadata if isinstance(finding.metadata, dict) else {}
    if metadata.get("confirmed") is True:
        return False
    third_party = metadata.get("third_party_file")
    return metadata.get("likely_fp") is True or (
        isinstance(third_party, str) and bool(third_party.strip())
    )


def _derive_effective_values(finding: Finding) -> tuple[str, str | None, float, tuple[str, ...]]:
    raw_severity = finding.severity.value
    raw_tier = finding.risk_tier.value if finding.risk_tier else None
    raw_score = float(finding.risk_score or 0.0)
    metadata = finding.metadata if isinstance(finding.metadata, dict) else {}

    if finding_is_noise(finding):
        reasons = []
        if metadata.get("likely_fp"):
            reasons.append("likely_false_positive")
        if metadata.get("third_party_file"):
            reasons.append("third_party_file")
        return "info", RiskTier.P3.value, 0.0, tuple(reasons)

    if metadata.get("confirmed") is not True and finding.confidence == Confidence.LOW:
        return (
            _SEVERITY_STEP_DOWN[raw_severity],
            RiskTier.P2.value if raw_tier in {RiskTier.P0.value, RiskTier.P1.value} else raw_tier,
            min(raw_score, 4.99),
            ("low_confidence",),
        )

    return raw_severity, raw_tier, raw_score, ()


def apply_effective_triage(finding: Finding) -> bool:
    """Persist additive effective triage metadata and preserve every raw field."""
    effective_severity, effective_tier, effective_score, reasons = _derive_effective_values(finding)
    metadata = finding.metadata if isinstance(finding.metadata, dict) else {}
    raw_tier = finding.risk_tier.value if finding.risk_tier else None
    adjusted = (
        effective_severity != finding.severity.value
        or effective_tier != raw_tier
        or effective_score != float(finding.risk_score or 0.0)
    )
    metadata.update(
        {
            "triage_state": "canonical",
            "raw_severity": finding.severity.value,
            "raw_risk_tier": raw_tier,
            "raw_risk_score": float(finding.risk_score or 0.0),
            "effective_severity": effective_severity,
            "effective_risk_tier": effective_tier,
            "effective_risk_score": effective_score,
            "effective_noise": finding_is_noise(finding),
            "triage_reasons": list(reasons),
        }
    )
    finding.metadata = metadata
    return adjusted


def finding_effective_severity(finding: Finding) -> str:
    return _derive_effective_values(finding)[0]


def finding_effective_risk_tier(finding: Finding) -> str | None:
    return _derive_effective_values(finding)[1]


def finding_effective_risk_score(finding: Finding) -> float:
    return _derive_effective_values(finding)[2]
