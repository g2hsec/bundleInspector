"""
Risk scoring utilities.

The evidence score is ``impact * likelihood * confidence * 10`` (0-10). Tier boundaries on that
scale are fixed: P0 >= 7.0, P1 >= 5.0, P2 >= 3.0, otherwise P3. When the risk model assigns a more
severe tier than the evidence score alone reaches (a semantic tier rule), the published
``risk_score`` is lifted into that tier's band with :meth:`ScoreCalculator.band_score`, so score
ordering always agrees with tier ordering.
"""

from __future__ import annotations

import math

from bundleInspector.storage.models import Category, Confidence, Finding, RiskTier, Severity

# Impact weights by category
CATEGORY_IMPACT = {
    Category.SECRET: 1.0,
    Category.SINK: 0.85,
    Category.DEBUG: 0.8,
    Category.DOMAIN: 0.6,
    Category.UPLOAD: 0.6,
    Category.ENDPOINT: 0.5,
    Category.FLAG: 0.3,
    Category.CONFIG: 0.2,
}

# Severity multipliers
SEVERITY_MULTIPLIER = {
    Severity.CRITICAL: 1.0,
    Severity.HIGH: 0.8,
    Severity.MEDIUM: 0.5,
    Severity.LOW: 0.3,
    Severity.INFO: 0.1,
}

# Confidence weights
CONFIDENCE_WEIGHT = {
    Confidence.HIGH: 1.0,
    Confidence.MEDIUM: 0.7,
    Confidence.LOW: 0.4,
}

# Inclusive score band of every tier on the 0-10 scale. The lower bounds are the historical tier
# thresholds; the upper bounds stop just below the next tier so a banded score never crosses into
# a more severe tier (P2's 4.99 also matches the low-confidence cap applied by core.triage).
TIER_SCORE_BANDS: dict[RiskTier, tuple[float, float]] = {
    RiskTier.P0: (7.0, 10.0),
    RiskTier.P1: (5.0, 6.99),
    RiskTier.P2: (3.0, 4.99),
    RiskTier.P3: (0.0, 2.99),
}

MAX_RISK_SCORE = 10.0


class ScoreCalculator:
    """Calculate risk scores for findings."""

    def calculate_impact(self, finding: Finding) -> float:
        """
        Calculate impact score.

        Args:
            finding: Finding to score

        Returns:
            Impact score (0.0 - 1.0)
        """
        base = CATEGORY_IMPACT.get(finding.category, 0.5)
        severity_mult = SEVERITY_MULTIPLIER.get(finding.severity, 0.5)

        return base * severity_mult

    def calculate_likelihood(
        self,
        finding: Finding,
        correlation_count: int = 0,
    ) -> float:
        """
        Calculate likelihood score.

        Args:
            finding: Finding to score
            correlation_count: Number of correlations

        Returns:
            Likelihood score (0.0 - 1.0)
        """
        base = 0.5

        # Increase for first-party findings
        if finding.metadata.get("is_first_party", False):
            base += 0.1

        # DQ-H03/H04: do NOT fold the raw related-finding COUNT into likelihood. get_related counts
        # every same-file neighbor (create_same_file_edge links any two findings in a file), so a
        # couple of unrelated INFO findings would inflate the score and flip a confirmed vuln across a
        # tier boundary (e.g. an AJAX-XSS P2 -> P1). Likelihood must reflect the finding's OWN signals,
        # not how many neighbors happen to share its file. (correlation_count is still surfaced in the
        # reasoning text; edge-strength-WEIGHTED correlation is deferred scoring work, P6.)

        # Adjust based on value type
        high_likelihood_types = [
            "aws_access_key",
            "stripe_secret_key",
            "github_pat",
            "jwt_token",
            "database_url",
            "private_key",
        ]
        if finding.value_type in high_likelihood_types:
            base += 0.2

        # enh4: IDOR/enumeration path params raise exploit likelihood.
        if "idor_candidate" in finding.tags:
            base += 0.15

        return min(base, 1.0)

    def calculate_confidence(self, finding: Finding) -> float:
        """
        Calculate confidence score.

        Args:
            finding: Finding to score

        Returns:
            Confidence score (0.0 - 1.0)
        """
        return CONFIDENCE_WEIGHT.get(finding.confidence, 0.5)

    def calculate_risk_score(
        self,
        finding: Finding,
        correlation_count: int = 0,
    ) -> float:
        """
        Calculate overall risk score.

        Args:
            finding: Finding to score
            correlation_count: Number of correlations

        Returns:
            Risk score (0.0 - 10.0)
        """
        impact = self.calculate_impact(finding)
        likelihood = self.calculate_likelihood(finding, correlation_count)
        confidence = self.calculate_confidence(finding)

        # Store component scores
        finding.impact_score = impact
        finding.likelihood_score = likelihood

        # Calculate final score
        score = impact * likelihood * confidence * 10

        return round(score, 2)

    def band_score(self, evidence_score: float, tier: RiskTier) -> float:
        """Place an evidence score inside ``tier``'s score band.

        A score inside the band is returned unchanged, so every finding whose tier follows from its
        evidence score keeps exactly that score. A score below the band (the tier was raised by a
        semantic tier rule) is mapped linearly into the band: ``low + evidence * (high - low) / 10``.
        The mapping is deterministic and monotone, so two lifted findings keep their relative
        evidence order. A score above the band is clamped to the band's upper bound so the published
        score can never claim a more severe tier than the one assigned.
        """
        low, high = TIER_SCORE_BANDS[tier]
        value = float(evidence_score)
        clamped = min(max(value, 0.0), MAX_RISK_SCORE) if math.isfinite(value) else 0.0
        if clamped >= low:
            return round(min(clamped, high), 2)
        return round(low + clamped * (high - low) / MAX_RISK_SCORE, 2)
