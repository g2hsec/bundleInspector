"""
Risk classification model.

A finding's tier is the more severe of two independent decisions:

1. **Evidence tier** -- the historical thresholds on the evidence score
   (``impact * likelihood * confidence * 10``): P0 for a critical, high-confidence secret or a score
   >= 7.0, P1 for a score >= 5.0 or any critical finding, P2 for a score >= 3.0, otherwise P3.
2. **Semantic tier rule** -- a fixed table (:data:`TIER_RULES`) for evidence whose priority the
   multiplicative score cannot express (a confirmed DOM-XSS flow multiplies out to ~2.9, the same
   value as an informational path literal). A rule can only raise a tier, never lower it, and it
   applies only to evidence that is confirmed or at least medium confidence, so low-confidence
   evidence stays capped by the evidence tier (``core.triage`` additionally caps unconfirmed
   low-confidence P0/P1 to an effective P2).

When a rule raises the tier, ``risk_score`` is lifted into that tier's score band (see
``ScoreCalculator.band_score``); otherwise the evidence score is published unchanged. Secrets have no
semantic rule, so their tiers and scores keep the historical evidence model except that a P0/P1
assigned by the categorical secret/critical rules is placed inside its band. Likelihood never
depends on the number of correlated neighbours (DQ-H03/H04), so tiers are deterministic per finding.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from bundleInspector.classifier.scoring import ScoreCalculator
from bundleInspector.correlator.graph import CorrelationGraph
from bundleInspector.storage.models import (
    Category,
    Confidence,
    Finding,
    RiskTier,
    Severity,
)

# Most severe first; a lower rank is a more severe tier.
TIER_RANK: dict[RiskTier, int] = {
    RiskTier.P0: 0,
    RiskTier.P1: 1,
    RiskTier.P2: 2,
    RiskTier.P3: 3,
}

# Documented semantic tier rules (rule id -> (tier, description)). The table is the single source
# of the rule vocabulary used in ``RiskScore.reasoning`` and in tests.
TIER_RULES: dict[str, tuple[RiskTier, str]] = {
    "confirmed_high_taint_flow": (
        RiskTier.P1,
        "confirmed static source-to-sink flow with high/critical severity",
    ),
    "origin_checked_taint_flow": (
        RiskTier.P2,
        "confirmed high/critical flow whose message handler checks the sender origin",
    ),
    "probable_high_taint_flow": (
        RiskTier.P2,
        "probable (approximated) source-to-sink flow with high/critical severity",
    ),
    "confirmed_medium_taint_flow": (
        RiskTier.P2,
        "confirmed static source-to-sink flow with medium severity",
    ),
    "unchecked_message_or_response_html_flow": (
        RiskTier.P2,
        "HTML/code-sink flow from an unchecked postMessage or a server response",
    ),
    "state_changing_request": (
        RiskTier.P2,
        "request site using a state-changing method (POST/PUT/PATCH/DELETE)",
    ),
    "privileged_path_request": (
        RiskTier.P2,
        "request site whose path names an admin/internal/debug/actuator area",
    ),
    "debug_endpoint": (
        RiskTier.P2,
        "debug/administrative endpoint reference with medium or higher severity",
    ),
    "internal_infrastructure_reference": (
        RiskTier.P2,
        "internal/staging host, private IP, metadata host or cloud-storage bucket reference",
    ),
    "upload_validation_surface": (
        RiskTier.P2,
        "client-side upload validation surface with medium or higher severity",
    ),
}

_SEVERITY_RANK: dict[Severity, int] = {
    Severity.CRITICAL: 4,
    Severity.HIGH: 3,
    Severity.MEDIUM: 2,
    Severity.LOW: 1,
    Severity.INFO: 0,
}
_HIGH_OR_ABOVE = _SEVERITY_RANK[Severity.HIGH]
_MEDIUM_OR_ABOVE = _SEVERITY_RANK[Severity.MEDIUM]
_LOW_OR_ABOVE = _SEVERITY_RANK[Severity.LOW]

_STATE_CHANGING_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})
_METHOD_REQUEST_VALUE_TYPES = frozenset({"api_endpoint", "request_site_candidate"})
_PATH_REQUEST_VALUE_TYPES = frozenset({"api_endpoint", "request_site_candidate", "websocket_url"})
# Whole path tokens (segments split on "-", "_" and ".") that name a privileged area.
_PRIVILEGED_PATH_TOKENS = frozenset({
    "actuator",
    "admin",
    "administration",
    "administrator",
    "backoffice",
    "debug",
    "internal",
    "superadmin",
    "sysadmin",
})
_UNCHECKED_CHANNEL_SOURCES = frozenset({"postmessage", "ajax_response"})
# Bounds keep the path scan linear and independent of attacker-sized literals.
_MAX_PATH_CHARS = 2048
_MAX_PATH_SEGMENTS = 64


@dataclass
class RiskScore:
    """Risk score result."""

    tier: RiskTier
    score: float
    impact: float
    likelihood: float
    confidence: float
    reasoning: str


def _metadata(finding: Finding) -> dict[str, Any]:
    return finding.metadata if isinstance(finding.metadata, dict) else {}


def _request_method(finding: Finding, metadata: dict[str, Any]) -> str:
    """Return the declared HTTP method of a request finding, upper-cased, or ``""``."""
    if finding.value_type == "request_site_candidate":
        candidates: tuple[object, ...] = (metadata.get("expected_method"),)
    else:
        contract = metadata.get("request_contract")
        candidates = (
            metadata.get("method"),
            contract.get("method") if isinstance(contract, dict) else None,
        )
    for value in candidates:
        if isinstance(value, str) and value.strip():
            return value.strip().upper()
    return ""


def _url_path(value: str) -> str:
    """Return the path component of a URL or path literal without query/fragment."""
    text = value[:_MAX_PATH_CHARS]
    scheme_end = text.find("://")
    if scheme_end >= 0:
        slash = text.find("/", scheme_end + 3)
        text = text[slash:] if slash >= 0 else ""
    elif text.startswith("//"):
        slash = text.find("/", 2)
        text = text[slash:] if slash >= 0 else ""
    for separator in ("?", "#"):
        cut = text.find(separator)
        if cut >= 0:
            text = text[:cut]
    return text


def path_names_privileged_area(value: str) -> bool:
    """Return whether a URL/path literal has an admin/internal/debug path token.

    Only the path is inspected (hosts are classified by the domain detector). A segment matches
    when one of its ``-``/``_``/``.``-separated tokens equals a privileged token, so ``/admin-api``
    and ``/__debug__`` match while ``/administrators-guide`` or ``/internalization`` do not.
    """
    if not isinstance(value, str) or not value:
        return False
    segments = _url_path(value).split("/", _MAX_PATH_SEGMENTS)[:_MAX_PATH_SEGMENTS]
    for segment in segments:
        if not segment:
            continue
        lowered = segment.lower()
        for token in lowered.replace("_", "-").replace(".", "-").split("-"):
            if token in _PRIVILEGED_PATH_TOKENS:
                return True
    return False


def semantic_tier_rule(finding: Finding) -> str | None:
    """Return the id of the most severe semantic tier rule that applies to ``finding``.

    The result is a key of :data:`TIER_RULES`, or ``None`` when no rule applies. Every rule requires
    confirmed evidence or at least medium confidence. Flow, debug, domain and upload rules are also
    gated on the detector's severity; request rules are not, because request sites are inventory
    evidence that detectors emit at informational severity and their priority comes from the
    method or path semantics.
    """
    metadata = _metadata(finding)
    confirmed = metadata.get("confirmed") is True
    if finding.confidence == Confidence.LOW and not confirmed:
        return None
    severity = _SEVERITY_RANK.get(finding.severity, 0)
    category = finding.category
    value_type = finding.value_type or ""

    if category == Category.SINK and value_type == "taint_flow":
        if severity < _LOW_OR_ABOVE or metadata.get("security_impact") == "not_established":
            return None
        origin_checked = metadata.get("origin_checked") is True
        if confirmed and severity >= _HIGH_OR_ABOVE:
            return "origin_checked_taint_flow" if origin_checked else "confirmed_high_taint_flow"
        if severity >= _HIGH_OR_ABOVE:
            return "probable_high_taint_flow"
        if confirmed and severity >= _MEDIUM_OR_ABOVE:
            return "confirmed_medium_taint_flow"
        source_kind = metadata.get("source_kind")
        if (
            "dataflow_xss" in (finding.tags or [])
            and source_kind in _UNCHECKED_CHANNEL_SOURCES
            and not (source_kind == "postmessage" and origin_checked)
        ):
            return "unchecked_message_or_response_html_flow"
        return None

    if category == Category.ENDPOINT:
        if (
            value_type in _METHOD_REQUEST_VALUE_TYPES
            and _request_method(finding, metadata) in _STATE_CHANGING_METHODS
        ):
            return "state_changing_request"
        if value_type in _PATH_REQUEST_VALUE_TYPES and path_names_privileged_area(
            finding.extracted_value or ""
        ):
            return "privileged_path_request"
        return None

    if category == Category.DEBUG:
        if value_type.endswith("_endpoint") and severity >= _MEDIUM_OR_ABOVE:
            return "debug_endpoint"
        return None

    if category == Category.DOMAIN:
        return "internal_infrastructure_reference" if severity >= _MEDIUM_OR_ABOVE else None

    if category == Category.UPLOAD:
        return "upload_validation_surface" if severity >= _MEDIUM_OR_ABOVE else None

    return None


class RiskClassifier:
    """
    Classify findings by risk level.

    Uses a model combining:
    - Impact (what's the potential damage)
    - Likelihood (how likely is exploitation)
    - Confidence (how sure are we about the finding)
    - Semantic tier rules for evidence whose priority the product cannot express
    """

    def __init__(self) -> None:
        self._calculator = ScoreCalculator()

    def classify(
        self,
        finding: Finding,
        graph: CorrelationGraph | None = None,
    ) -> RiskScore:
        """
        Classify a finding's risk level.

        Args:
            finding: Finding to classify
            graph: Optional correlation graph

        Returns:
            RiskScore
        """
        # Count correlations
        correlation_count = 0
        if graph:
            correlation_count = len(graph.get_related(finding.id))

        # Calculate the evidence score and its tier
        evidence_score = self._calculator.calculate_risk_score(finding, correlation_count)
        tier = self._score_to_tier(evidence_score, finding)

        # A semantic tier rule may raise (never lower) the tier
        rule = semantic_tier_rule(finding)
        applied_rule: str | None = None
        if rule is not None:
            rule_tier = TIER_RULES[rule][0]
            if TIER_RANK[rule_tier] < TIER_RANK[tier]:
                tier = rule_tier
                applied_rule = rule

        # Keep the published score inside the assigned tier's band
        score = self._calculator.band_score(evidence_score, tier)

        # Build reasoning
        reasoning = self._build_reasoning(
            finding, score, tier, correlation_count, applied_rule=applied_rule,
        )

        # Update finding
        finding.risk_score = score
        finding.risk_tier = tier

        return RiskScore(
            tier=tier,
            score=score,
            impact=finding.impact_score,
            likelihood=finding.likelihood_score,
            confidence=self._calculator.calculate_confidence(finding),
            reasoning=reasoning,
        )

    def classify_all(
        self,
        findings: list[Finding],
        graph: CorrelationGraph | None = None,
    ) -> list[RiskScore]:
        """
        Classify all findings.

        Args:
            findings: Findings to classify
            graph: Optional correlation graph

        Returns:
            List of RiskScore
        """
        return [self.classify(f, graph) for f in findings]

    def _score_to_tier(self, score: float, finding: Finding) -> RiskTier:
        """Determine the evidence tier from the evidence score and finding."""
        # P0: Critical secrets with high confidence
        if (
            finding.category == Category.SECRET
            and finding.severity == Severity.CRITICAL
            and finding.confidence == Confidence.HIGH
        ):
            return RiskTier.P0

        # P0: Very high scores
        if score >= 7.0:
            return RiskTier.P0

        # P1: High scores or critical findings
        if score >= 5.0:
            return RiskTier.P1

        if finding.severity == Severity.CRITICAL:
            return RiskTier.P1

        # P2: Medium scores
        if score >= 3.0:
            return RiskTier.P2

        # P3: Low scores
        return RiskTier.P3

    def _build_reasoning(
        self,
        finding: Finding,
        score: float,
        tier: RiskTier,
        correlation_count: int,
        *,
        applied_rule: str | None = None,
    ) -> str:
        """Build human-readable reasoning."""
        parts = []

        # Category
        parts.append(f"Category: {finding.category.value}")

        # Severity
        parts.append(f"Severity: {finding.severity.value}")

        # Confidence
        parts.append(f"Confidence: {finding.confidence.value}")

        # Correlations
        if correlation_count > 0:
            parts.append(f"Correlated with {correlation_count} other findings")

        # Score breakdown
        parts.append(
            f"Score: {score:.1f}/10 "
            f"(Impact: {finding.impact_score:.2f}, "
            f"Likelihood: {finding.likelihood_score:.2f})"
        )

        # Semantic tier rule
        if applied_rule is not None:
            rule_tier, description = TIER_RULES[applied_rule]
            parts.append(f"Tier rule {applied_rule} -> {rule_tier.value}: {description}")

        return ". ".join(parts)


def classify_findings(
    findings: list[Finding],
    graph: CorrelationGraph | None = None,
) -> list[RiskScore]:
    """
    Convenience function to classify findings.

    Args:
        findings: Findings to classify
        graph: Optional correlation graph

    Returns:
        List of RiskScore
    """
    classifier = RiskClassifier()
    return classifier.classify_all(findings, graph)
