"""WP-H CLS-01: semantic risk tiers on top of the evidence score."""

from __future__ import annotations

import itertools
import math

import pytest

from bundleInspector.classifier.risk_model import (
    TIER_RANK,
    TIER_RULES,
    RiskClassifier,
    path_names_privileged_area,
    semantic_tier_rule,
)
from bundleInspector.classifier.scoring import TIER_SCORE_BANDS, ScoreCalculator
from bundleInspector.core.triage import (
    apply_effective_triage,
    finding_effective_risk_score,
    finding_effective_risk_tier,
)
from bundleInspector.correlator.edges import create_same_file_edge
from bundleInspector.correlator.graph import CorrelationGraph
from bundleInspector.storage.models import (
    Category,
    Confidence,
    Evidence,
    Finding,
    RiskTier,
    Severity,
)


def _finding(
    *,
    category: Category,
    value_type: str,
    severity: Severity = Severity.INFO,
    confidence: Confidence = Confidence.HIGH,
    value: str = "x",
    metadata: dict[str, object] | None = None,
    tags: list[str] | None = None,
) -> Finding:
    return Finding(
        rule_id="wph-test",
        category=category,
        severity=severity,
        confidence=confidence,
        title="t",
        description="d",
        evidence=Evidence(file_url="https://app.example/app.js", file_hash="h", line=1),
        extracted_value=value,
        value_type=value_type,
        metadata={"is_first_party": True, **(metadata or {})},
        tags=tags or [],
    )


def _flow(
    *,
    severity: Severity = Severity.HIGH,
    confidence: Confidence = Confidence.MEDIUM,
    confirmed: bool = True,
    source_kind: str = "location",
    navigation: bool = False,
    extra: dict[str, object] | None = None,
) -> Finding:
    return _finding(
        category=Category.SINK,
        value_type="taint_flow",
        severity=severity,
        confidence=confidence,
        value=f"{source_kind} -> innerhtml=",
        metadata={
            "source_kind": source_kind,
            "confirmed": confirmed,
            "evidence": "confirmed" if confirmed else "probable",
            "proof_scope": "static_dataflow",
            "security_impact": "unverified",
            **(extra or {}),
        },
        tags=["taint_flow", "dataflow_navigation" if navigation else "dataflow_xss",
              f"source:{source_kind}"],
    )


def _endpoint(value: str, method: str | None = "GET", *, value_type: str = "api_endpoint",
              confidence: Confidence = Confidence.HIGH, severity: Severity = Severity.INFO) -> Finding:
    metadata: dict[str, object] = {}
    if method is not None:
        key = "expected_method" if value_type == "request_site_candidate" else "method"
        metadata[key] = method
    return _finding(
        category=Category.ENDPOINT, value_type=value_type, value=value,
        confidence=confidence, severity=severity, metadata=metadata,
    )


def _classify(finding: Finding) -> tuple[RiskTier, float]:
    result = RiskClassifier().classify(finding)
    assert finding.risk_tier is result.tier
    assert finding.risk_score == result.score
    return result.tier, result.score


def _assert_in_band(tier: RiskTier, score: float) -> None:
    low, high = TIER_SCORE_BANDS[tier]
    assert low <= score <= high, (tier, score)


# ------------------------------------------------------------------ taint flows


def test_confirmed_location_to_innerhtml_flow_is_p1_not_p3() -> None:
    finding = _flow()

    tier, score = _classify(finding)

    assert tier is RiskTier.P1
    _assert_in_band(tier, score)
    assert semantic_tier_rule(finding) == "confirmed_high_taint_flow"
    apply_effective_triage(finding)
    assert finding_effective_risk_tier(finding) == "P1"


def test_probable_high_flow_is_p2() -> None:
    tier, score = _classify(_flow(confirmed=False))
    assert tier is RiskTier.P2
    _assert_in_band(tier, score)


def test_confirmed_postmessage_flow_is_p1_but_origin_checked_is_capped_at_p2() -> None:
    unchecked = _flow(source_kind="postmessage", confidence=Confidence.HIGH)
    checked = _flow(source_kind="postmessage", extra={"origin_checked": True})

    assert _classify(unchecked)[0] is RiskTier.P1
    assert _classify(checked)[0] is RiskTier.P2
    assert semantic_tier_rule(checked) == "origin_checked_taint_flow"


@pytest.mark.parametrize("source_kind", ["postmessage", "ajax_response"])
def test_unchecked_message_or_response_html_flow_is_at_least_p2(source_kind: str) -> None:
    finding = _flow(source_kind=source_kind, severity=Severity.MEDIUM, confirmed=False)

    tier, _score = _classify(finding)

    assert tier is RiskTier.P2
    assert semantic_tier_rule(finding) == "unchecked_message_or_response_html_flow"


def test_origin_checked_probable_medium_postmessage_flow_gets_no_rule() -> None:
    finding = _flow(
        source_kind="postmessage", severity=Severity.MEDIUM, confirmed=False,
        extra={"origin_checked": True},
    )

    assert semantic_tier_rule(finding) is None
    assert _classify(finding)[0] is RiskTier.P3


def test_unchecked_channel_rule_requires_an_html_flow_not_a_navigation_flow() -> None:
    finding = _flow(source_kind="ajax_response", severity=Severity.MEDIUM, confirmed=False,
                    navigation=True)
    assert semantic_tier_rule(finding) is None


def test_confirmed_medium_flow_is_p2_and_probable_medium_location_flow_stays_p3() -> None:
    assert _classify(_flow(severity=Severity.MEDIUM))[0] is RiskTier.P2
    probable = _flow(severity=Severity.MEDIUM, confirmed=False)
    assert semantic_tier_rule(probable) is None
    assert _classify(probable)[0] is RiskTier.P3


def test_current_document_navigation_flow_without_established_impact_stays_p3() -> None:
    finding = _flow(severity=Severity.INFO, navigation=True,
                    extra={"security_impact": "not_established"})
    assert semantic_tier_rule(finding) is None
    assert _classify(finding)[0] is RiskTier.P3


def test_high_severity_flow_without_established_impact_gets_no_rule() -> None:
    finding = _flow(extra={"security_impact": "not_established"})
    assert semantic_tier_rule(finding) is None


def test_low_confidence_unconfirmed_flow_is_capped() -> None:
    finding = _flow(confirmed=False, confidence=Confidence.LOW)
    assert semantic_tier_rule(finding) is None
    assert _classify(finding)[0] is RiskTier.P3


def test_sink_indicator_without_flow_keeps_evidence_tier() -> None:
    indicator = _finding(category=Category.SINK, value_type="dom_html_sink",
                         severity=Severity.HIGH, confidence=Confidence.MEDIUM, value=".innerHTML")
    assert semantic_tier_rule(indicator) is None
    assert _classify(indicator)[0] is RiskTier.P3


# ------------------------------------------------------------------ secrets: unchanged tiers


_SECRET_TYPES = ("aws_access_key", "stripe_secret_key", "generic_secret", "potential_secret",
                 "jwt_token", "google_api_key")


@pytest.mark.parametrize(
    ("severity", "confidence", "value_type"),
    list(itertools.product(list(Severity), list(Confidence), _SECRET_TYPES)),
)
def test_secret_tiers_equal_the_historical_evidence_tiers(
    severity: Severity, confidence: Confidence, value_type: str,
) -> None:
    finding = _finding(category=Category.SECRET, value_type=value_type, severity=severity,
                       confidence=confidence)
    classifier = RiskClassifier()
    evidence = ScoreCalculator().calculate_risk_score(finding.model_copy(deep=True))
    historical = classifier._score_to_tier(evidence, finding)

    tier, score = _classify(finding)

    assert semantic_tier_rule(finding) is None
    assert tier is historical
    _assert_in_band(tier, score)
    if TIER_SCORE_BANDS[tier][0] <= evidence:
        assert score == evidence


def test_secret_examples_keep_documented_priorities() -> None:
    critical_high = _finding(category=Category.SECRET, value_type="github_pat",
                             severity=Severity.CRITICAL, confidence=Confidence.HIGH)
    critical_low = _finding(category=Category.SECRET, value_type="aws_access_key",
                            severity=Severity.CRITICAL, confidence=Confidence.LOW)
    high_high = _finding(category=Category.SECRET, value_type="mailgun_api_key",
                         severity=Severity.HIGH, confidence=Confidence.HIGH)
    noisy = _finding(category=Category.SECRET, value_type="potential_secret",
                     severity=Severity.MEDIUM, confidence=Confidence.LOW)

    assert _classify(critical_high)[0] is RiskTier.P0
    assert _classify(critical_low)[0] is RiskTier.P1
    assert _classify(high_high)[0] is RiskTier.P2
    assert _classify(noisy)[0] is RiskTier.P3

    # core.triage low-confidence demotion keeps capping unconfirmed low-confidence evidence.
    apply_effective_triage(critical_low)
    assert finding_effective_risk_tier(critical_low) == "P2"
    assert finding_effective_risk_score(critical_low) == 4.99


# ------------------------------------------------------------------ endpoints


@pytest.mark.parametrize("method", ["POST", "PUT", "PATCH", "DELETE", "post"])
def test_state_changing_request_is_p2(method: str) -> None:
    finding = _endpoint("/api/orders", method)
    tier, score = _classify(finding)
    assert tier is RiskTier.P2
    _assert_in_band(tier, score)
    assert semantic_tier_rule(finding) == "state_changing_request"


def test_state_changing_method_from_request_contract_is_honored() -> None:
    finding = _endpoint("/api/orders", None)
    finding.metadata["request_contract"] = {"method": "DELETE", "url": "/api/orders"}
    assert semantic_tier_rule(finding) == "state_changing_request"


@pytest.mark.parametrize("method", ["GET", "HEAD", "OPTIONS", "UNKNOWN", None])
def test_plain_read_request_stays_p3(method: str | None) -> None:
    finding = _endpoint("/api/status", method)
    assert semantic_tier_rule(finding) is None
    assert _classify(finding)[0] is RiskTier.P3


@pytest.mark.parametrize(
    "value",
    [
        "/admin/users/delete",
        "/api/v1/admin/flags",
        "https://api.example.com/internal/healthz",
        "/actuator/heapdump",
        "/__debug__/toolbar",
        "/admin-api/users",
        "admin/users",
        "//cdn.example.com/backoffice/export",
    ],
)
def test_privileged_path_request_is_p2(value: str) -> None:
    finding = _endpoint(value, "GET")
    assert semantic_tier_rule(finding) == "privileged_path_request"
    assert _classify(finding)[0] is RiskTier.P2


@pytest.mark.parametrize(
    "value",
    [
        "/api/administrators-guide",
        "/api/internalization",
        "https://internal.example.com/api/users",
        "https://admin.example.com",
        "/api/items?debug=1",
        "/api/items#admin",
        "/debugger-tools/x",
        "",
    ],
)
def test_privileged_path_negatives(value: str) -> None:
    assert path_names_privileged_area(value) is False
    assert semantic_tier_rule(_endpoint(value, "GET")) is None


def test_privileged_path_scan_is_bounded() -> None:
    long_tail = "/a" * 5000 + "/admin"
    assert path_names_privileged_area(long_tail) is False
    assert path_names_privileged_area("/admin" + "/a" * 5000) is True


def test_low_confidence_request_site_candidate_is_capped_and_medium_is_promoted() -> None:
    low = _endpoint("/api/internal/settings", "PUT", value_type="request_site_candidate",
                    confidence=Confidence.LOW)
    medium = _endpoint("/api/internal/settings", "PUT", value_type="request_site_candidate",
                       confidence=Confidence.MEDIUM)

    assert semantic_tier_rule(low) is None
    assert _classify(low)[0] is RiskTier.P3
    assert semantic_tier_rule(medium) == "state_changing_request"
    assert _classify(medium)[0] is RiskTier.P2


def test_websocket_method_is_not_a_state_change_but_privileged_path_is() -> None:
    plain = _endpoint("wss://rt.example.com/socket", None, value_type="websocket_url")
    privileged = _endpoint("wss://rt.example.com/internal/socket", None, value_type="websocket_url")
    assert semantic_tier_rule(plain) is None
    assert semantic_tier_rule(privileged) == "privileged_path_request"


@pytest.mark.parametrize(
    "value_type",
    ["api_path", "full_url", "client_route", "route_path", "nextjs_page", "vite_map_deps",
     "chunk_route", "dynamic_import"],
)
def test_info_clues_stay_p3_even_with_privileged_paths(value_type: str) -> None:
    finding = _endpoint("/admin/users", "POST", value_type=value_type)
    assert semantic_tier_rule(finding) is None
    assert _classify(finding)[0] is RiskTier.P3


# ------------------------------------------------------------------ domains / debug / upload


@pytest.mark.parametrize(
    "value_type",
    ["internal_domain", "staging_domain", "k8s_service", "private_ip_10", "private_ip_172",
     "private_ip_192", "s3_bucket", "gcs_bucket", "azure_blob", "cloud_metadata_ip"],
)
def test_internal_infrastructure_references_are_p2(value_type: str) -> None:
    severity = Severity.HIGH if value_type == "cloud_metadata_ip" else Severity.MEDIUM
    finding = _finding(category=Category.DOMAIN, value_type=value_type, severity=severity)
    assert _classify(finding)[0] is RiskTier.P2


def test_low_severity_loopback_domain_stays_p3() -> None:
    finding = _finding(category=Category.DOMAIN, value_type="loopback_ip", severity=Severity.LOW)
    assert semantic_tier_rule(finding) is None
    assert _classify(finding)[0] is RiskTier.P3


def test_debug_endpoints_are_p2_but_other_debug_artifacts_keep_evidence_tier() -> None:
    actuator = _finding(category=Category.DEBUG, value_type="actuator_endpoint",
                        severity=Severity.MEDIUM, value="/actuator/env")
    graphql = _finding(category=Category.DEBUG, value_type="graphql_endpoint",
                       severity=Severity.INFO, value="/graphql")
    logging = _finding(category=Category.DEBUG, value_type="debug_logging",
                       severity=Severity.MEDIUM, confidence=Confidence.MEDIUM)

    assert _classify(actuator)[0] is RiskTier.P2
    assert semantic_tier_rule(graphql) is None
    assert _classify(graphql)[0] is RiskTier.P3
    assert semantic_tier_rule(logging) is None
    assert _classify(logging)[0] is RiskTier.P3


def test_critical_debug_endpoint_keeps_its_more_severe_evidence_tier() -> None:
    shell = _finding(category=Category.DEBUG, value_type="shell_endpoint",
                     severity=Severity.CRITICAL, value="/shell")
    tier, score = _classify(shell)
    assert tier is RiskTier.P1
    _assert_in_band(tier, score)


def test_upload_validation_is_p2_but_plain_upload_surface_is_p3() -> None:
    validation = _finding(category=Category.UPLOAD, value_type="client_side_file_validation",
                          severity=Severity.MEDIUM, confidence=Confidence.MEDIUM)
    surface = _finding(category=Category.UPLOAD, value_type="file_upload",
                       severity=Severity.LOW, confidence=Confidence.MEDIUM)
    assert _classify(validation)[0] is RiskTier.P2
    assert _classify(surface)[0] is RiskTier.P3


def test_flags_and_config_have_no_semantic_rule() -> None:
    flag = _finding(category=Category.FLAG, value_type="feature_flag", severity=Severity.HIGH)
    config = _finding(category=Category.CONFIG, value_type="firebase_config",
                      severity=Severity.MEDIUM)
    assert semantic_tier_rule(flag) is None
    assert semantic_tier_rule(config) is None


# ------------------------------------------------------------------ invariants


def _matrix() -> list[Finding]:
    findings = []
    for category, severity, confidence in itertools.product(
        list(Category), list(Severity), list(Confidence),
    ):
        findings.append(_finding(category=category, value_type="x", severity=severity,
                                 confidence=confidence))
    findings.extend([
        _flow(), _flow(confirmed=False), _flow(severity=Severity.MEDIUM),
        _flow(source_kind="postmessage", confidence=Confidence.HIGH),
        _endpoint("/api/a", "POST"), _endpoint("/admin/a"), _endpoint("/api/a"),
        _finding(category=Category.DOMAIN, value_type="internal_domain", severity=Severity.MEDIUM),
    ])
    return findings


def test_every_published_score_lies_in_its_tier_band_and_orders_like_the_tier() -> None:
    classified = [_classify(finding) for finding in _matrix()]

    for tier, score in classified:
        _assert_in_band(tier, score)
    for (tier_a, score_a), (tier_b, score_b) in itertools.combinations(classified, 2):
        if TIER_RANK[tier_a] < TIER_RANK[tier_b]:
            assert score_a > score_b
        elif TIER_RANK[tier_b] < TIER_RANK[tier_a]:
            assert score_b > score_a


def test_classification_is_deterministic_and_neighbor_independent() -> None:
    target = _flow()
    neighbors = [_endpoint(f"/api/n{index}") for index in range(20)]
    graph = CorrelationGraph()
    for neighbor in neighbors:
        graph.add_edge(create_same_file_edge(target.id, neighbor.id, "https://app.example/app.js"))

    alone = RiskClassifier().classify(target.model_copy(deep=True))
    crowded = RiskClassifier().classify(target.model_copy(deep=True), graph)
    again = RiskClassifier().classify(target.model_copy(deep=True), graph)

    assert (alone.tier, alone.score) == (crowded.tier, crowded.score) == (again.tier, again.score)


def test_rule_never_lowers_a_more_severe_evidence_tier() -> None:
    finding = _flow(severity=Severity.CRITICAL, confidence=Confidence.HIGH)
    evidence = ScoreCalculator().calculate_risk_score(finding.model_copy(deep=True))
    assert evidence >= 5.0
    tier, score = _classify(finding)
    assert tier is RiskTier.P1
    assert score == evidence


def test_noise_still_demotes_a_rule_raised_tier_and_confirmed_flow_is_never_noise() -> None:
    vendor_domain = _finding(category=Category.DOMAIN, value_type="internal_domain",
                             severity=Severity.MEDIUM, metadata={"third_party_file": "jquery"})
    confirmed_in_vendor = _flow(extra={"likely_fp": True})
    _classify(vendor_domain)
    _classify(confirmed_in_vendor)

    apply_effective_triage(vendor_domain)
    apply_effective_triage(confirmed_in_vendor)

    assert vendor_domain.risk_tier is RiskTier.P2
    assert finding_effective_risk_tier(vendor_domain) == "P3"
    assert finding_effective_risk_score(vendor_domain) == 0.0
    assert finding_effective_risk_tier(confirmed_in_vendor) == "P1"


def test_reasoning_names_the_applied_rule() -> None:
    result = RiskClassifier().classify(_endpoint("/api/a", "POST"))
    assert "Tier rule state_changing_request -> P2" in result.reasoning
    plain = RiskClassifier().classify(_endpoint("/api/a", "GET"))
    assert "Tier rule" not in plain.reasoning


def test_every_rule_id_has_a_tier_and_description() -> None:
    for rule, (tier, description) in TIER_RULES.items():
        assert isinstance(tier, RiskTier) and tier is not RiskTier.P3
        assert rule and description


@pytest.mark.parametrize(
    ("evidence", "tier", "expected"),
    [
        (2.86, RiskTier.P1, 5.57),
        (4.08, RiskTier.P1, 5.81),
        (0.3, RiskTier.P2, 3.06),
        (3.2, RiskTier.P2, 3.2),
        (6.0, RiskTier.P0, 8.8),
        (8.0, RiskTier.P0, 8.0),
        (8.0, RiskTier.P1, 6.99),
        (1.2, RiskTier.P3, 1.2),
        (-1.0, RiskTier.P2, 3.0),
        (math.nan, RiskTier.P2, 3.0),
        (math.inf, RiskTier.P1, 5.0),
        (99.0, RiskTier.P0, 10.0),
    ],
)
def test_band_score(evidence: float, tier: RiskTier, expected: float) -> None:
    assert ScoreCalculator().band_score(evidence, tier) == expected
