from __future__ import annotations

from bundleInspector.mcp_server.contract import AnalysisKind, FindingQuery
from bundleInspector.mcp_server.privileged import PrivilegedAnalysisProjector
from bundleInspector.storage.models import (
    Category,
    Confidence,
    Evidence,
    Finding,
    Report,
    RiskTier,
    Severity,
)

KEY = b"effective-triage-projection-key!!"


def _finding(
    finding_id: str,
    *,
    severity: Severity,
    risk_tier: RiskTier,
    risk_score: float,
    metadata: dict[str, object] | None = None,
) -> Finding:
    return Finding(
        id=finding_id,
        rule_id="triage-projection",
        category=Category.ENDPOINT,
        severity=severity,
        confidence=Confidence.HIGH,
        title=f"Finding {finding_id}",
        evidence=Evidence(
            file_url=f"https://example.test/{finding_id}.js",
            file_hash=finding_id,
            line=1,
        ),
        extracted_value="/api/items",
        value_type="endpoint",
        risk_tier=risk_tier,
        risk_score=risk_score,
        metadata=metadata or {},
    )


def _report() -> Report:
    return Report(
        id="triage-report",
        job_id="triage-job",
        findings=[
            _finding(
                "noise",
                severity=Severity.CRITICAL,
                risk_tier=RiskTier.P0,
                risk_score=9.5,
                metadata={"likely_fp": True},
            ),
            _finding(
                "candidate",
                severity=Severity.HIGH,
                risk_tier=RiskTier.P1,
                risk_score=7.0,
            ),
            _finding(
                "confirmed",
                severity=Severity.LOW,
                risk_tier=RiskTier.P2,
                risk_score=3.0,
                metadata={"confirmed": True},
            ),
        ],
    )


def _query(query: FindingQuery | None = None):
    projector = PrivilegedAnalysisProjector(KEY)
    return projector.query_findings(
        _report(),
        analysis_kind=AnalysisKind.LOCAL,
        raw_analysis_key="triage-job",
        principal_id="analyst",
        query=query,
        limit=100,
    )


def test_summary_exposes_effective_priority_and_preserves_raw_priority() -> None:
    page = _query(FindingQuery(is_noise=True))

    assert page.total == 1
    summary = page.findings[0]
    assert summary.severity == "info"
    assert summary.risk_tier == "P3"
    assert summary.risk_score_permille == 0
    assert summary.raw_severity == "critical"
    assert summary.raw_risk_tier == "P0"
    assert summary.raw_risk_score_permille == 9500
    assert summary.is_noise is True
    assert summary.likely_false_positive is True

    report = _report()
    projector = PrivilegedAnalysisProjector(KEY)
    node = projector._neighborhood_node(
        report,
        report.findings[0],
        analysis_ref=projector.analysis_ref(
            report,
            analysis_kind=AnalysisKind.LOCAL,
            raw_analysis_key="triage-job",
        ),
        scope="triage-job",
        hop=0,
    )
    assert node.severity == "info"
    assert node.risk_tier == "P3"


def test_exact_triage_filters_are_independent_and_confirmation_wins_noise() -> None:
    assert _query(FindingQuery(is_noise=False)).total == 2
    assert _query(FindingQuery(confirmed=True)).total == 1
    assert _query(FindingQuery(confirmed=False)).total == 2
    assert _query(FindingQuery(likely_false_positive=True)).total == 1
    assert _query(FindingQuery(likely_false_positive=False)).total == 2

    report = _report()
    report.findings[0].metadata["confirmed"] = True
    page = PrivilegedAnalysisProjector(KEY).query_findings(
        report,
        analysis_kind=AnalysisKind.LOCAL,
        raw_analysis_key="triage-job",
        principal_id="analyst",
        query=FindingQuery(confirmed=True, is_noise=False),
        limit=100,
    )
    assert page.total == 2


def test_default_operational_order_prioritizes_confirmed_and_puts_noise_last() -> None:
    page = _query()
    titles = [finding.title for finding in page.findings]

    assert titles == ["Finding confirmed", "Finding candidate", "Finding noise"]
