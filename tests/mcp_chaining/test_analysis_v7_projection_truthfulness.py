from __future__ import annotations

import pytest

from bundleInspector.core.runtime_observation import mark_runtime_observation
from bundleInspector.mcp_server.contract import AnalysisKind, FindingQuery
from bundleInspector.mcp_server.privileged import PrivilegedAnalysisProjector
from bundleInspector.storage.models import (
    Category,
    Confidence,
    Evidence,
    Finding,
    JSAsset,
    Report,
    Severity,
)


def _finding(
    *,
    finding_id: str,
    file_url: str,
    file_hash: str,
    tags: list[str] | None = None,
) -> Finding:
    return Finding(
        id=finding_id,
        rule_id="rule",
        category=Category.ENDPOINT,
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        title="Endpoint",
        evidence=Evidence(
            file_url=file_url,
            file_hash=file_hash,
            line=1,
        ),
        extracted_value="/api/items",
        tags=list(tags or []),
    )


def _report(
    *,
    assets: list[JSAsset],
    findings: list[Finding],
) -> Report:
    report = Report(
        id="report-v7",
        job_id="job-v7",
        assets=assets,
        findings=findings,
        config={
            "correlation_quality": {
                "revision": "correlation-quality-v1",
                "state": "complete",
                "reason_code": "correlation_analysis_complete",
                "candidate_attempts": 0,
                "emitted": 0,
                "duplicate_dropped": 0,
                "truncated_candidates": 0,
                "truncated_candidates_lower_bound": 0,
                "truncated_candidates_unknown": 0,
            }
        },
    )
    mark_runtime_observation(
        report,
        state="not_collected",
        observed_request_count=0,
        reason_code="analysis_mode_local",
    )
    report.compute_summary()
    return report


def _projector() -> PrivilegedAnalysisProjector:
    return PrivilegedAnalysisProjector(b"k" * 32)


def test_analysis_v7_uses_persisted_parser_backend_not_language_hint() -> None:
    asset = JSAsset(
        id="asset",
        url="https://example.test/app.ts",
        content_hash="a" * 64,
        language_hint="typescript",
        parser_used="esprima",
        parse_success=True,
    )
    finding = _finding(
        finding_id="finding",
        file_url=asset.url,
        file_hash=asset.content_hash,
    )
    report = _report(assets=[asset], findings=[finding])
    projector = _projector()

    manifest = projector.build_manifest(
        report,
        analysis_kind=AnalysisKind.LOCAL,
        raw_analysis_key=report.id,
    )
    provenance = projector.provenance(
        report,
        assets=(asset,),
        analysis_kind=AnalysisKind.LOCAL,
        raw_analysis_key=report.id,
        principal_id="principal",
    )
    parser_record = next(
        record for record in provenance.records if record.kind.value == "parser"
    )
    parser_attributes = {
        attribute.name: attribute.value for attribute in parser_record.attributes
    }

    assert manifest.schema_version == "mcp-ai-analysis-7"
    assert manifest.parser_identities == ("esprima",)
    assert parser_attributes["backend"] == "esprima"
    assert parser_attributes["language"] == "typescript"


@pytest.mark.parametrize(
    (
        "asset_present",
        "resolved_count",
        "unresolved_count",
        "expected_state",
        "expected_reason",
    ),
    (
        (True, 1, 0, "available", None),
        (True, 1, 1, "truncated", "provenance_incomplete"),
        (True, 0, 1, "truncated", "provenance_incomplete"),
        (False, 0, 1, "unavailable", "provenance_not_available"),
        (True, 0, 0, "available", None),
    ),
)
def test_analysis_v7_manifest_provenance_availability_is_truthful(
    asset_present: bool,
    resolved_count: int,
    unresolved_count: int,
    expected_state: str,
    expected_reason: str | None,
) -> None:
    asset = JSAsset(
        id="asset",
        url="https://example.test/app.js",
        content_hash="a" * 64,
        parser_used="esprima",
    )
    findings = [
        *[
            _finding(
                finding_id=f"resolved-{index}",
                file_url=asset.url,
                file_hash=asset.content_hash,
            )
            for index in range(resolved_count)
        ],
        *[
            _finding(
                finding_id=f"unresolved-{index}",
                file_url="https://example.test/missing.js",
                file_hash="b" * 64,
            )
            for index in range(unresolved_count)
        ],
    ]
    report = _report(
        assets=[asset] if asset_present else [],
        findings=findings,
    )

    manifest = _projector().build_manifest(
        report,
        analysis_kind=AnalysisKind.LOCAL,
        raw_analysis_key=report.id,
    )
    provenance = next(
        feature
        for feature in manifest.feature_availability
        if feature.feature == "provenance"
    )

    assert provenance.state.value == expected_state
    assert (
        provenance.reason_code.value if provenance.reason_code is not None else None
    ) == expected_reason


def test_analysis_v7_unresolved_finding_does_not_advertise_provenance() -> None:
    asset = JSAsset(
        id="asset",
        url="https://example.test/app.js",
        content_hash="a" * 64,
        parser_used="esprima",
    )
    finding = _finding(
        finding_id="finding",
        file_url="https://example.test/other.js",
        file_hash="b" * 64,
    )
    report = _report(assets=[asset], findings=[finding])

    context = _projector().finding_context(
        report,
        finding,
        analysis_kind=AnalysisKind.LOCAL,
        raw_analysis_key=report.id,
    )
    provenance = next(
        link for link in context.links if link.component.value == "provenance"
    )

    assert provenance.state.value == "unavailable"
    assert provenance.reason_code is not None
    assert provenance.reason_code.value == "provenance_not_available"


@pytest.mark.parametrize("tag_count", (49, 50, 51, 5_001))
def test_analysis_v7_tag_filter_uses_full_canonical_set_and_reports_loss(
    tag_count: int,
) -> None:
    tags = [f"tag-{index}" for index in range(tag_count)]
    target = tags[-1]
    asset = JSAsset(
        id="asset",
        url="https://example.test/app.js",
        content_hash="a" * 64,
        parser_used="esprima",
    )
    finding = _finding(
        finding_id="finding",
        file_url=asset.url,
        file_hash=asset.content_hash,
        tags=tags,
    )
    report = _report(assets=[asset], findings=[finding])

    page = _projector().query_findings(
        report,
        analysis_kind=AnalysisKind.LOCAL,
        raw_analysis_key=report.id,
        principal_id="principal",
        query=FindingQuery(tag=target),
    )

    assert page.total == 1
    summary = page.findings[0]
    assert summary.tags_total == tag_count
    assert summary.tags_truncated is (tag_count > 50)
    assert len(summary.tags) == min(tag_count, 50)


def test_analysis_v7_manifest_projects_closed_correlation_quality() -> None:
    report = _report(assets=[], findings=[])

    manifest = _projector().build_manifest(
        report,
        analysis_kind=AnalysisKind.LOCAL,
        raw_analysis_key=report.id,
    )

    assert manifest.correlation_quality.model_dump(mode="json") == {
        "state": "complete",
        "reason_code": "correlation_analysis_complete",
        "candidate_attempts": 0,
        "emitted": 0,
        "duplicate_dropped": 0,
        "truncated_candidates": 0,
        "truncated_candidates_lower_bound": 0,
        "truncated_candidates_unknown": 0,
    }
