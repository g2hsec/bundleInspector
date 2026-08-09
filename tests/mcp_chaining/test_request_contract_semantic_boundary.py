"""RED contract for non-HTTP request-contract denial in privileged MCP."""

from __future__ import annotations

import pytest

from bundleInspector.mcp_server.contract import AnalysisKind, AvailabilityState
from bundleInspector.mcp_server.privileged.grant import (
    GrantTier,
    PrivilegedGrant,
)
from bundleInspector.mcp_server.privileged.projector import (
    PrivilegedAnalysisProjector,
)
from bundleInspector.mcp_server.privileged.service import (
    ContextUnavailable,
    PassiveAnalysisBinding,
    PassiveMCPService,
)
from bundleInspector.storage.models import (
    Category,
    Confidence,
    Evidence,
    Finding,
    Report,
    Severity,
)

_KEY = b"k" * 32
_RAW_KEY = "semantic-boundary-job"
_PRINCIPAL = "principal"


def _finding(value_type: str) -> Finding:
    return Finding(
        id=f"finding-{value_type}",
        rule_id="route-detector" if value_type == "client_route" else "endpoints",
        category=Category.ENDPOINT,
        severity=Severity.MEDIUM,
        confidence=Confidence.HIGH,
        title=f"Finding {value_type}",
        evidence=Evidence(
            file_url="https://example.test/app.js",
            file_hash="a" * 64,
            line=1,
        ),
        extracted_value=(
            "/catalog/admin"
            if value_type == "client_route"
            else "wss://example.test/socket"
            if value_type == "websocket_url"
            else "/api/items"
        ),
        value_type=value_type,
        tags=["route"] if value_type == "client_route" else ["http"],
        metadata={
            "kind": "route_catalog" if value_type == "client_route" else "request",
            "request_contract": {
                "method": "POST",
                "url": "/api/items",
                "headers": {"Content-Type": "application/json"},
                "query_params": {"page": "1"},
                "body": {"kind": "json", "shape": {"name": "string"}},
                "confidence": "high",
                "notes": [],
            },
        },
    )


def _report(value_type: str, *, include_contract: bool = True) -> Report:
    finding = _finding(value_type)
    if not include_contract:
        finding.metadata.pop("request_contract")
    report = Report(
        id="semantic-boundary-report",
        job_id=_RAW_KEY,
        findings=[finding],
    )
    report.compute_summary()
    return report


class _Loader:
    def __init__(self, report: Report) -> None:
        self._report = report

    async def get_report(
        self,
        raw_key: str,
        principal_id: str,
    ) -> Report | None:
        if raw_key == _RAW_KEY and principal_id == _PRINCIPAL:
            return self._report
        return None


def _service(report: Report) -> PassiveMCPService:
    return PassiveMCPService(
        grant=PrivilegedGrant(
            principal_id=_PRINCIPAL,
            tier=GrantTier.PASSIVE,
            analysis_ids=(_RAW_KEY,),
            permitted_tools=("get_request_contract",),
            expiry_epoch_seconds=10**12,
            nonce="nonce",
            policy_revision="policy",
        ),
        projector=PrivilegedAnalysisProjector(_KEY),
        loader=_Loader(report),
        bindings=(
            PassiveAnalysisBinding(
                raw_key=_RAW_KEY,
                analysis_kind=AnalysisKind.LOCAL,
            ),
        ),
        clock=lambda: 1_000,
    )


@pytest.mark.asyncio
@pytest.mark.parametrize("value_type", ("client_route", "websocket_url"))
async def test_non_http_contract_is_unavailable_across_every_privileged_path(
    value_type: str,
) -> None:
    report = _report(value_type)
    finding = report.findings[0]
    projector = PrivilegedAnalysisProjector(_KEY)

    manifest = projector.build_manifest(
        report,
        analysis_kind=AnalysisKind.LOCAL,
        raw_analysis_key=_RAW_KEY,
    )
    feature = next(
        item
        for item in manifest.feature_availability
        if item.feature == "request_contract"
    )
    context = projector.finding_context(
        report,
        finding,
        analysis_kind=AnalysisKind.LOCAL,
        raw_analysis_key=_RAW_KEY,
    )
    link = next(
        item
        for item in context.links
        if item.component.value == "request_contract"
    )

    assert feature.state is AvailabilityState.UNAVAILABLE
    assert feature.reason_code is not None
    assert feature.reason_code.value == "request_contract_not_detected"
    assert link.state is AvailabilityState.UNAVAILABLE
    assert link.reason_code is not None
    assert link.reason_code.value == "request_contract_not_detected"
    assert (
        projector.request_contract(
            report,
            finding,
            raw_analysis_key=_RAW_KEY,
        )
        is None
    )

    service = _service(report)
    with pytest.raises(ContextUnavailable):
        await service.get_request_contract(
            projector.analysis_id(_RAW_KEY),
            projector.finding_id(finding.id, _RAW_KEY),
        )


def test_forged_non_http_contract_does_not_change_projection_revision_material() -> None:
    projector = PrivilegedAnalysisProjector(_KEY)
    with_contract = _report("client_route")
    without_contract = _report("client_route", include_contract=False)

    left = projector.analysis_ref(
        with_contract,
        analysis_kind=AnalysisKind.LOCAL,
        raw_analysis_key=_RAW_KEY,
    )
    right = projector.analysis_ref(
        without_contract,
        analysis_kind=AnalysisKind.LOCAL,
        raw_analysis_key=_RAW_KEY,
    )

    assert left.analysis_revision == right.analysis_revision
    assert left.projection_revision == right.projection_revision


@pytest.mark.asyncio
async def test_ordinary_http_contract_remains_available_across_privileged_paths() -> None:
    report = _report("api_endpoint")
    finding = report.findings[0]
    projector = PrivilegedAnalysisProjector(_KEY)

    manifest = projector.build_manifest(
        report,
        analysis_kind=AnalysisKind.LOCAL,
        raw_analysis_key=_RAW_KEY,
    )
    feature = next(
        item
        for item in manifest.feature_availability
        if item.feature == "request_contract"
    )
    context = projector.finding_context(
        report,
        finding,
        analysis_kind=AnalysisKind.LOCAL,
        raw_analysis_key=_RAW_KEY,
    )
    link = next(
        item
        for item in context.links
        if item.component.value == "request_contract"
    )

    assert feature.state is AvailabilityState.AVAILABLE
    assert link.state is AvailabilityState.AVAILABLE
    assert (
        projector.request_contract(
            report,
            finding,
            raw_analysis_key=_RAW_KEY,
        )
        is not None
    )

    service = _service(report)
    view = await service.get_request_contract(
        projector.analysis_id(_RAW_KEY),
        projector.finding_id(finding.id, _RAW_KEY),
    )
    assert view.method == "POST"
