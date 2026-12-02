"""PassiveMCPService — grant-gated passive dispatch (sub-increment 2c).

Covers the full evidence loop, grant gating with indistinguishable denials (MCP-AI-004/021/026),
audit-before-data (MCP-AI-041, fail-closed), and cross-principal/tier/id isolation.
"""

from __future__ import annotations

import pytest

from bundleInspector.core.report_context import dashboard_analysis_ref, dashboard_finding_ref
from bundleInspector.core.report_finalizer import FINALIZATION_CONFIG_KEY, finalize_report
from bundleInspector.mcp_server.contract import AnalysisKind, FinalizationState, FindingQuery
from bundleInspector.mcp_server.privileged import (
    AuditError,
    AuditEvent,
    GrantTier,
    PassiveAnalysisBinding,
    PassiveMCPService,
    PassiveResourceUnavailable,
    PrivilegedAnalysisProjector,
    PrivilegedGrant,
    RecordingAuditSink,
    RevisionConflict,
)
from bundleInspector.mcp_server.privileged.service import ContextUnavailable
from bundleInspector.storage.models import (
    Category,
    Confidence,
    Evidence,
    Finding,
    Report,
    RiskTier,
    Severity,
)

KEY = b"k" * 32


def _report(job: str) -> Report:
    findings = [
        Finding(
            rule_id="rule", category=Category.ENDPOINT, severity=Severity.HIGH,
            confidence=Confidence.HIGH, title=f"Finding {index}",
            evidence=Evidence(file_url="https://example.com/a.js", file_hash="h", line=index + 1),
            extracted_value=f"/api/{index}", risk_score=0.1 * index, risk_tier=RiskTier.P1,
        )
        for index in range(4)
    ]
    report = Report(id=f"{job}-rep", job_id=job, findings=findings)
    report.compute_summary()
    return report


class _FakeLoader:
    def __init__(self, reports: dict[str, Report], *, owner: str = "alice") -> None:
        self._reports = reports
        self._owner = owner

    async def get_report(self, raw_key: str, principal_id: str) -> Report | None:
        report = self._reports.get(raw_key)
        return report if report is not None and principal_id == self._owner else None


def _service(
    *,
    grant: PrivilegedGrant | None = None,
    now: int = 500,
    audit: RecordingAuditSink | None = None,
    owner: str = "alice",
    bindings: tuple[PassiveAnalysisBinding, ...] | None = None,
) -> PassiveMCPService:
    projector = PrivilegedAnalysisProjector(KEY)
    loader = _FakeLoader({"job-1": _report("job-1"), "job-2": _report("job-2")}, owner=owner)
    bindings = bindings or (
        PassiveAnalysisBinding(raw_key="job-1", analysis_kind=AnalysisKind.LOCAL),
        PassiveAnalysisBinding(raw_key="job-2", analysis_kind=AnalysisKind.REMOTE,
                               finalization_state=FinalizationState.CANONICAL),
    )
    grant = grant or PrivilegedGrant(
        principal_id="alice", tier=GrantTier.PASSIVE, analysis_ids=("job-1", "job-2"),
        permitted_tools=("list_authorized_analyses", "get_analysis_manifest", "query_findings",
                         "get_finding_context", "get_completeness"),
        expiry_epoch_seconds=1000, nonce="n", policy_revision="pol",
    )
    return PassiveMCPService(
        grant=grant, projector=projector, loader=loader, bindings=bindings,
        clock=lambda: now, audit=audit if audit is not None else RecordingAuditSink(),
    )


async def _first_analysis_id(service: PassiveMCPService) -> str:
    listed = await service.list_authorized_analyses(limit=10)
    return listed[0].analysis_id


async def test_full_passive_evidence_loop_with_audit() -> None:
    audit = RecordingAuditSink()
    service = _service(audit=audit)
    listed = await service.list_authorized_analyses(limit=10)
    assert len(listed) == 2
    assert {a.analysis_kind.value for a in listed} == {"local", "remote"}
    assert all(a.analysis_id.startswith("priv-analysis-") for a in listed)

    analysis_id = listed[0].analysis_id
    manifest = await service.get_analysis_manifest(analysis_id)
    assert manifest.counts.findings == 4
    page = await service.query_findings(analysis_id, limit=2)
    assert page.total == 4 and page.returned == 2
    context = await service.get_finding_context(analysis_id, page.findings[0].finding_id)
    assert context.summary.finding_id == page.findings[0].finding_id
    completeness = await service.get_completeness(analysis_id)
    assert completeness.status in {"complete", "partial", "failed", "cancelled"}

    assert [e.outcome for e in audit.events] == ["read"] * 5
    assert all(e.principal_id == "alice" and e.tier == "passive-privileged" for e in audit.events)


@pytest.mark.parametrize("field", ("value_type", "tag"))
async def test_service_filters_match_original_projected_values(
    field: str,
) -> None:
    secret = "sk_live_SERVICE_FILTER_CANARY_1234567890"
    audit = RecordingAuditSink()
    service = _service(audit=audit)
    loader = service._loader
    assert isinstance(loader, _FakeLoader)
    finding = loader._reports["job-1"].findings[0]
    finding.category = Category.SECRET
    finding.extracted_value = secret
    finding.masked_value = "[MASKED]"
    finding.value_type = f"type-{secret}"
    finding.tags = [f"tag-{secret}", "endpoint"]
    analysis_id = await _first_analysis_id(service)
    summary = next(
        item
        for item in (await service.query_findings(analysis_id, limit=100)).findings
        if item.tags
    )
    projected = summary.value_type if field == "value_type" else summary.tags[0]
    assert projected is not None and secret in projected
    raw_correct = f"type-{secret}" if field == "value_type" else f"tag-{secret}"
    raw_wrong = raw_correct[:-1] + ("0" if raw_correct[-1] != "0" else "1")

    def filter_query(value: str) -> FindingQuery:
        return (
            FindingQuery(value_type=value)
            if field == "value_type"
            else FindingQuery(tag=value)
        )

    correct = await service.query_findings(
        analysis_id,
        query=filter_query(raw_correct),
    )
    wrong = await service.query_findings(
        analysis_id,
        query=filter_query(raw_wrong),
    )
    projected_match = await service.query_findings(
        analysis_id,
        query=filter_query(projected),
    )
    assert correct.model_dump(mode="json") == projected_match.model_dump(mode="json")
    assert correct.total == 1
    assert wrong.total == 0
    assert projected_match.total == 1
    assert secret not in str([event.model_dump(mode="json") for event in audit.events])


async def test_dashboard_selectors_are_exact_joins_and_never_authorize_an_analysis() -> None:
    grant = PrivilegedGrant(
        principal_id="alice",
        tier=GrantTier.PASSIVE,
        analysis_ids=("job-1",),
        permitted_tools=("list_authorized_analyses", "query_findings"),
        expiry_epoch_seconds=1000,
        nonce="n",
        policy_revision="pol",
    )
    service = _service(grant=grant)
    loader = service._loader
    assert isinstance(loader, _FakeLoader)
    report_1 = loader._reports["job-1"]
    report_2 = loader._reports["job-2"]
    finalize_report(report_1)
    finalize_report(report_2)

    selector_1 = dashboard_analysis_ref(report_1)
    selected = await service.list_authorized_analyses(
        limit=10, dashboard_analysis_ref=selector_1
    )
    assert len(selected) == 1
    assert selected[0].dashboard_analysis_ref == selector_1

    # A valid join label for an analysis outside the grant cannot widen the authorized set.
    assert await service.list_authorized_analyses(
        limit=10,
        dashboard_analysis_ref=dashboard_analysis_ref(report_2),
    ) == []

    target = report_1.findings[2]
    finding_selector = dashboard_finding_ref(report_1, target)
    page = await service.query_findings(
        PrivilegedAnalysisProjector(KEY).analysis_id("job-1"),
        query=FindingQuery(dashboard_finding_ref=finding_selector),
    )
    assert page.total == 1
    assert page.findings[0].dashboard_finding_ref == finding_selector

    # A finding label from another report remains a filter inside the already-authorized analysis.
    foreign_finding_selector = dashboard_finding_ref(report_2, report_2.findings[0])
    foreign = await service.query_findings(
        PrivilegedAnalysisProjector(KEY).analysis_id("job-1"),
        query=FindingQuery(dashboard_finding_ref=foreign_finding_selector),
    )
    assert foreign.total == 0


async def test_all_missing_and_unauthorized_paths_are_indistinguishable() -> None:
    service = _service()
    analysis_id = await _first_analysis_id(service)

    async def denied(call) -> None:
        with pytest.raises(PassiveResourceUnavailable, match="resource unavailable"):
            await call

    await denied(service.get_analysis_manifest("priv-analysis-UNKNOWN0000000000000000000"))
    await denied(service.get_analysis_manifest("job-1"))  # raw id, not opaque
    await denied(service.get_finding_context(analysis_id, "priv-finding-UNKNOWN0000000000000000"))
    await denied(service.get_finding_context(analysis_id, "job-1-rep"))  # raw finding-ish id


async def test_expired_wrong_tool_and_uncovered_analysis_all_deny() -> None:
    base = PrivilegedGrant(
        principal_id="alice", tier=GrantTier.PASSIVE, analysis_ids=("job-1", "job-2"),
        permitted_tools=("list_authorized_analyses", "get_analysis_manifest"),
        expiry_epoch_seconds=1000, nonce="n", policy_revision="pol",
    )
    analysis_id = await _first_analysis_id(_service(grant=base))

    # expired
    with pytest.raises(PassiveResourceUnavailable):
        await _service(grant=base, now=1000).get_analysis_manifest(analysis_id)
    # tool not permitted (query_findings absent from permitted_tools)
    with pytest.raises(PassiveResourceUnavailable):
        await _service(grant=base).query_findings(analysis_id)
    # analysis not covered by the grant
    covered_only_1 = base.model_copy(update={"analysis_ids": ("job-1",)})
    other = PrivilegedAnalysisProjector(KEY).analysis_id("job-2")
    with pytest.raises(PassiveResourceUnavailable):
        await _service(grant=covered_only_1).get_analysis_manifest(other)


async def test_cross_principal_report_is_not_loaded() -> None:
    # the loader only serves 'alice'; a grant for a different principal cannot read the reports
    grant = PrivilegedGrant(
        principal_id="mallory", tier=GrantTier.PASSIVE, analysis_ids=("job-1",),
        permitted_tools=("get_analysis_manifest",), expiry_epoch_seconds=1000, nonce="n", policy_revision="p",
    )
    service = _service(grant=grant)
    with pytest.raises(PassiveResourceUnavailable):
        await service.get_analysis_manifest(PrivilegedAnalysisProjector(KEY).analysis_id("job-1"))


def test_non_passive_grant_is_rejected_at_construction() -> None:
    for tier in (GrantTier.COLLABORATION, GrantTier.ACTIVE):
        grant = PrivilegedGrant(
            principal_id="alice", tier=tier, analysis_ids=("job-1",), permitted_tools=("x",),
            expiry_epoch_seconds=1, nonce="n", policy_revision="p",
        )
        with pytest.raises(ValueError, match="passive-privileged grant"):
            _service(grant=grant)


async def test_audit_failure_blocks_data_release() -> None:
    class _FailingAudit:
        def record(self, event: AuditEvent) -> None:
            raise RuntimeError("audit store unavailable")

    service = _service()
    service._audit = _FailingAudit()
    analysis_id = await _first_analysis_id(_service())
    with pytest.raises(AuditError):
        await service.get_analysis_manifest(analysis_id)


async def test_stale_expected_revision_raises_conflict_not_unavailable() -> None:
    service = _service()
    analysis_id = await _first_analysis_id(service)
    with pytest.raises(RevisionConflict):
        await service.get_analysis_manifest(analysis_id, expected_analysis_revision="stale-revision")
    # the true revision is accepted
    manifest = await service.get_analysis_manifest(analysis_id)
    ok = await service.get_analysis_manifest(analysis_id, expected_analysis_revision=manifest.ref.analysis_revision)
    assert ok.ref.analysis_revision == manifest.ref.analysis_revision


async def test_all_navigation_evidence_calls_reject_a_drifted_expected_revision() -> None:
    service = _service()
    analysis_id = await _first_analysis_id(service)
    manifest = await service.get_analysis_manifest(analysis_id)
    loader = service._loader
    assert isinstance(loader, _FakeLoader)
    report = loader._reports["job-1"]
    finding_id = PrivilegedAnalysisProjector(KEY).finding_id(report.findings[0].id, "job-1")
    report.findings[0].evidence.line += 1

    calls = (
        service.query_findings(
            analysis_id, expected_analysis_revision=manifest.ref.analysis_revision
        ),
        service.get_finding_context(
            analysis_id,
            finding_id,
            expected_analysis_revision=manifest.ref.analysis_revision,
        ),
        service.get_completeness(
            analysis_id, expected_analysis_revision=manifest.ref.analysis_revision
        ),
    )
    for call in calls:
        with pytest.raises(RevisionConflict, match="stale"):
            await call


async def test_legacy_pre_finalization_allows_discovery_but_rejects_deep_evidence() -> None:
    service = _service(
        bindings=(
            PassiveAnalysisBinding(
                raw_key="job-1",
                analysis_kind=AnalysisKind.LOCAL,
                finalization_state=FinalizationState.LEGACY_PRE_FINALIZATION,
            ),
        )
    )
    listed = await service.list_authorized_analyses(limit=10)
    assert listed[0].finalization_state is FinalizationState.LEGACY_PRE_FINALIZATION
    analysis_id = listed[0].analysis_id
    manifest = await service.get_analysis_manifest(analysis_id)
    assert manifest.finalization_state is FinalizationState.LEGACY_PRE_FINALIZATION

    for call in (
        service.query_findings(analysis_id),
        service.get_finding_context(analysis_id, "priv-finding-unused"),
        service.get_completeness(analysis_id),
    ):
        with pytest.raises(ContextUnavailable, match="canonically finalized"):
            await call


async def test_required_finalization_marker_overrides_configured_state_and_gates_deep_reads() -> None:
    service = _service(
        bindings=(
            PassiveAnalysisBinding(
                raw_key="job-1",
                analysis_kind=AnalysisKind.LOCAL,
                finalization_state=FinalizationState.CANONICAL,
                require_finalization_marker=True,
            ),
        )
    )
    loader = service._loader
    assert isinstance(loader, _FakeLoader)
    report = loader._reports["job-1"]
    analysis_id = PrivilegedAnalysisProjector(KEY).analysis_id("job-1")

    listed = await service.list_authorized_analyses(limit=10)
    assert listed[0].finalization_state is FinalizationState.LEGACY_PRE_FINALIZATION
    manifest = await service.get_analysis_manifest(analysis_id)
    assert manifest.finalization_state is FinalizationState.LEGACY_PRE_FINALIZATION
    with pytest.raises(ContextUnavailable, match="canonically finalized"):
        await service.query_findings(analysis_id)

    finalize_report(report)
    assert (await service.list_authorized_analyses(limit=10))[0].finalization_state is (
        FinalizationState.CANONICAL
    )
    assert (await service.query_findings(analysis_id)).total == 4

    report.config[FINALIZATION_CONFIG_KEY]["revision"] = "tampered"
    assert (await service.list_authorized_analyses(limit=10))[0].finalization_state is (
        FinalizationState.LEGACY_PRE_FINALIZATION
    )
    with pytest.raises(ContextUnavailable, match="canonically finalized"):
        await service.query_findings(analysis_id)


async def test_valid_marker_can_establish_canonical_state_when_marker_is_required() -> None:
    service = _service(
        bindings=(
            PassiveAnalysisBinding(
                raw_key="job-1",
                analysis_kind=AnalysisKind.LOCAL,
                finalization_state=FinalizationState.LEGACY_PRE_FINALIZATION,
                require_finalization_marker=True,
            ),
        )
    )
    loader = service._loader
    assert isinstance(loader, _FakeLoader)
    finalize_report(loader._reports["job-1"])
    listed = await service.list_authorized_analyses(limit=10)
    assert listed[0].finalization_state is FinalizationState.CANONICAL


async def test_denials_record_a_denied_audit_event() -> None:
    audit = RecordingAuditSink()
    service = _service(audit=audit)
    with pytest.raises(PassiveResourceUnavailable):
        await service.get_analysis_manifest("priv-analysis-UNKNOWN0000000000000000000")
    assert audit.events and audit.events[-1].outcome == "denied"


async def test_list_authorized_analyses_respects_limit() -> None:
    service = _service()
    assert len(await service.list_authorized_analyses(limit=1)) == 1
    with pytest.raises(PassiveResourceUnavailable):
        await service.list_authorized_analyses(limit=0)
