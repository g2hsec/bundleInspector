"""Regression matrix for authoritative revisions and recoverable privileged pagination."""

from __future__ import annotations

from pathlib import Path
from unittest.mock import Mock

import pytest
from pydantic import ValidationError

from bundleInspector.core.report_context import dashboard_analysis_ref
from bundleInspector.core.report_finalizer import finalize_report
from bundleInspector.mcp_server.contract.analysis import (
    ANALYSIS_SCHEMA_VERSION,
    AnalysisKind,
    CompletenessIssueCode,
    EvidenceRef,
)
from bundleInspector.mcp_server.contract.collaboration import (
    COLLABORATION_SCHEMA_VERSION,
    FeedbackAssessment,
    FeedbackAssessmentInput,
    FeedbackReasonCode,
    ObservationKind,
)
from bundleInspector.mcp_server.contract.request_contract import (
    ContractField,
    RequestContractAuth,
)
from bundleInspector.mcp_server.contract.source import DisclosureCandidate
from bundleInspector.mcp_server.privileged.collaboration_service import (
    CollaborationCursorError,
    CollaborationServiceUnavailable,
)
from bundleInspector.mcp_server.privileged.grant import GrantTier, PrivilegedGrant
from bundleInspector.mcp_server.privileged.projector import (
    PrivilegedAnalysisProjector,
    PrivilegedCursorError,
    PrivilegedProjectionError,
)
from bundleInspector.mcp_server.privileged.service import (
    AuditError,
    AuditEvent,
    AuditSink,
    PassiveAnalysisBinding,
    PassiveMCPService,
    RecordingAuditSink,
)
from bundleInspector.storage.models import (
    AnalysisCompleteness,
    CompletenessIssue,
    CompletenessStatus,
    Report,
)
from tests.mcp_chaining import test_collaboration_service as collaboration_fixtures
from tests.mcp_chaining import test_correlation_neighborhood as neighborhood_fixtures
from tests.mcp_chaining import test_flow_path as flow_fixtures
from tests.mcp_chaining import test_passive_service as passive_fixtures
from tests.mcp_chaining import test_provenance as provenance_fixtures
from tests.mcp_chaining import test_request_contract as request_fixtures
from tests.mcp_chaining import test_source_slice_service as source_fixtures


def _tamper(cursor: str) -> str:
    return cursor[:-1] + ("A" if cursor[-1] != "A" else "B")


class _CountingReportLoader:
    def __init__(self, reports: dict[str, Report]) -> None:
        self._reports = reports
        self.calls = dict.fromkeys(reports, 0)

    async def get_report(self, raw_key: str, principal_id: str) -> Report | None:
        if principal_id != "alice" or raw_key not in self._reports:
            return None
        self.calls[raw_key] += 1
        return self._reports[raw_key]


class _AvailabilityReportLoader:
    def __init__(
        self,
        reports: dict[str, Report | None],
        *,
        errors: dict[str, Exception] | None = None,
    ) -> None:
        self.reports = reports
        self.errors = errors or {}
        self.calls: list[str] = []

    async def get_report(self, raw_key: str, principal_id: str) -> Report | None:
        self.calls.append(raw_key)
        if principal_id != "alice":
            return None
        error = self.errors.get(raw_key)
        if error is not None:
            raise error
        return self.reports.get(raw_key)


class _RejectDeniedAuditSink:
    def record(self, event: AuditEvent) -> None:
        if event.outcome == "denied":
            raise OSError("audit unavailable")


def _availability_service(
    *,
    loader: _AvailabilityReportLoader,
    bindings: tuple[PassiveAnalysisBinding, ...],
    audit: AuditSink | None = None,
) -> PassiveMCPService:
    return PassiveMCPService(
        grant=PrivilegedGrant(
            principal_id="alice",
            tier=GrantTier.PASSIVE,
            analysis_ids=tuple(binding.raw_key for binding in bindings),
            permitted_tools=("list_authorized_analyses",),
            expiry_epoch_seconds=10_000,
            nonce="availability-list",
            policy_revision="availability-list-policy",
        ),
        projector=PrivilegedAnalysisProjector(passive_fixtures.KEY),
        loader=loader,
        bindings=bindings,
        clock=lambda: 1_000,
        audit=audit,
    )


def _binding(raw_key: str) -> PassiveAnalysisBinding:
    return PassiveAnalysisBinding(raw_key=raw_key, analysis_kind=AnalysisKind.LOCAL)


def _finalized_report(raw_key: str) -> Report:
    report = passive_fixtures._report(raw_key)
    finalize_report(report)
    return report


async def test_authorized_list_skips_missing_and_corrupt_bindings_with_required_audits() -> None:
    raw_keys = ("job-corrupt", "job-missing", "job-valid")
    audit = RecordingAuditSink()
    loader = _AvailabilityReportLoader(
        {
            "job-corrupt": None,
            "job-missing": None,
            "job-valid": _finalized_report("job-valid"),
        },
        errors={"job-corrupt": ValueError("stored report is corrupt")},
    )
    service = _availability_service(
        loader=loader,
        bindings=tuple(_binding(raw_key) for raw_key in raw_keys),
        audit=audit,
    )

    page = await service.list_authorized_analyses_page(limit=10)

    projector = PrivilegedAnalysisProjector(passive_fixtures.KEY)
    assert page.total == page.returned == 1
    assert page.truncated is False and page.next_cursor is None
    assert page.analyses[0].analysis_id == projector.analysis_id("job-valid")
    assert loader.calls == list(raw_keys)
    assert [event.outcome for event in audit.events] == ["denied", "denied", "read"]
    assert {event.analysis_id for event in audit.events[:-1]} == {
        projector.analysis_id("job-corrupt"),
        projector.analysis_id("job-missing"),
    }
    assert audit.events[-1].analysis_id is None
    serialized_events = [event.model_dump(mode="json") for event in audit.events]
    assert all(len(event.input_digest) == 32 for event in audit.events)
    assert not any(raw_key in str(serialized_events) for raw_key in raw_keys)


async def test_authorized_list_all_and_selected_unavailable_return_audited_empty_pages() -> None:
    all_audit = RecordingAuditSink()
    all_loader = _AvailabilityReportLoader({"job-a": None, "job-b": None})
    all_service = _availability_service(
        loader=all_loader,
        bindings=(_binding("job-a"), _binding("job-b")),
        audit=all_audit,
    )

    all_page = await all_service.list_authorized_analyses_page(limit=1)

    assert all_page.total == all_page.returned == 0
    assert all_page.analyses == ()
    assert all_page.truncated is False and all_page.next_cursor is None
    assert [event.outcome for event in all_audit.events] == ["denied", "denied", "read"]

    selected_report = _finalized_report("job-selected")
    selected_ref = dashboard_analysis_ref(selected_report)
    assert selected_ref is not None
    selected_audit = RecordingAuditSink()
    selected_loader = _AvailabilityReportLoader(
        {
            "job-other": _finalized_report("job-other"),
            "job-selected": None,
        }
    )
    selected_service = _availability_service(
        loader=selected_loader,
        bindings=(_binding("job-selected"), _binding("job-other")),
        audit=selected_audit,
    )

    selected_page = await selected_service.list_authorized_analyses_page(
        limit=10,
        dashboard_analysis_ref=selected_ref,
    )

    assert selected_page.total == selected_page.returned == 0
    assert selected_page.analyses == ()
    assert selected_page.dashboard_analysis_ref == selected_ref
    assert selected_page.truncated is False and selected_page.next_cursor is None
    assert selected_loader.calls == ["job-other", "job-selected"]
    assert [event.outcome for event in selected_audit.events] == ["denied", "read"]


async def test_authorized_list_fails_closed_when_unavailable_binding_audit_cannot_commit() -> None:
    loader = _AvailabilityReportLoader(
        {"job-missing": None, "job-valid": _finalized_report("job-valid")}
    )
    service = _availability_service(
        loader=loader,
        bindings=(_binding("job-missing"), _binding("job-valid")),
        audit=_RejectDeniedAuditSink(),
    )

    with pytest.raises(AuditError, match="audit record could not be committed"):
        await service.list_authorized_analyses_page(limit=10)

    assert loader.calls == ["job-missing"]


async def test_authorized_list_reordered_bindings_preserve_multi_page_snapshot_and_audits() -> None:
    raw_keys = ("job-a", "job-b", "job-c", "job-missing")
    reports = {
        "job-a": _finalized_report("job-a"),
        "job-b": _finalized_report("job-b"),
        "job-c": _finalized_report("job-c"),
        "job-missing": None,
    }
    first_audit = RecordingAuditSink()
    first_loader = _AvailabilityReportLoader(dict(reports))
    first_service = _availability_service(
        loader=first_loader,
        bindings=tuple(_binding(raw_key) for raw_key in reversed(raw_keys)),
        audit=first_audit,
    )

    first = await first_service.list_authorized_analyses_page(limit=2)
    assert first.total == 3 and first.returned == 2
    assert first.truncated is True and first.next_cursor is not None

    second_audit = RecordingAuditSink()
    second_loader = _AvailabilityReportLoader(dict(reports))
    second_service = _availability_service(
        loader=second_loader,
        bindings=tuple(_binding(raw_key) for raw_key in ("job-b", "job-missing", "job-a", "job-c")),
        audit=second_audit,
    )
    second = await second_service.list_authorized_analyses_page(
        limit=2,
        cursor=first.next_cursor,
    )

    projector = PrivilegedAnalysisProjector(passive_fixtures.KEY)
    expected_ids = [projector.analysis_id(raw_key) for raw_key in raw_keys[:-1]]
    observed_ids = [item.analysis_id for item in (*first.analyses, *second.analyses)]
    assert observed_ids == expected_ids
    assert second.total == 3 and second.returned == 1
    assert second.truncated is False and second.next_cursor is None
    assert first_loader.calls == second_loader.calls == list(raw_keys)
    assert [event.outcome for event in first_audit.events] == ["denied", "read"]
    assert [event.outcome for event in second_audit.events] == ["denied", "read"]


@pytest.mark.parametrize("availability_change", ["restored", "lost"])
async def test_authorized_list_availability_change_invalidates_existing_cursor(
    availability_change: str,
) -> None:
    reports: dict[str, Report | None] = {
        "job-a": _finalized_report("job-a"),
        "job-b": _finalized_report("job-b"),
        "job-c": _finalized_report("job-c"),
    }
    if availability_change == "restored":
        reports["job-c"] = None
    audit = RecordingAuditSink()
    loader = _AvailabilityReportLoader(reports)
    service = _availability_service(
        loader=loader,
        bindings=tuple(_binding(raw_key) for raw_key in sorted(reports)),
        audit=audit,
    )
    first = await service.list_authorized_analyses_page(limit=1)
    assert first.next_cursor is not None

    if availability_change == "restored":
        loader.reports["job-c"] = _finalized_report("job-c")
    else:
        loader.reports["job-c"] = None

    with pytest.raises(PrivilegedCursorError):
        await service.list_authorized_analyses_page(limit=1, cursor=first.next_cursor)

    expected_outcomes = (
        ["denied", "read"]
        if availability_change == "restored"
        else ["read", "denied"]
    )
    assert [event.outcome for event in audit.events] == expected_outcomes


async def test_authorized_analysis_pages_use_lookahead_and_snapshot_bound_cursors() -> None:
    service = passive_fixtures._service()
    loader = service._loader
    assert isinstance(loader, passive_fixtures._FakeLoader)
    for report in loader._reports.values():
        finalize_report(report)
    first = await service.list_authorized_analyses_page(limit=1)
    assert first.returned == len(first.analyses) == 1
    assert first.total == 2
    assert first.truncated is True
    assert first.next_cursor is not None

    second = await service.list_authorized_analyses_page(
        limit=1,
        cursor=first.next_cursor,
    )
    ids = [first.analyses[0].analysis_id, second.analyses[0].analysis_id]
    assert len(ids) == len(set(ids)) == 2
    assert second.total == 2
    assert second.returned == 1
    assert second.truncated is False
    assert second.next_cursor is None

    only = await service.list_authorized_analyses_page(
        limit=1,
        dashboard_analysis_ref=dashboard_analysis_ref(loader._reports["job-1"]),
    )
    assert only.total == only.returned == 1
    assert only.truncated is False
    assert only.next_cursor is None

    with pytest.raises(PrivilegedCursorError):
        await service.list_authorized_analyses_page(limit=2, cursor=first.next_cursor)
    with pytest.raises(PrivilegedCursorError):
        await service.list_authorized_analyses_page(
            limit=1,
            cursor=first.next_cursor,
            dashboard_analysis_ref=dashboard_analysis_ref(loader._reports["job-1"]),
        )
    with pytest.raises(PrivilegedCursorError):
        await service.list_authorized_analyses_page(
            limit=1,
            cursor=_tamper(first.next_cursor),
        )

    loader._reports["job-2"].findings[0].title = "snapshot changed"
    with pytest.raises(PrivilegedCursorError):
        await service.list_authorized_analyses_page(
            limit=1,
            cursor=first.next_cursor,
        )


async def test_authorized_list_work_is_one_load_per_analysis_per_page() -> None:
    raw_keys = tuple(f"dense-job-{index:02}" for index in range(12))
    loader = _CountingReportLoader(
        {
            raw_key: passive_fixtures._report(raw_key)
            for raw_key in raw_keys
        }
    )
    service = PassiveMCPService(
        grant=PrivilegedGrant(
            principal_id="alice",
            tier=GrantTier.PASSIVE,
            analysis_ids=raw_keys,
            permitted_tools=("list_authorized_analyses",),
            expiry_epoch_seconds=10_000,
            nonce="dense-list",
            policy_revision="dense-list-policy",
        ),
        projector=PrivilegedAnalysisProjector(passive_fixtures.KEY),
        loader=loader,
        bindings=tuple(
            PassiveAnalysisBinding(
                raw_key=raw_key,
                analysis_kind=AnalysisKind.LOCAL,
            )
            for raw_key in raw_keys
        ),
        clock=lambda: 1_000,
    )
    cursor: str | None = None
    analysis_ids: list[str] = []
    pages = 0
    while True:
        page = await service.list_authorized_analyses_page(
            limit=5,
            cursor=cursor,
        )
        pages += 1
        assert page.total == len(raw_keys)
        analysis_ids.extend(item.analysis_id for item in page.analyses)
        cursor = page.next_cursor
        if cursor is None:
            break
    assert pages == 3
    assert len(analysis_ids) == len(set(analysis_ids)) == len(raw_keys)
    assert set(loader.calls.values()) == {pages}
    assert sum(loader.calls.values()) == len(raw_keys) * pages


async def test_context_and_completeness_carry_same_snapshot_ref_and_drain_exactly() -> None:
    service = passive_fixtures._service()
    loader = service._loader
    assert isinstance(loader, passive_fixtures._FakeLoader)
    report = loader._reports["job-1"]
    expected_codes = [
        CompletenessIssueCode.ANALYSIS_ISSUE.value,
        CompletenessIssueCode.CRAWL_CAP_REACHED.value,
        CompletenessIssueCode.PARSE_INCOMPLETE.value,
        CompletenessIssueCode.ASSET_ANALYSIS_INCOMPLETE.value,
        CompletenessIssueCode.CORRELATION_GRAPH_TRUNCATED.value,
    ]
    report.completeness = AnalysisCompleteness(
        status=CompletenessStatus.PARTIAL,
        issues=[
            CompletenessIssue(
                code=code,
                stage=f"stage-{index % 2}",
                message=f"message-{index}",
                affected_count=index,
            )
            for index, code in enumerate(expected_codes)
        ],
    )
    projector = PrivilegedAnalysisProjector(passive_fixtures.KEY)
    analysis_id = projector.analysis_id("job-1")
    expected_ref = projector.analysis_ref(
        report,
        analysis_kind=AnalysisKind.LOCAL,
        raw_analysis_key="job-1",
    )
    finding_id = projector.finding_id(report.findings[0].id, "job-1")
    context = await service.get_finding_context(analysis_id, finding_id)
    assert context.analysis_ref == expected_ref

    cursor: str | None = None
    codes: list[str] = []
    while True:
        page = await service.get_completeness(
            analysis_id,
            limit=2,
            cursor=cursor,
        )
        assert page.analysis_ref == expected_ref
        assert page.returned == len(page.issues)
        assert page.total == 5
        assert page.issues_truncated is page.truncated
        assert page.truncated is (page.next_cursor is not None)
        codes.extend(issue.code for issue in page.issues)
        cursor = page.next_cursor
        if cursor is None:
            break
    assert codes == expected_codes
    assert len(codes) == len(set(codes))

    first = await service.get_completeness(analysis_id, limit=2)
    assert first.next_cursor is not None
    with pytest.raises(PrivilegedCursorError):
        await service.get_completeness(
            analysis_id,
            limit=3,
            cursor=first.next_cursor,
        )
    report.completeness.issues[0].code = "revision-changed"
    with pytest.raises(PrivilegedCursorError):
        await service.get_completeness(
            analysis_id,
            limit=2,
            cursor=first.next_cursor,
        )


def test_passive_cursor_helper_rejects_every_cross_context_reuse() -> None:
    report = flow_fixtures._report(steps=10)
    report.completeness = AnalysisCompleteness(
        status=CompletenessStatus.PARTIAL,
        issues=[
            CompletenessIssue(
                code=f"cursor-{index}",
                stage="cursor",
                message="cursor binding",
                affected_count=1,
            )
            for index in range(3)
        ],
    )
    projector = flow_fixtures._pj()
    first = projector.completeness(
        report,
        analysis_kind=AnalysisKind.LOCAL,
        raw_analysis_key=flow_fixtures.RAW_KEY,
        principal_id="alice",
        policy_revision="policy-a",
        limit=2,
    )
    assert first.next_cursor is not None
    cursor = first.next_cursor

    with pytest.raises(PrivilegedCursorError):
        projector.completeness(
            report,
            analysis_kind=AnalysisKind.LOCAL,
            raw_analysis_key="different-analysis",
            principal_id="alice",
            policy_revision="policy-a",
            limit=2,
            cursor=cursor,
        )
    with pytest.raises(PrivilegedCursorError):
        projector.completeness(
            report,
            analysis_kind=AnalysisKind.LOCAL,
            raw_analysis_key=flow_fixtures.RAW_KEY,
            principal_id="mallory",
            policy_revision="policy-a",
            limit=2,
            cursor=cursor,
        )
    with pytest.raises(PrivilegedCursorError):
        projector.completeness(
            report,
            analysis_kind=AnalysisKind.LOCAL,
            raw_analysis_key=flow_fixtures.RAW_KEY,
            principal_id="alice",
            policy_revision="policy-b",
            limit=2,
            cursor=cursor,
        )
    with pytest.raises(PrivilegedCursorError):
        PrivilegedAnalysisProjector(b"x" * 32).completeness(
            report,
            analysis_kind=AnalysisKind.LOCAL,
            raw_analysis_key=flow_fixtures.RAW_KEY,
            principal_id="alice",
            policy_revision="policy-a",
            limit=2,
            cursor=cursor,
        )
    with pytest.raises(PrivilegedCursorError):
        projector.flow_path(
            report,
            report.findings[0],
            raw_analysis_key=flow_fixtures.RAW_KEY,
            analysis_kind=AnalysisKind.LOCAL,
            principal_id="alice",
            policy_revision="policy-a",
            max_steps=2,
            cursor=cursor,
        )


async def test_provenance_cursor_binds_original_subject_not_only_resolved_asset() -> None:
    service = provenance_fixtures._service()
    analysis_id, finding_id, asset_id = provenance_fixtures._ids()
    first = await service.get_provenance(
        analysis_id,
        subject_ids=(finding_id,),
        limit=2,
    )
    assert first.subject_refs == (finding_id,)
    assert first.next_cursor is not None
    with pytest.raises(PrivilegedCursorError):
        await service.get_provenance(
            analysis_id,
            subject_ids=(asset_id,),
            limit=2,
            cursor=first.next_cursor,
        )


async def test_graph_pages_replay_deterministically_without_duplicate_nodes_or_edges(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    service = neighborhood_fixtures._service()
    projector = neighborhood_fixtures._pj()
    build_snapshot = Mock(wraps=service._projector._build_neighborhood_snapshot)
    monkeypatch.setattr(
        service._projector,
        "_build_neighborhood_snapshot",
        build_snapshot,
    )
    analysis_id = projector.analysis_id(neighborhood_fixtures.RAW_KEY)
    seed_ref = projector.finding_id("f1", neighborhood_fixtures.RAW_KEY)
    cursor: str | None = None
    node_refs: list[str] = []
    edge_refs: list[str] = []
    while True:
        page = await service.get_correlation_neighborhood(
            analysis_id,
            refs=(seed_ref,),
            max_hops=4,
            max_nodes=2,
            max_edges=1,
            cursor=cursor,
        )
        assert page.seed_refs == (seed_ref,)
        assert page.node_count == len(page.nodes) <= 2
        assert page.edge_count == len(page.edges) <= 1
        assert page.truncated is (page.next_cursor is not None)
        node_refs.extend(node.finding_ref for node in page.nodes)
        edge_refs.extend(edge.edge_id for edge in page.edges)
        cursor = page.next_cursor
        if cursor is None:
            break
    assert len(node_refs) == len(set(node_refs)) == 5
    assert len(edge_refs) == len(set(edge_refs)) == 5
    assert build_snapshot.call_count == 1

    different_page_budget = await service.get_correlation_neighborhood(
        analysis_id,
        refs=(seed_ref,),
        max_hops=4,
        max_nodes=3,
        max_edges=2,
    )
    assert different_page_budget.node_count == 3
    assert different_page_budget.edge_count == 2
    assert build_snapshot.call_count == 1

    first = await service.get_correlation_neighborhood(
        analysis_id,
        refs=(seed_ref,),
        max_hops=4,
        max_nodes=2,
        max_edges=1,
    )
    assert first.next_cursor is not None
    with pytest.raises(PrivilegedCursorError):
        await service.get_correlation_neighborhood(
            analysis_id,
            refs=(seed_ref,),
            allowed_edge_types=("same_file",),
            max_hops=4,
            max_nodes=2,
            max_edges=1,
            cursor=first.next_cursor,
        )
    with pytest.raises(PrivilegedCursorError):
        await service.get_correlation_neighborhood(
            analysis_id,
            refs=(seed_ref,),
            max_hops=4,
            max_nodes=3,
            max_edges=1,
            cursor=first.next_cursor,
        )
    with pytest.raises(PrivilegedCursorError):
        await service.get_correlation_neighborhood(
            analysis_id,
            refs=(projector.finding_id("f2", neighborhood_fixtures.RAW_KEY),),
            max_hops=4,
            max_nodes=2,
            max_edges=1,
            cursor=first.next_cursor,
        )
    assert build_snapshot.call_count == 1

    with pytest.raises(PrivilegedProjectionError, match=r"max_edges.*\[1, 400\]"):
        await service.get_correlation_neighborhood(
            analysis_id,
            refs=(seed_ref,),
            max_hops=4,
            max_nodes=2,
            max_edges=0,
        )


async def test_request_contract_uses_tagged_continuation_and_rejects_forged_auth(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    report = request_fixtures._report(names_flood=205)
    service = request_fixtures._service(report)
    build_snapshot = Mock(wraps=service._projector._build_request_field_snapshot)
    monkeypatch.setattr(
        service._projector,
        "_build_request_field_snapshot",
        build_snapshot,
    )
    projector = request_fixtures._pj()
    analysis_id = projector.analysis_id(request_fixtures.RAW_KEY)
    finding_id = projector.finding_id("finding-ep", request_fixtures.RAW_KEY)
    cursor: str | None = None
    tagged: list[str] = []
    expected_total: int | None = None
    while True:
        page = await service.get_request_contract(
            analysis_id,
            finding_id,
            limit=17,
            cursor=cursor,
        )
        if expected_total is None:
            expected_total = page.total
        assert page.total == expected_total
        assert page.returned == (
            len(page.headers)
            + len(page.query_params)
            + len(page.body.fields)
            + len(page.notes)
        )
        assert page.truncated is (page.next_cursor is not None)
        tagged.extend(f"header:{item.name}" for item in page.headers)
        tagged.extend(f"query:{item.name}" for item in page.query_params)
        tagged.extend(f"body:{item.name}" for item in page.body.fields)
        tagged.extend(f"note:{item}" for item in page.notes)
        cursor = page.next_cursor
        if cursor is None:
            break
    assert expected_total == len(tagged) == len(set(tagged))
    assert build_snapshot.call_count == 1

    first = await service.get_request_contract(
        analysis_id,
        finding_id,
        limit=17,
    )
    assert first.next_cursor is not None
    with pytest.raises(PrivilegedCursorError):
        await service.get_request_contract(
            analysis_id,
            finding_id,
            field_selector=("filter",),
            limit=17,
            cursor=first.next_cursor,
        )
    assert build_snapshot.call_count == 1

    endpoint = report.findings[0]
    raw_contract = endpoint.metadata["request_contract"]
    forged = (
        {"scheme": "Bearer TOP_SECRET_CANARY", "in": "header", "header": "Authorization"},
        {"scheme": "bearer", "in": "filesystem", "header": "Authorization"},
        {"scheme": "bearer", "in": "query", "header": "Authorization"},
        {"scheme": "cookie", "in": "query", "header": "Cookie"},
        {"scheme": "cookie", "in": "header", "header": "Authorization"},
        {"scheme": "bearer", "in": "header", "header": "TOP_SECRET_CANARY"},
    )
    for auth in forged:
        raw_contract["auth"] = auth
        view = projector.request_contract(
            report,
            endpoint,
            raw_analysis_key=request_fixtures.RAW_KEY,
        )
        assert view is not None
        assert view.auth is None
        assert "TOP_SECRET_CANARY" not in str(view.model_dump(mode="json"))

    positives = (
        ({"scheme": "bearer", "in": "header", "header": "Authorization"}, "Authorization"),
        ({"scheme": "basic", "in": "header", "header": "Authorization"}, "Authorization"),
        ({"scheme": "apikey", "in": "header", "header": "X-Api-Key"}, "X-Api-Key"),
        ({"scheme": "cookie", "in": "header", "header": "Cookie"}, "Cookie"),
    )
    for auth, field_name in positives:
        raw_contract["auth"] = auth
        raw_contract["headers"][field_name] = "<REDACTED>"
        view = projector.request_contract(
            report,
            endpoint,
            raw_analysis_key=request_fixtures.RAW_KEY,
        )
        assert view is not None
        assert view.auth is not None
        assert view.auth.scheme == auth["scheme"]
        assert view.auth.field_name == field_name


async def test_request_body_source_and_legacy_caps_remain_honest_on_final_page() -> None:
    async def drain(
        shape: dict[str, str | bool],
        *,
        expected_total: int,
        source_truncated: bool,
    ) -> list[str]:
        report = request_fixtures._report()
        raw_contract = report.findings[0].metadata["request_contract"]
        raw_contract["headers"] = {}
        raw_contract["query_params"] = {}
        raw_contract["body"] = {"kind": "json", "shape": shape}
        raw_contract["notes"] = []
        service = request_fixtures._service(report)
        projector = request_fixtures._pj()
        analysis_id = projector.analysis_id(request_fixtures.RAW_KEY)
        finding_id = projector.finding_id(
            "finding-ep",
            request_fixtures.RAW_KEY,
        )
        cursor: str | None = None
        names: list[str] = []
        while True:
            page = await service.get_request_contract(
                analysis_id,
                finding_id,
                limit=7,
                cursor=cursor,
            )
            assert page.total == expected_total
            assert page.body.fields_truncated is source_truncated
            names.extend(field.name for field in page.body.fields)
            cursor = page.next_cursor
            if cursor is None:
                assert page.truncated is False
                break
        return names

    detector_capped = {
        **{f"field-{index:03}": "string" for index in range(50)},
        "__truncated__": True,
    }
    legacy_dense = {
        f"field-{index:03}": "string"
        for index in range(55)
    }
    uncapped = {
        f"field-{index:03}": "string"
        for index in range(20)
    }
    expected = [f"field-{index:03}" for index in range(50)]
    assert await drain(
        uncapped,
        expected_total=20,
        source_truncated=False,
    ) == expected[:20]
    assert await drain(
        detector_capped,
        expected_total=50,
        source_truncated=True,
    ) == expected
    assert await drain(
        legacy_dense,
        expected_total=50,
        source_truncated=True,
    ) == expected


async def test_request_selector_precedes_name_cap_and_selector_bound_is_200() -> None:
    uncapped_report = request_fixtures._report()
    uncapped_contract = uncapped_report.findings[0].metadata["request_contract"]
    uncapped_contract["headers"] = {
        f"U{index:03}": "value"
        for index in range(80)
    }
    uncapped_contract["query_params"] = {}
    uncapped_contract["body"] = {"kind": "none", "shape": {}}
    uncapped_contract["notes"] = []
    uncapped_service = request_fixtures._service(uncapped_report)
    uncapped_projector = request_fixtures._pj()
    uncapped_analysis_id = uncapped_projector.analysis_id(request_fixtures.RAW_KEY)
    uncapped_finding_id = uncapped_projector.finding_id(
        "finding-ep",
        request_fixtures.RAW_KEY,
    )
    uncapped_cursor: str | None = None
    while True:
        uncapped_page = await uncapped_service.get_request_contract(
            uncapped_analysis_id,
            uncapped_finding_id,
            limit=37,
            cursor=uncapped_cursor,
        )
        assert uncapped_page.names_truncated is False
        uncapped_cursor = uncapped_page.next_cursor
        if uncapped_cursor is None:
            assert uncapped_page.truncated is False
            break

    report = request_fixtures._report()
    raw_contract = report.findings[0].metadata["request_contract"]
    raw_contract["headers"] = {
        f"N{index:03}": "value"
        for index in range(205)
    }
    raw_contract["query_params"] = {}
    raw_contract["body"] = {"kind": "none", "shape": {}}
    raw_contract["notes"] = []
    service = request_fixtures._service(report)
    projector = request_fixtures._pj()
    analysis_id = projector.analysis_id(request_fixtures.RAW_KEY)
    finding_id = projector.finding_id("finding-ep", request_fixtures.RAW_KEY)

    cursor: str | None = None
    names: list[str] = []
    while True:
        page = await service.get_request_contract(
            analysis_id,
            finding_id,
            limit=37,
            cursor=cursor,
        )
        assert page.total == 200
        assert page.names_truncated is True
        names.extend(field.name for field in page.headers)
        cursor = page.next_cursor
        if cursor is None:
            assert page.truncated is False
            break
    assert names == [f"N{index:03}" for index in range(200)]

    outside_cap = await service.get_request_contract(
        analysis_id,
        finding_id,
        field_selector=("N204",),
    )
    assert outside_cap.field_selector == ("N204",)
    assert outside_cap.total == outside_cap.returned == 1
    assert [field.name for field in outside_cap.headers] == ["N204"]
    assert outside_cap.names_truncated is False
    assert outside_cap.truncated is False

    reordered_first = await service.get_request_contract(
        analysis_id,
        finding_id,
        field_selector=("N001", "N000"),
        limit=1,
    )
    assert reordered_first.field_selector == ("N000", "N001")
    assert reordered_first.next_cursor is not None
    reordered_second = await service.get_request_contract(
        analysis_id,
        finding_id,
        field_selector=("N000", "N001"),
        limit=1,
        cursor=reordered_first.next_cursor,
    )
    reordered_names = [
        *(field.name for field in reordered_first.headers),
        *(field.name for field in reordered_second.headers),
    ]
    assert reordered_second.field_selector == reordered_first.field_selector
    assert reordered_names == ["N000", "N001"]

    for size in (50, 51, 200):
        selector = tuple(f"N{index:03}" for index in range(size))
        page = await service.get_request_contract(
            analysis_id,
            finding_id,
            field_selector=selector,
        )
        assert page.field_selector == selector
        assert page.total == size
        assert page.names_truncated is False

    with pytest.raises(PrivilegedProjectionError, match="1-200"):
        await service.get_request_contract(
            analysis_id,
            finding_id,
            field_selector=tuple(f"N{index:03}" for index in range(201)),
        )


def test_request_dtos_reject_schema_valid_credential_and_auth_forgery() -> None:
    evidence_ref = EvidenceRef(
        analysis_id="analysis-1",
        analysis_revision="revision-1",
        projection_revision="projection-1",
        scoped_evidence_digest="a" * 64,
    )
    with pytest.raises(ValidationError):
        ContractField(
            name="Authorization",
            value="Bearer TOP_SECRET_CANARY",
            credential_slot="authorization",
            evidence_ref=evidence_ref,
        )

    for forged in (
        {"scheme": "bearer", "location": "header", "field_name": "X-Ordinary"},
        {"scheme": "cookie", "location": "header", "field_name": "Authorization"},
        {"scheme": "bearer", "location": "query", "field_name": "Authorization"},
        {"scheme": "cookie", "location": "query", "field_name": "Cookie"},
        {"scheme": "apikey", "location": "query", "field_name": "continuationToken"},
        {"scheme": "Bearer", "location": "header", "field_name": "Authorization"},
        {"scheme": "bearer", "location": "filesystem", "field_name": "Authorization"},
    ):
        with pytest.raises(ValidationError):
            RequestContractAuth.model_validate(
                {**forged, "evidence_ref": evidence_ref.model_dump(mode="json")}
            )

    assert RequestContractAuth(
        scheme="bearer",
        location="header",
        field_name="Authorization",
        evidence_ref=evidence_ref,
    ).field_name == "Authorization"
    assert RequestContractAuth(
        scheme="apikey",
        location="header",
        field_name="X-Api-Key",
        evidence_ref=evidence_ref,
    ).field_name == "X-Api-Key"
    assert RequestContractAuth(
        scheme="cookie",
        location="header",
        field_name="Cookie",
        evidence_ref=evidence_ref,
    ).field_name == "Cookie"
    assert RequestContractAuth(
        scheme="apikey",
        location="query",
        field_name="api_key",
        evidence_ref=evidence_ref,
    ).field_name == "api_key"
    assert RequestContractAuth(
        scheme="token",
        location="query",
        field_name="token",
        evidence_ref=evidence_ref,
    ).field_name == "token"


async def test_flow_pages_preserve_global_order_direction_and_revision_pins() -> None:
    report = flow_fixtures._report(steps=10)
    service = flow_fixtures._service(report)
    projector = flow_fixtures._pj()
    analysis_id = projector.analysis_id(flow_fixtures.RAW_KEY)
    finding_id = projector.finding_id("finding-flow", flow_fixtures.RAW_KEY)

    for direction in ("forward", "backward"):
        cursor: str | None = None
        orders: list[int] = []
        descriptions: list[str] = []
        while True:
            page = await service.get_flow_path(
                analysis_id,
                finding_id,
                direction=direction,
                max_steps=3,
                cursor=cursor,
            )
            assert page.returned == page.step_count == len(page.steps)
            assert page.total == 10
            assert page.truncated is (page.next_cursor is not None)
            orders.extend(step.order for step in page.steps)
            descriptions.extend(step.description for step in page.steps)
            cursor = page.next_cursor
            if cursor is None:
                break
        assert orders == list(range(10))
        assert len(descriptions) == len(set(descriptions)) == 10

    first = await service.get_flow_path(
        analysis_id,
        finding_id,
        direction="forward",
        max_steps=3,
    )
    assert first.next_cursor is not None
    with pytest.raises(PrivilegedCursorError):
        await service.get_flow_path(
            analysis_id,
            finding_id,
            direction="backward",
            max_steps=3,
            cursor=first.next_cursor,
        )
    with pytest.raises(PrivilegedCursorError):
        await service.get_flow_path(
            analysis_id,
            finding_id,
            direction="forward",
            max_steps=4,
            cursor=first.next_cursor,
        )


async def _create_handoff(
    service: collaboration_fixtures.CollaborationMCPService,
    report,
    *,
    idempotency_key: str,
    ttl_seconds: int,
):
    analysis_id, revision, finding_refs = collaboration_fixtures._refs(
        report,
        AnalysisKind.REMOTE,
    )
    return await service.create_validation_handoff(
        analysis_id,
        finding_refs=finding_refs,
        observation_requirements=(ObservationKind.RESPONSE_METADATA,),
        expected_analysis_revision=revision,
        ttl_seconds=ttl_seconds,
        idempotency_key=idempotency_key,
    )


async def test_collaboration_manifest_and_append_results_are_revision_bound(
    tmp_path: Path,
) -> None:
    report = collaboration_fixtures._report(
        raw_key="remote-pagination",
        kind=AnalysisKind.REMOTE,
    )
    service = collaboration_fixtures._service(
        tmp_path,
        report=report,
        kind=AnalysisKind.REMOTE,
    )
    analysis_id, analysis_revision, _finding_refs = collaboration_fixtures._refs(
        report,
        AnalysisKind.REMOTE,
    )
    denied_before = len(service._audit.events)
    with pytest.raises(CollaborationServiceUnavailable):
        await service.get_collaboration_manifest(
            analysis_id,
            expected_analysis_revision=analysis_revision,
            limit=0,
        )
    assert len(service._audit.events) == denied_before + 1
    assert service._audit.events[-1].tool == "get_collaboration_manifest"
    assert service._audit.events[-1].outcome == "denied"

    first_handoff = await _create_handoff(
        service,
        report,
        idempotency_key="handoff-page-key-1",
        ttl_seconds=300,
    )
    second_handoff = await _create_handoff(
        service,
        report,
        idempotency_key="handoff-page-key-2",
        ttl_seconds=301,
    )
    analysis_ref = first_handoff.analysis_ref
    first = await service.get_collaboration_manifest(
        analysis_ref.analysis_id,
        expected_analysis_revision=analysis_ref.analysis_revision,
        limit=1,
    )
    assert first.analysis_ref == analysis_ref
    assert first.total == 2
    assert first.returned == len(first.handoffs) == 1
    assert first.handoffs_truncated is first.truncated is True
    assert first.next_cursor is not None
    cursor = first.next_cursor
    denied_before = len(service._audit.events)
    with pytest.raises(CollaborationCursorError):
        await service.get_collaboration_manifest(
            analysis_ref.analysis_id,
            expected_analysis_revision=analysis_ref.analysis_revision,
            limit=1,
            cursor=_tamper(cursor),
        )
    assert len(service._audit.events) == denied_before + 1
    assert service._audit.events[-1].tool == "get_collaboration_manifest"
    assert service._audit.events[-1].outcome == "denied"

    with pytest.raises(CollaborationCursorError):
        await service.query_validation_evidence(
            analysis_ref.analysis_id,
            expected_analysis_revision=analysis_ref.analysis_revision,
            evidence_revision=first.evidence_head.revision,
            limit=1,
            cursor=cursor,
        )

    wrong_policy = collaboration_fixtures._service(
        tmp_path / "wrong-policy",
        report=report,
        kind=AnalysisKind.REMOTE,
        grant=service._grant.model_copy(
            update={
                "policy_revision": "policy-rev-other",
                "nonce": "wrong-policy-grant",
            }
        ),
    )
    with pytest.raises(CollaborationCursorError):
        await wrong_policy.get_collaboration_manifest(
            analysis_ref.analysis_id,
            expected_analysis_revision=analysis_ref.analysis_revision,
            limit=1,
            cursor=cursor,
        )

    wrong_principal = collaboration_fixtures._service(
        tmp_path / "wrong-principal",
        report=report,
        kind=AnalysisKind.REMOTE,
        owner="mallory",
        grant=service._grant.model_copy(
            update={
                "principal_id": "mallory",
                "nonce": "wrong-principal-grant",
            }
        ),
    )
    with pytest.raises(CollaborationCursorError):
        await wrong_principal.get_collaboration_manifest(
            analysis_ref.analysis_id,
            expected_analysis_revision=analysis_ref.analysis_revision,
            limit=1,
            cursor=cursor,
        )

    original_identity_key = service._identity_key
    service._identity_key = b"z" * 32
    try:
        with pytest.raises(CollaborationCursorError):
            await service.get_collaboration_manifest(
                analysis_ref.analysis_id,
                expected_analysis_revision=analysis_ref.analysis_revision,
                limit=1,
                cursor=cursor,
            )
    finally:
        service._identity_key = original_identity_key

    second = await service.get_collaboration_manifest(
        analysis_ref.analysis_id,
        expected_analysis_revision=analysis_ref.analysis_revision,
        limit=1,
        cursor=cursor,
    )
    assert second.total == 2
    assert second.returned == 1
    assert second.truncated is False
    assert {
        first.handoffs[0].handoff_id,
        second.handoffs[0].handoff_id,
    } == {first_handoff.handoff_id, second_handoff.handoff_id}

    await _create_handoff(
        service,
        report,
        idempotency_key="handoff-page-key-3",
        ttl_seconds=302,
    )
    with pytest.raises(CollaborationCursorError):
        await service.get_collaboration_manifest(
            analysis_ref.analysis_id,
            expected_analysis_revision=analysis_ref.analysis_revision,
            limit=1,
            cursor=cursor,
        )

    current = await service.get_collaboration_manifest(
        analysis_ref.analysis_id,
        expected_analysis_revision=analysis_ref.analysis_revision,
        limit=100,
    )
    appended = await service.append_validation_evidence(
        analysis_ref.analysis_id,
        observations=(
            collaboration_fixtures._observation(
                first_handoff,
                ref="pagination-observation",
            ),
        ),
        expected_analysis_revision=analysis_ref.analysis_revision,
        expected_parent_evidence_revision=current.evidence_head.revision,
        idempotency_key="pagination-evidence-key",
    )
    assert appended.analysis_ref == analysis_ref
    replayed = await service.append_validation_evidence(
        analysis_ref.analysis_id,
        observations=(
            collaboration_fixtures._observation(
                first_handoff,
                ref="pagination-observation",
            ),
        ),
        expected_analysis_revision=analysis_ref.analysis_revision,
        expected_parent_evidence_revision=current.evidence_head.revision,
        idempotency_key="pagination-evidence-key",
    )
    assert replayed == appended

    feedback = await service.append_feedback_assessment(
        analysis_ref.analysis_id,
        assessment=FeedbackAssessmentInput(
            handoff_id=first_handoff.handoff_id,
            subject_refs=(first_handoff.subjects[0].finding_ref,),
            cited_evidence_refs=(appended.events[0].event_id,),
            assessment=FeedbackAssessment.SUPPORTS,
            reason_codes=(FeedbackReasonCode.OBSERVATION_PRESENT,),
        ),
        expected_analysis_revision=analysis_ref.analysis_revision,
        expected_parent_evidence_revision=appended.current_head.revision,
        idempotency_key="pagination-feedback-key",
    )
    assert feedback.analysis_ref == analysis_ref


async def test_source_results_echo_authoritative_ref_plan_and_item() -> None:
    service = source_fixtures._service()
    analysis_id, finding_id = source_fixtures._ids()
    loader = service._loader
    assert isinstance(loader, source_fixtures._Loader)
    expected_ref = source_fixtures._projector().analysis_ref(
        loader._report,
        analysis_kind=AnalysisKind.LOCAL,
        raw_analysis_key=source_fixtures.RAW_KEY,
    )
    context = await service.get_finding_context(analysis_id, finding_id)
    anchor = source_fixtures._source_link(context).anchor
    assert anchor is not None
    plan = await service.plan_source_disclosure(
        analysis_id,
        candidates=(DisclosureCandidate(slice_anchor_id=anchor, before=1, after=1),),
        idempotency_key="authoritative-plan",
        expected_analysis_revision=expected_ref.analysis_revision,
    )
    assert plan.analysis_ref == expected_ref
    item = plan.items[0]
    slice_ = await service.get_source_slice(
        analysis_id,
        disclosure_plan_id=plan.plan_id,
        item_id=item.item_id,
        expected_analysis_revision=expected_ref.analysis_revision,
    )
    assert slice_.analysis_ref == expected_ref
    assert slice_.disclosure_plan_id == plan.plan_id
    assert slice_.item_id == item.item_id
    cancel = await service.cancel_source_disclosure_plan(
        analysis_id,
        disclosure_plan_id=plan.plan_id,
        idempotency_key="authoritative-cancel",
        expected_analysis_revision=expected_ref.analysis_revision,
    )
    assert cancel.analysis_ref == expected_ref
    assert cancel.plan_id == plan.plan_id


def test_breaking_contract_versions_are_explicit() -> None:
    assert ANALYSIS_SCHEMA_VERSION == "mcp-ai-analysis-7"
    assert COLLABORATION_SCHEMA_VERSION == "mcp-ai-collaboration-2"
