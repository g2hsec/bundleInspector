"""RED locks for collaboration output sizing and precommit journal atomicity."""

from __future__ import annotations

import asyncio
import threading
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from mcp.shared import memory

from bundleInspector.core.report_finalizer import finalize_report
from bundleInspector.mcp_server.contract.analysis import AnalysisKind
from bundleInspector.mcp_server.contract.canonical import canonical_json_bytes
from bundleInspector.mcp_server.contract.collaboration import (
    CollaborationJournalContext,
    FeedbackAssessment,
    FeedbackAssessmentInput,
    FeedbackReasonCode,
    ObservationKind,
    ProducerMode,
    ValidationEvidenceEvent,
    ValidationHandoff,
)
from bundleInspector.mcp_server.privileged import collaboration_journal as journal_module
from bundleInspector.mcp_server.privileged.collaboration_journal import CollaborationJournal
from bundleInspector.mcp_server.privileged.collaboration_service import CollaborationMCPService
from bundleInspector.mcp_server.privileged.grant import GrantTier, PrivilegedGrant
from bundleInspector.mcp_server.privileged.projector import PrivilegedAnalysisProjector
from bundleInspector.mcp_server.privileged.server import create_privileged_server
from bundleInspector.mcp_server.privileged.service import (
    PassiveAnalysisBinding,
    PassiveMCPService,
    RecordingAuditSink,
)
from bundleInspector.mcp_server.privileged.startup_config import (
    LocalAssetSelector,
    LocalTargetMappingConfig,
)
from tests.mcp_chaining import test_collaboration_service as collaboration_helpers
from tests.mcp_chaining.wire_helpers import error_envelope

_PRODUCER_TARGET_BYTES = 96 * 1024
_UNDERFILL_FLOOR_BYTES = 64 * 1024
_LOCAL_FINDING_COUNT = 20


class _Fixture:
    def __init__(
        self,
        *,
        service: CollaborationMCPService,
        report: Any,
        analysis_id: str,
        analysis_revision: str,
        finding_refs: tuple[str, ...],
        analysis_ref: Any,
        journal_root: Path,
        audit: RecordingAuditSink,
    ) -> None:
        self.service = service
        self.report = report
        self.analysis_id = analysis_id
        self.analysis_revision = analysis_revision
        self.finding_refs = finding_refs
        self.analysis_ref = analysis_ref
        self.journal_root = journal_root
        self.audit = audit


def _maximum_target_url() -> str:
    base = "https://staging.example.test/?"
    separator_bytes = 49
    available = 4096 - len(base) - separator_bytes
    width = available // 50
    names = [f"q{index:02d}" + "a" * (width - 3) for index in range(50)]
    for index in range(available - sum(map(len, names))):
        names[index] += "a"
    target = base + "&".join(names)
    assert len(target) == 4096
    return target


def _maximum_local_fixture(tmp_path: Path) -> _Fixture:
    report = collaboration_helpers._report(
        raw_key="maximum-local",
        kind=AnalysisKind.LOCAL,
    )
    asset = report.assets[0]
    report.findings = [
        collaboration_helpers._finding(
            finding_id=f"maximum-local-finding-{index}",
            asset=asset,
            index=index,
        )
        for index in range(1, _LOCAL_FINDING_COUNT + 1)
    ]
    report.compute_summary()
    finalize_report(report)

    mapping = LocalTargetMappingConfig(
        selector=LocalAssetSelector(raw_asset_id=asset.id),
        target_url=_maximum_target_url(),
        canonical_target_ref="t" * 160,
        observation_mode=ProducerMode.A1_MANUAL,
        issued_at=90,
        expires_at=700,
    )
    audit = RecordingAuditSink()
    journal_root = tmp_path / "journal"
    service = collaboration_helpers._service(
        journal_root,
        report=report,
        kind=AnalysisKind.LOCAL,
        mappings=(mapping,),
        audit=audit,
    )
    analysis_id, analysis_revision, finding_refs = collaboration_helpers._refs(
        report,
        AnalysisKind.LOCAL,
    )
    analysis_ref = PrivilegedAnalysisProjector(
        collaboration_helpers.PROJECTION_KEY
    ).analysis_ref(
        report,
        analysis_kind=AnalysisKind.LOCAL,
        raw_analysis_key=report.job_id,
    )
    return _Fixture(
        service=service,
        report=report,
        analysis_id=analysis_id,
        analysis_revision=analysis_revision,
        finding_refs=finding_refs,
        analysis_ref=analysis_ref,
        journal_root=journal_root,
        audit=audit,
    )


async def _open_journal(fixture: _Fixture) -> tuple[CollaborationJournal, Path]:
    await fixture.service.get_collaboration_manifest(
        fixture.analysis_id,
        expected_analysis_revision=fixture.analysis_revision,
    )
    path = next(fixture.journal_root.glob("*.seal"))
    journal = CollaborationJournal(
        path=path,
        key=collaboration_helpers.JOURNAL_KEY,
        context=CollaborationJournalContext(
            principal_id="alice",
            analysis_ref=fixture.analysis_ref,
            policy_revision="policy-rev-1",
        ),
    )
    return journal, path


async def _create_handoff(
    fixture: _Fixture,
    *,
    finding_refs: tuple[str, ...],
    key: str,
) -> ValidationHandoff:
    return await fixture.service.create_validation_handoff(
        fixture.analysis_id,
        finding_refs=finding_refs,
        observation_requirements=(ObservationKind.RESPONSE_METADATA,),
        expected_analysis_revision=fixture.analysis_revision,
        ttl_seconds=300,
        idempotency_key=key,
    )


def _observations(
    handoff: ValidationHandoff,
    count: int,
    *,
    prefix: str,
) -> tuple[Any, ...]:
    return tuple(
        collaboration_helpers._observation(
            handoff,
            ref=f"{prefix}-{index}",
            subject_index=index % len(handoff.subjects),
        )
        for index in range(count)
    )


def _audit_outcomes(audit: RecordingAuditSink, start: int) -> list[str]:
    return [event.outcome for event in audit.events[start:]]


@pytest.mark.asyncio
async def test_oversize_handoff_is_rejected_before_any_journal_mutation(
    tmp_path: Path,
) -> None:
    fixture = _maximum_local_fixture(tmp_path)
    journal, path = await _open_journal(fixture)
    before_bytes = path.read_bytes()
    before = journal.snapshot()
    audit_start = len(fixture.audit.events)

    result: ValidationHandoff | None = None
    failure: Exception | None = None
    try:
        result = await _create_handoff(
            fixture,
            finding_refs=fixture.finding_refs,
            key="oversize-handoff-key",
        )
    except Exception as error:
        failure = error

    if result is not None:
        assert len(canonical_json_bytes(result.model_dump(mode="json"))) > (
            _PRODUCER_TARGET_BYTES
        )
    after = journal.snapshot()
    assert path.read_bytes() == before_bytes
    assert after.head == before.head
    assert after.handoffs == before.handoffs
    assert after.evidence == before.evidence
    assert after.feedback == before.feedback
    assert failure is not None
    assert _audit_outcomes(fixture.audit, audit_start) == ["write_intent", "denied"]


@pytest.mark.asyncio
async def test_oversize_evidence_is_rejected_before_head_events_or_idempotency_change(
    tmp_path: Path,
) -> None:
    fixture = _maximum_local_fixture(tmp_path)
    handoff = await _create_handoff(
        fixture,
        finding_refs=(fixture.finding_refs[0],),
        key="single-subject-handoff",
    )
    journal, path = await _open_journal(fixture)
    before_bytes = path.read_bytes()
    before = journal.snapshot()
    audit_start = len(fixture.audit.events)

    result: Any | None = None
    failure: Exception | None = None
    try:
        result = await fixture.service.append_validation_evidence(
            fixture.analysis_id,
            observations=_observations(handoff, 100, prefix="oversize"),
            expected_analysis_revision=fixture.analysis_revision,
            expected_parent_evidence_revision=before.head.revision,
            idempotency_key="oversize-evidence-key",
        )
    except Exception as error:
        failure = error

    if result is not None:
        assert len(canonical_json_bytes(result.model_dump(mode="json"))) > (
            _PRODUCER_TARGET_BYTES
        )
    after = journal.snapshot()
    assert path.read_bytes() == before_bytes
    assert after.head == before.head
    assert after.handoffs == before.handoffs
    assert after.evidence == before.evidence
    assert after.feedback == before.feedback
    assert failure is not None
    assert _audit_outcomes(fixture.audit, audit_start) == ["write_intent", "denied"]


@pytest.mark.asyncio
async def test_maximum_feedback_result_is_a_safe_admission_control(
    tmp_path: Path,
) -> None:
    fixture = _maximum_local_fixture(tmp_path)
    handoff = await _create_handoff(
        fixture,
        finding_refs=(fixture.finding_refs[0],),
        key="feedback-handoff-key",
    )
    initial = await fixture.service.get_collaboration_manifest(
        fixture.analysis_id,
        expected_analysis_revision=fixture.analysis_revision,
    )
    evidence_events: list[ValidationEvidenceEvent] = []
    head = initial.evidence_head
    for batch_index, start in enumerate(range(0, 100, 3)):
        count = min(3, 100 - start)
        appended = await fixture.service.append_validation_evidence(
            fixture.analysis_id,
            observations=_observations(
                handoff,
                count,
                prefix=f"feedback-evidence-{batch_index}",
            ),
            expected_analysis_revision=fixture.analysis_revision,
            expected_parent_evidence_revision=head.revision,
            idempotency_key=f"feedback-evidence-batch-{batch_index}",
        )
        evidence_events.extend(appended.events)
        head = appended.current_head

    prior_feedback = []
    for index in range(20):
        appended = await fixture.service.append_feedback_assessment(
            fixture.analysis_id,
            assessment=FeedbackAssessmentInput(
                handoff_id=handoff.handoff_id,
                subject_refs=(handoff.subjects[0].finding_ref,),
                cited_evidence_refs=(evidence_events[index].event_id,),
                assessment=FeedbackAssessment.INCONCLUSIVE,
                reason_codes=(FeedbackReasonCode.SOURCE_UNVERIFIED,),
            ),
            expected_analysis_revision=fixture.analysis_revision,
            expected_parent_evidence_revision=head.revision,
            idempotency_key=f"feedback-prior-{index}",
        )
        prior_feedback.append(appended.event.feedback_id)
        head = appended.current_head

    result = await fixture.service.append_feedback_assessment(
        fixture.analysis_id,
        assessment=FeedbackAssessmentInput(
            handoff_id=handoff.handoff_id,
            subject_refs=(handoff.subjects[0].finding_ref,),
            cited_evidence_refs=tuple(event.event_id for event in evidence_events),
            assessment=FeedbackAssessment.SUPPORTS,
            reason_codes=(
                FeedbackReasonCode.OBSERVATION_PRESENT,
                FeedbackReasonCode.METADATA_CONSISTENT,
                FeedbackReasonCode.SOURCE_UNVERIFIED,
            ),
            supersedes=tuple(prior_feedback),
        ),
        expected_analysis_revision=fixture.analysis_revision,
        expected_parent_evidence_revision=head.revision,
        idempotency_key="feedback-maximum-result",
    )

    assert len(canonical_json_bytes(result.model_dump(mode="json"))) < (
        _PRODUCER_TARGET_BYTES
    )
    assert result.current_head.sequence == head.sequence + 1


@pytest.mark.asyncio
async def test_validation_evidence_uses_lossless_96k_largest_prefix_pages(
    tmp_path: Path,
) -> None:
    fixture = _maximum_local_fixture(tmp_path)
    handoff = await _create_handoff(
        fixture,
        finding_refs=(fixture.finding_refs[0],),
        key="paged-evidence-handoff",
    )
    initial = await fixture.service.get_collaboration_manifest(
        fixture.analysis_id,
        expected_analysis_revision=fixture.analysis_revision,
    )
    expected_events: list[ValidationEvidenceEvent] = []
    head = initial.evidence_head
    for batch_index, count in enumerate((3, 3, 2)):
        appended = await fixture.service.append_validation_evidence(
            fixture.analysis_id,
            observations=_observations(
                handoff,
                count,
                prefix=f"paged-{batch_index}",
            ),
            expected_analysis_revision=fixture.analysis_revision,
            expected_parent_evidence_revision=head.revision,
            idempotency_key=f"paged-evidence-batch-{batch_index}",
        )
        expected_events.extend(appended.events)
        head = appended.current_head

    first = await fixture.service.query_validation_evidence(
        fixture.analysis_id,
        expected_analysis_revision=fixture.analysis_revision,
        evidence_revision=head.revision,
        limit=100,
    )
    replay = await fixture.service.query_validation_evidence(
        fixture.analysis_id,
        expected_analysis_revision=fixture.analysis_revision,
        evidence_revision=head.revision,
        limit=100,
    )
    first_bytes = len(canonical_json_bytes(first.model_dump(mode="json")))
    assert replay == first
    assert first.returned == 3
    assert first.truncated is True
    assert first.next_cursor is not None
    assert _UNDERFILL_FLOOR_BYTES <= first_bytes <= _PRODUCER_TARGET_BYTES

    next_item_candidate = first.model_copy(
        update={
            "events": tuple(expected_events[:4]),
            "returned": 4,
        }
    )
    assert len(
        canonical_json_bytes(next_item_candidate.model_dump(mode="json"))
    ) > _PRODUCER_TARGET_BYTES

    observed: list[str] = []
    cursor: str | None = None
    while True:
        page = await fixture.service.query_validation_evidence(
            fixture.analysis_id,
            expected_analysis_revision=fixture.analysis_revision,
            evidence_revision=head.revision,
            limit=100,
            cursor=cursor,
        )
        assert len(canonical_json_bytes(page.model_dump(mode="json"))) <= (
            _PRODUCER_TARGET_BYTES
        )
        observed.extend(event.event_id for event in page.events)
        if page.next_cursor is None:
            assert page.truncated is False
            break
        assert page.returned >= 1
        cursor = page.next_cursor

    expected = [event.event_id for event in expected_events]
    assert observed == expected
    assert len(observed) == len(set(observed))


def _passive_service(fixture: _Fixture) -> PassiveMCPService:
    grant = PrivilegedGrant(
        principal_id="alice",
        tier=GrantTier.PASSIVE,
        analysis_ids=(fixture.report.job_id,),
        permitted_tools=("list_authorized_analyses",),
        expiry_epoch_seconds=1000,
        nonce="passive-budget-grant",
        policy_revision="passive-budget-policy",
    )
    return PassiveMCPService(
        grant=grant,
        projector=PrivilegedAnalysisProjector(collaboration_helpers.PROJECTION_KEY),
        loader=collaboration_helpers._Loader(
            {fixture.report.job_id: fixture.report}
        ),
        bindings=(
            PassiveAnalysisBinding(
                raw_key=fixture.report.job_id,
                analysis_kind=AnalysisKind.LOCAL,
            ),
        ),
        clock=lambda: 100,
    )


@pytest.mark.asyncio
async def test_actual_server_reports_budget_exceeded_without_creating_handoff(
    tmp_path: Path,
) -> None:
    fixture = _maximum_local_fixture(tmp_path)
    journal, path = await _open_journal(fixture)
    before_bytes = path.read_bytes()
    before = journal.snapshot()
    server = create_privileged_server(
        _passive_service(fixture),
        fixture.service,
    )

    async with memory.create_connected_server_and_client_session(server) as client:
        result = await client.call_tool(
            "create_validation_handoff",
            {
                "analysis_id": fixture.analysis_id,
                "finding_refs": list(fixture.finding_refs),
                "observation_requirements": ["response_metadata"],
                "expected_analysis_revision": fixture.analysis_revision,
                "idempotency_key": "actual-server-oversize-handoff",
                "ttl_seconds": 300,
            },
        )

    assert error_envelope(result).error.code.value == "BUDGET_EXCEEDED"
    after = journal.snapshot()
    assert path.read_bytes() == before_bytes
    assert after.head == before.head
    assert after.handoffs == before.handoffs


@pytest.mark.asyncio
async def test_concurrent_oversize_and_valid_append_preserves_valid_cas(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fixture = _maximum_local_fixture(tmp_path)
    handoff = await _create_handoff(
        fixture,
        finding_refs=(fixture.finding_refs[0],),
        key="concurrent-handoff",
    )
    journal, _path = await _open_journal(fixture)
    parent = journal.snapshot().head

    local = threading.local()
    oversize_inside_update = threading.Event()
    valid_reached_update = threading.Event()
    original_append = CollaborationJournal.append_evidence
    original_atomic = journal_module.atomic_update_bytes

    def controlled_append(
        self: CollaborationJournal,
        observations: tuple[Any, ...],
        *,
        expected_parent_revision: str,
        idempotency_key: str,
        now: int,
    ) -> Any:
        local.operation = "oversize" if len(observations) == 4 else "valid"
        try:
            return original_append(
                self,
                observations,
                expected_parent_revision=expected_parent_revision,
                idempotency_key=idempotency_key,
                now=now,
            )
        finally:
            local.operation = None

    def controlled_atomic(
        path: Path,
        update: Callable[[bytes], bytes | None],
    ) -> bytes:
        operation = getattr(local, "operation", None)
        if operation == "oversize":

            def gated_update(current: bytes) -> bytes | None:
                oversize_inside_update.set()
                assert valid_reached_update.wait(timeout=5)
                return update(current)

            return original_atomic(path, gated_update)
        if operation == "valid":
            valid_reached_update.set()
        return original_atomic(path, update)

    monkeypatch.setattr(CollaborationJournal, "append_evidence", controlled_append)
    monkeypatch.setattr(journal_module, "atomic_update_bytes", controlled_atomic)

    oversize_task = asyncio.create_task(
        fixture.service.append_validation_evidence(
            fixture.analysis_id,
            observations=_observations(handoff, 4, prefix="concurrent-oversize"),
            expected_analysis_revision=fixture.analysis_revision,
            expected_parent_evidence_revision=parent.revision,
            idempotency_key="concurrent-oversize-key",
        )
    )
    assert await asyncio.to_thread(oversize_inside_update.wait, 5)
    valid_task = asyncio.create_task(
        fixture.service.append_validation_evidence(
            fixture.analysis_id,
            observations=_observations(handoff, 1, prefix="concurrent-valid"),
            expected_analysis_revision=fixture.analysis_revision,
            expected_parent_evidence_revision=parent.revision,
            idempotency_key="concurrent-valid-key",
        )
    )
    oversize_result, valid_result = await asyncio.gather(
        oversize_task,
        valid_task,
        return_exceptions=True,
    )

    assert isinstance(oversize_result, Exception)
    assert not isinstance(valid_result, Exception)
    final = journal.snapshot()
    assert final.head.sequence == parent.sequence + 1
    assert len(final.evidence) == 1
    assert final.evidence[0].producer_observation_ref.startswith("collab-producer-")


@pytest.mark.asyncio
async def test_oversize_batch_can_be_split_retried_and_replayed(
    tmp_path: Path,
) -> None:
    fixture = _maximum_local_fixture(tmp_path)
    handoff = await _create_handoff(
        fixture,
        finding_refs=(fixture.finding_refs[0],),
        key="split-handoff",
    )
    journal, path = await _open_journal(fixture)
    parent = journal.snapshot().head
    before_bytes = path.read_bytes()
    observations = _observations(handoff, 4, prefix="split")

    oversize_failure: Exception | None = None
    try:
        await fixture.service.append_validation_evidence(
            fixture.analysis_id,
            observations=observations,
            expected_analysis_revision=fixture.analysis_revision,
            expected_parent_evidence_revision=parent.revision,
            idempotency_key="split-oversize-key",
        )
    except Exception as error:
        oversize_failure = error
    assert oversize_failure is not None
    assert path.read_bytes() == before_bytes
    assert journal.snapshot().head == parent

    first = await fixture.service.append_validation_evidence(
        fixture.analysis_id,
        observations=observations[:3],
        expected_analysis_revision=fixture.analysis_revision,
        expected_parent_evidence_revision=parent.revision,
        idempotency_key="split-first-key",
    )
    second = await fixture.service.append_validation_evidence(
        fixture.analysis_id,
        observations=observations[3:],
        expected_analysis_revision=fixture.analysis_revision,
        expected_parent_evidence_revision=first.current_head.revision,
        idempotency_key="split-second-key",
    )
    replay = await fixture.service.append_validation_evidence(
        fixture.analysis_id,
        observations=observations[:3],
        expected_analysis_revision=fixture.analysis_revision,
        expected_parent_evidence_revision=parent.revision,
        idempotency_key="split-first-key",
    )

    assert replay == first
    assert journal.snapshot().head == second.current_head
    assert [event.ordinal for event in first.events] == [0, 1, 2]
    assert [event.ordinal for event in second.events] == [0]
