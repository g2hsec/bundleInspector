from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from bundleInspector.mcp_server.contract.analysis import AnalysisKind, AnalysisRef
from bundleInspector.mcp_server.contract.collaboration import (
    AssetBinding,
    CollaborationJournalContext,
    CompletenessState,
    EntityByteDomain,
    EvidenceAppendResult,
    ExternalObservationInput,
    FeedbackAssessment,
    FeedbackAssessmentInput,
    FeedbackReasonCode,
    ObservationKind,
    ObservationReasonCode,
    ObservationState,
    ProducerMode,
    TargetDescriptor,
    TargetMappingBindingProjection,
    TargetQueryComponent,
    TargetScheme,
    ValidationHandoff,
    ValidationHandoffRequest,
    ValidationSubject,
)
from bundleInspector.mcp_server.privileged.collaboration_journal import (
    CollaborationConflict,
    CollaborationContextError,
    CollaborationIdempotencyConflict,
    CollaborationJournal,
    CollaborationJournalTamperError,
    CollaborationResourceUnavailable,
    CollaborationRevisionConflict,
)
from bundleInspector.storage.atomic import atomic_read_bytes, atomic_write_bytes
from bundleInspector.storage.models import Report

KEY = b"collaboration-journal-test-key-32-bytes"
OTHER_KEY = b"collaboration-journal-other-key-32bytes"


def _analysis(kind: AnalysisKind = AnalysisKind.REMOTE) -> AnalysisRef:
    return AnalysisRef(
        analysis_id=f"analysis-{kind.value}",
        analysis_revision="analysis-rev-1",
        projection_revision="projection-rev-1",
        analysis_kind=kind,
    )


def _context(
    *,
    principal_id: str = "principal-alice",
    kind: AnalysisKind = AnalysisKind.REMOTE,
) -> CollaborationJournalContext:
    return CollaborationJournalContext(
        principal_id=principal_id,
        analysis_ref=_analysis(kind),
        policy_revision="policy-rev-1",
    )


def _target() -> TargetDescriptor:
    return TargetDescriptor(
        scheme=TargetScheme.HTTPS,
        ascii_host="app.example.test",
        effective_port=443,
        normalized_path="/assets/app.js",
        query=(TargetQueryComponent(name="build", scoped_value_revision="2" * 64),),
        target_revision="1" * 64,
    )


def _subject(
    *,
    finding_ref: str = "finding-1",
    kind: AnalysisKind = AnalysisKind.REMOTE,
    mapping_issued_at: int = 90,
    mapping_mode: ProducerMode = ProducerMode.PASSIVE_OBSERVATION,
) -> ValidationSubject:
    target = _target()
    mapping = None
    if kind is AnalysisKind.LOCAL:
        mapping = TargetMappingBindingProjection(
            mapping_ref="mapping-1",
            mapping_revision="mapping-rev-1",
            local_analysis_revision="analysis-rev-1",
            asset_ref="asset-1",
            expected_entity_revision="entity-rev-1",
            source_revision="source-rev-1",
            transform_revision="transform-rev-1",
            entity_byte_domain=EntityByteDomain.HTTP_ENTITY_DECODED,
            expected_entity_material_commitment="3" * 64,
            canonical_target_ref="target-1",
            target=target,
            observation_mode=mapping_mode,
            scope_claim_revision="scope-rev-1",
            issued_at=mapping_issued_at,
            expires_at=700,
        )
    return ValidationSubject(
        finding_ref=finding_ref,
        finding_revision=f"{finding_ref}-rev-1",
        asset_binding=AssetBinding(
            asset_ref="asset-1",
            entity_revision="entity-rev-1",
            source_revision="source-rev-1",
            transform_revision="transform-rev-1",
            entity_byte_domain=EntityByteDomain.HTTP_ENTITY_DECODED,
            target=target,
            target_mapping=mapping,
        ),
    )


def _request(
    *,
    subject: ValidationSubject | None = None,
    kind: AnalysisKind = AnalysisKind.REMOTE,
    allowed_modes: tuple[ProducerMode, ...] = (ProducerMode.PASSIVE_OBSERVATION,),
) -> ValidationHandoffRequest:
    return ValidationHandoffRequest(
        analysis_ref=_analysis(kind),
        policy_revision="policy-rev-1",
        scope_claim_ref="scope-claim-1",
        scope_claim_revision="scope-rev-1",
        request_semantics_revision="request-semantics-rev-1",
        subjects=(subject or _subject(kind=kind),),
        observation_requirements=(ObservationKind.RESPONSE_METADATA,),
        allowed_producer_modes=allowed_modes,
        expires_at=600,
    )


def _journal(path: Path, *, key: bytes = KEY, context: CollaborationJournalContext | None = None) -> CollaborationJournal:
    return CollaborationJournal(path=path, key=key, context=context or _context())


def _handoff(journal: CollaborationJournal, *, key: str = "handoff-key-1") -> ValidationHandoff:
    return journal.create_handoff(_request(), idempotency_key=key, now=100)


def _observation(
    handoff: ValidationHandoff,
    *,
    producer_ref: str = "producer-observation-1",
    subject: ValidationSubject | None = None,
    **updates: Any,
) -> ExternalObservationInput:
    values: dict[str, Any] = {
        "handoff_id": handoff.handoff_id,
        "subject": subject or handoff.subjects[0],
        "producer_mode": ProducerMode.PASSIVE_OBSERVATION,
        "observation_kind": ObservationKind.RESPONSE_METADATA,
        "observation_state": ObservationState.PRESENT,
        "producer_observation_ref": producer_ref,
        "observed_at": 110,
        "request_revision": "request-rev-1",
        "response_revision": "response-rev-1",
        "status_code": 200,
        "content_length_bytes": 42,
        "completeness": CompletenessState.COMPLETE,
        "reason_codes": (ObservationReasonCode.CAPTURE_PRESENT,),
    }
    values.update(updates)
    return ExternalObservationInput(**values)


def _append_one(
    journal: CollaborationJournal, handoff: ValidationHandoff
) -> EvidenceAppendResult:
    return journal.append_evidence(
        (_observation(handoff),),
        expected_parent_revision=journal.head.revision,
        idempotency_key="evidence-key-1",
        now=120,
    )


def test_append_evidence_and_feedback_preserve_original_report(tmp_path: Path) -> None:
    report = Report(id="report-immutable", seed_urls=["https://app.example.test"])
    original = report.model_dump(mode="json")
    journal = _journal(tmp_path / "collaboration.seal")
    handoff = _handoff(journal)

    evidence = _append_one(journal, handoff)
    feedback = journal.append_feedback(
        FeedbackAssessmentInput(
            handoff_id=handoff.handoff_id,
            subject_refs=(handoff.subjects[0].finding_ref,),
            cited_evidence_refs=(evidence.events[0].event_id,),
            assessment=FeedbackAssessment.SUPPORTS,
            reason_codes=(FeedbackReasonCode.OBSERVATION_PRESENT,),
        ),
        expected_parent_revision=evidence.current_head.revision,
        idempotency_key="feedback-key-1",
        now=130,
    )

    snapshot = journal.snapshot()
    assert evidence.events[0].assurance == "caller_asserted_unverified"
    assert evidence.events[0].comparison_state == "comparison_unavailable"
    assert feedback.event.assurance == "caller_asserted_unverified"
    assert [head.sequence for head in snapshot.head_history] == [0, 1, 2]
    assert snapshot.evidence == evidence.events
    assert snapshot.feedback == (feedback.event,)
    assert report.model_dump(mode="json") == original


def test_exact_idempotent_replay_survives_restart_and_changed_input_conflicts(
    tmp_path: Path,
) -> None:
    path = tmp_path / "collaboration.seal"
    journal = _journal(path)
    request = _request()
    handoff = journal.create_handoff(request, idempotency_key="handoff-replay-key", now=100)
    assert (
        journal.create_handoff(request, idempotency_key="handoff-replay-key", now=500)
        == handoff
    )
    parent = journal.head
    observation = _observation(handoff)
    first = journal.append_evidence(
        (observation,),
        expected_parent_revision=parent.revision,
        idempotency_key="evidence-replay-key",
        now=120,
    )

    restarted = _journal(path)
    replay = restarted.append_evidence(
        (observation,),
        expected_parent_revision=parent.revision,
        idempotency_key="evidence-replay-key",
        now=599,
    )
    assert replay == first
    assert restarted.head == first.current_head

    changed = _observation(handoff, status_code=204)
    with pytest.raises(CollaborationIdempotencyConflict):
        restarted.append_evidence(
            (changed,),
            expected_parent_revision=parent.revision,
            idempotency_key="evidence-replay-key",
            now=121,
        )
    with pytest.raises(CollaborationConflict, match="already committed"):
        restarted.append_evidence(
            (observation,),
            expected_parent_revision=first.current_head.revision,
            idempotency_key="duplicate-producer-ref-key",
            now=122,
        )
    assert restarted.head == first.current_head


def test_stale_parent_and_invalid_batch_are_atomic(tmp_path: Path) -> None:
    journal = _journal(tmp_path / "collaboration.seal")
    handoff = _handoff(journal)
    initial = journal.head
    committed = _append_one(journal, handoff)

    with pytest.raises(CollaborationRevisionConflict):
        journal.append_evidence(
            (_observation(handoff, producer_ref="producer-observation-2"),),
            expected_parent_revision=initial.revision,
            idempotency_key="evidence-stale-key",
            now=121,
        )
    assert journal.snapshot().evidence == committed.events

    unavailable = _subject(finding_ref="finding-unavailable")
    with pytest.raises(CollaborationResourceUnavailable):
        journal.append_evidence(
            (
                _observation(handoff, producer_ref="producer-observation-2"),
                _observation(
                    handoff,
                    producer_ref="producer-observation-3",
                    subject=unavailable,
                ),
            ),
            expected_parent_revision=committed.current_head.revision,
            idempotency_key="evidence-invalid-batch-key",
            now=122,
        )
    snapshot = journal.snapshot()
    assert snapshot.head == committed.current_head
    assert snapshot.evidence == committed.events


def test_handoff_expiry_is_an_exclusive_evidence_boundary(tmp_path: Path) -> None:
    journal = _journal(tmp_path / "expiry.seal")
    handoff = _handoff(journal)
    head = journal.head

    with pytest.raises(CollaborationResourceUnavailable, match="currently valid"):
        journal.append_evidence(
            (_observation(handoff),),
            expected_parent_revision=head.revision,
            idempotency_key="expiry-boundary-key",
            now=handoff.expires_at,
        )

    assert journal.head == head


def test_local_mapping_must_be_current_and_observation_mode_bound(tmp_path: Path) -> None:
    path = tmp_path / "collaboration.seal"
    journal = _journal(path, context=_context(kind=AnalysisKind.LOCAL))
    future_mapping = _request(
        kind=AnalysisKind.LOCAL,
        subject=_subject(kind=AnalysisKind.LOCAL, mapping_issued_at=101),
    )
    with pytest.raises(CollaborationResourceUnavailable, match="mapping is not valid"):
        journal.create_handoff(
            future_mapping,
            idempotency_key="future-mapping-key",
            now=100,
        )

    request = _request(
        kind=AnalysisKind.LOCAL,
        allowed_modes=(ProducerMode.PASSIVE_OBSERVATION, ProducerMode.A1_MANUAL),
    )
    handoff = journal.create_handoff(request, idempotency_key="local-handoff-key", now=100)
    manual = _observation(
        handoff,
        producer_mode=ProducerMode.A1_MANUAL,
        reason_codes=(ObservationReasonCode.USER_CONFIRMED_MANUAL_ACTION,),
    )
    with pytest.raises(CollaborationResourceUnavailable, match="signed target mapping"):
        journal.append_evidence(
            (manual,),
            expected_parent_revision=journal.head.revision,
            idempotency_key="local-mode-mismatch-key",
            now=120,
        )
    assert journal.snapshot().evidence == ()


def test_feedback_requires_bound_citations_and_supersession_is_append_only(tmp_path: Path) -> None:
    journal = _journal(tmp_path / "collaboration.seal")
    handoff = _handoff(journal)
    evidence = _append_one(journal, handoff)

    with pytest.raises(CollaborationResourceUnavailable):
        journal.append_feedback(
            FeedbackAssessmentInput(
                handoff_id=handoff.handoff_id,
                subject_refs=(handoff.subjects[0].finding_ref,),
                cited_evidence_refs=("unknown-evidence",),
                assessment=FeedbackAssessment.INCONCLUSIVE,
                reason_codes=(FeedbackReasonCode.EVIDENCE_INCOMPLETE,),
            ),
            expected_parent_revision=evidence.current_head.revision,
            idempotency_key="feedback-invalid-key",
            now=130,
        )

    first = journal.append_feedback(
        FeedbackAssessmentInput(
            handoff_id=handoff.handoff_id,
            subject_refs=(handoff.subjects[0].finding_ref,),
            cited_evidence_refs=(evidence.events[0].event_id,),
            assessment=FeedbackAssessment.SUPPORTS,
            reason_codes=(FeedbackReasonCode.OBSERVATION_PRESENT,),
        ),
        expected_parent_revision=evidence.current_head.revision,
        idempotency_key="feedback-first-key",
        now=131,
    )
    second = journal.append_feedback(
        FeedbackAssessmentInput(
            handoff_id=handoff.handoff_id,
            subject_refs=(handoff.subjects[0].finding_ref,),
            cited_evidence_refs=(evidence.events[0].event_id,),
            assessment=FeedbackAssessment.REFUTES,
            reason_codes=(FeedbackReasonCode.METADATA_INCONSISTENT,),
            supersedes=(first.event.feedback_id,),
        ),
        expected_parent_revision=first.current_head.revision,
        idempotency_key="feedback-second-key",
        now=132,
    )
    snapshot = journal.snapshot()
    assert snapshot.feedback == (first.event, second.event)
    assert snapshot.feedback[0].assessment is FeedbackAssessment.SUPPORTS

    with pytest.raises(CollaborationConflict):
        journal.append_feedback(
            FeedbackAssessmentInput(
                handoff_id=handoff.handoff_id,
                subject_refs=(handoff.subjects[0].finding_ref,),
                cited_evidence_refs=(evidence.events[0].event_id,),
                assessment=FeedbackAssessment.INCONCLUSIVE,
                reason_codes=(FeedbackReasonCode.EVIDENCE_INCOMPLETE,),
                supersedes=(first.event.feedback_id,),
            ),
            expected_parent_revision=second.current_head.revision,
            idempotency_key="feedback-third-key",
            now=133,
        )
    assert journal.snapshot().feedback == (first.event, second.event)


def test_feedback_cannot_supersede_a_different_subject_set(tmp_path: Path) -> None:
    journal = _journal(tmp_path / "cross-subject-supersession.seal")
    first_subject = _subject(finding_ref="finding-1")
    second_subject = _subject(finding_ref="finding-2")
    request_data = _request(subject=first_subject).model_dump(mode="python")
    request_data["subjects"] = (first_subject, second_subject)
    handoff = journal.create_handoff(
        ValidationHandoffRequest.model_validate(request_data),
        idempotency_key="two-subject-handoff",
        now=100,
    )
    evidence = journal.append_evidence(
        (
            _observation(
                handoff,
                producer_ref="subject-one-observation",
                subject=first_subject,
            ),
            _observation(
                handoff,
                producer_ref="subject-two-observation",
                subject=second_subject,
            ),
        ),
        expected_parent_revision=journal.head.revision,
        idempotency_key="two-subject-evidence",
        now=120,
    )
    first_feedback = journal.append_feedback(
        FeedbackAssessmentInput(
            handoff_id=handoff.handoff_id,
            subject_refs=(first_subject.finding_ref,),
            cited_evidence_refs=(evidence.events[0].event_id,),
            assessment=FeedbackAssessment.SUPPORTS,
            reason_codes=(FeedbackReasonCode.OBSERVATION_PRESENT,),
        ),
        expected_parent_revision=evidence.current_head.revision,
        idempotency_key="subject-one-feedback",
        now=130,
    )

    with pytest.raises(CollaborationResourceUnavailable, match="superseded feedback"):
        journal.append_feedback(
            FeedbackAssessmentInput(
                handoff_id=handoff.handoff_id,
                subject_refs=(second_subject.finding_ref,),
                cited_evidence_refs=(evidence.events[1].event_id,),
                assessment=FeedbackAssessment.REFUTES,
                reason_codes=(FeedbackReasonCode.OBSERVATION_ABSENT,),
                supersedes=(first_feedback.event.feedback_id,),
            ),
            expected_parent_revision=first_feedback.current_head.revision,
            idempotency_key="cross-subject-feedback",
            now=131,
        )

    assert journal.head == first_feedback.current_head
    assert journal.snapshot().feedback == (first_feedback.event,)


def test_snapshot_at_returns_exact_append_prefix(tmp_path: Path) -> None:
    journal = _journal(tmp_path / "collaboration.seal")
    handoff = _handoff(journal)
    initial_revision = journal.head.revision
    evidence = _append_one(journal, handoff)
    feedback = journal.append_feedback(
        FeedbackAssessmentInput(
            handoff_id=handoff.handoff_id,
            subject_refs=(handoff.subjects[0].finding_ref,),
            cited_evidence_refs=(evidence.events[0].event_id,),
            assessment=FeedbackAssessment.INCONCLUSIVE,
            reason_codes=(FeedbackReasonCode.SOURCE_UNVERIFIED,),
        ),
        expected_parent_revision=evidence.current_head.revision,
        idempotency_key="feedback-snapshot-key",
        now=130,
    )

    prefix = journal.snapshot_at(evidence.current_head.revision)
    initial = journal.snapshot_at(initial_revision)
    assert initial.handoffs == ()
    assert initial.evidence == ()
    assert prefix.head == evidence.current_head
    assert prefix.evidence == evidence.events
    assert prefix.feedback == ()
    assert journal.snapshot().head == feedback.current_head


def test_sealed_journal_fails_closed_for_tamper_wrong_key_and_context(tmp_path: Path) -> None:
    path = tmp_path / "collaboration.seal"
    journal = _journal(path)
    handoff = _handoff(journal)
    _append_one(journal, handoff)
    sealed = atomic_read_bytes(path)

    assert b"principal-alice" not in sealed
    assert b"app.example.test" not in sealed
    assert b"producer-observation-1" not in sealed

    with pytest.raises(CollaborationJournalTamperError):
        _journal(path, key=OTHER_KEY)
    with pytest.raises(CollaborationContextError):
        _journal(path, context=_context(principal_id="principal-bob"))

    damaged = bytearray(sealed)
    damaged[-1] ^= 1
    atomic_write_bytes(path, bytes(damaged))
    with pytest.raises(CollaborationJournalTamperError):
        _journal(path)
