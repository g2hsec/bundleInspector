"""Sealed append-only journal for the I3 stock-host collaboration baseline.

The journal is deliberately isolated from reports and scanner storage.  It persists vendor-neutral
handoffs, caller-asserted observations, and cited feedback as a per-principal sidecar with an independent
evidence head.  Writes use parent-head compare-and-swap, exact idempotency, authenticated encryption, and
the repository's cross-process atomic update primitive.

No method performs network I/O, calls an external MCP server, mutates a report, verifies equality, or
upgrades A1 input to attested evidence.  A2 and equality-proof state machines are intentionally absent.
"""

from __future__ import annotations

import hashlib
import hmac
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from pydantic import ValidationError

from bundleInspector.mcp_server.contract.canonical import (
    CanonicalizationError,
    canonical_json_bytes,
    parse_strict_json,
)
from bundleInspector.mcp_server.contract.collaboration import (
    CollaborationJournalContext,
    CollaborationSnapshot,
    EvidenceAppendResult,
    EvidenceHead,
    ExternalObservationInput,
    FeedbackAppendResult,
    FeedbackAssessmentInput,
    FeedbackEvent,
    ValidationEvidenceEvent,
    ValidationHandoff,
    ValidationHandoffRequest,
)
from bundleInspector.mcp_server.contract.limits import (
    PRIVILEGED_CANONICAL_DATA_TARGET_BYTES,
)
from bundleInspector.storage.atomic import (
    atomic_create_or_validate_bytes,
    atomic_read_bytes,
    atomic_update_bytes,
)

__all__ = [
    "CollaborationConflict",
    "CollaborationContextError",
    "CollaborationIdempotencyConflict",
    "CollaborationJournal",
    "CollaborationJournalError",
    "CollaborationOutputBudgetError",
    "CollaborationJournalTamperError",
    "CollaborationLimitError",
    "CollaborationResourceUnavailable",
    "CollaborationRevisionConflict",
]

_MAGIC = b"BICJ1"
_NONCE_BYTES = 12
_SCHEMA = 1
_MAX_HANDOFFS = 1_000
_MAX_EVIDENCE_EVENTS = 10_000
_MAX_FEEDBACK_EVENTS = 10_000
_MAX_IDEMPOTENCY_RECORDS = 20_000
_MAX_HANDOFF_TTL_SECONDS = 15 * 60
_SEAL_DOMAIN = b"bundleinspector.collaboration-journal.seal.v1"
_IDENTITY_DOMAIN = b"bundleinspector.collaboration-journal.identity.v1"

_Operation = Literal["handoff", "evidence", "feedback"]


class CollaborationJournalError(RuntimeError):
    """Base class for collaboration journal admission failures."""


class CollaborationOutputBudgetError(CollaborationJournalError):
    """A typed journal result cannot fit the privileged producer byte target."""


class CollaborationJournalTamperError(CollaborationJournalError):
    """The sealed journal or its authenticated append chain is invalid."""


class CollaborationContextError(CollaborationJournalError):
    """A journal belongs to another principal, analysis, or policy context."""


class CollaborationRevisionConflict(CollaborationJournalError):
    """The caller's exact parent evidence head is not current."""


class CollaborationIdempotencyConflict(CollaborationJournalError):
    """An idempotency key was reused with a different operation or canonical input."""


class CollaborationResourceUnavailable(CollaborationJournalError):
    """A referenced handoff, observation, subject, or feedback event is unavailable."""


class CollaborationLimitError(CollaborationJournalError):
    """A bounded collection or journal-retention limit was exceeded."""


class CollaborationConflict(CollaborationJournalError):
    """An immutable external observation reference or supersession conflicts."""


@dataclass(frozen=True)
class _IdempotencyRecord:
    key_digest: str
    operation: _Operation
    input_digest: str
    result: dict[str, Any]


@dataclass
class _State:
    context: CollaborationJournalContext
    head_history: list[EvidenceHead]
    handoffs: list[ValidationHandoff]
    evidence: list[ValidationEvidenceEvent]
    feedback: list[FeedbackEvent]
    idempotency: list[_IdempotencyRecord]


class CollaborationJournal:
    """One sealed append-only evidence lineage bound to a principal/analysis/policy tuple."""

    def __init__(
        self,
        *,
        path: Path,
        key: bytes,
        context: CollaborationJournalContext,
    ) -> None:
        if len(key) < 32:
            raise ValueError("collaboration journal key must be at least 32 bytes")
        self._path = path
        self._context = context
        self._identity_key = hmac.new(key, _IDENTITY_DOMAIN, hashlib.sha256).digest()
        seal_key = hmac.new(key, _SEAL_DOMAIN, hashlib.sha256).digest()
        self._aead = AESGCM(seal_key)

        initial = self._initial_head(context)
        state = _State(
            context=context,
            head_history=[EvidenceHead(sequence=0, revision=initial)],
            handoffs=[],
            evidence=[],
            feedback=[],
            idempotency=[],
        )
        atomic_create_or_validate_bytes(
            path,
            self._seal(self._encode(state)),
            self._validate_existing,
        )

    @property
    def head(self) -> EvidenceHead:
        """Return the current verified evidence head."""

        return self.snapshot().head

    def snapshot(self) -> CollaborationSnapshot:
        """Return the complete protected-side state after seal and chain verification."""

        return self._snapshot(self._load())

    def snapshot_at(self, evidence_revision: str) -> CollaborationSnapshot:
        """Return the immutable prefix represented by an exact historical evidence revision."""

        _require_digest(evidence_revision, "evidence revision")
        state = self._load()
        selected = next(
            (head for head in state.head_history if head.revision == evidence_revision),
            None,
        )
        if selected is None:
            raise CollaborationRevisionConflict("evidence revision is unavailable")
        evidence = [
            event for event in state.evidence if event.head_sequence <= selected.sequence
        ]
        feedback = [
            event for event in state.feedback if event.head_sequence <= selected.sequence
        ]
        referenced_handoffs = {
            event.handoff_id for event in evidence
        } | {
            event.handoff_id for event in feedback
        }
        prefix = _State(
            context=state.context,
            head_history=[head for head in state.head_history if head.sequence <= selected.sequence],
            handoffs=[
                handoff
                for handoff in state.handoffs
                if handoff.handoff_id in referenced_handoffs
            ],
            evidence=evidence,
            feedback=feedback,
            idempotency=[],
        )
        return self._snapshot(prefix)

    def create_handoff(
        self,
        request: ValidationHandoffRequest,
        *,
        idempotency_key: str,
        now: int,
    ) -> ValidationHandoff:
        """Persist one server-minted non-authorizing handoff, or return its exact replay."""

        _require_time(now)
        key_digest = self._idempotency_key_digest(idempotency_key)
        input_digest = self._mac(
            "idempotency-input",
            {"operation": "handoff", "request": request.model_dump(mode="json")},
        )
        result: ValidationHandoff | None = None

        def update(sealed: bytes) -> bytes | None:
            nonlocal result
            state = self._decode(self._open(sealed))
            replay = self._idempotent_result(
                state,
                key_digest=key_digest,
                operation="handoff",
                input_digest=input_digest,
                result_type=ValidationHandoff,
            )
            if replay is not None:
                self._require_output_budget(replay)
                result = replay
                return None

            self._require_request_context(request)
            if request.expires_at <= now:
                raise CollaborationResourceUnavailable("handoff expiry is not in the future")
            if request.expires_at - now > _MAX_HANDOFF_TTL_SECONDS:
                raise CollaborationLimitError("handoff lifetime exceeds 15 minutes")
            if len(state.handoffs) >= _MAX_HANDOFFS:
                raise CollaborationLimitError("handoff retention limit reached")
            for subject in request.subjects:
                mapping = subject.asset_binding.target_mapping
                if mapping is not None and not mapping.issued_at <= now < mapping.expires_at:
                    raise CollaborationResourceUnavailable(
                        "target mapping is not valid at handoff issue time"
                    )

            core = {
                "request": request.model_dump(mode="json"),
                "issued_at": now,
            }
            digest = self._mac("handoff", core)
            handoff = ValidationHandoff(
                **request.model_dump(mode="python"),
                handoff_id=f"collab-handoff-{digest[:32]}",
                handoff_digest=digest,
                issued_at=now,
            )
            if any(existing.handoff_id == handoff.handoff_id for existing in state.handoffs):
                raise CollaborationConflict("handoff identity collision")
            self._require_output_budget(handoff)
            state.handoffs.append(handoff)
            result = handoff
            self._record_idempotency(
                state,
                key_digest=key_digest,
                operation="handoff",
                input_digest=input_digest,
                result=handoff.model_dump(mode="json"),
            )
            return self._seal(self._encode(state))

        atomic_update_bytes(self._path, update)
        if result is None:
            raise CollaborationJournalError("handoff transaction produced no result")
        return result

    def append_evidence(
        self,
        observations: tuple[ExternalObservationInput, ...],
        *,
        expected_parent_revision: str,
        idempotency_key: str,
        now: int,
    ) -> EvidenceAppendResult:
        """Atomically append 1-100 unverified observations under an exact parent-head CAS."""

        _require_time(now)
        _require_digest(expected_parent_revision, "parent evidence revision")
        if not 1 <= len(observations) <= 100:
            raise CollaborationLimitError("an evidence append requires 1-100 observations")
        key_digest = self._idempotency_key_digest(idempotency_key)
        input_digest = self._mac(
            "idempotency-input",
            {
                "operation": "evidence",
                "expected_parent_revision": expected_parent_revision,
                "observations": [item.model_dump(mode="json") for item in observations],
            },
        )
        result: EvidenceAppendResult | None = None

        def update(sealed: bytes) -> bytes | None:
            nonlocal result
            state = self._decode(self._open(sealed))
            replay = self._idempotent_result(
                state,
                key_digest=key_digest,
                operation="evidence",
                input_digest=input_digest,
                result_type=EvidenceAppendResult,
            )
            if replay is not None:
                self._require_output_budget(replay)
                result = replay
                return None

            previous = state.head_history[-1]
            self._require_parent(previous, expected_parent_revision)
            if len(state.evidence) + len(observations) > _MAX_EVIDENCE_EVENTS:
                raise CollaborationLimitError("evidence retention limit reached")

            handoff_ids = {item.handoff_id for item in observations}
            if len(handoff_ids) != 1:
                raise CollaborationConflict("one append batch must reference exactly one handoff")
            handoff = self._find_handoff(state, observations[0].handoff_id)
            if now < handoff.issued_at or now >= handoff.expires_at:
                raise CollaborationResourceUnavailable("handoff is not currently valid")

            subject_map = {subject.finding_ref: subject for subject in handoff.subjects}
            existing_refs = {
                (event.handoff_id, event.producer_observation_ref) for event in state.evidence
            }
            batch_refs: set[tuple[str, str]] = set()
            next_sequence = previous.sequence + 1
            digests: list[str] = []
            event_cores: list[tuple[ExternalObservationInput, int, str, str]] = []
            for ordinal, observation in enumerate(observations):
                expected_subject = subject_map.get(observation.subject.finding_ref)
                if expected_subject is None or expected_subject != observation.subject:
                    raise CollaborationResourceUnavailable("observation subject binding is unavailable")
                if observation.producer_mode not in handoff.allowed_producer_modes:
                    raise CollaborationResourceUnavailable("producer mode is not allowed by the handoff")
                if observation.observation_kind not in handoff.observation_requirements:
                    raise CollaborationResourceUnavailable(
                        "observation kind is not required by the handoff"
                    )
                mapping = expected_subject.asset_binding.target_mapping
                if mapping is not None and observation.producer_mode is not mapping.observation_mode:
                    raise CollaborationResourceUnavailable(
                        "producer mode does not match the signed target mapping"
                    )
                if observation.observed_at > now:
                    raise CollaborationConflict("observation timestamp is in the future")
                projected_observation = self._project_observation(observation)
                producer_ref = (
                    projected_observation.handoff_id,
                    projected_observation.producer_observation_ref,
                )
                if producer_ref in existing_refs or producer_ref in batch_refs:
                    raise CollaborationConflict("producer observation ref is already committed")
                batch_refs.add(producer_ref)

                core = self._evidence_core(
                    projected_observation,
                    parent_revision=previous.revision,
                    head_sequence=next_sequence,
                    ordinal=ordinal,
                    recorded_at=now,
                )
                digest = self._mac("evidence-event", core)
                event_id = f"collab-evidence-{digest[:32]}"
                digests.append(digest)
                event_cores.append((projected_observation, ordinal, event_id, digest))

            current_revision = self._transition_revision(
                sequence=next_sequence,
                previous_revision=previous.revision,
                kind="evidence",
                event_digests=digests,
            )
            current = EvidenceHead(sequence=next_sequence, revision=current_revision)
            events = tuple(
                ValidationEvidenceEvent(
                    **observation.model_dump(mode="python"),
                    event_id=event_id,
                    event_digest=digest,
                    head_sequence=next_sequence,
                    ordinal=ordinal,
                    parent_evidence_revision=previous.revision,
                    evidence_revision=current_revision,
                    recorded_at=now,
                )
                for observation, ordinal, event_id, digest in event_cores
            )
            pending_result = EvidenceAppendResult(
                analysis_ref=self._context.analysis_ref,
                previous_head=previous,
                current_head=current,
                accepted_count=len(events),
                events=events,
            )
            self._require_output_budget(pending_result)
            state.evidence.extend(events)
            state.head_history.append(current)
            result = pending_result
            self._record_idempotency(
                state,
                key_digest=key_digest,
                operation="evidence",
                input_digest=input_digest,
                result=result.model_dump(mode="json"),
            )
            return self._seal(self._encode(state))

        atomic_update_bytes(self._path, update)
        if result is None:
            raise CollaborationJournalError("evidence transaction produced no result")
        return result

    def append_feedback(
        self,
        assessment: FeedbackAssessmentInput,
        *,
        expected_parent_revision: str,
        idempotency_key: str,
        now: int,
    ) -> FeedbackAppendResult:
        """Append a cited supports/refutes/inconclusive assessment without rewriting prior state."""

        _require_time(now)
        _require_digest(expected_parent_revision, "parent evidence revision")
        key_digest = self._idempotency_key_digest(idempotency_key)
        input_digest = self._mac(
            "idempotency-input",
            {
                "operation": "feedback",
                "expected_parent_revision": expected_parent_revision,
                "assessment": assessment.model_dump(mode="json"),
            },
        )
        result: FeedbackAppendResult | None = None

        def update(sealed: bytes) -> bytes | None:
            nonlocal result
            state = self._decode(self._open(sealed))
            replay = self._idempotent_result(
                state,
                key_digest=key_digest,
                operation="feedback",
                input_digest=input_digest,
                result_type=FeedbackAppendResult,
            )
            if replay is not None:
                self._require_output_budget(replay)
                result = replay
                return None

            previous = state.head_history[-1]
            self._require_parent(previous, expected_parent_revision)
            if len(state.feedback) >= _MAX_FEEDBACK_EVENTS:
                raise CollaborationLimitError("feedback retention limit reached")

            handoff = self._find_handoff(state, assessment.handoff_id)
            valid_subjects = {subject.finding_ref for subject in handoff.subjects}
            if any(ref not in valid_subjects for ref in assessment.subject_refs):
                raise CollaborationResourceUnavailable("feedback subject is unavailable")

            evidence_by_id = {event.event_id: event for event in state.evidence}
            cited_subjects: set[str] = set()
            for citation in assessment.cited_evidence_refs:
                cited_event = evidence_by_id.get(citation)
                if (
                    cited_event is None
                    or cited_event.handoff_id != assessment.handoff_id
                    or cited_event.subject.finding_ref not in assessment.subject_refs
                ):
                    raise CollaborationResourceUnavailable("cited evidence is unavailable")
                if cited_event.recorded_at > now:
                    raise CollaborationConflict("feedback timestamp precedes its cited evidence")
                cited_subjects.add(cited_event.subject.finding_ref)
            if cited_subjects != set(assessment.subject_refs):
                raise CollaborationResourceUnavailable(
                    "every feedback subject requires cited evidence"
                )

            feedback_by_id = {event.feedback_id: event for event in state.feedback}
            already_superseded = {
                superseded for event in state.feedback for superseded in event.supersedes
            }
            for superseded in assessment.supersedes:
                superseded_event = feedback_by_id.get(superseded)
                if (
                    superseded_event is None
                    or superseded_event.handoff_id != assessment.handoff_id
                    or set(superseded_event.subject_refs) != set(assessment.subject_refs)
                ):
                    raise CollaborationResourceUnavailable("superseded feedback is unavailable")
                if superseded in already_superseded:
                    raise CollaborationConflict("feedback was already superseded")

            next_sequence = previous.sequence + 1
            core = self._feedback_core(
                assessment,
                parent_revision=previous.revision,
                head_sequence=next_sequence,
                recorded_at=now,
            )
            digest = self._mac("feedback-event", core)
            feedback_id = f"collab-feedback-{digest[:32]}"
            current_revision = self._transition_revision(
                sequence=next_sequence,
                previous_revision=previous.revision,
                kind="feedback",
                event_digests=[digest],
            )
            current = EvidenceHead(sequence=next_sequence, revision=current_revision)
            feedback_event = FeedbackEvent(
                **assessment.model_dump(mode="python"),
                feedback_id=feedback_id,
                feedback_digest=digest,
                head_sequence=next_sequence,
                parent_evidence_revision=previous.revision,
                evidence_revision=current_revision,
                recorded_at=now,
            )
            pending_result = FeedbackAppendResult(
                analysis_ref=self._context.analysis_ref,
                previous_head=previous,
                current_head=current,
                event=feedback_event,
            )
            self._require_output_budget(pending_result)
            state.feedback.append(feedback_event)
            state.head_history.append(current)
            result = pending_result
            self._record_idempotency(
                state,
                key_digest=key_digest,
                operation="feedback",
                input_digest=input_digest,
                result=result.model_dump(mode="json"),
            )
            return self._seal(self._encode(state))

        atomic_update_bytes(self._path, update)
        if result is None:
            raise CollaborationJournalError("feedback transaction produced no result")
        return result

    # -- admission helpers ---------------------------------------------------------------------

    def _project_observation(
        self,
        observation: ExternalObservationInput,
    ) -> ExternalObservationInput:
        if observation.producer_observation_ref.startswith("collab-producer-"):
            raise CollaborationConflict("producer observation ref uses a reserved namespace")

        def project(role: str, value: str | None) -> str | None:
            if value is None:
                return None
            digest = self._mac(
                f"external-{role}-ref",
                {
                    "analysis_revision": self._context.analysis_ref.analysis_revision,
                    "finding_ref": observation.subject.finding_ref,
                    "handoff_id": observation.handoff_id,
                    "role": role,
                    "value": value,
                },
            )
            return f"collab-{role}-{digest[:32]}"

        return observation.model_copy(
            update={
                "producer_observation_ref": project(
                    "producer",
                    observation.producer_observation_ref,
                ),
                "request_revision": project("request", observation.request_revision),
                "response_revision": project("response", observation.response_revision),
            }
        )

    def _require_request_context(self, request: ValidationHandoffRequest) -> None:
        if (
            request.analysis_ref != self._context.analysis_ref
            or request.policy_revision != self._context.policy_revision
        ):
            raise CollaborationContextError("handoff does not match the journal context")

    @staticmethod
    def _require_parent(current: EvidenceHead, expected_revision: str) -> None:
        if not hmac.compare_digest(current.revision, expected_revision):
            raise CollaborationRevisionConflict("parent evidence revision is stale")

    @staticmethod
    def _find_handoff(state: _State, handoff_id: str) -> ValidationHandoff:
        for handoff in state.handoffs:
            if hmac.compare_digest(handoff.handoff_id, handoff_id):
                return handoff
        raise CollaborationResourceUnavailable("handoff is unavailable")

    def _idempotency_key_digest(self, key: str) -> str:
        if (
            not isinstance(key, str)
            or not key.isascii()
            or not 8 <= len(key) <= 128
            or any(char not in "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._:-" for char in key)
        ):
            raise ValueError("idempotency key must be an 8-128 character opaque ASCII token")
        return hmac.new(
            self._identity_key,
            b"idempotency-key\0" + key.encode("ascii"),
            hashlib.sha256,
        ).hexdigest()

    @staticmethod
    def _idempotent_result(
        state: _State,
        *,
        key_digest: str,
        operation: _Operation,
        input_digest: str,
        result_type: type[Any],
    ) -> Any | None:
        for record in state.idempotency:
            if not hmac.compare_digest(record.key_digest, key_digest):
                continue
            if record.operation != operation or not hmac.compare_digest(
                record.input_digest, input_digest
            ):
                raise CollaborationIdempotencyConflict(
                    "idempotency key was reused with different input"
                )
            return result_type.model_validate(record.result)
        return None

    @staticmethod
    def _record_idempotency(
        state: _State,
        *,
        key_digest: str,
        operation: _Operation,
        input_digest: str,
        result: dict[str, Any],
    ) -> None:
        if len(state.idempotency) >= _MAX_IDEMPOTENCY_RECORDS:
            raise CollaborationLimitError("idempotency retention limit reached")
        state.idempotency.append(
            _IdempotencyRecord(
                key_digest=key_digest,
                operation=operation,
                input_digest=input_digest,
                result=result,
            )
        )

    @staticmethod
    def _require_output_budget(
        result: ValidationHandoff | EvidenceAppendResult | FeedbackAppendResult,
    ) -> None:
        try:
            size = len(canonical_json_bytes(result.model_dump(mode="json")))
        except CanonicalizationError as exc:
            raise CollaborationOutputBudgetError(
                "collaboration result cannot be canonicalized"
            ) from exc
        if size > PRIVILEGED_CANONICAL_DATA_TARGET_BYTES:
            raise CollaborationOutputBudgetError(
                "collaboration result exceeds the canonical producer byte target"
            )

    # -- authenticated identity and append chain ------------------------------------------------

    def _mac(self, domain: str, record: object) -> str:
        payload = domain.encode("ascii") + b"\0" + canonical_json_bytes(record)
        return hmac.new(self._identity_key, payload, hashlib.sha256).hexdigest()

    def _initial_head(self, context: CollaborationJournalContext) -> str:
        return self._mac("initial-head", context.model_dump(mode="json"))

    def _transition_revision(
        self,
        *,
        sequence: int,
        previous_revision: str,
        kind: Literal["evidence", "feedback"],
        event_digests: list[str],
    ) -> str:
        return self._mac(
            "head-transition",
            {
                "sequence": sequence,
                "previous_revision": previous_revision,
                "kind": kind,
                "event_digests": event_digests,
            },
        )

    @staticmethod
    def _evidence_core(
        observation: ExternalObservationInput,
        *,
        parent_revision: str,
        head_sequence: int,
        ordinal: int,
        recorded_at: int,
    ) -> dict[str, Any]:
        return {
            "observation": observation.model_dump(mode="json"),
            "parent_evidence_revision": parent_revision,
            "head_sequence": head_sequence,
            "ordinal": ordinal,
            "recorded_at": recorded_at,
            "assurance": "caller_asserted_unverified",
            "comparison_state": "comparison_unavailable",
        }

    @staticmethod
    def _feedback_core(
        assessment: FeedbackAssessmentInput,
        *,
        parent_revision: str,
        head_sequence: int,
        recorded_at: int,
    ) -> dict[str, Any]:
        return {
            "assessment": assessment.model_dump(mode="json"),
            "parent_evidence_revision": parent_revision,
            "head_sequence": head_sequence,
            "recorded_at": recorded_at,
            "assurance": "caller_asserted_unverified",
        }

    # -- sealed atomic state -------------------------------------------------------------------

    def _load(self) -> _State:
        return self._decode(self._open(atomic_read_bytes(self._path)))

    def _validate_existing(self, sealed: bytes) -> None:
        self._decode(self._open(sealed))

    def _seal(self, plaintext: bytes) -> bytes:
        nonce = os.urandom(_NONCE_BYTES)
        return _MAGIC + nonce + self._aead.encrypt(nonce, plaintext, _MAGIC)

    def _open(self, sealed: bytes) -> bytes:
        minimum = len(_MAGIC) + _NONCE_BYTES + 16
        if len(sealed) < minimum or not sealed.startswith(_MAGIC):
            raise CollaborationJournalTamperError("collaboration journal is missing its seal")
        start = len(_MAGIC)
        nonce = sealed[start : start + _NONCE_BYTES]
        ciphertext = sealed[start + _NONCE_BYTES :]
        try:
            return self._aead.decrypt(nonce, ciphertext, _MAGIC)
        except InvalidTag as exc:
            raise CollaborationJournalTamperError(
                "collaboration journal failed authentication"
            ) from exc

    @staticmethod
    def _encode(state: _State) -> bytes:
        return canonical_json_bytes(
            {
                "schema": _SCHEMA,
                "context": state.context.model_dump(mode="json"),
                "head_history": [item.model_dump(mode="json") for item in state.head_history],
                "handoffs": [item.model_dump(mode="json") for item in state.handoffs],
                "evidence": [item.model_dump(mode="json") for item in state.evidence],
                "feedback": [item.model_dump(mode="json") for item in state.feedback],
                "idempotency": [
                    {
                        "key_digest": item.key_digest,
                        "operation": item.operation,
                        "input_digest": item.input_digest,
                        "result": item.result,
                    }
                    for item in state.idempotency
                ],
            }
        )

    def _decode(self, plaintext: bytes) -> _State:
        try:
            payload = parse_strict_json(plaintext)
            if canonical_json_bytes(payload) != plaintext:
                raise CollaborationJournalTamperError(
                    "collaboration journal payload is not canonical"
                )
            if not isinstance(payload, dict) or set(payload) != {
                "schema",
                "context",
                "head_history",
                "handoffs",
                "evidence",
                "feedback",
                "idempotency",
            }:
                raise CollaborationJournalTamperError(
                    "collaboration journal payload is malformed"
                )
            if payload["schema"] != _SCHEMA:
                raise CollaborationJournalTamperError(
                    "collaboration journal schema is unrecognized"
                )
            for field in ("head_history", "handoffs", "evidence", "feedback", "idempotency"):
                if not isinstance(payload[field], list):
                    raise CollaborationJournalTamperError(
                        "collaboration journal collection is malformed"
                    )

            context = CollaborationJournalContext.model_validate(payload["context"])
            if context != self._context:
                raise CollaborationContextError(
                    "collaboration journal context does not match this process"
                )
            state = _State(
                context=context,
                head_history=[EvidenceHead.model_validate(item) for item in payload["head_history"]],
                handoffs=[ValidationHandoff.model_validate(item) for item in payload["handoffs"]],
                evidence=[
                    ValidationEvidenceEvent.model_validate(item) for item in payload["evidence"]
                ],
                feedback=[FeedbackEvent.model_validate(item) for item in payload["feedback"]],
                idempotency=[self._decode_idempotency(item) for item in payload["idempotency"]],
            )
        except CollaborationJournalError:
            raise
        except (CanonicalizationError, ValidationError, TypeError, ValueError) as exc:
            raise CollaborationJournalTamperError(
                "collaboration journal payload failed validation"
            ) from exc

        self._verify_state(state)
        return state

    @staticmethod
    def _decode_idempotency(raw: object) -> _IdempotencyRecord:
        if not isinstance(raw, dict) or set(raw) != {
            "key_digest",
            "operation",
            "input_digest",
            "result",
        }:
            raise CollaborationJournalTamperError("idempotency record is malformed")
        key_digest = raw["key_digest"]
        input_digest = raw["input_digest"]
        operation = raw["operation"]
        result = raw["result"]
        if (
            not _is_digest(key_digest)
            or not _is_digest(input_digest)
            or operation not in {"handoff", "evidence", "feedback"}
            or not isinstance(result, dict)
        ):
            raise CollaborationJournalTamperError("idempotency record is malformed")
        if operation == "handoff":
            ValidationHandoff.model_validate(result)
        elif operation == "evidence":
            EvidenceAppendResult.model_validate(result)
        else:
            FeedbackAppendResult.model_validate(result)
        return _IdempotencyRecord(
            key_digest=key_digest,
            operation=operation,
            input_digest=input_digest,
            result=result,
        )

    def _verify_state(self, state: _State) -> None:
        if (
            len(state.handoffs) > _MAX_HANDOFFS
            or len(state.evidence) > _MAX_EVIDENCE_EVENTS
            or len(state.feedback) > _MAX_FEEDBACK_EVENTS
            or len(state.idempotency) > _MAX_IDEMPOTENCY_RECORDS
        ):
            raise CollaborationJournalTamperError("collaboration journal exceeds retention limits")
        if not state.head_history:
            raise CollaborationJournalTamperError("collaboration journal has no evidence head")
        initial = state.head_history[0]
        if initial.sequence != 0 or initial.revision != self._initial_head(state.context):
            raise CollaborationJournalTamperError("initial evidence head is invalid")

        handoff_ids: set[str] = set()
        handoffs_by_id: dict[str, ValidationHandoff] = {}
        for handoff in state.handoffs:
            self._require_request_context(handoff)
            core = {
                "request": {
                    name: getattr(handoff, name)
                    for name in ValidationHandoffRequest.model_fields
                },
                "issued_at": handoff.issued_at,
            }
            # Canonicalize nested models/enums in the same JSON mode used at mint time.
            core["request"] = ValidationHandoffRequest.model_validate(
                core["request"]
            ).model_dump(mode="json")
            expected_digest = self._mac("handoff", core)
            if (
                handoff.handoff_digest != expected_digest
                or handoff.handoff_id != f"collab-handoff-{expected_digest[:32]}"
                or handoff.handoff_id in handoff_ids
            ):
                raise CollaborationJournalTamperError("handoff identity or digest is invalid")
            handoff_ids.add(handoff.handoff_id)
            handoffs_by_id[handoff.handoff_id] = handoff
            for subject in handoff.subjects:
                mapping = subject.asset_binding.target_mapping
                if mapping is not None and not (
                    mapping.issued_at <= handoff.issued_at < mapping.expires_at
                ):
                    raise CollaborationJournalTamperError(
                        "handoff was issued outside its target mapping validity"
                    )

        evidence_ids: set[str] = set()
        producer_refs: set[tuple[str, str]] = set()
        feedback_ids: set[str] = set()
        for evidence_event in state.evidence:
            observation = ExternalObservationInput.model_validate(
                {
                    name: getattr(evidence_event, name)
                    for name in ExternalObservationInput.model_fields
                }
            )
            core = self._evidence_core(
                observation,
                parent_revision=evidence_event.parent_evidence_revision,
                head_sequence=evidence_event.head_sequence,
                ordinal=evidence_event.ordinal,
                recorded_at=evidence_event.recorded_at,
            )
            expected_digest = self._mac("evidence-event", core)
            producer_ref = (
                evidence_event.handoff_id,
                evidence_event.producer_observation_ref,
            )
            bound_handoff = handoffs_by_id.get(evidence_event.handoff_id)
            expected_subject = None
            if bound_handoff is not None:
                expected_subject = next(
                    (
                        subject
                        for subject in bound_handoff.subjects
                        if subject.finding_ref == evidence_event.subject.finding_ref
                    ),
                    None,
                )
            mapping = (
                expected_subject.asset_binding.target_mapping
                if expected_subject is not None
                else None
            )
            if (
                evidence_event.event_digest != expected_digest
                or evidence_event.event_id != f"collab-evidence-{expected_digest[:32]}"
                or evidence_event.event_id in evidence_ids
                or producer_ref in producer_refs
                or bound_handoff is None
                or expected_subject != evidence_event.subject
                or not evidence_event.producer_observation_ref.startswith(
                    "collab-producer-"
                )
                or (
                    evidence_event.request_revision is not None
                    and not evidence_event.request_revision.startswith("collab-request-")
                )
                or (
                    evidence_event.response_revision is not None
                    and not evidence_event.response_revision.startswith("collab-response-")
                )
                or evidence_event.producer_mode not in bound_handoff.allowed_producer_modes
                or evidence_event.observation_kind
                not in bound_handoff.observation_requirements
                or (
                    mapping is not None
                    and evidence_event.producer_mode is not mapping.observation_mode
                )
                or not bound_handoff.issued_at
                <= evidence_event.recorded_at
                < bound_handoff.expires_at
                or evidence_event.observed_at > evidence_event.recorded_at
            ):
                raise CollaborationJournalTamperError("evidence event identity is invalid")
            evidence_ids.add(evidence_event.event_id)
            producer_refs.add(producer_ref)

        evidence_by_id = {event.event_id: event for event in state.evidence}
        feedback_by_id: dict[str, FeedbackEvent] = {}
        for feedback_event in state.feedback:
            assessment = FeedbackAssessmentInput.model_validate(
                {
                    name: getattr(feedback_event, name)
                    for name in FeedbackAssessmentInput.model_fields
                }
            )
            core = self._feedback_core(
                assessment,
                parent_revision=feedback_event.parent_evidence_revision,
                head_sequence=feedback_event.head_sequence,
                recorded_at=feedback_event.recorded_at,
            )
            expected_digest = self._mac("feedback-event", core)
            bound_handoff = handoffs_by_id.get(feedback_event.handoff_id)
            valid_subjects = (
                {subject.finding_ref for subject in bound_handoff.subjects}
                if bound_handoff is not None
                else set()
            )
            cited_events = [
                evidence_by_id.get(ref) for ref in feedback_event.cited_evidence_refs
            ]
            cited_subjects = {
                cited.subject.finding_ref for cited in cited_events if cited is not None
            }
            if (
                feedback_event.feedback_digest != expected_digest
                or feedback_event.feedback_id
                != f"collab-feedback-{expected_digest[:32]}"
                or feedback_event.feedback_id in feedback_ids
                or bound_handoff is None
                or any(ref not in valid_subjects for ref in feedback_event.subject_refs)
                or any(
                    cited is None
                    or cited.handoff_id != feedback_event.handoff_id
                    or cited.subject.finding_ref not in feedback_event.subject_refs
                    or cited.head_sequence >= feedback_event.head_sequence
                    or cited.recorded_at > feedback_event.recorded_at
                    for cited in cited_events
                )
                or cited_subjects != set(feedback_event.subject_refs)
            ):
                raise CollaborationJournalTamperError("feedback event identity is invalid")
            feedback_ids.add(feedback_event.feedback_id)
            feedback_by_id[feedback_event.feedback_id] = feedback_event

        superseded: set[str] = set()
        for feedback_event in state.feedback:
            for target in feedback_event.supersedes:
                prior = feedback_by_id.get(target)
                if (
                    prior is None
                    or prior.handoff_id != feedback_event.handoff_id
                    or set(prior.subject_refs) != set(feedback_event.subject_refs)
                    or prior.head_sequence >= feedback_event.head_sequence
                    or target in superseded
                ):
                    raise CollaborationJournalTamperError("feedback supersession is invalid")
                superseded.add(target)

        for sequence, head in enumerate(state.head_history):
            if head.sequence != sequence:
                raise CollaborationJournalTamperError("evidence head sequence is inconsistent")
            if sequence == 0:
                continue
            previous = state.head_history[sequence - 1]
            evidence = sorted(
                (event for event in state.evidence if event.head_sequence == sequence),
                key=lambda event: event.ordinal,
            )
            feedback = [event for event in state.feedback if event.head_sequence == sequence]
            if bool(evidence) == bool(feedback) or len(feedback) > 1:
                raise CollaborationJournalTamperError("evidence head transition is ambiguous")
            if evidence:
                if [event.ordinal for event in evidence] != list(range(len(evidence))):
                    raise CollaborationJournalTamperError("evidence event ordinals are inconsistent")
                if len({event.handoff_id for event in evidence}) != 1:
                    raise CollaborationJournalTamperError(
                        "one evidence transition must bind exactly one handoff"
                    )
                kind: Literal["evidence", "feedback"] = "evidence"
                digests = [event.event_digest for event in evidence]
                bound_events: list[ValidationEvidenceEvent | FeedbackEvent] = list(evidence)
            else:
                kind = "feedback"
                digests = [feedback[0].feedback_digest]
                bound_events = list(feedback)
            expected = self._transition_revision(
                sequence=sequence,
                previous_revision=previous.revision,
                kind=kind,
                event_digests=digests,
            )
            if head.revision != expected:
                raise CollaborationJournalTamperError("evidence head digest is invalid")
            for transition_event in bound_events:
                if (
                    transition_event.parent_evidence_revision != previous.revision
                    or transition_event.evidence_revision != head.revision
                ):
                    raise CollaborationJournalTamperError(
                        "event does not bind its evidence head transition"
                    )

        known_sequences = {head.sequence for head in state.head_history}
        if any(event.head_sequence not in known_sequences for event in state.evidence):
            raise CollaborationJournalTamperError("evidence event references an unknown head")
        if any(event.head_sequence not in known_sequences for event in state.feedback):
            raise CollaborationJournalTamperError("feedback event references an unknown head")

        key_digests: set[str] = set()
        for record in state.idempotency:
            if record.key_digest in key_digests:
                raise CollaborationJournalTamperError("idempotency key digest is duplicated")
            key_digests.add(record.key_digest)

    @staticmethod
    def _snapshot(state: _State) -> CollaborationSnapshot:
        return CollaborationSnapshot(
            context=state.context,
            head=state.head_history[-1],
            head_history=tuple(state.head_history),
            handoffs=tuple(state.handoffs),
            evidence=tuple(state.evidence),
            feedback=tuple(state.feedback),
        )


def _is_digest(value: object) -> bool:
    return (
        isinstance(value, str)
        and len(value) == 64
        and all(character in "0123456789abcdef" for character in value)
    )


def _require_digest(value: object, name: str) -> None:
    if not _is_digest(value):
        raise CollaborationRevisionConflict(f"{name} is malformed")


def _require_time(value: object) -> None:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise ValueError("time must be a non-negative exact integer")
