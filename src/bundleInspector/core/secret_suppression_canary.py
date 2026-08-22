"""WP-01 production canary gate for proof-qualified secret suppression.

This module is a consumer, not an authority.  It accepts only already-produced PF-SEMANTIC,
WP-01/WP-00B, and WP-02 objects, revalidates them through their official boundaries, and returns a
raw-free operational decision.  It never parses source, issues identity, creates projections, or
mutates a finding/report.  ``off`` and ``rollback`` explicitly delegate to the unchanged legacy
suppression path.
"""

from __future__ import annotations

import hmac
import re
from collections.abc import MutableMapping
from dataclasses import dataclass, field, replace
from enum import Enum
from typing import Any, Literal

from bundleInspector.core.decision_state import (
    DecisionDisposition,
    DecisionMembership,
    DecisionTriage,
    ObservationValidity,
)
from bundleInspector.core.secret_identity import SecretOccurrenceInput
from bundleInspector.core.secret_identity_redaction_shadow import (
    SecretIdentityRedactionShadowResultV1,
    SecretIdentityRedactionStatus,
    secret_identity_redaction_shadow_canonical_bytes,
)
from bundleInspector.core.secret_proof_shadow import issue_secret_proof_shadow_decision
from bundleInspector.core.secret_shadow_dual_write import (
    MAX_SHADOW_SECRET_BYTES,
    SecretShadowDualWriteResultV1,
    SecretShadowWriteStatus,
    secret_shadow_dual_write_canonical_bytes,
)
from bundleInspector.core.semantic_sarg import SargMaterialization

SECRET_SUPPRESSION_CANARY_TELEMETRY_KEY = "secret_suppression_canary_v1"
MAX_SECRET_SUPPRESSION_CANARY_CANDIDATES = 1024
SECRET_SUPPRESSION_CANARY_CONFLICT_THRESHOLD: Literal[0] = 0

_REF_PATTERN = re.compile(r"^[a-z][a-z0-9._-]{2,127}$")
_MAX_COUNTER = (1 << 63) - 1


class SecretSuppressionCanaryMode(str, Enum):
    OFF = "off"
    CANARY = "canary"
    ROLLBACK = "rollback"


class SecretSuppressionCanaryStatus(str, Enum):
    LEGACY = "legacy"
    AUTHORIZED = "authorized"
    RETAINED = "retained"


class SecretSuppressionCanaryReason(str, Enum):
    CANARY_OFF = "canary_off"
    ROLLBACK = "rollback"
    MALFORMED_REQUEST = "malformed_request"
    REPORT_BINDING_CONFLICT = "report_binding_conflict"
    OCCURRENCE_UNAVAILABLE = "occurrence_unavailable"
    PROOF_NOT_FOUND = "proof_not_found"
    PROOF_CONFLICT = "proof_conflict"
    PROOF_UNAVAILABLE = "proof_unavailable"
    DECISION_NOT_PROVEN_PUBLIC = "decision_not_proven_public"
    WP00B_BINDING_UNAVAILABLE = "wp00b_binding_unavailable"
    IDENTITY_REDACTION_UNAVAILABLE = "identity_redaction_unavailable"
    SHADOW_PRODUCER_UNAVAILABLE = "shadow_producer_unavailable"
    PROOF_QUALIFIED = "proof_qualified"


@dataclass(frozen=True, slots=True)
class SecretSuppressionCanaryCandidateV1:
    """Internal-only tuple of existing authorities for one shadow occurrence."""

    semantic_materialization: SargMaterialization = field(repr=False)
    proof_shadow_result: SecretShadowDualWriteResultV1 = field(repr=False)
    identity_redaction_result: SecretIdentityRedactionShadowResultV1 = field(repr=False)

    def __post_init__(self) -> None:
        if type(self.semantic_materialization) is not SargMaterialization:
            raise TypeError("semantic_materialization_must_be_pf_semantic")
        if type(self.proof_shadow_result) is not SecretShadowDualWriteResultV1:
            raise TypeError("proof_shadow_result_must_be_wp01_wp00b")
        if type(self.identity_redaction_result) is not SecretIdentityRedactionShadowResultV1:
            raise TypeError("identity_redaction_result_must_be_wp02")


@dataclass(frozen=True, slots=True)
class SecretSuppressionCanaryRequestV1:
    """Ephemeral caller-selected canary cohort with explicit owner and rollback reference."""

    mode: SecretSuppressionCanaryMode
    report_id: str
    report_revision: str
    owner_ref: str
    rollback_ref: str
    candidates: tuple[SecretSuppressionCanaryCandidateV1, ...] = field(
        default=(),
        repr=False,
    )
    conflict_threshold: Literal[0] = SECRET_SUPPRESSION_CANARY_CONFLICT_THRESHOLD
    scope: Literal["caller_selected_small_cohort"] = "caller_selected_small_cohort"

    def __post_init__(self) -> None:
        if not isinstance(self.mode, SecretSuppressionCanaryMode):
            raise TypeError("canary_mode_must_be_closed_enum")
        for name, value in (
            ("report_id", self.report_id),
            ("report_revision", self.report_revision),
            ("owner_ref", self.owner_ref),
            ("rollback_ref", self.rollback_ref),
        ):
            if type(value) is not str or not value or len(value) > 256:
                raise ValueError(f"{name}_invalid")
        if _REF_PATTERN.fullmatch(self.owner_ref) is None:
            raise ValueError("owner_ref_invalid")
        if _REF_PATTERN.fullmatch(self.rollback_ref) is None:
            raise ValueError("rollback_ref_invalid")
        if (
            type(self.candidates) is not tuple
            or len(self.candidates) > MAX_SECRET_SUPPRESSION_CANARY_CANDIDATES
            or any(
                type(candidate) is not SecretSuppressionCanaryCandidateV1
                for candidate in self.candidates
            )
        ):
            raise TypeError("canary_candidates_invalid")
        if self.conflict_threshold != 0:
            raise ValueError("canary_conflict_threshold_must_be_zero")
        if self.scope != "caller_selected_small_cohort":
            raise ValueError("canary_scope_unsupported")


@dataclass(frozen=True, slots=True)
class SecretSuppressionCanaryDecisionV1:
    """Raw-free operational outcome; it cannot itself authorize another consumer."""

    status: SecretSuppressionCanaryStatus
    reason: SecretSuppressionCanaryReason
    use_legacy: bool
    production_suppression: bool

    def __post_init__(self) -> None:
        if type(self.use_legacy) is not bool or type(self.production_suppression) is not bool:
            raise TypeError("canary_decision_flags_must_be_bool")
        if self.status is SecretSuppressionCanaryStatus.LEGACY:
            if not self.use_legacy or self.production_suppression:
                raise ValueError("legacy_canary_decision_inconsistent")
            if self.reason not in {
                SecretSuppressionCanaryReason.CANARY_OFF,
                SecretSuppressionCanaryReason.ROLLBACK,
            }:
                raise ValueError("legacy_canary_reason_inconsistent")
        elif self.status is SecretSuppressionCanaryStatus.AUTHORIZED:
            if self.use_legacy or not self.production_suppression:
                raise ValueError("authorized_canary_decision_inconsistent")
            if self.reason is not SecretSuppressionCanaryReason.PROOF_QUALIFIED:
                raise ValueError("authorized_canary_reason_inconsistent")
        elif (
            self.status is not SecretSuppressionCanaryStatus.RETAINED
            or self.use_legacy
            or self.production_suppression
            or self.reason
            in {
                SecretSuppressionCanaryReason.CANARY_OFF,
                SecretSuppressionCanaryReason.ROLLBACK,
                SecretSuppressionCanaryReason.PROOF_QUALIFIED,
            }
        ):
            raise ValueError("retained_canary_decision_inconsistent")


def _legacy(reason: SecretSuppressionCanaryReason) -> SecretSuppressionCanaryDecisionV1:
    return SecretSuppressionCanaryDecisionV1(
        status=SecretSuppressionCanaryStatus.LEGACY,
        reason=reason,
        use_legacy=True,
        production_suppression=False,
    )


def _retained(reason: SecretSuppressionCanaryReason) -> SecretSuppressionCanaryDecisionV1:
    return SecretSuppressionCanaryDecisionV1(
        status=SecretSuppressionCanaryStatus.RETAINED,
        reason=reason,
        use_legacy=False,
        production_suppression=False,
    )


def _authorized() -> SecretSuppressionCanaryDecisionV1:
    return SecretSuppressionCanaryDecisionV1(
        status=SecretSuppressionCanaryStatus.AUTHORIZED,
        reason=SecretSuppressionCanaryReason.PROOF_QUALIFIED,
        use_legacy=False,
        production_suppression=True,
    )


def _matching_candidates(
    request: SecretSuppressionCanaryRequestV1,
    *,
    candidate_bytes: bytes,
    file_hash: str,
    source_start: int,
    source_end: int,
) -> tuple[SecretSuppressionCanaryCandidateV1, ...]:
    matches: list[SecretSuppressionCanaryCandidateV1] = []
    for candidate in request.candidates:
        proof_result = candidate.proof_shadow_result
        occurrence = proof_result.occurrence
        if type(occurrence) is not SecretOccurrenceInput:
            continue
        identity = occurrence.occurrence_identity
        if (
            identity.file_hash == file_hash
            and identity.source_start == source_start
            and identity.source_end == source_end
            and hmac.compare_digest(occurrence.raw_secret, candidate_bytes)
        ):
            matches.append(candidate)
    return tuple(matches)


def _evaluate_qualified_candidate(
    request: SecretSuppressionCanaryRequestV1,
    candidate: SecretSuppressionCanaryCandidateV1,
) -> SecretSuppressionCanaryDecisionV1:
    materialization = replace(candidate.semantic_materialization)
    proof_result = candidate.proof_shadow_result
    occurrence = proof_result.occurrence
    supplied_decision = proof_result.classification_decision
    if type(occurrence) is not SecretOccurrenceInput or supplied_decision is None:
        return _retained(SecretSuppressionCanaryReason.WP00B_BINDING_UNAVAILABLE)
    try:
        expected_decision = issue_secret_proof_shadow_decision(
            semantic_materialization=materialization,
            occurrence_identity=occurrence.occurrence_identity,
        )
    except Exception:
        return _retained(SecretSuppressionCanaryReason.PROOF_UNAVAILABLE)
    if supplied_decision != expected_decision:
        return _retained(SecretSuppressionCanaryReason.PROOF_CONFLICT)
    try:
        secret_shadow_dual_write_canonical_bytes(proof_result)
    except Exception:
        return _retained(SecretSuppressionCanaryReason.SHADOW_PRODUCER_UNAVAILABLE)
    if proof_result.wire.status is not SecretShadowWriteStatus.AVAILABLE:
        return _retained(SecretSuppressionCanaryReason.WP00B_BINDING_UNAVAILABLE)

    state = expected_decision.decision_state
    if (
        state.observation_validity is not ObservationValidity.VALID
        or state.disposition is not DecisionDisposition.PROVEN_PUBLIC
        or state.membership is not DecisionMembership.SUPPRESSION_LEDGER
        or state.triage_state is not DecisionTriage.NOT_APPLICABLE
    ):
        return _retained(SecretSuppressionCanaryReason.DECISION_NOT_PROVEN_PUBLIC)

    record = proof_result.canonical_record
    wp00b_binding = proof_result.wire.canonical_record_binding
    if record is None or wp00b_binding is None:
        return _retained(SecretSuppressionCanaryReason.WP00B_BINDING_UNAVAILABLE)
    if (
        record.report_id != request.report_id
        or record.report_revision != request.report_revision
        or record.category != "secret"
        or record.finding_id != occurrence.finding_id
        or wp00b_binding.classification_decision_ref != expected_decision.decision_ref
    ):
        return _retained(SecretSuppressionCanaryReason.REPORT_BINDING_CONFLICT)

    redaction_result = candidate.identity_redaction_result
    try:
        secret_identity_redaction_shadow_canonical_bytes(redaction_result)
    except Exception:
        return _retained(SecretSuppressionCanaryReason.SHADOW_PRODUCER_UNAVAILABLE)
    redaction_binding = redaction_result.wire.binding
    if (
        redaction_result.wire.status is not SecretIdentityRedactionStatus.AVAILABLE
        or redaction_binding is None
        or redaction_result.proof_shadow_result != proof_result
        or redaction_result.legacy_payload != proof_result.legacy_payload
        or redaction_binding.classification_decision_ref
        != wp00b_binding.classification_decision_ref
        or redaction_binding.projection_binding_digest
        != wp00b_binding.projection_binding_digest
    ):
        return _retained(SecretSuppressionCanaryReason.IDENTITY_REDACTION_UNAVAILABLE)
    return _authorized()


def evaluate_secret_suppression_canary(
    request: object,
    *,
    candidate_value: str,
    file_hash: str,
    source_start: int | None,
    source_end: int | None,
    report_id: str | None,
    report_revision: str | None,
) -> SecretSuppressionCanaryDecisionV1:
    """Authorize one exact legacy-eligible candidate or retain it closed."""

    if request is None:
        return _legacy(SecretSuppressionCanaryReason.CANARY_OFF)
    if type(request) is not SecretSuppressionCanaryRequestV1:
        return _retained(SecretSuppressionCanaryReason.MALFORMED_REQUEST)
    if request.mode is SecretSuppressionCanaryMode.OFF:
        return _legacy(SecretSuppressionCanaryReason.CANARY_OFF)
    if request.mode is SecretSuppressionCanaryMode.ROLLBACK:
        return _legacy(SecretSuppressionCanaryReason.ROLLBACK)
    if report_id != request.report_id or report_revision != request.report_revision:
        return _retained(SecretSuppressionCanaryReason.REPORT_BINDING_CONFLICT)
    if (
        type(candidate_value) is not str
        or type(file_hash) is not str
        or not file_hash
        or type(source_start) is not int
        or type(source_end) is not int
        or source_start < 0
        or source_end <= source_start
    ):
        return _retained(SecretSuppressionCanaryReason.OCCURRENCE_UNAVAILABLE)
    try:
        candidate_bytes = candidate_value.encode("utf-8", errors="strict")
    except UnicodeError:
        return _retained(SecretSuppressionCanaryReason.OCCURRENCE_UNAVAILABLE)
    if not candidate_bytes or len(candidate_bytes) > MAX_SHADOW_SECRET_BYTES:
        return _retained(SecretSuppressionCanaryReason.OCCURRENCE_UNAVAILABLE)
    try:
        matches = _matching_candidates(
            request,
            candidate_bytes=candidate_bytes,
            file_hash=file_hash,
            source_start=source_start,
            source_end=source_end,
        )
        if not matches:
            return _retained(SecretSuppressionCanaryReason.PROOF_NOT_FOUND)
        if len(matches) != 1:
            return _retained(SecretSuppressionCanaryReason.PROOF_CONFLICT)
        return _evaluate_qualified_candidate(request, matches[0])
    except Exception:
        return _retained(SecretSuppressionCanaryReason.SHADOW_PRODUCER_UNAVAILABLE)


def _fresh_telemetry(request: object) -> dict[str, object]:
    if type(request) is SecretSuppressionCanaryRequestV1:
        owner_ref = request.owner_ref
        rollback_ref = request.rollback_ref
    else:
        owner_ref = "unavailable"
        rollback_ref = "unavailable"
    return {
        "schema_revision": "secret-suppression-canary-telemetry-v1",
        "mode": SecretSuppressionCanaryMode.CANARY.value,
        "scope": "caller_selected_small_cohort",
        "owner_ref": owner_ref,
        "rollback_ref": rollback_ref,
        "conflict_threshold": SECRET_SUPPRESSION_CANARY_CONFLICT_THRESHOLD,
        "evaluated": 0,
        "authorized": 0,
        "retained": 0,
        "reason_counts": {},
        "production_wired": True,
        "rollback_available": True,
    }


def record_secret_suppression_canary_decision(
    metadata: MutableMapping[str, Any],
    *,
    request: object,
    decision: SecretSuppressionCanaryDecisionV1,
) -> None:
    """Record bounded aggregate-only canary telemetry without occurrence identifiers."""

    if not isinstance(metadata, MutableMapping):
        return
    current = metadata.get(SECRET_SUPPRESSION_CANARY_TELEMETRY_KEY)
    expected_keys = set(_fresh_telemetry(request))
    if (
        type(current) is not dict
        or set(current) != expected_keys
        or current.get("mode") != SecretSuppressionCanaryMode.CANARY.value
        or current.get("owner_ref")
        != (
            request.owner_ref
            if type(request) is SecretSuppressionCanaryRequestV1
            else "unavailable"
        )
    ):
        current = _fresh_telemetry(request)
        metadata[SECRET_SUPPRESSION_CANARY_TELEMETRY_KEY] = current
    evaluated = current["evaluated"]
    authorized = current["authorized"]
    retained = current["retained"]
    reason_counts = current["reason_counts"]
    if (
        type(evaluated) is not int
        or type(authorized) is not int
        or type(retained) is not int
        or type(reason_counts) is not dict
    ):
        current = _fresh_telemetry(request)
        metadata[SECRET_SUPPRESSION_CANARY_TELEMETRY_KEY] = current
        evaluated = 0
        authorized = 0
        retained = 0
        reason_counts = current["reason_counts"]
        assert type(reason_counts) is dict
    current["evaluated"] = min(evaluated + 1, _MAX_COUNTER)
    if decision.production_suppression:
        current["authorized"] = min(authorized + 1, _MAX_COUNTER)
    else:
        current["retained"] = min(retained + 1, _MAX_COUNTER)
    previous = reason_counts.get(decision.reason.value, 0)
    reason_counts[decision.reason.value] = min(
        previous + 1 if type(previous) is int and previous >= 0 else 1,
        _MAX_COUNTER,
    )


__all__ = [
    "MAX_SECRET_SUPPRESSION_CANARY_CANDIDATES",
    "SECRET_SUPPRESSION_CANARY_CONFLICT_THRESHOLD",
    "SECRET_SUPPRESSION_CANARY_TELEMETRY_KEY",
    "SecretSuppressionCanaryCandidateV1",
    "SecretSuppressionCanaryDecisionV1",
    "SecretSuppressionCanaryMode",
    "SecretSuppressionCanaryReason",
    "SecretSuppressionCanaryRequestV1",
    "SecretSuppressionCanaryStatus",
    "evaluate_secret_suppression_canary",
    "record_secret_suppression_canary_decision",
]
