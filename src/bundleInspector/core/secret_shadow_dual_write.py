"""Additive WP-00B shadow dual-write for one ``secret`` finding category.

This module is deliberately a pure consumer of the completed PF contracts.  It does not call a
detector, mutate a legacy result, persist anything, or make the shadow record authoritative.  The
only serializable output is a closed, raw-free receipt containing projections created and verified
by :mod:`bundleInspector.core.projection_contract`.
"""

from __future__ import annotations

import base64
import hashlib
from collections.abc import Mapping
from dataclasses import dataclass, field, replace
from enum import Enum
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

from bundleInspector.core.classification_decision import ShadowClassificationDecisionV1
from bundleInspector.core.decision_state import DecisionState
from bundleInspector.core.projection_contract import (
    ALL_PROJECTION_CHANNELS,
    CanonicalFindingRecordV3,
    FindingProjectionV3,
    ProjectionBatchStatus,
    ProjectionBindingKey,
    ProjectionChannel,
    ProjectionConformanceStatus,
    ProjectionSourceLocation,
    RedactedText,
    SecretOrdinalStatus,
    SecretOrdinalTable,
    build_secret_ordinal_table,
    project_canonical_finding,
    verify_projection_conformance,
)
from bundleInspector.core.secret_identity import (
    IdentityVerificationResult,
    SecretIdentityAuthority,
    SecretOccurrenceInput,
)
from bundleInspector.core.semantic_sarg import SargOccurrenceIdentity
from bundleInspector.mcp_server.contract.canonical import canonical_json_bytes

SECRET_SHADOW_DUAL_WRITE_SCHEMA_REVISION: Literal["secret-shadow-dual-write-v1"] = (
    "secret-shadow-dual-write-v1"
)
SECRET_SHADOW_CANONICALIZATION_REVISION: Literal["canonical-ijson-v1"] = "canonical-ijson-v1"
SECRET_SHADOW_COMPLETENESS_ISSUE = "secret_shadow_write_incomplete"
MAX_SECRET_SHADOW_WIRE_BYTES = 8 * 1024 * 1024
MAX_SHADOW_SECRET_BYTES = 1024 * 1024

_HEX_64_PATTERN = r"^[0-9a-f]{64}$"
_DECISION_REF_PATTERN = r"^decision-[0-9a-f]{64}$"
_FORBIDDEN_SHADOW_FIELD_NAMES = frozenset(
    {
        "group_token",
        "internal_group_token",
        "internal_secret_group_token",
        "key_material",
        "material",
        "projection_key",
        "raw_secret",
        "secret_value",
        "subject_digest",
        "subject_sha256",
        "value_hash",
    }
)


class SecretShadowWriteStatus(str, Enum):
    AVAILABLE = "available"
    CONFLICT = "conflict"
    UNAVAILABLE = "unavailable"


class SecretShadowFailureReason(str, Enum):
    CATEGORY_CONFLICT = "secret_category_conflict"
    DECISION_CONFLICT = "classification_decision_conflict"
    SEMANTIC_OCCURRENCE_CONFLICT = "semantic_occurrence_conflict"
    IDENTITY_UNAVAILABLE = "identity_authority_unavailable"
    PROJECTION_UNAVAILABLE = "projection_binding_unavailable"
    SHADOW_INPUT_UNAVAILABLE = "shadow_input_unavailable"


_CONFLICT_REASONS = frozenset(
    {
        SecretShadowFailureReason.CATEGORY_CONFLICT,
        SecretShadowFailureReason.DECISION_CONFLICT,
        SecretShadowFailureReason.SEMANTIC_OCCURRENCE_CONFLICT,
    }
)
_UNAVAILABLE_REASONS = frozenset(
    {
        SecretShadowFailureReason.IDENTITY_UNAVAILABLE,
        SecretShadowFailureReason.PROJECTION_UNAVAILABLE,
        SecretShadowFailureReason.SHADOW_INPUT_UNAVAILABLE,
    }
)


class _ClosedSecretShadowModel(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, strict=True)

    def model_copy(
        self,
        *,
        update: Mapping[str, Any] | None = None,
        deep: bool = False,
    ) -> _ClosedSecretShadowModel:
        del deep
        payload = self.model_dump(mode="python", round_trip=True)
        if update:
            payload.update(update)
        return type(self).model_validate(payload)


class SecretShadowTelemetryV1(_ClosedSecretShadowModel):
    status: SecretShadowWriteStatus
    failure_reason: SecretShadowFailureReason | None = None
    completeness_issues: tuple[str, ...] = Field(default=(), max_length=1)
    legacy_result_authoritative: Literal[True] = True
    legacy_result_unchanged: Literal[True] = True
    shadow_production_wired: Literal[False] = False

    @model_validator(mode="after")
    def _closed_telemetry(self) -> SecretShadowTelemetryV1:
        if self.status is SecretShadowWriteStatus.AVAILABLE:
            if self.failure_reason is not None or self.completeness_issues:
                raise ValueError("available_shadow_telemetry_inconsistent")
            return self

        if self.failure_reason is None or self.completeness_issues != (
            SECRET_SHADOW_COMPLETENESS_ISSUE,
        ):
            raise ValueError("failed_shadow_telemetry_inconsistent")
        if self.status is SecretShadowWriteStatus.CONFLICT:
            if self.failure_reason not in _CONFLICT_REASONS:
                raise ValueError("conflict_shadow_reason_inconsistent")
        elif self.failure_reason not in _UNAVAILABLE_REASONS:
            raise ValueError("unavailable_shadow_reason_inconsistent")
        return self


class SecretShadowCanonicalBindingV1(_ClosedSecretShadowModel):
    category: Literal["secret"] = "secret"
    classification_decision_ref: str = Field(pattern=_DECISION_REF_PATTERN)
    projection_binding_digest: str = Field(pattern=_HEX_64_PATTERN)
    channels: tuple[ProjectionChannel, ...] = Field(min_length=6, max_length=6)

    @model_validator(mode="after")
    def _closed_binding(self) -> SecretShadowCanonicalBindingV1:
        if self.channels != ALL_PROJECTION_CHANNELS:
            raise ValueError("shadow_channels_must_be_complete_and_canonical")
        return self


class SecretShadowDualWriteWireV1(_ClosedSecretShadowModel):
    schema_revision: Literal["secret-shadow-dual-write-v1"] = (
        SECRET_SHADOW_DUAL_WRITE_SCHEMA_REVISION
    )
    canonicalization_revision: Literal["canonical-ijson-v1"] = (
        SECRET_SHADOW_CANONICALIZATION_REVISION
    )
    status: SecretShadowWriteStatus
    canonical_record_binding: SecretShadowCanonicalBindingV1 | None = None
    projections: tuple[FindingProjectionV3, ...] = Field(default=(), max_length=6)
    telemetry: SecretShadowTelemetryV1
    production_wired: Literal[False] = False

    @model_validator(mode="after")
    def _closed_wire(self) -> SecretShadowDualWriteWireV1:
        if self.telemetry.status is not self.status:
            raise ValueError("shadow_status_telemetry_mismatch")

        if self.status is SecretShadowWriteStatus.AVAILABLE:
            binding = self.canonical_record_binding
            if binding is None or len(self.projections) != len(ALL_PROJECTION_CHANNELS):
                raise ValueError("available_shadow_wire_incomplete")
            channels = tuple(item.channel for item in self.projections)
            if channels != ALL_PROJECTION_CHANNELS:
                raise ValueError("shadow_projection_channels_noncanonical")
            binding_digests = {
                item.decision_binding.binding_digest for item in self.projections
            }
            if binding_digests != {binding.projection_binding_digest}:
                raise ValueError("shadow_projection_binding_mismatch")
            if binding.channels != channels:
                raise ValueError("shadow_binding_channel_mismatch")
        elif self.canonical_record_binding is not None or self.projections:
            raise ValueError("failed_shadow_wire_must_discard_derived_output")

        payload = self.model_dump(mode="json")
        if _contains_forbidden_shadow_field(payload):
            raise ValueError("forbidden_shadow_wire_field")
        if len(canonical_json_bytes(payload)) > MAX_SECRET_SHADOW_WIRE_BYTES:
            raise ValueError("secret_shadow_wire_too_large")
        return self


@dataclass(frozen=True, slots=True)
class SecretShadowDualWriteResultV1:
    """One unchanged legacy write plus a separately serializable shadow outcome."""

    legacy_payload: bytes = field(repr=False)
    wire: SecretShadowDualWriteWireV1
    canonical_record: CanonicalFindingRecordV3 | None = field(repr=False)
    classification_decision: ShadowClassificationDecisionV1 | None = field(repr=False)
    occurrence: SecretOccurrenceInput | None = field(repr=False)
    ordinal_table: SecretOrdinalTable | None = field(repr=False)
    projection_key: ProjectionBindingKey | None = field(repr=False)

    def __post_init__(self) -> None:
        if type(self.legacy_payload) is not bytes:
            raise TypeError("legacy_payload_must_be_bytes")
        if type(self.wire) is not SecretShadowDualWriteWireV1:
            raise TypeError("wire_must_be_secret_shadow_v1")
        validated_wire = SecretShadowDualWriteWireV1.model_validate(
            self.wire.model_dump(mode="python", round_trip=True)
        )
        object.__setattr__(self, "wire", validated_wire)

        internal = (
            self.canonical_record,
            self.classification_decision,
            self.occurrence,
            self.ordinal_table,
            self.projection_key,
        )
        if self.wire.status is SecretShadowWriteStatus.AVAILABLE:
            if any(item is None for item in internal):
                raise ValueError("available_shadow_result_missing_verified_context")
        elif any(item is not None for item in internal):
            raise ValueError("failed_shadow_result_retained_sensitive_context")


class _ShadowConflict(Exception):
    def __init__(self, reason: SecretShadowFailureReason) -> None:
        super().__init__(reason.value)
        self.reason = reason


def _contains_forbidden_shadow_field(value: object) -> bool:
    if isinstance(value, dict):
        for key, nested in value.items():
            if str(key).lower() in _FORBIDDEN_SHADOW_FIELD_NAMES:
                return True
            if _contains_forbidden_shadow_field(nested):
                return True
        return False
    if isinstance(value, (list, tuple)):
        return any(_contains_forbidden_shadow_field(item) for item in value)
    return False


def _validated_decision(value: object) -> ShadowClassificationDecisionV1:
    if type(value) is not ShadowClassificationDecisionV1:
        raise TypeError("classification_decision_must_be_shadow_v1")
    decision = value
    return ShadowClassificationDecisionV1.model_validate(
        decision.model_dump(mode="python", round_trip=True)
    )


def _validated_occurrence_identity(value: object) -> SargOccurrenceIdentity:
    if type(value) is not SargOccurrenceIdentity:
        raise TypeError("occurrence_identity_must_be_pf_semantic")
    identity = value
    return SargOccurrenceIdentity(
        file_hash=identity.file_hash,
        source_start=identity.source_start,
        source_end=identity.source_end,
        subject_sha256=identity.subject_sha256,
    )


def _validated_state(value: object) -> DecisionState:
    if type(value) is not DecisionState:
        raise TypeError("decision_state_must_be_pf_state")
    state = value
    return DecisionState.model_validate(state.model_dump(mode="python", round_trip=True))


def _validated_occurrence(value: object) -> SecretOccurrenceInput:
    if type(value) is not SecretOccurrenceInput:
        raise TypeError("occurrence_must_be_pf_identity_input")
    occurrence = value
    if type(occurrence.raw_secret) is not bytes:
        raise TypeError("occurrence_raw_secret_must_be_bytes")
    if len(occurrence.raw_secret) > MAX_SHADOW_SECRET_BYTES:
        raise ValueError("shadow_secret_input_too_large")
    return replace(
        occurrence,
        occurrence_identity=_validated_occurrence_identity(occurrence.occurrence_identity),
        decision_state=_validated_state(occurrence.decision_state),
    )


def _validated_redacted(value: object) -> RedactedText:
    if type(value) is not RedactedText:
        raise TypeError("redacted_text_must_be_typed")
    redacted = value
    return RedactedText.model_validate(redacted.model_dump(mode="python", round_trip=True))


def _validated_location(value: object) -> ProjectionSourceLocation | None:
    if value is None:
        return None
    if type(value) is not ProjectionSourceLocation:
        raise TypeError("source_location_must_be_typed")
    location = value
    return ProjectionSourceLocation.model_validate(
        location.model_dump(mode="python", round_trip=True)
    )


def _validated_record(value: object) -> CanonicalFindingRecordV3:
    if type(value) is not CanonicalFindingRecordV3:
        raise TypeError("canonical_record_must_be_projection_v3")
    record = value
    return CanonicalFindingRecordV3(
        report_id=record.report_id,
        report_revision=record.report_revision,
        finding_id=record.finding_id,
        decision_id=record.decision_id,
        policy_revision=record.policy_revision,
        proof_digest=record.proof_digest,
        category=record.category,
        title=_validated_redacted(record.title),
        decision_state=_validated_state(record.decision_state),
        occurrence_identity=_validated_occurrence_identity(record.occurrence_identity),
        ownership=record.ownership,
        method_state=record.method_state,
        coverage_state=record.coverage_state,
        public_value=(
            _validated_redacted(record.public_value) if record.public_value is not None else None
        ),
        public_template=(
            _validated_redacted(record.public_template)
            if record.public_template is not None
            else None
        ),
        source_location=_validated_location(record.source_location),
        evidence_quality=record.evidence_quality,
        review_context=tuple(_validated_redacted(item) for item in record.review_context),
        privileged_evidence=tuple(
            _validated_redacted(item) for item in record.privileged_evidence
        ),
        version=record.version,
        schema_revision=record.schema_revision,
    )


def _validated_verification(value: object) -> IdentityVerificationResult:
    if type(value) is not IdentityVerificationResult:
        raise TypeError("identity_verification_must_be_pf_identity")
    verification = value
    authority = verification.authority
    validated_authority = (
        None
        if authority is None
        else SecretIdentityAuthority.model_validate(
            authority.model_dump(mode="python", round_trip=True)
        )
    )
    return IdentityVerificationResult(
        status=verification.status,
        grouping=verification.grouping,
        review_context=verification.review_context,
        completeness_issues=verification.completeness_issues,
        failure_reason=verification.failure_reason,
        authority=validated_authority,
    )


def _validated_projection_key(value: object) -> ProjectionBindingKey:
    if type(value) is not ProjectionBindingKey:
        raise TypeError("projection_key_must_be_pf_projection")
    key = value
    return ProjectionBindingKey(key_id=key.key_id, material=key.material)


def _validated_ordinal_table(value: object) -> SecretOrdinalTable:
    if type(value) is not SecretOrdinalTable:
        raise TypeError("ordinal_table_must_be_pf_projection")
    return replace(value)


def _assert_contract_consistency(
    *,
    decision: ShadowClassificationDecisionV1,
    occurrence: SecretOccurrenceInput,
    record: CanonicalFindingRecordV3,
) -> None:
    if record.category != "secret":
        raise _ShadowConflict(SecretShadowFailureReason.CATEGORY_CONFLICT)
    if (
        record.decision_id != decision.decision_ref
        or record.policy_revision != decision.policy_revision
        or record.proof_digest != decision.proof_digest
        or record.decision_state != decision.decision_state
    ):
        raise _ShadowConflict(SecretShadowFailureReason.DECISION_CONFLICT)
    if (
        occurrence.finding_id != record.finding_id
        or occurrence.occurrence_identity != record.occurrence_identity
        or occurrence.decision_state != record.decision_state
    ):
        raise _ShadowConflict(SecretShadowFailureReason.SEMANTIC_OCCURRENCE_CONFLICT)


def _failed_result(
    legacy_payload: bytes,
    *,
    status: SecretShadowWriteStatus,
    reason: SecretShadowFailureReason,
) -> SecretShadowDualWriteResultV1:
    wire = SecretShadowDualWriteWireV1(
        status=status,
        telemetry=SecretShadowTelemetryV1(
            status=status,
            failure_reason=reason,
            completeness_issues=(SECRET_SHADOW_COMPLETENESS_ISSUE,),
        ),
    )
    return SecretShadowDualWriteResultV1(
        legacy_payload=legacy_payload,
        wire=wire,
        canonical_record=None,
        classification_decision=None,
        occurrence=None,
        ordinal_table=None,
        projection_key=None,
    )


def _sensitive_markers(
    occurrence: SecretOccurrenceInput,
    projection_key: ProjectionBindingKey,
) -> tuple[bytes, ...]:
    raw = occurrence.raw_secret
    raw_sha256 = hashlib.sha256(raw).hexdigest().encode("ascii")
    markers: list[bytes] = [
        raw_sha256,
        raw_sha256[:16],
        occurrence.occurrence_identity.subject_sha256.encode("ascii"),
        projection_key.material,
        projection_key.material.hex().encode("ascii"),
        base64.b64encode(projection_key.material),
    ]
    if len(raw) >= 8:
        markers.extend((raw, raw.hex().encode("ascii"), base64.b64encode(raw)))
    try:
        decoded_raw = raw.decode("utf-8")
    except UnicodeDecodeError:
        pass
    else:
        markers.append(canonical_json_bytes(decoded_raw))
    return tuple(marker for marker in markers if marker)


def secret_shadow_dual_write_canonical_bytes(
    result: SecretShadowDualWriteResultV1,
) -> bytes:
    """Serialize only the shadow wire after revalidating every retained PF authority."""

    if type(result) is not SecretShadowDualWriteResultV1:
        raise TypeError("result_must_be_secret_shadow_dual_write_v1")
    validated = SecretShadowDualWriteResultV1(
        legacy_payload=result.legacy_payload,
        wire=result.wire,
        canonical_record=result.canonical_record,
        classification_decision=result.classification_decision,
        occurrence=result.occurrence,
        ordinal_table=result.ordinal_table,
        projection_key=result.projection_key,
    )
    wire = validated.wire
    encoded = canonical_json_bytes(wire.model_dump(mode="json"))

    if wire.status is not SecretShadowWriteStatus.AVAILABLE:
        return encoded

    record = _validated_record(validated.canonical_record)
    decision = _validated_decision(validated.classification_decision)
    occurrence = _validated_occurrence(validated.occurrence)
    ordinal_table = _validated_ordinal_table(validated.ordinal_table)
    projection_key = _validated_projection_key(validated.projection_key)
    _assert_contract_consistency(decision=decision, occurrence=occurrence, record=record)

    conformance = verify_projection_conformance(
        record,
        wire.projections,
        ordinal_table=ordinal_table,
        key=projection_key,
    )
    if conformance.status is not ProjectionConformanceStatus.CONFORMANT:
        raise ValueError("secret_shadow_projection_conformance_failed")
    binding = wire.canonical_record_binding
    if binding is None or binding.classification_decision_ref != decision.decision_ref:
        raise ValueError("secret_shadow_classification_binding_failed")
    if any(marker in encoded for marker in _sensitive_markers(occurrence, projection_key)):
        raise ValueError("secret_shadow_wire_contains_sensitive_marker")
    return encoded


def build_secret_shadow_dual_write(
    *,
    legacy_payload: bytes,
    classification_decision: ShadowClassificationDecisionV1,
    occurrence: SecretOccurrenceInput,
    identity_verification: IdentityVerificationResult,
    canonical_record: CanonicalFindingRecordV3,
    projection_key: ProjectionBindingKey,
) -> SecretShadowDualWriteResultV1:
    """Build one shadow secret record/projection set while returning legacy bytes unchanged."""

    if type(legacy_payload) is not bytes:
        raise TypeError("legacy_payload_must_be_bytes")
    try:
        decision = _validated_decision(classification_decision)
        validated_occurrence = _validated_occurrence(occurrence)
        record = _validated_record(canonical_record)
        key = _validated_projection_key(projection_key)
        verification = _validated_verification(identity_verification)
        _assert_contract_consistency(
            decision=decision,
            occurrence=validated_occurrence,
            record=record,
        )

        authority = verification.authority
        if not verification.verified or authority is None:
            return _failed_result(
                legacy_payload,
                status=SecretShadowWriteStatus.UNAVAILABLE,
                reason=SecretShadowFailureReason.IDENTITY_UNAVAILABLE,
            )
        finding_ids = tuple(item.finding_id for item in authority.finding_group_refs)
        if record.finding_id not in finding_ids:
            return _failed_result(
                legacy_payload,
                status=SecretShadowWriteStatus.UNAVAILABLE,
                reason=SecretShadowFailureReason.IDENTITY_UNAVAILABLE,
            )
        ordinal_result = build_secret_ordinal_table(
            verification,
            report_id=record.report_id,
            finding_ids=finding_ids,
        )
        if ordinal_result.status is not SecretOrdinalStatus.AVAILABLE or ordinal_result.table is None:
            return _failed_result(
                legacy_payload,
                status=SecretShadowWriteStatus.UNAVAILABLE,
                reason=SecretShadowFailureReason.IDENTITY_UNAVAILABLE,
            )
        ordinal_table = _validated_ordinal_table(ordinal_result.table)

        projection_result = project_canonical_finding(
            record,
            ordinal_table=ordinal_table,
            key=key,
        )
        if projection_result.status is not ProjectionBatchStatus.AVAILABLE:
            return _failed_result(
                legacy_payload,
                status=SecretShadowWriteStatus.UNAVAILABLE,
                reason=SecretShadowFailureReason.PROJECTION_UNAVAILABLE,
            )
        conformance = verify_projection_conformance(
            record,
            projection_result.projections,
            ordinal_table=ordinal_table,
            key=key,
        )
        if conformance.status is not ProjectionConformanceStatus.CONFORMANT:
            return _failed_result(
                legacy_payload,
                status=SecretShadowWriteStatus.UNAVAILABLE,
                reason=SecretShadowFailureReason.PROJECTION_UNAVAILABLE,
            )

        binding_digests = {
            item.decision_binding.binding_digest for item in projection_result.projections
        }
        if len(binding_digests) != 1:
            return _failed_result(
                legacy_payload,
                status=SecretShadowWriteStatus.UNAVAILABLE,
                reason=SecretShadowFailureReason.PROJECTION_UNAVAILABLE,
            )
        wire = SecretShadowDualWriteWireV1(
            status=SecretShadowWriteStatus.AVAILABLE,
            canonical_record_binding=SecretShadowCanonicalBindingV1(
                classification_decision_ref=decision.decision_ref,
                projection_binding_digest=next(iter(binding_digests)),
                channels=tuple(item.channel for item in projection_result.projections),
            ),
            projections=projection_result.projections,
            telemetry=SecretShadowTelemetryV1(status=SecretShadowWriteStatus.AVAILABLE),
        )
        result = SecretShadowDualWriteResultV1(
            legacy_payload=legacy_payload,
            wire=wire,
            canonical_record=record,
            classification_decision=decision,
            occurrence=validated_occurrence,
            ordinal_table=ordinal_table,
            projection_key=key,
        )
        secret_shadow_dual_write_canonical_bytes(result)
        return result
    except _ShadowConflict as exc:
        return _failed_result(
            legacy_payload,
            status=SecretShadowWriteStatus.CONFLICT,
            reason=exc.reason,
        )
    except Exception:
        return _failed_result(
            legacy_payload,
            status=SecretShadowWriteStatus.UNAVAILABLE,
            reason=SecretShadowFailureReason.SHADOW_INPUT_UNAVAILABLE,
        )


__all__ = [
    "MAX_SECRET_SHADOW_WIRE_BYTES",
    "SECRET_SHADOW_CANONICALIZATION_REVISION",
    "SECRET_SHADOW_COMPLETENESS_ISSUE",
    "SECRET_SHADOW_DUAL_WRITE_SCHEMA_REVISION",
    "SecretShadowCanonicalBindingV1",
    "SecretShadowDualWriteResultV1",
    "SecretShadowDualWriteWireV1",
    "SecretShadowFailureReason",
    "SecretShadowTelemetryV1",
    "SecretShadowWriteStatus",
    "build_secret_shadow_dual_write",
    "secret_shadow_dual_write_canonical_bytes",
]
