"""WP-05A process-local canonical decision adapter dual-run.

This module is a consumer, not a projection adapter or decision authority.  It compares semantic
tuple observations supplied by the existing six channel adapters with one already-issued canonical
record and the existing WP-00B projection/conformance result.  It never reads or mutates a report,
finding, serializer, storage model, or scheduler result.
"""

from __future__ import annotations

from collections.abc import Mapping
from copy import deepcopy
from dataclasses import dataclass, field
from enum import Enum
from typing import Annotated, Any, Final, Literal, TypeVar, cast

from pydantic import BaseModel, ConfigDict, Field, model_validator

from bundleInspector.core.classification_decision import ShadowClassificationDecisionV1
from bundleInspector.core.decision_state import ObservationValidity
from bundleInspector.core.projection_contract import (
    ALL_PROJECTION_CHANNELS,
    CanonicalFindingRecordV3,
    ProjectionBatchResult,
    ProjectionBatchStatus,
    ProjectionBindingKey,
    ProjectionChannel,
    ProjectionConformanceStatus,
    ProjectionSemanticTuple,
    SecretOrdinalTable,
    verify_projection_conformance,
)
from bundleInspector.mcp_server.contract.canonical import canonical_json_bytes

CANONICAL_DECISION_DUAL_RUN_SCHEMA_REVISION: Final[
    Literal["canonical-decision-adapter-dual-run-v1"]
] = "canonical-decision-adapter-dual-run-v1"
MAX_CANONICAL_DECISION_CHANNELS: Final = len(ALL_PROJECTION_CHANNELS)

FORBIDDEN_CANONICAL_DUAL_RUN_FIELD_NAMES: Final[frozenset[str]] = frozenset(
    {
        "raw_secret",
        "secret_value",
        "value_hash",
        "subject_sha256",
        "subject_digest",
        "group_token",
        "internal_group_token",
        "key_material",
        "projection_key",
        "identity_key",
        "source_content",
        "source_text",
    }
)


class CanonicalDecisionDualRunStatus(str, Enum):
    CONFORMANT = "conformant"
    CONFLICT = "conflict"
    UNAVAILABLE = "unavailable"


class CanonicalDecisionDualRunFailureReason(str, Enum):
    DECISION_UNAVAILABLE = "classification_decision_unavailable"
    DECISION_CONFLICT = "classification_decision_conflict"
    CANONICAL_RECORD_CONFLICT = "canonical_record_conflict"
    PROJECTION_UNAVAILABLE = "projection_binding_unavailable"
    PROJECTION_CONFORMANCE_CONFLICT = "projection_conformance_conflict"
    LEGACY_CHANNEL_UNAVAILABLE = "legacy_channel_observation_unavailable"
    LEGACY_CHANNEL_CONFLICT = "legacy_channel_semantic_conflict"
    PRODUCER_UNAVAILABLE = "canonical_dual_run_producer_unavailable"


@dataclass(frozen=True, slots=True)
class LegacyChannelDecisionObservationV1:
    """One raw-free semantic tuple observed at an existing channel adapter boundary."""

    channel: ProjectionChannel
    semantic_tuple: ProjectionSemanticTuple

    def __post_init__(self) -> None:
        if not isinstance(self.channel, ProjectionChannel):
            raise TypeError("legacy_channel_observation_channel_must_be_closed")
        if type(self.semantic_tuple) is not ProjectionSemanticTuple:
            raise TypeError("legacy_channel_observation_tuple_must_be_projection_tuple")
        object.__setattr__(
            self,
            "semantic_tuple",
            ProjectionSemanticTuple.model_validate(self.semantic_tuple),
        )


@dataclass(frozen=True, slots=True)
class CanonicalDecisionAdapterDualRunRequestV1:
    """Caller-selected, single-finding inputs already owned by existing authorities."""

    legacy_payload: bytes = field(repr=False)
    classification_decision: ShadowClassificationDecisionV1 = field(repr=False)
    canonical_record: CanonicalFindingRecordV3 = field(repr=False)
    projection_result: ProjectionBatchResult = field(repr=False)
    projection_key: ProjectionBindingKey = field(repr=False)
    legacy_channel_observations: tuple[LegacyChannelDecisionObservationV1, ...] = field(
        repr=False
    )
    ordinal_table: SecretOrdinalTable | None = field(default=None, repr=False)

    def __post_init__(self) -> None:
        if type(self.legacy_payload) is not bytes:
            raise TypeError("canonical_dual_run_legacy_payload_must_be_bytes")
        if type(self.classification_decision) is not ShadowClassificationDecisionV1:
            raise TypeError("canonical_dual_run_decision_must_be_shadow_decision")
        if type(self.canonical_record) is not CanonicalFindingRecordV3:
            raise TypeError("canonical_dual_run_record_must_be_canonical_record")
        if type(self.projection_result) is not ProjectionBatchResult:
            raise TypeError("canonical_dual_run_projection_must_be_batch_result")
        if type(self.projection_key) is not ProjectionBindingKey:
            raise TypeError("canonical_dual_run_key_must_be_projection_key")
        if type(self.legacy_channel_observations) is not tuple or any(
            type(item) is not LegacyChannelDecisionObservationV1
            for item in self.legacy_channel_observations
        ):
            raise TypeError("canonical_dual_run_observations_must_be_typed_tuple")
        if self.ordinal_table is not None and type(self.ordinal_table) is not SecretOrdinalTable:
            raise TypeError("canonical_dual_run_ordinal_table_must_be_verified_table")


_ClosedDualRunModelT = TypeVar("_ClosedDualRunModelT", bound="_ClosedDualRunModel")


class _ClosedDualRunModel(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, revalidate_instances="always")

    def model_copy(
        self: _ClosedDualRunModelT,
        *,
        update: Mapping[str, Any] | None = None,
        deep: bool = False,
    ) -> _ClosedDualRunModelT:
        payload = self.model_dump(mode="python", round_trip=True)
        if deep:
            payload = deepcopy(payload)
        if update:
            payload.update(update)
        return cast(_ClosedDualRunModelT, type(self).model_validate(payload))


ChannelCount = Annotated[int, Field(ge=0, le=MAX_CANONICAL_DECISION_CHANNELS, strict=True)]


class CanonicalDecisionAdapterDualRunTelemetryV1(_ClosedDualRunModel):
    schema_revision: Literal["canonical-decision-adapter-dual-run-v1"] = (
        CANONICAL_DECISION_DUAL_RUN_SCHEMA_REVISION
    )
    status: CanonicalDecisionDualRunStatus
    failure_reason: CanonicalDecisionDualRunFailureReason | None = None
    comparison_output_count: Literal[0, 1]
    compared_channel_count: ChannelCount
    reconciliation_delta: ChannelCount
    canonical_activation_count: Literal[0] = 0
    legacy_unchanged: Literal[True] = True
    canary_off_rollback_unchanged: Literal[True] = True
    production_wired: Literal[False] = False
    report_payload_mutated: Literal[False] = False

    @model_validator(mode="after")
    def _closed_telemetry(self) -> CanonicalDecisionAdapterDualRunTelemetryV1:
        if self.status is CanonicalDecisionDualRunStatus.CONFORMANT:
            if (
                self.failure_reason is not None
                or self.comparison_output_count != 1
                or self.compared_channel_count != MAX_CANONICAL_DECISION_CHANNELS
                or self.reconciliation_delta != 0
            ):
                raise ValueError("conformant_canonical_dual_run_telemetry_inconsistent")
        elif self.failure_reason is None or self.comparison_output_count != 0:
            raise ValueError("failed_canonical_dual_run_telemetry_inconsistent")
        return self


@dataclass(frozen=True, slots=True)
class CanonicalDecisionAdapterDualRunResultV1:
    legacy_payload: bytes = field(repr=False)
    telemetry: CanonicalDecisionAdapterDualRunTelemetryV1
    request: CanonicalDecisionAdapterDualRunRequestV1 | None = field(
        default=None,
        repr=False,
    )

    def __post_init__(self) -> None:
        if type(self.legacy_payload) is not bytes:
            raise TypeError("canonical_dual_run_result_legacy_payload_must_be_bytes")
        if type(self.telemetry) is not CanonicalDecisionAdapterDualRunTelemetryV1:
            raise TypeError("canonical_dual_run_result_telemetry_must_be_typed")
        object.__setattr__(
            self,
            "telemetry",
            CanonicalDecisionAdapterDualRunTelemetryV1.model_validate(self.telemetry),
        )
        if self.telemetry.status is CanonicalDecisionDualRunStatus.CONFORMANT:
            if type(self.request) is not CanonicalDecisionAdapterDualRunRequestV1:
                raise ValueError("conformant_canonical_dual_run_must_retain_request")
        elif self.request is not None:
            raise ValueError("failed_canonical_dual_run_must_discard_authorities")


def _failed(
    request: CanonicalDecisionAdapterDualRunRequestV1,
    *,
    status: Literal[
        CanonicalDecisionDualRunStatus.CONFLICT,
        CanonicalDecisionDualRunStatus.UNAVAILABLE,
    ],
    reason: CanonicalDecisionDualRunFailureReason,
    compared_channel_count: int = 0,
    reconciliation_delta: int = 0,
) -> CanonicalDecisionAdapterDualRunResultV1:
    return CanonicalDecisionAdapterDualRunResultV1(
        legacy_payload=request.legacy_payload,
        telemetry=CanonicalDecisionAdapterDualRunTelemetryV1(
            status=status,
            failure_reason=reason,
            comparison_output_count=0,
            compared_channel_count=compared_channel_count,
            reconciliation_delta=reconciliation_delta,
        ),
    )


def _decision_binding_matches(request: CanonicalDecisionAdapterDualRunRequestV1) -> bool:
    decision = request.classification_decision
    record = request.canonical_record
    return (
        record.decision_id == decision.decision_ref
        and record.policy_revision == decision.policy_revision
        and record.proof_digest == decision.proof_digest
        and record.decision_state == decision.decision_state
    )


def build_canonical_decision_adapter_dual_run(
    request: CanonicalDecisionAdapterDualRunRequestV1,
) -> CanonicalDecisionAdapterDualRunResultV1:
    """Compare one existing six-channel adapter run without activating canonical output."""

    if type(request) is not CanonicalDecisionAdapterDualRunRequestV1:
        raise TypeError("canonical_dual_run_request_must_be_typed")
    decision = request.classification_decision
    if decision.decision_state.observation_validity is not ObservationValidity.VALID:
        return _failed(
            request,
            status=CanonicalDecisionDualRunStatus.UNAVAILABLE,
            reason=CanonicalDecisionDualRunFailureReason.DECISION_UNAVAILABLE,
        )
    if decision.conflicting_fact_refs:
        return _failed(
            request,
            status=CanonicalDecisionDualRunStatus.CONFLICT,
            reason=CanonicalDecisionDualRunFailureReason.DECISION_CONFLICT,
        )
    if not _decision_binding_matches(request):
        return _failed(
            request,
            status=CanonicalDecisionDualRunStatus.CONFLICT,
            reason=CanonicalDecisionDualRunFailureReason.CANONICAL_RECORD_CONFLICT,
        )
    if request.projection_result.status is not ProjectionBatchStatus.AVAILABLE:
        return _failed(
            request,
            status=CanonicalDecisionDualRunStatus.UNAVAILABLE,
            reason=CanonicalDecisionDualRunFailureReason.PROJECTION_UNAVAILABLE,
        )

    try:
        conformance = verify_projection_conformance(
            request.canonical_record,
            request.projection_result.projections,
            ordinal_table=request.ordinal_table,
            key=request.projection_key,
        )
    except Exception:
        return _failed(
            request,
            status=CanonicalDecisionDualRunStatus.UNAVAILABLE,
            reason=CanonicalDecisionDualRunFailureReason.PRODUCER_UNAVAILABLE,
        )
    if conformance.status is not ProjectionConformanceStatus.CONFORMANT:
        return _failed(
            request,
            status=CanonicalDecisionDualRunStatus.CONFLICT,
            reason=CanonicalDecisionDualRunFailureReason.PROJECTION_CONFORMANCE_CONFLICT,
        )

    observations = request.legacy_channel_observations
    if tuple(item.channel for item in observations) != ALL_PROJECTION_CHANNELS:
        return _failed(
            request,
            status=CanonicalDecisionDualRunStatus.UNAVAILABLE,
            reason=CanonicalDecisionDualRunFailureReason.LEGACY_CHANNEL_UNAVAILABLE,
        )
    expected = ProjectionSemanticTuple.from_record(request.canonical_record)
    delta = sum(item.semantic_tuple != expected for item in observations)
    if delta:
        return _failed(
            request,
            status=CanonicalDecisionDualRunStatus.CONFLICT,
            reason=CanonicalDecisionDualRunFailureReason.LEGACY_CHANNEL_CONFLICT,
            compared_channel_count=MAX_CANONICAL_DECISION_CHANNELS,
            reconciliation_delta=delta,
        )
    return CanonicalDecisionAdapterDualRunResultV1(
        legacy_payload=request.legacy_payload,
        telemetry=CanonicalDecisionAdapterDualRunTelemetryV1(
            status=CanonicalDecisionDualRunStatus.CONFORMANT,
            failure_reason=None,
            comparison_output_count=1,
            compared_channel_count=MAX_CANONICAL_DECISION_CHANNELS,
            reconciliation_delta=0,
        ),
        request=request,
    )


def canonical_decision_dual_run_telemetry_bytes(
    result: CanonicalDecisionAdapterDualRunResultV1,
) -> bytes:
    """Serialize only aggregate raw-free telemetry, never retained authorities or legacy bytes."""

    if type(result) is not CanonicalDecisionAdapterDualRunResultV1:
        raise TypeError("canonical_dual_run_result_must_be_typed")
    return canonical_json_bytes(result.telemetry.model_dump(mode="json"))


__all__ = [
    "CANONICAL_DECISION_DUAL_RUN_SCHEMA_REVISION",
    "FORBIDDEN_CANONICAL_DUAL_RUN_FIELD_NAMES",
    "CanonicalDecisionAdapterDualRunRequestV1",
    "CanonicalDecisionAdapterDualRunResultV1",
    "CanonicalDecisionAdapterDualRunTelemetryV1",
    "CanonicalDecisionDualRunFailureReason",
    "CanonicalDecisionDualRunStatus",
    "LegacyChannelDecisionObservationV1",
    "build_canonical_decision_adapter_dual_run",
    "canonical_decision_dual_run_telemetry_bytes",
]
