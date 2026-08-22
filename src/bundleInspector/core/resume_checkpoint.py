"""PF-RESUME shadow contract for bounded, authenticated correlation checkpoints.

This module is intentionally not wired into the production orchestrator or storage layer.  It
defines the bytes that a future integration may submit through ``FindingStore.store_checkpoint``;
it does not write files, acknowledge durable progress, or change report semantics.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Final, Literal, NoReturn

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    StrictBool,
    StrictInt,
    StrictStr,
    ValidationError,
    field_validator,
    model_validator,
)

from bundleInspector.core.decision_state import DecisionState
from bundleInspector.core.projection_contract import (
    ALL_PROJECTION_CHANNELS,
    CanonicalFindingRecordV3,
    ProjectionBatchResult,
    ProjectionBatchStatus,
    ProjectionBindingKey,
    ProjectionSemanticTuple,
    projection_binding_digest,
)
from bundleInspector.core.secret_identity import (
    IdentityVerificationResult,
    secret_identity_authority_digest,
)
from bundleInspector.core.semantic_sarg import SargOccurrenceIdentity

RESUME_CHECKPOINT_SCHEMA_REVISION: Final[Literal["resume-checkpoint-v1"]] = (
    "resume-checkpoint-v1"
)
RESUME_CHECKPOINT_CANONICALIZATION: Final[Literal["canonical-ijson-v1"]] = (
    "canonical-ijson-v1"
)
RESUME_CHECKPOINT_MAC_ALGORITHM: Final[Literal["hmac-sha256"]] = "hmac-sha256"
RESUME_CHECKPOINT_COMPLETENESS_ISSUE = "correlation_checkpoint_unavailable"
RESUME_CHECKPOINT_UNAVAILABLE_REASON: Final[Literal["resume_checkpoint_unavailable"]] = (
    "resume_checkpoint_unavailable"
)

RESUME_CHECKPOINT_KEY_BYTES = 32
RESUME_CHECKPOINT_HARD_MAX_BYTES = 1_048_576
RESUME_CHECKPOINT_HARD_MAX_PARTITIONS = 256
RESUME_CHECKPOINT_HARD_MAX_PENDING_ITEMS = 4_096
RESUME_CHECKPOINT_HARD_MAX_PROCESSED_KEYS = 8_192
RESUME_CHECKPOINT_HARD_MAX_EMITTED_KEYS = 8_192
RESUME_CHECKPOINT_HARD_MAX_WORK_UNITS = 1_000_000

_MAX_IJSON_INTEGER = 9_007_199_254_740_991
_LOWER_HEX_64 = re.compile(r"^[0-9a-f]{64}$")
_CODE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")
_KEY_ID = _CODE
_DERIVE_DOMAIN = b"bundleinspector/pf-resume/key/v1\x00"
_MAC_DOMAIN = b"bundleinspector/pf-resume/checkpoint-mac/v1\x00"
_ID_DOMAIN = b"bundleinspector/pf-resume/checkpoint-id/v1\x00"
_AUTHORITY_DOMAIN = b"bundleinspector/pf-resume/authority/v1\x00"
_STATE_DOMAIN = b"bundleinspector/pf-resume/state/v1\x00"
_CHAIN_DOMAIN = b"bundleinspector/pf-resume/chain/v1\x00"
_AUTHORITY_CONTEXT_TOKEN = object()

# Exact field names rejected recursively before model parsing.  ``key_id`` and keyed digests are
# deliberately allowed; raw key bytes and the private identities used to derive them are not.
FORBIDDEN_CHECKPOINT_FIELD_NAMES = frozenset(
    {
        "raw_secret",
        "secret_value",
        "extracted_value",
        "value_hash",
        "internal_secret_group_token",
        "secret_group_token",
        "group_token",
        "subject_sha256",
        "occurrence_identity",
        "projection_key_material",
        "projection_binding_key",
        "key_material",
        "raw_ast",
        "source_content",
    }
)


class ResumeAuthorityFacet(str, Enum):
    PIPELINE_ENVELOPE = "pipeline_envelope"
    RESUME_SIGNATURE = "resume_signature"
    DURABLE_SCHEDULE = "durable_schedule"
    CORRELATION_TELEMETRY = "correlation_telemetry"
    MATERIALIZED_FRONTIER_GAP = "materialized_frontier_gap"
    AUTHENTICATED_STORE = "authenticated_store"
    ATOMIC_REPLACE = "atomic_replace"


@dataclass(frozen=True, slots=True)
class ResumeAuthorityInventoryItem:
    facet: ResumeAuthorityFacet
    production_module: str
    production_symbol: str
    observed_authority: str
    shadow_contract: str
    production_wired: Literal[False] = False


RESUME_AUTHORITY_INVENTORY: tuple[ResumeAuthorityInventoryItem, ...] = (
    ResumeAuthorityInventoryItem(
        ResumeAuthorityFacet.PIPELINE_ENVELOPE,
        "bundleInspector.storage.models",
        "PipelineCheckpoint.stage_state",
        "A versioned envelope currently accepts an untyped stage-state mapping.",
        "PF-RESUME contributes a closed inner correlation-checkpoint envelope only.",
    ),
    ResumeAuthorityInventoryItem(
        ResumeAuthorityFacet.RESUME_SIGNATURE,
        "bundleInspector.core.resume_policy",
        "checkpoint_matches_resume_signature",
        "Job, seed, config, rules, and source signatures gate ordinary stage resume.",
        "The inner codec additionally binds report, algorithm, policy, sources, and sequence.",
    ),
    ResumeAuthorityInventoryItem(
        ResumeAuthorityFacet.DURABLE_SCHEDULE,
        "bundleInspector.core.checkpoint_schedule",
        "DurableCheckpointSchedule.acknowledge",
        "Publication advances only after the awaited storage callback succeeds.",
        "Codec verification permits submission but never acknowledges durability.",
    ),
    ResumeAuthorityInventoryItem(
        ResumeAuthorityFacet.CORRELATION_TELEMETRY,
        "bundleInspector.core.correlation_quality",
        "CORRELATION_QUALITY_CONFIG_KEY",
        "Public state contains raw-free aggregate cap and remaining-work telemetry.",
        "Public resume availability stays aggregate-only and uses a stable failure reason.",
    ),
    ResumeAuthorityInventoryItem(
        ResumeAuthorityFacet.MATERIALIZED_FRONTIER_GAP,
        "bundleInspector.correlator.graph",
        "_TraversalBudget",
        "Cap exhaustion records counts while the lazy traversal frontier is discarded.",
        "Resumable is true only for materialized pending, processed, and emitted-key state.",
    ),
    ResumeAuthorityInventoryItem(
        ResumeAuthorityFacet.AUTHENTICATED_STORE,
        "bundleInspector.storage.finding_store",
        "FindingStore.store_checkpoint",
        "The existing bounded AES-GCM checkpoint path is storage authority.",
        "The shadow payload must be embedded through that path; it has no direct writer.",
    ),
    ResumeAuthorityInventoryItem(
        ResumeAuthorityFacet.ATOMIC_REPLACE,
        "bundleInspector.storage.atomic",
        "atomic_write_bytes",
        "Same-directory temp write, flush/fsync, replace, and published-file validation commit.",
        "A partial candidate fails closed; after a crash only the verified old or new bytes win.",
    ),
)


class ResumeFailureReason(str, Enum):
    MALFORMED_CHECKPOINT = "malformed_checkpoint"
    PARTIAL_WRITE = "partial_write"
    OVERSIZED_PAYLOAD = "oversized_payload"
    NON_CANONICAL_PAYLOAD = "non_canonical_payload"
    FORBIDDEN_FIELD = "forbidden_field"
    WRONG_REPORT = "wrong_report"
    WRONG_REPORT_REVISION = "wrong_report_revision"
    WRONG_ALGORITHM_REVISION = "wrong_algorithm_revision"
    WRONG_POLICY_DIGEST = "wrong_policy_digest"
    WRONG_SOURCE_SET = "wrong_source_set"
    WRONG_SEQUENCE = "wrong_sequence"
    LIMITS_MISMATCH = "limits_mismatch"
    FRONTIER_CAP_EXCEEDED = "frontier_cap_exceeded"
    WORK_CAP_EXCEEDED = "work_cap_exceeded"
    AUTHORITY_BINDING_MISMATCH = "authority_binding_mismatch"
    STATE_DIGEST_MISMATCH = "state_digest_mismatch"
    CHECKPOINT_ID_MISMATCH = "checkpoint_id_mismatch"
    KEY_NOT_ALLOWED = "key_not_allowed"
    MAC_OR_KEY_MISMATCH = "mac_or_key_mismatch"
    CHAIN_REQUIRED = "chain_required"
    CHAIN_MISMATCH = "chain_mismatch"
    SIZE_CAP_EXCEEDED = "size_cap_exceeded"


@dataclass(frozen=True, slots=True)
class ResumeFailureRule:
    reason: ResumeFailureReason
    resumable: Literal[False] = False
    canonical_record_retained: Literal[True] = True
    durable_acknowledgement_allowed: Literal[False] = False
    public_reason: Literal["resume_checkpoint_unavailable"] = (
        RESUME_CHECKPOINT_UNAVAILABLE_REASON
    )


RESUME_FAILURE_CONTRACT: tuple[ResumeFailureRule, ...] = tuple(
    ResumeFailureRule(reason) for reason in ResumeFailureReason
)


class _ClosedResumeModel(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
        frozen=True,
        strict=True,
        revalidate_instances="always",
    )


class FrontierWorkKind(str, Enum):
    EXACT = "exact"
    CHEAP = "cheap"
    TRANSITIVE = "transitive"


class FrontierPartitionCursor(_ClosedResumeModel):
    pass_name: StrictStr = Field(pattern=r"^[a-z0-9][a-z0-9._-]{0,63}$")
    partition_key: StrictStr = Field(pattern=r"^[0-9a-f]{64}$")
    next_index: StrictInt = Field(ge=0, le=_MAX_IJSON_INTEGER)


class FrontierWorkItem(_ClosedResumeModel):
    kind: FrontierWorkKind
    pass_name: StrictStr = Field(pattern=r"^[a-z0-9][a-z0-9._-]{0,63}$")
    root_key: StrictStr = Field(pattern=r"^[0-9a-f]{64}$")
    depth: StrictInt = Field(ge=0, le=4_096)
    candidate_key: StrictStr = Field(pattern=r"^[0-9a-f]{64}$")
    stable_sequence: StrictInt = Field(ge=0, le=_MAX_IJSON_INTEGER)


def _cursor_sort_key(cursor: FrontierPartitionCursor) -> tuple[str, str]:
    return cursor.pass_name, cursor.partition_key


def _work_sort_key(item: FrontierWorkItem) -> tuple[str, str, int, str, int, str]:
    return (
        item.pass_name,
        item.root_key,
        item.depth,
        item.candidate_key,
        item.stable_sequence,
        item.kind.value,
    )


class MaterializedCorrelationFrontier(_ClosedResumeModel):
    version: Literal[1] = 1
    roots_total: StrictInt = Field(ge=1, le=_MAX_IJSON_INTEGER)
    roots_complete: StrictInt = Field(ge=0, le=_MAX_IJSON_INTEGER)
    work_used: StrictInt = Field(ge=0, le=_MAX_IJSON_INTEGER)
    work_budget: StrictInt = Field(ge=1, le=RESUME_CHECKPOINT_HARD_MAX_WORK_UNITS)
    partition_cursors: tuple[FrontierPartitionCursor, ...] = Field(
        max_length=RESUME_CHECKPOINT_HARD_MAX_PARTITIONS
    )
    pending_work_items: tuple[FrontierWorkItem, ...] = Field(
        min_length=1,
        max_length=RESUME_CHECKPOINT_HARD_MAX_PENDING_ITEMS,
    )
    processed_key_set: tuple[StrictStr, ...] = Field(
        max_length=RESUME_CHECKPOINT_HARD_MAX_PROCESSED_KEYS
    )
    emitted_edge_key_set: tuple[StrictStr, ...] = Field(
        max_length=RESUME_CHECKPOINT_HARD_MAX_EMITTED_KEYS
    )
    next_stable_sequence: StrictInt = Field(ge=1, le=_MAX_IJSON_INTEGER)
    remaining_lower_bound: StrictInt = Field(ge=1, le=_MAX_IJSON_INTEGER)

    @field_validator("processed_key_set", "emitted_edge_key_set")
    @classmethod
    def _sorted_unique_keys(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        if any(_LOWER_HEX_64.fullmatch(item) is None for item in value):
            raise ValueError("frontier_key_invalid")
        if value != tuple(sorted(value)) or len(value) != len(set(value)):
            raise ValueError("frontier_keys_must_be_sorted_unique")
        return value

    @model_validator(mode="after")
    def _materialized_and_canonical(self) -> MaterializedCorrelationFrontier:
        if self.roots_complete >= self.roots_total:
            raise ValueError("resumable_frontier_must_be_incomplete")
        if self.work_used > self.work_budget:
            raise ValueError("work_used_exceeds_budget")
        if self.partition_cursors != tuple(sorted(self.partition_cursors, key=_cursor_sort_key)):
            raise ValueError("partition_cursors_must_be_sorted")
        cursor_keys = tuple(_cursor_sort_key(item) for item in self.partition_cursors)
        if len(cursor_keys) != len(set(cursor_keys)):
            raise ValueError("partition_cursors_must_be_unique")
        if self.pending_work_items != tuple(sorted(self.pending_work_items, key=_work_sort_key)):
            raise ValueError("pending_work_items_must_be_sorted")
        work_keys = tuple(_work_sort_key(item) for item in self.pending_work_items)
        if len(work_keys) != len(set(work_keys)):
            raise ValueError("pending_work_items_must_be_unique")
        sequences = tuple(item.stable_sequence for item in self.pending_work_items)
        if len(sequences) != len(set(sequences)):
            raise ValueError("pending_stable_sequences_must_be_unique")
        if any(sequence >= self.next_stable_sequence for sequence in sequences):
            raise ValueError("next_stable_sequence_must_follow_pending")
        if self.remaining_lower_bound < len(self.pending_work_items):
            raise ValueError("remaining_lower_bound_understates_materialized_frontier")
        return self


@dataclass(frozen=True, slots=True)
class ResumeCodecLimits:
    encoded_bytes: int = RESUME_CHECKPOINT_HARD_MAX_BYTES
    partition_cursors: int = RESUME_CHECKPOINT_HARD_MAX_PARTITIONS
    pending_work_items: int = RESUME_CHECKPOINT_HARD_MAX_PENDING_ITEMS
    processed_keys: int = RESUME_CHECKPOINT_HARD_MAX_PROCESSED_KEYS
    emitted_edge_keys: int = RESUME_CHECKPOINT_HARD_MAX_EMITTED_KEYS
    work_units: int = RESUME_CHECKPOINT_HARD_MAX_WORK_UNITS

    def __post_init__(self) -> None:
        bounds = (
            ("encoded_bytes", self.encoded_bytes, RESUME_CHECKPOINT_HARD_MAX_BYTES),
            ("partition_cursors", self.partition_cursors, RESUME_CHECKPOINT_HARD_MAX_PARTITIONS),
            ("pending_work_items", self.pending_work_items, RESUME_CHECKPOINT_HARD_MAX_PENDING_ITEMS),
            ("processed_keys", self.processed_keys, RESUME_CHECKPOINT_HARD_MAX_PROCESSED_KEYS),
            ("emitted_edge_keys", self.emitted_edge_keys, RESUME_CHECKPOINT_HARD_MAX_EMITTED_KEYS),
            ("work_units", self.work_units, RESUME_CHECKPOINT_HARD_MAX_WORK_UNITS),
        )
        for name, value, maximum in bounds:
            if type(value) is not int or not 1 <= value <= maximum:
                raise ValueError(f"{name}_limit_invalid")


class PersistedResumeLimitsV1(_ClosedResumeModel):
    encoded_bytes: StrictInt = Field(ge=1, le=RESUME_CHECKPOINT_HARD_MAX_BYTES)
    partition_cursors: StrictInt = Field(ge=1, le=RESUME_CHECKPOINT_HARD_MAX_PARTITIONS)
    pending_work_items: StrictInt = Field(ge=1, le=RESUME_CHECKPOINT_HARD_MAX_PENDING_ITEMS)
    processed_keys: StrictInt = Field(ge=1, le=RESUME_CHECKPOINT_HARD_MAX_PROCESSED_KEYS)
    emitted_edge_keys: StrictInt = Field(ge=1, le=RESUME_CHECKPOINT_HARD_MAX_EMITTED_KEYS)
    work_units: StrictInt = Field(ge=1, le=RESUME_CHECKPOINT_HARD_MAX_WORK_UNITS)

    @classmethod
    def from_limits(cls, limits: ResumeCodecLimits) -> PersistedResumeLimitsV1:
        return cls(
            encoded_bytes=limits.encoded_bytes,
            partition_cursors=limits.partition_cursors,
            pending_work_items=limits.pending_work_items,
            processed_keys=limits.processed_keys,
            emitted_edge_keys=limits.emitted_edge_keys,
            work_units=limits.work_units,
        )


@dataclass(frozen=True, slots=True)
class ResumeCheckpointKey:
    key_id: str
    material: bytes = field(repr=False)

    def __post_init__(self) -> None:
        if type(self.key_id) is not str or _KEY_ID.fullmatch(self.key_id) is None:
            raise ValueError("resume_checkpoint_key_id_invalid")
        if type(self.material) is not bytes or len(self.material) != RESUME_CHECKPOINT_KEY_BYTES:
            raise ValueError("resume_checkpoint_key_material_invalid")


@dataclass(frozen=True, slots=True)
class ResumeCheckpointKeyring:
    active_key_id: str
    keys: tuple[ResumeCheckpointKey, ...] = field(repr=False)

    def __post_init__(self) -> None:
        if type(self.active_key_id) is not str or _KEY_ID.fullmatch(self.active_key_id) is None:
            raise ValueError("resume_checkpoint_active_key_id_invalid")
        if not self.keys or any(type(item) is not ResumeCheckpointKey for item in self.keys):
            raise ValueError("resume_checkpoint_keys_invalid")
        ids = tuple(item.key_id for item in self.keys)
        if ids != tuple(sorted(ids)) or len(ids) != len(set(ids)):
            raise ValueError("resume_checkpoint_keys_must_be_sorted_unique")
        if self.active_key_id not in ids:
            raise ValueError("resume_checkpoint_active_key_missing")

    def key_for(self, key_id: str) -> ResumeCheckpointKey | None:
        return next((item for item in self.keys if item.key_id == key_id), None)


def _contains_string(value: object, expected: str) -> bool:
    if isinstance(value, Mapping):
        return any(_contains_string(item, expected) for item in value.values())
    if isinstance(value, (list, tuple)):
        return any(_contains_string(item, expected) for item in value)
    return type(value) is str and hmac.compare_digest(value, expected)


@dataclass(frozen=True, slots=True)
class ResumeAuthorityContext:
    """Verified PF-STATE/SEMANTIC/IDENTITY/PROJECTION inputs, never serialized directly."""

    canonical_record: CanonicalFindingRecordV3 = field(repr=False)
    identity_verification: IdentityVerificationResult = field(repr=False)
    projection_result: ProjectionBatchResult = field(repr=False)
    _construction_token: object = field(repr=False, compare=False)

    def __post_init__(self) -> None:
        if self._construction_token is not _AUTHORITY_CONTEXT_TOKEN:
            raise ValueError("resume_authority_context_factory_required")
        if type(self.canonical_record) is not CanonicalFindingRecordV3:
            raise TypeError("canonical_record_must_be_projection_v3")
        self.canonical_record.__post_init__()
        if type(self.canonical_record.decision_state) is not DecisionState:
            raise TypeError("decision_state_must_be_pf_state")
        DecisionState.model_validate(self.canonical_record.decision_state)
        if type(self.canonical_record.occurrence_identity) is not SargOccurrenceIdentity:
            raise TypeError("occurrence_identity_must_be_pf_semantic")
        self.canonical_record.occurrence_identity.__post_init__()

        verification = self.identity_verification
        if type(verification) is not IdentityVerificationResult or not verification.verified:
            raise ValueError("identity_verification_required")
        authority = verification.authority
        if authority is None or not hmac.compare_digest(
            authority.report_id, self.canonical_record.report_id
        ):
            raise ValueError("identity_report_mismatch")
        authority_payload = authority.model_dump(mode="json")
        if not _contains_string(authority_payload, self.canonical_record.finding_id):
            raise ValueError("identity_finding_mismatch")

        result = self.projection_result
        if (
            not isinstance(result, ProjectionBatchResult)
            or result.status is not ProjectionBatchStatus.AVAILABLE
            or tuple(item.channel for item in result.projections) != ALL_PROJECTION_CHANNELS
        ):
            raise ValueError("complete_projection_result_required")
        semantic_tuple = ProjectionSemanticTuple.from_record(self.canonical_record)
        binding_digests: set[str] = set()
        for projection in result.projections:
            if projection.payload.semantic_tuple != semantic_tuple:
                raise ValueError("projection_semantic_tuple_mismatch")
            if projection.decision_binding.policy_revision != self.canonical_record.policy_revision:
                raise ValueError("projection_policy_revision_mismatch")
            if not hmac.compare_digest(
                projection.decision_binding.proof_digest, self.canonical_record.proof_digest
            ):
                raise ValueError("projection_proof_digest_mismatch")
            binding_digests.add(projection.decision_binding.binding_digest)
        if len(binding_digests) != 1:
            raise ValueError("projection_binding_mismatch")


def build_resume_authority_context(
    canonical_record: CanonicalFindingRecordV3,
    identity_verification: IdentityVerificationResult,
    projection_result: ProjectionBatchResult,
    *,
    projection_key: ProjectionBindingKey,
) -> ResumeAuthorityContext:
    """Verify the PF-PROJECTION MAC with an ephemeral key, then discard the key."""
    if type(canonical_record) is not CanonicalFindingRecordV3:
        raise TypeError("canonical_record_must_be_projection_v3")
    if type(projection_result) is not ProjectionBatchResult:
        raise TypeError("projection_result_must_be_typed")
    if type(projection_key) is not ProjectionBindingKey:
        raise TypeError("projection_key_must_be_typed")
    canonical_record.__post_init__()
    if (
        projection_result.status is not ProjectionBatchStatus.AVAILABLE
        or tuple(item.channel for item in projection_result.projections) != ALL_PROJECTION_CHANNELS
    ):
        raise ValueError("complete_projection_result_required")
    semantic_tuple = ProjectionSemanticTuple.from_record(canonical_record)
    ordinals = {item.payload.secret_group_ordinal for item in projection_result.projections}
    if len(ordinals) != 1:
        raise ValueError("projection_ordinal_mismatch")
    expected_digest = projection_binding_digest(
        canonical_record,
        semantic_tuple=semantic_tuple,
        secret_group_ordinal=next(iter(ordinals)),
        key=projection_key,
    )
    if any(
        not hmac.compare_digest(item.decision_binding.binding_digest, expected_digest)
        for item in projection_result.projections
    ):
        raise ValueError("projection_binding_mac_mismatch")
    return ResumeAuthorityContext(
        canonical_record=canonical_record,
        identity_verification=identity_verification,
        projection_result=projection_result,
        _construction_token=_AUTHORITY_CONTEXT_TOKEN,
    )


@dataclass(frozen=True, slots=True)
class ResumeCheckpointBinding:
    report_id: str
    report_revision: str
    algorithm_revision: str
    policy_digest: str
    source_set_hash: str
    checkpoint_sequence: int
    authority_context: ResumeAuthorityContext = field(repr=False)
    limits: ResumeCodecLimits = field(default_factory=ResumeCodecLimits)

    def __post_init__(self) -> None:
        text_fields = (
            ("report_id", self.report_id, 256),
            ("report_revision", self.report_revision, 256),
        )
        for name, value, maximum in text_fields:
            if type(value) is not str or not value or len(value) > maximum or _has_surrogate(value):
                raise ValueError(f"{name}_invalid")
        if type(self.algorithm_revision) is not str or _CODE.fullmatch(self.algorithm_revision) is None:
            raise ValueError("algorithm_revision_invalid")
        if type(self.policy_digest) is not str or _LOWER_HEX_64.fullmatch(self.policy_digest) is None:
            raise ValueError("policy_digest_invalid")
        if type(self.source_set_hash) is not str or _LOWER_HEX_64.fullmatch(self.source_set_hash) is None:
            raise ValueError("source_set_hash_invalid")
        if (
            type(self.checkpoint_sequence) is not int
            or not 1 <= self.checkpoint_sequence <= _MAX_IJSON_INTEGER
        ):
            raise ValueError("checkpoint_sequence_invalid")
        if type(self.authority_context) is not ResumeAuthorityContext:
            raise TypeError("authority_context_must_be_typed")
        self.authority_context.__post_init__()
        record = self.authority_context.canonical_record
        if not hmac.compare_digest(self.report_id, record.report_id):
            raise ValueError("binding_report_mismatch")
        if not hmac.compare_digest(self.report_revision, record.report_revision):
            raise ValueError("binding_report_revision_mismatch")
        if type(self.limits) is not ResumeCodecLimits:
            raise TypeError("limits_must_be_typed")
        self.limits.__post_init__()


class ResumeCheckpointV1(_ClosedResumeModel):
    version: Literal[1] = 1
    schema_revision: Literal["resume-checkpoint-v1"] = RESUME_CHECKPOINT_SCHEMA_REVISION
    canonicalization: Literal["canonical-ijson-v1"] = RESUME_CHECKPOINT_CANONICALIZATION
    mac_algorithm: Literal["hmac-sha256"] = RESUME_CHECKPOINT_MAC_ALGORITHM
    report_id: StrictStr = Field(min_length=1, max_length=256)
    report_revision: StrictStr = Field(min_length=1, max_length=256)
    algorithm_revision: StrictStr = Field(pattern=r"^[a-z0-9][a-z0-9._-]{0,63}$")
    policy_digest: StrictStr = Field(pattern=r"^[0-9a-f]{64}$")
    source_set_hash: StrictStr = Field(pattern=r"^[0-9a-f]{64}$")
    checkpoint_sequence: StrictInt = Field(ge=1, le=_MAX_IJSON_INTEGER)
    checkpoint_id: StrictStr = Field(pattern=r"^[0-9a-f]{64}$")
    previous_checkpoint_digest: StrictStr | None = Field(
        default=None, pattern=r"^[0-9a-f]{64}$"
    )
    authority_binding_digest: StrictStr = Field(pattern=r"^[0-9a-f]{64}$")
    state_digest: StrictStr = Field(pattern=r"^[0-9a-f]{64}$")
    key_id: StrictStr = Field(pattern=r"^[a-z0-9][a-z0-9._-]{0,63}$")
    limits: PersistedResumeLimitsV1
    frontier: MaterializedCorrelationFrontier
    checkpoint_mac: StrictStr = Field(pattern=r"^[0-9a-f]{64}$")

    @model_validator(mode="after")
    def _sequence_chain_shape(self) -> ResumeCheckpointV1:
        if self.checkpoint_sequence == 1 and self.previous_checkpoint_digest is not None:
            raise ValueError("first_checkpoint_cannot_have_previous")
        if self.checkpoint_sequence > 1 and self.previous_checkpoint_digest is None:
            raise ValueError("later_checkpoint_requires_previous")
        return self


class ResumeVerificationStatus(str, Enum):
    VERIFIED = "verified"
    FAILED_CLOSED = "failed_closed"


@dataclass(frozen=True, slots=True)
class ResumeVerificationResult:
    status: ResumeVerificationStatus
    checkpoint: ResumeCheckpointV1 | None
    failure_reason: ResumeFailureReason | None
    completeness_issues: tuple[str, ...]
    storage_submission_allowed: bool
    durable_acknowledgement_allowed: Literal[False] = False
    canonical_record_retained: Literal[True] = True
    canonical_payload: bytes = field(default=b"", repr=False)

    def __post_init__(self) -> None:
        if self.status is ResumeVerificationStatus.VERIFIED:
            if (
                type(self.checkpoint) is not ResumeCheckpointV1
                or self.failure_reason is not None
                or self.completeness_issues
                or not self.storage_submission_allowed
                or not self.canonical_payload
            ):
                raise ValueError("verified_resume_result_inconsistent")
        elif (
            self.status is not ResumeVerificationStatus.FAILED_CLOSED
            or self.checkpoint is not None
            or self.failure_reason is None
            or self.completeness_issues != (RESUME_CHECKPOINT_COMPLETENESS_ISSUE,)
            or self.storage_submission_allowed
            or self.canonical_payload
        ):
            raise ValueError("failed_resume_result_inconsistent")

    @property
    def verified(self) -> bool:
        return self.status is ResumeVerificationStatus.VERIFIED

    @property
    def resumable(self) -> bool:
        return self.verified


class ResumeIssuanceStatus(str, Enum):
    ISSUED = "issued"
    FAILED_CLOSED = "failed_closed"


@dataclass(frozen=True, slots=True)
class ResumeIssuanceResult:
    status: ResumeIssuanceStatus
    verification: ResumeVerificationResult
    encoded_payload: bytes = field(default=b"", repr=False)

    def __post_init__(self) -> None:
        if self.status is ResumeIssuanceStatus.ISSUED:
            if not self.verification.verified or self.encoded_payload != self.verification.canonical_payload:
                raise ValueError("issued_resume_result_inconsistent")
        elif (
            self.status is not ResumeIssuanceStatus.FAILED_CLOSED
            or self.verification.verified
            or self.encoded_payload
        ):
            raise ValueError("failed_resume_issuance_inconsistent")


class ResumeAvailabilitySummary(_ClosedResumeModel):
    resumable: StrictBool
    checkpoint_sequence: StrictInt | None = Field(default=None, ge=1)
    roots_complete: StrictInt | None = Field(default=None, ge=0)
    frontier_count: StrictInt = Field(ge=0)
    remaining_lower_bound: StrictInt = Field(ge=0)
    algorithm_revision: StrictStr | None = Field(default=None, max_length=64)
    unavailable_reason: Literal["resume_checkpoint_unavailable"] | None = None

    @model_validator(mode="after")
    def _closed_summary(self) -> ResumeAvailabilitySummary:
        if self.resumable:
            if (
                self.checkpoint_sequence is None
                or self.roots_complete is None
                or self.frontier_count < 1
                or self.remaining_lower_bound < self.frontier_count
                or self.algorithm_revision is None
                or self.unavailable_reason is not None
            ):
                raise ValueError("resumable_summary_inconsistent")
        elif (
            self.checkpoint_sequence is not None
            or self.roots_complete is not None
            or self.frontier_count != 0
            or self.remaining_lower_bound != 0
            or self.algorithm_revision is not None
            or self.unavailable_reason != RESUME_CHECKPOINT_UNAVAILABLE_REASON
        ):
            raise ValueError("unavailable_summary_inconsistent")
        return self


def _has_surrogate(value: str) -> bool:
    return any(0xD800 <= ord(character) <= 0xDFFF for character in value)


def _canonical_compatible(value: object) -> object:
    if value is None or type(value) in {bool, str}:
        if type(value) is str and _has_surrogate(value):
            raise ValueError("canonical_string_contains_surrogate")
        return value
    if type(value) is int:
        if not -_MAX_IJSON_INTEGER <= value <= _MAX_IJSON_INTEGER:
            raise ValueError("canonical_integer_out_of_range")
        return value
    if isinstance(value, Mapping):
        normalized: dict[str, object] = {}
        for key, child in value.items():
            if type(key) is not str or _has_surrogate(key):
                raise ValueError("canonical_object_key_invalid")
            normalized[key] = _canonical_compatible(child)
        return normalized
    if isinstance(value, (list, tuple)):
        return [_canonical_compatible(child) for child in value]
    raise TypeError("canonical_value_type_invalid")


def _canonical_json_bytes(value: object) -> bytes:
    normalized = _canonical_compatible(value)
    return json.dumps(
        normalized,
        allow_nan=False,
        ensure_ascii=False,
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8")


def _reject_json_constant(value: str) -> NoReturn:
    raise ValueError(f"non_finite_json_number:{value}")


def _reject_duplicate_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate_json_key")
        result[key] = value
    return result


def _parse_json(payload: bytes) -> object:
    text = payload.decode("utf-8", errors="strict")
    return json.loads(
        text,
        object_pairs_hook=_reject_duplicate_pairs,
        parse_constant=_reject_json_constant,
    )


def _contains_forbidden_field(value: object) -> bool:
    if isinstance(value, Mapping):
        for name, child in value.items():
            if type(name) is not str or name.casefold() in FORBIDDEN_CHECKPOINT_FIELD_NAMES:
                return True
            if _contains_forbidden_field(child):
                return True
    elif isinstance(value, (list, tuple)):
        return any(_contains_forbidden_field(child) for child in value)
    return False


def _hash_domain(domain: bytes, payload: bytes) -> str:
    return hashlib.sha256(domain + len(payload).to_bytes(8, "big") + payload).hexdigest()


def _derived_key(key: ResumeCheckpointKey) -> bytes:
    return hmac.new(key.material, _DERIVE_DOMAIN, hashlib.sha256).digest()


def _hmac_checkpoint(unsigned_payload: bytes, key: ResumeCheckpointKey) -> str:
    message = _MAC_DOMAIN + len(unsigned_payload).to_bytes(8, "big") + unsigned_payload
    return hmac.new(_derived_key(key), message, hashlib.sha256).hexdigest()


def _frontier_payload(frontier: MaterializedCorrelationFrontier) -> dict[str, Any]:
    return frontier.model_dump(mode="json")


def _state_digest(frontier: MaterializedCorrelationFrontier) -> str:
    return _hash_domain(_STATE_DOMAIN, _canonical_json_bytes(_frontier_payload(frontier)))


def _authority_binding_material(context: ResumeAuthorityContext) -> dict[str, Any]:
    record = context.canonical_record
    identity_authority = context.identity_verification.authority
    if identity_authority is None:  # guarded by ResumeAuthorityContext
        raise ValueError("verified_identity_authority_missing")
    projection = context.projection_result.projections[0]
    return {
        "report_id": record.report_id,
        "report_revision": record.report_revision,
        "finding_id": record.finding_id,
        "decision_id": record.decision_id,
        "policy_revision": record.policy_revision,
        "proof_digest": record.proof_digest,
        "decision_state": record.decision_state.model_dump(mode="json"),
        "semantic_occurrence": {
            "file_hash": record.occurrence_identity.file_hash,
            "source_start": record.occurrence_identity.source_start,
            "source_end": record.occurrence_identity.source_end,
            "subject_sha256": record.occurrence_identity.subject_sha256,
        },
        "identity_authority_digest": secret_identity_authority_digest(identity_authority),
        "projection_binding_digest": projection.decision_binding.binding_digest,
        "projection_semantic_tuple": projection.payload.semantic_tuple.model_dump(mode="json"),
    }


def resume_authority_binding_digest(context: ResumeAuthorityContext) -> str:
    """Return a one-way binding; none of its private inputs are checkpoint fields."""
    if type(context) is not ResumeAuthorityContext:
        raise TypeError("authority_context_must_be_typed")
    context.__post_init__()
    return _hash_domain(
        _AUTHORITY_DOMAIN,
        _canonical_json_bytes(_authority_binding_material(context)),
    )


def _persisted_limits(limits: ResumeCodecLimits) -> PersistedResumeLimitsV1:
    return PersistedResumeLimitsV1.from_limits(limits)


def _unsigned_checkpoint_payload(checkpoint: ResumeCheckpointV1) -> dict[str, Any]:
    payload = checkpoint.model_dump(mode="json")
    del payload["checkpoint_mac"]
    return payload


def _checkpoint_id_material(
    binding: ResumeCheckpointBinding,
    *,
    authority_digest: str,
    state_digest: str,
    previous_checkpoint_digest: str | None,
) -> dict[str, Any]:
    return {
        "report_id": binding.report_id,
        "report_revision": binding.report_revision,
        "algorithm_revision": binding.algorithm_revision,
        "policy_digest": binding.policy_digest,
        "source_set_hash": binding.source_set_hash,
        "checkpoint_sequence": binding.checkpoint_sequence,
        "previous_checkpoint_digest": previous_checkpoint_digest,
        "authority_binding_digest": authority_digest,
        "state_digest": state_digest,
    }


def _checkpoint_identifier(
    binding: ResumeCheckpointBinding,
    *,
    authority_digest: str,
    state_digest: str,
    previous_checkpoint_digest: str | None,
) -> str:
    return _hash_domain(
        _ID_DOMAIN,
        _canonical_json_bytes(
            _checkpoint_id_material(
                binding,
                authority_digest=authority_digest,
                state_digest=state_digest,
                previous_checkpoint_digest=previous_checkpoint_digest,
            )
        ),
    )


def _failed(reason: ResumeFailureReason) -> ResumeVerificationResult:
    return ResumeVerificationResult(
        status=ResumeVerificationStatus.FAILED_CLOSED,
        checkpoint=None,
        failure_reason=reason,
        completeness_issues=(RESUME_CHECKPOINT_COMPLETENESS_ISSUE,),
        storage_submission_allowed=False,
    )


def _issue_failed(reason: ResumeFailureReason) -> ResumeIssuanceResult:
    return ResumeIssuanceResult(
        status=ResumeIssuanceStatus.FAILED_CLOSED,
        verification=_failed(reason),
    )


def _frontier_failure(
    frontier: MaterializedCorrelationFrontier,
    limits: ResumeCodecLimits,
) -> ResumeFailureReason | None:
    if frontier.work_budget > limits.work_units or frontier.work_used > limits.work_units:
        return ResumeFailureReason.WORK_CAP_EXCEEDED
    if (
        len(frontier.partition_cursors) > limits.partition_cursors
        or len(frontier.pending_work_items) > limits.pending_work_items
        or len(frontier.processed_key_set) > limits.processed_keys
        or len(frontier.emitted_edge_key_set) > limits.emitted_edge_keys
    ):
        return ResumeFailureReason.FRONTIER_CAP_EXCEEDED
    return None


def _verified_previous_checkpoint(
    binding: ResumeCheckpointBinding,
    verified_previous: ResumeVerificationResult | None,
) -> tuple[ResumeCheckpointV1 | None, ResumeFailureReason | None]:
    if binding.checkpoint_sequence == 1:
        if verified_previous is not None:
            return None, ResumeFailureReason.CHAIN_MISMATCH
        return None, None
    if verified_previous is None or not verified_previous.verified:
        return None, ResumeFailureReason.CHAIN_REQUIRED
    previous = verified_previous.checkpoint
    if previous is None:
        return None, ResumeFailureReason.CHAIN_REQUIRED
    if (
        previous.checkpoint_sequence + 1 != binding.checkpoint_sequence
        or not hmac.compare_digest(previous.report_id, binding.report_id)
        or not hmac.compare_digest(previous.report_revision, binding.report_revision)
        or not hmac.compare_digest(previous.algorithm_revision, binding.algorithm_revision)
        or not hmac.compare_digest(previous.policy_digest, binding.policy_digest)
        or not hmac.compare_digest(previous.source_set_hash, binding.source_set_hash)
    ):
        return None, ResumeFailureReason.CHAIN_MISMATCH
    return previous, None


def issue_resume_checkpoint(
    binding: ResumeCheckpointBinding,
    frontier: MaterializedCorrelationFrontier,
    keyring: ResumeCheckpointKeyring,
    *,
    verified_previous: ResumeVerificationResult | None = None,
) -> ResumeIssuanceResult:
    """Issue deterministic canonical bytes, or no bytes at all on any cap/binding failure."""
    if type(binding) is not ResumeCheckpointBinding:
        raise TypeError("binding_must_be_resume_checkpoint_binding")
    if type(frontier) is not MaterializedCorrelationFrontier:
        return _issue_failed(ResumeFailureReason.MALFORMED_CHECKPOINT)
    if type(keyring) is not ResumeCheckpointKeyring:
        raise TypeError("keyring_must_be_resume_checkpoint_keyring")
    try:
        binding.__post_init__()
        frontier = MaterializedCorrelationFrontier.model_validate(frontier)
    except (TypeError, ValueError, ValidationError):
        return _issue_failed(ResumeFailureReason.AUTHORITY_BINDING_MISMATCH)
    frontier_failure = _frontier_failure(frontier, binding.limits)
    if frontier_failure is not None:
        return _issue_failed(frontier_failure)
    previous, chain_failure = _verified_previous_checkpoint(binding, verified_previous)
    if chain_failure is not None:
        return _issue_failed(chain_failure)
    previous_digest = (
        _hash_domain(_CHAIN_DOMAIN, verified_previous.canonical_payload)
        if previous is not None and verified_previous is not None
        else None
    )
    authority_digest = resume_authority_binding_digest(binding.authority_context)
    state_digest = _state_digest(frontier)
    checkpoint_id = _checkpoint_identifier(
        binding,
        authority_digest=authority_digest,
        state_digest=state_digest,
        previous_checkpoint_digest=previous_digest,
    )
    key = keyring.key_for(keyring.active_key_id)
    if key is None:  # guarded by the keyring constructor
        return _issue_failed(ResumeFailureReason.KEY_NOT_ALLOWED)
    base: dict[str, Any] = {
        "version": 1,
        "schema_revision": RESUME_CHECKPOINT_SCHEMA_REVISION,
        "canonicalization": RESUME_CHECKPOINT_CANONICALIZATION,
        "mac_algorithm": RESUME_CHECKPOINT_MAC_ALGORITHM,
        "report_id": binding.report_id,
        "report_revision": binding.report_revision,
        "algorithm_revision": binding.algorithm_revision,
        "policy_digest": binding.policy_digest,
        "source_set_hash": binding.source_set_hash,
        "checkpoint_sequence": binding.checkpoint_sequence,
        "checkpoint_id": checkpoint_id,
        "previous_checkpoint_digest": previous_digest,
        "authority_binding_digest": authority_digest,
        "state_digest": state_digest,
        "key_id": key.key_id,
        "limits": _persisted_limits(binding.limits).model_dump(mode="json"),
        "frontier": _frontier_payload(frontier),
    }
    unsigned = _canonical_json_bytes(base)
    checkpoint = ResumeCheckpointV1.model_validate_json(
        _canonical_json_bytes({**base, "checkpoint_mac": _hmac_checkpoint(unsigned, key)})
    )
    encoded = _canonical_json_bytes(checkpoint.model_dump(mode="json"))
    if len(encoded) > binding.limits.encoded_bytes:
        return _issue_failed(ResumeFailureReason.SIZE_CAP_EXCEEDED)
    verification = verify_encoded_resume_checkpoint(
        encoded,
        binding,
        keyring,
        verified_previous=verified_previous,
    )
    if not verification.verified:
        return ResumeIssuanceResult(
            status=ResumeIssuanceStatus.FAILED_CLOSED,
            verification=verification,
        )
    return ResumeIssuanceResult(
        status=ResumeIssuanceStatus.ISSUED,
        verification=verification,
        encoded_payload=encoded,
    )


def verify_encoded_resume_checkpoint(
    payload: bytes,
    binding: ResumeCheckpointBinding,
    keyring: ResumeCheckpointKeyring,
    *,
    verified_previous: ResumeVerificationResult | None = None,
) -> ResumeVerificationResult:
    """Verify bounds before parse, canonical bytes, exact bindings, state, chain, and MAC."""
    if type(binding) is not ResumeCheckpointBinding:
        raise TypeError("binding_must_be_resume_checkpoint_binding")
    if type(keyring) is not ResumeCheckpointKeyring:
        raise TypeError("keyring_must_be_resume_checkpoint_keyring")
    if type(payload) is not bytes:
        return _failed(ResumeFailureReason.MALFORMED_CHECKPOINT)
    if len(payload) > binding.limits.encoded_bytes:
        return _failed(ResumeFailureReason.OVERSIZED_PAYLOAD)
    if not payload:
        return _failed(ResumeFailureReason.PARTIAL_WRITE)
    try:
        parsed = _parse_json(payload)
    except (UnicodeError, json.JSONDecodeError, TypeError, ValueError):
        reason = (
            ResumeFailureReason.PARTIAL_WRITE
            if not payload.rstrip().endswith(b"}")
            else ResumeFailureReason.MALFORMED_CHECKPOINT
        )
        return _failed(reason)
    if _contains_forbidden_field(parsed):
        return _failed(ResumeFailureReason.FORBIDDEN_FIELD)
    try:
        checkpoint = ResumeCheckpointV1.model_validate_json(payload)
        canonical = _canonical_json_bytes(checkpoint.model_dump(mode="json"))
    except (TypeError, ValueError, ValidationError):
        return _failed(ResumeFailureReason.MALFORMED_CHECKPOINT)
    if canonical != payload:
        return _failed(ResumeFailureReason.NON_CANONICAL_PAYLOAD)

    expected_limits = _persisted_limits(binding.limits)
    if checkpoint.limits != expected_limits:
        return _failed(ResumeFailureReason.LIMITS_MISMATCH)
    if not hmac.compare_digest(checkpoint.report_id, binding.report_id):
        return _failed(ResumeFailureReason.WRONG_REPORT)
    if not hmac.compare_digest(checkpoint.report_revision, binding.report_revision):
        return _failed(ResumeFailureReason.WRONG_REPORT_REVISION)
    if not hmac.compare_digest(checkpoint.algorithm_revision, binding.algorithm_revision):
        return _failed(ResumeFailureReason.WRONG_ALGORITHM_REVISION)
    if not hmac.compare_digest(checkpoint.policy_digest, binding.policy_digest):
        return _failed(ResumeFailureReason.WRONG_POLICY_DIGEST)
    if not hmac.compare_digest(checkpoint.source_set_hash, binding.source_set_hash):
        return _failed(ResumeFailureReason.WRONG_SOURCE_SET)
    if checkpoint.checkpoint_sequence != binding.checkpoint_sequence:
        return _failed(ResumeFailureReason.WRONG_SEQUENCE)

    frontier_failure = _frontier_failure(checkpoint.frontier, binding.limits)
    if frontier_failure is not None:
        return _failed(frontier_failure)
    expected_state_digest = _state_digest(checkpoint.frontier)
    if not hmac.compare_digest(checkpoint.state_digest, expected_state_digest):
        return _failed(ResumeFailureReason.STATE_DIGEST_MISMATCH)
    try:
        expected_authority_digest = resume_authority_binding_digest(binding.authority_context)
    except (TypeError, ValueError, ValidationError):
        return _failed(ResumeFailureReason.AUTHORITY_BINDING_MISMATCH)
    if not hmac.compare_digest(checkpoint.authority_binding_digest, expected_authority_digest):
        return _failed(ResumeFailureReason.AUTHORITY_BINDING_MISMATCH)
    expected_id = _checkpoint_identifier(
        binding,
        authority_digest=expected_authority_digest,
        state_digest=expected_state_digest,
        previous_checkpoint_digest=checkpoint.previous_checkpoint_digest,
    )
    if not hmac.compare_digest(checkpoint.checkpoint_id, expected_id):
        return _failed(ResumeFailureReason.CHECKPOINT_ID_MISMATCH)

    key = keyring.key_for(checkpoint.key_id)
    if key is None:
        return _failed(ResumeFailureReason.KEY_NOT_ALLOWED)
    unsigned = _canonical_json_bytes(_unsigned_checkpoint_payload(checkpoint))
    expected_mac = _hmac_checkpoint(unsigned, key)
    if not hmac.compare_digest(checkpoint.checkpoint_mac, expected_mac):
        return _failed(ResumeFailureReason.MAC_OR_KEY_MISMATCH)

    previous, chain_failure = _verified_previous_checkpoint(binding, verified_previous)
    if chain_failure is not None:
        return _failed(chain_failure)
    expected_previous_digest = (
        _hash_domain(_CHAIN_DOMAIN, verified_previous.canonical_payload)
        if previous is not None and verified_previous is not None
        else None
    )
    if checkpoint.previous_checkpoint_digest != expected_previous_digest:
        return _failed(ResumeFailureReason.CHAIN_MISMATCH)
    return ResumeVerificationResult(
        status=ResumeVerificationStatus.VERIFIED,
        checkpoint=checkpoint,
        failure_reason=None,
        completeness_issues=(),
        storage_submission_allowed=True,
        canonical_payload=canonical,
    )


def project_resume_availability(
    verification: ResumeVerificationResult,
) -> ResumeAvailabilitySummary:
    """Expose only the stable, aggregate public continuation summary."""
    if type(verification) is not ResumeVerificationResult:
        raise TypeError("verification_must_be_resume_result")
    if not verification.verified or verification.checkpoint is None:
        return ResumeAvailabilitySummary(
            resumable=False,
            frontier_count=0,
            remaining_lower_bound=0,
            unavailable_reason=RESUME_CHECKPOINT_UNAVAILABLE_REASON,
        )
    checkpoint = verification.checkpoint
    return ResumeAvailabilitySummary(
        resumable=True,
        checkpoint_sequence=checkpoint.checkpoint_sequence,
        roots_complete=checkpoint.frontier.roots_complete,
        frontier_count=len(checkpoint.frontier.pending_work_items),
        remaining_lower_bound=checkpoint.frontier.remaining_lower_bound,
        algorithm_revision=checkpoint.algorithm_revision,
        unavailable_reason=None,
    )


def checkpoint_wire_payload(checkpoint: ResumeCheckpointV1) -> dict[str, Any]:
    """Return the complete internal persistence payload; this is not a public report adapter."""
    if type(checkpoint) is not ResumeCheckpointV1:
        raise TypeError("checkpoint_must_be_resume_v1")
    return checkpoint.model_dump(mode="json")


def resume_checkpoint_chain_digest(verification: ResumeVerificationResult) -> str:
    if type(verification) is not ResumeVerificationResult or not verification.verified:
        raise ValueError("verified_resume_checkpoint_required")
    return _hash_domain(_CHAIN_DOMAIN, verification.canonical_payload)


__all__ = [
    "FORBIDDEN_CHECKPOINT_FIELD_NAMES",
    "RESUME_AUTHORITY_INVENTORY",
    "RESUME_CHECKPOINT_CANONICALIZATION",
    "RESUME_CHECKPOINT_COMPLETENESS_ISSUE",
    "RESUME_CHECKPOINT_HARD_MAX_BYTES",
    "RESUME_CHECKPOINT_MAC_ALGORITHM",
    "RESUME_CHECKPOINT_SCHEMA_REVISION",
    "RESUME_CHECKPOINT_UNAVAILABLE_REASON",
    "RESUME_FAILURE_CONTRACT",
    "FrontierPartitionCursor",
    "FrontierWorkItem",
    "FrontierWorkKind",
    "MaterializedCorrelationFrontier",
    "PersistedResumeLimitsV1",
    "ResumeAuthorityContext",
    "ResumeAuthorityFacet",
    "ResumeAuthorityInventoryItem",
    "ResumeAvailabilitySummary",
    "ResumeCheckpointBinding",
    "ResumeCheckpointKey",
    "ResumeCheckpointKeyring",
    "ResumeCheckpointV1",
    "ResumeCodecLimits",
    "ResumeFailureReason",
    "ResumeFailureRule",
    "ResumeIssuanceResult",
    "ResumeIssuanceStatus",
    "ResumeVerificationResult",
    "ResumeVerificationStatus",
    "build_resume_authority_context",
    "checkpoint_wire_payload",
    "issue_resume_checkpoint",
    "project_resume_availability",
    "resume_authority_binding_digest",
    "resume_checkpoint_chain_digest",
    "verify_encoded_resume_checkpoint",
]
