"""WP-07A request-local correlation frontier checkpoint/resume adapter.

The existing ``Correlator._emit_fair_edges`` remains the only candidate scheduler. This module
observes that scheduler's selected wave, materializes the remaining bounded state in the existing
PF-RESUME schema, and delegates authentication and persistence to caller-owned authorities.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from enum import Enum
from typing import Final, Literal

from pydantic import BaseModel, ConfigDict, Field, StrictBool, StrictInt, StrictStr, model_validator

from bundleInspector.core.checkpoint_schedule import (
    AdaptiveResumeCanaryMode,
    AdaptiveResumeCanaryStatus,
)
from bundleInspector.core.resume_checkpoint import (
    FrontierPartitionCursor,
    FrontierWorkItem,
    FrontierWorkKind,
    MaterializedCorrelationFrontier,
    ResumeAvailabilitySummary,
    ResumeCheckpointV1,
    ResumeIssuanceResult,
    ResumeIssuanceStatus,
    ResumeVerificationResult,
    project_resume_availability,
)
from bundleInspector.correlator.graph import CorrelationGraph, Correlator
from bundleInspector.storage.models import Edge

CORRELATION_FRONTIER_SCHEMA_REVISION: Final[
    Literal["correlation-frontier-resume-v1"]
] = "correlation-frontier-resume-v1"
CORRELATION_FRONTIER_TELEMETRY_REVISION: Final[
    Literal["correlation-frontier-resume-telemetry-v1"]
] = "correlation-frontier-resume-telemetry-v1"
CORRELATION_FRONTIER_WIRE_MAX_BYTES: Final = 65_536
CORRELATION_FRONTIER_MAX_PARTITIONS: Final = 256
CORRELATION_FRONTIER_MAX_CANDIDATES: Final = 4_096
CORRELATION_FRONTIER_MAX_MEMBERSHIPS: Final = 8_192
CORRELATION_FRONTIER_MAX_WORK_UNITS: Final = 1_000_000

_MAX_IJSON_INTEGER = (1 << 53) - 1
_HEX_64 = re.compile(r"^[0-9a-f]{64}$")
_CODE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")
_REF = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$")
_PARTITION_DOMAIN = b"bundleinspector/correlation-frontier-partition/v1\x00"

FORBIDDEN_CORRELATION_CONTINUATION_FIELDS: Final[frozenset[str]] = frozenset(
    {
        "raw_secret",
        "secret",
        "value_hash",
        "internal_group_token",
        "subject_digest",
        "subject_sha256",
        "partition_key",
        "root_key",
        "candidate_key",
        "processed_key_set",
        "emitted_edge_key_set",
        "pending_work_items",
        "checkpoint_mac",
        "key_id",
        "key_material",
        "canonical_payload",
        "edge_payload",
    }
)


class CorrelationFrontierReason(str, Enum):
    CANARY_OFF = "canary_off"
    ROLLBACK = "rollback"
    CONFORMANT_PARTIAL = "conformant_partial_frontier"
    CONFORMANT_COMPLETE = "conformant_frontier_empty"
    CHECKPOINT_UNAVAILABLE = "checkpoint_unavailable"
    CHECKPOINT_BINDING_CONFLICT = "checkpoint_binding_conflict"
    FRONTIER_CONFLICT = "materialized_frontier_conflict"
    WORK_BOUND_EXCEEDED = "bounded_work_unavailable"
    CHECKPOINT_ISSUANCE_UNAVAILABLE = "checkpoint_issuance_unavailable"
    CHECKPOINT_WRITE_UNAVAILABLE = "checkpoint_write_unavailable"
    PRODUCER_UNAVAILABLE = "frontier_producer_unavailable"


class _ClosedCorrelationModel(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, revalidate_instances="always")


class CorrelationSemanticSnapshotV1(_ClosedCorrelationModel):
    """Process-local semantic comparison only; it is never part of the public continuation."""

    schema_revision: Literal["correlation-semantic-snapshot-v1"] = (
        "correlation-semantic-snapshot-v1"
    )
    canonical_edge_key_set: tuple[StrictStr, ...] = Field(
        max_length=CORRELATION_FRONTIER_MAX_MEMBERSHIPS
    )
    cluster_membership_key_set: tuple[StrictStr, ...] = Field(
        max_length=CORRELATION_FRONTIER_MAX_MEMBERSHIPS
    )
    completed_passes: tuple[StrictStr, ...] = Field(max_length=256)

    @model_validator(mode="after")
    def _canonical_sets(self) -> CorrelationSemanticSnapshotV1:
        for name, values in (
            ("canonical_edge_key_set", self.canonical_edge_key_set),
            ("cluster_membership_key_set", self.cluster_membership_key_set),
        ):
            if any(_HEX_64.fullmatch(value) is None for value in values):
                raise ValueError(f"{name}_contains_invalid_digest")
            if values != tuple(sorted(values)) or len(values) != len(set(values)):
                raise ValueError(f"{name}_must_be_sorted_unique")
        if (
            any(_CODE.fullmatch(name) is None for name in self.completed_passes)
            or self.completed_passes != tuple(sorted(self.completed_passes))
            or len(self.completed_passes) != len(set(self.completed_passes))
        ):
            raise ValueError("completed_passes_must_be_canonical")
        return self


class CorrelationFrontierTelemetryV1(_ClosedCorrelationModel):
    schema_revision: Literal["correlation-frontier-resume-telemetry-v1"] = (
        CORRELATION_FRONTIER_TELEMETRY_REVISION
    )
    mode: AdaptiveResumeCanaryMode
    status: AdaptiveResumeCanaryStatus
    reason: CorrelationFrontierReason
    owner_ref: StrictStr = Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$")
    rollback_ref: StrictStr = Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$")
    evaluated_candidate_count: StrictInt = Field(default=0, ge=0, le=_MAX_IJSON_INTEGER)
    executed_candidate_count: StrictInt = Field(default=0, ge=0, le=_MAX_IJSON_INTEGER)
    new_edge_count: StrictInt = Field(default=0, ge=0, le=_MAX_IJSON_INTEGER)
    duplicate_edge_count: StrictInt = Field(default=0, ge=0, le=_MAX_IJSON_INTEGER)
    pending_candidate_count: StrictInt = Field(default=0, ge=0, le=_MAX_IJSON_INTEGER)
    roots_total: StrictInt = Field(default=0, ge=0, le=_MAX_IJSON_INTEGER)
    roots_complete: StrictInt = Field(default=0, ge=0, le=_MAX_IJSON_INTEGER)
    checkpoint_write_count: Literal[0, 1] = 0
    canary_activation_count: Literal[0, 1] = 0
    derived_output_count: Literal[0, 1] = 0
    resumable: StrictBool = False
    pass_complete: StrictBool = False
    use_legacy: StrictBool = True
    fabricated_complete_count: Literal[0] = 0
    fabricated_uncorrelated_count: Literal[0] = 0
    invalid_checkpoint_resumable_count: Literal[0] = 0
    duplicate_canonical_edge_output_count: Literal[0] = 0
    finding_membership_mutated: Literal[False] = False
    suppression_mutated: Literal[False] = False
    triage_mutated: Literal[False] = False
    report_payload_mutated: Literal[False] = False
    storage_authority_replaced: Literal[False] = False
    scheduler_replaced: Literal[False] = False
    runtime_join_performed: Literal[False] = False
    working_graph_discard_required: StrictBool = False
    rollback_available: Literal[True] = True

    @model_validator(mode="after")
    def _closed_state(self) -> CorrelationFrontierTelemetryV1:
        if self.executed_candidate_count != self.new_edge_count + self.duplicate_edge_count:
            raise ValueError("correlation_wave_counts_do_not_reconcile")
        if self.roots_complete > self.roots_total:
            raise ValueError("correlation_root_counts_do_not_reconcile")
        if self.status is AdaptiveResumeCanaryStatus.PARTIAL:
            if (
                self.reason is not CorrelationFrontierReason.CONFORMANT_PARTIAL
                or self.use_legacy
                or not self.resumable
                or self.pass_complete
                or self.pending_candidate_count < 1
                or self.checkpoint_write_count != 1
                or self.canary_activation_count != 1
                or self.derived_output_count != 1
            ):
                raise ValueError("partial_correlation_frontier_inconsistent")
        elif self.status is AdaptiveResumeCanaryStatus.ACTIVE:
            if (
                self.reason is not CorrelationFrontierReason.CONFORMANT_COMPLETE
                or self.use_legacy
                or self.resumable
                or not self.pass_complete
                or self.pending_candidate_count
                or self.checkpoint_write_count
                or self.canary_activation_count != 1
                or self.derived_output_count != 1
            ):
                raise ValueError("complete_correlation_frontier_inconsistent")
        elif self.status is AdaptiveResumeCanaryStatus.LEGACY:
            if (
                self.reason
                not in {
                    CorrelationFrontierReason.CANARY_OFF,
                    CorrelationFrontierReason.ROLLBACK,
                }
                or not self.use_legacy
            ):
                raise ValueError("legacy_correlation_frontier_inconsistent")
        elif (
            self.status
            not in {
                AdaptiveResumeCanaryStatus.CONFLICT,
                AdaptiveResumeCanaryStatus.UNAVAILABLE,
            }
            or not self.use_legacy
            or self.resumable
            or self.canary_activation_count
            or self.derived_output_count
        ):
            raise ValueError("closed_correlation_frontier_inconsistent")
        return self


@dataclass(frozen=True, slots=True)
class CorrelationFrontierResumeRequestV1:
    """Caller-owned working graph and authorities for one fair-scheduler quantum."""

    mode: AdaptiveResumeCanaryMode
    legacy_result: object = field(repr=False)
    legacy_snapshot: CorrelationSemanticSnapshotV1 = field(repr=False)
    correlator: Correlator = field(repr=False)
    working_graph: CorrelationGraph = field(repr=False)
    partitions: tuple[tuple[str, tuple[Edge, ...]], ...] = field(repr=False)
    pass_name: str
    work_kind: FrontierWorkKind
    cluster_memberships: tuple[tuple[str, tuple[str, ...]], ...] = field(repr=False)
    wave_limit: int
    work_budget: int
    report_id: str
    report_revision: str
    algorithm_revision: str
    policy_digest: str
    source_set_hash: str
    checkpoint_sequence: int
    checkpoint_issuer: Callable[
        [MaterializedCorrelationFrontier, ResumeVerificationResult | None],
        ResumeIssuanceResult,
    ] = field(repr=False)
    checkpoint_writer: Callable[[bytes], Awaitable[None]] = field(repr=False)
    owner_ref: str
    rollback_ref: str
    resume_verification: ResumeVerificationResult | None = field(default=None, repr=False)
    scope: Literal["caller_selected_correlation_frontier"] = (
        "caller_selected_correlation_frontier"
    )

    def __post_init__(self) -> None:
        if not isinstance(self.mode, AdaptiveResumeCanaryMode):
            raise TypeError("correlation_frontier_mode_must_be_closed")
        if type(self.legacy_snapshot) is not CorrelationSemanticSnapshotV1:
            raise TypeError("legacy_snapshot_must_be_typed")
        if type(self.correlator) is not Correlator or type(self.working_graph) is not CorrelationGraph:
            raise TypeError("existing_correlator_and_working_graph_required")
        if (
            type(self.partitions) is not tuple
            or not 1 <= len(self.partitions) <= CORRELATION_FRONTIER_MAX_PARTITIONS
        ):
            raise ValueError("correlation_partitions_invalid")
        partition_names = tuple(item[0] for item in self.partitions)
        if (
            any(type(name) is not str or not name or len(name) > 512 for name in partition_names)
            or partition_names != tuple(sorted(partition_names))
            or len(partition_names) != len(set(partition_names))
        ):
            raise ValueError("correlation_partition_names_must_be_sorted_unique")
        edge_count = 0
        for _name, edges in self.partitions:
            if type(edges) is not tuple or not edges or any(not isinstance(edge, Edge) for edge in edges):
                raise TypeError("correlation_partition_edges_must_be_typed_nonempty_tuples")
            edge_count += len(edges)
        if edge_count > CORRELATION_FRONTIER_MAX_CANDIDATES:
            raise ValueError("correlation_candidate_bound_exceeded")
        if type(self.pass_name) is not str or _CODE.fullmatch(self.pass_name) is None:
            raise ValueError("correlation_pass_name_invalid")
        if not isinstance(self.work_kind, FrontierWorkKind):
            raise TypeError("correlation_work_kind_must_be_pf_resume_kind")
        if type(self.cluster_memberships) is not tuple:
            raise TypeError("cluster_memberships_must_be_tuple")
        membership_keys = tuple(item[0] for item in self.cluster_memberships)
        if (
            membership_keys != tuple(sorted(membership_keys))
            or len(membership_keys) != len(set(membership_keys))
            or any(_HEX_64.fullmatch(key) is None for key in membership_keys)
        ):
            raise ValueError("cluster_membership_edge_keys_must_be_canonical")
        total_memberships = 0
        for _edge_key, memberships in self.cluster_memberships:
            if (
                type(memberships) is not tuple
                or memberships != tuple(sorted(memberships))
                or len(memberships) != len(set(memberships))
                or any(_HEX_64.fullmatch(key) is None for key in memberships)
            ):
                raise ValueError("cluster_membership_keys_must_be_canonical")
            total_memberships += len(memberships)
        if total_memberships > CORRELATION_FRONTIER_MAX_MEMBERSHIPS:
            raise ValueError("cluster_membership_bound_exceeded")
        if type(self.wave_limit) is not int or isinstance(self.wave_limit, bool) or self.wave_limit < 1:
            raise ValueError("correlation_wave_limit_invalid")
        if (
            type(self.work_budget) is not int
            or isinstance(self.work_budget, bool)
            or not 1 <= self.work_budget <= CORRELATION_FRONTIER_MAX_WORK_UNITS
        ):
            raise ValueError("correlation_work_budget_invalid")
        for name, value, maximum in (
            ("report_id", self.report_id, 256),
            ("report_revision", self.report_revision, 256),
        ):
            if type(value) is not str or not value or len(value) > maximum:
                raise ValueError(f"{name}_invalid")
        if type(self.algorithm_revision) is not str or _CODE.fullmatch(self.algorithm_revision) is None:
            raise ValueError("algorithm_revision_invalid")
        for name, value in (
            ("policy_digest", self.policy_digest),
            ("source_set_hash", self.source_set_hash),
        ):
            if type(value) is not str or _HEX_64.fullmatch(value) is None:
                raise ValueError(f"{name}_invalid")
        if (
            type(self.checkpoint_sequence) is not int
            or isinstance(self.checkpoint_sequence, bool)
            or not 1 <= self.checkpoint_sequence <= _MAX_IJSON_INTEGER
        ):
            raise ValueError("checkpoint_sequence_invalid")
        if not callable(self.checkpoint_issuer) or not callable(self.checkpoint_writer):
            raise TypeError("existing_checkpoint_issuer_and_writer_required")
        if self.resume_verification is not None and type(
            self.resume_verification
        ) is not ResumeVerificationResult:
            raise TypeError("resume_verification_must_be_pf_resume_result")
        for name, value in (("owner_ref", self.owner_ref), ("rollback_ref", self.rollback_ref)):
            if type(value) is not str or _REF.fullmatch(value) is None:
                raise ValueError(f"{name}_invalid")
        if self.scope != "caller_selected_correlation_frontier":
            raise ValueError("correlation_frontier_scope_unsupported")


@dataclass(frozen=True, slots=True)
class CorrelationFrontierResumeResultV1:
    output_result: object = field(repr=False)
    legacy_result: object = field(repr=False)
    telemetry: CorrelationFrontierTelemetryV1
    snapshot: CorrelationSemanticSnapshotV1 | None = field(default=None, repr=False)
    resume_verification: ResumeVerificationResult | None = field(default=None, repr=False)
    public_continuation: ResumeAvailabilitySummary | None = None

    def __post_init__(self) -> None:
        if type(self.telemetry) is not CorrelationFrontierTelemetryV1:
            raise TypeError("correlation_frontier_telemetry_must_be_typed")
        if self.telemetry.use_legacy:
            if self.output_result is not self.legacy_result or self.snapshot is not None:
                raise ValueError("closed_correlation_frontier_must_preserve_legacy_identity")
        elif type(self.snapshot) is not CorrelationSemanticSnapshotV1 or self.output_result is not self.snapshot:
            raise ValueError("active_correlation_frontier_must_return_typed_snapshot")
        if self.telemetry.resumable:
            if (
                self.resume_verification is None
                or not self.resume_verification.verified
                or self.public_continuation is None
                or not self.public_continuation.resumable
            ):
                raise ValueError("resumable_correlation_result_missing_verified_continuation")
        elif self.public_continuation is not None and self.public_continuation.resumable:
            raise ValueError("closed_or_complete_result_cannot_publish_resumable_continuation")


@dataclass(frozen=True, slots=True)
class _Candidate:
    raw_partition: str
    partition_key: str
    partition_index: int
    edge: Edge = field(repr=False)
    work_item: FrontierWorkItem
    memberships: tuple[str, ...]


def _partition_key(pass_name: str, raw_partition: str) -> str:
    return hashlib.sha256(
        _PARTITION_DOMAIN + pass_name.encode("utf-8") + b"\x00" + raw_partition.encode("utf-8")
    ).hexdigest()


def _work_sort_key(item: FrontierWorkItem) -> tuple[str, str, int, str, int, str]:
    return (
        item.pass_name,
        item.root_key,
        item.depth,
        item.candidate_key,
        item.stable_sequence,
        item.kind.value,
    )


def _work_identity(item: FrontierWorkItem) -> tuple[str, str, int, str, int, str]:
    return _work_sort_key(item)


def _candidates(
    request: CorrelationFrontierResumeRequestV1,
) -> tuple[_Candidate, ...]:
    memberships = dict(request.cluster_memberships)
    raw: list[tuple[str, str, int, Edge, str, tuple[str, ...]]] = []
    observed_edge_keys: set[str] = set()
    for raw_partition, edges in request.partitions:
        partition_key = _partition_key(request.pass_name, raw_partition)
        for partition_index, edge in enumerate(edges):
            edge_key = request.working_graph.edge_membership_digest(edge)
            observed_edge_keys.add(edge_key)
            if edge_key not in memberships:
                raise ValueError("candidate_cluster_membership_missing")
            raw.append(
                (
                    raw_partition,
                    partition_key,
                    partition_index,
                    edge,
                    edge_key,
                    memberships[edge_key],
                )
            )
    if set(memberships) != observed_edge_keys:
        raise ValueError("cluster_membership_contains_unknown_edge")
    raw.sort(key=lambda item: (request.pass_name, item[1], 0, item[4], item[2]))
    next_sequence = len(raw) + 1
    result = tuple(
        _Candidate(
            raw_partition=raw_partition,
            partition_key=partition_key,
            partition_index=partition_index,
            edge=edge,
            work_item=FrontierWorkItem(
                kind=request.work_kind,
                pass_name=request.pass_name,
                root_key=partition_key,
                depth=0,
                candidate_key=edge_key,
                stable_sequence=sequence,
            ),
            memberships=edge_memberships,
        )
        for sequence, (
            raw_partition,
            partition_key,
            partition_index,
            edge,
            edge_key,
            edge_memberships,
        ) in enumerate(raw, start=1)
    )
    if any(candidate.work_item.stable_sequence >= next_sequence for candidate in result):
        raise ValueError("candidate_sequence_invalid")
    return tuple(sorted(result, key=lambda candidate: _work_sort_key(candidate.work_item)))


def _partition_cursors(candidates: tuple[_Candidate, ...]) -> tuple[FrontierPartitionCursor, ...]:
    next_indexes: dict[tuple[str, str], int] = {}
    for candidate in candidates:
        key = (candidate.work_item.pass_name, candidate.partition_key)
        current = next_indexes.get(key)
        if current is None or candidate.partition_index < current:
            next_indexes[key] = candidate.partition_index
    return tuple(
        FrontierPartitionCursor(
            pass_name=pass_name,
            partition_key=partition_key,
            next_index=next_index,
        )
        for (pass_name, partition_key), next_index in sorted(next_indexes.items())
    )


def _checkpoint_binding_matches(
    request: CorrelationFrontierResumeRequestV1,
    checkpoint: ResumeCheckpointV1,
) -> bool:
    return (
        checkpoint.report_id == request.report_id
        and checkpoint.report_revision == request.report_revision
        and checkpoint.algorithm_revision == request.algorithm_revision
        and checkpoint.policy_digest == request.policy_digest
        and checkpoint.source_set_hash == request.source_set_hash
        and checkpoint.checkpoint_sequence + 1 == request.checkpoint_sequence
    )


def _select_resume_candidates(
    request: CorrelationFrontierResumeRequestV1,
    all_candidates: tuple[_Candidate, ...],
) -> tuple[
    tuple[_Candidate, ...] | None,
    set[str],
    int,
    AdaptiveResumeCanaryStatus | None,
    CorrelationFrontierReason | None,
]:
    verification = request.resume_verification
    current_edge_keys = request.working_graph.emitted_edge_key_set()
    if current_edge_keys != request.legacy_snapshot.canonical_edge_key_set:
        return (
            None,
            set(),
            0,
            AdaptiveResumeCanaryStatus.CONFLICT,
            CorrelationFrontierReason.FRONTIER_CONFLICT,
        )
    if verification is None:
        if request.checkpoint_sequence != 1:
            return (
                None,
                set(),
                0,
                AdaptiveResumeCanaryStatus.CONFLICT,
                CorrelationFrontierReason.CHECKPOINT_BINDING_CONFLICT,
            )
        return all_candidates, set(current_edge_keys), 0, None, None
    if not verification.verified or verification.checkpoint is None:
        return (
            None,
            set(),
            0,
            AdaptiveResumeCanaryStatus.UNAVAILABLE,
            CorrelationFrontierReason.CHECKPOINT_UNAVAILABLE,
        )
    checkpoint = verification.checkpoint
    if not _checkpoint_binding_matches(request, checkpoint):
        return (
            None,
            set(),
            0,
            AdaptiveResumeCanaryStatus.CONFLICT,
            CorrelationFrontierReason.CHECKPOINT_BINDING_CONFLICT,
        )
    frontier = checkpoint.frontier
    if (
        frontier.work_budget != request.work_budget
        or frontier.next_stable_sequence != len(all_candidates) + 1
        or frontier.roots_total != len({candidate.partition_key for candidate in all_candidates})
        or frontier.emitted_edge_key_set != request.legacy_snapshot.canonical_edge_key_set
    ):
        return (
            None,
            set(),
            0,
            AdaptiveResumeCanaryStatus.CONFLICT,
            CorrelationFrontierReason.FRONTIER_CONFLICT,
        )
    by_identity = {_work_identity(candidate.work_item): candidate for candidate in all_candidates}
    if len(by_identity) != len(all_candidates):
        return (
            None,
            set(),
            0,
            AdaptiveResumeCanaryStatus.CONFLICT,
            CorrelationFrontierReason.FRONTIER_CONFLICT,
        )
    try:
        selected = tuple(by_identity[_work_identity(item)] for item in frontier.pending_work_items)
    except KeyError:
        return (
            None,
            set(),
            0,
            AdaptiveResumeCanaryStatus.CONFLICT,
            CorrelationFrontierReason.FRONTIER_CONFLICT,
        )
    selected = tuple(sorted(selected, key=lambda candidate: _work_sort_key(candidate.work_item)))
    selected_identities = {_work_identity(candidate.work_item) for candidate in selected}
    processed = set(frontier.processed_key_set)
    if any(
        candidate.work_item.candidate_key not in processed
        for candidate in all_candidates
        if _work_identity(candidate.work_item) not in selected_identities
    ):
        return (
            None,
            set(),
            0,
            AdaptiveResumeCanaryStatus.CONFLICT,
            CorrelationFrontierReason.FRONTIER_CONFLICT,
        )
    roots_total = len({candidate.partition_key for candidate in all_candidates})
    roots_complete = roots_total - len({candidate.partition_key for candidate in selected})
    if (
        tuple(candidate.work_item for candidate in selected) != frontier.pending_work_items
        or _partition_cursors(selected) != frontier.partition_cursors
        or frontier.remaining_lower_bound != len(selected)
        or frontier.roots_complete != roots_complete
        or not set(frontier.emitted_edge_key_set).issubset(processed)
    ):
        return (
            None,
            set(),
            0,
            AdaptiveResumeCanaryStatus.CONFLICT,
            CorrelationFrontierReason.FRONTIER_CONFLICT,
        )
    return selected, processed, frontier.work_used, None, None


def _unavailable_continuation() -> ResumeAvailabilitySummary:
    return ResumeAvailabilitySummary(
        resumable=False,
        checkpoint_sequence=None,
        roots_complete=None,
        frontier_count=0,
        remaining_lower_bound=0,
        algorithm_revision=None,
        unavailable_reason="resume_checkpoint_unavailable",
    )


def _closed(
    request: CorrelationFrontierResumeRequestV1,
    *,
    status: Literal[
        AdaptiveResumeCanaryStatus.LEGACY,
        AdaptiveResumeCanaryStatus.CONFLICT,
        AdaptiveResumeCanaryStatus.UNAVAILABLE,
    ],
    reason: CorrelationFrontierReason,
    public_continuation: ResumeAvailabilitySummary | None = None,
    working_graph_discard_required: bool = False,
) -> CorrelationFrontierResumeResultV1:
    return CorrelationFrontierResumeResultV1(
        output_result=request.legacy_result,
        legacy_result=request.legacy_result,
        telemetry=CorrelationFrontierTelemetryV1(
            mode=request.mode,
            status=status,
            reason=reason,
            owner_ref=request.owner_ref,
            rollback_ref=request.rollback_ref,
            working_graph_discard_required=working_graph_discard_required,
        ),
        public_continuation=public_continuation,
    )


async def run_correlation_frontier_canary(
    request: CorrelationFrontierResumeRequestV1,
) -> CorrelationFrontierResumeResultV1:
    """Commit one existing fair-scheduler wave or preserve the exact legacy result."""
    if type(request) is not CorrelationFrontierResumeRequestV1:
        raise TypeError("request_must_be_correlation_frontier_resume_v1")
    if request.mode is AdaptiveResumeCanaryMode.OFF:
        return _closed(
            request,
            status=AdaptiveResumeCanaryStatus.LEGACY,
            reason=CorrelationFrontierReason.CANARY_OFF,
        )
    if request.mode is AdaptiveResumeCanaryMode.ROLLBACK:
        return _closed(
            request,
            status=AdaptiveResumeCanaryStatus.LEGACY,
            reason=CorrelationFrontierReason.ROLLBACK,
        )
    try:
        all_candidates = _candidates(request)
        selected, processed, previous_work_used, failure_status, failure_reason = (
            _select_resume_candidates(request, all_candidates)
        )
        if selected is None or failure_status is not None or failure_reason is not None:
            closed_status: Literal[
                AdaptiveResumeCanaryStatus.CONFLICT,
                AdaptiveResumeCanaryStatus.UNAVAILABLE,
            ] = (
                AdaptiveResumeCanaryStatus.CONFLICT
                if failure_status is AdaptiveResumeCanaryStatus.CONFLICT
                else AdaptiveResumeCanaryStatus.UNAVAILABLE
            )
            return _closed(
                request,
                status=closed_status,
                reason=failure_reason or CorrelationFrontierReason.PRODUCER_UNAVAILABLE,
                public_continuation=(
                    _unavailable_continuation()
                    if request.resume_verification is not None
                    else None
                ),
            )
        execution_count = min(request.wave_limit, len(selected))
        if previous_work_used + execution_count > request.work_budget:
            return _closed(
                request,
                status=AdaptiveResumeCanaryStatus.UNAVAILABLE,
                reason=CorrelationFrontierReason.WORK_BOUND_EXCEEDED,
            )

        selected_by_partition: dict[str, list[_Candidate]] = {}
        for candidate in selected:
            selected_by_partition.setdefault(candidate.raw_partition, []).append(candidate)
        scheduler_partitions: list[tuple[str, tuple[Edge, ...]]] = []
        observer_index: dict[tuple[str, int], _Candidate] = {}
        for raw_partition, candidates in sorted(selected_by_partition.items()):
            ordered = tuple(sorted(candidates, key=lambda candidate: candidate.partition_index))
            scheduler_partitions.append((raw_partition, tuple(item.edge for item in ordered)))
            observer_index.update(
                {(raw_partition, index): candidate for index, candidate in enumerate(ordered)}
            )

        observed: list[_Candidate] = []

        def observe(partition: str, candidate_index: int, edge: Edge) -> None:
            candidate = observer_index[(partition, candidate_index)]
            if candidate.edge is not edge:
                raise ValueError("fair_scheduler_candidate_binding_mismatch")
            observed.append(candidate)

        request.correlator._emit_fair_edges(
            request.working_graph,
            tuple(scheduler_partitions),
            limit=execution_count,
            candidate_observer=observe,
        )
        if len(observed) != execution_count:
            raise ValueError("fair_scheduler_wave_count_mismatch")

        observed_identities = {_work_identity(candidate.work_item) for candidate in observed}
        remaining = tuple(
            candidate
            for candidate in selected
            if _work_identity(candidate.work_item) not in observed_identities
        )
        remaining = tuple(sorted(remaining, key=lambda item: _work_sort_key(item.work_item)))
        processed.update(candidate.work_item.candidate_key for candidate in observed)
        output_edge_keys = request.working_graph.emitted_edge_key_set()
        prior_edge_keys = set(request.legacy_snapshot.canonical_edge_key_set)
        if not prior_edge_keys.issubset(output_edge_keys):
            raise ValueError("working_graph_discarded_legacy_edges")
        new_edge_keys = set(output_edge_keys) - prior_edge_keys
        observed_edge_keys = {candidate.work_item.candidate_key for candidate in observed}
        if not new_edge_keys.issubset(observed_edge_keys):
            raise ValueError("working_graph_emitted_unobserved_edge")
        duplicate_count = execution_count - len(new_edge_keys)

        membership_by_edge = dict(request.cluster_memberships)
        memberships = set(request.legacy_snapshot.cluster_membership_key_set)
        for edge_key in new_edge_keys:
            memberships.update(membership_by_edge[edge_key])
        completed_passes = set(request.legacy_snapshot.completed_passes)
        if not remaining:
            completed_passes.add(request.pass_name)
        snapshot = CorrelationSemanticSnapshotV1(
            canonical_edge_key_set=output_edge_keys,
            cluster_membership_key_set=tuple(sorted(memberships)),
            completed_passes=tuple(sorted(completed_passes)),
        )
        roots_total = len({candidate.partition_key for candidate in all_candidates})
        roots_complete = roots_total - len({candidate.partition_key for candidate in remaining})

        if not remaining:
            return CorrelationFrontierResumeResultV1(
                output_result=snapshot,
                legacy_result=request.legacy_result,
                telemetry=CorrelationFrontierTelemetryV1(
                    mode=request.mode,
                    status=AdaptiveResumeCanaryStatus.ACTIVE,
                    reason=CorrelationFrontierReason.CONFORMANT_COMPLETE,
                    owner_ref=request.owner_ref,
                    rollback_ref=request.rollback_ref,
                    evaluated_candidate_count=len(selected),
                    executed_candidate_count=execution_count,
                    new_edge_count=len(new_edge_keys),
                    duplicate_edge_count=duplicate_count,
                    pending_candidate_count=0,
                    roots_total=roots_total,
                    roots_complete=roots_complete,
                    canary_activation_count=1,
                    derived_output_count=1,
                    pass_complete=True,
                    use_legacy=False,
                ),
                snapshot=snapshot,
            )

        frontier = MaterializedCorrelationFrontier(
            roots_total=roots_total,
            roots_complete=roots_complete,
            work_used=previous_work_used + execution_count,
            work_budget=request.work_budget,
            partition_cursors=_partition_cursors(remaining),
            pending_work_items=tuple(candidate.work_item for candidate in remaining),
            processed_key_set=tuple(sorted(processed)),
            emitted_edge_key_set=output_edge_keys,
            next_stable_sequence=len(all_candidates) + 1,
            remaining_lower_bound=len(remaining),
        )
        issuance = request.checkpoint_issuer(frontier, request.resume_verification)
        if (
            type(issuance) is not ResumeIssuanceResult
            or issuance.status is not ResumeIssuanceStatus.ISSUED
            or not issuance.verification.verified
            or issuance.verification.checkpoint is None
            or issuance.verification.checkpoint.frontier != frontier
            or issuance.verification.checkpoint.report_id != request.report_id
            or issuance.verification.checkpoint.report_revision != request.report_revision
            or issuance.verification.checkpoint.algorithm_revision != request.algorithm_revision
            or issuance.verification.checkpoint.policy_digest != request.policy_digest
            or issuance.verification.checkpoint.source_set_hash != request.source_set_hash
            or issuance.verification.checkpoint.checkpoint_sequence
            != request.checkpoint_sequence
        ):
            return _closed(
                request,
                status=AdaptiveResumeCanaryStatus.UNAVAILABLE,
                reason=CorrelationFrontierReason.CHECKPOINT_ISSUANCE_UNAVAILABLE,
                public_continuation=_unavailable_continuation(),
                working_graph_discard_required=True,
            )
        try:
            await request.checkpoint_writer(issuance.encoded_payload)
        except OSError:
            return _closed(
                request,
                status=AdaptiveResumeCanaryStatus.UNAVAILABLE,
                reason=CorrelationFrontierReason.CHECKPOINT_WRITE_UNAVAILABLE,
                public_continuation=_unavailable_continuation(),
                working_graph_discard_required=True,
            )
        except Exception:
            return _closed(
                request,
                status=AdaptiveResumeCanaryStatus.UNAVAILABLE,
                reason=CorrelationFrontierReason.PRODUCER_UNAVAILABLE,
                public_continuation=_unavailable_continuation(),
                working_graph_discard_required=True,
            )
        return CorrelationFrontierResumeResultV1(
            output_result=snapshot,
            legacy_result=request.legacy_result,
            telemetry=CorrelationFrontierTelemetryV1(
                mode=request.mode,
                status=AdaptiveResumeCanaryStatus.PARTIAL,
                reason=CorrelationFrontierReason.CONFORMANT_PARTIAL,
                owner_ref=request.owner_ref,
                rollback_ref=request.rollback_ref,
                evaluated_candidate_count=len(selected),
                executed_candidate_count=execution_count,
                new_edge_count=len(new_edge_keys),
                duplicate_edge_count=duplicate_count,
                pending_candidate_count=len(remaining),
                roots_total=roots_total,
                roots_complete=roots_complete,
                checkpoint_write_count=1,
                canary_activation_count=1,
                derived_output_count=1,
                resumable=True,
                pass_complete=False,
                use_legacy=False,
            ),
            snapshot=snapshot,
            resume_verification=issuance.verification,
            public_continuation=project_resume_availability(issuance.verification),
        )
    except Exception:
        return _closed(
            request,
            status=AdaptiveResumeCanaryStatus.UNAVAILABLE,
            reason=CorrelationFrontierReason.PRODUCER_UNAVAILABLE,
            working_graph_discard_required=True,
        )


def _contains_forbidden_field(value: object) -> bool:
    if isinstance(value, dict):
        for raw_name, child in value.items():
            if str(raw_name).casefold() in FORBIDDEN_CORRELATION_CONTINUATION_FIELDS:
                return True
            if _contains_forbidden_field(child):
                return True
    elif isinstance(value, (list, tuple)):
        return any(_contains_forbidden_field(child) for child in value)
    return False


def correlation_continuation_wire_bytes(result: CorrelationFrontierResumeResultV1) -> bytes:
    """Serialize only aggregate telemetry and the existing PF-RESUME public summary."""
    if type(result) is not CorrelationFrontierResumeResultV1:
        raise TypeError("result_must_be_correlation_frontier_resume_v1")
    payload: dict[str, object] = {
        "telemetry": result.telemetry.model_dump(mode="json"),
        "continuation": (
            result.public_continuation.model_dump(mode="json")
            if result.public_continuation is not None
            else None
        ),
    }
    if _contains_forbidden_field(payload):
        raise ValueError("public_correlation_continuation_contains_forbidden_field")
    encoded = json.dumps(
        payload,
        allow_nan=False,
        ensure_ascii=False,
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8")
    if len(encoded) > CORRELATION_FRONTIER_WIRE_MAX_BYTES:
        raise ValueError("public_correlation_continuation_exceeds_bound")
    return encoded


__all__ = [
    "CORRELATION_FRONTIER_MAX_CANDIDATES",
    "CORRELATION_FRONTIER_SCHEMA_REVISION",
    "FORBIDDEN_CORRELATION_CONTINUATION_FIELDS",
    "CorrelationFrontierReason",
    "CorrelationFrontierResumeRequestV1",
    "CorrelationFrontierResumeResultV1",
    "CorrelationFrontierTelemetryV1",
    "CorrelationSemanticSnapshotV1",
    "correlation_continuation_wire_bytes",
    "run_correlation_frontier_canary",
]
