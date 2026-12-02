"""Stage-neutral durable checkpoint scheduling and WP-06B resume canary planning."""

from __future__ import annotations

import hashlib
import hmac
import math
import re
import time
from collections.abc import Mapping
from copy import deepcopy
from dataclasses import dataclass, field
from enum import Enum
from typing import TYPE_CHECKING, Annotated, Any, Final, Literal, TypeVar, cast

from pydantic import BaseModel, ConfigDict, Field, StrictBool, model_validator

if TYPE_CHECKING:
    from bundleInspector.config import PerformanceConfig
    from bundleInspector.core.asset_analysis_coverage import AssetAnalysisCoverageResultV2
    from bundleInspector.core.resume_checkpoint import ResumeVerificationResult


@dataclass(slots=True)
class DurableCheckpointSchedule:
    """Request full-state snapshots at geometric progress boundaries.

    Observation never advances the frontier. The caller must await its writer and call
    :meth:`acknowledge` only after the writer has handled the publication: the snapshot is
    stored, or it could not be stored and the writer disclosed that as a resumability loss
    (``checkpoint_persistence_failed``, core.orchestrator / cli, R4-01). The next boundary then
    publishes the state of that time.
    """

    observed_count: int = 0
    durable_count: int = 0
    _publication_due: bool = False
    max_interval_s: float | None = None
    _last_acknowledged_at: float | None = field(default=None, init=False, repr=False)

    def __post_init__(self) -> None:
        if self.max_interval_s is not None:
            if (
                type(self.max_interval_s) not in (int, float)
                or not math.isfinite(self.max_interval_s)
                or self.max_interval_s <= 0
            ):
                raise ValueError("checkpoint interval must be finite and positive")
            self._last_acknowledged_at = time.monotonic()

    @classmethod
    def for_performance(
        cls,
        config: PerformanceConfig,
        *,
        observed_count: int = 0,
        durable_count: int = 0,
    ) -> DurableCheckpointSchedule:
        return cls(
            observed_count=observed_count,
            durable_count=durable_count,
            max_interval_s=(
                config.checkpoint_interval_s if config.execution == "isolated" else None
            ),
        )

    def _interval_elapsed(self) -> bool:
        return (
            self.max_interval_s is not None
            and self._last_acknowledged_at is not None
            and time.monotonic() - self._last_acknowledged_at >= self.max_interval_s
        )

    def observe(self) -> bool:
        """Record one completed work attempt and return whether a snapshot is due."""
        if self._publication_due:
            raise RuntimeError("checkpoint publication requires durable acknowledgement")
        self.observed_count += 1
        self._publication_due = (
            self.observed_count & (self.observed_count - 1)
        ) == 0 or self._interval_elapsed()
        return self._publication_due

    @property
    def publication_due(self) -> bool:
        """Whether completed work has reached a geometric or elapsed boundary."""
        if self.has_unpublished_progress and self._interval_elapsed():
            self._publication_due = True
        return self._publication_due

    @property
    def has_unpublished_progress(self) -> bool:
        """Whether observed progress is newer than the durable snapshot."""
        return self.observed_count != self.durable_count

    def acknowledge(self) -> None:
        """Publish the current observed frontier after its writer handled the publication."""
        if not self.has_unpublished_progress:
            raise RuntimeError("checkpoint acknowledgement has no unpublished progress")
        self.durable_count = self.observed_count
        self._publication_due = False
        if self.max_interval_s is not None:
            self._last_acknowledged_at = time.monotonic()


ADAPTIVE_RESUME_CANARY_SCHEMA_REVISION: Final[
    Literal["adaptive-resume-canary-v1"]
] = "adaptive-resume-canary-v1"
ADAPTIVE_RESUME_PLAN_SCHEMA_REVISION: Final[
    Literal["adaptive-resume-plan-v1"]
] = "adaptive-resume-plan-v1"
ADAPTIVE_RESUME_EXECUTION_SCHEMA_REVISION: Final[
    Literal["adaptive-resume-execution-v1"]
] = "adaptive-resume-execution-v1"
ADAPTIVE_RESUME_CONFLICT_THRESHOLD: Literal[0] = 0
MAX_ADAPTIVE_RESUME_ASSETS: Final = 4096
MAX_ADAPTIVE_RESUME_WORK_ITEMS: Final = 8192
MAX_ADAPTIVE_RESUME_WIRE_BYTES: Final = 2 * 1024 * 1024

_HEX_64 = re.compile(r"[0-9a-f]{64}\Z")
_REF = re.compile(r"[a-z][a-z0-9._-]{2,255}\Z")
_ALGORITHM_REVISION = re.compile(r"[a-z0-9][a-z0-9._-]{0,63}\Z")
_WORK_ITEM_DOMAIN = b"bundleinspector/adaptive-resume/work-item/v1\x00"

FORBIDDEN_ADAPTIVE_RESUME_FIELD_NAMES: Final[frozenset[str]] = frozenset(
    {
        "raw_secret",
        "secret_value",
        "value_hash",
        "subject_sha256",
        "subject_digest",
        "group_token",
        "internal_group_token",
        "internal_secret_group_token",
        "key_material",
        "key_id",
        "checkpoint_mac",
        "canonical_payload",
        "source_content",
        "source_text",
    }
)

PassId = Annotated[str, Field(pattern=r"^[a-z0-9][a-z0-9._-]{0,127}$", strict=True)]
AssetRef = Annotated[str, Field(pattern=r"^asset-[0-9a-f]{32}$", strict=True)]
WorkRef = Annotated[str, Field(pattern=r"^work-[0-9a-f]{64}$", strict=True)]
LowerHexDigest = Annotated[str, Field(pattern=r"^[0-9a-f]{64}$", strict=True)]
AlgorithmRevision = Annotated[
    str,
    Field(pattern=r"^[a-z0-9][a-z0-9._-]{0,63}$", strict=True),
]
BoundedCount = Annotated[int, Field(ge=0, le=MAX_ADAPTIVE_RESUME_WORK_ITEMS, strict=True)]
AssetCount = Annotated[int, Field(ge=0, le=MAX_ADAPTIVE_RESUME_ASSETS, strict=True)]
PositiveMillis = Annotated[int, Field(gt=0, le=2**63 - 1, strict=True)]
StableSequence = Annotated[
    int,
    Field(ge=0, le=MAX_ADAPTIVE_RESUME_WORK_ITEMS - 1, strict=True),
]


class AdaptiveResumeCanaryMode(str, Enum):
    OFF = "off"
    CANARY = "canary"
    ROLLBACK = "rollback"


class AdaptiveResumeCanaryStatus(str, Enum):
    LEGACY = "legacy"
    READY = "ready"
    ACTIVE = "active"
    PARTIAL = "partial"
    CONFLICT = "conflict"
    UNAVAILABLE = "unavailable"


class AdaptiveResumeCanaryReason(str, Enum):
    CANARY_OFF = "canary_off"
    ROLLBACK = "rollback"
    NO_PENDING_WORK = "no_pending_work"
    CONFORMANT = "adaptive_resume_conformant"
    CHECKPOINT_UNAVAILABLE = "resume_checkpoint_unavailable"
    CHECKPOINT_BINDING_CONFLICT = "resume_checkpoint_binding_conflict"
    COVERAGE_UNAVAILABLE = "asset_analysis_coverage_unavailable"
    COVERAGE_BINDING_CONFLICT = "asset_analysis_coverage_binding_conflict"
    REQUIRED_PASS_CONFLICT = "required_pass_matrix_conflict"
    BUDGET_UNAVAILABLE = "adaptive_resume_budget_unavailable"
    WORK_ITEM_BOUND_EXCEEDED = "adaptive_resume_work_item_bound_exceeded"
    PAYLOAD_BINDING_CONFLICT = "adaptive_resume_payload_binding_conflict"
    CHECKPOINT_WRITE_UNAVAILABLE = "adaptive_resume_checkpoint_write_unavailable"
    EXECUTOR_UNAVAILABLE = "adaptive_resume_executor_unavailable"
    HARD_TIMEOUT = "isolated_work_item_hard_timeout"
    WORK_ITEM_FAILED = "isolated_work_item_failed"
    PRODUCER_UNAVAILABLE = "adaptive_resume_plan_producer_unavailable"


class AdaptiveResumeQueueV1(str, Enum):
    INITIAL = "initial"
    ESCALATION = "escalation"


_ClosedAdaptiveModelT = TypeVar("_ClosedAdaptiveModelT", bound="_ClosedAdaptiveModel")


class _ClosedAdaptiveModel(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, revalidate_instances="always")

    def model_copy(
        self: _ClosedAdaptiveModelT,
        *,
        update: Mapping[str, Any] | None = None,
        deep: bool = False,
    ) -> _ClosedAdaptiveModelT:
        payload = self.model_dump(mode="python", round_trip=True)
        if deep:
            payload = deepcopy(payload)
        if update:
            payload.update(update)
        return cast(_ClosedAdaptiveModelT, type(self).model_validate(payload))


class AdaptiveResumeWorkItemV1(_ClosedAdaptiveModel):
    schema_revision: Literal["adaptive-resume-work-item-v1"] = (
        "adaptive-resume-work-item-v1"
    )
    work_id: WorkRef
    asset_id: AssetRef
    source_hash: LowerHexDigest
    pass_id: PassId
    queue: AdaptiveResumeQueueV1
    hard_budget_ms: PositiveMillis
    checkpoint_id: LowerHexDigest
    algorithm_revision: AlgorithmRevision
    stable_sequence: StableSequence
    isolated_worker_width: Literal[1] = 1


class AdaptiveResumePlanV1(_ClosedAdaptiveModel):
    schema_revision: Literal["adaptive-resume-plan-v1"] = (
        ADAPTIVE_RESUME_PLAN_SCHEMA_REVISION
    )
    checkpoint_id: LowerHexDigest
    algorithm_revision: AlgorithmRevision
    asset_count: AssetCount
    required_pass_count: BoundedCount
    completed_pass_count: BoundedCount
    pending_pass_count: BoundedCount
    initial_queue_count: BoundedCount
    escalation_queue_count: BoundedCount
    work_items: tuple[AdaptiveResumeWorkItemV1, ...] = Field(
        min_length=1,
        max_length=MAX_ADAPTIVE_RESUME_WORK_ITEMS,
    )
    complete_pass_replay_count: Literal[0] = 0
    checkpoint_before_escalation: Literal[True] = True
    isolated_worker_width: Literal[1] = 1

    @model_validator(mode="after")
    def _closed_plan(self) -> AdaptiveResumePlanV1:
        if self.completed_pass_count + self.pending_pass_count != self.required_pass_count:
            raise ValueError("adaptive_resume_pass_counts_do_not_reconcile")
        if self.pending_pass_count != len(self.work_items):
            raise ValueError("adaptive_resume_pending_count_mismatch")
        if self.initial_queue_count + self.escalation_queue_count != len(self.work_items):
            raise ValueError("adaptive_resume_queue_counts_do_not_reconcile")
        work_ids = tuple(item.work_id for item in self.work_items)
        sequences = tuple(item.stable_sequence for item in self.work_items)
        if len(work_ids) != len(set(work_ids)):
            raise ValueError("adaptive_resume_work_ids_must_be_unique")
        if sequences != tuple(range(len(self.work_items))):
            raise ValueError("adaptive_resume_sequences_must_be_contiguous")
        if sum(item.queue is AdaptiveResumeQueueV1.INITIAL for item in self.work_items) != (
            self.initial_queue_count
        ):
            raise ValueError("adaptive_resume_initial_queue_count_mismatch")
        if sum(
            item.queue is AdaptiveResumeQueueV1.ESCALATION for item in self.work_items
        ) != self.escalation_queue_count:
            raise ValueError("adaptive_resume_escalation_queue_count_mismatch")
        if any(
            item.checkpoint_id != self.checkpoint_id
            or item.algorithm_revision != self.algorithm_revision
            or item.isolated_worker_width != 1
            for item in self.work_items
        ):
            raise ValueError("adaptive_resume_work_item_binding_mismatch")
        return self


@dataclass(frozen=True, slots=True)
class AdaptiveResumeCanaryRequestV1:
    """Caller-selected authorities and unchanged legacy scheduler results."""

    mode: AdaptiveResumeCanaryMode
    legacy_results: tuple[Any, ...] = field(repr=False)
    report_id: str
    report_revision: str
    source_set_hash: str
    algorithm_revision: str
    owner_ref: str
    rollback_ref: str
    coverage_results: tuple[AssetAnalysisCoverageResultV2, ...] = field(repr=False)
    resume_verification: ResumeVerificationResult | None = field(repr=False)
    conflict_threshold: Literal[0] = ADAPTIVE_RESUME_CONFLICT_THRESHOLD
    scope: Literal["caller_selected_analysis_resume"] = "caller_selected_analysis_resume"

    def __post_init__(self) -> None:
        from bundleInspector.core.asset_analysis_coverage import AssetAnalysisCoverageResultV2
        from bundleInspector.core.resume_checkpoint import ResumeVerificationResult

        if not isinstance(self.mode, AdaptiveResumeCanaryMode):
            raise TypeError("adaptive_resume_mode_must_be_closed")
        if type(self.legacy_results) is not tuple:
            raise TypeError("adaptive_resume_legacy_results_must_be_tuple")
        for name, value in (
            ("report_id", self.report_id),
            ("report_revision", self.report_revision),
        ):
            if type(value) is not str or not value or len(value) > 256:
                raise ValueError(f"{name}_invalid")
        for name, value in (("owner_ref", self.owner_ref), ("rollback_ref", self.rollback_ref)):
            if type(value) is not str or _REF.fullmatch(value) is None:
                raise ValueError(f"{name}_invalid")
        if type(self.source_set_hash) is not str or _HEX_64.fullmatch(self.source_set_hash) is None:
            raise ValueError("source_set_hash_must_be_lower_hex_digest")
        if (
            type(self.algorithm_revision) is not str
            or _ALGORITHM_REVISION.fullmatch(self.algorithm_revision) is None
        ):
            raise ValueError("algorithm_revision_invalid")
        if (
            type(self.coverage_results) is not tuple
            or len(self.coverage_results) > MAX_ADAPTIVE_RESUME_ASSETS
            or any(type(result) is not AssetAnalysisCoverageResultV2 for result in self.coverage_results)
        ):
            raise TypeError("adaptive_resume_coverage_results_invalid")
        if self.resume_verification is not None and type(
            self.resume_verification
        ) is not ResumeVerificationResult:
            raise TypeError("adaptive_resume_verification_must_be_pf_resume_result")
        if self.conflict_threshold != 0:
            raise ValueError("adaptive_resume_conflict_threshold_must_be_zero")
        if self.scope != "caller_selected_analysis_resume":
            raise ValueError("adaptive_resume_scope_unsupported")


class AdaptiveResumeCanaryTelemetryV1(_ClosedAdaptiveModel):
    schema_revision: Literal["adaptive-resume-canary-v1"] = (
        ADAPTIVE_RESUME_CANARY_SCHEMA_REVISION
    )
    mode: AdaptiveResumeCanaryMode
    status: AdaptiveResumeCanaryStatus
    reason: AdaptiveResumeCanaryReason
    owner_ref: str
    rollback_ref: str
    evaluated_asset_count: AssetCount
    required_pass_count: BoundedCount
    completed_pass_count: BoundedCount
    pending_pass_count: BoundedCount
    initial_queue_count: BoundedCount
    escalation_queue_count: BoundedCount
    canary_activation_count: Literal[0, 1]
    complete_pass_replay_count: Literal[0] = 0
    invalid_checkpoint_resumable_count: Literal[0] = 0
    use_legacy: StrictBool
    finding_membership_mutated: Literal[False] = False
    suppression_mutated: Literal[False] = False
    triage_mutated: Literal[False] = False
    report_payload_mutated: Literal[False] = False
    storage_authority_replaced: Literal[False] = False
    worker_pool_replaced: Literal[False] = False
    default_scheduler_mutated: Literal[False] = False
    rollback_available: Literal[True] = True

    @model_validator(mode="after")
    def _closed_canary_status(self) -> AdaptiveResumeCanaryTelemetryV1:
        if self.completed_pass_count + self.pending_pass_count != self.required_pass_count:
            raise ValueError("adaptive_resume_canary_pass_counts_do_not_reconcile")
        if self.initial_queue_count + self.escalation_queue_count != self.pending_pass_count:
            raise ValueError("adaptive_resume_canary_queue_counts_do_not_reconcile")
        if self.status is AdaptiveResumeCanaryStatus.READY:
            if (
                self.mode is not AdaptiveResumeCanaryMode.CANARY
                or self.reason is not AdaptiveResumeCanaryReason.CONFORMANT
                or self.use_legacy
                or self.canary_activation_count != 1
                or self.evaluated_asset_count < 1
                or self.pending_pass_count < 1
            ):
                raise ValueError("ready_adaptive_resume_canary_inconsistent")
        elif self.status is AdaptiveResumeCanaryStatus.LEGACY:
            if (
                self.reason
                not in {
                    AdaptiveResumeCanaryReason.CANARY_OFF,
                    AdaptiveResumeCanaryReason.ROLLBACK,
                    AdaptiveResumeCanaryReason.NO_PENDING_WORK,
                }
                or not self.use_legacy
                or self.canary_activation_count != 0
                or any(
                    (
                        self.evaluated_asset_count,
                        self.required_pass_count,
                        self.completed_pass_count,
                        self.pending_pass_count,
                        self.initial_queue_count,
                        self.escalation_queue_count,
                    )
                )
            ):
                raise ValueError("legacy_adaptive_resume_canary_inconsistent")
        elif (
            self.status
            not in {
                AdaptiveResumeCanaryStatus.CONFLICT,
                AdaptiveResumeCanaryStatus.UNAVAILABLE,
            }
            or not self.use_legacy
            or self.canary_activation_count != 0
            or any(
                (
                    self.evaluated_asset_count,
                    self.required_pass_count,
                    self.completed_pass_count,
                    self.pending_pass_count,
                    self.initial_queue_count,
                    self.escalation_queue_count,
                )
            )
        ):
            raise ValueError("failed_adaptive_resume_canary_inconsistent")
        return self


@dataclass(frozen=True, slots=True)
class AdaptiveResumeCanaryPlanResultV1:
    legacy_results: tuple[Any, ...] = field(repr=False)
    telemetry: AdaptiveResumeCanaryTelemetryV1
    plan: AdaptiveResumePlanV1 | None = None
    request: AdaptiveResumeCanaryRequestV1 | None = field(default=None, repr=False)

    def __post_init__(self) -> None:
        if type(self.legacy_results) is not tuple:
            raise TypeError("adaptive_resume_plan_legacy_results_must_be_tuple")
        if type(self.telemetry) is not AdaptiveResumeCanaryTelemetryV1:
            raise TypeError("adaptive_resume_plan_telemetry_must_be_typed")
        object.__setattr__(
            self,
            "telemetry",
            AdaptiveResumeCanaryTelemetryV1.model_validate(self.telemetry),
        )
        if self.telemetry.status is AdaptiveResumeCanaryStatus.READY:
            if (
                type(self.plan) is not AdaptiveResumePlanV1
                or type(self.request) is not AdaptiveResumeCanaryRequestV1
            ):
                raise ValueError("ready_adaptive_resume_plan_missing_authority")
        elif self.plan is not None or self.request is not None:
            raise ValueError("closed_adaptive_resume_plan_must_discard_authority")


class AdaptiveResumeExecutionTelemetryV1(_ClosedAdaptiveModel):
    schema_revision: Literal["adaptive-resume-execution-v1"] = (
        ADAPTIVE_RESUME_EXECUTION_SCHEMA_REVISION
    )
    mode: AdaptiveResumeCanaryMode
    status: AdaptiveResumeCanaryStatus
    reason: AdaptiveResumeCanaryReason
    planned_work_count: BoundedCount
    executed_work_count: BoundedCount
    successful_work_count: BoundedCount
    timed_out_work_count: BoundedCount
    failed_work_count: BoundedCount
    initial_queue_count: BoundedCount
    escalation_queue_count: BoundedCount
    checkpoint_write_count: BoundedCount
    escalation_checkpoint_count: Literal[0, 1]
    adaptive_output_count: BoundedCount
    complete_pass_replay_count: Literal[0] = 0
    cross_asset_timeout_collateral_count: Literal[0] = 0
    invalid_checkpoint_resumable_count: Literal[0] = 0
    use_legacy: StrictBool
    finding_membership_mutated: Literal[False] = False
    suppression_mutated: Literal[False] = False
    triage_mutated: Literal[False] = False
    report_payload_mutated: Literal[False] = False
    storage_authority_replaced: Literal[False] = False
    worker_pool_replaced: Literal[False] = False
    default_scheduler_mutated: Literal[False] = False
    rollback_available: Literal[True] = True

    @model_validator(mode="after")
    def _closed_execution_status(self) -> AdaptiveResumeExecutionTelemetryV1:
        if self.executed_work_count != (
            self.successful_work_count + self.timed_out_work_count + self.failed_work_count
        ):
            raise ValueError("adaptive_resume_execution_counts_do_not_reconcile")
        if self.initial_queue_count + self.escalation_queue_count != self.planned_work_count:
            raise ValueError("adaptive_resume_execution_queue_counts_do_not_reconcile")
        if self.adaptive_output_count != self.successful_work_count:
            raise ValueError("adaptive_resume_output_count_mismatch")
        if self.status is AdaptiveResumeCanaryStatus.ACTIVE:
            if (
                self.reason is not AdaptiveResumeCanaryReason.CONFORMANT
                or self.use_legacy
                or self.planned_work_count < 1
                or self.executed_work_count != self.planned_work_count
                or self.successful_work_count != self.planned_work_count
                or self.timed_out_work_count
                or self.failed_work_count
            ):
                raise ValueError("active_adaptive_resume_execution_inconsistent")
        elif self.status is AdaptiveResumeCanaryStatus.PARTIAL:
            if (
                self.reason
                not in {
                    AdaptiveResumeCanaryReason.HARD_TIMEOUT,
                    AdaptiveResumeCanaryReason.WORK_ITEM_FAILED,
                }
                or self.use_legacy
                or self.executed_work_count != self.planned_work_count
                or not (self.timed_out_work_count or self.failed_work_count)
            ):
                raise ValueError("partial_adaptive_resume_execution_inconsistent")
        elif (
            self.status
            not in {
                AdaptiveResumeCanaryStatus.LEGACY,
                AdaptiveResumeCanaryStatus.CONFLICT,
                AdaptiveResumeCanaryStatus.UNAVAILABLE,
            }
            or not self.use_legacy
            or any(
                (
                    self.planned_work_count,
                    self.executed_work_count,
                    self.successful_work_count,
                    self.timed_out_work_count,
                    self.failed_work_count,
                    self.initial_queue_count,
                    self.escalation_queue_count,
                    self.checkpoint_write_count,
                    self.escalation_checkpoint_count,
                    self.adaptive_output_count,
                )
            )
        ):
            raise ValueError("closed_adaptive_resume_execution_inconsistent")
        return self


@dataclass(frozen=True, slots=True)
class AdaptiveResumeExecutionResultV1:
    output_results: tuple[Any, ...] = field(repr=False)
    legacy_results: tuple[Any, ...] = field(repr=False)
    telemetry: AdaptiveResumeExecutionTelemetryV1
    completed_work_ids: tuple[str, ...] = ()
    timed_out_work_ids: tuple[str, ...] = ()
    failed_work_ids: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if type(self.output_results) is not tuple or type(self.legacy_results) is not tuple:
            raise TypeError("adaptive_resume_execution_results_must_be_tuples")
        if type(self.telemetry) is not AdaptiveResumeExecutionTelemetryV1:
            raise TypeError("adaptive_resume_execution_telemetry_must_be_typed")
        object.__setattr__(
            self,
            "telemetry",
            AdaptiveResumeExecutionTelemetryV1.model_validate(self.telemetry),
        )
        all_ids = self.completed_work_ids + self.timed_out_work_ids + self.failed_work_ids
        if any(type(work_id) is not str or re.fullmatch(r"work-[0-9a-f]{64}", work_id) is None for work_id in all_ids):
            raise ValueError("adaptive_resume_execution_work_id_invalid")
        if len(all_ids) != len(set(all_ids)):
            raise ValueError("adaptive_resume_execution_work_ids_must_be_unique")
        if self.telemetry.use_legacy:
            if self.output_results is not self.legacy_results or all_ids:
                raise ValueError("closed_adaptive_resume_execution_must_preserve_legacy_identity")
        elif (
            len(self.output_results) != self.telemetry.adaptive_output_count
            or len(self.completed_work_ids) != self.telemetry.successful_work_count
            or len(self.timed_out_work_ids) != self.telemetry.timed_out_work_count
            or len(self.failed_work_ids) != self.telemetry.failed_work_count
        ):
            raise ValueError("active_adaptive_resume_execution_result_mismatch")


def _request_refs(request: object) -> tuple[str, str]:
    if type(request) is AdaptiveResumeCanaryRequestV1:
        return request.owner_ref, request.rollback_ref
    return "unavailable", "unavailable"


def _request_legacy_results(request: object) -> tuple[Any, ...]:
    if type(request) is AdaptiveResumeCanaryRequestV1:
        return request.legacy_results
    return ()


def _legacy_plan(
    request: object,
    reason: Literal[
        AdaptiveResumeCanaryReason.CANARY_OFF,
        AdaptiveResumeCanaryReason.ROLLBACK,
        AdaptiveResumeCanaryReason.NO_PENDING_WORK,
    ],
) -> AdaptiveResumeCanaryPlanResultV1:
    owner_ref, rollback_ref = _request_refs(request)
    mode = (
        request.mode
        if type(request) is AdaptiveResumeCanaryRequestV1
        else AdaptiveResumeCanaryMode.OFF
    )
    return AdaptiveResumeCanaryPlanResultV1(
        legacy_results=_request_legacy_results(request),
        telemetry=AdaptiveResumeCanaryTelemetryV1(
            mode=mode,
            status=AdaptiveResumeCanaryStatus.LEGACY,
            reason=reason,
            owner_ref=owner_ref,
            rollback_ref=rollback_ref,
            evaluated_asset_count=0,
            required_pass_count=0,
            completed_pass_count=0,
            pending_pass_count=0,
            initial_queue_count=0,
            escalation_queue_count=0,
            canary_activation_count=0,
            use_legacy=True,
        ),
    )


def _failed_plan(
    request: object,
    *,
    status: Literal[
        AdaptiveResumeCanaryStatus.CONFLICT,
        AdaptiveResumeCanaryStatus.UNAVAILABLE,
    ],
    reason: AdaptiveResumeCanaryReason,
) -> AdaptiveResumeCanaryPlanResultV1:
    owner_ref, rollback_ref = _request_refs(request)
    return AdaptiveResumeCanaryPlanResultV1(
        legacy_results=_request_legacy_results(request),
        telemetry=AdaptiveResumeCanaryTelemetryV1(
            mode=AdaptiveResumeCanaryMode.CANARY,
            status=status,
            reason=reason,
            owner_ref=owner_ref,
            rollback_ref=rollback_ref,
            evaluated_asset_count=0,
            required_pass_count=0,
            completed_pass_count=0,
            pending_pass_count=0,
            initial_queue_count=0,
            escalation_queue_count=0,
            canary_activation_count=0,
            use_legacy=True,
        ),
    )


def _work_id(
    *,
    checkpoint_id: str,
    asset_id: str,
    source_hash: str,
    pass_id: str,
) -> str:
    payload = "\x00".join((checkpoint_id, asset_id, source_hash, pass_id)).encode("ascii")
    return "work-" + hashlib.sha256(_WORK_ITEM_DOMAIN + payload).hexdigest()


def _checkpoint_binding_failure(
    request: AdaptiveResumeCanaryRequestV1,
) -> tuple[AdaptiveResumeCanaryStatus, AdaptiveResumeCanaryReason] | None:
    verification = request.resume_verification
    if verification is None or not verification.verified or verification.checkpoint is None:
        return (
            AdaptiveResumeCanaryStatus.UNAVAILABLE,
            AdaptiveResumeCanaryReason.CHECKPOINT_UNAVAILABLE,
        )
    checkpoint = verification.checkpoint
    bindings = (
        (checkpoint.report_id, request.report_id),
        (checkpoint.report_revision, request.report_revision),
        (checkpoint.algorithm_revision, request.algorithm_revision),
        (checkpoint.source_set_hash, request.source_set_hash),
    )
    if any(not hmac.compare_digest(actual, expected) for actual, expected in bindings):
        return (
            AdaptiveResumeCanaryStatus.CONFLICT,
            AdaptiveResumeCanaryReason.CHECKPOINT_BINDING_CONFLICT,
        )
    return None


def _produce_adaptive_resume_plan(
    request: AdaptiveResumeCanaryRequestV1,
) -> AdaptiveResumeCanaryPlanResultV1:
    from bundleInspector.core.asset_analysis_coverage import (
        AnalysisPassStateV2,
        AssetAnalysisCoverageResultV2,
        AssetCoverageStateV2,
    )

    verification = request.resume_verification
    assert verification is not None and verification.checkpoint is not None
    checkpoint = verification.checkpoint
    if not request.coverage_results:
        return _failed_plan(
            request,
            status=AdaptiveResumeCanaryStatus.UNAVAILABLE,
            reason=AdaptiveResumeCanaryReason.COVERAGE_UNAVAILABLE,
        )

    asset_keys: set[tuple[str, str]] = set()
    complete_count = 0
    required_count = 0
    pending_specs: list[tuple[str, str, str, AdaptiveResumeQueueV1, int]] = []
    for result in request.coverage_results:
        if (
            type(result) is not AssetAnalysisCoverageResultV2
            or result.telemetry.derived_output_count != 1
            or result.coverage is None
        ):
            return _failed_plan(
                request,
                status=AdaptiveResumeCanaryStatus.UNAVAILABLE,
                reason=AdaptiveResumeCanaryReason.COVERAGE_UNAVAILABLE,
            )
        coverage = result.coverage
        if (
            coverage.checkpoint_id is None
            or not hmac.compare_digest(coverage.checkpoint_id, checkpoint.checkpoint_id)
            or not hmac.compare_digest(coverage.algorithm_revision, request.algorithm_revision)
        ):
            return _failed_plan(
                request,
                status=AdaptiveResumeCanaryStatus.CONFLICT,
                reason=AdaptiveResumeCanaryReason.COVERAGE_BINDING_CONFLICT,
            )
        asset_key = (coverage.asset_id, coverage.source_hash)
        if asset_key in asset_keys:
            return _failed_plan(
                request,
                status=AdaptiveResumeCanaryStatus.CONFLICT,
                reason=AdaptiveResumeCanaryReason.COVERAGE_BINDING_CONFLICT,
            )
        asset_keys.add(asset_key)
        if (
            coverage.soft_budget_ms is None
            or coverage.hard_budget_ms is None
            or coverage.soft_budget_ms <= 0
            or coverage.hard_budget_ms <= 0
            or coverage.soft_budget_ms > coverage.hard_budget_ms
        ):
            return _failed_plan(
                request,
                status=AdaptiveResumeCanaryStatus.UNAVAILABLE,
                reason=AdaptiveResumeCanaryReason.BUDGET_UNAVAILABLE,
            )
        if coverage.state is AssetCoverageStateV2.UNAVAILABLE:
            return _failed_plan(
                request,
                status=AdaptiveResumeCanaryStatus.UNAVAILABLE,
                reason=AdaptiveResumeCanaryReason.COVERAGE_UNAVAILABLE,
            )
        required_count += len(coverage.required_pass_matrix)
        for matrix_item in coverage.required_pass_matrix:
            if matrix_item.state is AnalysisPassStateV2.COMPLETE:
                complete_count += 1
                continue
            if matrix_item.state not in {
                AnalysisPassStateV2.PENDING,
                AnalysisPassStateV2.TIMED_OUT,
            } or not matrix_item.retryable:
                return _failed_plan(
                    request,
                    status=AdaptiveResumeCanaryStatus.UNAVAILABLE,
                    reason=AdaptiveResumeCanaryReason.REQUIRED_PASS_CONFLICT,
                )
            queue = (
                AdaptiveResumeQueueV1.ESCALATION
                if matrix_item.state is AnalysisPassStateV2.TIMED_OUT
                or coverage.elapsed_ms >= coverage.soft_budget_ms
                else AdaptiveResumeQueueV1.INITIAL
            )
            pending_specs.append(
                (
                    coverage.asset_id,
                    coverage.source_hash,
                    matrix_item.pass_id,
                    queue,
                    coverage.hard_budget_ms,
                )
            )

    if not pending_specs:
        return _legacy_plan(request, AdaptiveResumeCanaryReason.NO_PENDING_WORK)
    if len(pending_specs) > MAX_ADAPTIVE_RESUME_WORK_ITEMS:
        return _failed_plan(
            request,
            status=AdaptiveResumeCanaryStatus.UNAVAILABLE,
            reason=AdaptiveResumeCanaryReason.WORK_ITEM_BOUND_EXCEEDED,
        )
    pending_specs.sort(
        key=lambda item: (
            0 if item[3] is AdaptiveResumeQueueV1.INITIAL else 1,
            item[0],
            item[2],
            item[1],
        )
    )
    work_items = tuple(
        AdaptiveResumeWorkItemV1(
            work_id=_work_id(
                checkpoint_id=checkpoint.checkpoint_id,
                asset_id=asset_id,
                source_hash=source_hash,
                pass_id=pass_id,
            ),
            asset_id=asset_id,
            source_hash=source_hash,
            pass_id=pass_id,
            queue=queue,
            hard_budget_ms=hard_budget_ms,
            checkpoint_id=checkpoint.checkpoint_id,
            algorithm_revision=request.algorithm_revision,
            stable_sequence=sequence,
        )
        for sequence, (asset_id, source_hash, pass_id, queue, hard_budget_ms) in enumerate(
            pending_specs
        )
    )
    initial_count = sum(item.queue is AdaptiveResumeQueueV1.INITIAL for item in work_items)
    escalation_count = len(work_items) - initial_count
    plan = AdaptiveResumePlanV1(
        checkpoint_id=checkpoint.checkpoint_id,
        algorithm_revision=request.algorithm_revision,
        asset_count=len(asset_keys),
        required_pass_count=required_count,
        completed_pass_count=complete_count,
        pending_pass_count=len(work_items),
        initial_queue_count=initial_count,
        escalation_queue_count=escalation_count,
        work_items=work_items,
    )
    return AdaptiveResumeCanaryPlanResultV1(
        legacy_results=request.legacy_results,
        telemetry=AdaptiveResumeCanaryTelemetryV1(
            mode=request.mode,
            status=AdaptiveResumeCanaryStatus.READY,
            reason=AdaptiveResumeCanaryReason.CONFORMANT,
            owner_ref=request.owner_ref,
            rollback_ref=request.rollback_ref,
            evaluated_asset_count=len(asset_keys),
            required_pass_count=required_count,
            completed_pass_count=complete_count,
            pending_pass_count=len(work_items),
            initial_queue_count=initial_count,
            escalation_queue_count=escalation_count,
            canary_activation_count=1,
            use_legacy=False,
        ),
        plan=plan,
        request=request,
    )


def build_adaptive_resume_canary_plan(
    request: AdaptiveResumeCanaryRequestV1 | object | None,
) -> AdaptiveResumeCanaryPlanResultV1:
    """Build a closed pending-only plan or retain the exact legacy scheduler result."""
    if request is None:
        return _legacy_plan(request, AdaptiveResumeCanaryReason.CANARY_OFF)
    if type(request) is not AdaptiveResumeCanaryRequestV1:
        return _failed_plan(
            request,
            status=AdaptiveResumeCanaryStatus.UNAVAILABLE,
            reason=AdaptiveResumeCanaryReason.PRODUCER_UNAVAILABLE,
        )
    if request.mode is AdaptiveResumeCanaryMode.OFF:
        return _legacy_plan(request, AdaptiveResumeCanaryReason.CANARY_OFF)
    if request.mode is AdaptiveResumeCanaryMode.ROLLBACK:
        return _legacy_plan(request, AdaptiveResumeCanaryReason.ROLLBACK)
    checkpoint_failure = _checkpoint_binding_failure(request)
    if checkpoint_failure is not None:
        status, reason = checkpoint_failure
        if status is AdaptiveResumeCanaryStatus.CONFLICT:
            return _failed_plan(
                request,
                status=AdaptiveResumeCanaryStatus.CONFLICT,
                reason=reason,
            )
        return _failed_plan(
            request,
            status=AdaptiveResumeCanaryStatus.UNAVAILABLE,
            reason=reason,
        )
    try:
        return _produce_adaptive_resume_plan(request)
    except Exception:
        return _failed_plan(
            request,
            status=AdaptiveResumeCanaryStatus.UNAVAILABLE,
            reason=AdaptiveResumeCanaryReason.PRODUCER_UNAVAILABLE,
        )


def closed_adaptive_resume_execution(
    plan_result: AdaptiveResumeCanaryPlanResultV1,
    *,
    status: Literal[
        AdaptiveResumeCanaryStatus.LEGACY,
        AdaptiveResumeCanaryStatus.CONFLICT,
        AdaptiveResumeCanaryStatus.UNAVAILABLE,
    ],
    reason: AdaptiveResumeCanaryReason,
) -> AdaptiveResumeExecutionResultV1:
    """Return the exact legacy tuple after off/rollback or a failed activation boundary."""
    return AdaptiveResumeExecutionResultV1(
        output_results=plan_result.legacy_results,
        legacy_results=plan_result.legacy_results,
        telemetry=AdaptiveResumeExecutionTelemetryV1(
            mode=plan_result.telemetry.mode,
            status=status,
            reason=reason,
            planned_work_count=0,
            executed_work_count=0,
            successful_work_count=0,
            timed_out_work_count=0,
            failed_work_count=0,
            initial_queue_count=0,
            escalation_queue_count=0,
            checkpoint_write_count=0,
            escalation_checkpoint_count=0,
            adaptive_output_count=0,
            use_legacy=True,
        ),
    )


def completed_adaptive_resume_execution(
    plan_result: AdaptiveResumeCanaryPlanResultV1,
    *,
    output_results: tuple[Any, ...],
    completed_work_ids: tuple[str, ...],
    timed_out_work_ids: tuple[str, ...],
    failed_work_ids: tuple[str, ...],
    checkpoint_write_count: int,
    escalation_checkpoint_count: Literal[0, 1],
) -> AdaptiveResumeExecutionResultV1:
    """Close counts for one deterministic, item-isolated canary execution."""
    if plan_result.plan is None:
        raise ValueError("ready_adaptive_resume_plan_required")
    status = (
        AdaptiveResumeCanaryStatus.PARTIAL
        if timed_out_work_ids or failed_work_ids
        else AdaptiveResumeCanaryStatus.ACTIVE
    )
    reason = (
        AdaptiveResumeCanaryReason.HARD_TIMEOUT
        if timed_out_work_ids
        else (
            AdaptiveResumeCanaryReason.WORK_ITEM_FAILED
            if failed_work_ids
            else AdaptiveResumeCanaryReason.CONFORMANT
        )
    )
    return AdaptiveResumeExecutionResultV1(
        output_results=output_results,
        legacy_results=plan_result.legacy_results,
        telemetry=AdaptiveResumeExecutionTelemetryV1(
            mode=plan_result.telemetry.mode,
            status=status,
            reason=reason,
            planned_work_count=len(plan_result.plan.work_items),
            executed_work_count=(
                len(completed_work_ids) + len(timed_out_work_ids) + len(failed_work_ids)
            ),
            successful_work_count=len(completed_work_ids),
            timed_out_work_count=len(timed_out_work_ids),
            failed_work_count=len(failed_work_ids),
            initial_queue_count=plan_result.plan.initial_queue_count,
            escalation_queue_count=plan_result.plan.escalation_queue_count,
            checkpoint_write_count=checkpoint_write_count,
            escalation_checkpoint_count=escalation_checkpoint_count,
            adaptive_output_count=len(output_results),
            use_legacy=False,
        ),
        completed_work_ids=completed_work_ids,
        timed_out_work_ids=timed_out_work_ids,
        failed_work_ids=failed_work_ids,
    )


def _contains_forbidden_field(value: object) -> bool:
    if isinstance(value, dict):
        for raw_name, child in value.items():
            if str(raw_name).casefold() in FORBIDDEN_ADAPTIVE_RESUME_FIELD_NAMES:
                return True
            if _contains_forbidden_field(child):
                return True
    elif isinstance(value, (list, tuple)):
        return any(_contains_forbidden_field(child) for child in value)
    return False


def adaptive_resume_canary_wire_bytes(
    result: AdaptiveResumeCanaryPlanResultV1 | AdaptiveResumeExecutionResultV1,
) -> bytes:
    """Serialize only raw-free plan/telemetry; payload results and checkpoint authority stay local."""
    from bundleInspector.mcp_server.contract.canonical import canonical_json_bytes

    payload: dict[str, object]
    if type(result) is AdaptiveResumeCanaryPlanResultV1:
        payload = {
            "telemetry": result.telemetry.model_dump(mode="json"),
            "plan": result.plan.model_dump(mode="json") if result.plan is not None else None,
        }
    elif type(result) is AdaptiveResumeExecutionResultV1:
        payload = {
            "telemetry": result.telemetry.model_dump(mode="json"),
            "completed_work_ids": list(result.completed_work_ids),
            "timed_out_work_ids": list(result.timed_out_work_ids),
            "failed_work_ids": list(result.failed_work_ids),
        }
    else:
        raise TypeError("adaptive_resume_wire_result_must_be_typed")
    if _contains_forbidden_field(payload):
        raise ValueError("adaptive_resume_wire_contains_forbidden_field")
    encoded = canonical_json_bytes(payload)
    if len(encoded) > MAX_ADAPTIVE_RESUME_WIRE_BYTES:
        raise ValueError("adaptive_resume_wire_exceeds_bound")
    return encoded
