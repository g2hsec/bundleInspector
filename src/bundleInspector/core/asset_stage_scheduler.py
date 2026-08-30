"""Typed adaptive deadlines and per-item process isolation for asset stages.

The scheduler deliberately keeps payloads and successful values outside its serializable
contracts.  A work item owns one disposable, single-process supervisor, so enforcing a hard
deadline cannot cancel a sibling that happens to be running at the same time.
"""

from __future__ import annotations

import asyncio
import hashlib
import inspect
import json
import math
import os
import re
import sys
import time
from collections.abc import Awaitable, Callable, Mapping, Sequence
from concurrent.futures import Executor, ProcessPoolExecutor
from concurrent.futures.process import BrokenProcessPool
from copy import deepcopy
from dataclasses import dataclass, field
from enum import Enum
from typing import Annotated, Any, Final, Literal, TypeVar, cast

from pydantic import BaseModel, ConfigDict, Field, StrictBool, model_validator

ASSET_STAGE_WORK_ITEM_SCHEMA_REVISION: Final[
    Literal["asset-stage-work-item-v2"]
] = "asset-stage-work-item-v2"
ASSET_STAGE_CHECKPOINT_SCHEMA_REVISION: Final[
    Literal["asset-stage-checkpoint-v2"]
] = "asset-stage-checkpoint-v2"
DEADLINE_PROFILE_SCHEMA_REVISION: Final[
    Literal["asset-stage-deadline-profile-v1"]
] = "asset-stage-deadline-profile-v1"
DEADLINE_DERIVATION_REVISION: Final[
    Literal["origin-upper-envelope-v1"]
] = "origin-upper-envelope-v1"

MAX_COMPLEXITY_ESTIMATE: Final = 2**31 - 1
MAX_REQUIRED_PASSES: Final = 256
MAX_STAGE_WORK_ITEMS: Final = 100_000
MAX_STAGE_CONCURRENCY: Final = 256
MAX_DEADLINE_SECONDS: Final = 3600.0
MAX_TERMINATION_WAIT_SECONDS: Final = 1.0

_HEX_64 = re.compile(r"[0-9a-f]{64}\Z")
_REVISION = re.compile(r"[a-z0-9][a-z0-9._-]{0,127}\Z")
_JOB_REF = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,127}\Z")
_ASSET_REF = re.compile(r"asset-[0-9a-f]{32}\Z")
_CONTENT_REF = re.compile(r"content-[0-9a-f]{32,64}\Z")
_PASS_ID = re.compile(r"[a-z0-9][a-z0-9._-]{0,127}\Z")

Revision = Annotated[str, Field(pattern=r"^[a-z0-9][a-z0-9._-]{0,127}$", strict=True)]
LowerHexDigest = Annotated[str, Field(pattern=r"^[0-9a-f]{64}$", strict=True)]
PositiveSeconds = Annotated[float, Field(gt=0.0, le=MAX_DEADLINE_SECONDS)]
NonNegativeCount = Annotated[int, Field(ge=0, le=2**63 - 1, strict=True)]
ComplexityEstimate = Annotated[
    int,
    Field(ge=0, le=MAX_COMPLEXITY_ESTIMATE, strict=True),
]
PassId = Annotated[str, Field(pattern=r"^[a-z0-9][a-z0-9._-]{0,127}$", strict=True)]


class AssetStageV2(str, Enum):
    PARSE = "parse"
    ANALYZE = "analyze"


class AssetStageCostClassV2(str, Enum):
    TINY = "tiny"
    NORMAL = "normal"
    LARGE = "large"
    EXTREME = "extreme"


class DeadlineBenchmarkDimensionV1(str, Enum):
    INPUT_BYTES = "input_bytes"
    COMPLEXITY = "complexity"


class AssetStageTerminalKindV2(str, Enum):
    COMPLETED = "completed"
    HARD_TIMEOUT = "hard_timeout"
    TASK_FAILED = "task_failed"
    INFRASTRUCTURE_FAILED = "infrastructure_failed"


class AssetStageFailureKindV2(str, Enum):
    NONE = "none"
    HARD_TIMEOUT = "hard_timeout"
    TASK_EXCEPTION = "task_exception"
    BROKEN_PROCESS_POOL = "broken_process_pool"
    PROCESS_IO_FAILURE = "process_io_failure"
    SUPERVISOR_UNAVAILABLE = "supervisor_unavailable"


_ClosedModelT = TypeVar("_ClosedModelT", bound="_ClosedModel")


class _ClosedModel(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, revalidate_instances="always")

    def model_copy(
        self: _ClosedModelT,
        *,
        update: Mapping[str, Any] | None = None,
        deep: bool = False,
    ) -> _ClosedModelT:
        payload = self.model_dump(mode="python", round_trip=True)
        if deep:
            payload = deepcopy(payload)
        if update:
            payload.update(update)
        return cast(_ClosedModelT, type(self).model_validate(payload))


class DeadlineBenchmarkObservationV1(_ClosedModel):
    """One p95 measurement from a versioned, immutable benchmark result."""

    observation_id: Revision
    dimension: DeadlineBenchmarkDimensionV1
    magnitude: Annotated[int, Field(gt=0, le=2**63 - 1, strict=True)]
    p95_seconds: PositiveSeconds
    source_scenario_sha256: LowerHexDigest


def _derived_rate(
    observations: Sequence[DeadlineBenchmarkObservationV1],
    dimension: DeadlineBenchmarkDimensionV1,
) -> float:
    matching = [item for item in observations if item.dimension is dimension]
    if not matching:
        raise ValueError(f"deadline_profile_missing_{dimension.value}_observation")
    return max(item.p95_seconds / item.magnitude for item in matching)


def _float_token(value: float) -> str:
    return format(value, ".17g")


def _profile_fingerprint(
    *,
    profile_revision: str,
    benchmark_revision: str,
    benchmark_result_sha256: str,
    observations: Sequence[DeadlineBenchmarkObservationV1],
    bytes_seconds_per_byte: float,
    complexity_seconds_per_unit: float,
    soft_min_seconds: float,
    soft_max_seconds: float,
    hard_multiplier: float,
    hard_min_seconds: float,
    profile_hard_max_seconds: float,
) -> str:
    payload = {
        "schema_revision": DEADLINE_PROFILE_SCHEMA_REVISION,
        "derivation_revision": DEADLINE_DERIVATION_REVISION,
        "profile_revision": profile_revision,
        "benchmark_revision": benchmark_revision,
        "benchmark_result_sha256": benchmark_result_sha256,
        "observations": [item.model_dump(mode="json") for item in observations],
        "base_seconds": "0",
        "bytes_seconds_per_byte": _float_token(bytes_seconds_per_byte),
        "complexity_seconds_per_unit": _float_token(complexity_seconds_per_unit),
        "soft_min_seconds": _float_token(soft_min_seconds),
        "soft_max_seconds": _float_token(soft_max_seconds),
        "hard_multiplier": _float_token(hard_multiplier),
        "hard_min_seconds": _float_token(hard_min_seconds),
        "profile_hard_max_seconds": _float_token(profile_hard_max_seconds),
    }
    encoded = json.dumps(
        payload,
        ensure_ascii=True,
        allow_nan=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("ascii")
    return hashlib.sha256(encoded).hexdigest()


class MeasuredDeadlineProfileV1(_ClosedModel):
    """Closed policy whose two workload coefficients are derived from p95 observations."""

    schema_revision: Literal["asset-stage-deadline-profile-v1"] = (
        DEADLINE_PROFILE_SCHEMA_REVISION
    )
    derivation_revision: Literal["origin-upper-envelope-v1"] = (
        DEADLINE_DERIVATION_REVISION
    )
    profile_revision: Revision
    benchmark_revision: Revision
    benchmark_result_sha256: LowerHexDigest
    observations: tuple[DeadlineBenchmarkObservationV1, ...] = Field(min_length=2, max_length=64)
    base_seconds: Literal[0.0] = 0.0
    bytes_seconds_per_byte: Annotated[float, Field(gt=0.0, allow_inf_nan=False)]
    complexity_seconds_per_unit: Annotated[float, Field(gt=0.0, allow_inf_nan=False)]
    soft_min_seconds: PositiveSeconds
    soft_max_seconds: PositiveSeconds
    hard_multiplier: Annotated[float, Field(ge=1.0, le=100.0, allow_inf_nan=False)]
    hard_min_seconds: PositiveSeconds
    profile_hard_max_seconds: PositiveSeconds
    fingerprint: LowerHexDigest

    @model_validator(mode="after")
    def _validate_measured_profile(self) -> MeasuredDeadlineProfileV1:
        ids = tuple(item.observation_id for item in self.observations)
        if ids != tuple(sorted(ids)) or len(ids) != len(set(ids)):
            raise ValueError("deadline_profile_observations_must_be_sorted_unique")
        expected_bytes_rate = _derived_rate(
            self.observations,
            DeadlineBenchmarkDimensionV1.INPUT_BYTES,
        )
        expected_complexity_rate = _derived_rate(
            self.observations,
            DeadlineBenchmarkDimensionV1.COMPLEXITY,
        )
        if not math.isclose(
            self.bytes_seconds_per_byte,
            expected_bytes_rate,
            rel_tol=1e-12,
            abs_tol=0.0,
        ):
            raise ValueError("deadline_profile_bytes_coefficient_not_measured")
        if not math.isclose(
            self.complexity_seconds_per_unit,
            expected_complexity_rate,
            rel_tol=1e-12,
            abs_tol=0.0,
        ):
            raise ValueError("deadline_profile_complexity_coefficient_not_measured")
        if self.soft_min_seconds > self.soft_max_seconds:
            raise ValueError("deadline_profile_soft_bounds_invalid")
        if self.hard_min_seconds > self.profile_hard_max_seconds:
            raise ValueError("deadline_profile_hard_bounds_invalid")
        if self.soft_max_seconds > self.profile_hard_max_seconds:
            raise ValueError("deadline_profile_soft_max_exceeds_hard_max")
        expected_fingerprint = _profile_fingerprint(
            profile_revision=self.profile_revision,
            benchmark_revision=self.benchmark_revision,
            benchmark_result_sha256=self.benchmark_result_sha256,
            observations=self.observations,
            bytes_seconds_per_byte=self.bytes_seconds_per_byte,
            complexity_seconds_per_unit=self.complexity_seconds_per_unit,
            soft_min_seconds=self.soft_min_seconds,
            soft_max_seconds=self.soft_max_seconds,
            hard_multiplier=self.hard_multiplier,
            hard_min_seconds=self.hard_min_seconds,
            profile_hard_max_seconds=self.profile_hard_max_seconds,
        )
        if not hmac_compare_digest(self.fingerprint, expected_fingerprint):
            raise ValueError("deadline_profile_fingerprint_mismatch")
        return self


def hmac_compare_digest(left: str, right: str) -> bool:
    """Keep digest comparison local without importing persistence or publication authority."""
    import hmac

    return hmac.compare_digest(left, right)


def build_measured_deadline_profile_v1(
    *,
    profile_revision: str,
    benchmark_revision: str,
    benchmark_result_sha256: str,
    observations: Sequence[DeadlineBenchmarkObservationV1],
    soft_min_seconds: float,
    soft_max_seconds: float,
    hard_multiplier: float,
    hard_min_seconds: float,
    profile_hard_max_seconds: float,
) -> MeasuredDeadlineProfileV1:
    """Derive, bind, and validate a deadline profile from committed observations."""
    canonical_observations = tuple(sorted(observations, key=lambda item: item.observation_id))
    if any(type(item) is not DeadlineBenchmarkObservationV1 for item in canonical_observations):
        raise TypeError("deadline_observations_must_be_typed")
    bytes_rate = _derived_rate(
        canonical_observations,
        DeadlineBenchmarkDimensionV1.INPUT_BYTES,
    )
    complexity_rate = _derived_rate(
        canonical_observations,
        DeadlineBenchmarkDimensionV1.COMPLEXITY,
    )
    fingerprint = _profile_fingerprint(
        profile_revision=profile_revision,
        benchmark_revision=benchmark_revision,
        benchmark_result_sha256=benchmark_result_sha256,
        observations=canonical_observations,
        bytes_seconds_per_byte=bytes_rate,
        complexity_seconds_per_unit=complexity_rate,
        soft_min_seconds=soft_min_seconds,
        soft_max_seconds=soft_max_seconds,
        hard_multiplier=hard_multiplier,
        hard_min_seconds=hard_min_seconds,
        profile_hard_max_seconds=profile_hard_max_seconds,
    )
    return MeasuredDeadlineProfileV1(
        profile_revision=profile_revision,
        benchmark_revision=benchmark_revision,
        benchmark_result_sha256=benchmark_result_sha256,
        observations=canonical_observations,
        bytes_seconds_per_byte=bytes_rate,
        complexity_seconds_per_unit=complexity_rate,
        soft_min_seconds=soft_min_seconds,
        soft_max_seconds=soft_max_seconds,
        hard_multiplier=hard_multiplier,
        hard_min_seconds=hard_min_seconds,
        profile_hard_max_seconds=profile_hard_max_seconds,
        fingerprint=fingerprint,
    )


# Exact observations are copied from benchmarks/baselines/detection.json.  The benchmark result
# digest and each fixture digest make drift reviewable; the coefficients themselves are computed
# by build_measured_deadline_profile_v1 and cannot be independently edited.
_COMMITTED_DEADLINE_OBSERVATIONS: Final = (
    DeadlineBenchmarkObservationV1(
        observation_id="modern-parse.p95",
        dimension=DeadlineBenchmarkDimensionV1.INPUT_BYTES,
        magnitude=1_048_576,
        p95_seconds=0.871949,
        source_scenario_sha256=(
            "680367a475b6c3996dd075cc1a06e6be0e7933c7e147494c2d26882314283a34"
        ),
    ),
    DeadlineBenchmarkObservationV1(
        observation_id="taint-work-1280.p95",
        dimension=DeadlineBenchmarkDimensionV1.COMPLEXITY,
        magnitude=10_241,
        p95_seconds=0.058072,
        source_scenario_sha256=(
            "c41324beab195457a3db77dab7c2dd3ae088565f6a6c18332120de8b64a7c534"
        ),
    ),
    DeadlineBenchmarkObservationV1(
        observation_id="taint-work-160.p95",
        dimension=DeadlineBenchmarkDimensionV1.COMPLEXITY,
        magnitude=1_281,
        p95_seconds=0.006875,
        source_scenario_sha256=(
            "d017099c642e64a9fc583a38dd29c6af59e738597a5e3e30de9b758146aa6b55"
        ),
    ),
    DeadlineBenchmarkObservationV1(
        observation_id="taint-work-320.p95",
        dimension=DeadlineBenchmarkDimensionV1.COMPLEXITY,
        magnitude=2_561,
        p95_seconds=0.013422,
        source_scenario_sha256=(
            "db034185f800fb3118e6ea41160f08ae5e7e6b36e805b442db54b2ecc6b0386c"
        ),
    ),
    DeadlineBenchmarkObservationV1(
        observation_id="taint-work-640.p95",
        dimension=DeadlineBenchmarkDimensionV1.COMPLEXITY,
        magnitude=5_121,
        p95_seconds=0.028297,
        source_scenario_sha256=(
            "479e28ae768db59e8e8ae1cfa4cae39e5187a635c473524c203d651bc3a6aa1c"
        ),
    ),
)

DEFAULT_MEASURED_DEADLINE_PROFILE_V1: Final = build_measured_deadline_profile_v1(
    profile_revision="detection-linux-x86_64-python3.13-v1",
    benchmark_revision="detection-baseline-v1",
    benchmark_result_sha256=(
        "0bfa13e6c38824763e7870ea0febda5a0db889c23d188203ffdfc46fa37b1534"
    ),
    observations=_COMMITTED_DEADLINE_OBSERVATIONS,
    soft_min_seconds=0.1,
    soft_max_seconds=300.0,
    hard_multiplier=2.0,
    hard_min_seconds=0.1,
    profile_hard_max_seconds=600.0,
)


class AssetStageDeadlinesV2(_ClosedModel):
    soft_deadline: PositiveSeconds
    hard_deadline: PositiveSeconds
    cost_class: AssetStageCostClassV2
    profile_revision: Revision
    profile_fingerprint: LowerHexDigest

    @model_validator(mode="after")
    def _validate_order(self) -> AssetStageDeadlinesV2:
        if self.soft_deadline > self.hard_deadline:
            raise ValueError("asset_stage_soft_deadline_exceeds_hard_deadline")
        return self


def _clamp(value: float, lower: float, upper: float) -> float:
    return max(lower, min(value, upper))


def _cost_class(
    profile: MeasuredDeadlineProfileV1,
    *,
    input_bytes: int,
    complexity_estimate: int,
) -> AssetStageCostClassV2:
    byte_magnitudes = tuple(
        item.magnitude
        for item in profile.observations
        if item.dimension is DeadlineBenchmarkDimensionV1.INPUT_BYTES
    )
    complexity_magnitudes = tuple(
        item.magnitude
        for item in profile.observations
        if item.dimension is DeadlineBenchmarkDimensionV1.COMPLEXITY
    )
    if input_bytes <= min(byte_magnitudes) and complexity_estimate <= min(
        complexity_magnitudes
    ):
        return AssetStageCostClassV2.TINY
    if input_bytes <= max(byte_magnitudes) and complexity_estimate <= max(
        complexity_magnitudes
    ):
        return AssetStageCostClassV2.NORMAL
    if input_bytes <= 4 * max(byte_magnitudes) and complexity_estimate <= 4 * max(
        complexity_magnitudes
    ):
        return AssetStageCostClassV2.LARGE
    return AssetStageCostClassV2.EXTREME


def derive_asset_stage_deadlines(
    profile: MeasuredDeadlineProfileV1,
    *,
    input_bytes: int,
    complexity_estimate: int,
    caller_hard_max_seconds: float | None = None,
) -> AssetStageDeadlinesV2:
    """Apply the measured formula, optionally narrowing it with a legacy caller hard cap."""
    if type(profile) is not MeasuredDeadlineProfileV1:
        raise TypeError("deadline_profile_must_be_typed")
    if type(input_bytes) is not int or not 0 <= input_bytes <= 2**63 - 1:
        raise ValueError("asset_stage_input_bytes_invalid")
    if (
        type(complexity_estimate) is not int
        or not 0 <= complexity_estimate <= MAX_COMPLEXITY_ESTIMATE
    ):
        raise ValueError("asset_stage_complexity_estimate_invalid")
    effective_hard_max = profile.profile_hard_max_seconds
    if caller_hard_max_seconds is not None:
        if (
            isinstance(caller_hard_max_seconds, bool)
            or not isinstance(caller_hard_max_seconds, (int, float))
            or not math.isfinite(caller_hard_max_seconds)
            or caller_hard_max_seconds <= 0.0
        ):
            raise ValueError("caller_hard_max_seconds_invalid")
        effective_hard_max = min(effective_hard_max, float(caller_hard_max_seconds))
    if effective_hard_max < max(profile.soft_min_seconds, profile.hard_min_seconds):
        raise ValueError("caller_hard_max_seconds_below_profile_minimum")

    predicted_soft = (
        profile.base_seconds
        + input_bytes * profile.bytes_seconds_per_byte
        + complexity_estimate * profile.complexity_seconds_per_unit
    )
    soft_deadline = _clamp(
        predicted_soft,
        profile.soft_min_seconds,
        min(profile.soft_max_seconds, effective_hard_max),
    )
    hard_deadline = _clamp(
        soft_deadline * profile.hard_multiplier,
        max(profile.hard_min_seconds, soft_deadline),
        effective_hard_max,
    )
    return AssetStageDeadlinesV2(
        soft_deadline=soft_deadline,
        hard_deadline=hard_deadline,
        cost_class=_cost_class(
            profile,
            input_bytes=input_bytes,
            complexity_estimate=complexity_estimate,
        ),
        profile_revision=profile.profile_revision,
        profile_fingerprint=profile.fingerprint,
    )


class AssetStageWorkItemV2(_ClosedModel):
    schema_revision: Literal["asset-stage-work-item-v2"] = (
        ASSET_STAGE_WORK_ITEM_SCHEMA_REVISION
    )
    job_id: Annotated[str, Field(min_length=1, max_length=128, strict=True)]
    asset_ref: Annotated[str, Field(pattern=r"^asset-[0-9a-f]{32}$", strict=True)]
    content_ref: Annotated[
        str,
        Field(pattern=r"^content-[0-9a-f]{32,64}$", strict=True),
    ]
    stage: AssetStageV2
    attempt: Annotated[int, Field(ge=1, le=2**31 - 1, strict=True)]
    input_bytes: NonNegativeCount
    complexity_estimate: ComplexityEstimate
    soft_deadline: PositiveSeconds
    hard_deadline: PositiveSeconds
    required_passes: tuple[PassId, ...] = Field(min_length=1, max_length=MAX_REQUIRED_PASSES)
    checkpoint_generation: NonNegativeCount
    profile_revision: Revision
    profile_fingerprint: LowerHexDigest
    cost_class: AssetStageCostClassV2

    @model_validator(mode="after")
    def _validate_work_item(self) -> AssetStageWorkItemV2:
        if _JOB_REF.fullmatch(self.job_id) is None:
            raise ValueError("asset_stage_job_id_must_be_opaque")
        if self.soft_deadline > self.hard_deadline:
            raise ValueError("asset_stage_soft_deadline_exceeds_hard_deadline")
        if self.required_passes != tuple(sorted(set(self.required_passes))):
            raise ValueError("asset_stage_required_passes_must_be_sorted_unique")
        return self


def build_asset_stage_work_item_v2(
    *,
    job_id: str,
    asset_ref: str,
    content_ref: str,
    stage: AssetStageV2 | Literal["parse", "analyze"],
    attempt: int,
    input_bytes: int,
    complexity_estimate: int,
    required_passes: Sequence[str],
    checkpoint_generation: int,
    profile: MeasuredDeadlineProfileV1 = DEFAULT_MEASURED_DEADLINE_PROFILE_V1,
    caller_hard_max_seconds: float | None = None,
) -> AssetStageWorkItemV2:
    deadlines = derive_asset_stage_deadlines(
        profile,
        input_bytes=input_bytes,
        complexity_estimate=complexity_estimate,
        caller_hard_max_seconds=caller_hard_max_seconds,
    )
    return AssetStageWorkItemV2(
        job_id=job_id,
        asset_ref=asset_ref,
        content_ref=content_ref,
        stage=stage,
        attempt=attempt,
        input_bytes=input_bytes,
        complexity_estimate=complexity_estimate,
        soft_deadline=deadlines.soft_deadline,
        hard_deadline=deadlines.hard_deadline,
        required_passes=tuple(sorted(required_passes)),
        checkpoint_generation=checkpoint_generation,
        profile_revision=deadlines.profile_revision,
        profile_fingerprint=deadlines.profile_fingerprint,
        cost_class=deadlines.cost_class,
    )


class AssetStageCheckpointProjectionV2(_ClosedModel):
    """Raw-free terminal projection suitable for caller-owned checkpoint state."""

    schema_revision: Literal["asset-stage-checkpoint-v2"] = (
        ASSET_STAGE_CHECKPOINT_SCHEMA_REVISION
    )
    job_id: Annotated[str, Field(min_length=1, max_length=128, strict=True)]
    asset_ref: Annotated[str, Field(pattern=r"^asset-[0-9a-f]{32}$", strict=True)]
    content_ref: Annotated[
        str,
        Field(pattern=r"^content-[0-9a-f]{32,64}$", strict=True),
    ]
    stage: AssetStageV2
    attempt: Annotated[int, Field(ge=1, le=2**31 - 1, strict=True)]
    required_passes: tuple[PassId, ...] = Field(min_length=1, max_length=MAX_REQUIRED_PASSES)
    completed_passes: tuple[PassId, ...] = Field(max_length=MAX_REQUIRED_PASSES)
    pending_passes: tuple[PassId, ...] = Field(max_length=MAX_REQUIRED_PASSES)
    checkpoint_generation: NonNegativeCount
    input_bytes: NonNegativeCount
    complexity_estimate: ComplexityEstimate
    cost_class: AssetStageCostClassV2
    soft_deadline: PositiveSeconds
    hard_deadline: PositiveSeconds
    soft_budget_ms: NonNegativeCount
    hard_budget_ms: NonNegativeCount
    profile_revision: Revision
    profile_fingerprint: LowerHexDigest
    elapsed_ms: NonNegativeCount
    retry_count: Annotated[int, Field(ge=0, le=1, strict=True)]
    soft_deadline_reached: StrictBool
    terminal_kind: AssetStageTerminalKindV2
    failure_kind: AssetStageFailureKindV2
    retryable: Literal[False] = False

    @model_validator(mode="after")
    def _validate_projection(self) -> AssetStageCheckpointProjectionV2:
        if _JOB_REF.fullmatch(self.job_id) is None:
            raise ValueError("asset_stage_job_id_must_be_opaque")
        required = set(self.required_passes)
        completed = set(self.completed_passes)
        pending = set(self.pending_passes)
        for values, name in (
            (self.required_passes, "required_passes"),
            (self.completed_passes, "completed_passes"),
            (self.pending_passes, "pending_passes"),
        ):
            if values != tuple(sorted(set(values))):
                raise ValueError(f"asset_stage_{name}_must_be_sorted_unique")
        if completed & pending or completed | pending != required:
            raise ValueError("asset_stage_pass_projection_does_not_reconcile")
        if self.soft_deadline > self.hard_deadline or self.soft_budget_ms > self.hard_budget_ms:
            raise ValueError("asset_stage_checkpoint_deadlines_invalid")
        if self.terminal_kind is AssetStageTerminalKindV2.COMPLETED:
            if self.failure_kind is not AssetStageFailureKindV2.NONE or self.pending_passes:
                raise ValueError("completed_asset_stage_projection_invalid")
        elif (
            self.failure_kind is AssetStageFailureKindV2.NONE
            or self.completed_passes
            or not self.pending_passes
        ):
            raise ValueError("failed_asset_stage_projection_invalid")
        return self


@dataclass(frozen=True, slots=True)
class AssetStageTerminalOutcomeV2:
    """Terminal typed result; ``result`` is intentionally excluded from checkpoint serialization."""

    item: AssetStageWorkItemV2
    terminal_kind: AssetStageTerminalKindV2
    failure_kind: AssetStageFailureKindV2
    checkpoint: AssetStageCheckpointProjectionV2
    result: Any = field(default=None, repr=False, compare=False)

    def __post_init__(self) -> None:
        if type(self.item) is not AssetStageWorkItemV2:
            raise TypeError("asset_stage_outcome_item_must_be_typed")
        if type(self.checkpoint) is not AssetStageCheckpointProjectionV2:
            raise TypeError("asset_stage_outcome_checkpoint_must_be_typed")
        if (
            self.checkpoint.asset_ref != self.item.asset_ref
            or self.checkpoint.content_ref != self.item.content_ref
            or self.checkpoint.stage is not self.item.stage
            or self.checkpoint.attempt != self.item.attempt
            or self.checkpoint.terminal_kind is not self.terminal_kind
            or self.checkpoint.failure_kind is not self.failure_kind
        ):
            raise ValueError("asset_stage_outcome_checkpoint_binding_mismatch")
        if self.terminal_kind is not AssetStageTerminalKindV2.COMPLETED and self.result is not None:
            raise ValueError("failed_asset_stage_outcome_cannot_carry_result")


@dataclass(frozen=True, slots=True)
class _AttemptResult:
    terminal_kind: AssetStageTerminalKindV2
    failure_kind: AssetStageFailureKindV2
    value: Any = field(default=None, repr=False)
    transient_infrastructure_failure: bool = False
    soft_deadline_reached: bool = False


SoftDeadlineCallback = Callable[[AssetStageWorkItemV2], Awaitable[None] | None]
TerminalCallback = Callable[[AssetStageTerminalOutcomeV2], Awaitable[None] | None]
SupervisorFactory = Callable[..., Executor]


async def _invoke_callback(callback: Callable[[Any], Any] | None, value: Any) -> None:
    if callback is None:
        return
    callback_result = callback(value)
    if inspect.isawaitable(callback_result):
        await callback_result


def _force_shutdown_supervisor(supervisor: Executor) -> None:
    processes = tuple((getattr(supervisor, "_processes", None) or {}).values())
    for process in processes:
        try:
            if process.is_alive():
                process.terminate()
        except BaseException:
            continue
    for process in processes:
        try:
            process.join(timeout=MAX_TERMINATION_WAIT_SECONDS)
        except BaseException:
            continue
    for process in processes:
        try:
            if process.is_alive():
                process.kill()
                process.join(timeout=MAX_TERMINATION_WAIT_SECONDS)
        except BaseException:
            continue
    try:
        supervisor.shutdown(wait=False, cancel_futures=True)
    except BaseException:
        pass


async def _close_supervisor(supervisor: Executor, *, force: bool) -> None:
    if force:
        await asyncio.to_thread(_force_shutdown_supervisor, supervisor)
        return
    await asyncio.to_thread(supervisor.shutdown, wait=True, cancel_futures=True)


def _is_remote_task_exception(exc: BaseException) -> bool:
    cause = exc.__cause__
    return cause is not None and type(cause).__name__ == "_RemoteTraceback"


def _infrastructure_failure_kind(exc: BaseException) -> AssetStageFailureKindV2 | None:
    if _is_remote_task_exception(exc):
        return None
    if isinstance(exc, BrokenProcessPool):
        return AssetStageFailureKindV2.BROKEN_PROCESS_POOL
    if isinstance(exc, (ConnectionError, EOFError, OSError)):
        return AssetStageFailureKindV2.PROCESS_IO_FAILURE
    return None


def _supervisor_ready_probe() -> None:
    """Run after the caller initializer so workload deadlines exclude process startup."""


def _initialize_isolated_supervisor(
    caller_initializer: Callable[..., None] | None,
    caller_initargs: tuple[Any, ...],
) -> None:
    """Close the child output boundary before any caller-owned initialization runs."""
    stdout_sink = open(os.devnull, "w", encoding="utf-8", errors="replace")
    stderr_sink = open(os.devnull, "w", encoding="utf-8", errors="replace")
    os.dup2(stdout_sink.fileno(), 1)
    os.dup2(stderr_sink.fileno(), 2)
    sys.stdout = stdout_sink
    sys.stderr = stderr_sink
    if caller_initializer is not None:
        caller_initializer(*caller_initargs)


async def _run_supervised_attempt(
    task: Callable[[Any], Any],
    item: AssetStageWorkItemV2,
    payload: Any,
    *,
    initializer: Callable[..., None] | None,
    initargs: tuple[Any, ...],
    on_soft_deadline: SoftDeadlineCallback | None,
    emit_soft_callback: bool,
    supervisor_startup_timeout: float,
    supervisor_factory: SupervisorFactory,
) -> _AttemptResult:
    loop = asyncio.get_running_loop()
    try:
        supervisor = supervisor_factory(
            max_workers=1,
            initializer=_initialize_isolated_supervisor,
            initargs=(initializer, initargs),
        )
    except asyncio.CancelledError:
        raise
    except BaseException:
        return _AttemptResult(
            terminal_kind=AssetStageTerminalKindV2.INFRASTRUCTURE_FAILED,
            failure_kind=AssetStageFailureKindV2.SUPERVISOR_UNAVAILABLE,
            transient_infrastructure_failure=True,
        )

    future: asyncio.Future[Any] | None = None
    closed = False
    try:
        try:
            future = loop.run_in_executor(supervisor, _supervisor_ready_probe)
        except asyncio.CancelledError:
            raise
        except BaseException:
            await _close_supervisor(supervisor, force=True)
            closed = True
            return _AttemptResult(
                terminal_kind=AssetStageTerminalKindV2.INFRASTRUCTURE_FAILED,
                failure_kind=AssetStageFailureKindV2.SUPERVISOR_UNAVAILABLE,
                transient_infrastructure_failure=True,
            )

        ready, _pending = await asyncio.wait(
            {future},
            timeout=supervisor_startup_timeout,
        )
        if not ready:
            future.cancel()
            await _close_supervisor(supervisor, force=True)
            closed = True
            return _AttemptResult(
                terminal_kind=AssetStageTerminalKindV2.INFRASTRUCTURE_FAILED,
                failure_kind=AssetStageFailureKindV2.SUPERVISOR_UNAVAILABLE,
                transient_infrastructure_failure=True,
            )
        try:
            future.result()
        except asyncio.CancelledError:
            raise
        except BaseException as exc:
            await _close_supervisor(supervisor, force=True)
            closed = True
            return _AttemptResult(
                terminal_kind=AssetStageTerminalKindV2.INFRASTRUCTURE_FAILED,
                failure_kind=(
                    _infrastructure_failure_kind(exc)
                    or AssetStageFailureKindV2.SUPERVISOR_UNAVAILABLE
                ),
                transient_infrastructure_failure=True,
            )

        # The committed workload observations are in-process measurements.  Only after this
        # probe has proved that process spawn and the caller initializer are complete does the
        # measured soft/hard stage clock begin.
        attempt_started = loop.time()
        try:
            future = loop.run_in_executor(supervisor, task, payload)
        except asyncio.CancelledError:
            raise
        except BaseException:
            await _close_supervisor(supervisor, force=True)
            closed = True
            return _AttemptResult(
                terminal_kind=AssetStageTerminalKindV2.INFRASTRUCTURE_FAILED,
                failure_kind=AssetStageFailureKindV2.SUPERVISOR_UNAVAILABLE,
                transient_infrastructure_failure=True,
            )

        done, _pending = await asyncio.wait({future}, timeout=item.soft_deadline)
        soft_deadline_reached = not done
        if soft_deadline_reached and emit_soft_callback:
            await _invoke_callback(on_soft_deadline, item)

        if not done:
            remaining = max(0.0, item.hard_deadline - (loop.time() - attempt_started))
            done, _pending = await asyncio.wait({future}, timeout=remaining)
        if not done:
            future.cancel()
            await _close_supervisor(supervisor, force=True)
            closed = True
            return _AttemptResult(
                terminal_kind=AssetStageTerminalKindV2.HARD_TIMEOUT,
                failure_kind=AssetStageFailureKindV2.HARD_TIMEOUT,
                soft_deadline_reached=True,
            )

        try:
            value = future.result()
        except asyncio.CancelledError:
            raise
        except BaseException as exc:
            infrastructure_kind = _infrastructure_failure_kind(exc)
            await _close_supervisor(
                supervisor,
                force=infrastructure_kind is not None,
            )
            closed = True
            if infrastructure_kind is not None:
                return _AttemptResult(
                    terminal_kind=AssetStageTerminalKindV2.INFRASTRUCTURE_FAILED,
                    failure_kind=infrastructure_kind,
                    transient_infrastructure_failure=True,
                    soft_deadline_reached=soft_deadline_reached,
                )
            return _AttemptResult(
                terminal_kind=AssetStageTerminalKindV2.TASK_FAILED,
                failure_kind=AssetStageFailureKindV2.TASK_EXCEPTION,
                soft_deadline_reached=soft_deadline_reached,
            )

        await _close_supervisor(supervisor, force=False)
        closed = True
        return _AttemptResult(
            terminal_kind=AssetStageTerminalKindV2.COMPLETED,
            failure_kind=AssetStageFailureKindV2.NONE,
            value=value,
            soft_deadline_reached=soft_deadline_reached,
        )
    except asyncio.CancelledError:
        if future is not None:
            future.cancel()
        if not closed:
            await asyncio.shield(_close_supervisor(supervisor, force=True))
            closed = True
        raise
    except BaseException:
        if future is not None:
            future.cancel()
        if not closed:
            await asyncio.shield(_close_supervisor(supervisor, force=True))
            closed = True
        raise
    finally:
        if not closed:
            await asyncio.shield(_close_supervisor(supervisor, force=True))


def _checkpoint_projection(
    item: AssetStageWorkItemV2,
    attempt_result: _AttemptResult,
    *,
    elapsed_seconds: float,
    retry_count: int,
    soft_deadline_reached: bool,
) -> AssetStageCheckpointProjectionV2:
    completed = (
        item.required_passes
        if attempt_result.terminal_kind is AssetStageTerminalKindV2.COMPLETED
        else ()
    )
    pending = (
        ()
        if attempt_result.terminal_kind is AssetStageTerminalKindV2.COMPLETED
        else item.required_passes
    )
    return AssetStageCheckpointProjectionV2(
        job_id=item.job_id,
        asset_ref=item.asset_ref,
        content_ref=item.content_ref,
        stage=item.stage,
        attempt=item.attempt,
        required_passes=item.required_passes,
        completed_passes=completed,
        pending_passes=pending,
        checkpoint_generation=item.checkpoint_generation,
        input_bytes=item.input_bytes,
        complexity_estimate=item.complexity_estimate,
        cost_class=item.cost_class,
        soft_deadline=item.soft_deadline,
        hard_deadline=item.hard_deadline,
        soft_budget_ms=math.ceil(item.soft_deadline * 1000.0),
        hard_budget_ms=math.ceil(item.hard_deadline * 1000.0),
        profile_revision=item.profile_revision,
        profile_fingerprint=item.profile_fingerprint,
        elapsed_ms=max(0, math.ceil(elapsed_seconds * 1000.0)),
        retry_count=retry_count,
        soft_deadline_reached=soft_deadline_reached,
        terminal_kind=attempt_result.terminal_kind,
        failure_kind=attempt_result.failure_kind,
    )


async def _run_one_work_item(
    task: Callable[[Any], Any],
    item: AssetStageWorkItemV2,
    payload: Any,
    *,
    semaphore: asyncio.Semaphore,
    initializer: Callable[..., None] | None,
    initargs: tuple[Any, ...],
    on_soft_deadline: SoftDeadlineCallback | None,
    supervisor_startup_timeout: float,
    supervisor_factory: SupervisorFactory,
) -> AssetStageTerminalOutcomeV2:
    async with semaphore:
        started = time.monotonic()
        retry_count = 0
        soft_deadline_reached = False
        while True:
            attempt_result = await _run_supervised_attempt(
                task,
                item,
                payload,
                initializer=initializer,
                initargs=initargs,
                on_soft_deadline=on_soft_deadline,
                emit_soft_callback=not soft_deadline_reached,
                supervisor_startup_timeout=supervisor_startup_timeout,
                supervisor_factory=supervisor_factory,
            )
            soft_deadline_reached = (
                soft_deadline_reached or attempt_result.soft_deadline_reached
            )
            if attempt_result.transient_infrastructure_failure and retry_count == 0:
                retry_count = 1
                continue
            elapsed_seconds = max(0.0, time.monotonic() - started)
            checkpoint = _checkpoint_projection(
                item,
                attempt_result,
                elapsed_seconds=elapsed_seconds,
                retry_count=retry_count,
                soft_deadline_reached=soft_deadline_reached,
            )
            return AssetStageTerminalOutcomeV2(
                item=item,
                terminal_kind=attempt_result.terminal_kind,
                failure_kind=attempt_result.failure_kind,
                checkpoint=checkpoint,
                result=attempt_result.value,
            )


async def run_isolated_asset_stage_work(
    task: Callable[[Any], Any],
    work: Sequence[tuple[AssetStageWorkItemV2, Any]],
    *,
    max_concurrency: int,
    supervisor_startup_timeout: float,
    initializer: Callable[..., None] | None = None,
    initargs: tuple[Any, ...] = (),
    on_soft_deadline: SoftDeadlineCallback | None = None,
    on_terminal: TerminalCallback | None = None,
    _supervisor_factory: SupervisorFactory = ProcessPoolExecutor,
) -> tuple[AssetStageTerminalOutcomeV2, ...]:
    """Run ordered work with isolated hard cancellation and completion-order callbacks."""
    if not callable(task):
        raise TypeError("asset_stage_task_must_be_callable")
    if type(work) not in {list, tuple}:
        raise TypeError("asset_stage_work_must_be_sequence")
    if len(work) > MAX_STAGE_WORK_ITEMS:
        raise ValueError("asset_stage_work_bound_exceeded")
    if type(max_concurrency) is not int or not 1 <= max_concurrency <= MAX_STAGE_CONCURRENCY:
        raise ValueError("asset_stage_max_concurrency_invalid")
    if (
        isinstance(supervisor_startup_timeout, bool)
        or not isinstance(supervisor_startup_timeout, (int, float))
        or not math.isfinite(supervisor_startup_timeout)
        or not 0.0 < supervisor_startup_timeout <= MAX_DEADLINE_SECONDS
    ):
        raise ValueError("asset_stage_supervisor_startup_timeout_invalid")
    if initializer is not None and not callable(initializer):
        raise TypeError("asset_stage_initializer_must_be_callable")
    if type(initargs) is not tuple:
        raise TypeError("asset_stage_initargs_must_be_tuple")
    if on_soft_deadline is not None and not callable(on_soft_deadline):
        raise TypeError("asset_stage_soft_callback_must_be_callable")
    if on_terminal is not None and not callable(on_terminal):
        raise TypeError("asset_stage_terminal_callback_must_be_callable")

    identities: set[tuple[str, str, AssetStageV2, int]] = set()
    canonical_work: list[tuple[AssetStageWorkItemV2, Any]] = []
    for pair in work:
        if type(pair) is not tuple or len(pair) != 2:
            raise TypeError("asset_stage_work_pair_must_be_tuple")
        item, payload = pair
        if type(item) is not AssetStageWorkItemV2:
            raise TypeError("asset_stage_work_item_must_be_typed")
        identity = (item.job_id, item.asset_ref, item.stage, item.attempt)
        if identity in identities:
            raise ValueError("asset_stage_work_identity_must_be_unique")
        identities.add(identity)
        canonical_work.append((item, payload))
    if not canonical_work:
        return ()

    semaphore = asyncio.Semaphore(max_concurrency)

    async def execute(index: int) -> tuple[int, AssetStageTerminalOutcomeV2]:
        item, payload = canonical_work[index]
        outcome = await _run_one_work_item(
            task,
            item,
            payload,
            semaphore=semaphore,
            initializer=initializer,
            initargs=initargs,
            on_soft_deadline=on_soft_deadline,
            supervisor_startup_timeout=float(supervisor_startup_timeout),
            supervisor_factory=_supervisor_factory,
        )
        return index, outcome

    tasks = [asyncio.create_task(execute(index)) for index in range(len(canonical_work))]
    ordered: list[AssetStageTerminalOutcomeV2 | None] = [None] * len(tasks)
    try:
        for completed in asyncio.as_completed(tasks):
            index, outcome = await completed
            ordered[index] = outcome
            await _invoke_callback(on_terminal, outcome)
    finally:
        for scheduled in tasks:
            if not scheduled.done():
                scheduled.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
    if any(outcome is None for outcome in ordered):
        raise RuntimeError("asset_stage_scheduler_terminal_projection_incomplete")
    return tuple(cast(AssetStageTerminalOutcomeV2, outcome) for outcome in ordered)
