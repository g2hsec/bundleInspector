"""WP-06A additive per-asset analysis coverage telemetry.

This module consumes the existing rule inventory, report completeness model, and optional
PF-RESUME verification result.  It does not schedule work, write checkpoints, mutate reports, or
change finding semantics.  Missing or non-complete required passes can therefore only lower the
derived coverage state; they can never manufacture a complete/zero-finding result.
"""

from __future__ import annotations

import hmac
import re
from collections.abc import Mapping
from copy import deepcopy
from dataclasses import dataclass, field
from enum import Enum
from typing import TYPE_CHECKING, Annotated, Any, Final, Literal, TypeVar, cast

from pydantic import BaseModel, ConfigDict, Field, StrictBool, model_validator

from bundleInspector.core.informational_events import status_issues
from bundleInspector.core.resume_checkpoint import (
    ResumeVerificationResult,
)
from bundleInspector.mcp_server.contract.canonical import canonical_json_bytes
from bundleInspector.storage.models import (
    AnalysisCompleteness,
    Category,
    CompletenessStatus,
)

if TYPE_CHECKING:
    from bundleInspector.rules.engine import RuleEngine


ASSET_ANALYSIS_COVERAGE_SCHEMA_REVISION: Final[
    Literal["asset-analysis-coverage-v2"]
] = "asset-analysis-coverage-v2"
ASSET_ANALYSIS_COVERAGE_TELEMETRY_REVISION: Final[
    Literal["asset-analysis-coverage-telemetry-v2"]
] = "asset-analysis-coverage-telemetry-v2"
MAX_REQUIRED_ANALYZER_PASSES: Final = 256
MAX_ASSET_ANALYSIS_COVERAGE_WIRE_BYTES: Final = 256 * 1024

_HEX_64 = re.compile(r"[0-9a-f]{64}\Z")
_ALGORITHM_REVISION = re.compile(r"[a-z0-9][a-z0-9._-]{0,63}\Z")

FORBIDDEN_ASSET_ANALYSIS_COVERAGE_FIELD_NAMES: Final[frozenset[str]] = frozenset(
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
LowerHexDigest = Annotated[str, Field(pattern=r"^[0-9a-f]{64}$", strict=True)]
AlgorithmRevision = Annotated[
    str,
    Field(pattern=r"^[a-z0-9][a-z0-9._-]{0,63}$", strict=True),
]
BoundedCount = Annotated[int, Field(ge=0, le=MAX_REQUIRED_ANALYZER_PASSES, strict=True)]
NonNegativeInt = Annotated[int, Field(ge=0, le=2**63 - 1, strict=True)]
Attempt = Annotated[int, Field(ge=1, le=2**31 - 1, strict=True)]


class AnalysisPassStateV2(str, Enum):
    COMPLETE = "complete"
    PENDING = "pending"
    TIMED_OUT = "timed_out"
    UNAVAILABLE = "unavailable"


class AssetCoverageStateV2(str, Enum):
    COMPLETE = "complete"
    PARTIAL = "partial"
    UNAVAILABLE = "unavailable"


class AssetCoverageProducerStatusV2(str, Enum):
    AVAILABLE = "available"
    PARTIAL = "partial"
    CONFLICT = "conflict"
    UNAVAILABLE = "unavailable"


class AssetCoverageFailureReasonV2(str, Enum):
    REQUIRED_PASS_INCOMPLETE = "required_pass_incomplete"
    LEGACY_COMPLETENESS_INCOMPLETE = "legacy_completeness_incomplete"
    PASS_MATRIX_CONFLICT = "required_pass_matrix_conflict"
    CHECKPOINT_UNAVAILABLE = "resume_checkpoint_unavailable"
    CHECKPOINT_BINDING_CONFLICT = "resume_checkpoint_binding_conflict"
    PRODUCER_UNAVAILABLE = "asset_analysis_coverage_producer_unavailable"


_ClosedCoverageModelT = TypeVar("_ClosedCoverageModelT", bound="_ClosedCoverageModel")


class _ClosedCoverageModel(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, revalidate_instances="always")

    def model_copy(
        self: _ClosedCoverageModelT,
        *,
        update: Mapping[str, Any] | None = None,
        deep: bool = False,
    ) -> _ClosedCoverageModelT:
        payload = self.model_dump(mode="python", round_trip=True)
        if deep:
            payload = deepcopy(payload)
        if update:
            payload.update(update)
        return cast(_ClosedCoverageModelT, type(self).model_validate(payload))


class AnalyzerPassDescriptorV2(_ClosedCoverageModel):
    """One enabled rule already present in the caller-owned RuleEngine inventory."""

    pass_id: PassId
    category: Category
    required: Literal[True] = True
    detector_pass: Literal[True] = True


class AnalysisPassObservationV2(_ClosedCoverageModel):
    """Caller-observed terminal or pending state for one existing analyzer pass."""

    pass_id: PassId
    state: AnalysisPassStateV2
    retryable: StrictBool = False

    @model_validator(mode="after")
    def _complete_is_terminal(self) -> AnalysisPassObservationV2:
        if self.state is AnalysisPassStateV2.COMPLETE and self.retryable:
            raise ValueError("complete_analysis_pass_cannot_be_retryable")
        return self


class RequiredPassCoverageV2(_ClosedCoverageModel):
    pass_id: PassId
    category: Category
    state: AnalysisPassStateV2
    retryable: StrictBool

    @model_validator(mode="after")
    def _complete_is_terminal(self) -> RequiredPassCoverageV2:
        if self.state is AnalysisPassStateV2.COMPLETE and self.retryable:
            raise ValueError("complete_required_pass_cannot_be_retryable")
        return self


class AssetAnalysisCoverageV2(_ClosedCoverageModel):
    schema_revision: Literal["asset-analysis-coverage-v2"] = (
        ASSET_ANALYSIS_COVERAGE_SCHEMA_REVISION
    )
    asset_id: AssetRef
    source_hash: LowerHexDigest
    stage: Literal["analyze"] = "analyze"
    state: AssetCoverageStateV2
    attempt: Attempt
    predicted_cost: NonNegativeInt | None = None
    soft_budget_ms: NonNegativeInt | None = None
    hard_budget_ms: NonNegativeInt | None = None
    elapsed_ms: NonNegativeInt
    checkpoint_id: LowerHexDigest | None = None
    completed_passes: tuple[PassId, ...] = Field(max_length=MAX_REQUIRED_ANALYZER_PASSES)
    pending_passes: tuple[PassId, ...] = Field(max_length=MAX_REQUIRED_ANALYZER_PASSES)
    capability_gaps: tuple[PassId, ...] = Field(max_length=MAX_REQUIRED_ANALYZER_PASSES)
    truncation_reasons: tuple[PassId, ...] = Field(max_length=MAX_REQUIRED_ANALYZER_PASSES)
    retryable: StrictBool
    algorithm_revision: AlgorithmRevision
    required_pass_matrix: tuple[RequiredPassCoverageV2, ...] = Field(
        min_length=1,
        max_length=MAX_REQUIRED_ANALYZER_PASSES,
    )
    zero_findings_qualified: StrictBool
    derived_only: Literal[True] = True

    @model_validator(mode="after")
    def _closed_required_pass_matrix(self) -> AssetAnalysisCoverageV2:
        matrix_ids = tuple(item.pass_id for item in self.required_pass_matrix)
        if matrix_ids != tuple(sorted(matrix_ids)) or len(matrix_ids) != len(set(matrix_ids)):
            raise ValueError("required_pass_matrix_must_be_sorted_unique")
        expected_complete = tuple(
            item.pass_id
            for item in self.required_pass_matrix
            if item.state is AnalysisPassStateV2.COMPLETE
        )
        expected_pending = tuple(
            item.pass_id
            for item in self.required_pass_matrix
            if item.state is not AnalysisPassStateV2.COMPLETE
        )
        if self.completed_passes != expected_complete or self.pending_passes != expected_pending:
            raise ValueError("required_pass_projection_mismatch")
        for values, name in (
            (self.capability_gaps, "capability_gaps"),
            (self.truncation_reasons, "truncation_reasons"),
        ):
            if values != tuple(sorted(set(values))):
                raise ValueError(f"{name}_must_be_sorted_unique")
        if self.soft_budget_ms is not None and self.hard_budget_ms is not None:
            if self.soft_budget_ms > self.hard_budget_ms:
                raise ValueError("soft_budget_cannot_exceed_hard_budget")
        if self.state is AssetCoverageStateV2.COMPLETE and self.pending_passes:
            raise ValueError("complete_coverage_cannot_have_pending_passes")
        if self.zero_findings_qualified and self.state is not AssetCoverageStateV2.COMPLETE:
            raise ValueError("zero_findings_require_complete_detector_coverage")
        return self


class AssetAnalysisCoverageTelemetryV2(_ClosedCoverageModel):
    schema_revision: Literal["asset-analysis-coverage-telemetry-v2"] = (
        ASSET_ANALYSIS_COVERAGE_TELEMETRY_REVISION
    )
    status: AssetCoverageProducerStatusV2
    failure_reason: AssetCoverageFailureReasonV2 | None = None
    derived_output_count: Literal[0, 1]
    required_pass_count: BoundedCount
    completed_pass_count: BoundedCount
    pending_pass_count: BoundedCount
    timed_out_pass_count: BoundedCount
    unavailable_pass_count: BoundedCount
    zero_findings_qualified: StrictBool
    legacy_unchanged: Literal[True] = True
    finding_membership_mutated: Literal[False] = False
    suppression_mutated: Literal[False] = False
    triage_mutated: Literal[False] = False
    report_payload_mutated: Literal[False] = False
    storage_mutated: Literal[False] = False
    scheduler_result_mutated: Literal[False] = False
    checkpoint_write_performed: Literal[False] = False
    production_wired: Literal[False] = False

    @model_validator(mode="after")
    def _closed_status(self) -> AssetAnalysisCoverageTelemetryV2:
        if self.completed_pass_count + self.pending_pass_count != self.required_pass_count:
            raise ValueError("coverage_pass_counts_do_not_reconcile")
        if self.timed_out_pass_count + self.unavailable_pass_count > self.pending_pass_count:
            raise ValueError("coverage_incomplete_pass_counts_do_not_reconcile")
        if self.status is AssetCoverageProducerStatusV2.AVAILABLE:
            if (
                self.failure_reason is not None
                or self.derived_output_count != 1
                or self.required_pass_count == 0
                or self.completed_pass_count != self.required_pass_count
                or self.pending_pass_count != 0
            ):
                raise ValueError("available_coverage_telemetry_inconsistent")
        elif self.status is AssetCoverageProducerStatusV2.PARTIAL:
            if self.failure_reason not in {
                AssetCoverageFailureReasonV2.REQUIRED_PASS_INCOMPLETE,
                AssetCoverageFailureReasonV2.LEGACY_COMPLETENESS_INCOMPLETE,
            } or self.derived_output_count != 1:
                raise ValueError("partial_coverage_telemetry_inconsistent")
        elif (
            self.failure_reason is None
            or self.derived_output_count != 0
            or self.required_pass_count != 0
            or self.completed_pass_count != 0
            or self.pending_pass_count != 0
            or self.timed_out_pass_count != 0
            or self.unavailable_pass_count != 0
            or self.zero_findings_qualified
        ):
            raise ValueError("failed_coverage_telemetry_inconsistent")
        return self


@dataclass(frozen=True, slots=True)
class AssetAnalysisCoverageRequestV2:
    """Process-local inputs owned by existing analysis and checkpoint authorities."""

    legacy_payload: bytes = field(repr=False)
    report_id: str
    report_revision: str
    asset_id: str
    source_hash: str
    source_set_hash: str
    algorithm_revision: str
    pass_inventory: tuple[AnalyzerPassDescriptorV2, ...]
    pass_observations: tuple[AnalysisPassObservationV2, ...]
    completeness: AnalysisCompleteness = field(repr=False)
    legacy_finding_count: int
    resume_verification: ResumeVerificationResult | None = field(default=None, repr=False)
    attempt: int = 1
    predicted_cost: int | None = None
    soft_budget_ms: int | None = None
    hard_budget_ms: int | None = None
    elapsed_ms: int = 0

    def __post_init__(self) -> None:
        if type(self.legacy_payload) is not bytes:
            raise TypeError("coverage_legacy_payload_must_be_bytes")
        for name, value in (
            ("report_id", self.report_id),
            ("report_revision", self.report_revision),
        ):
            if type(value) is not str or not value or len(value) > 256:
                raise ValueError(f"{name}_invalid")
        if type(self.asset_id) is not str or re.fullmatch(r"asset-[0-9a-f]{32}", self.asset_id) is None:
            raise ValueError("asset_id_must_be_opaque_ref")
        for name, value in (
            ("source_hash", self.source_hash),
            ("source_set_hash", self.source_set_hash),
        ):
            if type(value) is not str or _HEX_64.fullmatch(value) is None:
                raise ValueError(f"{name}_must_be_lower_hex_digest")
        if (
            type(self.algorithm_revision) is not str
            or _ALGORITHM_REVISION.fullmatch(self.algorithm_revision) is None
        ):
            raise ValueError("algorithm_revision_invalid")
        if type(self.pass_inventory) is not tuple or any(
            type(item) is not AnalyzerPassDescriptorV2 for item in self.pass_inventory
        ):
            raise TypeError("pass_inventory_must_be_typed_tuple")
        if not self.pass_inventory or len(self.pass_inventory) > MAX_REQUIRED_ANALYZER_PASSES:
            raise ValueError("pass_inventory_size_invalid")
        if type(self.pass_observations) is not tuple or any(
            type(item) is not AnalysisPassObservationV2 for item in self.pass_observations
        ):
            raise TypeError("pass_observations_must_be_typed_tuple")
        if type(self.completeness) is not AnalysisCompleteness:
            raise TypeError("completeness_must_be_existing_analysis_completeness")
        object.__setattr__(self, "completeness", self.completeness.model_copy(deep=True))
        if type(self.resume_verification) not in {type(None), ResumeVerificationResult}:
            raise TypeError("resume_verification_must_be_pf_resume_result")
        for integer_name, integer_value, lower, upper in (
            ("legacy_finding_count", self.legacy_finding_count, 0, 2**63 - 1),
            ("attempt", self.attempt, 1, 2**31 - 1),
            ("elapsed_ms", self.elapsed_ms, 0, 2**63 - 1),
        ):
            if type(integer_value) is not int or not lower <= integer_value <= upper:
                raise ValueError(f"{integer_name}_invalid")
        for optional_name, optional_value in (
            ("predicted_cost", self.predicted_cost),
            ("soft_budget_ms", self.soft_budget_ms),
            ("hard_budget_ms", self.hard_budget_ms),
        ):
            if optional_value is not None and (
                type(optional_value) is not int or not 0 <= optional_value <= 2**63 - 1
            ):
                raise ValueError(f"{optional_name}_invalid")
        if (
            self.soft_budget_ms is not None
            and self.hard_budget_ms is not None
            and self.soft_budget_ms > self.hard_budget_ms
        ):
            raise ValueError("soft_budget_cannot_exceed_hard_budget")


@dataclass(frozen=True, slots=True)
class AssetAnalysisCoverageResultV2:
    legacy_payload: bytes = field(repr=False)
    telemetry: AssetAnalysisCoverageTelemetryV2
    coverage: AssetAnalysisCoverageV2 | None = None

    def __post_init__(self) -> None:
        if type(self.legacy_payload) is not bytes:
            raise TypeError("coverage_result_legacy_payload_must_be_bytes")
        if type(self.telemetry) is not AssetAnalysisCoverageTelemetryV2:
            raise TypeError("coverage_result_telemetry_must_be_typed")
        object.__setattr__(
            self,
            "telemetry",
            AssetAnalysisCoverageTelemetryV2.model_validate(self.telemetry),
        )
        if self.telemetry.derived_output_count == 1:
            if type(self.coverage) is not AssetAnalysisCoverageV2:
                raise ValueError("derived_coverage_output_missing")
            if self.telemetry.zero_findings_qualified != self.coverage.zero_findings_qualified:
                raise ValueError("coverage_zero_finding_qualification_mismatch")
        elif self.coverage is not None:
            raise ValueError("failed_coverage_result_must_discard_derived_output")


def capture_rule_engine_pass_inventory(
    rule_engine: RuleEngine,
) -> tuple[AnalyzerPassDescriptorV2, ...]:
    """Snapshot enabled passes from the existing RuleEngine without registering or running rules."""
    from bundleInspector.rules.engine import RuleEngine as RuntimeRuleEngine

    if type(rule_engine) is not RuntimeRuleEngine:
        raise TypeError("rule_engine_must_be_existing_rule_engine")
    enabled_categories: set[Category] = set()
    for raw_category in rule_engine.config.enabled_categories:
        try:
            normalized = raw_category.strip().lower() if isinstance(raw_category, str) else raw_category
            enabled_categories.add(Category(normalized))
        except (AttributeError, ValueError):
            continue
    inventory = tuple(
        sorted(
            (
                AnalyzerPassDescriptorV2(pass_id=rule.id, category=rule.category)
                for rule in rule_engine.rules
                if rule.enabled and rule.category in enabled_categories
            ),
            key=lambda item: item.pass_id,
        )
    )
    pass_ids = tuple(item.pass_id for item in inventory)
    if not inventory:
        raise ValueError("required_pass_inventory_empty")
    if len(inventory) > MAX_REQUIRED_ANALYZER_PASSES or len(pass_ids) != len(set(pass_ids)):
        raise ValueError("required_pass_inventory_not_closed")
    return inventory


def _failed(
    request: AssetAnalysisCoverageRequestV2,
    *,
    status: Literal[
        AssetCoverageProducerStatusV2.CONFLICT,
        AssetCoverageProducerStatusV2.UNAVAILABLE,
    ],
    reason: AssetCoverageFailureReasonV2,
) -> AssetAnalysisCoverageResultV2:
    return AssetAnalysisCoverageResultV2(
        legacy_payload=request.legacy_payload,
        telemetry=AssetAnalysisCoverageTelemetryV2(
            status=status,
            failure_reason=reason,
            derived_output_count=0,
            required_pass_count=0,
            completed_pass_count=0,
            pending_pass_count=0,
            timed_out_pass_count=0,
            unavailable_pass_count=0,
            zero_findings_qualified=False,
        ),
    )


def _checkpoint_failure(
    request: AssetAnalysisCoverageRequestV2,
) -> tuple[AssetCoverageProducerStatusV2, AssetCoverageFailureReasonV2] | None:
    verification = request.resume_verification
    if verification is None:
        return None
    if not verification.verified or verification.checkpoint is None:
        return (
            AssetCoverageProducerStatusV2.UNAVAILABLE,
            AssetCoverageFailureReasonV2.CHECKPOINT_UNAVAILABLE,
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
            AssetCoverageProducerStatusV2.CONFLICT,
            AssetCoverageFailureReasonV2.CHECKPOINT_BINDING_CONFLICT,
        )
    return None


def _closed_matrix(
    request: AssetAnalysisCoverageRequestV2,
) -> tuple[RequiredPassCoverageV2, ...] | None:
    inventory_ids = tuple(item.pass_id for item in request.pass_inventory)
    if inventory_ids != tuple(sorted(inventory_ids)) or len(inventory_ids) != len(
        set(inventory_ids)
    ):
        return None
    observations: dict[str, AnalysisPassObservationV2] = {}
    for observation in request.pass_observations:
        if observation.pass_id not in inventory_ids or observation.pass_id in observations:
            return None
        observations[observation.pass_id] = observation
    return tuple(
        RequiredPassCoverageV2(
            pass_id=descriptor.pass_id,
            category=descriptor.category,
            state=(
                observations[descriptor.pass_id].state
                if descriptor.pass_id in observations
                else AnalysisPassStateV2.PENDING
            ),
            retryable=(
                observations[descriptor.pass_id].retryable
                if descriptor.pass_id in observations
                else True
            ),
        )
        for descriptor in request.pass_inventory
    )


def _produce_asset_analysis_coverage(
    request: AssetAnalysisCoverageRequestV2,
    matrix: tuple[RequiredPassCoverageV2, ...],
) -> AssetAnalysisCoverageResultV2:
    legacy_complete = (
        request.completeness.status is CompletenessStatus.COMPLETE
        and not status_issues(request.completeness.issues)
    )
    legacy_retryable = any(issue.retryable for issue in request.completeness.issues)
    completed = tuple(
        item.pass_id for item in matrix if item.state is AnalysisPassStateV2.COMPLETE
    )
    pending = tuple(
        item.pass_id for item in matrix if item.state is not AnalysisPassStateV2.COMPLETE
    )
    timed_out = tuple(
        item.pass_id for item in matrix if item.state is AnalysisPassStateV2.TIMED_OUT
    )
    unavailable = tuple(
        item.pass_id for item in matrix if item.state is AnalysisPassStateV2.UNAVAILABLE
    )
    capability_gaps = tuple(
        sorted(
            {
                *(f"{pass_id}.unavailable" for pass_id in unavailable),
                *(
                    ("legacy-completeness.unavailable",)
                    if request.completeness.status
                    in {CompletenessStatus.FAILED, CompletenessStatus.CANCELLED}
                    else ()
                ),
                *(
                    ("legacy-completeness.partial",)
                    if not legacy_complete
                    and request.completeness.status
                    not in {CompletenessStatus.FAILED, CompletenessStatus.CANCELLED}
                    else ()
                ),
            }
        )
    )
    truncation_reasons = tuple(sorted(f"{pass_id}.timed-out" for pass_id in timed_out))
    all_required_complete = not pending
    if all_required_complete and legacy_complete:
        coverage_state = AssetCoverageStateV2.COMPLETE
        producer_status = AssetCoverageProducerStatusV2.AVAILABLE
        failure_reason = None
    else:
        coverage_state = (
            AssetCoverageStateV2.UNAVAILABLE
            if unavailable
            or request.completeness.status
            in {CompletenessStatus.FAILED, CompletenessStatus.CANCELLED}
            else AssetCoverageStateV2.PARTIAL
        )
        producer_status = AssetCoverageProducerStatusV2.PARTIAL
        failure_reason = (
            AssetCoverageFailureReasonV2.REQUIRED_PASS_INCOMPLETE
            if pending
            else AssetCoverageFailureReasonV2.LEGACY_COMPLETENESS_INCOMPLETE
        )
    zero_findings_qualified = (
        request.legacy_finding_count == 0
        and coverage_state is AssetCoverageStateV2.COMPLETE
        and all_required_complete
    )
    checkpoint_id = (
        request.resume_verification.checkpoint.checkpoint_id
        if request.resume_verification is not None
        and request.resume_verification.checkpoint is not None
        else None
    )
    coverage = AssetAnalysisCoverageV2(
        asset_id=request.asset_id,
        source_hash=request.source_hash,
        state=coverage_state,
        attempt=request.attempt,
        predicted_cost=request.predicted_cost,
        soft_budget_ms=request.soft_budget_ms,
        hard_budget_ms=request.hard_budget_ms,
        elapsed_ms=request.elapsed_ms,
        checkpoint_id=checkpoint_id,
        completed_passes=completed,
        pending_passes=pending,
        capability_gaps=capability_gaps,
        truncation_reasons=truncation_reasons,
        retryable=legacy_retryable or any(item.retryable for item in matrix),
        algorithm_revision=request.algorithm_revision,
        required_pass_matrix=matrix,
        zero_findings_qualified=zero_findings_qualified,
    )
    return AssetAnalysisCoverageResultV2(
        legacy_payload=request.legacy_payload,
        telemetry=AssetAnalysisCoverageTelemetryV2(
            status=producer_status,
            failure_reason=failure_reason,
            derived_output_count=1,
            required_pass_count=len(matrix),
            completed_pass_count=len(completed),
            pending_pass_count=len(pending),
            timed_out_pass_count=len(timed_out),
            unavailable_pass_count=len(unavailable),
            zero_findings_qualified=zero_findings_qualified,
        ),
        coverage=coverage,
    )


def build_asset_analysis_coverage(
    request: AssetAnalysisCoverageRequestV2,
) -> AssetAnalysisCoverageResultV2:
    """Build one shadow-only coverage record, failing closed around every authority boundary."""
    if type(request) is not AssetAnalysisCoverageRequestV2:
        raise TypeError("request_must_be_asset_analysis_coverage_request")
    checkpoint_failure = _checkpoint_failure(request)
    if checkpoint_failure is not None:
        status, reason = checkpoint_failure
        if status is AssetCoverageProducerStatusV2.CONFLICT:
            return _failed(
                request,
                status=AssetCoverageProducerStatusV2.CONFLICT,
                reason=reason,
            )
        return _failed(
            request,
            status=AssetCoverageProducerStatusV2.UNAVAILABLE,
            reason=reason,
        )
    matrix = _closed_matrix(request)
    if matrix is None:
        return _failed(
            request,
            status=AssetCoverageProducerStatusV2.CONFLICT,
            reason=AssetCoverageFailureReasonV2.PASS_MATRIX_CONFLICT,
        )
    try:
        return _produce_asset_analysis_coverage(request, matrix)
    except Exception:
        return _failed(
            request,
            status=AssetCoverageProducerStatusV2.UNAVAILABLE,
            reason=AssetCoverageFailureReasonV2.PRODUCER_UNAVAILABLE,
        )


def _contains_forbidden_field(value: object) -> bool:
    if isinstance(value, dict):
        for raw_name, child in value.items():
            if str(raw_name).casefold() in FORBIDDEN_ASSET_ANALYSIS_COVERAGE_FIELD_NAMES:
                return True
            if _contains_forbidden_field(child):
                return True
    elif isinstance(value, (list, tuple)):
        return any(_contains_forbidden_field(child) for child in value)
    return False


def asset_analysis_coverage_wire_bytes(result: AssetAnalysisCoverageResultV2) -> bytes:
    """Serialize only raw-free derived telemetry; legacy/checkpoint authority stays process-local."""
    if type(result) is not AssetAnalysisCoverageResultV2:
        raise TypeError("result_must_be_asset_analysis_coverage_result")
    payload = {
        "telemetry": result.telemetry.model_dump(mode="json"),
        "coverage": result.coverage.model_dump(mode="json") if result.coverage is not None else None,
    }
    if _contains_forbidden_field(payload):
        raise ValueError("asset_analysis_coverage_wire_contains_forbidden_field")
    encoded = canonical_json_bytes(payload)
    if len(encoded) > MAX_ASSET_ANALYSIS_COVERAGE_WIRE_BYTES:
        raise ValueError("asset_analysis_coverage_wire_exceeds_bound")
    return encoded
