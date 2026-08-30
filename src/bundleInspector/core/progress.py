"""
Progress tracking.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Final


class PipelineStage(Enum):
    """Pipeline stages."""
    INIT = "init"
    CRAWL = "crawl"
    DOWNLOAD = "download"
    NORMALIZE = "normalize"
    PARSE = "parse"
    ANALYZE = "analyze"
    CORRELATE = "correlate"
    CLASSIFY = "classify"
    REPORT = "report"
    COMPLETE = "complete"


class CollectionState(str, Enum):
    """Closed collection-axis states exposed by terminal progress views."""

    NOT_STARTED = "not_started"
    RUNNING = "running"
    COMPLETE = "complete"
    PARTIAL = "partial"
    FAILED = "failed"
    CANCELLED = "cancelled"


class AnalysisState(str, Enum):
    """Closed analysis-axis states exposed by terminal progress views."""

    NOT_STARTED = "not_started"
    RUNNING = "running"
    COMPLETE = "complete"
    PARTIAL = "partial"
    FAILED = "failed"
    CANCELLED = "cancelled"


class PublicationState(str, Enum):
    """Closed canonical-publication-axis states."""

    NOT_STARTED = "not_started"
    PLANNING = "planning"
    SANITIZING = "sanitizing"
    COMMITTING = "committing"
    COMPLETE = "complete"
    DEGRADED = "degraded"
    FAILED = "failed"
    CANCELLED = "cancelled"


class RequestedOutputState(str, Enum):
    """Closed requested-output-axis states."""

    NOT_REQUESTED = "not_requested"
    RENDERING = "rendering"
    COMPLETE = "complete"
    FAILURE_ARTIFACT = "failure_artifact"
    FAILED = "failed"
    CANCELLED = "cancelled"


class JobOutcome(str, Enum):
    """Outcome derived from the four independent job-state axes."""

    SUCCESS = "success"
    SUCCESS_PARTIAL = "success_partial"
    SAFE_DEGRADED = "safe_degraded"
    FAILED = "failed"
    CANCELLED = "cancelled"


class StageTerminalState(str, Enum):
    """Closed terminal states for one pipeline stage."""

    COMPLETE = "complete"
    PARTIAL = "partial"
    FAILED = "failed"
    CANCELLED = "cancelled"


class ProgressErrorCode(str, Enum):
    """Allowlisted codes that cannot carry exception text or input material."""

    ANALYSIS_PARTIAL = "analysis_partial"
    ANALYSIS_FAILED = "analysis_failed"
    COLLECTION_PARTIAL = "collection_partial"
    COLLECTION_FAILED = "collection_failed"
    PUBLICATION_DEGRADED = "publication_degraded"
    PUBLICATION_FAILED = "publication_failed"
    OUTPUT_RENDER_FAILED = "output_render_failed"
    OUTPUT_COMMIT_FAILED = "output_commit_failed"
    STAGE_TIMEOUT = "stage_timeout"
    RESOURCE_EXHAUSTED = "resource_exhausted"
    CANCELLED = "cancelled"
    TELEMETRY_INVALID = "telemetry_invalid"


MAX_PROGRESS_COUNTER: Final = (1 << 63) - 1


def _validate_progress_counter(value: object) -> None:
    if type(value) is not int or not 0 <= value <= MAX_PROGRESS_COUNTER:
        raise ValueError("progress counter is outside the bounded nonnegative range")


@dataclass(frozen=True, slots=True)
class StageTerminalEventV1:
    """Fixed-shape, raw-free terminal telemetry for one pipeline stage."""

    stage: PipelineStage
    total_units: int
    completed_units: int
    failed_units: int
    state: StageTerminalState
    retryable: bool
    error_code: ProgressErrorCode | None

    def __post_init__(self) -> None:
        if type(self.stage) is not PipelineStage or type(self.state) is not StageTerminalState:
            raise TypeError("terminal progress state must use closed enums")
        for counter in (self.total_units, self.completed_units, self.failed_units):
            _validate_progress_counter(counter)
        if self.total_units and self.completed_units + self.failed_units > self.total_units:
            raise ValueError("terminal progress counters exceed total units")
        if type(self.retryable) is not bool:
            raise TypeError("terminal progress retryability must be a boolean")
        if self.error_code is not None and type(self.error_code) is not ProgressErrorCode:
            raise TypeError("terminal progress error code must use the closed allowlist")
        if self.state is StageTerminalState.COMPLETE:
            if self.retryable or self.error_code is not None:
                raise ValueError("complete terminal progress cannot carry failure state")
        elif self.error_code is None:
            raise ValueError("non-complete terminal progress requires an allowlisted error code")

    def to_payload(self) -> dict[str, object]:
        """Return the complete fixed-shape telemetry payload."""
        return {
            "stage": self.stage.value,
            "total_units": self.total_units,
            "completed_units": self.completed_units,
            "failed_units": self.failed_units,
            "state": self.state.value,
            "retryable": self.retryable,
            "error_code": self.error_code.value if self.error_code is not None else None,
        }


def derive_job_outcome(
    *,
    collection: CollectionState,
    analysis: AnalysisState,
    publication: PublicationState,
    requested_output: RequestedOutputState,
) -> JobOutcome:
    """Derive the job outcome without collapsing the four authoritative axes."""
    if type(collection) is not CollectionState or type(analysis) is not AnalysisState:
        raise TypeError("job outcome axes must use closed enums")
    if type(publication) is not PublicationState or type(requested_output) is not RequestedOutputState:
        raise TypeError("job outcome axes must use closed enums")

    cancellation_won = (
        CollectionState.CANCELLED is collection
        or AnalysisState.CANCELLED is analysis
        or PublicationState.CANCELLED is publication
        or RequestedOutputState.CANCELLED is requested_output
    )
    if cancellation_won:
        return JobOutcome.CANCELLED

    if collection is CollectionState.FAILED or analysis is AnalysisState.FAILED:
        return JobOutcome.FAILED

    output_satisfied = requested_output in {
        RequestedOutputState.NOT_REQUESTED,
        RequestedOutputState.COMPLETE,
    }
    if publication is PublicationState.COMPLETE and output_satisfied:
        if collection is CollectionState.PARTIAL or analysis is AnalysisState.PARTIAL:
            return JobOutcome.SUCCESS_PARTIAL
        if analysis is AnalysisState.COMPLETE and collection in {
            CollectionState.NOT_STARTED,
            CollectionState.COMPLETE,
        }:
            return JobOutcome.SUCCESS
        return JobOutcome.FAILED

    if (
        publication is PublicationState.DEGRADED
        and requested_output is RequestedOutputState.FAILURE_ARTIFACT
        and analysis in {AnalysisState.COMPLETE, AnalysisState.PARTIAL}
        and collection
        in {
            CollectionState.NOT_STARTED,
            CollectionState.COMPLETE,
            CollectionState.PARTIAL,
        }
    ):
        return JobOutcome.SAFE_DEGRADED
    return JobOutcome.FAILED


@dataclass(frozen=True, slots=True)
class JobTerminalStateV1:
    """Typed four-axis terminal view with a mechanically derived outcome."""

    collection: CollectionState
    analysis: AnalysisState
    publication: PublicationState
    requested_output: RequestedOutputState

    def __post_init__(self) -> None:
        derive_job_outcome(
            collection=self.collection,
            analysis=self.analysis,
            publication=self.publication,
            requested_output=self.requested_output,
        )

    @property
    def outcome(self) -> JobOutcome:
        return derive_job_outcome(
            collection=self.collection,
            analysis=self.analysis,
            publication=self.publication,
            requested_output=self.requested_output,
        )

    def to_payload(self) -> dict[str, str]:
        """Return the fixed-shape four-axis terminal payload."""
        return {
            "collection": self.collection.value,
            "analysis": self.analysis.value,
            "publication": self.publication.value,
            "requested_output": self.requested_output.value,
            "outcome": self.outcome.value,
        }


@dataclass
class StageProgress:
    """Progress for a single stage."""
    stage: PipelineStage
    total: int = 0
    completed: int = 0
    failed: int = 0
    detail: str = ""
    started_at: datetime | None = None
    completed_at: datetime | None = None

    @property
    def percent(self) -> float:
        if self.total == 0:
            return 0.0
        return ((self.completed + self.failed) / self.total) * 100

    @property
    def is_complete(self) -> bool:
        return self.completed + self.failed >= self.total


@dataclass
class ProgressTracker:
    """
    Track progress through the pipeline.
    """

    current_stage: PipelineStage = PipelineStage.INIT
    stages: dict[PipelineStage, StageProgress] = field(default_factory=dict)
    started_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    completed_at: datetime | None = None
    cancelled_at: datetime | None = None

    # Callbacks
    on_stage_start: Callable[[PipelineStage], None] | None = None
    on_stage_complete: Callable[[PipelineStage, StageProgress], None] | None = None
    on_progress: Callable[[PipelineStage, int, int], None] | None = None
    on_stage_detail: Callable[[PipelineStage, str], None] | None = None

    def start_stage(self, stage: PipelineStage, total: int = 0) -> None:
        """Start a pipeline stage."""
        self.current_stage = stage
        self.stages[stage] = StageProgress(
            stage=stage,
            total=total,
            started_at=datetime.now(timezone.utc),
        )

        if self.on_stage_start:
            self.on_stage_start(stage)

    def update(self, completed: int = 1, failed: int = 0) -> None:
        """Update progress for current stage."""
        if self.current_stage not in self.stages:
            return

        progress = self.stages[self.current_stage]
        progress.completed += completed
        progress.failed += failed

        if self.on_progress:
            self.on_progress(
                self.current_stage,
                progress.completed + progress.failed,
                progress.total,
            )

    def set_total(self, total: int) -> None:
        """Set total for current stage."""
        if self.current_stage in self.stages:
            self.stages[self.current_stage].total = total

    def set_detail(self, detail: str) -> None:
        """Update detail text for the current stage without changing counters."""
        if self.current_stage not in self.stages:
            return

        progress = self.stages[self.current_stage]
        progress.detail = detail

        if self.on_stage_detail:
            self.on_stage_detail(self.current_stage, detail)

    def complete_stage(self) -> None:
        """Complete current stage."""
        if self.current_stage in self.stages:
            progress = self.stages[self.current_stage]
            progress.completed_at = datetime.now(timezone.utc)

            if self.on_stage_complete:
                self.on_stage_complete(self.current_stage, progress)

    def complete(self) -> None:
        """Complete the entire pipeline."""
        if self.cancelled_at is not None:
            return
        self.completed_at = datetime.now(timezone.utc)
        self.current_stage = PipelineStage.COMPLETE

    def cancel(self) -> None:
        """Mark progress cancelled without misreporting the pipeline as complete."""
        if self.completed_at is None and self.cancelled_at is None:
            self.cancelled_at = datetime.now(timezone.utc)

    @property
    def is_cancelled(self) -> bool:
        return self.cancelled_at is not None

    @property
    def duration(self) -> float:
        """Total duration in seconds."""
        end = self.completed_at or self.cancelled_at or datetime.now(timezone.utc)
        return (end - self.started_at).total_seconds()

    @property
    def overall_percent(self) -> float:
        """Overall progress percentage."""
        # Use fixed stage count (exclude INIT and COMPLETE pseudo-stages)
        total_stages = len(PipelineStage) - 2
        if total_stages <= 0:
            return 0.0
        completed_stages = sum(
            1 for s in self.stages.values()
            if s.completed_at is not None
        )
        return (completed_stages / total_stages) * 100

    def get_summary(self) -> dict:
        """Get progress summary."""
        return {
            "current_stage": self.current_stage.value,
            "overall_percent": self.overall_percent,
            "duration_seconds": self.duration,
            "cancelled": self.is_cancelled,
            "stages": {
                stage.value: {
                    "total": progress.total,
                    "completed": progress.completed,
                    "failed": progress.failed,
                    "percent": progress.percent,
                }
                for stage, progress in self.stages.items()
            },
        }
