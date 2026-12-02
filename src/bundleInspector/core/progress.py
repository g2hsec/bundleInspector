"""
Progress tracking.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum

from bundleInspector.core.performance_metrics import PerformanceCollector, current_collector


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
    _performance_spans: dict[PipelineStage, tuple[PerformanceCollector, object]] = field(
        default_factory=dict, repr=False, compare=False
    )

    def start_stage(self, stage: PipelineStage, total: int = 0) -> None:
        """Start a pipeline stage."""
        collector = current_collector()
        if collector is not None and stage is not PipelineStage.COMPLETE:
            try:
                previous = self._performance_spans.pop(stage, None)
                if previous is not None:
                    previous[0].end_span(previous[1], status="failed")
                    previous[0].invalidate("incomplete_instrumentation")
                self._performance_spans[stage] = (collector, collector.start_span(stage.value))
            except BaseException:
                self._observation_failed(collector)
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
            measured = self._performance_spans.pop(self.current_stage, None)
            if measured is not None:
                try:
                    measured[0].end_span(measured[1])
                    if progress.failed:
                        measured[0].incomplete("component_incomplete")
                except BaseException:
                    self._observation_failed(measured[0])

            if self.on_stage_complete:
                self.on_stage_complete(self.current_stage, progress)

    def complete(self) -> None:
        """Complete the entire pipeline."""
        if self.cancelled_at is not None:
            return
        self.finish_observations("completed")
        self.completed_at = datetime.now(timezone.utc)
        self.current_stage = PipelineStage.COMPLETE

    def cancel(self) -> None:
        """Mark progress cancelled without misreporting the pipeline as complete."""
        if self.completed_at is None and self.cancelled_at is None:
            self.cancelled_at = datetime.now(timezone.utc)
            self.finish_observations("cancelled")

    def finish_observations(self, status: str) -> None:
        """Close optional timings without altering the native pipeline outcome."""
        spans, self._performance_spans = self._performance_spans, {}
        for collector, token in spans.values():
            try:
                collector.end_span(token, status=status)
            except BaseException:
                self._observation_failed(collector)

    @staticmethod
    def _observation_failed(collector: PerformanceCollector) -> None:
        try:
            collector.invalidate("incomplete_instrumentation")
        except BaseException:
            pass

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
