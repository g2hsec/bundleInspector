"""Focused WP-LSR-09 typed progress and terminal-outcome contracts."""

from __future__ import annotations

from dataclasses import fields

import pytest

from bundleInspector.core.progress import (
    MAX_PROGRESS_COUNTER,
    AnalysisState,
    CollectionState,
    JobOutcome,
    JobTerminalStateV1,
    PipelineStage,
    ProgressErrorCode,
    ProgressTracker,
    PublicationState,
    RequestedOutputState,
    StageProgress,
    StageTerminalEventV1,
    StageTerminalState,
    derive_job_outcome,
)


def test_four_axis_enums_are_closed_and_match_the_public_state_model() -> None:
    assert {item.value for item in CollectionState} == {
        "not_started",
        "running",
        "complete",
        "partial",
        "failed",
        "cancelled",
    }
    assert {item.value for item in AnalysisState} == {
        "not_started",
        "running",
        "complete",
        "partial",
        "failed",
        "cancelled",
    }
    assert {item.value for item in PublicationState} == {
        "not_started",
        "planning",
        "sanitizing",
        "committing",
        "complete",
        "degraded",
        "failed",
        "cancelled",
    }
    assert {item.value for item in RequestedOutputState} == {
        "not_requested",
        "rendering",
        "complete",
        "failure_artifact",
        "failed",
        "cancelled",
    }


@pytest.mark.parametrize(
    ("analysis", "publication", "requested_output", "expected"),
    (
        (
            AnalysisState.COMPLETE,
            PublicationState.COMPLETE,
            RequestedOutputState.COMPLETE,
            JobOutcome.SUCCESS,
        ),
        (
            AnalysisState.PARTIAL,
            PublicationState.COMPLETE,
            RequestedOutputState.COMPLETE,
            JobOutcome.SUCCESS_PARTIAL,
        ),
        (
            AnalysisState.COMPLETE,
            PublicationState.COMPLETE,
            RequestedOutputState.NOT_REQUESTED,
            JobOutcome.SUCCESS,
        ),
        (
            AnalysisState.COMPLETE,
            PublicationState.DEGRADED,
            RequestedOutputState.COMPLETE,
            JobOutcome.FAILED,
        ),
        (
            AnalysisState.COMPLETE,
            PublicationState.DEGRADED,
            RequestedOutputState.FAILURE_ARTIFACT,
            JobOutcome.SAFE_DEGRADED,
        ),
        (
            AnalysisState.COMPLETE,
            PublicationState.COMPLETE,
            RequestedOutputState.FAILURE_ARTIFACT,
            JobOutcome.FAILED,
        ),
        (
            AnalysisState.COMPLETE,
            PublicationState.FAILED,
            RequestedOutputState.COMPLETE,
            JobOutcome.FAILED,
        ),
        (
            AnalysisState.COMPLETE,
            PublicationState.FAILED,
            RequestedOutputState.FAILURE_ARTIFACT,
            JobOutcome.FAILED,
        ),
        (
            AnalysisState.COMPLETE,
            PublicationState.COMPLETE,
            RequestedOutputState.FAILED,
            JobOutcome.FAILED,
        ),
        (
            AnalysisState.COMPLETE,
            PublicationState.FAILED,
            RequestedOutputState.FAILED,
            JobOutcome.FAILED,
        ),
        (
            AnalysisState.CANCELLED,
            PublicationState.NOT_STARTED,
            RequestedOutputState.NOT_REQUESTED,
            JobOutcome.CANCELLED,
        ),
        (
            AnalysisState.COMPLETE,
            PublicationState.COMPLETE,
            RequestedOutputState.CANCELLED,
            JobOutcome.CANCELLED,
        ),
    ),
)
def test_job_outcome_is_derived_without_collapsing_the_axes(
    analysis: AnalysisState,
    publication: PublicationState,
    requested_output: RequestedOutputState,
    expected: JobOutcome,
) -> None:
    terminal = JobTerminalStateV1(
        collection=(
            CollectionState.CANCELLED
            if analysis is AnalysisState.CANCELLED
            else CollectionState.COMPLETE
        ),
        analysis=analysis,
        publication=publication,
        requested_output=requested_output,
    )

    assert terminal.outcome is expected
    assert terminal.to_payload() == {
        "collection": terminal.collection.value,
        "analysis": analysis.value,
        "publication": publication.value,
        "requested_output": requested_output.value,
        "outcome": expected.value,
    }


@pytest.mark.parametrize(
    ("collection", "analysis", "publication", "requested_output", "expected"),
    (
        (
            CollectionState.PARTIAL,
            AnalysisState.COMPLETE,
            PublicationState.COMPLETE,
            RequestedOutputState.COMPLETE,
            JobOutcome.SUCCESS_PARTIAL,
        ),
        (
            CollectionState.FAILED,
            AnalysisState.COMPLETE,
            PublicationState.COMPLETE,
            RequestedOutputState.COMPLETE,
            JobOutcome.FAILED,
        ),
        (
            CollectionState.NOT_STARTED,
            AnalysisState.COMPLETE,
            PublicationState.COMPLETE,
            RequestedOutputState.COMPLETE,
            JobOutcome.SUCCESS,
        ),
        (
            CollectionState.COMPLETE,
            AnalysisState.FAILED,
            PublicationState.DEGRADED,
            RequestedOutputState.COMPLETE,
            JobOutcome.FAILED,
        ),
        (
            CollectionState.FAILED,
            AnalysisState.COMPLETE,
            PublicationState.DEGRADED,
            RequestedOutputState.COMPLETE,
            JobOutcome.FAILED,
        ),
        (
            CollectionState.NOT_STARTED,
            AnalysisState.COMPLETE,
            PublicationState.DEGRADED,
            RequestedOutputState.FAILURE_ARTIFACT,
            JobOutcome.SAFE_DEGRADED,
        ),
        (
            CollectionState.CANCELLED,
            AnalysisState.COMPLETE,
            PublicationState.COMPLETE,
            RequestedOutputState.COMPLETE,
            JobOutcome.CANCELLED,
        ),
    ),
)
def test_collection_axis_participates_in_terminal_outcome_derivation(
    collection: CollectionState,
    analysis: AnalysisState,
    publication: PublicationState,
    requested_output: RequestedOutputState,
    expected: JobOutcome,
) -> None:
    assert derive_job_outcome(
        collection=collection,
        analysis=analysis,
        publication=publication,
        requested_output=requested_output,
    ) is expected


def test_derive_job_outcome_rejects_untyped_axis_values_without_echoing_them() -> None:
    private_canary = "PRIVATE_RAW_AXIS_CANARY_7B41"

    with pytest.raises(TypeError) as failure:
        derive_job_outcome(
            collection=private_canary,  # type: ignore[arg-type]
            analysis=AnalysisState.COMPLETE,
            publication=PublicationState.COMPLETE,
            requested_output=RequestedOutputState.COMPLETE,
        )

    assert private_canary not in str(failure.value)
    with pytest.raises(TypeError) as terminal_failure:
        JobTerminalStateV1(
            collection=private_canary,  # type: ignore[arg-type]
            analysis=AnalysisState.COMPLETE,
            publication=PublicationState.COMPLETE,
            requested_output=RequestedOutputState.COMPLETE,
        )
    assert private_canary not in str(terminal_failure.value)


def test_stage_terminal_event_has_only_fixed_raw_free_fields() -> None:
    event = StageTerminalEventV1(
        stage=PipelineStage.ANALYZE,
        total_units=23,
        completed_units=17,
        failed_units=6,
        state=StageTerminalState.PARTIAL,
        retryable=True,
        error_code=ProgressErrorCode.STAGE_TIMEOUT,
    )

    assert tuple(item.name for item in fields(event)) == (
        "stage",
        "total_units",
        "completed_units",
        "failed_units",
        "state",
        "retryable",
        "error_code",
    )
    assert event.to_payload() == {
        "stage": "analyze",
        "total_units": 23,
        "completed_units": 17,
        "failed_units": 6,
        "state": "partial",
        "retryable": True,
        "error_code": "stage_timeout",
    }
    with pytest.raises((AttributeError, TypeError)):
        event.detail = "PRIVATE_RAW_DETAIL_CANARY"  # type: ignore[misc]


@pytest.mark.parametrize("counter", (-1, True, MAX_PROGRESS_COUNTER + 1))
def test_stage_terminal_event_rejects_unbounded_or_non_integer_counters(counter: object) -> None:
    with pytest.raises(ValueError, match="bounded nonnegative range"):
        StageTerminalEventV1(
            stage=PipelineStage.ANALYZE,
            total_units=counter,  # type: ignore[arg-type]
            completed_units=0,
            failed_units=0,
            state=StageTerminalState.FAILED,
            retryable=False,
            error_code=ProgressErrorCode.ANALYSIS_FAILED,
        )


def test_stage_terminal_event_accepts_the_counter_boundary() -> None:
    event = StageTerminalEventV1(
        stage=PipelineStage.CRAWL,
        total_units=MAX_PROGRESS_COUNTER,
        completed_units=MAX_PROGRESS_COUNTER,
        failed_units=0,
        state=StageTerminalState.COMPLETE,
        retryable=False,
        error_code=None,
    )

    assert event.total_units == MAX_PROGRESS_COUNTER


def test_stage_terminal_event_rejects_counters_exceeding_a_known_total() -> None:
    with pytest.raises(ValueError, match="counters exceed total units"):
        StageTerminalEventV1(
            stage=PipelineStage.ANALYZE,
            total_units=2,
            completed_units=2,
            failed_units=1,
            state=StageTerminalState.PARTIAL,
            retryable=True,
            error_code=ProgressErrorCode.ANALYSIS_PARTIAL,
        )


def test_stage_terminal_event_rejects_raw_error_codes_without_echoing_them() -> None:
    private_canary = "PRIVATE_RAW_EXCEPTION_CANARY_D9E2"

    with pytest.raises(TypeError) as failure:
        StageTerminalEventV1(
            stage=PipelineStage.REPORT,
            total_units=1,
            completed_units=0,
            failed_units=1,
            state=StageTerminalState.FAILED,
            retryable=True,
            error_code=private_canary,  # type: ignore[arg-type]
        )

    assert private_canary not in str(failure.value)


def test_stage_terminal_event_enforces_complete_and_failure_invariants() -> None:
    with pytest.raises(ValueError, match="cannot carry failure state"):
        StageTerminalEventV1(
            stage=PipelineStage.REPORT,
            total_units=1,
            completed_units=1,
            failed_units=0,
            state=StageTerminalState.COMPLETE,
            retryable=True,
            error_code=ProgressErrorCode.PUBLICATION_FAILED,
        )
    with pytest.raises(ValueError, match="requires an allowlisted error code"):
        StageTerminalEventV1(
            stage=PipelineStage.REPORT,
            total_units=1,
            completed_units=0,
            failed_units=1,
            state=StageTerminalState.FAILED,
            retryable=False,
            error_code=None,
        )


def test_existing_stage_progress_and_tracker_callbacks_remain_compatible() -> None:
    events: list[tuple[object, ...]] = []
    tracker = ProgressTracker(
        on_stage_start=lambda stage: events.append(("start", stage)),
        on_progress=lambda stage, completed, total: events.append(
            ("progress", stage, completed, total)
        ),
        on_stage_detail=lambda stage, detail: events.append(("detail", stage, detail)),
        on_stage_complete=lambda stage, progress: events.append(
            ("complete", stage, progress.completed, progress.failed)
        ),
    )

    tracker.start_stage(PipelineStage.ANALYZE, total=2)
    tracker.set_detail("legacy detail")
    tracker.update(completed=1, failed=1)
    tracker.complete_stage()
    progress = tracker.stages[PipelineStage.ANALYZE]

    assert isinstance(progress, StageProgress)
    assert progress.is_complete
    assert progress.percent == 100.0
    assert events == [
        ("start", PipelineStage.ANALYZE),
        ("detail", PipelineStage.ANALYZE, "legacy detail"),
        ("progress", PipelineStage.ANALYZE, 2, 2),
        ("complete", PipelineStage.ANALYZE, 1, 1),
    ]
