"""Validated performance observation shapes shared by parent and worker code."""

from __future__ import annotations

from typing import Literal, TypedDict

SpanStatus = Literal["completed", "failed", "cancelled"]


class PhaseAggregate(TypedDict):
    count: int
    wall_ns: int
    cpu_ns: int | None
    completed: int
    failed: int
    cancelled: int


class WorkCount(TypedDict):
    count: int | None
    bytes: int | None


class ObservedWorkCount(TypedDict):
    count: int
    bytes: int | None


class WorkScope(TypedDict):
    active: int
    closed: bool
    incomplete: bool
    unscoped: bool


class WorkObservation(TypedDict):
    kind: str
    active: bool
    complete: bool


class AnalysisAsset(TypedDict):
    reference: str
    location_reference: str | None
    source_reference: str | None
    passes: dict[str, ObservedWorkCount]


class WorkerDuration(TypedDict):
    wall_ns: int
    cpu_ns: int | None


class WorkerTimings(TypedDict):
    call: WorkerDuration | None
    initializer: WorkerDuration | None


class DurationAggregate(WorkerDuration):
    count: int


class WorkerObservations(TypedDict):
    received: int
    missing: int
    call: DurationAggregate | None
    initializer: DurationAggregate | None
    duration_semantics: str
    unobserved_boundaries: list[str]


class ExecutionSnapshot(TypedDict):
    schema_revision: int
    work: dict[str, dict[str, WorkCount]]
    work_scopes: dict[str, WorkScope]
    phases: dict[str, PhaseAggregate | None]
    active_span_count: int
    invalid_codes: list[str]
    incomplete_codes: list[str]


class WorkerExecutionObservations(TypedDict):
    received: int
    missing: int
    phases: dict[str, PhaseAggregate | None]
    unfinished_spans: int
    coverage: str
    work_semantics: str
    phase_semantics: str


class MemoryObservations(TypedDict):
    sample_count: int
    peak_process_tree_rss_bytes: int | None
    last_process_tree_rss_bytes: int | None
    process_count: int | None
    cap_bytes: int | None
    first_sample_ns: int | None
    last_sample_ns: int | None
    max_sample_gap_ns: int | None
    complete: bool | None
    sample_interval_ns: int
    observed_sample_slots: int
    expected_sample_slots: int | None
    missing_sample_slots: int | None


class _ReservationOptional(TypedDict, total=False):
    profile_reference: str


class ReservationObservation(_ReservationOptional):
    scope: str
    estimate_basis: str
    policy: dict[str, int]
    runs: int
    peaks: dict[str, int]
    retained: dict[str, int]


class EstimateObservation(TypedDict):
    basis: str
    profile_reference: str | None
    bucket: int | None
    input_max_bytes: int | None
    ast_nodes_max: int | None
    virtual_sources_max: int | None
    measured_bucket_peak_bytes: int | None
    calibration_samples: int | None
    coefficient_numerator: int | None
    coefficient_denominator: int | None
    fixed_worker_overhead_bytes: int | None
    fallback_multiplier: int
    attempts: int
    observed_attempts: int
    unobserved_attempts: int
    sampled_exceedances: int | None
    sampled_peak_rss_bytes: int | None
    max_estimate_bytes: int
    max_known_ast_nodes: int | None
    unknown_ast_node_attempts: int
    max_known_virtual_sources: int | None
    unknown_virtual_source_attempts: int


class SampledRss(TypedDict):
    samples: int
    sampled_peak_bytes: int


class WorkerAttempt(TypedDict):
    reference: str
    attempt_reference: str
    attempt: int
    stage: str
    terminal: str
