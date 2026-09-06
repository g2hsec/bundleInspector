"""WP-07A focused materialized correlation frontier/resume contracts."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

import pytest

from bundleInspector.core.checkpoint_schedule import (
    AdaptiveResumeCanaryMode,
    AdaptiveResumeCanaryStatus,
)
from bundleInspector.core.correlation_frontier_resume import (
    FORBIDDEN_CORRELATION_CONTINUATION_FIELDS,
    CorrelationFrontierReason,
    CorrelationFrontierResumeRequestV1,
    CorrelationSemanticSnapshotV1,
    correlation_continuation_wire_bytes,
    run_correlation_frontier_canary,
)
from bundleInspector.core.resume_checkpoint import (
    RESUME_CHECKPOINT_COMPLETENESS_ISSUE,
    FrontierWorkKind,
    MaterializedCorrelationFrontier,
    ResumeCheckpointV1,
    ResumeFailureReason,
    ResumeIssuanceResult,
    ResumeIssuanceStatus,
    ResumeVerificationResult,
    ResumeVerificationStatus,
)
from bundleInspector.correlator.graph import CorrelationGraph, Correlator
from bundleInspector.storage.models import Edge, EdgeType

_RAW_SECRET = b"sk-wp07a-stays-process-local"
_REPORT_ID = "report-wp07a"
_REPORT_REVISION = "report-revision-19"
_ALGORITHM_REVISION = "correlation-v3"
_POLICY_DIGEST = "a" * 64
_SOURCE_SET_HASH = "b" * 64
_PASS_NAME = "fair-correlation"


def _digest(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _partitions() -> tuple[tuple[str, tuple[Edge, ...]], ...]:
    partitions: list[tuple[str, tuple[Edge, ...]]] = []
    first: Edge | None = None
    for partition_index in range(4):
        edges: list[Edge] = []
        for edge_index in range(3):
            edge = Edge(
                id=f"edge-{partition_index}-{edge_index}",
                source_id=f"source-{partition_index}-{edge_index}",
                target_id=f"target-{partition_index}-{edge_index}",
                edge_type=EdgeType.CALL_CHAIN,
                reasoning=(
                    _RAW_SECRET.decode("ascii")
                    if partition_index == 0 and edge_index == 0
                    else f"reason-{partition_index}-{edge_index}"
                ),
            )
            first = first or edge
            edges.append(edge)
        if partition_index == 3:
            assert first is not None
            edges.append(
                Edge(
                    id="edge-duplicate",
                    source_id=first.source_id,
                    target_id=first.target_id,
                    edge_type=first.edge_type,
                    reasoning=first.reasoning,
                )
            )
        partitions.append((f"partition-{partition_index}", tuple(edges)))
    return tuple(partitions)


def _memberships(
    partitions: tuple[tuple[str, tuple[Edge, ...]], ...],
) -> tuple[tuple[str, tuple[str, ...]], ...]:
    graph = CorrelationGraph()
    keys = {
        graph.edge_membership_digest(edge)
        for _partition_name, edges in partitions
        for edge in edges
    }
    return tuple((key, (_digest(f"cluster-membership:{key}"),)) for key in sorted(keys))


def _empty_snapshot() -> CorrelationSemanticSnapshotV1:
    return CorrelationSemanticSnapshotV1(
        canonical_edge_key_set=(),
        cluster_membership_key_set=(),
        completed_passes=(),
    )


def _failed_verification(
    reason: ResumeFailureReason = ResumeFailureReason.MAC_OR_KEY_MISMATCH,
) -> ResumeVerificationResult:
    return ResumeVerificationResult(
        status=ResumeVerificationStatus.FAILED_CLOSED,
        checkpoint=None,
        failure_reason=reason,
        completeness_issues=(RESUME_CHECKPOINT_COMPLETENESS_ISSUE,),
        storage_submission_allowed=False,
    )


def _verification(
    frontier: MaterializedCorrelationFrontier,
    *,
    sequence: int,
    source_set_hash: str = _SOURCE_SET_HASH,
) -> tuple[ResumeVerificationResult, bytes]:
    payload = json.dumps(
        {
            "frontier": frontier.model_dump(mode="json"),
            "sequence": sequence,
        },
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    checkpoint = ResumeCheckpointV1.model_construct(
        version=1,
        schema_revision="resume-checkpoint-v1",
        canonicalization="canonical-ijson-v1",
        mac_algorithm="hmac-sha256",
        report_id=_REPORT_ID,
        report_revision=_REPORT_REVISION,
        algorithm_revision=_ALGORITHM_REVISION,
        policy_digest=_POLICY_DIGEST,
        source_set_hash=source_set_hash,
        checkpoint_sequence=sequence,
        checkpoint_id=hashlib.sha256(payload).hexdigest(),
        previous_checkpoint_digest=None if sequence == 1 else "c" * 64,
        authority_binding_digest="d" * 64,
        state_digest="e" * 64,
        key_id="resume-key-a",
        limits=None,
        frontier=frontier,
        checkpoint_mac="f" * 64,
    )
    return (
        ResumeVerificationResult(
            status=ResumeVerificationStatus.VERIFIED,
            checkpoint=checkpoint,
            failure_reason=None,
            completeness_issues=(),
            storage_submission_allowed=True,
            canonical_payload=payload,
        ),
        payload,
    )


def _issuer(
    sequence: int,
    *,
    fail: bool = False,
    mismatch_frontier: bool = False,
) -> Any:
    def issue(
        frontier: MaterializedCorrelationFrontier,
        _previous: ResumeVerificationResult | None,
    ) -> ResumeIssuanceResult:
        if fail:
            return ResumeIssuanceResult(
                status=ResumeIssuanceStatus.FAILED_CLOSED,
                verification=_failed_verification(ResumeFailureReason.SIZE_CAP_EXCEEDED),
            )
        effective_frontier = (
            frontier.model_copy(
                update={"remaining_lower_bound": frontier.remaining_lower_bound + 1}
            )
            if mismatch_frontier
            else frontier
        )
        verification, payload = _verification(effective_frontier, sequence=sequence)
        return ResumeIssuanceResult(
            status=ResumeIssuanceStatus.ISSUED,
            verification=verification,
            encoded_payload=payload,
        )

    return issue


def _request(
    *,
    graph: CorrelationGraph | None = None,
    partitions: tuple[tuple[str, tuple[Edge, ...]], ...] | None = None,
    legacy_result: object = _RAW_SECRET,
    legacy_snapshot: CorrelationSemanticSnapshotV1 | None = None,
    mode: AdaptiveResumeCanaryMode = AdaptiveResumeCanaryMode.CANARY,
    resume_verification: ResumeVerificationResult | None = None,
    sequence: int = 1,
    wave_limit: int = 4,
    work_budget: int = 100,
    issuer: Any | None = None,
    writer: Any | None = None,
    memberships: tuple[tuple[str, tuple[str, ...]], ...] | None = None,
) -> CorrelationFrontierResumeRequestV1:
    actual_partitions = partitions or _partitions()

    async def default_writer(_payload: bytes) -> None:
        return None

    return CorrelationFrontierResumeRequestV1(
        mode=mode,
        legacy_result=legacy_result,
        legacy_snapshot=legacy_snapshot or _empty_snapshot(),
        correlator=Correlator(),
        working_graph=graph or CorrelationGraph(),
        partitions=actual_partitions,
        pass_name=_PASS_NAME,
        work_kind=FrontierWorkKind.CHEAP,
        cluster_memberships=memberships or _memberships(actual_partitions),
        wave_limit=wave_limit,
        work_budget=work_budget,
        report_id=_REPORT_ID,
        report_revision=_REPORT_REVISION,
        algorithm_revision=_ALGORITHM_REVISION,
        policy_digest=_POLICY_DIGEST,
        source_set_hash=_SOURCE_SET_HASH,
        checkpoint_sequence=sequence,
        checkpoint_issuer=issuer or _issuer(sequence),
        checkpoint_writer=writer or default_writer,
        owner_ref="correlation-frontier-owner.wp07a",
        rollback_ref="correlation-frontier-rollback.wp07a",
        resume_verification=resume_verification,
    )


def _clone_graph(graph: CorrelationGraph) -> CorrelationGraph:
    clone = CorrelationGraph()
    for edge in graph.edges:
        clone.add_edge(edge, pass_name="resume-seed")
    return clone


def _replace_verification(
    verification: ResumeVerificationResult,
    *,
    source_set_hash: str | None = None,
    frontier: MaterializedCorrelationFrontier | None = None,
) -> ResumeVerificationResult:
    assert verification.checkpoint is not None
    checkpoint = verification.checkpoint.model_copy(
        update={
            **(
                {"source_set_hash": source_set_hash}
                if source_set_hash is not None
                else {}
            ),
            **({"frontier": frontier} if frontier is not None else {}),
        }
    )
    return ResumeVerificationResult(
        status=ResumeVerificationStatus.VERIFIED,
        checkpoint=checkpoint,
        failure_reason=None,
        completeness_issues=(),
        storage_submission_allowed=True,
        canonical_payload=verification.canonical_payload,
    )


def _field_names(value: object) -> set[str]:
    names: set[str] = set()
    if isinstance(value, dict):
        for name, child in value.items():
            names.add(str(name).casefold())
            names.update(_field_names(child))
    elif isinstance(value, list):
        for child in value:
            names.update(_field_names(child))
    return names


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("mode", "reason"),
    (
        (AdaptiveResumeCanaryMode.OFF, CorrelationFrontierReason.CANARY_OFF),
        (AdaptiveResumeCanaryMode.ROLLBACK, CorrelationFrontierReason.ROLLBACK),
    ),
)
async def test_off_and_rollback_preserve_exact_legacy_result_without_authority_calls(
    mode: AdaptiveResumeCanaryMode,
    reason: CorrelationFrontierReason,
) -> None:
    legacy = object()
    calls: list[str] = []

    def issuer(*_args: object) -> ResumeIssuanceResult:
        calls.append("issuer")
        raise AssertionError("off path must not issue")

    async def writer(_payload: bytes) -> None:
        calls.append("writer")

    result = await run_correlation_frontier_canary(
        _request(mode=mode, legacy_result=legacy, issuer=issuer, writer=writer)
    )

    assert result.output_result is legacy
    assert result.telemetry.status is AdaptiveResumeCanaryStatus.LEGACY
    assert result.telemetry.reason is reason
    assert result.telemetry.canary_activation_count == 0
    assert result.telemetry.derived_output_count == 0
    assert calls == []


@pytest.mark.asyncio
async def test_bounded_resumed_waves_equal_deterministic_reference_semantics() -> None:
    partitions = _partitions()

    def no_issue(*_args: object) -> ResumeIssuanceResult:
        raise AssertionError("frontier-empty reference must not issue a checkpoint")

    async def no_write(_payload: bytes) -> None:
        raise AssertionError("frontier-empty reference must not write a checkpoint")

    reference = await run_correlation_frontier_canary(
        _request(
            graph=CorrelationGraph(),
            partitions=partitions,
            wave_limit=100,
            issuer=no_issue,
            writer=no_write,
        )
    )
    assert reference.telemetry.status is AdaptiveResumeCanaryStatus.ACTIVE
    assert reference.snapshot is not None

    graph = CorrelationGraph()
    writes: list[bytes] = []

    async def writer(payload: bytes) -> None:
        writes.append(payload)

    first = await run_correlation_frontier_canary(
        _request(graph=graph, partitions=partitions, sequence=1, writer=writer)
    )
    assert first.snapshot is not None and first.resume_verification is not None
    second = await run_correlation_frontier_canary(
        _request(
            graph=graph,
            partitions=partitions,
            legacy_result=first.snapshot,
            legacy_snapshot=first.snapshot,
            resume_verification=first.resume_verification,
            sequence=2,
            writer=writer,
        )
    )
    assert second.snapshot is not None and second.resume_verification is not None
    third = await run_correlation_frontier_canary(
        _request(
            graph=graph,
            partitions=partitions,
            legacy_result=second.snapshot,
            legacy_snapshot=second.snapshot,
            resume_verification=second.resume_verification,
            sequence=3,
            wave_limit=100,
            issuer=no_issue,
            writer=no_write,
        )
    )
    assert third.snapshot is not None

    assert first.telemetry.status is AdaptiveResumeCanaryStatus.PARTIAL
    assert second.telemetry.status is AdaptiveResumeCanaryStatus.PARTIAL
    assert third.telemetry.status is AdaptiveResumeCanaryStatus.ACTIVE
    assert first.public_continuation is not None and first.public_continuation.resumable
    assert second.public_continuation is not None and second.public_continuation.resumable
    assert third.public_continuation is None
    assert set(first.snapshot.canonical_edge_key_set).issubset(
        second.snapshot.canonical_edge_key_set
    )
    assert set(second.snapshot.canonical_edge_key_set).issubset(
        third.snapshot.canonical_edge_key_set
    )
    assert set(first.snapshot.cluster_membership_key_set).issubset(
        second.snapshot.cluster_membership_key_set
    )
    assert set(second.snapshot.cluster_membership_key_set).issubset(
        third.snapshot.cluster_membership_key_set
    )
    assert third.snapshot == reference.snapshot
    assert third.snapshot.completed_passes == (_PASS_NAME,)
    assert third.telemetry.roots_complete == third.telemetry.roots_total == 4
    assert third.telemetry.runtime_join_performed is False
    assert len(third.snapshot.canonical_edge_key_set) == 12
    assert sum(
        result.telemetry.duplicate_edge_count for result in (first, second, third)
    ) == 1
    assert all(
        result.telemetry.duplicate_canonical_edge_output_count == 0
        for result in (first, second, third)
    )
    assert len(writes) == 2
    assert first.resume_verification.checkpoint is not None
    first_frontier = first.resume_verification.checkpoint.frontier
    assert first_frontier.partition_cursors
    assert len(first_frontier.pending_work_items) == 9
    assert len(first_frontier.processed_key_set) == 4
    assert first_frontier.next_stable_sequence == 14


@pytest.mark.asyncio
async def test_corrupt_stale_and_conflicting_frontiers_never_resume_or_activate() -> None:
    graph = CorrelationGraph()
    first = await run_correlation_frontier_canary(_request(graph=graph))
    assert first.snapshot is not None and first.resume_verification is not None
    assert first.resume_verification.checkpoint is not None
    frontier = first.resume_verification.checkpoint.frontier
    conflicting_frontier = frontier.model_copy(
        update={"remaining_lower_bound": frontier.remaining_lower_bound + 1}
    )
    cases = (
        (
            _failed_verification(),
            AdaptiveResumeCanaryStatus.UNAVAILABLE,
            CorrelationFrontierReason.CHECKPOINT_UNAVAILABLE,
        ),
        (
            _replace_verification(first.resume_verification, source_set_hash="9" * 64),
            AdaptiveResumeCanaryStatus.CONFLICT,
            CorrelationFrontierReason.CHECKPOINT_BINDING_CONFLICT,
        ),
        (
            _replace_verification(first.resume_verification, frontier=conflicting_frontier),
            AdaptiveResumeCanaryStatus.CONFLICT,
            CorrelationFrontierReason.FRONTIER_CONFLICT,
        ),
    )
    for verification, expected_status, expected_reason in cases:
        legacy = object()
        result = await run_correlation_frontier_canary(
            _request(
                graph=_clone_graph(graph),
                legacy_result=legacy,
                legacy_snapshot=first.snapshot,
                resume_verification=verification,
                sequence=2,
            )
        )
        assert result.output_result is legacy
        assert result.telemetry.status is expected_status
        assert result.telemetry.reason is expected_reason
        assert result.telemetry.canary_activation_count == 0
        assert result.telemetry.invalid_checkpoint_resumable_count == 0
        assert result.public_continuation is not None
        assert result.public_continuation.resumable is False


@pytest.mark.asyncio
async def test_issuance_writer_and_producer_failures_are_closed_and_legacy_exact() -> None:
    legacy = object()
    writer_calls: list[bytes] = []

    async def writer(payload: bytes) -> None:
        writer_calls.append(payload)

    issuance_failure = await run_correlation_frontier_canary(
        _request(legacy_result=legacy, issuer=_issuer(1, fail=True), writer=writer)
    )
    assert issuance_failure.output_result is legacy
    assert issuance_failure.telemetry.reason is (
        CorrelationFrontierReason.CHECKPOINT_ISSUANCE_UNAVAILABLE
    )
    assert issuance_failure.telemetry.working_graph_discard_required
    assert writer_calls == []

    async def failing_writer(_payload: bytes) -> None:
        raise OSError("synthetic existing-writer failure")

    writer_failure = await run_correlation_frontier_canary(
        _request(legacy_result=legacy, writer=failing_writer)
    )
    assert writer_failure.output_result is legacy
    assert writer_failure.telemetry.reason is CorrelationFrontierReason.CHECKPOINT_WRITE_UNAVAILABLE
    assert writer_failure.public_continuation is not None
    assert writer_failure.public_continuation.resumable is False

    partitions = _partitions()
    missing_membership = _memberships(partitions)[1:]
    producer_failure = await run_correlation_frontier_canary(
        _request(
            partitions=partitions,
            legacy_result=legacy,
            memberships=missing_membership,
        )
    )
    assert producer_failure.output_result is legacy
    assert producer_failure.telemetry.reason is CorrelationFrontierReason.PRODUCER_UNAVAILABLE
    assert producer_failure.telemetry.derived_output_count == 0
    assert producer_failure.telemetry.fabricated_complete_count == 0
    assert producer_failure.telemetry.fabricated_uncorrelated_count == 0


@pytest.mark.asyncio
async def test_work_bound_and_sequence_conflict_close_before_scheduler_mutation() -> None:
    budget_graph = CorrelationGraph()
    legacy = object()
    budget = await run_correlation_frontier_canary(
        _request(graph=budget_graph, legacy_result=legacy, work_budget=3, wave_limit=4)
    )
    assert budget.output_result is legacy
    assert budget.telemetry.reason is CorrelationFrontierReason.WORK_BOUND_EXCEEDED
    assert budget_graph.edges == []

    sequence_graph = CorrelationGraph()
    sequence = await run_correlation_frontier_canary(
        _request(graph=sequence_graph, legacy_result=legacy, sequence=2)
    )
    assert sequence.output_result is legacy
    assert sequence.telemetry.status is AdaptiveResumeCanaryStatus.CONFLICT
    assert sequence.telemetry.reason is CorrelationFrontierReason.CHECKPOINT_BINDING_CONFLICT
    assert sequence_graph.edges == []


@pytest.mark.asyncio
async def test_fresh_checkpoint_authenticates_preexisting_emitted_edge_authority() -> None:
    partitions = _partitions()
    graph = CorrelationGraph()
    preexisting = partitions[0][1][0]
    graph.add_edge(preexisting, pass_name="prior-pass")
    edge_key = graph.edge_membership_digest(preexisting)
    membership_by_edge = dict(_memberships(partitions))
    legacy_snapshot = CorrelationSemanticSnapshotV1(
        canonical_edge_key_set=(edge_key,),
        cluster_membership_key_set=membership_by_edge[edge_key],
        completed_passes=("prior-pass",),
    )

    first = await run_correlation_frontier_canary(
        _request(
            graph=graph,
            partitions=partitions,
            legacy_result=legacy_snapshot,
            legacy_snapshot=legacy_snapshot,
        )
    )
    assert first.snapshot is not None and first.resume_verification is not None
    assert first.resume_verification.checkpoint is not None
    assert edge_key in first.resume_verification.checkpoint.frontier.processed_key_set

    second = await run_correlation_frontier_canary(
        _request(
            graph=graph,
            partitions=partitions,
            legacy_result=first.snapshot,
            legacy_snapshot=first.snapshot,
            resume_verification=first.resume_verification,
            sequence=2,
        )
    )
    assert second.telemetry.status is AdaptiveResumeCanaryStatus.PARTIAL
    assert second.telemetry.duplicate_canonical_edge_output_count == 0


@pytest.mark.asyncio
async def test_working_graph_must_match_legacy_semantic_edge_authority() -> None:
    partitions = _partitions()
    graph = CorrelationGraph()
    graph.add_edge(partitions[0][1][0], pass_name="legacy")
    legacy = object()
    result = await run_correlation_frontier_canary(
        _request(graph=graph, partitions=partitions, legacy_result=legacy)
    )
    assert result.output_result is legacy
    assert result.telemetry.status is AdaptiveResumeCanaryStatus.CONFLICT
    assert result.telemetry.reason is CorrelationFrontierReason.FRONTIER_CONFLICT
    assert result.telemetry.canary_activation_count == 0


def test_graph_resume_digest_consumes_existing_symmetric_and_directed_membership() -> None:
    symmetric = Edge(
        id="symmetric-a",
        source_id="a",
        target_id="b",
        edge_type=EdgeType.SAME_FILE,
        reasoning="same file",
    )
    symmetric_reverse = symmetric.model_copy(
        update={"id": "symmetric-b", "source_id": "b", "target_id": "a"}
    )
    directed = symmetric.model_copy(
        update={"id": "directed-a", "edge_type": EdgeType.CALL_CHAIN}
    )
    directed_reverse = directed.model_copy(
        update={"id": "directed-b", "source_id": "b", "target_id": "a"}
    )

    assert CorrelationGraph.edge_membership_digest(symmetric) == (
        CorrelationGraph.edge_membership_digest(symmetric_reverse)
    )
    assert CorrelationGraph.edge_membership_digest(directed) != (
        CorrelationGraph.edge_membership_digest(directed_reverse)
    )


@pytest.mark.asyncio
async def test_public_continuation_is_bounded_raw_free_and_has_no_new_authority() -> None:
    partitions = _partitions()
    result = await run_correlation_frontier_canary(
        _request(partitions=partitions, legacy_result=(_RAW_SECRET, b"legacy-correlation"))
    )
    assert result.telemetry.status is AdaptiveResumeCanaryStatus.PARTIAL
    encoded = correlation_continuation_wire_bytes(result)
    parsed = json.loads(encoded)

    assert set(parsed) == {"continuation", "telemetry"}
    assert parsed["continuation"]["resumable"] is True
    assert not (_field_names(parsed) & FORBIDDEN_CORRELATION_CONTINUATION_FIELDS)
    assert _RAW_SECRET not in encoded
    assert b"source-0-0" not in encoded
    assert b"target-0-0" not in encoded
    assert b"edge-0-0" not in encoded
    assert b"resume-key-a" not in encoded
    assert b"checkpoint_mac" not in encoded

    root = Path(__file__).parents[2]
    module_source = (
        root / "src" / "bundleInspector" / "core" / "correlation_frontier_resume.py"
    ).read_text(encoding="utf-8")
    graph_source = (
        root / "src" / "bundleInspector" / "correlator" / "graph.py"
    ).read_text(encoding="utf-8")
    assert "ProcessPoolExecutor" not in module_source
    assert "ClusterBuilder" not in module_source
    assert "runtime_observation" not in module_source
    assert "store_checkpoint(" not in module_source
    assert "candidate_observer" in graph_source
    assert "issue_resume_checkpoint" not in module_source
    assert "checkpoint_issuer" in module_source
