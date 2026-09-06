"""WP-06B focused adaptive isolated resume scheduler canary contracts."""

from __future__ import annotations

import hashlib
import json
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest

import bundleInspector.core.checkpoint_schedule as schedule_module
import bundleInspector.core.orchestrator as orchestrator_module
from bundleInspector.core.asset_analysis_coverage import (
    AnalysisPassObservationV2,
    AnalysisPassStateV2,
    AnalyzerPassDescriptorV2,
    AssetAnalysisCoverageRequestV2,
    AssetAnalysisCoverageResultV2,
    build_asset_analysis_coverage,
)
from bundleInspector.core.checkpoint_schedule import (
    FORBIDDEN_ADAPTIVE_RESUME_FIELD_NAMES,
    AdaptiveResumeCanaryMode,
    AdaptiveResumeCanaryReason,
    AdaptiveResumeCanaryRequestV1,
    AdaptiveResumeCanaryStatus,
    AdaptiveResumeQueueV1,
    adaptive_resume_canary_wire_bytes,
    build_adaptive_resume_canary_plan,
)
from bundleInspector.core.orchestrator import run_adaptive_resume_canary
from bundleInspector.core.resume_checkpoint import (
    RESUME_CHECKPOINT_COMPLETENESS_ISSUE,
    ResumeCheckpointV1,
    ResumeFailureReason,
    ResumeVerificationResult,
    ResumeVerificationStatus,
)
from bundleInspector.storage.models import AnalysisCompleteness, Category

_RAW_SECRET = b"sk-wp06b-remains-in-legacy-results-only"
_REPORT_ID = "report-wp06b"
_REPORT_REVISION = "report-revision-18"
_SOURCE_SET_HASH = "b" * 64
_CHECKPOINT_ID = "c" * 64
_ALGORITHM_REVISION = "analysis-v2"
_LEGACY_RESULTS = (_RAW_SECRET, b"legacy-scheduler-result")


def _digest(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _verified_checkpoint(
    *,
    report_id: str = _REPORT_ID,
    report_revision: str = _REPORT_REVISION,
    source_set_hash: str = _SOURCE_SET_HASH,
    algorithm_revision: str = _ALGORITHM_REVISION,
    checkpoint_id: str = _CHECKPOINT_ID,
) -> ResumeVerificationResult:
    checkpoint = ResumeCheckpointV1.model_construct(
        version=1,
        schema_revision="resume-checkpoint-v1",
        canonicalization="canonical-ijson-v1",
        mac_algorithm="hmac-sha256",
        report_id=report_id,
        report_revision=report_revision,
        algorithm_revision=algorithm_revision,
        policy_digest="d" * 64,
        source_set_hash=source_set_hash,
        checkpoint_sequence=1,
        checkpoint_id=checkpoint_id,
        previous_checkpoint_digest=None,
        authority_binding_digest="e" * 64,
        state_digest="f" * 64,
        key_id="resume-key-a",
        checkpoint_mac="1" * 64,
    )
    return ResumeVerificationResult(
        status=ResumeVerificationStatus.VERIFIED,
        checkpoint=checkpoint,
        failure_reason=None,
        completeness_issues=(),
        storage_submission_allowed=True,
        canonical_payload=b"verified-pf-resume-envelope",
    )


def _failed_checkpoint(
    reason: ResumeFailureReason = ResumeFailureReason.MAC_OR_KEY_MISMATCH,
) -> ResumeVerificationResult:
    return ResumeVerificationResult(
        status=ResumeVerificationStatus.FAILED_CLOSED,
        checkpoint=None,
        failure_reason=reason,
        completeness_issues=(RESUME_CHECKPOINT_COMPLETENESS_ISSUE,),
        storage_submission_allowed=False,
    )


def _coverage(
    index: int,
    *,
    state: AnalysisPassStateV2 = AnalysisPassStateV2.PENDING,
    pass_id: str = "pending-pass",
    elapsed_ms: int = 100,
    soft_budget_ms: int = 500,
    hard_budget_ms: int = 1_000,
    verification: ResumeVerificationResult | None = None,
) -> AssetAnalysisCoverageResultV2:
    actual_verification = verification or _verified_checkpoint()
    inventory = tuple(
        sorted(
            (
                AnalyzerPassDescriptorV2(
                    pass_id="complete-pass",
                    category=Category.ENDPOINT,
                ),
                AnalyzerPassDescriptorV2(
                    pass_id=pass_id,
                    category=Category.SINK,
                ),
            ),
            key=lambda item: item.pass_id,
        )
    )
    observations = tuple(
        AnalysisPassObservationV2(
            pass_id=item.pass_id,
            state=(state if item.pass_id == pass_id else AnalysisPassStateV2.COMPLETE),
            retryable=item.pass_id == pass_id and state is not AnalysisPassStateV2.COMPLETE,
        )
        for item in inventory
    )
    return build_asset_analysis_coverage(
        AssetAnalysisCoverageRequestV2(
            legacy_payload=_RAW_SECRET + f"-{index}".encode("ascii"),
            report_id=_REPORT_ID,
            report_revision=_REPORT_REVISION,
            asset_id=f"asset-{index:032x}",
            source_hash=_digest(f"source-{index}"),
            source_set_hash=_SOURCE_SET_HASH,
            algorithm_revision=_ALGORITHM_REVISION,
            pass_inventory=inventory,
            pass_observations=observations,
            completeness=AnalysisCompleteness(),
            legacy_finding_count=0,
            resume_verification=actual_verification,
            soft_budget_ms=soft_budget_ms,
            hard_budget_ms=hard_budget_ms,
            elapsed_ms=elapsed_ms,
        )
    )


def _request(
    coverage_results: tuple[AssetAnalysisCoverageResultV2, ...],
    *,
    mode: AdaptiveResumeCanaryMode = AdaptiveResumeCanaryMode.CANARY,
    verification: ResumeVerificationResult | None = None,
    legacy_results: tuple[Any, ...] = _LEGACY_RESULTS,
) -> AdaptiveResumeCanaryRequestV1:
    return AdaptiveResumeCanaryRequestV1(
        mode=mode,
        legacy_results=legacy_results,
        report_id=_REPORT_ID,
        report_revision=_REPORT_REVISION,
        source_set_hash=_SOURCE_SET_HASH,
        algorithm_revision=_ALGORITHM_REVISION,
        owner_ref="scheduler-owner.wp06b",
        rollback_ref="scheduler-rollback.wp06b",
        coverage_results=coverage_results,
        resume_verification=verification if verification is not None else _verified_checkpoint(),
    )


def _wire_field_names(value: object) -> set[str]:
    names: set[str] = set()
    if isinstance(value, dict):
        for name, child in value.items():
            names.add(str(name).casefold())
            names.update(_wire_field_names(child))
    elif isinstance(value, list):
        for child in value:
            names.update(_wire_field_names(child))
    return names


def _unused_task(payload: object) -> object:
    return payload


def _noop_initializer(*_args: object) -> None:
    return None


@pytest.mark.parametrize(
    ("mode", "reason"),
    (
        (AdaptiveResumeCanaryMode.OFF, AdaptiveResumeCanaryReason.CANARY_OFF),
        (AdaptiveResumeCanaryMode.ROLLBACK, AdaptiveResumeCanaryReason.ROLLBACK),
    ),
)
@pytest.mark.asyncio
async def test_off_and_rollback_preserve_exact_legacy_scheduler_result(
    mode: AdaptiveResumeCanaryMode,
    reason: AdaptiveResumeCanaryReason,
) -> None:
    request = _request((_coverage(0),), mode=mode)
    plan_result = build_adaptive_resume_canary_plan(request)
    writer_calls = 0

    async def writer(_completed: tuple[str, ...]) -> None:
        nonlocal writer_calls
        writer_calls += 1

    execution = await run_adaptive_resume_canary(
        plan_result,
        task=_unused_task,
        payloads={},
        initializer=_noop_initializer,
        initargs=(),
        checkpoint_writer=writer,
    )

    assert plan_result.legacy_results is request.legacy_results
    assert plan_result.telemetry.status is AdaptiveResumeCanaryStatus.LEGACY
    assert plan_result.telemetry.reason is reason
    assert plan_result.plan is None
    assert execution.output_results is request.legacy_results
    assert execution.telemetry.status is AdaptiveResumeCanaryStatus.LEGACY
    assert execution.telemetry.reason is reason
    assert execution.telemetry.complete_pass_replay_count == 0
    assert execution.telemetry.cross_asset_timeout_collateral_count == 0
    assert writer_calls == 0


@pytest.mark.asyncio
async def test_audit_40_of_40_pending_passes_match_deterministic_reference(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    coverage_results = tuple(_coverage(index) for index in range(40))
    request = _request(coverage_results)
    first_plan = build_adaptive_resume_canary_plan(request)
    second_plan = build_adaptive_resume_canary_plan(request)
    assert first_plan.plan is not None
    assert second_plan.plan == first_plan.plan
    assert adaptive_resume_canary_wire_bytes(second_plan) == adaptive_resume_canary_wire_bytes(
        first_plan
    )
    assert first_plan.telemetry.status is AdaptiveResumeCanaryStatus.READY
    assert first_plan.telemetry.evaluated_asset_count == 40
    assert first_plan.telemetry.required_pass_count == 80
    assert first_plan.telemetry.completed_pass_count == 40
    assert first_plan.telemetry.pending_pass_count == 40
    assert first_plan.telemetry.complete_pass_replay_count == 0
    assert {item.pass_id for item in first_plan.plan.work_items} == {"pending-pass"}

    singleton_calls: list[tuple[int, float]] = []

    async def fake_batches(
        _task: object,
        batch_payloads: list[Any],
        *,
        workers: int,
        timeout: float,
        initializer: object,
        initargs: tuple[Any, ...],
    ) -> list[Any]:
        assert callable(initializer)
        assert initargs == ()
        singleton_calls.append((len(batch_payloads), timeout))
        return [f"result:{batch_payloads[0]}"]

    monkeypatch.setattr(orchestrator_module, "_run_bounded_process_batches", fake_batches)
    payloads = {item.work_id: item.work_id for item in first_plan.plan.work_items}
    published: list[tuple[str, ...]] = []

    async def writer(completed: tuple[str, ...]) -> None:
        published.append(completed)

    execution = await run_adaptive_resume_canary(
        first_plan,
        task=_unused_task,
        payloads=payloads,
        initializer=_noop_initializer,
        initargs=(),
        checkpoint_writer=writer,
    )
    reference = tuple(f"result:{item.work_id}" for item in first_plan.plan.work_items)

    assert execution.telemetry.status is AdaptiveResumeCanaryStatus.ACTIVE
    assert execution.output_results == reference
    assert execution.telemetry.successful_work_count == 40
    assert execution.telemetry.complete_pass_replay_count == 0
    assert execution.telemetry.cross_asset_timeout_collateral_count == 0
    assert singleton_calls == [(1, 1.0)] * 40
    assert [len(snapshot) for snapshot in published] == [1, 2, 4, 8, 16, 32, 40]


@pytest.mark.asyncio
async def test_soft_budget_checkpoint_precedes_bounded_escalation_queue(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    initial = _coverage(0, elapsed_ms=100)
    escalation = _coverage(
        1,
        state=AnalysisPassStateV2.TIMED_OUT,
        elapsed_ms=700,
    )
    plan_result = build_adaptive_resume_canary_plan(_request((initial, escalation)))
    assert plan_result.plan is not None
    assert plan_result.plan.initial_queue_count == 1
    assert plan_result.plan.escalation_queue_count == 1
    assert tuple(item.queue for item in plan_result.plan.work_items) == (
        AdaptiveResumeQueueV1.INITIAL,
        AdaptiveResumeQueueV1.ESCALATION,
    )

    events: list[tuple[str, tuple[str, ...] | str]] = []

    async def fake_batches(
        _task: object,
        batch_payloads: list[Any],
        **_kwargs: Any,
    ) -> list[Any]:
        events.append(("execute", str(batch_payloads[0])))
        return [str(batch_payloads[0])]

    async def writer(completed: tuple[str, ...]) -> None:
        events.append(("checkpoint", completed))

    monkeypatch.setattr(orchestrator_module, "_run_bounded_process_batches", fake_batches)
    payloads = {item.work_id: item.work_id for item in plan_result.plan.work_items}
    execution = await run_adaptive_resume_canary(
        plan_result,
        task=_unused_task,
        payloads=payloads,
        initializer=_noop_initializer,
        initargs=(),
        checkpoint_writer=writer,
    )

    escalation_work_id = plan_result.plan.work_items[1].work_id
    escalation_execute_index = events.index(("execute", escalation_work_id))
    assert any(kind == "checkpoint" for kind, _value in events[:escalation_execute_index])
    assert execution.telemetry.escalation_checkpoint_count == 1
    assert execution.telemetry.status is AdaptiveResumeCanaryStatus.ACTIVE


@pytest.mark.asyncio
async def test_hard_timeout_is_singleton_and_does_not_discard_sibling_assets(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    plan_result = build_adaptive_resume_canary_plan(
        _request(tuple(_coverage(index) for index in range(3)))
    )
    assert plan_result.plan is not None
    timeout_work_id = plan_result.plan.work_items[1].work_id
    calls: list[str] = []
    published: list[tuple[str, ...]] = []

    async def fake_batches(
        _task: object,
        batch_payloads: list[Any],
        *,
        workers: int,
        **_kwargs: Any,
    ) -> list[Any]:
        assert workers == 1
        assert len(batch_payloads) == 1
        payload = str(batch_payloads[0])
        calls.append(payload)
        if payload == timeout_work_id:
            return [TimeoutError("isolated timeout")]
        return [f"ok:{payload}"]

    async def writer(completed: tuple[str, ...]) -> None:
        published.append(completed)

    monkeypatch.setattr(orchestrator_module, "_run_bounded_process_batches", fake_batches)
    payloads = {item.work_id: item.work_id for item in plan_result.plan.work_items}
    execution = await run_adaptive_resume_canary(
        plan_result,
        task=_unused_task,
        payloads=payloads,
        initializer=_noop_initializer,
        initargs=(),
        checkpoint_writer=writer,
    )

    assert calls == [item.work_id for item in plan_result.plan.work_items]
    assert execution.telemetry.status is AdaptiveResumeCanaryStatus.PARTIAL
    assert execution.telemetry.reason is AdaptiveResumeCanaryReason.HARD_TIMEOUT
    assert execution.telemetry.successful_work_count == 2
    assert execution.telemetry.timed_out_work_count == 1
    assert execution.timed_out_work_ids == (timeout_work_id,)
    assert execution.telemetry.cross_asset_timeout_collateral_count == 0
    assert len(execution.output_results) == 2
    assert [len(snapshot) for snapshot in published] == [1, 2]
    assert all(timeout_work_id not in snapshot for snapshot in published)


@pytest.mark.parametrize(
    "verification",
    (
        None,
        _failed_checkpoint(ResumeFailureReason.MAC_OR_KEY_MISMATCH),
        _failed_checkpoint(ResumeFailureReason.CHAIN_MISMATCH),
        _failed_checkpoint(ResumeFailureReason.WRONG_REPORT_REVISION),
    ),
)
def test_missing_corrupt_stale_or_mismatched_checkpoint_is_never_resumable(
    verification: ResumeVerificationResult | None,
) -> None:
    coverage = _coverage(0)
    request = AdaptiveResumeCanaryRequestV1(
        mode=AdaptiveResumeCanaryMode.CANARY,
        legacy_results=_LEGACY_RESULTS,
        report_id=_REPORT_ID,
        report_revision=_REPORT_REVISION,
        source_set_hash=_SOURCE_SET_HASH,
        algorithm_revision=_ALGORITHM_REVISION,
        owner_ref="scheduler-owner.wp06b",
        rollback_ref="scheduler-rollback.wp06b",
        coverage_results=(coverage,),
        resume_verification=verification,
    )
    result = build_adaptive_resume_canary_plan(request)

    assert result.legacy_results is request.legacy_results
    assert result.telemetry.status is AdaptiveResumeCanaryStatus.UNAVAILABLE
    assert result.telemetry.reason is AdaptiveResumeCanaryReason.CHECKPOINT_UNAVAILABLE
    assert result.telemetry.canary_activation_count == 0
    assert result.telemetry.invalid_checkpoint_resumable_count == 0
    assert result.plan is None


def test_checkpoint_and_coverage_binding_conflicts_have_zero_activation() -> None:
    request = _request((_coverage(0),))
    checkpoint_conflict = build_adaptive_resume_canary_plan(
        replace(request, report_revision="different-report-revision")
    )
    assert checkpoint_conflict.telemetry.status is AdaptiveResumeCanaryStatus.CONFLICT
    assert (
        checkpoint_conflict.telemetry.reason
        is AdaptiveResumeCanaryReason.CHECKPOINT_BINDING_CONFLICT
    )
    assert checkpoint_conflict.plan is None

    other_checkpoint = _verified_checkpoint(checkpoint_id="9" * 64)
    mismatched_coverage = _coverage(1, verification=other_checkpoint)
    coverage_conflict = build_adaptive_resume_canary_plan(_request((mismatched_coverage,)))
    assert coverage_conflict.telemetry.status is AdaptiveResumeCanaryStatus.CONFLICT
    assert (
        coverage_conflict.telemetry.reason
        is AdaptiveResumeCanaryReason.COVERAGE_BINDING_CONFLICT
    )
    assert coverage_conflict.telemetry.canary_activation_count == 0
    assert coverage_conflict.plan is None


def test_unavailable_coverage_and_unavailable_required_pass_fail_closed() -> None:
    failed_coverage = _coverage(0, verification=_failed_checkpoint())
    unavailable = build_adaptive_resume_canary_plan(_request((failed_coverage,)))
    assert unavailable.telemetry.status is AdaptiveResumeCanaryStatus.UNAVAILABLE
    assert unavailable.telemetry.reason is AdaptiveResumeCanaryReason.COVERAGE_UNAVAILABLE
    assert unavailable.plan is None

    unavailable_pass = _coverage(1, state=AnalysisPassStateV2.UNAVAILABLE)
    closed = build_adaptive_resume_canary_plan(_request((unavailable_pass,)))
    assert closed.telemetry.status is AdaptiveResumeCanaryStatus.UNAVAILABLE
    assert closed.telemetry.canary_activation_count == 0
    assert closed.plan is None


@pytest.mark.asyncio
async def test_complete_pass_or_unknown_payload_cannot_enter_canary_executor(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    plan_result = build_adaptive_resume_canary_plan(_request((_coverage(0),)))
    assert plan_result.plan is not None
    calls = 0

    async def fake_batches(*_args: Any, **_kwargs: Any) -> list[Any]:
        nonlocal calls
        calls += 1
        return []

    async def writer(_completed: tuple[str, ...]) -> None:
        return None

    monkeypatch.setattr(orchestrator_module, "_run_bounded_process_batches", fake_batches)
    payloads = {item.work_id: item.work_id for item in plan_result.plan.work_items}
    payloads["work-" + "f" * 64] = "complete-pass-payload"
    execution = await run_adaptive_resume_canary(
        plan_result,
        task=_unused_task,
        payloads=payloads,
        initializer=_noop_initializer,
        initargs=(),
        checkpoint_writer=writer,
    )

    assert execution.output_results is plan_result.legacy_results
    assert execution.telemetry.status is AdaptiveResumeCanaryStatus.CONFLICT
    assert execution.telemetry.reason is AdaptiveResumeCanaryReason.PAYLOAD_BINDING_CONFLICT
    assert execution.telemetry.complete_pass_replay_count == 0
    assert calls == 0


@pytest.mark.asyncio
async def test_writer_or_executor_failure_returns_exact_legacy_result(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    plan_result = build_adaptive_resume_canary_plan(_request((_coverage(0),)))
    assert plan_result.plan is not None
    payloads = {item.work_id: item.work_id for item in plan_result.plan.work_items}

    async def successful_batches(
        _task: object,
        batch_payloads: list[Any],
        **_kwargs: Any,
    ) -> list[Any]:
        return [batch_payloads[0]]

    async def failed_writer(_completed: tuple[str, ...]) -> None:
        raise OSError("durable writer unavailable")

    monkeypatch.setattr(orchestrator_module, "_run_bounded_process_batches", successful_batches)
    writer_failure = await run_adaptive_resume_canary(
        plan_result,
        task=_unused_task,
        payloads=payloads,
        initializer=_noop_initializer,
        initargs=(),
        checkpoint_writer=failed_writer,
    )
    assert writer_failure.output_results is plan_result.legacy_results
    assert writer_failure.telemetry.status is AdaptiveResumeCanaryStatus.UNAVAILABLE
    assert (
        writer_failure.telemetry.reason
        is AdaptiveResumeCanaryReason.CHECKPOINT_WRITE_UNAVAILABLE
    )

    async def failed_executor(*_args: Any, **_kwargs: Any) -> list[Any]:
        raise RuntimeError("executor unavailable")

    async def writer(_completed: tuple[str, ...]) -> None:
        return None

    monkeypatch.setattr(orchestrator_module, "_run_bounded_process_batches", failed_executor)
    executor_failure = await run_adaptive_resume_canary(
        plan_result,
        task=_unused_task,
        payloads=payloads,
        initializer=_noop_initializer,
        initargs=(),
        checkpoint_writer=writer,
    )
    assert executor_failure.output_results is plan_result.legacy_results
    assert executor_failure.telemetry.reason is AdaptiveResumeCanaryReason.EXECUTOR_UNAVAILABLE


def test_plan_producer_failure_is_unavailable_and_zero_activation(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    request = _request((_coverage(0),))

    def explode(_request: object) -> object:
        raise RuntimeError("plan producer failed")

    monkeypatch.setattr(schedule_module, "_produce_adaptive_resume_plan", explode)
    result = build_adaptive_resume_canary_plan(request)

    assert result.legacy_results is request.legacy_results
    assert result.telemetry.status is AdaptiveResumeCanaryStatus.UNAVAILABLE
    assert result.telemetry.reason is AdaptiveResumeCanaryReason.PRODUCER_UNAVAILABLE
    assert result.telemetry.canary_activation_count == 0
    assert result.plan is None


def test_raw_free_bounded_wire_and_no_new_worker_or_analysis_authority() -> None:
    request = _request((_coverage(0),))
    result = build_adaptive_resume_canary_plan(request)
    encoded = adaptive_resume_canary_wire_bytes(result)
    parsed = json.loads(encoded)

    assert len(encoded) <= schedule_module.MAX_ADAPTIVE_RESUME_WIRE_BYTES
    assert _RAW_SECRET not in encoded
    assert not (_wire_field_names(parsed) & FORBIDDEN_ADAPTIVE_RESUME_FIELD_NAMES)
    assert "sk-wp06b-remains-in-legacy-results-only" not in repr(request)
    assert "sk-wp06b-remains-in-legacy-results-only" not in repr(result)

    source = Path(schedule_module.__file__).read_text(encoding="utf-8")
    assert "ProcessPoolExecutor" not in source
    assert "JSParser" not in source
    assert "RuleEngine" not in source
    assert "AssetAnalyzer" not in source
    assert "issue_resume_checkpoint" not in source
    assert "store_checkpoint(" not in source
