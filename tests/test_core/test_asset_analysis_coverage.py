"""WP-06A focused AssetAnalysisCoverage/v2 shadow telemetry contract."""

from __future__ import annotations

import json
from dataclasses import replace
from pathlib import Path

import pytest

import bundleInspector.core.asset_analysis_coverage as coverage_module
from bundleInspector.core.asset_analysis_coverage import (
    FORBIDDEN_ASSET_ANALYSIS_COVERAGE_FIELD_NAMES,
    AnalysisPassObservationV2,
    AnalysisPassStateV2,
    AssetAnalysisCoverageRequestV2,
    AssetCoverageFailureReasonV2,
    AssetCoverageProducerStatusV2,
    AssetCoverageStateV2,
    asset_analysis_coverage_wire_bytes,
    build_asset_analysis_coverage,
    capture_rule_engine_pass_inventory,
)
from bundleInspector.core.resume_checkpoint import (
    RESUME_CHECKPOINT_COMPLETENESS_ISSUE,
    ResumeCheckpointV1,
    ResumeFailureReason,
    ResumeVerificationResult,
    ResumeVerificationStatus,
)
from bundleInspector.rules.engine import RuleEngine
from bundleInspector.storage.models import (
    AnalysisCompleteness,
    CompletenessIssue,
    CompletenessStatus,
)

_LEGACY_PAYLOAD = b'{"legacy":"sk-wp06a-stays-process-local"}'
_ASSET_ID = "asset-00112233445566778899aabbccddeeff"
_SOURCE_HASH = "a" * 64
_SOURCE_SET_HASH = "b" * 64
_CHECKPOINT_ID = "c" * 64
_REPORT_ID = "report-wp06a"
_REPORT_REVISION = "report-revision-17"
_ALGORITHM_REVISION = "analysis-v2"


def _inventory() -> tuple[coverage_module.AnalyzerPassDescriptorV2, ...]:
    engine = RuleEngine()
    engine.register_defaults()
    return capture_rule_engine_pass_inventory(engine)


def _complete_observations(
    inventory: tuple[coverage_module.AnalyzerPassDescriptorV2, ...],
) -> tuple[AnalysisPassObservationV2, ...]:
    return tuple(
        AnalysisPassObservationV2(
            pass_id=descriptor.pass_id,
            state=AnalysisPassStateV2.COMPLETE,
        )
        for descriptor in inventory
    )


def _verified_checkpoint(
    *,
    report_id: str = _REPORT_ID,
    report_revision: str = _REPORT_REVISION,
    algorithm_revision: str = _ALGORITHM_REVISION,
    source_set_hash: str = _SOURCE_SET_HASH,
) -> ResumeVerificationResult:
    # PF-RESUME owns checkpoint construction/verification.  WP-06A consumes only its already-typed
    # verified result, so this focused consumer test intentionally model-constructs opaque fields
    # that the consumer never reads.  The real verifier remains covered by test_resume_checkpoint.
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
        checkpoint_id=_CHECKPOINT_ID,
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


def _failed_checkpoint() -> ResumeVerificationResult:
    return ResumeVerificationResult(
        status=ResumeVerificationStatus.FAILED_CLOSED,
        checkpoint=None,
        failure_reason=ResumeFailureReason.MAC_OR_KEY_MISMATCH,
        completeness_issues=(RESUME_CHECKPOINT_COMPLETENESS_ISSUE,),
        storage_submission_allowed=False,
    )


def _request(
    *,
    resume_verification: ResumeVerificationResult | None = None,
    completeness: AnalysisCompleteness | None = None,
    legacy_finding_count: int = 0,
) -> AssetAnalysisCoverageRequestV2:
    inventory = _inventory()
    return AssetAnalysisCoverageRequestV2(
        legacy_payload=_LEGACY_PAYLOAD,
        report_id=_REPORT_ID,
        report_revision=_REPORT_REVISION,
        asset_id=_ASSET_ID,
        source_hash=_SOURCE_HASH,
        source_set_hash=_SOURCE_SET_HASH,
        algorithm_revision=_ALGORITHM_REVISION,
        pass_inventory=inventory,
        pass_observations=_complete_observations(inventory),
        completeness=completeness or AnalysisCompleteness(),
        legacy_finding_count=legacy_finding_count,
        resume_verification=resume_verification,
        attempt=2,
        soft_budget_ms=500,
        hard_budget_ms=1_000,
        elapsed_ms=240,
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


def test_existing_rule_engine_inventory_is_the_closed_required_pass_authority() -> None:
    inventory = _inventory()

    assert tuple(item.pass_id for item in inventory) == (
        "chunk-analyzer",
        "debug-detector",
        "domain-detector",
        "endpoint-detector",
        "flag-detector",
        "public-config-detector",
        "route-detector",
        "secret-detector",
        "sink-detector",
        "taint-flow-detector",
        "upload-detector",
    )
    assert all(item.required and item.detector_pass for item in inventory)

    endpoint_only = RuleEngine()
    endpoint_only.register_defaults()
    endpoint_only.config.enabled_categories = ["endpoint"]
    endpoint_inventory = capture_rule_engine_pass_inventory(endpoint_only)
    assert {item.pass_id for item in endpoint_inventory} == {
        "chunk-analyzer",
        "endpoint-detector",
        "route-detector",
    }


def test_complete_matrix_qualifies_zero_findings_without_mutating_legacy_semantics() -> None:
    request = _request()
    result = build_asset_analysis_coverage(request)

    assert result.legacy_payload is request.legacy_payload
    assert result.telemetry.status is AssetCoverageProducerStatusV2.AVAILABLE
    assert result.telemetry.failure_reason is None
    assert result.telemetry.derived_output_count == 1
    assert result.telemetry.required_pass_count == len(request.pass_inventory)
    assert result.telemetry.completed_pass_count == len(request.pass_inventory)
    assert result.telemetry.pending_pass_count == 0
    assert result.telemetry.zero_findings_qualified is True
    assert result.telemetry.finding_membership_mutated is False
    assert result.telemetry.suppression_mutated is False
    assert result.telemetry.triage_mutated is False
    assert result.telemetry.report_payload_mutated is False
    assert result.telemetry.storage_mutated is False
    assert result.telemetry.scheduler_result_mutated is False
    assert result.telemetry.checkpoint_write_performed is False
    assert result.telemetry.production_wired is False
    assert result.coverage is not None
    assert result.coverage.state is AssetCoverageStateV2.COMPLETE
    assert result.coverage.zero_findings_qualified is True
    assert result.coverage.predicted_cost is None
    assert result.coverage.pending_passes == ()
    assert result.coverage.completed_passes == tuple(
        item.pass_id for item in request.pass_inventory
    )


@pytest.mark.parametrize(
    ("state", "expected_coverage_state", "expected_timeout_count", "expected_unavailable_count"),
    (
        (AnalysisPassStateV2.PENDING, AssetCoverageStateV2.PARTIAL, 0, 0),
        (AnalysisPassStateV2.TIMED_OUT, AssetCoverageStateV2.PARTIAL, 1, 0),
        (AnalysisPassStateV2.UNAVAILABLE, AssetCoverageStateV2.UNAVAILABLE, 0, 1),
    ),
)
def test_any_noncomplete_required_pass_forbids_complete_and_zero_findings(
    state: AnalysisPassStateV2,
    expected_coverage_state: AssetCoverageStateV2,
    expected_timeout_count: int,
    expected_unavailable_count: int,
) -> None:
    request = _request()
    first = request.pass_inventory[0]
    observations = tuple(
        AnalysisPassObservationV2(
            pass_id=descriptor.pass_id,
            state=state if descriptor.pass_id == first.pass_id else AnalysisPassStateV2.COMPLETE,
            retryable=descriptor.pass_id == first.pass_id,
        )
        for descriptor in request.pass_inventory
    )

    result = build_asset_analysis_coverage(replace(request, pass_observations=observations))

    assert result.telemetry.status is AssetCoverageProducerStatusV2.PARTIAL
    assert (
        result.telemetry.failure_reason
        is AssetCoverageFailureReasonV2.REQUIRED_PASS_INCOMPLETE
    )
    assert result.telemetry.pending_pass_count == 1
    assert result.telemetry.timed_out_pass_count == expected_timeout_count
    assert result.telemetry.unavailable_pass_count == expected_unavailable_count
    assert result.telemetry.zero_findings_qualified is False
    assert result.coverage is not None
    assert result.coverage.state is expected_coverage_state
    assert result.coverage.pending_passes == (first.pass_id,)
    assert result.coverage.zero_findings_qualified is False


def test_missing_observation_is_pending_not_fabricated_complete() -> None:
    request = _request()
    missing_id = request.pass_inventory[-1].pass_id

    result = build_asset_analysis_coverage(
        replace(
            request,
            pass_observations=tuple(
                observation
                for observation in request.pass_observations
                if observation.pass_id != missing_id
            ),
        )
    )

    assert result.telemetry.status is AssetCoverageProducerStatusV2.PARTIAL
    assert result.telemetry.pending_pass_count == 1
    assert result.coverage is not None
    assert result.coverage.pending_passes == (missing_id,)
    matrix_item = next(
        item for item in result.coverage.required_pass_matrix if item.pass_id == missing_id
    )
    assert matrix_item.state is AnalysisPassStateV2.PENDING
    assert matrix_item.retryable is True


def test_legacy_completeness_issue_prevents_complete_even_when_every_pass_completed() -> None:
    completeness = AnalysisCompleteness(
        status=CompletenessStatus.PARTIAL,
        issues=[
            CompletenessIssue(
                code="asset_analysis_incomplete",
                stage="analyze",
                message="not copied to the additive wire",
                retryable=True,
                affected_count=1,
                details={"source_content": "must-not-leak"},
            )
        ],
    )
    result = build_asset_analysis_coverage(_request(completeness=completeness))

    assert result.telemetry.status is AssetCoverageProducerStatusV2.PARTIAL
    assert (
        result.telemetry.failure_reason
        is AssetCoverageFailureReasonV2.LEGACY_COMPLETENESS_INCOMPLETE
    )
    assert result.telemetry.completed_pass_count == result.telemetry.required_pass_count
    assert result.telemetry.zero_findings_qualified is False
    assert result.coverage is not None
    assert result.coverage.state is AssetCoverageStateV2.PARTIAL
    assert result.coverage.capability_gaps == ("legacy-completeness.partial",)
    assert result.coverage.retryable is True
    assert b"must-not-leak" not in asset_analysis_coverage_wire_bytes(result)


def test_nonzero_findings_are_observed_without_a_zero_finding_claim() -> None:
    result = build_asset_analysis_coverage(_request(legacy_finding_count=3))

    assert result.telemetry.status is AssetCoverageProducerStatusV2.AVAILABLE
    assert result.telemetry.zero_findings_qualified is False
    assert result.coverage is not None
    assert result.coverage.state is AssetCoverageStateV2.COMPLETE
    assert result.coverage.zero_findings_qualified is False


def test_verified_pf_resume_binding_is_consumed_without_exposing_checkpoint_authority() -> None:
    verification = _verified_checkpoint()
    result = build_asset_analysis_coverage(_request(resume_verification=verification))

    assert result.telemetry.status is AssetCoverageProducerStatusV2.AVAILABLE
    assert result.coverage is not None
    assert result.coverage.checkpoint_id == _CHECKPOINT_ID
    wire = json.loads(asset_analysis_coverage_wire_bytes(result))
    assert wire["coverage"]["checkpoint_id"] == _CHECKPOINT_ID
    assert "key_id" not in _wire_field_names(wire)
    assert "checkpoint_mac" not in _wire_field_names(wire)
    assert "canonical_payload" not in _wire_field_names(wire)


def test_checkpoint_binding_mismatch_and_failed_verification_have_zero_derived_output() -> None:
    verified = _verified_checkpoint()
    mismatch_request = replace(
        _request(resume_verification=verified),
        report_revision="different-report-revision",
    )
    mismatch = build_asset_analysis_coverage(mismatch_request)

    assert mismatch.legacy_payload is mismatch_request.legacy_payload
    assert mismatch.telemetry.status is AssetCoverageProducerStatusV2.CONFLICT
    assert (
        mismatch.telemetry.failure_reason
        is AssetCoverageFailureReasonV2.CHECKPOINT_BINDING_CONFLICT
    )
    assert mismatch.telemetry.derived_output_count == 0
    assert mismatch.coverage is None

    failed_request = _request(resume_verification=_failed_checkpoint())
    failed = build_asset_analysis_coverage(failed_request)
    assert failed.legacy_payload is failed_request.legacy_payload
    assert failed.telemetry.status is AssetCoverageProducerStatusV2.UNAVAILABLE
    assert (
        failed.telemetry.failure_reason
        is AssetCoverageFailureReasonV2.CHECKPOINT_UNAVAILABLE
    )
    assert failed.telemetry.derived_output_count == 0
    assert failed.coverage is None


@pytest.mark.parametrize("conflict_kind", ("duplicate", "unknown"))
def test_conflicting_pass_observations_fail_closed(conflict_kind: str) -> None:
    request = _request()
    if conflict_kind == "duplicate":
        observations = request.pass_observations + (request.pass_observations[0],)
    else:
        observations = request.pass_observations + (
            AnalysisPassObservationV2(
                pass_id="not-in-authoritative-inventory",
                state=AnalysisPassStateV2.COMPLETE,
            ),
        )

    result = build_asset_analysis_coverage(replace(request, pass_observations=observations))

    assert result.legacy_payload is request.legacy_payload
    assert result.telemetry.status is AssetCoverageProducerStatusV2.CONFLICT
    assert result.telemetry.failure_reason is AssetCoverageFailureReasonV2.PASS_MATRIX_CONFLICT
    assert result.telemetry.derived_output_count == 0
    assert result.coverage is None


def test_producer_failure_is_unavailable_with_zero_output_and_legacy_unchanged(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    request = _request()

    def explode(*_args: object, **_kwargs: object) -> coverage_module.AssetAnalysisCoverageResultV2:
        raise RuntimeError("producer failed")

    monkeypatch.setattr(coverage_module, "_produce_asset_analysis_coverage", explode)
    result = build_asset_analysis_coverage(request)

    assert result.legacy_payload is request.legacy_payload
    assert result.telemetry.status is AssetCoverageProducerStatusV2.UNAVAILABLE
    assert (
        result.telemetry.failure_reason
        is AssetCoverageFailureReasonV2.PRODUCER_UNAVAILABLE
    )
    assert result.telemetry.derived_output_count == 0
    assert result.telemetry.scheduler_result_mutated is False
    assert result.coverage is None


def test_additive_wire_is_bounded_raw_free_and_has_no_scheduler_or_writer_surface() -> None:
    request = _request(resume_verification=_verified_checkpoint())
    result = build_asset_analysis_coverage(request)
    encoded = asset_analysis_coverage_wire_bytes(result)
    parsed = json.loads(encoded)

    assert len(encoded) <= coverage_module.MAX_ASSET_ANALYSIS_COVERAGE_WIRE_BYTES
    assert _LEGACY_PAYLOAD not in encoded
    assert b"sk-wp06a-stays-process-local" not in encoded
    assert not (
        _wire_field_names(parsed) & FORBIDDEN_ASSET_ANALYSIS_COVERAGE_FIELD_NAMES
    )
    assert "sk-wp06a-stays-process-local" not in repr(request)
    assert "sk-wp06a-stays-process-local" not in repr(result)

    source = Path(coverage_module.__file__).read_text(encoding="utf-8")
    assert "_store_checkpoint(" not in source
    assert "FindingStore" not in source
    assert "ProcessPoolExecutor" not in source
    assert "asyncio" not in source
    assert "from bundleInspector.core.orchestrator" not in source
