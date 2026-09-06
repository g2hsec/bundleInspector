"""WP-05A focused canonical-decision channel adapter dual-run contract."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Literal

import pytest

import bundleInspector.core.canonical_decision_adapter_dual_run as dual_run_module
from bundleInspector.core.canonical_decision_adapter_dual_run import (
    FORBIDDEN_CANONICAL_DUAL_RUN_FIELD_NAMES,
    CanonicalDecisionAdapterDualRunRequestV1,
    CanonicalDecisionDualRunFailureReason,
    CanonicalDecisionDualRunStatus,
    LegacyChannelDecisionObservationV1,
    build_canonical_decision_adapter_dual_run,
    canonical_decision_dual_run_telemetry_bytes,
)
from bundleInspector.core.classification_decision import (
    ShadowClassificationDecisionV1,
    issue_shadow_decision,
)
from bundleInspector.core.decision_state import (
    DecisionDisposition,
    DecisionMembership,
    DecisionState,
    DecisionTriage,
    ObservationValidity,
)
from bundleInspector.core.projection_contract import (
    CanonicalFindingRecordV3,
    ProjectionBatchResult,
    ProjectionBindingKey,
    ProjectionCoverageState,
    ProjectionMethodState,
    ProjectionOwnershipState,
    ProjectionRedactionPath,
    RedactedText,
    project_canonical_finding,
)
from bundleInspector.core.report_finalizer import finalize_report
from bundleInspector.core.semantic_sarg import SargOccurrenceIdentity
from bundleInspector.storage.models import Report

_PROJECTION_KEY_BYTES = bytes(range(32))
_RAW_SECRET = b"raw-secret-must-remain-only-in-legacy-bytes"


@dataclass(frozen=True)
class _Fixture:
    legacy_payload: bytes
    decision: ShadowClassificationDecisionV1
    record: CanonicalFindingRecordV3
    projection_result: ProjectionBatchResult
    projection_key: ProjectionBindingKey
    request: CanonicalDecisionAdapterDualRunRequestV1


def _digest(marker: str) -> str:
    return hashlib.sha256(marker.encode("utf-8")).hexdigest()


def _ref(namespace: str, marker: str) -> str:
    return f"{namespace}-{_digest(marker)}"


def _redacted(value: str) -> RedactedText:
    return RedactedText(
        value=value,
        redaction_path=ProjectionRedactionPath.REPORT_SANITIZER,
    )


def _state(kind: Literal["endpoint", "suppression", "invalid"]) -> DecisionState:
    if kind == "endpoint":
        return DecisionState(
            observation_validity=ObservationValidity.VALID,
            disposition=DecisionDisposition.NEEDS_REVIEW,
            membership=DecisionMembership.CANONICAL_FINDING,
            triage_state=DecisionTriage.PRIMARY,
        )
    if kind == "suppression":
        return DecisionState(
            observation_validity=ObservationValidity.VALID,
            disposition=DecisionDisposition.PROVEN_PUBLIC,
            membership=DecisionMembership.SUPPRESSION_LEDGER,
            triage_state=DecisionTriage.NOT_APPLICABLE,
        )
    return DecisionState(
        observation_validity=ObservationValidity.INVALID,
        disposition=DecisionDisposition.NOT_APPLICABLE,
        membership=DecisionMembership.INVALID_INVENTORY,
        triage_state=DecisionTriage.NOT_APPLICABLE,
    )


def _fixture(
    kind: Literal["endpoint", "suppression", "invalid"] = "endpoint",
    *,
    marker: str = "primary",
    conflicting: bool = False,
) -> _Fixture:
    state = _state(kind)
    decision = issue_shadow_decision(
        observation_ref=_ref("observation", f"{marker}-observation"),
        policy_revision="wp05a-policy-v1",
        decision_state=state,
        reason_codes=(f"{kind}_decision_observed",),
        coverage_ref=_ref("coverage", f"{marker}-coverage"),
        evidence_digest=_digest(f"{marker}-evidence"),
        supporting_fact_refs=(_ref("fact", f"{marker}-support"),),
        conflicting_fact_refs=(
            (_ref("fact", f"{marker}-conflict"),) if conflicting else ()
        ),
    )
    method = (
        ProjectionMethodState.UNKNOWN
        if kind == "endpoint"
        else ProjectionMethodState.NOT_APPLICABLE
    )
    record = CanonicalFindingRecordV3(
        report_id="wp05a-report",
        report_revision="wp05a-report-revision",
        finding_id=f"wp05a-{marker}-finding",
        decision_id=decision.decision_ref,
        policy_revision=decision.policy_revision,
        proof_digest=decision.proof_digest,
        category="endpoint" if kind == "endpoint" else "public_config",
        title=_redacted("Canonical adapter dual-run candidate"),
        decision_state=state,
        occurrence_identity=SargOccurrenceIdentity(
            file_hash=f"wp05a-{marker}-source",
            source_start=10,
            source_end=24,
            subject_sha256=_digest(f"{marker}-subject"),
        ),
        ownership=ProjectionOwnershipState.UNKNOWN,
        method_state=method,
        coverage_state=(
            ProjectionCoverageState.UNKNOWN
            if kind == "invalid"
            else ProjectionCoverageState.COMPLETE
        ),
        public_value=_redacted("/api/items/${...}" if kind == "endpoint" else "public-value"),
    )
    projection_key = ProjectionBindingKey("wp05a-projection-key", _PROJECTION_KEY_BYTES)
    projection_result = project_canonical_finding(
        record,
        ordinal_table=None,
        key=projection_key,
    )
    observations = tuple(
        LegacyChannelDecisionObservationV1(
            channel=item.channel,
            semantic_tuple=item.payload.semantic_tuple,
        )
        for item in projection_result.projections
    )
    legacy_payload = b'{"legacy_secret":"' + _RAW_SECRET + b'"}'
    request = CanonicalDecisionAdapterDualRunRequestV1(
        legacy_payload=legacy_payload,
        classification_decision=decision,
        canonical_record=record,
        projection_result=projection_result,
        projection_key=projection_key,
        legacy_channel_observations=observations,
    )
    return _Fixture(
        legacy_payload=legacy_payload,
        decision=decision,
        record=record,
        projection_result=projection_result,
        projection_key=projection_key,
        request=request,
    )


@pytest.mark.parametrize("kind", ["endpoint", "suppression"])
def test_wp01_and_wp04a_boundaries_dual_run_six_channels_without_activation(
    kind: Literal["endpoint", "suppression"],
) -> None:
    fixture = _fixture(kind)

    result = build_canonical_decision_adapter_dual_run(fixture.request)

    assert result.legacy_payload is fixture.legacy_payload
    assert result.telemetry.status is CanonicalDecisionDualRunStatus.CONFORMANT
    assert result.telemetry.comparison_output_count == 1
    assert result.telemetry.compared_channel_count == 6
    assert result.telemetry.reconciliation_delta == 0
    assert result.telemetry.canonical_activation_count == 0
    assert result.telemetry.production_wired is False
    assert result.request is fixture.request
    if kind == "endpoint":
        assert fixture.record.method_state is ProjectionMethodState.UNKNOWN
    else:
        assert fixture.record.decision_state.membership is DecisionMembership.SUPPRESSION_LEDGER


def test_finalizer_shadow_off_and_rollback_keep_legacy_report_semantics_identical() -> None:
    fixture = _fixture()
    legacy_report = Report(id="wp05a-report", job_id="wp05a-job")
    shadow_report = Report(
        id="wp05a-report",
        job_id="wp05a-job",
        created_at=legacy_report.created_at,
    )

    legacy_result = finalize_report(legacy_report, provision_join_context=False)
    shadow_result = finalize_report(
        shadow_report,
        provision_join_context=False,
        canonical_decision_dual_run=fixture.request,
    )

    assert legacy_report.model_dump(mode="json") == shadow_report.model_dump(mode="json")
    assert legacy_result == shadow_result
    assert legacy_result.canonical_decision_dual_run is None
    assert shadow_result.canonical_decision_dual_run is not None
    assert (
        shadow_result.canonical_decision_dual_run.telemetry.status
        is CanonicalDecisionDualRunStatus.CONFORMANT
    )

    rollback_snapshot = shadow_report.model_dump(mode="json")
    rollback_result = finalize_report(shadow_report, provision_join_context=False)
    assert shadow_report.model_dump(mode="json") == rollback_snapshot
    assert rollback_result.canonical_decision_dual_run is None


def test_incomplete_and_conflicting_decisions_fail_closed_with_zero_activation() -> None:
    invalid = _fixture("invalid")
    invalid_result = build_canonical_decision_adapter_dual_run(invalid.request)
    assert invalid_result.telemetry.status is CanonicalDecisionDualRunStatus.UNAVAILABLE
    assert (
        invalid_result.telemetry.failure_reason
        is CanonicalDecisionDualRunFailureReason.DECISION_UNAVAILABLE
    )
    assert invalid_result.telemetry.canonical_activation_count == 0
    assert invalid_result.request is None
    assert invalid_result.legacy_payload is invalid.legacy_payload

    conflicting = _fixture(conflicting=True)
    conflict_result = build_canonical_decision_adapter_dual_run(conflicting.request)
    assert conflict_result.telemetry.status is CanonicalDecisionDualRunStatus.CONFLICT
    assert (
        conflict_result.telemetry.failure_reason
        is CanonicalDecisionDualRunFailureReason.DECISION_CONFLICT
    )
    assert conflict_result.telemetry.canonical_activation_count == 0
    assert conflict_result.request is None
    assert conflict_result.legacy_payload is conflicting.legacy_payload


def test_decision_and_projection_binding_conflicts_fail_closed() -> None:
    fixture = _fixture(marker="binding-primary")
    other = _fixture(marker="binding-other")

    decision_conflict = replace(
        fixture.request,
        classification_decision=other.decision,
    )
    decision_result = build_canonical_decision_adapter_dual_run(decision_conflict)
    assert decision_result.telemetry.status is CanonicalDecisionDualRunStatus.CONFLICT
    assert (
        decision_result.telemetry.failure_reason
        is CanonicalDecisionDualRunFailureReason.CANONICAL_RECORD_CONFLICT
    )

    projection_conflict = replace(
        fixture.request,
        projection_result=other.projection_result,
    )
    projection_result = build_canonical_decision_adapter_dual_run(projection_conflict)
    assert projection_result.telemetry.status is CanonicalDecisionDualRunStatus.CONFLICT
    assert (
        projection_result.telemetry.failure_reason
        is CanonicalDecisionDualRunFailureReason.PROJECTION_CONFORMANCE_CONFLICT
    )
    assert projection_result.telemetry.canonical_activation_count == 0


def test_missing_or_mismatched_legacy_channel_observations_never_activate() -> None:
    fixture = _fixture()
    missing = replace(
        fixture.request,
        legacy_channel_observations=fixture.request.legacy_channel_observations[:-1],
    )
    missing_result = build_canonical_decision_adapter_dual_run(missing)
    assert missing_result.telemetry.status is CanonicalDecisionDualRunStatus.UNAVAILABLE
    assert (
        missing_result.telemetry.failure_reason
        is CanonicalDecisionDualRunFailureReason.LEGACY_CHANNEL_UNAVAILABLE
    )

    first, *rest = fixture.request.legacy_channel_observations
    mismatched_tuple = first.semantic_tuple.model_copy(
        update={"method_state": ProjectionMethodState.KNOWN}
    )
    mismatch = replace(
        fixture.request,
        legacy_channel_observations=(
            LegacyChannelDecisionObservationV1(first.channel, mismatched_tuple),
            *rest,
        ),
    )
    mismatch_result = build_canonical_decision_adapter_dual_run(mismatch)
    assert mismatch_result.telemetry.status is CanonicalDecisionDualRunStatus.CONFLICT
    assert (
        mismatch_result.telemetry.failure_reason
        is CanonicalDecisionDualRunFailureReason.LEGACY_CHANNEL_CONFLICT
    )
    assert mismatch_result.telemetry.reconciliation_delta == 1
    assert mismatch_result.telemetry.canonical_activation_count == 0


def test_projection_unavailable_and_producer_failure_preserve_legacy(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fixture = _fixture()
    unavailable_projection = project_canonical_finding(
        object(),
        ordinal_table=None,
        key=fixture.projection_key,
    )
    unavailable = replace(fixture.request, projection_result=unavailable_projection)
    unavailable_result = build_canonical_decision_adapter_dual_run(unavailable)
    assert unavailable_result.telemetry.status is CanonicalDecisionDualRunStatus.UNAVAILABLE
    assert (
        unavailable_result.telemetry.failure_reason
        is CanonicalDecisionDualRunFailureReason.PROJECTION_UNAVAILABLE
    )
    assert unavailable_result.legacy_payload is fixture.legacy_payload

    def fail_conformance(*_args: object, **_kwargs: object) -> object:
        raise RuntimeError("synthetic canonical adapter producer failure")

    monkeypatch.setattr(dual_run_module, "verify_projection_conformance", fail_conformance)
    producer_result = build_canonical_decision_adapter_dual_run(fixture.request)
    assert producer_result.telemetry.status is CanonicalDecisionDualRunStatus.UNAVAILABLE
    assert (
        producer_result.telemetry.failure_reason
        is CanonicalDecisionDualRunFailureReason.PRODUCER_UNAVAILABLE
    )
    assert producer_result.telemetry.canonical_activation_count == 0
    assert producer_result.legacy_payload is fixture.legacy_payload


def test_telemetry_wire_is_raw_free_and_module_creates_no_adapter_or_authority() -> None:
    fixture = _fixture()
    encoded = canonical_decision_dual_run_telemetry_bytes(
        build_canonical_decision_adapter_dual_run(fixture.request)
    )

    forbidden_markers = (
        _RAW_SECRET,
        fixture.record.occurrence_identity.subject_sha256.encode("ascii"),
        _PROJECTION_KEY_BYTES,
        _PROJECTION_KEY_BYTES.hex().encode("ascii"),
        *(name.encode("ascii") for name in FORBIDDEN_CANONICAL_DUAL_RUN_FIELD_NAMES),
    )
    assert not any(marker in encoded for marker in forbidden_markers)

    module_path = Path(str(dual_run_module.__file__)).resolve()
    source = module_path.read_text(encoding="utf-8")
    assert "project_canonical_finding" not in source
    assert "ProjectionOwnershipState" not in source
    assert not {
        "bundleInspector.core.orchestrator",
        "bundleInspector.parser",
        "bundleInspector.reporter",
        "bundleInspector.rules",
        "bundleInspector.storage",
    } & {
        line.split(" import ", 1)[0].removeprefix("from ")
        for line in source.splitlines()
        if line.startswith(("from ", "import "))
    }
