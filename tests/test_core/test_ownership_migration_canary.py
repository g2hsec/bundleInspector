"""WP-05B focused ownership/code-origin/triage migration contract."""

from __future__ import annotations

import hashlib
import json
from dataclasses import replace
from pathlib import Path

import pytest

import bundleInspector.core.ownership_migration_canary as ownership_module
from bundleInspector.core.canonical_decision_adapter_dual_run import (
    CanonicalDecisionAdapterDualRunRequestV1,
    CanonicalDecisionAdapterDualRunResultV1,
    LegacyChannelDecisionObservationV1,
    build_canonical_decision_adapter_dual_run,
)
from bundleInspector.core.classification_decision import issue_shadow_decision
from bundleInspector.core.decision_state import (
    DecisionDisposition,
    DecisionMembership,
    DecisionState,
    DecisionTriage,
    ObservationValidity,
)
from bundleInspector.core.ownership_migration_canary import (
    FORBIDDEN_OWNERSHIP_MIGRATION_FIELD_NAMES,
    OwnershipCodeOrigin,
    OwnershipMigrationCanaryMode,
    OwnershipMigrationCanaryReason,
    OwnershipMigrationCanaryRequestV1,
    OwnershipMigrationCanaryStatus,
    build_ownership_migration_canary,
    ownership_migration_canary_telemetry_bytes,
)
from bundleInspector.core.projection_contract import (
    CanonicalFindingRecordV3,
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
from bundleInspector.reporter.dashboard_reporter import DashboardReporter
from bundleInspector.reporter.dashboard_viewmodel import build_view_model
from bundleInspector.storage.models import (
    Category,
    Confidence,
    Evidence,
    Finding,
    Report,
    RiskTier,
    Severity,
)

_PROJECTION_KEY_BYTES = bytes(range(32))
_RAW_SECRET = b"wp05b-legacy-raw-secret-must-not-reach-telemetry"
_REPORT_MARKER = '<script id="bundleInspector-report-data" type="application/json">'
_MODEL_MARKER = '<script id="bundleInspector-dashboard-model" type="application/json">'


def _digest(marker: str) -> str:
    return hashlib.sha256(marker.encode("utf-8")).hexdigest()


def _redacted(value: str) -> RedactedText:
    return RedactedText(
        value=value,
        redaction_path=ProjectionRedactionPath.REPORT_SANITIZER,
    )


def _finding(
    finding_id: str,
    file_url: str,
    *,
    is_first_party: bool,
) -> Finding:
    return Finding(
        id=finding_id,
        rule_id="endpoint-detector",
        category=Category.ENDPOINT,
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        title=f"Endpoint {finding_id}",
        evidence=Evidence(
            file_url=file_url,
            file_hash=_digest(f"{finding_id}-file"),
            line=1,
            column=0,
            snippet='fetch("/api/items")',
        ),
        extracted_value="/api/items",
        risk_tier=RiskTier.P1,
        risk_score=8.0,
        metadata={"is_first_party": is_first_party},
    )


def _dual_run_result(
    *,
    report_id: str,
    report_revision: str,
    finding: Finding,
    ownership: ProjectionOwnershipState,
    disposition: DecisionDisposition,
    triage: DecisionTriage,
) -> CanonicalDecisionAdapterDualRunResultV1:
    state = DecisionState(
        observation_validity=ObservationValidity.VALID,
        disposition=disposition,
        membership=DecisionMembership.CANONICAL_FINDING,
        triage_state=triage,
    )
    marker = finding.id
    decision = issue_shadow_decision(
        observation_ref=f"observation-{_digest(marker)}",
        policy_revision="wp05b-policy-v1",
        decision_state=state,
        reason_codes=("ownership_migration_observed",),
        coverage_ref=f"coverage-{_digest(marker)}",
        evidence_digest=_digest(f"{marker}-evidence"),
        supporting_fact_refs=(f"fact-{_digest(marker)}",),
    )
    record = CanonicalFindingRecordV3(
        report_id=report_id,
        report_revision=report_revision,
        finding_id=finding.id,
        decision_id=decision.decision_ref,
        policy_revision=decision.policy_revision,
        proof_digest=decision.proof_digest,
        category="endpoint",
        title=_redacted("Canonical ownership migration candidate"),
        decision_state=state,
        occurrence_identity=SargOccurrenceIdentity(
            file_hash=_digest(f"{marker}-source"),
            source_start=10,
            source_end=24,
            subject_sha256=_digest(f"{marker}-subject"),
        ),
        ownership=ownership,
        method_state=ProjectionMethodState.UNKNOWN,
        coverage_state=ProjectionCoverageState.COMPLETE,
        public_value=_redacted("/api/items"),
    )
    projection_key = ProjectionBindingKey("wp05b-projection-key", _PROJECTION_KEY_BYTES)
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
    request = CanonicalDecisionAdapterDualRunRequestV1(
        legacy_payload=b'{"legacy_secret":"' + _RAW_SECRET + b'"}',
        classification_decision=decision,
        canonical_record=record,
        projection_result=projection_result,
        projection_key=projection_key,
        legacy_channel_observations=observations,
    )
    return build_canonical_decision_adapter_dual_run(request)


def _cohort() -> tuple[Report, OwnershipMigrationCanaryRequestV1]:
    report = Report(
        id="wp05b-report",
        job_id="wp05b-job",
        findings=[
            _finding(
                "finding-vendor",
                "https://cdn.example.test/assets/jquery.min.js",
                is_first_party=False,
            ),
            _finding(
                "finding-application",
                "https://third.example.test/assets/application.js",
                is_first_party=True,
            ),
            _finding("finding-unknown", "", is_first_party=True),
        ],
    )
    finalize_report(report, provision_join_context=False)
    revision = "wp05b-report-revision"
    results = (
        _dual_run_result(
            report_id=report.id,
            report_revision=revision,
            finding=report.findings[0],
            ownership=ProjectionOwnershipState.FIRST_PARTY,
            disposition=DecisionDisposition.NEEDS_REVIEW,
            triage=DecisionTriage.DEMOTED,
        ),
        _dual_run_result(
            report_id=report.id,
            report_revision=revision,
            finding=report.findings[1],
            ownership=ProjectionOwnershipState.THIRD_PARTY,
            disposition=DecisionDisposition.NEEDS_REVIEW,
            triage=DecisionTriage.PRIMARY,
        ),
        _dual_run_result(
            report_id=report.id,
            report_revision=revision,
            finding=report.findings[2],
            ownership=ProjectionOwnershipState.UNKNOWN,
            disposition=DecisionDisposition.CONFIRMED,
            triage=DecisionTriage.PRIMARY,
        ),
    )
    return report, OwnershipMigrationCanaryRequestV1(
        mode=OwnershipMigrationCanaryMode.CANARY,
        report_id=report.id,
        report_revision=revision,
        owner_ref="accuracy-wp05b-owner",
        rollback_ref="accuracy-wp05b-rollback",
        dual_run_results=results,
    )


def _island(html: str, marker: str) -> str:
    return html.split(marker, 1)[1].split("</script>", 1)[0]


def test_conformant_canary_orthogonalizes_axes_and_reconciles_every_rollup() -> None:
    report, request = _cohort()
    report_snapshot = report.model_dump(mode="json")

    result = build_ownership_migration_canary(request, report=report)

    assert result.telemetry.status is OwnershipMigrationCanaryStatus.ACTIVE
    assert result.telemetry.reason is OwnershipMigrationCanaryReason.CONFORMANT
    assert result.telemetry.canonical_activation_count == 3
    assert result.telemetry.compared_channel_count == 18
    assert result.telemetry.channel_semantic_tuple_delta == 0
    assert result.telemetry.rollup_reconciliation_delta == 0
    assert result.telemetry.cross_tab_conformant_count == 3
    assert result.telemetry.privacy_allowlist_violation_count == 0
    assert report.model_dump(mode="json") == report_snapshot

    assert [
        (item.asset_party, item.code_origin, item.triage_state)
        for item in result.findings
    ] == [
        (
            ProjectionOwnershipState.FIRST_PARTY,
            OwnershipCodeOrigin.VENDOR,
            DecisionTriage.DEMOTED,
        ),
        (
            ProjectionOwnershipState.THIRD_PARTY,
            OwnershipCodeOrigin.APPLICATION,
            DecisionTriage.PRIMARY,
        ),
        (
            ProjectionOwnershipState.UNKNOWN,
            OwnershipCodeOrigin.UNKNOWN,
            DecisionTriage.PRIMARY,
        ),
    ]
    assert result.rollup is not None
    assert dict(result.rollup.by_asset_party) == {
        "first_party": 1,
        "third_party": 1,
        "unknown": 1,
    }
    assert dict(result.rollup.by_code_origin) == {
        "application": 1,
        "vendor": 1,
        "unknown": 1,
    }
    assert dict(result.rollup.by_triage_state) == {"primary": 2, "demoted": 1}
    assert sum(row[3] for row in result.rollup.ownership_triage_cross_tab) == 3

    model = build_view_model(report, ownership_migration_canary=result)
    assert model["facets"]["asset_party"] == {
        "first_party": [0],
        "third_party": [1],
        "unknown": [2],
    }
    assert model["facets"]["code_origin"] == {
        "vendor": [0],
        "application": [1],
        "unknown": [2],
    }
    assert model["facets"]["triage_state"] == {"demoted": [0], "primary": [1, 2]}
    assert [model["fragments"][str(i)]["party"] for i in range(3)] == [
        "first-party",
        "third-party",
        "unknown",
    ]
    assert [model["fragments"][str(i)]["code_origin"] for i in range(3)] == [
        "vendor",
        "application",
        "unknown",
    ]
    assert [model["fragments"][str(i)]["triage_state"] for i in range(3)] == [
        "demoted",
        "primary",
        "primary",
    ]
    assert [model["fragments"][str(i)]["noise"] for i in range(3)] == [True, False, False]
    assert model["fragments"]["0"]["effective_severity"] == "high"
    assert model["rollups"]["primary_vs_demoted"] == {"primary": 2, "demoted": 1}
    assert "first_party_vs_demoted" not in model["rollups"]
    assert model["rollups"]["ownership_reconciliation"] == {
        "canonical_total": 3,
        "delta": 0,
    }
    assert sum(model["rollups"]["by_asset_party"].values()) == 3
    assert sum(model["rollups"]["by_code_origin"].values()) == 3
    assert sum(model["rollups"]["by_triage_state"].values()) == 3
    assert sum(row["count"] for row in model["rollups"]["ownership_triage_cross_tab"]) == 3
    assert report.model_dump(mode="json") == report_snapshot


def test_active_dashboard_changes_only_derived_model_not_report_payload() -> None:
    report, request = _cohort()
    result = build_ownership_migration_canary(request, report=report)

    legacy_html = DashboardReporter().generate(report)
    active_html = DashboardReporter(ownership_migration_canary=result).generate(report)

    legacy_report_payload = json.loads(_island(legacy_html, _REPORT_MARKER))
    active_report_payload = json.loads(_island(active_html, _REPORT_MARKER))
    legacy_report_payload.pop("dashboard_binding")
    active_report_payload.pop("dashboard_binding")
    assert active_report_payload == legacy_report_payload
    assert _island(active_html, _MODEL_MARKER) != _island(legacy_html, _MODEL_MARKER)
    active_model = json.loads(_island(active_html, _MODEL_MARKER))
    assert active_model["rollups"]["ownership_reconciliation"]["delta"] == 0


@pytest.mark.parametrize(
    ("mode", "reason"),
    [
        (OwnershipMigrationCanaryMode.OFF, OwnershipMigrationCanaryReason.CANARY_OFF),
        (OwnershipMigrationCanaryMode.ROLLBACK, OwnershipMigrationCanaryReason.ROLLBACK),
    ],
)
def test_off_and_rollback_are_byte_and_semantic_identical_to_legacy(
    mode: OwnershipMigrationCanaryMode,
    reason: OwnershipMigrationCanaryReason,
) -> None:
    report, request = _cohort()
    request = replace(request, mode=mode)
    snapshot = report.model_dump_json()
    legacy_model = build_view_model(report)
    legacy_html = DashboardReporter().generate(report)

    result = build_ownership_migration_canary(request, report=report)

    assert result.telemetry.status is OwnershipMigrationCanaryStatus.LEGACY
    assert result.telemetry.reason is reason
    assert result.telemetry.use_legacy
    assert result.telemetry.canonical_activation_count == 0
    assert result.findings == ()
    assert result.rollup is None
    assert build_view_model(report, ownership_migration_canary=result) == legacy_model
    assert DashboardReporter(ownership_migration_canary=result).generate(report) == legacy_html
    assert report.model_dump_json() == snapshot


def test_incomplete_conflicting_and_binding_failures_have_zero_derived_output() -> None:
    report, request = _cohort()
    legacy_model = build_view_model(report)

    incomplete = build_ownership_migration_canary(
        replace(request, dual_run_results=request.dual_run_results[:-1]),
        report=report,
    )
    assert incomplete.telemetry.status is OwnershipMigrationCanaryStatus.UNAVAILABLE
    assert incomplete.telemetry.reason is OwnershipMigrationCanaryReason.CANONICAL_COVERAGE_UNAVAILABLE

    first = request.dual_run_results[0]
    assert first.request is not None
    first_observation, *rest = first.request.legacy_channel_observations
    mismatched = first_observation.semantic_tuple.model_copy(
        update={"ownership": ProjectionOwnershipState.THIRD_PARTY}
    )
    conflicting_dual_run = build_canonical_decision_adapter_dual_run(
        replace(
            first.request,
            legacy_channel_observations=(
                LegacyChannelDecisionObservationV1(first_observation.channel, mismatched),
                *rest,
            ),
        )
    )
    conflicting = build_ownership_migration_canary(
        replace(
            request,
            dual_run_results=(conflicting_dual_run, *request.dual_run_results[1:]),
        ),
        report=report,
    )
    assert conflicting.telemetry.status is OwnershipMigrationCanaryStatus.CONFLICT
    assert conflicting.telemetry.reason is OwnershipMigrationCanaryReason.CANONICAL_CONFORMANCE_CONFLICT

    binding = build_ownership_migration_canary(
        replace(request, report_revision="wrong-report-revision"),
        report=report,
    )
    assert binding.telemetry.status is OwnershipMigrationCanaryStatus.CONFLICT
    assert binding.telemetry.reason is OwnershipMigrationCanaryReason.REPORT_BINDING_CONFLICT

    for failed in (incomplete, conflicting, binding):
        assert failed.telemetry.canonical_activation_count == 0
        assert failed.telemetry.use_legacy
        assert failed.findings == ()
        assert failed.rollup is None
        assert build_view_model(report, ownership_migration_canary=failed) == legacy_model


def test_vendor_mismatch_and_producer_failure_fail_closed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    report, request = _cohort()
    conflicting_report = report.model_copy(deep=True)
    conflicting_report.findings[0].metadata["third_party_file"] = "wrong-vendor"

    conflict = build_ownership_migration_canary(request, report=conflicting_report)

    assert conflict.telemetry.status is OwnershipMigrationCanaryStatus.CONFLICT
    assert conflict.telemetry.reason is OwnershipMigrationCanaryReason.VENDOR_AUTHORITY_CONFLICT
    assert conflict.telemetry.canonical_activation_count == 0
    assert conflict.findings == ()

    def fail_vendor_authority(_url: str, _content: str | None = None) -> str | None:
        raise RuntimeError("synthetic vendor authority failure")

    monkeypatch.setattr(ownership_module, "classify_vendor_file", fail_vendor_authority)
    unavailable = build_ownership_migration_canary(request, report=report)
    assert unavailable.telemetry.status is OwnershipMigrationCanaryStatus.UNAVAILABLE
    assert unavailable.telemetry.reason is OwnershipMigrationCanaryReason.PRODUCER_UNAVAILABLE
    assert unavailable.telemetry.canonical_activation_count == 0
    assert unavailable.findings == ()
    assert unavailable.rollup is None


def test_telemetry_is_raw_free_and_existing_authorities_are_only_consumed() -> None:
    report, request = _cohort()
    result = build_ownership_migration_canary(request, report=report)
    encoded = ownership_migration_canary_telemetry_bytes(result)
    retained = request.dual_run_results[0].request
    assert retained is not None

    forbidden_markers = (
        _RAW_SECRET,
        retained.canonical_record.occurrence_identity.subject_sha256.encode("ascii"),
        _PROJECTION_KEY_BYTES,
        _PROJECTION_KEY_BYTES.hex().encode("ascii"),
        *(name.encode("ascii") for name in FORBIDDEN_OWNERSHIP_MIGRATION_FIELD_NAMES),
    )
    assert not any(marker in encoded for marker in forbidden_markers)
    assert _RAW_SECRET.decode("ascii") not in repr(request)
    assert _PROJECTION_KEY_BYTES.hex() not in repr(request)

    module_path = Path(str(ownership_module.__file__)).resolve()
    source = module_path.read_text(encoding="utf-8")
    assert "classify_vendor_file" in source
    assert "project_canonical_finding" not in source
    assert "_LIB_NAMES" not in source
    assert not {
        "bundleInspector.core.orchestrator",
        "bundleInspector.parser",
        "bundleInspector.rules",
        "bundleInspector.storage.store",
    } & {
        line.split(" import ", 1)[0].removeprefix("from ")
        for line in source.splitlines()
        if line.startswith(("from ", "import "))
    }
