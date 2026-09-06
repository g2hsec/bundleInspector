from __future__ import annotations

import hashlib
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any, Literal, cast

import pytest

import bundleInspector.core.flag_proof_shadow as flag_proof_module
from bundleInspector.core.classification_decision import ShadowClassificationDecisionV1
from bundleInspector.core.decision_state import (
    DecisionDisposition,
    DecisionMembership,
    DecisionTriage,
)
from bundleInspector.core.flag_proof_shadow import (
    FORBIDDEN_FLAG_PROOF_FIELD_NAMES,
    FlagClaimLevelV2,
    FlagMatchedEvidenceLevelV2,
    FlagMatchedEvidenceV2,
    FlagProofFailureReasonV2,
    FlagProofShadowResultV2,
    FlagProofStatusV2,
    FlagSupportStateV2,
    FlagValueStateV2,
    build_flag_proof_shadow,
    flag_proof_shadow_canonical_bytes,
    issue_flag_proof_shadow_decision,
)
from bundleInspector.core.projection_contract import (
    CanonicalFindingRecordV3,
    ProjectionBatchResult,
    ProjectionBindingKey,
    ProjectionCoverageState,
    ProjectionEvidenceQuality,
    ProjectionMethodState,
    ProjectionOwnershipState,
    ProjectionRedactionPath,
    RedactedText,
    project_canonical_finding,
)
from bundleInspector.core.semantic_sarg import (
    ANALYZER_TO_SARG_FACT_MAPPING,
    AnalyzerAuthoritySnapshot,
    AnalyzerCompletionState,
    AnalyzerSemanticClass,
    SargFact,
    SargMaterialization,
    SargMaterializationStatus,
    SargOccurrenceIdentity,
    materialize_analyzer_evidence,
)
from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.rules.base import AnalysisContext
from bundleInspector.rules.detectors.flags import FlagDetector
from bundleInspector.rules.semantic_evidence import (
    SemanticOccurrenceEvidence,
    SemanticOccurrenceIdentity,
    verified_flag_static_evidence,
)

_FILE_URL = "wp03-flag-proof.js"
_FILE_HASH = "wp03-flag-proof-source-revision"
_FLAG_KEY = "checkout-redesign"
_PROJECTION_KEY_BYTES = bytes(range(32, 64))
_PROJECTION_KEY = ProjectionBindingKey(
    key_id="projection-key-wp03-flag",
    material=_PROJECTION_KEY_BYTES,
)
_RAW_SECRET = b"sk-live-wp03-never-wire"


@dataclass(frozen=True, slots=True)
class _Fixture:
    source: str
    legacy_payload: bytes
    materialization: SargMaterialization
    identity: SargOccurrenceIdentity
    matched_evidence: tuple[FlagMatchedEvidenceV2, ...]
    decision: ShadowClassificationDecisionV1
    record: CanonicalFindingRecordV3
    projection_result: ProjectionBatchResult
    projection_key: ProjectionBindingKey


def _redacted(value: str) -> RedactedText:
    return RedactedText(
        value=value,
        redaction_path=ProjectionRedactionPath.REPORT_SANITIZER,
    )


def _record(
    *,
    flag_key: str,
    identity: SargOccurrenceIdentity,
    decision: ShadowClassificationDecisionV1,
    marker: str,
) -> CanonicalFindingRecordV3:
    return CanonicalFindingRecordV3(
        report_id="report-wp03-flag",
        report_revision="report-revision-wp03",
        finding_id=f"finding-wp03-{marker}",
        decision_id=decision.decision_ref,
        policy_revision=decision.policy_revision,
        proof_digest=decision.proof_digest,
        category="flag",
        title=_redacted("Feature flag proof shadow candidate"),
        decision_state=decision.decision_state,
        occurrence_identity=identity,
        ownership=ProjectionOwnershipState.FIRST_PARTY,
        method_state=ProjectionMethodState.UNKNOWN,
        coverage_state=ProjectionCoverageState.COMPLETE,
        public_value=_redacted(flag_key),
        evidence_quality=ProjectionEvidenceQuality.VERIFIED,
        review_context=(_redacted("reference versus actionable proof"),),
        privileged_evidence=(_redacted("raw-free matched flag evidence"),),
    )


def _legacy_findings(source: str) -> tuple[tuple[object, ...], ...]:
    parsed = parse_js(source)
    assert parsed.success and not parsed.partial and parsed.ast is not None
    ir = build_ir(parsed.ast, _FILE_URL, _FILE_HASH)
    context = AnalysisContext(
        file_url=_FILE_URL,
        file_hash=_FILE_HASH,
        source_content=source,
    )
    return tuple(
        (
            finding.rule_id,
            finding.category,
            finding.extracted_value,
            finding.value_type,
            finding.line,
            finding.column,
            finding.metadata,
        )
        for finding in FlagDetector().match(ir, context)
    )


def _sdk_fixture(
    evidence_kind: Literal["e4", "e5", "read"],
    *,
    legacy_payload: bytes = b'{"legacy":"authoritative"}',
) -> _Fixture:
    prefix = (
        'import * as LDClient from "launchdarkly-js-client-sdk";'
        'const client=LDClient.initialize("client-id");'
    )
    if evidence_kind == "e4":
        source = prefix + 'if(client.variation("checkout-redesign",false)){renderCheckout();}'
    else:
        source = prefix + 'client.variation("checkout-redesign",false);'

    parsed = parse_js(source)
    assert parsed.success and not parsed.partial and parsed.ast is not None
    ir = build_ir(parsed.ast, _FILE_URL, _FILE_HASH)
    context = AnalysisContext(
        file_url=_FILE_URL,
        file_hash=_FILE_HASH,
        source_content=source,
    )
    static_evidence = verified_flag_static_evidence(
        ir=ir,
        source_content=source,
        analysis_file_hash=context.file_hash,
        analysis_metadata=context.metadata,
        analysis_context=context,
    )
    assert len(static_evidence.sdk_reads) == 1
    read = static_evidence.sdk_reads[0]
    assert read.flag_value == _FLAG_KEY
    start, end = read.argument_range
    analyzer_identity = SemanticOccurrenceIdentity(
        file_hash=_FILE_HASH,
        source_start=start,
        source_end=end,
        subject_sha256=hashlib.sha256(_FLAG_KEY.encode("utf-8")).hexdigest(),
    )
    materialization = materialize_analyzer_evidence(
        authority=AnalyzerAuthoritySnapshot(
            source_file_hash=_FILE_HASH,
            completion=AnalyzerCompletionState.COMPLETE,
            relation_work=17,
            relation_work_limit=2_000_000,
        ),
        evidence=cast(
            Any,
            (
                SemanticOccurrenceEvidence(
                    semantic_class="flag_sdk_key",
                    identity=analyzer_identity,
                ),
            ),
        ),
    )
    assert materialization.status is SargMaterializationStatus.COMPLETE
    assert len(materialization.facts) == 1
    identity = materialization.facts[0].identity

    matched: tuple[FlagMatchedEvidenceV2, ...] = ()
    if evidence_kind == "e4":
        guard = next(
            item
            for item in ir.guard_conditions
            if item.test_start_off <= start < end <= item.test_end_off
        )
        matched = (
            FlagMatchedEvidenceV2(
                occurrence_identity=identity,
                evidence_level=FlagMatchedEvidenceLevelV2.E4_CONTROL_DATAFLOW,
                provider=read.sdk,
                sdk_method=read.method,
                binding_provenance_ref="pf-semantic.flag-sdk-key",
                guard_provenance_ref=f"guard-{guard.node_kind}-{guard.polarity}",
                branch_test_start=guard.test_start_off,
                branch_test_end=guard.test_end_off,
                gated_effect_start=guard.guarded_start_off,
                gated_effect_end=guard.guarded_end_off,
            ),
        )
    elif evidence_kind == "e5":
        matched = (
            FlagMatchedEvidenceV2(
                occurrence_identity=identity,
                evidence_level=FlagMatchedEvidenceLevelV2.E5_PROVIDER_RUNTIME,
                provider=read.sdk,
                sdk_method=read.method,
                binding_provenance_ref="pf-semantic.flag-sdk-key",
                runtime_evaluation_ref="provider-runtime-observation",
                provider_attested=True,
                treatment_observed=True,
            ),
        )

    decision = issue_flag_proof_shadow_decision(
        semantic_materialization=materialization,
        flag_key=_FLAG_KEY,
        occurrence_identity=identity,
        matched_evidence=matched,
    )
    record = _record(
        flag_key=_FLAG_KEY,
        identity=identity,
        decision=decision,
        marker=evidence_kind,
    )
    projection_result = project_canonical_finding(
        record,
        ordinal_table=None,
        key=_PROJECTION_KEY,
    )
    return _Fixture(
        source=source,
        legacy_payload=legacy_payload,
        materialization=materialization,
        identity=identity,
        matched_evidence=matched,
        decision=decision,
        record=record,
        projection_result=projection_result,
        projection_key=_PROJECTION_KEY,
    )


def _reference_fixture(flag_key: str, ordinal: int) -> _Fixture:
    file_hash = f"wp03-baseline-flag-{ordinal}"
    identity = SargOccurrenceIdentity(
        file_hash=file_hash,
        source_start=10 + ordinal,
        source_end=10 + ordinal + len(flag_key),
        subject_sha256=hashlib.sha256(flag_key.encode("utf-8")).hexdigest(),
    )
    materialization = SargMaterialization(
        source_file_hash=file_hash,
        upstream_completion=AnalyzerCompletionState.COMPLETE,
        status=SargMaterializationStatus.COMPLETE,
        relation_work=5,
        relation_work_limit=2_000_000,
        facts=(),
        incomplete_reasons=(),
    )
    decision = issue_flag_proof_shadow_decision(
        semantic_materialization=materialization,
        flag_key=flag_key,
        occurrence_identity=identity,
    )
    record = _record(
        flag_key=flag_key,
        identity=identity,
        decision=decision,
        marker=f"baseline-{ordinal}",
    )
    return _Fixture(
        source="",
        legacy_payload=f'{{"legacy_flag":{ordinal}}}'.encode("ascii"),
        materialization=materialization,
        identity=identity,
        matched_evidence=(),
        decision=decision,
        record=record,
        projection_result=project_canonical_finding(
            record,
            ordinal_table=None,
            key=_PROJECTION_KEY,
        ),
        projection_key=_PROJECTION_KEY,
    )


def _build(fixture: _Fixture) -> FlagProofShadowResultV2:
    public_value = fixture.record.public_value
    assert public_value is not None
    return build_flag_proof_shadow(
        legacy_payload=fixture.legacy_payload,
        semantic_materialization=fixture.materialization,
        flag_key=public_value.value,
        occurrence_identity=fixture.identity,
        matched_evidence=fixture.matched_evidence,
        classification_decision=fixture.decision,
        canonical_record=fixture.record,
        projection_result=fixture.projection_result,
        projection_key=fixture.projection_key,
    )


def _assert_zero_derived(fixture: _Fixture, result: FlagProofShadowResultV2) -> None:
    assert result.legacy_payload is fixture.legacy_payload
    assert result.wire.claim is None
    assert result.wire.telemetry.reference_output_count == 0
    assert result.wire.telemetry.actionable_output_count == 0
    assert result.wire.telemetry.matched_evidence_count == 0
    assert result.wire.telemetry.legacy_unchanged is True
    assert result.wire.telemetry.production_wired is False
    assert result.wire.telemetry.report_payload_mutated is False
    assert result.semantic_materialization is None
    assert result.classification_decision is None
    assert result.canonical_record is None
    assert result.projection_result is None
    assert result.matched_evidence == ()


@pytest.mark.parametrize(
    ("evidence_kind", "claim_level", "value_state"),
    [
        ("e4", FlagClaimLevelV2.GUARDED_READ, FlagValueStateV2.UNKNOWN),
        ("e5", FlagClaimLevelV2.VERIFIED_EVALUATION, FlagValueStateV2.EVALUATED),
    ],
    ids=["cfg-e4", "provider-runtime-e5"],
)
def test_verified_sdk_and_cfg_positives_have_100_percent_actionable_recall_and_evidence(
    evidence_kind: Literal["e4", "e5"],
    claim_level: FlagClaimLevelV2,
    value_state: FlagValueStateV2,
) -> None:
    fixture = _sdk_fixture(evidence_kind)
    legacy_before = _legacy_findings(fixture.source)

    result = _build(fixture)

    assert result.wire.status is FlagProofStatusV2.AVAILABLE
    assert result.legacy_payload is fixture.legacy_payload
    assert _legacy_findings(fixture.source) == legacy_before
    assert result.wire.claim is not None
    assert result.wire.claim.claim_level is claim_level
    assert result.wire.claim.support_state is FlagSupportStateV2.VERIFIED_PROVIDER
    assert result.wire.claim.value_state is value_state
    assert result.wire.claim.actionable is True
    assert len(result.wire.claim.matched_evidence_refs) == 3
    assert result.wire.telemetry.actionable_output_count == 1
    assert result.wire.telemetry.matched_evidence_count == 3
    assert result.wire.telemetry.conflict_threshold == 0
    assert fixture.decision.decision_state.disposition is DecisionDisposition.CONFIRMED
    assert fixture.decision.decision_state.membership is DecisionMembership.CANONICAL_FINDING
    assert fixture.decision.decision_state.triage_state is DecisionTriage.PRIMARY


def test_verified_sdk_read_without_matched_guard_is_reference_only() -> None:
    fixture = _sdk_fixture("read")

    result = _build(fixture)

    assert result.wire.status is FlagProofStatusV2.AVAILABLE
    assert result.wire.claim is not None
    assert result.wire.claim.claim_level is FlagClaimLevelV2.VERIFIED_READ
    assert result.wire.claim.actionable is False
    assert result.wire.claim.evidence_level is None
    assert len(result.wire.claim.matched_evidence_refs) == 2
    assert result.wire.telemetry.reference_output_count == 1
    assert result.wire.telemetry.actionable_output_count == 0


def test_current_four_unsupported_occurrences_are_reference_only_and_zero_actionable() -> None:
    baseline_occurrences = (
        "global_experiment",
        "global_experiment",
        "globalExperiment",
        "experimentClient",
    )

    claims = []
    for ordinal, flag_key in enumerate(baseline_occurrences, start=1):
        result = _build(_reference_fixture(flag_key, ordinal))
        assert result.wire.status is FlagProofStatusV2.AVAILABLE
        assert result.wire.claim is not None
        claims.append(result.wire.claim)

    assert len(claims) == 4
    assert all(claim.claim_level is FlagClaimLevelV2.TEXTUAL_REFERENCE for claim in claims)
    assert all(claim.actionable is False for claim in claims)
    assert all(claim.matched_evidence_refs for claim in claims)
    assert sum(claim.actionable for claim in claims) == 0


@pytest.mark.parametrize(
    ("failure_kind", "expected_status", "expected_reason"),
    [
        (
            "incomplete",
            FlagProofStatusV2.UNAVAILABLE,
            FlagProofFailureReasonV2.SEMANTIC_COVERAGE_UNAVAILABLE,
        ),
        (
            "conflicting_evidence",
            FlagProofStatusV2.CONFLICT,
            FlagProofFailureReasonV2.MATCHED_EVIDENCE_CONFLICT,
        ),
        (
            "credential_fact",
            FlagProofStatusV2.CONFLICT,
            FlagProofFailureReasonV2.MATCHED_EVIDENCE_CONFLICT,
        ),
    ],
)
def test_incomplete_conflicting_and_credential_proof_fail_closed_with_zero_output(
    failure_kind: str,
    expected_status: FlagProofStatusV2,
    expected_reason: FlagProofFailureReasonV2,
) -> None:
    fixture = _sdk_fixture("e4")
    if failure_kind == "incomplete":
        fixture = replace(
            fixture,
            materialization=SargMaterialization(
                source_file_hash=_FILE_HASH,
                upstream_completion=AnalyzerCompletionState.RELATION_WORK_EXHAUSTED,
                status=SargMaterializationStatus.INCOMPLETE,
                relation_work=2_000_000,
                relation_work_limit=2_000_000,
                facts=(),
                incomplete_reasons=("semantic_relation_work_cap",),
            ),
        )
    elif failure_kind == "conflicting_evidence":
        extra = FlagMatchedEvidenceV2(
            occurrence_identity=fixture.identity,
            evidence_level=FlagMatchedEvidenceLevelV2.E5_PROVIDER_RUNTIME,
            provider="launchdarkly",
            sdk_method="variation",
            binding_provenance_ref="pf-semantic.flag-sdk-key",
            runtime_evaluation_ref="second-provider-runtime-observation",
            provider_attested=True,
            treatment_observed=True,
        )
        fixture = replace(fixture, matched_evidence=fixture.matched_evidence + (extra,))
    else:
        mapping = ANALYZER_TO_SARG_FACT_MAPPING[AnalyzerSemanticClass.CREDENTIAL_ENDPOINT]
        credential_fact = SargFact(
            analyzer_class=AnalyzerSemanticClass.CREDENTIAL_ENDPOINT,
            fact_type=mapping.fact_type,
            protocol_role=mapping.protocol_role,
            node_kind=mapping.node_kind,
            proof_source=mapping.proof_source,
            identity=fixture.identity,
        )
        fixture = replace(
            fixture,
            materialization=SargMaterialization(
                source_file_hash=_FILE_HASH,
                upstream_completion=AnalyzerCompletionState.COMPLETE,
                status=SargMaterializationStatus.COMPLETE,
                relation_work=17,
                relation_work_limit=2_000_000,
                facts=(credential_fact,),
                incomplete_reasons=(),
            ),
        )

    result = _build(fixture)

    assert result.wire.status is expected_status
    assert result.wire.telemetry.failure_reason is expected_reason
    _assert_zero_derived(fixture, result)


def test_decision_and_projection_binding_conflicts_fail_closed() -> None:
    fixture = _sdk_fixture("e4")
    reference = _reference_fixture("other-flag", 9)

    decision_conflict = replace(fixture, decision=reference.decision)
    decision_result = _build(decision_conflict)
    assert decision_result.wire.status is FlagProofStatusV2.CONFLICT
    assert (
        decision_result.wire.telemetry.failure_reason
        is FlagProofFailureReasonV2.DECISION_CONFLICT
    )
    _assert_zero_derived(decision_conflict, decision_result)

    projection_conflict = replace(fixture, projection_result=reference.projection_result)
    projection_result = _build(projection_conflict)
    assert projection_result.wire.status is FlagProofStatusV2.UNAVAILABLE
    assert (
        projection_result.wire.telemetry.failure_reason
        is FlagProofFailureReasonV2.PROJECTION_BINDING_UNAVAILABLE
    )
    _assert_zero_derived(projection_conflict, projection_result)


def test_shadow_producer_failure_is_unavailable_and_preserves_legacy(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fixture = _sdk_fixture("e4")

    def fail_projection(*_args: object, **_kwargs: object) -> object:
        raise RuntimeError("synthetic shadow producer failure")

    monkeypatch.setattr(flag_proof_module, "verify_projection_conformance", fail_projection)
    result = _build(fixture)

    assert result.wire.status is FlagProofStatusV2.UNAVAILABLE
    assert (
        result.wire.telemetry.failure_reason
        is FlagProofFailureReasonV2.PRODUCER_UNAVAILABLE
    )
    _assert_zero_derived(fixture, result)


def test_wire_is_deterministic_raw_free_and_excludes_internal_authorities() -> None:
    fixture = _sdk_fixture(
        "e4",
        legacy_payload=b'{"legacy_secret":"' + _RAW_SECRET + b'"}',
    )

    first = flag_proof_shadow_canonical_bytes(_build(fixture))
    second = flag_proof_shadow_canonical_bytes(_build(fixture))

    assert first == second
    forbidden_markers = (
        _RAW_SECRET,
        fixture.identity.subject_sha256.encode("ascii"),
        _PROJECTION_KEY_BYTES,
        _PROJECTION_KEY_BYTES.hex().encode("ascii"),
        b"internal-group-token",
        *(name.encode("ascii") for name in FORBIDDEN_FLAG_PROOF_FIELD_NAMES),
    )
    assert not any(marker in first for marker in forbidden_markers)


def test_shadow_module_has_no_parser_analyzer_projection_adapter_or_production_consumer() -> None:
    module_path = Path(str(flag_proof_module.__file__)).resolve()
    package_root = module_path.parents[1]
    consumers = [
        path.relative_to(package_root).as_posix()
        for path in package_root.rglob("*.py")
        if path != module_path and "flag_proof_shadow" in path.read_text(encoding="utf-8")
    ]
    assert consumers == []

    source = module_path.read_text(encoding="utf-8")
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
    assert "FlagDetector" not in source
    assert "verified_flag_static_evidence" not in source
    assert "project_canonical_finding" not in source
