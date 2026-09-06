from __future__ import annotations

import base64
import hashlib
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest

import bundleInspector.core.secret_proof_shadow as proof_shadow_module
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
    ALL_PROJECTION_CHANNELS,
    CanonicalFindingRecordV3,
    ProjectionBindingKey,
    ProjectionCoverageState,
    ProjectionEvidenceQuality,
    ProjectionMethodState,
    ProjectionOwnershipState,
    ProjectionRedactionPath,
    RedactedText,
)
from bundleInspector.core.secret_identity import (
    IdentityVerificationResult,
    SecretIdentityBinding,
    SecretIdentityDomain,
    SecretIdentityKey,
    SecretIdentityKeyring,
    SecretOccurrenceInput,
    issue_secret_identity_authority,
    resolve_secret_identity_groups,
)
from bundleInspector.core.secret_proof_shadow import (
    SECRET_PROOF_SHADOW_POLICY_REVISION,
    build_secret_proof_shadow_decision,
    issue_secret_proof_shadow_decision,
)
from bundleInspector.core.secret_shadow_dual_write import (
    SecretShadowFailureReason,
    SecretShadowWriteStatus,
    secret_shadow_dual_write_canonical_bytes,
)
from bundleInspector.core.semantic_sarg import (
    ANALYZER_TO_SARG_FACT_MAPPING,
    AnalyzerCompletionState,
    AnalyzerSemanticClass,
    SargFact,
    SargMaterialization,
    SargMaterializationStatus,
    SargOccurrenceIdentity,
)

_IDENTITY_KEY = bytes(range(32))
_PROJECTION_KEY_BYTES = bytes(range(32, 64))
_RAW_SECRET = b"sk-live-wp01-shadow-never-wire"
_ISSUED_AT = "2026-08-20T01:00:00Z"
_AUTHORITY_ID = bytes.fromhex("11112222333344445555666677778888")


class _ByteSource:
    def __init__(self, *values: bytes) -> None:
        self._values = iter(values)

    def __call__(self) -> bytes:
        return next(self._values)


@dataclass(frozen=True, slots=True)
class _Fixture:
    legacy_payload: bytes
    materialization: SargMaterialization
    decision: ShadowClassificationDecisionV1
    occurrence: SecretOccurrenceInput
    verification: IdentityVerificationResult
    record: CanonicalFindingRecordV3
    projection_key: ProjectionBindingKey
    internal_group_token: str


def _sha256(marker: str) -> str:
    return hashlib.sha256(marker.encode("utf-8")).hexdigest()


def _ref(namespace: str, marker: str) -> str:
    return f"{namespace}-{_sha256(marker)}"


def _redacted(value: str) -> RedactedText:
    return RedactedText(
        value=value,
        redaction_path=ProjectionRedactionPath.REPORT_SANITIZER,
    )


def _identity() -> SargOccurrenceIdentity:
    return SargOccurrenceIdentity(
        file_hash="semantic-source-revision",
        source_start=20,
        source_end=52,
        subject_sha256="b" * 64,
    )


def _fact(
    identity: SargOccurrenceIdentity,
    semantic_class: AnalyzerSemanticClass,
) -> SargFact:
    mapping = ANALYZER_TO_SARG_FACT_MAPPING[semantic_class]
    return SargFact(
        analyzer_class=semantic_class,
        fact_type=mapping.fact_type,
        protocol_role=mapping.protocol_role,
        node_kind=mapping.node_kind,
        proof_source=mapping.proof_source,
        identity=identity,
    )


def _complete_materialization(*facts: SargFact) -> SargMaterialization:
    return SargMaterialization(
        source_file_hash="semantic-source-revision",
        upstream_completion=AnalyzerCompletionState.COMPLETE,
        status=SargMaterializationStatus.COMPLETE,
        relation_work=37,
        relation_work_limit=2_000_000,
        facts=tuple(sorted(facts, key=lambda fact: fact.analyzer_class.value)),
        incomplete_reasons=(),
    )


def _incomplete_materialization() -> SargMaterialization:
    return SargMaterialization(
        source_file_hash="semantic-source-revision",
        upstream_completion=AnalyzerCompletionState.RELATION_WORK_EXHAUSTED,
        status=SargMaterializationStatus.INCOMPLETE,
        relation_work=2_000_000,
        relation_work_limit=2_000_000,
        facts=(),
        incomplete_reasons=("semantic_relation_work_cap",),
    )


def _fallback_decision() -> ShadowClassificationDecisionV1:
    return issue_shadow_decision(
        observation_ref=_ref("observation", "fallback"),
        policy_revision=SECRET_PROOF_SHADOW_POLICY_REVISION,
        decision_state=DecisionState(
            observation_validity=ObservationValidity.VALID,
            disposition=DecisionDisposition.NEEDS_REVIEW,
            membership=DecisionMembership.CANONICAL_FINDING,
            triage_state=DecisionTriage.PRIMARY,
        ),
        reason_codes=("unresolved_secret_semantics",),
        coverage_ref=_ref("coverage", "fallback"),
        evidence_digest=_sha256("fallback-evidence"),
    )


def _fixture(
    *,
    materialization: SargMaterialization | None = None,
    decision: ShadowClassificationDecisionV1 | None = None,
) -> _Fixture:
    identity = _identity()
    if materialization is None:
        materialization = _complete_materialization(
            _fact(identity, AnalyzerSemanticClass.DECODED_ENDPOINT)
        )
    if decision is None:
        if materialization.status is SargMaterializationStatus.COMPLETE:
            decision = issue_secret_proof_shadow_decision(
                semantic_materialization=materialization,
                occurrence_identity=identity,
            )
        else:
            decision = _fallback_decision()

    occurrence = SecretOccurrenceInput(
        finding_id="finding-secret-shadow-a",
        identity_domain=SecretIdentityDomain.GENERIC_CREDENTIAL,
        raw_secret=_RAW_SECRET,
        occurrence_identity=identity,
        decision_state=decision.decision_state,
    )
    binding = SecretIdentityBinding(
        report_id="report-shadow-a",
        issuance_revision=1,
        finding_ids=(occurrence.finding_id,),
        keyring=SecretIdentityKeyring(
            active_key_id="identity-key-shadow-a",
            keys=(SecretIdentityKey("identity-key-shadow-a", _IDENTITY_KEY),),
        ),
    )
    issued = issue_secret_identity_authority(
        binding,
        (occurrence,),
        issued_at=_ISSUED_AT,
        token_source=_ByteSource(bytes.fromhex("202122232425262728292a2b2c2d2e2f")),
        authority_id_source=_ByteSource(_AUTHORITY_ID),
    )
    assert issued.verification.verified
    resolved = resolve_secret_identity_groups(
        issued.verification,
        (occurrence.finding_id,),
    )
    assert len(resolved) == 1
    assert resolved[0].group_token is not None

    record = CanonicalFindingRecordV3(
        report_id="report-shadow-a",
        report_revision="report-revision-9",
        finding_id=occurrence.finding_id,
        decision_id=decision.decision_ref,
        policy_revision=decision.policy_revision,
        proof_digest=decision.proof_digest,
        category="secret",
        title=_redacted("Secret proof shadow candidate"),
        decision_state=decision.decision_state,
        occurrence_identity=identity,
        ownership=ProjectionOwnershipState.FIRST_PARTY,
        method_state=ProjectionMethodState.UNKNOWN,
        coverage_state=ProjectionCoverageState.COMPLETE,
        public_template=_redacted("[REDACTED secret candidate]"),
        evidence_quality=ProjectionEvidenceQuality.VERIFIED,
        review_context=(_redacted("raw-free semantic role"),),
        privileged_evidence=(_redacted("verified semantic occurrence"),),
    )
    legacy_payload = b'{"category":"secret","extracted_value":"' + _RAW_SECRET + b'"}'
    return _Fixture(
        legacy_payload=legacy_payload,
        materialization=materialization,
        decision=decision,
        occurrence=occurrence,
        verification=issued.verification,
        record=record,
        projection_key=ProjectionBindingKey(
            key_id="projection-key-shadow-a",
            material=_PROJECTION_KEY_BYTES,
        ),
        internal_group_token=resolved[0].group_token,
    )


def _build(fixture: _Fixture) -> Any:
    return build_secret_proof_shadow_decision(
        legacy_payload=fixture.legacy_payload,
        semantic_materialization=fixture.materialization,
        classification_decision=fixture.decision,
        occurrence=fixture.occurrence,
        identity_verification=fixture.verification,
        canonical_record=fixture.record,
        projection_key=fixture.projection_key,
    )


def _assert_zero_derived(fixture: _Fixture, result: Any) -> None:
    assert result.legacy_payload is fixture.legacy_payload
    assert result.wire.canonical_record_binding is None
    assert result.wire.projections == ()
    assert result.canonical_record is None
    assert result.classification_decision is None
    assert result.occurrence is None
    assert result.ordinal_table is None
    assert result.projection_key is None


def test_complete_safe_fact_qualifies_proven_public_and_binds_wp00b_channels() -> None:
    fixture = _fixture()
    result = _build(fixture)

    assert fixture.decision.policy_revision == SECRET_PROOF_SHADOW_POLICY_REVISION
    assert fixture.decision.reason_codes == ("proven_public_semantic_role",)
    assert fixture.decision.decision_state.disposition is DecisionDisposition.PROVEN_PUBLIC
    assert fixture.decision.decision_state.membership is DecisionMembership.SUPPRESSION_LEDGER
    assert result.legacy_payload is fixture.legacy_payload
    assert result.wire.status is SecretShadowWriteStatus.AVAILABLE
    assert result.wire.canonical_record_binding is not None
    assert (
        result.wire.canonical_record_binding.classification_decision_ref
        == fixture.decision.decision_ref
    )
    assert tuple(item.channel for item in result.wire.projections) == ALL_PROJECTION_CHANNELS
    assert {
        (
            item.payload.semantic_tuple.disposition,
            item.payload.semantic_tuple.membership,
            item.payload.semantic_tuple.triage_state,
        )
        for item in result.wire.projections
    } == {("proven_public", "suppression_ledger", "not_applicable")}


def test_available_shadow_is_deterministic_and_wire_excludes_sensitive_markers() -> None:
    fixture = _fixture()
    first = secret_shadow_dual_write_canonical_bytes(_build(fixture))
    second = secret_shadow_dual_write_canonical_bytes(_build(fixture))

    assert first == second
    forbidden_markers = (
        _RAW_SECRET,
        _RAW_SECRET.hex().encode("ascii"),
        base64.b64encode(_RAW_SECRET),
        fixture.occurrence.occurrence_identity.subject_sha256.encode("ascii"),
        fixture.internal_group_token.encode("ascii"),
        _PROJECTION_KEY_BYTES,
        _PROJECTION_KEY_BYTES.hex().encode("ascii"),
        b"value_hash",
        b"subject_sha256",
        b"key_material",
    )
    assert not any(marker in first for marker in forbidden_markers)


def test_credential_protection_fact_retains_needs_review_in_shadow() -> None:
    identity = _identity()
    fixture = _fixture(
        materialization=_complete_materialization(
            _fact(identity, AnalyzerSemanticClass.CREDENTIAL_ENDPOINT)
        )
    )
    result = _build(fixture)

    assert fixture.decision.reason_codes == ("credential_semantics",)
    assert fixture.decision.decision_state.disposition is DecisionDisposition.NEEDS_REVIEW
    assert fixture.decision.decision_state.membership is DecisionMembership.CANONICAL_FINDING
    assert result.wire.status is SecretShadowWriteStatus.AVAILABLE
    assert result.legacy_payload is fixture.legacy_payload


def test_complete_no_fact_retains_unresolved_candidate() -> None:
    fixture = _fixture(materialization=_complete_materialization())
    result = _build(fixture)

    assert fixture.decision.reason_codes == ("unresolved_secret_semantics",)
    assert fixture.decision.supporting_fact_refs == ()
    assert fixture.decision.decision_state.disposition is DecisionDisposition.NEEDS_REVIEW
    assert result.wire.status is SecretShadowWriteStatus.AVAILABLE


def test_incomplete_proof_is_unavailable_with_zero_derived_output() -> None:
    fixture = _fixture(materialization=_incomplete_materialization())
    result = _build(fixture)

    assert result.wire.status is SecretShadowWriteStatus.UNAVAILABLE
    assert result.wire.telemetry.failure_reason is SecretShadowFailureReason.SHADOW_INPUT_UNAVAILABLE
    _assert_zero_derived(fixture, result)


def test_conflicting_complete_facts_are_closed_conflict_with_zero_derived_output() -> None:
    identity = _identity()
    fixture = _fixture(
        materialization=_complete_materialization(
            _fact(identity, AnalyzerSemanticClass.CREDENTIAL_ENDPOINT),
            _fact(identity, AnalyzerSemanticClass.DECODED_ENDPOINT),
        ),
        decision=_fallback_decision(),
    )
    result = _build(fixture)

    assert result.wire.status is SecretShadowWriteStatus.CONFLICT
    assert (
        result.wire.telemetry.failure_reason
        is SecretShadowFailureReason.SEMANTIC_OCCURRENCE_CONFLICT
    )
    _assert_zero_derived(fixture, result)


def test_supplied_decision_must_exactly_match_pf_semantic_proof() -> None:
    identity = _identity()
    fixture = _fixture(
        materialization=_complete_materialization(
            _fact(identity, AnalyzerSemanticClass.DECODED_ENDPOINT)
        ),
        decision=_fallback_decision(),
    )
    result = _build(fixture)

    assert result.wire.status is SecretShadowWriteStatus.CONFLICT
    assert result.wire.telemetry.failure_reason is SecretShadowFailureReason.DECISION_CONFLICT
    _assert_zero_derived(fixture, result)


def test_shadow_producer_failure_is_unavailable_without_touching_legacy(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fixture = _fixture()

    def _raise(*args: object, **kwargs: object) -> None:
        raise RuntimeError("injected shadow producer failure")

    monkeypatch.setattr(proof_shadow_module, "build_secret_shadow_dual_write", _raise)
    result = _build(fixture)

    assert result.wire.status is SecretShadowWriteStatus.UNAVAILABLE
    assert result.wire.telemetry.failure_reason is SecretShadowFailureReason.SHADOW_INPUT_UNAVAILABLE
    _assert_zero_derived(fixture, result)


def test_wp01_consumer_has_only_the_closed_activation_consumer() -> None:
    module_path = Path(proof_shadow_module.__file__).resolve()
    package_root = module_path.parents[1]
    consumers = [
        path.relative_to(package_root).as_posix()
        for path in package_root.rglob("*.py")
        if path != module_path and "secret_proof_shadow" in path.read_text(encoding="utf-8")
    ]
    source = module_path.read_text(encoding="utf-8")

    assert consumers == ["core/secret_suppression_canary.py"]
    assert "source_content" not in source
    assert "IntermediateRepresentation" not in source
    assert not {
        "bundleInspector.core.orchestrator",
        "bundleInspector.reporter",
        "bundleInspector.rules",
        "bundleInspector.storage",
    } & {line.split(" import ", 1)[0].removeprefix("from ") for line in source.splitlines()}
