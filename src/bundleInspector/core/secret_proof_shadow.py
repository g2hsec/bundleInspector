"""Proof-qualified WP-01 secret decisions over the completed shadow contracts.

This module is an additive, shadow-only consumer.  It qualifies one existing
``ShadowClassificationDecisionV1`` against the atomic PF-SEMANTIC materialization and then delegates
canonical record/channel binding to WP-00B.  It never calls a detector, changes legacy membership or
suppression, persists a result, or exposes the retained occurrence identity.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from typing import Final, Literal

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
    ProjectionBindingKey,
)
from bundleInspector.core.secret_identity import IdentityVerificationResult, SecretOccurrenceInput
from bundleInspector.core.secret_shadow_dual_write import (
    SECRET_SHADOW_COMPLETENESS_ISSUE,
    SecretShadowDualWriteResultV1,
    SecretShadowDualWriteWireV1,
    SecretShadowFailureReason,
    SecretShadowTelemetryV1,
    SecretShadowWriteStatus,
    build_secret_shadow_dual_write,
)
from bundleInspector.core.semantic_sarg import (
    AnalyzerSemanticClass,
    SargFact,
    SargMaterialization,
    SargMaterializationStatus,
    SargOccurrenceIdentity,
)
from bundleInspector.mcp_server.contract.canonical import canonical_json_bytes

SECRET_PROOF_SHADOW_POLICY_REVISION: Final[Literal["secret-proof-shadow-policy-v1"]] = (
    "secret-proof-shadow-policy-v1"
)

_OBSERVATION_REF_DOMAIN = b"bundleinspector/secret-proof-shadow/observation/v1\x00"
_FACT_REF_DOMAIN = b"bundleinspector/secret-proof-shadow/fact/v1\x00"
_COVERAGE_REF_DOMAIN = b"bundleinspector/secret-proof-shadow/coverage/v1\x00"
_EVIDENCE_DOMAIN = b"bundleinspector/secret-proof-shadow/evidence/v1\x00"

_PROVEN_PUBLIC_REASON = "proven_public_semantic_role"
_CREDENTIAL_REASON = "credential_semantics"
_UNRESOLVED_REASON = "unresolved_secret_semantics"


class _ProofUnavailable(Exception):
    """The upstream proof cannot support any derived shadow output."""


class _ProofConflict(Exception):
    """Two complete shadow inputs disagree at an exact proof boundary."""

    def __init__(self, reason: SecretShadowFailureReason) -> None:
        super().__init__(reason.value)
        self.reason = reason


@dataclass(frozen=True, slots=True)
class _QualifiedProof:
    identity: SargOccurrenceIdentity
    decision_state: DecisionState
    reason_codes: tuple[str, ...]
    supporting_fact_refs: tuple[str, ...]
    conflicting_fact_refs: tuple[str, ...]
    observation_ref: str
    coverage_ref: str
    evidence_digest: str


def _domain_digest(domain: bytes, payload: object) -> str:
    return hashlib.sha256(domain + canonical_json_bytes(payload)).hexdigest()


def _identity_payload(identity: SargOccurrenceIdentity) -> dict[str, object]:
    return {
        "file_hash": identity.file_hash,
        "source_start": identity.source_start,
        "source_end": identity.source_end,
        "subject_commitment": identity.subject_sha256,
    }


def _validated_identity(value: object) -> SargOccurrenceIdentity:
    if type(value) is not SargOccurrenceIdentity:
        raise _ProofUnavailable("occurrence_identity_unavailable")
    try:
        return SargOccurrenceIdentity(
            file_hash=value.file_hash,
            source_start=value.source_start,
            source_end=value.source_end,
            subject_sha256=value.subject_sha256,
        )
    except (AttributeError, TypeError, ValueError) as exc:
        raise _ProofUnavailable("occurrence_identity_unavailable") from exc


def _validated_fact(value: object) -> SargFact:
    if type(value) is not SargFact:
        raise _ProofUnavailable("semantic_fact_unavailable")
    try:
        return SargFact(
            analyzer_class=value.analyzer_class,
            fact_type=value.fact_type,
            protocol_role=value.protocol_role,
            node_kind=value.node_kind,
            proof_source=value.proof_source,
            identity=_validated_identity(value.identity),
        )
    except (AttributeError, TypeError, ValueError) as exc:
        raise _ProofUnavailable("semantic_fact_unavailable") from exc


def _validated_materialization(value: object) -> SargMaterialization:
    if type(value) is not SargMaterialization:
        raise _ProofUnavailable("semantic_materialization_unavailable")
    try:
        facts = tuple(_validated_fact(fact) for fact in value.facts)
        return SargMaterialization(
            source_file_hash=value.source_file_hash,
            upstream_completion=value.upstream_completion,
            status=value.status,
            relation_work=value.relation_work,
            relation_work_limit=value.relation_work_limit,
            facts=facts,
            incomplete_reasons=value.incomplete_reasons,
            edges=value.edges,
            schema_revision=value.schema_revision,
            authority_revision=value.authority_revision,
        )
    except _ProofUnavailable:
        raise
    except (AttributeError, TypeError, ValueError) as exc:
        raise _ProofUnavailable("semantic_materialization_unavailable") from exc


def _fact_payload(fact: SargFact) -> dict[str, object]:
    return {
        "analyzer_class": fact.analyzer_class.value,
        "fact_type": fact.fact_type.value,
        "protocol_role": fact.protocol_role.value,
        "node_kind": fact.node_kind.value,
        "proof_source": fact.proof_source.value,
        "identity": _identity_payload(fact.identity),
    }


def _fact_ref(fact: SargFact) -> str:
    return f"fact-{_domain_digest(_FACT_REF_DOMAIN, _fact_payload(fact))}"


def _coverage_ref(materialization: SargMaterialization) -> str:
    payload = {
        "schema_revision": materialization.schema_revision,
        "authority_revision": materialization.authority_revision,
        "source_file_hash": materialization.source_file_hash,
        "upstream_completion": materialization.upstream_completion.value,
        "status": materialization.status.value,
        "relation_work": materialization.relation_work,
        "relation_work_limit": materialization.relation_work_limit,
        "incomplete_reasons": list(materialization.incomplete_reasons),
    }
    return f"coverage-{_domain_digest(_COVERAGE_REF_DOMAIN, payload)}"


def _needs_review_state() -> DecisionState:
    return DecisionState(
        observation_validity=ObservationValidity.VALID,
        disposition=DecisionDisposition.NEEDS_REVIEW,
        membership=DecisionMembership.CANONICAL_FINDING,
        triage_state=DecisionTriage.PRIMARY,
    )


def _proven_public_state() -> DecisionState:
    return DecisionState(
        observation_validity=ObservationValidity.VALID,
        disposition=DecisionDisposition.PROVEN_PUBLIC,
        membership=DecisionMembership.SUPPRESSION_LEDGER,
        triage_state=DecisionTriage.NOT_APPLICABLE,
    )


def _qualify_proof(
    materialization: object,
    occurrence_identity: object,
) -> _QualifiedProof:
    semantic = _validated_materialization(materialization)
    identity = _validated_identity(occurrence_identity)
    if semantic.status is not SargMaterializationStatus.COMPLETE:
        raise _ProofUnavailable("semantic_coverage_incomplete")
    if semantic.source_file_hash != identity.file_hash:
        raise _ProofConflict(SecretShadowFailureReason.SEMANTIC_OCCURRENCE_CONFLICT)

    occurrence_facts = tuple(fact for fact in semantic.facts if fact.identity == identity)
    if len(occurrence_facts) > 1:
        raise _ProofConflict(SecretShadowFailureReason.SEMANTIC_OCCURRENCE_CONFLICT)

    fact_refs = tuple(_fact_ref(fact) for fact in occurrence_facts)
    if not occurrence_facts:
        state = _needs_review_state()
        reasons = (_UNRESOLVED_REASON,)
    elif occurrence_facts[0].analyzer_class is AnalyzerSemanticClass.CREDENTIAL_ENDPOINT:
        state = _needs_review_state()
        reasons = (_CREDENTIAL_REASON,)
    else:
        state = _proven_public_state()
        reasons = (_PROVEN_PUBLIC_REASON,)

    observation_ref = (
        f"observation-{_domain_digest(_OBSERVATION_REF_DOMAIN, _identity_payload(identity))}"
    )
    coverage_ref = _coverage_ref(semantic)
    evidence_digest = _domain_digest(
        _EVIDENCE_DOMAIN,
        {
            "observation_ref": observation_ref,
            "coverage_ref": coverage_ref,
            "fact_refs": list(fact_refs),
            "reason_codes": list(reasons),
        },
    )
    return _QualifiedProof(
        identity=identity,
        decision_state=state,
        reason_codes=reasons,
        supporting_fact_refs=fact_refs,
        conflicting_fact_refs=(),
        observation_ref=observation_ref,
        coverage_ref=coverage_ref,
        evidence_digest=evidence_digest,
    )


def issue_secret_proof_shadow_decision(
    *,
    semantic_materialization: SargMaterialization,
    occurrence_identity: SargOccurrenceIdentity,
) -> ShadowClassificationDecisionV1:
    """Issue the one WP-00A decision justified by an exact PF-SEMANTIC occurrence."""

    proof = _qualify_proof(semantic_materialization, occurrence_identity)
    return issue_shadow_decision(
        observation_ref=proof.observation_ref,
        policy_revision=SECRET_PROOF_SHADOW_POLICY_REVISION,
        decision_state=proof.decision_state,
        reason_codes=proof.reason_codes,
        coverage_ref=proof.coverage_ref,
        evidence_digest=proof.evidence_digest,
        supporting_fact_refs=proof.supporting_fact_refs,
        conflicting_fact_refs=proof.conflicting_fact_refs,
    )


def _validated_decision(value: object) -> ShadowClassificationDecisionV1:
    if type(value) is not ShadowClassificationDecisionV1:
        raise _ProofUnavailable("classification_decision_unavailable")
    try:
        return ShadowClassificationDecisionV1.model_validate(
            value.model_dump(mode="python", round_trip=True)
        )
    except Exception as exc:
        raise _ProofUnavailable("classification_decision_unavailable") from exc


def _failed_result(
    legacy_payload: bytes,
    *,
    status: SecretShadowWriteStatus,
    reason: SecretShadowFailureReason,
) -> SecretShadowDualWriteResultV1:
    wire = SecretShadowDualWriteWireV1(
        status=status,
        telemetry=SecretShadowTelemetryV1(
            status=status,
            failure_reason=reason,
            completeness_issues=(SECRET_SHADOW_COMPLETENESS_ISSUE,),
        ),
    )
    return SecretShadowDualWriteResultV1(
        legacy_payload=legacy_payload,
        wire=wire,
        canonical_record=None,
        classification_decision=None,
        occurrence=None,
        ordinal_table=None,
        projection_key=None,
    )


def build_secret_proof_shadow_decision(
    *,
    legacy_payload: bytes,
    semantic_materialization: SargMaterialization,
    classification_decision: ShadowClassificationDecisionV1,
    occurrence: SecretOccurrenceInput,
    identity_verification: IdentityVerificationResult,
    canonical_record: CanonicalFindingRecordV3,
    projection_key: ProjectionBindingKey,
) -> SecretShadowDualWriteResultV1:
    """Qualify one decision and delegate its raw-free six-channel binding to WP-00B.

    Every failure retains the exact legacy ``bytes`` object and emits only closed WP-00B telemetry.
    No incomplete or conflicting proof can produce a decision binding or channel projection.
    """

    if type(legacy_payload) is not bytes:
        raise TypeError("legacy_payload_must_be_bytes")
    try:
        if type(occurrence) is not SecretOccurrenceInput:
            raise _ProofUnavailable("secret_occurrence_unavailable")
        expected = issue_secret_proof_shadow_decision(
            semantic_materialization=semantic_materialization,
            occurrence_identity=occurrence.occurrence_identity,
        )
        supplied = _validated_decision(classification_decision)
        if supplied.model_dump(mode="python", round_trip=True) != expected.model_dump(
            mode="python", round_trip=True
        ):
            raise _ProofConflict(SecretShadowFailureReason.DECISION_CONFLICT)

        return build_secret_shadow_dual_write(
            legacy_payload=legacy_payload,
            classification_decision=supplied,
            occurrence=occurrence,
            identity_verification=identity_verification,
            canonical_record=canonical_record,
            projection_key=projection_key,
        )
    except _ProofConflict as exc:
        return _failed_result(
            legacy_payload,
            status=SecretShadowWriteStatus.CONFLICT,
            reason=exc.reason,
        )
    except Exception:
        return _failed_result(
            legacy_payload,
            status=SecretShadowWriteStatus.UNAVAILABLE,
            reason=SecretShadowFailureReason.SHADOW_INPUT_UNAVAILABLE,
        )


__all__ = [
    "SECRET_PROOF_SHADOW_POLICY_REVISION",
    "build_secret_proof_shadow_decision",
    "issue_secret_proof_shadow_decision",
]
