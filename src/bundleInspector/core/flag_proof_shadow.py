"""WP-03 shadow proof for feature-flag reference versus actionable gating.

This module is a consumer, not a parser or flag analyzer.  It accepts the existing atomic
PF-SEMANTIC materialization, one already-matched E4/E5 witness, a WP-00A shadow decision, and the
generic PF-PROJECTION six-channel binding.  It never mutates a finding, report, storage record, or
scheduler result.  Failure retains the caller's legacy bytes and emits no flag claim.
"""

from __future__ import annotations

import hashlib
import hmac
import re
from collections.abc import Mapping
from copy import deepcopy
from dataclasses import dataclass, field, replace
from enum import Enum
from typing import Annotated, Any, Final, Literal, TypeVar, cast

from pydantic import BaseModel, ConfigDict, Field, StrictStr, model_validator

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
    ProjectionBatchStatus,
    ProjectionBindingKey,
    ProjectionConformanceStatus,
    ProjectionCoverageState,
    verify_projection_conformance,
)
from bundleInspector.core.secret_suppression_canary import (
    SECRET_SUPPRESSION_CANARY_CONFLICT_THRESHOLD,
)
from bundleInspector.core.semantic_sarg import (
    AnalyzerSemanticClass,
    SargFact,
    SargMaterialization,
    SargMaterializationStatus,
    SargOccurrenceIdentity,
)
from bundleInspector.mcp_server.contract.canonical import canonical_json_bytes

FLAG_PROOF_SCHEMA_REVISION: Final[Literal["flag-claim-v2"]] = "flag-claim-v2"
FLAG_PROOF_POLICY_REVISION: Final[Literal["flag-proof-policy-v1"]] = (
    "flag-proof-policy-v1"
)
FLAG_PROOF_CANONICALIZATION_REVISION: Final[Literal["canonical-ijson-v1"]] = (
    "canonical-ijson-v1"
)
FLAG_PROOF_CONFLICT_THRESHOLD: Literal[0] = SECRET_SUPPRESSION_CANARY_CONFLICT_THRESHOLD
MAX_FLAG_PROOF_WIRE_BYTES = 256 * 1024
MAX_FLAG_KEY_SCALARS = 1024

_HEX_64 = re.compile(r"[0-9a-f]{64}\Z")
_CODE = re.compile(r"[a-z][a-z0-9._-]{0,127}\Z")
_REF = re.compile(r"[a-z][a-z0-9._-]{2,255}\Z")
_OBSERVATION_DOMAIN = b"bundleinspector/flag-proof/observation/v2\x00"
_COVERAGE_DOMAIN = b"bundleinspector/flag-proof/coverage/v2\x00"
_FACT_DOMAIN = b"bundleinspector/flag-proof/fact/v2\x00"
_EVIDENCE_DOMAIN = b"bundleinspector/flag-proof/evidence/v2\x00"
_CLAIM_DOMAIN = b"bundleinspector/flag-proof/claim/v2\x00"

FORBIDDEN_FLAG_PROOF_FIELD_NAMES: Final[frozenset[str]] = frozenset(
    {
        "raw_secret",
        "secret_value",
        "value_hash",
        "subject_sha256",
        "group_token",
        "internal_group_token",
        "internal_secret_group_token",
        "key_material",
        "projection_key",
        "identity_key",
        "source_content",
        "source_text",
    }
)

Code = Annotated[str, Field(pattern=r"^[a-z][a-z0-9._-]{0,127}$", strict=True)]
FactRef = Annotated[str, Field(pattern=r"^fact-[0-9a-f]{64}$", strict=True)]
CoverageRef = Annotated[str, Field(pattern=r"^coverage-[0-9a-f]{64}$", strict=True)]
DecisionRef = Annotated[str, Field(pattern=r"^decision-[0-9a-f]{64}$", strict=True)]
ClaimRef = Annotated[str, Field(pattern=r"^flag-claim-[0-9a-f]{64}$", strict=True)]
LowerHexDigest = Annotated[str, Field(pattern=r"^[0-9a-f]{64}$", strict=True)]


class FlagClaimLevelV2(str, Enum):
    TEXTUAL_REFERENCE = "textual_reference"
    DECLARATION = "declaration"
    VERIFIED_READ = "verified_read"
    GUARDED_READ = "guarded_read"
    VERIFIED_EVALUATION = "verified_evaluation"


class FlagMatchedEvidenceLevelV2(str, Enum):
    E4_CONTROL_DATAFLOW = "e4_control_dataflow"
    E5_PROVIDER_RUNTIME = "e5_provider_runtime"


class FlagSupportStateV2(str, Enum):
    UNKNOWN = "unknown"
    VERIFIED_PROVIDER = "verified_provider"


class FlagValueStateV2(str, Enum):
    UNKNOWN = "unknown"
    EVALUATED = "evaluated"


class FlagProofStatusV2(str, Enum):
    AVAILABLE = "available"
    CONFLICT = "conflict"
    UNAVAILABLE = "unavailable"


class FlagProofFailureReasonV2(str, Enum):
    SEMANTIC_COVERAGE_UNAVAILABLE = "semantic_coverage_unavailable"
    OCCURRENCE_CONFLICT = "flag_occurrence_conflict"
    MATCHED_EVIDENCE_CONFLICT = "matched_evidence_conflict"
    DECISION_CONFLICT = "classification_decision_conflict"
    CANONICAL_BINDING_CONFLICT = "canonical_binding_conflict"
    PROJECTION_BINDING_UNAVAILABLE = "projection_binding_unavailable"
    MALFORMED_INPUT = "malformed_flag_proof_input"
    PRODUCER_UNAVAILABLE = "flag_proof_producer_unavailable"


@dataclass(frozen=True, slots=True)
class FlagMatchedEvidenceV2:
    """One analyzer-owned, raw-free E4 or provider-attested E5 witness."""

    occurrence_identity: SargOccurrenceIdentity = field(repr=False)
    evidence_level: FlagMatchedEvidenceLevelV2
    provider: str
    sdk_method: str
    binding_provenance_ref: str
    guard_provenance_ref: str | None = None
    branch_test_start: int | None = None
    branch_test_end: int | None = None
    gated_effect_start: int | None = None
    gated_effect_end: int | None = None
    runtime_evaluation_ref: str | None = None
    provider_attested: bool = False
    treatment_observed: bool = False
    schema_revision: Literal["flag-matched-evidence-v2"] = "flag-matched-evidence-v2"

    def __post_init__(self) -> None:
        if type(self.occurrence_identity) is not SargOccurrenceIdentity:
            raise TypeError("flag_evidence_identity_must_be_sarg_identity")
        if not isinstance(self.evidence_level, FlagMatchedEvidenceLevelV2):
            raise TypeError("flag_evidence_level_must_be_closed_enum")
        for name, value in (
            ("provider", self.provider),
            ("sdk_method", self.sdk_method),
        ):
            if type(value) is not str or _CODE.fullmatch(value) is None:
                raise ValueError(f"{name}_invalid")
        if (
            type(self.binding_provenance_ref) is not str
            or _REF.fullmatch(self.binding_provenance_ref) is None
        ):
            raise ValueError("binding_provenance_ref_invalid")
        if type(self.provider_attested) is not bool or type(self.treatment_observed) is not bool:
            raise TypeError("flag_evidence_attestation_flags_must_be_bool")

        ranges = (
            self.branch_test_start,
            self.branch_test_end,
            self.gated_effect_start,
            self.gated_effect_end,
        )
        if self.evidence_level is FlagMatchedEvidenceLevelV2.E4_CONTROL_DATAFLOW:
            if (
                any(type(value) is not int for value in ranges)
                or not cast(int, self.branch_test_start)
                <= self.occurrence_identity.source_start
                < self.occurrence_identity.source_end
                <= cast(int, self.branch_test_end)
                <= cast(int, self.gated_effect_start)
                < cast(int, self.gated_effect_end)
                or type(self.guard_provenance_ref) is not str
                or _REF.fullmatch(self.guard_provenance_ref) is None
                or self.runtime_evaluation_ref is not None
                or self.provider_attested
                or self.treatment_observed
            ):
                raise ValueError("e4_control_dataflow_witness_incomplete")
        elif (
            any(value is not None for value in ranges)
            or self.guard_provenance_ref is not None
            or type(self.runtime_evaluation_ref) is not str
            or _REF.fullmatch(self.runtime_evaluation_ref) is None
            or not self.provider_attested
            or not self.treatment_observed
        ):
            raise ValueError("e5_provider_runtime_witness_incomplete")


_ClosedFlagModelT = TypeVar("_ClosedFlagModelT", bound="_ClosedFlagModel")


class _ClosedFlagModel(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, revalidate_instances="always")

    def model_copy(
        self: _ClosedFlagModelT,
        *,
        update: Mapping[str, Any] | None = None,
        deep: bool = False,
    ) -> _ClosedFlagModelT:
        payload = self.model_dump(mode="python", round_trip=True)
        if deep:
            payload = deepcopy(payload)
        if update:
            payload.update(update)
        return cast(_ClosedFlagModelT, type(self).model_validate(payload))


class FlagClaimV2(_ClosedFlagModel):
    schema_revision: Literal["flag-claim-v2"] = FLAG_PROOF_SCHEMA_REVISION
    claim_id: ClaimRef
    flag_key: StrictStr = Field(min_length=1, max_length=MAX_FLAG_KEY_SCALARS)
    claim_level: FlagClaimLevelV2
    support_state: FlagSupportStateV2
    value_state: FlagValueStateV2
    provider: Code | None = None
    sdk_method: Code | None = None
    binding_provenance_ref: Code
    guard_provenance_ref: Code | None = None
    source_start: int = Field(ge=0, strict=True)
    source_end: int = Field(gt=0, strict=True)
    coverage_ref: CoverageRef
    decision_ref: DecisionRef
    projection_binding_digest: LowerHexDigest
    matched_evidence_refs: tuple[FactRef, ...] = Field(min_length=1, max_length=8)
    evidence_level: FlagMatchedEvidenceLevelV2 | None = None
    actionable: bool

    @model_validator(mode="after")
    def _closed_claim(self) -> FlagClaimV2:
        if self.source_end <= self.source_start:
            raise ValueError("flag_claim_source_range_invalid")
        if self.matched_evidence_refs != tuple(sorted(self.matched_evidence_refs)) or len(
            self.matched_evidence_refs
        ) != len(set(self.matched_evidence_refs)):
            raise ValueError("flag_matched_evidence_refs_must_be_sorted_unique")
        if self.claim_level is FlagClaimLevelV2.GUARDED_READ:
            if (
                not self.actionable
                or self.evidence_level is not FlagMatchedEvidenceLevelV2.E4_CONTROL_DATAFLOW
                or self.support_state is not FlagSupportStateV2.VERIFIED_PROVIDER
                or self.value_state is not FlagValueStateV2.UNKNOWN
                or self.provider is None
                or self.sdk_method is None
                or self.guard_provenance_ref is None
            ):
                raise ValueError("guarded_read_claim_inconsistent")
        elif self.claim_level is FlagClaimLevelV2.VERIFIED_EVALUATION:
            if (
                not self.actionable
                or self.evidence_level is not FlagMatchedEvidenceLevelV2.E5_PROVIDER_RUNTIME
                or self.support_state is not FlagSupportStateV2.VERIFIED_PROVIDER
                or self.value_state is not FlagValueStateV2.EVALUATED
                or self.provider is None
                or self.sdk_method is None
                or self.guard_provenance_ref is not None
            ):
                raise ValueError("verified_evaluation_claim_inconsistent")
        elif (
            self.actionable
            or self.evidence_level is not None
            or self.provider is not None
            or self.sdk_method is not None
            or self.guard_provenance_ref is not None
            or self.value_state is not FlagValueStateV2.UNKNOWN
            or (
                self.claim_level is FlagClaimLevelV2.VERIFIED_READ
                and self.support_state is not FlagSupportStateV2.VERIFIED_PROVIDER
            )
            or (
                self.claim_level
                in {FlagClaimLevelV2.TEXTUAL_REFERENCE, FlagClaimLevelV2.DECLARATION}
                and self.support_state is not FlagSupportStateV2.UNKNOWN
            )
        ):
            raise ValueError("reference_flag_claim_inconsistent")
        return self


class FlagProofTelemetryV2(_ClosedFlagModel):
    schema_revision: Literal["flag-proof-telemetry-v2"] = "flag-proof-telemetry-v2"
    status: FlagProofStatusV2
    failure_reason: FlagProofFailureReasonV2 | None = None
    reference_output_count: Literal[0, 1]
    actionable_output_count: Literal[0, 1]
    matched_evidence_count: int = Field(ge=0, le=8, strict=True)
    conflict_threshold: Literal[0] = FLAG_PROOF_CONFLICT_THRESHOLD
    legacy_unchanged: Literal[True] = True
    production_wired: Literal[False] = False
    report_payload_mutated: Literal[False] = False


class FlagProofShadowWireV2(_ClosedFlagModel):
    schema_revision: Literal["flag-proof-shadow-v2"] = "flag-proof-shadow-v2"
    canonicalization_revision: Literal["canonical-ijson-v1"] = (
        FLAG_PROOF_CANONICALIZATION_REVISION
    )
    status: FlagProofStatusV2
    claim: FlagClaimV2 | None = None
    telemetry: FlagProofTelemetryV2

    @model_validator(mode="after")
    def _closed_wire(self) -> FlagProofShadowWireV2:
        if self.telemetry.status is not self.status:
            raise ValueError("flag_proof_status_mismatch")
        if self.status is FlagProofStatusV2.AVAILABLE:
            if (
                self.claim is None
                or self.telemetry.failure_reason is not None
                or self.telemetry.reference_output_count
                != (0 if self.claim.actionable else 1)
                or self.telemetry.actionable_output_count != (1 if self.claim.actionable else 0)
                or self.telemetry.matched_evidence_count != len(self.claim.matched_evidence_refs)
            ):
                raise ValueError("available_flag_proof_wire_inconsistent")
        elif (
            self.claim is not None
            or self.telemetry.failure_reason is None
            or self.telemetry.reference_output_count != 0
            or self.telemetry.actionable_output_count != 0
            or self.telemetry.matched_evidence_count != 0
        ):
            raise ValueError("failed_flag_proof_wire_inconsistent")
        return self


@dataclass(frozen=True, slots=True)
class FlagProofShadowResultV2:
    legacy_payload: bytes = field(repr=False)
    wire: FlagProofShadowWireV2
    semantic_materialization: SargMaterialization | None = field(default=None, repr=False)
    classification_decision: ShadowClassificationDecisionV1 | None = field(
        default=None,
        repr=False,
    )
    canonical_record: CanonicalFindingRecordV3 | None = field(default=None, repr=False)
    projection_result: ProjectionBatchResult | None = field(default=None, repr=False)
    matched_evidence: tuple[FlagMatchedEvidenceV2, ...] = field(default=(), repr=False)

    def __post_init__(self) -> None:
        if type(self.legacy_payload) is not bytes:
            raise TypeError("legacy_flag_payload_must_be_bytes")
        if type(self.wire) is not FlagProofShadowWireV2:
            raise TypeError("flag_proof_wire_must_be_typed")
        object.__setattr__(
            self,
            "wire",
            FlagProofShadowWireV2.model_validate(self.wire),
        )
        if self.wire.status is FlagProofStatusV2.AVAILABLE:
            if (
                type(self.semantic_materialization) is not SargMaterialization
                or type(self.classification_decision) is not ShadowClassificationDecisionV1
                or type(self.canonical_record) is not CanonicalFindingRecordV3
                or type(self.projection_result) is not ProjectionBatchResult
                or type(self.matched_evidence) is not tuple
                or any(type(item) is not FlagMatchedEvidenceV2 for item in self.matched_evidence)
            ):
                raise ValueError("available_flag_proof_authority_incomplete")
        elif any(
            value is not None
            for value in (
                self.semantic_materialization,
                self.classification_decision,
                self.canonical_record,
                self.projection_result,
            )
        ) or self.matched_evidence:
            raise ValueError("failed_flag_proof_must_discard_authority")


class _FlagProofError(Exception):
    def __init__(self, status: FlagProofStatusV2, reason: FlagProofFailureReasonV2) -> None:
        super().__init__(reason.value)
        self.status = status
        self.reason = reason


@dataclass(frozen=True, slots=True)
class _FlagResolution:
    occurrence_identity: SargOccurrenceIdentity = field(repr=False)
    claim_level: FlagClaimLevelV2
    support_state: FlagSupportStateV2
    value_state: FlagValueStateV2
    actionable: bool
    evidence_level: FlagMatchedEvidenceLevelV2 | None
    provider: str | None
    sdk_method: str | None
    binding_provenance_ref: str
    guard_provenance_ref: str | None
    observation_ref: str
    coverage_ref: str
    evidence_digest: str
    supporting_fact_refs: tuple[str, ...]
    reason_code: str


def _digest(domain: bytes, payload: object) -> str:
    return hashlib.sha256(domain + canonical_json_bytes(payload)).hexdigest()


def _identity_payload(identity: SargOccurrenceIdentity) -> dict[str, object]:
    return {
        "file_hash": identity.file_hash,
        "source_start": identity.source_start,
        "source_end": identity.source_end,
        "subject_sha256": identity.subject_sha256,
    }


def _fact_ref(payload: object) -> str:
    return f"fact-{_digest(_FACT_DOMAIN, payload)}"


def _coverage_ref(materialization: SargMaterialization) -> str:
    payload = {
        "schema_revision": materialization.schema_revision,
        "authority_revision": materialization.authority_revision,
        "source_file_hash": materialization.source_file_hash,
        "status": materialization.status.value,
        "upstream_completion": materialization.upstream_completion.value,
        "relation_work": materialization.relation_work,
        "relation_work_limit": materialization.relation_work_limit,
        "incomplete_reasons": list(materialization.incomplete_reasons),
    }
    return f"coverage-{_digest(_COVERAGE_DOMAIN, payload)}"


def _sarg_fact_ref(fact: SargFact) -> str:
    return _fact_ref(
        {
            "analyzer_class": fact.analyzer_class.value,
            "fact_type": fact.fact_type.value,
            "protocol_role": fact.protocol_role.value,
            "node_kind": fact.node_kind.value,
            "proof_source": fact.proof_source.value,
            "identity": _identity_payload(fact.identity),
        }
    )


def _matched_evidence_ref(evidence: FlagMatchedEvidenceV2) -> str:
    return _fact_ref(
        {
            "schema_revision": evidence.schema_revision,
            "identity": _identity_payload(evidence.occurrence_identity),
            "evidence_level": evidence.evidence_level.value,
            "provider": evidence.provider,
            "sdk_method": evidence.sdk_method,
            "binding_provenance_ref": evidence.binding_provenance_ref,
            "guard_provenance_ref": evidence.guard_provenance_ref,
            "branch_test_start": evidence.branch_test_start,
            "branch_test_end": evidence.branch_test_end,
            "gated_effect_start": evidence.gated_effect_start,
            "gated_effect_end": evidence.gated_effect_end,
            "runtime_evaluation_ref": evidence.runtime_evaluation_ref,
            "provider_attested": evidence.provider_attested,
            "treatment_observed": evidence.treatment_observed,
        }
    )


def _resolve_flag_proof(
    *,
    semantic_materialization: SargMaterialization,
    flag_key: str,
    occurrence_identity: SargOccurrenceIdentity,
    matched_evidence: tuple[FlagMatchedEvidenceV2, ...],
) -> _FlagResolution:
    materialization = replace(semantic_materialization)
    identity = replace(occurrence_identity)
    evidence_items = tuple(replace(item) for item in matched_evidence)
    if materialization.status is not SargMaterializationStatus.COMPLETE:
        raise _FlagProofError(
            FlagProofStatusV2.UNAVAILABLE,
            FlagProofFailureReasonV2.SEMANTIC_COVERAGE_UNAVAILABLE,
        )
    if materialization.source_file_hash != identity.file_hash:
        raise _FlagProofError(
            FlagProofStatusV2.CONFLICT,
            FlagProofFailureReasonV2.OCCURRENCE_CONFLICT,
        )
    if type(flag_key) is not str or not flag_key or len(flag_key) > MAX_FLAG_KEY_SCALARS:
        raise _FlagProofError(
            FlagProofStatusV2.UNAVAILABLE,
            FlagProofFailureReasonV2.MALFORMED_INPUT,
        )
    try:
        subject_digest = hashlib.sha256(flag_key.encode("utf-8", errors="strict")).hexdigest()
    except UnicodeError as exc:
        raise _FlagProofError(
            FlagProofStatusV2.UNAVAILABLE,
            FlagProofFailureReasonV2.MALFORMED_INPUT,
        ) from exc
    if not hmac.compare_digest(subject_digest, identity.subject_sha256):
        raise _FlagProofError(
            FlagProofStatusV2.CONFLICT,
            FlagProofFailureReasonV2.OCCURRENCE_CONFLICT,
        )

    exact_facts = tuple(
        fact
        for fact in materialization.facts
        if fact.identity == identity and fact.analyzer_class is AnalyzerSemanticClass.FLAG_SDK_KEY
    )
    if len(exact_facts) > 1:
        raise _FlagProofError(
            FlagProofStatusV2.CONFLICT,
            FlagProofFailureReasonV2.OCCURRENCE_CONFLICT,
        )
    if len(evidence_items) > 1 or any(
        item.occurrence_identity != identity for item in evidence_items
    ):
        raise _FlagProofError(
            FlagProofStatusV2.CONFLICT,
            FlagProofFailureReasonV2.MATCHED_EVIDENCE_CONFLICT,
        )
    fact = exact_facts[0] if exact_facts else None
    evidence = evidence_items[0] if evidence_items else None
    if evidence is not None and fact is None:
        raise _FlagProofError(
            FlagProofStatusV2.CONFLICT,
            FlagProofFailureReasonV2.MATCHED_EVIDENCE_CONFLICT,
        )

    occurrence_fact_ref = _fact_ref(
        {"kind": "flag_occurrence", "identity": _identity_payload(identity)}
    )
    supporting_refs = [occurrence_fact_ref]
    if fact is not None:
        supporting_refs.append(_sarg_fact_ref(fact))
    if evidence is not None:
        supporting_refs.append(_matched_evidence_ref(evidence))
    canonical_refs = tuple(sorted(supporting_refs))
    coverage_ref = _coverage_ref(materialization)

    if evidence is not None:
        provider = evidence.provider
        sdk_method = evidence.sdk_method
        binding_ref = evidence.binding_provenance_ref
        guard_ref = evidence.guard_provenance_ref
        evidence_level: FlagMatchedEvidenceLevelV2 | None = evidence.evidence_level
        actionable = True
        support_state = FlagSupportStateV2.VERIFIED_PROVIDER
        if evidence.evidence_level is FlagMatchedEvidenceLevelV2.E4_CONTROL_DATAFLOW:
            claim_level = FlagClaimLevelV2.GUARDED_READ
            value_state = FlagValueStateV2.UNKNOWN
            reason_code = "flag_e4_guarded_read"
        else:
            claim_level = FlagClaimLevelV2.VERIFIED_EVALUATION
            value_state = FlagValueStateV2.EVALUATED
            reason_code = "flag_e5_verified_evaluation"
    elif fact is not None:
        claim_level = FlagClaimLevelV2.VERIFIED_READ
        support_state = FlagSupportStateV2.VERIFIED_PROVIDER
        value_state = FlagValueStateV2.UNKNOWN
        actionable = False
        evidence_level = None
        provider = None
        sdk_method = None
        binding_ref = "pf_semantic.flag_sdk_key"
        guard_ref = None
        reason_code = "flag_verified_read_reference_only"
    else:
        claim_level = FlagClaimLevelV2.TEXTUAL_REFERENCE
        support_state = FlagSupportStateV2.UNKNOWN
        value_state = FlagValueStateV2.UNKNOWN
        actionable = False
        evidence_level = None
        provider = None
        sdk_method = None
        binding_ref = "legacy.reference_inventory"
        guard_ref = None
        reason_code = "flag_textual_reference_only"

    observation_payload = {
        "identity": _identity_payload(identity),
        "claim_level": claim_level.value,
    }
    observation_ref = f"observation-{_digest(_OBSERVATION_DOMAIN, observation_payload)}"
    evidence_digest = _digest(
        _EVIDENCE_DOMAIN,
        {
            "claim_level": claim_level.value,
            "evidence_level": evidence_level.value if evidence_level is not None else None,
            "supporting_fact_refs": list(canonical_refs),
            "coverage_ref": coverage_ref,
        },
    )
    return _FlagResolution(
        occurrence_identity=identity,
        claim_level=claim_level,
        support_state=support_state,
        value_state=value_state,
        actionable=actionable,
        evidence_level=evidence_level,
        provider=provider,
        sdk_method=sdk_method,
        binding_provenance_ref=binding_ref,
        guard_provenance_ref=guard_ref,
        observation_ref=observation_ref,
        coverage_ref=coverage_ref,
        evidence_digest=evidence_digest,
        supporting_fact_refs=canonical_refs,
        reason_code=reason_code,
    )


def _decision_for_resolution(resolution: _FlagResolution) -> ShadowClassificationDecisionV1:
    state = (
        DecisionState(
            observation_validity=ObservationValidity.VALID,
            disposition=DecisionDisposition.CONFIRMED,
            membership=DecisionMembership.CANONICAL_FINDING,
            triage_state=DecisionTriage.PRIMARY,
        )
        if resolution.actionable
        else DecisionState(
            observation_validity=ObservationValidity.VALID,
            disposition=DecisionDisposition.NOT_APPLICABLE,
            membership=DecisionMembership.REFERENCE_INVENTORY,
            triage_state=DecisionTriage.REFERENCE_ONLY,
        )
    )
    return issue_shadow_decision(
        observation_ref=resolution.observation_ref,
        policy_revision=FLAG_PROOF_POLICY_REVISION,
        decision_state=state,
        reason_codes=(resolution.reason_code,),
        coverage_ref=resolution.coverage_ref,
        evidence_digest=resolution.evidence_digest,
        supporting_fact_refs=resolution.supporting_fact_refs,
    )


def issue_flag_proof_shadow_decision(
    *,
    semantic_materialization: SargMaterialization,
    flag_key: str,
    occurrence_identity: SargOccurrenceIdentity,
    matched_evidence: tuple[FlagMatchedEvidenceV2, ...] = (),
) -> ShadowClassificationDecisionV1:
    """Issue the existing WP-00A decision for one complete flag observation."""

    try:
        resolution = _resolve_flag_proof(
            semantic_materialization=semantic_materialization,
            flag_key=flag_key,
            occurrence_identity=occurrence_identity,
            matched_evidence=matched_evidence,
        )
    except _FlagProofError as exc:
        raise ValueError(exc.reason.value) from exc
    return _decision_for_resolution(resolution)


def _failed_result(
    legacy_payload: bytes,
    *,
    status: FlagProofStatusV2,
    reason: FlagProofFailureReasonV2,
) -> FlagProofShadowResultV2:
    return FlagProofShadowResultV2(
        legacy_payload=legacy_payload,
        wire=FlagProofShadowWireV2(
            status=status,
            telemetry=FlagProofTelemetryV2(
                status=status,
                failure_reason=reason,
                reference_output_count=0,
                actionable_output_count=0,
                matched_evidence_count=0,
            ),
        ),
    )


def _projection_digest(result: ProjectionBatchResult) -> str:
    digests = {
        projection.decision_binding.binding_digest for projection in result.projections
    }
    if len(digests) != 1:
        raise _FlagProofError(
            FlagProofStatusV2.CONFLICT,
            FlagProofFailureReasonV2.CANONICAL_BINDING_CONFLICT,
        )
    return next(iter(digests))


def _claim_id(decision_ref: str, projection_digest: str) -> str:
    payload = {
        "decision_ref": decision_ref,
        "projection_binding_digest": projection_digest,
    }
    return f"flag-claim-{_digest(_CLAIM_DOMAIN, payload)}"


def _contains_forbidden_field(value: object) -> bool:
    if isinstance(value, dict):
        return any(
            key in FORBIDDEN_FLAG_PROOF_FIELD_NAMES or _contains_forbidden_field(item)
            for key, item in value.items()
        )
    if isinstance(value, (list, tuple)):
        return any(_contains_forbidden_field(item) for item in value)
    return False


def flag_proof_shadow_canonical_bytes(result: FlagProofShadowResultV2) -> bytes:
    """Serialize only the raw-free claim/telemetry wire, never retained authorities."""

    if type(result) is not FlagProofShadowResultV2:
        raise TypeError("flag_proof_result_must_be_typed")
    result.__post_init__()
    payload = result.wire.model_dump(mode="json")
    if _contains_forbidden_field(payload):
        raise ValueError("forbidden_flag_proof_field")
    encoded = canonical_json_bytes(payload)
    if len(encoded) > MAX_FLAG_PROOF_WIRE_BYTES:
        raise ValueError("flag_proof_wire_too_large")
    return encoded


def build_flag_proof_shadow(
    *,
    legacy_payload: bytes,
    semantic_materialization: SargMaterialization,
    flag_key: str,
    occurrence_identity: SargOccurrenceIdentity,
    matched_evidence: tuple[FlagMatchedEvidenceV2, ...],
    classification_decision: ShadowClassificationDecisionV1,
    canonical_record: CanonicalFindingRecordV3,
    projection_result: ProjectionBatchResult,
    projection_key: ProjectionBindingKey,
) -> FlagProofShadowResultV2:
    """Build one atomic flag claim or retain legacy bytes with zero derived output."""

    if type(legacy_payload) is not bytes:
        raise TypeError("legacy_flag_payload_must_be_bytes")
    try:
        resolution = _resolve_flag_proof(
            semantic_materialization=semantic_materialization,
            flag_key=flag_key,
            occurrence_identity=occurrence_identity,
            matched_evidence=matched_evidence,
        )
        expected_decision = _decision_for_resolution(resolution)
        supplied_decision = ShadowClassificationDecisionV1.model_validate(
            classification_decision
        )
        if supplied_decision != expected_decision:
            raise _FlagProofError(
                FlagProofStatusV2.CONFLICT,
                FlagProofFailureReasonV2.DECISION_CONFLICT,
            )

        if type(canonical_record) is not CanonicalFindingRecordV3:
            raise _FlagProofError(
                FlagProofStatusV2.UNAVAILABLE,
                FlagProofFailureReasonV2.PROJECTION_BINDING_UNAVAILABLE,
            )
        record = replace(canonical_record)
        if (
            record.category != "flag"
            or record.decision_id != expected_decision.decision_ref
            or record.policy_revision != expected_decision.policy_revision
            or record.proof_digest != expected_decision.proof_digest
            or record.decision_state != expected_decision.decision_state
            or record.occurrence_identity != resolution.occurrence_identity
            or record.coverage_state is not ProjectionCoverageState.COMPLETE
            or record.public_value is None
            or record.public_value.value != flag_key
            or record.public_template is not None
        ):
            raise _FlagProofError(
                FlagProofStatusV2.CONFLICT,
                FlagProofFailureReasonV2.CANONICAL_BINDING_CONFLICT,
            )
        validated_projection = ProjectionBatchResult.model_validate(projection_result)
        if validated_projection.status is not ProjectionBatchStatus.AVAILABLE:
            raise _FlagProofError(
                FlagProofStatusV2.UNAVAILABLE,
                FlagProofFailureReasonV2.PROJECTION_BINDING_UNAVAILABLE,
            )
        conformance = verify_projection_conformance(
            record,
            validated_projection.projections,
            ordinal_table=None,
            key=projection_key,
        )
        if conformance.status is not ProjectionConformanceStatus.CONFORMANT:
            raise _FlagProofError(
                FlagProofStatusV2.UNAVAILABLE,
                FlagProofFailureReasonV2.PROJECTION_BINDING_UNAVAILABLE,
            )
        projection_digest = _projection_digest(validated_projection)
        claim = FlagClaimV2(
            claim_id=_claim_id(expected_decision.decision_ref, projection_digest),
            flag_key=flag_key,
            claim_level=resolution.claim_level,
            support_state=resolution.support_state,
            value_state=resolution.value_state,
            provider=resolution.provider,
            sdk_method=resolution.sdk_method,
            binding_provenance_ref=resolution.binding_provenance_ref,
            guard_provenance_ref=resolution.guard_provenance_ref,
            source_start=resolution.occurrence_identity.source_start,
            source_end=resolution.occurrence_identity.source_end,
            coverage_ref=resolution.coverage_ref,
            decision_ref=expected_decision.decision_ref,
            projection_binding_digest=projection_digest,
            matched_evidence_refs=resolution.supporting_fact_refs,
            evidence_level=resolution.evidence_level,
            actionable=resolution.actionable,
        )
        wire = FlagProofShadowWireV2(
            status=FlagProofStatusV2.AVAILABLE,
            claim=claim,
            telemetry=FlagProofTelemetryV2(
                status=FlagProofStatusV2.AVAILABLE,
                reference_output_count=0 if claim.actionable else 1,
                actionable_output_count=1 if claim.actionable else 0,
                matched_evidence_count=len(claim.matched_evidence_refs),
            ),
        )
        result = FlagProofShadowResultV2(
            legacy_payload=legacy_payload,
            wire=wire,
            semantic_materialization=replace(semantic_materialization),
            classification_decision=supplied_decision,
            canonical_record=record,
            projection_result=validated_projection,
            matched_evidence=tuple(replace(item) for item in matched_evidence),
        )
        flag_proof_shadow_canonical_bytes(result)
        return result
    except _FlagProofError as exc:
        return _failed_result(legacy_payload, status=exc.status, reason=exc.reason)
    except Exception:
        return _failed_result(
            legacy_payload,
            status=FlagProofStatusV2.UNAVAILABLE,
            reason=FlagProofFailureReasonV2.PRODUCER_UNAVAILABLE,
        )


__all__ = [
    "FLAG_PROOF_CANONICALIZATION_REVISION",
    "FLAG_PROOF_CONFLICT_THRESHOLD",
    "FLAG_PROOF_POLICY_REVISION",
    "FLAG_PROOF_SCHEMA_REVISION",
    "FORBIDDEN_FLAG_PROOF_FIELD_NAMES",
    "FlagClaimLevelV2",
    "FlagClaimV2",
    "FlagMatchedEvidenceLevelV2",
    "FlagMatchedEvidenceV2",
    "FlagProofFailureReasonV2",
    "FlagProofShadowResultV2",
    "FlagProofShadowWireV2",
    "FlagProofStatusV2",
    "FlagProofTelemetryV2",
    "FlagSupportStateV2",
    "FlagValueStateV2",
    "build_flag_proof_shadow",
    "flag_proof_shadow_canonical_bytes",
    "issue_flag_proof_shadow_decision",
]
