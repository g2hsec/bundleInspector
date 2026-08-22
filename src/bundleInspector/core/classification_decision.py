"""Additive shadow authority for classification decisions and reconciliation.

WP-00A consumes the closed PF-STATE transition table without changing any production finding,
suppression, triage, reporter, storage, projection, or scheduler behavior.  It binds one raw-free
observation reference to a policy/proof-qualified decision and binds a sorted decision set to its
exact reconciliation counts.  No producer or production consumer is wired in this stage.
"""

from __future__ import annotations

import hashlib
from collections.abc import Iterable, Mapping
from copy import deepcopy
from dataclasses import dataclass
from enum import Enum
from typing import Annotated, Any, Final, Literal, TypeVar, cast

from pydantic import BaseModel, ConfigDict, Field, model_validator

from bundleInspector.core.decision_state import DecisionReconciliation, DecisionState
from bundleInspector.mcp_server.contract.canonical import canonical_json_bytes

CLASSIFICATION_DECISION_SCHEMA_REVISION: Final[
    Literal["classification-decision-core-v1"]
] = "classification-decision-core-v1"
DECISION_RECONCILIATION_SCHEMA_REVISION: Final[
    Literal["decision-reconciliation-envelope-v1"]
] = "decision-reconciliation-envelope-v1"
DECISION_CANONICALIZATION_REVISION: Final[Literal["canonical-ijson-v1"]] = (
    "canonical-ijson-v1"
)
MAX_SHADOW_DECISIONS = 100_000
MAX_DECISION_ENVELOPE_BYTES = 16 * 1024 * 1024

_PROOF_DOMAIN = b"bundleinspector/classification-decision/proof/v1\x00"
_DECISION_DOMAIN = b"bundleinspector/classification-decision/id/v1\x00"
_SET_DOMAIN = b"bundleinspector/classification-decision/set/v1\x00"
_ENVELOPE_DOMAIN = b"bundleinspector/classification-decision/envelope/v1\x00"

FORBIDDEN_DECISION_FIELD_NAMES: Final[frozenset[str]] = frozenset(
    {
        "raw_secret",
        "secret_value",
        "extracted_value",
        "value_hash",
        "source_content",
        "source_text",
        "snippet",
        "public_value",
        "public_template",
        "reviewer_name",
        "reviewer_email",
        "internal_secret_group_token",
        "projection_key",
        "resume_key",
    }
)


class DecisionAuthorityFacet(str, Enum):
    LEGACY_FP_ANNOTATION = "legacy_fp_annotation"
    LEGACY_EFFECTIVE_TRIAGE = "legacy_effective_triage"
    PREFLIGHT_DECISION_STATE = "preflight_decision_state"
    CANONICAL_IJSON = "canonical_ijson"


@dataclass(frozen=True, slots=True)
class DecisionAuthorityInventoryItem:
    facet: DecisionAuthorityFacet
    module: str
    symbol: str
    observed_boundary: str
    wp00a_contract: str
    production_wired: Literal[False] = False


DECISION_AUTHORITY_INVENTORY: Final[tuple[DecisionAuthorityInventoryItem, ...]] = (
    DecisionAuthorityInventoryItem(
        DecisionAuthorityFacet.LEGACY_FP_ANNOTATION,
        "bundleInspector.core.fp_annotate",
        "annotate_false_positives",
        "Presentation-only likely_fp metadata never changes finding membership.",
        "WP-00A records a separate shadow disposition/membership/triage decision.",
    ),
    DecisionAuthorityInventoryItem(
        DecisionAuthorityFacet.LEGACY_EFFECTIVE_TRIAGE,
        "bundleInspector.core.triage",
        "apply_effective_triage",
        "Effective severity/noise metadata preserves every raw finding field.",
        "Legacy triage remains unchanged and is not promoted to decision authority.",
    ),
    DecisionAuthorityInventoryItem(
        DecisionAuthorityFacet.PREFLIGHT_DECISION_STATE,
        "bundleInspector.core.decision_state",
        "DecisionState",
        "PF-STATE closes the six legal three-axis rows and their count partitions.",
        "WP-00A binds those validated rows to observation, policy, proof, and reconciliation.",
    ),
    DecisionAuthorityInventoryItem(
        DecisionAuthorityFacet.CANONICAL_IJSON,
        "bundleInspector.mcp_server.contract.canonical",
        "canonical_json_bytes",
        "The repository canonicalizer rejects floats, unsafe integers, and invalid Unicode.",
        "WP-00A reuses it for deterministic shadow decision bytes.",
    ),
)


_ClosedDecisionT = TypeVar("_ClosedDecisionT", bound="_ClosedDecisionModel")


class _ClosedDecisionModel(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, revalidate_instances="always")

    def model_copy(
        self: _ClosedDecisionT,
        *,
        update: Mapping[str, Any] | None = None,
        deep: bool = False,
    ) -> _ClosedDecisionT:
        payload = self.model_dump(mode="python", round_trip=True)
        if deep:
            payload = deepcopy(payload)
        if update:
            payload.update(update)
        return cast(_ClosedDecisionT, type(self).model_validate(payload))


Code = Annotated[str, Field(pattern=r"^[a-z0-9][a-z0-9._-]{0,127}$", strict=True)]
ObservationRef = Annotated[str, Field(pattern=r"^observation-[0-9a-f]{64}$", strict=True)]
FactRef = Annotated[str, Field(pattern=r"^fact-[0-9a-f]{64}$", strict=True)]
CoverageRef = Annotated[str, Field(pattern=r"^coverage-[0-9a-f]{64}$", strict=True)]
ReportRef = Annotated[str, Field(pattern=r"^report-[0-9a-f]{64}$", strict=True)]
LowerHexDigest = Annotated[str, Field(pattern=r"^[0-9a-f]{64}$", strict=True)]
DecisionRef = Annotated[str, Field(pattern=r"^decision-[0-9a-f]{64}$", strict=True)]


def _domain_digest(domain: bytes, payload: object) -> str:
    return hashlib.sha256(domain + canonical_json_bytes(payload)).hexdigest()


def _contains_forbidden_field(value: object) -> bool:
    if isinstance(value, dict):
        return any(
            key in FORBIDDEN_DECISION_FIELD_NAMES or _contains_forbidden_field(item)
            for key, item in value.items()
        )
    if isinstance(value, (list, tuple)):
        return any(_contains_forbidden_field(item) for item in value)
    return False


def _state_proof_payload(state: DecisionState) -> dict[str, object]:
    """Return truth/membership proof state, deliberately excluding triage priority."""

    return {
        "version": state.version,
        "observation_validity": state.observation_validity.value,
        "disposition": state.disposition.value,
        "membership": state.membership.value,
    }


def _state_decision_payload(state: DecisionState) -> dict[str, object]:
    return state.model_dump(mode="json")


def _proof_payload(
    *,
    observation_ref: str,
    policy_revision: str,
    decision_state: DecisionState,
    reason_codes: tuple[str, ...],
    supporting_fact_refs: tuple[str, ...],
    conflicting_fact_refs: tuple[str, ...],
    coverage_ref: str,
    evidence_digest: str,
) -> dict[str, object]:
    return {
        "observation_ref": observation_ref,
        "policy_revision": policy_revision,
        "decision_state": _state_proof_payload(decision_state),
        "reason_codes": list(reason_codes),
        "supporting_fact_refs": list(supporting_fact_refs),
        "conflicting_fact_refs": list(conflicting_fact_refs),
        "coverage_ref": coverage_ref,
        "evidence_digest": evidence_digest,
    }


def derive_decision_proof_digest(
    *,
    observation_ref: str,
    policy_revision: str,
    decision_state: DecisionState,
    reason_codes: tuple[str, ...],
    supporting_fact_refs: tuple[str, ...],
    conflicting_fact_refs: tuple[str, ...],
    coverage_ref: str,
    evidence_digest: str,
) -> str:
    return _domain_digest(
        _PROOF_DOMAIN,
        _proof_payload(
            observation_ref=observation_ref,
            policy_revision=policy_revision,
            decision_state=decision_state,
            reason_codes=reason_codes,
            supporting_fact_refs=supporting_fact_refs,
            conflicting_fact_refs=conflicting_fact_refs,
            coverage_ref=coverage_ref,
            evidence_digest=evidence_digest,
        ),
    )


def derive_decision_ref(
    *,
    observation_ref: str,
    policy_revision: str,
    decision_state: DecisionState,
    proof_digest: str,
) -> str:
    digest = _domain_digest(
        _DECISION_DOMAIN,
        {
            "observation_ref": observation_ref,
            "policy_revision": policy_revision,
            "decision_state": _state_decision_payload(decision_state),
            "proof_digest": proof_digest,
        },
    )
    return f"decision-{digest}"


class ShadowClassificationDecisionV1(_ClosedDecisionModel):
    schema_revision: Literal["classification-decision-core-v1"] = (
        CLASSIFICATION_DECISION_SCHEMA_REVISION
    )
    canonicalization_revision: Literal["canonical-ijson-v1"] = (
        DECISION_CANONICALIZATION_REVISION
    )
    decision_ref: DecisionRef
    observation_ref: ObservationRef
    policy_revision: Code
    decision_state: DecisionState
    reason_codes: tuple[Code, ...] = Field(min_length=1, max_length=64)
    supporting_fact_refs: tuple[FactRef, ...] = Field(default=(), max_length=4096)
    conflicting_fact_refs: tuple[FactRef, ...] = Field(default=(), max_length=4096)
    coverage_ref: CoverageRef
    evidence_digest: LowerHexDigest
    proof_digest: LowerHexDigest
    production_wired: Literal[False] = False

    @model_validator(mode="after")
    def _closed_decision(self) -> ShadowClassificationDecisionV1:
        if self.reason_codes != tuple(sorted(self.reason_codes)) or len(
            self.reason_codes
        ) != len(set(self.reason_codes)):
            raise ValueError("reason_codes_must_be_sorted_unique")
        for name, refs in (
            ("supporting_fact_refs", self.supporting_fact_refs),
            ("conflicting_fact_refs", self.conflicting_fact_refs),
        ):
            if refs != tuple(sorted(refs)) or len(refs) != len(set(refs)):
                raise ValueError(f"{name}_must_be_sorted_unique")
        if set(self.supporting_fact_refs) & set(self.conflicting_fact_refs):
            raise ValueError("supporting_and_conflicting_facts_overlap")

        expected_proof = derive_decision_proof_digest(
            observation_ref=self.observation_ref,
            policy_revision=self.policy_revision,
            decision_state=self.decision_state,
            reason_codes=self.reason_codes,
            supporting_fact_refs=self.supporting_fact_refs,
            conflicting_fact_refs=self.conflicting_fact_refs,
            coverage_ref=self.coverage_ref,
            evidence_digest=self.evidence_digest,
        )
        if self.proof_digest != expected_proof:
            raise ValueError("decision_proof_digest_mismatch")
        expected_ref = derive_decision_ref(
            observation_ref=self.observation_ref,
            policy_revision=self.policy_revision,
            decision_state=self.decision_state,
            proof_digest=self.proof_digest,
        )
        if self.decision_ref != expected_ref:
            raise ValueError("decision_ref_mismatch")
        return self


def issue_shadow_decision(
    *,
    observation_ref: str,
    policy_revision: str,
    decision_state: DecisionState,
    reason_codes: Iterable[str],
    coverage_ref: str,
    evidence_digest: str,
    supporting_fact_refs: Iterable[str] = (),
    conflicting_fact_refs: Iterable[str] = (),
) -> ShadowClassificationDecisionV1:
    validated_state = DecisionState.model_validate(decision_state)
    canonical_reasons = tuple(sorted(reason_codes))
    canonical_supporting = tuple(sorted(supporting_fact_refs))
    canonical_conflicting = tuple(sorted(conflicting_fact_refs))
    proof_digest = derive_decision_proof_digest(
        observation_ref=observation_ref,
        policy_revision=policy_revision,
        decision_state=validated_state,
        reason_codes=canonical_reasons,
        supporting_fact_refs=canonical_supporting,
        conflicting_fact_refs=canonical_conflicting,
        coverage_ref=coverage_ref,
        evidence_digest=evidence_digest,
    )
    decision_ref = derive_decision_ref(
        observation_ref=observation_ref,
        policy_revision=policy_revision,
        decision_state=validated_state,
        proof_digest=proof_digest,
    )
    return ShadowClassificationDecisionV1(
        decision_ref=decision_ref,
        observation_ref=observation_ref,
        policy_revision=policy_revision,
        decision_state=validated_state,
        reason_codes=canonical_reasons,
        supporting_fact_refs=canonical_supporting,
        conflicting_fact_refs=canonical_conflicting,
        coverage_ref=coverage_ref,
        evidence_digest=evidence_digest,
        proof_digest=proof_digest,
    )


def _decision_set_digest(
    *,
    report_ref: str,
    report_revision_sha256: str,
    policy_revision: str,
    decisions: tuple[ShadowClassificationDecisionV1, ...],
    reconciliation: DecisionReconciliation,
) -> str:
    return _domain_digest(
        _SET_DOMAIN,
        {
            "report_ref": report_ref,
            "report_revision_sha256": report_revision_sha256,
            "policy_revision": policy_revision,
            "decision_refs": [item.decision_ref for item in decisions],
            "reconciliation": reconciliation.model_dump(mode="json"),
        },
    )


class DecisionReconciliationEnvelopeV1(_ClosedDecisionModel):
    schema_revision: Literal["decision-reconciliation-envelope-v1"] = (
        DECISION_RECONCILIATION_SCHEMA_REVISION
    )
    canonicalization_revision: Literal["canonical-ijson-v1"] = (
        DECISION_CANONICALIZATION_REVISION
    )
    report_ref: ReportRef
    report_revision_sha256: LowerHexDigest
    policy_revision: Code
    decisions: tuple[ShadowClassificationDecisionV1, ...] = Field(
        max_length=MAX_SHADOW_DECISIONS
    )
    reconciliation: DecisionReconciliation
    decision_set_digest: LowerHexDigest
    production_wired: Literal[False] = False

    @model_validator(mode="after")
    def _closed_reconciliation(self) -> DecisionReconciliationEnvelopeV1:
        observation_refs = tuple(item.observation_ref for item in self.decisions)
        if observation_refs != tuple(sorted(observation_refs)) or len(observation_refs) != len(
            set(observation_refs)
        ):
            raise ValueError("decisions_must_be_sorted_unique_by_observation")
        if any(item.policy_revision != self.policy_revision for item in self.decisions):
            raise ValueError("decision_policy_revision_mismatch")

        expected_reconciliation = DecisionReconciliation.from_states(
            item.decision_state for item in self.decisions
        )
        if self.reconciliation != expected_reconciliation:
            raise ValueError("decision_reconciliation_mismatch")
        expected_digest = _decision_set_digest(
            report_ref=self.report_ref,
            report_revision_sha256=self.report_revision_sha256,
            policy_revision=self.policy_revision,
            decisions=self.decisions,
            reconciliation=self.reconciliation,
        )
        if self.decision_set_digest != expected_digest:
            raise ValueError("decision_set_digest_mismatch")

        payload = self.model_dump(mode="json")
        if _contains_forbidden_field(payload):
            raise ValueError("forbidden_decision_field")
        if len(canonical_json_bytes(payload)) > MAX_DECISION_ENVELOPE_BYTES:
            raise ValueError("decision_envelope_too_large")
        return self


def build_decision_reconciliation_envelope(
    *,
    report_ref: str,
    report_revision_sha256: str,
    policy_revision: str,
    decisions: Iterable[ShadowClassificationDecisionV1],
) -> DecisionReconciliationEnvelopeV1:
    validated = tuple(ShadowClassificationDecisionV1.model_validate(item) for item in decisions)
    ordered = tuple(sorted(validated, key=lambda item: item.observation_ref))
    reconciliation = DecisionReconciliation.from_states(
        item.decision_state for item in ordered
    )
    decision_set_digest = _decision_set_digest(
        report_ref=report_ref,
        report_revision_sha256=report_revision_sha256,
        policy_revision=policy_revision,
        decisions=ordered,
        reconciliation=reconciliation,
    )
    return DecisionReconciliationEnvelopeV1(
        report_ref=report_ref,
        report_revision_sha256=report_revision_sha256,
        policy_revision=policy_revision,
        decisions=ordered,
        reconciliation=reconciliation,
        decision_set_digest=decision_set_digest,
    )


def decision_reconciliation_canonical_bytes(
    envelope: DecisionReconciliationEnvelopeV1,
) -> bytes:
    validated = DecisionReconciliationEnvelopeV1.model_validate(envelope)
    payload = validated.model_dump(mode="json")
    if _contains_forbidden_field(payload):
        raise ValueError("forbidden_decision_field")
    encoded = canonical_json_bytes(payload)
    if len(encoded) > MAX_DECISION_ENVELOPE_BYTES:
        raise ValueError("decision_envelope_too_large")
    return encoded


def decision_reconciliation_envelope_digest(
    envelope: DecisionReconciliationEnvelopeV1,
) -> str:
    return hashlib.sha256(
        _ENVELOPE_DOMAIN + decision_reconciliation_canonical_bytes(envelope)
    ).hexdigest()


__all__ = [
    "CLASSIFICATION_DECISION_SCHEMA_REVISION",
    "DECISION_AUTHORITY_INVENTORY",
    "DECISION_CANONICALIZATION_REVISION",
    "DECISION_RECONCILIATION_SCHEMA_REVISION",
    "FORBIDDEN_DECISION_FIELD_NAMES",
    "MAX_DECISION_ENVELOPE_BYTES",
    "MAX_SHADOW_DECISIONS",
    "DecisionAuthorityFacet",
    "DecisionAuthorityInventoryItem",
    "DecisionReconciliationEnvelopeV1",
    "ShadowClassificationDecisionV1",
    "build_decision_reconciliation_envelope",
    "decision_reconciliation_canonical_bytes",
    "decision_reconciliation_envelope_digest",
    "derive_decision_proof_digest",
    "derive_decision_ref",
    "issue_shadow_decision",
]
