"""Closed, shadow-only decision state and reconciliation contracts.

This module implements the PF-STATE preflight artifact from the PCAA design.  It is deliberately
not imported by report finalization, storage models, detectors, or renderers yet: introducing this
contract must not change production finding membership or presentation before the remaining
preflight gates pass.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from copy import deepcopy
from enum import Enum
from typing import Annotated, Any, Literal, TypeAlias, TypeVar, cast

from pydantic import BaseModel, ConfigDict, Field, model_validator

DECISION_STATE_SCHEMA_REVISION = "decision-state-v1"
MAX_IJSON_INTEGER = (1 << 53) - 1

_ClosedContractT = TypeVar("_ClosedContractT", bound="_ClosedContractModel")


class _ClosedContractModel(BaseModel):
    """Frozen Pydantic model whose copy path cannot bypass contract validation."""

    model_config = ConfigDict(
        extra="forbid",
        frozen=True,
        revalidate_instances="always",
    )

    def model_copy(
        self: _ClosedContractT,
        *,
        update: Mapping[str, Any] | None = None,
        deep: bool = False,
    ) -> _ClosedContractT:
        data = self.model_dump(mode="python", round_trip=True)
        if deep:
            data = deepcopy(data)
        if update:
            data.update(update)
        return cast(_ClosedContractT, type(self).model_validate(data))


class ObservationValidity(str, Enum):
    """Whether an observation itself passed structural validation."""

    VALID = "valid"
    INVALID = "invalid"


class DecisionDisposition(str, Enum):
    """Security truth state, independent from membership and review priority."""

    CONFIRMED = "confirmed"
    NEEDS_REVIEW = "needs_review"
    PROVEN_PUBLIC = "proven_public"
    NOT_APPLICABLE = "not_applicable"


class DecisionMembership(str, Enum):
    """Exactly one accounting bucket occupied by an observed candidate."""

    CANONICAL_FINDING = "canonical_finding"
    SUPPRESSION_LEDGER = "suppression_ledger"
    REFERENCE_INVENTORY = "reference_inventory"
    INVALID_INVENTORY = "invalid_inventory"


class DecisionTriage(str, Enum):
    """Review priority, which cannot change finding truth or membership."""

    PRIMARY = "primary"
    DEMOTED = "demoted"
    REFERENCE_ONLY = "reference_only"
    NOT_APPLICABLE = "not_applicable"


DecisionStateKey: TypeAlias = tuple[
    ObservationValidity,
    DecisionDisposition,
    DecisionMembership,
    DecisionTriage,
]

# This ordered tuple is the executable PCAA transition table.  Keep the order stable so schema
# fixtures and handoffs can compare it without depending on set iteration order.
ALLOWED_DECISION_STATE_KEYS: tuple[DecisionStateKey, ...] = (
    (
        ObservationValidity.VALID,
        DecisionDisposition.CONFIRMED,
        DecisionMembership.CANONICAL_FINDING,
        DecisionTriage.PRIMARY,
    ),
    (
        ObservationValidity.VALID,
        DecisionDisposition.NEEDS_REVIEW,
        DecisionMembership.CANONICAL_FINDING,
        DecisionTriage.PRIMARY,
    ),
    (
        ObservationValidity.VALID,
        DecisionDisposition.NEEDS_REVIEW,
        DecisionMembership.CANONICAL_FINDING,
        DecisionTriage.DEMOTED,
    ),
    (
        ObservationValidity.VALID,
        DecisionDisposition.PROVEN_PUBLIC,
        DecisionMembership.SUPPRESSION_LEDGER,
        DecisionTriage.NOT_APPLICABLE,
    ),
    (
        ObservationValidity.VALID,
        DecisionDisposition.NOT_APPLICABLE,
        DecisionMembership.REFERENCE_INVENTORY,
        DecisionTriage.REFERENCE_ONLY,
    ),
    (
        ObservationValidity.INVALID,
        DecisionDisposition.NOT_APPLICABLE,
        DecisionMembership.INVALID_INVENTORY,
        DecisionTriage.NOT_APPLICABLE,
    ),
)
_ALLOWED_DECISION_STATE_KEYS = frozenset(ALLOWED_DECISION_STATE_KEYS)


def decision_state_key(state: DecisionState) -> DecisionStateKey:
    """Return the closed transition-table key for one validated state."""

    return (
        state.observation_validity,
        state.disposition,
        state.membership,
        state.triage_state,
    )


class DecisionState(_ClosedContractModel):
    """One immutable, versioned row in the closed PF-STATE transition table."""

    version: Literal[1] = 1
    observation_validity: ObservationValidity
    disposition: DecisionDisposition
    membership: DecisionMembership
    triage_state: DecisionTriage

    @model_validator(mode="after")
    def _allowed_transition(self) -> DecisionState:
        if decision_state_key(self) not in _ALLOWED_DECISION_STATE_KEYS:
            raise ValueError("decision_state_combination_not_allowed")
        return self


IJsonCount = Annotated[int, Field(ge=0, le=MAX_IJSON_INTEGER, strict=True)]


class DecisionReconciliation(_ClosedContractModel):
    """Immutable count proof for membership, disposition, triage, and their cross-tab."""

    version: Literal[1] = 1

    observed_candidates: IJsonCount
    canonical_findings: IJsonCount
    proven_public_suppressions: IJsonCount
    reference_observations: IJsonCount
    invalid_observations: IJsonCount

    confirmed_findings: IJsonCount
    needs_review_findings: IJsonCount

    primary_findings: IJsonCount
    demoted_findings: IJsonCount

    confirmed_primary_findings: IJsonCount
    needs_review_primary_findings: IJsonCount
    needs_review_demoted_findings: IJsonCount

    @model_validator(mode="after")
    def _closed_partitions(self) -> DecisionReconciliation:
        membership_total = (
            self.canonical_findings
            + self.proven_public_suppressions
            + self.reference_observations
            + self.invalid_observations
        )
        if self.observed_candidates != membership_total:
            raise ValueError("observation_membership_partition_mismatch")

        if self.canonical_findings != self.confirmed_findings + self.needs_review_findings:
            raise ValueError("canonical_disposition_partition_mismatch")

        if self.canonical_findings != self.primary_findings + self.demoted_findings:
            raise ValueError("canonical_triage_partition_mismatch")

        cross_tab_is_consistent = (
            self.confirmed_findings == self.confirmed_primary_findings
            and self.needs_review_findings
            == self.needs_review_primary_findings + self.needs_review_demoted_findings
            and self.primary_findings
            == self.confirmed_primary_findings + self.needs_review_primary_findings
            and self.demoted_findings == self.needs_review_demoted_findings
        )
        if not cross_tab_is_consistent:
            raise ValueError("canonical_state_cross_tab_mismatch")

        return self

    @classmethod
    def from_states(cls, states: Iterable[DecisionState]) -> DecisionReconciliation:
        """Build and validate exact counts from validated state rows."""

        observed_candidates = 0
        canonical_findings = 0
        proven_public_suppressions = 0
        reference_observations = 0
        invalid_observations = 0
        confirmed_findings = 0
        needs_review_findings = 0
        primary_findings = 0
        demoted_findings = 0
        confirmed_primary_findings = 0
        needs_review_primary_findings = 0
        needs_review_demoted_findings = 0

        for state in states:
            observed_candidates += 1
            if state.membership is DecisionMembership.CANONICAL_FINDING:
                canonical_findings += 1
                if state.disposition is DecisionDisposition.CONFIRMED:
                    confirmed_findings += 1
                    confirmed_primary_findings += 1
                else:
                    needs_review_findings += 1
                    if state.triage_state is DecisionTriage.PRIMARY:
                        needs_review_primary_findings += 1
                    else:
                        needs_review_demoted_findings += 1

                if state.triage_state is DecisionTriage.PRIMARY:
                    primary_findings += 1
                else:
                    demoted_findings += 1
            elif state.membership is DecisionMembership.SUPPRESSION_LEDGER:
                proven_public_suppressions += 1
            elif state.membership is DecisionMembership.REFERENCE_INVENTORY:
                reference_observations += 1
            else:
                invalid_observations += 1

        return cls(
            observed_candidates=observed_candidates,
            canonical_findings=canonical_findings,
            proven_public_suppressions=proven_public_suppressions,
            reference_observations=reference_observations,
            invalid_observations=invalid_observations,
            confirmed_findings=confirmed_findings,
            needs_review_findings=needs_review_findings,
            primary_findings=primary_findings,
            demoted_findings=demoted_findings,
            confirmed_primary_findings=confirmed_primary_findings,
            needs_review_primary_findings=needs_review_primary_findings,
            needs_review_demoted_findings=needs_review_demoted_findings,
        )


__all__ = [
    "ALLOWED_DECISION_STATE_KEYS",
    "DECISION_STATE_SCHEMA_REVISION",
    "MAX_IJSON_INTEGER",
    "DecisionDisposition",
    "DecisionMembership",
    "DecisionReconciliation",
    "DecisionState",
    "DecisionStateKey",
    "DecisionTriage",
    "ObservationValidity",
    "decision_state_key",
]
