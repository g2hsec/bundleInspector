from __future__ import annotations

from itertools import product

import pytest
from pydantic import ValidationError

from bundleInspector.core.decision_state import (
    ALLOWED_DECISION_STATE_KEYS,
    MAX_IJSON_INTEGER,
    DecisionDisposition,
    DecisionMembership,
    DecisionReconciliation,
    DecisionState,
    DecisionTriage,
    ObservationValidity,
    decision_state_key,
)


def _state_from_key(
    key: tuple[
        ObservationValidity,
        DecisionDisposition,
        DecisionMembership,
        DecisionTriage,
    ],
) -> DecisionState:
    validity, disposition, membership, triage = key
    return DecisionState(
        observation_validity=validity,
        disposition=disposition,
        membership=membership,
        triage_state=triage,
    )


def _zero_reconciliation_payload() -> dict[str, object]:
    return {
        "observed_candidates": 0,
        "canonical_findings": 0,
        "proven_public_suppressions": 0,
        "reference_observations": 0,
        "invalid_observations": 0,
        "confirmed_findings": 0,
        "needs_review_findings": 0,
        "primary_findings": 0,
        "demoted_findings": 0,
        "confirmed_primary_findings": 0,
        "needs_review_primary_findings": 0,
        "needs_review_demoted_findings": 0,
    }


def _one_demoted_review_payload() -> dict[str, object]:
    payload = _zero_reconciliation_payload()
    payload.update(
        {
            "observed_candidates": 1,
            "canonical_findings": 1,
            "needs_review_findings": 1,
            "demoted_findings": 1,
            "needs_review_demoted_findings": 1,
        }
    )
    return payload


def test_transition_table_accepts_exactly_six_rows() -> None:
    assert len(ALLOWED_DECISION_STATE_KEYS) == 6
    assert len(set(ALLOWED_DECISION_STATE_KEYS)) == 6

    for key in ALLOWED_DECISION_STATE_KEYS:
        assert decision_state_key(_state_from_key(key)) == key


def test_all_128_state_combinations_are_exhaustively_closed() -> None:
    allowed = set(ALLOWED_DECISION_STATE_KEYS)
    accepted = 0
    rejected = 0

    for key in product(
        ObservationValidity,
        DecisionDisposition,
        DecisionMembership,
        DecisionTriage,
    ):
        if key in allowed:
            assert decision_state_key(_state_from_key(key)) == key
            accepted += 1
        else:
            with pytest.raises(ValidationError, match="decision_state_combination_not_allowed"):
                _state_from_key(key)
            rejected += 1

    assert accepted == 6
    assert rejected == 122


def test_invalid_source_binding_secret_has_a_retainable_state() -> None:
    retained = DecisionState(
        observation_validity=ObservationValidity.VALID,
        disposition=DecisionDisposition.NEEDS_REVIEW,
        membership=DecisionMembership.CANONICAL_FINDING,
        triage_state=DecisionTriage.PRIMARY,
    )

    assert decision_state_key(retained) in ALLOWED_DECISION_STATE_KEYS
    assert retained.membership is DecisionMembership.CANONICAL_FINDING


def test_demoting_review_priority_cannot_change_truth_or_membership() -> None:
    primary = DecisionState(
        observation_validity=ObservationValidity.VALID,
        disposition=DecisionDisposition.NEEDS_REVIEW,
        membership=DecisionMembership.CANONICAL_FINDING,
        triage_state=DecisionTriage.PRIMARY,
    )
    demoted = primary.model_copy(update={"triage_state": DecisionTriage.DEMOTED})

    assert demoted.disposition is primary.disposition
    assert demoted.membership is primary.membership
    assert decision_state_key(demoted) in ALLOWED_DECISION_STATE_KEYS


def test_frozen_copy_cannot_bypass_transition_validation() -> None:
    confirmed = DecisionState(
        observation_validity=ObservationValidity.VALID,
        disposition=DecisionDisposition.CONFIRMED,
        membership=DecisionMembership.CANONICAL_FINDING,
        triage_state=DecisionTriage.PRIMARY,
    )

    with pytest.raises(ValidationError, match="decision_state_combination_not_allowed"):
        confirmed.model_copy(update={"triage_state": DecisionTriage.DEMOTED})


def test_validated_copy_preserves_state_for_empty_and_deep_paths() -> None:
    state = _state_from_key(ALLOWED_DECISION_STATE_KEYS[0])

    assert state.model_copy() == state
    assert state.model_copy(deep=True) == state


def test_constructed_state_instance_is_revalidated_at_the_contract_boundary() -> None:
    forged = DecisionState.model_construct(
        observation_validity=ObservationValidity.VALID,
        disposition=DecisionDisposition.CONFIRMED,
        membership=DecisionMembership.CANONICAL_FINDING,
        triage_state=DecisionTriage.DEMOTED,
    )

    with pytest.raises(ValidationError, match="decision_state_combination_not_allowed"):
        DecisionState.model_validate(forged)


def test_state_schema_is_closed_and_round_trips_enum_values() -> None:
    state = _state_from_key(ALLOWED_DECISION_STATE_KEYS[0])
    schema = DecisionState.model_json_schema()

    assert schema["additionalProperties"] is False
    assert schema["properties"]["version"]["const"] == 1
    assert set(schema["$defs"]["ObservationValidity"]["enum"]) == {
        "valid",
        "invalid",
    }
    assert set(schema["$defs"]["DecisionDisposition"]["enum"]) == {
        "confirmed",
        "needs_review",
        "proven_public",
        "not_applicable",
    }
    assert set(schema["$defs"]["DecisionMembership"]["enum"]) == {
        "canonical_finding",
        "suppression_ledger",
        "reference_inventory",
        "invalid_inventory",
    }
    assert set(schema["$defs"]["DecisionTriage"]["enum"]) == {
        "primary",
        "demoted",
        "reference_only",
        "not_applicable",
    }
    assert DecisionState.model_validate_json(state.model_dump_json()) == state


def test_state_rejects_unknown_fields() -> None:
    payload = _state_from_key(ALLOWED_DECISION_STATE_KEYS[0]).model_dump(mode="json")
    payload["legacy_verdict"] = "confirmed_credential"

    with pytest.raises(ValidationError, match="extra_forbidden"):
        DecisionState.model_validate(payload)


def test_reconciliation_from_transition_rows_is_exact_and_order_invariant() -> None:
    states = tuple(_state_from_key(key) for key in ALLOWED_DECISION_STATE_KEYS)

    forward = DecisionReconciliation.from_states(states)
    reverse = DecisionReconciliation.from_states(reversed(states))

    assert forward == reverse
    assert forward.model_dump() == {
        "version": 1,
        "observed_candidates": 6,
        "canonical_findings": 3,
        "proven_public_suppressions": 1,
        "reference_observations": 1,
        "invalid_observations": 1,
        "confirmed_findings": 1,
        "needs_review_findings": 2,
        "primary_findings": 2,
        "demoted_findings": 1,
        "confirmed_primary_findings": 1,
        "needs_review_primary_findings": 1,
        "needs_review_demoted_findings": 1,
    }


@pytest.mark.parametrize(
    ("field", "value", "reason"),
    (
        ("observed_candidates", 2, "observation_membership_partition_mismatch"),
        ("confirmed_findings", 1, "canonical_disposition_partition_mismatch"),
        ("primary_findings", 1, "canonical_triage_partition_mismatch"),
        ("needs_review_demoted_findings", 0, "canonical_state_cross_tab_mismatch"),
    ),
)
def test_reconciliation_rejects_every_partition_mismatch(
    field: str,
    value: int,
    reason: str,
) -> None:
    payload = _one_demoted_review_payload()
    payload[field] = value

    with pytest.raises(ValidationError, match=reason):
        DecisionReconciliation.model_validate(payload)


def test_reconciliation_copy_cannot_bypass_partition_validation() -> None:
    reconciliation = DecisionReconciliation.model_validate(_one_demoted_review_payload())

    with pytest.raises(ValidationError, match="observation_membership_partition_mismatch"):
        reconciliation.model_copy(update={"observed_candidates": 2})


@pytest.mark.parametrize("value", (True, 1.0, -1, MAX_IJSON_INTEGER + 1))
def test_reconciliation_counts_are_strict_bounded_ijson_integers(value: object) -> None:
    payload: dict[str, object] = _zero_reconciliation_payload()
    payload["observed_candidates"] = value

    with pytest.raises(ValidationError):
        DecisionReconciliation.model_validate(payload)


def test_zero_observations_form_a_valid_total_partition() -> None:
    reconciliation = DecisionReconciliation.from_states(())

    assert reconciliation == DecisionReconciliation.model_validate(_zero_reconciliation_payload())
