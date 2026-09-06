"""WP-00A shadow classification decision and reconciliation conformance."""

from __future__ import annotations

import ast
import hashlib
import json
from itertools import product
from pathlib import Path

import pytest
from pydantic import ValidationError

import bundleInspector.core.classification_decision as decision_module
from bundleInspector.core.classification_decision import (
    CLASSIFICATION_DECISION_SCHEMA_REVISION,
    DECISION_AUTHORITY_INVENTORY,
    DECISION_RECONCILIATION_SCHEMA_REVISION,
    FORBIDDEN_DECISION_FIELD_NAMES,
    DecisionAuthorityFacet,
    DecisionReconciliationEnvelopeV1,
    ShadowClassificationDecisionV1,
    build_decision_reconciliation_envelope,
    decision_reconciliation_canonical_bytes,
    decision_reconciliation_envelope_digest,
    issue_shadow_decision,
)
from bundleInspector.core.decision_state import (
    ALLOWED_DECISION_STATE_KEYS,
    DecisionDisposition,
    DecisionMembership,
    DecisionReconciliation,
    DecisionState,
    DecisionTriage,
    ObservationValidity,
    decision_state_key,
)

REPO_ROOT = Path(__file__).resolve().parents[2]
POLICY_REVISION = "wp00a-policy-v1"


def _sha256(marker: str) -> str:
    return hashlib.sha256(marker.encode("utf-8")).hexdigest()


def _ref(namespace: str, marker: str) -> str:
    return f"{namespace}-{_sha256(marker)}"


def _state(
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


def _decision(
    index: int,
    *,
    key: tuple[
        ObservationValidity,
        DecisionDisposition,
        DecisionMembership,
        DecisionTriage,
    ] | None = None,
    policy_revision: str = POLICY_REVISION,
) -> ShadowClassificationDecisionV1:
    state_key = key or ALLOWED_DECISION_STATE_KEYS[index % len(ALLOWED_DECISION_STATE_KEYS)]
    return issue_shadow_decision(
        observation_ref=_ref("observation", f"observation-{index}"),
        policy_revision=policy_revision,
        decision_state=_state(state_key),
        reason_codes=(f"reason-{index:03d}", "contract-evidence"),
        supporting_fact_refs=(
            _ref("fact", f"supporting-{index}-b"),
            _ref("fact", f"supporting-{index}-a"),
        ),
        conflicting_fact_refs=(_ref("fact", f"conflicting-{index}"),),
        coverage_ref=_ref("coverage", f"coverage-{index}"),
        evidence_digest=_sha256(f"evidence-{index}"),
    )


def _envelope(
    decisions: tuple[ShadowClassificationDecisionV1, ...] | None = None,
) -> DecisionReconciliationEnvelopeV1:
    records = (
        decisions
        if decisions is not None
        else tuple(
            _decision(index, key=key) for index, key in enumerate(ALLOWED_DECISION_STATE_KEYS)
        )
    )
    return build_decision_reconciliation_envelope(
        report_ref=_ref("report", "report-a"),
        report_revision_sha256=_sha256("report-revision-a"),
        policy_revision=POLICY_REVISION,
        decisions=records,
    )


def test_authority_inventory_is_typed_complete_and_shadow_only() -> None:
    assert {item.facet for item in DECISION_AUTHORITY_INVENTORY} == set(DecisionAuthorityFacet)
    assert len(DECISION_AUTHORITY_INVENTORY) == 4
    assert all(item.production_wired is False for item in DECISION_AUTHORITY_INVENTORY)

    for item in DECISION_AUTHORITY_INVENTORY:
        path = REPO_ROOT / "src" / Path(*item.module.split("."))
        source = path.with_suffix(".py").read_text(encoding="utf-8")
        assert item.symbol in source


def test_schema_is_closed_versioned_and_explicitly_not_production_wired() -> None:
    decision_schema = ShadowClassificationDecisionV1.model_json_schema()
    envelope_schema = DecisionReconciliationEnvelopeV1.model_json_schema()

    assert decision_schema["additionalProperties"] is False
    assert envelope_schema["additionalProperties"] is False
    assert decision_schema["properties"]["schema_revision"]["const"] == (
        CLASSIFICATION_DECISION_SCHEMA_REVISION
    )
    assert envelope_schema["properties"]["schema_revision"]["const"] == (
        DECISION_RECONCILIATION_SCHEMA_REVISION
    )
    assert decision_schema["properties"]["production_wired"]["const"] is False
    assert envelope_schema["properties"]["production_wired"]["const"] is False


def test_all_six_preflight_rows_issue_without_reimplementing_transition_table() -> None:
    records = tuple(_decision(index, key=key) for index, key in enumerate(ALLOWED_DECISION_STATE_KEYS))

    assert tuple(decision_state_key(item.decision_state) for item in records) == (
        ALLOWED_DECISION_STATE_KEYS
    )
    assert len({item.observation_ref for item in records}) == 6
    assert all(item.production_wired is False for item in records)


def test_all_128_preflight_combinations_stay_closed_at_issue_boundary() -> None:
    allowed = set(ALLOWED_DECISION_STATE_KEYS)
    accepted = 0
    rejected = 0
    for index, key in enumerate(
        product(
            ObservationValidity,
            DecisionDisposition,
            DecisionMembership,
            DecisionTriage,
        )
    ):
        validity, disposition, membership, triage = key
        state = DecisionState.model_construct(
            observation_validity=validity,
            disposition=disposition,
            membership=membership,
            triage_state=triage,
        )
        kwargs = {
            "observation_ref": _ref("observation", f"combination-{index}"),
            "policy_revision": POLICY_REVISION,
            "decision_state": state,
            "reason_codes": ("combination-contract",),
            "coverage_ref": _ref("coverage", f"combination-{index}"),
            "evidence_digest": _sha256(f"combination-{index}"),
        }
        if key in allowed:
            assert decision_state_key(issue_shadow_decision(**kwargs).decision_state) == key
            accepted += 1
        else:
            with pytest.raises(ValidationError, match="decision_state_combination_not_allowed"):
                issue_shadow_decision(**kwargs)
            rejected += 1

    assert accepted == 6
    assert rejected == 122


def test_triage_change_preserves_membership_and_proof_but_changes_decision_identity() -> None:
    primary_state = DecisionState(
        observation_validity=ObservationValidity.VALID,
        disposition=DecisionDisposition.NEEDS_REVIEW,
        membership=DecisionMembership.CANONICAL_FINDING,
        triage_state=DecisionTriage.PRIMARY,
    )
    demoted_state = primary_state.model_copy(update={"triage_state": DecisionTriage.DEMOTED})
    kwargs = {
        "observation_ref": _ref("observation", "triage-invariant"),
        "policy_revision": POLICY_REVISION,
        "reason_codes": ("bounded-evidence",),
        "coverage_ref": _ref("coverage", "triage-invariant"),
        "evidence_digest": _sha256("triage-invariant"),
    }

    primary = issue_shadow_decision(decision_state=primary_state, **kwargs)
    demoted = issue_shadow_decision(decision_state=demoted_state, **kwargs)

    assert primary.decision_state.membership is demoted.decision_state.membership
    assert primary.proof_digest == demoted.proof_digest
    assert primary.decision_ref != demoted.decision_ref


def test_issue_canonicalizes_reason_and_fact_order() -> None:
    first = _decision(0)
    second = issue_shadow_decision(
        observation_ref=first.observation_ref,
        policy_revision=first.policy_revision,
        decision_state=first.decision_state,
        reason_codes=tuple(reversed(first.reason_codes)),
        supporting_fact_refs=tuple(reversed(first.supporting_fact_refs)),
        conflicting_fact_refs=tuple(reversed(first.conflicting_fact_refs)),
        coverage_ref=first.coverage_ref,
        evidence_digest=first.evidence_digest,
    )

    assert second == first


@pytest.mark.parametrize(
    ("mutation", "error"),
    [
        ("proof", "decision_proof_digest_mismatch"),
        ("decision-ref", "decision_ref_mismatch"),
        ("reason-order", "reason_codes_must_be_sorted_unique"),
        ("support-overlap", "supporting_and_conflicting_facts_overlap"),
        ("extra", "extra_forbidden"),
    ],
)
def test_decision_dto_mutations_fail_closed(mutation: str, error: str) -> None:
    payload = _decision(0).model_dump(mode="json")
    if mutation == "proof":
        payload["proof_digest"] = "0" * 64
    elif mutation == "decision-ref":
        payload["decision_ref"] = f"decision-{'0' * 64}"
    elif mutation == "reason-order":
        payload["reason_codes"] = list(reversed(payload["reason_codes"]))
    elif mutation == "support-overlap":
        payload["conflicting_fact_refs"] = [payload["supporting_fact_refs"][0]]
    else:
        payload["raw_secret"] = "must-not-materialize"

    with pytest.raises(ValidationError, match=error):
        ShadowClassificationDecisionV1.model_validate(payload)


def test_duplicate_reason_codes_are_not_silently_collapsed() -> None:
    with pytest.raises(ValidationError, match="reason_codes_must_be_sorted_unique"):
        issue_shadow_decision(
            observation_ref=_ref("observation", "duplicate-reason"),
            policy_revision=POLICY_REVISION,
            decision_state=_state(ALLOWED_DECISION_STATE_KEYS[0]),
            reason_codes=("duplicate", "duplicate"),
            coverage_ref=_ref("coverage", "duplicate-reason"),
            evidence_digest=_sha256("duplicate-reason"),
        )


def test_envelope_is_order_invariant_reconciled_and_byte_deterministic() -> None:
    records = tuple(_decision(index, key=key) for index, key in enumerate(ALLOWED_DECISION_STATE_KEYS))
    forward = _envelope(records)
    reverse = _envelope(tuple(reversed(records)))
    encoded = decision_reconciliation_canonical_bytes(forward)

    assert forward == reverse
    assert encoded == decision_reconciliation_canonical_bytes(reverse)
    assert decision_reconciliation_envelope_digest(forward) == (
        decision_reconciliation_envelope_digest(reverse)
    )
    assert DecisionReconciliationEnvelopeV1.model_validate_json(encoded) == forward
    assert forward.reconciliation.model_dump(mode="json") == {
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


def test_empty_envelope_is_a_valid_zero_partition() -> None:
    envelope = _envelope(())

    assert envelope.decisions == ()
    assert envelope.reconciliation == DecisionReconciliation.from_states(())
    assert json.loads(decision_reconciliation_canonical_bytes(envelope))["production_wired"] is False


def test_direct_envelope_rejects_unsorted_and_duplicate_observations() -> None:
    envelope = _envelope()
    payload = envelope.model_dump(mode="json")
    payload["decisions"] = list(reversed(payload["decisions"]))
    with pytest.raises(ValidationError, match="decisions_must_be_sorted_unique_by_observation"):
        DecisionReconciliationEnvelopeV1.model_validate(payload)

    payload = envelope.model_dump(mode="json")
    payload["decisions"].insert(1, payload["decisions"][0])
    with pytest.raises(ValidationError, match="decisions_must_be_sorted_unique_by_observation"):
        DecisionReconciliationEnvelopeV1.model_validate(payload)


def test_envelope_rejects_policy_reconciliation_and_digest_drift() -> None:
    envelope = _envelope()
    foreign = _decision(99, policy_revision="foreign-policy-v1")
    decisions = tuple(sorted((*envelope.decisions[:-1], foreign), key=lambda item: item.observation_ref))
    reconciliation = DecisionReconciliation.from_states(item.decision_state for item in decisions)
    payload = envelope.model_dump(mode="json")
    payload["decisions"] = [item.model_dump(mode="json") for item in decisions]
    payload["reconciliation"] = reconciliation.model_dump(mode="json")
    with pytest.raises(ValidationError, match="decision_policy_revision_mismatch"):
        DecisionReconciliationEnvelopeV1.model_validate(payload)

    payload = envelope.model_dump(mode="json")
    payload["reconciliation"] = DecisionReconciliation.from_states(
        item.decision_state for item in envelope.decisions[:-1]
    ).model_dump(mode="json")
    with pytest.raises(ValidationError, match="decision_reconciliation_mismatch"):
        DecisionReconciliationEnvelopeV1.model_validate(payload)

    payload = envelope.model_dump(mode="json")
    payload["decision_set_digest"] = "0" * 64
    with pytest.raises(ValidationError, match="decision_set_digest_mismatch"):
        DecisionReconciliationEnvelopeV1.model_validate(payload)


def test_envelope_copy_and_canonical_boundary_revalidate_forged_instances() -> None:
    envelope = _envelope()
    with pytest.raises(ValidationError, match="decision_set_digest_mismatch"):
        envelope.model_copy(update={"decision_set_digest": "0" * 64})

    forged = DecisionReconciliationEnvelopeV1.model_construct(
        **{
            **envelope.model_dump(mode="python"),
            "decision_set_digest": "0" * 64,
        }
    )
    with pytest.raises(ValidationError, match="decision_set_digest_mismatch"):
        decision_reconciliation_canonical_bytes(forged)


def test_envelope_byte_limit_fails_closed(monkeypatch: pytest.MonkeyPatch) -> None:
    payload = _envelope().model_dump(mode="json")
    monkeypatch.setattr(decision_module, "MAX_DECISION_ENVELOPE_BYTES", 1)

    with pytest.raises(ValidationError, match="decision_envelope_too_large"):
        DecisionReconciliationEnvelopeV1.model_validate(payload)


def test_wire_is_exact_raw_free_and_has_only_the_closed_activation_consumer() -> None:
    encoded = decision_reconciliation_canonical_bytes(_envelope())
    assert not any(name.encode() in encoded for name in FORBIDDEN_DECISION_FIELD_NAMES)

    module_path = REPO_ROOT / "src" / "bundleInspector" / "core" / "classification_decision.py"
    source = module_path.read_text(encoding="utf-8")
    tree = ast.parse(source)
    imported_roots = {
        alias.name.split(".", 1)[0]
        for node in ast.walk(tree)
        if isinstance(node, (ast.Import, ast.ImportFrom))
        for alias in node.names
    }
    assert not imported_roots & {"aiofiles", "httpx", "os", "pathlib", "requests", "sqlite3"}

    consumers = []
    package_root = REPO_ROOT / "src" / "bundleInspector"
    for path in package_root.rglob("*.py"):
        if path == module_path:
            continue
        if "classification_decision" in path.read_text(encoding="utf-8"):
            consumers.append(path.relative_to(package_root).as_posix())
    assert sorted(consumers) == [
        "core/canonical_decision_adapter_dual_run.py",
        "core/flag_proof_shadow.py",
        "core/secret_identity_redaction_shadow.py",
        "core/secret_proof_shadow.py",
        "core/secret_shadow_dual_write.py",
        "core/secret_suppression_canary.py",
    ]
