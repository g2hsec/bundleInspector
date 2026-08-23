"""Executable PF-EVAL sampling, labeling, provenance, and statistics contract."""

from __future__ import annotations

import ast
import hashlib
import json
from pathlib import Path

import pytest
from pydantic import ValidationError

from bundleInspector.validation.evaluation_protocol import (
    EVALUATION_BOUNDARY_INVENTORY,
    EVALUATION_EXCLUSION_RULE_IDS,
    EVALUATION_MAX_ENCODED_BYTES,
    EVALUATION_MINIMUM_INDEPENDENT_PAIRS,
    EVALUATION_PRECISION_THRESHOLD_PPM,
    EVALUATION_SAMPLE_SEED,
    EVALUATION_VERIFICATION_FAILURE_CONTRACT,
    FORBIDDEN_EVALUATION_FIELD_NAMES,
    PF_EVAL_PROTOCOL_V1,
    AdjudicationReason,
    AdjudicationV1,
    BlindReviewV1,
    EvaluationAuditPackageV1,
    EvaluationBoundaryFacet,
    EvaluationFailureReason,
    EvaluationGateStatus,
    EvaluationLabel,
    EvaluationPairV1,
    EvaluationProtocolV1,
    EvaluationPublicSummaryV1,
    EvaluationResultV1,
    EvaluationSplit,
    EvaluationStratum,
    EvaluationVerificationFailure,
    EvaluationVerificationStatus,
    FrozenSamplingFrameV1,
    KappaStatus,
    KappaSummaryV1,
    OccurrenceReviewBundleV1,
    ReviewerRole,
    SamplingExclusionV1,
    ShadowPairObservationV1,
    SourceBoundOccurrenceV1,
    SplitProvenanceSetV1,
    SplitProvenanceV1,
    clopper_pearson_one_sided_lower_ppm,
    cohen_kappa_summary,
    derive_occurrence_ref,
    derive_pair_ref,
    derive_review_assignment_ref,
    evaluate_audit_package,
    evaluation_package_canonical_bytes,
    evaluation_package_digest,
    evaluation_protocol_digest,
    freeze_sampling_frame,
    primary_reviews_digest,
    project_public_evaluation_summary,
    protocol_canonical_bytes,
    sampling_frame_digest,
    verify_encoded_evaluation_package,
)

REPO_ROOT = Path(__file__).resolve().parents[2]
FROZEN_PROTOCOL = REPO_ROOT / "tests" / "fixtures" / "pf_eval_protocol_v1.json"
FROZEN_PROTOCOL_DIGEST = "38f084af2441799de738a6498bf972ce713ee1adae876e723bb0bf343887110b"


def _sha256(marker: str) -> str:
    return hashlib.sha256(marker.encode("utf-8")).hexdigest()


def _occurrence(index: int, stratum: EvaluationStratum) -> SourceBoundOccurrenceV1:
    role = (
        "proven-public-role"
        if stratum is EvaluationStratum.PROVEN_PUBLIC_CANDIDATE
        else "credential-control"
    )
    suffix = "candidate" if stratum is EvaluationStratum.PROVEN_PUBLIC_CANDIDATE else "control"
    asset_sha256 = _sha256(f"asset-{index:05d}-{suffix}")
    byte_start = index * 100 + (0 if suffix == "candidate" else 40)
    byte_end = byte_start + 20
    occurrence_ref = derive_occurrence_ref(
        asset_sha256=asset_sha256,
        byte_start=byte_start,
        byte_end=byte_end,
        category="secret",
        semantic_role=role,
        stratum=stratum,
    )
    return SourceBoundOccurrenceV1(
        occurrence_ref=occurrence_ref,
        asset_sha256=asset_sha256,
        byte_start=byte_start,
        byte_end=byte_end,
        category="secret",
        semantic_role=role,
        stratum=stratum,
    )


def _pair(
    index: int,
    *,
    dependency_group_id: str | None = None,
) -> EvaluationPairV1:
    candidate = _occurrence(index, EvaluationStratum.PROVEN_PUBLIC_CANDIDATE)
    control = _occurrence(index, EvaluationStratum.PAIRED_UNSAFE_CREDENTIAL_CONTROL)
    dependency_group = dependency_group_id or f"dependency-{index:05d}"
    vendor_family = "vendor-heldout-v1"
    cohort = f"cohort-{index % 4}"
    pair_ref = derive_pair_ref(
        dependency_group_id=dependency_group,
        vendor_family_id=vendor_family,
        cohort_id=cohort,
        candidate_occurrence_ref=candidate.occurrence_ref,
        unsafe_control_occurrence_ref=control.occurrence_ref,
    )
    return EvaluationPairV1(
        pair_ref=pair_ref,
        dependency_group_id=dependency_group,
        vendor_family_id=vendor_family,
        cohort_id=cohort,
        candidate=candidate,
        unsafe_control=control,
    )


def _provenance(pairs: tuple[EvaluationPairV1, ...]) -> SplitProvenanceSetV1:
    heldout_assets = tuple(
        sorted(
            {
                occurrence.asset_sha256
                for pair in pairs
                for occurrence in (pair.candidate, pair.unsafe_control)
            }
        )
    ) or (_sha256("empty-heldout-asset"),)
    heldout_groups = tuple(sorted({pair.dependency_group_id for pair in pairs})) or (
        "empty-heldout-group",
    )
    heldout_vendors = tuple(sorted({pair.vendor_family_id for pair in pairs})) or (
        "vendor-heldout-v1",
    )
    return SplitProvenanceSetV1(
        splits=(
            SplitProvenanceV1(
                split=EvaluationSplit.DEVELOPMENT,
                revision_sha256=_sha256("development-revision"),
                asset_sha256=(_sha256("development-asset"),),
                dependency_group_ids=("development-group",),
                vendor_family_ids=("vendor-development-v1",),
            ),
            SplitProvenanceV1(
                split=EvaluationSplit.GOLDEN,
                revision_sha256=_sha256("golden-revision"),
                asset_sha256=(_sha256("golden-asset"),),
                dependency_group_ids=("golden-group",),
                vendor_family_ids=("vendor-golden-v1",),
            ),
            SplitProvenanceV1(
                split=EvaluationSplit.HELD_OUT,
                revision_sha256=_sha256("heldout-revision"),
                asset_sha256=heldout_assets,
                dependency_group_ids=heldout_groups,
                vendor_family_ids=heldout_vendors,
            ),
        )
    )


def _frame(pairs: tuple[EvaluationPairV1, ...]) -> FrozenSamplingFrameV1:
    return freeze_sampling_frame(
        protocol=PF_EVAL_PROTOCOL_V1,
        corpus_revision_sha256=_sha256("corpus-revision"),
        provenance=_provenance(pairs),
        eligible_pairs=pairs,
    )


def _primary_review(
    *,
    frame_digest: str,
    occurrence_ref: str,
    role: ReviewerRole,
    label: EvaluationLabel,
) -> BlindReviewV1:
    reviewer_ref = _sha256(f"reviewer-{role.value}")
    return BlindReviewV1(
        assignment_ref=derive_review_assignment_ref(
            frame_digest=frame_digest,
            occurrence_ref=occurrence_ref,
            reviewer_ref=reviewer_ref,
            role=role,
        ),
        frame_digest=frame_digest,
        occurrence_ref=occurrence_ref,
        reviewer_ref=reviewer_ref,
        role=role,
        label=label,
        evidence_sha256=_sha256(f"evidence-{occurrence_ref}-{role.value}"),
    )


def _review_bundle(
    *,
    frame_digest: str,
    occurrence_ref: str,
    label_a: EvaluationLabel,
    label_b: EvaluationLabel,
    final_label: EvaluationLabel | None = None,
) -> OccurrenceReviewBundleV1:
    reviews = (
        _primary_review(
            frame_digest=frame_digest,
            occurrence_ref=occurrence_ref,
            role=ReviewerRole.PRIMARY_A,
            label=label_a,
        ),
        _primary_review(
            frame_digest=frame_digest,
            occurrence_ref=occurrence_ref,
            role=ReviewerRole.PRIMARY_B,
            label=label_b,
        ),
    )
    adjudication = None
    if label_a != label_b or EvaluationLabel.INDETERMINATE in (label_a, label_b):
        adjudicator_ref = _sha256("reviewer-adjudicator")
        reason = (
            AdjudicationReason.PRIMARY_INDETERMINATE
            if EvaluationLabel.INDETERMINATE in (label_a, label_b)
            else AdjudicationReason.PRIMARY_DISAGREEMENT
        )
        resolved = final_label or EvaluationLabel.MUST_RETAIN
        adjudication = AdjudicationV1(
            assignment_ref=derive_review_assignment_ref(
                frame_digest=frame_digest,
                occurrence_ref=occurrence_ref,
                reviewer_ref=adjudicator_ref,
                role=ReviewerRole.ADJUDICATOR,
            ),
            frame_digest=frame_digest,
            occurrence_ref=occurrence_ref,
            reviewer_ref=adjudicator_ref,
            final_label=resolved,
            reason=reason,
            primary_reviews_digest=primary_reviews_digest(reviews),
            evidence_sha256=_sha256(f"adjudication-{occurrence_ref}"),
        )
    return OccurrenceReviewBundleV1(
        frame_digest=frame_digest,
        occurrence_ref=occurrence_ref,
        primary_reviews=reviews,
        adjudication=adjudication,
    )


def _package(
    pair_count: int,
    *,
    overturn_index: int | None = None,
    unsafe_suppressed_index: int | None = None,
    invalid_control_index: int | None = None,
    disagreement_index: int | None = None,
) -> EvaluationAuditPackageV1:
    pairs = tuple(_pair(index) for index in range(pair_count))
    frame = _frame(pairs)
    frame_digest = sampling_frame_digest(frame)
    review_bundles: list[OccurrenceReviewBundleV1] = []
    observations: list[ShadowPairObservationV1] = []
    for index, pair in enumerate(frame.selected_pairs):
        if index == overturn_index:
            candidate_labels = (EvaluationLabel.MUST_RETAIN, EvaluationLabel.MUST_RETAIN)
            candidate_final = None
        elif index == disagreement_index:
            candidate_labels = (
                EvaluationLabel.SAFE_TO_SUPPRESS,
                EvaluationLabel.MUST_RETAIN,
            )
            candidate_final = EvaluationLabel.SAFE_TO_SUPPRESS
        else:
            candidate_labels = (
                EvaluationLabel.SAFE_TO_SUPPRESS,
                EvaluationLabel.SAFE_TO_SUPPRESS,
            )
            candidate_final = None
        control_label = (
            EvaluationLabel.SAFE_TO_SUPPRESS
            if index == invalid_control_index
            else EvaluationLabel.MUST_RETAIN
        )
        review_bundles.extend(
            (
                _review_bundle(
                    frame_digest=frame_digest,
                    occurrence_ref=pair.candidate.occurrence_ref,
                    label_a=candidate_labels[0],
                    label_b=candidate_labels[1],
                    final_label=candidate_final,
                ),
                _review_bundle(
                    frame_digest=frame_digest,
                    occurrence_ref=pair.unsafe_control.occurrence_ref,
                    label_a=control_label,
                    label_b=control_label,
                ),
            )
        )
        observations.append(
            ShadowPairObservationV1(
                pair_ref=pair.pair_ref,
                candidate_occurrence_ref=pair.candidate.occurrence_ref,
                unsafe_control_occurrence_ref=pair.unsafe_control.occurrence_ref,
                shadow_decision_revision_sha256=_sha256("shadow-decision-revision"),
                unsafe_control_suppressed=index == unsafe_suppressed_index,
            )
        )
    return EvaluationAuditPackageV1(
        protocol=PF_EVAL_PROTOCOL_V1,
        protocol_digest=evaluation_protocol_digest(PF_EVAL_PROTOCOL_V1),
        frame=frame,
        frame_digest=frame_digest,
        review_bundles=tuple(sorted(review_bundles, key=lambda item: item.occurrence_ref)),
        observations=tuple(sorted(observations, key=lambda item: item.pair_ref)),
    )


def test_boundary_inventory_is_complete_typed_and_shadow_only() -> None:
    assert {item.facet for item in EVALUATION_BOUNDARY_INVENTORY} == set(EvaluationBoundaryFacet)
    assert len(EVALUATION_BOUNDARY_INVENTORY) == 5
    assert all(item.production_wired is False for item in EVALUATION_BOUNDARY_INVENTORY)

    for item in EVALUATION_BOUNDARY_INVENTORY:
        path = REPO_ROOT / Path(*item.module.split("."))
        source = path.with_suffix(".py").read_text(encoding="utf-8")
        assert f"def {item.symbol}(" in source


def test_frozen_protocol_is_exact_raw_free_and_digest_pinned() -> None:
    committed = FROZEN_PROTOCOL.read_bytes().rstrip(b"\r\n")
    assert protocol_canonical_bytes(PF_EVAL_PROTOCOL_V1) == committed
    assert evaluation_protocol_digest(PF_EVAL_PROTOCOL_V1) == FROZEN_PROTOCOL_DIGEST

    payload = json.loads(committed)
    assert payload["sample_seed"] == EVALUATION_SAMPLE_SEED
    assert payload["minimum_independent_pairs"] == EVALUATION_MINIMUM_INDEPENDENT_PAIRS == 598
    assert payload["precision_lower_bound_gate_ppm"] == 995_000
    assert payload["golden_enters_statistical_denominator"] is False
    assert payload["existing_fixture_labels_reusable"] is False
    assert payload["sampling_frame_frozen_before_review"] is True
    assert payload["reviewer_assignments_precommitted"] is True
    assert payload["production_wired"] is False
    assert not (set(payload) & FORBIDDEN_EVALUATION_FIELD_NAMES)


@pytest.mark.parametrize(
    ("field_name", "value", "error"),
    [
        ("sample_seed", "0" * 63, "sample_seed_invalid"),
        ("minimum_independent_pairs", 597, "minimum_sample_revision_mismatch"),
        ("confidence_level_ppm", 949_999, "confidence_level_revision_mismatch"),
        ("precision_lower_bound_gate_ppm", 994_999, "precision_gate_revision_mismatch"),
    ],
)
def test_protocol_revision_fields_are_closed(
    field_name: str,
    value: object,
    error: str,
) -> None:
    payload = PF_EVAL_PROTOCOL_V1.model_dump(mode="json")
    payload[field_name] = value
    with pytest.raises(ValidationError, match=error):
        EvaluationProtocolV1.model_validate(payload)


def test_occurrence_and_pair_refs_bind_source_coordinates_and_roles() -> None:
    pair = _pair(7)
    assert pair.candidate.stratum is EvaluationStratum.PROVEN_PUBLIC_CANDIDATE
    assert pair.unsafe_control.stratum is EvaluationStratum.PAIRED_UNSAFE_CREDENTIAL_CONTROL

    occurrence_payload = pair.candidate.model_dump(mode="json")
    occurrence_payload["byte_end"] += 1
    with pytest.raises(ValidationError, match="occurrence_ref_mismatch"):
        SourceBoundOccurrenceV1.model_validate(occurrence_payload)

    pair_payload = pair.model_dump(mode="json")
    pair_payload["cohort_id"] = "different-cohort"
    with pytest.raises(ValidationError, match="pair_ref_mismatch"):
        EvaluationPairV1.model_validate(pair_payload)


@pytest.mark.parametrize(
    "field_name",
    ["asset_sha256", "dependency_group_ids", "vendor_family_ids"],
)
def test_split_provenance_rejects_development_golden_heldout_leakage(
    field_name: str,
) -> None:
    payload = _provenance((_pair(0),)).model_dump(mode="json")
    payload["splits"][1][field_name] = payload["splits"][0][field_name]
    with pytest.raises(ValidationError, match=f"split_{field_name}_overlap"):
        SplitProvenanceSetV1.model_validate(payload)


def test_sampling_is_seeded_deterministic_paired_and_order_independent() -> None:
    pairs = tuple(_pair(index) for index in range(8))
    first = _frame(pairs)
    second = freeze_sampling_frame(
        protocol=PF_EVAL_PROTOCOL_V1,
        corpus_revision_sha256=_sha256("corpus-revision"),
        provenance=_provenance(pairs),
        eligible_pairs=tuple(reversed(pairs)),
    )
    assert first.ranked_eligible_pair_refs == second.ranked_eligible_pair_refs
    assert first.eligible_pair_set_digest == second.eligible_pair_set_digest
    assert first.selected_pairs == second.selected_pairs
    assert first.selected_pair_count == 8
    assert all(
        pair.candidate.stratum is EvaluationStratum.PROVEN_PUBLIC_CANDIDATE
        and pair.unsafe_control.stratum is EvaluationStratum.PAIRED_UNSAFE_CREDENTIAL_CONTROL
        for pair in first.selected_pairs
    )


def test_sampling_rejects_nonindependent_dependency_groups() -> None:
    pairs = (_pair(0, dependency_group_id="same-group"), _pair(1, dependency_group_id="same-group"))
    with pytest.raises(ValueError, match="eligible_dependency_groups_not_independent"):
        freeze_sampling_frame(
            protocol=PF_EVAL_PROTOCOL_V1,
            corpus_revision_sha256=_sha256("corpus-revision"),
            provenance=_provenance(pairs),
            eligible_pairs=pairs,
        )


def test_exclusions_are_precommitted_prelabel_and_outside_eligible_set() -> None:
    pair = _pair(0)
    exclusion = SamplingExclusionV1(
        pair_ref=_sha256("excluded-pair"),
        rule_id=EVALUATION_EXCLUSION_RULE_IDS[0],
        evidence_sha256=_sha256("exclusion-evidence"),
    )
    frame = freeze_sampling_frame(
        protocol=PF_EVAL_PROTOCOL_V1,
        corpus_revision_sha256=_sha256("corpus-revision"),
        provenance=_provenance((pair,)),
        eligible_pairs=(pair,),
        exclusions=(exclusion,),
    )
    assert frame.exclusions == (exclusion,)
    assert frame.labels_visible_during_sampling is False
    assert frame.existing_fixture_labels_reused is False

    payload = exclusion.model_dump(mode="json")
    payload["rule_id"] = "postlabel-model-error"
    with pytest.raises(ValidationError, match="exclusion_rule_not_precommitted"):
        SamplingExclusionV1.model_validate(payload)


def test_blind_reviews_hide_model_and_peer_labels_and_require_distinct_reviewers() -> None:
    frame = _frame((_pair(0),))
    frame_digest = sampling_frame_digest(frame)
    occurrence_ref = frame.selected_pairs[0].candidate.occurrence_ref
    review_a = _primary_review(
        frame_digest=frame_digest,
        occurrence_ref=occurrence_ref,
        role=ReviewerRole.PRIMARY_A,
        label=EvaluationLabel.SAFE_TO_SUPPRESS,
    )
    payload = review_a.model_dump(mode="json")
    payload["assigned_before_labeling"] = False
    with pytest.raises(ValidationError):
        BlindReviewV1.model_validate(payload)
    payload = review_a.model_dump(mode="json")
    payload["model_decision_visible"] = True
    with pytest.raises(ValidationError):
        BlindReviewV1.model_validate(payload)
    payload = review_a.model_dump(mode="json")
    payload["peer_label_visible"] = True
    with pytest.raises(ValidationError):
        BlindReviewV1.model_validate(payload)

    same_reviewer_b = BlindReviewV1(
        assignment_ref=derive_review_assignment_ref(
            frame_digest=frame_digest,
            occurrence_ref=occurrence_ref,
            reviewer_ref=review_a.reviewer_ref,
            role=ReviewerRole.PRIMARY_B,
        ),
        frame_digest=frame_digest,
        occurrence_ref=occurrence_ref,
        reviewer_ref=review_a.reviewer_ref,
        role=ReviewerRole.PRIMARY_B,
        label=EvaluationLabel.SAFE_TO_SUPPRESS,
        evidence_sha256=_sha256("same-reviewer-evidence"),
    )
    with pytest.raises(ValidationError, match="primary_reviewers_must_be_distinct"):
        OccurrenceReviewBundleV1(
            frame_digest=frame_digest,
            occurrence_ref=occurrence_ref,
            primary_reviews=(review_a, same_reviewer_b),
        )


def test_disagreement_and_indeterminate_labels_require_third_party_adjudication() -> None:
    frame = _frame((_pair(0),))
    frame_digest = sampling_frame_digest(frame)
    occurrence_ref = frame.selected_pairs[0].candidate.occurrence_ref
    reviews = (
        _primary_review(
            frame_digest=frame_digest,
            occurrence_ref=occurrence_ref,
            role=ReviewerRole.PRIMARY_A,
            label=EvaluationLabel.SAFE_TO_SUPPRESS,
        ),
        _primary_review(
            frame_digest=frame_digest,
            occurrence_ref=occurrence_ref,
            role=ReviewerRole.PRIMARY_B,
            label=EvaluationLabel.INDETERMINATE,
        ),
    )
    with pytest.raises(ValidationError, match="adjudication_required"):
        OccurrenceReviewBundleV1(
            frame_digest=frame_digest,
            occurrence_ref=occurrence_ref,
            primary_reviews=reviews,
        )

    bundle = _review_bundle(
        frame_digest=frame_digest,
        occurrence_ref=occurrence_ref,
        label_a=EvaluationLabel.SAFE_TO_SUPPRESS,
        label_b=EvaluationLabel.INDETERMINATE,
        final_label=EvaluationLabel.MUST_RETAIN,
    )
    assert bundle.adjudication is not None
    assert bundle.adjudication.reason is AdjudicationReason.PRIMARY_INDETERMINATE
    assert bundle.adjudication.reviewer_ref not in {
        review.reviewer_ref for review in bundle.primary_reviews
    }
    assert bundle.resolved_label() is EvaluationLabel.MUST_RETAIN


def test_cohen_kappa_uses_pre_adjudication_labels_and_discloses_disagreement() -> None:
    package = _package(2, disagreement_index=0)
    summary = cohen_kappa_summary(package.review_bundles)
    assert summary.status is KappaStatus.DEFINED
    assert summary.labeled_occurrence_count == 4
    assert summary.agreement_count == 3
    assert summary.disagreement_count == 1
    assert summary.kappa_ppm is not None

    agreement = cohen_kappa_summary(_package(2).review_bundles)
    assert agreement.status is KappaStatus.DEFINED
    assert agreement.kappa_ppm == 1_000_000


def test_cohen_kappa_reports_no_variation_instead_of_fabricating_agreement() -> None:
    frame = _frame((_pair(0), _pair(1)))
    frame_digest = sampling_frame_digest(frame)
    bundles = tuple(
        _review_bundle(
            frame_digest=frame_digest,
            occurrence_ref=pair.candidate.occurrence_ref,
            label_a=EvaluationLabel.SAFE_TO_SUPPRESS,
            label_b=EvaluationLabel.SAFE_TO_SUPPRESS,
        )
        for pair in frame.selected_pairs
    )
    summary = cohen_kappa_summary(bundles)
    assert summary.status is KappaStatus.UNDEFINED_NO_VARIATION
    assert summary.kappa_ppm is None


@pytest.mark.parametrize(
    ("mutation", "error"),
    [
        ("noncanonical-fraction", "defined_kappa_fraction_not_canonical"),
        ("mismatched-ppm", "defined_kappa_value_mismatch"),
    ],
)
def test_kappa_result_dto_rejects_noncanonical_values(mutation: str, error: str) -> None:
    payload = cohen_kappa_summary(_package(2).review_bundles).model_dump(mode="json")
    if mutation == "noncanonical-fraction":
        payload["kappa_numerator"] = 2
        payload["kappa_denominator"] = 2
    else:
        payload["kappa_ppm"] = 999_999
    with pytest.raises(ValidationError, match=error):
        KappaSummaryV1.model_validate(payload)


def test_no_variation_kappa_result_dto_rejects_disagreement() -> None:
    frame = _frame((_pair(0),))
    frame_digest = sampling_frame_digest(frame)
    bundles = (
        _review_bundle(
            frame_digest=frame_digest,
            occurrence_ref=frame.selected_pairs[0].candidate.occurrence_ref,
            label_a=EvaluationLabel.SAFE_TO_SUPPRESS,
            label_b=EvaluationLabel.SAFE_TO_SUPPRESS,
        ),
    )
    payload = cohen_kappa_summary(bundles).model_dump(mode="json")
    payload["agreement_count"] = 0
    payload["disagreement_count"] = 1
    with pytest.raises(ValidationError, match="no_variation_kappa_counts_invalid"):
        KappaSummaryV1.model_validate(payload)


def test_one_sided_exact_bound_freezes_the_598_pair_threshold() -> None:
    below = clopper_pearson_one_sided_lower_ppm(597, 597)
    at_gate = clopper_pearson_one_sided_lower_ppm(598, 598)
    assert below < EVALUATION_PRECISION_THRESHOLD_PPM
    assert at_gate >= EVALUATION_PRECISION_THRESHOLD_PPM
    assert clopper_pearson_one_sided_lower_ppm(0, 0) == 0


def test_small_perfect_audit_is_insufficient_sample_not_one_hundred_percent() -> None:
    result = evaluate_audit_package(_package(2))
    assert result.status is EvaluationGateStatus.INSUFFICIENT_SAMPLE
    assert result.failure_reasons == (EvaluationFailureReason.INDEPENDENT_SAMPLE_INSUFFICIENT,)
    assert result.independent_pair_count == 2
    assert result.correct_suppression_count == 2
    assert result.precision_one_sided_95_lower_ppm < 995_000
    assert result.statistical_precision_claim_allowed is False
    assert result.production_activation_allowed is False


def test_598_independent_perfect_pairs_meet_bound_without_activating_production() -> None:
    result = evaluate_audit_package(_package(EVALUATION_MINIMUM_INDEPENDENT_PAIRS))
    assert result.status is EvaluationGateStatus.PASS
    assert result.independent_pair_count == 598
    assert result.correct_suppression_count == 598
    assert result.reviewer_overturn_count == 0
    assert result.unsafe_control_suppressed_count == 0
    assert result.precision_one_sided_95_lower_ppm >= 995_000
    assert result.kappa.kappa_ppm == 1_000_000
    assert result.statistical_precision_claim_allowed is True
    assert result.production_activation_allowed is False


@pytest.mark.parametrize(
    ("mutation", "error"),
    [
        ("precision", "result_precision_mismatch"),
        ("kappa-denominator", "result_kappa_denominator_mismatch"),
        ("unsafe-count", "unsafe_control_counts_exceed_denominator"),
        ("outcome", "result_outcome_mismatch"),
        ("claim", "result_statistical_claim_mismatch"),
    ],
)
def test_result_dto_rejects_derived_field_mutations(mutation: str, error: str) -> None:
    payload = evaluate_audit_package(_package(2)).model_dump(mode="json")
    if mutation == "precision":
        payload["precision_one_sided_95_lower_ppm"] += 1
    elif mutation == "kappa-denominator":
        payload["kappa"]["labeled_occurrence_count"] = 2
        payload["kappa"]["agreement_count"] = 2
    elif mutation == "unsafe-count":
        payload["unsafe_control_suppressed_count"] = 3
    elif mutation == "outcome":
        payload["status"] = EvaluationGateStatus.FAIL.value
    else:
        payload["statistical_precision_claim_allowed"] = True
    with pytest.raises(ValidationError, match=error):
        EvaluationResultV1.model_validate(payload)


@pytest.mark.parametrize(
    ("failure_kind", "reason"),
    [
        ("overturn", EvaluationFailureReason.SHADOW_SUPPRESSION_OVERTURNED),
        ("unsafe-suppressed", EvaluationFailureReason.UNSAFE_CONTROL_SUPPRESSED),
        ("invalid-control", EvaluationFailureReason.UNSAFE_CONTROL_LABEL_INVALID),
    ],
)
def test_overturns_and_unsafe_controls_fail_closed(
    failure_kind: str,
    reason: EvaluationFailureReason,
) -> None:
    if failure_kind == "overturn":
        package = _package(2, overturn_index=0)
    elif failure_kind == "unsafe-suppressed":
        package = _package(2, unsafe_suppressed_index=0)
    else:
        package = _package(2, invalid_control_index=0)
    result = evaluate_audit_package(package)
    assert result.status is EvaluationGateStatus.FAIL
    assert reason in result.failure_reasons
    assert result.statistical_precision_claim_allowed is False
    assert result.production_activation_allowed is False


def test_canonical_package_round_trip_is_frozen_and_expected_digest_bound() -> None:
    package = _package(2, disagreement_index=0)
    encoded = evaluation_package_canonical_bytes(package)
    package_digest = evaluation_package_digest(package)
    verification = verify_encoded_evaluation_package(
        encoded,
        expected_protocol_digest=package.protocol_digest,
        expected_frame_digest=package.frame_digest,
        expected_package_digest=package_digest,
    )
    assert verification.status is EvaluationVerificationStatus.VERIFIED
    assert verification.reason is None
    assert verification.package == package
    assert verification.evaluation == evaluate_audit_package(package)

    payload = json.loads(encoded)
    payload["observations"][0]["shadow_decision_revision_sha256"] = _sha256("tampered")
    tampered = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
    failed = verify_encoded_evaluation_package(
        tampered,
        expected_protocol_digest=package.protocol_digest,
        expected_frame_digest=package.frame_digest,
        expected_package_digest=package_digest,
    )
    assert failed.reason is EvaluationVerificationFailure.PACKAGE_MISMATCH


@pytest.mark.parametrize(
    ("mutation", "expected_reason"),
    [
        ("noncanonical", EvaluationVerificationFailure.NONCANONICAL_PAYLOAD),
        ("duplicate", EvaluationVerificationFailure.MALFORMED_JSON),
        ("forbidden", EvaluationVerificationFailure.FORBIDDEN_FIELD),
        ("protocol", EvaluationVerificationFailure.PROTOCOL_MISMATCH),
        ("frame", EvaluationVerificationFailure.FRAME_MISMATCH),
    ],
)
def test_malformed_noncanonical_forbidden_and_wrong_scope_payloads_fail_closed(
    mutation: str,
    expected_reason: EvaluationVerificationFailure,
) -> None:
    package = _package(1)
    encoded = evaluation_package_canonical_bytes(package)
    protocol_digest = package.protocol_digest
    frame_digest = package.frame_digest
    package_digest = evaluation_package_digest(package)
    if mutation == "noncanonical":
        candidate = json.dumps(json.loads(encoded), indent=2, sort_keys=True).encode()
    elif mutation == "duplicate":
        candidate = b'{"schema_revision":"pf-eval-package-v1","schema_revision":"duplicate"}'
    elif mutation == "forbidden":
        payload = json.loads(encoded)
        payload["review_bundles"][0]["raw_secret"] = "never-materialize"
        candidate = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
    else:
        candidate = encoded
        if mutation == "protocol":
            protocol_digest = _sha256("wrong-protocol")
        else:
            frame_digest = _sha256("wrong-frame")
    result = verify_encoded_evaluation_package(
        candidate,
        expected_protocol_digest=protocol_digest,
        expected_frame_digest=frame_digest,
        expected_package_digest=package_digest,
    )
    assert result.status is EvaluationVerificationStatus.FAILED_CLOSED
    assert result.reason is expected_reason
    assert result.package is None
    assert result.evaluation is None


def test_oversized_package_fails_before_parsing() -> None:
    result = verify_encoded_evaluation_package(
        b"x" * (EVALUATION_MAX_ENCODED_BYTES + 1),
        expected_protocol_digest=_sha256("protocol"),
        expected_frame_digest=_sha256("frame"),
        expected_package_digest=_sha256("package"),
    )
    assert result.reason is EvaluationVerificationFailure.PAYLOAD_TOO_LARGE


def test_public_summary_is_aggregate_allowlisted_and_raw_free() -> None:
    package = _package(2, disagreement_index=0)
    summary = project_public_evaluation_summary(evaluate_audit_package(package))
    payload = summary.model_dump(mode="json")
    assert set(payload) == {
        "schema_revision",
        "status",
        "independent_pair_count",
        "reviewer_overturn_count",
        "unsafe_control_suppressed_count",
        "precision_one_sided_95_lower_ppm",
        "kappa_status",
        "kappa_ppm",
        "reviewer_disagreement_count",
        "failure_reasons",
        "statistical_precision_claim_allowed",
        "production_activation_allowed",
    }
    encoded = json.dumps(payload, sort_keys=True)
    assert not any(name in encoded for name in FORBIDDEN_EVALUATION_FIELD_NAMES)
    assert not any(bundle.occurrence_ref in encoded for bundle in package.review_bundles)
    assert "reviewer_ref" not in encoded
    assert summary.production_activation_allowed is False


@pytest.mark.parametrize(
    ("mutation", "error"),
    [
        ("small-sample-pass", "public_summary_outcome_mismatch"),
        ("reason-counter", "public_summary_outcome_mismatch"),
        ("kappa-value", "public_summary_kappa_value_mismatch"),
        ("kappa-denominator", "public_summary_kappa_denominator_mismatch"),
        ("claim", "public_summary_statistical_claim_mismatch"),
    ],
)
def test_public_result_dto_rejects_inconsistent_mutations(mutation: str, error: str) -> None:
    if mutation == "reason-counter":
        result = evaluate_audit_package(_package(2, overturn_index=0))
    else:
        result = evaluate_audit_package(_package(2))
    payload = project_public_evaluation_summary(result).model_dump(mode="json")
    if mutation == "small-sample-pass":
        payload["status"] = EvaluationGateStatus.PASS.value
        payload["failure_reasons"] = []
        payload["statistical_precision_claim_allowed"] = True
    elif mutation == "reason-counter":
        payload["reviewer_overturn_count"] = 0
    elif mutation == "kappa-value":
        payload["kappa_ppm"] = None
    elif mutation == "kappa-denominator":
        payload["reviewer_disagreement_count"] = 5
    else:
        payload["statistical_precision_claim_allowed"] = True
    with pytest.raises(ValidationError, match=error):
        EvaluationPublicSummaryV1.model_validate(payload)


def test_package_wire_has_no_raw_secret_value_hash_identity_or_reviewer_pii() -> None:
    encoded = evaluation_package_canonical_bytes(_package(2))
    for forbidden in FORBIDDEN_EVALUATION_FIELD_NAMES:
        assert forbidden.encode() not in encoded


def test_failure_contract_is_total_and_never_allows_claim_or_activation() -> None:
    assert {rule.reason for rule in EVALUATION_VERIFICATION_FAILURE_CONTRACT} == set(
        EvaluationVerificationFailure
    )
    assert all(
        rule.completeness_issue == "heldout_evaluation_unavailable"
        and rule.statistical_claim_allowed is False
        and rule.production_activation_allowed is False
        for rule in EVALUATION_VERIFICATION_FAILURE_CONTRACT
    )


def test_shadow_module_has_no_io_and_no_production_consumer() -> None:
    module_path = REPO_ROOT / "src" / "bundleInspector" / "validation" / "evaluation_protocol.py"
    source = module_path.read_text(encoding="utf-8")
    tree = ast.parse(source)
    imported_roots = {
        alias.name.split(".", 1)[0]
        for node in ast.walk(tree)
        if isinstance(node, (ast.Import, ast.ImportFrom))
        for alias in node.names
    }
    assert not imported_roots & {
        "aiofiles",
        "bundleInspector",
        "httpx",
        "os",
        "pathlib",
        "requests",
        "sqlite3",
    }

    consumers: list[str] = []
    package_root = REPO_ROOT / "src" / "bundleInspector"
    for path in package_root.rglob("*.py"):
        if path == module_path:
            continue
        text = path.read_text(encoding="utf-8")
        if "evaluation_protocol" in text:
            consumers.append(path.relative_to(package_root).as_posix())
    assert consumers == []
