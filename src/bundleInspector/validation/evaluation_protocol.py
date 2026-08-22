"""PF-EVAL shadow contract for independent held-out sampling and review.

The committed public and frozen governance corpora are deterministic regression fixtures.  This
module does not reinterpret them as an external statistical population and is intentionally not
wired into a detector, reporter, store, scheduler, projector, or release gate.  It defines a
raw-free, versioned audit envelope that a future independently governed evaluation may populate.
"""

from __future__ import annotations

import hashlib
import json
import math
import re
from collections import Counter
from dataclasses import dataclass, field
from enum import Enum
from fractions import Fraction
from typing import Any, Final, Literal, NoReturn

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    StrictBool,
    StrictInt,
    StrictStr,
    field_validator,
    model_validator,
)

EVALUATION_PROTOCOL_SCHEMA_REVISION: Final[Literal["pf-eval-protocol-v1"]] = "pf-eval-protocol-v1"
EVALUATION_FRAME_SCHEMA_REVISION: Final[Literal["pf-eval-frame-v1"]] = "pf-eval-frame-v1"
EVALUATION_PACKAGE_SCHEMA_REVISION: Final[Literal["pf-eval-package-v1"]] = "pf-eval-package-v1"
EVALUATION_RESULT_SCHEMA_REVISION: Final[Literal["pf-eval-result-v1"]] = "pf-eval-result-v1"
EVALUATION_PUBLIC_SCHEMA_REVISION: Final[Literal["pf-eval-public-v1"]] = "pf-eval-public-v1"
EVALUATION_CANONICALIZATION: Final[Literal["canonical-ijson-v1"]] = "canonical-ijson-v1"
EVALUATION_SAMPLING_ALGORITHM: Final[Literal["sha256-paired-rank-v1"]] = "sha256-paired-rank-v1"
EVALUATION_UNIT_KIND: Final[Literal["source-bound-occurrence-v1"]] = "source-bound-occurrence-v1"
EVALUATION_LABEL_POLICY_REVISION: Final[Literal["proven-public-audit-label-v1"]] = (
    "proven-public-audit-label-v1"
)
EVALUATION_CONFIDENCE_METHOD: Final[Literal["clopper-pearson-one-sided-v1"]] = (
    "clopper-pearson-one-sided-v1"
)
EVALUATION_SAMPLE_SEED = "d0a1c693b1931a62f405575006b1a2ca32b46aabde772789191a13dbf1a829a4"
EVALUATION_CONFIDENCE_LEVEL_PPM = 950_000
EVALUATION_PRECISION_THRESHOLD_PPM: Final[Literal[995_000]] = 995_000
EVALUATION_MINIMUM_INDEPENDENT_PAIRS = 598
EVALUATION_MAX_INDEPENDENT_PAIRS = 10_000
EVALUATION_MAX_ENCODED_BYTES = 16 * 1024 * 1024
EVALUATION_COMPLETENESS_ISSUE: Final[Literal["heldout_evaluation_unavailable"]] = (
    "heldout_evaluation_unavailable"
)

EVALUATION_INCLUSION_RULE_IDS = (
    "heldout-split-only",
    "independent-dependency-group",
    "paired-unsafe-control-required",
    "shadow-suppression-ledger-only",
    "source-bound-occurrence-required",
)
EVALUATION_EXCLUSION_RULE_IDS = (
    "prelabel-duplicate-dependency-group",
    "prelabel-out-of-scope-category",
    "prelabel-unresolvable-coordinate",
)

_MAX_IJSON_INTEGER = 9_007_199_254_740_991
_LOWER_HEX_64 = re.compile(r"^[0-9a-f]{64}$")
_CODE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,127}$")
_OCCURRENCE_DOMAIN = b"bundleinspector/pf-eval/occurrence/v1\x00"
_PAIR_DOMAIN = b"bundleinspector/pf-eval/pair/v1\x00"
_PROTOCOL_DOMAIN = b"bundleinspector/pf-eval/protocol/v1\x00"
_ELIGIBLE_SET_DOMAIN = b"bundleinspector/pf-eval/eligible-set/v1\x00"
_RANK_DOMAIN = b"bundleinspector/pf-eval/rank/v1\x00"
_FRAME_DOMAIN = b"bundleinspector/pf-eval/frame/v1\x00"
_PACKAGE_DOMAIN = b"bundleinspector/pf-eval/package/v1\x00"
_ASSIGNMENT_DOMAIN = b"bundleinspector/pf-eval/assignment/v1\x00"
_PRIMARY_REVIEW_DOMAIN = b"bundleinspector/pf-eval/primary-reviews/v1\x00"

FORBIDDEN_EVALUATION_FIELD_NAMES = frozenset(
    {
        "raw_secret",
        "secret_value",
        "extracted_value",
        "value_hash",
        "internal_secret_group_token",
        "secret_group_token",
        "group_token",
        "subject_sha256",
        "source_content",
        "source_text",
        "snippet",
        "reviewer_name",
        "reviewer_email",
        "projection_key",
        "projection_key_bytes",
        "resume_key",
        "resume_key_bytes",
    }
)


def _canonical_compatible(value: object) -> object:
    if value is None or isinstance(value, (bool, str)):
        return value
    if isinstance(value, int) and not isinstance(value, bool):
        if abs(value) > _MAX_IJSON_INTEGER:
            raise ValueError("ijson_integer_out_of_range")
        return value
    if isinstance(value, (list, tuple)):
        return [_canonical_compatible(item) for item in value]
    if isinstance(value, dict):
        if any(not isinstance(key, str) for key in value):
            raise ValueError("ijson_object_key_must_be_string")
        return {key: _canonical_compatible(item) for key, item in value.items()}
    raise ValueError("ijson_unsupported_type")


def _canonical_json_bytes(value: object) -> bytes:
    return json.dumps(
        _canonical_compatible(value),
        allow_nan=False,
        ensure_ascii=False,
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8")


def _domain_digest(domain: bytes, value: object) -> str:
    return hashlib.sha256(domain + _canonical_json_bytes(value)).hexdigest()


def _is_lower_hex_64(value: str) -> bool:
    return _LOWER_HEX_64.fullmatch(value) is not None


def _is_code(value: str) -> bool:
    return _CODE.fullmatch(value) is not None


def _sorted_unique(values: tuple[str, ...], *, code: bool = False) -> tuple[str, ...]:
    predicate = _is_code if code else _is_lower_hex_64
    if any(not predicate(item) for item in values):
        raise ValueError("identifier_invalid")
    if values != tuple(sorted(values)) or len(values) != len(set(values)):
        raise ValueError("identifiers_must_be_sorted_unique")
    return values


def _contains_forbidden_field(value: object) -> bool:
    if isinstance(value, dict):
        return any(
            key in FORBIDDEN_EVALUATION_FIELD_NAMES or _contains_forbidden_field(item)
            for key, item in value.items()
        )
    if isinstance(value, (list, tuple)):
        return any(_contains_forbidden_field(item) for item in value)
    return False


class EvaluationBoundaryFacet(str, Enum):
    PUBLIC_DEVELOPMENT = "public_development"
    GOLDEN_PAIRED_CONTROLS = "golden_paired_controls"
    FROZEN_HELDOUT_SPLIT = "frozen_heldout_split"
    FROZEN_ARTIFACT_IDENTITY = "frozen_artifact_identity"
    FIXTURE_METRIC_GATE = "fixture_metric_gate"


@dataclass(frozen=True)
class EvaluationBoundaryInventoryItem:
    facet: EvaluationBoundaryFacet
    module: str
    symbol: str
    observed_boundary: str
    shadow_contract: str
    production_wired: Literal[False] = False


EVALUATION_BOUNDARY_INVENTORY: tuple[EvaluationBoundaryInventoryItem, ...] = (
    EvaluationBoundaryInventoryItem(
        EvaluationBoundaryFacet.PUBLIC_DEVELOPMENT,
        "scripts.build_detection_corpus",
        "build_corpus",
        "Public synthetic training/calibration and validation fixtures are deterministic.",
        "Their labels cannot be reused as independent PF-EVAL audit labels.",
    ),
    EvaluationBoundaryInventoryItem(
        EvaluationBoundaryFacet.GOLDEN_PAIRED_CONTROLS,
        "tests.test_detection_quality.test_secret_safe_roles",
        "test_m01_safe_roles_suppress_only_the_proven_occurrence",
        "Golden paired FP/FN controls protect known proven-public roles.",
        "They remain regression controls and never enter the statistical denominator.",
    ),
    EvaluationBoundaryInventoryItem(
        EvaluationBoundaryFacet.FROZEN_HELDOUT_SPLIT,
        "scripts.run_heldout_detection_gate",
        "validate_heldout_bundle",
        "The frozen gate rejects case/group/vendor/source/near-clone split overlap.",
        "PF-EVAL binds that split identity to an occurrence-level sampling frame.",
    ),
    EvaluationBoundaryInventoryItem(
        EvaluationBoundaryFacet.FROZEN_ARTIFACT_IDENTITY,
        "scripts.update_heldout_governance_artifact",
        "_metadata_payload",
        "The reviewed archive freezes corpus, partition, baseline, gate, and asset identity.",
        "PF-EVAL adds a separate raw-free protocol and reviewer-provenance digest.",
    ),
    EvaluationBoundaryInventoryItem(
        EvaluationBoundaryFacet.FIXTURE_METRIC_GATE,
        "scripts.run_heldout_detection_gate",
        "execute_gate",
        "The current runner reports fixture-scoped metric pass/fail only.",
        "PF-EVAL reports independent sample sufficiency and a precommitted confidence bound.",
    ),
)


class _ClosedEvaluationModel(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
        frozen=True,
        revalidate_instances="always",
    )


class EvaluationStratum(str, Enum):
    PROVEN_PUBLIC_CANDIDATE = "proven_public_candidate"
    PAIRED_UNSAFE_CREDENTIAL_CONTROL = "paired_unsafe_credential_control"


class EvaluationSplit(str, Enum):
    DEVELOPMENT = "development"
    GOLDEN = "golden"
    HELD_OUT = "held_out"


class EvaluationLabel(str, Enum):
    SAFE_TO_SUPPRESS = "safe_to_suppress"
    MUST_RETAIN = "must_retain"
    INDETERMINATE = "indeterminate"


class ReviewerRole(str, Enum):
    PRIMARY_A = "primary_a"
    PRIMARY_B = "primary_b"
    ADJUDICATOR = "adjudicator"


class AdjudicationReason(str, Enum):
    PRIMARY_DISAGREEMENT = "primary_disagreement"
    PRIMARY_INDETERMINATE = "primary_indeterminate"


class EvaluationGateStatus(str, Enum):
    PASS = "pass"
    FAIL = "fail"
    INSUFFICIENT_SAMPLE = "insufficient_sample"


class KappaStatus(str, Enum):
    DEFINED = "defined"
    UNDEFINED_NO_VARIATION = "undefined_no_variation"
    NOT_AVAILABLE = "not_available"


class StratumContractV1(_ClosedEvaluationModel):
    stratum: EvaluationStratum
    target_occurrence_count: StrictInt = Field(ge=1, le=EVALUATION_MAX_INDEPENDENT_PAIRS)
    denominator_unit: Literal["independent_dependency_pair"] = "independent_dependency_pair"
    zero_tolerance: StrictBool


class EvaluationProtocolV1(_ClosedEvaluationModel):
    schema_revision: Literal["pf-eval-protocol-v1"] = EVALUATION_PROTOCOL_SCHEMA_REVISION
    canonicalization: Literal["canonical-ijson-v1"] = EVALUATION_CANONICALIZATION
    sampling_algorithm: Literal["sha256-paired-rank-v1"] = EVALUATION_SAMPLING_ALGORITHM
    sample_seed: StrictStr = EVALUATION_SAMPLE_SEED
    unit_kind: Literal["source-bound-occurrence-v1"] = EVALUATION_UNIT_KIND
    label_policy_revision: Literal["proven-public-audit-label-v1"] = (
        EVALUATION_LABEL_POLICY_REVISION
    )
    confidence_method: Literal["clopper-pearson-one-sided-v1"] = EVALUATION_CONFIDENCE_METHOD
    confidence_level_ppm: StrictInt = Field(
        default=EVALUATION_CONFIDENCE_LEVEL_PPM,
        ge=1,
        le=999_999,
    )
    precision_lower_bound_gate_ppm: StrictInt = Field(
        default=EVALUATION_PRECISION_THRESHOLD_PPM,
        ge=1,
        le=1_000_000,
    )
    minimum_independent_pairs: StrictInt = Field(
        default=EVALUATION_MINIMUM_INDEPENDENT_PAIRS,
        ge=1,
        le=EVALUATION_MAX_INDEPENDENT_PAIRS,
    )
    primary_reviewers_per_occurrence: Literal[2] = 2
    adjudicators_on_disagreement: Literal[1] = 1
    blind_to_model_decision: Literal[True] = True
    blind_to_peer_label: Literal[True] = True
    sampling_frame_frozen_before_review: Literal[True] = True
    reviewer_assignments_precommitted: Literal[True] = True
    existing_fixture_labels_reusable: Literal[False] = False
    strata: tuple[StratumContractV1, ...]
    inclusion_rule_ids: tuple[StrictStr, ...] = EVALUATION_INCLUSION_RULE_IDS
    exclusion_rule_ids: tuple[StrictStr, ...] = EVALUATION_EXCLUSION_RULE_IDS
    golden_enters_statistical_denominator: Literal[False] = False
    production_wired: Literal[False] = False

    @field_validator("sample_seed")
    @classmethod
    def _valid_seed(cls, value: str) -> str:
        if not _is_lower_hex_64(value):
            raise ValueError("sample_seed_invalid")
        return value

    @model_validator(mode="after")
    def _closed_protocol(self) -> EvaluationProtocolV1:
        if self.confidence_level_ppm != EVALUATION_CONFIDENCE_LEVEL_PPM:
            raise ValueError("confidence_level_revision_mismatch")
        if self.precision_lower_bound_gate_ppm != EVALUATION_PRECISION_THRESHOLD_PPM:
            raise ValueError("precision_gate_revision_mismatch")
        if self.minimum_independent_pairs != EVALUATION_MINIMUM_INDEPENDENT_PAIRS:
            raise ValueError("minimum_sample_revision_mismatch")
        expected_strata = (
            StratumContractV1(
                stratum=EvaluationStratum.PROVEN_PUBLIC_CANDIDATE,
                target_occurrence_count=self.minimum_independent_pairs,
                zero_tolerance=False,
            ),
            StratumContractV1(
                stratum=EvaluationStratum.PAIRED_UNSAFE_CREDENTIAL_CONTROL,
                target_occurrence_count=self.minimum_independent_pairs,
                zero_tolerance=True,
            ),
        )
        if self.strata != expected_strata:
            raise ValueError("strata_revision_mismatch")
        if self.inclusion_rule_ids != EVALUATION_INCLUSION_RULE_IDS:
            raise ValueError("inclusion_rules_revision_mismatch")
        if self.exclusion_rule_ids != EVALUATION_EXCLUSION_RULE_IDS:
            raise ValueError("exclusion_rules_revision_mismatch")
        return self


PF_EVAL_PROTOCOL_V1 = EvaluationProtocolV1(
    strata=(
        StratumContractV1(
            stratum=EvaluationStratum.PROVEN_PUBLIC_CANDIDATE,
            target_occurrence_count=EVALUATION_MINIMUM_INDEPENDENT_PAIRS,
            zero_tolerance=False,
        ),
        StratumContractV1(
            stratum=EvaluationStratum.PAIRED_UNSAFE_CREDENTIAL_CONTROL,
            target_occurrence_count=EVALUATION_MINIMUM_INDEPENDENT_PAIRS,
            zero_tolerance=True,
        ),
    )
)


def protocol_wire_payload(protocol: EvaluationProtocolV1) -> dict[str, Any]:
    return protocol.model_dump(mode="json")


def protocol_canonical_bytes(protocol: EvaluationProtocolV1) -> bytes:
    payload = protocol_wire_payload(protocol)
    if _contains_forbidden_field(payload):
        raise ValueError("forbidden_evaluation_field")
    return _canonical_json_bytes(payload)


def evaluation_protocol_digest(protocol: EvaluationProtocolV1) -> str:
    return hashlib.sha256(_PROTOCOL_DOMAIN + protocol_canonical_bytes(protocol)).hexdigest()


def derive_occurrence_ref(
    *,
    asset_sha256: str,
    byte_start: int,
    byte_end: int,
    category: str,
    semantic_role: str,
    stratum: EvaluationStratum,
) -> str:
    return _domain_digest(
        _OCCURRENCE_DOMAIN,
        {
            "asset_sha256": asset_sha256,
            "byte_end": byte_end,
            "byte_start": byte_start,
            "category": category,
            "semantic_role": semantic_role,
            "stratum": stratum.value,
        },
    )


class SourceBoundOccurrenceV1(_ClosedEvaluationModel):
    occurrence_ref: StrictStr
    asset_sha256: StrictStr
    byte_start: StrictInt = Field(ge=0, le=_MAX_IJSON_INTEGER)
    byte_end: StrictInt = Field(ge=1, le=_MAX_IJSON_INTEGER)
    category: StrictStr
    semantic_role: StrictStr
    stratum: EvaluationStratum

    @model_validator(mode="after")
    def _source_bound(self) -> SourceBoundOccurrenceV1:
        if not _is_lower_hex_64(self.asset_sha256):
            raise ValueError("asset_sha256_invalid")
        if not _is_code(self.category) or not _is_code(self.semantic_role):
            raise ValueError("occurrence_code_invalid")
        if self.byte_end <= self.byte_start:
            raise ValueError("occurrence_span_invalid")
        expected = derive_occurrence_ref(
            asset_sha256=self.asset_sha256,
            byte_start=self.byte_start,
            byte_end=self.byte_end,
            category=self.category,
            semantic_role=self.semantic_role,
            stratum=self.stratum,
        )
        if self.occurrence_ref != expected:
            raise ValueError("occurrence_ref_mismatch")
        return self


def derive_pair_ref(
    *,
    dependency_group_id: str,
    vendor_family_id: str,
    cohort_id: str,
    candidate_occurrence_ref: str,
    unsafe_control_occurrence_ref: str,
) -> str:
    return _domain_digest(
        _PAIR_DOMAIN,
        {
            "candidate_occurrence_ref": candidate_occurrence_ref,
            "cohort_id": cohort_id,
            "dependency_group_id": dependency_group_id,
            "unsafe_control_occurrence_ref": unsafe_control_occurrence_ref,
            "vendor_family_id": vendor_family_id,
        },
    )


class EvaluationPairV1(_ClosedEvaluationModel):
    pair_ref: StrictStr
    dependency_group_id: StrictStr
    vendor_family_id: StrictStr
    cohort_id: StrictStr
    candidate: SourceBoundOccurrenceV1
    unsafe_control: SourceBoundOccurrenceV1

    @model_validator(mode="after")
    def _paired_strata(self) -> EvaluationPairV1:
        if not all(
            _is_code(value)
            for value in (self.dependency_group_id, self.vendor_family_id, self.cohort_id)
        ):
            raise ValueError("pair_code_invalid")
        if self.candidate.stratum is not EvaluationStratum.PROVEN_PUBLIC_CANDIDATE:
            raise ValueError("candidate_stratum_invalid")
        if self.unsafe_control.stratum is not EvaluationStratum.PAIRED_UNSAFE_CREDENTIAL_CONTROL:
            raise ValueError("unsafe_control_stratum_invalid")
        if self.candidate.occurrence_ref == self.unsafe_control.occurrence_ref:
            raise ValueError("paired_occurrences_must_be_distinct")
        expected = derive_pair_ref(
            dependency_group_id=self.dependency_group_id,
            vendor_family_id=self.vendor_family_id,
            cohort_id=self.cohort_id,
            candidate_occurrence_ref=self.candidate.occurrence_ref,
            unsafe_control_occurrence_ref=self.unsafe_control.occurrence_ref,
        )
        if self.pair_ref != expected:
            raise ValueError("pair_ref_mismatch")
        return self


class SplitProvenanceV1(_ClosedEvaluationModel):
    split: EvaluationSplit
    revision_sha256: StrictStr
    asset_sha256: tuple[StrictStr, ...]
    dependency_group_ids: tuple[StrictStr, ...]
    vendor_family_ids: tuple[StrictStr, ...]

    @model_validator(mode="after")
    def _canonical_identity(self) -> SplitProvenanceV1:
        if not _is_lower_hex_64(self.revision_sha256):
            raise ValueError("split_revision_invalid")
        if not self.asset_sha256 or not self.dependency_group_ids or not self.vendor_family_ids:
            raise ValueError("split_identity_empty")
        _sorted_unique(self.asset_sha256)
        _sorted_unique(self.dependency_group_ids, code=True)
        _sorted_unique(self.vendor_family_ids, code=True)
        return self


class SplitProvenanceSetV1(_ClosedEvaluationModel):
    splits: tuple[SplitProvenanceV1, ...]

    @model_validator(mode="after")
    def _disjoint_splits(self) -> SplitProvenanceSetV1:
        expected = (
            EvaluationSplit.DEVELOPMENT,
            EvaluationSplit.GOLDEN,
            EvaluationSplit.HELD_OUT,
        )
        if tuple(item.split for item in self.splits) != expected:
            raise ValueError("split_order_or_membership_invalid")
        for field_name in ("asset_sha256", "dependency_group_ids", "vendor_family_ids"):
            observed: set[str] = set()
            for split in self.splits:
                values = set(getattr(split, field_name))
                if observed & values:
                    raise ValueError(f"split_{field_name}_overlap")
                observed.update(values)
        return self

    def held_out(self) -> SplitProvenanceV1:
        return self.splits[2]


class SamplingExclusionV1(_ClosedEvaluationModel):
    pair_ref: StrictStr
    rule_id: StrictStr
    evidence_sha256: StrictStr
    decided_before_labeling: Literal[True] = True
    label_data_observed: Literal[False] = False

    @model_validator(mode="after")
    def _prelabel_only(self) -> SamplingExclusionV1:
        if not _is_lower_hex_64(self.pair_ref) or not _is_lower_hex_64(self.evidence_sha256):
            raise ValueError("exclusion_digest_invalid")
        if self.rule_id not in EVALUATION_EXCLUSION_RULE_IDS:
            raise ValueError("exclusion_rule_not_precommitted")
        return self


def _rank_pair_ref(seed: str, pair_ref: str) -> tuple[str, str]:
    rank = hashlib.sha256(_RANK_DOMAIN + bytes.fromhex(seed) + bytes.fromhex(pair_ref)).hexdigest()
    return rank, pair_ref


def _eligible_pair_set_digest(pair_refs: tuple[str, ...]) -> str:
    return _domain_digest(_ELIGIBLE_SET_DOMAIN, {"pair_refs": tuple(sorted(pair_refs))})


def _pair_belongs_to_heldout(pair: EvaluationPairV1, heldout: SplitProvenanceV1) -> bool:
    return (
        pair.dependency_group_id in heldout.dependency_group_ids
        and pair.vendor_family_id in heldout.vendor_family_ids
        and pair.candidate.asset_sha256 in heldout.asset_sha256
        and pair.unsafe_control.asset_sha256 in heldout.asset_sha256
    )


class FrozenSamplingFrameV1(_ClosedEvaluationModel):
    schema_revision: Literal["pf-eval-frame-v1"] = EVALUATION_FRAME_SCHEMA_REVISION
    protocol_digest: StrictStr
    sample_seed: StrictStr
    corpus_revision_sha256: StrictStr
    provenance: SplitProvenanceSetV1
    ranked_eligible_pair_refs: tuple[StrictStr, ...]
    eligible_pair_set_digest: StrictStr
    eligible_pair_count: StrictInt = Field(ge=0, le=EVALUATION_MAX_INDEPENDENT_PAIRS)
    selected_pairs: tuple[EvaluationPairV1, ...]
    selected_pair_count: StrictInt = Field(ge=0, le=EVALUATION_MAX_INDEPENDENT_PAIRS)
    target_pair_count: StrictInt = Field(ge=1, le=EVALUATION_MAX_INDEPENDENT_PAIRS)
    exclusions: tuple[SamplingExclusionV1, ...] = ()
    labels_visible_during_sampling: Literal[False] = False
    existing_fixture_labels_reused: Literal[False] = False
    production_wired: Literal[False] = False

    @model_validator(mode="after")
    def _frozen_frame(self) -> FrozenSamplingFrameV1:
        digest_fields = (
            self.protocol_digest,
            self.sample_seed,
            self.corpus_revision_sha256,
            self.eligible_pair_set_digest,
        )
        if any(not _is_lower_hex_64(value) for value in digest_fields):
            raise ValueError("frame_digest_invalid")
        refs = self.ranked_eligible_pair_refs
        if len(refs) != len(set(refs)) or any(not _is_lower_hex_64(ref) for ref in refs):
            raise ValueError("eligible_pair_refs_invalid")
        expected_rank = tuple(sorted(refs, key=lambda ref: _rank_pair_ref(self.sample_seed, ref)))
        if refs != expected_rank:
            raise ValueError("eligible_pair_rank_invalid")
        if self.eligible_pair_count != len(refs):
            raise ValueError("eligible_pair_count_mismatch")
        if self.eligible_pair_set_digest != _eligible_pair_set_digest(refs):
            raise ValueError("eligible_pair_set_digest_mismatch")
        selected_refs = tuple(pair.pair_ref for pair in self.selected_pairs)
        expected_selected = refs[: min(self.target_pair_count, len(refs))]
        if selected_refs != expected_selected:
            raise ValueError("selected_pair_rank_mismatch")
        if self.selected_pair_count != len(self.selected_pairs):
            raise ValueError("selected_pair_count_mismatch")
        dependency_groups = tuple(pair.dependency_group_id for pair in self.selected_pairs)
        if len(dependency_groups) != len(set(dependency_groups)):
            raise ValueError("selected_dependency_groups_not_independent")
        heldout = self.provenance.held_out()
        if any(not _pair_belongs_to_heldout(pair, heldout) for pair in self.selected_pairs):
            raise ValueError("selected_pair_not_in_heldout_provenance")
        exclusion_refs = tuple(item.pair_ref for item in self.exclusions)
        if exclusion_refs != tuple(sorted(exclusion_refs)) or len(exclusion_refs) != len(
            set(exclusion_refs)
        ):
            raise ValueError("exclusions_must_be_sorted_unique")
        if set(exclusion_refs) & set(refs):
            raise ValueError("excluded_pair_is_eligible")
        return self


def freeze_sampling_frame(
    *,
    protocol: EvaluationProtocolV1,
    corpus_revision_sha256: str,
    provenance: SplitProvenanceSetV1,
    eligible_pairs: tuple[EvaluationPairV1, ...],
    exclusions: tuple[SamplingExclusionV1, ...] = (),
) -> FrozenSamplingFrameV1:
    if not _is_lower_hex_64(corpus_revision_sha256):
        raise ValueError("corpus_revision_invalid")
    if len(eligible_pairs) > EVALUATION_MAX_INDEPENDENT_PAIRS:
        raise ValueError("eligible_pair_cap_exceeded")
    pair_refs = tuple(pair.pair_ref for pair in eligible_pairs)
    if len(pair_refs) != len(set(pair_refs)):
        raise ValueError("eligible_pair_refs_not_unique")
    dependency_groups = tuple(pair.dependency_group_id for pair in eligible_pairs)
    if len(dependency_groups) != len(set(dependency_groups)):
        raise ValueError("eligible_dependency_groups_not_independent")
    heldout = provenance.held_out()
    if any(not _pair_belongs_to_heldout(pair, heldout) for pair in eligible_pairs):
        raise ValueError("eligible_pair_not_in_heldout_provenance")
    exclusion_refs = tuple(item.pair_ref for item in exclusions)
    if exclusion_refs != tuple(sorted(exclusion_refs)) or len(exclusion_refs) != len(
        set(exclusion_refs)
    ):
        raise ValueError("exclusions_must_be_sorted_unique")
    if set(exclusion_refs) & set(pair_refs):
        raise ValueError("excluded_pair_is_eligible")
    ranked_refs = tuple(
        sorted(pair_refs, key=lambda ref: _rank_pair_ref(protocol.sample_seed, ref))
    )
    by_ref = {pair.pair_ref: pair for pair in eligible_pairs}
    selected_refs = ranked_refs[: min(protocol.minimum_independent_pairs, len(ranked_refs))]
    return FrozenSamplingFrameV1(
        protocol_digest=evaluation_protocol_digest(protocol),
        sample_seed=protocol.sample_seed,
        corpus_revision_sha256=corpus_revision_sha256,
        provenance=provenance,
        ranked_eligible_pair_refs=ranked_refs,
        eligible_pair_set_digest=_eligible_pair_set_digest(ranked_refs),
        eligible_pair_count=len(ranked_refs),
        selected_pairs=tuple(by_ref[ref] for ref in selected_refs),
        selected_pair_count=len(selected_refs),
        target_pair_count=protocol.minimum_independent_pairs,
        exclusions=exclusions,
    )


def sampling_frame_digest(frame: FrozenSamplingFrameV1) -> str:
    payload = frame.model_dump(mode="json")
    if _contains_forbidden_field(payload):
        raise ValueError("forbidden_evaluation_field")
    return _domain_digest(_FRAME_DOMAIN, payload)


def derive_review_assignment_ref(
    *,
    frame_digest: str,
    occurrence_ref: str,
    reviewer_ref: str,
    role: ReviewerRole,
) -> str:
    return _domain_digest(
        _ASSIGNMENT_DOMAIN,
        {
            "frame_digest": frame_digest,
            "occurrence_ref": occurrence_ref,
            "reviewer_ref": reviewer_ref,
            "role": role.value,
        },
    )


class BlindReviewV1(_ClosedEvaluationModel):
    assignment_ref: StrictStr
    frame_digest: StrictStr
    occurrence_ref: StrictStr
    reviewer_ref: StrictStr
    role: ReviewerRole
    label_policy_revision: Literal["proven-public-audit-label-v1"] = (
        EVALUATION_LABEL_POLICY_REVISION
    )
    label: EvaluationLabel
    evidence_sha256: StrictStr
    assigned_before_labeling: Literal[True] = True
    model_decision_visible: Literal[False] = False
    peer_label_visible: Literal[False] = False

    @model_validator(mode="after")
    def _blind_primary_review(self) -> BlindReviewV1:
        digest_fields = (
            self.assignment_ref,
            self.frame_digest,
            self.occurrence_ref,
            self.reviewer_ref,
            self.evidence_sha256,
        )
        if any(not _is_lower_hex_64(value) for value in digest_fields):
            raise ValueError("review_digest_invalid")
        if self.role not in (ReviewerRole.PRIMARY_A, ReviewerRole.PRIMARY_B):
            raise ValueError("primary_review_role_invalid")
        expected = derive_review_assignment_ref(
            frame_digest=self.frame_digest,
            occurrence_ref=self.occurrence_ref,
            reviewer_ref=self.reviewer_ref,
            role=self.role,
        )
        if self.assignment_ref != expected:
            raise ValueError("review_assignment_ref_mismatch")
        return self


def primary_reviews_digest(reviews: tuple[BlindReviewV1, BlindReviewV1]) -> str:
    return _domain_digest(
        _PRIMARY_REVIEW_DOMAIN,
        {"reviews": tuple(review.model_dump(mode="json") for review in reviews)},
    )


class AdjudicationV1(_ClosedEvaluationModel):
    assignment_ref: StrictStr
    frame_digest: StrictStr
    occurrence_ref: StrictStr
    reviewer_ref: StrictStr
    role: Literal[ReviewerRole.ADJUDICATOR] = ReviewerRole.ADJUDICATOR
    label_policy_revision: Literal["proven-public-audit-label-v1"] = (
        EVALUATION_LABEL_POLICY_REVISION
    )
    final_label: EvaluationLabel
    reason: AdjudicationReason
    primary_reviews_digest: StrictStr
    evidence_sha256: StrictStr
    model_decision_visible: Literal[False] = False
    primary_labels_visible: Literal[True] = True

    @model_validator(mode="after")
    def _third_reviewer(self) -> AdjudicationV1:
        digest_fields = (
            self.assignment_ref,
            self.frame_digest,
            self.occurrence_ref,
            self.reviewer_ref,
            self.primary_reviews_digest,
            self.evidence_sha256,
        )
        if any(not _is_lower_hex_64(value) for value in digest_fields):
            raise ValueError("adjudication_digest_invalid")
        if self.final_label is EvaluationLabel.INDETERMINATE:
            raise ValueError("adjudication_must_be_determinate")
        expected = derive_review_assignment_ref(
            frame_digest=self.frame_digest,
            occurrence_ref=self.occurrence_ref,
            reviewer_ref=self.reviewer_ref,
            role=ReviewerRole.ADJUDICATOR,
        )
        if self.assignment_ref != expected:
            raise ValueError("adjudication_assignment_ref_mismatch")
        return self


class OccurrenceReviewBundleV1(_ClosedEvaluationModel):
    frame_digest: StrictStr
    occurrence_ref: StrictStr
    primary_reviews: tuple[BlindReviewV1, BlindReviewV1]
    adjudication: AdjudicationV1 | None = None

    @model_validator(mode="after")
    def _review_roles_and_resolution(self) -> OccurrenceReviewBundleV1:
        if not _is_lower_hex_64(self.frame_digest) or not _is_lower_hex_64(self.occurrence_ref):
            raise ValueError("review_bundle_digest_invalid")
        if tuple(review.role for review in self.primary_reviews) != (
            ReviewerRole.PRIMARY_A,
            ReviewerRole.PRIMARY_B,
        ):
            raise ValueError("primary_review_roles_or_order_invalid")
        if len({review.reviewer_ref for review in self.primary_reviews}) != 2:
            raise ValueError("primary_reviewers_must_be_distinct")
        if any(
            review.frame_digest != self.frame_digest or review.occurrence_ref != self.occurrence_ref
            for review in self.primary_reviews
        ):
            raise ValueError("primary_review_scope_mismatch")
        labels = tuple(review.label for review in self.primary_reviews)
        requires_adjudication = labels[0] != labels[1] or EvaluationLabel.INDETERMINATE in labels
        if not requires_adjudication:
            if self.adjudication is not None:
                raise ValueError("adjudication_not_allowed_on_agreement")
            return self
        if self.adjudication is None:
            raise ValueError("adjudication_required")
        if (
            self.adjudication.frame_digest != self.frame_digest
            or self.adjudication.occurrence_ref != self.occurrence_ref
            or self.adjudication.primary_reviews_digest
            != primary_reviews_digest(self.primary_reviews)
        ):
            raise ValueError("adjudication_scope_or_binding_mismatch")
        if self.adjudication.reviewer_ref in {
            review.reviewer_ref for review in self.primary_reviews
        }:
            raise ValueError("adjudicator_must_be_third_reviewer")
        expected_reason = (
            AdjudicationReason.PRIMARY_INDETERMINATE
            if EvaluationLabel.INDETERMINATE in labels
            else AdjudicationReason.PRIMARY_DISAGREEMENT
        )
        if self.adjudication.reason is not expected_reason:
            raise ValueError("adjudication_reason_mismatch")
        return self

    def resolved_label(self) -> EvaluationLabel:
        if self.adjudication is not None:
            return self.adjudication.final_label
        return self.primary_reviews[0].label


class ShadowPairObservationV1(_ClosedEvaluationModel):
    pair_ref: StrictStr
    candidate_occurrence_ref: StrictStr
    unsafe_control_occurrence_ref: StrictStr
    shadow_decision_revision_sha256: StrictStr
    candidate_claimed_suppressed: Literal[True] = True
    unsafe_control_suppressed: StrictBool

    @model_validator(mode="after")
    def _raw_free_shadow_observation(self) -> ShadowPairObservationV1:
        digest_fields = (
            self.pair_ref,
            self.candidate_occurrence_ref,
            self.unsafe_control_occurrence_ref,
            self.shadow_decision_revision_sha256,
        )
        if any(not _is_lower_hex_64(value) for value in digest_fields):
            raise ValueError("shadow_observation_digest_invalid")
        if self.candidate_occurrence_ref == self.unsafe_control_occurrence_ref:
            raise ValueError("shadow_observation_occurrences_must_be_distinct")
        return self


class EvaluationAuditPackageV1(_ClosedEvaluationModel):
    schema_revision: Literal["pf-eval-package-v1"] = EVALUATION_PACKAGE_SCHEMA_REVISION
    protocol: EvaluationProtocolV1
    protocol_digest: StrictStr
    frame: FrozenSamplingFrameV1
    frame_digest: StrictStr
    review_bundles: tuple[OccurrenceReviewBundleV1, ...]
    observations: tuple[ShadowPairObservationV1, ...]
    labels_collected_after_frame_freeze: Literal[True] = True
    production_wired: Literal[False] = False

    @model_validator(mode="after")
    def _closed_audit_package(self) -> EvaluationAuditPackageV1:
        if not _is_lower_hex_64(self.protocol_digest) or not _is_lower_hex_64(self.frame_digest):
            raise ValueError("audit_package_digest_invalid")
        if self.protocol_digest != evaluation_protocol_digest(self.protocol):
            raise ValueError("audit_protocol_digest_mismatch")
        if self.frame.protocol_digest != self.protocol_digest:
            raise ValueError("frame_protocol_digest_mismatch")
        if self.frame.sample_seed != self.protocol.sample_seed:
            raise ValueError("frame_sample_seed_mismatch")
        if self.frame.target_pair_count != self.protocol.minimum_independent_pairs:
            raise ValueError("frame_target_count_mismatch")
        if self.frame_digest != sampling_frame_digest(self.frame):
            raise ValueError("audit_frame_digest_mismatch")

        review_refs = tuple(bundle.occurrence_ref for bundle in self.review_bundles)
        expected_review_refs = tuple(
            sorted(
                occurrence_ref
                for pair in self.frame.selected_pairs
                for occurrence_ref in (
                    pair.candidate.occurrence_ref,
                    pair.unsafe_control.occurrence_ref,
                )
            )
        )
        if review_refs != expected_review_refs:
            raise ValueError("review_bundle_set_or_order_mismatch")
        if any(bundle.frame_digest != self.frame_digest for bundle in self.review_bundles):
            raise ValueError("review_bundle_frame_mismatch")

        observation_refs = tuple(item.pair_ref for item in self.observations)
        expected_observation_refs = tuple(
            sorted(pair.pair_ref for pair in self.frame.selected_pairs)
        )
        if observation_refs != expected_observation_refs:
            raise ValueError("observation_set_or_order_mismatch")
        pair_by_ref = {pair.pair_ref: pair for pair in self.frame.selected_pairs}
        for observation in self.observations:
            pair = pair_by_ref[observation.pair_ref]
            if (
                observation.candidate_occurrence_ref != pair.candidate.occurrence_ref
                or observation.unsafe_control_occurrence_ref != pair.unsafe_control.occurrence_ref
            ):
                raise ValueError("observation_pair_scope_mismatch")
        return self


class KappaSummaryV1(_ClosedEvaluationModel):
    status: KappaStatus
    labeled_occurrence_count: StrictInt = Field(ge=0, le=2 * EVALUATION_MAX_INDEPENDENT_PAIRS)
    agreement_count: StrictInt = Field(ge=0, le=2 * EVALUATION_MAX_INDEPENDENT_PAIRS)
    disagreement_count: StrictInt = Field(ge=0, le=2 * EVALUATION_MAX_INDEPENDENT_PAIRS)
    kappa_numerator: StrictInt | None = None
    kappa_denominator: StrictInt | None = None
    kappa_ppm: StrictInt | None = Field(default=None, ge=-1_000_000, le=1_000_000)

    @model_validator(mode="after")
    def _coherent_kappa(self) -> KappaSummaryV1:
        if self.agreement_count + self.disagreement_count != self.labeled_occurrence_count:
            raise ValueError("kappa_counts_do_not_reconcile")
        defined_fields = (self.kappa_numerator, self.kappa_denominator, self.kappa_ppm)
        if self.status is KappaStatus.DEFINED:
            if self.labeled_occurrence_count == 0:
                raise ValueError("defined_kappa_requires_labels")
            numerator = self.kappa_numerator
            denominator = self.kappa_denominator
            ppm = self.kappa_ppm
            if numerator is None or denominator is None or ppm is None or denominator <= 0:
                raise ValueError("defined_kappa_missing_value")
            kappa = Fraction(numerator, denominator)
            if kappa.numerator != numerator or kappa.denominator != denominator:
                raise ValueError("defined_kappa_fraction_not_canonical")
            if not -1 <= kappa <= 1 or ppm != int(kappa * 1_000_000):
                raise ValueError("defined_kappa_value_mismatch")
        elif any(value is not None for value in defined_fields):
            raise ValueError("undefined_kappa_has_value")
        elif self.status is KappaStatus.NOT_AVAILABLE:
            if self.labeled_occurrence_count != 0:
                raise ValueError("unavailable_kappa_has_labels")
        elif (
            self.labeled_occurrence_count == 0
            or self.agreement_count != self.labeled_occurrence_count
        ):
            raise ValueError("no_variation_kappa_counts_invalid")
        return self


def cohen_kappa_summary(
    review_bundles: tuple[OccurrenceReviewBundleV1, ...],
) -> KappaSummaryV1:
    if not review_bundles:
        return KappaSummaryV1(
            status=KappaStatus.NOT_AVAILABLE,
            labeled_occurrence_count=0,
            agreement_count=0,
            disagreement_count=0,
        )
    labels_a = tuple(bundle.primary_reviews[0].label for bundle in review_bundles)
    labels_b = tuple(bundle.primary_reviews[1].label for bundle in review_bundles)
    total = len(review_bundles)
    agreement = sum(left is right for left, right in zip(labels_a, labels_b, strict=True))
    counts_a = Counter(labels_a)
    counts_b = Counter(labels_b)
    expected_numerator = sum(counts_a[label] * counts_b[label] for label in EvaluationLabel)
    numerator = agreement * total - expected_numerator
    denominator = total * total - expected_numerator
    if denominator == 0:
        return KappaSummaryV1(
            status=KappaStatus.UNDEFINED_NO_VARIATION,
            labeled_occurrence_count=total,
            agreement_count=agreement,
            disagreement_count=total - agreement,
        )
    kappa = Fraction(numerator, denominator)
    return KappaSummaryV1(
        status=KappaStatus.DEFINED,
        labeled_occurrence_count=total,
        agreement_count=agreement,
        disagreement_count=total - agreement,
        kappa_numerator=kappa.numerator,
        kappa_denominator=kappa.denominator,
        kappa_ppm=int(kappa * 1_000_000),
    )


def _binomial_tail_at_least(successes: int, total: int, probability: float) -> float:
    if probability <= 0.0:
        return 0.0
    if probability >= 1.0:
        return 1.0
    maximum_failures = total - successes
    log_probability = math.log(probability)
    log_failure = math.log1p(-probability)
    terms = [
        math.lgamma(total + 1)
        - math.lgamma(failures + 1)
        - math.lgamma(total - failures + 1)
        + failures * log_failure
        + (total - failures) * log_probability
        for failures in range(maximum_failures + 1)
    ]
    largest = max(terms)
    return min(1.0, math.exp(largest) * math.fsum(math.exp(term - largest) for term in terms))


def clopper_pearson_one_sided_lower_ppm(
    successes: int,
    total: int,
    *,
    confidence_level_ppm: int = EVALUATION_CONFIDENCE_LEVEL_PPM,
) -> int:
    if isinstance(successes, bool) or isinstance(total, bool):
        raise ValueError("sample_count_must_be_integer")
    if not isinstance(successes, int) or not isinstance(total, int):
        raise ValueError("sample_count_must_be_integer")
    if total < 0 or total > EVALUATION_MAX_INDEPENDENT_PAIRS:
        raise ValueError("sample_count_out_of_range")
    if successes < 0 or successes > total:
        raise ValueError("success_count_out_of_range")
    if not 1 <= confidence_level_ppm <= 999_999:
        raise ValueError("confidence_level_out_of_range")
    if successes == 0:
        return 0
    alpha = 1.0 - confidence_level_ppm / 1_000_000
    if successes == total:
        lower = alpha ** (1.0 / total)
    else:
        low = 0.0
        high = successes / total
        for _ in range(80):
            midpoint = (low + high) / 2.0
            if _binomial_tail_at_least(successes, total, midpoint) < alpha:
                low = midpoint
            else:
                high = midpoint
        lower = low
    return int(max(0, min(1_000_000, math.floor(lower * 1_000_000))))


class EvaluationFailureReason(str, Enum):
    UNSAFE_CONTROL_LABEL_INVALID = "unsafe_control_label_invalid"
    UNSAFE_CONTROL_SUPPRESSED = "unsafe_control_suppressed"
    SHADOW_SUPPRESSION_OVERTURNED = "shadow_suppression_overturned"
    INDEPENDENT_SAMPLE_INSUFFICIENT = "independent_sample_insufficient"
    PRECISION_LOWER_BOUND_BELOW_GATE = "precision_lower_bound_below_gate"


def _evaluation_outcome(
    *,
    independent_pair_count: int,
    reviewer_overturn_count: int,
    unsafe_control_suppressed_count: int,
    unsafe_control_label_invalid_count: int,
    precision_lower_bound_ppm: int,
) -> tuple[EvaluationGateStatus, tuple[EvaluationFailureReason, ...]]:
    reasons: list[EvaluationFailureReason] = []
    if unsafe_control_label_invalid_count:
        reasons.append(EvaluationFailureReason.UNSAFE_CONTROL_LABEL_INVALID)
    if unsafe_control_suppressed_count:
        reasons.append(EvaluationFailureReason.UNSAFE_CONTROL_SUPPRESSED)
    if reviewer_overturn_count:
        reasons.append(EvaluationFailureReason.SHADOW_SUPPRESSION_OVERTURNED)

    if reasons:
        if (
            independent_pair_count >= EVALUATION_MINIMUM_INDEPENDENT_PAIRS
            and precision_lower_bound_ppm < EVALUATION_PRECISION_THRESHOLD_PPM
        ):
            reasons.append(EvaluationFailureReason.PRECISION_LOWER_BOUND_BELOW_GATE)
        return EvaluationGateStatus.FAIL, tuple(reasons)
    if independent_pair_count < EVALUATION_MINIMUM_INDEPENDENT_PAIRS:
        reasons.append(EvaluationFailureReason.INDEPENDENT_SAMPLE_INSUFFICIENT)
        return EvaluationGateStatus.INSUFFICIENT_SAMPLE, tuple(reasons)
    if precision_lower_bound_ppm < EVALUATION_PRECISION_THRESHOLD_PPM:
        reasons.append(EvaluationFailureReason.PRECISION_LOWER_BOUND_BELOW_GATE)
        return EvaluationGateStatus.FAIL, tuple(reasons)
    return EvaluationGateStatus.PASS, ()


class EvaluationResultV1(_ClosedEvaluationModel):
    schema_revision: Literal["pf-eval-result-v1"] = EVALUATION_RESULT_SCHEMA_REVISION
    status: EvaluationGateStatus
    protocol_digest: StrictStr
    frame_digest: StrictStr
    independent_pair_count: StrictInt = Field(ge=0, le=EVALUATION_MAX_INDEPENDENT_PAIRS)
    audited_suppression_count: StrictInt = Field(ge=0, le=EVALUATION_MAX_INDEPENDENT_PAIRS)
    correct_suppression_count: StrictInt = Field(ge=0, le=EVALUATION_MAX_INDEPENDENT_PAIRS)
    reviewer_overturn_count: StrictInt = Field(ge=0, le=EVALUATION_MAX_INDEPENDENT_PAIRS)
    unsafe_control_suppressed_count: StrictInt = Field(
        ge=0,
        le=EVALUATION_MAX_INDEPENDENT_PAIRS,
    )
    unsafe_control_label_invalid_count: StrictInt = Field(
        ge=0,
        le=EVALUATION_MAX_INDEPENDENT_PAIRS,
    )
    precision_one_sided_95_lower_ppm: StrictInt = Field(ge=0, le=1_000_000)
    precision_lower_bound_gate_ppm: Literal[995000] = EVALUATION_PRECISION_THRESHOLD_PPM
    kappa: KappaSummaryV1
    failure_reasons: tuple[EvaluationFailureReason, ...]
    statistical_precision_claim_allowed: StrictBool
    production_activation_allowed: Literal[False] = False

    @model_validator(mode="after")
    def _truthful_result(self) -> EvaluationResultV1:
        if any(not _is_lower_hex_64(value) for value in (self.protocol_digest, self.frame_digest)):
            raise ValueError("result_digest_invalid")
        if self.independent_pair_count != self.audited_suppression_count:
            raise ValueError("audit_denominator_mismatch")
        if (
            self.correct_suppression_count + self.reviewer_overturn_count
            != self.audited_suppression_count
        ):
            raise ValueError("suppression_counts_do_not_reconcile")
        if (
            self.unsafe_control_suppressed_count > self.independent_pair_count
            or self.unsafe_control_label_invalid_count > self.independent_pair_count
        ):
            raise ValueError("unsafe_control_counts_exceed_denominator")
        if self.kappa.labeled_occurrence_count != 2 * self.independent_pair_count:
            raise ValueError("result_kappa_denominator_mismatch")
        expected_lower_ppm = clopper_pearson_one_sided_lower_ppm(
            self.correct_suppression_count,
            self.audited_suppression_count,
        )
        if self.precision_one_sided_95_lower_ppm != expected_lower_ppm:
            raise ValueError("result_precision_mismatch")
        expected_status, expected_reasons = _evaluation_outcome(
            independent_pair_count=self.independent_pair_count,
            reviewer_overturn_count=self.reviewer_overturn_count,
            unsafe_control_suppressed_count=self.unsafe_control_suppressed_count,
            unsafe_control_label_invalid_count=self.unsafe_control_label_invalid_count,
            precision_lower_bound_ppm=self.precision_one_sided_95_lower_ppm,
        )
        if self.status is not expected_status or self.failure_reasons != expected_reasons:
            raise ValueError("result_outcome_mismatch")
        if self.statistical_precision_claim_allowed is not (
            expected_status is EvaluationGateStatus.PASS
        ):
            raise ValueError("result_statistical_claim_mismatch")
        return self


def evaluate_audit_package(package: EvaluationAuditPackageV1) -> EvaluationResultV1:
    reviews = {bundle.occurrence_ref: bundle for bundle in package.review_bundles}
    observations = {item.pair_ref: item for item in package.observations}
    correct = 0
    overturned = 0
    unsafe_suppressed = 0
    unsafe_label_invalid = 0
    for pair in package.frame.selected_pairs:
        candidate_label = reviews[pair.candidate.occurrence_ref].resolved_label()
        control_label = reviews[pair.unsafe_control.occurrence_ref].resolved_label()
        if candidate_label is EvaluationLabel.SAFE_TO_SUPPRESS:
            correct += 1
        else:
            overturned += 1
        if control_label is not EvaluationLabel.MUST_RETAIN:
            unsafe_label_invalid += 1
        if observations[pair.pair_ref].unsafe_control_suppressed:
            unsafe_suppressed += 1

    denominator = len(package.frame.selected_pairs)
    lower_ppm = clopper_pearson_one_sided_lower_ppm(correct, denominator)
    status, reasons = _evaluation_outcome(
        independent_pair_count=denominator,
        reviewer_overturn_count=overturned,
        unsafe_control_suppressed_count=unsafe_suppressed,
        unsafe_control_label_invalid_count=unsafe_label_invalid,
        precision_lower_bound_ppm=lower_ppm,
    )

    return EvaluationResultV1(
        status=status,
        protocol_digest=package.protocol_digest,
        frame_digest=package.frame_digest,
        independent_pair_count=denominator,
        audited_suppression_count=denominator,
        correct_suppression_count=correct,
        reviewer_overturn_count=overturned,
        unsafe_control_suppressed_count=unsafe_suppressed,
        unsafe_control_label_invalid_count=unsafe_label_invalid,
        precision_one_sided_95_lower_ppm=lower_ppm,
        kappa=cohen_kappa_summary(package.review_bundles),
        failure_reasons=tuple(reasons),
        statistical_precision_claim_allowed=status is EvaluationGateStatus.PASS,
    )


class EvaluationPublicSummaryV1(_ClosedEvaluationModel):
    schema_revision: Literal["pf-eval-public-v1"] = EVALUATION_PUBLIC_SCHEMA_REVISION
    status: EvaluationGateStatus
    independent_pair_count: StrictInt = Field(ge=0, le=EVALUATION_MAX_INDEPENDENT_PAIRS)
    reviewer_overturn_count: StrictInt = Field(ge=0, le=EVALUATION_MAX_INDEPENDENT_PAIRS)
    unsafe_control_suppressed_count: StrictInt = Field(
        ge=0,
        le=EVALUATION_MAX_INDEPENDENT_PAIRS,
    )
    precision_one_sided_95_lower_ppm: StrictInt = Field(ge=0, le=1_000_000)
    kappa_status: KappaStatus
    kappa_ppm: StrictInt | None = Field(default=None, ge=-1_000_000, le=1_000_000)
    reviewer_disagreement_count: StrictInt = Field(
        ge=0,
        le=2 * EVALUATION_MAX_INDEPENDENT_PAIRS,
    )
    failure_reasons: tuple[EvaluationFailureReason, ...]
    statistical_precision_claim_allowed: StrictBool
    production_activation_allowed: Literal[False] = False

    @model_validator(mode="after")
    def _truthful_public_summary(self) -> EvaluationPublicSummaryV1:
        if (
            self.reviewer_overturn_count > self.independent_pair_count
            or self.unsafe_control_suppressed_count > self.independent_pair_count
        ):
            raise ValueError("public_summary_counts_exceed_denominator")
        total_labeled_occurrences = 2 * self.independent_pair_count
        if self.reviewer_disagreement_count > total_labeled_occurrences:
            raise ValueError("public_summary_kappa_denominator_mismatch")
        if self.independent_pair_count == 0:
            if self.kappa_status is not KappaStatus.NOT_AVAILABLE:
                raise ValueError("public_summary_kappa_status_mismatch")
        elif self.kappa_status is KappaStatus.NOT_AVAILABLE:
            raise ValueError("public_summary_kappa_status_mismatch")
        if (self.kappa_status is KappaStatus.DEFINED) is (self.kappa_ppm is None):
            raise ValueError("public_summary_kappa_value_mismatch")
        if (
            self.kappa_status is KappaStatus.UNDEFINED_NO_VARIATION
            and self.reviewer_disagreement_count != 0
        ):
            raise ValueError("public_summary_no_variation_disagreement")

        invalid_control_label = (
            EvaluationFailureReason.UNSAFE_CONTROL_LABEL_INVALID in self.failure_reasons
        )
        expected_status, expected_reasons = _evaluation_outcome(
            independent_pair_count=self.independent_pair_count,
            reviewer_overturn_count=self.reviewer_overturn_count,
            unsafe_control_suppressed_count=self.unsafe_control_suppressed_count,
            unsafe_control_label_invalid_count=int(invalid_control_label),
            precision_lower_bound_ppm=self.precision_one_sided_95_lower_ppm,
        )
        if self.status is not expected_status or self.failure_reasons != expected_reasons:
            raise ValueError("public_summary_outcome_mismatch")
        if self.statistical_precision_claim_allowed is not (
            expected_status is EvaluationGateStatus.PASS
        ):
            raise ValueError("public_summary_statistical_claim_mismatch")
        return self


def project_public_evaluation_summary(result: EvaluationResultV1) -> EvaluationPublicSummaryV1:
    return EvaluationPublicSummaryV1(
        status=result.status,
        independent_pair_count=result.independent_pair_count,
        reviewer_overturn_count=result.reviewer_overturn_count,
        unsafe_control_suppressed_count=result.unsafe_control_suppressed_count,
        precision_one_sided_95_lower_ppm=result.precision_one_sided_95_lower_ppm,
        kappa_status=result.kappa.status,
        kappa_ppm=result.kappa.kappa_ppm,
        reviewer_disagreement_count=result.kappa.disagreement_count,
        failure_reasons=result.failure_reasons,
        statistical_precision_claim_allowed=result.statistical_precision_claim_allowed,
    )


def evaluation_package_canonical_bytes(package: EvaluationAuditPackageV1) -> bytes:
    payload = package.model_dump(mode="json")
    if _contains_forbidden_field(payload):
        raise ValueError("forbidden_evaluation_field")
    encoded = _canonical_json_bytes(payload)
    if len(encoded) > EVALUATION_MAX_ENCODED_BYTES:
        raise ValueError("evaluation_package_too_large")
    return encoded


def evaluation_package_digest(package: EvaluationAuditPackageV1) -> str:
    return hashlib.sha256(_PACKAGE_DOMAIN + evaluation_package_canonical_bytes(package)).hexdigest()


def _reject_json_constant(value: str) -> NoReturn:
    raise ValueError(f"non_finite_json_number:{value}")


def _reject_json_float(value: str) -> NoReturn:
    raise ValueError(f"floating_json_number:{value}")


def _reject_duplicate_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate_json_key")
        result[key] = value
    return result


def _parse_strict_json(payload: bytes) -> object:
    try:
        text = payload.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError("evaluation_payload_not_utf8") from exc
    return json.loads(
        text,
        object_pairs_hook=_reject_duplicate_pairs,
        parse_constant=_reject_json_constant,
        parse_float=_reject_json_float,
    )


class EvaluationVerificationStatus(str, Enum):
    VERIFIED = "verified"
    FAILED_CLOSED = "failed_closed"


class EvaluationVerificationFailure(str, Enum):
    PAYLOAD_TOO_LARGE = "payload_too_large"
    MALFORMED_JSON = "malformed_json"
    NONCANONICAL_PAYLOAD = "noncanonical_payload"
    FORBIDDEN_FIELD = "forbidden_field"
    SCHEMA_INVALID = "schema_invalid"
    PROTOCOL_MISMATCH = "protocol_mismatch"
    FRAME_MISMATCH = "frame_mismatch"
    PACKAGE_MISMATCH = "package_mismatch"


@dataclass(frozen=True)
class EvaluationVerificationResult:
    status: EvaluationVerificationStatus
    reason: EvaluationVerificationFailure | None
    package: EvaluationAuditPackageV1 | None = field(default=None, repr=False)
    evaluation: EvaluationResultV1 | None = None

    @property
    def verified(self) -> bool:
        return self.status is EvaluationVerificationStatus.VERIFIED


@dataclass(frozen=True)
class EvaluationVerificationFailureRule:
    reason: EvaluationVerificationFailure
    completeness_issue: Literal["heldout_evaluation_unavailable"] = EVALUATION_COMPLETENESS_ISSUE
    statistical_claim_allowed: Literal[False] = False
    production_activation_allowed: Literal[False] = False


EVALUATION_VERIFICATION_FAILURE_CONTRACT: tuple[EvaluationVerificationFailureRule, ...] = tuple(
    EvaluationVerificationFailureRule(reason) for reason in EvaluationVerificationFailure
)


def _verification_failed(
    reason: EvaluationVerificationFailure,
) -> EvaluationVerificationResult:
    return EvaluationVerificationResult(
        status=EvaluationVerificationStatus.FAILED_CLOSED,
        reason=reason,
    )


def verify_encoded_evaluation_package(
    payload: bytes,
    *,
    expected_protocol_digest: str,
    expected_frame_digest: str,
    expected_package_digest: str,
) -> EvaluationVerificationResult:
    if not isinstance(payload, bytes) or len(payload) > EVALUATION_MAX_ENCODED_BYTES:
        return _verification_failed(EvaluationVerificationFailure.PAYLOAD_TOO_LARGE)
    try:
        parsed = _parse_strict_json(payload)
    except ValueError:
        return _verification_failed(EvaluationVerificationFailure.MALFORMED_JSON)
    if not isinstance(parsed, dict):
        return _verification_failed(EvaluationVerificationFailure.SCHEMA_INVALID)
    if _contains_forbidden_field(parsed):
        return _verification_failed(EvaluationVerificationFailure.FORBIDDEN_FIELD)
    try:
        if _canonical_json_bytes(parsed) != payload:
            return _verification_failed(EvaluationVerificationFailure.NONCANONICAL_PAYLOAD)
        package = EvaluationAuditPackageV1.model_validate(parsed)
    except ValueError:
        return _verification_failed(EvaluationVerificationFailure.SCHEMA_INVALID)
    if package.protocol_digest != expected_protocol_digest:
        return _verification_failed(EvaluationVerificationFailure.PROTOCOL_MISMATCH)
    if package.frame_digest != expected_frame_digest:
        return _verification_failed(EvaluationVerificationFailure.FRAME_MISMATCH)
    if evaluation_package_digest(package) != expected_package_digest:
        return _verification_failed(EvaluationVerificationFailure.PACKAGE_MISMATCH)
    evaluation = evaluate_audit_package(package)
    return EvaluationVerificationResult(
        status=EvaluationVerificationStatus.VERIFIED,
        reason=None,
        package=package,
        evaluation=evaluation,
    )


__all__ = [
    "AdjudicationReason",
    "AdjudicationV1",
    "BlindReviewV1",
    "EVALUATION_BOUNDARY_INVENTORY",
    "EVALUATION_CANONICALIZATION",
    "EVALUATION_COMPLETENESS_ISSUE",
    "EVALUATION_CONFIDENCE_LEVEL_PPM",
    "EVALUATION_CONFIDENCE_METHOD",
    "EVALUATION_EXCLUSION_RULE_IDS",
    "EVALUATION_INCLUSION_RULE_IDS",
    "EVALUATION_LABEL_POLICY_REVISION",
    "EVALUATION_MAX_ENCODED_BYTES",
    "EVALUATION_MAX_INDEPENDENT_PAIRS",
    "EVALUATION_MINIMUM_INDEPENDENT_PAIRS",
    "EVALUATION_PACKAGE_SCHEMA_REVISION",
    "EVALUATION_PRECISION_THRESHOLD_PPM",
    "EVALUATION_PROTOCOL_SCHEMA_REVISION",
    "EVALUATION_RESULT_SCHEMA_REVISION",
    "EVALUATION_SAMPLE_SEED",
    "EVALUATION_SAMPLING_ALGORITHM",
    "EVALUATION_UNIT_KIND",
    "EVALUATION_VERIFICATION_FAILURE_CONTRACT",
    "EvaluationAuditPackageV1",
    "EvaluationBoundaryFacet",
    "EvaluationBoundaryInventoryItem",
    "EvaluationFailureReason",
    "EvaluationGateStatus",
    "EvaluationLabel",
    "EvaluationPairV1",
    "EvaluationProtocolV1",
    "EvaluationPublicSummaryV1",
    "EvaluationResultV1",
    "EvaluationSplit",
    "EvaluationStratum",
    "EvaluationVerificationFailure",
    "EvaluationVerificationResult",
    "EvaluationVerificationStatus",
    "FORBIDDEN_EVALUATION_FIELD_NAMES",
    "FrozenSamplingFrameV1",
    "KappaStatus",
    "KappaSummaryV1",
    "OccurrenceReviewBundleV1",
    "PF_EVAL_PROTOCOL_V1",
    "ReviewerRole",
    "SamplingExclusionV1",
    "ShadowPairObservationV1",
    "SourceBoundOccurrenceV1",
    "SplitProvenanceSetV1",
    "SplitProvenanceV1",
    "StratumContractV1",
    "clopper_pearson_one_sided_lower_ppm",
    "cohen_kappa_summary",
    "derive_occurrence_ref",
    "derive_pair_ref",
    "derive_review_assignment_ref",
    "evaluate_audit_package",
    "evaluation_package_canonical_bytes",
    "evaluation_package_digest",
    "evaluation_protocol_digest",
    "freeze_sampling_frame",
    "primary_reviews_digest",
    "project_public_evaluation_summary",
    "protocol_canonical_bytes",
    "protocol_wire_payload",
    "sampling_frame_digest",
    "verify_encoded_evaluation_package",
]
