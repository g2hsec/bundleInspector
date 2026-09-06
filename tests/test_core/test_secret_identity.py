from __future__ import annotations

import json
import subprocess
import sys
from dataclasses import FrozenInstanceError, replace
from pathlib import Path
from typing import Any, cast

import pytest
from pydantic import ValidationError

from bundleInspector.core.decision_state import (
    DecisionDisposition,
    DecisionMembership,
    DecisionState,
    DecisionTriage,
    ObservationValidity,
)
from bundleInspector.core.secret_identity import (
    IDENTITY_AUTHORITY_INVENTORY,
    IDENTITY_FAILURE_CONTRACT,
    IDENTITY_THREAT_MODEL,
    MAX_SECRET_IDENTITY_TOKEN_ATTEMPTS,
    SECRET_IDENTITY_ALGORITHM,
    SECRET_IDENTITY_CANONICALIZATION_REVISION,
    SECRET_IDENTITY_SCHEMA_REVISION,
    FindingGroupRef,
    IdentityAuthorityFacet,
    IdentityFailureReason,
    IdentityGroupingDisposition,
    IdentityIssuanceStatus,
    IdentityReviewContextDisposition,
    IdentityThreatCapability,
    IdentityVerificationResult,
    IdentityVerificationStatus,
    SecretIdentityAuthority,
    SecretIdentityBinding,
    SecretIdentityDomain,
    SecretIdentityKey,
    SecretIdentityKeyring,
    SecretOccurrenceInput,
    encode_secret_identity_authority,
    issue_secret_identity_authority,
    resolve_secret_identity_groups,
    secret_identity_authority_digest,
    secret_identity_unsigned_canonical_bytes,
    verify_encoded_secret_identity_authority,
    verify_secret_identity_authority,
)
from bundleInspector.core.semantic_sarg import SargOccurrenceIdentity

_KEY_A = bytes(range(32))
_KEY_B = bytes(range(32, 64))
_WRONG_KEY = b"z" * 32
_ISSUED_AT = "2026-08-19T00:00:00Z"
_AUTHORITY_ID = bytes.fromhex("00112233445566778899aabbccddeeff")


class _ByteSource:
    def __init__(self, *values: bytes) -> None:
        self.values = values
        self.calls = 0

    def __call__(self) -> bytes:
        if self.calls >= len(self.values):
            raise AssertionError("synthetic byte source exhausted")
        value = self.values[self.calls]
        self.calls += 1
        return value


class _ExplodingSource:
    def __call__(self) -> bytes:
        raise AssertionError("idempotent replay must not request randomness")


def _state() -> DecisionState:
    return DecisionState(
        observation_validity=ObservationValidity.VALID,
        disposition=DecisionDisposition.NEEDS_REVIEW,
        membership=DecisionMembership.CANONICAL_FINDING,
        triage_state=DecisionTriage.PRIMARY,
    )


def _occurrence(
    finding_id: str,
    raw: bytes,
    *,
    start: int = 10,
    domain: SecretIdentityDomain = SecretIdentityDomain.GENERIC_CREDENTIAL,
    digest_character: str = "a",
    state: DecisionState | None = None,
) -> SecretOccurrenceInput:
    return SecretOccurrenceInput(
        finding_id=finding_id,
        identity_domain=domain,
        raw_secret=raw,
        occurrence_identity=SargOccurrenceIdentity(
            file_hash="semantic-source-revision",
            source_start=start,
            source_end=start + 4,
            subject_sha256=digest_character * 64,
        ),
        decision_state=state or _state(),
    )


def _keyring(
    *,
    active: str = "key-a",
    key_a: bytes = _KEY_A,
    include_b: bool = False,
    key_b: bytes = _KEY_B,
) -> SecretIdentityKeyring:
    keys = [SecretIdentityKey("key-a", key_a)]
    if include_b:
        keys.append(SecretIdentityKey("key-b", key_b))
    return SecretIdentityKeyring(active_key_id=active, keys=tuple(keys))


def _binding(
    report_id: str,
    revision: int,
    occurrences: tuple[SecretOccurrenceInput, ...],
    *,
    keyring: SecretIdentityKeyring | None = None,
) -> SecretIdentityBinding:
    return SecretIdentityBinding(
        report_id=report_id,
        issuance_revision=revision,
        finding_ids=tuple(sorted(item.finding_id for item in occurrences)),
        keyring=keyring or _keyring(),
    )


def _issue(
    report_id: str,
    occurrences: tuple[SecretOccurrenceInput, ...],
    *,
    revision: int = 1,
    keyring: SecretIdentityKeyring | None = None,
    existing: object | None = None,
    previous: IdentityVerificationResult | None = None,
    token_source: Any = None,
    authority_id_source: Any = None,
) -> Any:
    if token_source is None:
        token_source = _ByteSource(
            bytes.fromhex("101112131415161718191a1b1c1d1e1f"),
            bytes.fromhex("202122232425262728292a2b2c2d2e2f"),
            bytes.fromhex("303132333435363738393a3b3c3d3e3f"),
            bytes.fromhex("404142434445464748494a4b4c4d4e4f"),
        )
    if authority_id_source is None:
        authority_id_source = _ByteSource(_AUTHORITY_ID)
    return issue_secret_identity_authority(
        _binding(report_id, revision, occurrences, keyring=keyring),
        occurrences,
        issued_at=_ISSUED_AT,
        existing_authority=existing,
        verified_previous=previous,
        token_source=token_source,
        authority_id_source=authority_id_source,
    )


def _authority(result: Any) -> SecretIdentityAuthority:
    assert result.status is not IdentityIssuanceStatus.FAILED_CLOSED
    authority = result.authority
    assert type(authority) is SecretIdentityAuthority
    return authority


def _refs(authority: SecretIdentityAuthority) -> dict[str, str]:
    return {item.finding_id: item.group_token for item in authority.finding_group_refs}


def _tampered(authority: SecretIdentityAuthority, **updates: object) -> dict[str, object]:
    payload = authority.model_dump(mode="json")
    payload.update(updates)
    return payload


def test_inventory_covers_each_pf_identity_authority_facet_once() -> None:
    facets = tuple(item.facet for item in IDENTITY_AUTHORITY_INVENTORY)

    assert facets == tuple(IdentityAuthorityFacet)
    assert len(set(facets)) == len(facets)
    assert all(item.current_anchors and item.invariant for item in IDENTITY_AUTHORITY_INVENTORY)
    assert any(
        anchor.endswith("dashboard_reporter._report_local_secret_group_refs")
        for item in IDENTITY_AUTHORITY_INVENTORY
        for anchor in item.current_anchors
    )


def test_threat_model_is_explicit_about_key_compromise_boundary() -> None:
    assumptions = {item.capability: item for item in IDENTITY_THREAT_MODEL}

    assert set(assumptions) == set(IdentityThreatCapability)
    assert assumptions[IdentityThreatCapability.MODIFY_AUTHORITY_BYTES].attacker_has_capability
    key_access = assumptions[IdentityThreatCapability.ACCESS_LOCAL_AUTHORITY_KEY]
    assert not key_access.attacker_has_capability
    assert key_access.contract_claim == "key_compromise_is_not_claimed_as_detectable"


def test_every_failure_has_the_same_conservative_non_public_contract() -> None:
    assert set(IDENTITY_FAILURE_CONTRACT) == set(IdentityFailureReason)
    assert all(
        item.grouping is IdentityGroupingDisposition.UNGROUPED
        and item.review_context is IdentityReviewContextDisposition.COLLAPSED
        and item.retain_decision_state
        and not item.public_value_hash_allowed
        and item.completeness_issue
        for item in IDENTITY_FAILURE_CONTRACT.values()
    )


def test_occurrence_input_consumes_pf_state_and_pf_semantic_identity_without_repr_leak() -> None:
    raw = b"PF-IDENTITY-RAW-CANARY"
    occurrence = _occurrence("finding-a", raw)

    assert type(occurrence.decision_state) is DecisionState
    assert type(occurrence.occurrence_identity) is SargOccurrenceIdentity
    assert raw.decode() not in repr(occurrence)
    assert not hasattr(occurrence, "model_dump")
    with pytest.raises(FrozenInstanceError):
        occurrence.finding_id = "changed"  # type: ignore[misc]


@pytest.mark.parametrize(
    ("updates", "error"),
    (
        ({"raw_secret": "raw"}, "raw_secret_must_be_non_empty_bytes"),
        ({"raw_secret": b""}, "raw_secret_must_be_non_empty_bytes"),
        ({"identity_domain": "generic_credential"}, "identity_domain_must_be_closed_enum"),
        ({"occurrence_identity": object()}, "occurrence_identity_must_be_sarg_identity"),
        ({"decision_state": object()}, "decision_state_must_be_pf_state"),
    ),
)
def test_occurrence_input_rejects_untyped_or_raw_invalid_values(
    updates: dict[str, object],
    error: str,
) -> None:
    payload: dict[str, object] = {
        "finding_id": "finding-a",
        "identity_domain": SecretIdentityDomain.GENERIC_CREDENTIAL,
        "raw_secret": b"not-public",
        "occurrence_identity": _occurrence("seed", b"seed").occurrence_identity,
        "decision_state": _state(),
    }
    payload.update(updates)

    with pytest.raises((TypeError, ValueError), match=error):
        SecretOccurrenceInput(**cast(Any, payload))


def test_occurrence_input_revalidates_a_forged_pf_state() -> None:
    forged = DecisionState.model_construct(
        observation_validity=ObservationValidity.INVALID,
        disposition=DecisionDisposition.CONFIRMED,
        membership=DecisionMembership.CANONICAL_FINDING,
        triage_state=DecisionTriage.PRIMARY,
    )

    with pytest.raises(ValidationError, match="decision_state_combination_not_allowed"):
        _occurrence("finding-a", b"secret", state=forged)


def test_initial_issuance_groups_exact_raw_bytes_within_one_identity_domain() -> None:
    occurrences = (
        _occurrence("finding-b", b"same-secret", start=30, digest_character="b"),
        _occurrence("finding-a", b"same-secret", start=10),
        _occurrence("finding-c", b"different-secret", start=20, digest_character="c"),
    )
    token_source = _ByteSource(b"\x10" * 16, b"\x20" * 16)

    result = _issue("report-a", occurrences, token_source=token_source)
    authority = _authority(result)
    refs = _refs(authority)

    assert result.status is IdentityIssuanceStatus.ISSUED
    assert result.verification.verified
    assert token_source.calls == 2
    assert refs["finding-a"] == refs["finding-b"]
    assert refs["finding-c"] != refs["finding-a"]
    assert tuple(ref.finding_id for ref in authority.finding_group_refs) == (
        "finding-a",
        "finding-b",
        "finding-c",
    )


def test_same_raw_bytes_in_different_versioned_domains_never_merge() -> None:
    occurrences = (
        _occurrence(
            "finding-a",
            b"same-secret",
            domain=SecretIdentityDomain.GENERIC_CREDENTIAL,
        ),
        _occurrence(
            "finding-b",
            b"same-secret",
            start=20,
            domain=SecretIdentityDomain.PROVIDER_CREDENTIAL,
        ),
    )

    refs = _refs(_authority(_issue("report-a", occurrences)))

    assert refs["finding-a"] != refs["finding-b"]


def test_input_reorder_does_not_change_canonical_mapping_with_fixed_random_sources() -> None:
    forward = (
        _occurrence("finding-a", b"alpha", start=10),
        _occurrence("finding-b", b"beta", start=20, digest_character="b"),
    )
    reverse = tuple(reversed(forward))

    first = _authority(_issue("report-a", forward))
    second = _authority(_issue("report-a", reverse))

    assert encode_secret_identity_authority(first) == encode_secret_identity_authority(second)


def test_authority_record_is_raw_free_and_has_no_value_hash_or_semantic_subject_hash() -> None:
    raw = b"PF-IDENTITY-PUBLIC-LEAK-CANARY"
    occurrence = _occurrence("finding-a", raw, digest_character="f")
    authority = _authority(_issue("report-a", (occurrence,)))
    encoded = encode_secret_identity_authority(authority)
    schema = json.dumps(SecretIdentityAuthority.model_json_schema(), sort_keys=True)

    assert raw not in encoded
    assert b"value_hash" not in encoded
    assert b"f" * 64 not in encoded
    assert "raw_secret" not in schema
    assert "value_hash" not in schema
    assert set(authority.model_dump()) == {
        "version",
        "report_id",
        "authority_id",
        "issuance_revision",
        "canonicalization_revision",
        "algorithm",
        "key_id",
        "issued_at",
        "previous_authority_digest",
        "finding_group_refs",
        "authority_mac",
    }


def test_report_binding_makes_equal_raw_and_even_equal_nonce_unlinkable_across_reports() -> None:
    first_occurrence = (_occurrence("finding-a", b"same-secret"),)
    second_occurrence = (_occurrence("finding-a", b"same-secret"),)
    same_nonce = b"\x55" * 16

    first = _authority(_issue("report-a", first_occurrence, token_source=_ByteSource(same_nonce)))
    second = _authority(_issue("report-b", second_occurrence, token_source=_ByteSource(same_nonce)))

    assert _refs(first)["finding-a"] != _refs(second)["finding-a"]
    assert first.authority_mac != second.authority_mac


def test_fixed_canonical_mac_vector() -> None:
    occurrence = (_occurrence("finding-a", b"vector-secret"),)
    authority = _authority(
        _issue(
            "report-vector",
            occurrence,
            token_source=_ByteSource(bytes.fromhex("101112131415161718191a1b1c1d1e1f")),
        )
    )

    assert authority.version == 3
    assert authority.algorithm == SECRET_IDENTITY_ALGORITHM
    assert authority.canonicalization_revision == SECRET_IDENTITY_CANONICALIZATION_REVISION
    assert SECRET_IDENTITY_SCHEMA_REVISION == "secret-identity-v3"
    assert secret_identity_unsigned_canonical_bytes(authority) == (
        b'{"algorithm":"hmac-sha256","authority_id":"00112233445566778899aabbccddeeff",'
        b'"canonicalization_revision":"canonical-ijson-v1","finding_group_refs":['
        b'{"finding_id":"finding-a","group_token":"a601b7c2507ae7cf17a158e60b392397"}],'
        b'"issuance_revision":1,"issued_at":"2026-08-19T00:00:00Z","key_id":"key-a",'
        b'"previous_authority_digest":null,"report_id":"report-vector","version":3}'
    )
    assert authority.authority_mac == (
        "4e906792637fae7b76877036b43b35412752bfdefdbe84bcbb44638c1cecb65e"
    )


def test_exact_binding_and_mac_verify_and_resolve_groups() -> None:
    occurrences = (
        _occurrence("finding-a", b"same"),
        _occurrence("finding-b", b"same", start=20),
    )
    binding = _binding("report-a", 1, occurrences)
    authority = _authority(_issue("report-a", occurrences))

    verification = verify_secret_identity_authority(authority, binding)
    resolved = resolve_secret_identity_groups(verification, binding.finding_ids)

    assert verification.status is IdentityVerificationStatus.VERIFIED
    assert verification.grouping is IdentityGroupingDisposition.VERIFIED_GROUPS
    assert verification.review_context is IdentityReviewContextDisposition.PRESERVED
    assert all(item.merge_allowed and item.group_token for item in resolved)
    assert resolved[0].group_token == resolved[1].group_token


def test_wrong_report_fails_closed_and_exposes_no_group_token() -> None:
    occurrences = (_occurrence("finding-a", b"secret"),)
    authority = _authority(_issue("report-a", occurrences))
    wrong_binding = _binding("report-b", 1, occurrences)

    verification = verify_secret_identity_authority(authority, wrong_binding)
    resolved = resolve_secret_identity_groups(verification, wrong_binding.finding_ids)

    assert verification.failure_reason is IdentityFailureReason.WRONG_REPORT
    assert verification.authority is None
    assert all(not item.merge_allowed and item.group_token is None for item in resolved)


def test_wrong_revision_fails_closed() -> None:
    occurrences = (_occurrence("finding-a", b"secret"),)
    authority = _authority(_issue("report-a", occurrences))

    verification = verify_secret_identity_authority(
        authority,
        _binding("report-a", 2, occurrences),
    )

    assert verification.failure_reason is IdentityFailureReason.WRONG_REVISION
    assert verification.grouping is IdentityGroupingDisposition.UNGROUPED


def test_wrong_key_material_and_unknown_key_id_both_fail_closed() -> None:
    occurrences = (_occurrence("finding-a", b"secret"),)
    authority = _authority(_issue("report-a", occurrences))
    wrong_material = _binding(
        "report-a",
        1,
        occurrences,
        keyring=_keyring(key_a=_WRONG_KEY),
    )

    wrong_key = verify_secret_identity_authority(authority, wrong_material)
    unknown_id = verify_secret_identity_authority(
        _tampered(authority, key_id="unknown-key"),
        _binding("report-a", 1, occurrences),
    )

    assert wrong_key.failure_reason is IdentityFailureReason.MAC_OR_KEY_MISMATCH
    assert unknown_id.failure_reason is IdentityFailureReason.KEY_NOT_ALLOWED
    assert wrong_key.completeness_issues == ("identity_authority_key_unavailable",)


def test_mac_tamper_fails_closed() -> None:
    occurrences = (_occurrence("finding-a", b"secret"),)
    authority = _authority(_issue("report-a", occurrences))
    token = _refs(authority)["finding-a"]
    replacement = ("0" if token[0] != "0" else "1") + token[1:]
    refs = [{"finding_id": "finding-a", "group_token": replacement}]

    verification = verify_secret_identity_authority(
        _tampered(authority, finding_group_refs=refs),
        _binding("report-a", 1, occurrences),
    )

    assert verification.failure_reason is IdentityFailureReason.MAC_OR_KEY_MISMATCH
    assert verification.status is IdentityVerificationStatus.FAILED_CLOSED


@pytest.mark.parametrize(
    "expected_ids",
    (("finding-a", "finding-extra"), ()),
)
def test_report_mapping_addition_or_deletion_fails_before_group_consumption(
    expected_ids: tuple[str, ...],
) -> None:
    occurrences = (_occurrence("finding-a", b"secret"),)
    authority = _authority(_issue("report-a", occurrences))
    binding = SecretIdentityBinding(
        report_id="report-a",
        issuance_revision=1,
        finding_ids=expected_ids,
        keyring=_keyring(),
    )

    verification = verify_secret_identity_authority(authority, binding)

    assert verification.failure_reason is IdentityFailureReason.REPORT_MAPPING_MISMATCH
    assert verification.authority is None


def test_strict_encoded_round_trip_and_authority_digest_are_stable() -> None:
    occurrences = (_occurrence("finding-a", b"secret"),)
    binding = _binding("report-a", 1, occurrences)
    authority = _authority(_issue("report-a", occurrences))
    encoded = encode_secret_identity_authority(authority)

    verified = verify_encoded_secret_identity_authority(encoded, binding)

    assert verified.authority == authority
    assert encode_secret_identity_authority(verified.authority) == encoded
    assert secret_identity_authority_digest(authority) == secret_identity_authority_digest(
        verified.authority
    )


@pytest.mark.parametrize(
    ("payload_factory", "reason"),
    (
        (lambda encoded: b"", IdentityFailureReason.INTERRUPTED_WRITE),
        (lambda encoded: encoded[: len(encoded) // 2], IdentityFailureReason.MALFORMED_AUTHORITY),
        (lambda encoded: encoded + b" ", IdentityFailureReason.NON_CANONICAL_PAYLOAD),
        (
            lambda encoded: encoded.replace(b'"version":3', b'"version":3,"version":3'),
            IdentityFailureReason.MALFORMED_AUTHORITY,
        ),
    ),
)
def test_interrupted_malformed_duplicate_or_noncanonical_payload_fails_closed(
    payload_factory: Any,
    reason: IdentityFailureReason,
) -> None:
    occurrences = (_occurrence("finding-a", b"secret"),)
    binding = _binding("report-a", 1, occurrences)
    encoded = encode_secret_identity_authority(_authority(_issue("report-a", occurrences)))

    verification = verify_encoded_secret_identity_authority(payload_factory(encoded), binding)

    assert verification.failure_reason is reason
    assert verification.authority is None
    assert verification.grouping is IdentityGroupingDisposition.UNGROUPED


def test_append_preserves_surviving_refs_across_reorder_delete_and_add() -> None:
    first_occurrences = (
        _occurrence("finding-a", b"shared", start=10),
        _occurrence("finding-b", b"removed", start=20, digest_character="b"),
    )
    first_result = _issue("report-a", first_occurrences)
    first = _authority(first_result)
    first_refs = _refs(first)
    second_occurrences = (
        _occurrence("finding-d", b"new", start=40, digest_character="d"),
        _occurrence("finding-c", b"shared", start=30, digest_character="c"),
        _occurrence("finding-a", b"shared", start=10),
    )

    second_result = _issue(
        "report-a",
        second_occurrences,
        revision=2,
        existing=first,
        token_source=_ByteSource(b"\x70" * 16),
        authority_id_source=_ByteSource(b"\x80" * 16),
    )
    second = _authority(second_result)
    second_refs = _refs(second)

    assert second_result.status is IdentityIssuanceStatus.ISSUED
    assert second_refs["finding-a"] == first_refs["finding-a"]
    assert second_refs["finding-c"] == first_refs["finding-a"]
    assert "finding-b" not in second_refs
    assert second_refs["finding-d"] not in set(first_refs.values())
    assert second.previous_authority_digest == secret_identity_authority_digest(first)


def test_same_revision_replay_is_byte_identical_and_requests_no_randomness() -> None:
    occurrences = (_occurrence("finding-a", b"secret"),)
    first = _authority(_issue("report-a", occurrences))

    replay = _issue(
        "report-a",
        tuple(reversed(occurrences)),
        existing=first,
        token_source=_ExplodingSource(),
        authority_id_source=_ExplodingSource(),
    )

    assert replay.status is IdentityIssuanceStatus.REPLAYED
    assert encode_secret_identity_authority(_authority(replay)) == encode_secret_identity_authority(
        first
    )


def test_changed_raw_grouping_cannot_replay_a_verified_same_revision() -> None:
    original = (
        _occurrence("finding-a", b"shared", start=10),
        _occurrence("finding-b", b"shared", start=20),
    )
    authority = _authority(_issue("report-a", original))
    changed = (
        _occurrence("finding-a", b"changed", start=10),
        _occurrence("finding-b", b"shared", start=20),
    )

    replay = _issue("report-a", changed, existing=authority)

    assert replay.status is IdentityIssuanceStatus.FAILED_CLOSED
    assert replay.verification.failure_reason is IdentityFailureReason.NON_IDEMPOTENT_REPLAY


def test_changed_existing_raw_grouping_cannot_extend_revision_chain() -> None:
    original = (
        _occurrence("finding-a", b"shared", start=10),
        _occurrence("finding-b", b"shared", start=20),
    )
    authority = _authority(_issue("report-a", original))
    changed = (
        _occurrence("finding-a", b"changed", start=10),
        _occurrence("finding-b", b"shared", start=20),
    )

    appended = _issue("report-a", changed, revision=2, existing=authority)

    assert appended.status is IdentityIssuanceStatus.FAILED_CLOSED
    assert appended.verification.failure_reason is IdentityFailureReason.EXISTING_GROUP_CONFLICT


def test_stale_or_skipped_revision_cannot_extend_authority() -> None:
    occurrences = (_occurrence("finding-a", b"secret"),)
    first = _authority(_issue("report-a", occurrences))

    skipped = _issue("report-a", occurrences, revision=3, existing=first)

    assert skipped.verification.failure_reason is IdentityFailureReason.WRONG_REVISION
    assert skipped.authority is None


def test_appended_authority_requires_verified_previous_result() -> None:
    first_occurrences = (_occurrence("finding-a", b"secret"),)
    first_result = _issue("report-a", first_occurrences)
    first = _authority(first_result)
    second_occurrences = (
        _occurrence("finding-a", b"secret"),
        _occurrence("finding-b", b"new", start=20),
    )
    second = _authority(_issue("report-a", second_occurrences, revision=2, existing=first))

    missing = verify_secret_identity_authority(
        second,
        _binding("report-a", 2, second_occurrences),
    )
    exact = verify_secret_identity_authority(
        second,
        _binding("report-a", 2, second_occurrences),
        verified_previous=first_result.verification,
    )

    assert missing.failure_reason is IdentityFailureReason.CHAIN_REQUIRED
    assert exact.verified


def test_wrong_verified_previous_authority_breaks_revision_chain() -> None:
    occurrence = (_occurrence("finding-a", b"secret"),)
    first_a_result = _issue("report-a", occurrence)
    first_a = _authority(first_a_result)
    second_occurrences = occurrence + (_occurrence("finding-b", b"new", start=20),)
    second = _authority(_issue("report-a", second_occurrences, revision=2, existing=first_a))
    first_b_result = _issue("report-b", occurrence)

    verification = verify_secret_identity_authority(
        second,
        _binding("report-a", 2, second_occurrences),
        verified_previous=first_b_result.verification,
    )

    assert verification.failure_reason is IdentityFailureReason.CHAIN_MISMATCH


def test_key_rotation_verifies_old_key_and_signs_next_revision_with_active_key() -> None:
    first_occurrences = (_occurrence("finding-a", b"secret"),)
    first_result = _issue("report-a", first_occurrences)
    first = _authority(first_result)
    rotation_ring = _keyring(active="key-b", include_b=True)
    second_occurrences = first_occurrences + (_occurrence("finding-b", b"new", start=20),)

    second_result = _issue(
        "report-a",
        second_occurrences,
        revision=2,
        keyring=rotation_ring,
        existing=first,
        token_source=_ByteSource(b"\x90" * 16),
        authority_id_source=_ByteSource(b"\xa0" * 16),
    )
    second = _authority(second_result)

    assert second.key_id == "key-b"
    assert verify_secret_identity_authority(
        second,
        _binding("report-a", 2, second_occurrences, keyring=rotation_ring),
        verified_previous=first_result.verification,
    ).verified


def test_rotation_without_old_key_allowlist_cannot_reuse_previous_mapping() -> None:
    occurrences = (_occurrence("finding-a", b"secret"),)
    first = _authority(_issue("report-a", occurrences))
    new_only = SecretIdentityKeyring(
        active_key_id="key-b",
        keys=(SecretIdentityKey("key-b", _KEY_B),),
    )

    result = _issue(
        "report-a",
        occurrences,
        revision=2,
        keyring=new_only,
        existing=first,
    )

    assert result.verification.failure_reason is IdentityFailureReason.KEY_NOT_ALLOWED
    assert result.authority is None


def test_group_token_collision_is_retried_without_merging_distinct_raw_values() -> None:
    occurrences = (
        _occurrence("finding-a", b"alpha", start=10),
        _occurrence("finding-b", b"beta", start=20),
    )
    first_nonce = b"\x11" * 16
    source = _ByteSource(first_nonce, first_nonce, b"\x22" * 16)

    authority = _authority(_issue("report-a", occurrences, token_source=source))

    assert source.calls == 3
    assert len(set(_refs(authority).values())) == 2


def test_group_token_collision_exhaustion_fails_closed() -> None:
    occurrences = (
        _occurrence("finding-a", b"alpha", start=10),
        _occurrence("finding-b", b"beta", start=20),
    )
    calls = 0

    def same_nonce() -> bytes:
        nonlocal calls
        calls += 1
        return b"\x11" * 16

    result = _issue("report-a", occurrences, token_source=same_nonce)

    assert calls == 1 + MAX_SECRET_IDENTITY_TOKEN_ATTEMPTS
    assert result.verification.failure_reason is IdentityFailureReason.TOKEN_COLLISION_EXHAUSTED
    assert result.authority is None


@pytest.mark.parametrize(
    ("token_source", "authority_source"),
    (
        (lambda: b"short", lambda: _AUTHORITY_ID),
        (lambda: b"\x11" * 16, lambda: b"short"),
    ),
)
def test_invalid_random_sources_fail_without_serializing_raw_input(
    token_source: Any,
    authority_source: Any,
) -> None:
    raw = b"RANDOM-SOURCE-RAW-CANARY"
    result = _issue(
        "report-a",
        (_occurrence("finding-a", raw),),
        token_source=token_source,
        authority_id_source=authority_source,
    )

    assert result.verification.failure_reason is IdentityFailureReason.TOKEN_SOURCE_FAILURE
    assert raw.decode() not in repr(result)


def test_authority_models_reject_unknown_fields_noncanonical_refs_and_trusted_copy_bypass() -> None:
    occurrences = (
        _occurrence("finding-a", b"alpha", start=10),
        _occurrence("finding-b", b"beta", start=20),
    )
    authority = _authority(_issue("report-a", occurrences))
    payload = authority.model_dump(mode="json")
    payload["value_hash"] = "forbidden"

    with pytest.raises(ValidationError, match="extra_forbidden"):
        SecretIdentityAuthority.model_validate(payload)
    with pytest.raises(ValidationError, match="finding_ids_must_be_unique_and_canonical"):
        authority.model_copy(
            update={"finding_group_refs": tuple(reversed(authority.finding_group_refs))}
        )
    with pytest.raises(ValidationError, match="appended_revision_requires_previous_digest"):
        authority.model_copy(update={"issuance_revision": 2})


def test_forged_authority_instance_is_revalidated_at_verification_boundary() -> None:
    occurrences = (_occurrence("finding-a", b"secret"),)
    authority = _authority(_issue("report-a", occurrences))
    forged = SecretIdentityAuthority.model_construct(
        **{
            **authority.model_dump(mode="python"),
            "algorithm": "plain-sha256",
        }
    )

    verification = verify_secret_identity_authority(
        forged,
        _binding("report-a", 1, occurrences),
    )

    assert verification.failure_reason is IdentityFailureReason.MALFORMED_AUTHORITY


@pytest.mark.parametrize(
    ("constructor", "error"),
    (
        (lambda: SecretIdentityKey("key-a", b"short"), "secret_identity_key_invalid"),
        (
            lambda: SecretIdentityKeyring(
                active_key_id="key-a",
                keys=cast(Any, [SecretIdentityKey("key-a", _KEY_A)]),
            ),
            "secret_identity_keys_must_be_tuple",
        ),
        (
            lambda: SecretIdentityKeyring(
                active_key_id="missing",
                keys=(SecretIdentityKey("key-a", _KEY_A),),
            ),
            "active_secret_identity_key_missing",
        ),
        (
            lambda: SecretIdentityBinding(
                report_id="report-a",
                issuance_revision=1,
                finding_ids=("finding-b", "finding-a"),
                keyring=_keyring(),
            ),
            "finding_ids_must_be_unique_and_canonical",
        ),
    ),
)
def test_keyring_and_binding_boundaries_are_closed(constructor: Any, error: str) -> None:
    with pytest.raises((TypeError, ValueError), match=error):
        constructor()


def test_key_and_keyring_repr_never_expose_key_material() -> None:
    key = SecretIdentityKey("key-a", _KEY_A)
    ring = SecretIdentityKeyring(active_key_id="key-a", keys=(key,))

    assert _KEY_A.hex() not in repr(key)
    assert _KEY_A.hex() not in repr(ring)
    assert "material" not in repr(key)
    assert "keys" not in repr(ring)


def test_verified_and_failed_result_shapes_cannot_be_forged_inconsistently() -> None:
    with pytest.raises(ValueError, match="verified_identity_result_inconsistent"):
        IdentityVerificationResult(
            status=IdentityVerificationStatus.VERIFIED,
            grouping=IdentityGroupingDisposition.UNGROUPED,
            review_context=IdentityReviewContextDisposition.COLLAPSED,
            completeness_issues=("invented",),
        )
    with pytest.raises(ValueError, match="failed_identity_result_inconsistent"):
        IdentityVerificationResult(
            status=IdentityVerificationStatus.FAILED_CLOSED,
            grouping=IdentityGroupingDisposition.UNGROUPED,
            review_context=IdentityReviewContextDisposition.COLLAPSED,
            completeness_issues=(),
            failure_reason=IdentityFailureReason.MAC_OR_KEY_MISMATCH,
        )


def test_legacy_or_missing_authority_resolves_each_occurrence_as_non_mergeable() -> None:
    occurrences = (
        _occurrence("finding-a", b"[MASKED]", start=10),
        _occurrence("finding-b", b"[MASKED]", start=20),
    )
    failure = verify_encoded_secret_identity_authority(
        None,
        _binding("report-a", 1, occurrences),
    )

    resolved = resolve_secret_identity_groups(failure, ("finding-a", "finding-b"))

    assert failure.failure_reason is IdentityFailureReason.INTERRUPTED_WRITE
    assert [(item.finding_id, item.group_token, item.merge_allowed) for item in resolved] == [
        ("finding-a", None, False),
        ("finding-b", None, False),
    ]


def test_issuance_does_not_mutate_pf_state_or_occurrence_inputs() -> None:
    state = _state()
    occurrence = _occurrence("finding-a", b"secret", state=state)
    before = occurrence.decision_state.model_dump(mode="json")

    _issue("report-a", (occurrence,))

    assert occurrence.decision_state.model_dump(mode="json") == before
    assert occurrence.raw_secret == b"secret"


def test_production_reporter_and_storage_imports_do_not_activate_shadow_identity_contract() -> None:
    root = Path(__file__).resolve().parents[2]
    script = """
import sys
import bundleInspector.reporter.dashboard_reporter
import bundleInspector.storage.finding_store
assert 'bundleInspector.core.secret_identity' not in sys.modules
"""

    subprocess.run(
        [sys.executable, "-c", script],
        cwd=root,
        check=True,
        capture_output=True,
        text=True,
    )


def test_shadow_contract_has_no_filesystem_or_redaction_entrypoint() -> None:
    import bundleInspector.core.secret_identity as contract

    exported = set(contract.__all__)

    assert not {"save", "load", "write", "redact", "sanitize", "project"} & exported
    assert "issue_secret_identity_authority" in exported
    assert "verify_secret_identity_authority" in exported


def test_finding_group_ref_is_closed_and_never_accepts_a_value_hash_field() -> None:
    with pytest.raises(ValidationError, match="extra_forbidden"):
        FindingGroupRef.model_validate(
            {
                "finding_id": "finding-a",
                "group_token": "a" * 32,
                "value_hash": "b" * 64,
            }
        )


def test_replace_cannot_mutate_frozen_internal_input() -> None:
    occurrence = _occurrence("finding-a", b"secret")
    changed = replace(occurrence, finding_id="finding-b")

    assert occurrence.finding_id == "finding-a"
    assert changed.finding_id == "finding-b"
    assert changed.raw_secret == occurrence.raw_secret
