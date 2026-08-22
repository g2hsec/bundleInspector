"""Shadow-only PF-IDENTITY contract for report-local secret occurrence groups.

This module deliberately has no report, storage, redaction, or renderer integration.  It consumes
the closed PF-STATE and PF-SEMANTIC types at its input boundary, authenticates only raw-free
authority records, and returns an explicit fail-closed result instead of changing finding
membership or presentation.
"""

from __future__ import annotations

import hashlib
import hmac
import re
import secrets
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from types import MappingProxyType
from typing import Any, Literal, cast

from pydantic import BaseModel, ConfigDict, Field, StrictStr, ValidationError, model_validator
from typing_extensions import Self

from bundleInspector.core.decision_state import DecisionState
from bundleInspector.core.semantic_sarg import SargOccurrenceIdentity
from bundleInspector.mcp_server.contract.canonical import (
    CanonicalizationError,
    canonical_json_bytes,
    parse_strict_json,
)

SECRET_IDENTITY_SCHEMA_REVISION = "secret-identity-v3"
SECRET_IDENTITY_CANONICALIZATION_REVISION: Literal["canonical-ijson-v1"] = "canonical-ijson-v1"
SECRET_IDENTITY_ALGORITHM: Literal["hmac-sha256"] = "hmac-sha256"
SECRET_IDENTITY_COMPLETENESS_ISSUE = "identity_authority_unverified"
SECRET_IDENTITY_INTERRUPTED_ISSUE = "identity_authority_interrupted_write"
SECRET_IDENTITY_KEY_ISSUE = "identity_authority_key_unavailable"

# The persisted report-authority master key is never used directly.  These domains are frozen by
# the PF-IDENTITY canonical vector and are intentionally distinct from source-redaction domains.
SECRET_IDENTITY_KEY_DOMAIN = b"bundleinspector/secret-identity/v3\0"
SECRET_IDENTITY_MAC_DOMAIN = b"bundleinspector/secret-identity/v3/authority\0"
SECRET_IDENTITY_TOKEN_DOMAIN = b"bundleinspector/secret-identity/v3/group-token\0"

MAX_SECRET_IDENTITY_GROUP_REFS = 4096
MAX_SECRET_IDENTITY_AUTHORITY_BYTES = 4 * 1024 * 1024
MAX_SECRET_IDENTITY_TOKEN_ATTEMPTS = 32
SECRET_IDENTITY_KEY_BYTES = 32
SECRET_IDENTITY_TOKEN_BYTES = 16
MAX_IJSON_INTEGER = (1 << 53) - 1

_LOWER_HEX_32 = re.compile(r"[0-9a-f]{32}\Z")
_LOWER_HEX_64 = re.compile(r"[0-9a-f]{64}\Z")
_KEY_ID = re.compile(r"[a-z0-9][a-z0-9._-]{0,63}\Z")
_RFC3339_UTC_SECONDS = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z\Z")


class IdentityAuthorityFacet(str, Enum):
    """Security-relevant surfaces inventoried by PF-IDENTITY."""

    REPORT_BINDING = "report_binding"
    KEY_BINDING = "key_binding"
    REVISION_CHAIN = "revision_chain"
    CANONICAL_MAC = "canonical_mac"
    OCCURRENCE_GROUPING = "occurrence_grouping"
    CROSS_REPORT_UNLINKABILITY = "cross_report_unlinkability"
    FAILURE_CONTRACT = "failure_contract"
    RAW_LIFETIME = "raw_lifetime"
    REDACTION_STORAGE_BOUNDARY = "redaction_storage_boundary"


@dataclass(frozen=True, slots=True)
class IdentityAuthorityInventoryItem:
    """One typed inventory row linking current anchors to the shadow contract."""

    facet: IdentityAuthorityFacet
    current_anchors: tuple[str, ...]
    contract_fields: tuple[str, ...]
    invariant: str


IDENTITY_AUTHORITY_INVENTORY: tuple[IdentityAuthorityInventoryItem, ...] = (
    IdentityAuthorityInventoryItem(
        facet=IdentityAuthorityFacet.REPORT_BINDING,
        current_anchors=("storage.models.Report.id",),
        contract_fields=("report_id",),
        invariant="wrong_report_fails_closed",
    ),
    IdentityAuthorityInventoryItem(
        facet=IdentityAuthorityFacet.KEY_BINDING,
        current_anchors=(
            "storage.finding_store.REPORT_HEAD_KEY_NAME",
            "storage.finding_store.load_existing_report_head_key",
        ),
        contract_fields=("key_id", "algorithm", "authority_mac"),
        invariant="allowlisted_key_id_and_exact_32_byte_key_required",
    ),
    IdentityAuthorityInventoryItem(
        facet=IdentityAuthorityFacet.REVISION_CHAIN,
        current_anchors=("storage.finding_store.ReportCommitHead.sequence",),
        contract_fields=("issuance_revision", "previous_authority_digest"),
        invariant="verified_append_only_revision_or_byte_identical_replay",
    ),
    IdentityAuthorityInventoryItem(
        facet=IdentityAuthorityFacet.CANONICAL_MAC,
        current_anchors=("mcp_server.contract.canonical.canonical_json_bytes",),
        contract_fields=("canonicalization_revision", "authority_mac"),
        invariant="domain_separated_hmac_over_complete_unsigned_canonical_record",
    ),
    IdentityAuthorityInventoryItem(
        facet=IdentityAuthorityFacet.OCCURRENCE_GROUPING,
        current_anchors=(
            "reporter.dashboard_reporter._report_local_secret_group_refs",
            "reporter.dashboard_viewmodel._build_occurrence_groups",
        ),
        contract_fields=("finding_group_refs",),
        invariant="same_domain_and_raw_bytes_share_only_a_random_report_local_token",
    ),
    IdentityAuthorityInventoryItem(
        facet=IdentityAuthorityFacet.CROSS_REPORT_UNLINKABILITY,
        current_anchors=("reporter.dashboard_reporter._report_local_secret_group_refs",),
        contract_fields=("report_id", "finding_group_refs"),
        invariant="same_raw_and_nonce_produce_different_tokens_for_different_reports",
    ),
    IdentityAuthorityInventoryItem(
        facet=IdentityAuthorityFacet.FAILURE_CONTRACT,
        current_anchors=("reporter.dashboard_viewmodel._valid_secret_group_id",),
        contract_fields=("authority_mac", "finding_group_refs"),
        invariant="unverified_authority_exposes_no_trusted_group_ref",
    ),
    IdentityAuthorityInventoryItem(
        facet=IdentityAuthorityFacet.RAW_LIFETIME,
        current_anchors=("reporter.redaction.sanitize_report_copy",),
        contract_fields=(),
        invariant="raw_key_map_is_ephemeral_and_never_serialized_or_logged",
    ),
    IdentityAuthorityInventoryItem(
        facet=IdentityAuthorityFacet.REDACTION_STORAGE_BOUNDARY,
        current_anchors=(
            "storage.source_redaction_authority.validate_source_redaction_authority",
            "storage.finding_store.FindingStore.save_report",
        ),
        contract_fields=(),
        invariant="shadow_contract_performs_no_io_redaction_or_public_projection",
    ),
)


class IdentityThreatCapability(str, Enum):
    MODIFY_AUTHORITY_BYTES = "modify_authority_bytes"
    MODIFY_REPORT_PAYLOAD = "modify_report_payload"
    COPY_AUTHORITY_BETWEEN_REPORTS = "copy_authority_between_reports"
    READ_PUBLIC_REPORTS = "read_public_reports"
    ACCESS_LOCAL_AUTHORITY_KEY = "access_local_authority_key"


@dataclass(frozen=True, slots=True)
class IdentityThreatAssumption:
    capability: IdentityThreatCapability
    attacker_has_capability: bool
    contract_claim: str


IDENTITY_THREAT_MODEL: tuple[IdentityThreatAssumption, ...] = (
    IdentityThreatAssumption(
        IdentityThreatCapability.MODIFY_AUTHORITY_BYTES,
        True,
        "detected_or_failed_closed",
    ),
    IdentityThreatAssumption(
        IdentityThreatCapability.MODIFY_REPORT_PAYLOAD,
        True,
        "report_and_mapping_binding_detects_mismatch",
    ),
    IdentityThreatAssumption(
        IdentityThreatCapability.COPY_AUTHORITY_BETWEEN_REPORTS,
        True,
        "report_binding_rejects_clone",
    ),
    IdentityThreatAssumption(
        IdentityThreatCapability.READ_PUBLIC_REPORTS,
        True,
        "no_raw_secret_value_hash_or_internal_group_token_projection",
    ),
    IdentityThreatAssumption(
        IdentityThreatCapability.ACCESS_LOCAL_AUTHORITY_KEY,
        False,
        "key_compromise_is_not_claimed_as_detectable",
    ),
)


class SecretIdentityDomain(str, Enum):
    PROVIDER_CREDENTIAL = "provider_credential"
    GENERIC_CREDENTIAL = "generic_credential"
    ENTROPY_CANDIDATE = "entropy_candidate"
    PRIVATE_KEY = "private_key"
    TRANSFORMED_SECRET = "transformed_secret"


class IdentityVerificationStatus(str, Enum):
    VERIFIED = "verified"
    FAILED_CLOSED = "failed_closed"


class IdentityGroupingDisposition(str, Enum):
    VERIFIED_GROUPS = "verified_groups"
    UNGROUPED = "ungrouped"


class IdentityReviewContextDisposition(str, Enum):
    PRESERVED = "preserved"
    COLLAPSED = "collapsed"


class IdentityFailureReason(str, Enum):
    INTERRUPTED_WRITE = "interrupted_write"
    MALFORMED_AUTHORITY = "malformed_authority"
    NON_CANONICAL_PAYLOAD = "non_canonical_payload"
    WRONG_REPORT = "wrong_report"
    WRONG_REVISION = "wrong_revision"
    KEY_NOT_ALLOWED = "key_not_allowed"
    MAC_OR_KEY_MISMATCH = "mac_or_key_mismatch"
    CHAIN_REQUIRED = "chain_required"
    CHAIN_MISMATCH = "chain_mismatch"
    REPORT_MAPPING_MISMATCH = "report_mapping_mismatch"
    EXISTING_GROUP_CONFLICT = "existing_group_conflict"
    TOKEN_SOURCE_FAILURE = "token_source_failure"
    TOKEN_COLLISION_EXHAUSTED = "token_collision_exhausted"
    NON_IDEMPOTENT_REPLAY = "non_idempotent_replay"


@dataclass(frozen=True, slots=True)
class IdentityFailureContractItem:
    reason: IdentityFailureReason
    grouping: IdentityGroupingDisposition = IdentityGroupingDisposition.UNGROUPED
    review_context: IdentityReviewContextDisposition = IdentityReviewContextDisposition.COLLAPSED
    retain_decision_state: bool = True
    public_value_hash_allowed: bool = False
    completeness_issue: str = SECRET_IDENTITY_COMPLETENESS_ISSUE


_FAILURE_ITEMS = tuple(IdentityFailureContractItem(reason) for reason in IdentityFailureReason)
IDENTITY_FAILURE_CONTRACT: Mapping[IdentityFailureReason, IdentityFailureContractItem] = (
    MappingProxyType({item.reason: item for item in _FAILURE_ITEMS})
)


def _validate_ijson_text(value: object, *, name: str, max_length: int = 256) -> str:
    if type(value) is not str or not value or len(value) > max_length:
        raise ValueError(f"{name}_invalid")
    try:
        canonical_json_bytes(value)
    except CanonicalizationError as exc:
        raise ValueError(f"{name}_invalid") from exc
    return value


def _validate_key_id(value: object) -> str:
    if type(value) is not str or _KEY_ID.fullmatch(value) is None:
        raise ValueError("key_id_invalid")
    return value


def _validate_revision(value: object) -> int:
    if type(value) is not int or not 1 <= value <= MAX_IJSON_INTEGER:
        raise ValueError("issuance_revision_invalid")
    return value


def _validate_finding_ids(values: Iterable[object]) -> tuple[str, ...]:
    normalized = tuple(_validate_ijson_text(value, name="finding_id") for value in values)
    if normalized != tuple(sorted(normalized)) or len(set(normalized)) != len(normalized):
        raise ValueError("finding_ids_must_be_unique_and_canonical")
    if len(normalized) > MAX_SECRET_IDENTITY_GROUP_REFS:
        raise ValueError("finding_ids_exceed_limit")
    return normalized


class _ClosedIdentityModel(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, revalidate_instances="always")

    def model_copy(
        self,
        *,
        update: Mapping[str, Any] | None = None,
        deep: bool = False,
    ) -> Self:
        """Copy through validation; Pydantic's trusted update path is unsafe for signed records."""
        payload = self.model_dump(mode="python", round_trip=True)
        if update:
            payload.update(update)
        # Validation builds fresh nested values regardless of ``deep``.  Keep the compatible
        # parameter so callers cannot select an unvalidated BaseModel path.
        del deep
        return type(self).model_validate(payload)


class FindingGroupRef(_ClosedIdentityModel):
    finding_id: StrictStr = Field(min_length=1, max_length=256)
    group_token: StrictStr = Field(pattern=r"^[0-9a-f]{32}$")

    @model_validator(mode="after")
    def _closed_ref(self) -> FindingGroupRef:
        _validate_ijson_text(self.finding_id, name="finding_id")
        if _LOWER_HEX_32.fullmatch(self.group_token) is None:
            raise ValueError("group_token_invalid")
        return self


class SecretIdentityAuthority(_ClosedIdentityModel):
    """Raw-free authenticated mapping from finding IDs to report-local random tokens."""

    version: Literal[3] = 3
    report_id: StrictStr = Field(min_length=1, max_length=256)
    authority_id: StrictStr = Field(pattern=r"^[0-9a-f]{32}$")
    issuance_revision: int = Field(ge=1, le=MAX_IJSON_INTEGER, strict=True)
    canonicalization_revision: Literal["canonical-ijson-v1"] = (
        SECRET_IDENTITY_CANONICALIZATION_REVISION
    )
    algorithm: Literal["hmac-sha256"] = SECRET_IDENTITY_ALGORITHM
    key_id: StrictStr = Field(pattern=r"^[a-z0-9][a-z0-9._-]{0,63}$")
    issued_at: StrictStr = Field(pattern=r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")
    previous_authority_digest: StrictStr | None = Field(
        default=None,
        pattern=r"^[0-9a-f]{64}$",
    )
    finding_group_refs: tuple[FindingGroupRef, ...] = Field(
        default=(),
        max_length=MAX_SECRET_IDENTITY_GROUP_REFS,
    )
    authority_mac: StrictStr = Field(pattern=r"^[0-9a-f]{64}$")

    @model_validator(mode="after")
    def _closed_authority(self) -> SecretIdentityAuthority:
        _validate_ijson_text(self.report_id, name="report_id")
        _validate_key_id(self.key_id)
        _validate_revision(self.issuance_revision)
        if _LOWER_HEX_32.fullmatch(self.authority_id) is None:
            raise ValueError("authority_id_invalid")
        if _LOWER_HEX_64.fullmatch(self.authority_mac) is None:
            raise ValueError("authority_mac_invalid")
        if _RFC3339_UTC_SECONDS.fullmatch(self.issued_at) is None:
            raise ValueError("issued_at_invalid")
        try:
            datetime.strptime(self.issued_at, "%Y-%m-%dT%H:%M:%SZ")
        except ValueError as exc:
            raise ValueError("issued_at_invalid") from exc
        if self.issuance_revision == 1:
            if self.previous_authority_digest is not None:
                raise ValueError("initial_revision_cannot_have_previous_digest")
        elif self.previous_authority_digest is None:
            raise ValueError("appended_revision_requires_previous_digest")
        refs = self.finding_group_refs
        if any(type(ref) is not FindingGroupRef for ref in refs):
            raise ValueError("finding_group_refs_must_be_typed")
        finding_ids = tuple(ref.finding_id for ref in refs)
        _validate_finding_ids(finding_ids)
        return self


@dataclass(frozen=True, slots=True)
class SecretIdentityKey:
    """One allowlisted persisted-authority key; material is never represented or serialized."""

    key_id: str
    material: bytes = field(repr=False)

    def __post_init__(self) -> None:
        _validate_key_id(self.key_id)
        if type(self.material) is not bytes or len(self.material) != SECRET_IDENTITY_KEY_BYTES:
            raise ValueError("secret_identity_key_invalid")


@dataclass(frozen=True, slots=True)
class SecretIdentityKeyring:
    """Rotation-aware key allowlist with exactly one active signing key."""

    active_key_id: str
    keys: tuple[SecretIdentityKey, ...] = field(repr=False)

    def __post_init__(self) -> None:
        _validate_key_id(self.active_key_id)
        if type(self.keys) is not tuple or any(
            type(key) is not SecretIdentityKey for key in self.keys
        ):
            raise TypeError("secret_identity_keys_must_be_tuple")
        key_ids = tuple(key.key_id for key in self.keys)
        if key_ids != tuple(sorted(key_ids)) or len(set(key_ids)) != len(key_ids):
            raise ValueError("secret_identity_keys_must_be_unique_and_canonical")
        if self.active_key_id not in key_ids:
            raise ValueError("active_secret_identity_key_missing")

    def material_for(self, key_id: str) -> bytes | None:
        for key in self.keys:
            if hmac.compare_digest(key.key_id, key_id):
                return key.material
        return None

    @property
    def active_material(self) -> bytes:
        material = self.material_for(self.active_key_id)
        assert material is not None
        return material


@dataclass(frozen=True, slots=True)
class SecretIdentityBinding:
    """Expected report/revision/mapping boundary for verification or issuance."""

    report_id: str
    issuance_revision: int
    finding_ids: tuple[str, ...]
    keyring: SecretIdentityKeyring = field(repr=False)

    def __post_init__(self) -> None:
        _validate_ijson_text(self.report_id, name="report_id")
        _validate_revision(self.issuance_revision)
        if type(self.finding_ids) is not tuple:
            raise TypeError("finding_ids_must_be_tuple")
        _validate_finding_ids(self.finding_ids)
        if type(self.keyring) is not SecretIdentityKeyring:
            raise TypeError("keyring_must_be_secret_identity_keyring")


@dataclass(frozen=True, slots=True)
class SecretOccurrenceInput:
    """Internal-only issuance input consuming the PF-STATE and PF-SEMANTIC boundaries."""

    finding_id: str
    identity_domain: SecretIdentityDomain
    raw_secret: bytes = field(repr=False)
    occurrence_identity: SargOccurrenceIdentity
    decision_state: DecisionState

    def __post_init__(self) -> None:
        _validate_ijson_text(self.finding_id, name="finding_id")
        if not isinstance(self.identity_domain, SecretIdentityDomain):
            raise TypeError("identity_domain_must_be_closed_enum")
        if type(self.raw_secret) is not bytes or not self.raw_secret:
            raise ValueError("raw_secret_must_be_non_empty_bytes")
        if type(self.occurrence_identity) is not SargOccurrenceIdentity:
            raise TypeError("occurrence_identity_must_be_sarg_identity")
        if not isinstance(self.decision_state, DecisionState):
            raise TypeError("decision_state_must_be_pf_state")
        # Revalidation rejects a DecisionState created through Pydantic's trusted construct path.
        object.__setattr__(
            self,
            "decision_state",
            DecisionState.model_validate(self.decision_state),
        )


@dataclass(frozen=True, slots=True)
class IdentityVerificationResult:
    status: IdentityVerificationStatus
    grouping: IdentityGroupingDisposition
    review_context: IdentityReviewContextDisposition
    completeness_issues: tuple[str, ...]
    failure_reason: IdentityFailureReason | None = None
    authority: SecretIdentityAuthority | None = None

    def __post_init__(self) -> None:
        if self.status is IdentityVerificationStatus.VERIFIED:
            if (
                self.grouping is not IdentityGroupingDisposition.VERIFIED_GROUPS
                or self.review_context is not IdentityReviewContextDisposition.PRESERVED
                or self.completeness_issues
                or self.failure_reason is not None
                or type(self.authority) is not SecretIdentityAuthority
            ):
                raise ValueError("verified_identity_result_inconsistent")
        elif (
            self.status is not IdentityVerificationStatus.FAILED_CLOSED
            or self.grouping is not IdentityGroupingDisposition.UNGROUPED
            or self.review_context is not IdentityReviewContextDisposition.COLLAPSED
            or not self.completeness_issues
            or self.failure_reason is None
            or self.authority is not None
        ):
            raise ValueError("failed_identity_result_inconsistent")

    @property
    def verified(self) -> bool:
        return self.status is IdentityVerificationStatus.VERIFIED


class IdentityIssuanceStatus(str, Enum):
    ISSUED = "issued"
    REPLAYED = "replayed"
    FAILED_CLOSED = "failed_closed"


@dataclass(frozen=True, slots=True)
class IdentityIssuanceResult:
    status: IdentityIssuanceStatus
    verification: IdentityVerificationResult
    authority: SecretIdentityAuthority | None

    def __post_init__(self) -> None:
        if self.status is IdentityIssuanceStatus.FAILED_CLOSED:
            if self.verification.verified or self.authority is not None:
                raise ValueError("failed_issuance_result_inconsistent")
        elif not self.verification.verified or self.authority is not self.verification.authority:
            raise ValueError("successful_issuance_result_inconsistent")


@dataclass(frozen=True, slots=True)
class ResolvedFindingGroup:
    finding_id: str
    group_token: str | None
    merge_allowed: bool

    def __post_init__(self) -> None:
        _validate_ijson_text(self.finding_id, name="finding_id")
        if self.merge_allowed:
            if (
                type(self.group_token) is not str
                or _LOWER_HEX_32.fullmatch(self.group_token) is None
            ):
                raise ValueError("verified_resolution_requires_group_token")
        elif self.group_token is not None:
            raise ValueError("ungrouped_resolution_cannot_expose_group_token")


def _failed(reason: IdentityFailureReason) -> IdentityVerificationResult:
    contract = IDENTITY_FAILURE_CONTRACT[reason]
    issue = contract.completeness_issue
    if reason is IdentityFailureReason.INTERRUPTED_WRITE:
        issue = SECRET_IDENTITY_INTERRUPTED_ISSUE
    elif reason in {
        IdentityFailureReason.KEY_NOT_ALLOWED,
        IdentityFailureReason.MAC_OR_KEY_MISMATCH,
    }:
        issue = SECRET_IDENTITY_KEY_ISSUE
    return IdentityVerificationResult(
        status=IdentityVerificationStatus.FAILED_CLOSED,
        grouping=contract.grouping,
        review_context=contract.review_context,
        completeness_issues=(issue,),
        failure_reason=reason,
    )


def _verified(authority: SecretIdentityAuthority) -> IdentityVerificationResult:
    return IdentityVerificationResult(
        status=IdentityVerificationStatus.VERIFIED,
        grouping=IdentityGroupingDisposition.VERIFIED_GROUPS,
        review_context=IdentityReviewContextDisposition.PRESERVED,
        completeness_issues=(),
        authority=authority,
    )


def _unsigned_authority_record(authority: SecretIdentityAuthority) -> dict[str, object]:
    return cast(
        dict[str, object],
        authority.model_dump(mode="json", exclude={"authority_mac"}),
    )


def secret_identity_unsigned_canonical_bytes(authority: SecretIdentityAuthority) -> bytes:
    """Canonical bytes authenticated by ``authority_mac``."""
    validated = SecretIdentityAuthority.model_validate(authority)
    encoded = canonical_json_bytes(_unsigned_authority_record(validated))
    if len(encoded) > MAX_SECRET_IDENTITY_AUTHORITY_BYTES:
        raise CanonicalizationError("secret identity authority exceeds its byte limit")
    return encoded


def encode_secret_identity_authority(authority: SecretIdentityAuthority) -> bytes:
    """Return the complete canonical raw-free authority record."""
    validated = SecretIdentityAuthority.model_validate(authority)
    encoded = canonical_json_bytes(validated.model_dump(mode="json"))
    if len(encoded) > MAX_SECRET_IDENTITY_AUTHORITY_BYTES:
        raise CanonicalizationError("secret identity authority exceeds its byte limit")
    return encoded


def secret_identity_authority_digest(authority: SecretIdentityAuthority) -> str:
    """Content digest used only for the authenticated append-only revision chain."""
    return hashlib.sha256(encode_secret_identity_authority(authority)).hexdigest()


def _derived_key(master_key: bytes) -> bytes:
    if type(master_key) is not bytes or len(master_key) != SECRET_IDENTITY_KEY_BYTES:
        raise ValueError("secret_identity_key_invalid")
    return hmac.new(master_key, SECRET_IDENTITY_KEY_DOMAIN, hashlib.sha256).digest()


def _authority_mac(authority: SecretIdentityAuthority, master_key: bytes) -> str:
    encoded = secret_identity_unsigned_canonical_bytes(authority)
    message = SECRET_IDENTITY_MAC_DOMAIN + len(encoded).to_bytes(8, "big") + encoded
    return hmac.new(_derived_key(master_key), message, hashlib.sha256).hexdigest()


def _mint_group_token(master_key: bytes, report_id: str, nonce: bytes) -> str:
    if type(nonce) is not bytes or len(nonce) != SECRET_IDENTITY_TOKEN_BYTES:
        raise ValueError("token_source_must_return_16_bytes")
    report_bytes = report_id.encode("utf-8")
    message = (
        SECRET_IDENTITY_TOKEN_DOMAIN + len(report_bytes).to_bytes(8, "big") + report_bytes + nonce
    )
    return hmac.new(_derived_key(master_key), message, hashlib.sha256).digest()[:16].hex()


def verify_secret_identity_authority(
    authority: object,
    binding: SecretIdentityBinding,
    *,
    verified_previous: IdentityVerificationResult | None = None,
) -> IdentityVerificationResult:
    """Verify schema, report/key/revision/mapping binding, MAC, and one append-only link."""
    if type(binding) is not SecretIdentityBinding:
        raise TypeError("binding_must_be_secret_identity_binding")
    try:
        candidate = SecretIdentityAuthority.model_validate(authority)
    except (TypeError, ValueError, ValidationError):
        return _failed(IdentityFailureReason.MALFORMED_AUTHORITY)

    if not hmac.compare_digest(candidate.report_id, binding.report_id):
        return _failed(IdentityFailureReason.WRONG_REPORT)
    if candidate.issuance_revision != binding.issuance_revision:
        return _failed(IdentityFailureReason.WRONG_REVISION)
    if tuple(ref.finding_id for ref in candidate.finding_group_refs) != binding.finding_ids:
        return _failed(IdentityFailureReason.REPORT_MAPPING_MISMATCH)

    key = binding.keyring.material_for(candidate.key_id)
    if key is None:
        return _failed(IdentityFailureReason.KEY_NOT_ALLOWED)
    try:
        expected_mac = _authority_mac(candidate, key)
    except (CanonicalizationError, TypeError, UnicodeError, ValueError):
        return _failed(IdentityFailureReason.MALFORMED_AUTHORITY)
    if not hmac.compare_digest(expected_mac, candidate.authority_mac):
        return _failed(IdentityFailureReason.MAC_OR_KEY_MISMATCH)

    if candidate.issuance_revision == 1:
        if verified_previous is not None:
            return _failed(IdentityFailureReason.CHAIN_MISMATCH)
    else:
        if verified_previous is None or not verified_previous.verified:
            return _failed(IdentityFailureReason.CHAIN_REQUIRED)
        previous = verified_previous.authority
        assert previous is not None
        if (
            not hmac.compare_digest(previous.report_id, candidate.report_id)
            or previous.issuance_revision + 1 != candidate.issuance_revision
            or candidate.previous_authority_digest is None
            or not hmac.compare_digest(
                secret_identity_authority_digest(previous),
                candidate.previous_authority_digest,
            )
        ):
            return _failed(IdentityFailureReason.CHAIN_MISMATCH)
    return _verified(candidate)


def verify_encoded_secret_identity_authority(
    payload: object,
    binding: SecretIdentityBinding,
    *,
    verified_previous: IdentityVerificationResult | None = None,
) -> IdentityVerificationResult:
    """Strictly decode then verify one persisted authority; partial writes fail closed."""
    if type(payload) is not bytes or not payload:
        return _failed(IdentityFailureReason.INTERRUPTED_WRITE)
    if len(payload) > MAX_SECRET_IDENTITY_AUTHORITY_BYTES:
        return _failed(IdentityFailureReason.MALFORMED_AUTHORITY)
    try:
        parsed = parse_strict_json(payload)
        if canonical_json_bytes(parsed) != payload:
            return _failed(IdentityFailureReason.NON_CANONICAL_PAYLOAD)
    except (CanonicalizationError, RecursionError, TypeError, UnicodeError, ValueError):
        return _failed(IdentityFailureReason.MALFORMED_AUTHORITY)
    return verify_secret_identity_authority(
        parsed,
        binding,
        verified_previous=verified_previous,
    )


def resolve_secret_identity_groups(
    verification: IdentityVerificationResult,
    finding_ids: Sequence[str],
) -> tuple[ResolvedFindingGroup, ...]:
    """Expose verified tokens or explicit occurrence-wise non-mergeable fallbacks."""
    normalized = tuple(sorted(finding_ids))
    _validate_finding_ids(normalized)
    if verification.verified:
        authority = verification.authority
        assert authority is not None
        refs = {ref.finding_id: ref.group_token for ref in authority.finding_group_refs}
        if tuple(sorted(refs)) == normalized:
            return tuple(
                ResolvedFindingGroup(finding_id, refs[finding_id], True)
                for finding_id in normalized
            )
    return tuple(ResolvedFindingGroup(finding_id, None, False) for finding_id in normalized)


def _occurrence_sort_key(
    occurrence: SecretOccurrenceInput,
) -> tuple[str, int, int, str, str, str]:
    identity = occurrence.occurrence_identity
    return (
        identity.file_hash,
        identity.source_start,
        identity.source_end,
        identity.subject_sha256,
        occurrence.identity_domain.value,
        occurrence.finding_id,
    )


def _raw_identity_key(occurrence: SecretOccurrenceInput) -> tuple[SecretIdentityDomain, bytes]:
    return occurrence.identity_domain, occurrence.raw_secret


def _grouping_consistent_with_existing(
    occurrences: Sequence[SecretOccurrenceInput],
    refs: Mapping[str, str],
) -> bool:
    raw_to_token: dict[tuple[SecretIdentityDomain, bytes], str] = {}
    token_to_raw: dict[str, tuple[SecretIdentityDomain, bytes]] = {}
    try:
        for occurrence in occurrences:
            token = refs.get(occurrence.finding_id)
            if token is None:
                continue
            raw_key = _raw_identity_key(occurrence)
            prior_token = raw_to_token.setdefault(raw_key, token)
            prior_raw = token_to_raw.setdefault(token, raw_key)
            if not hmac.compare_digest(prior_token, token) or prior_raw != raw_key:
                return False
        return True
    finally:
        raw_to_token.clear()
        token_to_raw.clear()


def _issue_failure(reason: IdentityFailureReason) -> IdentityIssuanceResult:
    verification = _failed(reason)
    return IdentityIssuanceResult(
        status=IdentityIssuanceStatus.FAILED_CLOSED,
        verification=verification,
        authority=None,
    )


def issue_secret_identity_authority(
    binding: SecretIdentityBinding,
    occurrences: Iterable[SecretOccurrenceInput],
    *,
    issued_at: str,
    existing_authority: object | None = None,
    verified_previous: IdentityVerificationResult | None = None,
    token_source: Callable[[], bytes] | None = None,
    authority_id_source: Callable[[], bytes] | None = None,
) -> IdentityIssuanceResult:
    """Issue, append, or idempotently replay one raw-free report-local authority.

    ``existing_authority`` may be the immediately preceding revision or the target revision.  A
    preceding revision is verified before any mapping is reused.  A target-revision authority is
    returned byte-identically only when its mapping is exact and semantically consistent with the
    current in-memory raw occurrences.
    """
    if type(binding) is not SecretIdentityBinding:
        raise TypeError("binding_must_be_secret_identity_binding")
    _validate_ijson_text(issued_at, name="issued_at", max_length=20)
    if _RFC3339_UTC_SECONDS.fullmatch(issued_at) is None:
        raise ValueError("issued_at_invalid")
    try:
        datetime.strptime(issued_at, "%Y-%m-%dT%H:%M:%SZ")
    except ValueError as exc:
        raise ValueError("issued_at_invalid") from exc

    try:
        ordered = tuple(sorted(occurrences, key=_occurrence_sort_key))
    except (AttributeError, TypeError, ValueError):
        return _issue_failure(IdentityFailureReason.MALFORMED_AUTHORITY)
    if any(type(occurrence) is not SecretOccurrenceInput for occurrence in ordered):
        return _issue_failure(IdentityFailureReason.MALFORMED_AUTHORITY)
    occurrence_ids = tuple(sorted(occurrence.finding_id for occurrence in ordered))
    if len(set(occurrence_ids)) != len(occurrence_ids) or occurrence_ids != binding.finding_ids:
        return _issue_failure(IdentityFailureReason.REPORT_MAPPING_MISMATCH)

    prior: SecretIdentityAuthority | None = None
    verified_prior: IdentityVerificationResult | None = None
    prior_refs: dict[str, str] = {}
    if existing_authority is not None:
        try:
            candidate = SecretIdentityAuthority.model_validate(existing_authority)
        except (TypeError, ValueError, ValidationError):
            return _issue_failure(IdentityFailureReason.MALFORMED_AUTHORITY)
        if candidate.issuance_revision == binding.issuance_revision:
            replay = verify_secret_identity_authority(
                candidate,
                binding,
                verified_previous=verified_previous,
            )
            if not replay.verified:
                return IdentityIssuanceResult(
                    status=IdentityIssuanceStatus.FAILED_CLOSED,
                    verification=replay,
                    authority=None,
                )
            replay_refs = {ref.finding_id: ref.group_token for ref in candidate.finding_group_refs}
            if not _grouping_consistent_with_existing(ordered, replay_refs):
                return _issue_failure(IdentityFailureReason.NON_IDEMPOTENT_REPLAY)
            return IdentityIssuanceResult(
                status=IdentityIssuanceStatus.REPLAYED,
                verification=replay,
                authority=replay.authority,
            )
        if candidate.issuance_revision + 1 != binding.issuance_revision:
            return _issue_failure(IdentityFailureReason.WRONG_REVISION)
        prior_binding = SecretIdentityBinding(
            report_id=binding.report_id,
            issuance_revision=candidate.issuance_revision,
            finding_ids=tuple(ref.finding_id for ref in candidate.finding_group_refs),
            keyring=binding.keyring,
        )
        verified_prior = verify_secret_identity_authority(
            candidate,
            prior_binding,
            verified_previous=verified_previous,
        )
        if not verified_prior.verified:
            return IdentityIssuanceResult(
                status=IdentityIssuanceStatus.FAILED_CLOSED,
                verification=verified_prior,
                authority=None,
            )
        prior = verified_prior.authority
        assert prior is not None
        prior_refs = {ref.finding_id: ref.group_token for ref in prior.finding_group_refs}
    elif binding.issuance_revision != 1:
        return _issue_failure(IdentityFailureReason.CHAIN_REQUIRED)

    if not _grouping_consistent_with_existing(ordered, prior_refs):
        return _issue_failure(IdentityFailureReason.EXISTING_GROUP_CONFLICT)

    token_source = token_source or (lambda: secrets.token_bytes(SECRET_IDENTITY_TOKEN_BYTES))
    authority_id_source = authority_id_source or (
        lambda: secrets.token_bytes(SECRET_IDENTITY_TOKEN_BYTES)
    )
    active_key = binding.keyring.active_material
    used_tokens = set(prior_refs.values())
    raw_to_token: dict[tuple[SecretIdentityDomain, bytes], str] = {}
    token_to_raw: dict[str, tuple[SecretIdentityDomain, bytes]] = {}
    new_refs: dict[str, str] = {}
    try:
        for occurrence in ordered:
            raw_key = _raw_identity_key(occurrence)
            prior_token = prior_refs.get(occurrence.finding_id)
            if prior_token is not None:
                token = prior_token
            else:
                token = raw_to_token.get(raw_key, "")
                if not token:
                    for _ in range(MAX_SECRET_IDENTITY_TOKEN_ATTEMPTS):
                        try:
                            nonce = token_source()
                            candidate_token = _mint_group_token(
                                active_key,
                                binding.report_id,
                                nonce,
                            )
                        except (TypeError, UnicodeError, ValueError):
                            return _issue_failure(IdentityFailureReason.TOKEN_SOURCE_FAILURE)
                        if candidate_token not in used_tokens:
                            token = candidate_token
                            used_tokens.add(token)
                            break
                    if not token:
                        return _issue_failure(IdentityFailureReason.TOKEN_COLLISION_EXHAUSTED)
            known_token = raw_to_token.setdefault(raw_key, token)
            known_raw = token_to_raw.setdefault(token, raw_key)
            if not hmac.compare_digest(known_token, token) or known_raw != raw_key:
                return _issue_failure(IdentityFailureReason.EXISTING_GROUP_CONFLICT)
            new_refs[occurrence.finding_id] = token

        try:
            authority_id_bytes = authority_id_source()
        except Exception:
            return _issue_failure(IdentityFailureReason.TOKEN_SOURCE_FAILURE)
        if type(authority_id_bytes) is not bytes or len(authority_id_bytes) != 16:
            return _issue_failure(IdentityFailureReason.TOKEN_SOURCE_FAILURE)
        issued_refs = tuple(
            FindingGroupRef(finding_id=finding_id, group_token=new_refs[finding_id])
            for finding_id in sorted(new_refs)
        )
        unsigned = SecretIdentityAuthority(
            report_id=binding.report_id,
            authority_id=authority_id_bytes.hex(),
            issuance_revision=binding.issuance_revision,
            key_id=binding.keyring.active_key_id,
            issued_at=issued_at,
            previous_authority_digest=(
                secret_identity_authority_digest(prior) if prior is not None else None
            ),
            finding_group_refs=issued_refs,
            authority_mac="0" * 64,
        )
        authority = unsigned.model_copy(
            update={"authority_mac": _authority_mac(unsigned, active_key)}
        )
        verification = verify_secret_identity_authority(
            authority,
            binding,
            verified_previous=verified_prior,
        )
        if not verification.verified:
            return IdentityIssuanceResult(
                status=IdentityIssuanceStatus.FAILED_CLOSED,
                verification=verification,
                authority=None,
            )
        return IdentityIssuanceResult(
            status=IdentityIssuanceStatus.ISSUED,
            verification=verification,
            authority=verification.authority,
        )
    finally:
        raw_to_token.clear()
        token_to_raw.clear()
        new_refs.clear()


__all__ = [
    "IDENTITY_AUTHORITY_INVENTORY",
    "IDENTITY_FAILURE_CONTRACT",
    "IDENTITY_THREAT_MODEL",
    "MAX_SECRET_IDENTITY_AUTHORITY_BYTES",
    "MAX_SECRET_IDENTITY_GROUP_REFS",
    "MAX_SECRET_IDENTITY_TOKEN_ATTEMPTS",
    "SECRET_IDENTITY_ALGORITHM",
    "SECRET_IDENTITY_CANONICALIZATION_REVISION",
    "SECRET_IDENTITY_COMPLETENESS_ISSUE",
    "SECRET_IDENTITY_INTERRUPTED_ISSUE",
    "SECRET_IDENTITY_KEY_BYTES",
    "SECRET_IDENTITY_KEY_DOMAIN",
    "SECRET_IDENTITY_KEY_ISSUE",
    "SECRET_IDENTITY_MAC_DOMAIN",
    "SECRET_IDENTITY_SCHEMA_REVISION",
    "SECRET_IDENTITY_TOKEN_BYTES",
    "SECRET_IDENTITY_TOKEN_DOMAIN",
    "FindingGroupRef",
    "IdentityAuthorityFacet",
    "IdentityAuthorityInventoryItem",
    "IdentityFailureContractItem",
    "IdentityFailureReason",
    "IdentityGroupingDisposition",
    "IdentityIssuanceResult",
    "IdentityIssuanceStatus",
    "IdentityReviewContextDisposition",
    "IdentityThreatAssumption",
    "IdentityThreatCapability",
    "IdentityVerificationResult",
    "IdentityVerificationStatus",
    "ResolvedFindingGroup",
    "SecretIdentityAuthority",
    "SecretIdentityBinding",
    "SecretIdentityDomain",
    "SecretIdentityKey",
    "SecretIdentityKeyring",
    "SecretOccurrenceInput",
    "encode_secret_identity_authority",
    "issue_secret_identity_authority",
    "resolve_secret_identity_groups",
    "secret_identity_authority_digest",
    "secret_identity_unsigned_canonical_bytes",
    "verify_encoded_secret_identity_authority",
    "verify_secret_identity_authority",
]
