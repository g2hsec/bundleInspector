"""Verify comparison witnesses against an explicitly supplied trust policy.

Signatures establish who attested the frozen records, not whether a witness is
honest. The operator selects trusted keys outside the evidence pack. No key is
trusted implicitly, and this module neither runs tools nor approves releases.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Iterable
from pathlib import Path
from typing import Annotated, Literal

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from pydantic import Field, StrictStr, model_validator

from bundleInspector.validation.tool_comparison import Code, Digest, _ClosedModel
from bundleInspector.validation.tool_output_adapters import strict_json

MAX_ATTESTATION_BYTES = 256 * 1024
_DOMAIN = b"bundleInspector/comparison-attestation/v1\x00"
_EXECUTION_ASSERTION = "observed-complete-protocol-and-calibrated-measurements-v1"
_LABEL_ASSERTION = "reviewed-independent-labels-and-contributor-roles-v1"


class TrustedComparisonPrincipalV1(_ClosedModel):
    key_id: Code
    principal_id: Code
    role: Literal["execution-observer", "independent-label-reviewer"]
    public_key_hex: Annotated[StrictStr, Field(pattern=r"^[0-9a-f]{64}$")]


class ComparisonTrustPolicyV1(_ClosedModel):
    schema_revision: Literal["comparison-trust-policy-v1"]
    manifest_sha256: Digest
    principals: Annotated[tuple[TrustedComparisonPrincipalV1, ...], Field(min_length=2, max_length=64)]

    @model_validator(mode="after")
    def unambiguous_principals(self) -> ComparisonTrustPolicyV1:
        for field in ("key_id", "principal_id", "public_key_hex"):
            if len({getattr(item, field) for item in self.principals}) != len(self.principals):
                raise ValueError("duplicate_trusted_principal_identity")
        return self


class ComparisonAttestationStatementV1(_ClosedModel):
    schema_revision: Literal["comparison-attestation-statement-v1"]
    kind: Literal["execution", "independent-label-review"]
    manifest_sha256: Digest
    evidence_sha256: Digest
    trust_policy_sha256: Digest
    independence_review_sha256: Digest
    assertion: Literal[
        "observed-complete-protocol-and-calibrated-measurements-v1",
        "reviewed-independent-labels-and-contributor-roles-v1",
    ]

    @model_validator(mode="after")
    def assertion_matches_role(self) -> ComparisonAttestationStatementV1:
        expected = _EXECUTION_ASSERTION if self.kind == "execution" else _LABEL_ASSERTION
        if self.assertion != expected:
            raise ValueError("attestation_assertion_kind_mismatch")
        return self


class SignedComparisonAttestationV1(_ClosedModel):
    key_id: Code
    statement: ComparisonAttestationStatementV1
    signature_hex: Annotated[StrictStr, Field(pattern=r"^[0-9a-f]{128}$")]


class ComparisonAttestationsV1(_ClosedModel):
    schema_revision: Literal["comparison-attestations-v1"]
    signatures: Annotated[tuple[SignedComparisonAttestationV1, ...], Field(min_length=2, max_length=64)]

    @model_validator(mode="after")
    def unique_signers(self) -> ComparisonAttestationsV1:
        if len({item.key_id for item in self.signatures}) != len(self.signatures):
            raise ValueError("duplicate_attestation_signer")
        return self


def _canonical(model: _ClosedModel) -> bytes:
    return json.dumps(model.model_dump(mode="json"), sort_keys=True, separators=(",", ":"),
                      ensure_ascii=True, allow_nan=False).encode("ascii")


def comparison_statement_signing_bytes(statement: ComparisonAttestationStatementV1 | dict) -> bytes:
    """Return domain-separated canonical bytes for an external witness to sign."""
    return _DOMAIN + _canonical(ComparisonAttestationStatementV1.model_validate(statement))


def load_comparison_trust_document(
    path: Path, *, policy: bool = False,
) -> ComparisonTrustPolicyV1 | ComparisonAttestationsV1:
    with path.open("rb") as stream:
        raw = stream.read(MAX_ATTESTATION_BYTES + 1)
    if len(raw) > MAX_ATTESTATION_BYTES:
        raise ValueError("comparison_trust_document_size_limit")
    model = ComparisonTrustPolicyV1 if policy else ComparisonAttestationsV1
    return model.model_validate(strict_json(raw))


def verify_comparison_attestations(
    policy: object, attestations: object, *, manifest_sha256: str, evidence_sha256: str,
    independence_review_sha256: str | None, reviewer_ids: Iterable[str],
    author_ids: Iterable[str], contributor_ids: Iterable[str],
) -> dict:
    """Authenticate every declared reviewer and one independent execution observer.

    Execution witnesses attest the entire schedule (including failed attempts),
    exact input/tool/environment/flags/profile bindings, actual staged input use,
    preserved output/observer records, and calibrated uncensored measurements.
    Label witnesses attest label adjudication and the complete contributor-role
    inventory. These factual assertions remain the trusted witnesses' responsibility.
    """
    policy = ComparisonTrustPolicyV1.model_validate(policy)
    attestations = ComparisonAttestationsV1.model_validate(attestations)
    if policy.manifest_sha256 != manifest_sha256 or independence_review_sha256 is None:
        raise ValueError("comparison_trust_scope_mismatch")
    policy_digest = hashlib.sha256(_canonical(policy)).hexdigest()
    trusted = {item.key_id: item for item in policy.principals}
    reviewers, authors, contributors = set(reviewer_ids), set(author_ids), set(contributor_ids)
    if not reviewers or reviewers & (authors | contributors) or authors & contributors:
        raise ValueError("attested_label_roles_overlap_or_missing")
    observed_by, reviewed_by = [], set()
    for signed in attestations.signatures:
        principal = trusted.get(signed.key_id)
        if principal is None:
            raise ValueError("attestation_signer_not_trusted")
        statement = signed.statement
        if (statement.manifest_sha256 != manifest_sha256 or statement.evidence_sha256 != evidence_sha256
                or statement.trust_policy_sha256 != policy_digest
                or statement.independence_review_sha256 != independence_review_sha256):
            raise ValueError("attestation_scope_mismatch")
        expected_role = "execution-observer" if statement.kind == "execution" else "independent-label-reviewer"
        if principal.role != expected_role:
            raise ValueError("attestation_role_mismatch")
        if statement.kind == "execution":
            if principal.principal_id in reviewers | authors | contributors:
                raise ValueError("execution_observer_roles_overlap")
            observed_by.append(principal.principal_id)
        else:
            if principal.principal_id not in reviewers:
                raise ValueError("attested_reviewer_not_declared")
            reviewed_by.add(principal.principal_id)
        try:
            Ed25519PublicKey.from_public_bytes(bytes.fromhex(principal.public_key_hex)).verify(
                bytes.fromhex(signed.signature_hex), comparison_statement_signing_bytes(statement),
            )
        except InvalidSignature as error:
            raise ValueError("comparison_attestation_signature_invalid") from error
    if len(observed_by) != 1 or reviewed_by != reviewers:
        raise ValueError("attestation_signers_incomplete_or_ambiguous")
    return {
        "status": "VERIFIED_UNDER_SUPPLIED_TRUST_POLICY",
        "trust_policy_sha256": policy_digest,
        "attestations_sha256": hashlib.sha256(_canonical(attestations)).hexdigest(),
        "execution_observer_ids": observed_by, "independent_reviewer_ids": sorted(reviewed_by),
        "trust_boundary": "operator-selected-witnesses-not-independent-runtime-verification",
    }
