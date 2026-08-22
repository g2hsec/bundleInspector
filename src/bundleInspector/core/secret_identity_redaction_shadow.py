"""Additive WP-02 identity-bound, context-preserving redaction shadow receipt.

The module consumes the completed PF-IDENTITY, PF-PROJECTION, WP-00B, and source-redaction
contracts.  It does not parse input, mutate a report, persist state, or participate in production
classification/suppression.  Failed or incomplete inputs retain the caller's legacy bytes and emit
only closed ungrouped/collapsed telemetry.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field, replace
from enum import Enum
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

from bundleInspector.core.projection_contract import (
    CanonicalFindingRecordV3,
    ProjectionBindingKey,
    ProjectionRedactionPath,
    SecretOrdinalStatus,
    SecretOrdinalTable,
    build_secret_ordinal_table,
)
from bundleInspector.core.secret_identity import (
    IdentityFailureReason,
    IdentityGroupingDisposition,
    IdentityReviewContextDisposition,
    IdentityVerificationResult,
    SecretIdentityAuthority,
    SecretOccurrenceInput,
)
from bundleInspector.core.secret_shadow_dual_write import (
    SecretShadowCanonicalBindingV1,
    SecretShadowDualWriteResultV1,
    SecretShadowWriteStatus,
    secret_shadow_dual_write_canonical_bytes,
)
from bundleInspector.mcp_server.contract.canonical import canonical_json_bytes
from bundleInspector.reporter.redaction import (
    is_canonical_redaction_mask,
    semantic_secret_variants,
)
from bundleInspector.storage.models import (
    Category,
    Finding,
    Report,
    SourceRedactionAuthorityV2,
)
from bundleInspector.storage.source_redaction_authority import (
    source_redaction_authority_structure,
    validate_source_redaction_authority,
)

SECRET_IDENTITY_REDACTION_SHADOW_SCHEMA_REVISION: Literal[
    "secret-identity-redaction-shadow-v1"
] = "secret-identity-redaction-shadow-v1"
SECRET_IDENTITY_REDACTION_CANONICALIZATION_REVISION: Literal["canonical-ijson-v1"] = (
    "canonical-ijson-v1"
)
SECRET_IDENTITY_REDACTION_COMPLETENESS_ISSUE = "secret_identity_redaction_shadow_incomplete"
MAX_SECRET_IDENTITY_REDACTION_WIRE_BYTES = 16 * 1024

_PROOF_DOMAIN = b"bundleinspector/secret-identity-redaction-shadow/proof/v1\x00"
_HEX_64_PATTERN = r"^[0-9a-f]{64}$"
_DECISION_REF_PATTERN = r"^decision-[0-9a-f]{64}$"
_FORBIDDEN_WIRE_FIELD_NAMES = frozenset(
    {
        "group_token",
        "internal_group_token",
        "internal_secret_group_token",
        "key_material",
        "material",
        "projection_key",
        "raw_secret",
        "secret_value",
        "snippet",
        "subject_digest",
        "subject_sha256",
        "value_hash",
    }
)


class SecretIdentityRedactionStatus(str, Enum):
    AVAILABLE = "available"
    UNAVAILABLE = "unavailable"


class SecretIdentityRedactionFailureReason(str, Enum):
    IDENTITY_UNAVAILABLE = "identity_authority_unavailable"
    REPORT_BINDING_CONFLICT = "report_binding_conflict"
    REVISION_BINDING_CONFLICT = "revision_binding_conflict"
    REDACTION_AUTHORITY_UNAVAILABLE = "redaction_authority_unavailable"
    REDACTION_AUTHORITY_CONFLICT = "redaction_authority_conflict"
    CONTEXT_COLLAPSED = "redaction_context_collapsed"
    REDACTION_PROOF_FAILED = "redaction_proof_failed"
    CANONICAL_BINDING_UNAVAILABLE = "canonical_binding_unavailable"
    SHADOW_PRODUCER_UNAVAILABLE = "shadow_producer_unavailable"


class _ClosedIdentityRedactionModel(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, strict=True)

    def model_copy(
        self,
        *,
        update: Mapping[str, Any] | None = None,
        deep: bool = False,
    ) -> _ClosedIdentityRedactionModel:
        del deep
        payload = self.model_dump(mode="python", round_trip=True)
        if update:
            payload.update(update)
        return type(self).model_validate(payload)


class SecretIdentityRedactionTelemetryV1(_ClosedIdentityRedactionModel):
    status: SecretIdentityRedactionStatus
    grouping: IdentityGroupingDisposition
    context_disposition: IdentityReviewContextDisposition
    failure_reason: SecretIdentityRedactionFailureReason | None = None
    identity_failure_reason: IdentityFailureReason | None = None
    completeness_issues: tuple[str, ...] = Field(default=(), max_length=1)
    legacy_result_authoritative: Literal[True] = True
    legacy_result_unchanged: Literal[True] = True
    shadow_production_wired: Literal[False] = False

    @model_validator(mode="after")
    def _closed_telemetry(self) -> SecretIdentityRedactionTelemetryV1:
        if self.status is SecretIdentityRedactionStatus.AVAILABLE:
            if (
                self.grouping is not IdentityGroupingDisposition.VERIFIED_GROUPS
                or self.context_disposition is not IdentityReviewContextDisposition.PRESERVED
                or self.failure_reason is not None
                or self.identity_failure_reason is not None
                or self.completeness_issues
            ):
                raise ValueError("available_identity_redaction_telemetry_inconsistent")
            return self

        if (
            self.grouping is not IdentityGroupingDisposition.UNGROUPED
            or self.context_disposition is not IdentityReviewContextDisposition.COLLAPSED
            or self.failure_reason is None
            or self.completeness_issues
            != (SECRET_IDENTITY_REDACTION_COMPLETENESS_ISSUE,)
        ):
            raise ValueError("unavailable_identity_redaction_telemetry_inconsistent")
        if (
            self.identity_failure_reason is not None
            and self.failure_reason
            is not SecretIdentityRedactionFailureReason.IDENTITY_UNAVAILABLE
        ):
            raise ValueError("identity_failure_reason_inconsistent")
        return self


class SecretIdentityRedactionBindingV1(_ClosedIdentityRedactionModel):
    classification_decision_ref: str = Field(pattern=_DECISION_REF_PATTERN)
    projection_binding_digest: str = Field(pattern=_HEX_64_PATTERN)
    secret_group_ordinal: int = Field(ge=1, le=(1 << 63) - 1, strict=True)
    redaction_proof_digest: str = Field(pattern=_HEX_64_PATTERN)


class SecretIdentityRedactionShadowWireV1(_ClosedIdentityRedactionModel):
    schema_revision: Literal["secret-identity-redaction-shadow-v1"] = (
        SECRET_IDENTITY_REDACTION_SHADOW_SCHEMA_REVISION
    )
    canonicalization_revision: Literal["canonical-ijson-v1"] = (
        SECRET_IDENTITY_REDACTION_CANONICALIZATION_REVISION
    )
    status: SecretIdentityRedactionStatus
    binding: SecretIdentityRedactionBindingV1 | None = None
    telemetry: SecretIdentityRedactionTelemetryV1
    production_wired: Literal[False] = False

    @model_validator(mode="after")
    def _closed_wire(self) -> SecretIdentityRedactionShadowWireV1:
        if self.telemetry.status is not self.status:
            raise ValueError("identity_redaction_status_telemetry_mismatch")
        if (self.status is SecretIdentityRedactionStatus.AVAILABLE) != (
            self.binding is not None
        ):
            raise ValueError("identity_redaction_binding_status_mismatch")
        payload = self.model_dump(mode="json")
        if _contains_forbidden_wire_field(payload):
            raise ValueError("forbidden_identity_redaction_wire_field")
        if len(canonical_json_bytes(payload)) > MAX_SECRET_IDENTITY_REDACTION_WIRE_BYTES:
            raise ValueError("secret_identity_redaction_wire_too_large")
        return self


@dataclass(frozen=True, slots=True)
class SecretIdentityRedactionShadowResultV1:
    """Unchanged legacy bytes plus a revalidatable WP-02 shadow-only outcome."""

    legacy_payload: bytes = field(repr=False)
    wire: SecretIdentityRedactionShadowWireV1
    proof_shadow_result: SecretShadowDualWriteResultV1 | None = field(repr=False)
    identity_verification: IdentityVerificationResult | None = field(repr=False)
    stored_report: Report | None = field(repr=False)
    report_head_key: bytes | None = field(repr=False)
    occurrences: tuple[SecretOccurrenceInput, ...] | None = field(repr=False)

    def __post_init__(self) -> None:
        if type(self.legacy_payload) is not bytes:
            raise TypeError("legacy_payload_must_be_bytes")
        if type(self.wire) is not SecretIdentityRedactionShadowWireV1:
            raise TypeError("wire_must_be_secret_identity_redaction_shadow_v1")
        object.__setattr__(
            self,
            "wire",
            SecretIdentityRedactionShadowWireV1.model_validate(
                self.wire.model_dump(mode="python", round_trip=True)
            ),
        )
        retained = (
            self.proof_shadow_result,
            self.identity_verification,
            self.stored_report,
            self.report_head_key,
            self.occurrences,
        )
        if self.wire.status is SecretIdentityRedactionStatus.AVAILABLE:
            if any(item is None for item in retained):
                raise ValueError("available_identity_redaction_result_missing_context")
        elif any(item is not None for item in retained):
            raise ValueError("unavailable_identity_redaction_result_retained_context")


class _ClosedUnavailable(Exception):
    def __init__(self, reason: SecretIdentityRedactionFailureReason) -> None:
        super().__init__(reason.value)
        self.reason = reason


def _contains_forbidden_wire_field(value: object) -> bool:
    if isinstance(value, dict):
        return any(
            str(key).lower() in _FORBIDDEN_WIRE_FIELD_NAMES
            or _contains_forbidden_wire_field(nested)
            for key, nested in value.items()
        )
    if isinstance(value, (list, tuple)):
        return any(_contains_forbidden_wire_field(item) for item in value)
    return False


def _validated_identity_verification(value: object) -> IdentityVerificationResult:
    if type(value) is not IdentityVerificationResult:
        raise TypeError("identity_verification_must_be_pf_identity")
    authority = value.authority
    validated_authority = (
        None
        if authority is None
        else SecretIdentityAuthority.model_validate(
            authority.model_dump(mode="python", round_trip=True)
        )
    )
    return IdentityVerificationResult(
        status=value.status,
        grouping=value.grouping,
        review_context=value.review_context,
        completeness_issues=value.completeness_issues,
        failure_reason=value.failure_reason,
        authority=validated_authority,
    )


def _validated_occurrences(value: object) -> tuple[SecretOccurrenceInput, ...]:
    if not isinstance(value, Sequence) or isinstance(value, (str, bytes, bytearray)):
        raise TypeError("occurrences_must_be_sequence")
    occurrences = tuple(value)
    if not occurrences or any(type(item) is not SecretOccurrenceInput for item in occurrences):
        raise TypeError("occurrences_must_be_pf_identity_inputs")
    validated = tuple(replace(item) for item in occurrences)
    finding_ids = tuple(item.finding_id for item in validated)
    if len(set(finding_ids)) != len(finding_ids):
        raise ValueError("occurrence_finding_ids_must_be_unique")
    return validated


def _secret_findings(report: Report) -> tuple[Finding, ...]:
    findings = tuple(finding for finding in report.findings if finding.category is Category.SECRET)
    if not findings:
        raise _ClosedUnavailable(
            SecretIdentityRedactionFailureReason.REDACTION_AUTHORITY_CONFLICT
        )
    finding_ids = tuple(finding.id for finding in findings)
    if len(set(finding_ids)) != len(finding_ids):
        raise _ClosedUnavailable(
            SecretIdentityRedactionFailureReason.REDACTION_AUTHORITY_CONFLICT
        )
    return findings


def _assert_no_secret_variant(
    context: str,
    occurrences: tuple[SecretOccurrenceInput, ...],
) -> None:
    for occurrence in occurrences:
        try:
            raw = occurrence.raw_secret.decode("utf-8", errors="strict")
            variants = semantic_secret_variants(raw)
        except (TypeError, UnicodeError, ValueError) as exc:
            raise _ClosedUnavailable(
                SecretIdentityRedactionFailureReason.REDACTION_PROOF_FAILED
            ) from exc
        if (
            raw in context
            or any(variant and variant in context for variant in variants)
            or _contains_javascript_escape_variant(context, raw)
        ):
            raise _ClosedUnavailable(
                SecretIdentityRedactionFailureReason.REDACTION_PROOF_FAILED
            )


def _hex_case_pattern(value: int, *, width: int) -> str:
    encoded = f"{value:0{width}x}"
    return "".join(
        f"[{character.lower()}{character.upper()}]"
        if character.isalpha()
        else character
        for character in encoded
    )


def _contains_javascript_escape_variant(context: str, raw: str) -> bool:
    """Recognize a bounded raw scalar with any mix of literal/JS hex escapes."""

    if len(raw) > 4096:
        raise _ClosedUnavailable(
            SecretIdentityRedactionFailureReason.REDACTION_PROOF_FAILED
        )
    atoms: list[str] = []
    short_escapes = {
        "\b": r"\\b",
        "\f": r"\\f",
        "\n": r"\\n",
        "\r": r"\\r",
        "\t": r"\\t",
        '"': r'\\"',
        "'": r"\\'",
        "\\": r"\\\\",
    }
    for character in raw:
        codepoint = ord(character)
        alternatives = [re.escape(character)]
        short = short_escapes.get(character)
        if short is not None:
            alternatives.append(short)
        if codepoint <= 0xFF:
            alternatives.append(r"\\[xX]" + _hex_case_pattern(codepoint, width=2))
        if codepoint <= 0xFFFF:
            alternatives.append(r"\\[uU]" + _hex_case_pattern(codepoint, width=4))
        atoms.append("(?:" + "|".join(alternatives) + ")")
    return re.search("".join(atoms), context) is not None


def _derive_available_wire(
    *,
    legacy_payload: bytes,
    proof_shadow_result: SecretShadowDualWriteResultV1,
    identity_verification: IdentityVerificationResult,
    stored_report: Report,
    report_head_key: bytes,
    occurrences: tuple[SecretOccurrenceInput, ...],
) -> SecretIdentityRedactionShadowWireV1:
    if type(proof_shadow_result) is not SecretShadowDualWriteResultV1:
        raise TypeError("proof_shadow_result_must_be_wp00b_result")
    secret_shadow_dual_write_canonical_bytes(proof_shadow_result)
    if (
        proof_shadow_result.wire.status is not SecretShadowWriteStatus.AVAILABLE
        or not hmac.compare_digest(proof_shadow_result.legacy_payload, legacy_payload)
    ):
        raise _ClosedUnavailable(
            SecretIdentityRedactionFailureReason.CANONICAL_BINDING_UNAVAILABLE
        )

    record = proof_shadow_result.canonical_record
    focal_occurrence = proof_shadow_result.occurrence
    ordinal_table = proof_shadow_result.ordinal_table
    projection_key = proof_shadow_result.projection_key
    wp00b_binding = proof_shadow_result.wire.canonical_record_binding
    if (
        type(record) is not CanonicalFindingRecordV3
        or type(focal_occurrence) is not SecretOccurrenceInput
        or type(ordinal_table) is not SecretOrdinalTable
        or type(projection_key) is not ProjectionBindingKey
        or type(wp00b_binding) is not SecretShadowCanonicalBindingV1
    ):
        raise _ClosedUnavailable(
            SecretIdentityRedactionFailureReason.CANONICAL_BINDING_UNAVAILABLE
        )

    verification = _validated_identity_verification(identity_verification)
    if not verification.verified or verification.authority is None:
        raise _ClosedUnavailable(SecretIdentityRedactionFailureReason.IDENTITY_UNAVAILABLE)
    authority = verification.authority

    if type(stored_report) is not Report:
        raise TypeError("stored_report_must_be_report")
    if stored_report.id != record.report_id or authority.report_id != record.report_id:
        raise _ClosedUnavailable(
            SecretIdentityRedactionFailureReason.REPORT_BINDING_CONFLICT
        )
    if authority.issuance_revision != ordinal_table.identity_revision:
        raise _ClosedUnavailable(
            SecretIdentityRedactionFailureReason.REVISION_BINDING_CONFLICT
        )

    secret_findings = _secret_findings(stored_report)
    secret_ids = tuple(sorted(finding.id for finding in secret_findings))
    supplied_occurrences = _validated_occurrences(occurrences)
    if tuple(sorted(item.finding_id for item in supplied_occurrences)) != secret_ids:
        raise _ClosedUnavailable(
            SecretIdentityRedactionFailureReason.REDACTION_AUTHORITY_CONFLICT
        )
    ordinal_result = build_secret_ordinal_table(
        verification,
        report_id=stored_report.id,
        finding_ids=secret_ids,
    )
    if (
        ordinal_result.status is not SecretOrdinalStatus.AVAILABLE
        or ordinal_result.table is None
        or ordinal_result.table != ordinal_table
    ):
        raise _ClosedUnavailable(SecretIdentityRedactionFailureReason.IDENTITY_UNAVAILABLE)

    focal_candidates = tuple(
        item for item in supplied_occurrences if item.finding_id == record.finding_id
    )
    if len(focal_candidates) != 1 or focal_candidates[0] != focal_occurrence:
        raise _ClosedUnavailable(
            SecretIdentityRedactionFailureReason.CANONICAL_BINDING_UNAVAILABLE
        )
    finding_candidates = tuple(
        finding for finding in secret_findings if finding.id == record.finding_id
    )
    if len(finding_candidates) != 1:
        raise _ClosedUnavailable(
            SecretIdentityRedactionFailureReason.REPORT_BINDING_CONFLICT
        )
    finding = finding_candidates[0]
    if finding.evidence.file_hash != record.occurrence_identity.file_hash:
        raise _ClosedUnavailable(
            SecretIdentityRedactionFailureReason.REPORT_BINDING_CONFLICT
        )

    source_authority = stored_report.source_redaction_authority
    if type(source_authority) is not SourceRedactionAuthorityV2:
        raise _ClosedUnavailable(
            SecretIdentityRedactionFailureReason.REDACTION_AUTHORITY_UNAVAILABLE
        )
    if type(report_head_key) is not bytes or not validate_source_redaction_authority(
        stored_report, report_head_key
    ):
        raise _ClosedUnavailable(
            SecretIdentityRedactionFailureReason.REDACTION_AUTHORITY_UNAVAILABLE
        )
    structure = source_redaction_authority_structure(source_authority)
    if structure is None:
        raise _ClosedUnavailable(
            SecretIdentityRedactionFailureReason.REDACTION_AUTHORITY_UNAVAILABLE
        )
    recipe_ids = tuple(sorted(recipe.finding_id for recipe in source_authority.recipes))
    recipes = tuple(
        recipe for recipe in source_authority.recipes if recipe.finding_id == finding.id
    )
    if recipe_ids != secret_ids or len(recipes) != 1:
        raise _ClosedUnavailable(
            SecretIdentityRedactionFailureReason.REDACTION_AUTHORITY_CONFLICT
        )
    if recipes[0].content_hash != finding.evidence.file_hash:
        raise _ClosedUnavailable(
            SecretIdentityRedactionFailureReason.REDACTION_AUTHORITY_CONFLICT
        )

    context = finding.evidence.snippet
    if (
        type(context) is not str
        or not context
        or is_canonical_redaction_mask(context.strip())
    ):
        raise _ClosedUnavailable(SecretIdentityRedactionFailureReason.CONTEXT_COLLAPSED)
    if not any(
        item.value == context
        and item.redaction_path is ProjectionRedactionPath.REPORT_SANITIZER
        for item in record.review_context
    ):
        raise _ClosedUnavailable(
            SecretIdentityRedactionFailureReason.CANONICAL_BINDING_UNAVAILABLE
        )
    _assert_no_secret_variant(context, supplied_occurrences)

    ordinal = ordinal_table.ordinal_for(record.finding_id)
    if ordinal is None:
        raise _ClosedUnavailable(SecretIdentityRedactionFailureReason.IDENTITY_UNAVAILABLE)
    proof_payload = {
        "source_authority": structure,
        "classification_decision_ref": wp00b_binding.classification_decision_ref,
        "projection_binding_digest": wp00b_binding.projection_binding_digest,
        "secret_group_ordinal": ordinal,
        "report_revision": record.report_revision,
        "finding_id": record.finding_id,
        "evidence_file_hash": finding.evidence.file_hash,
        "redacted_context": context,
    }
    proof_digest = hmac.new(
        projection_key.material,
        _PROOF_DOMAIN + canonical_json_bytes(proof_payload),
        hashlib.sha256,
    ).hexdigest()
    return SecretIdentityRedactionShadowWireV1(
        status=SecretIdentityRedactionStatus.AVAILABLE,
        binding=SecretIdentityRedactionBindingV1(
            classification_decision_ref=wp00b_binding.classification_decision_ref,
            projection_binding_digest=wp00b_binding.projection_binding_digest,
            secret_group_ordinal=ordinal,
            redaction_proof_digest=proof_digest,
        ),
        telemetry=SecretIdentityRedactionTelemetryV1(
            status=SecretIdentityRedactionStatus.AVAILABLE,
            grouping=IdentityGroupingDisposition.VERIFIED_GROUPS,
            context_disposition=IdentityReviewContextDisposition.PRESERVED,
        ),
    )


def _failed_result(
    legacy_payload: bytes,
    *,
    reason: SecretIdentityRedactionFailureReason,
    identity_failure_reason: IdentityFailureReason | None = None,
) -> SecretIdentityRedactionShadowResultV1:
    wire = SecretIdentityRedactionShadowWireV1(
        status=SecretIdentityRedactionStatus.UNAVAILABLE,
        telemetry=SecretIdentityRedactionTelemetryV1(
            status=SecretIdentityRedactionStatus.UNAVAILABLE,
            grouping=IdentityGroupingDisposition.UNGROUPED,
            context_disposition=IdentityReviewContextDisposition.COLLAPSED,
            failure_reason=reason,
            identity_failure_reason=identity_failure_reason,
            completeness_issues=(SECRET_IDENTITY_REDACTION_COMPLETENESS_ISSUE,),
        ),
    )
    return SecretIdentityRedactionShadowResultV1(
        legacy_payload=legacy_payload,
        wire=wire,
        proof_shadow_result=None,
        identity_verification=None,
        stored_report=None,
        report_head_key=None,
        occurrences=None,
    )


def _sensitive_markers(result: SecretIdentityRedactionShadowResultV1) -> tuple[bytes, ...]:
    proof_result = result.proof_shadow_result
    verification = result.identity_verification
    occurrences = result.occurrences
    report_head_key = result.report_head_key
    if (
        proof_result is None
        or verification is None
        or verification.authority is None
        or occurrences is None
        or report_head_key is None
        or proof_result.projection_key is None
    ):
        return ()
    markers: list[bytes] = [
        report_head_key,
        report_head_key.hex().encode("ascii"),
        base64.b64encode(report_head_key),
        proof_result.projection_key.material,
        proof_result.projection_key.material.hex().encode("ascii"),
        base64.b64encode(proof_result.projection_key.material),
    ]
    for occurrence in occurrences:
        raw = occurrence.raw_secret
        raw_digest = hashlib.sha256(raw).hexdigest().encode("ascii")
        markers.extend(
            (
                raw,
                raw.hex().encode("ascii"),
                base64.b64encode(raw),
                raw_digest,
                raw_digest[:16],
                occurrence.occurrence_identity.subject_sha256.encode("ascii"),
            )
        )
    markers.extend(
        ref.group_token.encode("ascii")
        for ref in verification.authority.finding_group_refs
    )
    return tuple(marker for marker in markers if marker)


def secret_identity_redaction_shadow_canonical_bytes(
    result: SecretIdentityRedactionShadowResultV1,
) -> bytes:
    """Serialize the wire after revalidating every retained upstream authority."""

    if type(result) is not SecretIdentityRedactionShadowResultV1:
        raise TypeError("result_must_be_secret_identity_redaction_shadow_v1")
    validated = SecretIdentityRedactionShadowResultV1(
        legacy_payload=result.legacy_payload,
        wire=result.wire,
        proof_shadow_result=result.proof_shadow_result,
        identity_verification=result.identity_verification,
        stored_report=result.stored_report,
        report_head_key=result.report_head_key,
        occurrences=result.occurrences,
    )
    encoded = canonical_json_bytes(validated.wire.model_dump(mode="json"))
    if validated.wire.status is SecretIdentityRedactionStatus.UNAVAILABLE:
        return encoded

    proof_shadow_result = validated.proof_shadow_result
    identity_verification = validated.identity_verification
    stored_report = validated.stored_report
    report_head_key = validated.report_head_key
    occurrences = validated.occurrences
    if (
        type(proof_shadow_result) is not SecretShadowDualWriteResultV1
        or type(identity_verification) is not IdentityVerificationResult
        or type(stored_report) is not Report
        or type(report_head_key) is not bytes
        or type(occurrences) is not tuple
    ):
        raise ValueError("available_identity_redaction_result_context_invalid")
    expected = _derive_available_wire(
        legacy_payload=validated.legacy_payload,
        proof_shadow_result=proof_shadow_result,
        identity_verification=identity_verification,
        stored_report=stored_report,
        report_head_key=report_head_key,
        occurrences=occurrences,
    )
    if expected != validated.wire:
        raise ValueError("secret_identity_redaction_shadow_revalidation_failed")
    if any(marker in encoded for marker in _sensitive_markers(validated)):
        raise ValueError("secret_identity_redaction_wire_contains_sensitive_marker")
    return encoded


def build_secret_identity_redaction_shadow(
    *,
    legacy_payload: bytes,
    proof_shadow_result: SecretShadowDualWriteResultV1,
    identity_verification: IdentityVerificationResult,
    stored_report: Report,
    report_head_key: bytes,
    occurrences: Sequence[SecretOccurrenceInput],
) -> SecretIdentityRedactionShadowResultV1:
    """Build one shadow-only identity/redaction receipt without changing legacy semantics."""

    if type(legacy_payload) is not bytes:
        raise TypeError("legacy_payload_must_be_bytes")
    try:
        verification = _validated_identity_verification(identity_verification)
        if not verification.verified:
            return _failed_result(
                legacy_payload,
                reason=SecretIdentityRedactionFailureReason.IDENTITY_UNAVAILABLE,
                identity_failure_reason=verification.failure_reason,
            )
        validated_occurrences = _validated_occurrences(occurrences)
        wire = _derive_available_wire(
            legacy_payload=legacy_payload,
            proof_shadow_result=proof_shadow_result,
            identity_verification=verification,
            stored_report=stored_report,
            report_head_key=report_head_key,
            occurrences=validated_occurrences,
        )
        result = SecretIdentityRedactionShadowResultV1(
            legacy_payload=legacy_payload,
            wire=wire,
            proof_shadow_result=proof_shadow_result,
            identity_verification=verification,
            stored_report=stored_report,
            report_head_key=report_head_key,
            occurrences=validated_occurrences,
        )
        secret_identity_redaction_shadow_canonical_bytes(result)
        return result
    except _ClosedUnavailable as exc:
        identity_reason = (
            identity_verification.failure_reason
            if exc.reason is SecretIdentityRedactionFailureReason.IDENTITY_UNAVAILABLE
            and type(identity_verification) is IdentityVerificationResult
            and not identity_verification.verified
            else None
        )
        return _failed_result(
            legacy_payload,
            reason=exc.reason,
            identity_failure_reason=identity_reason,
        )
    except Exception:
        return _failed_result(
            legacy_payload,
            reason=SecretIdentityRedactionFailureReason.SHADOW_PRODUCER_UNAVAILABLE,
        )
