from __future__ import annotations

import base64
import hashlib
import json
from collections.abc import Callable
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any

import pytest
from pydantic import ValidationError

import bundleInspector.core.secret_shadow_dual_write as shadow_module
from bundleInspector.core.classification_decision import (
    ShadowClassificationDecisionV1,
    issue_shadow_decision,
)
from bundleInspector.core.decision_state import (
    DecisionDisposition,
    DecisionMembership,
    DecisionState,
    DecisionTriage,
    ObservationValidity,
)
from bundleInspector.core.projection_contract import (
    ALL_PROJECTION_CHANNELS,
    CanonicalFindingRecordV3,
    ProjectionBindingKey,
    ProjectionConformanceStatus,
    ProjectionCoverageState,
    ProjectionEvidenceQuality,
    ProjectionMethodState,
    ProjectionOwnershipState,
    ProjectionRedactionPath,
    ProjectionSourceLocation,
    RedactedText,
    verify_projection_conformance,
)
from bundleInspector.core.secret_identity import (
    IdentityVerificationResult,
    SecretIdentityBinding,
    SecretIdentityDomain,
    SecretIdentityKey,
    SecretIdentityKeyring,
    SecretOccurrenceInput,
    issue_secret_identity_authority,
    resolve_secret_identity_groups,
    verify_secret_identity_authority,
)
from bundleInspector.core.secret_shadow_dual_write import (
    SECRET_SHADOW_COMPLETENESS_ISSUE,
    SecretShadowDualWriteWireV1,
    SecretShadowFailureReason,
    SecretShadowWriteStatus,
    build_secret_shadow_dual_write,
    secret_shadow_dual_write_canonical_bytes,
)
from bundleInspector.core.semantic_sarg import SargOccurrenceIdentity

_IDENTITY_KEY = bytes(range(32))
_PROJECTION_KEY_BYTES = bytes(range(32, 64))
_RAW_SECRET = b"sk-live-wp00b-never-shadow"
_ISSUED_AT = "2026-08-20T00:00:00Z"
_AUTHORITY_ID = bytes.fromhex("00112233445566778899aabbccddeeff")


class _ByteSource:
    def __init__(self, *values: bytes) -> None:
        self._values = iter(values)

    def __call__(self) -> bytes:
        return next(self._values)


@dataclass(frozen=True, slots=True)
class _Fixture:
    legacy_payload: bytes
    state: DecisionState
    decision: ShadowClassificationDecisionV1
    occurrence: SecretOccurrenceInput
    verification: IdentityVerificationResult
    authority: Any
    binding: SecretIdentityBinding
    record: CanonicalFindingRecordV3
    projection_key: ProjectionBindingKey
    internal_group_token: str


def _sha256(marker: str) -> str:
    return hashlib.sha256(marker.encode("utf-8")).hexdigest()


def _ref(namespace: str, marker: str) -> str:
    return f"{namespace}-{_sha256(marker)}"


def _redacted(value: str) -> RedactedText:
    return RedactedText(
        value=value,
        redaction_path=ProjectionRedactionPath.REPORT_SANITIZER,
    )


def _fixture(*, raw_secret: bytes = _RAW_SECRET) -> _Fixture:
    state = DecisionState(
        observation_validity=ObservationValidity.VALID,
        disposition=DecisionDisposition.NEEDS_REVIEW,
        membership=DecisionMembership.CANONICAL_FINDING,
        triage_state=DecisionTriage.PRIMARY,
    )
    decision = issue_shadow_decision(
        observation_ref=_ref("observation", "secret-finding"),
        policy_revision="policy-revision-3",
        decision_state=state,
        reason_codes=("secret_pattern_observed",),
        coverage_ref=_ref("coverage", "secret-scan"),
        evidence_digest=_sha256("raw-free-evidence"),
        supporting_fact_refs=(_ref("fact", "provider-pattern"),),
    )
    identity = SargOccurrenceIdentity(
        file_hash="semantic-source-revision",
        source_start=10,
        source_end=36,
        subject_sha256="a" * 64,
    )
    occurrence = SecretOccurrenceInput(
        finding_id="finding-secret-a",
        identity_domain=SecretIdentityDomain.GENERIC_CREDENTIAL,
        raw_secret=raw_secret,
        occurrence_identity=identity,
        decision_state=state,
    )
    keyring = SecretIdentityKeyring(
        active_key_id="identity-key-a",
        keys=(SecretIdentityKey("identity-key-a", _IDENTITY_KEY),),
    )
    binding = SecretIdentityBinding(
        report_id="report-a",
        issuance_revision=1,
        finding_ids=(occurrence.finding_id,),
        keyring=keyring,
    )
    issued = issue_secret_identity_authority(
        binding,
        (occurrence,),
        issued_at=_ISSUED_AT,
        token_source=_ByteSource(bytes.fromhex("101112131415161718191a1b1c1d1e1f")),
        authority_id_source=_ByteSource(_AUTHORITY_ID),
    )
    assert issued.verification.verified
    assert issued.authority is not None
    resolved = resolve_secret_identity_groups(
        issued.verification,
        (occurrence.finding_id,),
    )
    assert len(resolved) == 1
    assert resolved[0].group_token is not None
    record = CanonicalFindingRecordV3(
        report_id="report-a",
        report_revision="report-revision-8",
        finding_id=occurrence.finding_id,
        decision_id=decision.decision_ref,
        policy_revision=decision.policy_revision,
        proof_digest=decision.proof_digest,
        category="secret",
        title=_redacted("Credential requires review"),
        decision_state=state,
        occurrence_identity=identity,
        ownership=ProjectionOwnershipState.FIRST_PARTY,
        method_state=ProjectionMethodState.KNOWN,
        coverage_state=ProjectionCoverageState.INCOMPLETE,
        public_value=None,
        public_template=_redacted("[REDACTED credential]"),
        source_location=ProjectionSourceLocation(
            uri=_redacted("https://example.test/[resource]"),
            line=12,
            column=4,
            end_line=12,
            end_column=30,
        ),
        evidence_quality=ProjectionEvidenceQuality.OBSERVED,
        review_context=(_redacted("manual review required"),),
        privileged_evidence=(_redacted("request shape retained without values"),),
    )
    legacy_payload = b'{"category":"secret","extracted_value":"' + raw_secret + b'"}'
    return _Fixture(
        legacy_payload=legacy_payload,
        state=state,
        decision=decision,
        occurrence=occurrence,
        verification=issued.verification,
        authority=issued.authority,
        binding=binding,
        record=record,
        projection_key=ProjectionBindingKey(
            key_id="projection-key-a",
            material=_PROJECTION_KEY_BYTES,
        ),
        internal_group_token=resolved[0].group_token,
    )


def _build(fixture: _Fixture, **updates: object) -> Any:
    parameters: dict[str, object] = {
        "legacy_payload": fixture.legacy_payload,
        "classification_decision": fixture.decision,
        "occurrence": fixture.occurrence,
        "identity_verification": fixture.verification,
        "canonical_record": fixture.record,
        "projection_key": fixture.projection_key,
    }
    parameters.update(updates)
    return build_secret_shadow_dual_write(**parameters)  # type: ignore[arg-type]


def test_secret_vertical_slice_preserves_legacy_and_emits_verified_six_channel_wire() -> None:
    fixture = _fixture()
    result = _build(fixture)

    assert result.legacy_payload is fixture.legacy_payload
    assert result.wire.status is SecretShadowWriteStatus.AVAILABLE
    assert result.wire.production_wired is False
    assert result.canonical_record is not None
    assert result.ordinal_table is not None
    assert result.projection_key is not None
    assert tuple(item.channel for item in result.wire.projections) == ALL_PROJECTION_CHANNELS
    conformance = verify_projection_conformance(
        result.canonical_record,
        result.wire.projections,
        ordinal_table=result.ordinal_table,
        key=result.projection_key,
    )
    assert conformance.status is ProjectionConformanceStatus.CONFORMANT

    encoded = secret_shadow_dual_write_canonical_bytes(result)
    payload = json.loads(encoded)
    assert set(payload) == {
        "canonical_record_binding",
        "canonicalization_revision",
        "production_wired",
        "projections",
        "schema_revision",
        "status",
        "telemetry",
    }
    assert payload["status"] == "available"
    assert len(payload["projections"]) == 6


def test_shadow_wire_is_deterministic_and_excludes_all_sensitive_markers() -> None:
    fixture = _fixture()
    first = secret_shadow_dual_write_canonical_bytes(_build(fixture))
    second = secret_shadow_dual_write_canonical_bytes(_build(fixture))

    assert first == second
    forbidden_markers = (
        _RAW_SECRET,
        hashlib.sha256(_RAW_SECRET).hexdigest().encode("ascii"),
        hashlib.sha256(_RAW_SECRET).hexdigest()[:16].encode("ascii"),
        fixture.occurrence.occurrence_identity.subject_sha256.encode("ascii"),
        fixture.internal_group_token.encode("ascii"),
        _IDENTITY_KEY,
        _IDENTITY_KEY.hex().encode("ascii"),
        base64.b64encode(_IDENTITY_KEY),
        _PROJECTION_KEY_BYTES,
        _PROJECTION_KEY_BYTES.hex().encode("ascii"),
        base64.b64encode(_PROJECTION_KEY_BYTES),
    )
    assert not any(marker in first for marker in forbidden_markers)
    forbidden_names = {
        b'"group_token"',
        b'"internal_group_token"',
        b'"key_material"',
        b'"raw_secret"',
        b'"subject_sha256"',
        b'"value_hash"',
    }
    assert not any(name in first for name in forbidden_names)


@pytest.mark.parametrize(
    ("mutate", "expected_reason"),
    (
        (
            lambda fixture: {
                "canonical_record": replace(
                    fixture.record,
                    decision_id=_ref("decision", "other-decision"),
                )
            },
            SecretShadowFailureReason.DECISION_CONFLICT,
        ),
        (
            lambda fixture: {
                "occurrence": replace(
                    fixture.occurrence,
                    occurrence_identity=SargOccurrenceIdentity(
                        file_hash="semantic-source-revision",
                        source_start=40,
                        source_end=66,
                        subject_sha256="b" * 64,
                    ),
                )
            },
            SecretShadowFailureReason.SEMANTIC_OCCURRENCE_CONFLICT,
        ),
    ),
)
def test_decision_or_semantic_mismatch_emits_conflict_without_shadow_output(
    mutate: Callable[[_Fixture], dict[str, object]],
    expected_reason: SecretShadowFailureReason,
) -> None:
    fixture = _fixture()
    result = _build(fixture, **mutate(fixture))

    assert result.legacy_payload is fixture.legacy_payload
    assert result.wire.status is SecretShadowWriteStatus.CONFLICT
    assert result.wire.telemetry.failure_reason is expected_reason
    assert result.wire.telemetry.completeness_issues == (SECRET_SHADOW_COMPLETENESS_ISSUE,)
    assert result.wire.projections == ()
    assert result.canonical_record is None
    assert json.loads(secret_shadow_dual_write_canonical_bytes(result))["status"] == "conflict"


def test_unverified_identity_is_unavailable_and_keeps_legacy_authoritative() -> None:
    fixture = _fixture()
    wrong_binding = SecretIdentityBinding(
        report_id="wrong-report",
        issuance_revision=fixture.binding.issuance_revision,
        finding_ids=fixture.binding.finding_ids,
        keyring=fixture.binding.keyring,
    )
    failed_verification = verify_secret_identity_authority(
        fixture.authority,
        wrong_binding,
    )
    assert not failed_verification.verified

    result = _build(fixture, identity_verification=failed_verification)

    assert result.legacy_payload is fixture.legacy_payload
    assert result.wire.status is SecretShadowWriteStatus.UNAVAILABLE
    assert result.wire.telemetry.failure_reason is SecretShadowFailureReason.IDENTITY_UNAVAILABLE
    assert result.wire.projections == ()


def test_shadow_producer_exception_is_unavailable_without_touching_legacy(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fixture = _fixture()

    def _raise(*args: object, **kwargs: object) -> None:
        del args, kwargs
        raise RuntimeError("shadow-only failure")

    monkeypatch.setattr(shadow_module, "project_canonical_finding", _raise)
    result = _build(fixture)

    assert result.legacy_payload is fixture.legacy_payload
    assert result.wire.status is SecretShadowWriteStatus.UNAVAILABLE
    assert result.wire.telemetry.failure_reason is SecretShadowFailureReason.SHADOW_INPUT_UNAVAILABLE
    assert result.wire.projections == ()


def test_raw_bearing_redacted_candidate_is_discarded_before_shadow_serialization() -> None:
    fixture = _fixture()
    raw_bearing_record = replace(
        fixture.record,
        public_template=_redacted(_RAW_SECRET.decode("ascii")),
    )

    result = _build(fixture, canonical_record=raw_bearing_record)

    assert result.legacy_payload is fixture.legacy_payload
    assert result.wire.status is SecretShadowWriteStatus.UNAVAILABLE
    assert result.wire.projections == ()
    encoded = secret_shadow_dual_write_canonical_bytes(result)
    assert _RAW_SECRET not in encoded


def test_json_escaped_raw_candidate_is_also_discarded() -> None:
    raw_secret = b'sk-live-"quoted\\credential'
    fixture = _fixture(raw_secret=raw_secret)
    raw_bearing_record = replace(
        fixture.record,
        public_template=_redacted(raw_secret.decode("utf-8")),
    )

    result = _build(fixture, canonical_record=raw_bearing_record)

    assert result.legacy_payload is fixture.legacy_payload
    assert result.wire.status is SecretShadowWriteStatus.UNAVAILABLE
    assert result.wire.projections == ()
    assert raw_secret not in secret_shadow_dual_write_canonical_bytes(result)


def test_wire_schema_and_serializer_reject_partial_extra_or_forged_state() -> None:
    fixture = _fixture()
    result = _build(fixture)
    payload = result.wire.model_dump(mode="python", round_trip=True)

    with pytest.raises(ValidationError, match="Extra inputs are not permitted"):
        SecretShadowDualWriteWireV1.model_validate({**payload, "raw_secret": "forbidden"})
    with pytest.raises(ValidationError, match="available_shadow_wire_incomplete"):
        SecretShadowDualWriteWireV1.model_validate(
            {**payload, "projections": payload["projections"][:-1]}
        )
    with pytest.raises(ValidationError, match="shadow_status_telemetry_mismatch"):
        result.wire.model_copy(update={"status": SecretShadowWriteStatus.CONFLICT})

    forged_wire = SecretShadowDualWriteWireV1.model_construct(
        **{**payload, "projections": payload["projections"][:-1]}
    )
    with pytest.warns(UserWarning, match="Pydantic serializer warnings"):
        with pytest.raises(ValueError, match="available_shadow_wire_incomplete"):
            replace(result, wire=forged_wire)


def test_adapter_has_only_the_closed_shadow_and_activation_consumers() -> None:
    module_path = Path(shadow_module.__file__).resolve()
    package_root = module_path.parents[1]
    consumers = sorted(
        path.relative_to(package_root).as_posix()
        for path in package_root.rglob("*.py")
        if path != module_path and "secret_shadow_dual_write" in path.read_text(encoding="utf-8")
    )
    source = module_path.read_text(encoding="utf-8")

    assert consumers == [
        "core/secret_identity_redaction_shadow.py",
        "core/secret_proof_shadow.py",
        "core/secret_suppression_canary.py",
    ]
    assert not {
        "bundleInspector.core.orchestrator",
        "bundleInspector.reporter",
        "bundleInspector.rules",
        "bundleInspector.storage",
    } & {line.split(" import ", 1)[0].removeprefix("from ") for line in source.splitlines()}
