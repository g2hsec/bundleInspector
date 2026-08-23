from __future__ import annotations

import base64
import hashlib
import json
from dataclasses import dataclass, replace
from typing import Any

import pytest

import bundleInspector.core.secret_identity_redaction_shadow as redaction_shadow_module
from bundleInspector.core.projection_contract import (
    CanonicalFindingRecordV3,
    ProjectionBindingKey,
    ProjectionCoverageState,
    ProjectionEvidenceQuality,
    ProjectionMethodState,
    ProjectionOwnershipState,
    ProjectionRedactionPath,
    RedactedText,
)
from bundleInspector.core.secret_identity import (
    IdentityFailureReason,
    IdentityGroupingDisposition,
    IdentityReviewContextDisposition,
    IdentityVerificationResult,
    SecretIdentityBinding,
    SecretIdentityDomain,
    SecretIdentityKey,
    SecretIdentityKeyring,
    SecretOccurrenceInput,
    issue_secret_identity_authority,
    verify_secret_identity_authority,
)
from bundleInspector.core.secret_identity_redaction_shadow import (
    SecretIdentityRedactionFailureReason,
    SecretIdentityRedactionShadowResultV1,
    SecretIdentityRedactionStatus,
    build_secret_identity_redaction_shadow,
    secret_identity_redaction_shadow_canonical_bytes,
)
from bundleInspector.core.secret_proof_shadow import (
    build_secret_proof_shadow_decision,
    issue_secret_proof_shadow_decision,
)
from bundleInspector.core.secret_shadow_dual_write import (
    SecretShadowDualWriteResultV1,
    SecretShadowWriteStatus,
)
from bundleInspector.core.semantic_sarg import (
    AnalyzerCompletionState,
    SargMaterialization,
    SargMaterializationStatus,
    SargOccurrenceIdentity,
)
from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.reporter.redaction import (
    is_canonical_redaction_mask,
    sanitize_report_copy,
)
from bundleInspector.rules.base import AnalysisContext
from bundleInspector.rules.engine import RuleEngine
from bundleInspector.storage.models import (
    Category,
    Finding,
    JSAsset,
    Report,
    SourceRedactionAuthorityV2,
)
from bundleInspector.storage.source_redaction_authority import (
    build_source_redaction_authority,
    validate_source_redaction_authority,
)

_RAW_SECRET = "AKIAABCDEFGHIJKLMNOP"
_RAW_SECRET_BYTES = _RAW_SECRET.encode("ascii")
_SOURCE_KEY = b"r" * 32
_IDENTITY_KEY = b"i" * 32
_PROJECTION_KEY = b"p" * 32
_REPORT_ID = "wp02-identity-redaction-report"
_ASSET_URL = "https://example.test/assets/wp02-identity-redaction.js"
_SOURCE_TEXT = (
    'const visiblePrefix = "review-context";\n'
    r'const key = "\x41KIAABCDEFGHIJKLMNOP";'
    "\n"
    'const visibleSuffix = "kept";\n'
)
_ESCAPED_SECRET = r"\x41KIAABCDEFGHIJKLMNOP"


class _ByteSource:
    def __init__(self, *values: bytes) -> None:
        self._values = iter(values)

    def __call__(self) -> bytes:
        return next(self._values)


@dataclass(frozen=True, slots=True)
class _Fixture:
    legacy_payload: bytes
    report: Report
    occurrence: SecretOccurrenceInput
    verification: IdentityVerificationResult
    proof_result: SecretShadowDualWriteResultV1
    identity_group_token: str


def _redacted(value: str) -> RedactedText:
    return RedactedText(
        value=value,
        redaction_path=ProjectionRedactionPath.REPORT_SANITIZER,
    )


def _detected_report() -> tuple[Report, Finding]:
    source = _SOURCE_TEXT.encode("utf-8")
    content_hash = hashlib.sha256(source).hexdigest()
    parsed = parse_js(_SOURCE_TEXT)
    assert parsed.success is True
    assert parsed.partial is False
    assert parsed.ast is not None
    ir = build_ir(parsed.ast, _ASSET_URL, content_hash)
    context = AnalysisContext(
        file_url=_ASSET_URL,
        file_hash=content_hash,
        source_content=_SOURCE_TEXT,
    )
    engine = RuleEngine()
    engine.register_defaults()
    finding = next(
        item
        for item in engine.analyze(ir, context)
        if item.category is Category.SECRET
        and item.value_type == "aws_access_key"
        and item.extracted_value == _RAW_SECRET
    )
    asset = JSAsset(
        id="wp02-asset",
        url=_ASSET_URL,
        content_hash=content_hash,
        normalized_hash=content_hash,
        content=source,
        size=len(source),
        parse_success=True,
    )
    report = Report(
        id=_REPORT_ID,
        job_id="wp02-job",
        assets=[asset],
        findings=[finding],
    )
    report.compute_summary()
    return report, finding


def _complete_materialization(file_hash: str) -> SargMaterialization:
    return SargMaterialization(
        source_file_hash=file_hash,
        upstream_completion=AnalyzerCompletionState.COMPLETE,
        status=SargMaterializationStatus.COMPLETE,
        relation_work=0,
        relation_work_limit=2_000_000,
        facts=(),
        incomplete_reasons=(),
    )


def _fixture(*, context_mode: str = "preserved") -> _Fixture:
    raw_report, raw_finding = _detected_report()
    source_authority = build_source_redaction_authority(raw_report, _SOURCE_KEY)
    assert type(source_authority) is SourceRedactionAuthorityV2
    report = sanitize_report_copy(raw_report)
    report.source_redaction_authority = source_authority
    finding = next(item for item in report.findings if item.id == raw_finding.id)
    if context_mode == "collapsed":
        finding.evidence.snippet = "***redacted***"
    elif context_mode == "leaked_variant":
        finding.evidence.snippet = f'const key = "{_ESCAPED_SECRET}";'
    else:
        assert context_mode == "preserved"
        assert finding.evidence.snippet
        assert not is_canonical_redaction_mask(finding.evidence.snippet.strip())
    assert validate_source_redaction_authority(report, _SOURCE_KEY)

    raw_start = _SOURCE_TEXT.index(_ESCAPED_SECRET)
    identity = SargOccurrenceIdentity(
        file_hash=finding.evidence.file_hash,
        source_start=raw_start,
        source_end=raw_start + len(_ESCAPED_SECRET),
        subject_sha256=hashlib.sha256(_RAW_SECRET_BYTES).hexdigest(),
    )
    materialization = _complete_materialization(identity.file_hash)
    decision = issue_secret_proof_shadow_decision(
        semantic_materialization=materialization,
        occurrence_identity=identity,
    )
    occurrence = SecretOccurrenceInput(
        finding_id=finding.id,
        identity_domain=SecretIdentityDomain.GENERIC_CREDENTIAL,
        raw_secret=_RAW_SECRET_BYTES,
        occurrence_identity=identity,
        decision_state=decision.decision_state,
    )
    identity_binding = SecretIdentityBinding(
        report_id=report.id,
        issuance_revision=1,
        finding_ids=(finding.id,),
        keyring=SecretIdentityKeyring(
            active_key_id="wp02-identity-key",
            keys=(SecretIdentityKey("wp02-identity-key", _IDENTITY_KEY),),
        ),
    )
    issued = issue_secret_identity_authority(
        identity_binding,
        (occurrence,),
        issued_at="2026-08-20T02:00:00Z",
        token_source=_ByteSource(bytes.fromhex("0102030405060708090a0b0c0d0e0f10")),
        authority_id_source=_ByteSource(
            bytes.fromhex("1112131415161718191a1b1c1d1e1f20")
        ),
    )
    assert issued.verification.verified
    assert issued.verification.authority is not None
    identity_group_token = issued.verification.authority.finding_group_refs[0].group_token

    record = CanonicalFindingRecordV3(
        report_id=report.id,
        report_revision="report-revision-wp02",
        finding_id=finding.id,
        decision_id=decision.decision_ref,
        policy_revision=decision.policy_revision,
        proof_digest=decision.proof_digest,
        category="secret",
        title=_redacted("Secret identity redaction shadow candidate"),
        decision_state=decision.decision_state,
        occurrence_identity=identity,
        ownership=ProjectionOwnershipState.FIRST_PARTY,
        method_state=ProjectionMethodState.UNKNOWN,
        coverage_state=ProjectionCoverageState.COMPLETE,
        public_template=_redacted("[REDACTED secret candidate]"),
        evidence_quality=ProjectionEvidenceQuality.VERIFIED,
        review_context=(_redacted(finding.evidence.snippet),),
        privileged_evidence=(_redacted("authenticated redaction receipt"),),
    )
    legacy_payload = b'{"legacy_result":"authoritative"}'
    proof_result = build_secret_proof_shadow_decision(
        legacy_payload=legacy_payload,
        semantic_materialization=materialization,
        classification_decision=decision,
        occurrence=occurrence,
        identity_verification=issued.verification,
        canonical_record=record,
        projection_key=ProjectionBindingKey(
            key_id="wp02-projection-key",
            material=_PROJECTION_KEY,
        ),
    )
    assert proof_result.wire.status is SecretShadowWriteStatus.AVAILABLE
    return _Fixture(
        legacy_payload=legacy_payload,
        report=report,
        occurrence=occurrence,
        verification=issued.verification,
        proof_result=proof_result,
        identity_group_token=identity_group_token,
    )


def _build(
    fixture: _Fixture,
    *,
    verification: IdentityVerificationResult | None = None,
    report: Report | None = None,
    source_key: bytes = _SOURCE_KEY,
    occurrences: tuple[SecretOccurrenceInput, ...] | None = None,
) -> SecretIdentityRedactionShadowResultV1:
    return build_secret_identity_redaction_shadow(
        legacy_payload=fixture.legacy_payload,
        proof_shadow_result=fixture.proof_result,
        identity_verification=verification or fixture.verification,
        stored_report=report or fixture.report,
        report_head_key=source_key,
        occurrences=occurrences or (fixture.occurrence,),
    )


def _assert_closed(fixture: _Fixture, result: SecretIdentityRedactionShadowResultV1) -> None:
    assert result.legacy_payload is fixture.legacy_payload
    assert result.wire.status is SecretIdentityRedactionStatus.UNAVAILABLE
    assert result.wire.binding is None
    assert result.wire.telemetry.grouping is IdentityGroupingDisposition.UNGROUPED
    assert (
        result.wire.telemetry.context_disposition
        is IdentityReviewContextDisposition.COLLAPSED
    )
    assert result.wire.telemetry.completeness_issues == (
        "secret_identity_redaction_shadow_incomplete",
    )
    assert result.proof_shadow_result is None
    assert result.identity_verification is None
    assert result.stored_report is None
    assert result.report_head_key is None
    assert result.occurrences is None


def _identity_binding(
    fixture: _Fixture,
    *,
    report_id: str = _REPORT_ID,
    revision: int = 1,
    key_id: str = "wp02-identity-key",
    key: bytes = _IDENTITY_KEY,
) -> SecretIdentityBinding:
    return SecretIdentityBinding(
        report_id=report_id,
        issuance_revision=revision,
        finding_ids=(fixture.occurrence.finding_id,),
        keyring=SecretIdentityKeyring(
            active_key_id=key_id,
            keys=(SecretIdentityKey(key_id, key),),
        ),
    )


def test_available_receipt_preserves_context_and_excludes_sensitive_material() -> None:
    fixture = _fixture()
    before_report = fixture.report.model_dump(mode="json")
    result = _build(fixture)
    encoded = secret_identity_redaction_shadow_canonical_bytes(result)

    assert result.legacy_payload is fixture.legacy_payload
    assert result.wire.status is SecretIdentityRedactionStatus.AVAILABLE
    assert result.wire.binding is not None
    assert result.wire.binding.secret_group_ordinal == 1
    assert result.wire.telemetry.grouping is IdentityGroupingDisposition.VERIFIED_GROUPS
    assert (
        result.wire.telemetry.context_disposition
        is IdentityReviewContextDisposition.PRESERVED
    )
    assert fixture.report.model_dump(mode="json") == before_report
    forbidden = (
        _RAW_SECRET_BYTES,
        _RAW_SECRET_BYTES.hex().encode("ascii"),
        base64.b64encode(_RAW_SECRET_BYTES),
        hashlib.sha256(_RAW_SECRET_BYTES).hexdigest().encode("ascii"),
        fixture.occurrence.occurrence_identity.subject_sha256.encode("ascii"),
        fixture.identity_group_token.encode("ascii"),
        _SOURCE_KEY,
        _SOURCE_KEY.hex().encode("ascii"),
        _PROJECTION_KEY,
        b"value_hash",
        b"group_token",
        b"subject_sha256",
        b"key_material",
    )
    assert not any(marker in encoded for marker in forbidden)
    assert json.loads(encoded)["production_wired"] is False


@pytest.mark.parametrize(
    ("binding_overrides", "expected_reason"),
    [
        ({"report_id": "wrong-report"}, IdentityFailureReason.WRONG_REPORT),
        ({"revision": 2}, IdentityFailureReason.WRONG_REVISION),
        (
            {"key_id": "unallowed-identity-key", "key": b"u" * 32},
            IdentityFailureReason.KEY_NOT_ALLOWED,
        ),
    ],
)
def test_identity_binding_failures_close_ungrouped_and_collapsed(
    binding_overrides: dict[str, Any],
    expected_reason: IdentityFailureReason,
) -> None:
    fixture = _fixture()
    assert fixture.verification.authority is not None
    failed = verify_secret_identity_authority(
        fixture.verification.authority,
        _identity_binding(fixture, **binding_overrides),
    )
    assert failed.failure_reason is expected_reason

    result = _build(fixture, verification=failed)

    _assert_closed(fixture, result)
    assert (
        result.wire.telemetry.failure_reason
        is SecretIdentityRedactionFailureReason.IDENTITY_UNAVAILABLE
    )
    assert result.wire.telemetry.identity_failure_reason is expected_reason


def test_identity_tamper_closes_without_derived_output() -> None:
    fixture = _fixture()
    assert fixture.verification.authority is not None
    tampered = fixture.verification.authority.model_copy(
        update={"authority_mac": "0" * 64}
    )
    failed = verify_secret_identity_authority(tampered, _identity_binding(fixture))
    assert failed.failure_reason is IdentityFailureReason.MAC_OR_KEY_MISMATCH

    result = _build(fixture, verification=failed)

    _assert_closed(fixture, result)
    assert result.wire.telemetry.identity_failure_reason is IdentityFailureReason.MAC_OR_KEY_MISMATCH


def test_partial_identity_authority_cannot_group_report_findings() -> None:
    fixture = _fixture()
    report = fixture.report.model_copy(deep=True)
    second_id = "wp02-unmapped-secret-finding"
    report.findings.append(report.findings[0].model_copy(update={"id": second_id}))
    second_occurrence = replace(fixture.occurrence, finding_id=second_id)

    result = _build(
        fixture,
        report=report,
        occurrences=(fixture.occurrence, second_occurrence),
    )

    _assert_closed(fixture, result)
    assert (
        result.wire.telemetry.failure_reason
        is SecretIdentityRedactionFailureReason.IDENTITY_UNAVAILABLE
    )


def test_wrong_source_key_and_tampered_authority_close_without_binding() -> None:
    fixture = _fixture()
    wrong_key = _build(fixture, source_key=b"w" * 32)
    _assert_closed(fixture, wrong_key)
    assert (
        wrong_key.wire.telemetry.failure_reason
        is SecretIdentityRedactionFailureReason.REDACTION_AUTHORITY_UNAVAILABLE
    )

    report = fixture.report.model_copy(deep=True)
    authority = report.source_redaction_authority
    assert type(authority) is SourceRedactionAuthorityV2
    report.source_redaction_authority = authority.model_copy(
        update={"authentication": "0" * 64}
    )
    tampered = _build(fixture, report=report)
    _assert_closed(fixture, tampered)
    assert (
        tampered.wire.telemetry.failure_reason
        is SecretIdentityRedactionFailureReason.REDACTION_AUTHORITY_UNAVAILABLE
    )


def test_collapsed_legacy_marker_never_becomes_review_context() -> None:
    fixture = _fixture(context_mode="collapsed")

    result = _build(fixture)

    _assert_closed(fixture, result)
    assert (
        result.wire.telemetry.failure_reason
        is SecretIdentityRedactionFailureReason.CONTEXT_COLLAPSED
    )


def test_semantic_secret_variant_fails_redaction_closure() -> None:
    fixture = _fixture(context_mode="leaked_variant")

    result = _build(fixture)

    _assert_closed(fixture, result)
    assert (
        result.wire.telemetry.failure_reason
        is SecretIdentityRedactionFailureReason.REDACTION_PROOF_FAILED
    )


def test_shadow_producer_failure_preserves_legacy_and_closes(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fixture = _fixture()

    def fail_serializer(_result: object) -> bytes:
        raise RuntimeError("injected shadow producer failure")

    monkeypatch.setattr(
        redaction_shadow_module,
        "secret_shadow_dual_write_canonical_bytes",
        fail_serializer,
    )
    result = _build(fixture)

    _assert_closed(fixture, result)
    assert (
        result.wire.telemetry.failure_reason
        is SecretIdentityRedactionFailureReason.SHADOW_PRODUCER_UNAVAILABLE
    )


def test_unavailable_wire_rejects_binding_and_sensitive_field_injection() -> None:
    fixture = _fixture(context_mode="collapsed")
    result = _build(fixture)

    with pytest.raises(ValueError, match="identity_redaction_binding_status_mismatch"):
        result.wire.model_copy(
            update={"binding": _build(_fixture()).wire.binding}
        )
    payload = result.wire.model_dump(mode="python")
    payload["value_hash"] = "forbidden"
    with pytest.raises(ValueError):
        type(result.wire).model_validate(payload)
