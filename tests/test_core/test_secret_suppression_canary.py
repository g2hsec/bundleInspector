from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any

import pytest

import bundleInspector.core.secret_suppression_canary as canary_module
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
    IdentityVerificationResult,
    SecretIdentityBinding,
    SecretIdentityDomain,
    SecretIdentityKey,
    SecretIdentityKeyring,
    SecretOccurrenceInput,
    issue_secret_identity_authority,
)
from bundleInspector.core.secret_identity_redaction_shadow import (
    SecretIdentityRedactionShadowResultV1,
    SecretIdentityRedactionStatus,
    build_secret_identity_redaction_shadow,
)
from bundleInspector.core.secret_proof_shadow import (
    build_secret_proof_shadow_decision,
    issue_secret_proof_shadow_decision,
)
from bundleInspector.core.secret_shadow_dual_write import (
    SecretShadowDualWriteResultV1,
    SecretShadowWriteStatus,
)
from bundleInspector.core.secret_suppression_canary import (
    SECRET_SUPPRESSION_CANARY_TELEMETRY_KEY,
    SecretSuppressionCanaryCandidateV1,
    SecretSuppressionCanaryMode,
    SecretSuppressionCanaryReason,
    SecretSuppressionCanaryRequestV1,
    evaluate_secret_suppression_canary,
)
from bundleInspector.core.semantic_sarg import (
    AnalyzerAuthoritySnapshot,
    AnalyzerCompletionState,
    AnalyzerSemanticClass,
    SargMaterialization,
    SargMaterializationStatus,
    materialize_analyzer_evidence,
)
from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.reporter.redaction import sanitize_report_copy
from bundleInspector.rules.base import AnalysisContext, RuleResult
from bundleInspector.rules.detectors.secrets import SecretDetector
from bundleInspector.rules.semantic_evidence import (
    SemanticOccurrenceEvidence,
    SemanticOccurrenceIdentity,
)
from bundleInspector.storage.models import JSAsset, Report, SourceRedactionAuthorityV2
from bundleInspector.storage.source_redaction_authority import (
    build_source_redaction_authority,
    validate_source_redaction_authority,
)

_SOURCE = r'post(this._url, "v2/payment-methods/\x63onfirm");'
_VALUE = "v2/payment-methods/confirm"
_SOURCE_BYTES = _SOURCE.encode("utf-8")
_FILE_HASH = hashlib.sha256(_SOURCE_BYTES).hexdigest()
_SOURCE_START = _SOURCE.index('"')
_SOURCE_END = _SOURCE.index('"', _SOURCE_START + 1) + 1
_REPORT_ID = "wp01-activate-report"
_REPORT_REVISION = "wp01-activate-report-revision-1"
_SOURCE_KEY = b"r" * 32
_IDENTITY_KEY = b"i" * 32
_PROJECTION_KEY = b"p" * 32


class _ByteSource:
    def __init__(self, *values: bytes) -> None:
        self._values = iter(values)

    def __call__(self) -> bytes:
        return next(self._values)


@dataclass(frozen=True, slots=True)
class _Fixture:
    request: SecretSuppressionCanaryRequestV1
    materialization: SargMaterialization
    proof_result: SecretShadowDualWriteResultV1
    redaction_result: SecretIdentityRedactionShadowResultV1
    occurrence: SecretOccurrenceInput
    verification: IdentityVerificationResult
    stored_report: Report
    internal_group_token: str


def _redacted(value: str) -> RedactedText:
    return RedactedText(
        value=value,
        redaction_path=ProjectionRedactionPath.REPORT_SANITIZER,
    )


def _request(
    *,
    candidates: tuple[SecretSuppressionCanaryCandidateV1, ...] = (),
    mode: SecretSuppressionCanaryMode = SecretSuppressionCanaryMode.CANARY,
    report_id: str = _REPORT_ID,
    report_revision: str = _REPORT_REVISION,
) -> SecretSuppressionCanaryRequestV1:
    return SecretSuppressionCanaryRequestV1(
        mode=mode,
        report_id=report_id,
        report_revision=report_revision,
        owner_ref="owner-secret-accuracy",
        rollback_ref="rollback-legacy-secret-suppression",
        candidates=candidates,
    )


def _scan(
    request: object | None,
    *,
    report_id: str | None = _REPORT_ID,
    report_revision: str | None = _REPORT_REVISION,
) -> tuple[list[RuleResult], AnalysisContext]:
    parsed = parse_js(_SOURCE)
    assert parsed.success
    assert parsed.ast is not None
    ir = build_ir(parsed.ast, "wp01-activate.js", _FILE_HASH)
    context = AnalysisContext(
        file_url="wp01-activate.js",
        file_hash=_FILE_HASH,
        source_content=_SOURCE,
        secret_suppression_canary=request,  # type: ignore[arg-type]
        canary_report_id=report_id,
        canary_report_revision=report_revision,
    )
    return list(SecretDetector().match(ir, context)), context


def _materialization(semantic_class: AnalyzerSemanticClass | None) -> SargMaterialization:
    authority = AnalyzerAuthoritySnapshot(
        source_file_hash=_FILE_HASH,
        completion=AnalyzerCompletionState.COMPLETE,
        relation_work=7,
        relation_work_limit=2_000_000,
    )
    evidence: tuple[Any, ...] = ()
    if semantic_class is not None:
        evidence = (
            SemanticOccurrenceEvidence(
                semantic_class=semantic_class.value,
                identity=SemanticOccurrenceIdentity(
                    file_hash=_FILE_HASH,
                    source_start=_SOURCE_START,
                    source_end=_SOURCE_END,
                    subject_sha256=hashlib.sha256(_VALUE.encode("utf-8")).hexdigest(),
                ),
            ),
        )
    result = materialize_analyzer_evidence(authority=authority, evidence=evidence)
    assert result.status is SargMaterializationStatus.COMPLETE
    return result


def _bootstrap_finding() -> tuple[AnalysisContext, Any]:
    results, context = _scan(_request())
    matches = [result for result in results if result.extracted_value == _VALUE]
    assert len(matches) == 1
    detector = SecretDetector()
    finding = detector.to_finding(matches[0], context)
    provenance = finding.metadata["decoded_source_provenance"]
    assert provenance["file_hash"] == _FILE_HASH
    assert finding.metadata["source_start"] == _SOURCE_START
    assert finding.metadata["source_end"] == _SOURCE_END
    return context, finding


def _fixture(
    semantic_class: AnalyzerSemanticClass | None = AnalyzerSemanticClass.DECODED_ENDPOINT,
) -> _Fixture:
    _context, raw_finding = _bootstrap_finding()
    asset = JSAsset(
        id="wp01-activate-asset",
        url="wp01-activate.js",
        content_hash=_FILE_HASH,
        normalized_hash=_FILE_HASH,
        content=_SOURCE_BYTES,
        size=len(_SOURCE_BYTES),
        parse_success=True,
    )
    raw_report = Report(
        id=_REPORT_ID,
        job_id="wp01-activate-job",
        assets=[asset],
        findings=[raw_finding],
    )
    raw_report.compute_summary()
    source_authority = build_source_redaction_authority(raw_report, _SOURCE_KEY)
    assert type(source_authority) is SourceRedactionAuthorityV2
    stored_report = sanitize_report_copy(raw_report)
    stored_report.source_redaction_authority = source_authority
    assert validate_source_redaction_authority(stored_report, _SOURCE_KEY)
    stored_finding = stored_report.findings[0]

    materialization = _materialization(semantic_class)
    identity = materialization.facts[0].identity if materialization.facts else None
    if identity is None:
        identity = _materialization(AnalyzerSemanticClass.DECODED_ENDPOINT).facts[0].identity
    decision = issue_secret_proof_shadow_decision(
        semantic_materialization=materialization,
        occurrence_identity=identity,
    )
    occurrence = SecretOccurrenceInput(
        finding_id=stored_finding.id,
        identity_domain=SecretIdentityDomain.GENERIC_CREDENTIAL,
        raw_secret=_VALUE.encode("utf-8"),
        occurrence_identity=identity,
        decision_state=decision.decision_state,
    )
    identity_binding = SecretIdentityBinding(
        report_id=_REPORT_ID,
        issuance_revision=1,
        finding_ids=(stored_finding.id,),
        keyring=SecretIdentityKeyring(
            active_key_id="wp01-activate-identity-key",
            keys=(
                SecretIdentityKey(
                    "wp01-activate-identity-key",
                    _IDENTITY_KEY,
                ),
            ),
        ),
    )
    issued = issue_secret_identity_authority(
        identity_binding,
        (occurrence,),
        issued_at="2026-08-20T03:00:00Z",
        token_source=_ByteSource(bytes.fromhex("0102030405060708090a0b0c0d0e0f10")),
        authority_id_source=_ByteSource(
            bytes.fromhex("1112131415161718191a1b1c1d1e1f20")
        ),
    )
    assert issued.verification.verified
    assert issued.verification.authority is not None

    record = CanonicalFindingRecordV3(
        report_id=_REPORT_ID,
        report_revision=_REPORT_REVISION,
        finding_id=stored_finding.id,
        decision_id=decision.decision_ref,
        policy_revision=decision.policy_revision,
        proof_digest=decision.proof_digest,
        category="secret",
        title=_redacted("Proof-qualified suppression canary candidate"),
        decision_state=decision.decision_state,
        occurrence_identity=identity,
        ownership=ProjectionOwnershipState.FIRST_PARTY,
        method_state=ProjectionMethodState.UNKNOWN,
        coverage_state=ProjectionCoverageState.COMPLETE,
        public_template=_redacted("[REDACTED secret candidate]"),
        evidence_quality=ProjectionEvidenceQuality.VERIFIED,
        review_context=(_redacted(stored_finding.evidence.snippet),),
        privileged_evidence=(_redacted("authenticated canary evidence"),),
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
            key_id="wp01-activate-projection-key",
            material=_PROJECTION_KEY,
        ),
    )
    assert proof_result.wire.status is SecretShadowWriteStatus.AVAILABLE
    redaction_result = build_secret_identity_redaction_shadow(
        legacy_payload=legacy_payload,
        proof_shadow_result=proof_result,
        identity_verification=issued.verification,
        stored_report=stored_report,
        report_head_key=_SOURCE_KEY,
        occurrences=(occurrence,),
    )
    assert redaction_result.wire.status is SecretIdentityRedactionStatus.AVAILABLE
    candidate = SecretSuppressionCanaryCandidateV1(
        semantic_materialization=materialization,
        proof_shadow_result=proof_result,
        identity_redaction_result=redaction_result,
    )
    return _Fixture(
        request=_request(candidates=(candidate,)),
        materialization=materialization,
        proof_result=proof_result,
        redaction_result=redaction_result,
        occurrence=occurrence,
        verification=issued.verification,
        stored_report=stored_report,
        internal_group_token=issued.verification.authority.finding_group_refs[0].group_token,
    )


def _candidate_with(
    fixture: _Fixture,
    *,
    materialization: SargMaterialization | None = None,
    redaction_result: SecretIdentityRedactionShadowResultV1 | None = None,
) -> SecretSuppressionCanaryCandidateV1:
    return SecretSuppressionCanaryCandidateV1(
        semantic_materialization=materialization or fixture.materialization,
        proof_shadow_result=fixture.proof_result,
        identity_redaction_result=redaction_result or fixture.redaction_result,
    )


def _assert_retained(request: object) -> AnalysisContext:
    results, context = _scan(request)
    assert _VALUE in {result.extracted_value for result in results}
    telemetry = context.metadata[SECRET_SUPPRESSION_CANARY_TELEMETRY_KEY]
    assert telemetry["authorized"] == 0
    assert telemetry["retained"] == 1
    return context


def test_complete_proven_public_chain_authorizes_exact_canary_suppression() -> None:
    fixture = _fixture()

    results, context = _scan(fixture.request)

    assert _VALUE not in {result.extracted_value for result in results}
    assert context.metadata["secret_suppression_counts"]["safe_http_target_path"] == 1
    telemetry = context.metadata[SECRET_SUPPRESSION_CANARY_TELEMETRY_KEY]
    assert telemetry == {
        "schema_revision": "secret-suppression-canary-telemetry-v1",
        "mode": "canary",
        "scope": "caller_selected_small_cohort",
        "owner_ref": "owner-secret-accuracy",
        "rollback_ref": "rollback-legacy-secret-suppression",
        "conflict_threshold": 0,
        "evaluated": 1,
        "authorized": 1,
        "retained": 0,
        "reason_counts": {"proof_qualified": 1},
        "production_wired": True,
        "rollback_available": True,
    }


def test_default_off_explicit_off_and_rollback_are_legacy_identical() -> None:
    default_results, default_context = _scan(None)
    off_results, off_context = _scan(_request(mode=SecretSuppressionCanaryMode.OFF))
    rollback_results, rollback_context = _scan(
        _request(mode=SecretSuppressionCanaryMode.ROLLBACK)
    )

    assert default_results == off_results == rollback_results == []
    assert default_context.metadata == off_context.metadata == rollback_context.metadata
    assert SECRET_SUPPRESSION_CANARY_TELEMETRY_KEY not in default_context.metadata


@pytest.mark.parametrize(
    "semantic_class",
    [AnalyzerSemanticClass.CREDENTIAL_ENDPOINT, None],
    ids=["credential-protection", "complete-no-fact"],
)
def test_credential_and_complete_no_fact_never_create_canary_suppression(
    semantic_class: AnalyzerSemanticClass | None,
) -> None:
    fixture = _fixture(semantic_class)

    context = _assert_retained(fixture.request)

    reasons = context.metadata[SECRET_SUPPRESSION_CANARY_TELEMETRY_KEY]["reason_counts"]
    assert reasons == {"decision_not_proven_public": 1}


def test_incomplete_and_conflicting_semantic_proof_retain_candidate() -> None:
    fixture = _fixture()
    incomplete_authority = AnalyzerAuthoritySnapshot(
        source_file_hash=_FILE_HASH,
        completion=AnalyzerCompletionState.RELATION_WORK_EXHAUSTED,
        relation_work=2_000_000,
        relation_work_limit=2_000_000,
        incomplete_reasons=("semantic_relation_work_cap",),
    )
    incomplete = materialize_analyzer_evidence(authority=incomplete_authority, evidence=())
    incomplete_request = replace(
        fixture.request,
        candidates=(_candidate_with(fixture, materialization=incomplete),),
    )
    incomplete_context = _assert_retained(incomplete_request)
    assert incomplete_context.metadata[SECRET_SUPPRESSION_CANARY_TELEMETRY_KEY][
        "reason_counts"
    ] == {"proof_unavailable": 1}

    identity = fixture.occurrence.occurrence_identity
    complete_authority = AnalyzerAuthoritySnapshot(
        source_file_hash=_FILE_HASH,
        completion=AnalyzerCompletionState.COMPLETE,
        relation_work=7,
        relation_work_limit=2_000_000,
    )
    conflicting_evidence: tuple[Any, ...] = (
            SemanticOccurrenceEvidence(
                semantic_class="decoded_endpoint",
                identity=SemanticOccurrenceIdentity(
                    file_hash=identity.file_hash,
                    source_start=identity.source_start,
                    source_end=identity.source_end,
                    subject_sha256=identity.subject_sha256,
                ),
            ),
            SemanticOccurrenceEvidence(
                semantic_class="credential_endpoint",
                identity=SemanticOccurrenceIdentity(
                    file_hash=identity.file_hash,
                    source_start=identity.source_start,
                    source_end=identity.source_end,
                    subject_sha256=identity.subject_sha256,
                ),
            ),
        )
    conflicting = materialize_analyzer_evidence(
        authority=complete_authority,
        evidence=conflicting_evidence,
    )
    assert conflicting.status is SargMaterializationStatus.INCOMPLETE
    conflict_request = replace(
        fixture.request,
        candidates=(_candidate_with(fixture, materialization=conflicting),),
    )
    conflict_context = _assert_retained(conflict_request)
    assert conflict_context.metadata[SECRET_SUPPRESSION_CANARY_TELEMETRY_KEY][
        "reason_counts"
    ] == {"proof_unavailable": 1}


def test_wrong_report_revision_duplicate_proof_and_missing_coordinates_retain() -> None:
    fixture = _fixture()

    wrong_report_context = _assert_retained(
        replace(fixture.request, report_id="different-report")
    )
    assert wrong_report_context.metadata[SECRET_SUPPRESSION_CANARY_TELEMETRY_KEY][
        "reason_counts"
    ] == {"report_binding_conflict": 1}

    duplicate = fixture.request.candidates[0]
    duplicate_context = _assert_retained(
        replace(fixture.request, candidates=(duplicate, duplicate))
    )
    assert duplicate_context.metadata[SECRET_SUPPRESSION_CANARY_TELEMETRY_KEY][
        "reason_counts"
    ] == {"proof_conflict": 1}

    decision = evaluate_secret_suppression_canary(
        fixture.request,
        candidate_value=_VALUE,
        file_hash=_FILE_HASH,
        source_start=None,
        source_end=None,
        report_id=_REPORT_ID,
        report_revision=_REPORT_REVISION,
    )
    assert decision.production_suppression is False
    assert decision.reason is SecretSuppressionCanaryReason.OCCURRENCE_UNAVAILABLE


def test_unavailable_identity_redaction_and_producer_failure_retain(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fixture = _fixture()
    unavailable_redaction = build_secret_identity_redaction_shadow(
        legacy_payload=fixture.proof_result.legacy_payload,
        proof_shadow_result=fixture.proof_result,
        identity_verification=fixture.verification,
        stored_report=fixture.stored_report,
        report_head_key=b"w" * 32,
        occurrences=(fixture.occurrence,),
    )
    assert unavailable_redaction.wire.status is SecretIdentityRedactionStatus.UNAVAILABLE
    unavailable_request = replace(
        fixture.request,
        candidates=(
            _candidate_with(fixture, redaction_result=unavailable_redaction),
        ),
    )
    unavailable_context = _assert_retained(unavailable_request)
    assert unavailable_context.metadata[SECRET_SUPPRESSION_CANARY_TELEMETRY_KEY][
        "reason_counts"
    ] == {"identity_redaction_unavailable": 1}

    def fail_serializer(_result: object) -> bytes:
        raise RuntimeError("injected producer failure")

    monkeypatch.setattr(
        canary_module,
        "secret_shadow_dual_write_canonical_bytes",
        fail_serializer,
    )
    producer_context = _assert_retained(fixture.request)
    assert producer_context.metadata[SECRET_SUPPRESSION_CANARY_TELEMETRY_KEY][
        "reason_counts"
    ] == {"shadow_producer_unavailable": 1}


def test_malformed_request_retains_and_telemetry_is_raw_free() -> None:
    fixture = _fixture()
    malformed_context = _assert_retained(object())
    assert malformed_context.metadata[SECRET_SUPPRESSION_CANARY_TELEMETRY_KEY][
        "reason_counts"
    ] == {"malformed_request": 1}

    retained_context = _assert_retained(
        replace(fixture.request, candidates=())
    )
    encoded = json.dumps(retained_context.metadata, sort_keys=True).encode("utf-8")
    forbidden = (
        _VALUE.encode("utf-8"),
        hashlib.sha256(_VALUE.encode("utf-8")).hexdigest().encode("ascii"),
        fixture.occurrence.occurrence_identity.subject_sha256.encode("ascii"),
        fixture.internal_group_token.encode("ascii"),
        _SOURCE_KEY,
        _IDENTITY_KEY,
        _PROJECTION_KEY,
        b"value_hash",
        b"group_token",
        b"subject_sha256",
        b"key_material",
    )
    assert not any(marker in encoded for marker in forbidden)


def test_request_is_not_copied_into_finding_metadata_or_repr() -> None:
    fixture = _fixture(AnalyzerSemanticClass.CREDENTIAL_ENDPOINT)
    results, context = _scan(fixture.request)
    result = next(item for item in results if item.extracted_value == _VALUE)
    finding = SecretDetector().to_finding(result, context)
    payload = json.dumps(finding.model_dump(mode="json"), sort_keys=True)

    assert "SecretSuppressionCanaryRequestV1" not in repr(context)
    assert "secret_suppression_canary" not in payload
    assert "owner-secret-accuracy" not in payload


def test_request_requires_owner_rollback_and_zero_conflict_threshold() -> None:
    with pytest.raises(ValueError, match="owner_ref_invalid"):
        SecretSuppressionCanaryRequestV1(
            mode=SecretSuppressionCanaryMode.CANARY,
            report_id=_REPORT_ID,
            report_revision=_REPORT_REVISION,
            owner_ref="INVALID OWNER",
            rollback_ref="rollback-legacy",
        )
    with pytest.raises(ValueError, match="conflict_threshold_must_be_zero"):
        SecretSuppressionCanaryRequestV1(
            mode=SecretSuppressionCanaryMode.CANARY,
            report_id=_REPORT_ID,
            report_revision=_REPORT_REVISION,
            owner_ref="owner-secret",
            rollback_ref="rollback-legacy",
            conflict_threshold=1,  # type: ignore[arg-type]
        )


def test_canary_has_only_bounded_analysis_plumbing_and_policy_consumers() -> None:
    module_path = Path(str(canary_module.__file__)).resolve()
    package_root = module_path.parents[1]
    consumers = sorted(
        path.relative_to(package_root).as_posix()
        for path in package_root.rglob("*.py")
        if path != module_path
        and "secret_suppression_canary" in path.read_text(encoding="utf-8")
    )

    assert consumers == [
        "core/asset_analysis.py",
        "core/asset_analyzer.py",
        "core/flag_proof_shadow.py",
        "core/orchestrator.py",
        "rules/base.py",
        "rules/detectors/secrets.py",
    ]
    source = module_path.read_text(encoding="utf-8")
    assert not {
        "bundleInspector.core.orchestrator",
        "bundleInspector.parser",
        "bundleInspector.reporter",
        "bundleInspector.rules",
        "bundleInspector.storage",
    } & {line.split(" import ", 1)[0].removeprefix("from ") for line in source.splitlines()}
