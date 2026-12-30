from __future__ import annotations

import ast
import copy
import hashlib
import json
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest
from pydantic import ValidationError

from bundleInspector.core.decision_state import (
    DecisionDisposition,
    DecisionMembership,
    DecisionState,
    DecisionTriage,
    ObservationValidity,
)
from bundleInspector.core.projection_contract import (
    CanonicalFindingRecordV3,
    ProjectionBatchStatus,
    ProjectionBindingKey,
    ProjectionCoverageState,
    ProjectionEvidenceQuality,
    ProjectionMethodState,
    ProjectionOwnershipState,
    ProjectionRedactionPath,
    ProjectionSourceLocation,
    RedactedText,
    SecretOrdinalStatus,
    build_secret_ordinal_table,
    project_canonical_finding,
)
from bundleInspector.core.resume_checkpoint import (
    FORBIDDEN_CHECKPOINT_FIELD_NAMES,
    RESUME_AUTHORITY_INVENTORY,
    RESUME_CHECKPOINT_COMPLETENESS_ISSUE,
    RESUME_FAILURE_CONTRACT,
    FrontierPartitionCursor,
    FrontierWorkItem,
    FrontierWorkKind,
    MaterializedCorrelationFrontier,
    ResumeAuthorityContext,
    ResumeAuthorityFacet,
    ResumeCheckpointBinding,
    ResumeCheckpointKey,
    ResumeCheckpointKeyring,
    ResumeCodecLimits,
    ResumeFailureReason,
    ResumeIssuanceStatus,
    ResumeVerificationStatus,
    build_resume_authority_context,
    checkpoint_wire_payload,
    issue_resume_checkpoint,
    project_resume_availability,
    resume_checkpoint_chain_digest,
    verify_encoded_resume_checkpoint,
)
from bundleInspector.core.secret_identity import (
    SecretIdentityBinding,
    SecretIdentityDomain,
    SecretIdentityKey,
    SecretIdentityKeyring,
    SecretOccurrenceInput,
    issue_secret_identity_authority,
)
from bundleInspector.core.semantic_sarg import SargOccurrenceIdentity

_RAW_SECRET = b"sk-pf-resume-never-persist-or-project"
_IDENTITY_KEY_BYTES = bytes(range(32))
_PROJECTION_KEY_BYTES = bytes(range(32, 64))
_RESUME_KEY_A_BYTES = bytes(range(64, 96))
_RESUME_KEY_B_BYTES = bytes(range(96, 128))
_AUTHORITY_ID = bytes.fromhex("00112233445566778899aabbccddeeff")


class _ByteSource:
    def __init__(self, *values: bytes) -> None:
        self._values = iter(values)

    def __call__(self) -> bytes:
        return next(self._values)


def _state() -> DecisionState:
    return DecisionState(
        observation_validity=ObservationValidity.VALID,
        disposition=DecisionDisposition.NEEDS_REVIEW,
        membership=DecisionMembership.CANONICAL_FINDING,
        triage_state=DecisionTriage.DEMOTED,
    )


def _identity(*, marker: str = "a") -> SargOccurrenceIdentity:
    return SargOccurrenceIdentity(
        file_hash=f"semantic-source-revision-{marker}",
        source_start=10,
        source_end=18,
        subject_sha256=marker * 64,
    )


def _redacted(value: str) -> RedactedText:
    return RedactedText(value=value, redaction_path=ProjectionRedactionPath.REPORT_SANITIZER)


def _record(
    *,
    report_id: str = "report-resume-a",
    report_revision: str = "report-revision-7",
    marker: str = "a",
) -> CanonicalFindingRecordV3:
    return CanonicalFindingRecordV3(
        report_id=report_id,
        report_revision=report_revision,
        finding_id=f"finding-{marker}",
        decision_id=f"decision-{marker}",
        policy_revision="policy-revision-3",
        proof_digest="d" * 64,
        category="secret",
        title=_redacted("Credential requires review"),
        decision_state=_state(),
        occurrence_identity=_identity(marker=marker),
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
            end_column=12,
        ),
        evidence_quality=ProjectionEvidenceQuality.OBSERVED,
        review_context=(_redacted("manual review required"),),
        privileged_evidence=(_redacted("request shape retained without values"),),
    )


def _projection_key(material: bytes = _PROJECTION_KEY_BYTES) -> ProjectionBindingKey:
    return ProjectionBindingKey("projection-key-a", material)


def _authority_context(
    *,
    report_id: str = "report-resume-a",
    report_revision: str = "report-revision-7",
    marker: str = "a",
) -> tuple[ResumeAuthorityContext, Any]:
    record = _record(report_id=report_id, report_revision=report_revision, marker=marker)
    occurrence = SecretOccurrenceInput(
        finding_id=record.finding_id,
        identity_domain=SecretIdentityDomain.GENERIC_CREDENTIAL,
        raw_secret=_RAW_SECRET + marker.encode("ascii"),
        occurrence_identity=record.occurrence_identity,
        decision_state=record.decision_state,
    )
    identity_keyring = SecretIdentityKeyring(
        active_key_id="identity-key-a",
        keys=(SecretIdentityKey("identity-key-a", _IDENTITY_KEY_BYTES),),
    )
    identity_binding = SecretIdentityBinding(
        report_id=record.report_id,
        issuance_revision=1,
        finding_ids=(record.finding_id,),
        keyring=identity_keyring,
    )
    identity_result = issue_secret_identity_authority(
        identity_binding,
        (occurrence,),
        issued_at="2026-08-19T00:00:00Z",
        token_source=_ByteSource(bytes.fromhex("101112131415161718191a1b1c1d1e1f")),
        authority_id_source=_ByteSource(_AUTHORITY_ID),
    )
    assert identity_result.verification.verified
    ordinal_result = build_secret_ordinal_table(
        identity_result.verification,
        report_id=record.report_id,
        finding_ids=(record.finding_id,),
    )
    assert ordinal_result.status is SecretOrdinalStatus.AVAILABLE
    assert ordinal_result.table is not None
    projection_result = project_canonical_finding(
        record,
        ordinal_table=ordinal_result.table,
        key=_projection_key(),
    )
    assert projection_result.status is ProjectionBatchStatus.AVAILABLE
    context = build_resume_authority_context(
        record,
        identity_result.verification,
        projection_result,
        projection_key=_projection_key(),
    )
    return context, identity_result


def _frontier(*, second_item: bool = True, work_budget: int = 100) -> MaterializedCorrelationFrontier:
    pending = [
        FrontierWorkItem(
            kind=FrontierWorkKind.CHEAP,
            pass_name="cheap",
            root_key="1" * 64,
            depth=0,
            candidate_key="2" * 64,
            stable_sequence=3,
        )
    ]
    if second_item:
        pending.append(
            FrontierWorkItem(
                kind=FrontierWorkKind.EXACT,
                pass_name="exact",
                root_key="3" * 64,
                depth=1,
                candidate_key="4" * 64,
                stable_sequence=4,
            )
        )
    return MaterializedCorrelationFrontier(
        roots_total=4,
        roots_complete=2,
        work_used=20,
        work_budget=work_budget,
        partition_cursors=(
            FrontierPartitionCursor(
                pass_name="cheap",
                partition_key="5" * 64,
                next_index=7,
            ),
        ),
        pending_work_items=tuple(pending),
        processed_key_set=("6" * 64, "7" * 64),
        emitted_edge_key_set=("8" * 64, "9" * 64),
        next_stable_sequence=5,
        remaining_lower_bound=3,
    )


def _keyring(
    *,
    active: str = "resume-key-a",
    key_a: bytes = _RESUME_KEY_A_BYTES,
) -> ResumeCheckpointKeyring:
    return ResumeCheckpointKeyring(
        active_key_id=active,
        keys=tuple(
            sorted(
                (
                    ResumeCheckpointKey("resume-key-a", key_a),
                    ResumeCheckpointKey("resume-key-b", _RESUME_KEY_B_BYTES),
                ),
                key=lambda item: item.key_id,
            )
        ),
    )


def _binding(
    context: ResumeAuthorityContext,
    *,
    sequence: int = 1,
    limits: ResumeCodecLimits | None = None,
) -> ResumeCheckpointBinding:
    return ResumeCheckpointBinding(
        report_id=context.canonical_record.report_id,
        report_revision=context.canonical_record.report_revision,
        algorithm_revision="correlation-v3",
        policy_digest="b" * 64,
        source_set_hash="c" * 64,
        checkpoint_sequence=sequence,
        authority_context=context,
        limits=limits or ResumeCodecLimits(),
    )


def _issued(
    *,
    context: ResumeAuthorityContext | None = None,
    frontier: MaterializedCorrelationFrontier | None = None,
    limits: ResumeCodecLimits | None = None,
) -> tuple[Any, ResumeCheckpointBinding, ResumeCheckpointKeyring]:
    actual_context = context or _authority_context()[0]
    binding = _binding(actual_context, limits=limits)
    keyring = _keyring()
    result = issue_resume_checkpoint(binding, frontier or _frontier(), keyring)
    assert result.status is ResumeIssuanceStatus.ISSUED
    assert result.verification.verified
    return result, binding, keyring


def _canonical(value: object) -> bytes:
    return json.dumps(
        value,
        allow_nan=False,
        ensure_ascii=False,
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8")


def _mutate(payload: bytes, *path: str, value: object) -> bytes:
    parsed = json.loads(payload)
    target = parsed
    for name in path[:-1]:
        target = target[name]
    target[path[-1]] = value
    return _canonical(parsed)


def _strings_for_named_fields(value: object, token: str) -> tuple[str, ...]:
    found: list[str] = []
    if isinstance(value, dict):
        for name, child in value.items():
            if token in name.casefold() and isinstance(child, str):
                found.append(child)
            found.extend(_strings_for_named_fields(child, token))
    elif isinstance(value, list):
        for child in value:
            found.extend(_strings_for_named_fields(child, token))
    return tuple(found)


def test_authority_inventory_is_typed_complete_and_shadow_only() -> None:
    expected = set(ResumeAuthorityFacet)
    assert {item.facet for item in RESUME_AUTHORITY_INVENTORY} == expected
    assert len(RESUME_AUTHORITY_INVENTORY) == 7
    assert all(item.production_wired is False for item in RESUME_AUTHORITY_INVENTORY)

    root = Path(__file__).parents[2]
    for item in RESUME_AUTHORITY_INVENTORY:
        path = root / "src" / Path(*item.production_module.split("."))
        source = path.with_suffix(".py").read_text(encoding="utf-8")
        assert item.production_symbol.rsplit(".", 1)[-1] in source


def test_context_consumes_all_four_shadow_contracts_and_ephemeral_projection_key() -> None:
    context, _ = _authority_context()
    assert isinstance(context.canonical_record.decision_state, DecisionState)
    assert isinstance(context.canonical_record.occurrence_identity, SargOccurrenceIdentity)
    assert context.identity_verification.verified
    assert context.projection_result.status is ProjectionBatchStatus.AVAILABLE
    assert "projection_key" not in {field.name for field in context.__dataclass_fields__.values()}
    assert _PROJECTION_KEY_BYTES.hex() not in repr(context)

    with pytest.raises(ValueError, match="factory_required"):
        ResumeAuthorityContext(
            canonical_record=context.canonical_record,
            identity_verification=context.identity_verification,
            projection_result=context.projection_result,
            _construction_token=object(),
        )
    with pytest.raises(ValueError, match="projection_binding_mac_mismatch"):
        build_resume_authority_context(
            context.canonical_record,
            context.identity_verification,
            context.projection_result,
            projection_key=_projection_key(bytes(reversed(_PROJECTION_KEY_BYTES))),
        )


def test_canonical_round_trip_materializes_every_resume_set_and_is_deterministic() -> None:
    issued, binding, keyring = _issued()
    verified = verify_encoded_resume_checkpoint(issued.encoded_payload, binding, keyring)

    assert verified.status is ResumeVerificationStatus.VERIFIED
    assert verified.canonical_payload == issued.encoded_payload
    assert verified.checkpoint is not None
    assert verified.checkpoint.frontier == _frontier()
    assert verified.checkpoint.frontier.pending_work_items == _frontier().pending_work_items
    assert verified.checkpoint.frontier.processed_key_set == ("6" * 64, "7" * 64)
    assert verified.checkpoint.frontier.emitted_edge_key_set == ("8" * 64, "9" * 64)
    assert checkpoint_wire_payload(verified.checkpoint)["frontier"]["partition_cursors"]

    replay = issue_resume_checkpoint(binding, _frontier(), keyring)
    assert replay.encoded_payload == issued.encoded_payload
    assert resume_checkpoint_chain_digest(replay.verification) == resume_checkpoint_chain_digest(
        issued.verification
    )


def test_canonical_encoding_has_a_frozen_conformance_digest() -> None:
    issued, _, _ = _issued()
    assert hashlib.sha256(issued.encoded_payload).hexdigest() == (
        "4274a10327228312939d4e2dc788e3c04fa2b3ddaa3a0f5e6272ff31523f71b0"
    )


def test_append_chain_is_exact_idempotent_and_supports_key_rotation() -> None:
    first, first_binding, _ = _issued()
    context = first_binding.authority_context
    rotating_keyring = _keyring(active="resume-key-b")
    second_binding = _binding(context, sequence=2)
    second = issue_resume_checkpoint(
        second_binding,
        _frontier(second_item=False),
        rotating_keyring,
        verified_previous=first.verification,
    )
    assert second.status is ResumeIssuanceStatus.ISSUED
    assert second.verification.checkpoint is not None
    assert second.verification.checkpoint.key_id == "resume-key-b"
    assert second.verification.checkpoint.previous_checkpoint_digest == (
        resume_checkpoint_chain_digest(first.verification)
    )
    replay = issue_resume_checkpoint(
        second_binding,
        _frontier(second_item=False),
        rotating_keyring,
        verified_previous=first.verification,
    )
    assert replay.encoded_payload == second.encoded_payload


def test_chain_requires_the_exact_verified_predecessor() -> None:
    first, first_binding, keyring = _issued()
    alternate = issue_resume_checkpoint(first_binding, _frontier(second_item=False), keyring)
    assert alternate.verification.verified
    second_binding = _binding(first_binding.authority_context, sequence=2)
    second = issue_resume_checkpoint(
        second_binding,
        _frontier(second_item=False),
        keyring,
        verified_previous=first.verification,
    )
    assert second.verification.verified

    missing = verify_encoded_resume_checkpoint(second.encoded_payload, second_binding, keyring)
    wrong = verify_encoded_resume_checkpoint(
        second.encoded_payload,
        second_binding,
        keyring,
        verified_previous=alternate.verification,
    )
    assert missing.failure_reason is ResumeFailureReason.CHAIN_REQUIRED
    assert wrong.failure_reason is ResumeFailureReason.CHAIN_MISMATCH
    assert not missing.resumable and not wrong.resumable


@pytest.mark.parametrize(
    ("path", "value", "reason"),
    [
        (("report_id",), "other-report", ResumeFailureReason.WRONG_REPORT),
        (("report_revision",), "stale-revision", ResumeFailureReason.WRONG_REPORT_REVISION),
        (
            ("algorithm_revision",),
            "correlation-v2",
            ResumeFailureReason.WRONG_ALGORITHM_REVISION,
        ),
        (("policy_digest",), "0" * 64, ResumeFailureReason.WRONG_POLICY_DIGEST),
        (("source_set_hash",), "1" * 64, ResumeFailureReason.WRONG_SOURCE_SET),
        (
            ("authority_binding_digest",),
            "2" * 64,
            ResumeFailureReason.AUTHORITY_BINDING_MISMATCH,
        ),
        (("checkpoint_id",), "3" * 64, ResumeFailureReason.CHECKPOINT_ID_MISMATCH),
        (("key_id",), "unknown-key", ResumeFailureReason.KEY_NOT_ALLOWED),
        (("checkpoint_mac",), "4" * 64, ResumeFailureReason.MAC_OR_KEY_MISMATCH),
    ],
)
def test_binding_and_mac_tamper_fail_closed(
    path: tuple[str, ...],
    value: object,
    reason: ResumeFailureReason,
) -> None:
    issued, binding, keyring = _issued()
    tampered = _mutate(issued.encoded_payload, *path, value=value)
    result = verify_encoded_resume_checkpoint(tampered, binding, keyring)
    assert result.failure_reason is reason
    assert not result.resumable
    assert not result.storage_submission_allowed
    assert not result.durable_acknowledgement_allowed
    assert result.completeness_issues == (RESUME_CHECKPOINT_COMPLETENESS_ISSUE,)


def test_state_tamper_and_wrong_key_material_fail_closed() -> None:
    issued, binding, keyring = _issued()
    changed_state = _mutate(issued.encoded_payload, "frontier", "work_used", value=21)
    state_result = verify_encoded_resume_checkpoint(changed_state, binding, keyring)
    assert state_result.failure_reason is ResumeFailureReason.STATE_DIGEST_MISMATCH

    wrong_keyring = _keyring(key_a=bytes(reversed(_RESUME_KEY_A_BYTES)))
    key_result = verify_encoded_resume_checkpoint(issued.encoded_payload, binding, wrong_keyring)
    assert key_result.failure_reason is ResumeFailureReason.MAC_OR_KEY_MISMATCH


def test_wrong_sequence_and_serialized_limits_fail_closed() -> None:
    issued, binding, keyring = _issued()
    sequence_result = verify_encoded_resume_checkpoint(
        issued.encoded_payload,
        replace(binding, checkpoint_sequence=2),
        keyring,
    )
    assert sequence_result.failure_reason is ResumeFailureReason.WRONG_SEQUENCE

    parsed = json.loads(issued.encoded_payload)
    parsed["limits"]["processed_keys"] -= 1
    limit_result = verify_encoded_resume_checkpoint(_canonical(parsed), binding, keyring)
    assert limit_result.failure_reason is ResumeFailureReason.LIMITS_MISMATCH


def test_partial_duplicate_noncanonical_forbidden_and_malformed_payloads_fail_closed() -> None:
    issued, binding, keyring = _issued()
    cases = (
        (issued.encoded_payload[: len(issued.encoded_payload) // 2], ResumeFailureReason.PARTIAL_WRITE),
        (
            b'{"algorithm_revision":"duplicate",' + issued.encoded_payload[1:],
            ResumeFailureReason.MALFORMED_CHECKPOINT,
        ),
        (
            json.dumps(json.loads(issued.encoded_payload), indent=2).encode("utf-8"),
            ResumeFailureReason.NON_CANONICAL_PAYLOAD,
        ),
        (
            _mutate(issued.encoded_payload, "raw_secret", value="forbidden"),
            ResumeFailureReason.FORBIDDEN_FIELD,
        ),
        (b"{}", ResumeFailureReason.MALFORMED_CHECKPOINT),
    )
    for payload, reason in cases:
        result = verify_encoded_resume_checkpoint(payload, binding, keyring)
        assert result.failure_reason is reason
        assert project_resume_availability(result).unavailable_reason == (
            "resume_checkpoint_unavailable"
        )


def test_size_work_and_frontier_caps_emit_no_partial_checkpoint() -> None:
    context = _authority_context()[0]
    keyring = _keyring()
    size_binding = _binding(context, limits=ResumeCodecLimits(encoded_bytes=1))
    size_result = issue_resume_checkpoint(size_binding, _frontier(), keyring)
    assert size_result.status is ResumeIssuanceStatus.FAILED_CLOSED
    assert size_result.verification.failure_reason is ResumeFailureReason.SIZE_CAP_EXCEEDED
    assert size_result.encoded_payload == b""

    work_binding = _binding(context, limits=ResumeCodecLimits(work_units=50))
    work_result = issue_resume_checkpoint(work_binding, _frontier(work_budget=100), keyring)
    assert work_result.verification.failure_reason is ResumeFailureReason.WORK_CAP_EXCEEDED
    assert work_result.encoded_payload == b""

    frontier_binding = _binding(context, limits=ResumeCodecLimits(pending_work_items=1))
    frontier_result = issue_resume_checkpoint(frontier_binding, _frontier(), keyring)
    assert frontier_result.verification.failure_reason is ResumeFailureReason.FRONTIER_CAP_EXCEEDED
    assert frontier_result.encoded_payload == b""

    oversized = verify_encoded_resume_checkpoint(b"x" * 2, size_binding, keyring)
    assert oversized.failure_reason is ResumeFailureReason.OVERSIZED_PAYLOAD


def test_frontier_requires_canonical_materialized_state() -> None:
    payload = _frontier().model_dump(mode="json")
    malformed = copy.deepcopy(payload)
    malformed["pending_work_items"] = []
    with pytest.raises(ValidationError):
        MaterializedCorrelationFrontier.model_validate_json(_canonical(malformed))

    malformed = copy.deepcopy(payload)
    malformed["processed_key_set"] = ["7" * 64, "6" * 64]
    with pytest.raises(ValidationError, match="sorted_unique"):
        MaterializedCorrelationFrontier.model_validate_json(_canonical(malformed))

    malformed = copy.deepcopy(payload)
    malformed["pending_work_items"] = list(reversed(malformed["pending_work_items"]))
    with pytest.raises(ValidationError, match="must_be_sorted"):
        MaterializedCorrelationFrontier.model_validate_json(_canonical(malformed))

    malformed = copy.deepcopy(payload)
    malformed["remaining_lower_bound"] = 1
    with pytest.raises(ValidationError, match="understates"):
        MaterializedCorrelationFrontier.model_validate_json(_canonical(malformed))

    with pytest.raises(ValidationError, match="frozen"):
        _frontier().roots_complete = 3


def test_atomic_crash_consistency_accepts_only_verified_old_or_new_bytes() -> None:
    old, old_binding, keyring = _issued()
    new_binding = _binding(old_binding.authority_context, sequence=2)
    new = issue_resume_checkpoint(
        new_binding,
        _frontier(second_item=False),
        keyring,
        verified_previous=old.verification,
    )
    assert new.verification.verified

    before_replace = verify_encoded_resume_checkpoint(old.encoded_payload, old_binding, keyring)
    interrupted_candidate = verify_encoded_resume_checkpoint(
        new.encoded_payload[:-17],
        new_binding,
        keyring,
        verified_previous=old.verification,
    )
    after_replace = verify_encoded_resume_checkpoint(
        new.encoded_payload,
        new_binding,
        keyring,
        verified_previous=old.verification,
    )
    assert before_replace.verified
    assert interrupted_candidate.failure_reason is ResumeFailureReason.PARTIAL_WRITE
    assert not interrupted_candidate.storage_submission_allowed
    assert after_replace.verified
    assert not before_replace.durable_acknowledgement_allowed
    assert not after_replace.durable_acknowledgement_allowed


def test_public_summary_is_allowlisted_and_never_exposes_private_identity_or_key_material() -> None:
    context, identity_result = _authority_context()
    issued, _, _ = _issued(context=context)
    summary = project_resume_availability(issued.verification)
    public = summary.model_dump(mode="json", exclude_none=True)
    assert set(public) == {
        "resumable",
        "checkpoint_sequence",
        "roots_complete",
        "frontier_count",
        "remaining_lower_bound",
        "algorithm_revision",
    }
    assert summary.resumable
    assert summary.frontier_count == 2

    encoded = issued.encoded_payload
    assert _RAW_SECRET not in encoded
    assert context.canonical_record.occurrence_identity.subject_sha256.encode() not in encoded
    assert _PROJECTION_KEY_BYTES.hex().encode() not in encoded
    assert _RESUME_KEY_A_BYTES.hex().encode() not in encoded
    assert not (set(json.loads(encoded)) & FORBIDDEN_CHECKPOINT_FIELD_NAMES)
    assert not (set(public) & FORBIDDEN_CHECKPOINT_FIELD_NAMES)

    assert identity_result.authority is not None
    private_tokens = _strings_for_named_fields(
        identity_result.authority.model_dump(mode="json"), "token"
    )
    assert private_tokens
    for private_token in private_tokens:
        assert private_token.encode() not in encoded
        assert private_token not in json.dumps(public, sort_keys=True)


def test_failure_contract_is_total_stable_and_never_marks_failure_resumable() -> None:
    assert {item.reason for item in RESUME_FAILURE_CONTRACT} == set(ResumeFailureReason)
    assert all(not item.resumable for item in RESUME_FAILURE_CONTRACT)
    assert all(item.canonical_record_retained for item in RESUME_FAILURE_CONTRACT)
    assert all(not item.durable_acknowledgement_allowed for item in RESUME_FAILURE_CONTRACT)
    assert {item.public_reason for item in RESUME_FAILURE_CONTRACT} == {
        "resume_checkpoint_unavailable"
    }


def test_shadow_codec_has_no_io_and_only_closed_resume_consumers() -> None:
    root = Path(__file__).parents[2]
    module_path = root / "src" / "bundleInspector" / "core" / "resume_checkpoint.py"
    source = module_path.read_text(encoding="utf-8")
    tree = ast.parse(source)
    imported_roots = {
        node.names[0].name.split(".", 1)[0]
        for node in ast.walk(tree)
        if isinstance(node, ast.Import) and node.names
    }
    imported_from = {
        (node.module or "").split(".", 1)[0]
        for node in ast.walk(tree)
        if isinstance(node, ast.ImportFrom)
    }
    called_names = {
        node.func.id for node in ast.walk(tree) if isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
    }
    assert not ({"pathlib", "os", "tempfile", "shutil"} & (imported_roots | imported_from))
    assert "open" not in called_names
    assert "atomic_write_bytes(" not in source
    assert "storage.finding_store import" not in source
    assert "from bundleInspector.core.decision_state import DecisionState" in source
    assert "from bundleInspector.core.semantic_sarg import SargOccurrenceIdentity" in source
    assert "from bundleInspector.core.secret_identity import" in source
    assert "from bundleInspector.core.projection_contract import" in source

    consumers: list[str] = []
    for path in (root / "src" / "bundleInspector").rglob("*.py"):
        if path == module_path:
            continue
        if "resume_checkpoint" in path.read_text(encoding="utf-8"):
            consumers.append(path.relative_to(root).as_posix())
    assert sorted(consumers) == [
        "src/bundleInspector/core/asset_analysis_coverage.py",
        "src/bundleInspector/core/checkpoint_schedule.py",
        "src/bundleInspector/core/correlation_frontier_resume.py",
    ]
