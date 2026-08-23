from __future__ import annotations

import copy
import inspect
import json
import subprocess
import sys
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
    ALL_PROJECTION_CHANNELS,
    FORBIDDEN_PUBLIC_FIELD_NAMES,
    PROJECTION_ADAPTER_BY_CHANNEL,
    PROJECTION_ADAPTER_INVENTORY,
    PROJECTION_BINDING_ALGORITHM,
    PROJECTION_CANONICALIZATION_REVISION,
    PROJECTION_COMPLETENESS_ISSUE,
    PROJECTION_ENVELOPE_FIELD_ALLOWLIST,
    PROJECTION_FAILURE_CONTRACT,
    PROJECTION_SCHEMA_REVISION,
    CanonicalFindingRecordV3,
    ConsoleFindingPayloadV3,
    DashboardFindingPayloadV3,
    FindingSecretOrdinal,
    JsonFindingPayloadV3,
    PrivilegedMcpFindingPayloadV3,
    ProjectionAudience,
    ProjectionBatchStatus,
    ProjectionBindingKey,
    ProjectionChannel,
    ProjectionConformanceStatus,
    ProjectionCoverageState,
    ProjectionEvidenceQuality,
    ProjectionFailureReason,
    ProjectionMethodState,
    ProjectionOwnershipState,
    ProjectionRedactionPath,
    ProjectionSourceLocation,
    PublicMcpFindingPayloadV3,
    RedactedText,
    SarifFindingPayloadV3,
    SecretOrdinalFailureReason,
    SecretOrdinalStatus,
    SecretOrdinalTable,
    build_secret_ordinal_table,
    project_canonical_finding,
    projection_binding_digest,
    projection_wire_payload,
    verify_projection_conformance,
)
from bundleInspector.core.secret_identity import (
    SecretIdentityBinding,
    SecretIdentityDomain,
    SecretIdentityKey,
    SecretIdentityKeyring,
    SecretOccurrenceInput,
    issue_secret_identity_authority,
    verify_secret_identity_authority,
)
from bundleInspector.core.semantic_sarg import SargOccurrenceIdentity

_IDENTITY_KEY = bytes(range(32))
_PROJECTION_KEY = ProjectionBindingKey("projection-key-a", bytes(range(32, 64)))
_RAW_SECRET = b"sk-super-secret-never-public"
_ISSUED_AT = "2026-08-19T00:00:00Z"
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


def _identity(*, start: int = 10, digest: str = "a") -> SargOccurrenceIdentity:
    return SargOccurrenceIdentity(
        file_hash="semantic-source-revision",
        source_start=start,
        source_end=start + 4,
        subject_sha256=digest * 64,
    )


def _redacted(value: str) -> RedactedText:
    return RedactedText(
        value=value,
        redaction_path=ProjectionRedactionPath.REPORT_SANITIZER,
    )


def _record(
    *,
    report_id: str = "report-a",
    finding_id: str = "finding-a",
    category: str = "secret",
    identity: SargOccurrenceIdentity | None = None,
) -> CanonicalFindingRecordV3:
    return CanonicalFindingRecordV3(
        report_id=report_id,
        report_revision="report-revision-7",
        finding_id=finding_id,
        decision_id=f"decision-{finding_id}",
        policy_revision="policy-revision-3",
        proof_digest="d" * 64,
        category=category,
        title=_redacted("Credential requires review"),
        decision_state=_state(),
        occurrence_identity=identity or _identity(),
        ownership=ProjectionOwnershipState.FIRST_PARTY,
        method_state=ProjectionMethodState.KNOWN,
        coverage_state=ProjectionCoverageState.INCOMPLETE,
        public_value=None if category == "secret" else _redacted("GET"),
        public_template=_redacted("[REDACTED credential]") if category == "secret" else None,
        source_location=ProjectionSourceLocation(
            uri=_redacted("https://example.test/[resource]"),
            line=12,
            column=4,
            end_line=12,
            end_column=8,
        ),
        evidence_quality=ProjectionEvidenceQuality.OBSERVED,
        review_context=(_redacted("manual review required"),),
        privileged_evidence=(_redacted("request shape retained without values"),),
    )


def _occurrence(
    finding_id: str,
    raw: bytes,
    *,
    start: int,
    report_digest: str = "a",
) -> SecretOccurrenceInput:
    return SecretOccurrenceInput(
        finding_id=finding_id,
        identity_domain=SecretIdentityDomain.GENERIC_CREDENTIAL,
        raw_secret=raw,
        occurrence_identity=_identity(start=start, digest=report_digest),
        decision_state=_state(),
    )


def _identity_keyring() -> SecretIdentityKeyring:
    return SecretIdentityKeyring(
        active_key_id="identity-key-a",
        keys=(SecretIdentityKey("identity-key-a", _IDENTITY_KEY),),
    )


def _verified_identity(
    report_id: str,
    occurrences: tuple[SecretOccurrenceInput, ...],
) -> Any:
    binding = SecretIdentityBinding(
        report_id=report_id,
        issuance_revision=1,
        finding_ids=tuple(sorted(item.finding_id for item in occurrences)),
        keyring=_identity_keyring(),
    )
    result = issue_secret_identity_authority(
        binding,
        occurrences,
        issued_at=_ISSUED_AT,
        token_source=_ByteSource(
            bytes.fromhex("101112131415161718191a1b1c1d1e1f"),
            bytes.fromhex("202122232425262728292a2b2c2d2e2f"),
            bytes.fromhex("303132333435363738393a3b3c3d3e3f"),
        ),
        authority_id_source=_ByteSource(_AUTHORITY_ID),
    )
    assert result.verification.verified
    assert result.authority is not None
    return result


def _ordinal_fixture(
    report_id: str = "report-a",
) -> tuple[SecretOrdinalTable, Any]:
    occurrences = (
        _occurrence("finding-a", _RAW_SECRET, start=10),
        _occurrence("finding-b", _RAW_SECRET, start=20, report_digest="b"),
        _occurrence("finding-c", b"different-secret", start=30, report_digest="c"),
    )
    issued = _verified_identity(report_id, occurrences)
    result = build_secret_ordinal_table(
        issued.verification,
        report_id=report_id,
        finding_ids=tuple(item.finding_id for item in occurrences),
    )
    assert result.status is SecretOrdinalStatus.AVAILABLE
    assert result.table is not None
    return result.table, issued


def _projection_fixture() -> tuple[CanonicalFindingRecordV3, SecretOrdinalTable, Any]:
    record = _record()
    table, issued = _ordinal_fixture()
    result = project_canonical_finding(record, ordinal_table=table, key=_PROJECTION_KEY)
    assert result.status is ProjectionBatchStatus.AVAILABLE
    return record, table, result


def _wires(result: Any) -> list[dict[str, Any]]:
    return [projection_wire_payload(item) for item in result.projections]


def test_adapter_inventory_is_total_typed_and_allowlisted() -> None:
    payload_models = {
        ProjectionChannel.CONSOLE: ConsoleFindingPayloadV3,
        ProjectionChannel.JSON: JsonFindingPayloadV3,
        ProjectionChannel.SARIF: SarifFindingPayloadV3,
        ProjectionChannel.DASHBOARD: DashboardFindingPayloadV3,
        ProjectionChannel.PUBLIC_MCP: PublicMcpFindingPayloadV3,
        ProjectionChannel.PRIVILEGED_MCP: PrivilegedMcpFindingPayloadV3,
    }

    assert tuple(item.channel for item in PROJECTION_ADAPTER_INVENTORY) == ALL_PROJECTION_CHANNELS
    assert set(PROJECTION_ADAPTER_BY_CHANNEL) == set(ALL_PROJECTION_CHANNELS)
    assert len(PROJECTION_ADAPTER_INVENTORY) == 6
    assert set(PROJECTION_ENVELOPE_FIELD_ALLOWLIST) == {
        "version",
        "schema_revision",
        "channel",
        "report_ref",
        "finding_ref",
        "decision_binding",
        "payload",
    }
    for item in PROJECTION_ADAPTER_INVENTORY:
        assert item.payload_field_allowlist == tuple(
            sorted(payload_models[item.channel].model_fields)
        )
        assert item.semantic_tuple_source == "canonical_only"
        assert item.secret_identity_boundary == "report_local_ordinal_only"
        assert item.production_wired is False
        assert item.production_module.startswith("bundleInspector.")
        assert item.production_symbol
        assert item.redaction_anchors
    assert PROJECTION_ADAPTER_BY_CHANNEL[ProjectionChannel.PRIVILEGED_MCP].audience is (
        ProjectionAudience.PRIVILEGED
    )
    assert all(
        item.audience is ProjectionAudience.PUBLIC
        for item in PROJECTION_ADAPTER_INVENTORY
        if item.channel is not ProjectionChannel.PRIVILEGED_MCP
    )


def test_only_privileged_mcp_allowlist_contains_privileged_evidence() -> None:
    for item in PROJECTION_ADAPTER_INVENTORY:
        assert ("privileged_evidence" in item.payload_field_allowlist) is (
            item.channel is ProjectionChannel.PRIVILEGED_MCP
        )
        assert FORBIDDEN_PUBLIC_FIELD_NAMES.isdisjoint(item.payload_field_allowlist)


def test_inventory_anchors_real_adapter_modules_and_symbols() -> None:
    root = Path(__file__).resolve().parents[2] / "src"
    for item in PROJECTION_ADAPTER_INVENTORY:
        module_path = root.joinpath(*item.production_module.split(".")).with_suffix(".py")
        source = module_path.read_text(encoding="utf-8")
        assert module_path.is_file()
        assert item.production_symbol.rsplit(".", 1)[-1] in source


def test_contract_consumes_preceding_shadow_types_without_production_activation() -> None:
    record = _record()

    assert type(record.decision_state) is DecisionState
    assert type(record.occurrence_identity) is SargOccurrenceIdentity

    root = Path(__file__).resolve().parents[2]
    script = """
import sys
import bundleInspector.cli
import bundleInspector.reporter.json_reporter
import bundleInspector.reporter.sarif_reporter
import bundleInspector.reporter.dashboard_reporter
import bundleInspector.reporter.public_view
import bundleInspector.mcp_server.privileged.projector
assert 'bundleInspector.core.projection_contract' not in sys.modules
"""
    subprocess.run(
        [sys.executable, "-c", script],
        cwd=root,
        check=True,
        capture_output=True,
        text=True,
    )


def test_no_production_module_consumes_the_shadow_projection_contract() -> None:
    import bundleInspector.core.projection_contract as contract

    contract_path = Path(str(contract.__file__)).resolve()
    package_root = contract_path.parents[1]
    consumers = sorted(
        path.relative_to(package_root).as_posix()
        for path in package_root.rglob("*.py")
        if path != contract_path and "projection_contract" in path.read_text(encoding="utf-8")
    )

    assert consumers == [
        "core/canonical_decision_adapter_dual_run.py",
        "core/flag_proof_shadow.py",
        "core/ownership_migration_canary.py",
        "core/resume_checkpoint.py",
        "core/secret_identity_redaction_shadow.py",
        "core/secret_proof_shadow.py",
        "core/secret_shadow_dual_write.py",
    ]
    exported = set(contract.__all__)
    assert not {"save", "load", "write", "render", "sanitize", "redact"} & exported
    assert set(inspect.signature(project_canonical_finding).parameters) == {
        "record",
        "ordinal_table",
        "key",
    }


def test_secret_record_rejects_public_value_and_requires_redacted_template() -> None:
    with pytest.raises(ValueError, match="secret_public_value_forbidden_use_template"):
        replace(_record(), public_value=_redacted("not allowed"))
    with pytest.raises(ValueError, match="secret_public_template_required"):
        replace(_record(), public_template=None)
    with pytest.raises(ValidationError, match="extra_forbidden"):
        RedactedText.model_validate(
            {
                "value": "masked",
                "redaction_path": ProjectionRedactionPath.REPORT_SANITIZER,
                "raw_secret": "forbidden",
            }
        )


def test_ordinal_table_uses_verified_groups_and_discards_internal_tokens() -> None:
    table, issued = _ordinal_fixture()
    ordinals = {entry.finding_id: entry.ordinal for entry in table.entries}
    authority_tokens = [item.group_token for item in issued.authority.finding_group_refs]

    assert ordinals == {"finding-a": 1, "finding-b": 1, "finding-c": 2}
    assert all(token not in repr(table) for token in authority_tokens)
    assert all("group_token" not in entry.model_dump(mode="json") for entry in table.entries)
    assert "value_hash" not in repr(table)


def test_unverified_wrong_report_or_partial_identity_yields_no_ordinal_table() -> None:
    occurrence = (_occurrence("finding-a", _RAW_SECRET, start=10),)
    issued = _verified_identity("report-a", occurrence)
    wrong_binding = SecretIdentityBinding(
        report_id="report-b",
        issuance_revision=1,
        finding_ids=("finding-a",),
        keyring=_identity_keyring(),
    )
    unverified = verify_secret_identity_authority(issued.authority, wrong_binding)

    failed = build_secret_ordinal_table(
        unverified,
        report_id="report-b",
        finding_ids=("finding-a",),
    )
    wrong_report = build_secret_ordinal_table(
        issued.verification,
        report_id="report-b",
        finding_ids=("finding-a",),
    )
    partial = build_secret_ordinal_table(
        issued.verification,
        report_id="report-a",
        finding_ids=("finding-a", "finding-b"),
    )

    assert failed.failure_reason is SecretOrdinalFailureReason.IDENTITY_UNVERIFIED
    assert wrong_report.failure_reason is SecretOrdinalFailureReason.WRONG_REPORT
    assert partial.failure_reason is SecretOrdinalFailureReason.REPORT_MAPPING_MISMATCH
    assert failed.table is wrong_report.table is partial.table is None


def test_six_channels_share_one_semantic_tuple_and_one_decision_binding() -> None:
    record, table, result = _projection_fixture()
    tuples = [item.payload.semantic_tuple for item in result.projections]
    digests = [item.decision_binding.binding_digest for item in result.projections]

    assert tuple(item.channel for item in result.projections) == ALL_PROJECTION_CHANNELS
    assert len({tuple_.model_dump_json() for tuple_ in tuples}) == 1
    assert len(set(digests)) == 1
    assert tuples[0].disposition == record.decision_state.disposition.value
    assert tuples[0].membership == record.decision_state.membership.value
    assert tuples[0].triage_state == record.decision_state.triage_state.value
    conformance = verify_projection_conformance(
        record,
        _wires(result),
        ordinal_table=table,
        key=_PROJECTION_KEY,
    )
    assert conformance.status is ProjectionConformanceStatus.CONFORMANT
    assert conformance.derived_block_available


def test_secret_wire_exposes_only_ordinal_and_never_raw_hash_or_internal_token() -> None:
    _record_value, _table, result = _projection_fixture()
    issued_table, issued = _ordinal_fixture()
    del issued_table
    encoded = json.dumps(_wires(result), sort_keys=True)
    internal_tokens = [item.group_token for item in issued.authority.finding_group_refs]

    assert _RAW_SECRET.decode() not in encoded
    assert "value_hash" not in encoded
    assert "raw_secret" not in encoded
    assert "group_token" not in encoded
    assert "subject_sha256" not in encoded
    assert all(token not in encoded for token in internal_tokens)
    assert all(item.payload.secret_group_ordinal == 1 for item in result.projections)
    assert all(
        not hasattr(item.payload, "public_value") or item.payload.public_value is None
        for item in result.projections
    )


def test_channel_refs_are_namespaced_while_semantic_binding_remains_equal() -> None:
    _record_value, _table, result = _projection_fixture()

    report_refs = {item.report_ref for item in result.projections}
    finding_refs = {item.finding_ref for item in result.projections}
    binding_digests = {item.decision_binding.binding_digest for item in result.projections}

    assert len(report_refs) == 1
    assert len(finding_refs) == 6
    assert len(binding_digests) == 1
    assert result.projections[4].finding_ref != result.projections[5].finding_ref


def test_cross_report_projection_bindings_are_unlinkable_and_ordinals_are_local() -> None:
    table_a, _issued_a = _ordinal_fixture("report-a")
    table_b, _issued_b = _ordinal_fixture("report-b")
    record_a = _record(report_id="report-a")
    record_b = _record(report_id="report-b")
    projected_a = project_canonical_finding(record_a, ordinal_table=table_a, key=_PROJECTION_KEY)
    projected_b = project_canonical_finding(record_b, ordinal_table=table_b, key=_PROJECTION_KEY)

    assert table_a.ordinal_for("finding-a") == table_b.ordinal_for("finding-a") == 1
    assert projected_a.projections[0].report_ref != projected_b.projections[0].report_ref
    assert (
        projected_a.projections[0].decision_binding.binding_digest
        != projected_b.projections[0].decision_binding.binding_digest
    )


def test_binding_fixed_vector_covers_report_revision_policy_proof_tuple_and_occurrence() -> None:
    record, table, result = _projection_fixture()
    ordinal = table.ordinal_for(record.finding_id)
    assert ordinal == 1
    semantic_tuple = result.projections[0].payload.semantic_tuple
    digest = projection_binding_digest(
        record,
        semantic_tuple=semantic_tuple,
        secret_group_ordinal=ordinal,
        key=_PROJECTION_KEY,
    )

    assert PROJECTION_SCHEMA_REVISION == "projection-v3"
    assert PROJECTION_BINDING_ALGORITHM == "hmac-sha256"
    assert PROJECTION_CANONICALIZATION_REVISION == "canonical-ijson-v1"
    assert digest == "cbb9311c7716727066639f9e1f168c1a90bd746b4d0283bfd81562ae1fa5ba5b"


def test_secret_projection_without_verified_ordinal_fails_atomically() -> None:
    result = project_canonical_finding(_record(), ordinal_table=None, key=_PROJECTION_KEY)

    assert result.status is ProjectionBatchStatus.UNAVAILABLE
    assert result.failure_reason is ProjectionFailureReason.SECRET_IDENTITY_UNVERIFIED
    assert result.projections == ()
    assert result.completeness_issues == (PROJECTION_COMPLETENESS_ISSUE,)
    assert result.canonical_record_retained
    assert not result.derived_block_available
    assert not result.stale_or_partial_summary_emitted


def test_wrong_report_or_missing_finding_ordinal_fails_atomically() -> None:
    table, _issued = _ordinal_fixture()
    wrong_report = project_canonical_finding(
        _record(report_id="report-b"),
        ordinal_table=table,
        key=_PROJECTION_KEY,
    )
    missing = project_canonical_finding(
        _record(finding_id="finding-z"),
        ordinal_table=table,
        key=_PROJECTION_KEY,
    )

    assert wrong_report.failure_reason is ProjectionFailureReason.SECRET_ORDINAL_WRONG_REPORT
    assert missing.failure_reason is ProjectionFailureReason.SECRET_ORDINAL_MISSING
    assert wrong_report.projections == missing.projections == ()


def test_non_secret_projection_has_no_secret_ordinal() -> None:
    result = project_canonical_finding(
        _record(category="endpoint"),
        ordinal_table=None,
        key=_PROJECTION_KEY,
    )

    assert result.status is ProjectionBatchStatus.AVAILABLE
    assert all(item.payload.secret_group_ordinal is None for item in result.projections)


@pytest.mark.parametrize(
    ("mutate", "expected"),
    [
        (
            lambda wires: wires[0]["payload"]["semantic_tuple"].__setitem__(
                "disposition", "confirmed"
            ),
            ProjectionFailureReason.SEMANTIC_TUPLE_MISMATCH,
        ),
        (
            lambda wires: wires[0]["decision_binding"].__setitem__("binding_digest", "0" * 64),
            ProjectionFailureReason.DECISION_BINDING_MISMATCH,
        ),
        (
            lambda wires: wires[0]["payload"].__setitem__("title", "tampered title"),
            ProjectionFailureReason.PAYLOAD_MISMATCH,
        ),
    ],
)
def test_tuple_binding_and_payload_tampering_fail_closed(
    mutate: Any,
    expected: ProjectionFailureReason,
) -> None:
    record, table, result = _projection_fixture()
    wires = _wires(result)
    mutate(wires)

    conformance = verify_projection_conformance(
        record,
        wires,
        ordinal_table=table,
        key=_PROJECTION_KEY,
    )

    assert conformance.status is ProjectionConformanceStatus.FAILED_CLOSED
    assert conformance.failure_reason is expected
    assert conformance.completeness_issues == (PROJECTION_COMPLETENESS_ISSUE,)
    assert conformance.canonical_record_retained
    assert not conformance.derived_block_available
    assert not conformance.stale_or_partial_summary_emitted


def test_allowlist_forbidden_field_missing_channel_and_duplicate_fail_closed() -> None:
    record, table, result = _projection_fixture()
    base = _wires(result)

    extra = copy.deepcopy(base)
    extra[0]["payload"]["invented"] = True
    forbidden = copy.deepcopy(base)
    forbidden[0]["payload"]["value_hash"] = "a" * 64
    missing = copy.deepcopy(base[:-1])
    duplicate = copy.deepcopy(base)
    duplicate.append(copy.deepcopy(base[0]))

    cases = (
        (extra, ProjectionFailureReason.ALLOWLIST_VIOLATION),
        (forbidden, ProjectionFailureReason.FORBIDDEN_PUBLIC_FIELD),
        (missing, ProjectionFailureReason.INCOMPLETE_CHANNEL_SET),
        (duplicate, ProjectionFailureReason.DUPLICATE_CHANNEL),
    )
    for wires, expected in cases:
        conformance = verify_projection_conformance(
            record,
            wires,
            ordinal_table=table,
            key=_PROJECTION_KEY,
        )
        assert conformance.failure_reason is expected
        assert not conformance.derived_block_available


def test_wire_keys_are_exact_allowlists_and_privileged_evidence_is_one_way() -> None:
    _record_value, _table, result = _projection_fixture()
    for item in result.projections:
        wire = projection_wire_payload(item)
        inventory = PROJECTION_ADAPTER_BY_CHANNEL[item.channel]
        assert set(wire) == set(PROJECTION_ENVELOPE_FIELD_ALLOWLIST)
        assert set(wire["payload"]).issubset(inventory.payload_field_allowlist)
        assert not any(name in json.dumps(wire) for name in FORBIDDEN_PUBLIC_FIELD_NAMES)
        assert ("privileged_evidence" in wire["payload"]) is (
            item.channel is ProjectionChannel.PRIVILEGED_MCP
        )


def test_closed_projection_models_reject_extra_sensitive_fields() -> None:
    _record_value, _table, result = _projection_fixture()
    console = projection_wire_payload(result.projections[0])
    console["payload"]["raw_secret"] = "not allowed"

    with pytest.raises(ValidationError, match="extra_forbidden"):
        type(result.projections[0]).model_validate(console)
    with pytest.raises(ValidationError, match="extra_forbidden"):
        FindingSecretOrdinal.model_validate(
            {"finding_id": "finding-a", "ordinal": 1, "group_token": "a" * 32}
        )


def test_binding_key_is_secret_in_repr_and_rejects_wrong_length() -> None:
    assert _PROJECTION_KEY.material.hex() not in repr(_PROJECTION_KEY)
    assert "material" not in repr(_PROJECTION_KEY)
    with pytest.raises(ValueError, match="projection_binding_key_invalid"):
        ProjectionBindingKey("projection-key-a", b"short")


def test_failure_contract_is_exhaustive_and_never_allows_partial_output() -> None:
    assert set(PROJECTION_FAILURE_CONTRACT) == set(ProjectionFailureReason)
    for reason, contract in PROJECTION_FAILURE_CONTRACT.items():
        assert contract.reason is reason
        assert contract.completeness_issue == PROJECTION_COMPLETENESS_ISSUE
        assert contract.canonical_record_retained
        assert not contract.derived_block_available
        assert not contract.stale_or_partial_summary_emitted


def test_projection_does_not_mutate_canonical_or_shadow_inputs() -> None:
    record = _record()
    table, _issued = _ordinal_fixture()
    state_before = record.decision_state.model_dump(mode="json")
    identity_before = record.occurrence_identity
    table_before = table.entries

    project_canonical_finding(record, ordinal_table=table, key=_PROJECTION_KEY)

    assert record.decision_state.model_dump(mode="json") == state_before
    assert record.occurrence_identity == identity_before
    assert table.entries == table_before
