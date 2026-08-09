from __future__ import annotations

from typing import Any

import pytest
from pydantic import ValidationError

from bundleInspector.mcp_server.contract.analysis import AnalysisKind, AnalysisRef
from bundleInspector.mcp_server.contract.collaboration import (
    AssetBinding,
    CompletenessState,
    EntityByteDomain,
    ExternalObservationInput,
    FeedbackAssessment,
    FeedbackAssessmentInput,
    FeedbackReasonCode,
    ObservationKind,
    ObservationReasonCode,
    ObservationState,
    ProducerMode,
    TargetDescriptor,
    TargetMappingBindingProjection,
    TargetQueryComponent,
    TargetScheme,
    ValidationEvidenceEvent,
    ValidationHandoffRequest,
    ValidationSubject,
)


def _analysis(kind: AnalysisKind) -> AnalysisRef:
    return AnalysisRef(
        analysis_id=f"analysis-{kind.value}",
        analysis_revision="analysis-rev-1",
        projection_revision="projection-rev-1",
        analysis_kind=kind,
    )


def _target(**updates: Any) -> TargetDescriptor:
    values: dict[str, Any] = {
        "scheme": TargetScheme.HTTPS,
        "ascii_host": "app.example.test",
        "effective_port": 443,
        "normalized_path": "/assets/app.js",
        "query": (
            TargetQueryComponent(
                name="build",
                scoped_value_revision="2" * 64,
            ),
        ),
        "target_revision": "1" * 64,
    }
    values.update(updates)
    return TargetDescriptor(**values)


def _binding(
    *,
    target: TargetDescriptor | None = None,
    mapping: TargetMappingBindingProjection | None = None,
) -> AssetBinding:
    return AssetBinding(
        asset_ref="asset-1",
        entity_revision="entity-rev-1",
        source_revision="source-rev-1",
        transform_revision="transform-rev-1",
        entity_byte_domain=EntityByteDomain.HTTP_ENTITY_DECODED,
        target=target or _target(),
        target_mapping=mapping,
    )


def _mapping(*, target: TargetDescriptor | None = None, **updates: Any) -> TargetMappingBindingProjection:
    values: dict[str, Any] = {
        "mapping_ref": "mapping-1",
        "mapping_revision": "mapping-rev-1",
        "local_analysis_revision": "analysis-rev-1",
        "asset_ref": "asset-1",
        "expected_entity_revision": "entity-rev-1",
        "source_revision": "source-rev-1",
        "transform_revision": "transform-rev-1",
        "entity_byte_domain": EntityByteDomain.HTTP_ENTITY_DECODED,
        "expected_entity_material_commitment": "3" * 64,
        "canonical_target_ref": "target-1",
        "target": target or _target(),
        "observation_mode": ProducerMode.PASSIVE_OBSERVATION,
        "scope_claim_revision": "scope-rev-1",
        "issued_at": 100,
        "expires_at": 700,
    }
    values.update(updates)
    return TargetMappingBindingProjection(**values)


def _request(kind: AnalysisKind) -> ValidationHandoffRequest:
    target = _target()
    mapping = _mapping(target=target) if kind is AnalysisKind.LOCAL else None
    return ValidationHandoffRequest(
        analysis_ref=_analysis(kind),
        policy_revision="policy-rev-1",
        scope_claim_ref="scope-claim-1",
        scope_claim_revision="scope-rev-1",
        request_semantics_revision="request-semantics-rev-1",
        subjects=(
            ValidationSubject(
                finding_ref="finding-1",
                finding_revision="finding-rev-1",
                asset_binding=_binding(target=target, mapping=mapping),
            ),
        ),
        observation_requirements=(ObservationKind.RESPONSE_METADATA,),
        allowed_producer_modes=(ProducerMode.PASSIVE_OBSERVATION,),
        expires_at=600,
    )


def _observation(**updates: Any) -> ExternalObservationInput:
    values: dict[str, Any] = {
        "handoff_id": "collab-handoff-reference",
        "subject": _request(AnalysisKind.REMOTE).subjects[0],
        "producer_mode": ProducerMode.PASSIVE_OBSERVATION,
        "observation_kind": ObservationKind.RESPONSE_METADATA,
        "observation_state": ObservationState.PRESENT,
        "producer_observation_ref": "observation-1",
        "observed_at": 120,
        "status_code": 200,
        "content_length_bytes": 42,
        "completeness": CompletenessState.COMPLETE,
        "reason_codes": (ObservationReasonCode.CAPTURE_PRESENT,),
    }
    values.update(updates)
    return ExternalObservationInput(**values)


def _assert_no_forbidden_keys(value: object) -> None:
    forbidden = {
        "authorization",
        "body",
        "credential",
        "credentials",
        "headers",
        "instruction",
        "instructions",
        "password",
        "raw_body",
        "secret",
        "tool",
        "tool_name",
        "url",
        "vendor",
    }
    if isinstance(value, dict):
        assert forbidden.isdisjoint(value)
        for nested in value.values():
            _assert_no_forbidden_keys(nested)
    elif isinstance(value, list):
        for nested in value:
            _assert_no_forbidden_keys(nested)


def test_remote_handoff_has_structured_host_routable_target_without_raw_url() -> None:
    request = _request(AnalysisKind.REMOTE)
    payload = request.model_dump(mode="json")
    target = payload["subjects"][0]["asset_binding"]["target"]

    assert target == {
        "scheme": "https",
        "ascii_host": "app.example.test",
        "effective_port": 443,
        "normalized_path": "/assets/app.js",
        "query": [
            {
                "name": "build",
                "presence": "present_without_value",
                "scoped_value_revision": "2" * 64,
            }
        ],
        "target_revision": "1" * 64,
    }
    assert payload["authority"] == "non_authorizing"
    assert payload["orchestration"] == "host_mediated_only"
    _assert_no_forbidden_keys(payload)


@pytest.mark.parametrize(
    ("updates", "error"),
    [
        ({"ascii_host": "HTTPS://app.example.test"}, "canonical lowercase ASCII"),
        ({"ascii_host": "user@app.example.test"}, "malformed"),
        ({"ascii_host": "App.Example.test"}, "canonical lowercase ASCII"),
        ({"normalized_path": "/assets/../secret.js"}, "dot segment"),
        ({"normalized_path": "/assets/app.js?token=x"}, "not normalized"),
        ({"normalized_path": "/assets/app.js#fragment"}, "not normalized"),
        ({"normalized_path": "/assets/%2e%2e/secret.js"}, "percent escape"),
        ({"normalized_path": "/assets/<script>"}, "not normalized"),
    ],
)
def test_target_descriptor_rejects_ambiguous_or_raw_url_shapes(
    updates: dict[str, Any], error: str
) -> None:
    with pytest.raises(ValidationError, match=error):
        _target(**updates)


def test_target_query_never_accepts_sensitive_names_or_literal_values() -> None:
    with pytest.raises(ValidationError, match="sensitive"):
        TargetQueryComponent(name="access_token")
    with pytest.raises(ValidationError, match="extra_forbidden"):
        TargetQueryComponent.model_validate({"name": "build", "value": "sensitive-value"})
    with pytest.raises(ValidationError, match="canonically sorted"):
        _target(
            query=(
                TargetQueryComponent(name="z"),
                TargetQueryComponent(name="a"),
            )
        )
    with pytest.raises(ValidationError, match="unique"):
        _target(
            query=(
                TargetQueryComponent(name="build"),
                TargetQueryComponent(name="build"),
            )
        )


def test_local_handoff_requires_exact_signed_non_authorizing_mapping_projection() -> None:
    valid = _request(AnalysisKind.LOCAL)
    mapping = valid.subjects[0].asset_binding.target_mapping

    assert mapping is not None
    assert mapping.verification_state == "server_verified_signed"
    assert mapping.authority == "non_authorizing"

    missing = valid.model_dump(mode="python")
    missing["subjects"][0]["asset_binding"]["target_mapping"] = None
    with pytest.raises(ValidationError, match="requires a signed target mapping"):
        ValidationHandoffRequest.model_validate(missing)

    mismatched_target = _target(normalized_path="/assets/other.js", target_revision="4" * 64)
    with pytest.raises(ValidationError, match="does not match the atomic asset binding"):
        _binding(target=_target(), mapping=_mapping(target=mismatched_target))

    stale_scope = valid.model_dump(mode="python")
    stale_scope["subjects"][0]["asset_binding"]["target_mapping"][
        "scope_claim_revision"
    ] = "scope-rev-stale"
    with pytest.raises(ValidationError, match="scope revision"):
        ValidationHandoffRequest.model_validate(stale_scope)


def test_remote_handoff_rejects_local_target_mapping() -> None:
    request = _request(AnalysisKind.REMOTE)
    payload = request.model_dump(mode="python")
    payload["subjects"][0]["asset_binding"]["target_mapping"] = _mapping()

    with pytest.raises(ValidationError, match="remote handoff must not carry"):
        ValidationHandoffRequest.model_validate(payload)


def test_contract_exposes_only_a1_unverified_and_comparison_unavailable() -> None:
    observation = _observation()
    with pytest.raises(ValidationError):
        ExternalObservationInput.model_validate(
            {**observation.model_dump(mode="json"), "producer_mode": "a2_attested"}
        )

    event = {
        **observation.model_dump(mode="json"),
        "event_id": "event-1",
        "event_digest": "5" * 64,
        "head_sequence": 1,
        "ordinal": 0,
        "parent_evidence_revision": "6" * 64,
        "evidence_revision": "7" * 64,
        "recorded_at": 121,
    }
    assert ValidationEvidenceEvent.model_validate(event).assurance == "caller_asserted_unverified"
    with pytest.raises(ValidationError):
        ValidationEvidenceEvent.model_validate({**event, "assurance": "attested"})
    with pytest.raises(ValidationError):
        ValidationEvidenceEvent.model_validate({**event, "comparison_state": "snapshot_match"})


def test_manual_observation_requires_exact_confirmation_reason() -> None:
    with pytest.raises(ValidationError, match="manual producer mode"):
        _observation(producer_mode=ProducerMode.A1_MANUAL)
    manual = _observation(
        producer_mode=ProducerMode.A1_MANUAL,
        reason_codes=(ObservationReasonCode.USER_CONFIRMED_MANUAL_ACTION,),
    )
    assert manual.producer_mode is ProducerMode.A1_MANUAL
    with pytest.raises(ValidationError, match="truncated state"):
        _observation(reason_codes=(ObservationReasonCode.RESPONSE_TRUNCATED,))
    observation = _observation()
    with pytest.raises(ValidationError):
        ExternalObservationInput.model_validate(
            {**observation.model_dump(mode="json"), "truncated": "false"}
        )


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("vendor", "external-vendor"),
        ("tool_name", "external-tool"),
        ("credential", "credential-value"),
        ("raw_body", "raw-response"),
        ("instructions", "perform arbitrary action"),
    ],
)
def test_contract_rejects_vendor_credentials_bodies_and_instructions(
    field: str, value: str
) -> None:
    request = _request(AnalysisKind.REMOTE)
    with pytest.raises(ValidationError, match="extra_forbidden"):
        ValidationHandoffRequest.model_validate(
            {**request.model_dump(mode="json"), field: value}
        )
    observation = _observation()
    with pytest.raises(ValidationError, match="extra_forbidden"):
        ExternalObservationInput.model_validate(
            {**observation.model_dump(mode="json"), field: value}
        )


def test_contracts_are_frozen_and_collections_are_bounded() -> None:
    request = _request(AnalysisKind.REMOTE)
    with pytest.raises(ValidationError, match="frozen_instance"):
        request.__setattr__("expires_at", 900)

    payload = request.model_dump(mode="python")
    payload["subjects"] = (payload["subjects"][0],) * 21
    with pytest.raises(ValidationError):
        ValidationHandoffRequest.model_validate(payload)

    with pytest.raises(ValidationError):
        FeedbackAssessmentInput.model_validate(
            {
                "handoff_id": "handoff-1",
                "subject_refs": ("finding-1",),
                "cited_evidence_refs": ("evidence-1",),
                "assessment": "confirmed",
                "reason_codes": (FeedbackReasonCode.OBSERVATION_PRESENT,),
            }
        )
    assessment = FeedbackAssessmentInput(
        handoff_id="handoff-1",
        subject_refs=("finding-1",),
        cited_evidence_refs=("evidence-1",),
        assessment=FeedbackAssessment.SUPPORTS,
        reason_codes=(FeedbackReasonCode.OBSERVATION_PRESENT,),
    )
    assert assessment.assessment is FeedbackAssessment.SUPPORTS
