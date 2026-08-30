from __future__ import annotations

import json

from bundleInspector.core.http_cross_asset_authority import (
    HTTP_AUTHORITY_SCHEMA_REVISION,
    HttpAssetAuthorityEnvelopeV1,
    HttpAuthenticatedSpanV1,
    HttpAuthorityIncompleteReason,
    HttpAuthorityJoinKeyV1,
    HttpAuthorityStatus,
    HttpConsumerDisposition,
    HttpMethod,
    HttpModuleObservationV1,
    HttpRestConsumerClaimV1,
    HttpRestProducerFactV1,
    derive_http_span_ref_sha256,
    encode_http_asset_authority_envelope,
    http_asset_authority_envelope_mac,
)
from bundleInspector.core.http_cross_asset_resolution import (
    HttpBoundAssetAuthorityInputV1,
    HttpCrossAssetIncompleteReason,
    HttpCrossAssetResolutionRequestV1,
    HttpCrossAssetResolutionStatus,
    HttpCrossAssetRetentionReason,
    resolve_authenticated_http_cross_asset,
)
from bundleInspector.storage.models import (
    Category,
    Confidence,
    Evidence,
    Finding,
    Severity,
)

_AUTHORITY_KEY = b"R" * 32
_PRODUCER_ANALYSIS_HASH = "a" * 64
_CONSUMER_ANALYSIS_HASH = "b" * 64
_PRODUCER_SOURCE_HASH = "1" * 64
_CONSUMER_SOURCE_HASH = "2" * 64
_JOIN_KEY = HttpAuthorityJoinKeyV1(
    realm_sha256="3" * 64,
    module_sha256="4" * 64,
    export_sha256="5" * 64,
)
_SENTINEL = "synthetic-public-target-7Kp2mN9xQ4vT8z"


def _span(source_hash: str, start: int, end: int) -> HttpAuthenticatedSpanV1:
    return HttpAuthenticatedSpanV1(
        source_file_sha256=source_hash,
        source_start=start,
        source_end=end,
        span_ref_sha256=derive_http_span_ref_sha256(source_hash, start, end),
    )


def _producer_envelope(*, include_producer: bool = True) -> HttpAssetAuthorityEnvelopeV1:
    factory_span = _span(_PRODUCER_SOURCE_HASH, 0, 2)
    observation = HttpModuleObservationV1(
        realm_sha256=_JOIN_KEY.realm_sha256,
        module_sha256=_JOIN_KEY.module_sha256,
        factory_span=factory_span,
    )
    producers = (
        HttpRestProducerFactV1(
            key=_JOIN_KEY,
            methods=(HttpMethod.GET,),
            factory_span=factory_span,
            proof_spans=(_span(_PRODUCER_SOURCE_HASH, 3, 12),),
        ),
    ) if include_producer else ()
    return HttpAssetAuthorityEnvelopeV1(
        schema_revision=HTTP_AUTHORITY_SCHEMA_REVISION,
        source_file_sha256=_PRODUCER_SOURCE_HASH,
        status=HttpAuthorityStatus.COMPLETE,
        relation_work=5 if include_producer else 2,
        relation_work_limit=100,
        module_observations=(observation,),
        producer_facts=producers,
        consumer_claims=(),
        realm_conflicts=(),
        incomplete_reasons=(),
    )


def _consumer_envelope(
    *,
    disposition: HttpConsumerDisposition = HttpConsumerDisposition.DIRECT_REQUEST_MEMBER,
) -> HttpAssetAuthorityEnvelopeV1:
    return HttpAssetAuthorityEnvelopeV1(
        schema_revision=HTTP_AUTHORITY_SCHEMA_REVISION,
        source_file_sha256=_CONSUMER_SOURCE_HASH,
        status=HttpAuthorityStatus.COMPLETE,
        relation_work=4,
        relation_work_limit=100,
        module_observations=(),
        producer_facts=(),
        consumer_claims=(
            HttpRestConsumerClaimV1(
                key=_JOIN_KEY,
                method=HttpMethod.GET,
                occurrence=_span(_CONSUMER_SOURCE_HASH, 24, 31),
                call_span=_span(_CONSUMER_SOURCE_HASH, 20, 42),
                terminal_span=_span(_CONSUMER_SOURCE_HASH, 32, 41),
                disposition=disposition,
            ),
        ),
        realm_conflicts=(),
        incomplete_reasons=(),
    )


def _incomplete_consumer_envelope() -> HttpAssetAuthorityEnvelopeV1:
    return HttpAssetAuthorityEnvelopeV1(
        schema_revision=HTTP_AUTHORITY_SCHEMA_REVISION,
        source_file_sha256=_CONSUMER_SOURCE_HASH,
        status=HttpAuthorityStatus.INCOMPLETE,
        relation_work=0,
        relation_work_limit=100,
        module_observations=(),
        producer_facts=(),
        consumer_claims=(),
        realm_conflicts=(),
        incomplete_reasons=(HttpAuthorityIncompleteReason.PARTIAL_AUTHORITY,),
    )


def _bound(
    analysis_hash: str,
    envelope: HttpAssetAuthorityEnvelopeV1,
) -> HttpBoundAssetAuthorityInputV1:
    encoded = encode_http_asset_authority_envelope(envelope)
    return HttpBoundAssetAuthorityInputV1(
        analysis_file_hash=analysis_hash,
        expected_source_file_sha256=envelope.source_file_sha256,
        encoded_envelope=encoded,
        expected_envelope_mac_sha256=http_asset_authority_envelope_mac(
            envelope,
            authority_binding_key=_AUTHORITY_KEY,
        ),
    )


def _finding(
    *,
    finding_id: str,
    value_type: str,
    source_start: int,
    source_end: int,
) -> Finding:
    return Finding(
        id=finding_id,
        rule_id="secret-hardcoded",
        category=Category.SECRET,
        severity=Severity.MEDIUM,
        confidence=Confidence.HIGH,
        title="Synthetic candidate",
        evidence=Evidence(
            file_url="http://localhost/synthetic.js",
            file_hash=_CONSUMER_ANALYSIS_HASH,
            line=1,
        ),
        extracted_value=_SENTINEL,
        value_type=value_type,
        tags=["secret", "entropy"],
        metadata={"source_start": source_start, "source_end": source_end},
    )


def _request(
    authorities: tuple[HttpBoundAssetAuthorityInputV1, ...],
    findings: tuple[Finding, ...],
) -> HttpCrossAssetResolutionRequestV1:
    return HttpCrossAssetResolutionRequestV1(
        findings=findings,
        expected_analysis_file_hashes=(
            _PRODUCER_ANALYSIS_HASH,
            _CONSUMER_ANALYSIS_HASH,
        ),
        authorities=authorities,
        authority_binding_key=_AUTHORITY_KEY,
    )


def test_authenticated_resolution_suppresses_only_exact_public_occurrence() -> None:
    public_candidate = _finding(
        finding_id="public-candidate",
        value_type="potential_secret",
        source_start=24,
        source_end=31,
    )
    credential_control = _finding(
        finding_id="credential-control",
        value_type="api_key",
        source_start=48,
        source_end=55,
    )
    authorities = (
        _bound(_PRODUCER_ANALYSIS_HASH, _producer_envelope()),
        _bound(_CONSUMER_ANALYSIS_HASH, _consumer_envelope()),
    )

    result = resolve_authenticated_http_cross_asset(
        _request(authorities, (public_candidate, credential_control))
    )

    assert result.findings == (credential_control,)
    assert result.ledger.status is HttpCrossAssetResolutionStatus.COMPLETE
    assert result.ledger.input_finding_count == 2
    assert result.ledger.output_finding_count == 1
    assert result.ledger.observed_candidate_count == 1
    assert result.ledger.suppressed_candidate_count == 1
    assert result.ledger.retained_candidate_count == 0
    assert result.ledger.producer_fact_count == 1
    assert result.ledger.consumer_claim_count == 1
    assert result.ledger.suppressed_by_disposition[0].disposition is (
        HttpConsumerDisposition.DIRECT_REQUEST_MEMBER
    )

    serialized = json.dumps(result.ledger.checkpoint_payload(), sort_keys=True)
    assert _SENTINEL not in serialized
    assert _PRODUCER_ANALYSIS_HASH not in serialized
    assert _CONSUMER_ANALYSIS_HASH not in serialized
    assert _PRODUCER_SOURCE_HASH not in serialized
    assert _CONSUMER_SOURCE_HASH not in serialized
    assert "public-candidate" not in serialized


def test_resolution_is_authority_order_deterministic_and_scoped_fail_closed() -> None:
    candidate = _finding(
        finding_id="candidate",
        value_type="potential_secret",
        source_start=24,
        source_end=31,
    )
    producer = _bound(_PRODUCER_ANALYSIS_HASH, _producer_envelope())
    consumer = _bound(_CONSUMER_ANALYSIS_HASH, _consumer_envelope())

    forward = resolve_authenticated_http_cross_asset(_request((producer, consumer), (candidate,)))
    reverse = resolve_authenticated_http_cross_asset(_request((consumer, producer), (candidate,)))
    assert forward.ledger == reverse.ledger
    assert forward.findings == reverse.findings == ()

    unsafe_consumer = _bound(
        _CONSUMER_ANALYSIS_HASH,
        _consumer_envelope(disposition=HttpConsumerDisposition.CALLBACK_ESCAPE),
    )
    unsafe = resolve_authenticated_http_cross_asset(
        _request((producer, unsafe_consumer), (candidate,))
    )
    assert unsafe.findings == (candidate,)
    assert unsafe.ledger.suppressed_candidate_count == 0
    assert unsafe.ledger.retained_by_reason[0].reason is (
        HttpCrossAssetRetentionReason.UNSAFE_DISPOSITION
    )

    missing = resolve_authenticated_http_cross_asset(
        _request(
            (
                _bound(_PRODUCER_ANALYSIS_HASH, _producer_envelope(include_producer=False)),
                consumer,
            ),
            (candidate,),
        )
    )
    assert missing.findings == (candidate,)
    assert missing.ledger.retained_by_reason[0].reason is (
        HttpCrossAssetRetentionReason.PRODUCER_MISSING
    )


def test_global_authority_failures_atomically_retain_all_findings() -> None:
    candidate = _finding(
        finding_id="candidate",
        value_type="potential_secret",
        source_start=24,
        source_end=31,
    )
    producer = _bound(_PRODUCER_ANALYSIS_HASH, _producer_envelope())
    incomplete = _bound(_CONSUMER_ANALYSIS_HASH, _incomplete_consumer_envelope())
    incomplete_result = resolve_authenticated_http_cross_asset(
        _request((producer, incomplete), (candidate,))
    )
    assert incomplete_result.findings == (candidate,)
    assert incomplete_result.ledger.status is HttpCrossAssetResolutionStatus.INCOMPLETE
    assert incomplete_result.ledger.incomplete_reasons == (
        HttpCrossAssetIncompleteReason.ASSET_AUTHORITY_INCOMPLETE,
    )
    assert incomplete_result.ledger.suppressed_candidate_count == 0

    consumer = _bound(_CONSUMER_ANALYSIS_HASH, _consumer_envelope())
    tampered = HttpBoundAssetAuthorityInputV1(
        analysis_file_hash=consumer.analysis_file_hash,
        expected_source_file_sha256=consumer.expected_source_file_sha256,
        encoded_envelope=consumer.encoded_envelope + b" ",
        expected_envelope_mac_sha256=consumer.expected_envelope_mac_sha256,
    )
    tampered_result = resolve_authenticated_http_cross_asset(
        _request((producer, tampered), (candidate,))
    )
    assert tampered_result.findings == (candidate,)
    assert tampered_result.ledger.incomplete_reasons == (
        HttpCrossAssetIncompleteReason.AUTHENTICATION_FAILED,
    )
    assert tampered_result.ledger.suppressed_candidate_count == 0
