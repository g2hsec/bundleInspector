"""Adversarial contract tests for the raw-free HTTP cross-asset authority v1 wire."""

from __future__ import annotations

import hashlib
import hmac
import json
from dataclasses import FrozenInstanceError, replace

import pytest

from bundleInspector.core.http_cross_asset_authority import (
    HTTP_AUTHORITY_SCHEMA_REVISION,
    MAX_HTTP_AUTHORITY_ENVELOPE_BYTES,
    MAX_HTTP_AUTHORITY_OUTPUT_UNITS,
    HttpAssetAuthorityEnvelopeV1,
    HttpAuthenticatedSpanV1,
    HttpAuthorityIncompleteReason,
    HttpAuthorityJoinKeyV1,
    HttpAuthorityStatus,
    HttpConsumerDisposition,
    HttpMethod,
    HttpModuleObservationV1,
    HttpRealmConflictReason,
    HttpRealmConflictV1,
    HttpRestConsumerClaimV1,
    HttpRestProducerFactV1,
    decode_http_asset_authority_envelope,
    derive_http_export_sha256,
    derive_http_module_sha256,
    derive_http_realm_sha256,
    derive_http_span_ref_sha256,
    derive_http_unknown_realm_sha256,
    encode_http_asset_authority_envelope,
    http_asset_authority_envelope_digest,
    http_asset_authority_envelope_mac,
)
from bundleInspector.mcp_server.contract.canonical import canonical_json_bytes

_SOURCE = "11" * 32
_OTHER_SOURCE = "22" * 32
_AUTHORITY_KEY = b"A" * 32
_OTHER_AUTHORITY_KEY = b"B" * 32
_MAX_IJSON_INTEGER = (1 << 53) - 1
_ENVELOPE_MAC_DOMAIN = b"bundleInspector/http-cross-asset-authority-v1/envelope-mac\x00"


def _span(start: int, end: int, *, source: str = _SOURCE) -> HttpAuthenticatedSpanV1:
    return HttpAuthenticatedSpanV1(
        source_file_sha256=source,
        source_start=start,
        source_end=end,
        span_ref_sha256=derive_http_span_ref_sha256(source, start, end),
    )


def _realm(raw: str = "webpack.runtime.main", *, key: bytes = _AUTHORITY_KEY) -> str:
    return derive_http_realm_sha256(raw, authority_binding_key=key)


def _module(raw: str = "417", *, key: bytes = _AUTHORITY_KEY) -> str:
    return derive_http_module_sha256(raw, authority_binding_key=key)


def _key(*, export: str = "request.get") -> HttpAuthorityJoinKeyV1:
    return HttpAuthorityJoinKeyV1(
        realm_sha256=_realm(),
        module_sha256=_module(),
        export_sha256=derive_http_export_sha256(
            export,
            authority_binding_key=_AUTHORITY_KEY,
        ),
    )


def _observation(
    *,
    realm_sha256: str | None = None,
    module_sha256: str | None = None,
    factory_span: HttpAuthenticatedSpanV1 | None = None,
) -> HttpModuleObservationV1:
    return HttpModuleObservationV1(
        realm_sha256=realm_sha256 or _realm(),
        module_sha256=module_sha256 or _module(),
        factory_span=factory_span or _span(0, 2),
    )


def _producer(*, key: HttpAuthorityJoinKeyV1 | None = None) -> HttpRestProducerFactV1:
    return HttpRestProducerFactV1(
        key=key or _key(),
        methods=(HttpMethod.GET, HttpMethod.POST),
        factory_span=_span(0, 2),
        proof_spans=(_span(2, 18),),
    )


def _claim(
    *,
    key: HttpAuthorityJoinKeyV1 | None = None,
    disposition: HttpConsumerDisposition = HttpConsumerDisposition.DIRECT_REQUEST_MEMBER,
) -> HttpRestConsumerClaimV1:
    return HttpRestConsumerClaimV1(
        key=key or _key(),
        method=HttpMethod.GET,
        occurrence=_span(24, 31),
        call_span=_span(20, 42),
        terminal_span=_span(32, 41),
        disposition=disposition,
    )


def _conflict(
    *,
    realm_sha256: str | None = None,
    conflict_span: HttpAuthenticatedSpanV1 | None = None,
    reason: HttpRealmConflictReason = HttpRealmConflictReason.REALM_MUTATION,
) -> HttpRealmConflictV1:
    return HttpRealmConflictV1(
        realm_sha256=realm_sha256 or _realm(),
        conflict_span=conflict_span or _span(50, 58),
        reason=reason,
    )


def _complete_envelope() -> HttpAssetAuthorityEnvelopeV1:
    # observation(2) + producer record/factory/proof(3) + consumer record/spans(4) = 9 units.
    return HttpAssetAuthorityEnvelopeV1(
        schema_revision=HTTP_AUTHORITY_SCHEMA_REVISION,
        source_file_sha256=_SOURCE,
        status=HttpAuthorityStatus.COMPLETE,
        relation_work=9,
        relation_work_limit=100,
        module_observations=(_observation(),),
        producer_facts=(_producer(),),
        consumer_claims=(_claim(),),
        realm_conflicts=(),
        incomplete_reasons=(),
    )


def _incomplete_envelope() -> HttpAssetAuthorityEnvelopeV1:
    return HttpAssetAuthorityEnvelopeV1(
        schema_revision=HTTP_AUTHORITY_SCHEMA_REVISION,
        source_file_sha256=_SOURCE,
        status=HttpAuthorityStatus.INCOMPLETE,
        relation_work=0,
        relation_work_limit=100,
        module_observations=(),
        producer_facts=(),
        consumer_claims=(),
        realm_conflicts=(),
        incomplete_reasons=(HttpAuthorityIncompleteReason.PARTIAL_AUTHORITY,),
    )


def _wire_object() -> dict[str, object]:
    return json.loads(encode_http_asset_authority_envelope(_complete_envelope()))


def _wire_mac(encoded: bytes, key: bytes = _AUTHORITY_KEY) -> str:
    framed = _ENVELOPE_MAC_DOMAIN + len(encoded).to_bytes(8, "big") + encoded
    return hmac.new(key, framed, hashlib.sha256).hexdigest()


def _decode_wire(
    encoded: bytes,
    *,
    source: str = _SOURCE,
    key: bytes = _AUTHORITY_KEY,
    expected_mac: str | None = None,
) -> HttpAssetAuthorityEnvelopeV1:
    return decode_http_asset_authority_envelope(
        encoded,
        expected_source_file_sha256=source,
        authority_binding_key=key,
        expected_envelope_mac_sha256=expected_mac or _wire_mac(encoded, key),
    )


def test_frozen_slots_raw_free_round_trip_and_golden_digests() -> None:
    envelope = _complete_envelope()
    encoded = encode_http_asset_authority_envelope(envelope)

    assert _decode_wire(encoded) == envelope
    assert (
        http_asset_authority_envelope_digest(envelope)
        == "91f6de16564041a9d3eb0370f1e59783052b0bd85163034121a0481785c34d1c"
    )
    assert (
        http_asset_authority_envelope_mac(
            envelope,
            authority_binding_key=_AUTHORITY_KEY,
        )
        == "7a9946a2de39561fa4f8745620246c220f473866ff4baded328c1cc4a1a072ee"
    )
    assert not hasattr(envelope, "__dict__")
    assert not hasattr(envelope.module_observations[0], "__dict__")
    assert not hasattr(envelope.producer_facts[0], "__dict__")
    assert b"webpack.runtime.main" not in encoded
    assert b"request.get" not in encoded
    assert b"source_set" not in encoded
    with pytest.raises(FrozenInstanceError):
        envelope.relation_work = 10  # type: ignore[misc]


def test_keyed_hmac_identifiers_are_domain_separated_stable_and_cross_key_unlinkable() -> None:
    same_key = {
        derive_http_realm_sha256("1", authority_binding_key=_AUTHORITY_KEY),
        derive_http_module_sha256("1", authority_binding_key=_AUTHORITY_KEY),
        derive_http_export_sha256("1", authority_binding_key=_AUTHORITY_KEY),
        derive_http_unknown_realm_sha256(_AUTHORITY_KEY),
    }
    assert len(same_key) == 4
    realm_a = derive_http_realm_sha256("1", authority_binding_key=_AUTHORITY_KEY)
    realm_b = derive_http_realm_sha256("1", authority_binding_key=_OTHER_AUTHORITY_KEY)
    assert realm_a == derive_http_realm_sha256("1", authority_binding_key=_AUTHORITY_KEY)
    assert realm_a != realm_b
    assert realm_a != hashlib.sha256(b"1").hexdigest()
    assert derive_http_unknown_realm_sha256(_AUTHORITY_KEY) != derive_http_unknown_realm_sha256(
        _OTHER_AUTHORITY_KEY
    )


@pytest.mark.parametrize("bad_key", [b"", b"A" * 31, b"A" * 33, bytearray(b"A" * 32)])
def test_authority_binding_key_must_be_exact_bytes32(bad_key: object) -> None:
    with pytest.raises((TypeError, ValueError)):
        derive_http_realm_sha256(
            "realm",
            authority_binding_key=bad_key,  # type: ignore[arg-type]
        )


def test_span_ref_is_recomputed_and_well_formed_but_incorrect_value_is_rejected() -> None:
    with pytest.raises(ValueError, match="span_ref_mismatch"):
        replace(_span(1, 2), span_ref_sha256="33" * 32)


@pytest.mark.parametrize("bad_integer", [True, False, -1, 1 << 53])
def test_relation_budget_rejects_bool_negative_and_non_ijson_integer(bad_integer: object) -> None:
    with pytest.raises((TypeError, ValueError)):
        replace(_complete_envelope(), relation_work=bad_integer)  # type: ignore[arg-type]


@pytest.mark.parametrize(
    ("start", "end"),
    [(True, 1), (0, False), (-1, 1), (0, 0), (2, 1), (0, _MAX_IJSON_INTEGER + 1)],
)
def test_authenticated_span_rejects_non_exact_or_invalid_ranges(
    start: object, end: object
) -> None:
    with pytest.raises((TypeError, ValueError)):
        derive_http_span_ref_sha256(
            _SOURCE,
            start,  # type: ignore[arg-type]
            end,  # type: ignore[arg-type]
        )


@pytest.mark.parametrize("bad_digest", ["a" * 63, "A" * 64, "g" * 64, b"a" * 64])
def test_all_digest_fields_require_exact_lowercase_hex64(bad_digest: object) -> None:
    with pytest.raises(ValueError):
        HttpAuthorityJoinKeyV1(
            realm_sha256=bad_digest,  # type: ignore[arg-type]
            module_sha256="22" * 32,
            export_sha256="33" * 32,
        )


def test_schema_hex_raw_and_expected_primitives_reject_str_subclasses() -> None:
    class StringSubclass(str):
        pass

    with pytest.raises(TypeError):
        derive_http_module_sha256(
            StringSubclass("417"),
            authority_binding_key=_AUTHORITY_KEY,
        )
    with pytest.raises(ValueError):
        replace(
            _key(),
            realm_sha256=StringSubclass(_realm()),
        )
    with pytest.raises(ValueError):
        replace(
            _complete_envelope(),
            schema_revision=StringSubclass(HTTP_AUTHORITY_SCHEMA_REVISION),
        )
    encoded = encode_http_asset_authority_envelope(_complete_envelope())
    with pytest.raises(ValueError):
        _decode_wire(encoded, source=StringSubclass(_SOURCE))


def test_producer_collections_must_be_canonical_sorted_unique_tuples() -> None:
    with pytest.raises(TypeError):
        replace(_producer(), methods=[HttpMethod.GET])  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        replace(_producer(), methods=(HttpMethod.POST, HttpMethod.GET))
    with pytest.raises(ValueError):
        replace(_producer(), methods=(HttpMethod.GET, HttpMethod.GET))
    with pytest.raises(ValueError):
        replace(_producer(), proof_spans=(_span(4, 5), _span(2, 3)))
    with pytest.raises(ValueError):
        replace(_complete_envelope(), producer_facts=(_producer(), _producer()))


def _observation_key(observation: HttpModuleObservationV1) -> tuple[object, ...]:
    span = observation.factory_span
    return (
        observation.realm_sha256,
        observation.module_sha256,
        span.source_file_sha256,
        span.source_start,
        span.source_end,
        span.span_ref_sha256,
    )


def test_module_observation_order_duplicate_and_identity_collisions_fail_closed() -> None:
    other = _observation(
        module_sha256=_module("418"),
        factory_span=_span(60, 62),
    )
    canonical = tuple(sorted((_observation(), other), key=_observation_key))
    with pytest.raises(ValueError, match="sorted_unique"):
        replace(
            _complete_envelope(),
            relation_work=20,
            module_observations=canonical[::-1],
        )
    with pytest.raises(ValueError, match="sorted_unique"):
        replace(
            _complete_envelope(),
            relation_work=20,
            module_observations=(_observation(), _observation()),
        )

    same_module_other_factory = _observation(factory_span=_span(60, 62))
    with pytest.raises(ValueError, match="module_observation"):
        replace(
            _complete_envelope(),
            relation_work=20,
            module_observations=(_observation(), same_module_other_factory),
        )

    same_factory_other_module = _observation(module_sha256=_module("418"))
    factory_collision = tuple(
        sorted((_observation(), same_factory_other_module), key=_observation_key)
    )
    with pytest.raises(ValueError, match="factory_module_observation"):
        replace(
            _complete_envelope(),
            relation_work=20,
            module_observations=factory_collision,
        )


def test_producer_requires_exact_matching_module_observation_factory_span() -> None:
    with pytest.raises(ValueError, match="missing_module_observation"):
        replace(
            _complete_envelope(),
            relation_work=7,
            module_observations=(),
        )
    mismatched_producer = replace(_producer(), factory_span=_span(60, 62))
    with pytest.raises(ValueError, match="factory_observation_mismatch"):
        replace(_complete_envelope(), producer_facts=(mismatched_producer,))


def _conflict_key(conflict: HttpRealmConflictV1) -> tuple[object, ...]:
    span = conflict.conflict_span
    return (
        conflict.realm_sha256,
        span.source_file_sha256,
        span.source_start,
        span.source_end,
        span.span_ref_sha256,
        conflict.reason.value,
    )


def test_realm_conflicts_are_closed_canonical_and_allowed_in_complete_envelope() -> None:
    assert tuple(reason.value for reason in HttpRealmConflictReason) == (
        "realm_mutation",
        "runtime_payload",
        "ambiguous_registry",
        "module_collision",
    )
    unknown = _conflict(
        realm_sha256=derive_http_unknown_realm_sha256(_AUTHORITY_KEY),
        reason=HttpRealmConflictReason.RUNTIME_PAYLOAD,
    )
    complete_with_conflict = replace(
        _complete_envelope(),
        relation_work=11,
        realm_conflicts=(unknown,),
    )
    encoded = encode_http_asset_authority_envelope(complete_with_conflict)
    assert _decode_wire(encoded) == complete_with_conflict

    other = _conflict(conflict_span=_span(60, 62), reason=HttpRealmConflictReason.MODULE_COLLISION)
    canonical = tuple(sorted((_conflict(), other), key=_conflict_key))
    with pytest.raises(ValueError, match="sorted_unique"):
        replace(
            _complete_envelope(),
            relation_work=20,
            realm_conflicts=canonical[::-1],
        )
    with pytest.raises(ValueError, match="sorted_unique"):
        replace(
            _complete_envelope(),
            relation_work=20,
            realm_conflicts=(_conflict(), _conflict()),
        )

    same_span_different_reason = tuple(
        sorted(
            (
                _conflict(reason=HttpRealmConflictReason.AMBIGUOUS_REGISTRY),
                _conflict(reason=HttpRealmConflictReason.MODULE_COLLISION),
            ),
            key=_conflict_key,
        )
    )
    with pytest.raises(ValueError, match="duplicate_realm_conflict"):
        replace(
            _complete_envelope(),
            relation_work=20,
            realm_conflicts=same_span_different_reason,
        )


def test_conflicting_duplicate_producer_key_and_claim_occurrence_fail_closed() -> None:
    key = _key()
    producer_a = _producer(key=key)
    producer_b = HttpRestProducerFactV1(
        key=key,
        methods=(HttpMethod.PUT,),
        factory_span=_span(0, 2),
        proof_spans=(_span(45, 50),),
    )
    with pytest.raises(ValueError, match="producer_key"):
        replace(
            _complete_envelope(),
            relation_work=20,
            producer_facts=(producer_a, producer_b),
        )

    claim_a = _claim(disposition=HttpConsumerDisposition.CALLBACK_ESCAPE)
    claim_b = _claim(disposition=HttpConsumerDisposition.DIRECT_REQUEST_MEMBER)
    with pytest.raises(ValueError, match="consumer_claim"):
        replace(
            _complete_envelope(),
            relation_work=20,
            consumer_claims=(claim_a, claim_b),
        )


def test_incomplete_envelope_atomically_discards_all_four_output_tuples() -> None:
    incomplete = _incomplete_envelope()
    assert _decode_wire(encode_http_asset_authority_envelope(incomplete)) == incomplete
    mutations = (
        {"module_observations": (_observation(),)},
        {"producer_facts": (_producer(),)},
        {"consumer_claims": (_claim(),)},
        {"realm_conflicts": (_conflict(),)},
    )
    for mutation in mutations:
        with pytest.raises(ValueError, match="discard_all_output"):
            replace(
                incomplete,
                relation_work=20,
                **mutation,  # type: ignore[arg-type]
            )
    with pytest.raises(ValueError, match="requires_reason"):
        replace(incomplete, incomplete_reasons=())
    with pytest.raises(ValueError, match="cannot_have"):
        replace(
            _complete_envelope(),
            incomplete_reasons=(HttpAuthorityIncompleteReason.CONFLICT,),
        )


def test_nonempty_output_requires_work_and_total_output_units_are_capped() -> None:
    with pytest.raises(ValueError, match="below_bounded_output_units"):
        replace(_complete_envelope(), relation_work=0)
    with pytest.raises(ValueError, match="below_bounded_output_units"):
        replace(_complete_envelope(), relation_work=8)

    repeated_observations = (_observation(),) * (MAX_HTTP_AUTHORITY_OUTPUT_UNITS + 1)
    with pytest.raises(ValueError, match="output_units_exceed_cap"):
        HttpAssetAuthorityEnvelopeV1(
            schema_revision=HTTP_AUTHORITY_SCHEMA_REVISION,
            source_file_sha256=_SOURCE,
            status=HttpAuthorityStatus.COMPLETE,
            relation_work=_MAX_IJSON_INTEGER,
            relation_work_limit=_MAX_IJSON_INTEGER,
            module_observations=repeated_observations,
            producer_facts=(),
            consumer_claims=(),
            realm_conflicts=(),
            incomplete_reasons=(),
        )

    with pytest.raises(ValueError, match="proof_spans_exceed_output_cap"):
        replace(
            _producer(),
            proof_spans=(_span(2, 18),) * (MAX_HTTP_AUTHORITY_OUTPUT_UNITS + 1),
        )


def test_encode_preflights_cardinality_before_output_materialization() -> None:
    envelope = _incomplete_envelope()
    object.__setattr__(
        envelope,
        "module_observations",
        (_observation(),) * (MAX_HTTP_AUTHORITY_OUTPUT_UNITS + 1),
    )
    with pytest.raises(ValueError, match="output_units_exceed_cap"):
        encode_http_asset_authority_envelope(envelope)


@pytest.mark.parametrize("mutation", ["extra", "missing", "raw_nested"])
def test_decoder_rejects_extra_missing_and_raw_field_injection(mutation: str) -> None:
    payload = _wire_object()
    if mutation == "extra":
        payload["authority"] = "unexpected"
    elif mutation == "missing":
        del payload["module_observations"]
    else:
        producers = payload["producer_facts"]
        assert isinstance(producers, list)
        producer = producers[0]
        assert isinstance(producer, dict)
        producer["raw_url"] = "https://user:secret@example.test/private"

    with pytest.raises(ValueError):
        _decode_wire(canonical_json_bytes(payload))


def test_decoder_rejects_duplicate_json_members_float_bool_and_unknown_enum() -> None:
    encoded = encode_http_asset_authority_envelope(_complete_envelope())
    duplicate = b'{"status":"complete",' + encoded[1:]
    with pytest.raises(ValueError):
        _decode_wire(duplicate)

    for field, value in (
        ("relation_work", 9.0),
        ("relation_work", True),
        ("status", "COMPLETE"),
    ):
        payload = _wire_object()
        payload[field] = value
        mutated = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
        with pytest.raises((TypeError, ValueError)):
            _decode_wire(mutated)


def test_decoder_rejects_noncanonical_object_and_array_order() -> None:
    payload = _wire_object()
    status = payload.pop("status")
    noncanonical_object = json.dumps(
        {"status": status, **payload},
        ensure_ascii=False,
        separators=(",", ":"),
    ).encode()
    with pytest.raises(ValueError, match="noncanonical"):
        _decode_wire(noncanonical_object)

    payload = _wire_object()
    producers = payload["producer_facts"]
    assert isinstance(producers, list)
    producer = producers[0]
    assert isinstance(producer, dict)
    producer["methods"] = ["POST", "GET"]
    with pytest.raises(ValueError, match="sorted_unique"):
        _decode_wire(canonical_json_bytes(payload))


@pytest.mark.parametrize(
    "encoded",
    [b"\xff", b"{}\n", b" " * (MAX_HTTP_AUTHORITY_ENVELOPE_BYTES + 1)],
    ids=("invalid-utf8", "trailing-whitespace", "oversize"),
)
def test_decoder_rejects_invalid_utf8_trailing_whitespace_and_oversize(encoded: bytes) -> None:
    with pytest.raises(ValueError):
        _decode_wire(encoded)


def test_decoder_requires_trusted_mac_exact_key_and_expected_source_binding() -> None:
    envelope = _complete_envelope()
    encoded = encode_http_asset_authority_envelope(envelope)
    trusted_mac = http_asset_authority_envelope_mac(
        envelope,
        authority_binding_key=_AUTHORITY_KEY,
    )
    assert _decode_wire(encoded, expected_mac=trusted_mac) == envelope
    with pytest.raises(ValueError, match="mac_mismatch"):
        _decode_wire(encoded, key=_OTHER_AUTHORITY_KEY, expected_mac=trusted_mac)
    with pytest.raises(ValueError, match="mac_mismatch"):
        _decode_wire(encoded, expected_mac="00" * 32)
    with pytest.raises(ValueError, match="lowercase_hex64"):
        _decode_wire(encoded, expected_mac=trusted_mac.upper())
    with pytest.raises(ValueError, match="source_file_digest_mismatch"):
        _decode_wire(encoded, source=_OTHER_SOURCE)
    with pytest.raises(TypeError, match="exact_bytes"):
        decode_http_asset_authority_envelope(
            encoded,
            expected_source_file_sha256=_SOURCE,
            authority_binding_key=bytearray(_AUTHORITY_KEY),  # type: ignore[arg-type]
            expected_envelope_mac_sha256=trusted_mac,
        )

    assert http_asset_authority_envelope_digest(envelope) == http_asset_authority_envelope_digest(
        envelope
    )
    assert trusted_mac != http_asset_authority_envelope_mac(
        envelope,
        authority_binding_key=_OTHER_AUTHORITY_KEY,
    )


def test_envelope_rejects_cross_source_spans() -> None:
    with pytest.raises(ValueError, match="span_source_mismatch"):
        replace(
            _complete_envelope(),
            producer_facts=(
                replace(
                    _producer(),
                    proof_spans=(_span(2, 18, source=_OTHER_SOURCE),),
                ),
            ),
        )
