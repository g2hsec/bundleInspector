"""Raw-free HTTP cross-asset authority DTOs and canonical wire codec.

Phase one intentionally carries only keyed identifiers, authenticated source spans, closed enums,
and bounded work counters. Raw realms, module identifiers, export names, URLs, paths, and source
text are accepted only by keyed digest helpers and can never enter the serialized envelope.

Canonical bytes and their unkeyed content digest do not invent semantic provenance. The phase-two
checkpoint must authenticate the binding key and expected envelope MAC before an envelope can be
treated as authority; callers must not compute the "expected" MAC from untrusted input in place.
"""

from __future__ import annotations

import hashlib
import hmac
from collections.abc import Callable
from dataclasses import dataclass
from enum import Enum
from typing import Final, Literal, cast

from bundleInspector.mcp_server.contract.canonical import (
    canonical_json_bytes,
    parse_strict_json,
)

HTTP_AUTHORITY_SCHEMA_REVISION: Final[Literal["http-cross-asset-authority-v1"]] = (
    "http-cross-asset-authority-v1"
)
MAX_HTTP_AUTHORITY_ENVELOPE_BYTES: Final = 1024 * 1024
MAX_HTTP_AUTHORITY_OUTPUT_UNITS: Final = 4096

_MAX_IJSON_INTEGER: Final = (1 << 53) - 1
_HEX_DIGITS: Final = frozenset("0123456789abcdef")

_REALM_DIGEST_DOMAIN: Final = b"bundleInspector/http-cross-asset-authority-v1/realm\x00"
_UNKNOWN_REALM_DIGEST_DOMAIN: Final = (
    b"bundleInspector/http-cross-asset-authority-v1/unknown-realm\x00"
)
_MODULE_DIGEST_DOMAIN: Final = b"bundleInspector/http-cross-asset-authority-v1/module\x00"
_EXPORT_DIGEST_DOMAIN: Final = b"bundleInspector/http-cross-asset-authority-v1/export\x00"
_SPAN_REF_DIGEST_DOMAIN: Final = b"bundleInspector/http-cross-asset-authority-v1/span-ref\x00"
_ENVELOPE_DIGEST_DOMAIN: Final = b"bundleInspector/http-cross-asset-authority-v1/envelope\x00"
_ENVELOPE_MAC_DOMAIN: Final = b"bundleInspector/http-cross-asset-authority-v1/envelope-mac\x00"


class HttpAuthorityStatus(str, Enum):
    COMPLETE = "complete"
    INCOMPLETE = "incomplete"


class HttpMethod(str, Enum):
    GET = "GET"
    POST = "POST"
    PUT = "PUT"


class HttpConsumerDisposition(str, Enum):
    DIRECT_REQUEST_MEMBER = "direct_request_member"
    EXTERNAL_EXECUTOR_ARG0 = "external_executor_arg0"
    COOKIE_ESCAPE = "cookie_escape"
    CALLBACK_ESCAPE = "callback_escape"
    UNPROVEN_ESCAPE = "unproven_escape"


class HttpAuthorityIncompleteReason(str, Enum):
    SOURCE_AUTHORITY_REJECTED = "source_authority_rejected"
    PARTIAL_AUTHORITY = "partial_authority"
    RELATION_WORK_CAP = "relation_work_cap"
    OUTPUT_CAP = "output_cap"
    CONFLICT = "conflict"


class HttpRealmConflictReason(str, Enum):
    REALM_MUTATION = "realm_mutation"
    RUNTIME_PAYLOAD = "runtime_payload"
    AMBIGUOUS_REGISTRY = "ambiguous_registry"
    MODULE_COLLISION = "module_collision"


def _validate_hex64(value: object, field_name: str) -> None:
    if (
        type(value) is not str
        or len(value) != 64
        or any(character not in _HEX_DIGITS for character in value)
    ):
        raise ValueError(f"{field_name}_must_be_lowercase_hex64")


def _validate_ijson_int(value: object, field_name: str) -> None:
    if type(value) is not int:
        raise TypeError(f"{field_name}_must_be_exact_integer")
    if not 0 <= value <= _MAX_IJSON_INTEGER:
        raise ValueError(f"{field_name}_out_of_ijson_range")


def _digest_material(domain: bytes, material: bytes) -> str:
    framed = domain + len(material).to_bytes(8, "big") + material
    return hashlib.sha256(framed).hexdigest()


def _validate_authority_binding_key(authority_binding_key: object) -> None:
    if type(authority_binding_key) is not bytes:
        raise TypeError("authority_binding_key_must_be_exact_bytes")
    if len(authority_binding_key) != 32:
        raise ValueError("authority_binding_key_must_be_exact_32_bytes")


def _hmac_material(domain: bytes, material: bytes, authority_binding_key: bytes) -> str:
    _validate_authority_binding_key(authority_binding_key)
    framed = domain + len(material).to_bytes(8, "big") + material
    return hmac.new(authority_binding_key, framed, hashlib.sha256).hexdigest()


def _raw_string_digest(
    domain: bytes,
    raw_value: str,
    field_name: str,
    authority_binding_key: bytes,
) -> str:
    if type(raw_value) is not str:
        raise TypeError(f"{field_name}_must_be_string")
    try:
        material = raw_value.encode("utf-8", errors="strict")
    except UnicodeEncodeError as exc:
        raise ValueError(f"{field_name}_must_be_unicode_scalar_text") from exc
    return _hmac_material(domain, material, authority_binding_key)


def derive_http_realm_sha256(raw_realm: str, *, authority_binding_key: bytes) -> str:
    """Derive a key-bound opaque realm identifier without retaining the low-entropy raw value."""

    return _raw_string_digest(
        _REALM_DIGEST_DOMAIN,
        raw_realm,
        "raw_realm",
        authority_binding_key,
    )


def derive_http_unknown_realm_sha256(authority_binding_key: bytes) -> str:
    """Return the key-bound sentinel for conflicts with no attributable lexical realm."""

    return _hmac_material(_UNKNOWN_REALM_DIGEST_DOMAIN, b"", authority_binding_key)


def derive_http_module_sha256(raw_module: str, *, authority_binding_key: bytes) -> str:
    """Derive a key-bound module identifier without retaining a module key or path."""

    return _raw_string_digest(
        _MODULE_DIGEST_DOMAIN,
        raw_module,
        "raw_module",
        authority_binding_key,
    )


def derive_http_export_sha256(raw_export: str, *, authority_binding_key: bytes) -> str:
    """Derive a key-bound export identifier without retaining the raw export name."""

    return _raw_string_digest(
        _EXPORT_DIGEST_DOMAIN,
        raw_export,
        "raw_export",
        authority_binding_key,
    )


def derive_http_span_ref_sha256(
    source_file_sha256: str,
    source_start: int,
    source_end: int,
) -> str:
    """Derive an opaque span reference from an authenticated source digest and exact offsets."""

    _validate_hex64(source_file_sha256, "source_file_sha256")
    _validate_ijson_int(source_start, "source_start")
    _validate_ijson_int(source_end, "source_end")
    if source_start >= source_end:
        raise ValueError("source_span_must_be_nonempty")
    material = (
        bytes.fromhex(source_file_sha256)
        + source_start.to_bytes(8, "big")
        + source_end.to_bytes(8, "big")
    )
    return _digest_material(_SPAN_REF_DIGEST_DOMAIN, material)


@dataclass(frozen=True, slots=True)
class HttpAuthorityJoinKeyV1:
    realm_sha256: str
    module_sha256: str
    export_sha256: str

    def __post_init__(self) -> None:
        _validate_hex64(self.realm_sha256, "realm_sha256")
        _validate_hex64(self.module_sha256, "module_sha256")
        _validate_hex64(self.export_sha256, "export_sha256")


@dataclass(frozen=True, slots=True)
class HttpAuthenticatedSpanV1:
    source_file_sha256: str
    source_start: int
    source_end: int
    span_ref_sha256: str

    def __post_init__(self) -> None:
        _validate_hex64(self.source_file_sha256, "source_file_sha256")
        _validate_ijson_int(self.source_start, "source_start")
        _validate_ijson_int(self.source_end, "source_end")
        if self.source_start >= self.source_end:
            raise ValueError("authenticated_span_must_be_nonempty")
        _validate_hex64(self.span_ref_sha256, "span_ref_sha256")
        expected = derive_http_span_ref_sha256(
            self.source_file_sha256,
            self.source_start,
            self.source_end,
        )
        if not hmac.compare_digest(self.span_ref_sha256, expected):
            raise ValueError("authenticated_span_ref_mismatch")


def _join_key_sort_key(key: HttpAuthorityJoinKeyV1) -> tuple[str, str, str]:
    return (key.realm_sha256, key.module_sha256, key.export_sha256)


def _span_sort_key(span: HttpAuthenticatedSpanV1) -> tuple[str, int, int, str]:
    return (
        span.source_file_sha256,
        span.source_start,
        span.source_end,
        span.span_ref_sha256,
    )


def _validate_canonical_tuple(
    values: object,
    *,
    item_type: type[object],
    sort_key: Callable[[object], object],
    field_name: str,
) -> None:
    if type(values) is not tuple:
        raise TypeError(f"{field_name}_must_be_tuple")
    typed_values = cast(tuple[object, ...], values)
    if any(type(value) is not item_type for value in typed_values):
        raise TypeError(f"{field_name}_must_contain_exact_type")
    canonical = tuple(sorted(typed_values, key=sort_key))
    if typed_values != canonical or len(set(typed_values)) != len(typed_values):
        raise ValueError(f"{field_name}_must_be_sorted_unique")


@dataclass(frozen=True, slots=True)
class HttpModuleObservationV1:
    realm_sha256: str
    module_sha256: str
    factory_span: HttpAuthenticatedSpanV1

    def __post_init__(self) -> None:
        _validate_hex64(self.realm_sha256, "observation_realm_sha256")
        _validate_hex64(self.module_sha256, "observation_module_sha256")
        if type(self.factory_span) is not HttpAuthenticatedSpanV1:
            raise TypeError("observation_factory_span_must_be_authenticated_span")


@dataclass(frozen=True, slots=True)
class HttpRealmConflictV1:
    realm_sha256: str
    conflict_span: HttpAuthenticatedSpanV1
    reason: HttpRealmConflictReason

    def __post_init__(self) -> None:
        _validate_hex64(self.realm_sha256, "conflict_realm_sha256")
        if type(self.conflict_span) is not HttpAuthenticatedSpanV1:
            raise TypeError("realm_conflict_span_must_be_authenticated_span")
        if type(self.reason) is not HttpRealmConflictReason:
            raise TypeError("realm_conflict_reason_must_be_closed_enum")


@dataclass(frozen=True, slots=True)
class HttpRestProducerFactV1:
    key: HttpAuthorityJoinKeyV1
    methods: tuple[HttpMethod, ...]
    factory_span: HttpAuthenticatedSpanV1
    proof_spans: tuple[HttpAuthenticatedSpanV1, ...]

    def __post_init__(self) -> None:
        if type(self.key) is not HttpAuthorityJoinKeyV1:
            raise TypeError("producer_key_must_be_http_authority_join_key_v1")
        _validate_canonical_tuple(
            self.methods,
            item_type=HttpMethod,
            sort_key=lambda method: cast(HttpMethod, method).value,
            field_name="producer_methods",
        )
        if not self.methods:
            raise ValueError("producer_methods_must_be_nonempty")
        if type(self.factory_span) is not HttpAuthenticatedSpanV1:
            raise TypeError("producer_factory_span_must_be_authenticated_span")
        if type(self.proof_spans) is tuple and len(self.proof_spans) > MAX_HTTP_AUTHORITY_OUTPUT_UNITS:
            raise ValueError("producer_proof_spans_exceed_output_cap")
        _validate_canonical_tuple(
            self.proof_spans,
            item_type=HttpAuthenticatedSpanV1,
            sort_key=lambda span: _span_sort_key(cast(HttpAuthenticatedSpanV1, span)),
            field_name="producer_proof_spans",
        )
        if not self.proof_spans:
            raise ValueError("producer_proof_spans_must_be_nonempty")


@dataclass(frozen=True, slots=True)
class HttpRestConsumerClaimV1:
    key: HttpAuthorityJoinKeyV1
    method: HttpMethod
    occurrence: HttpAuthenticatedSpanV1
    call_span: HttpAuthenticatedSpanV1
    terminal_span: HttpAuthenticatedSpanV1
    disposition: HttpConsumerDisposition

    def __post_init__(self) -> None:
        if type(self.key) is not HttpAuthorityJoinKeyV1:
            raise TypeError("consumer_key_must_be_http_authority_join_key_v1")
        if type(self.method) is not HttpMethod:
            raise TypeError("consumer_method_must_be_http_method")
        for field_name, span in (
            ("occurrence", self.occurrence),
            ("call_span", self.call_span),
            ("terminal_span", self.terminal_span),
        ):
            if type(span) is not HttpAuthenticatedSpanV1:
                raise TypeError(f"consumer_{field_name}_must_be_authenticated_span")
        if type(self.disposition) is not HttpConsumerDisposition:
            raise TypeError("consumer_disposition_must_be_closed_enum")


def _producer_sort_key(fact: HttpRestProducerFactV1) -> tuple[str, str, str]:
    return _join_key_sort_key(fact.key)


def _observation_sort_key(observation: HttpModuleObservationV1) -> tuple[object, ...]:
    return (
        observation.realm_sha256,
        observation.module_sha256,
        *_span_sort_key(observation.factory_span),
    )


def _conflict_sort_key(conflict: HttpRealmConflictV1) -> tuple[object, ...]:
    return (
        conflict.realm_sha256,
        *_span_sort_key(conflict.conflict_span),
        conflict.reason.value,
    )


def _consumer_sort_key(
    claim: HttpRestConsumerClaimV1,
) -> tuple[object, ...]:
    return (
        *_join_key_sort_key(claim.key),
        claim.method.value,
        *_span_sort_key(claim.occurrence),
        *_span_sort_key(claim.call_span),
        *_span_sort_key(claim.terminal_span),
        claim.disposition.value,
    )


def _bounded_output_units(
    module_observations: object,
    producer_facts: object,
    consumer_claims: object,
    realm_conflicts: object,
) -> int:
    typed_outputs = (
        ("module_observations", module_observations, HttpModuleObservationV1),
        ("producer_facts", producer_facts, HttpRestProducerFactV1),
        ("consumer_claims", consumer_claims, HttpRestConsumerClaimV1),
        ("realm_conflicts", realm_conflicts, HttpRealmConflictV1),
    )
    for field_name, values, _ in typed_outputs:
        if type(values) is not tuple:
            raise TypeError(f"{field_name}_must_be_tuple")

    output_count = sum(len(cast(tuple[object, ...], values)) for _, values, _ in typed_outputs)
    if output_count > MAX_HTTP_AUTHORITY_OUTPUT_UNITS:
        raise ValueError("http_authority_output_units_exceed_cap")

    for field_name, values, item_type in typed_outputs:
        if any(type(value) is not item_type for value in cast(tuple[object, ...], values)):
            raise TypeError(f"{field_name}_must_contain_exact_type")

    proof_span_count = len(cast(tuple[HttpModuleObservationV1, ...], module_observations))
    proof_span_count += 3 * len(cast(tuple[HttpRestConsumerClaimV1, ...], consumer_claims))
    proof_span_count += len(cast(tuple[HttpRealmConflictV1, ...], realm_conflicts))
    for fact in cast(tuple[HttpRestProducerFactV1, ...], producer_facts):
        if type(fact.proof_spans) is not tuple:
            raise TypeError("producer_proof_spans_must_be_tuple")
        proof_span_count += 1 + len(fact.proof_spans)
        if output_count + proof_span_count > MAX_HTTP_AUTHORITY_OUTPUT_UNITS:
            raise ValueError("http_authority_output_units_exceed_cap")

    bounded_units = output_count + proof_span_count
    if bounded_units > MAX_HTTP_AUTHORITY_OUTPUT_UNITS:
        raise ValueError("http_authority_output_units_exceed_cap")
    return bounded_units


@dataclass(frozen=True, slots=True)
class HttpAssetAuthorityEnvelopeV1:
    schema_revision: Literal["http-cross-asset-authority-v1"]
    source_file_sha256: str
    status: HttpAuthorityStatus
    relation_work: int
    relation_work_limit: int
    module_observations: tuple[HttpModuleObservationV1, ...]
    producer_facts: tuple[HttpRestProducerFactV1, ...]
    consumer_claims: tuple[HttpRestConsumerClaimV1, ...]
    realm_conflicts: tuple[HttpRealmConflictV1, ...]
    incomplete_reasons: tuple[HttpAuthorityIncompleteReason, ...]

    def __post_init__(self) -> None:
        if (
            type(self.schema_revision) is not str
            or self.schema_revision != HTTP_AUTHORITY_SCHEMA_REVISION
        ):
            raise ValueError("unsupported_http_authority_schema_revision")
        _validate_hex64(self.source_file_sha256, "source_file_sha256")
        if type(self.status) is not HttpAuthorityStatus:
            raise TypeError("http_authority_status_must_be_closed_enum")
        _validate_ijson_int(self.relation_work, "relation_work")
        _validate_ijson_int(self.relation_work_limit, "relation_work_limit")
        if self.relation_work > self.relation_work_limit:
            raise ValueError("relation_work_exceeds_limit")
        bounded_units = _bounded_output_units(
            self.module_observations,
            self.producer_facts,
            self.consumer_claims,
            self.realm_conflicts,
        )
        if self.relation_work < bounded_units:
            raise ValueError("relation_work_below_bounded_output_units")
        _validate_canonical_tuple(
            self.module_observations,
            item_type=HttpModuleObservationV1,
            sort_key=lambda observation: _observation_sort_key(
                cast(HttpModuleObservationV1, observation)
            ),
            field_name="module_observations",
        )
        _validate_canonical_tuple(
            self.producer_facts,
            item_type=HttpRestProducerFactV1,
            sort_key=lambda fact: _producer_sort_key(cast(HttpRestProducerFactV1, fact)),
            field_name="producer_facts",
        )
        _validate_canonical_tuple(
            self.consumer_claims,
            item_type=HttpRestConsumerClaimV1,
            sort_key=lambda claim: _consumer_sort_key(cast(HttpRestConsumerClaimV1, claim)),
            field_name="consumer_claims",
        )
        _validate_canonical_tuple(
            self.realm_conflicts,
            item_type=HttpRealmConflictV1,
            sort_key=lambda conflict: _conflict_sort_key(cast(HttpRealmConflictV1, conflict)),
            field_name="realm_conflicts",
        )
        _validate_canonical_tuple(
            self.incomplete_reasons,
            item_type=HttpAuthorityIncompleteReason,
            sort_key=lambda reason: cast(HttpAuthorityIncompleteReason, reason).value,
            field_name="incomplete_reasons",
        )
        self._validate_atomic_status()
        self._validate_authority_graph()

    def _validate_atomic_status(self) -> None:
        if self.status is HttpAuthorityStatus.COMPLETE:
            if self.incomplete_reasons:
                raise ValueError("complete_authority_cannot_have_incomplete_reasons")
            return
        if (
            self.module_observations
            or self.producer_facts
            or self.consumer_claims
            or self.realm_conflicts
        ):
            raise ValueError("incomplete_authority_must_discard_all_output_tuples")
        if not self.incomplete_reasons:
            raise ValueError("incomplete_authority_requires_reason")

    def _validate_authority_graph(self) -> None:
        observations_by_module: dict[tuple[str, str], HttpModuleObservationV1] = {}
        modules_by_factory: dict[tuple[str, str], str] = {}
        producer_keys: set[HttpAuthorityJoinKeyV1] = set()
        occurrence_refs: set[str] = set()
        conflict_refs: set[str] = set()
        spans_by_ref: dict[str, HttpAuthenticatedSpanV1] = {}

        def record_span(span: HttpAuthenticatedSpanV1) -> None:
            if not hmac.compare_digest(span.source_file_sha256, self.source_file_sha256):
                raise ValueError("authority_span_source_mismatch")
            previous = spans_by_ref.get(span.span_ref_sha256)
            if previous is not None and previous != span:
                raise ValueError("conflicting_authenticated_span_ref")
            spans_by_ref[span.span_ref_sha256] = span

        for observation in self.module_observations:
            module_identity = (observation.realm_sha256, observation.module_sha256)
            previous_observation = observations_by_module.get(module_identity)
            if previous_observation is not None:
                raise ValueError("conflicting_module_observation")
            observations_by_module[module_identity] = observation
            factory_identity = (
                observation.realm_sha256,
                observation.factory_span.span_ref_sha256,
            )
            previous_module = modules_by_factory.get(factory_identity)
            if previous_module is not None and not hmac.compare_digest(
                previous_module, observation.module_sha256
            ):
                raise ValueError("conflicting_factory_module_observation")
            modules_by_factory[factory_identity] = observation.module_sha256
            record_span(observation.factory_span)

        for fact in self.producer_facts:
            if fact.key in producer_keys:
                raise ValueError("conflicting_duplicate_producer_key")
            producer_keys.add(fact.key)
            observation = observations_by_module.get(
                (fact.key.realm_sha256, fact.key.module_sha256)
            )
            if observation is None:
                raise ValueError("producer_missing_module_observation")
            if observation.factory_span != fact.factory_span:
                raise ValueError("producer_factory_observation_mismatch")
            record_span(fact.factory_span)
            for span in fact.proof_spans:
                record_span(span)

        for claim in self.consumer_claims:
            occurrence_ref = claim.occurrence.span_ref_sha256
            if occurrence_ref in occurrence_refs:
                raise ValueError("conflicting_duplicate_consumer_claim")
            occurrence_refs.add(occurrence_ref)
            record_span(claim.occurrence)
            record_span(claim.call_span)
            record_span(claim.terminal_span)

        for conflict in self.realm_conflicts:
            conflict_ref = conflict.conflict_span.span_ref_sha256
            if conflict_ref in conflict_refs:
                raise ValueError("conflicting_duplicate_realm_conflict")
            conflict_refs.add(conflict_ref)
            record_span(conflict.conflict_span)


def _join_key_payload(key: HttpAuthorityJoinKeyV1) -> dict[str, object]:
    return {
        "export_sha256": key.export_sha256,
        "module_sha256": key.module_sha256,
        "realm_sha256": key.realm_sha256,
    }


def _span_payload(span: HttpAuthenticatedSpanV1) -> dict[str, object]:
    return {
        "source_end": span.source_end,
        "source_file_sha256": span.source_file_sha256,
        "source_start": span.source_start,
        "span_ref_sha256": span.span_ref_sha256,
    }


def _producer_payload(fact: HttpRestProducerFactV1) -> dict[str, object]:
    return {
        "factory_span": _span_payload(fact.factory_span),
        "key": _join_key_payload(fact.key),
        "methods": [method.value for method in fact.methods],
        "proof_spans": [_span_payload(span) for span in fact.proof_spans],
    }


def _observation_payload(observation: HttpModuleObservationV1) -> dict[str, object]:
    return {
        "factory_span": _span_payload(observation.factory_span),
        "module_sha256": observation.module_sha256,
        "realm_sha256": observation.realm_sha256,
    }


def _conflict_payload(conflict: HttpRealmConflictV1) -> dict[str, object]:
    return {
        "conflict_span": _span_payload(conflict.conflict_span),
        "realm_sha256": conflict.realm_sha256,
        "reason": conflict.reason.value,
    }


def _consumer_payload(claim: HttpRestConsumerClaimV1) -> dict[str, object]:
    return {
        "call_span": _span_payload(claim.call_span),
        "disposition": claim.disposition.value,
        "key": _join_key_payload(claim.key),
        "method": claim.method.value,
        "occurrence": _span_payload(claim.occurrence),
        "terminal_span": _span_payload(claim.terminal_span),
    }


def _envelope_payload(envelope: HttpAssetAuthorityEnvelopeV1) -> dict[str, object]:
    return {
        "consumer_claims": [_consumer_payload(claim) for claim in envelope.consumer_claims],
        "incomplete_reasons": [reason.value for reason in envelope.incomplete_reasons],
        "module_observations": [
            _observation_payload(observation) for observation in envelope.module_observations
        ],
        "producer_facts": [_producer_payload(fact) for fact in envelope.producer_facts],
        "realm_conflicts": [
            _conflict_payload(conflict) for conflict in envelope.realm_conflicts
        ],
        "relation_work": envelope.relation_work,
        "relation_work_limit": envelope.relation_work_limit,
        "schema_revision": envelope.schema_revision,
        "source_file_sha256": envelope.source_file_sha256,
        "status": envelope.status.value,
    }


def _revalidate_envelope(envelope: HttpAssetAuthorityEnvelopeV1) -> None:
    for observation in envelope.module_observations:
        observation.factory_span.__post_init__()
        observation.__post_init__()
    for fact in envelope.producer_facts:
        fact.key.__post_init__()
        fact.factory_span.__post_init__()
        for span in fact.proof_spans:
            span.__post_init__()
        fact.__post_init__()
    for claim in envelope.consumer_claims:
        claim.key.__post_init__()
        claim.occurrence.__post_init__()
        claim.call_span.__post_init__()
        claim.terminal_span.__post_init__()
        claim.__post_init__()
    for conflict in envelope.realm_conflicts:
        conflict.conflict_span.__post_init__()
        conflict.__post_init__()
    envelope.__post_init__()


def encode_http_asset_authority_envelope(envelope: HttpAssetAuthorityEnvelopeV1) -> bytes:
    """Encode bounded canonical I-JSON bytes; this operation does not establish provenance."""

    if type(envelope) is not HttpAssetAuthorityEnvelopeV1:
        raise TypeError("envelope_must_be_http_asset_authority_envelope_v1")
    _bounded_output_units(
        envelope.module_observations,
        envelope.producer_facts,
        envelope.consumer_claims,
        envelope.realm_conflicts,
    )
    _revalidate_envelope(envelope)
    encoded = canonical_json_bytes(_envelope_payload(envelope))
    if len(encoded) > MAX_HTTP_AUTHORITY_ENVELOPE_BYTES:
        raise ValueError("http_authority_envelope_exceeds_wire_limit")
    return encoded


def _exact_object(value: object, keys: frozenset[str], field_name: str) -> dict[str, object]:
    if type(value) is not dict:
        raise ValueError(f"{field_name}_must_be_object")
    result = cast(dict[str, object], value)
    if frozenset(result) != keys:
        raise ValueError(f"{field_name}_members_must_be_exact")
    return result


def _exact_array(value: object, field_name: str) -> list[object]:
    if type(value) is not list:
        raise ValueError(f"{field_name}_must_be_array")
    return cast(list[object], value)


def _closed_enum(value: object, enum_type: type[Enum], field_name: str) -> Enum:
    if type(value) is not str:
        raise ValueError(f"{field_name}_must_be_closed_enum_string")
    try:
        return enum_type(value)
    except ValueError as exc:
        raise ValueError(f"{field_name}_is_not_a_supported_enum_value") from exc


def _decode_join_key(value: object) -> HttpAuthorityJoinKeyV1:
    payload = _exact_object(
        value,
        frozenset(("realm_sha256", "module_sha256", "export_sha256")),
        "join_key",
    )
    return HttpAuthorityJoinKeyV1(
        realm_sha256=cast(str, payload["realm_sha256"]),
        module_sha256=cast(str, payload["module_sha256"]),
        export_sha256=cast(str, payload["export_sha256"]),
    )


def _decode_span(value: object) -> HttpAuthenticatedSpanV1:
    payload = _exact_object(
        value,
        frozenset(("source_file_sha256", "source_start", "source_end", "span_ref_sha256")),
        "authenticated_span",
    )
    return HttpAuthenticatedSpanV1(
        source_file_sha256=cast(str, payload["source_file_sha256"]),
        source_start=cast(int, payload["source_start"]),
        source_end=cast(int, payload["source_end"]),
        span_ref_sha256=cast(str, payload["span_ref_sha256"]),
    )


def _decode_producer(value: object) -> HttpRestProducerFactV1:
    payload = _exact_object(
        value,
        frozenset(("key", "methods", "factory_span", "proof_spans")),
        "producer_fact",
    )
    methods = tuple(
        cast(HttpMethod, _closed_enum(item, HttpMethod, "producer_method"))
        for item in _exact_array(payload["methods"], "producer_methods")
    )
    proof_spans = tuple(
        _decode_span(item)
        for item in _exact_array(payload["proof_spans"], "producer_proof_spans")
    )
    return HttpRestProducerFactV1(
        key=_decode_join_key(payload["key"]),
        methods=methods,
        factory_span=_decode_span(payload["factory_span"]),
        proof_spans=proof_spans,
    )


def _decode_observation(value: object) -> HttpModuleObservationV1:
    payload = _exact_object(
        value,
        frozenset(("realm_sha256", "module_sha256", "factory_span")),
        "module_observation",
    )
    return HttpModuleObservationV1(
        realm_sha256=cast(str, payload["realm_sha256"]),
        module_sha256=cast(str, payload["module_sha256"]),
        factory_span=_decode_span(payload["factory_span"]),
    )


def _decode_conflict(value: object) -> HttpRealmConflictV1:
    payload = _exact_object(
        value,
        frozenset(("realm_sha256", "conflict_span", "reason")),
        "realm_conflict",
    )
    return HttpRealmConflictV1(
        realm_sha256=cast(str, payload["realm_sha256"]),
        conflict_span=_decode_span(payload["conflict_span"]),
        reason=cast(
            HttpRealmConflictReason,
            _closed_enum(payload["reason"], HttpRealmConflictReason, "realm_conflict_reason"),
        ),
    )


def _decode_consumer(value: object) -> HttpRestConsumerClaimV1:
    payload = _exact_object(
        value,
        frozenset(
            ("key", "method", "occurrence", "call_span", "terminal_span", "disposition")
        ),
        "consumer_claim",
    )
    return HttpRestConsumerClaimV1(
        key=_decode_join_key(payload["key"]),
        method=cast(HttpMethod, _closed_enum(payload["method"], HttpMethod, "consumer_method")),
        occurrence=_decode_span(payload["occurrence"]),
        call_span=_decode_span(payload["call_span"]),
        terminal_span=_decode_span(payload["terminal_span"]),
        disposition=cast(
            HttpConsumerDisposition,
            _closed_enum(
                payload["disposition"],
                HttpConsumerDisposition,
                "consumer_disposition",
            ),
        ),
    )


_ENVELOPE_KEYS: Final = frozenset(
    (
        "schema_revision",
        "source_file_sha256",
        "status",
        "relation_work",
        "relation_work_limit",
        "module_observations",
        "producer_facts",
        "consumer_claims",
        "realm_conflicts",
        "incomplete_reasons",
    )
)


def _preflight_decoded_output_units(
    payload: dict[str, object],
) -> tuple[list[object], list[object], list[object], list[object]]:
    observations = _exact_array(payload["module_observations"], "module_observations")
    producers = _exact_array(payload["producer_facts"], "producer_facts")
    consumers = _exact_array(payload["consumer_claims"], "consumer_claims")
    conflicts = _exact_array(payload["realm_conflicts"], "realm_conflicts")
    output_count = len(observations) + len(producers) + len(consumers) + len(conflicts)
    if output_count > MAX_HTTP_AUTHORITY_OUTPUT_UNITS:
        raise ValueError("http_authority_output_units_exceed_cap")

    proof_span_count = len(observations) + 3 * len(consumers) + len(conflicts)
    for producer in producers:
        producer_payload = _exact_object(
            producer,
            frozenset(("key", "methods", "factory_span", "proof_spans")),
            "producer_fact",
        )
        proof_spans = _exact_array(producer_payload["proof_spans"], "producer_proof_spans")
        proof_span_count += 1 + len(proof_spans)
        if output_count + proof_span_count > MAX_HTTP_AUTHORITY_OUTPUT_UNITS:
            raise ValueError("http_authority_output_units_exceed_cap")
    if output_count + proof_span_count > MAX_HTTP_AUTHORITY_OUTPUT_UNITS:
        raise ValueError("http_authority_output_units_exceed_cap")
    return observations, producers, consumers, conflicts


def _encoded_http_asset_authority_envelope_mac(
    encoded: bytes,
    authority_binding_key: bytes,
) -> str:
    return _hmac_material(_ENVELOPE_MAC_DOMAIN, encoded, authority_binding_key)


def decode_http_asset_authority_envelope(
    encoded: bytes,
    *,
    expected_source_file_sha256: str,
    authority_binding_key: bytes,
    expected_envelope_mac_sha256: str,
) -> HttpAssetAuthorityEnvelopeV1:
    """Decode canonical bytes bound to a trusted, externally authenticated expected MAC.

    MAC verification proves only that the supplied bytes match the trusted phase-two binding. It
    cannot establish that a producer performed complete or correct semantic analysis.
    """

    if type(encoded) is not bytes:
        raise TypeError("encoded_http_authority_envelope_must_be_bytes")
    _validate_hex64(expected_source_file_sha256, "expected_source_file_sha256")
    _validate_authority_binding_key(authority_binding_key)
    _validate_hex64(expected_envelope_mac_sha256, "expected_envelope_mac_sha256")
    if len(encoded) > MAX_HTTP_AUTHORITY_ENVELOPE_BYTES:
        raise ValueError("http_authority_envelope_exceeds_wire_limit")
    actual_mac = _encoded_http_asset_authority_envelope_mac(encoded, authority_binding_key)
    if not hmac.compare_digest(actual_mac, expected_envelope_mac_sha256):
        raise ValueError("http_authority_envelope_mac_mismatch")

    parsed = parse_strict_json(encoded)
    if canonical_json_bytes(parsed) != encoded:
        raise ValueError("http_authority_envelope_bytes_are_noncanonical")
    payload = _exact_object(parsed, _ENVELOPE_KEYS, "http_authority_envelope")
    observation_items, producer_items, consumer_items, conflict_items = (
        _preflight_decoded_output_units(payload)
    )

    module_observations = tuple(_decode_observation(item) for item in observation_items)
    producer_facts = tuple(_decode_producer(item) for item in producer_items)
    consumer_claims = tuple(_decode_consumer(item) for item in consumer_items)
    realm_conflicts = tuple(_decode_conflict(item) for item in conflict_items)
    incomplete_reasons = tuple(
        cast(
            HttpAuthorityIncompleteReason,
            _closed_enum(item, HttpAuthorityIncompleteReason, "incomplete_reason"),
        )
        for item in _exact_array(payload["incomplete_reasons"], "incomplete_reasons")
    )
    envelope = HttpAssetAuthorityEnvelopeV1(
        schema_revision=cast(
            Literal["http-cross-asset-authority-v1"], payload["schema_revision"]
        ),
        source_file_sha256=cast(str, payload["source_file_sha256"]),
        status=cast(
            HttpAuthorityStatus,
            _closed_enum(payload["status"], HttpAuthorityStatus, "http_authority_status"),
        ),
        relation_work=cast(int, payload["relation_work"]),
        relation_work_limit=cast(int, payload["relation_work_limit"]),
        module_observations=module_observations,
        producer_facts=producer_facts,
        consumer_claims=consumer_claims,
        realm_conflicts=realm_conflicts,
        incomplete_reasons=incomplete_reasons,
    )
    if not hmac.compare_digest(envelope.source_file_sha256, expected_source_file_sha256):
        raise ValueError("http_authority_source_file_digest_mismatch")
    return envelope


def http_asset_authority_envelope_digest(envelope: HttpAssetAuthorityEnvelopeV1) -> str:
    """Return a non-authenticating content digest of the canonical envelope bytes."""

    return _digest_material(_ENVELOPE_DIGEST_DOMAIN, encode_http_asset_authority_envelope(envelope))


def http_asset_authority_envelope_mac(
    envelope: HttpAssetAuthorityEnvelopeV1,
    *,
    authority_binding_key: bytes,
) -> str:
    """Return the key-bound MAC that a trusted phase-two checkpoint must authenticate."""

    encoded = encode_http_asset_authority_envelope(envelope)
    return _encoded_http_asset_authority_envelope_mac(encoded, authority_binding_key)


__all__ = [
    "HTTP_AUTHORITY_SCHEMA_REVISION",
    "MAX_HTTP_AUTHORITY_ENVELOPE_BYTES",
    "MAX_HTTP_AUTHORITY_OUTPUT_UNITS",
    "HttpAssetAuthorityEnvelopeV1",
    "HttpAuthenticatedSpanV1",
    "HttpAuthorityIncompleteReason",
    "HttpAuthorityJoinKeyV1",
    "HttpAuthorityStatus",
    "HttpConsumerDisposition",
    "HttpMethod",
    "HttpModuleObservationV1",
    "HttpRealmConflictReason",
    "HttpRealmConflictV1",
    "HttpRestConsumerClaimV1",
    "HttpRestProducerFactV1",
    "decode_http_asset_authority_envelope",
    "derive_http_export_sha256",
    "derive_http_module_sha256",
    "derive_http_realm_sha256",
    "derive_http_span_ref_sha256",
    "derive_http_unknown_realm_sha256",
    "encode_http_asset_authority_envelope",
    "http_asset_authority_envelope_digest",
    "http_asset_authority_envelope_mac",
]
