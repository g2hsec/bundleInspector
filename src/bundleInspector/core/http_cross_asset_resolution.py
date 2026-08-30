"""Authenticated, deterministic phase-two resolution for HTTP authority envelopes.

The resolver accepts only canonical envelope bytes paired with an independently authenticated
expected MAC.  It never joins on raw values, URLs, lines, or finding identifiers.  Any global
authority failure preserves the original finding tuple and records zero suppressions.
"""

from __future__ import annotations

import hashlib
import hmac
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from enum import Enum
from typing import Final, Literal

from bundleInspector.core.http_cross_asset_authority import (
    HttpAssetAuthorityEnvelopeV1,
    HttpAuthorityJoinKeyV1,
    HttpAuthorityStatus,
    HttpConsumerDisposition,
    HttpRestConsumerClaimV1,
    HttpRestProducerFactV1,
    decode_http_asset_authority_envelope,
)
from bundleInspector.mcp_server.contract.canonical import canonical_json_bytes
from bundleInspector.storage.models import Category, Finding

HTTP_SUPPRESSION_LEDGER_SCHEMA_REVISION: Final[
    Literal["http-cross-asset-suppression-ledger-v1"]
] = "http-cross-asset-suppression-ledger-v1"
MAX_HTTP_RESOLUTION_AUTHORITY_ASSETS: Final = 16_384
MAX_HTTP_RESOLUTION_ENVELOPE_BYTES: Final = 16 * 1024 * 1024
MAX_HTTP_RESOLUTION_GRAPH_UNITS: Final = 65_536
MAX_HTTP_RESOLUTION_FINDINGS: Final = 1_000_000

_HEX_DIGITS: Final = frozenset("0123456789abcdef")
_PROOF_SET_DIGEST_DOMAIN: Final = (
    b"bundleInspector/http-cross-asset-suppression-ledger-v1/proof-set\x00"
)
_SAFE_DISPOSITIONS: Final = frozenset(
    {
        HttpConsumerDisposition.DIRECT_REQUEST_MEMBER,
        HttpConsumerDisposition.EXTERNAL_EXECUTOR_ARG0,
        HttpConsumerDisposition.COOKIE_ESCAPE,
    }
)


def _is_hex64(value: object) -> bool:
    return (
        type(value) is str
        and len(value) == 64
        and all(character in _HEX_DIGITS for character in value)
    )


def _validate_binding_key(value: object) -> bytes:
    if type(value) is not bytes:
        raise TypeError("authority_binding_key_must_be_exact_bytes")
    if len(value) != 32:
        raise ValueError("authority_binding_key_must_be_exact_32_bytes")
    return value


class HttpCrossAssetResolutionStatus(str, Enum):
    COMPLETE = "complete"
    INCOMPLETE = "incomplete"


class HttpCrossAssetRetentionReason(str, Enum):
    NO_CONSUMER_CLAIM = "no_consumer_claim"
    UNSAFE_DISPOSITION = "unsafe_disposition"
    REALM_CONFLICT = "realm_conflict"
    PRODUCER_MISSING = "producer_missing"
    PRODUCER_CONFLICT = "producer_conflict"
    METHOD_NOT_PRODUCED = "method_not_produced"
    OCCURRENCE_AMBIGUOUS = "occurrence_ambiguous"
    SOURCE_IDENTITY_UNAVAILABLE = "source_identity_unavailable"


class HttpCrossAssetIncompleteReason(str, Enum):
    AUTHORITY_SET_MISMATCH = "authority_set_mismatch"
    AUTHENTICATION_FAILED = "authentication_failed"
    ASSET_AUTHORITY_INCOMPLETE = "asset_authority_incomplete"
    SOURCE_BINDING_CONFLICT = "source_binding_conflict"
    OUTPUT_CAP = "output_cap"
    CONTRACT_CONFLICT = "contract_conflict"


@dataclass(frozen=True, slots=True)
class HttpBoundAssetAuthorityInputV1:
    analysis_file_hash: str
    expected_source_file_sha256: str
    encoded_envelope: bytes = field(repr=False)
    expected_envelope_mac_sha256: str

    def __post_init__(self) -> None:
        if not _is_hex64(self.analysis_file_hash):
            raise ValueError("analysis_file_hash_must_be_lowercase_hex64")
        if not _is_hex64(self.expected_source_file_sha256):
            raise ValueError("expected_source_file_sha256_must_be_lowercase_hex64")
        if type(self.encoded_envelope) is not bytes:
            raise TypeError("encoded_envelope_must_be_exact_bytes")
        if not _is_hex64(self.expected_envelope_mac_sha256):
            raise ValueError("expected_envelope_mac_sha256_must_be_lowercase_hex64")

    def checkpoint_payload(self) -> dict[str, str]:
        """Return the bounded raw-free JSON projection stored inside the sealed checkpoint."""

        return {
            "analysis_file_hash": self.analysis_file_hash,
            "canonical_envelope_json": self.encoded_envelope.decode("utf-8", errors="strict"),
            "expected_envelope_mac_sha256": self.expected_envelope_mac_sha256,
            "source_file_sha256": self.expected_source_file_sha256,
        }

    @classmethod
    def from_checkpoint_payload(
        cls,
        payload: object,
    ) -> HttpBoundAssetAuthorityInputV1:
        if type(payload) is not dict:
            raise TypeError("http_authority_checkpoint_record_must_be_object")
        record = payload
        expected_keys = {
            "analysis_file_hash",
            "canonical_envelope_json",
            "expected_envelope_mac_sha256",
            "source_file_sha256",
        }
        if set(record) != expected_keys:
            raise ValueError("http_authority_checkpoint_record_shape_invalid")
        encoded = record["canonical_envelope_json"]
        if type(encoded) is not str:
            raise TypeError("canonical_envelope_json_must_be_string")
        return cls(
            analysis_file_hash=record["analysis_file_hash"],
            expected_source_file_sha256=record["source_file_sha256"],
            encoded_envelope=encoded.encode("utf-8", errors="strict"),
            expected_envelope_mac_sha256=record["expected_envelope_mac_sha256"],
        )


@dataclass(frozen=True, slots=True)
class HttpCrossAssetResolutionRequestV1:
    findings: tuple[Finding, ...] = field(repr=False)
    expected_analysis_file_hashes: tuple[str, ...]
    authorities: tuple[HttpBoundAssetAuthorityInputV1, ...]
    authority_binding_key: bytes = field(repr=False)

    def __post_init__(self) -> None:
        if type(self.findings) is not tuple or any(
            type(finding) is not Finding for finding in self.findings
        ):
            raise TypeError("http_resolution_findings_must_be_exact_finding_tuple")
        if type(self.expected_analysis_file_hashes) is not tuple:
            raise TypeError("expected_analysis_file_hashes_must_be_tuple")
        if type(self.authorities) is not tuple or any(
            type(authority) is not HttpBoundAssetAuthorityInputV1
            for authority in self.authorities
        ):
            raise TypeError("http_resolution_authorities_must_be_exact_authority_tuple")
        _validate_binding_key(self.authority_binding_key)


@dataclass(frozen=True, slots=True)
class HttpReasonCountV1:
    reason: HttpCrossAssetRetentionReason
    count: int

    def __post_init__(self) -> None:
        if type(self.reason) is not HttpCrossAssetRetentionReason:
            raise TypeError("retention_reason_must_be_closed_enum")
        if type(self.count) is not int or self.count <= 0:
            raise ValueError("retention_reason_count_must_be_positive_integer")


@dataclass(frozen=True, slots=True)
class HttpDispositionCountV1:
    disposition: HttpConsumerDisposition
    count: int

    def __post_init__(self) -> None:
        if type(self.disposition) is not HttpConsumerDisposition:
            raise TypeError("suppression_disposition_must_be_closed_enum")
        if type(self.count) is not int or self.count <= 0:
            raise ValueError("suppression_disposition_count_must_be_positive_integer")


@dataclass(frozen=True, slots=True)
class HttpCrossAssetSuppressionLedgerV1:
    schema_revision: Literal["http-cross-asset-suppression-ledger-v1"]
    status: HttpCrossAssetResolutionStatus
    incomplete_reasons: tuple[HttpCrossAssetIncompleteReason, ...]
    input_finding_count: int
    output_finding_count: int
    observed_candidate_count: int
    suppressed_candidate_count: int
    retained_candidate_count: int
    authority_asset_count: int
    producer_fact_count: int
    consumer_claim_count: int
    retained_by_reason: tuple[HttpReasonCountV1, ...]
    suppressed_by_disposition: tuple[HttpDispositionCountV1, ...]
    suppression_proof_set_digest: str

    def __post_init__(self) -> None:
        if self.schema_revision != HTTP_SUPPRESSION_LEDGER_SCHEMA_REVISION:
            raise ValueError("unsupported_http_suppression_ledger_schema")
        if type(self.status) is not HttpCrossAssetResolutionStatus:
            raise TypeError("http_resolution_status_must_be_closed_enum")
        if type(self.incomplete_reasons) is not tuple or any(
            type(reason) is not HttpCrossAssetIncompleteReason
            for reason in self.incomplete_reasons
        ):
            raise TypeError("http_resolution_incomplete_reasons_must_be_closed_tuple")
        if tuple(sorted(set(self.incomplete_reasons), key=lambda item: item.value)) != (
            self.incomplete_reasons
        ):
            raise ValueError("http_resolution_incomplete_reasons_must_be_sorted_unique")
        counts = (
            self.input_finding_count,
            self.output_finding_count,
            self.observed_candidate_count,
            self.suppressed_candidate_count,
            self.retained_candidate_count,
            self.authority_asset_count,
            self.producer_fact_count,
            self.consumer_claim_count,
        )
        if any(type(count) is not int or count < 0 for count in counts):
            raise ValueError("http_suppression_ledger_counts_must_be_nonnegative_integers")
        if self.output_finding_count != self.input_finding_count - self.suppressed_candidate_count:
            raise ValueError("http_suppression_finding_reconciliation_failed")
        if self.observed_candidate_count != (
            self.suppressed_candidate_count + self.retained_candidate_count
        ):
            raise ValueError("http_suppression_candidate_reconciliation_failed")
        if self.status is HttpCrossAssetResolutionStatus.INCOMPLETE:
            if not self.incomplete_reasons or self.suppressed_candidate_count:
                raise ValueError("incomplete_http_resolution_must_retain_all_findings")
        elif self.incomplete_reasons:
            raise ValueError("complete_http_resolution_cannot_have_incomplete_reasons")
        if not _is_hex64(self.suppression_proof_set_digest):
            raise ValueError("suppression_proof_set_digest_must_be_lowercase_hex64")

    def checkpoint_payload(self) -> dict[str, object]:
        """Return a canonical raw-free projection suitable for authenticated persistence."""

        return {
            "authority_asset_count": self.authority_asset_count,
            "consumer_claim_count": self.consumer_claim_count,
            "incomplete_reasons": [reason.value for reason in self.incomplete_reasons],
            "input_finding_count": self.input_finding_count,
            "observed_candidate_count": self.observed_candidate_count,
            "output_finding_count": self.output_finding_count,
            "producer_fact_count": self.producer_fact_count,
            "retained_by_reason": [
                {"count": item.count, "reason": item.reason.value}
                for item in self.retained_by_reason
            ],
            "retained_candidate_count": self.retained_candidate_count,
            "schema_revision": self.schema_revision,
            "status": self.status.value,
            "suppressed_by_disposition": [
                {"count": item.count, "disposition": item.disposition.value}
                for item in self.suppressed_by_disposition
            ],
            "suppressed_candidate_count": self.suppressed_candidate_count,
            "suppression_proof_set_digest": self.suppression_proof_set_digest,
        }


@dataclass(frozen=True, slots=True)
class HttpCrossAssetResolutionV1:
    findings: tuple[Finding, ...] = field(repr=False)
    ledger: HttpCrossAssetSuppressionLedgerV1

    def __post_init__(self) -> None:
        if type(self.findings) is not tuple or any(
            type(finding) is not Finding for finding in self.findings
        ):
            raise TypeError("resolved_findings_must_be_exact_finding_tuple")
        if type(self.ledger) is not HttpCrossAssetSuppressionLedgerV1:
            raise TypeError("resolution_ledger_must_be_exact_http_ledger")


def _proof_set_digest(
    proofs: list[tuple[str, str, str, str, str, str]],
    authority_binding_key: bytes,
) -> str:
    payload = [
        {
            "disposition": disposition,
            "export_sha256": export_sha256,
            "method": method,
            "module_sha256": module_sha256,
            "occurrence_ref_sha256": occurrence_ref_sha256,
            "realm_sha256": realm_sha256,
        }
        for (
            realm_sha256,
            module_sha256,
            export_sha256,
            method,
            occurrence_ref_sha256,
            disposition,
        ) in sorted(proofs)
    ]
    canonical = canonical_json_bytes(payload)
    framed = _PROOF_SET_DIGEST_DOMAIN + len(canonical).to_bytes(8, "big") + canonical
    return hmac.new(authority_binding_key, framed, hashlib.sha256).hexdigest()


def _reason_counts(
    counts: Counter[HttpCrossAssetRetentionReason],
) -> tuple[HttpReasonCountV1, ...]:
    return tuple(
        HttpReasonCountV1(reason=reason, count=counts[reason])
        for reason in sorted(counts, key=lambda item: item.value)
        if counts[reason]
    )


def _disposition_counts(
    counts: Counter[HttpConsumerDisposition],
) -> tuple[HttpDispositionCountV1, ...]:
    return tuple(
        HttpDispositionCountV1(disposition=disposition, count=counts[disposition])
        for disposition in sorted(counts, key=lambda item: item.value)
        if counts[disposition]
    )


def _candidate_identity(
    finding: Finding,
) -> tuple[str, int, int] | None:
    file_hash = finding.evidence.file_hash
    start = finding.metadata.get("source_start")
    end = finding.metadata.get("source_end")
    if (
        not _is_hex64(file_hash)
        or type(start) is not int
        or type(end) is not int
        or start < 0
        or end <= start
    ):
        return None
    return file_hash, start, end


def _is_candidate(finding: Finding) -> bool:
    return (
        finding.category is Category.SECRET
        and finding.value_type == "potential_secret"
        and "entropy" in set(finding.tags or ())
    )


def _incomplete_result(
    request: HttpCrossAssetResolutionRequestV1,
    reasons: set[HttpCrossAssetIncompleteReason],
    *,
    authority_asset_count: int = 0,
    observed_candidate_count: int | None = None,
) -> HttpCrossAssetResolutionV1:
    candidate_count = (
        sum(1 for finding in request.findings if _is_candidate(finding))
        if observed_candidate_count is None
        else observed_candidate_count
    )
    retained = Counter(
        {HttpCrossAssetRetentionReason.SOURCE_IDENTITY_UNAVAILABLE: candidate_count}
    )
    ledger = HttpCrossAssetSuppressionLedgerV1(
        schema_revision=HTTP_SUPPRESSION_LEDGER_SCHEMA_REVISION,
        status=HttpCrossAssetResolutionStatus.INCOMPLETE,
        incomplete_reasons=tuple(sorted(reasons, key=lambda item: item.value)),
        input_finding_count=len(request.findings),
        output_finding_count=len(request.findings),
        observed_candidate_count=candidate_count,
        suppressed_candidate_count=0,
        retained_candidate_count=candidate_count,
        authority_asset_count=authority_asset_count,
        producer_fact_count=0,
        consumer_claim_count=0,
        retained_by_reason=_reason_counts(retained),
        suppressed_by_disposition=(),
        suppression_proof_set_digest=_proof_set_digest([], request.authority_binding_key),
    )
    return HttpCrossAssetResolutionV1(findings=request.findings, ledger=ledger)


def resolve_authenticated_http_cross_asset(
    request: HttpCrossAssetResolutionRequestV1,
) -> HttpCrossAssetResolutionV1:
    """Resolve authenticated HTTP producer/consumer authority in linear bounded work."""

    expected = request.expected_analysis_file_hashes
    if (
        len(request.findings) > MAX_HTTP_RESOLUTION_FINDINGS
        or len(expected) > MAX_HTTP_RESOLUTION_AUTHORITY_ASSETS
        or len(request.authorities) > MAX_HTTP_RESOLUTION_AUTHORITY_ASSETS
        or sum(len(item.encoded_envelope) for item in request.authorities)
        > MAX_HTTP_RESOLUTION_ENVELOPE_BYTES
    ):
        return _incomplete_result(request, {HttpCrossAssetIncompleteReason.OUTPUT_CAP})
    if any(not _is_hex64(item) for item in expected) or len(set(expected)) != len(expected):
        return _incomplete_result(request, {HttpCrossAssetIncompleteReason.CONTRACT_CONFLICT})

    records_by_hash: dict[str, HttpBoundAssetAuthorityInputV1] = {}
    for record in request.authorities:
        if record.analysis_file_hash in records_by_hash:
            return _incomplete_result(
                request,
                {HttpCrossAssetIncompleteReason.SOURCE_BINDING_CONFLICT},
                authority_asset_count=len(request.authorities),
            )
        records_by_hash[record.analysis_file_hash] = record
    if set(expected) != set(records_by_hash):
        return _incomplete_result(
            request,
            {HttpCrossAssetIncompleteReason.AUTHORITY_SET_MISMATCH},
            authority_asset_count=len(records_by_hash),
        )

    decoded: list[tuple[str, HttpAssetAuthorityEnvelopeV1]] = []
    try:
        for analysis_hash in sorted(records_by_hash):
            record = records_by_hash[analysis_hash]
            envelope = decode_http_asset_authority_envelope(
                record.encoded_envelope,
                expected_source_file_sha256=record.expected_source_file_sha256,
                authority_binding_key=request.authority_binding_key,
                expected_envelope_mac_sha256=record.expected_envelope_mac_sha256,
            )
            decoded.append((analysis_hash, envelope))
    except Exception:
        return _incomplete_result(
            request,
            {HttpCrossAssetIncompleteReason.AUTHENTICATION_FAILED},
            authority_asset_count=len(records_by_hash),
        )

    if any(envelope.status is not HttpAuthorityStatus.COMPLETE for _, envelope in decoded):
        return _incomplete_result(
            request,
            {HttpCrossAssetIncompleteReason.ASSET_AUTHORITY_INCOMPLETE},
            authority_asset_count=len(decoded),
        )
    graph_units = sum(
        len(envelope.producer_facts)
        + len(envelope.consumer_claims)
        + len(envelope.realm_conflicts)
        for _, envelope in decoded
    )
    if graph_units > MAX_HTTP_RESOLUTION_GRAPH_UNITS:
        return _incomplete_result(
            request,
            {HttpCrossAssetIncompleteReason.OUTPUT_CAP},
            authority_asset_count=len(decoded),
        )

    producers: dict[HttpAuthorityJoinKeyV1, HttpRestProducerFactV1] = {}
    producer_conflicts: set[HttpAuthorityJoinKeyV1] = set()
    realm_conflicts: set[str] = set()
    claims_by_occurrence: dict[
        tuple[str, int, int], list[HttpRestConsumerClaimV1]
    ] = defaultdict(list)
    producer_fact_count = 0
    consumer_claim_count = 0
    for analysis_hash, envelope in decoded:
        realm_conflicts.update(conflict.realm_sha256 for conflict in envelope.realm_conflicts)
        for producer in envelope.producer_facts:
            producer_fact_count += 1
            if producer.key in producers:
                producer_conflicts.add(producer.key)
            else:
                producers[producer.key] = producer
        for claim in envelope.consumer_claims:
            consumer_claim_count += 1
            claims_by_occurrence[
                (analysis_hash, claim.occurrence.source_start, claim.occurrence.source_end)
            ].append(claim)

    candidate_indices: dict[tuple[str, int, int], list[int]] = defaultdict(list)
    unavailable_indices: list[int] = []
    for index, finding in enumerate(request.findings):
        if not _is_candidate(finding):
            continue
        identity = _candidate_identity(finding)
        if identity is None:
            unavailable_indices.append(index)
        else:
            candidate_indices[identity].append(index)

    suppressed_indices: set[int] = set()
    retained_counts: Counter[HttpCrossAssetRetentionReason] = Counter()
    suppressed_counts: Counter[HttpConsumerDisposition] = Counter()
    proofs: list[tuple[str, str, str, str, str, str]] = []
    retained_counts[HttpCrossAssetRetentionReason.SOURCE_IDENTITY_UNAVAILABLE] += len(
        unavailable_indices
    )
    for identity in sorted(candidate_indices):
        indices = candidate_indices[identity]
        claims = claims_by_occurrence.get(identity, [])
        if not claims:
            retained_counts[HttpCrossAssetRetentionReason.NO_CONSUMER_CLAIM] += len(indices)
            continue
        if len(indices) != 1 or len(claims) != 1:
            retained_counts[HttpCrossAssetRetentionReason.OCCURRENCE_AMBIGUOUS] += len(indices)
            continue
        claim = claims[0]
        if claim.disposition not in _SAFE_DISPOSITIONS:
            retained_counts[HttpCrossAssetRetentionReason.UNSAFE_DISPOSITION] += 1
            continue
        if claim.key.realm_sha256 in realm_conflicts:
            retained_counts[HttpCrossAssetRetentionReason.REALM_CONFLICT] += 1
            continue
        if claim.key in producer_conflicts:
            retained_counts[HttpCrossAssetRetentionReason.PRODUCER_CONFLICT] += 1
            continue
        producer = producers.get(claim.key)
        if producer is None:
            retained_counts[HttpCrossAssetRetentionReason.PRODUCER_MISSING] += 1
            continue
        if claim.method not in producer.methods:
            retained_counts[HttpCrossAssetRetentionReason.METHOD_NOT_PRODUCED] += 1
            continue
        suppressed_indices.add(indices[0])
        suppressed_counts[claim.disposition] += 1
        proofs.append(
            (
                claim.key.realm_sha256,
                claim.key.module_sha256,
                claim.key.export_sha256,
                claim.method.value,
                claim.occurrence.span_ref_sha256,
                claim.disposition.value,
            )
        )

    output_findings = tuple(
        finding
        for index, finding in enumerate(request.findings)
        if index not in suppressed_indices
    )
    observed_count = len(unavailable_indices) + sum(len(items) for items in candidate_indices.values())
    suppressed_count = len(suppressed_indices)
    ledger = HttpCrossAssetSuppressionLedgerV1(
        schema_revision=HTTP_SUPPRESSION_LEDGER_SCHEMA_REVISION,
        status=HttpCrossAssetResolutionStatus.COMPLETE,
        incomplete_reasons=(),
        input_finding_count=len(request.findings),
        output_finding_count=len(output_findings),
        observed_candidate_count=observed_count,
        suppressed_candidate_count=suppressed_count,
        retained_candidate_count=observed_count - suppressed_count,
        authority_asset_count=len(decoded),
        producer_fact_count=producer_fact_count,
        consumer_claim_count=consumer_claim_count,
        retained_by_reason=_reason_counts(retained_counts),
        suppressed_by_disposition=_disposition_counts(suppressed_counts),
        suppression_proof_set_digest=_proof_set_digest(proofs, request.authority_binding_key),
    )
    return HttpCrossAssetResolutionV1(findings=output_findings, ledger=ledger)


__all__ = [
    "HTTP_SUPPRESSION_LEDGER_SCHEMA_REVISION",
    "MAX_HTTP_RESOLUTION_AUTHORITY_ASSETS",
    "MAX_HTTP_RESOLUTION_ENVELOPE_BYTES",
    "MAX_HTTP_RESOLUTION_FINDINGS",
    "MAX_HTTP_RESOLUTION_GRAPH_UNITS",
    "HttpBoundAssetAuthorityInputV1",
    "HttpCrossAssetIncompleteReason",
    "HttpCrossAssetResolutionRequestV1",
    "HttpCrossAssetResolutionStatus",
    "HttpCrossAssetResolutionV1",
    "HttpCrossAssetRetentionReason",
    "HttpCrossAssetSuppressionLedgerV1",
    "HttpDispositionCountV1",
    "HttpReasonCountV1",
    "resolve_authenticated_http_cross_asset",
]
