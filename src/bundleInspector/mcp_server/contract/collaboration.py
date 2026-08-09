"""Closed I3 contracts for host-mediated, unverified external validation.

This module intentionally models only the useful stock-host baseline: BundleInspector emits a
vendor-neutral, non-authorizing handoff and may later retain bounded observations supplied through an
independently authorized host.  It defines no external server/tool identity, credential value, HTTP
header/body, arbitrary instruction text, A2 attestation, equality proof, or target-execution authority.

The only admitted producer lanes are passive observation and a user-confirmed A1 manual action.  Both
are persisted as ``caller_asserted_unverified`` with ``comparison_unavailable``; a caller-controlled
field can never promote either value.  A future A2 contract must be separately designed, implemented,
reviewed, and advertised.
"""

from __future__ import annotations

import ipaddress
import re
from enum import Enum
from typing import Annotated, Literal

from pydantic import Field, StrictBool, field_validator, model_validator

from bundleInspector.mcp_server.contract.analysis import AnalysisKind, AnalysisRef
from bundleInspector.mcp_server.contract.base import ContractModel, StrictNonNegativeInt

__all__ = [
    "COLLABORATION_SCHEMA_VERSION",
    "AssetBinding",
    "CollaborationJournalContext",
    "CollaborationManifest",
    "CollaborationSnapshot",
    "CompletenessState",
    "ContentTypeClass",
    "EntityByteDomain",
    "EvidenceAppendResult",
    "EvidenceHead",
    "ExternalObservationInput",
    "FeedbackAppendResult",
    "FeedbackAssessment",
    "FeedbackAssessmentInput",
    "FeedbackEvent",
    "FeedbackOverlayPage",
    "FeedbackReasonCode",
    "ObservationKind",
    "ObservationReasonCode",
    "ObservationState",
    "ProducerMode",
    "TargetDescriptor",
    "TargetMappingBindingProjection",
    "TargetQueryComponent",
    "TargetScheme",
    "ValidationEvidenceEvent",
    "ValidationEvidencePage",
    "ValidationHandoff",
    "ValidationHandoffRequest",
    "ValidationHandoffSummary",
    "ValidationSubject",
]

COLLABORATION_SCHEMA_VERSION: Literal["mcp-ai-collaboration-2"] = (
    "mcp-ai-collaboration-2"
)

_SAFE_TOKEN_PATTERN = r"^[A-Za-z0-9][A-Za-z0-9._:-]*$"
SafeToken = Annotated[
    str,
    Field(
        strict=True,
        min_length=1,
        max_length=160,
        pattern=_SAFE_TOKEN_PATTERN,
    ),
]
DigestToken = Annotated[str, Field(strict=True, pattern=r"^[0-9a-f]{64}$")]
StrictStatusCode = Annotated[int, Field(strict=True, ge=100, le=599)]
StrictBoundedBytes = Annotated[int, Field(strict=True, ge=0, le=(1 << 53) - 1)]
StrictPort = Annotated[int, Field(strict=True, ge=1, le=65_535)]
BoundedCursor = Annotated[str, Field(strict=True, min_length=1, max_length=4096)]

_DNS_LABEL = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_SAFE_TOKEN = re.compile(_SAFE_TOKEN_PATTERN)
_QUERY_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._~-]{0,99}$")
_PATH_CHARACTER = re.compile(r"^[A-Za-z0-9!$&'()*+,;=:@._~/%-]+$")
_PATH_PERCENT_ESCAPE = re.compile(r"%[0-9A-F]{2}")
_SENSITIVE_QUERY_NAME = re.compile(
    r"(?:auth|authorization|cookie|credential|password|passwd|secret|session|token|"
    r"api[-_]?key|private[-_]?key|client[-_]?secret|signature)",
    re.IGNORECASE,
)


def _require_bounded_analysis_ref(value: AnalysisRef) -> AnalysisRef:
    for field_name in ("analysis_id", "analysis_revision", "projection_revision"):
        token = getattr(value, field_name)
        if len(token) > 160 or _SAFE_TOKEN.fullmatch(token) is None:
            raise ValueError(f"analysis_ref.{field_name} must be an opaque bounded token")
    return value


class EntityByteDomain(str, Enum):
    """The one comparable HTTP entity-byte domain admitted by the I3 baseline."""

    HTTP_ENTITY_DECODED = "http_entity_after_transfer_and_content_decoding"


class TargetScheme(str, Enum):
    HTTP = "http"
    HTTPS = "https"


class TargetQueryComponent(ContractModel):
    """One non-sensitive query name with no literal value."""

    name: str = Field(strict=True, min_length=1, max_length=100)
    presence: Literal["present_without_value"] = "present_without_value"
    scoped_value_revision: DigestToken | None = None

    @field_validator("name")
    @classmethod
    def _safe_name(cls, value: str) -> str:
        if _QUERY_NAME.fullmatch(value) is None or _SENSITIVE_QUERY_NAME.search(value):
            raise ValueError("query name is malformed or sensitive")
        return value


class TargetDescriptor(ContractModel):
    """Host-routable target without a raw URL, userinfo, fragment, or query value."""

    scheme: TargetScheme
    ascii_host: str = Field(strict=True, min_length=1, max_length=253)
    effective_port: StrictPort
    normalized_path: str = Field(strict=True, min_length=1, max_length=2048)
    query: tuple[TargetQueryComponent, ...] = Field(default=(), max_length=50)
    target_revision: DigestToken

    @field_validator("ascii_host")
    @classmethod
    def _canonical_host(cls, value: str) -> str:
        if not value.isascii() or value != value.lower() or value.endswith("."):
            raise ValueError("target host must be canonical lowercase ASCII")
        try:
            address = ipaddress.ip_address(value)
        except ValueError:
            labels = value.split(".")
            if any(_DNS_LABEL.fullmatch(label) is None for label in labels):
                raise ValueError("target host is malformed") from None
        else:
            if value != address.compressed.lower():
                raise ValueError("target IP address is not canonical")
        return value

    @field_validator("normalized_path")
    @classmethod
    def _canonical_path(cls, value: str) -> str:
        if (
            not value.isascii()
            or not value.startswith("/")
            or _PATH_CHARACTER.fullmatch(value) is None
            or any(character.isspace() or ord(character) < 0x21 for character in value)
            or "?" in value
            or "#" in value
            or "\\" in value
            or "//" in value
        ):
            raise ValueError("target path is not normalized")
        segments = value.split("/")
        if any(segment in {".", ".."} for segment in segments):
            raise ValueError("target path contains a dot segment")
        index = 0
        while index < len(value):
            if value[index] != "%":
                index += 1
                continue
            match = _PATH_PERCENT_ESCAPE.match(value, index)
            if match is None:
                raise ValueError("target path has a non-canonical percent escape")
            decoded = chr(int(value[index + 1 : index + 3], 16))
            if decoded in "/\\?#." or decoded.isalnum() or decoded in "-._~":
                raise ValueError("target path percent-encodes a structural or unreserved character")
            index += 3
        return value

    @model_validator(mode="after")
    def _canonical_query(self) -> TargetDescriptor:
        names = [item.name for item in self.query]
        if len(set(names)) != len(names) or names != sorted(names):
            raise ValueError("target query names must be unique and canonically sorted")
        return self


class ProducerMode(str, Enum):
    """External lanes whose results remain caller-asserted and unverified."""

    PASSIVE_OBSERVATION = "passive_observation"
    A1_MANUAL = "a1_manual"


class ObservationKind(str, Enum):
    """Closed, body-free observation categories."""

    ASSET_CAPTURE_METADATA = "asset_capture_metadata"
    ENDPOINT_PRESENCE = "endpoint_presence"
    REQUEST_SHAPE_METADATA = "request_shape_metadata"
    RESPONSE_METADATA = "response_metadata"


class ObservationState(str, Enum):
    PRESENT = "present"
    ABSENT = "absent"
    INCONCLUSIVE = "inconclusive"
    UNAVAILABLE = "unavailable"


class CompletenessState(str, Enum):
    COMPLETE = "complete"
    PARTIAL = "partial"
    NOT_COLLECTED = "not_collected"
    FAILED = "failed"


class ContentTypeClass(str, Enum):
    JAVASCRIPT = "javascript"
    JSON = "json"
    HTML = "html"
    TEXT = "text"
    OTHER = "other"
    UNKNOWN = "unknown"


class ObservationReasonCode(str, Enum):
    CAPTURE_PRESENT = "capture_present"
    CAPTURE_NOT_FOUND = "capture_not_found"
    HISTORY_UNAVAILABLE = "history_unavailable"
    METADATA_INCOMPLETE = "metadata_incomplete"
    OBSERVATION_TIMEOUT = "observation_timeout"
    RESPONSE_TRUNCATED = "response_truncated"
    USER_CONFIRMED_MANUAL_ACTION = "user_confirmed_manual_action"


class FeedbackAssessment(str, Enum):
    SUPPORTS = "supports"
    REFUTES = "refutes"
    INCONCLUSIVE = "inconclusive"


class FeedbackReasonCode(str, Enum):
    OBSERVATION_PRESENT = "observation_present"
    OBSERVATION_ABSENT = "observation_absent"
    METADATA_CONSISTENT = "metadata_consistent"
    METADATA_INCONSISTENT = "metadata_inconsistent"
    EVIDENCE_INCOMPLETE = "evidence_incomplete"
    SOURCE_UNVERIFIED = "source_unverified"


class TargetMappingBindingProjection(ContractModel):
    """Safe projection of a protected, signed local-source-to-live-target binding.

    Signature bytes, signer/key/trust metadata, raw material, filesystem paths, raw URLs, userinfo,
    fragments, and query values are deliberately absent.  ``target`` is the bounded structured routing
    projection. ``verification_state`` records a trusted server-side decision; the projection remains
    explicitly non-authorizing and cannot itself permit an external action.
    """

    mapping_ref: SafeToken
    mapping_revision: SafeToken
    local_analysis_revision: SafeToken
    asset_ref: SafeToken
    expected_entity_revision: SafeToken
    source_revision: SafeToken
    transform_revision: SafeToken
    entity_byte_domain: EntityByteDomain
    expected_entity_material_commitment: DigestToken
    canonical_target_ref: SafeToken
    target: TargetDescriptor
    observation_mode: ProducerMode
    scope_claim_revision: SafeToken
    issued_at: StrictNonNegativeInt
    expires_at: StrictNonNegativeInt
    verification_state: Literal["server_verified_signed"] = "server_verified_signed"
    authority: Literal["non_authorizing"] = "non_authorizing"

    @model_validator(mode="after")
    def _valid_window(self) -> TargetMappingBindingProjection:
        if self.expires_at <= self.issued_at:
            raise ValueError("target mapping expiry must be after issue time")
        return self


class AssetBinding(ContractModel):
    """Atomic immutable asset/entity/source/transform tuple carried by every subject."""

    asset_ref: SafeToken
    entity_revision: SafeToken
    source_revision: SafeToken
    transform_revision: SafeToken
    entity_byte_domain: EntityByteDomain
    target: TargetDescriptor
    target_mapping: TargetMappingBindingProjection | None = None

    @model_validator(mode="after")
    def _mapping_matches_asset(self) -> AssetBinding:
        mapping = self.target_mapping
        if mapping is None:
            return self
        if (
            mapping.asset_ref != self.asset_ref
            or mapping.expected_entity_revision != self.entity_revision
            or mapping.source_revision != self.source_revision
            or mapping.transform_revision != self.transform_revision
            or mapping.entity_byte_domain is not self.entity_byte_domain
            or mapping.target != self.target
        ):
            raise ValueError("target mapping does not match the atomic asset binding")
        return self


class ValidationSubject(ContractModel):
    """One finding and its complete immutable asset binding."""

    finding_ref: SafeToken
    finding_revision: SafeToken
    asset_binding: AssetBinding


class ValidationHandoffRequest(ContractModel):
    """Data-only request to mint a vendor-neutral, host-routable validation handoff."""

    schema_version: Literal["mcp-ai-collaboration-2"] = COLLABORATION_SCHEMA_VERSION
    analysis_ref: AnalysisRef
    policy_revision: SafeToken
    scope_claim_ref: SafeToken
    scope_claim_revision: SafeToken
    request_semantics_revision: SafeToken
    subjects: tuple[ValidationSubject, ...] = Field(min_length=1, max_length=20)
    observation_requirements: tuple[ObservationKind, ...] = Field(min_length=1, max_length=8)
    allowed_producer_modes: tuple[ProducerMode, ...] = Field(min_length=1, max_length=2)
    expires_at: StrictNonNegativeInt
    authority: Literal["non_authorizing"] = "non_authorizing"
    orchestration: Literal["host_mediated_only"] = "host_mediated_only"

    @field_validator("analysis_ref")
    @classmethod
    def _bounded_analysis_ref(cls, value: AnalysisRef) -> AnalysisRef:
        return _require_bounded_analysis_ref(value)

    @model_validator(mode="after")
    def _validate_bindings(self) -> ValidationHandoffRequest:
        if len(set(self.observation_requirements)) != len(self.observation_requirements):
            raise ValueError("observation requirements must be unique")
        if len(set(self.allowed_producer_modes)) != len(self.allowed_producer_modes):
            raise ValueError("producer modes must be unique")

        finding_refs = [subject.finding_ref for subject in self.subjects]
        if len(set(finding_refs)) != len(finding_refs):
            raise ValueError("handoff subjects must have unique finding refs")

        assets: dict[str, AssetBinding] = {}
        for subject in self.subjects:
            binding = subject.asset_binding
            prior = assets.get(binding.asset_ref)
            if prior is not None and prior != binding:
                raise ValueError("one asset_ref cannot carry conflicting atomic bindings")
            assets[binding.asset_ref] = binding

            mapping = binding.target_mapping
            if self.analysis_ref.analysis_kind is AnalysisKind.LOCAL:
                if mapping is None:
                    raise ValueError("local live-target handoff requires a signed target mapping")
                if mapping.local_analysis_revision != self.analysis_ref.analysis_revision:
                    raise ValueError("target mapping analysis revision is stale")
                if mapping.scope_claim_revision != self.scope_claim_revision:
                    raise ValueError("target mapping scope revision does not match the handoff")
                if mapping.observation_mode not in self.allowed_producer_modes:
                    raise ValueError("target mapping observation mode is not allowed by the handoff")
                if mapping.expires_at < self.expires_at:
                    raise ValueError("target mapping expires before the handoff")
            elif mapping is not None:
                raise ValueError("remote handoff must not carry a local target mapping")
        return self


class ValidationHandoff(ValidationHandoffRequest):
    """Server-minted immutable handoff; it still grants no external execution authority."""

    handoff_id: SafeToken
    handoff_digest: DigestToken
    issued_at: StrictNonNegativeInt

    @model_validator(mode="after")
    def _valid_lifetime(self) -> ValidationHandoff:
        if self.expires_at <= self.issued_at:
            raise ValueError("handoff expiry must be after issue time")
        return self


class ExternalObservationInput(ContractModel):
    """Bounded body-free input accepted from a stock host.

    Assurance and comparison are intentionally absent.  The journal derives the only admissible values
    after it verifies the handoff and subject binding.
    """

    handoff_id: SafeToken
    subject: ValidationSubject
    producer_mode: ProducerMode
    observation_kind: ObservationKind
    observation_state: ObservationState
    producer_observation_ref: SafeToken
    observed_at: StrictNonNegativeInt
    request_revision: SafeToken | None = None
    response_revision: SafeToken | None = None
    status_code: StrictStatusCode | None = None
    content_type_class: ContentTypeClass = ContentTypeClass.UNKNOWN
    content_length_bytes: StrictBoundedBytes | None = None
    completeness: CompletenessState
    truncated: StrictBool = False
    reason_codes: tuple[ObservationReasonCode, ...] = Field(default=(), max_length=10)

    @model_validator(mode="after")
    def _validate_state(self) -> ExternalObservationInput:
        if len(set(self.reason_codes)) != len(self.reason_codes):
            raise ValueError("observation reason codes must be unique")
        if self.truncated and self.completeness is CompletenessState.COMPLETE:
            raise ValueError("truncated observation cannot be complete")
        reports_truncation = ObservationReasonCode.RESPONSE_TRUNCATED in self.reason_codes
        if self.truncated != reports_truncation:
            raise ValueError("truncated state and reason code must agree")
        reports_manual_action = (
            ObservationReasonCode.USER_CONFIRMED_MANUAL_ACTION in self.reason_codes
        )
        if (self.producer_mode is ProducerMode.A1_MANUAL) != reports_manual_action:
            raise ValueError("manual producer mode requires its exact confirmation reason")
        return self


class ValidationEvidenceEvent(ExternalObservationInput):
    """Append-only server projection of one unverified external observation."""

    event_id: SafeToken
    event_digest: DigestToken
    head_sequence: StrictNonNegativeInt
    ordinal: StrictNonNegativeInt
    parent_evidence_revision: DigestToken
    evidence_revision: DigestToken
    recorded_at: StrictNonNegativeInt
    assurance: Literal["caller_asserted_unverified"] = "caller_asserted_unverified"
    comparison_state: Literal["comparison_unavailable"] = "comparison_unavailable"


class EvidenceHead(ContractModel):
    sequence: StrictNonNegativeInt
    revision: DigestToken


class EvidenceAppendResult(ContractModel):
    analysis_ref: AnalysisRef
    previous_head: EvidenceHead
    current_head: EvidenceHead
    accepted_count: StrictNonNegativeInt
    events: tuple[ValidationEvidenceEvent, ...] = Field(min_length=1, max_length=100)

    @model_validator(mode="after")
    def _consistent_transition(self) -> EvidenceAppendResult:
        if self.accepted_count != len(self.events):
            raise ValueError("accepted_count must equal the number of evidence events")
        if self.current_head.sequence != self.previous_head.sequence + 1:
            raise ValueError("evidence append must advance the head by exactly one")
        for ordinal, event in enumerate(self.events):
            if (
                event.ordinal != ordinal
                or event.head_sequence != self.current_head.sequence
                or event.parent_evidence_revision != self.previous_head.revision
                or event.evidence_revision != self.current_head.revision
            ):
                raise ValueError("evidence event does not bind the append transition")
        return self


class FeedbackAssessmentInput(ContractModel):
    """A typed assessment over cited observations; no arbitrary rationale/instruction text."""

    handoff_id: SafeToken
    subject_refs: tuple[SafeToken, ...] = Field(min_length=1, max_length=20)
    cited_evidence_refs: tuple[SafeToken, ...] = Field(min_length=1, max_length=100)
    assessment: FeedbackAssessment
    reason_codes: tuple[FeedbackReasonCode, ...] = Field(min_length=1, max_length=10)
    supersedes: tuple[SafeToken, ...] = Field(default=(), max_length=20)

    @model_validator(mode="after")
    def _unique_refs(self) -> FeedbackAssessmentInput:
        for name, values in (
            ("subject_refs", self.subject_refs),
            ("cited_evidence_refs", self.cited_evidence_refs),
            ("reason_codes", self.reason_codes),
            ("supersedes", self.supersedes),
        ):
            if len(set(values)) != len(values):
                raise ValueError(f"{name} must contain unique values")
        return self


class FeedbackEvent(FeedbackAssessmentInput):
    """Append-only feedback event; supersession never mutates an earlier event."""

    feedback_id: SafeToken
    feedback_digest: DigestToken
    head_sequence: StrictNonNegativeInt
    parent_evidence_revision: DigestToken
    evidence_revision: DigestToken
    recorded_at: StrictNonNegativeInt
    assurance: Literal["caller_asserted_unverified"] = "caller_asserted_unverified"


class FeedbackAppendResult(ContractModel):
    analysis_ref: AnalysisRef
    previous_head: EvidenceHead
    current_head: EvidenceHead
    event: FeedbackEvent

    @model_validator(mode="after")
    def _consistent_transition(self) -> FeedbackAppendResult:
        if (
            self.current_head.sequence != self.previous_head.sequence + 1
            or self.event.head_sequence != self.current_head.sequence
            or self.event.parent_evidence_revision != self.previous_head.revision
            or self.event.evidence_revision != self.current_head.revision
        ):
            raise ValueError("feedback event does not bind the append transition")
        return self


class CollaborationJournalContext(ContractModel):
    """Protected per-principal journal binding; never part of a model-visible handoff."""

    principal_id: SafeToken
    analysis_ref: AnalysisRef
    policy_revision: SafeToken

    @field_validator("analysis_ref")
    @classmethod
    def _bounded_analysis_ref(cls, value: AnalysisRef) -> AnalysisRef:
        return _require_bounded_analysis_ref(value)


class CollaborationSnapshot(ContractModel):
    """Verified protected-side state used by the future bounded query/service layer."""

    context: CollaborationJournalContext
    head: EvidenceHead
    head_history: tuple[EvidenceHead, ...] = Field(min_length=1, max_length=20_001)
    handoffs: tuple[ValidationHandoff, ...] = Field(max_length=1_000)
    evidence: tuple[ValidationEvidenceEvent, ...] = Field(max_length=10_000)
    feedback: tuple[FeedbackEvent, ...] = Field(max_length=10_000)

    @model_validator(mode="after")
    def _consistent_head(self) -> CollaborationSnapshot:
        if self.head != self.head_history[-1]:
            raise ValueError("snapshot head must be the final historical head")
        return self


class ValidationHandoffSummary(ContractModel):
    """Bounded reconnect view of one already-minted non-authorizing handoff."""

    handoff_id: SafeToken
    handoff_digest: DigestToken
    subject_refs: tuple[SafeToken, ...] = Field(min_length=1, max_length=20)
    issued_at: StrictNonNegativeInt
    expires_at: StrictNonNegativeInt


class CollaborationManifest(ContractModel):
    """Current collaboration lineage without protected context or evidence bodies."""

    analysis_ref: AnalysisRef
    evidence_head: EvidenceHead
    handoffs: tuple[ValidationHandoffSummary, ...] = Field(default=(), max_length=100)
    handoffs_truncated: StrictBool = False
    total: StrictNonNegativeInt
    returned: StrictNonNegativeInt
    truncated: StrictBool
    next_cursor: BoundedCursor | None = None
    evidence_event_count: StrictNonNegativeInt
    feedback_event_count: StrictNonNegativeInt
    assurance: Literal["caller_asserted_unverified"] = "caller_asserted_unverified"
    comparison_state: Literal["comparison_unavailable"] = "comparison_unavailable"
    active_integration_state: Literal["unavailable"] = "unavailable"
    journal_state: Literal["durable_sealed_sidecar"] = "durable_sealed_sidecar"

    @model_validator(mode="after")
    def _consistent_page(self) -> CollaborationManifest:
        if (
            self.returned != len(self.handoffs)
            or self.total < self.returned
            or self.handoffs_truncated is not self.truncated
            or self.truncated != (self.next_cursor is not None)
        ):
            raise ValueError("collaboration manifest counts and continuation must agree")
        return self


class ValidationEvidencePage(ContractModel):
    """Revision-pinned bounded page of immutable external observations."""

    analysis_ref: AnalysisRef
    evidence_head: EvidenceHead
    events: tuple[ValidationEvidenceEvent, ...] = Field(default=(), max_length=100)
    total: StrictNonNegativeInt
    returned: StrictNonNegativeInt
    truncated: StrictBool
    next_cursor: BoundedCursor | None = None

    @model_validator(mode="after")
    def _consistent_page(self) -> ValidationEvidencePage:
        if (
            self.returned != len(self.events)
            or self.total < self.returned
            or self.truncated != (self.next_cursor is not None)
        ):
            raise ValueError("validation evidence page counts and continuation must agree")
        return self


class FeedbackOverlayPage(ContractModel):
    """Revision-pinned bounded feedback overlay that never rewrites detector output."""

    analysis_ref: AnalysisRef
    evidence_head: EvidenceHead
    events: tuple[FeedbackEvent, ...] = Field(default=(), max_length=100)
    total: StrictNonNegativeInt
    returned: StrictNonNegativeInt
    truncated: StrictBool
    next_cursor: BoundedCursor | None = None

    @model_validator(mode="after")
    def _consistent_page(self) -> FeedbackOverlayPage:
        if (
            self.returned != len(self.events)
            or self.total < self.returned
            or self.truncated != (self.next_cursor is not None)
        ):
            raise ValueError("feedback overlay page counts and continuation must agree")
        return self
