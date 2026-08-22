"""Shadow-only PF-PROJECTION contract for one canonical finding across all report channels.

The production console, JSON, SARIF, Dashboard, public-MCP, and privileged-MCP adapters are
intentionally not wired to this module.  It inventories their current boundaries and defines the
raw-free target contract that a later implementation gate can adopt without changing finding
semantics during preflight.

The contract consumes, but never recreates, the three preceding authorities:

* :mod:`decision_state` owns disposition, membership, and triage;
* :mod:`semantic_sarg` owns the raw-free occurrence identity used only inside a keyed binding; and
* :mod:`secret_identity` owns authenticated report-local secret grouping.  Verified internal group
  tokens are reduced to report-local integer ordinals and are never retained by a projection DTO.

No function here reads or writes a report, calls a renderer, sanitizes text, or persists data.
Public text must carry an attestation naming an existing redaction path before this shadow projector
will accept it.
"""

from __future__ import annotations

import hashlib
import hmac
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from enum import Enum
from types import MappingProxyType
from typing import Any, Final, Literal, TypeAlias, cast

from pydantic import BaseModel, ConfigDict, Field, StrictStr, ValidationError, model_validator

from bundleInspector.core.decision_state import DecisionState
from bundleInspector.core.secret_identity import (
    IdentityVerificationResult,
    resolve_secret_identity_groups,
)
from bundleInspector.core.semantic_sarg import SargOccurrenceIdentity
from bundleInspector.mcp_server.contract.canonical import (
    CanonicalizationError,
    canonical_json_bytes,
)

PROJECTION_SCHEMA_REVISION: Final[Literal["projection-v3"]] = "projection-v3"
PROJECTION_CANONICALIZATION_REVISION: Final[Literal["canonical-ijson-v1"]] = "canonical-ijson-v1"
PROJECTION_BINDING_ALGORITHM: Final[Literal["hmac-sha256"]] = "hmac-sha256"
PROJECTION_BINDING_KEY_BYTES = 32
PROJECTION_COMPLETENESS_ISSUE: Final[Literal["projection_contract_unavailable"]] = (
    "projection_contract_unavailable"
)

_PROJECTION_KEY_DOMAIN = b"bundleinspector/pf-projection/key/v3\x00"
_PROJECTION_BINDING_DOMAIN = b"bundleinspector/pf-projection/binding/v3\x00"
_PROJECTION_REPORT_REF_DOMAIN = b"bundleinspector/pf-projection/report-ref/v3\x00"
_PROJECTION_FINDING_REF_DOMAIN = b"bundleinspector/pf-projection/finding-ref/v3\x00"
_PROJECTION_DECISION_REF_DOMAIN = b"bundleinspector/pf-projection/decision-ref/v3\x00"

_MAX_IJSON_INTEGER = (1 << 53) - 1
_LOWER_HEX_64 = re.compile(r"[0-9a-f]{64}\Z")
_KEY_ID = re.compile(r"[a-z0-9][a-z0-9._-]{0,63}\Z")
_CONTRACT_CODE = re.compile(r"[a-z][a-z0-9._-]{0,127}\Z")
_OPAQUE_REF = re.compile(r"[a-z_]+-[0-9a-f]{64}\Z")


class _ClosedProjectionModel(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, revalidate_instances="always")


def _validate_text(value: object, *, name: str, max_length: int = 4096) -> str:
    if type(value) is not str or not value or len(value) > max_length:
        raise ValueError(f"{name}_invalid")
    if any("\ud800" <= character <= "\udfff" for character in value):
        raise ValueError(f"{name}_invalid")
    return value


def _validate_code(value: object, *, name: str) -> str:
    text = _validate_text(value, name=name, max_length=128)
    if _CONTRACT_CODE.fullmatch(text) is None:
        raise ValueError(f"{name}_invalid")
    return text


class ProjectionChannel(str, Enum):
    CONSOLE = "console"
    JSON = "json"
    SARIF = "sarif"
    DASHBOARD = "dashboard"
    PUBLIC_MCP = "public_mcp"
    PRIVILEGED_MCP = "privileged_mcp"


ALL_PROJECTION_CHANNELS: tuple[ProjectionChannel, ...] = tuple(ProjectionChannel)


class ProjectionAudience(str, Enum):
    PUBLIC = "public"
    PRIVILEGED = "privileged"


class ProjectionRedactionPath(str, Enum):
    """Existing paths that may attest raw-free text; this module is not a sanitizer."""

    REPORT_SANITIZER = "reporter.redaction.sanitize_report_copy"
    PUBLIC_PROJECTOR = "reporter.public_view.PublicReportProjector"
    PRIVILEGED_PROJECTOR = "mcp_server.privileged.projector.PrivilegedAnalysisProjector"


class ProjectionOwnershipState(str, Enum):
    FIRST_PARTY = "first_party"
    THIRD_PARTY = "third_party"
    UNKNOWN = "unknown"


class ProjectionMethodState(str, Enum):
    KNOWN = "known"
    UNKNOWN = "unknown"
    NOT_APPLICABLE = "not_applicable"


class ProjectionCoverageState(str, Enum):
    COMPLETE = "complete"
    INCOMPLETE = "incomplete"
    UNKNOWN = "unknown"


class ProjectionEvidenceQuality(str, Enum):
    VERIFIED = "verified"
    OBSERVED = "observed"
    INFERRED = "inferred"
    UNKNOWN = "unknown"


class RedactedText(_ClosedProjectionModel):
    """Text attested as having traversed an existing redaction path."""

    value: StrictStr = Field(min_length=1, max_length=4096)
    redaction_path: ProjectionRedactionPath

    @model_validator(mode="after")
    def _ijson_text(self) -> RedactedText:
        _validate_text(self.value, name="redacted_text")
        return self


class ProjectionSourceLocation(_ClosedProjectionModel):
    uri: RedactedText
    line: int = Field(ge=0, le=_MAX_IJSON_INTEGER, strict=True)
    column: int = Field(ge=0, le=_MAX_IJSON_INTEGER, strict=True)
    end_line: int | None = Field(default=None, ge=0, le=_MAX_IJSON_INTEGER, strict=True)
    end_column: int | None = Field(default=None, ge=0, le=_MAX_IJSON_INTEGER, strict=True)

    @model_validator(mode="after")
    def _ordered_range(self) -> ProjectionSourceLocation:
        if self.end_line is not None and self.end_line < self.line:
            raise ValueError("projection_source_range_invalid")
        if (
            self.end_line == self.line
            and self.end_column is not None
            and self.end_column < self.column
        ):
            raise ValueError("projection_source_range_invalid")
        return self


class ProjectionSemanticTuple(_ClosedProjectionModel):
    """The six semantic facts that every adapter must preserve without recomputation."""

    disposition: str
    membership: str
    triage_state: str
    ownership: ProjectionOwnershipState
    method_state: ProjectionMethodState
    coverage_state: ProjectionCoverageState

    @classmethod
    def from_record(cls, record: CanonicalFindingRecordV3) -> ProjectionSemanticTuple:
        state = DecisionState.model_validate(record.decision_state)
        return cls(
            disposition=state.disposition.value,
            membership=state.membership.value,
            triage_state=state.triage_state.value,
            ownership=record.ownership,
            method_state=record.method_state,
            coverage_state=record.coverage_state,
        )


@dataclass(frozen=True, slots=True)
class CanonicalFindingRecordV3:
    """Internal raw-free source record for projection conformance.

    ``occurrence_identity`` remains internal and is used only as HMAC input.  A secret record cannot
    carry ``public_value``; it must carry a masked/redacted ``public_template`` instead.
    """

    report_id: str = field(repr=False)
    report_revision: str
    finding_id: str = field(repr=False)
    decision_id: str = field(repr=False)
    policy_revision: str
    proof_digest: str
    category: str
    title: RedactedText
    decision_state: DecisionState
    occurrence_identity: SargOccurrenceIdentity = field(repr=False)
    ownership: ProjectionOwnershipState
    method_state: ProjectionMethodState
    coverage_state: ProjectionCoverageState
    public_value: RedactedText | None = None
    public_template: RedactedText | None = None
    source_location: ProjectionSourceLocation | None = None
    evidence_quality: ProjectionEvidenceQuality = ProjectionEvidenceQuality.UNKNOWN
    review_context: tuple[RedactedText, ...] = ()
    privileged_evidence: tuple[RedactedText, ...] = ()
    version: Literal[3] = 3
    schema_revision: Literal["projection-v3"] = PROJECTION_SCHEMA_REVISION

    def __post_init__(self) -> None:
        _validate_text(self.report_id, name="report_id", max_length=256)
        _validate_text(self.report_revision, name="report_revision", max_length=256)
        _validate_text(self.finding_id, name="finding_id", max_length=256)
        _validate_text(self.decision_id, name="decision_id", max_length=256)
        _validate_text(self.policy_revision, name="policy_revision", max_length=256)
        _validate_code(self.category, name="category")
        if type(self.proof_digest) is not str or _LOWER_HEX_64.fullmatch(self.proof_digest) is None:
            raise ValueError("proof_digest_invalid")
        if type(self.title) is not RedactedText:
            raise TypeError("title_must_be_redacted_text")
        if type(self.decision_state) is not DecisionState:
            raise TypeError("decision_state_must_be_pf_state")
        object.__setattr__(
            self,
            "decision_state",
            DecisionState.model_validate(self.decision_state),
        )
        if type(self.occurrence_identity) is not SargOccurrenceIdentity:
            raise TypeError("occurrence_identity_must_be_sarg_identity")
        if not isinstance(self.ownership, ProjectionOwnershipState):
            raise TypeError("ownership_must_be_projection_state")
        if not isinstance(self.method_state, ProjectionMethodState):
            raise TypeError("method_state_must_be_projection_state")
        if not isinstance(self.coverage_state, ProjectionCoverageState):
            raise TypeError("coverage_state_must_be_projection_state")
        if not isinstance(self.evidence_quality, ProjectionEvidenceQuality):
            raise TypeError("evidence_quality_must_be_projection_state")
        if self.public_value is not None and type(self.public_value) is not RedactedText:
            raise TypeError("public_value_must_be_redacted_text")
        if self.public_template is not None and type(self.public_template) is not RedactedText:
            raise TypeError("public_template_must_be_redacted_text")
        if (
            self.source_location is not None
            and type(self.source_location) is not ProjectionSourceLocation
        ):
            raise TypeError("source_location_must_be_projection_location")
        for name, values in (
            ("review_context", self.review_context),
            ("privileged_evidence", self.privileged_evidence),
        ):
            if type(values) is not tuple or any(type(item) is not RedactedText for item in values):
                raise TypeError(f"{name}_must_be_redacted_text_tuple")
        if self.schema_revision != PROJECTION_SCHEMA_REVISION or self.version != 3:
            raise ValueError("projection_record_revision_unsupported")
        if self.category == "secret":
            if self.public_value is not None:
                raise ValueError("secret_public_value_forbidden_use_template")
            if self.public_template is None:
                raise ValueError("secret_public_template_required")

    @property
    def is_secret(self) -> bool:
        return self.category == "secret"


class FindingSecretOrdinal(_ClosedProjectionModel):
    finding_id: StrictStr = Field(min_length=1, max_length=256, repr=False)
    ordinal: int = Field(ge=1, le=_MAX_IJSON_INTEGER, strict=True)


@dataclass(frozen=True, slots=True)
class SecretOrdinalTable:
    """Verified report-local ordinal map; it deliberately contains no group-token field."""

    report_id: str = field(repr=False)
    identity_revision: int
    entries: tuple[FindingSecretOrdinal, ...]

    def __post_init__(self) -> None:
        _validate_text(self.report_id, name="report_id", max_length=256)
        if (
            type(self.identity_revision) is not int
            or not 1 <= self.identity_revision <= _MAX_IJSON_INTEGER
        ):
            raise ValueError("identity_revision_invalid")
        if type(self.entries) is not tuple or any(
            type(entry) is not FindingSecretOrdinal for entry in self.entries
        ):
            raise TypeError("secret_ordinal_entries_must_be_typed_tuple")
        finding_ids = tuple(entry.finding_id for entry in self.entries)
        if finding_ids != tuple(sorted(finding_ids)) or len(set(finding_ids)) != len(finding_ids):
            raise ValueError("secret_ordinal_entries_not_canonical")

    def ordinal_for(self, finding_id: str) -> int | None:
        for entry in self.entries:
            if hmac.compare_digest(entry.finding_id, finding_id):
                return entry.ordinal
        return None


class SecretOrdinalStatus(str, Enum):
    AVAILABLE = "available"
    UNAVAILABLE = "unavailable"


class SecretOrdinalFailureReason(str, Enum):
    IDENTITY_UNVERIFIED = "identity_unverified"
    WRONG_REPORT = "wrong_report"
    REPORT_MAPPING_MISMATCH = "report_mapping_mismatch"
    MALFORMED_INPUT = "malformed_input"


@dataclass(frozen=True, slots=True)
class SecretOrdinalResult:
    status: SecretOrdinalStatus
    table: SecretOrdinalTable | None
    failure_reason: SecretOrdinalFailureReason | None

    def __post_init__(self) -> None:
        if self.status is SecretOrdinalStatus.AVAILABLE:
            if self.table is None or self.failure_reason is not None:
                raise ValueError("available_secret_ordinal_result_inconsistent")
        elif self.table is not None or self.failure_reason is None:
            raise ValueError("unavailable_secret_ordinal_result_inconsistent")


def _secret_ordinal_failure(reason: SecretOrdinalFailureReason) -> SecretOrdinalResult:
    return SecretOrdinalResult(
        status=SecretOrdinalStatus.UNAVAILABLE,
        table=None,
        failure_reason=reason,
    )


def build_secret_ordinal_table(
    verification: IdentityVerificationResult,
    *,
    report_id: str,
    finding_ids: Sequence[str],
) -> SecretOrdinalResult:
    """Reduce verified internal group tokens to stable report-local integer ordinals.

    The temporary token map is cleared before return.  Failed, mismatched, or partial authorities
    never yield ordinals and therefore cannot accidentally merge masked values.
    """

    try:
        _validate_text(report_id, name="report_id", max_length=256)
        normalized_ids = tuple(sorted(finding_ids))
        if (
            not normalized_ids
            or len(set(normalized_ids)) != len(normalized_ids)
            or any(type(item) is not str for item in normalized_ids)
        ):
            return _secret_ordinal_failure(SecretOrdinalFailureReason.MALFORMED_INPUT)
        for finding_id in normalized_ids:
            _validate_text(finding_id, name="finding_id", max_length=256)
    except (TypeError, UnicodeError, ValueError):
        return _secret_ordinal_failure(SecretOrdinalFailureReason.MALFORMED_INPUT)
    if type(verification) is not IdentityVerificationResult or not verification.verified:
        return _secret_ordinal_failure(SecretOrdinalFailureReason.IDENTITY_UNVERIFIED)
    authority = verification.authority
    if authority is None:
        return _secret_ordinal_failure(SecretOrdinalFailureReason.IDENTITY_UNVERIFIED)
    if not hmac.compare_digest(authority.report_id, report_id):
        return _secret_ordinal_failure(SecretOrdinalFailureReason.WRONG_REPORT)

    resolved = resolve_secret_identity_groups(verification, normalized_ids)
    if len(resolved) != len(normalized_ids) or any(
        not item.merge_allowed or item.group_token is None for item in resolved
    ):
        return _secret_ordinal_failure(SecretOrdinalFailureReason.REPORT_MAPPING_MISMATCH)

    token_ordinals: dict[str, int] = {}
    entries: list[FindingSecretOrdinal] = []
    try:
        for item in resolved:
            token = item.group_token
            assert token is not None
            ordinal = token_ordinals.get(token)
            if ordinal is None:
                ordinal = len(token_ordinals) + 1
                token_ordinals[token] = ordinal
            entries.append(FindingSecretOrdinal(finding_id=item.finding_id, ordinal=ordinal))
        table = SecretOrdinalTable(
            report_id=report_id,
            identity_revision=authority.issuance_revision,
            entries=tuple(entries),
        )
        return SecretOrdinalResult(
            status=SecretOrdinalStatus.AVAILABLE,
            table=table,
            failure_reason=None,
        )
    finally:
        token_ordinals.clear()


@dataclass(frozen=True, slots=True)
class ProjectionBindingKey:
    key_id: str
    material: bytes = field(repr=False)

    def __post_init__(self) -> None:
        if type(self.key_id) is not str or _KEY_ID.fullmatch(self.key_id) is None:
            raise ValueError("projection_binding_key_id_invalid")
        if type(self.material) is not bytes or len(self.material) != PROJECTION_BINDING_KEY_BYTES:
            raise ValueError("projection_binding_key_invalid")


class ProjectionDecisionBinding(_ClosedProjectionModel):
    algorithm: Literal["hmac-sha256"] = PROJECTION_BINDING_ALGORITHM
    canonicalization_revision: Literal["canonical-ijson-v1"] = PROJECTION_CANONICALIZATION_REVISION
    key_id: StrictStr = Field(pattern=r"^[a-z0-9][a-z0-9._-]{0,63}$")
    decision_ref: StrictStr = Field(pattern=r"^decision-[0-9a-f]{64}$")
    policy_revision: StrictStr = Field(min_length=1, max_length=256)
    proof_digest: StrictStr = Field(pattern=r"^[0-9a-f]{64}$")
    binding_digest: StrictStr = Field(pattern=r"^[0-9a-f]{64}$")


class _CommonPayload(_ClosedProjectionModel):
    category: StrictStr = Field(min_length=1, max_length=128)
    title: StrictStr = Field(min_length=1, max_length=4096)
    semantic_tuple: ProjectionSemanticTuple
    source_location: ProjectionSourceLocation | None = None
    secret_group_ordinal: int | None = Field(
        default=None,
        ge=1,
        le=_MAX_IJSON_INTEGER,
        strict=True,
    )


class ConsoleFindingPayloadV3(_CommonPayload):
    review_context: tuple[StrictStr, ...] = ()


class JsonFindingPayloadV3(_CommonPayload):
    public_value: StrictStr | None = Field(default=None, min_length=1, max_length=4096)
    public_template: StrictStr | None = Field(default=None, min_length=1, max_length=4096)
    evidence_quality: ProjectionEvidenceQuality
    review_context: tuple[StrictStr, ...] = ()


class SarifFindingPayloadV3(_CommonPayload):
    evidence_quality: ProjectionEvidenceQuality


class DashboardFindingPayloadV3(_CommonPayload):
    public_value: StrictStr | None = Field(default=None, min_length=1, max_length=4096)
    public_template: StrictStr | None = Field(default=None, min_length=1, max_length=4096)
    evidence_quality: ProjectionEvidenceQuality
    review_context: tuple[StrictStr, ...] = ()


class PublicMcpFindingPayloadV3(_CommonPayload):
    public_value: StrictStr | None = Field(default=None, min_length=1, max_length=4096)
    public_template: StrictStr | None = Field(default=None, min_length=1, max_length=4096)
    evidence_quality: ProjectionEvidenceQuality
    review_context: tuple[StrictStr, ...] = ()


class PrivilegedMcpFindingPayloadV3(_CommonPayload):
    public_value: StrictStr | None = Field(default=None, min_length=1, max_length=4096)
    public_template: StrictStr | None = Field(default=None, min_length=1, max_length=4096)
    evidence_quality: ProjectionEvidenceQuality
    review_context: tuple[StrictStr, ...] = ()
    privileged_evidence: tuple[StrictStr, ...] = ()


class _FindingProjectionEnvelopeV3(_ClosedProjectionModel):
    version: Literal[3] = 3
    schema_revision: Literal["projection-v3"] = PROJECTION_SCHEMA_REVISION
    report_ref: StrictStr = Field(pattern=r"^report-[0-9a-f]{64}$")
    finding_ref: StrictStr = Field(pattern=r"^[a-z_]+-[0-9a-f]{64}$")
    decision_binding: ProjectionDecisionBinding


class ConsoleFindingProjectionV3(_FindingProjectionEnvelopeV3):
    channel: Literal[ProjectionChannel.CONSOLE] = ProjectionChannel.CONSOLE
    payload: ConsoleFindingPayloadV3


class JsonFindingProjectionV3(_FindingProjectionEnvelopeV3):
    channel: Literal[ProjectionChannel.JSON] = ProjectionChannel.JSON
    payload: JsonFindingPayloadV3


class SarifFindingProjectionV3(_FindingProjectionEnvelopeV3):
    channel: Literal[ProjectionChannel.SARIF] = ProjectionChannel.SARIF
    payload: SarifFindingPayloadV3


class DashboardFindingProjectionV3(_FindingProjectionEnvelopeV3):
    channel: Literal[ProjectionChannel.DASHBOARD] = ProjectionChannel.DASHBOARD
    payload: DashboardFindingPayloadV3


class PublicMcpFindingProjectionV3(_FindingProjectionEnvelopeV3):
    channel: Literal[ProjectionChannel.PUBLIC_MCP] = ProjectionChannel.PUBLIC_MCP
    payload: PublicMcpFindingPayloadV3


class PrivilegedMcpFindingProjectionV3(_FindingProjectionEnvelopeV3):
    channel: Literal[ProjectionChannel.PRIVILEGED_MCP] = ProjectionChannel.PRIVILEGED_MCP
    payload: PrivilegedMcpFindingPayloadV3


FindingProjectionV3: TypeAlias = (
    ConsoleFindingProjectionV3
    | JsonFindingProjectionV3
    | SarifFindingProjectionV3
    | DashboardFindingProjectionV3
    | PublicMcpFindingProjectionV3
    | PrivilegedMcpFindingProjectionV3
)

_PAYLOAD_MODEL_BY_CHANNEL: Mapping[ProjectionChannel, type[_CommonPayload]] = MappingProxyType(
    {
        ProjectionChannel.CONSOLE: ConsoleFindingPayloadV3,
        ProjectionChannel.JSON: JsonFindingPayloadV3,
        ProjectionChannel.SARIF: SarifFindingPayloadV3,
        ProjectionChannel.DASHBOARD: DashboardFindingPayloadV3,
        ProjectionChannel.PUBLIC_MCP: PublicMcpFindingPayloadV3,
        ProjectionChannel.PRIVILEGED_MCP: PrivilegedMcpFindingPayloadV3,
    }
)

_ENVELOPE_MODEL_BY_CHANNEL: Mapping[
    ProjectionChannel,
    type[_FindingProjectionEnvelopeV3],
] = MappingProxyType(
    {
        ProjectionChannel.CONSOLE: ConsoleFindingProjectionV3,
        ProjectionChannel.JSON: JsonFindingProjectionV3,
        ProjectionChannel.SARIF: SarifFindingProjectionV3,
        ProjectionChannel.DASHBOARD: DashboardFindingProjectionV3,
        ProjectionChannel.PUBLIC_MCP: PublicMcpFindingProjectionV3,
        ProjectionChannel.PRIVILEGED_MCP: PrivilegedMcpFindingProjectionV3,
    }
)

PROJECTION_ENVELOPE_FIELD_ALLOWLIST = tuple(
    sorted(
        {
            "version",
            "schema_revision",
            "channel",
            "report_ref",
            "finding_ref",
            "decision_binding",
            "payload",
        }
    )
)


@dataclass(frozen=True, slots=True)
class ProjectionAdapterInventoryItem:
    channel: ProjectionChannel
    audience: ProjectionAudience
    adapter_schema: str
    production_module: str
    production_symbol: str
    redaction_anchors: tuple[str, ...]
    payload_field_allowlist: tuple[str, ...]
    semantic_tuple_source: Literal["canonical_only"] = "canonical_only"
    secret_identity_boundary: Literal["report_local_ordinal_only"] = "report_local_ordinal_only"
    production_wired: Literal[False] = False


def _allowlist(channel: ProjectionChannel) -> tuple[str, ...]:
    return tuple(sorted(_PAYLOAD_MODEL_BY_CHANNEL[channel].model_fields))


PROJECTION_ADAPTER_INVENTORY: tuple[ProjectionAdapterInventoryItem, ...] = (
    ProjectionAdapterInventoryItem(
        channel=ProjectionChannel.CONSOLE,
        audience=ProjectionAudience.PUBLIC,
        adapter_schema="ConsoleFindingProjection/v3",
        production_module="bundleInspector.cli",
        production_symbol="_finding_row",
        redaction_anchors=("Finding.masked_value",),
        payload_field_allowlist=_allowlist(ProjectionChannel.CONSOLE),
    ),
    ProjectionAdapterInventoryItem(
        channel=ProjectionChannel.JSON,
        audience=ProjectionAudience.PUBLIC,
        adapter_schema="JsonFindingProjection/v3",
        production_module="bundleInspector.reporter.json_reporter",
        production_symbol="JSONReporter.generate",
        redaction_anchors=("reporter.redaction.sanitize_report_copy",),
        payload_field_allowlist=_allowlist(ProjectionChannel.JSON),
    ),
    ProjectionAdapterInventoryItem(
        channel=ProjectionChannel.SARIF,
        audience=ProjectionAudience.PUBLIC,
        adapter_schema="SarifFindingProjection/v3",
        production_module="bundleInspector.reporter.sarif_reporter",
        production_symbol="SARIFReporter._finding_to_result",
        redaction_anchors=("Finding.masked_value", "Evidence.snippet"),
        payload_field_allowlist=_allowlist(ProjectionChannel.SARIF),
    ),
    ProjectionAdapterInventoryItem(
        channel=ProjectionChannel.DASHBOARD,
        audience=ProjectionAudience.PUBLIC,
        adapter_schema="DashboardFindingProjection/v3",
        production_module="bundleInspector.reporter.dashboard_viewmodel",
        production_symbol="build_view_model",
        redaction_anchors=("reporter.redaction.sanitize_report_copy",),
        payload_field_allowlist=_allowlist(ProjectionChannel.DASHBOARD),
    ),
    ProjectionAdapterInventoryItem(
        channel=ProjectionChannel.PUBLIC_MCP,
        audience=ProjectionAudience.PUBLIC,
        adapter_schema="PublicFindingProjection/v3",
        production_module="bundleInspector.reporter.public_view",
        production_symbol="PublicReportProjector._finding_payload",
        redaction_anchors=(
            "PublicReportProjector._public_text",
            "PublicReportProjector._public_uri",
        ),
        payload_field_allowlist=_allowlist(ProjectionChannel.PUBLIC_MCP),
    ),
    ProjectionAdapterInventoryItem(
        channel=ProjectionChannel.PRIVILEGED_MCP,
        audience=ProjectionAudience.PRIVILEGED,
        adapter_schema="PrivilegedMcpFindingProjection/v3",
        production_module="bundleInspector.mcp_server.privileged.projector",
        production_symbol="PrivilegedAnalysisProjector._finding_summary_payload",
        redaction_anchors=(
            "PrivilegedAnalysisProjector._redact",
            "PublicReportProjector secret replacements",
        ),
        payload_field_allowlist=_allowlist(ProjectionChannel.PRIVILEGED_MCP),
    ),
)

PROJECTION_ADAPTER_BY_CHANNEL: Mapping[ProjectionChannel, ProjectionAdapterInventoryItem] = (
    MappingProxyType({item.channel: item for item in PROJECTION_ADAPTER_INVENTORY})
)

FORBIDDEN_PUBLIC_FIELD_NAMES = frozenset(
    {
        "extracted_value",
        "group_token",
        "internal_group_token",
        "raw_secret",
        "secret_identity_token",
        "subject_sha256",
        "value_hash",
    }
)


class ProjectionFailureReason(str, Enum):
    MALFORMED_CANONICAL_RECORD = "malformed_canonical_record"
    BINDING_KEY_INVALID = "binding_key_invalid"
    SECRET_IDENTITY_UNVERIFIED = "secret_identity_unverified"
    SECRET_ORDINAL_WRONG_REPORT = "secret_ordinal_wrong_report"
    SECRET_ORDINAL_MISSING = "secret_ordinal_missing"
    INCOMPLETE_CHANNEL_SET = "incomplete_channel_set"
    DUPLICATE_CHANNEL = "duplicate_channel"
    MALFORMED_PROJECTION = "malformed_projection"
    ALLOWLIST_VIOLATION = "allowlist_violation"
    FORBIDDEN_PUBLIC_FIELD = "forbidden_public_field"
    SEMANTIC_TUPLE_MISMATCH = "semantic_tuple_mismatch"
    DECISION_BINDING_MISMATCH = "decision_binding_mismatch"
    PAYLOAD_MISMATCH = "payload_mismatch"


@dataclass(frozen=True, slots=True)
class ProjectionFailureContractItem:
    reason: ProjectionFailureReason
    completeness_issue: Literal["projection_contract_unavailable"] = PROJECTION_COMPLETENESS_ISSUE
    canonical_record_retained: Literal[True] = True
    derived_block_available: Literal[False] = False
    stale_or_partial_summary_emitted: Literal[False] = False


PROJECTION_FAILURE_CONTRACT: Mapping[
    ProjectionFailureReason,
    ProjectionFailureContractItem,
] = MappingProxyType(
    {reason: ProjectionFailureContractItem(reason=reason) for reason in ProjectionFailureReason}
)


class ProjectionBatchStatus(str, Enum):
    AVAILABLE = "available"
    UNAVAILABLE = "unavailable"


class ProjectionBatchResult(_ClosedProjectionModel):
    status: ProjectionBatchStatus
    projections: tuple[FindingProjectionV3, ...] = ()
    failure_reason: ProjectionFailureReason | None = None
    completeness_issues: tuple[StrictStr, ...] = ()
    canonical_record_retained: Literal[True] = True
    derived_block_available: bool
    stale_or_partial_summary_emitted: Literal[False] = False

    @model_validator(mode="after")
    def _closed_result(self) -> ProjectionBatchResult:
        if self.status is ProjectionBatchStatus.AVAILABLE:
            channels = tuple(item.channel for item in self.projections)
            if (
                channels != ALL_PROJECTION_CHANNELS
                or self.failure_reason is not None
                or self.completeness_issues
                or not self.derived_block_available
            ):
                raise ValueError("available_projection_result_inconsistent")
        elif (
            self.projections
            or self.failure_reason is None
            or self.completeness_issues != (PROJECTION_COMPLETENESS_ISSUE,)
            or self.derived_block_available
        ):
            raise ValueError("unavailable_projection_result_inconsistent")
        return self


def _projection_failure(reason: ProjectionFailureReason) -> ProjectionBatchResult:
    return ProjectionBatchResult(
        status=ProjectionBatchStatus.UNAVAILABLE,
        projections=(),
        failure_reason=reason,
        completeness_issues=(PROJECTION_COMPLETENESS_ISSUE,),
        derived_block_available=False,
    )


def _derived_key(key: ProjectionBindingKey) -> bytes:
    if type(key) is not ProjectionBindingKey:
        raise TypeError("projection_binding_key_must_be_typed")
    return hmac.new(key.material, _PROJECTION_KEY_DOMAIN, hashlib.sha256).digest()


def _hmac_hex(key: bytes, domain: bytes, value: bytes) -> str:
    message = domain + len(value).to_bytes(8, "big") + value
    return hmac.new(key, message, hashlib.sha256).hexdigest()


def _semantic_binding_material(
    record: CanonicalFindingRecordV3,
    semantic_tuple: ProjectionSemanticTuple,
    secret_group_ordinal: int | None,
) -> dict[str, Any]:
    identity = record.occurrence_identity
    return {
        "schema_revision": PROJECTION_SCHEMA_REVISION,
        "report_id": record.report_id,
        "report_revision": record.report_revision,
        "finding_id": record.finding_id,
        "decision_id": record.decision_id,
        "policy_revision": record.policy_revision,
        "proof_digest": record.proof_digest,
        "semantic_tuple": semantic_tuple.model_dump(mode="json"),
        "occurrence_identity": {
            "file_hash": identity.file_hash,
            "source_start": identity.source_start,
            "source_end": identity.source_end,
            "subject_sha256": identity.subject_sha256,
        },
        "secret_group_ordinal": secret_group_ordinal,
    }


def projection_binding_digest(
    record: CanonicalFindingRecordV3,
    *,
    semantic_tuple: ProjectionSemanticTuple,
    secret_group_ordinal: int | None,
    key: ProjectionBindingKey,
) -> str:
    """Return the channel-independent MAC binding one record to its exact semantic tuple."""

    encoded = canonical_json_bytes(
        _semantic_binding_material(record, semantic_tuple, secret_group_ordinal)
    )
    return _hmac_hex(_derived_key(key), _PROJECTION_BINDING_DOMAIN, encoded)


def _wire_location(location: ProjectionSourceLocation | None) -> dict[str, Any] | None:
    if location is None:
        return None
    return {
        "uri": {
            "value": location.uri.value,
            "redaction_path": location.uri.redaction_path.value,
        },
        "line": location.line,
        "column": location.column,
        "end_line": location.end_line,
        "end_column": location.end_column,
    }


def _decision_binding(
    record: CanonicalFindingRecordV3,
    semantic_tuple: ProjectionSemanticTuple,
    ordinal: int | None,
    key: ProjectionBindingKey,
) -> ProjectionDecisionBinding:
    derived = _derived_key(key)
    decision_bytes = canonical_json_bytes(
        {
            "report_id": record.report_id,
            "report_revision": record.report_revision,
            "decision_id": record.decision_id,
        }
    )
    return ProjectionDecisionBinding(
        key_id=key.key_id,
        decision_ref=f"decision-{_hmac_hex(derived, _PROJECTION_DECISION_REF_DOMAIN, decision_bytes)}",
        policy_revision=record.policy_revision,
        proof_digest=record.proof_digest,
        binding_digest=projection_binding_digest(
            record,
            semantic_tuple=semantic_tuple,
            secret_group_ordinal=ordinal,
            key=key,
        ),
    )


def _projection_refs(
    record: CanonicalFindingRecordV3,
    channel: ProjectionChannel,
    key: ProjectionBindingKey,
) -> tuple[str, str]:
    derived = _derived_key(key)
    report_bytes = canonical_json_bytes(
        {"report_id": record.report_id, "report_revision": record.report_revision}
    )
    finding_bytes = canonical_json_bytes(
        {
            "channel": channel.value,
            "report_id": record.report_id,
            "report_revision": record.report_revision,
            "finding_id": record.finding_id,
        }
    )
    return (
        f"report-{_hmac_hex(derived, _PROJECTION_REPORT_REF_DOMAIN, report_bytes)}",
        f"{channel.value}-{_hmac_hex(derived, _PROJECTION_FINDING_REF_DOMAIN, finding_bytes)}",
    )


def _secret_ordinal(
    record: CanonicalFindingRecordV3,
    table: SecretOrdinalTable | None,
) -> tuple[int | None, ProjectionFailureReason | None]:
    if not record.is_secret:
        return None, None
    if table is None:
        return None, ProjectionFailureReason.SECRET_IDENTITY_UNVERIFIED
    if not hmac.compare_digest(table.report_id, record.report_id):
        return None, ProjectionFailureReason.SECRET_ORDINAL_WRONG_REPORT
    ordinal = table.ordinal_for(record.finding_id)
    if ordinal is None:
        return None, ProjectionFailureReason.SECRET_ORDINAL_MISSING
    return ordinal, None


def _project_channel(
    record: CanonicalFindingRecordV3,
    channel: ProjectionChannel,
    semantic_tuple: ProjectionSemanticTuple,
    ordinal: int | None,
    binding: ProjectionDecisionBinding,
    key: ProjectionBindingKey,
) -> FindingProjectionV3:
    payload_values: dict[str, Any] = {
        "category": record.category,
        "title": record.title.value,
        "semantic_tuple": semantic_tuple,
        "source_location": _wire_location(record.source_location),
        "secret_group_ordinal": ordinal,
        "public_value": record.public_value.value if record.public_value is not None else None,
        "public_template": (
            record.public_template.value if record.public_template is not None else None
        ),
        "evidence_quality": record.evidence_quality,
        "review_context": tuple(item.value for item in record.review_context),
        "privileged_evidence": tuple(item.value for item in record.privileged_evidence),
    }
    payload_model = _PAYLOAD_MODEL_BY_CHANNEL[channel]
    payload = payload_model.model_validate(
        {name: payload_values[name] for name in payload_model.model_fields}
    )
    report_ref, finding_ref = _projection_refs(record, channel, key)
    envelope_model = _ENVELOPE_MODEL_BY_CHANNEL[channel]
    return cast(
        FindingProjectionV3,
        envelope_model.model_validate(
            {
                "channel": channel,
                "report_ref": report_ref,
                "finding_ref": finding_ref,
                "decision_binding": binding,
                "payload": payload,
            }
        ),
    )


def project_canonical_finding(
    record: object,
    *,
    ordinal_table: SecretOrdinalTable | None,
    key: ProjectionBindingKey,
) -> ProjectionBatchResult:
    """Create one atomic six-channel projection set, or no derived payloads at all."""

    if type(record) is not CanonicalFindingRecordV3:
        return _projection_failure(ProjectionFailureReason.MALFORMED_CANONICAL_RECORD)
    if type(key) is not ProjectionBindingKey:
        return _projection_failure(ProjectionFailureReason.BINDING_KEY_INVALID)
    try:
        record.__post_init__()
        semantic_tuple = ProjectionSemanticTuple.from_record(record)
        ordinal, ordinal_failure = _secret_ordinal(record, ordinal_table)
        if ordinal_failure is not None:
            return _projection_failure(ordinal_failure)
        binding = _decision_binding(record, semantic_tuple, ordinal, key)
        projections = tuple(
            _project_channel(record, channel, semantic_tuple, ordinal, binding, key)
            for channel in ALL_PROJECTION_CHANNELS
        )
        return ProjectionBatchResult(
            status=ProjectionBatchStatus.AVAILABLE,
            projections=projections,
            derived_block_available=True,
        )
    except (
        CanonicalizationError,
        TypeError,
        UnicodeError,
        ValidationError,
        ValueError,
    ):
        return _projection_failure(ProjectionFailureReason.MALFORMED_CANONICAL_RECORD)


def projection_wire_payload(projection: _FindingProjectionEnvelopeV3) -> dict[str, Any]:
    if not isinstance(projection, _FindingProjectionEnvelopeV3):
        raise TypeError("projection_must_be_typed_v3_envelope")
    return projection.model_dump(mode="json", exclude_none=True)


def _contains_forbidden_field(value: object) -> bool:
    if isinstance(value, Mapping):
        for name, child in value.items():
            if type(name) is not str or name.casefold() in FORBIDDEN_PUBLIC_FIELD_NAMES:
                return True
            if _contains_forbidden_field(child):
                return True
    elif isinstance(value, (list, tuple)):
        return any(_contains_forbidden_field(child) for child in value)
    return False


class ProjectionConformanceStatus(str, Enum):
    CONFORMANT = "conformant"
    FAILED_CLOSED = "failed_closed"


class ProjectionConformanceResult(_ClosedProjectionModel):
    status: ProjectionConformanceStatus
    failure_reason: ProjectionFailureReason | None = None
    completeness_issues: tuple[StrictStr, ...] = ()
    canonical_record_retained: Literal[True] = True
    derived_block_available: bool
    stale_or_partial_summary_emitted: Literal[False] = False

    @model_validator(mode="after")
    def _closed_result(self) -> ProjectionConformanceResult:
        if self.status is ProjectionConformanceStatus.CONFORMANT:
            if (
                self.failure_reason is not None
                or self.completeness_issues
                or not self.derived_block_available
            ):
                raise ValueError("conformant_projection_result_inconsistent")
        elif (
            self.failure_reason is None
            or self.completeness_issues != (PROJECTION_COMPLETENESS_ISSUE,)
            or self.derived_block_available
        ):
            raise ValueError("failed_projection_result_inconsistent")
        return self


def _conformance_failure(reason: ProjectionFailureReason) -> ProjectionConformanceResult:
    return ProjectionConformanceResult(
        status=ProjectionConformanceStatus.FAILED_CLOSED,
        failure_reason=reason,
        completeness_issues=(PROJECTION_COMPLETENESS_ISSUE,),
        derived_block_available=False,
    )


def _projection_dict(item: object) -> dict[str, Any] | None:
    if isinstance(item, _FindingProjectionEnvelopeV3):
        return projection_wire_payload(item)
    if type(item) is dict:
        return dict(item)
    return None


def verify_projection_conformance(
    record: object,
    payloads: Sequence[object],
    *,
    ordinal_table: SecretOrdinalTable | None,
    key: ProjectionBindingKey,
) -> ProjectionConformanceResult:
    """Verify exact allowlists, the six-channel set, tuple equality, and the binding MAC."""

    expected_result = project_canonical_finding(record, ordinal_table=ordinal_table, key=key)
    if expected_result.status is ProjectionBatchStatus.UNAVAILABLE:
        assert expected_result.failure_reason is not None
        return _conformance_failure(expected_result.failure_reason)
    if isinstance(payloads, (str, bytes, bytearray)):
        return _conformance_failure(ProjectionFailureReason.MALFORMED_PROJECTION)

    by_channel: dict[ProjectionChannel, FindingProjectionV3] = {}
    try:
        for item in payloads:
            raw = _projection_dict(item)
            if raw is None:
                return _conformance_failure(ProjectionFailureReason.MALFORMED_PROJECTION)
            if _contains_forbidden_field(raw):
                return _conformance_failure(ProjectionFailureReason.FORBIDDEN_PUBLIC_FIELD)
            raw_channel = raw.get("channel")
            try:
                channel = ProjectionChannel(raw_channel)
            except (TypeError, ValueError):
                return _conformance_failure(ProjectionFailureReason.MALFORMED_PROJECTION)
            if channel in by_channel:
                return _conformance_failure(ProjectionFailureReason.DUPLICATE_CHANNEL)
            if set(raw) != set(PROJECTION_ENVELOPE_FIELD_ALLOWLIST):
                return _conformance_failure(ProjectionFailureReason.ALLOWLIST_VIOLATION)
            raw_payload = raw.get("payload")
            if type(raw_payload) is not dict:
                return _conformance_failure(ProjectionFailureReason.MALFORMED_PROJECTION)
            allowed = set(PROJECTION_ADAPTER_BY_CHANNEL[channel].payload_field_allowlist)
            if not set(raw_payload).issubset(allowed):
                return _conformance_failure(ProjectionFailureReason.ALLOWLIST_VIOLATION)
            model = _ENVELOPE_MODEL_BY_CHANNEL[channel]
            by_channel[channel] = cast(FindingProjectionV3, model.model_validate(raw))
    except (TypeError, ValidationError, ValueError):
        return _conformance_failure(ProjectionFailureReason.MALFORMED_PROJECTION)

    if tuple(by_channel) != ALL_PROJECTION_CHANNELS:
        return _conformance_failure(ProjectionFailureReason.INCOMPLETE_CHANNEL_SET)

    expected = {item.channel: item for item in expected_result.projections}
    canonical = CanonicalFindingRecordV3
    assert type(record) is canonical
    expected_tuple = ProjectionSemanticTuple.from_record(record)
    for channel in ALL_PROJECTION_CHANNELS:
        actual = by_channel[channel]
        wanted = expected[channel]
        if actual.payload.semantic_tuple != expected_tuple:
            return _conformance_failure(ProjectionFailureReason.SEMANTIC_TUPLE_MISMATCH)
        if not hmac.compare_digest(
            actual.decision_binding.binding_digest,
            wanted.decision_binding.binding_digest,
        ):
            return _conformance_failure(ProjectionFailureReason.DECISION_BINDING_MISMATCH)
        if canonical_json_bytes(projection_wire_payload(actual)) != canonical_json_bytes(
            projection_wire_payload(wanted)
        ):
            return _conformance_failure(ProjectionFailureReason.PAYLOAD_MISMATCH)
    return ProjectionConformanceResult(
        status=ProjectionConformanceStatus.CONFORMANT,
        derived_block_available=True,
    )


__all__ = [
    "ALL_PROJECTION_CHANNELS",
    "FORBIDDEN_PUBLIC_FIELD_NAMES",
    "PROJECTION_ADAPTER_BY_CHANNEL",
    "PROJECTION_ADAPTER_INVENTORY",
    "PROJECTION_BINDING_ALGORITHM",
    "PROJECTION_BINDING_KEY_BYTES",
    "PROJECTION_CANONICALIZATION_REVISION",
    "PROJECTION_COMPLETENESS_ISSUE",
    "PROJECTION_ENVELOPE_FIELD_ALLOWLIST",
    "PROJECTION_FAILURE_CONTRACT",
    "PROJECTION_SCHEMA_REVISION",
    "CanonicalFindingRecordV3",
    "ConsoleFindingPayloadV3",
    "ConsoleFindingProjectionV3",
    "DashboardFindingPayloadV3",
    "DashboardFindingProjectionV3",
    "FindingProjectionV3",
    "FindingSecretOrdinal",
    "JsonFindingPayloadV3",
    "JsonFindingProjectionV3",
    "PrivilegedMcpFindingPayloadV3",
    "PrivilegedMcpFindingProjectionV3",
    "ProjectionAdapterInventoryItem",
    "ProjectionAudience",
    "ProjectionBatchResult",
    "ProjectionBatchStatus",
    "ProjectionBindingKey",
    "ProjectionChannel",
    "ProjectionConformanceResult",
    "ProjectionConformanceStatus",
    "ProjectionCoverageState",
    "ProjectionDecisionBinding",
    "ProjectionEvidenceQuality",
    "ProjectionFailureContractItem",
    "ProjectionFailureReason",
    "ProjectionMethodState",
    "ProjectionOwnershipState",
    "ProjectionRedactionPath",
    "ProjectionSemanticTuple",
    "ProjectionSourceLocation",
    "PublicMcpFindingPayloadV3",
    "PublicMcpFindingProjectionV3",
    "RedactedText",
    "SarifFindingPayloadV3",
    "SarifFindingProjectionV3",
    "SecretOrdinalFailureReason",
    "SecretOrdinalResult",
    "SecretOrdinalStatus",
    "SecretOrdinalTable",
    "build_secret_ordinal_table",
    "project_canonical_finding",
    "projection_binding_digest",
    "projection_wire_payload",
    "verify_projection_conformance",
]
