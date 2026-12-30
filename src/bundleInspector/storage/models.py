"""
Data models for BundleInspector.

All core data structures used throughout the application.
"""

from __future__ import annotations

import base64
import hashlib
import uuid
from collections.abc import Iterable
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Literal

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    SerializerFunctionWrapHandler,
    ValidationInfo,
    computed_field,
    field_serializer,
    field_validator,
    model_serializer,
    model_validator,
)

from bundleInspector.config import ServerProbeGroup
from bundleInspector.core.evidence_meaning import FindingMeaning as FindingMeaning
from bundleInspector.core.informational_events import is_informational_issue
from bundleInspector.core.security import mask_sensitive_value
from bundleInspector.core.source_limits import CHUNKED_SOURCE_ARTIFACT_PLAINTEXT_BYTES_MAX


class Severity(str, Enum):
    """Finding severity levels."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class Confidence(str, Enum):
    """Confidence levels for findings."""

    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


class Category(str, Enum):
    """Finding categories."""

    ENDPOINT = "endpoint"
    SECRET = "secret"
    CONFIG = "config"
    DOMAIN = "domain"
    FLAG = "flag"
    DEBUG = "debug"
    SINK = "sink"  # DOM-XSS / code-injection sinks (innerHTML, .html(), eval, ...)
    UPLOAD = "upload"  # file-upload surface (FormData, client-side-only validation)


class RiskTier(str, Enum):
    """Risk priority tiers."""

    P0 = "P0"  # Critical - immediate action required
    P1 = "P1"  # High - action required
    P2 = "P2"  # Medium - should investigate
    P3 = "P3"  # Low - informational


class CompletenessStatus(str, Enum):
    """Whether a report represents all work requested by its scan profile."""

    COMPLETE = "complete"
    PARTIAL = "partial"
    FAILED = "failed"
    CANCELLED = "cancelled"


class CompletenessIssue(BaseModel):
    """Machine-readable evidence that analysis coverage was reduced."""

    code: str
    stage: str
    message: str
    retryable: bool = False
    affected_count: int = 0
    details: dict[str, Any] = Field(default_factory=dict)


class AnalysisCompleteness(BaseModel):
    """Coverage state shared by checkpoints, reports, reporters, and public projections."""

    status: CompletenessStatus = CompletenessStatus.COMPLETE
    issues: list[CompletenessIssue] = Field(default_factory=list)

    @computed_field
    def is_complete(self) -> bool:
        # An informational issue (the confidence-threshold note) describes no incomplete analysis.
        return self.status == CompletenessStatus.COMPLETE and all(
            is_informational_issue(issue) for issue in self.issues
        )

    @computed_field
    def retryable(self) -> bool:
        return any(issue.retryable for issue in self.issues)


class DashboardAnalysisJoinContext(BaseModel):
    """Trusted persisted state for a non-authorizing dashboard analysis reference."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    version: Literal[1] = 1
    context_id: str = Field(
        min_length=50,
        max_length=50,
        pattern=r"^dashboard-context-[0-9a-f]{32}$",
    )
    analysis_ref: str = Field(
        min_length=51,
        max_length=51,
        pattern=r"^dashboard-analysis-[0-9a-f]{32}$",
    )
    report_id: str
    job_id: str


class DashboardFindingJoinContext(BaseModel):
    """Trusted persisted state binding one random finding reference to an analysis context."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    version: Literal[1] = 1
    analysis_context_id: str = Field(
        min_length=50,
        max_length=50,
        pattern=r"^dashboard-context-[0-9a-f]{32}$",
    )
    finding_ref: str = Field(
        min_length=50,
        max_length=50,
        pattern=r"^dashboard-finding-[0-9a-f]{32}$",
    )
    finding_id: str


class SourceSecretWitness(BaseModel):
    """Raw-free recovery witness for one detected secret in normalized source bytes."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    content_hash: str = Field(min_length=64, max_length=64, pattern=r"^[0-9a-f]{64}$")
    content_size: int = Field(gt=0, le=(1 << 63) - 1, strict=True)
    byte_start: int = Field(ge=0, le=(1 << 63) - 1, strict=True)
    byte_end: int = Field(gt=0, le=(1 << 63) - 1, strict=True)
    pattern_digest: str = Field(min_length=64, max_length=64, pattern=r"^[0-9a-f]{64}$")

    @model_validator(mode="after")
    def _ordered_span(self) -> SourceSecretWitness:
        if self.byte_end <= self.byte_start:
            raise ValueError("source-secret witness span must be non-empty and ordered")
        if self.byte_end > self.content_size:
            raise ValueError("source-secret witness span exceeds its verified content size")
        return self


class SourceRedactionAuthority(BaseModel):
    """Authenticated proof that persisted source redaction can recover every secret pattern."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    version: Literal[1] = 1
    coordinate_space: Literal["normalized_utf8"] = "normalized_utf8"
    report_id: str
    job_id: str
    witnesses: tuple[SourceSecretWitness, ...] = Field(min_length=1, max_length=4096)
    raw_pattern_count: int = Field(ge=1, le=4096, strict=True)
    raw_pattern_bytes: int = Field(ge=1, le=16384, strict=True)
    expanded_pattern_count: int = Field(ge=1, le=4096, strict=True)
    expanded_pattern_bytes: int = Field(ge=1, le=16384, strict=True)
    secret_subject_commitment: str = Field(
        min_length=64,
        max_length=64,
        pattern=r"^[0-9a-f]{64}$",
    )
    asset_set_commitment: str = Field(
        min_length=64,
        max_length=64,
        pattern=r"^[0-9a-f]{64}$",
    )
    authentication: str = Field(
        min_length=64,
        max_length=64,
        pattern=r"^[0-9a-f]{64}$",
    )

    @model_validator(mode="after")
    def _complete_witness_set(self) -> SourceRedactionAuthority:
        if len(self.witnesses) != self.raw_pattern_count:
            raise ValueError("source-redaction authority witness count is inconsistent")
        witness_keys = tuple(
            (
                witness.pattern_digest,
                witness.content_hash,
                witness.content_size,
                witness.byte_start,
                witness.byte_end,
            )
            for witness in self.witnesses
        )
        if witness_keys != tuple(sorted(witness_keys)) or len(set(witness_keys)) != len(
            witness_keys
        ):
            raise ValueError("source-redaction authority witnesses are not canonical")
        if len({witness.pattern_digest for witness in self.witnesses}) != len(self.witnesses):
            raise ValueError("source-redaction authority witness digests are not unique")
        if self.expanded_pattern_count < self.raw_pattern_count:
            raise ValueError("source-redaction authority pattern count is inconsistent")
        if self.expanded_pattern_bytes < self.raw_pattern_bytes:
            raise ValueError("source-redaction authority pattern bytes are inconsistent")
        return self


class SourceRedactionRecipeSegment(BaseModel):
    """One authenticated decoded-value segment mapped to normalized UTF-8 bytes."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    value_start: int = Field(ge=0, le=(1 << 63) - 1, strict=True)
    value_end: int = Field(gt=0, le=(1 << 63) - 1, strict=True)
    byte_start: int = Field(ge=0, le=(1 << 63) - 1, strict=True)
    byte_end: int = Field(gt=0, le=(1 << 63) - 1, strict=True)
    decode_mode: Literal[
        "utf8_identity_v1",
        "js_string_escape_v1",
        "js_template_escape_v1",
    ]

    @model_validator(mode="after")
    def _ordered_non_empty_ranges(self) -> SourceRedactionRecipeSegment:
        if self.value_end <= self.value_start:
            raise ValueError("source-redaction recipe value span must be non-empty")
        if self.byte_end <= self.byte_start:
            raise ValueError("source-redaction recipe byte span must be non-empty")
        return self


class SourceRedactionRecipe(BaseModel):
    """Raw-free authenticated recipe for one detected decoded-secret occurrence."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    finding_id: str = Field(min_length=1)
    content_hash: str = Field(min_length=64, max_length=64, pattern=r"^[0-9a-f]{64}$")
    content_size: int = Field(gt=0, le=(1 << 63) - 1, strict=True)
    segments: tuple[SourceRedactionRecipeSegment, ...] = Field(
        min_length=1,
        max_length=16_384,
    )
    pattern_authentication: str = Field(
        min_length=64,
        max_length=64,
        pattern=r"^[0-9a-f]{64}$",
    )
    authentication: str = Field(
        min_length=64,
        max_length=64,
        pattern=r"^[0-9a-f]{64}$",
    )

    @model_validator(mode="after")
    def _complete_ordered_recipe(self) -> SourceRedactionRecipe:
        cursor = 0
        for segment in self.segments:
            if segment.value_start != cursor:
                raise ValueError(
                    "source-redaction recipe segments must exactly cover decoded value"
                )
            if segment.byte_end > self.content_size:
                raise ValueError("source-redaction recipe segment exceeds verified content size")
            cursor = segment.value_end
        return self


class SourceProtectedInterval(BaseModel):
    """One raw-free normalized UTF-8 interval protected during source disclosure."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    content_hash: str = Field(min_length=64, max_length=64, pattern=r"^[0-9a-f]{64}$")
    content_size: int = Field(gt=0, le=(1 << 63) - 1, strict=True)
    byte_start: int = Field(ge=0, le=(1 << 63) - 1, strict=True)
    byte_end: int = Field(gt=0, le=(1 << 63) - 1, strict=True)

    @model_validator(mode="after")
    def _ordered_non_empty_interval(self) -> SourceProtectedInterval:
        if self.byte_end <= self.byte_start:
            raise ValueError("source protected interval must be non-empty and ordered")
        if self.byte_end > self.content_size:
            raise ValueError("source protected interval exceeds verified content size")
        return self


class FindingSourceProtectionInterval(BaseModel):
    """Private detector handoff for one exact normalized-source code-point interval."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    version: Literal[1] = 1
    coordinate_space: Literal["unicode_code_point"] = "unicode_code_point"
    file_hash: str = Field(min_length=64, max_length=64, pattern=r"^[0-9a-f]{64}$")
    codepoint_start: int = Field(ge=0, le=(1 << 63) - 1, strict=True)
    codepoint_end: int = Field(gt=0, le=(1 << 63) - 1, strict=True)

    @model_validator(mode="after")
    def _ordered_non_empty_interval(self) -> FindingSourceProtectionInterval:
        if self.codepoint_end <= self.codepoint_start:
            raise ValueError("finding source-protection interval must be non-empty")
        return self


class SourceRedactionAuthorityV2(BaseModel):
    """Authenticated JavaScript-cooking recipes for persisted source redaction."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    version: Literal[2] = 2
    coordinate_space: Literal["normalized_utf8"] = "normalized_utf8"
    decode_profile: Literal["js-cooked-provenance/v1"] = "js-cooked-provenance/v1"
    report_id: str
    job_id: str
    recipes: tuple[SourceRedactionRecipe, ...] = Field(default=(), max_length=4096)
    protected_intervals: tuple[SourceProtectedInterval, ...] = Field(
        default=(),
        max_length=16_384,
    )
    raw_pattern_count: int = Field(default=0, ge=0, le=4096, strict=True)
    raw_pattern_bytes: int = Field(default=0, ge=0, le=16384, strict=True)
    expanded_pattern_count: int = Field(default=0, ge=0, le=4096, strict=True)
    expanded_pattern_bytes: int = Field(default=0, ge=0, le=16384, strict=True)
    secret_subject_commitment: str = Field(
        min_length=64,
        max_length=64,
        pattern=r"^[0-9a-f]{64}$",
    )
    asset_set_commitment: str = Field(
        min_length=64,
        max_length=64,
        pattern=r"^[0-9a-f]{64}$",
    )
    authentication: str = Field(
        min_length=64,
        max_length=64,
        pattern=r"^[0-9a-f]{64}$",
    )

    @model_validator(mode="after")
    def _complete_canonical_recipes(self) -> SourceRedactionAuthorityV2:
        if not self.recipes and not self.protected_intervals:
            raise ValueError("source-redaction authority must protect source content")
        recipe_keys = tuple(
            (
                recipe.pattern_authentication,
                recipe.finding_id,
                recipe.content_hash,
                recipe.content_size,
                tuple(
                    (
                        segment.value_start,
                        segment.value_end,
                        segment.byte_start,
                        segment.byte_end,
                        segment.decode_mode,
                    )
                    for segment in recipe.segments
                ),
            )
            for recipe in self.recipes
        )
        if recipe_keys != tuple(sorted(recipe_keys)) or len(set(recipe_keys)) != len(recipe_keys):
            raise ValueError("source-redaction recipes are not canonical")
        if self.raw_pattern_count > len(self.recipes):
            raise ValueError("source-redaction recipe count is inconsistent")
        if not self.recipes and any(
            (
                self.raw_pattern_count,
                self.raw_pattern_bytes,
                self.expanded_pattern_count,
                self.expanded_pattern_bytes,
            )
        ):
            raise ValueError("interval-only source authority cannot declare secret patterns")
        if self.expanded_pattern_count < self.raw_pattern_count:
            raise ValueError("source-redaction authority pattern count is inconsistent")
        if self.expanded_pattern_bytes < self.raw_pattern_bytes:
            raise ValueError("source-redaction authority pattern bytes are inconsistent")
        interval_keys = tuple(
            (
                interval.content_hash,
                interval.content_size,
                interval.byte_start,
                interval.byte_end,
            )
            for interval in self.protected_intervals
        )
        if interval_keys != tuple(sorted(interval_keys)) or len(set(interval_keys)) != len(
            interval_keys
        ):
            raise ValueError("source protected intervals are not canonical")
        return self


class LoadMethod(str, Enum):
    """How the JS file was loaded."""

    SCRIPT_TAG = "script_tag"
    DYNAMIC_IMPORT = "dynamic_import"
    PRELOAD = "preload"
    MODULE_PRELOAD = "module_preload"
    INLINE = "inline"
    NETWORK_CAPTURE = "network_capture"
    MANIFEST = "manifest"
    LOCAL_FILE = "local_file"
    # A dedicated or shared worker or a service worker script (`new Worker(url)`,
    # `navigator.serviceWorker.register(url)`): its relative URLs resolve against the worker
    # script URL, not a document (F02-8 basis `worker_relative`).
    WORKER = "worker"


class AssetSource(str, Enum):
    """Source of the asset."""

    STATIC = "static"  # Static HTML parsing
    HEADLESS = "headless"  # Headless browser
    MANIFEST = "manifest"  # Build manifest
    LOCAL = "local"  # Local filesystem


class EdgeType(str, Enum):
    """Correlation edge types."""

    SAME_FILE = "same_file"
    IMPORT = "import"
    CALL_CHAIN = "call_chain"
    CONFIG = "config"
    ENV = "env"
    RUNTIME = "runtime"
    TAINT = "taint"  # light dataflow: a source (upload surface / response field) reaches a DOM sink


# =============================================================================
# JS Asset Models
# =============================================================================


class JSReferenceBodyRef(BaseModel):
    """Authenticated job-artifact reference for one checkpointed JavaScript body."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    version: Literal[1] = 1
    authority: Literal["job_artifact_store"] = "job_artifact_store"
    kind: Literal["captured_bytes", "inline_utf8"]
    sha256: str = Field(
        min_length=64,
        max_length=64,
        pattern=r"^[0-9a-f]{64}$",
    )
    # A body above SOURCE_ARTIFACT_PLAINTEXT_BYTES_MAX is stored as a chunked artifact (F-05 §8),
    # up to the chunked storage limit. The artifact store chooses the format from the size alone,
    # so the reference carries no separate flag that could disagree with it.
    plaintext_size: int = Field(
        ge=0,
        le=CHUNKED_SOURCE_ARTIFACT_PLAINTEXT_BYTES_MAX,
        strict=True,
    )


class JSReference(BaseModel):
    """Reference to a JS file discovered during crawling."""

    url: str
    initiator: str = ""  # URL/script that triggered this load
    load_context: str = ""  # Route/page context
    method: LoadMethod = LoadMethod.SCRIPT_TAG
    headers: dict[str, str] = Field(default_factory=dict)
    # How the referring element decodes this script when its body has no BOM (FIX-RX3, WHATWG
    # classic-script decoding): the element's `charset` attribute, else its document's encoding -
    # a WHATWG encoding name, None when it is UTF-8 or unknown. A module script (`type=module`) is
    # always UTF-8 decoded; `module_script` marks one (as do the dynamic-import and modulepreload
    # load methods).
    script_encoding: str | None = None
    module_script: bool = False
    # In-page inline <script> body (DQ-I01). When set, the ref has no fetchable URL: the download
    # stage synthesizes the asset directly from this content, bypassing URL checks/HTTP/rate-limit.
    inline_content: str | None = None
    # Legacy schema-v1 checkpoints may carry this raw browser-authenticated body. Schema v2 uses
    # body_ref so checkpoint JSON no longer embeds it; reports/public projections never expose refs.
    captured_content: bytes | None = Field(default=None, repr=False)
    captured_status_code: int = 200
    body_ref: JSReferenceBodyRef | None = None
    provenance: list[AssetProvenance] = Field(default_factory=list)
    discovered_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    # The referring document's base URL (`<base href>`) when it differs from the document URL;
    # copied into the reference's provenance (F02-8). Empty: none, and not serialized.
    document_base_url: str = Field(default="", exclude_if=lambda value: not value)

    @field_serializer("captured_content", when_used="json")
    def _serialize_captured_content(self, value: bytes | None) -> str | None:
        return base64.b64encode(value).decode("ascii") if value is not None else None

    @field_validator("captured_content", mode="before")
    @classmethod
    def _deserialize_captured_content(cls, value: Any) -> Any:
        if isinstance(value, str):
            try:
                return base64.b64decode(value, validate=True)
            except ValueError as exc:
                raise ValueError("captured_content must be valid base64") from exc
        return value

    @model_validator(mode="after")
    def _single_body_authority(self) -> JSReference:
        authority_count = sum(
            (
                self.inline_content is not None,
                self.captured_content is not None,
                self.body_ref is not None,
            )
        )
        if authority_count > 1:
            raise ValueError("JavaScript body authorities cannot coexist")
        return self


class AssetProvenance(BaseModel):
    """One deterministic discovery path for content that may appear at several URLs."""

    url: str
    initiator: str = ""
    load_context: str = ""
    method: LoadMethod = LoadMethod.SCRIPT_TAG
    # The executing document's base URL (`<base href>`, browser `document.baseURI`) when it
    # differs from the document URL (`load_context`): relative request URLs of the asset resolve
    # against it (F02-8). Empty: the document URL is the base, and the key is not serialized.
    document_base_url: str = Field(default="", exclude_if=lambda value: not value)

    def identity(self) -> tuple[str, str, str, str]:
        """The discovery path this entry records; entries with one identity are one path."""
        return (self.url, self.initiator, self.load_context, self.method.value)


def merge_provenance(entries: Iterable[AssetProvenance]) -> list[AssetProvenance]:
    """Unique discovery paths in identity order, keeping a recorded document base URL.

    Two entries of one path (same URL, initiator, document and method) are one path; when only
    some of them recorded the document's base URL, the merged entry keeps it (the smallest one,
    deterministically, should two disagree).
    """
    unique: dict[tuple[str, str, str, str], AssetProvenance] = {}
    for item in entries:
        key = item.identity()
        current = unique.get(key)
        if current is None:
            unique[key] = item
        elif item.document_base_url and (
            not current.document_base_url or item.document_base_url < current.document_base_url
        ):
            unique[key] = item
    return [unique[key] for key in sorted(unique)]


# Resolve the forward provenance type before producer contracts are captured.
# Otherwise the first reference construction lazily replaces Pydantic's class
# metadata and makes an unchanged static-analysis implementation look modified.
JSReference.model_rebuild()


class JSAsset(BaseModel):
    """A collected JavaScript asset."""

    id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    url: str
    content_hash: str = ""  # SHA-256 of content
    size: int = 0
    content: bytes = b""  # Raw content (stored separately in practice)
    language_hint: Literal["javascript", "jsx", "typescript", "tsx"] | None = None

    # Source
    source: AssetSource = AssetSource.STATIC

    # Source map
    has_sourcemap: bool = False
    sourcemap_url: str | None = None
    sourcemap_hash: str | None = None
    sourcemap_content: bytes | None = None

    # Loading context
    initiator: str = ""
    load_context: str = ""
    load_method: LoadMethod = LoadMethod.SCRIPT_TAG
    is_first_party: bool = True
    provenance: list[AssetProvenance] = Field(default_factory=list)
    target_ids: list[str] = Field(default_factory=list)
    first_party_target_ids: list[str] = Field(default_factory=list)

    @field_validator("target_ids", "first_party_target_ids")
    @classmethod
    def _unique_targets(cls, value: list[str]) -> list[str]:
        return sorted(set(value))

    @model_serializer(mode="wrap")
    def _serialize_attribution(self, handler: SerializerFunctionWrapHandler):  # type: ignore[no-untyped-def]
        # An explicit return annotation would replace the generated model's serialization schema.
        data = handler(self)
        for key in ("target_ids", "first_party_target_ids"):
            if not data.get(key):
                data.pop(key, None)
        return data

    # HTTP metadata
    headers: dict[str, str] = Field(default_factory=dict)
    # FIX-RX3: the WHATWG encoding a browser decodes the downloaded (raw) body with when it has no
    # BOM - the HTTP charset, else for a classic script its element's charset or document encoding
    # (``core.web_encoding.script_encoding``). None means UTF-8, the default. A normalized body is
    # UTF-8 regardless (``core.text_decode.asset_text_encoding``).
    script_encoding: str | None = None
    status_code: int = 200
    etag: str | None = None
    last_modified: str | None = None
    fetch_time: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))

    # Processing state
    normalized_hash: str | None = None
    ast_hash: str | None = None
    parse_success: bool = False
    parser_used: str | None = Field(
        default=None,
        min_length=1,
        max_length=64,
        pattern=r"^[a-z0-9][a-z0-9-]*$",
    )
    parse_errors: list[str] = Field(default_factory=list)

    @field_serializer("content", "sourcemap_content", when_used="json")
    def _serialize_bytes_b64(self, value: bytes | None) -> str | None:
        """Base64-encode raw asset bytes for JSON output. Pydantic's default json bytes handling
        UTF-8-decodes, which raises UnicodeDecodeError on non-UTF8 bundles (crashed
        JSONReporter(include_raw=True) and the swallowed finding_store.store_report path). Scoped to
        json mode only (when_used="json"), so python-mode model_dump() and all validation/construction
        are untouched -- str/bytes inputs still validate as before (DQ FU-JSON)."""
        if value is None:
            return None
        return base64.b64encode(value).decode("ascii")

    @computed_field
    def content_type(self) -> str:
        return self.headers.get("content-type", "application/javascript")

    def compute_hash(self) -> str:
        """Compute and set content hash."""
        self.content_hash = hashlib.sha256(self.content).hexdigest()
        return self.content_hash


# =============================================================================
# Finding Models
# =============================================================================


class Evidence(BaseModel):
    """Evidence supporting a finding."""

    file_url: str
    file_hash: str
    line: int
    column: int = 0
    end_line: int | None = None
    end_column: int | None = None
    snippet: str = ""  # Code snippet with context
    snippet_lines: tuple[int, int] = (0, 0)  # Start/end lines of snippet
    snippet_column_offset: int = Field(default=0, ge=0)
    snippet_column_utf16: bool = False
    ast_node_type: str = ""

    # Original position (before beautify)
    original_file_url: str | None = None
    original_line: int | None = None
    original_column: int | None = None

    @property
    def reported_location(self) -> tuple[str, int]:
        """The file and the line in it that a report names.

        ``line`` counts the lines of the parsed text, which may be a reflowed copy of ``file_url``."""
        return self.original_file_url or self.file_url, self.original_line or self.line

    @model_serializer(mode="wrap")
    def _sparse_column_offset(self, handler: SerializerFunctionWrapHandler):  # type: ignore[no-untyped-def]
        output = handler(self)
        if not self.snippet_column_offset:
            output.pop("snippet_column_offset", None)
        if not self.snippet_column_utf16:
            output.pop("snippet_column_utf16", None)
        return output


class Finding(BaseModel):
    """A security finding."""

    id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    rule_id: str
    category: Category
    severity: Severity
    confidence: Confidence

    # Description
    title: str
    description: str = ""

    # Evidence
    evidence: Evidence

    # Extracted value
    extracted_value: str
    value_type: str = ""  # api_key, jwt, url, domain, etc.
    target_ids: list[str] = Field(default_factory=list)

    @field_validator("target_ids")
    @classmethod
    def _unique_targets(cls, value: list[str]) -> list[str]:
        return sorted(set(value))

    @model_serializer(mode="wrap")
    def _serialize_attribution(self, handler: SerializerFunctionWrapHandler):  # type: ignore[no-untyped-def]
        data = handler(self)
        if not data.get("target_ids"):
            data.pop("target_ids", None)
        return data
    masked_value: str | None = None  # Legacy display field; new projections prefer extracted_value.

    @computed_field  # type: ignore[prop-decorator]
    @property
    def meaning(self) -> FindingMeaning:
        """Derive from preserved evidence; stale or supplied labels cannot promote it."""
        from bundleInspector.core.finding_semantics import finding_meaning

        return finding_meaning(self)

    @computed_field
    def value_hash(self) -> str:
        """Hash of extracted value for deduplication."""
        return hashlib.sha256(
            self.extracted_value.encode("utf-8", "surrogatepass")
        ).hexdigest()[:16]

    # Risk
    risk_tier: RiskTier | None = None
    risk_score: float = Field(default=0.0, allow_inf_nan=False)
    impact_score: float = Field(default=0.0, allow_inf_nan=False)
    likelihood_score: float = Field(default=0.0, allow_inf_nan=False)

    # Correlation
    correlation_ids: list[str] = Field(default_factory=list)
    cluster_id: str | None = None

    # Metadata
    tags: list[str] = Field(default_factory=list)
    metadata: dict[str, Any] = Field(default_factory=dict)
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    # Trusted persistence injects this excluded field explicitly. Ordinary report/JSON/SARIF/public
    # serialization cannot expose the binding or opaque join reference by dumping the model.
    dashboard_join_context: DashboardFindingJoinContext | None = Field(
        default=None,
        exclude=True,
        repr=False,
    )
    # Detectors may attach authenticated normalized-source coordinates here for persistence. The
    # sanitizer snapshots this raw-free state, but every ordinary model dump excludes it.
    source_protection_intervals: tuple[FindingSourceProtectionInterval, ...] = Field(
        default=(),
        max_length=16_384,
        exclude=True,
        repr=False,
    )

    def mask_value(self, visible_chars: int = 4) -> str:
        """Return the original value through the legacy masking API."""
        self.masked_value = mask_sensitive_value(
            self.extracted_value,
            visible_start=visible_chars,
            visible_end=visible_chars,
        )
        return self.masked_value


# =============================================================================
# Correlation Models
# =============================================================================


class Edge(BaseModel):
    """A correlation edge between findings."""

    id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    source_id: str
    target_id: str
    edge_type: EdgeType
    confidence: Confidence = Confidence.MEDIUM
    reasoning: str = ""
    metadata: dict[str, Any] = Field(default_factory=dict)


class Correlation(BaseModel):
    """Correlation between findings."""

    id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    edge_type: EdgeType
    source_finding_id: str
    target_finding_id: str
    confidence: Confidence
    reasoning: str
    # Structured edge context carried from the underlying Edge (import_source, chain, context, ...).
    # INTERNAL ONLY: the public projection (PublicCorrelation) deliberately does not expose this.
    metadata: dict[str, Any] = Field(default_factory=dict)
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class Cluster(BaseModel):
    """A cluster of related findings."""

    id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    name: str
    description: str = ""
    finding_ids: list[str] = Field(default_factory=list)
    common_traits: dict[str, Any] = Field(default_factory=dict)

    # Statistics
    @computed_field
    def size(self) -> int:
        return len(self.finding_ids)


# =============================================================================
# Report Models
# =============================================================================


class ReportSummary(BaseModel):
    """Summary statistics for a report."""

    total_js_files: int = 0
    total_findings: int = 0
    findings_by_severity: dict[str, int] = Field(default_factory=dict)
    findings_by_category: dict[str, int] = Field(default_factory=dict)
    findings_by_tier: dict[str, int] = Field(default_factory=dict)
    total_correlations: int = 0
    total_clusters: int = 0


class ScanTarget(BaseModel):
    """A target's recorded identity and outcome in a saved report."""

    id: str = Field(pattern=r"^t-[0-9a-f]{12}$")
    key: str
    label: str
    group: str | None = None
    entry_urls: list[str] = Field(default_factory=list)
    origin: str
    final_urls: list[str] = Field(default_factory=list, max_length=16)
    sub_job_id: str | None = None
    status: Literal["complete", "partial", "failed", "blocked", "skipped"]
    status_reason: str | None = None
    started_at: datetime | None = None
    completed_at: datetime | None = None
    duration_seconds: float = Field(default=0.0, ge=0.0, allow_inf_nan=False)


# --- Server information ------------------------------------------------------------------------
# Closed sets are `Literal`s: an older version refuses a report with a value it does not know, so
# adding one is a compatibility decision.
ServerLayer = Literal["edge", "front", "origin", "app", "client", "service", "unknown"]
ServerCategory = Literal[
    "cdn", "waf", "bot_protection", "load_balancer", "reverse_proxy", "api_gateway", "paas", "cloud",
    "object_storage", "web_server", "app_server", "language", "framework", "cms", "application",
    "graphql_engine", "client_framework", "build_tool", "library", "hosting_panel", "os", "service",
]
ServerLevel = Literal["confirmed", "high", "medium", "low"]
ServerEvidenceFamily = Literal[
    "banner", "vendor_header", "proxy_header", "header_set", "header_order", "status_line",
    "cookie_name", "cookie_value", "parser_error_page", "app_error_page", "block_page",
    "waf_behaviour", "validator", "byterange", "protocol", "h2_settings", "tls", "certificate",
    "html_marker", "asset_path", "js_marker", "source_map", "icon", "derived_name", "network",
    "dns", "graphql",
]
ServerEvidenceKind = Literal["declared", "artefact", "behaviour", "external"]
ServerInfoReason = Literal[
    "probe_deadline", "probe_budget", "evidence_limit", "blocked_by_edge", "resolver_unavailable",
    "internal_error", "local_analysis", "disabled",
]
ServerNote = Literal[
    "declared_contradicted", "version_contradicted", "conflicting_evidence", "layer_uncertain",
    "family_only", "content_only", "inconsistent_responses", "origin_hidden", "unknown_waf",
    "soft_404", "development_page", "internal_address_exposed", "tls_interception_suspected",
    "client_penalised",
]
ServerProbeOutcome = Literal["completed", "stopped", "skipped", "failed"]
ServerTakeoverState = Literal[
    "listed_claimable", "needs_owner_check", "mitigated_by_provider", "inconclusive",
]
ServerDmarcIssue = Literal[
    "inconclusive", "policy_missing_or_invalid", "testing", "legacy_tag:pct", "legacy_tag:rf",
    "legacy_tag:ri",
]
OriginCandidateSource = Literal["unproxied_host", "spf", "mx", "dns_record", "page_content"]
OriginCandidateOutcome = Literal["not_contacted", "matches", "differs", "not_reachable"]


class ServerInfoCounts(BaseModel):
    responses: int = Field(default=0, ge=0)
    evidence: int = Field(default=0, ge=0)
    products: int = Field(default=0, ge=0)
    probe_requests: int = Field(default=0, ge=0)


class ServerInfoDropped(BaseModel):
    """What the limits left out: origins, observations, evidence entries, DNS names."""

    hosts: int = Field(default=0, ge=0)
    facts: int = Field(default=0, ge=0)
    evidence: int = Field(default=0, ge=0)
    domains: int = Field(default=0, ge=0)


class ServerAddress(BaseModel):
    ip: str
    product_id: str | None = None


class ServerTls(BaseModel):
    version: str | None = None
    cipher: str | None = None
    alpn: str | None = None
    issuer: str | None = None
    subject: str | None = None
    san_count: int = Field(default=0, ge=0)
    # Names of the certificate; the scan never contacts a host because it is listed here.
    san_sample: list[str] = Field(default_factory=list, max_length=32)
    default_certificate: str | None = None


class ServerVersion(BaseModel):
    """A half-open interval; ``text`` is the version string alone."""

    text: str
    minimum: str | None = None
    maximum_exclusive: str | None = None
    basis: ServerEvidenceKind


class ServerProduct(BaseModel):
    """The verdict for one product in one layer of one origin."""

    product_id: str
    name: str
    vendor: str
    categories: list[ServerCategory] = Field(default_factory=list)
    layer: ServerLayer
    level: ServerLevel
    score_per_mille: int = Field(ge=0, le=990)
    families: list[ServerEvidenceFamily] = Field(default_factory=list)
    evidence_ids: list[str] = Field(default_factory=list)
    version: ServerVersion | None = None
    declared_only: bool = False
    notes: list[ServerNote] = Field(default_factory=list)


class ServerSupport(BaseModel):
    product_id: str
    layer: ServerLayer
    weight: int = Field(ge=1, le=990)


class ServerEvidence(BaseModel):
    """One observed value that a catalogue signature matched."""

    id: str
    signature_id: str
    family: ServerEvidenceFamily
    kind: ServerEvidenceKind
    source: Literal["passive", "active"] = "passive"
    probe: ServerProbeGroup | None = None
    lanes: list[str] = Field(default_factory=list)
    field: str
    value: str = Field(max_length=256)
    truncated: bool = False
    url: str
    status: int | None = None
    count: int = Field(default=1, ge=1)
    supports: list[ServerSupport] = Field(default_factory=list)


class ServerProbeRecord(BaseModel):
    group: ServerProbeGroup
    requests: int = Field(default=0, ge=0)
    outcome: ServerProbeOutcome
    reason_code: ServerInfoReason | None = None


class ServerHost(BaseModel):
    """One first-party origin and the servers behind it."""

    origin: str
    scheme: str
    host: str
    port: int
    target_ids: list[str] = Field(default_factory=list)
    addresses: list[ServerAddress] = Field(default_factory=list, max_length=8)
    http_versions: list[str] = Field(default_factory=list)
    tls: ServerTls | None = None
    responses: dict[str, int] = Field(default_factory=dict)
    products: list[ServerProduct] = Field(default_factory=list, max_length=48)
    evidence: list[ServerEvidence] = Field(default_factory=list, max_length=128)
    unknown_headers: list[str] = Field(default_factory=list, max_length=96)
    notes: list[ServerNote] = Field(default_factory=list)
    probes: list[ServerProbeRecord] = Field(default_factory=list)
    truncated: bool = False


class ServerDnsName(BaseModel):
    name: str
    product_id: str | None = None


class ServerCnameChain(BaseModel):
    """``hop_products`` has one entry per hop, empty for a name no product is known for."""

    name: str
    hops: list[str] = Field(default_factory=list)
    hop_products: list[str] = Field(default_factory=list)
    rcode: str = ""
    wildcard: bool = False


class ServerSpf(BaseModel):
    policy: str | None = None
    lookups: int = Field(default=0, ge=0)
    void_lookups: int = Field(default=0, ge=0)
    over_limit: bool = False
    providers: list[str] = Field(default_factory=list)


class ServerDmarc(BaseModel):
    policy: str | None = None
    subdomain_policy: str | None = None
    source_domain: str | None = None
    issues: list[ServerDmarcIssue] = Field(default_factory=list)


class ServerTakeoverCandidate(BaseModel):
    name: str
    service: str
    state: ServerTakeoverState
    evidence: str


class ServerDomain(BaseModel):
    domain: str
    target_ids: list[str] = Field(default_factory=list)
    cname_chains: list[ServerCnameChain] = Field(default_factory=list)
    nameservers: list[ServerDnsName] = Field(default_factory=list)
    mail_exchangers: list[ServerDnsName] = Field(default_factory=list)
    spf: ServerSpf | None = None
    dmarc: ServerDmarc | None = None
    txt_services: list[str] = Field(default_factory=list)
    takeover_candidates: list[ServerTakeoverCandidate] = Field(default_factory=list)


class OriginCandidate(BaseModel):
    host: str
    address: str
    target_ids: list[str] = Field(default_factory=list)
    source: OriginCandidateSource
    contacted: bool = False
    outcome: OriginCandidateOutcome = "not_contacted"


class ServerInfoReport(BaseModel):
    """What the responses of a scan say about the servers. Never a finding."""

    schema_version: Literal[1] = 1
    state: Literal["collected", "partial", "not_collected"] = "collected"
    reason_code: ServerInfoReason | None = None
    catalog_version: str = ""
    catalog_digest: str = ""
    probes: list[ServerProbeGroup] = Field(default_factory=list)
    hosts: list[ServerHost] = Field(default_factory=list, max_length=64)
    domains: list[ServerDomain] = Field(default_factory=list, max_length=64)
    origin_candidates: list[OriginCandidate] = Field(default_factory=list, max_length=32)
    counts: ServerInfoCounts = Field(default_factory=ServerInfoCounts)
    dropped: ServerInfoDropped = Field(default_factory=ServerInfoDropped)


class Report(BaseModel):
    """Complete analysis report."""

    id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    job_id: str = ""
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    completed_at: datetime | None = None
    duration_seconds: float = Field(default=0.0, allow_inf_nan=False)

    # Input
    seed_urls: list[str] = Field(default_factory=list)
    targets: list[ScanTarget] = Field(default_factory=list)
    config: dict[str, Any] = Field(default_factory=dict)

    @field_validator("targets")
    @classmethod
    def _unique_target_ids(cls, targets: list[ScanTarget]) -> list[ScanTarget]:
        if len({target.id for target in targets}) != len(targets):
            raise ValueError("duplicate report target ID")
        return targets

    @model_serializer(mode="wrap")
    def _serialize_attribution(self, handler: SerializerFunctionWrapHandler):  # type: ignore[no-untyped-def]
        data = handler(self)
        if not data.get("targets"):
            data.pop("targets", None)
        if data.get("server_info") is None:
            data.pop("server_info", None)
        return data

    # Summary
    summary: ReportSummary = Field(default_factory=ReportSummary)

    # Results
    assets: list[JSAsset] = Field(default_factory=list)
    findings: list[Finding] = Field(default_factory=list)
    correlations: list[Correlation] = Field(default_factory=list)
    clusters: list[Cluster] = Field(default_factory=list)

    # Errors
    errors: list[str] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)
    completeness: AnalysisCompleteness = Field(default_factory=AnalysisCompleteness)
    server_info: ServerInfoReport | None = None
    # See Finding.dashboard_join_context. This state is intentionally absent from every ordinary
    # model dump and is serialized only by FindingStore's trusted-at-rest path.
    dashboard_join_context: DashboardAnalysisJoinContext | None = Field(
        default=None,
        exclude=True,
        repr=False,
    )
    # FindingStore alone injects this raw-free authenticated proof into the at-rest payload. Public
    # reporters and ordinary model dumps cannot expose it or accidentally treat it as authorization.
    source_redaction_authority: SourceRedactionAuthority | SourceRedactionAuthorityV2 | None = (
        Field(
            default=None,
            exclude=True,
            repr=False,
        )
    )

    def compute_summary(self) -> ReportSummary:
        """Compute summary statistics."""
        self.summary = ReportSummary(
            total_js_files=len(self.assets),
            total_findings=len(self.findings),
            findings_by_severity={
                sev.value: sum(1 for f in self.findings if f.severity == sev) for sev in Severity
            },
            findings_by_category={
                cat.value: sum(1 for f in self.findings if f.category == cat) for cat in Category
            },
            findings_by_tier={
                tier.value: sum(1 for f in self.findings if f.risk_tier == tier)
                for tier in RiskTier
            },
            total_correlations=len(self.correlations),
            total_clusters=len(self.clusters),
        )
        return self.summary


def report_field_type(name: str) -> Any:
    """The declared type of one report field, for an adapter of that field alone."""
    return Report.model_fields[name].annotation


# =============================================================================
# IR Models (for parser)
# =============================================================================


class DecodedSourceSpan(BaseModel):
    """One ordered mapping segment from a decoded string value to source coordinates."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    value_start: int = Field(ge=0, strict=True)
    value_end: int = Field(gt=0, strict=True)
    source_start: int = Field(ge=0, strict=True)
    source_end: int = Field(gt=0, strict=True)
    kind: Literal["identity", "escape"]
    mode: Literal["string", "template"]

    @model_validator(mode="after")
    def _ordered_non_empty_ranges(self) -> DecodedSourceSpan:
        if self.value_end <= self.value_start:
            raise ValueError("decoded value span must be non-empty and ordered")
        if self.source_end <= self.source_start:
            raise ValueError("decoded source span must be non-empty and ordered")
        return self


class StringLiteral(BaseModel):
    """A string literal extracted from AST with optional, versioned decode provenance."""

    value: str
    raw: str | None = None
    line: int = 0
    column: int = 0
    end_line: int | None = None
    end_column: int | None = None
    context: str = ""  # Parent node type
    source_start: int | None = Field(default=None, ge=0)
    source_end: int | None = Field(default=None, ge=0)
    source_coordinate_space: (
        Literal[
            "unicode_code_point",
            "utf16_code_unit",
            "estree_range",
        ]
        | None
    ) = None
    source_file_hash: str | None = None
    decoded_source_provenance_version: Literal[1] | None = None
    decoded_source_spans: tuple[DecodedSourceSpan, ...] = ()

    @model_validator(mode="after")
    def _valid_decode_provenance(self) -> StringLiteral:
        if (self.source_start is None) != (self.source_end is None):
            raise ValueError("string literal source range must provide both endpoints")
        if (
            self.source_start is not None
            and self.source_end is not None
            and self.source_end <= self.source_start
        ):
            raise ValueError("string literal source range must be non-empty and ordered")
        if self.decoded_source_provenance_version is None:
            if self.decoded_source_spans:
                raise ValueError("decoded source spans require a provenance version")
            return self
        if (
            self.source_start is None
            or self.source_end is None
            or self.source_coordinate_space is None
            or self.source_file_hash is None
        ):
            raise ValueError("versioned decode provenance requires source identity and range")
        cursor = 0
        for span in self.decoded_source_spans:
            if span.value_start != cursor:
                raise ValueError("decoded source spans must exactly and monotonically cover value")
            if span.source_start < self.source_start or span.source_end > self.source_end:
                raise ValueError("decoded source span exceeds its literal range")
            cursor = span.value_end
        if cursor != len(self.value):
            raise ValueError("decoded source spans must cover the complete decoded value")
        return self


class FunctionCall(BaseModel):
    """A function call extracted from AST."""

    name: str
    full_name: str = ""  # e.g., axios.get, window.fetch
    arguments: list[Any] = Field(default_factory=list)
    scope: str = "global"
    line: int = 0
    column: int = 0


class ImportDecl(BaseModel):
    """An import declaration."""

    source: str
    specifiers: list[str] = Field(default_factory=list)
    is_dynamic: bool = False
    line: int = 0


class ExportDecl(BaseModel):
    """An export declaration."""

    name: str
    is_default: bool = False
    line: int = 0


class Identifier(BaseModel):
    """An identifier with scope info."""

    name: str
    scope: str = ""  # global, function, block
    line: int = 0
    column: int = 0


class FunctionDef(BaseModel):
    """A function definition with source range info."""

    name: str
    scope: str = ""
    line: int = 0
    end_line: int = 0
    start_offset: int = (
        -1
    )  # absolute char offset of the function's start (for enh1 early-return guards)
    end_offset: int = (
        -1
    )  # absolute char offset of the function's end (for enh1 early-return guards)


class GuardCondition(BaseModel):
    """enh1: a client-side conditional guarding a source region (for access-control detection)."""

    scope: str = ""
    node_kind: str = ""  # if | ternary | logical | early_return
    polarity: str = ""  # positive | negative_early_return
    guarded_start: int = 0
    guarded_end: int = 0
    test_start: int = 0
    test_end: int = 0
    test_start_line: int = 0
    # Absolute char-offset ranges (minified/single-line safe; line ranges collapse there).
    guarded_start_off: int = 0
    guarded_end_off: int = -1
    test_start_off: int = 0
    test_end_off: int = -1
    tokens: list[str] = Field(default_factory=list)
    kind: str = (
        ""  # filled by classify_guard: role|permission|flag|feature|entitlement|generic-authz
    )


class IntermediateRepresentation(BaseModel):
    """Intermediate representation of parsed JS."""

    file_url: str
    file_hash: str

    string_literals: list[StringLiteral] = Field(default_factory=list)
    function_calls: list[FunctionCall] = Field(default_factory=list)
    function_defs: list[FunctionDef] = Field(default_factory=list)
    imports: list[ImportDecl] = Field(default_factory=list)
    exports: list[ExportDecl] = Field(default_factory=list)
    # Variable names (references and bindings) with a bounded sample of their occurrences.
    identifiers: dict[str, list[Identifier]] = Field(default_factory=dict)
    # Static property names (non-computed member properties and object / class keys) -> count.
    property_names: dict[str, int] = Field(default_factory=dict)
    call_graph: dict[str, list[str]] = Field(default_factory=dict)
    guard_conditions: list[GuardCondition] = Field(default_factory=list)

    # Raw AST (optional, for advanced analysis)
    raw_ast: dict[str, Any] | None = None

    # Parsing metadata. `partial` means a whole AST subtree is missing from these facts (a partial
    # parse, the IR visit-depth cap, the export-scope node budget); `errors` names the cause.
    partial: bool = False
    errors: list[str] = Field(default_factory=list)


# =============================================================================
# Checkpoint Models
# =============================================================================


_TERMINAL_CAPTURE_CONTEXT = object()
_TERMINAL_REVISION_DOMAIN = b"bundleinspector.terminal-analysis.v1\0"


class TerminalAnalysisPublicationSnapshotV1(BaseModel):
    """Body-free final report inputs, not evidence of publication or ownership.

    The root is frozen and nested inputs are copied. Nested model/container
    edits are detected before serialization, checkpoint admission, or report
    reconstruction. Only an authenticated checkpoint read can establish the
    origin of these bytes; the content digest itself grants no authority.
    """

    model_config = ConfigDict(extra="forbid", frozen=True, revalidate_instances="always")

    schema_version: Literal[1] = 1
    analysis_revision: str = ""
    report_id: str = Field(min_length=1, strict=True)
    job_id: str = Field(min_length=1, strict=True)
    report_created_at: datetime
    report_completed_at: datetime
    duration_seconds: float = Field(ge=0.0, allow_inf_nan=False)
    seed_urls: tuple[str, ...] = ()
    # Attribution has to survive a checkpoint: a report rebuilt from a terminal snapshot that
    # dropped its targets would silently lose which site each result came from, and a resumed
    # multi-site scan would publish an unattributed pile.
    targets: tuple[ScanTarget, ...] = ()
    report_config: dict[str, Any] = Field(default_factory=dict)
    assets: tuple[JSAsset, ...] = ()
    findings: tuple[Finding, ...] = ()
    correlations: tuple[Correlation, ...] = ()
    clusters: tuple[Cluster, ...] = ()
    errors: tuple[str, ...] = ()
    warnings: tuple[str, ...] = ()
    completeness: AnalysisCompleteness = Field(default_factory=AnalysisCompleteness)
    server_info: ServerInfoReport | None = None

    @field_validator("assets", mode="before")
    @classmethod
    def _body_free_asset_inputs(cls, values: Any) -> Any:
        if type(values) not in (list, tuple):
            raise ValueError("terminal assets must be an ordered sequence")
        copied = []
        fields = set(JSAsset.model_fields) - {"content", "sourcemap_content"}
        for value in values:
            if type(value) is JSAsset:
                if value.content != b"" or value.sourcemap_content is not None:
                    raise ValueError("terminal assets cannot contain source bodies")
                value = value.model_dump(
                    mode="json", exclude={"content", "sourcemap_content"},
                    exclude_computed_fields=True,
                )
            if type(value) is not dict or set(value) - fields:
                raise ValueError("terminal asset descriptor contains unsupported fields")
            copied.append(value)
        return copied

    @field_validator("findings", mode="before")
    @classmethod
    def _inert_finding_inputs(cls, values: Any) -> Any:
        if type(values) not in (list, tuple):
            raise ValueError("terminal findings must be an ordered sequence")
        copied = []
        fields = set(Finding.model_fields) - {
            "dashboard_join_context", "source_protection_intervals",
        }
        for value in values:
            if type(value) is Finding:
                value = value.model_dump(mode="json", exclude_computed_fields=True)
            if type(value) is not dict or set(value) - fields:
                raise ValueError("terminal finding contains unsupported authority fields")
            copied.append(value)
        return copied

    @field_serializer("assets")
    def _serialize_asset_descriptors(self: object, values: tuple[JSAsset, ...]) -> list[dict[str, Any]]:
        return [
            value.model_dump(
                mode="json", exclude={"content", "sourcemap_content"},
                exclude_computed_fields=True,
            )
            for value in values
        ]

    @field_serializer("findings")
    def _serialize_findings(self, values: tuple[Finding, ...]) -> list[dict[str, Any]]:
        return [value.model_dump(mode="json", exclude_computed_fields=True) for value in values]

    @property
    def asset_hashes(self) -> list[str]:
        """Ordered identities retain duplicates and never replace descriptors."""
        return [asset.content_hash for asset in self.assets]

    def _projection(self) -> dict[str, Any]:
        # Explicit projection avoids recursive calls into this model's checked
        # serializer and never includes excluded native proof/join fields.
        projection = {
            "schema_version": self.schema_version,
            "report_id": self.report_id,
            "job_id": self.job_id,
            "report_created_at": self.report_created_at.isoformat(),
            "report_completed_at": self.report_completed_at.isoformat(),
            "duration_seconds": self.duration_seconds,
            "seed_urls": self.seed_urls,
            "report_config": self.report_config,
            "assets": self._serialize_asset_descriptors(self.assets),
            "findings": [finding.model_dump(mode="json", exclude_computed_fields=True)
                         for finding in self.findings],
            "correlations": [item.model_dump(mode="json", exclude_computed_fields=True)
                             for item in self.correlations],
            "clusters": [item.model_dump(mode="json", exclude_computed_fields=True)
                         for item in self.clusters],
            "errors": self.errors,
            "warnings": self.warnings,
            "completeness": self.completeness.model_dump(mode="json", exclude_computed_fields=True),
        }
        if self.server_info is not None:
            projection["server_info"] = self.server_info.model_dump(
                mode="json", exclude_computed_fields=True,
            )
        return projection

    def _expected_revision(self) -> str:
        # Import lazily: reporter package initialization also imports models.
        from bundleInspector.reporter.streaming import iter_json_chunks

        digest = hashlib.sha256(_TERMINAL_REVISION_DOMAIN)
        for piece in iter_json_chunks(
            self._projection(), ensure_ascii=True, allow_nan=False,
            separators=(",", ":"), sort_keys=True,
        ):
            digest.update(piece.encode("ascii"))
        return digest.hexdigest()

    def validate_snapshot(self) -> None:
        if any(
            type(asset) is not JSAsset or asset.content != b""
            or asset.sourcemap_content is not None
            for asset in self.assets
        ):
            raise ValueError("terminal assets cannot contain source bodies")
        if any(
            type(finding) is not Finding or finding.dashboard_join_context is not None
            or finding.source_protection_intervals
            or set(vars(finding)) - set(Finding.model_fields)
            for finding in self.findings
        ):
            raise ValueError("terminal findings cannot carry process-local authority")
        if (
            type(self.analysis_revision) is not str or len(self.analysis_revision) != 64
            or any(character not in "0123456789abcdef" for character in self.analysis_revision)
            or self.analysis_revision != self._expected_revision()
        ):
            raise ValueError("terminal analysis revision does not match captured inputs")

    @model_validator(mode="after")
    def _validate_revision(self, info: ValidationInfo) -> TerminalAnalysisPublicationSnapshotV1:
        if (
            self.analysis_revision == "" and type(info.context) is dict
            and info.context.get("terminal_capture") is _TERMINAL_CAPTURE_CONTEXT
        ):
            object.__setattr__(self, "analysis_revision", self._expected_revision())
        self.validate_snapshot()
        return self

    @model_serializer(mode="wrap")
    def _checked_serialization(self, handler: SerializerFunctionWrapHandler) -> Any:
        self.validate_snapshot()
        data = handler(self)
        if data.get("server_info") is None:
            data.pop("server_info", None)
        return data

    @classmethod
    def _capture_inputs(cls, values: dict[str, Any]) -> TerminalAnalysisPublicationSnapshotV1:
        """Private content-revision factory; no storage or trust is established."""
        return cls.model_validate(values, context={"terminal_capture": _TERMINAL_CAPTURE_CONTEXT})


ANALYSIS_FINDING_BLOCK_MAX_BYTES = 8 * 1024 * 1024 + 128
ANALYSIS_FINDING_JOURNAL_MAX_BYTES = 32 * 1024 * 1024 * 1024
ANALYSIS_FINDING_BLOCK_MAX_RECORDS = 65_536
ANALYSIS_FINDING_JOURNAL_MAX_BLOCKS = 131_072


class AnalysisFindingBlock(BaseModel):
    """Authenticated-checkpoint reference to one immutable encrypted raw page."""

    model_config = ConfigDict(extra="forbid", frozen=True, strict=True, revalidate_instances="always")

    generation: str = Field(min_length=32, max_length=32, pattern=r"^[0-9a-f]{32}$")
    count: int = Field(ge=1, le=ANALYSIS_FINDING_BLOCK_MAX_RECORDS)
    size_bytes: int = Field(ge=75, le=ANALYSIS_FINDING_BLOCK_MAX_BYTES)
    sha256: str = Field(min_length=64, max_length=64, pattern=r"^[0-9a-f]{64}$")

    @model_validator(mode="after")
    def _bounded_framing(self) -> AnalysisFindingBlock:
        # Header includes the closed codec fingerprint, then length/nonce/tag.
        if self.count * 33 + 42 > self.size_bytes:
            raise ValueError("analysis finding block count exceeds its byte bounds")
        return self


class TerminalAnalysisPublicationSnapshotV2(BaseModel):
    """Final report inputs with inert findings in authenticated journal pages.

    The revision binds the exact ordered immutable descriptors. It conveys no
    ownership or publication authority and never authenticates page contents.
    """

    model_config = ConfigDict(extra="forbid", frozen=True, revalidate_instances="always")

    schema_version: Literal[2] = 2
    analysis_revision: str = ""
    report_id: str = Field(min_length=1, strict=True)
    job_id: str = Field(min_length=1, strict=True)
    report_created_at: datetime
    report_completed_at: datetime
    duration_seconds: float = Field(ge=0.0, allow_inf_nan=False)
    seed_urls: tuple[str, ...] = ()
    # Carried for the same reason as in V1; the journal format reaches it through that dump.
    targets: tuple[ScanTarget, ...] = ()
    report_config: dict[str, Any] = Field(default_factory=dict)
    assets: tuple[JSAsset, ...] = ()
    finding_blocks: tuple[AnalysisFindingBlock, ...] = Field(
        default=(), max_length=ANALYSIS_FINDING_JOURNAL_MAX_BLOCKS,
    )
    correlations: tuple[Correlation, ...] = ()
    clusters: tuple[Cluster, ...] = ()
    errors: tuple[str, ...] = ()
    warnings: tuple[str, ...] = ()
    completeness: AnalysisCompleteness = Field(default_factory=AnalysisCompleteness)
    server_info: ServerInfoReport | None = None

    @field_validator("assets", mode="before")
    @classmethod
    def _body_free_asset_inputs(cls, values: Any) -> Any:
        return TerminalAnalysisPublicationSnapshotV1._body_free_asset_inputs(values)

    @field_serializer("assets")
    def _serialize_asset_descriptors(self, values: tuple[JSAsset, ...]) -> list[dict[str, Any]]:
        return TerminalAnalysisPublicationSnapshotV1._serialize_asset_descriptors(self, values)

    @property
    def asset_hashes(self) -> list[str]:
        return [asset.content_hash for asset in self.assets]

    def _projection(self) -> dict[str, Any]:
        projection = {
            "schema_version": self.schema_version,
            "report_id": self.report_id,
            "job_id": self.job_id,
            "report_created_at": self.report_created_at.isoformat(),
            "report_completed_at": self.report_completed_at.isoformat(),
            "duration_seconds": self.duration_seconds,
            "seed_urls": self.seed_urls,
            "report_config": self.report_config,
            "assets": self._serialize_asset_descriptors(self.assets),
            "finding_blocks": [block.model_dump(mode="json") for block in self.finding_blocks],
            "correlations": [item.model_dump(mode="json", exclude_computed_fields=True)
                             for item in self.correlations],
            "clusters": [item.model_dump(mode="json", exclude_computed_fields=True)
                         for item in self.clusters],
            "errors": self.errors,
            "warnings": self.warnings,
            "completeness": self.completeness.model_dump(mode="json", exclude_computed_fields=True),
        }
        if self.server_info is not None:
            projection["server_info"] = self.server_info.model_dump(
                mode="json", exclude_computed_fields=True,
            )
        return projection

    def _expected_revision(self) -> str:
        from bundleInspector.reporter.streaming import iter_json_chunks

        digest = hashlib.sha256(b"bundleinspector.terminal-analysis.v2\0")
        for piece in iter_json_chunks(
            self._projection(), ensure_ascii=True, allow_nan=False,
            separators=(",", ":"), sort_keys=True,
        ):
            digest.update(piece.encode("ascii"))
        return digest.hexdigest()

    def validate_snapshot(self) -> None:
        if any(
            type(asset) is not JSAsset or asset.content != b""
            or asset.sourcemap_content is not None
            for asset in self.assets
        ):
            raise ValueError("terminal assets cannot contain source bodies")
        if (
            type(self.finding_blocks) is not tuple
            or len(self.finding_blocks) > ANALYSIS_FINDING_JOURNAL_MAX_BLOCKS
        ):
            raise ValueError("terminal finding blocks require bounded immutable descriptors")
        total = 0
        for block in self.finding_blocks:
            if type(block) is not AnalysisFindingBlock:
                raise ValueError("terminal finding blocks require native descriptors")
            AnalysisFindingBlock.model_validate(block)
            total += block.size_bytes
        if total > ANALYSIS_FINDING_JOURNAL_MAX_BYTES:
            raise ValueError("terminal finding blocks exceed their byte limit")
        if (
            type(self.analysis_revision) is not str or len(self.analysis_revision) != 64
            or any(character not in "0123456789abcdef" for character in self.analysis_revision)
            or self.analysis_revision != self._expected_revision()
        ):
            raise ValueError("terminal analysis revision does not match captured inputs")

    @model_validator(mode="after")
    def _validate_revision(self, info: ValidationInfo) -> TerminalAnalysisPublicationSnapshotV2:
        if (
            self.analysis_revision == "" and type(info.context) is dict
            and info.context.get("terminal_capture") is _TERMINAL_CAPTURE_CONTEXT
        ):
            object.__setattr__(self, "analysis_revision", self._expected_revision())
        self.validate_snapshot()
        return self

    @model_serializer(mode="wrap")
    def _checked_serialization(self, handler: SerializerFunctionWrapHandler) -> Any:
        self.validate_snapshot()
        data = handler(self)
        if data.get("server_info") is None:
            data.pop("server_info", None)
        return data

    @classmethod
    def _capture_inputs(cls, values: dict[str, Any]) -> TerminalAnalysisPublicationSnapshotV2:
        return cls.model_validate(values, context={"terminal_capture": _TERMINAL_CAPTURE_CONTEXT})


class PipelineCheckpoint(BaseModel):
    """Serializable pipeline checkpoint for stage resume."""

    schema_version: Literal[1, 2, 3, 4] = 1
    job_id: str
    seed_urls: list[str] = Field(default_factory=list)
    stage: str = ""
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    js_refs: list[JSReference] = Field(default_factory=list)
    asset_hashes: list[str] = Field(default_factory=list)
    line_mappers: dict[str, dict[str, Any]] = Field(default_factory=dict)
    sourcemaps: dict[str, dict[str, Any]] = Field(default_factory=dict)
    findings: list[Finding] = Field(default_factory=list)
    finding_blocks: list[AnalysisFindingBlock] = Field(
        default_factory=list, max_length=ANALYSIS_FINDING_JOURNAL_MAX_BLOCKS,
    )
    stage_state: dict[str, Any] = Field(default_factory=dict)
    completeness: AnalysisCompleteness = Field(default_factory=AnalysisCompleteness)
    terminal_analysis_snapshot: (
        TerminalAnalysisPublicationSnapshotV1 | TerminalAnalysisPublicationSnapshotV2 | None
    ) = Field(default=None, discriminator="schema_version")

    @model_validator(mode="after")
    def _body_encoding_matches_schema(self) -> PipelineCheckpoint:
        return self.validate_checkpoint()

    def validate_checkpoint(self) -> PipelineCheckpoint:
        """Recheck mutable checkpoint fields through the same native validator."""
        self._validate_finding_blocks()
        if self.schema_version == 1:
            if any(reference.body_ref is not None for reference in self.js_refs):
                raise ValueError("checkpoint schema v1 cannot contain body_ref descriptors")
            if self.terminal_analysis_snapshot is not None:
                raise ValueError("terminal analysis snapshot requires checkpoint schema v2")
            return self
        if any(
            reference.inline_content is not None or reference.captured_content is not None
            for reference in self.js_refs
        ):
            raise ValueError("checkpoint schema v2 cannot contain raw JavaScript bodies")
        self._validate_terminal_binding()
        return self

    def _validate_finding_blocks(self) -> None:
        if self.finding_blocks and self.schema_version not in (3, 4):
            raise ValueError("finding blocks require checkpoint schema v3")
        if self.schema_version in (3, 4) and self.findings:
            raise ValueError(f"checkpoint schema v{self.schema_version} cannot contain inline findings")
        if self.schema_version == 3 and self.terminal_analysis_snapshot is not None:
            raise ValueError("terminal analysis snapshot requires checkpoint schema v2")
        if self.schema_version == 4 and type(
            self.terminal_analysis_snapshot
        ) is not TerminalAnalysisPublicationSnapshotV2:
            raise ValueError("checkpoint schema v4 requires a native terminal analysis snapshot v2")
        if len(self.finding_blocks) > ANALYSIS_FINDING_JOURNAL_MAX_BLOCKS:
            raise ValueError("checkpoint finding block count exceeds its limit")
        total = 0
        for block in self.finding_blocks:
            if type(block) is not AnalysisFindingBlock:
                raise ValueError("checkpoint finding blocks require native descriptors")
            AnalysisFindingBlock.model_validate(block)
            total += block.size_bytes
        if total > ANALYSIS_FINDING_JOURNAL_MAX_BYTES:
            raise ValueError("checkpoint finding blocks exceed their byte limit")

    def _validate_terminal_binding(self) -> None:
        snapshot = self.terminal_analysis_snapshot
        if snapshot is not None:
            if type(snapshot) is TerminalAnalysisPublicationSnapshotV1:
                if self.schema_version != 2:
                    raise ValueError("terminal analysis snapshot requires checkpoint schema v2")
            elif type(snapshot) is TerminalAnalysisPublicationSnapshotV2:
                if self.schema_version != 4:
                    raise ValueError("terminal analysis snapshot v2 requires checkpoint schema v4")
                if tuple(self.finding_blocks) != snapshot.finding_blocks:
                    raise ValueError("terminal analysis snapshot finding blocks do not match checkpoint")
            else:
                raise ValueError("terminal analysis snapshot requires the native snapshot model")
            snapshot.validate_snapshot()
            if snapshot.job_id != self.job_id:
                raise ValueError("terminal analysis snapshot job does not match checkpoint")
            if list(snapshot.seed_urls) != self.seed_urls:
                raise ValueError("terminal analysis snapshot seeds do not match checkpoint")
            # Local report projection can expand one analyzed content identity
            # into several URL/id/provenance descriptors. The stage inventory
            # remains deduplicated; only its unique content coverage couples.
            if {value for value in snapshot.asset_hashes if value} != set(self.asset_hashes):
                raise ValueError("terminal analysis snapshot assets do not match checkpoint")
            if snapshot.completeness != self.completeness:
                raise ValueError("terminal analysis snapshot completeness does not match checkpoint")

    @model_serializer(mode="wrap")
    def _checked_terminal_serialization(self, handler: SerializerFunctionWrapHandler) -> Any:
        # Checkpoints remain mutable for ordinary stage progress. Once terminal
        # inputs are attached, recheck their parent binding before any bytes can
        # replace an earlier checkpoint. Preserve the ordinary serializer path.
        self._validate_finding_blocks()
        if self.terminal_analysis_snapshot is not None:
            self._validate_terminal_binding()
        return handler(self)
