"""Canonical, fail-closed redaction used by persistence, reporters, and public views."""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import os
import re
import unicodedata
from bisect import bisect_right
from collections import OrderedDict, deque
from collections.abc import Callable, Iterable, Iterator, Mapping
from dataclasses import Field as DataclassField
from dataclasses import dataclass
from datetime import datetime
from enum import Enum
from types import GetSetDescriptorType, MappingProxyType, MemberDescriptorType
from typing import (
    Any,
    Literal,
    TypeAlias,
    TypeGuard,
    TypeVar,
    overload,
)
from urllib.parse import unquote, unquote_plus, urlsplit, urlunsplit

from pydantic import AliasChoices, AliasPath, BaseModel, ValidationError
from pydantic.fields import FieldInfo

from bundleInspector.core.finding_semantics import (
    replayable_http_request_contract,
)
from bundleInspector.core.report_context import dashboard_join_references
from bundleInspector.core.report_finalizer import normalize_report_completeness
from bundleInspector.core.security import mask_sensitive_value
from bundleInspector.core.text_decode import decode_js_bytes
from bundleInspector.parser.js_string_codec import (
    JS_STRING_CODEC_VERSION,
    MAX_JS_LITERAL_PROVENANCE_SPANS,
    MAX_JS_LITERAL_SOURCE_CHARACTERS,
    JSLiteralDecode,
    JSStringCodecLimitError,
    iter_js_literal_decodes,
    slice_decoded_source_spans,
)
from bundleInspector.reporter.redaction_spill import (
    DEFAULT_REDACTION_RESOURCE_ENVELOPE,
    AuthenticatedRedactionSpill,
    RedactionResourceEnvelopeV2,
    RedactionResourceExhausted,
    SpillChunk,
)
from bundleInspector.storage.models import (
    AnalysisCompleteness,
    AssetProvenance,
    AssetSource,
    Category,
    Cluster,
    CompletenessIssue,
    CompletenessStatus,
    Confidence,
    Correlation,
    DashboardAnalysisJoinContext,
    DashboardFindingJoinContext,
    DecodedSourceSpan,
    Edge,
    EdgeType,
    Evidence,
    Finding,
    FindingSourceProtectionInterval,
    JSAsset,
    JSReference,
    JSReferenceBodyRef,
    LoadMethod,
    PipelineCheckpoint,
    Report,
    ReportSummary,
    RiskTier,
    Severity,
    SourceProtectedInterval,
    SourceRedactionAuthority,
    SourceRedactionAuthorityV2,
    SourceRedactionRecipe,
    SourceRedactionRecipeSegment,
    SourceSecretWitness,
)

REDACTED = "***redacted***"
_REDACTION_PROFILE_FIELD = "_redaction_profile_version"
_REDACTION_PROFILE_VERSION = 2
_FINDING_REDACTION_PROOF_FIELD = "__bundleinspector_redaction_proof"
_FINDING_REDACTION_PROOF_KEY = os.urandom(32)
CredentialSlot = Literal[
    "authorization",
    "api_key",
    "cookie",
    "token",
    "credential",
    "signature",
]
_CREDENTIAL_SLOT_VALUES: frozenset[CredentialSlot] = frozenset(
    ("authorization", "api_key", "cookie", "token", "credential", "signature")
)
_ORDINARY_TOKEN_NAMES = frozenset(
    {
        "cancellationtoken",
        "colortoken",
        "continuationtoken",
        "designtoken",
        "pagetoken",
        "paginationtoken",
        "parsertoken",
        "signaturealgorithm",
        "syntaxtoken",
        "tokenCount".casefold(),
        "tokenizer",
    }
)
_CREDENTIAL_VALUE_ROLE_SUFFIXES = frozenset({"hash", "plaintext", "value"})
_CANONICAL_REDACTION_MARKERS = frozenset({REDACTED, "<REDACTED>", "[MASKED]"})
_EMPTY_PROTECTED_MASKS: frozenset[str] = frozenset()
_TYPED_CREDENTIAL_MARKER = re.compile(
    r"<CREDENTIAL:(?:authorization|api_key|cookie|token|credential|signature)>"
)
_SEMANTIC_KEY_TOKEN = re.compile(
    r"(?<![A-Za-z0-9_$-])(?P<quote>[\"']?)(?P<name>[A-Za-z_$][A-Za-z0-9_$-]*)"
    r"(?P=quote)",
)
_SEMANTIC_NAME_BOUNDARY = re.compile(r"(?<=[a-z0-9])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])")
_ASCII_IDENTIFIER = re.compile(r"[A-Za-z_$][A-Za-z0-9_$]*")
_EXACT_CREDENTIAL_SETTER = re.compile(
    r"(?P<receiver>[A-Za-z_$][A-Za-z0-9_$]*)"
    r"\s*\.\s*(?P<method>setRequestHeader|set)\s*\(",
)
_QUERY_FIELD = re.compile(
    r"(?P<prefix>[?&])(?P<name>[^=&?#\s\"'<>`]{1,512})="
    r"(?P<value>[^&#\s\"'`]*)",
)
_URI_SCHEME = re.compile(r"(?i)(?<![A-Za-z0-9+.\-])(?P<scheme>[a-z][a-z0-9+.\-]{0,31})://")
_VALID_PERCENT_ESCAPE = re.compile(r"%[0-9A-Fa-f]{2}")
_FORM_PLUS_TOKEN = re.compile(
    r"(?<![A-Za-z0-9_$])"
    r"(?P<token>[A-Za-z0-9_.~%\[\]-]{1,512}="
    r"[^\s\"'`<>;,(){}\[\]|]{1,16384})"
)
_STANDALONE_FORM_VALUE = re.compile(r"[A-Za-z0-9_.~%+\[\]-]{1,16384}")
_URI_TOKEN_LIMIT = 16_384
_SECRET_PATTERN_LIMIT = 4_096
_SECRET_PATTERN_BYTE_LIMIT = 16 * 1_024
_SECRET_SCALAR_LIMIT = 65_536
_SECRET_MATCH_EVENT_LIMIT = 4_096
_COLLISION_KEY_LIMIT = 256
_CREDENTIAL_NAME_LIMIT = 4_096
_MAX_CANONICAL_VISIBLE_CHARS = 1_024
_REQUEST_MEMO_MAX_ENTRIES = 4_096
_REQUEST_MEMO_MAX_CHARS = 1_048_576
_MODEL_PROJECTION_FIELD_LIMIT = 2_097_152
_REPORT_PROVENANCE_TOTAL_SPAN_LIMIT = 65_536
_REPORT_PROVENANCE_ASSET_BYTE_LIMIT = 4 * MAX_JS_LITERAL_SOURCE_CHARACTERS + 4
_STRUCTURAL_EXEMPT_VALUE_LIMIT = 65_536
_STRUCTURAL_EXEMPT_CHAR_LIMIT = 4 * 1_024 * 1_024
_STRUCTURAL_EXEMPT_MODEL_LIMIT = 65_536
_REQUEST_AUTH_PROJECTION_FIELDS = frozenset({"scheme", "in", "header"})
_RESUME_SIGNATURE_KEY = "_resume_signature"
_ENDPOINT_CREDENTIAL_MARKERS = frozenset(
    {
        "<REDACTED_BEARER>",
        "<REDACTED_BASIC>",
        "<REDACTED_APIKEY>",
        "<REDACTED_COOKIE>",
        "<REDACTED_SIGNATURE>",
        "<REDACTED_CREDENTIAL>",
        "<REDACTED_TOKEN>",
    }
)
_SAFE_RESPONSE_HEADERS = {
    "cache-control",
    "content-length",
    "content-type",
    "etag",
    "last-modified",
}
_MODEL_STRUCTURAL_FIELDS: Mapping[type[BaseModel], frozenset[str]] = MappingProxyType(
    {
        CompletenessIssue: frozenset({"code", "stage"}),
        DashboardAnalysisJoinContext: frozenset(
            {"context_id", "analysis_ref", "report_id", "job_id"}
        ),
        DashboardFindingJoinContext: frozenset(
            {"analysis_context_id", "finding_ref", "finding_id"}
        ),
        SourceSecretWitness: frozenset({"content_hash", "pattern_digest"}),
        SourceProtectedInterval: frozenset({"content_hash"}),
        FindingSourceProtectionInterval: frozenset({"file_hash"}),
        SourceRedactionAuthority: frozenset(
            {
                "report_id",
                "job_id",
                "secret_subject_commitment",
                "asset_set_commitment",
                "authentication",
            }
        ),
        SourceRedactionAuthorityV2: frozenset(
            {
                "report_id",
                "job_id",
                "secret_subject_commitment",
                "asset_set_commitment",
                "authentication",
            }
        ),
        SourceRedactionRecipe: frozenset(
            {
                "finding_id",
                "content_hash",
                "pattern_authentication",
                "authentication",
            }
        ),
        JSAsset: frozenset(
            {
                "id",
                "content_hash",
                "sourcemap_hash",
                "normalized_hash",
                "ast_hash",
            }
        ),
        JSReferenceBodyRef: frozenset({"sha256"}),
        Evidence: frozenset({"file_hash", "ast_node_type"}),
        Finding: frozenset(
            {
                "id",
                "rule_id",
                "value_type",
                "correlation_ids",
                "cluster_id",
            }
        ),
        Edge: frozenset({"id", "source_id", "target_id"}),
        Correlation: frozenset({"id", "source_finding_id", "target_finding_id"}),
        Cluster: frozenset({"id", "finding_ids"}),
        ReportSummary: frozenset(
            {
                "total_js_files",
                "total_findings",
                "total_correlations",
                "total_clusters",
            }
        ),
        Report: frozenset({"id", "job_id"}),
        PipelineCheckpoint: frozenset({"job_id", "stage", "asset_hashes"}),
    }
)
_MODEL_LITERAL_FIELDS: Mapping[type[BaseModel], frozenset[str]] = MappingProxyType(
    {
        DashboardAnalysisJoinContext: frozenset({"version"}),
        DashboardFindingJoinContext: frozenset({"version"}),
        FindingSourceProtectionInterval: frozenset({"coordinate_space", "version"}),
        JSAsset: frozenset({"language_hint"}),
        JSReferenceBodyRef: frozenset({"authority", "kind", "version"}),
        SourceRedactionAuthority: frozenset({"coordinate_space", "version"}),
        SourceRedactionAuthorityV2: frozenset({"coordinate_space", "decode_profile", "version"}),
        SourceRedactionRecipeSegment: frozenset({"decode_mode"}),
    }
)
_MODEL_URI_FIELDS: Mapping[type[BaseModel], frozenset[str]] = MappingProxyType(
    {
        JSReference: frozenset({"url", "initiator", "load_context"}),
        AssetProvenance: frozenset({"url", "initiator", "load_context"}),
        JSAsset: frozenset({"url", "sourcemap_url", "initiator", "load_context"}),
        Evidence: frozenset({"file_url", "original_file_url"}),
        Report: frozenset({"seed_urls"}),
        PipelineCheckpoint: frozenset({"seed_urls"}),
    }
)
_TRUSTED_MODEL_CHILD_FIELDS: Mapping[
    type[BaseModel],
    Mapping[str, type[BaseModel]],
] = MappingProxyType(
    {
        AnalysisCompleteness: MappingProxyType({"issues": CompletenessIssue}),
        Finding: MappingProxyType({"evidence": Evidence}),
        JSAsset: MappingProxyType({"provenance": AssetProvenance}),
        JSReference: MappingProxyType(
            {
                "body_ref": JSReferenceBodyRef,
                "provenance": AssetProvenance,
            }
        ),
        PipelineCheckpoint: MappingProxyType(
            {
                "completeness": AnalysisCompleteness,
                "findings": Finding,
                "js_refs": JSReference,
            }
        ),
        Report: MappingProxyType(
            {
                "assets": JSAsset,
                "clusters": Cluster,
                "completeness": AnalysisCompleteness,
                "correlations": Correlation,
                "findings": Finding,
                "summary": ReportSummary,
            }
        ),
    }
)
_STORAGE_MODEL_CHILD_FIELDS: Mapping[
    type[BaseModel],
    Mapping[str, type[BaseModel]],
] = MappingProxyType(
    {
        AnalysisCompleteness: MappingProxyType({"issues": CompletenessIssue}),
        Finding: MappingProxyType(
            {
                "dashboard_join_context": DashboardFindingJoinContext,
                "evidence": Evidence,
                "source_protection_intervals": FindingSourceProtectionInterval,
            }
        ),
        JSAsset: MappingProxyType({"provenance": AssetProvenance}),
        JSReference: MappingProxyType(
            {
                "body_ref": JSReferenceBodyRef,
                "provenance": AssetProvenance,
            }
        ),
        PipelineCheckpoint: MappingProxyType(
            {
                "completeness": AnalysisCompleteness,
                "findings": Finding,
                "js_refs": JSReference,
            }
        ),
        Report: MappingProxyType(
            {
                "assets": JSAsset,
                "clusters": Cluster,
                "completeness": AnalysisCompleteness,
                "correlations": Correlation,
                "dashboard_join_context": DashboardAnalysisJoinContext,
                "findings": Finding,
                "summary": ReportSummary,
            }
        ),
        SourceRedactionAuthority: MappingProxyType({"witnesses": SourceSecretWitness}),
        SourceRedactionAuthorityV2: MappingProxyType(
            {
                "protected_intervals": SourceProtectedInterval,
                "recipes": SourceRedactionRecipe,
            }
        ),
        SourceRedactionRecipe: MappingProxyType({"segments": SourceRedactionRecipeSegment}),
    }
)
_SANITIZER_ARBITRARY_VALUE_FIELDS: Mapping[
    type[BaseModel],
    frozenset[str],
] = MappingProxyType(
    {
        Cluster: frozenset({"common_traits"}),
        Correlation: frozenset({"metadata"}),
        Finding: frozenset({"metadata"}),
        PipelineCheckpoint: frozenset({"line_mappers", "sourcemaps", "stage_state"}),
        Report: frozenset({"config"}),
    }
)
_SAFE_CORE_ENUM_TYPES: tuple[type[Enum], ...] = (
    AssetSource,
    Category,
    CompletenessStatus,
    Confidence,
    EdgeType,
    LoadMethod,
    RiskTier,
    Severity,
)
_STORAGE_SAFE_VALUE_TYPES: tuple[type[Any], ...] = (
    bool,
    int,
    float,
    str,
    bytes,
    datetime,
    *_SAFE_CORE_ENUM_TYPES,
)
_CONDITIONAL_URI_FIELDS: Mapping[type[BaseModel], frozenset[str]] = MappingProxyType(
    {
        AssetProvenance: frozenset({"initiator", "load_context"}),
        JSAsset: frozenset({"initiator", "load_context"}),
        JSReference: frozenset({"initiator", "load_context"}),
    }
)
_SUMMARY_CANONICAL_KEYS: Mapping[str, frozenset[str]] = MappingProxyType(
    {
        "findings_by_severity": frozenset(item.value for item in Severity),
        "findings_by_category": frozenset(item.value for item in Category),
        "findings_by_tier": frozenset(item.value for item in RiskTier),
    }
)
_TOKEN_PATTERNS = (
    re.compile(
        r"(?i)\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]+(?=$|[\s'\"<>,;)])",
    ),
    re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"),
    re.compile(r"\b(?:sk|pk)_(?:live|test)_[A-Za-z0-9]{12,}\b", re.IGNORECASE),
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"),
    re.compile(r"\bAIza[0-9A-Za-z_-]{20,}\b"),
)


def credential_slot_for_name(
    name: str,
    *,
    location: str,
) -> CredentialSlot | None:
    """Classify a credential-bearing field by its semantic name.

    The classifier is deliberately exact at word-family boundaries. Recon vocabulary such as
    ``paginationToken`` and policy/algorithm/type names must stay visible, while encoded query
    names and common header spellings share the same result in reporters and privileged MCP.
    """
    if len(name) > _CREDENTIAL_NAME_LIMIT:
        return "credential"
    decoded = unicodedata.normalize("NFKC", name)
    if len(decoded) > _CREDENTIAL_NAME_LIMIT:
        return "credential"
    for _pass in range(2):
        try:
            candidate = unicodedata.normalize(
                "NFKC",
                unquote_plus(decoded, errors="strict"),
            )
        except (UnicodeDecodeError, ValueError):
            return "credential"
        if len(candidate) > _CREDENTIAL_NAME_LIMIT:
            return "credential"
        if candidate == decoded:
            break
        decoded = candidate
    else:
        try:
            if unquote_plus(decoded, errors="strict") != decoded:
                return "credential"
        except (UnicodeDecodeError, ValueError):
            return "credential"
    words = tuple(
        word.casefold()
        for word in re.split(
            r"[^A-Za-z0-9]+",
            _SEMANTIC_NAME_BOUNDARY.sub(" ", decoded),
        )
        if word
    )
    compact = "".join(character for character in decoded.casefold() if character.isalnum())
    if not compact or compact in _ORDINARY_TOKEN_NAMES:
        return None
    if len(words) > 1 and words[-1] in _CREDENTIAL_VALUE_ROLE_SUFFIXES:
        compact = "".join(words[:-1])
        if compact in _ORDINARY_TOKEN_NAMES:
            return None
    word_set = frozenset(words)
    if (
        "publishable" in word_set
        or "public" in word_set
        or ("ssh" in word_set and "public" in word_set)
    ):
        return None
    if compact in {"authorizationcode", "authcode", "oauthcode"}:
        return "token"
    if compact in {
        "auth",
        "authentication",
        "authheader",
        "authorization",
        "proxyauth",
        "xauth",
    } or compact.endswith("authorization"):
        return "authorization"
    if compact in {
        "cookie",
        "cookies",
        "setcookie",
        "session",
        "sessions",
        "sessionid",
        "sid",
    } or (compact.endswith("cookie") and not compact.endswith("cookiepolicy")):
        return "cookie"
    if compact in {
        "apikey",
        "apikeys",
        "authkey",
        "key",
        "xapikey",
        "xkey",
    } or compact.endswith(("apikey", "apikeys")):
        return "api_key"
    if compact in {"xaccesstoken", "xauthtoken", "xtoken"}:
        return "api_key"
    if "key" in word_set:
        if word_set & {"sig", "signature", "signing"}:
            return "signature"
        if word_set & {"client", "credential", "private", "secret"}:
            return "credential"
        if "access" in word_set:
            return "api_key"
    if (
        compact in {"bearer", "csrf", "jwt", "oauth", "token", "tokens", "xsrf"}
        or compact.endswith("token")
        or compact.endswith(("accesstoken", "accesstokens"))
        or compact.endswith(("bearer", "csrf", "jwt", "xsrf"))
    ):
        return "token"
    if compact in {
        "credential",
        "credentials",
        "password",
        "passwords",
        "passwd",
        "secret",
        "secrets",
    } or compact.endswith(
        (
            "clientsecret",
            "clientsecrets",
            "credential",
            "credentials",
            "password",
            "passwords",
            "passwd",
            "privatekey",
            "privatekeys",
            "secret",
            "secrets",
            "secretvalue",
            "secretvalues",
        )
    ):
        return "credential"
    if compact in {"sig", "signature", "signatures"} or compact.endswith(
        ("signature", "signatures")
    ):
        return "signature"
    del location
    return None


def is_canonical_redaction_mask(value: str) -> bool:
    """Return whether ``value`` is a complete canonical marker/mask, not a mixed value."""
    if (
        value in _CANONICAL_REDACTION_MARKERS
        or _TYPED_CREDENTIAL_MARKER.fullmatch(value) is not None
    ):
        return True
    match = re.fullmatch(
        r"(?P<prefix>[^*\r\n]*)(?P<mask>\*+)(?P<suffix>[^*\r\n]*)",
        value,
    )
    if match is None:
        return False
    visible_start = len(match.group("prefix"))
    visible_end = len(match.group("suffix"))
    return visible_start == visible_end and visible_start <= min(
        _MAX_CANONICAL_VISIBLE_CHARS, len(value) // 4
    )


def _is_opaque_redaction_marker(value: str) -> bool:
    return (
        value in _CANONICAL_REDACTION_MARKERS
        or _TYPED_CREDENTIAL_MARKER.fullmatch(value) is not None
    )


def _finding_has_canonical_mask_state(finding: Finding) -> bool:
    return (
        type(finding.masked_value) is str
        and finding.extracted_value == finding.masked_value
        and is_canonical_redaction_mask(finding.extracted_value)
        and _has_finding_redaction_proof(finding)
    )


def _finding_has_empty_mask_state(finding: Finding) -> bool:
    return (
        finding.category == Category.SECRET
        and finding.extracted_value == ""
        and finding.masked_value == ""
        and _has_finding_redaction_proof(finding)
    )


def is_compatible_redaction_mask(raw: str, candidate: str) -> bool:
    """Accept only canonical markers or masks that could have been generated from ``raw``."""
    if candidate == raw:
        return False
    if _is_opaque_redaction_marker(candidate):
        return True
    if not raw or len(candidate) != len(raw):
        return False

    length = len(candidate)
    midpoint = length // 2
    if candidate[midpoint] != "*":
        return False

    run_start = midpoint
    while run_start > 0 and candidate[run_start - 1] == "*":
        run_start -= 1
    run_end = midpoint + 1
    while run_end < length and candidate[run_end] == "*":
        run_end += 1

    minimum_visible = max(run_start, length - run_end)
    maximum_visible = min(_MAX_CANONICAL_VISIBLE_CHARS, length // 4)
    for visible in range(minimum_visible, maximum_visible + 1):
        if candidate[:visible] == raw[:visible] and (
            visible == 0 or candidate[-visible:] == raw[-visible:]
        ):
            return True
    return False


SecretPatternBudgetKind = Literal["bytes", "count", "scalar", "utf8"]


class SecretPatternBudgetExceeded(ValueError):
    """A complete secret index cannot fit inside its fixed construction budget."""

    _MESSAGES = {
        "bytes": "secret patterns exceed their byte budget",
        "count": "secret patterns exceed their count budget",
        "scalar": "secret pattern exceeds its scalar limit",
        "utf8": "secret pattern or mask is not valid UTF-8",
    }

    def __init__(self, kind: SecretPatternBudgetKind) -> None:
        super().__init__(self._MESSAGES[kind])
        self.kind = kind


@dataclass(frozen=True, slots=True)
class SecretPatternLimits:
    """Construction limits for one immutable semantic secret index."""

    max_patterns: int = _SECRET_PATTERN_LIMIT
    max_pattern_bytes: int = _SECRET_PATTERN_BYTE_LIMIT
    max_scalar_chars: int = _SECRET_SCALAR_LIMIT

    def __post_init__(self) -> None:
        if any(
            type(value) is not int or value <= 0
            for value in (
                self.max_patterns,
                self.max_pattern_bytes,
                self.max_scalar_chars,
            )
        ):
            raise ValueError("secret pattern limits must be positive integers")


DEFAULT_SECRET_PATTERN_LIMITS = SecretPatternLimits()


def _valid_fqdn_without_root_dot(value: str) -> str | None:
    if not value.endswith(".") or value.endswith(".."):
        return None
    candidate = value[:-1]
    if any(character in candidate for character in "/@[]:#?"):
        return None
    try:
        ascii_host = candidate.encode("idna").decode("ascii")
    except UnicodeError:
        return None
    labels = ascii_host.split(".")
    if (
        not ascii_host
        or len(ascii_host) > 253
        or any(
            not label
            or len(label) > 63
            or label.startswith("-")
            or label.endswith("-")
            or re.fullmatch(r"[A-Za-z0-9-]+", label) is None
            for label in labels
        )
    ):
        return None
    return candidate


def semantic_secret_variants(
    raw: str,
    *,
    max_scalar_chars: int = _SECRET_SCALAR_LIMIT,
) -> tuple[str, ...]:
    """Return a fixed, deterministic set of reversible spellings for ``raw``."""
    variants: list[str] = []
    seen: set[str] = set()

    def add(value: str) -> None:
        if value and len(value) <= max_scalar_chars and value not in seen:
            seen.add(value)
            variants.append(value)

    normalized_forms: list[str] = []

    def add_normalized(value: str) -> None:
        if value not in normalized_forms:
            normalized_forms.append(value)

    add_normalized(raw)
    for compatibility_form in ("NFKC", "NFKD"):
        compatibility_value = unicodedata.normalize(compatibility_form, raw)
        add_normalized(compatibility_value)
        add_normalized(unicodedata.normalize("NFC", compatibility_value))
        add_normalized(unicodedata.normalize("NFD", compatibility_value))
    add_normalized(unicodedata.normalize("NFC", raw))
    add_normalized(unicodedata.normalize("NFD", raw))

    for value in normalized_forms:
        add(value)
        add(value.lower())
        add(value.casefold())
        rootless = _valid_fqdn_without_root_dot(value)
        if rootless is not None:
            add(rootless)
            add(rootless.lower())
            add(rootless.casefold())

    for value in normalized_forms:
        try:
            encoded = value.encode("idna").decode("ascii")
        except UnicodeError:
            continue
        add(encoded)
        add(encoded.lower())

    address_value = raw[1:-1] if raw.startswith("[") and raw.endswith("]") else raw
    try:
        address = ipaddress.ip_address(address_value)
    except ValueError:
        pass
    else:
        for attribute in ("compressed", "exploded"):
            try:
                spelling = str(getattr(address, attribute))
            except (ValueError, ipaddress.AddressValueError):
                continue
            add(spelling.lower())
    return tuple(variants)


class _SecretReplacementIndex:
    """Immutable Aho-Corasick index shared by storage and both MCP tiers."""

    __slots__ = (
        "_best_outputs",
        "_exact_masks",
        "_failures",
        "_fallback_mask",
        "_masks",
        "_pairs",
        "_pattern_bytes",
        "_patterns",
        "_protected_masks",
        "_transitions",
    )

    def __init__(
        self,
        replacements: tuple[tuple[str, str], ...],
        *,
        exact_masks: Mapping[str, str] | None = None,
        pattern_bytes: int | None = None,
    ) -> None:
        replacements = tuple((raw, masked) for raw, masked in replacements if raw)
        self._patterns = tuple(raw for raw, _masked in replacements)
        transitions: list[dict[str, int]] = [{}]
        terminals: list[int | None] = [None]
        for pattern_index, pattern in enumerate(self._patterns):
            state = 0
            for character in pattern:
                next_state = transitions[state].get(character)
                if next_state is None:
                    next_state = len(transitions)
                    transitions[state][character] = next_state
                    transitions.append({})
                    terminals.append(None)
                state = next_state
            terminals[state] = pattern_index

        failures = [0] * len(transitions)
        best_outputs = terminals.copy()
        pending: deque[int] = deque(transitions[0].values())
        while pending:
            state = pending.popleft()
            for character, child in transitions[state].items():
                pending.append(child)
                fallback = failures[state]
                while fallback and character not in transitions[fallback]:
                    fallback = failures[fallback]
                failures[child] = transitions[fallback].get(character, 0)
                inherited = best_outputs[failures[child]]
                own = best_outputs[child]
                if inherited is not None and (
                    own is None
                    or len(self._patterns[inherited]) > len(self._patterns[own])
                    or (
                        len(self._patterns[inherited]) == len(self._patterns[own])
                        and inherited < own
                    )
                ):
                    best_outputs[child] = inherited

        self._transitions = tuple(MappingProxyType(dict(transition)) for transition in transitions)
        self._failures = tuple(failures)
        self._best_outputs = tuple(best_outputs)
        self._fallback_mask = REDACTED if not self.contains(REDACTED) else ""
        self._masks = tuple(self._safe_mask(masked) for _raw, masked in replacements)
        self._pairs = tuple(zip(self._patterns, self._masks, strict=True))
        selected_exact = dict(exact_masks) if exact_masks is not None else dict(replacements)
        self._exact_masks = MappingProxyType(
            {raw: self._safe_mask(masked) for raw, masked in selected_exact.items()}
        )
        self._protected_masks = frozenset(
            mask for mask in (*self._masks, *self._exact_masks.values()) if mask
        )
        self._pattern_bytes = (
            pattern_bytes
            if pattern_bytes is not None
            else sum(
                len(raw.encode("utf-8")) + len(masked.encode("utf-8"))
                for raw, masked in replacements
            )
        )

    @property
    def pairs(self) -> tuple[tuple[str, str], ...]:
        return self._pairs

    def __iter__(self) -> Iterator[tuple[str, str]]:
        return iter(self._pairs)

    @property
    def pattern_bytes(self) -> int:
        return self._pattern_bytes

    @property
    def protected_masks(self) -> frozenset[str]:
        return self._protected_masks

    def mask_for_exact(self, raw: str, default: str = REDACTED) -> str:
        return self._exact_masks.get(raw, default)

    def _safe_mask(self, masked: str) -> str:
        if not self.contains(masked):
            return masked
        return self._fallback_mask

    def _merged_match_intervals(
        self,
        value: str,
    ) -> list[tuple[int, int, int]] | None:
        intervals: list[tuple[int, int, int]] = []
        state = 0
        for end, character in enumerate(value):
            while state and character not in self._transitions[state]:
                state = self._failures[state]
            state = self._transitions[state].get(character, 0)
            pattern_index = self._best_outputs[state]
            if pattern_index is None:
                continue
            start = end - len(self._patterns[pattern_index]) + 1
            intervals.append((start, end + 1, pattern_index))
            if len(intervals) > _SECRET_MATCH_EVENT_LIMIT:
                return None
        if not intervals:
            return []

        intervals.sort(key=lambda interval: (interval[0], interval[1], interval[2]))
        merged: list[tuple[int, int, int]] = []
        current_start, current_end, selected_index = intervals[0]
        selected_rank = (current_start, -len(self._patterns[selected_index]), selected_index)
        for start, end, pattern_index in intervals[1:]:
            if start < current_end:
                current_end = max(current_end, end)
                candidate_rank = (start, -len(self._patterns[pattern_index]), pattern_index)
                if candidate_rank < selected_rank:
                    selected_index = pattern_index
                    selected_rank = candidate_rank
                continue
            merged.append((current_start, current_end, selected_index))
            current_start, current_end, selected_index = start, end, pattern_index
            selected_rank = (start, -len(self._patterns[pattern_index]), pattern_index)
        merged.append((current_start, current_end, selected_index))
        return merged

    def contains(self, value: str) -> bool:
        state = 0
        for character in value:
            state, pattern_index = self.step(state, character)
            if pattern_index is not None:
                return True
        return False

    def step(self, state: int, character: str) -> tuple[int, int | None]:
        """Advance one matcher state; used by the one-pass scalable dispatcher."""
        while state and character not in self._transitions[state]:
            state = self._failures[state]
        state = self._transitions[state].get(character, 0)
        return state, self._best_outputs[state]

    def mask_for_match(self, pattern_index: int) -> str:
        return self._masks[pattern_index]

    def pattern_for_match(self, pattern_index: int) -> str:
        return self._patterns[pattern_index]

    def collides_with(self, value: str) -> bool:
        return self.contains(value) or any(
            value in raw or value in masked for raw, masked in self._pairs
        )

    def replace(self, value: str, *, max_output_length: int | None = None) -> str:
        intervals = self._merged_match_intervals(value)
        if intervals is None:
            return self._fallback_mask
        if not intervals:
            return value
        parts: list[str] = []
        cursor = 0
        rendered_length = 0
        for start, end, pattern_index in intervals:
            mask = self._masks[pattern_index]
            addition = start - cursor + len(mask)
            if max_output_length is not None and addition > max_output_length - rendered_length:
                return self._fallback_mask
            parts.extend((value[cursor:start], mask))
            rendered_length += addition
            cursor = end
        suffix_length = len(value) - cursor
        if max_output_length is not None and suffix_length > max_output_length - rendered_length:
            return self._fallback_mask
        parts.append(value[cursor:])
        result = "".join(parts)
        return self._fallback_mask if self.contains(result) else result


@dataclass(frozen=True, slots=True)
class _SecretShard:
    ordinal: int
    first_character: str
    dispatch_prefix: str
    chunk: SpillChunk


@dataclass(frozen=True, slots=True)
class _ShardedMatch:
    pattern: str
    mask: str


class _ShardedSecretReplacementIndex:
    """Spill-backed matcher that streams each relevant shard once per scalar."""

    __slots__ = (
        "_by_first_character",
        "_cache",
        "_cache_bytes",
        "_closed",
        "_exact_masks",
        "_fallback_mask",
        "_max_cache_bytes",
        "_owns_workspace",
        "_pattern_bytes",
        "_protected_masks",
        "_shards",
        "_workspace",
    )

    def __init__(
        self,
        workspace: AuthenticatedRedactionSpill,
        shards: tuple[_SecretShard, ...],
        *,
        exact_masks: Mapping[str, str] | None = None,
        pattern_bytes: int = 0,
        protected_masks: Iterable[str] = (),
        owns_workspace: bool = False,
    ) -> None:
        self._workspace = workspace
        self._shards = shards
        by_first: dict[str, list[int]] = {}
        for shard in shards:
            by_first.setdefault(shard.first_character, []).append(shard.ordinal)
        self._by_first_character = MappingProxyType(
            {character: tuple(ordinals) for character, ordinals in by_first.items()}
        )
        self._cache: OrderedDict[int, _SecretReplacementIndex] = OrderedDict()
        self._cache_bytes = 0
        self._max_cache_bytes = workspace.envelope.max_resident_bytes
        self._exact_masks = MappingProxyType(dict(exact_masks or {}))
        self._protected_masks = frozenset(mask for mask in protected_masks if mask)
        self._pattern_bytes = pattern_bytes
        self._owns_workspace = owns_workspace
        self._closed = False
        self._fallback_mask = REDACTED if not self.contains(REDACTED) else ""

    @property
    def pairs(self) -> tuple[tuple[str, str], ...]:
        pairs: list[tuple[str, str]] = []
        for shard in self._shards:
            pairs.extend(self._workspace.iter_chunk(shard.chunk))
        return tuple(sorted(pairs, key=lambda item: (-len(item[0]), item[0])))

    def __iter__(self) -> Iterator[tuple[str, str]]:
        return iter(self.pairs)

    @property
    def pattern_bytes(self) -> int:
        return self._pattern_bytes

    @property
    def protected_masks(self) -> frozenset[str]:
        return self._protected_masks

    @property
    def shard_count(self) -> int:
        return len(self._shards)

    @property
    def peak_spill_bytes(self) -> int:
        return self._workspace.peak_stored_bytes

    @property
    def peak_spill_files(self) -> int:
        return self._workspace.peak_owned_files

    def mask_for_exact(self, raw: str, default: str = REDACTED) -> str:
        return self._exact_masks.get(raw, default)

    def _load(self, ordinal: int) -> _SecretReplacementIndex:
        if self._closed:
            raise RedactionResourceExhausted("integrity")
        cached = self._cache.pop(ordinal, None)
        if cached is not None:
            self._cache[ordinal] = cached
            return cached
        shard = self._shards[ordinal]
        replacements = tuple(self._workspace.iter_chunk(shard.chunk))
        index = _SecretReplacementIndex(replacements)
        shard_bytes = shard.chunk.logical_bytes
        while self._cache and shard_bytes > self._max_cache_bytes - self._cache_bytes:
            evicted_ordinal, _evicted = self._cache.popitem(last=False)
            self._cache_bytes -= self._shards[evicted_ordinal].chunk.logical_bytes
        self._cache[ordinal] = index
        self._cache_bytes += shard_bytes
        return index

    def _relevant_ordinals(self, value: str) -> tuple[int, ...]:
        characters = set(value)
        return tuple(
            ordinal
            for character in sorted(characters)
            for ordinal in self._by_first_character.get(character, ())
            if self._shards[ordinal].dispatch_prefix in value
        )

    def _match_events(self, value: str) -> list[tuple[int, int, _ShardedMatch]] | None:
        best_by_end: dict[
            int,
            tuple[tuple[int, str], int, int, _ShardedMatch],
        ] = {}
        for ordinal in self._relevant_ordinals(value):
            index = self._load(ordinal)
            state = 0
            for end, character in enumerate(value):
                state, pattern_index = index.step(state, character)
                if pattern_index is None:
                    continue
                pattern = index.pattern_for_match(pattern_index)
                match = _ShardedMatch(pattern, index.mask_for_match(pattern_index))
                ranked = (
                    (-len(pattern), pattern),
                    end - len(pattern) + 1,
                    end + 1,
                    match,
                )
                previous = best_by_end.get(end)
                if previous is None or ranked[0] < previous[0]:
                    best_by_end[end] = ranked
                    if len(best_by_end) > _SECRET_MATCH_EVENT_LIMIT:
                        return None
        return [
            (ranked[1], ranked[2], ranked[3])
            for _end, ranked in sorted(best_by_end.items())
        ]

    def _merged_match_intervals(
        self,
        value: str,
    ) -> list[tuple[int, int, _ShardedMatch]] | None:
        intervals = self._match_events(value)
        if intervals is None or not intervals:
            return intervals
        intervals.sort(key=lambda item: (item[0], item[1], -len(item[2].pattern), item[2].pattern))
        merged: list[tuple[int, int, _ShardedMatch]] = []
        current_start, current_end, selected = intervals[0]
        selected_rank = (current_start, -len(selected.pattern), selected.pattern)
        for start, end, match in intervals[1:]:
            if start < current_end:
                current_end = max(current_end, end)
                rank = (start, -len(match.pattern), match.pattern)
                if rank < selected_rank:
                    selected = match
                    selected_rank = rank
                continue
            merged.append((current_start, current_end, selected))
            current_start, current_end, selected = start, end, match
            selected_rank = (start, -len(match.pattern), match.pattern)
        merged.append((current_start, current_end, selected))
        return merged

    def contains(self, value: str) -> bool:
        for ordinal in self._relevant_ordinals(value):
            if self._load(ordinal).contains(value):
                return True
        return False

    def mask_for_match(self, match: _ShardedMatch) -> str:
        return match.mask

    def replace(self, value: str, *, max_output_length: int | None = None) -> str:
        intervals = self._merged_match_intervals(value)
        if intervals is None:
            return self._fallback_mask
        if not intervals:
            return value
        parts: list[str] = []
        cursor = 0
        rendered_length = 0
        for start, end, match in intervals:
            addition = start - cursor + len(match.mask)
            if max_output_length is not None and addition > max_output_length - rendered_length:
                return self._fallback_mask
            parts.extend((value[cursor:start], match.mask))
            rendered_length += addition
            cursor = end
        suffix_length = len(value) - cursor
        if max_output_length is not None and suffix_length > max_output_length - rendered_length:
            return self._fallback_mask
        parts.append(value[cursor:])
        result = "".join(parts)
        return self._fallback_mask if self.contains(result) else result

    def collides_with(self, value: str) -> bool:
        if self.contains(value):
            return True
        for shard in self._shards:
            if any(value in raw or value in masked for raw, masked in self._workspace.iter_chunk(shard.chunk)):
                return True
        return False

    def release_shards(self) -> None:
        self._cache.clear()
        self._cache_bytes = 0
        self._workspace.release(shard.chunk for shard in self._shards)
        self._shards = ()
        self._by_first_character = MappingProxyType({})
        self._closed = True

    def close(self) -> None:
        if self._closed and not self._owns_workspace:
            return
        self._cache.clear()
        self._cache_bytes = 0
        self._closed = True
        if self._owns_workspace:
            self._workspace.cleanup()

    def __del__(self) -> None:
        try:
            self.close()
        except Exception:
            pass


_SecretIndex: TypeAlias = _SecretReplacementIndex | _ShardedSecretReplacementIndex
_SecretReplacements: TypeAlias = tuple[tuple[str, str], ...] | _SecretIndex


def _is_exact_replacement_index(
    value: object,
) -> TypeGuard[_SecretIndex]:
    return type(value) in {_SecretReplacementIndex, _ShardedSecretReplacementIndex}


def _replacement_pairs(
    replacements: Iterable[tuple[str, str]] | _SecretIndex,
) -> tuple[tuple[str, str], ...]:
    if _is_exact_replacement_index(replacements):
        return replacements.pairs
    return tuple(replacements)


def _replacement_protected_masks(
    replacements: Iterable[tuple[str, str]] | _SecretIndex,
) -> frozenset[str]:
    if _is_exact_replacement_index(replacements):
        return replacements.protected_masks
    return frozenset(masked for _raw, masked in replacements if masked)


def _replace_known_secrets(
    value: str,
    replacements: Iterable[tuple[str, str]] | _SecretIndex,
    *,
    max_output_length: int | None = None,
) -> str:
    if _is_exact_replacement_index(replacements):
        return replacements.replace(value, max_output_length=max_output_length)
    for raw, masked in sorted(replacements, key=lambda item: len(item[0]), reverse=True):
        if not raw:
            continue
        if max_output_length is not None:
            occurrences = value.count(raw)
            prospective_length = len(value) + occurrences * (len(masked) - len(raw))
            if occurrences and prospective_length > max_output_length:
                return REDACTED
        value = value.replace(raw, masked)
    return value


def _js_literal_mask(masked: str, literal: JSLiteralDecode) -> str:
    """Encode a closed mask without changing its JavaScript runtime value."""
    quote = literal.raw[0] if literal.mode == "string" else ""
    rendered: list[str] = []
    for index, character in enumerate(masked):
        following = masked[index + 1 : index + 2]
        if character == "\\":
            rendered.append("\\\\")
        elif literal.mode == "string" and character == quote:
            rendered.append(f"\\{character}")
        elif literal.mode == "template" and character == "`":
            rendered.append("\\`")
        elif literal.mode == "template" and character == "$" and following == "{":
            rendered.append("\\$")
        elif character == "\b":
            rendered.append("\\b")
        elif character == "\f":
            rendered.append("\\f")
        elif character == "\n":
            rendered.append("\\n")
        elif character == "\r":
            rendered.append("\\r")
        elif character == "\t":
            rendered.append("\\t")
        elif character == "\v":
            rendered.append("\\v")
        elif ord(character) < 0x20 or 0xD800 <= ord(character) <= 0xDFFF:
            rendered.append(f"\\u{ord(character):04x}")
        elif character in "\u2028\u2029":
            rendered.append(f"\\u{ord(character):04x}")
        else:
            rendered.append(character)
    return "".join(rendered)


def _js_secret_replacement_index(
    replacements: Iterable[tuple[str, str]] | _SecretIndex,
) -> _SecretIndex | None:
    if _is_exact_replacement_index(replacements):
        return replacements if replacements.pairs else None
    pairs = tuple((raw, masked) for raw, masked in replacements if raw)
    return _SecretReplacementIndex(pairs) if pairs else None


def _redact_js_literal_secrets(
    value: str,
    replacements: Iterable[tuple[str, str]] | _SecretIndex,
    *,
    max_output_length: int | None,
) -> str:
    """Mask known secrets exposed only by bounded JavaScript literal cooking."""
    if "\\" not in value:
        return value
    replacement_index = _js_secret_replacement_index(replacements)
    if replacement_index is None:
        return value
    fallback = replacement_index._fallback_mask
    try:
        literals = tuple(iter_js_literal_decodes(value))
    except JSStringCodecLimitError:
        return fallback

    planned: list[tuple[int, int, str]] = []
    for literal in literals:
        decoded = literal.result
        matches = replacement_index._merged_match_intervals(decoded.value)
        if matches is None:
            return fallback
        if not matches:
            continue
        if not decoded.valid or not decoded.complete or not decoded.provenance_complete:
            return fallback
        body_start = literal.source_start + 1
        body_end = literal.source_end - 1
        for value_start, value_end, pattern_index in matches:
            projected = slice_decoded_source_spans(
                decoded.source_spans,
                value_start,
                value_end,
            )
            if (
                not projected
                or projected[0].value_start != value_start
                or projected[-1].value_end != value_end
                or projected[0].source_start < body_start
                or projected[-1].source_end > body_end
                or any(
                    current.value_start != previous.value_end
                    or current.source_start < previous.source_end
                    for previous, current in zip(
                        projected,
                        projected[1:],
                        strict=False,
                    )
                )
            ):
                return fallback
            planned.append(
                (
                    projected[0].source_start,
                    projected[-1].source_end,
                    _js_literal_mask(
                        replacement_index.mask_for_match(pattern_index),
                        literal,
                    ),
                )
            )
    if not planned:
        return value

    planned.sort(key=lambda item: (item[0], item[1]))
    if any(
        current[0] < previous[1]
        for previous, current in zip(
            planned,
            planned[1:],
            strict=False,
        )
    ):
        return fallback
    prospective_length = len(value) + sum(
        len(masked) - (end - start) for start, end, masked in planned
    )
    if max_output_length is not None and prospective_length > max_output_length:
        return fallback

    parts: list[str] = []
    cursor = 0
    for start, end, masked in planned:
        parts.extend((value[cursor:start], masked))
        cursor = end
    parts.append(value[cursor:])
    rendered = "".join(parts)

    try:
        verification_literals = tuple(iter_js_literal_decodes(rendered))
    except JSStringCodecLimitError:
        return fallback
    if any(replacement_index.contains(literal.result.value) for literal in verification_literals):
        return fallback
    return rendered


@dataclass(frozen=True, slots=True)
class _ReportLiteralSegment:
    source_start: int
    source_end: int
    value: str
    kind: Literal["identity", "escape"]
    mode: Literal["string", "template"]


@dataclass(frozen=True, slots=True)
class _ReportAssetJSContext:
    source: str
    identity_starts: tuple[int, ...]
    identity_segments: tuple[_ReportLiteralSegment, ...]
    exact_segments: Mapping[
        tuple[int, int, str, str],
        tuple[str, ...],
    ]


def _report_asset_js_context(
    report: Report,
    file_hash: str,
    cache: dict[str, _ReportAssetJSContext | None],
) -> _ReportAssetJSContext | None:
    if file_hash in cache:
        return cache[file_hash]
    cache[file_hash] = None
    if re.fullmatch(r"[0-9a-f]{64}", file_hash) is None:
        return None
    candidates = [
        asset
        for asset in report.assets
        if type(asset) is JSAsset and asset.content_hash == file_hash
    ]
    if len(candidates) != 1:
        return None
    asset = candidates[0]
    content = asset.content
    normalized_hash = asset.normalized_hash
    if normalized_hash is not None and (
        type(normalized_hash) is not str or re.fullmatch(r"[0-9a-f]{64}", normalized_hash) is None
    ):
        return None
    expected_content_hash = normalized_hash or asset.content_hash
    if (
        type(content) is not bytes
        or not content
        or len(content) > _REPORT_PROVENANCE_ASSET_BYTE_LIMIT
        or asset.size != len(content)
        or hashlib.sha256(content).hexdigest() != expected_content_hash
    ):
        return None
    source = decode_js_bytes(content)
    if len(source) > MAX_JS_LITERAL_SOURCE_CHARACTERS:
        return None
    try:
        literals = tuple(iter_js_literal_decodes(source))
    except JSStringCodecLimitError:
        return None

    identity_segments: list[_ReportLiteralSegment] = []
    exact_values: dict[tuple[int, int, str, str], set[str]] = {}
    for literal in literals:
        decoded = literal.result
        if not decoded.valid or not decoded.complete or not decoded.provenance_complete:
            return None
        for span in decoded.source_spans:
            segment_value = decoded.value[span.value_start : span.value_end]
            segment = _ReportLiteralSegment(
                source_start=span.source_start,
                source_end=span.source_end,
                value=segment_value,
                kind=span.kind,
                mode=span.mode,
            )
            if span.kind == "identity":
                if (
                    span.source_end - span.source_start != len(segment_value)
                    or source[span.source_start : span.source_end] != segment_value
                ):
                    return None
                identity_segments.append(segment)
                continue
            key = (
                span.source_start,
                span.source_end,
                span.kind,
                span.mode,
            )
            exact_values.setdefault(key, set()).add(segment_value)

    identity_segments.sort(key=lambda item: (item.source_start, item.source_end, item.mode))
    context = _ReportAssetJSContext(
        source=source,
        identity_starts=tuple(item.source_start for item in identity_segments),
        identity_segments=tuple(identity_segments),
        exact_segments=MappingProxyType(
            {key: tuple(sorted(values)) for key, values in exact_values.items()}
        ),
    )
    cache[file_hash] = context
    return context


def _verified_report_span_value(
    context: _ReportAssetJSContext,
    span: DecodedSourceSpan,
) -> str | None:
    if span.source_end > len(context.source):
        return None
    if span.kind == "escape":
        values = context.exact_segments.get(
            (
                span.source_start,
                span.source_end,
                span.kind,
                span.mode,
            )
        )
        return values[0] if values is not None and len(values) == 1 else None

    selected = (
        bisect_right(
            context.identity_starts,
            span.source_start,
        )
        - 1
    )
    if selected < 0:
        return None
    segment = context.identity_segments[selected]
    if (
        segment.mode != span.mode
        or span.source_start < segment.source_start
        or span.source_end > segment.source_end
    ):
        return None
    value_offset = span.source_start - segment.source_start
    value_end = value_offset + span.source_end - span.source_start
    return segment.value[value_offset:value_end]


def _validated_finding_source_spans(
    report: Report,
    finding: Finding,
    cache: dict[str, _ReportAssetJSContext | None],
    *,
    remaining_span_budget: int,
) -> tuple[_ReportAssetJSContext, tuple[DecodedSourceSpan, ...]] | None:
    metadata = finding.metadata
    if type(metadata) is not dict:
        return None
    provenance = metadata.get("decoded_source_provenance")
    if type(provenance) is not dict or set(provenance) != {
        "version",
        "coordinate_space",
        "file_hash",
        "value_start",
        "value_end",
        "source_spans",
    }:
        return None
    version = provenance.get("version")
    coordinate_space = provenance.get("coordinate_space")
    file_hash = provenance.get("file_hash")
    value_start = provenance.get("value_start")
    value_end = provenance.get("value_end")
    raw_spans = provenance.get("source_spans")
    source_start = metadata.get("source_start")
    source_end = metadata.get("source_end")
    if (
        type(version) is not int
        or version != JS_STRING_CODEC_VERSION
        or coordinate_space != "unicode_code_point"
        or type(file_hash) is not str
        or file_hash != finding.evidence.file_hash
        or type(value_start) is not int
        or type(value_end) is not int
        or value_start < 0
        or value_end <= value_start
        or value_end - value_start != len(finding.extracted_value)
        or metadata.get("resolved_match_start") != value_start
        or metadata.get("resolved_match_end") != value_end
        or type(source_start) is not int
        or type(source_end) is not int
        or source_start < 0
        or source_end <= source_start
        or type(metadata.get("static_composed")) is not bool
        or type(raw_spans) is not list
        or not raw_spans
        or len(raw_spans) > MAX_JS_LITERAL_PROVENANCE_SPANS
        or len(raw_spans) > remaining_span_budget
    ):
        return None
    context = _report_asset_js_context(report, file_hash, cache)
    if context is None or source_end > len(context.source):
        return None

    spans: list[DecodedSourceSpan] = []
    reconstructed: list[str] = []
    value_cursor = value_start
    try:
        for raw_span in raw_spans:
            span = DecodedSourceSpan.model_validate(raw_span)
            if span.value_start != value_cursor:
                return None
            segment_value = _verified_report_span_value(context, span)
            if segment_value is None or len(segment_value) != span.value_end - span.value_start:
                return None
            spans.append(span)
            reconstructed.append(segment_value)
            value_cursor = span.value_end
    except ValidationError:
        return None
    if value_cursor != value_end or "".join(reconstructed) != finding.extracted_value:
        return None

    physical = sorted({(span.source_start, span.source_end) for span in spans})
    if any(
        current[0] < previous[1]
        for previous, current in zip(
            physical,
            physical[1:],
            strict=False,
        )
    ):
        return None
    return context, tuple(spans)


def _snippet_occurrence_offsets(source: str, snippet: str) -> tuple[int, ...] | None:
    offsets: list[int] = []
    cursor = 0
    while cursor <= len(source):
        found = source.find(snippet, cursor)
        if found < 0:
            break
        offsets.append(found)
        if len(offsets) > _SECRET_MATCH_EVENT_LIMIT:
            return None
        cursor = found + 1
    return tuple(offsets)


def _redact_validated_finding_snippet(
    finding: Finding,
    context: _ReportAssetJSContext,
    spans: tuple[DecodedSourceSpan, ...],
    *,
    replacement: str,
) -> str | None:
    snippet = finding.evidence.snippet
    if not snippet:
        return None
    offsets = _snippet_occurrence_offsets(context.source, snippet)
    if not offsets:
        return None
    physical = sorted({(span.source_start, span.source_end) for span in spans})
    candidates: list[tuple[int, tuple[tuple[int, int], ...]]] = []
    for offset in offsets:
        snippet_end = offset + len(snippet)
        included: list[tuple[int, int]] = []
        partial = False
        for source_start, source_end in physical:
            if source_start >= offset and source_end <= snippet_end:
                included.append((source_start - offset, source_end - offset))
            elif source_start < snippet_end and source_end > offset:
                partial = True
                break
        if included and not partial:
            candidates.append((offset, tuple(included)))
    if len(candidates) != 1:
        return None

    _offset, plans = candidates[0]
    parts: list[str] = []
    cursor = 0
    for start, end in plans:
        parts.extend((snippet[cursor:start], replacement))
        cursor = end
    parts.append(snippet[cursor:])
    return "".join(parts)


def _sanitize_report_secret_evidence_provenance(
    report: Report,
    replacements: _SecretReplacementIndex | tuple[()],
) -> None:
    fallback = (
        replacements._fallback_mask if _is_exact_replacement_index(replacements) else REDACTED
    )
    remaining_span_budget = _REPORT_PROVENANCE_TOTAL_SPAN_LIMIT
    cache: dict[str, _ReportAssetJSContext | None] = {}
    provenance_keys = frozenset(
        {
            "decoded_source_provenance",
            "resolved_match_start",
            "resolved_match_end",
            "source_start",
            "source_end",
            "static_composed",
        }
    )
    for finding in report.findings:
        if (
            type(finding) is not Finding
            or finding.category != Category.SECRET
            or _finding_has_canonical_mask_state(finding)
            or _finding_has_empty_mask_state(finding)
            or type(finding.metadata) is not dict
            or not provenance_keys.intersection(finding.metadata)
        ):
            continue
        validated = _validated_finding_source_spans(
            report,
            finding,
            cache,
            remaining_span_budget=remaining_span_budget,
        )
        if validated is None:
            finding.evidence.snippet = fallback
            continue
        context, spans = validated
        remaining_span_budget -= len(spans)
        rendered = _redact_validated_finding_snippet(
            finding,
            context,
            spans,
            replacement=fallback,
        )
        finding.evidence.snippet = fallback if rendered is None else rendered


def build_semantic_secret_candidates(
    entries: Iterable[tuple[str, str]],
    *,
    rejected_values: Iterable[str] = (),
    limits: SecretPatternLimits = DEFAULT_SECRET_PATTERN_LIMITS,
    skip_oversized: bool = False,
) -> tuple[tuple[tuple[str, str], ...], Mapping[str, str], int]:
    """Build all-or-nothing semantic candidates and their exact logical work."""
    candidates: dict[str, str] = {}
    exact_masks: dict[str, str] = {}
    minimum_bytes = 0

    def add_candidate(pattern: str, masked: str) -> None:
        nonlocal minimum_bytes
        if not pattern:
            return
        if len(pattern) > limits.max_scalar_chars or len(masked) > limits.max_scalar_chars:
            if skip_oversized:
                return
            raise SecretPatternBudgetExceeded("scalar")
        previous = candidates.get(pattern)
        if previous is not None and masked >= previous:
            return
        try:
            pattern_bytes = len(pattern.encode("utf-8"))
            masked.encode("utf-8")
        except UnicodeEncodeError as exc:
            raise SecretPatternBudgetExceeded("utf8") from exc
        if previous is None:
            if len(candidates) >= limits.max_patterns:
                raise SecretPatternBudgetExceeded("count")
            minimum_bytes += pattern_bytes + 1
            if minimum_bytes > limits.max_pattern_bytes:
                raise SecretPatternBudgetExceeded("bytes")
        candidates[pattern] = masked

    for raw, masked in entries:
        selected = masked or REDACTED
        previous_exact = exact_masks.get(raw)
        if previous_exact is None or selected < previous_exact:
            exact_masks[raw] = selected
        if len(raw) > limits.max_scalar_chars or len(selected) > limits.max_scalar_chars:
            if skip_oversized:
                continue
            raise SecretPatternBudgetExceeded("scalar")
        for variant in semantic_secret_variants(
            raw,
            max_scalar_chars=limits.max_scalar_chars,
        ):
            add_candidate(variant, selected)

    for rejected in rejected_values:
        if len(rejected) > limits.max_scalar_chars:
            if skip_oversized:
                continue
            raise SecretPatternBudgetExceeded("scalar")
        for variant in semantic_secret_variants(
            rejected,
            max_scalar_chars=limits.max_scalar_chars,
        ):
            add_candidate(variant, REDACTED)

    unclosed_pairs = tuple(sorted(candidates.items(), key=lambda item: (-len(item[0]), item[0])))
    subject_index = _SecretReplacementIndex(
        tuple((pattern, "") for pattern, _masked in unclosed_pairs),
    )
    pairs = tuple((pattern, subject_index._safe_mask(masked)) for pattern, masked in unclosed_pairs)
    closed_exact_masks = {
        raw: subject_index._safe_mask(masked) for raw, masked in exact_masks.items()
    }
    try:
        pattern_bytes = sum(
            len(pattern.encode("utf-8")) + len(masked.encode("utf-8")) for pattern, masked in pairs
        )
    except UnicodeEncodeError as exc:
        raise SecretPatternBudgetExceeded("utf8") from exc
    if pattern_bytes > limits.max_pattern_bytes:
        raise SecretPatternBudgetExceeded("bytes")
    return pairs, MappingProxyType(closed_exact_masks), pattern_bytes


def build_semantic_secret_index(
    entries: Iterable[tuple[str, str]],
    *,
    rejected_values: Iterable[str] = (),
    limits: SecretPatternLimits = DEFAULT_SECRET_PATTERN_LIMITS,
    skip_oversized: bool = False,
    retain_exact_masks: bool = False,
    index_factory: Callable[..., _SecretReplacementIndex] = _SecretReplacementIndex,
) -> _SecretReplacementIndex | tuple[()]:
    pairs, exact_masks, pattern_bytes = build_semantic_secret_candidates(
        entries,
        rejected_values=rejected_values,
        limits=limits,
        skip_oversized=skip_oversized,
    )
    if not pairs and not (retain_exact_masks and exact_masks):
        return ()
    return index_factory(
        pairs,
        exact_masks=exact_masks,
        pattern_bytes=pattern_bytes,
    )


def _write_secret_shards(
    workspace: AuthenticatedRedactionSpill,
    pairs: Iterable[tuple[str, str]],
) -> tuple[tuple[_SecretShard, ...], int, int]:
    """Pack a raw-ordered stream into independently bounded first-character shards."""
    shard_limit = workspace.envelope.max_resident_bytes
    shards: list[_SecretShard] = []
    buffered: list[tuple[str, str]] = []
    buffered_bytes = 0
    first_character = ""
    total_count = 0
    total_bytes = 0

    def flush() -> None:
        nonlocal buffered, buffered_bytes, first_character
        if not buffered:
            return
        ordered = tuple(sorted(buffered, key=lambda item: (-len(item[0]), item[0])))
        dispatch_prefix = ordered[0][0]
        for raw, _masked in ordered[1:]:
            shared = 0
            maximum = min(len(dispatch_prefix), len(raw))
            while shared < maximum and dispatch_prefix[shared] == raw[shared]:
                shared += 1
            dispatch_prefix = dispatch_prefix[:shared]
            if len(dispatch_prefix) == 1:
                break
        chunk = workspace.write_chunk(ordered, logical_bytes=buffered_bytes)
        shards.append(
            _SecretShard(
                ordinal=len(shards),
                first_character=first_character,
                dispatch_prefix=dispatch_prefix,
                chunk=chunk,
            )
        )
        buffered = []
        buffered_bytes = 0
        first_character = ""

    iterator = iter(pairs)
    try:
        for raw, masked in iterator:
            try:
                raw_bytes = len(raw.encode("utf-8"))
                masked_bytes = len(masked.encode("utf-8"))
            except UnicodeEncodeError as exc:
                raise SecretPatternBudgetExceeded("utf8") from exc
            logical_bytes = raw_bytes + masked_bytes
            if not raw or raw_bytes > workspace.envelope.max_single_pattern_bytes:
                raise RedactionResourceExhausted("pattern")
            candidate_first = raw[0]
            if buffered and (
                candidate_first != first_character
                or len(buffered) >= _SECRET_PATTERN_LIMIT
                or logical_bytes > shard_limit - buffered_bytes
            ):
                flush()
            if logical_bytes > shard_limit:
                raise RedactionResourceExhausted("pattern")
            if not buffered:
                first_character = candidate_first
            buffered.append((raw, masked))
            buffered_bytes += logical_bytes
            total_count += 1
            total_bytes += logical_bytes
            if total_count > workspace.envelope.max_index_entries:
                raise RedactionResourceExhausted("entries")
    finally:
        close = getattr(iterator, "close", None)
        if callable(close):
            close()
    flush()
    return tuple(shards), total_count, total_bytes


def build_scalable_semantic_secret_index(
    entries: Iterable[tuple[str, str]],
    *,
    rejected_values: Iterable[str] = (),
    trusted_exact_masks: Mapping[str, str] | None = None,
    envelope: RedactionResourceEnvelopeV2 | None = None,
) -> _ShardedSecretReplacementIndex | tuple[()]:
    """Build an externally sorted, spill-backed semantic index under a closed envelope."""
    selected_envelope = envelope or DEFAULT_REDACTION_RESOURCE_ENVELOPE
    workspace = AuthenticatedRedactionSpill(selected_envelope)
    active_limit = selected_envelope.max_resident_bytes
    active: list[tuple[str, str]] = []
    active_bytes = 0
    candidate_chunks: list[SpillChunk] = []
    exact_masks: dict[str, str] = {}
    generated_records = 0

    def flush_candidates() -> None:
        nonlocal active, active_bytes
        if not active:
            return
        active.sort(key=lambda item: (item[0], item[1]))
        candidate_chunks.append(workspace.write_chunk(tuple(active), logical_bytes=active_bytes))
        active = []
        active_bytes = 0

    def add_record(pattern: str, masked: str) -> None:
        nonlocal active_bytes, generated_records
        try:
            raw_bytes = len(pattern.encode("utf-8"))
            masked_bytes = len(masked.encode("utf-8"))
        except UnicodeEncodeError as exc:
            raise SecretPatternBudgetExceeded("utf8") from exc
        if (
            not pattern
            or raw_bytes > selected_envelope.max_single_pattern_bytes
            or masked_bytes > selected_envelope.max_single_pattern_bytes
        ):
            raise RedactionResourceExhausted("pattern")
        logical_bytes = raw_bytes + masked_bytes
        if logical_bytes > active_limit:
            raise RedactionResourceExhausted("pattern")
        if active and logical_bytes > active_limit - active_bytes:
            flush_candidates()
        active.append((pattern, masked))
        active_bytes += logical_bytes
        generated_records += 1
        generated_limit = (
            selected_envelope.max_index_entries
            * selected_envelope.max_variant_expansion_per_subject
        )
        if generated_records > generated_limit:
            raise RedactionResourceExhausted("entries")

    def add_subject(raw: str, masked: str, *, retain_exact: bool) -> None:
        selected = masked or REDACTED
        try:
            raw_size = len(raw.encode("utf-8"))
            selected.encode("utf-8")
        except UnicodeEncodeError as exc:
            raise SecretPatternBudgetExceeded("utf8") from exc
        if raw_size > selected_envelope.max_single_pattern_bytes:
            raise RedactionResourceExhausted("pattern")
        if len(raw) > _SECRET_SCALAR_LIMIT or len(selected) > _SECRET_SCALAR_LIMIT:
            raise SecretPatternBudgetExceeded("scalar")
        if retain_exact:
            previous = exact_masks.get(raw)
            if previous is None or selected < previous:
                exact_masks[raw] = selected
            if len(exact_masks) > selected_envelope.max_index_entries:
                raise RedactionResourceExhausted("entries")
        variants = semantic_secret_variants(raw)
        if len(variants) > selected_envelope.max_variant_expansion_per_subject:
            raise RedactionResourceExhausted("variant")
        for variant in variants:
            add_record(variant, selected)

    canonical_chunks: list[SpillChunk] = []
    subject_index: _ShardedSecretReplacementIndex | None = None
    try:
        for raw, masked in entries:
            add_subject(raw, masked, retain_exact=True)
        for rejected in rejected_values:
            add_subject(rejected, REDACTED, retain_exact=False)
        flush_candidates()
        if not candidate_chunks:
            workspace.cleanup()
            return ()

        canonical_buffer: list[tuple[str, str]] = []
        canonical_bytes = 0
        unique_count = 0

        def flush_canonical() -> None:
            nonlocal canonical_buffer, canonical_bytes
            if not canonical_buffer:
                return
            canonical_chunks.append(
                workspace.write_chunk(tuple(canonical_buffer), logical_bytes=canonical_bytes)
            )
            canonical_buffer = []
            canonical_bytes = 0

        def retain_candidate(raw: str, masked: str) -> None:
            nonlocal canonical_bytes, unique_count
            pair_bytes = len(raw.encode("utf-8")) + len(masked.encode("utf-8"))
            if canonical_buffer and pair_bytes > active_limit - canonical_bytes:
                flush_canonical()
            canonical_buffer.append((raw, masked))
            canonical_bytes += pair_bytes
            unique_count += 1
            if unique_count > selected_envelope.max_index_entries:
                raise RedactionResourceExhausted("entries")

        pending_raw: str | None = None
        pending_mask = ""
        merged_candidates = workspace.merge_sorted(
            candidate_chunks,
            key=lambda record: (record[0], record[1]),
            release_consumed=True,
        )
        try:
            for raw, masked in merged_candidates:
                if pending_raw is None:
                    pending_raw, pending_mask = raw, masked
                    continue
                if raw == pending_raw:
                    if masked < pending_mask:
                        pending_mask = masked
                    continue
                retain_candidate(pending_raw, pending_mask)
                pending_raw, pending_mask = raw, masked
        finally:
            merged_candidates.close()
        if pending_raw is not None:
            retain_candidate(pending_raw, pending_mask)
        flush_canonical()
        workspace.release(candidate_chunks)
        candidate_chunks = []

        def canonical_pairs(*, subject_only: bool) -> Iterator[tuple[str, str]]:
            for chunk in canonical_chunks:
                for raw, masked in workspace.iter_chunk(chunk):
                    yield raw, "" if subject_only else masked

        subject_shards, _subject_count, _subject_bytes = _write_secret_shards(
            workspace,
            canonical_pairs(subject_only=True),
        )
        subject_index = _ShardedSecretReplacementIndex(
            workspace,
            subject_shards,
            owns_workspace=False,
        )
        safe_masks: dict[str, str] = {}
        protected_masks: set[str] = set()

        def safe_mask(masked: str) -> str:
            selected = safe_masks.get(masked)
            if selected is None:
                if subject_index is None:
                    raise RedactionResourceExhausted("integrity")
                selected = subject_index._fallback_mask if subject_index.contains(masked) else masked
                safe_masks[masked] = selected
            if selected:
                protected_masks.add(selected)
            return selected

        for selected_mask in dict.fromkeys((*exact_masks.values(), REDACTED)):
            safe_mask(selected_mask)
        subject_index.release_shards()
        subject_index = None

        final_source_chunks = canonical_chunks
        canonical_chunks = []

        def closed_pairs() -> Iterator[tuple[str, str]]:
            for chunk in final_source_chunks:
                try:
                    for raw, masked in workspace.iter_chunk(chunk):
                        yield raw, safe_mask(masked)
                finally:
                    workspace.release((chunk,))

        final_shards, _final_count, pattern_bytes = _write_secret_shards(
            workspace,
            closed_pairs(),
        )
        closed_exact = {raw: safe_mask(masked) for raw, masked in exact_masks.items()}
        for raw, masked in (trusted_exact_masks or {}).items():
            closed_exact[raw] = masked
            if masked:
                protected_masks.add(masked)

        return _ShardedSecretReplacementIndex(
            workspace,
            final_shards,
            exact_masks=closed_exact,
            pattern_bytes=pattern_bytes,
            protected_masks=protected_masks,
            owns_workspace=True,
        )
    except Exception:
        if subject_index is not None:
            subject_index.release_shards()
        workspace.cleanup()
        raise


def _idna_decoded_host_contains_secret(
    value: str,
    replacements: _SecretReplacementIndex,
) -> bool:
    if "xn--" not in value.casefold():
        return False
    try:
        parsed = urlsplit(value)
        hostname = parsed.hostname
    except ValueError:
        return False
    if not hostname:
        return False
    labels = hostname.rstrip(".").split(".")
    decoded_labels: list[str] = []
    decoded_any = False
    for label in labels:
        if label.casefold().startswith("xn--"):
            try:
                decoded = label.lower().encode("ascii").decode("idna")
            except (UnicodeError, ValueError):
                decoded_labels.append(label)
                continue
            decoded_any = True
            decoded_labels.append(decoded)
            for form in semantic_secret_variants(decoded):
                if replacements.contains(form):
                    return True
        else:
            decoded_labels.append(label)
    if not decoded_any:
        return False
    decoded_host = ".".join(decoded_labels)
    return any(replacements.contains(form) for form in semantic_secret_variants(decoded_host))


def uri_host_contains_known_secret(
    value: str,
    replacements: Iterable[tuple[str, str]] | _SecretReplacementIndex,
) -> bool:
    """Detect a secret inside a context-dependent valid IDNA hostname."""
    return _is_exact_replacement_index(replacements) and (
        _idna_decoded_host_contains_secret(value, replacements)
    )


def uri_transform_contains_known_secret(
    value: str,
    replacements: Iterable[tuple[str, str]] | _SecretReplacementIndex,
) -> bool:
    """Return whether a supported URI canonicalization would reveal a known secret."""
    if not _is_exact_replacement_index(replacements):
        return False
    if _idna_decoded_host_contains_secret(value, replacements):
        return True
    for public in (False, True):
        transformed = sanitize_uri(value, public=public)
        if replacements.contains(transformed):
            return True
    return False


def redact_known_secret_uri_tokens(
    value: str,
    replacements: Iterable[tuple[str, str]] | _SecretReplacementIndex,
) -> str:
    """Replace bounded embedded URI tokens whose decoded IDNA host contains a secret."""
    if (
        not _is_exact_replacement_index(replacements)
        or "://" not in value
        or "xn--" not in value.casefold()
    ):
        return value
    parts: list[str] = []
    cursor = 0
    examined_until = 0
    for match in _URI_SCHEME.finditer(value):
        if match.start() < examined_until:
            continue
        token_end = match.end()
        limit = min(len(value), match.end() + _URI_TOKEN_LIMIT)
        while (
            token_end < limit
            and not value[token_end].isspace()
            and value[token_end] not in "\"'`<>"
        ):
            token_end += 1
        examined_until = token_end
        token = value[match.start() : token_end]
        if not _idna_decoded_host_contains_secret(token, replacements):
            continue
        parts.extend((value[cursor : match.start()], REDACTED))
        cursor = token_end
    if not parts:
        return value
    parts.append(value[cursor:])
    return "".join(parts)


def _is_sensitive_key(name: str) -> bool:
    if credential_slot_for_name(name, location="metadata") in _CREDENTIAL_SLOT_VALUES:
        return True
    compact = "".join(character for character in name.casefold() if character.isalnum())
    return compact in {
        "localstorage",
        "sessionstorage",
        "storagestate",
    } or compact.endswith(("privatekey", "storagestate"))


@dataclass(frozen=True, slots=True)
class _StructuralUriPolicy:
    full_index: _SecretReplacementIndex
    protector: _SecretReplacementIndex | None
    restore: Mapping[str, str]
    sentinels: frozenset[str]


class _TraversalBudget:
    """One request-wide bound covering every projected field and container edge."""

    __slots__ = ("consumed",)

    def __init__(self) -> None:
        self.consumed = 0

    def consume(self, count: int) -> bool:
        if count < 0 or count > _MODEL_PROJECTION_FIELD_LIMIT - self.consumed:
            return False
        self.consumed += count
        return True


class _RequestRedactionMemo:
    """Bound repeated scalar work to one tree-redaction request."""

    __slots__ = (
        "public",
        "protected_masks",
        "replacements",
        "sensitive_key_cache",
        "stored_chars",
        "text_cache",
        "traversal_budget",
        "uri_cache",
        "uri_policy",
    )

    def __init__(
        self,
        replacements: Iterable[tuple[str, str]] | _SecretReplacementIndex,
        *,
        public: bool,
        traversal_budget: _TraversalBudget | None = None,
        uri_policy: _StructuralUriPolicy | None = None,
    ) -> None:
        self.public = public
        if _is_exact_replacement_index(replacements):
            self.replacements: _SecretReplacements = replacements
        else:
            self.replacements = tuple(replacements)
        self.protected_masks = _replacement_protected_masks(self.replacements)
        self.text_cache: dict[str, str] = {}
        self.uri_cache: dict[str, str] = {}
        self.sensitive_key_cache: dict[str, bool] = {}
        self.stored_chars = 0
        self.traversal_budget = traversal_budget or _TraversalBudget()
        self.uri_policy = uri_policy

    def _has_capacity(self, character_count: int) -> bool:
        return (
            len(self.text_cache) + len(self.uri_cache) + len(self.sensitive_key_cache)
            < _REQUEST_MEMO_MAX_ENTRIES
            and self.stored_chars + character_count <= _REQUEST_MEMO_MAX_CHARS
        )

    def redact_text(self, value: str) -> str:
        cached = self.text_cache.get(value)
        if cached is not None:
            return cached
        rendered = redact_text(
            value,
            self.replacements,
            public=self.public,
        )
        character_count = len(value) + len(rendered)
        if self._has_capacity(character_count):
            self.text_cache[value] = rendered
            self.stored_chars += character_count
        return rendered

    def is_sensitive_key(self, name: str) -> bool:
        cached = self.sensitive_key_cache.get(name)
        if cached is not None:
            return cached
        result = _is_sensitive_key(name)
        if self._has_capacity(len(name)):
            self.sensitive_key_cache[name] = result
            self.stored_chars += len(name)
        return result

    def redact_uri(self, value: str) -> str:
        cached = self.uri_cache.get(value)
        if cached is not None:
            return cached
        rendered = _redact_structural_uri(
            value,
            self.uri_policy,
            public=self.public,
        )
        character_count = len(value) + len(rendered)
        if self._has_capacity(character_count):
            self.uri_cache[value] = rendered
            self.stored_chars += character_count
        return rendered

    def consume_projected_fields(self, count: int) -> bool:
        return self.traversal_budget.consume(count)


def _skip_trivia(value: str, index: int) -> int:
    while index < len(value):
        if value[index].isspace():
            index += 1
            continue
        if value.startswith("/*", index):
            end = value.find("*/", index + 2)
            return len(value) if end < 0 else _skip_trivia(value, end + 2)
        if value.startswith("//", index):
            end = value.find("\n", index + 2)
            return len(value) if end < 0 else _skip_trivia(value, end + 1)
        break
    return index


def _statement_prefix(value: str, index: int) -> str:
    boundary = max(
        value.rfind(";", 0, index),
        value.rfind("{", 0, index),
        value.rfind("}", 0, index),
        value.rfind("\n", 0, index),
    )
    return value[boundary + 1 : index]


def _is_ternary_key(value: str, index: int) -> bool:
    prefix = _statement_prefix(value, index)
    return prefix.rfind("?") > prefix.rfind(":")


def _scan_expression_end(value: str, start: int) -> int:
    """Scan one bounded JS/TS-like RHS through balanced wrappers and strings."""
    stack: list[str] = []
    quote = ""
    escaped = False
    index = start
    pairs = {"(": ")", "[": "]", "{": "}"}
    while index < len(value):
        character = value[index]
        if quote:
            if escaped:
                escaped = False
            elif character == "\\":
                escaped = True
            elif character == quote:
                quote = ""
            index += 1
            continue
        if value.startswith("/*", index):
            end = value.find("*/", index + 2)
            if end < 0:
                return len(value)
            index = end + 2
            continue
        if value.startswith("//", index):
            end = value.find("\n", index + 2)
            return len(value) if end < 0 else end
        if character in "\"'`":
            quote = character
            index += 1
            continue
        if character in pairs:
            stack.append(pairs[character])
            index += 1
            continue
        if stack and character == stack[-1]:
            stack.pop()
            index += 1
            continue
        if not stack and character in ",;&\r\n":
            break
        if not stack and character in "}]":
            following = value[index + 1 : index + 2]
            if not following or following.isspace() or following in ",;&)}]\r\n":
                break
            index += 1
            continue
        if not stack and character == ")":
            break
        index += 1
    return index


def _scan_string_literal(
    value: str,
    start: int,
) -> tuple[str, int] | None:
    """Return an exact simple JS string literal and its exclusive end."""
    if start >= len(value) or value[start] not in "\"'":
        return None
    quote = value[start]
    index = start + 1
    decoded: list[str] = []
    while index < len(value):
        character = value[index]
        if character == quote:
            return "".join(decoded), index + 1
        if character in "\r\n":
            return None
        if character == "\\":
            # Credential keys do not require escape decoding. Rejecting escaped spellings keeps
            # this syntax pass exact and leaves already-known raw replacements as defense in depth.
            return None
        decoded.append(character)
        index += 1
    return None


def _scan_call_argument_spans(
    value: str,
    open_paren: int,
) -> tuple[list[tuple[int, int]], int] | None:
    """Parse bounded top-level call arguments starting at an exact opening parenthesis."""
    if open_paren >= len(value) or value[open_paren] != "(":
        return None
    arguments: list[tuple[int, int]] = []
    index = _skip_trivia(value, open_paren + 1)
    if index < len(value) and value[index] == ")":
        return arguments, index + 1
    while index < len(value):
        start = index
        end = _scan_expression_end(value, start)
        trimmed = end
        while trimmed > start and value[trimmed - 1].isspace():
            trimmed -= 1
        if trimmed <= start:
            return None
        arguments.append((start, trimmed))
        if len(arguments) > 3:
            return None
        index = _skip_trivia(value, end)
        if index >= len(value):
            return None
        if value[index] == ")":
            return arguments, index + 1
        if value[index] != ",":
            return None
        index = _skip_trivia(value, index + 1)
    return None


def _redacted_expression(raw_value: str, protected_masks: frozenset[str]) -> str | None:
    """Return the complete replacement for one credential RHS, or None if already safe."""
    if raw_value in protected_masks or _is_opaque_redaction_marker(raw_value):
        return None
    if raw_value and raw_value[0] in "\"'`":
        quote = raw_value[0]
        closed = (
            len(raw_value) >= 2 and raw_value[-1] == quote and not raw_value.endswith(f"\\{quote}")
        )
        if closed:
            inner = raw_value[1:-1]
            if inner in protected_masks or _is_opaque_redaction_marker(inner):
                return None
            return f"{quote}{REDACTED}{quote}"
        return f"{quote}{REDACTED}"
    return REDACTED


def _redact_exact_credential_syntax(
    value: str,
    protected_masks: frozenset[str],
) -> str:
    """Redact computed assignments and exact credential setter value arguments."""
    spans: list[tuple[int, int, str]] = []
    index = 0
    while index < len(value):
        if value.startswith("/*", index):
            end = value.find("*/", index + 2)
            index = len(value) if end < 0 else end + 2
            continue
        if value.startswith("//", index):
            end = value.find("\n", index + 2)
            index = len(value) if end < 0 else end + 1
            continue
        if value[index] in "\"'`":
            quote = value[index]
            escaped = False
            index += 1
            while index < len(value):
                character = value[index]
                if escaped:
                    escaped = False
                elif character == "\\":
                    escaped = True
                elif character == quote:
                    index += 1
                    break
                index += 1
            continue

        if value[index] == "[":
            key_start = _skip_trivia(value, index + 1)
            literal = _scan_string_literal(value, key_start)
            if literal is not None:
                key, key_end = literal
                close = _skip_trivia(value, key_end)
                operator = (
                    _skip_trivia(value, close + 1)
                    if (close < len(value) and value[close] == "]")
                    else len(value)
                )
                if (
                    operator < len(value)
                    and value[operator] == "="
                    and value[operator : operator + 2] not in {"==", "=>"}
                    and credential_slot_for_name(key, location="text") is not None
                ):
                    rhs_start = _skip_trivia(value, operator + 1)
                    rhs_end = _scan_expression_end(value, rhs_start)
                    while rhs_end > rhs_start and value[rhs_end - 1].isspace():
                        rhs_end -= 1
                    if rhs_end > rhs_start:
                        replacement = _redacted_expression(
                            value[rhs_start:rhs_end],
                            protected_masks,
                        )
                        if replacement is not None:
                            spans.append((rhs_start, rhs_end, replacement))
                        index = max(index + 1, rhs_end)
                        continue

        identifier = _ASCII_IDENTIFIER.match(value, index)
        if identifier is not None:
            setter = _EXACT_CREDENTIAL_SETTER.match(value, index)
            if setter is not None:
                receiver = setter.group("receiver").casefold()
                method = setter.group("method")
                is_exact_setter = method == "setRequestHeader" or (
                    method == "set" and (receiver == "headers" or receiver.endswith("headers"))
                )
                if is_exact_setter:
                    open_paren = setter.end() - 1
                    parsed = _scan_call_argument_spans(value, open_paren)
                    if parsed is not None:
                        arguments, call_end = parsed
                        if len(arguments) == 2:
                            key_span, value_span = arguments
                            key_literal = _scan_string_literal(value, key_span[0])
                            if (
                                key_literal is not None
                                and key_literal[1] == key_span[1]
                                and credential_slot_for_name(
                                    key_literal[0],
                                    location="header",
                                )
                                is not None
                            ):
                                replacement = _redacted_expression(
                                    value[value_span[0] : value_span[1]],
                                    protected_masks,
                                )
                                if replacement is not None:
                                    spans.append((value_span[0], value_span[1], replacement))
                                index = call_end
                                continue
            index = identifier.end()
            continue
        index += 1

    if not spans:
        return value
    result = value
    for start, end, replacement in reversed(spans):
        result = result[:start] + replacement + result[end:]
    return result


def _find_top_level_initializer(value: str, start: int, end: int) -> int | None:
    stack: list[str] = []
    quote = ""
    escaped = False
    pairs = {"(": ")", "[": "]", "{": "}"}
    index = start
    while index < end:
        character = value[index]
        if quote:
            if escaped:
                escaped = False
            elif character == "\\":
                escaped = True
            elif character == quote:
                quote = ""
            index += 1
            continue
        if value.startswith("/*", index):
            comment_end = value.find("*/", index + 2, end)
            if comment_end < 0:
                return None
            index = comment_end + 2
            continue
        if character in "\"'`":
            quote = character
            index += 1
            continue
        if character in pairs:
            stack.append(pairs[character])
            index += 1
            continue
        if stack and character == stack[-1]:
            stack.pop()
            index += 1
            continue
        if (
            not stack
            and character == "="
            and value[index : index + 2] not in {"==", "=>"}
            and (index == 0 or value[index - 1] not in "=!<>")
        ):
            return index
        index += 1
    return None


def _looks_type_only(value: str, start: int, end: int, key_start: int) -> bool:
    candidate = value[start:end].strip()
    prefix = _statement_prefix(value, key_start).casefold()
    if re.search(r"\b(?:interface|type)\b", prefix):
        return True
    if not candidate:
        return True
    if candidate.startswith(("'", '"', "`")) or re.search(r"[\d=()]", candidate):
        return False
    first = re.match(r"[A-Za-z_$][A-Za-z0-9_$.]*", candidate)
    if first is None:
        return False
    token = first.group(0)
    return bool(
        token
        in {
            "any",
            "bigint",
            "boolean",
            "never",
            "null",
            "number",
            "object",
            "string",
            "symbol",
            "undefined",
            "unknown",
            "void",
        }
        or token[:1].isupper()
        or any(marker in candidate for marker in ("|", "&", "<", ">", "[]"))
    )


def _redact_semantic_assignments(
    value: str,
    protected_masks: frozenset[str],
) -> str:
    parts: list[str] = []
    cursor = 0
    search_from = 0
    while True:
        match = _SEMANTIC_KEY_TOKEN.search(value, search_from)
        if match is None:
            break
        search_from = match.end()
        if match.start() < cursor:
            continue
        if credential_slot_for_name(match.group("name"), location="text") is None:
            continue
        if re.search(
            r"\b(?:interface|type)\b",
            _statement_prefix(value, match.start()).casefold(),
        ):
            continue

        position = match.end()
        optional = position < len(value) and value[position] == "?"
        if optional:
            position += 1
        position = _skip_trivia(value, position)
        if position >= len(value) or value[position] not in ":=":
            continue
        operator = value[position]
        if operator == "=" and (
            value[position : position + 2] in {"==", "=>"}
            or (position > 0 and value[position - 1] in "=!<>")
        ):
            continue
        if operator == ":" and _is_ternary_key(value, match.start()):
            continue

        value_start = _skip_trivia(value, position + 1)
        if value_start >= len(value):
            continue
        if operator == ":":
            if re.match(
                r"(?i)(?:for|while|if|switch|try|do|class|function)\b",
                value[value_start:],
            ):
                continue
            colon_end = _scan_expression_end(value, value_start)
            initializer = _find_top_level_initializer(
                value,
                value_start,
                colon_end,
            )
            if initializer is not None:
                value_start = _skip_trivia(value, initializer + 1)
            elif optional or _looks_type_only(
                value,
                value_start,
                colon_end,
                match.start(),
            ):
                continue

        value_end = _scan_expression_end(value, value_start)
        while value_end > value_start and value[value_end - 1].isspace():
            value_end -= 1
        if value_end <= value_start:
            continue
        raw_value = value[value_start:value_end]
        if raw_value in protected_masks or _is_opaque_redaction_marker(raw_value):
            search_from = max(search_from, value_end)
            continue

        replacement = _redacted_expression(raw_value, protected_masks)
        if replacement is None:
            search_from = max(search_from, value_end)
            continue

        parts.append(value[cursor:value_start])
        parts.append(replacement)
        cursor = value_end
        search_from = value_end
    parts.append(value[cursor:])
    return "".join(parts)


def redact_url_query_values(
    value: str,
    *,
    protected_masks: frozenset[str] = _EMPTY_PROTECTED_MASKS,
) -> str:
    """Redact credential query values while preserving URL structure and ordinary fields."""

    def replace(match: re.Match[str]) -> str:
        if (
            credential_slot_for_name(
                match.group("name"),
                location="query",
            )
            is None
            or match.group("value") in protected_masks
            or _is_opaque_redaction_marker(match.group("value"))
        ):
            return match.group(0)
        return f"{match.group('prefix')}{match.group('name')}={REDACTED}"

    return _QUERY_FIELD.sub(replace, value)


def strip_uri_userinfo(value: str) -> str:
    """Remove bounded valid-scheme URI userinfo, including malformed password delimiters."""
    parts: list[str] = []
    cursor = 0
    for match in _URI_SCHEME.finditer(value):
        if match.start() < cursor:
            continue
        authority_start = match.end()
        token_end = authority_start
        limit = min(len(value), authority_start + _URI_TOKEN_LIMIT)
        while (
            token_end < limit
            and not value[token_end].isspace()
            and value[token_end] not in "\"'`<>"
        ):
            token_end += 1
        token = value[authority_start:token_end]
        normal_end = len(token)
        for delimiter in "/?#":
            candidate = token.find(delimiter)
            if candidate >= 0:
                normal_end = min(normal_end, candidate)
        at = token.rfind("@", 0, normal_end)
        colon = token.find(":", 0, at if at >= 0 else normal_end)
        if at < 0:
            malformed_at = token.rfind("@")
            malformed_colon = token.find(":", 0, normal_end)
            username = token[:malformed_colon] if malformed_colon >= 0 else ""
            if (
                malformed_at > malformed_colon >= 0
                and "." not in username
                and "[" not in username
                and "]" not in username
            ):
                at = malformed_at
                colon = malformed_colon
        if at < 0 or colon < 0 or colon > at:
            continue
        parts.append(value[cursor:authority_start])
        parts.append(token[at + 1 :])
        cursor = token_end
    if not parts:
        return value
    parts.append(value[cursor:])
    return "".join(parts)


def _valid_unicode(value: str) -> str:
    """Return UTF-8-serializable text without throwing on unpaired surrogate code points."""
    return value.encode("utf-8", "replace").decode("utf-8")


def _encode_invalid_query_unicode(value: str) -> str:
    """Percent-encode UTF-8 replacement bytes for unpaired surrogate query characters."""
    return "".join(
        "%3F" if 0xD800 <= ord(character) <= 0xDFFF else character for character in value
    )


def sanitize_uri(
    value: str,
    *,
    public: bool = False,
    _protected_masks: frozenset[str] = _EMPTY_PROTECTED_MASKS,
) -> str:
    """Remove userinfo, fragment, and credential query values from a URI."""
    value = strip_uri_userinfo(value)
    try:
        parsed = urlsplit(value)
    except ValueError:
        return "[invalid-uri]" if public else value
    scheme = parsed.scheme.lower()
    valid_scheme = bool(re.fullmatch(r"[a-z][a-z0-9+.\-]{0,31}", scheme))
    try:
        hostname = parsed.hostname
    except ValueError:
        hostname = None
    if not valid_scheme or not hostname:
        if public:
            return "[local-resource]"
        return value
    host = hostname.lower()
    if public:
        for pattern in _TOKEN_PATTERNS:
            host = pattern.sub(REDACTED, host)
        normalized_host = _public_hostname(host)
        if normalized_host is None:
            return "[invalid-uri]"
        host = normalized_host
    try:
        port = parsed.port
    except ValueError:
        return "[invalid-uri]" if public else value
    default_port = {"http": 80, "https": 443}.get(scheme)
    netloc_host = f"[{host}]" if ":" in host else host
    netloc = (
        netloc_host
        if not port or (default_port is not None and port == default_port)
        else f"{netloc_host}:{port}"
    )
    if public:
        query = ""
    else:
        query = (
            _encode_invalid_query_unicode(
                redact_url_query_values(
                    f"?{parsed.query}",
                    protected_masks=_protected_masks,
                )[1:]
            )
            if parsed.query
            else ""
        )
    path = parsed.path or ("/" if public else "")
    if public and path not in {"", "/"}:
        path = "/[resource]"
    return _valid_unicode(urlunsplit((scheme, netloc, path, query, "")))


def _looks_uri_reference(value: str) -> bool:
    return value.startswith(("//", "/", "./", "../")) or _URI_SCHEME.match(value) is not None


def _decode_uri_query_plus(value: str) -> str:
    query_start = value.find("?")
    if query_start < 0:
        return value
    fragment_start = value.find("#", query_start + 1)
    query_end = len(value) if fragment_start < 0 else fragment_start
    decoded = unquote_plus(
        value[query_start + 1 : query_end],
        errors="strict",
    )
    return value[: query_start + 1] + decoded + value[query_end:]


def _form_plus_decode_kind(value: str) -> Literal["none", "query", "form"]:
    """Classify the exact region where ``+`` has form/query semantics.

    A plus in a URI path, ordinary prose, or an arithmetic expression remains literal. Form
    semantics are enabled only for a query/form field, a quoted field token, or a field token that
    already contains an unambiguous percent escape.
    """
    if "+" not in value:
        return "none"
    stripped = value.strip()
    query_start = stripped.find("?")
    path_prefix = stripped if query_start < 0 else stripped[:query_start]
    explicit_reference = (
        "://" in path_prefix
        or stripped.startswith(("/", "./", "../", "\\"))
        or "/" in path_prefix
        or "\\" in path_prefix
    )
    if query_start >= 0:
        fragment_start = stripped.find("#", query_start + 1)
        query_end = len(stripped) if fragment_start < 0 else fragment_start
        query = stripped[query_start + 1 : query_end]
        query_field_shape = "=" in query or "&" in query
        if (
            "+" in query
            and (explicit_reference or query_field_shape)
            and (explicit_reference or ":" not in query)
        ):
            return "query"

    first_equal = path_prefix.find("=")
    separators = tuple(
        position for position in (path_prefix.find("/"), path_prefix.find("\\")) if position >= 0
    )
    first_separator = min(separators) if separators else -1
    uri_path_like = (
        "://" in path_prefix
        or stripped.startswith(("/", "./", "../", "\\"))
        or (first_separator >= 0 and (first_equal < 0 or first_separator < first_equal))
    )
    if uri_path_like:
        return "none"
    if _STANDALONE_FORM_VALUE.fullmatch(stripped) is not None and not (
        stripped.startswith("[") and stripped.endswith("]")
    ):
        return "form"
    stripped_start = len(value) - len(value.lstrip())
    stripped_end = len(value.rstrip())
    for match in _FORM_PLUS_TOKEN.finditer(value):
        token = match.group("token")
        if "+" not in token:
            continue
        previous = value[match.start() - 1] if match.start() else ""
        if (
            (bool(previous) and previous in "?&\"'")
            or "&" in token
            or _VALID_PERCENT_ESCAPE.search(token) is not None
            or (match.start() == stripped_start and match.end() == stripped_end)
        ):
            return "form"
    return "none"


def _uri_canonicalization_contains_known_secret(
    value: str,
    replacements: _SecretReplacementIndex,
) -> bool:
    if len(value) > _URI_TOKEN_LIMIT:
        return True
    queue: deque[tuple[str, int]] = deque(((value, 0),))
    visited: set[str] = set()
    examined_chars = 0
    while queue:
        candidate, percent_depth = queue.popleft()
        if candidate in visited:
            continue
        visited.add(candidate)
        examined_chars += len(candidate)
        if len(visited) > 64 or examined_chars > 1_048_576:
            return True
        if replacements.contains(candidate) or _idna_decoded_host_contains_secret(
            candidate, replacements
        ):
            return True

        transformed = {
            _valid_unicode(candidate),
            candidate.replace("\x00", ""),
            candidate.casefold(),
        }
        for form in ("NFC", "NFD", "NFKC", "NFKD"):
            transformed.add(unicodedata.normalize(form, candidate))
        for rendered in transformed:
            if rendered != candidate and rendered not in visited:
                queue.append((rendered, percent_depth))

        try:
            decoded_forms = {
                unquote(candidate, errors="strict"),
                _decode_uri_query_plus(candidate),
            }
        except (UnicodeDecodeError, ValueError):
            return True
        for decoded in decoded_forms:
            if decoded == candidate:
                continue
            if percent_depth >= 2:
                return True
            queue.append((decoded, percent_depth + 1))
    return False


def _protect_structural_uri(
    value: str,
    policy: _StructuralUriPolicy,
) -> str | None:
    if policy.sentinels.intersection(value):
        return None
    if policy.protector is None or not policy.protector.contains(value):
        return value
    protected = policy.protector.replace(value)
    if protected == REDACTED and value != REDACTED:
        return None
    return protected


def _restore_structural_uri(
    value: str,
    policy: _StructuralUriPolicy,
) -> str:
    if not policy.restore:
        return value
    return "".join(policy.restore.get(character, character) for character in value)


def _sanitize_structural_uri_reference(
    value: str,
    *,
    public: bool,
) -> str:
    if value.startswith("//"):
        if public:
            return "[local-resource]"
        rendered = sanitize_uri(f"https:{value}", public=False)
        return rendered[len("https:") :] if rendered.startswith("https://") else rendered
    if value.startswith(("/", "./", "../")):
        if public:
            return "[local-resource]"
        without_fragment = value.split("#", 1)[0]
        return redact_url_query_values(without_fragment)
    if _URI_SCHEME.match(value) is None:
        return value
    if public:
        return sanitize_uri(value, public=True)
    without_fragment = value.split("#", 1)[0]
    return sanitize_uri(
        redact_url_query_values(without_fragment),
        public=False,
    )


def _redact_structural_uri(
    value: str,
    policy: _StructuralUriPolicy | None,
    *,
    public: bool,
) -> str:
    if value in {
        REDACTED,
        "<REDACTED>",
        "[MASKED]",
        "[invalid-uri]",
        "[local-resource]",
    }:
        return value
    if len(value) > _URI_TOKEN_LIMIT:
        return REDACTED
    protected = value
    if policy is not None:
        selected = _protect_structural_uri(value, policy)
        if selected is None:
            return REDACTED
        protected = selected
        if _uri_canonicalization_contains_known_secret(
            protected,
            policy.full_index,
        ):
            return REDACTED
        protected = _restore_structural_uri(protected, policy)

    rendered = _sanitize_structural_uri_reference(
        redact_url_query_values(strip_uri_userinfo(protected)).split("#", 1)[0],
        public=public,
    )
    rendered = _valid_unicode(rendered.replace("\x00", ""))
    if policy is None:
        return rendered
    selected = _protect_structural_uri(rendered, policy)
    if selected is None or _uri_canonicalization_contains_known_secret(
        selected,
        policy.full_index,
    ):
        return REDACTED
    return rendered


def _percent_decoded_contains_known_secret(
    value: str,
    replacements: Iterable[tuple[str, str]] | _SecretReplacementIndex,
) -> bool:
    """Fail closed when bounded percent/form/Unicode transforms reveal an indexed secret."""
    if not _is_exact_replacement_index(replacements):
        return False
    if len(value) > _SECRET_SCALAR_LIMIT:
        return (
            "%" in value
            or "+" in value
            or any(ord(character) > 0x7F or character.isupper() for character in value)
        )

    queue: deque[tuple[str, int]] = deque(((value, 0),))
    visited: set[str] = set()
    examined_chars = 0
    while queue:
        candidate, depth = queue.popleft()
        if candidate in visited:
            continue
        visited.add(candidate)
        examined_chars += len(candidate)
        if len(visited) > 64 or examined_chars > 1_048_576:
            return True
        canonical = unicodedata.normalize(
            "NFKD",
            unicodedata.normalize("NFKD", candidate).casefold(),
        )
        candidate_forms = (candidate,) if canonical == candidate else (candidate, canonical)
        direct_match = replacements.contains(candidate)
        if not (depth == 0 and direct_match) and any(
            replacements.contains(form) for form in candidate_forms
        ):
            return True
        decoded_forms: set[str] = set()
        try:
            for form in candidate_forms:
                if "%" in form:
                    decoded_forms.add(unquote(form, errors="strict"))
                form_kind = _form_plus_decode_kind(form)
                if form_kind != "none":
                    decoded_forms.add(
                        _decode_uri_query_plus(form)
                        if form_kind == "query"
                        else unquote_plus(form, errors="strict")
                    )
        except (UnicodeDecodeError, ValueError):
            return True
        for decoded in decoded_forms:
            if decoded in candidate_forms:
                continue
            decoded_canonical = unicodedata.normalize(
                "NFKD",
                unicodedata.normalize("NFKD", decoded).casefold(),
            )
            if replacements.contains(decoded) or replacements.contains(decoded_canonical):
                return True
            if depth >= 2:
                # Two reversible passes are supported. A third still-changing representation is
                # intentionally not disclosed because deeper reconstruction is unbounded.
                return True
            queue.append((decoded, depth + 1))
    return False


def _public_hostname(host: str) -> str | None:
    """Canonicalize a public host while rejecting encoded or malformed host material."""
    if not host or "%" in host or any(ord(character) < 33 for character in host):
        return None
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        try:
            ascii_host = host.rstrip(".").encode("idna").decode("ascii").lower()
        except UnicodeError:
            return None
        if not ascii_host or len(ascii_host) > 253:
            return None
        labels = ascii_host.split(".")
        if any(
            not label
            or len(label) > 63
            or label.startswith("-")
            or label.endswith("-")
            or re.fullmatch(r"[a-z0-9-]+", label) is None
            for label in labels
        ):
            return None
        return ascii_host
    return address.compressed.lower()


def redact_text(
    value: str,
    replacements: Iterable[tuple[str, str]] | _SecretReplacementIndex = (),
    *,
    public: bool = False,
    max_length: int | None = None,
    _semantic_assignments: bool = True,
    _js_literal_semantics: bool = True,
) -> str:
    """Redact exact discovered secrets, common credential forms, and embedded URL values."""
    result = value.replace("\x00", "")
    if _percent_decoded_contains_known_secret(result, replacements):
        return REDACTED
    result = redact_known_secret_uri_tokens(result, replacements)
    result = _replace_known_secrets(
        result,
        replacements,
        max_output_length=max_length,
    )
    if _js_literal_semantics:
        result = _redact_js_literal_secrets(
            result,
            replacements,
            max_output_length=max_length,
        )
    result = _valid_unicode(result)
    for pattern in _TOKEN_PATTERNS:
        result = pattern.sub(REDACTED, result)
    protected_masks = _replacement_protected_masks(replacements)
    result = strip_uri_userinfo(result)
    result = _redact_exact_credential_syntax(result, protected_masks)
    if _semantic_assignments:
        result = _redact_semantic_assignments(result, protected_masks)
    result = redact_url_query_values(
        result,
        protected_masks=protected_masks,
    )

    # Sanitize standalone URLs and URLs embedded in prose/snippets.
    if re.match(r"(?i)^https?://", result):
        result = sanitize_uri(
            result,
            public=public,
            _protected_masks=protected_masks,
        )
    else:
        result = re.sub(
            r"(?i)https?://[^\s'\"<>]+",
            lambda match: sanitize_uri(
                match.group(0),
                public=public,
                _protected_masks=protected_masks,
            ),
            result,
        )
    if max_length is not None and len(result) > max_length:
        result = result[:max_length] + "..."
    result = redact_known_secret_uri_tokens(result, replacements)
    result = _replace_known_secrets(
        result,
        replacements,
        max_output_length=(max_length + 3 if max_length is not None else None),
    )
    if _percent_decoded_contains_known_secret(result, replacements):
        return REDACTED
    return result


def _secret_replacements(
    findings: Iterable[Finding],
    visible_chars: int,
    *,
    honor_existing_mask: bool,
    envelope: RedactionResourceEnvelopeV2 | None = None,
) -> _SecretIndex | tuple[()]:
    if type(visible_chars) is not int:
        raise TypeError("visible_chars must be an integer")
    if visible_chars < 0 or visible_chars > _MAX_CANONICAL_VISIBLE_CHARS:
        raise ValueError(f"visible_chars must be between 0 and {_MAX_CANONICAL_VISIBLE_CHARS}")
    finding_items = tuple(findings)
    entries: list[tuple[str, str]] = []
    rejected_values: list[str] = []
    trusted_exact_masks: dict[str, str] = {}
    primary_masks: dict[str, set[str]] = {}
    for finding in finding_items:
        if finding.category != Category.SECRET:
            continue
        raw = finding.extracted_value
        existing = finding.masked_value
        if not raw:
            if type(existing) is str and existing and not _finding_has_empty_mask_state(finding):
                rejected_values.append(existing)
            continue
        if _finding_has_canonical_mask_state(finding):
            trusted_exact_masks[raw] = raw
            primary_masks.setdefault(raw, set()).add(raw)
            continue
        elif is_canonical_redaction_mask(raw):
            masked = REDACTED
            if existing and existing != raw:
                rejected_values.append(existing)
        elif honor_existing_mask and existing:
            if existing != raw and is_compatible_redaction_mask(raw, existing):
                masked = existing
            else:
                masked = REDACTED
                rejected_values.append(existing)
        else:
            masked = mask_sensitive_value(
                raw,
                visible_start=visible_chars,
                visible_end=visible_chars,
            )
            if existing and existing != masked:
                rejected_values.append(existing)
        entries.append((raw, masked))
        primary_masks.setdefault(raw, set()).add(masked)

    for finding in finding_items:
        metadata = finding.metadata
        if type(metadata) is not dict:
            continue
        extracted = metadata.get("extracted_fields")
        metadata_masked = metadata.get("masked_fields")
        if type(extracted) is not dict or type(metadata_masked) is not dict:
            continue
        trusted_finding = _has_finding_redaction_proof(finding)
        for key, candidate in metadata_masked.items():
            raw_field = extracted.get(key)
            if type(raw_field) is not str or not raw_field:
                if type(candidate) is str and candidate:
                    rejected_values.append(candidate)
                continue
            if (
                trusted_finding
                and type(candidate) is str
                and candidate == raw_field
                and is_canonical_redaction_mask(raw_field)
            ):
                trusted_exact_masks[raw_field] = raw_field
                continue
            if visible_chars <= 0:
                selected = "*" * len(raw_field)
            elif (
                type(candidate) is str
                and candidate != raw_field
                and is_compatible_redaction_mask(raw_field, candidate)
            ):
                selected = candidate
            else:
                selected = REDACTED
                if type(candidate) is str and candidate:
                    rejected_values.append(candidate)
            if raw_field in primary_masks:
                if (
                    type(candidate) is str
                    and candidate
                    and candidate not in primary_masks[raw_field]
                ):
                    rejected_values.append(candidate)
                continue
            entries.append((raw_field, selected))

    scalable = False
    try:
        replacements = build_semantic_secret_index(
            entries,
            rejected_values=rejected_values,
            retain_exact_masks=True,
        )
    except SecretPatternBudgetExceeded as exc:
        if exc.kind not in {"bytes", "count", "scalar"}:
            raise
        replacements = ()
        if exc.kind == "bytes":
            try:
                # Keep the legacy fixed-marker recovery for jobs whose subjects still fit the old
                # whole-index boundary.  This preserves byte-for-byte below-limit behavior.
                replacements = build_semantic_secret_index(
                    ((raw, REDACTED) for raw, _masked in entries),
                    rejected_values=rejected_values,
                    retain_exact_masks=True,
                )
            except SecretPatternBudgetExceeded as retry_exc:
                if retry_exc.kind not in {"bytes", "count", "scalar"}:
                    raise
        if not replacements:
            replacements = build_scalable_semantic_secret_index(
                ((raw, REDACTED) for raw, _masked in entries),
                rejected_values=rejected_values,
                trusted_exact_masks=trusted_exact_masks,
                envelope=envelope,
            )
            scalable = True
    if scalable:
        return replacements
    if not trusted_exact_masks:
        return replacements
    pairs = replacements.pairs if _is_exact_replacement_index(replacements) else ()
    exact_masks = (
        dict(replacements._exact_masks) if _is_exact_replacement_index(replacements) else {}
    )
    new_exact_items = {
        raw: masked for raw, masked in trusted_exact_masks.items() if raw not in exact_masks
    }
    logical_count = len(pairs) + len(new_exact_items)
    logical_bytes = (
        replacements.pattern_bytes if _is_exact_replacement_index(replacements) else 0
    ) + sum(
        len(raw.encode("utf-8")) + len(masked.encode("utf-8"))
        for raw, masked in new_exact_items.items()
    )
    if logical_count > _SECRET_PATTERN_LIMIT:
        raise SecretPatternBudgetExceeded("count")
    if logical_bytes > _SECRET_PATTERN_BYTE_LIMIT:
        raise SecretPatternBudgetExceeded("bytes")
    exact_masks.update(trusted_exact_masks)
    return _SecretReplacementIndex(
        pairs,
        exact_masks=exact_masks,
        pattern_bytes=logical_bytes,
    )


def _normalize_explicit_masks(
    finding: Finding,
    replacements: _SecretReplacementIndex | tuple[()],
    visible_chars: int,
) -> None:
    """Validate detector masks against their own extracted metadata before traversal."""
    metadata = finding.metadata
    if type(metadata) is not dict:
        return
    extracted = metadata.get("extracted_fields")
    masked = metadata.get("masked_fields")
    if type(extracted) is not dict or type(masked) is not dict:
        return
    for key, candidate in tuple(masked.items()):
        raw_field = extracted.get(key)
        if type(raw_field) is not str or type(candidate) is not str:
            selected = REDACTED
        else:
            shared_mask = _mask_for_exact(replacements, raw_field)
            if (
                _has_finding_redaction_proof(finding)
                and candidate == raw_field
                and is_canonical_redaction_mask(raw_field)
                and shared_mask == raw_field
            ):
                selected = shared_mask
            elif visible_chars <= 0 and shared_mask == "*" * len(raw_field):
                selected = shared_mask
            elif (
                candidate != raw_field
                and candidate == shared_mask
                and is_compatible_redaction_mask(raw_field, candidate)
            ):
                selected = shared_mask
            else:
                selected = REDACTED
                if _is_exact_replacement_index(replacements):
                    selected = replacements._safe_mask(selected)
        masked[key] = selected
        if key in extracted:
            extracted[key] = selected


def _mask_for_exact(
    replacements: _SecretReplacementIndex | tuple[()],
    raw: str,
) -> str:
    if _is_exact_replacement_index(replacements):
        return replacements.mask_for_exact(raw)
    return REDACTED


def _in_request_contract(key_path: tuple[str, ...]) -> bool:
    return any(segment.casefold() == "request_contract" for segment in key_path)


def _sanitize_request_auth_projection(
    item: dict[Any, Any],
    memo: _RequestRedactionMemo,
) -> dict[str, str] | None:
    """Return only auth metadata that the endpoint detector can itself produce."""
    keys = tuple(dict.__iter__(item))
    if (
        len(keys) != len(_REQUEST_AUTH_PROJECTION_FIELDS)
        or not all(type(key) is str for key in keys)
        or frozenset(keys) != _REQUEST_AUTH_PROJECTION_FIELDS
    ):
        return None
    scheme_value = dict.get(item, "scheme")
    location_value = dict.get(item, "in")
    field_value = dict.get(item, "header")
    if not _is_exact_str(scheme_value) or not scheme_value:
        return None
    if not _is_exact_str(location_value) or not location_value:
        return None
    if not _is_exact_str(field_value) or not field_value:
        return None
    scheme = scheme_value
    location = location_value
    field = field_value
    if (
        scheme != scheme.casefold()
        or location != location.casefold()
        or location not in {"header", "query"}
        or len(field) > _COLLISION_KEY_LIMIT
    ):
        return None
    allowed_slots = {
        "apikey": {"api_key"},
        "api_key": {"api_key"},
        "basic": {"authorization"},
        "bearer": {"authorization"},
        "bearer?": {"authorization"},
        "cookie": {"cookie"},
        "credential": {"credential"},
        "digest": {"authorization"},
        "signature": {"signature"},
        "token": {"token"},
    }.get(scheme)
    if allowed_slots is None:
        return None
    redacted_field = memo.redact_text(field)
    slot = credential_slot_for_name(redacted_field, location=location)
    if slot not in allowed_slots:
        return None
    if scheme in {"basic", "bearer", "bearer?", "digest"} and location != "header":
        return None
    return {"scheme": scheme, "in": location, "header": redacted_field}


def _redact_sensitive_value(
    item: Any,
    memo: _RequestRedactionMemo,
) -> Any:
    if item is None or type(item) is bool:
        return item
    if type(item) is str:
        redacted = memo.redact_text(item)
        if redacted != item:
            return (
                redacted
                if (
                    not redacted
                    or redacted in memo.protected_masks
                    or _is_opaque_redaction_marker(redacted)
                )
                else REDACTED
            )
        if (
            item in memo.protected_masks
            or _is_opaque_redaction_marker(item)
            or item in _ENDPOINT_CREDENTIAL_MARKERS
        ):
            return item
    return REDACTED


class _UnsafeModelProjection(ValueError):
    """A declared object cannot be projected without invoking untrusted behavior."""


class _StorageContainerCycle(Exception):
    """Internal signal used to collapse the directly cyclic stored container."""


_ModelT = TypeVar("_ModelT", bound=BaseModel)


def _alias_path_names(alias: AliasPath) -> tuple[str, ...] | None:
    try:
        path = object.__getattribute__(alias, "path")
    except AttributeError:
        return None
    if type(path) is not list or list.__len__(path) > _MODEL_PROJECTION_FIELD_LIMIT:
        return None
    items = tuple(list.__iter__(path))
    if not items or not all(type(item) is str or type(item) is int for item in items):
        return None
    return tuple(item for item in items if type(item) is str)


def _alias_names(alias: Any) -> tuple[str, ...] | None:
    if alias is None:
        return ()
    if type(alias) is str:
        return (alias,)
    if type(alias) is AliasPath:
        return _alias_path_names(alias)
    if type(alias) is not AliasChoices:
        return None
    try:
        choices = object.__getattribute__(alias, "choices")
    except AttributeError:
        return None
    if type(choices) is not list or list.__len__(choices) > _MODEL_PROJECTION_FIELD_LIMIT:
        return None
    output: list[str] = []
    for choice in list.__iter__(choices):
        if type(choice) is str:
            output.append(choice)
            continue
        if type(choice) is not AliasPath:
            return None
        names = _alias_path_names(choice)
        if names is None:
            return None
        output.extend(names)
        if len(output) > _MODEL_PROJECTION_FIELD_LIMIT:
            return None
    return tuple(output)


def _declared_field_is_sensitive(
    field_name: str,
    field_info: Any,
    memo: _RequestRedactionMemo,
) -> bool:
    if memo.is_sensitive_key(field_name):
        return True
    if field_info is None:
        return False
    if type(field_info) is not FieldInfo:
        raise _UnsafeModelProjection("invalid Pydantic field metadata")
    try:
        aliases = (
            object.__getattribute__(field_info, "alias"),
            object.__getattribute__(field_info, "validation_alias"),
            object.__getattribute__(field_info, "serialization_alias"),
        )
    except AttributeError as exc:
        raise _UnsafeModelProjection("invalid Pydantic field metadata") from exc
    for alias in aliases:
        names = _alias_names(alias)
        if names is None:
            raise _UnsafeModelProjection("unsupported Pydantic field alias")
        if any(memo.is_sensitive_key(name) for name in names):
            return True
    return False


def _trusted_field_has_policy(
    trusted_type: type[BaseModel] | None,
    field_name: str,
    policy: Mapping[type[BaseModel], frozenset[str]],
) -> bool:
    return trusted_type is not None and field_name in policy.get(trusted_type, frozenset())


def _field_is_excluded(field_info: Any) -> bool:
    if field_info is None:
        return False
    if type(field_info) is not FieldInfo:
        raise _UnsafeModelProjection("invalid Pydantic field metadata")
    try:
        exclude = object.__getattribute__(field_info, "exclude")
        exclude_if = object.__getattribute__(field_info, "exclude_if")
    except AttributeError as exc:
        raise _UnsafeModelProjection("invalid Pydantic field metadata") from exc
    return exclude is True or exclude_if is not None


def _model_fields_for(model_type: type[BaseModel]) -> dict[str, Any]:
    try:
        fields = type.__getattribute__(model_type, "__pydantic_fields__")
    except (AttributeError, TypeError) as exc:
        raise _UnsafeModelProjection("invalid Pydantic model fields") from exc
    if type(fields) is not dict:
        raise _UnsafeModelProjection("invalid Pydantic model field storage")
    if any(
        type(field_name) is not str or type(field_info) is not FieldInfo
        for field_name, field_info in dict.items(fields)
    ):
        raise _UnsafeModelProjection("invalid Pydantic model field metadata")
    return fields


def _type_is_one_of(value: Any, candidates: tuple[type[Any], ...]) -> bool:
    value_type = type(value)
    return any(value_type is candidate for candidate in candidates)


def _is_exact_str(value: object) -> TypeGuard[str]:
    return type(value) is str


def _is_exact_list(value: object) -> TypeGuard[list[Any]]:
    return type(value) is list


def _is_exact_tuple(value: object) -> TypeGuard[tuple[Any, ...]]:
    return type(value) is tuple


def _is_exact_set(value: object) -> TypeGuard[set[Any]]:
    return type(value) is set


def _is_exact_frozenset(value: object) -> TypeGuard[frozenset[Any]]:
    return type(value) is frozenset


def _safe_type_mro(value: Any) -> tuple[type[Any], ...] | None:
    try:
        model_mro = type.__getattribute__(type(value), "__mro__")
    except (AttributeError, TypeError):
        return None
    if type(model_mro) is not tuple:
        return None
    return model_mro


def _model_matches(
    value: Any,
    trusted_type: type[_ModelT],
) -> TypeGuard[_ModelT]:
    model_mro = _safe_type_mro(value)
    return model_mro is not None and any(owner is trusted_type for owner in model_mro)


def _instance_dict(value: Any) -> dict[str, Any] | None:
    model_mro = _safe_type_mro(value)
    if model_mro is None:
        return None
    for owner in model_mro:
        try:
            namespace = type.__getattribute__(owner, "__dict__")
        except (AttributeError, TypeError):
            return None
        descriptor = namespace.get("__dict__")
        if type(descriptor) is not GetSetDescriptorType:
            continue
        try:
            storage = descriptor.__get__(value, type(value))
        except Exception:
            return None
        return storage if type(storage) is dict else None
    return None


def _stored_field_value(value: Any, field_name: str) -> Any:
    storage = _instance_dict(value)
    if storage is not None:
        try:
            return dict.__getitem__(storage, field_name)
        except KeyError as exc:
            raise _UnsafeModelProjection(f"missing stored field {field_name!r}") from exc
    model_mro = _safe_type_mro(value)
    if model_mro is None:
        raise _UnsafeModelProjection("cannot inspect stored model type")
    for owner in model_mro:
        try:
            namespace = type.__getattribute__(owner, "__dict__")
        except (AttributeError, TypeError) as exc:
            raise _UnsafeModelProjection(f"cannot inspect stored field {field_name!r}") from exc
        descriptor = namespace.get(field_name)
        if type(descriptor) is not MemberDescriptorType:
            continue
        try:
            return descriptor.__get__(value, type(value))
        except Exception as exc:
            raise _UnsafeModelProjection(f"cannot read stored field {field_name!r}") from exc
    raise _UnsafeModelProjection(f"no inert storage for field {field_name!r}")


def _finding_redaction_proof_material(finding: Finding) -> bytes | None:
    if not _model_matches(finding, Finding):
        return None
    try:
        finding_id = _stored_field_value(finding, "id")
        category = _stored_field_value(finding, "category")
        extracted = _stored_field_value(finding, "extracted_value")
        masked = _stored_field_value(finding, "masked_value")
        metadata = _stored_field_value(finding, "metadata")
    except _UnsafeModelProjection:
        return None
    if (
        type(finding_id) is not str
        or type(category) is not Category
        or type(extracted) is not str
        or (masked is not None and type(masked) is not str)
        or type(metadata) is not dict
    ):
        return None

    material = bytearray(b"bundleinspector-redaction-profile-v2")

    def add_text(value: str | None) -> bool:
        if value is None:
            material.extend(b"\xff" * 8)
            return True
        try:
            encoded = value.encode("utf-8")
        except UnicodeEncodeError:
            return False
        material.extend(len(encoded).to_bytes(8, "big"))
        material.extend(encoded)
        return True

    if not all(
        add_text(value)
        for value in (
            finding_id,
            category.value,
            extracted,
            masked,
        )
    ):
        return None
    for field_name in ("extracted_fields", "masked_fields"):
        candidate = dict.get(metadata, field_name)
        if candidate is None:
            if not add_text(None):
                return None
            continue
        if type(candidate) is not dict or any(
            type(key) is not str or type(value) is not str for key, value in dict.items(candidate)
        ):
            return None
        if not add_text(field_name) or not add_text(str(dict.__len__(candidate))):
            return None
        for key in sorted(dict.__iter__(candidate)):
            if not add_text(key) or not add_text(dict.__getitem__(candidate, key)):
                return None
    return bytes(material)


def _has_finding_redaction_proof(finding: Finding) -> bool:
    material = _finding_redaction_proof_material(finding)
    storage = _instance_dict(finding)
    if material is None or storage is None:
        return False
    proof = dict.get(storage, _FINDING_REDACTION_PROOF_FIELD)
    if type(proof) is not bytes:
        return False
    expected = hmac.digest(
        _FINDING_REDACTION_PROOF_KEY,
        material,
        "sha256",
    )
    return hmac.compare_digest(proof, expected)


def _mark_finding_redaction_proof(finding: Finding) -> None:
    material = _finding_redaction_proof_material(finding)
    storage = _instance_dict(finding)
    if material is None or storage is None:
        return
    proof = hmac.digest(
        _FINDING_REDACTION_PROOF_KEY,
        material,
        "sha256",
    )
    dict.__setitem__(storage, _FINDING_REDACTION_PROOF_FIELD, proof)


def _mark_authenticated_report_redaction_provenance(report: Report) -> None:
    """Reissue process-local mask capabilities for one authenticated v2 payload."""
    if type(report) is not Report:
        return
    for finding in report.findings:
        if type(finding) is Finding:
            _mark_finding_redaction_proof(finding)


def _copy_trusted_structure(
    value: Any,
    memo: _RequestRedactionMemo,
) -> Any:
    if value is None or _type_is_one_of(value, (bool, int, float, str)):
        return value
    if _type_is_one_of(value, _SAFE_CORE_ENUM_TYPES):
        return value
    if type(value) is list:
        if not memo.consume_projected_fields(list.__len__(value)):
            raise _UnsafeModelProjection("trusted list budget exceeded")
        return [_copy_trusted_structure(item, memo) for item in list.__iter__(value)]
    if type(value) is tuple:
        if not memo.consume_projected_fields(tuple.__len__(value)):
            raise _UnsafeModelProjection("trusted tuple budget exceeded")
        return tuple(_copy_trusted_structure(item, memo) for item in tuple.__iter__(value))
    if _is_exact_set(value):
        if not memo.consume_projected_fields(set.__len__(value)):
            raise _UnsafeModelProjection("trusted set budget exceeded")
        return {_copy_trusted_structure(item, memo) for item in set.__iter__(value)}
    if _is_exact_frozenset(value):
        if not memo.consume_projected_fields(frozenset.__len__(value)):
            raise _UnsafeModelProjection("trusted set budget exceeded")
        return frozenset(_copy_trusted_structure(item, memo) for item in frozenset.__iter__(value))
    raise _UnsafeModelProjection("unsupported trusted structural value")


def _redact_summary_mapping(
    value: Any,
    canonical_keys: frozenset[str],
    replacements: Iterable[tuple[str, str]] | _SecretReplacementIndex,
    *,
    public: bool,
    key_path: tuple[str, ...],
    max_depth: int,
    active_ids: set[int],
    memo: _RequestRedactionMemo,
    structural_memo: _RequestRedactionMemo,
) -> Any:
    if type(value) is not dict:
        return redact_tree(
            value,
            replacements,
            public=public,
            key_path=key_path,
            max_depth=max_depth,
            _active_ids=active_ids,
            _memo=memo,
            _structural_memo=structural_memo,
        )
    canonical = {
        key: _copy_trusted_structure(item, memo)
        for key, item in dict.items(value)
        if type(key) is str and key in canonical_keys
    }
    ordinary = {
        key: item
        for key, item in dict.items(value)
        if type(key) is not str or key not in canonical_keys
    }
    rendered = redact_tree(
        ordinary,
        replacements,
        public=public,
        key_path=key_path,
        max_depth=max_depth,
        _active_ids=active_ids,
        _memo=memo,
        _structural_memo=structural_memo,
    )
    if type(rendered) is not dict:
        return canonical
    output: dict[Any, Any] = dict(canonical)
    collision_ordinals: dict[str, int] = {}
    for key, item in dict.items(rendered):
        selected = key
        if selected in output:
            selected = _collision_key(
                _safe_collision_text(selected),
                output,
                collision_ordinals,
            )
        output[selected] = item
    return output


def _collision_key(
    candidate: str,
    output: Mapping[Any, Any],
    next_ordinals: dict[str, int],
) -> str:
    base = candidate[:_COLLISION_KEY_LIMIT]
    ordinal = next_ordinals.get(base, 2)
    while True:
        suffix = f" [redacted-collision-{ordinal}]"
        selected = base[: max(0, _COLLISION_KEY_LIMIT - len(suffix))] + suffix
        if selected not in output:
            next_ordinals[base] = ordinal + 1
            return selected
        ordinal += 1


def _safe_collision_text(value: Any) -> str:
    if type(value) is str:
        return value
    if value is None:
        return "null"
    if type(value) is bool:
        return "true" if value else "false"
    if type(value) is int:
        return int.__repr__(value)
    if type(value) is float:
        return float.__repr__(value)
    return REDACTED


def _redact_uri_field_value(
    value: Any,
    *,
    conditional: bool,
    memo: _RequestRedactionMemo,
    structural_memo: _RequestRedactionMemo,
) -> Any:
    if value is None:
        return None
    if type(value) is str:
        if conditional and not _looks_uri_reference(value):
            return memo.redact_text(value)
        return structural_memo.redact_uri(value)
    if type(value) is list:
        if not memo.consume_projected_fields(list.__len__(value)):
            raise _UnsafeModelProjection("URI list budget exceeded")
        return [
            _redact_uri_field_value(
                item,
                conditional=conditional,
                memo=memo,
                structural_memo=structural_memo,
            )
            for item in list.__iter__(value)
        ]
    if type(value) is tuple:
        if not memo.consume_projected_fields(tuple.__len__(value)):
            raise _UnsafeModelProjection("URI tuple budget exceeded")
        return tuple(
            _redact_uri_field_value(
                item,
                conditional=conditional,
                memo=memo,
                structural_memo=structural_memo,
            )
            for item in tuple.__iter__(value)
        )
    raise _UnsafeModelProjection("invalid URI field value")


def _redact_model_fields(
    value: BaseModel,
    replacements: Iterable[tuple[str, str]] | _SecretReplacementIndex,
    *,
    public: bool,
    key_path: tuple[str, ...],
    max_depth: int,
    active_ids: set[int],
    memo: _RequestRedactionMemo,
    structural_memo: _RequestRedactionMemo,
    trusted_type: type[BaseModel] | None,
) -> dict[str, Any]:
    """Redact model values without treating schema keys as attacker-controlled data."""
    if trusted_type is not None and not _model_matches(value, trusted_type):
        raise _UnsafeModelProjection("trusted model graph type mismatch")
    model_type = trusted_type or type(value)
    model_fields = _model_fields_for(model_type)
    if not memo.consume_projected_fields(len(model_fields)):
        raise _UnsafeModelProjection("model projection field budget exceeded")
    if trusted_type is None and any(
        type(field_info) is not FieldInfo for field_info in model_fields.values()
    ):
        raise _UnsafeModelProjection("untrusted Pydantic field metadata")
    output: dict[str, Any] = {}
    collision_ordinals: dict[str, int] = {}
    for field_name, field_info in model_fields.items():
        if _field_is_excluded(field_info):
            continue
        item = _stored_field_value(value, field_name)
        path = (*key_path, field_name)
        output_key = field_name if trusted_type is not None else memo.redact_text(field_name)
        if output_key in output:
            output_key = _collision_key(
                output_key,
                output,
                collision_ordinals,
            )
        summary_keys = (
            _SUMMARY_CANONICAL_KEYS.get(field_name) if trusted_type is ReportSummary else None
        )
        if summary_keys is not None:
            output[output_key] = _redact_summary_mapping(
                item,
                summary_keys,
                replacements,
                public=public,
                key_path=path,
                max_depth=max_depth - 1,
                active_ids=active_ids,
                memo=memo,
                structural_memo=structural_memo,
            )
            continue
        if _trusted_field_has_policy(
            trusted_type,
            field_name,
            _MODEL_STRUCTURAL_FIELDS,
        ):
            output[output_key] = _copy_trusted_structure(item, memo)
            continue
        if _trusted_field_has_policy(
            trusted_type,
            field_name,
            _MODEL_URI_FIELDS,
        ):
            output[output_key] = _redact_uri_field_value(
                item,
                conditional=(
                    trusted_type is not None
                    and field_name
                    in _CONDITIONAL_URI_FIELDS.get(
                        trusted_type,
                        frozenset(),
                    )
                ),
                memo=memo,
                structural_memo=structural_memo,
            )
            continue
        if _declared_field_is_sensitive(field_name, field_info, memo):
            output[output_key] = _redact_sensitive_value(item, memo)
            continue
        if trusted_type is not None and (
            _type_is_one_of(item, _SAFE_CORE_ENUM_TYPES)
            or field_name in _MODEL_LITERAL_FIELDS.get(trusted_type, frozenset())
        ):
            output[output_key] = _copy_trusted_structure(item, memo)
            continue
        if trusted_type is not None and (
            _type_is_one_of(item, (bool, int, float)) or type(item) is datetime
        ):
            output[output_key] = item
            continue
        child_type = (
            _TRUSTED_MODEL_CHILD_FIELDS.get(trusted_type, {}).get(field_name)
            if trusted_type is not None
            else None
        )
        if child_type is not None and item is None:
            output[output_key] = None
            continue
        output[output_key] = redact_tree(
            item,
            replacements,
            public=public,
            key_path=path,
            max_depth=max_depth - 1,
            _active_ids=active_ids,
            _memo=memo,
            _structural_memo=structural_memo,
            _trusted_model_type=child_type,
            _propagate_unsafe=child_type is not None,
            _preserve_resume_signature=(trusted_type is Report and field_name == "config")
            or (trusted_type is PipelineCheckpoint and field_name == "stage_state"),
        )
    return output


def _declared_dataclass_fields(value: Any) -> tuple[Any, ...] | None:
    model_mro = _safe_type_mro(value)
    if model_mro is None:
        return None
    for owner in model_mro:
        try:
            namespace = type.__getattribute__(owner, "__dict__")
        except (AttributeError, TypeError):
            return None
        candidate = namespace.get("__dataclass_fields__")
        if candidate is None:
            continue
        if type(candidate) is not dict:
            return None
        declared: list[DataclassField[Any]] = []
        for declared_name, item in dict.items(candidate):
            if type(declared_name) is not str or type(item) is not DataclassField:
                return None
            try:
                stored_name = object.__getattribute__(item, "name")
            except AttributeError:
                return None
            if (
                type(stored_name) is not str
                or not stored_name
                or stored_name != declared_name
                or len(stored_name) > _COLLISION_KEY_LIMIT
            ):
                return None
            declared.append(item)
        return tuple(declared)
    return None


def _is_dataclass_instance(value: Any) -> bool:
    return _declared_dataclass_fields(value) is not None


def _namedtuple_field_names(value: Any) -> tuple[str, ...] | None:
    model_mro = _safe_type_mro(value)
    if model_mro is None or not any(owner is tuple for owner in model_mro):
        return None
    candidate: Any = None
    for owner in model_mro:
        try:
            namespace = type.__getattribute__(owner, "__dict__")
        except (AttributeError, TypeError):
            return None
        if "_fields" in namespace:
            candidate = namespace["_fields"]
            break
    if (
        type(candidate) is not tuple
        or tuple.__len__(candidate) != tuple.__len__(value)
        or not all(type(item) is str and item for item in candidate)
    ):
        return None
    return candidate


def _redact_dataclass_fields(
    value: Any,
    replacements: Iterable[tuple[str, str]] | _SecretReplacementIndex,
    *,
    public: bool,
    key_path: tuple[str, ...],
    max_depth: int,
    active_ids: set[int],
    memo: _RequestRedactionMemo,
    structural_memo: _RequestRedactionMemo,
) -> dict[str, Any]:
    declared_fields = _declared_dataclass_fields(value)
    if declared_fields is None:
        raise _UnsafeModelProjection("invalid dataclass declaration")
    if not memo.consume_projected_fields(len(declared_fields)):
        raise _UnsafeModelProjection("dataclass projection field budget exceeded")
    try:
        namespace = type.__getattribute__(type(value), "__dict__")
    except (AttributeError, TypeError) as exc:
        raise _UnsafeModelProjection("invalid Pydantic dataclass declaration") from exc
    pydantic_fields = namespace.get("__pydantic_fields__")
    if pydantic_fields is not None and type(pydantic_fields) is not dict:
        raise _UnsafeModelProjection("invalid Pydantic dataclass field metadata")

    output: dict[str, Any] = {}
    collision_ordinals: dict[str, int] = {}
    for declared in declared_fields:
        field_name = object.__getattribute__(declared, "name")
        if type(field_name) is not str:
            raise _UnsafeModelProjection("invalid dataclass field name")
        field_info = pydantic_fields.get(field_name) if type(pydantic_fields) is dict else None
        if field_info is not None and type(field_info) is not FieldInfo:
            raise _UnsafeModelProjection("untrusted Pydantic dataclass field metadata")
        if field_info is not None and _field_is_excluded(field_info):
            continue
        item = _stored_field_value(value, field_name)
        output_key = memo.redact_text(field_name)
        if output_key in output:
            output_key = _collision_key(
                output_key,
                output,
                collision_ordinals,
            )
        if _declared_field_is_sensitive(field_name, field_info, memo):
            output[output_key] = _redact_sensitive_value(item, memo)
            continue
        output[output_key] = redact_tree(
            item,
            replacements,
            public=public,
            key_path=(*key_path, field_name),
            max_depth=max_depth - 1,
            _active_ids=active_ids,
            _memo=memo,
            _structural_memo=structural_memo,
        )
    return output


def _redact_namedtuple_fields(
    value: tuple[Any, ...],
    field_names: tuple[str, ...],
    replacements: Iterable[tuple[str, str]] | _SecretReplacementIndex,
    *,
    public: bool,
    key_path: tuple[str, ...],
    max_depth: int,
    active_ids: set[int],
    memo: _RequestRedactionMemo,
    structural_memo: _RequestRedactionMemo,
) -> dict[str, Any]:
    if not memo.consume_projected_fields(len(field_names)):
        raise _UnsafeModelProjection("NamedTuple projection field budget exceeded")
    output: dict[str, Any] = {}
    collision_ordinals: dict[str, int] = {}
    for index, field_name in enumerate(field_names):
        item = tuple.__getitem__(value, index)
        output_key = memo.redact_text(field_name)
        if output_key in output:
            output_key = _collision_key(
                output_key,
                output,
                collision_ordinals,
            )
        if memo.is_sensitive_key(field_name):
            output[output_key] = _redact_sensitive_value(item, memo)
            continue
        output[output_key] = redact_tree(
            item,
            replacements,
            public=public,
            key_path=(*key_path, field_name),
            max_depth=max_depth - 1,
            _active_ids=active_ids,
            _memo=memo,
            _structural_memo=structural_memo,
        )
    return output


def _root_secret_subjects(value: BaseModel) -> tuple[str, ...]:
    findings: tuple[Finding, ...]
    if _model_matches(value, Finding):
        findings = (value,)
    elif _model_matches(value, Report):
        findings = tuple(value.findings)
    elif _model_matches(value, PipelineCheckpoint):
        findings = tuple(value.findings)
    else:
        return ()
    return tuple(
        dict.fromkeys(
            finding.extracted_value
            for finding in findings
            if (
                finding.category == Category.SECRET
                and type(finding.extracted_value) is str
                and finding.extracted_value
            )
        )
    )


def _declared_structural_values(
    value: BaseModel,
    traversal_budget: _TraversalBudget,
) -> frozenset[str]:
    """Collect bounded values that a trusted model must preserve structurally."""
    values: set[str] = set()
    stored_chars = 0
    examined_models = 0
    overflowed = False

    def add(candidate: Any) -> None:
        nonlocal stored_chars, overflowed
        if overflowed or type(candidate) is not str or not candidate:
            return
        if candidate in values:
            return
        if (
            len(values) >= _STRUCTURAL_EXEMPT_VALUE_LIMIT
            or len(candidate) > _SECRET_SCALAR_LIMIT
            or len(candidate) > _STRUCTURAL_EXEMPT_CHAR_LIMIT - stored_chars
        ):
            overflowed = True
            values.clear()
            return
        values.add(candidate)
        stored_chars += len(candidate)

    def add_structural_item(item: Any) -> None:
        if type(item) is str:
            add(item)
        elif _type_is_one_of(item, _SAFE_CORE_ENUM_TYPES):
            add(item.value)
        elif (
            type(item) is list
            or type(item) is tuple
            or type(item) is set
            or type(item) is frozenset
        ):
            iterator: Iterator[Any]
            if _is_exact_list(item):
                iterator = list.__iter__(item)
            elif _is_exact_tuple(item):
                iterator = tuple.__iter__(item)
            elif _is_exact_set(item):
                iterator = set.__iter__(item)
            elif _is_exact_frozenset(item):
                iterator = frozenset.__iter__(item)
            else:
                return
            for member in iterator:
                if overflowed:
                    return
                if type(member) is str or _type_is_one_of(
                    member,
                    _SAFE_CORE_ENUM_TYPES,
                ):
                    add_structural_item(member)

    root_type: type[BaseModel]
    if _model_matches(value, Report):
        root_type = Report
    elif _model_matches(value, PipelineCheckpoint):
        root_type = PipelineCheckpoint
    elif _model_matches(value, Finding):
        root_type = Finding
    else:
        return frozenset()
    pending: list[tuple[BaseModel, type[BaseModel], int]] = [(value, root_type, 0)]
    visited: set[int] = set()
    while pending and not overflowed:
        current, trusted_type, depth = pending.pop()
        current_id = id(current)
        if current_id in visited or depth > 12:
            continue
        if not _model_matches(current, trusted_type):
            overflowed = True
            values.clear()
            break
        visited.add(current_id)
        examined_models += 1
        if examined_models > _STRUCTURAL_EXEMPT_MODEL_LIMIT:
            overflowed = True
            values.clear()
            break

        try:
            model_fields = _model_fields_for(trusted_type)
        except _UnsafeModelProjection:
            overflowed = True
            values.clear()
            break
        if not traversal_budget.consume(len(model_fields)):
            overflowed = True
            values.clear()
            break
        for field_name, field_info in model_fields.items():
            if _field_is_excluded(field_info):
                continue
            add(field_name)
            if overflowed:
                break
            try:
                item = _stored_field_value(current, field_name)
            except _UnsafeModelProjection:
                overflowed = True
                values.clear()
                break
            if _type_is_one_of(item, _SAFE_CORE_ENUM_TYPES):
                add(item.value)
            if field_name in _MODEL_LITERAL_FIELDS.get(
                trusted_type,
                frozenset(),
            ):
                add_structural_item(item)
            if trusted_type is ReportSummary:
                for canonical in _SUMMARY_CANONICAL_KEYS.get(
                    field_name,
                    (),
                ):
                    add(canonical)
            if _trusted_field_has_policy(
                trusted_type,
                field_name,
                _MODEL_STRUCTURAL_FIELDS,
            ):
                add_structural_item(item)
            if _trusted_field_has_policy(
                trusted_type,
                field_name,
                _MODEL_URI_FIELDS,
            ):
                continue
            child_type = _TRUSTED_MODEL_CHILD_FIELDS.get(
                trusted_type,
                {},
            ).get(field_name)
            if child_type is None:
                continue
            if item is None:
                continue
            if _model_matches(item, child_type):
                pending.append((item, child_type, depth + 1))
                continue
            if _is_exact_list(item):
                length = list.__len__(item)
                iterator = list.__iter__(item)
            elif _is_exact_tuple(item):
                length = tuple.__len__(item)
                iterator = tuple.__iter__(item)
            else:
                overflowed = True
                values.clear()
                break
            if not traversal_budget.consume(length):
                overflowed = True
                values.clear()
                break
            for member in iterator:
                if not _model_matches(member, child_type):
                    overflowed = True
                    values.clear()
                    break
                pending.append((member, child_type, depth + 1))
    return frozenset() if overflowed else frozenset(values)


def _structural_uri_policy(
    value: BaseModel,
    replacements: Iterable[tuple[str, str]] | _SecretIndex,
    traversal_budget: _TraversalBudget,
) -> _StructuralUriPolicy | None:
    if not _is_exact_replacement_index(replacements):
        return None
    subjects = _root_secret_subjects(value)
    if not subjects:
        return _StructuralUriPolicy(
            full_index=replacements,
            protector=None,
            restore=MappingProxyType({}),
            sentinels=frozenset(),
        )
    structural_values = _declared_structural_values(value, traversal_budget)
    exempt_subjects = {
        subject for subject in subjects if len(subject) <= 1 or subject in structural_values
    }
    if not exempt_subjects:
        return _StructuralUriPolicy(
            full_index=replacements,
            protector=None,
            restore=MappingProxyType({}),
            sentinels=frozenset(),
        )

    nonexempt_variants: set[str] = set()
    for subject in subjects:
        if subject not in exempt_subjects:
            nonexempt_variants.update(semantic_secret_variants(subject))
    exact_exemptions = tuple(
        sorted(
            (subject for subject in exempt_subjects if subject not in nonexempt_variants),
            key=lambda subject: (-len(subject), subject),
        )
    )
    protector_pairs: list[tuple[str, str]] = []
    restore: dict[str, str] = {}
    codepoint = 0xF0000
    for subject in exact_exemptions:
        while codepoint <= 0xFFFFD:
            sentinel = chr(codepoint)
            codepoint += 1
            if replacements.collides_with(sentinel):
                continue
            break
        else:
            return _StructuralUriPolicy(
                full_index=replacements,
                protector=None,
                restore=MappingProxyType({}),
                sentinels=frozenset(),
            )
        protector_pairs.append((subject, sentinel))
        restore[sentinel] = subject
    protector = _SecretReplacementIndex(tuple(protector_pairs)) if protector_pairs else None
    return _StructuralUriPolicy(
        full_index=replacements,
        protector=protector,
        restore=MappingProxyType(restore),
        sentinels=frozenset(restore),
    )


def _redact_model_data(
    value: BaseModel,
    replacements: Iterable[tuple[str, str]] | _SecretReplacementIndex,
    *,
    public: bool = False,
    key_path: tuple[str, ...] = (),
    max_depth: int = 12,
) -> dict[str, Any]:
    traversal_budget = _TraversalBudget()
    memo = _RequestRedactionMemo(
        replacements,
        public=public,
        traversal_budget=traversal_budget,
    )
    uri_policy = _structural_uri_policy(
        value,
        replacements,
        traversal_budget,
    )
    structural_memo = _RequestRedactionMemo(
        replacements,
        public=public,
        traversal_budget=traversal_budget,
        uri_policy=uri_policy,
    )
    active_ids = {id(value)}
    if _model_matches(value, Report):
        trusted_type: type[BaseModel] = Report
    elif _model_matches(value, PipelineCheckpoint):
        trusted_type = PipelineCheckpoint
    elif _model_matches(value, Finding):
        trusted_type = Finding
    else:
        raise _UnsafeModelProjection("unsupported sanitizer root")
    return _redact_model_fields(
        value,
        replacements,
        public=public,
        key_path=key_path,
        max_depth=max_depth - 1,
        active_ids=active_ids,
        memo=memo,
        structural_memo=structural_memo,
        trusted_type=trusted_type,
    )


def redact_tree(
    value: Any,
    replacements: Iterable[tuple[str, str]] | _SecretReplacementIndex = (),
    *,
    public: bool = False,
    key_path: tuple[str, ...] = (),
    max_depth: int = 12,
    _active_ids: set[int] | None = None,
    _memo: _RequestRedactionMemo | None = None,
    _structural_memo: _RequestRedactionMemo | None = None,
    _trusted_model_type: type[BaseModel] | None = None,
    _propagate_unsafe: bool = False,
    _preserve_resume_signature: bool = False,
) -> Any:
    """Return a redacted deep copy of a JSON/Pydantic-compatible tree."""
    memo = _memo or _RequestRedactionMemo(replacements, public=public)
    if _structural_memo is not None:
        structural_memo = _structural_memo
    else:
        structural_memo = memo
    if max_depth < 0:
        if _propagate_unsafe:
            raise _UnsafeModelProjection("trusted traversal depth exceeded")
        return REDACTED
    is_model = _model_matches(value, BaseModel)
    if _trusted_model_type is not None and not (
        _model_matches(value, _trusted_model_type) or type(value) is list or type(value) is tuple
    ):
        raise _UnsafeModelProjection("trusted child graph shape mismatch")
    if _type_is_one_of(value, _SAFE_CORE_ENUM_TYPES):
        scalar = value.value
        return redact_tree(
            scalar,
            replacements,
            public=public,
            key_path=key_path,
            max_depth=max_depth - 1,
            _active_ids=_active_ids,
            _memo=memo,
            _structural_memo=structural_memo,
        )
    if type(value) is str:
        return memo.redact_text(value)
    if value is None or type(value) is bool:
        return value
    if type(value) is int or type(value) is float:
        rendered = int.__repr__(value) if type(value) is int else float.__repr__(value)
        return value if memo.redact_text(rendered) == rendered else REDACTED
    if type(value) is bytes:
        if public:
            return b""
        try:
            return memo.redact_text(value.decode("utf-8")).encode("utf-8")
        except UnicodeDecodeError:
            return REDACTED.encode("utf-8")
    namedtuple_fields = _namedtuple_field_names(value)
    tracked = (
        is_model
        or _is_dataclass_instance(value)
        or namedtuple_fields is not None
        or type(value) is dict
        or type(value) is list
        or type(value) is tuple
        or type(value) is set
        or type(value) is frozenset
    )
    active_ids = _active_ids if _active_ids is not None else set()
    object_id = id(value)
    if tracked and object_id in active_ids:
        return REDACTED
    if tracked:
        active_ids.add(object_id)
    try:
        if is_model:
            try:
                return _redact_model_fields(
                    value,
                    replacements,
                    public=public,
                    key_path=key_path,
                    max_depth=max_depth - 1,
                    active_ids=active_ids,
                    memo=memo,
                    structural_memo=structural_memo,
                    trusted_type=_trusted_model_type,
                )
            except _UnsafeModelProjection:
                if _propagate_unsafe:
                    raise
                return REDACTED
        if _is_dataclass_instance(value):
            try:
                return _redact_dataclass_fields(
                    value,
                    replacements,
                    public=public,
                    key_path=key_path,
                    max_depth=max_depth - 1,
                    active_ids=active_ids,
                    memo=memo,
                    structural_memo=structural_memo,
                )
            except _UnsafeModelProjection:
                if _propagate_unsafe:
                    raise
                return REDACTED
        if type(value) is dict:
            if not memo.consume_projected_fields(dict.__len__(value)):
                if _propagate_unsafe:
                    raise _UnsafeModelProjection("mapping traversal budget exceeded")
                return REDACTED
            output: dict[Any, Any] = {}
            parent = key_path[-1].lower() if key_path else ""
            collision_counts: dict[str, int] = {}
            for key, item in dict.items(value):
                key_text = key if type(key) is str else ""
                lowered = key_text.casefold()
                path = (*key_path, key_text) if key_text else key_path
                in_request_contract = _in_request_contract(key_path)
                if in_request_contract and (
                    item is None
                    or (lowered == "raw_preview" and key_path and key_path[-1].casefold() == "body")
                ):
                    continue
                preserve_resume_signature = (
                    _preserve_resume_signature
                    and key_text == _RESUME_SIGNATURE_KEY
                    and type(item) is str
                    and re.fullmatch(r"[0-9a-f]{64}", item) is not None
                )
                redacted_key = (
                    key
                    if preserve_resume_signature
                    else redact_tree(
                        key,
                        replacements,
                        public=public,
                        key_path=key_path,
                        max_depth=max_depth - 1,
                        _active_ids=active_ids,
                        _memo=memo,
                        _structural_memo=structural_memo,
                    )
                )
                try:
                    hash(redacted_key)
                except Exception:
                    redacted_key = REDACTED
                collides = redacted_key in output
                if collides:
                    redacted_key = _collision_key(
                        _safe_collision_text(redacted_key),
                        output,
                        collision_counts,
                    )
                if preserve_resume_signature:
                    output[redacted_key] = item
                    continue
                if parent == "masked_fields":
                    if type(item) is not str:
                        output[redacted_key] = REDACTED
                        continue
                    redacted_item = memo.redact_text(item)
                    output[redacted_key] = (
                        redacted_item
                        if (
                            redacted_item in memo.protected_masks
                            or _is_opaque_redaction_marker(redacted_item)
                        )
                        else REDACTED
                    )
                    continue
                if (
                    parent == "headers"
                    and in_request_contract
                    and not memo.is_sensitive_key(key_text)
                ):
                    output[redacted_key] = redact_tree(
                        item,
                        replacements,
                        public=public,
                        key_path=path,
                        max_depth=max_depth - 1,
                        _active_ids=active_ids,
                        _memo=memo,
                        _structural_memo=structural_memo,
                    )
                    continue
                if lowered == "auth" and in_request_contract:
                    if type(item) is dict:
                        auth_projection = _sanitize_request_auth_projection(
                            item,
                            memo,
                        )
                        if auth_projection is not None:
                            output[redacted_key] = auth_projection
                    continue
                if memo.is_sensitive_key(key_text):
                    output[redacted_key] = _redact_sensitive_value(item, memo)
                    continue
                if parent == "headers" and lowered not in _SAFE_RESPONSE_HEADERS:
                    if type(item) is not str:
                        output[redacted_key] = REDACTED
                        continue
                    redacted_item = memo.redact_text(item)
                    if redacted_item != item:
                        output[redacted_key] = (
                            redacted_item
                            if (
                                not redacted_item
                                or redacted_item in memo.protected_masks
                                or _is_opaque_redaction_marker(redacted_item)
                            )
                            else REDACTED
                        )
                        continue
                    output[redacted_key] = (
                        item
                        if (
                            item in memo.protected_masks
                            or _is_opaque_redaction_marker(item)
                            or item in _ENDPOINT_CREDENTIAL_MARKERS
                        )
                        else REDACTED
                    )
                    continue
                output[redacted_key] = redact_tree(
                    item,
                    replacements,
                    public=public,
                    key_path=path,
                    max_depth=max_depth - 1,
                    _active_ids=active_ids,
                    _memo=memo,
                    _structural_memo=structural_memo,
                )
            return output
        if type(value) is list:
            if not memo.consume_projected_fields(list.__len__(value)):
                if _propagate_unsafe:
                    raise _UnsafeModelProjection("list traversal budget exceeded")
                return REDACTED
            return [
                redact_tree(
                    item,
                    replacements,
                    public=public,
                    key_path=key_path,
                    max_depth=max_depth - 1,
                    _active_ids=active_ids,
                    _memo=memo,
                    _structural_memo=structural_memo,
                    _trusted_model_type=_trusted_model_type,
                    _propagate_unsafe=_propagate_unsafe,
                )
                for item in list.__iter__(value)
            ]
        if namedtuple_fields is not None:
            try:
                return _redact_namedtuple_fields(
                    value,
                    namedtuple_fields,
                    replacements,
                    public=public,
                    key_path=key_path,
                    max_depth=max_depth - 1,
                    active_ids=active_ids,
                    memo=memo,
                    structural_memo=structural_memo,
                )
            except _UnsafeModelProjection:
                if _propagate_unsafe:
                    raise
                return REDACTED
        if type(value) is tuple:
            if not memo.consume_projected_fields(tuple.__len__(value)):
                if _propagate_unsafe:
                    raise _UnsafeModelProjection("tuple traversal budget exceeded")
                return REDACTED
            return tuple(
                redact_tree(
                    item,
                    replacements,
                    public=public,
                    key_path=key_path,
                    max_depth=max_depth - 1,
                    _active_ids=active_ids,
                    _memo=memo,
                    _structural_memo=structural_memo,
                    _trusted_model_type=_trusted_model_type,
                    _propagate_unsafe=_propagate_unsafe,
                )
                for item in tuple.__iter__(value)
            )
        if type(value) is set or type(value) is frozenset:
            iterator: Iterator[Any]
            if _is_exact_set(value):
                length = set.__len__(value)
                iterator = set.__iter__(value)
                is_frozen = False
            elif _is_exact_frozenset(value):
                length = frozenset.__len__(value)
                iterator = frozenset.__iter__(value)
                is_frozen = True
            else:
                return REDACTED
            if not memo.consume_projected_fields(length):
                if _propagate_unsafe:
                    raise _UnsafeModelProjection("set traversal budget exceeded")
                return REDACTED
            output_members: set[Any] = set()
            collision_ordinals: dict[str, int] = {}
            for item in iterator:
                candidate = redact_tree(
                    item,
                    replacements,
                    public=public,
                    key_path=key_path,
                    max_depth=max_depth - 1,
                    _active_ids=active_ids,
                    _memo=memo,
                    _structural_memo=structural_memo,
                )
                try:
                    hash(candidate)
                except Exception:
                    candidate = REDACTED
                if candidate in output_members:
                    base = _safe_collision_text(candidate)
                    ordinal = collision_ordinals.get(base, 2)
                    while True:
                        disambiguated = f"{base[:220]} [redacted-collision-{ordinal}]"
                        if disambiguated not in output_members:
                            candidate = disambiguated
                            collision_ordinals[base] = ordinal + 1
                            break
                        ordinal += 1
                output_members.add(candidate)
            return frozenset(output_members) if is_frozen else output_members
        return REDACTED
    finally:
        if tracked:
            active_ids.remove(object_id)


def _storage_value_snapshot(
    value: Any,
    budget: _TraversalBudget,
    active_ids: set[int],
    *,
    max_depth: int,
    close_unknown: bool,
) -> Any:
    if max_depth < 0:
        return REDACTED
    if value is None or _type_is_one_of(
        value,
        _STORAGE_SAFE_VALUE_TYPES,
    ):
        return value
    is_container = (
        type(value) is dict
        or type(value) is list
        or type(value) is tuple
        or type(value) is set
        or type(value) is frozenset
    )
    if not is_container:
        if close_unknown:
            return REDACTED
        return redact_tree(
            value,
            (),
            max_depth=max_depth,
        )
    object_id = id(value)
    if object_id in active_ids:
        raise _StorageContainerCycle
    active_ids.add(object_id)
    try:
        try:
            if type(value) is dict:
                if not budget.consume(dict.__len__(value)):
                    raise _UnsafeModelProjection("storage mapping budget exceeded")
                output: dict[str, Any] = {}
                for key, item in dict.items(value):
                    if type(key) is not str:
                        raise _UnsafeModelProjection("storage mapping key is not inert text")
                    try:
                        output[key] = _storage_value_snapshot(
                            item,
                            budget,
                            active_ids,
                            max_depth=max_depth - 1,
                            close_unknown=close_unknown,
                        )
                    except _StorageContainerCycle:
                        output[key] = REDACTED
                return output
            if type(value) is list:
                if not budget.consume(list.__len__(value)):
                    raise _UnsafeModelProjection("storage list budget exceeded")
                return [
                    _storage_value_snapshot(
                        item,
                        budget,
                        active_ids,
                        max_depth=max_depth - 1,
                        close_unknown=close_unknown,
                    )
                    for item in list.__iter__(value)
                ]
            if type(value) is tuple:
                if not budget.consume(tuple.__len__(value)):
                    raise _UnsafeModelProjection("storage tuple budget exceeded")
                return tuple(
                    _storage_value_snapshot(
                        item,
                        budget,
                        active_ids,
                        max_depth=max_depth - 1,
                        close_unknown=close_unknown,
                    )
                    for item in tuple.__iter__(value)
                )
            iterator: Iterator[Any]
            if _is_exact_set(value):
                length = set.__len__(value)
                iterator = set.__iter__(value)
                is_frozen = False
            elif _is_exact_frozenset(value):
                length = frozenset.__len__(value)
                iterator = frozenset.__iter__(value)
                is_frozen = True
            else:
                return REDACTED
            if not budget.consume(length):
                raise _UnsafeModelProjection("storage set budget exceeded")
            members: set[Any] = set()
            for item in iterator:
                candidate = _storage_value_snapshot(
                    item,
                    budget,
                    active_ids,
                    max_depth=max_depth - 1,
                    close_unknown=True,
                )
                try:
                    hash(candidate)
                except Exception:
                    candidate = REDACTED
                members.add(candidate)
            return frozenset(members) if is_frozen else members
        except _StorageContainerCycle:
            return REDACTED
    finally:
        active_ids.remove(object_id)


def _storage_core_model_snapshot(
    value: BaseModel,
    trusted_type: type[_ModelT],
    budget: _TraversalBudget,
    active_ids: set[int],
    *,
    max_depth: int,
    close_unknown: bool,
    omit_report_source_authority: bool = False,
) -> _ModelT:
    if max_depth < 0 or not _model_matches(value, trusted_type):
        raise _UnsafeModelProjection("invalid storage core graph")
    object_id = id(value)
    if object_id in active_ids:
        raise _UnsafeModelProjection("cyclic storage core graph")
    active_ids.add(object_id)
    try:
        model_fields = _model_fields_for(trusted_type)
        if not budget.consume(len(model_fields)):
            raise _UnsafeModelProjection("storage model budget exceeded")
        data: dict[str, Any] = {}
        child_fields = _STORAGE_MODEL_CHILD_FIELDS.get(trusted_type, {})
        arbitrary_fields = _SANITIZER_ARBITRARY_VALUE_FIELDS.get(
            trusted_type,
            frozenset(),
        )
        for field_name in model_fields:
            if (
                omit_report_source_authority
                and trusted_type is Report
                and field_name == "source_redaction_authority"
            ):
                data[field_name] = None
                continue
            item = _stored_field_value(value, field_name)
            if trusted_type is Report and field_name == "source_redaction_authority":
                if item is None:
                    data[field_name] = None
                    continue
                authority_types = tuple(
                    candidate
                    for candidate in (
                        SourceRedactionAuthority,
                        SourceRedactionAuthorityV2,
                    )
                    if _model_matches(item, candidate)
                )
                if len(authority_types) != 1:
                    raise _UnsafeModelProjection("invalid source redaction authority type")
                authority_type = authority_types[0]
                authority_snapshot = _storage_core_model_snapshot(
                    item,
                    authority_type,
                    budget,
                    active_ids,
                    max_depth=max_depth - 1,
                    close_unknown=close_unknown,
                    omit_report_source_authority=omit_report_source_authority,
                )
                if not _source_redaction_authority_snapshot_is_exact(authority_snapshot):
                    raise _UnsafeModelProjection("source redaction authority graph is not exact")
                data[field_name] = authority_snapshot
                continue
            child_type = child_fields.get(field_name)
            if child_type is None:
                field_close_unknown = close_unknown or field_name not in arbitrary_fields
                try:
                    snapshot_item = _storage_value_snapshot(
                        item,
                        budget,
                        active_ids,
                        max_depth=max_depth - 1,
                        close_unknown=field_close_unknown,
                    )
                except (_StorageContainerCycle, _UnsafeModelProjection):
                    if field_name not in arbitrary_fields:
                        raise
                    snapshot_item = {}
                if (
                    field_name in arbitrary_fields
                    and type(item) is dict
                    and type(snapshot_item) is not dict
                ):
                    snapshot_item = {}
                data[field_name] = snapshot_item
                continue
            if item is None:
                data[field_name] = None
                continue
            if _model_matches(item, child_type):
                data[field_name] = _storage_core_model_snapshot(
                    item,
                    child_type,
                    budget,
                    active_ids,
                    max_depth=max_depth - 1,
                    close_unknown=close_unknown,
                    omit_report_source_authority=omit_report_source_authority,
                )
                continue
            if _is_exact_list(item):
                length = list.__len__(item)
                iterator = list.__iter__(item)
                is_list = True
            elif _is_exact_tuple(item):
                length = tuple.__len__(item)
                iterator = tuple.__iter__(item)
                is_list = False
            else:
                raise _UnsafeModelProjection("invalid storage child container")
            if not budget.consume(length):
                raise _UnsafeModelProjection("storage child container budget exceeded")
            container_id = id(item)
            if container_id in active_ids:
                raise _UnsafeModelProjection("cyclic storage child container")
            active_ids.add(container_id)
            try:
                children = [
                    _storage_core_model_snapshot(
                        member,
                        child_type,
                        budget,
                        active_ids,
                        max_depth=max_depth - 1,
                        close_unknown=close_unknown,
                        omit_report_source_authority=omit_report_source_authority,
                    )
                    for member in iterator
                ]
            finally:
                active_ids.remove(container_id)
            data[field_name] = children if is_list else tuple(children)
        snapshot = trusted_type.model_construct(
            _fields_set=set(data),
            **data,
        )
        if (
            trusted_type is Finding
            and type(snapshot) is Finding
            and type(value) is Finding
            and _has_finding_redaction_proof(value)
        ):
            _mark_finding_redaction_proof(snapshot)
        return snapshot
    finally:
        active_ids.remove(object_id)


def _sanitizer_core_model_snapshot(
    value: BaseModel,
    trusted_type: type[_ModelT],
) -> _ModelT:
    snapshot = _storage_core_model_snapshot(
        value,
        trusted_type,
        _TraversalBudget(),
        set(),
        max_depth=12,
        close_unknown=False,
        omit_report_source_authority=trusted_type is Report,
    )
    if type(snapshot) is not trusted_type:
        raise _UnsafeModelProjection("sanitizer snapshot type mismatch")
    return snapshot


def _sanitizer_finding_snapshot(finding: Finding) -> Finding:
    return _sanitizer_core_model_snapshot(finding, Finding)


def snapshot_report_for_storage(report: Report) -> Report:
    """Capture one inert raw Report graph before asynchronous persistence work."""
    snapshot = _storage_core_model_snapshot(
        report,
        Report,
        _TraversalBudget(),
        set(),
        max_depth=12,
        close_unknown=True,
    )
    if type(snapshot) is not Report:
        raise _UnsafeModelProjection("storage snapshot is not a Report")
    return snapshot


def _source_redaction_authority_snapshot_is_exact(
    authority: BaseModel,
) -> bool:
    try:
        if type(authority) is SourceRedactionAuthority:
            witnesses = _stored_field_value(authority, "witnesses")
            return type(witnesses) is tuple and all(
                type(witness) is SourceSecretWitness for witness in tuple.__iter__(witnesses)
            )
        if type(authority) is not SourceRedactionAuthorityV2:
            return False
        recipes = _stored_field_value(authority, "recipes")
        protected_intervals = _stored_field_value(authority, "protected_intervals")
        if type(recipes) is not tuple or type(protected_intervals) is not tuple:
            return False
        if any(
            type(interval) is not SourceProtectedInterval
            for interval in tuple.__iter__(protected_intervals)
        ):
            return False
        for recipe in tuple.__iter__(recipes):
            if type(recipe) is not SourceRedactionRecipe:
                return False
            segments = _stored_field_value(recipe, "segments")
            if type(segments) is not tuple or any(
                type(segment) is not SourceRedactionRecipeSegment
                for segment in tuple.__iter__(segments)
            ):
                return False
        return True
    except _UnsafeModelProjection:
        return False


@overload
def _snapshot_source_redaction_authority(
    authority: SourceRedactionAuthority,
) -> SourceRedactionAuthority: ...


@overload
def _snapshot_source_redaction_authority(
    authority: SourceRedactionAuthorityV2,
) -> SourceRedactionAuthorityV2: ...


def _snapshot_source_redaction_authority(
    authority: SourceRedactionAuthority | SourceRedactionAuthorityV2,
) -> SourceRedactionAuthority | SourceRedactionAuthorityV2:
    authority_types = tuple(
        candidate
        for candidate in (
            SourceRedactionAuthority,
            SourceRedactionAuthorityV2,
        )
        if _model_matches(authority, candidate)
    )
    if len(authority_types) != 1:
        raise _UnsafeModelProjection("source redaction authority type is not exact")
    authority_type = authority_types[0]
    snapshot = _storage_core_model_snapshot(
        authority,
        authority_type,
        _TraversalBudget(),
        set(),
        max_depth=12,
        close_unknown=True,
    )
    if not _source_redaction_authority_snapshot_is_exact(snapshot):
        raise _UnsafeModelProjection("source redaction authority snapshot is not exact")
    if type(snapshot) is SourceRedactionAuthority:
        return snapshot
    if type(snapshot) is SourceRedactionAuthorityV2:
        return snapshot
    raise _UnsafeModelProjection("source redaction authority snapshot type is not exact")


def _copy_finding_source_protection_intervals(
    source: Finding,
    target: Finding,
) -> None:
    intervals = source.source_protection_intervals
    if type(intervals) is not tuple or any(
        type(interval) is not FindingSourceProtectionInterval
        for interval in tuple.__iter__(intervals)
    ):
        raise _UnsafeModelProjection("finding source-protection handoff is not exact")
    target.source_protection_intervals = tuple(
        FindingSourceProtectionInterval(
            version=interval.version,
            coordinate_space=interval.coordinate_space,
            file_hash=interval.file_hash,
            codepoint_start=interval.codepoint_start,
            codepoint_end=interval.codepoint_end,
        )
        for interval in tuple.__iter__(intervals)
    )


def sanitize_finding_copy(
    finding: Finding,
    *,
    visible_chars: int = 4,
    honor_existing_mask: bool = True,
) -> Finding:
    source_finding = _sanitizer_finding_snapshot(finding)
    if replayable_http_request_contract(source_finding) is None:
        source_finding.metadata.pop("request_contract", None)
    replacements = _secret_replacements(
        [source_finding],
        visible_chars,
        honor_existing_mask=honor_existing_mask,
    )
    _normalize_explicit_masks(source_finding, replacements, visible_chars)
    data = _redact_model_data(source_finding, replacements)
    sanitized = Finding.model_validate(data)
    if source_finding.category == Category.SECRET:
        raw = source_finding.extracted_value
        masked = (
            ""
            if _finding_has_empty_mask_state(source_finding)
            else _mask_for_exact(replacements, raw)
        )
        sanitized.extracted_value = masked
        sanitized.masked_value = masked
    context = source_finding.dashboard_join_context
    if type(context) is DashboardFindingJoinContext and context.finding_id == source_finding.id:
        sanitized.dashboard_join_context = DashboardFindingJoinContext(
            version=context.version,
            analysis_context_id=context.analysis_context_id,
            finding_ref=context.finding_ref,
            finding_id=sanitized.id,
        )
    _copy_finding_source_protection_intervals(source_finding, sanitized)
    _mark_finding_redaction_proof(sanitized)
    return sanitized


def sanitize_report_copy(
    report: Report,
    *,
    visible_chars: int = 4,
    public: bool = False,
    include_raw_assets: bool = False,
    honor_existing_mask: bool = True,
    resource_envelope: RedactionResourceEnvelopeV2 | None = None,
) -> Report:
    source_report = _sanitizer_core_model_snapshot(report, Report)
    normalize_report_completeness(source_report)
    for source_finding in source_report.findings:
        if replayable_http_request_contract(source_finding) is None:
            source_finding.metadata.pop("request_contract", None)
    replacements = _secret_replacements(
        source_report.findings,
        visible_chars,
        honor_existing_mask=honor_existing_mask,
        envelope=resource_envelope,
    )
    for source_finding in source_report.findings:
        _normalize_explicit_masks(source_finding, replacements, visible_chars)
    _sanitize_report_secret_evidence_provenance(
        source_report,
        replacements,
    )
    if not include_raw_assets:
        for asset in source_report.assets:
            asset.content = b""
            asset.sourcemap_content = None
    data = _redact_model_data(
        source_report,
        replacements,
        public=public,
    )
    sanitized = Report.model_validate(data)
    for original, finding in zip(
        source_report.findings,
        sanitized.findings,
        strict=True,
    ):
        if original.category == Category.SECRET:
            masked = (
                ""
                if _finding_has_empty_mask_state(original)
                else _mask_for_exact(replacements, original.extracted_value)
            )
            finding.extracted_value = masked
            finding.masked_value = masked
        _copy_finding_source_protection_intervals(original, finding)
    if not include_raw_assets:
        for asset in sanitized.assets:
            asset.content = b""
            asset.sourcemap_content = None
    normalize_report_completeness(sanitized)
    if not public and dashboard_join_references(source_report) is not None:
        context = source_report.dashboard_join_context
        if type(context) is DashboardAnalysisJoinContext:
            sanitized.dashboard_join_context = DashboardAnalysisJoinContext(
                version=context.version,
                context_id=context.context_id,
                analysis_ref=context.analysis_ref,
                report_id=sanitized.id,
                job_id=sanitized.job_id,
            )
            for original, projected in zip(
                source_report.findings,
                sanitized.findings,
                strict=True,
            ):
                finding_context = original.dashboard_join_context
                if type(finding_context) is DashboardFindingJoinContext:
                    projected.dashboard_join_context = DashboardFindingJoinContext(
                        version=finding_context.version,
                        analysis_context_id=context.context_id,
                        finding_ref=finding_context.finding_ref,
                        finding_id=projected.id,
                    )
    sanitized.source_redaction_authority = None
    for finding in sanitized.findings:
        _mark_finding_redaction_proof(finding)
    return sanitized


def sanitize_checkpoint_copy(
    checkpoint: PipelineCheckpoint,
    *,
    visible_chars: int = 4,
    honor_existing_mask: bool = True,
) -> PipelineCheckpoint:
    source_checkpoint = _sanitizer_core_model_snapshot(
        checkpoint,
        PipelineCheckpoint,
    )
    replacements = _secret_replacements(
        source_checkpoint.findings,
        visible_chars,
        honor_existing_mask=honor_existing_mask,
    )
    for source_finding in source_checkpoint.findings:
        _normalize_explicit_masks(source_finding, replacements, visible_chars)
    data = _redact_model_data(source_checkpoint, replacements)
    # The encrypted recovery snapshot is not public checkpoint authority.  Stripping the entire
    # typed child is both fail-closed and avoids independently re-sanitizing its duplicated semantic
    # graph through a presentation-only compatibility helper.
    data["terminal_analysis_snapshot"] = None
    sanitized = PipelineCheckpoint.model_validate(data)
    for original, finding in zip(
        source_checkpoint.findings,
        sanitized.findings,
        strict=True,
    ):
        if original.category == Category.SECRET:
            masked = (
                ""
                if _finding_has_empty_mask_state(original)
                else _mask_for_exact(replacements, original.extracted_value)
            )
            finding.extracted_value = masked
            finding.masked_value = masked
        _copy_finding_source_protection_intervals(original, finding)
    for finding in sanitized.findings:
        _mark_finding_redaction_proof(finding)
    return sanitized
