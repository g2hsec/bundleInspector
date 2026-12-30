"""Inert report projections preserving original values, plus legacy masking-format readers."""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import os
import re
import tempfile
import threading
import unicodedata
import weakref
from bisect import bisect_right
from collections import deque
from collections.abc import Callable, Generator, Iterable, Iterator, Mapping
from contextlib import ExitStack, contextmanager
from dataclasses import Field as DataclassField
from dataclasses import dataclass
from datetime import datetime
from enum import Enum
from pathlib import Path
from types import GetSetDescriptorType, MappingProxyType, MemberDescriptorType, MethodType
from typing import (
    TYPE_CHECKING,
    Any,
    Literal,
    TypeAlias,
    TypeGuard,
    TypeVar,
    cast,
    overload,
)
from urllib.parse import unquote, unquote_plus, urlsplit

from pydantic import AliasChoices, AliasPath, BaseModel, ValidationError
from pydantic.fields import FieldInfo

from bundleInspector.core.finding_semantics import (
    replayable_http_request_contract,
)
from bundleInspector.core.report_context import dashboard_join_references
from bundleInspector.core.report_finalizer import normalize_report_completeness
from bundleInspector.core.security import mask_sensitive_value as mask_sensitive_value
from bundleInspector.core.text_decode import asset_text_encoding, decode_js_bytes
from bundleInspector.parser.js_string_codec import (
    JS_STRING_CODEC_VERSION,
    MAX_JS_LITERAL_PROVENANCE_SPANS,
    MAX_JS_LITERAL_SOURCE_CHARACTERS,
    JSLiteralDecode,
    JSStringCodecLimitError,
    iter_js_literal_decodes,
    slice_decoded_source_spans,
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
    OriginCandidate,
    PipelineCheckpoint,
    Report,
    ReportSummary,
    RiskTier,
    ScanTarget,
    ServerAddress,
    ServerCnameChain,
    ServerDmarc,
    ServerDnsName,
    ServerDomain,
    ServerEvidence,
    ServerHost,
    ServerInfoCounts,
    ServerInfoDropped,
    ServerInfoReport,
    ServerProbeRecord,
    ServerProduct,
    ServerSpf,
    ServerSupport,
    ServerTakeoverCandidate,
    ServerTls,
    ServerVersion,
    Severity,
    SourceProtectedInterval,
    SourceRedactionAuthority,
    SourceRedactionAuthorityV2,
    SourceRedactionRecipe,
    SourceRedactionRecipeSegment,
    SourceSecretWitness,
)
from bundleInspector.storage.private_spool import spool_parent

if TYPE_CHECKING:
    from bundleInspector.reporter.output_policy import _OutputPolicy
    from bundleInspector.storage.report_record_spool import ReportRecordSpool
    from bundleInspector.storage.report_source_reader import ReportSourceReader

REDACTED = "***redacted***"
_REDACTION_PROFILE_FIELD = "_redaction_profile_version"
_REDACTION_PROFILE_VERSION = 3  # Original values; the field name remains for stored-format compatibility.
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
        ScanTarget: frozenset({"id"}),
        ServerHost: frozenset({"target_ids"}),
        ServerProduct: frozenset({"product_id", "evidence_ids"}),
        ServerEvidence: frozenset({"id", "signature_id"}),
        ServerDomain: frozenset({"target_ids"}),
        OriginCandidate: frozenset({"target_ids"}),
        # At the sanitizer's depth limit only structural fields keep their text: any other string
        # there becomes the redaction marker without an error.
        ServerSupport: frozenset({"product_id", "layer", "weight"}),
        ServerDnsName: frozenset({"name", "product_id"}),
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
                "target_ids",
                "first_party_target_ids",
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
                "target_ids",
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
        ScanTarget: frozenset({"status"}),
        ServerInfoReport: frozenset({"schema_version", "state", "reason_code", "probes"}),
        ServerHost: frozenset({"notes"}),
        ServerProduct: frozenset({"categories", "layer", "level", "families", "notes"}),
        ServerVersion: frozenset({"basis"}),
        ServerEvidence: frozenset({"family", "kind", "source", "probe"}),
        ServerProbeRecord: frozenset({"group", "outcome", "reason_code"}),
        ServerDmarc: frozenset({"issues"}),
        ServerTakeoverCandidate: frozenset({"state"}),
        OriginCandidate: frozenset({"source", "outcome"}),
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
        ScanTarget: frozenset({"entry_urls", "final_urls", "origin"}),
        ServerHost: frozenset({"origin"}),
        ServerEvidence: frozenset({"url"}),
        JSReference: frozenset({"url", "initiator", "load_context", "document_base_url"}),
        AssetProvenance: frozenset({"url", "initiator", "load_context", "document_base_url"}),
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
        ServerInfoReport: MappingProxyType(
            {
                "counts": ServerInfoCounts,
                "domains": ServerDomain,
                "dropped": ServerInfoDropped,
                "hosts": ServerHost,
                "origin_candidates": OriginCandidate,
            }
        ),
        ServerHost: MappingProxyType(
            {
                "addresses": ServerAddress,
                "evidence": ServerEvidence,
                "probes": ServerProbeRecord,
                "products": ServerProduct,
                "tls": ServerTls,
            }
        ),
        ServerProduct: MappingProxyType({"version": ServerVersion}),
        ServerEvidence: MappingProxyType({"supports": ServerSupport}),
        ServerDomain: MappingProxyType(
            {
                "cname_chains": ServerCnameChain,
                "dmarc": ServerDmarc,
                "mail_exchangers": ServerDnsName,
                "nameservers": ServerDnsName,
                "spf": ServerSpf,
                "takeover_candidates": ServerTakeoverCandidate,
            }
        ),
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
                "server_info": ServerInfoReport,
                "summary": ReportSummary,
                "targets": ScanTarget,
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
        ServerInfoReport: MappingProxyType(
            {
                "counts": ServerInfoCounts,
                "domains": ServerDomain,
                "dropped": ServerInfoDropped,
                "hosts": ServerHost,
                "origin_candidates": OriginCandidate,
            }
        ),
        ServerHost: MappingProxyType(
            {
                "addresses": ServerAddress,
                "evidence": ServerEvidence,
                "probes": ServerProbeRecord,
                "products": ServerProduct,
                "tls": ServerTls,
            }
        ),
        ServerProduct: MappingProxyType({"version": ServerVersion}),
        ServerEvidence: MappingProxyType({"supports": ServerSupport}),
        ServerDomain: MappingProxyType(
            {
                "cname_chains": ServerCnameChain,
                "dmarc": ServerDmarc,
                "mail_exchangers": ServerDnsName,
                "nameservers": ServerDnsName,
                "spf": ServerSpf,
                "takeover_candidates": ServerTakeoverCandidate,
            }
        ),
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
                "server_info": ServerInfoReport,
                "summary": ReportSummary,
                "targets": ScanTarget,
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
        AssetProvenance: frozenset({"initiator", "load_context", "document_base_url"}),
        JSAsset: frozenset({"initiator", "load_context"}),
        JSReference: frozenset({"initiator", "load_context", "document_base_url"}),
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
            while state and character not in self._transitions[state]:
                state = self._failures[state]
            state = self._transitions[state].get(character, 0)
            if self._best_outputs[state] is not None:
                return True
        return False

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


_SecretReplacements: TypeAlias = tuple[tuple[str, str], ...] | _SecretReplacementIndex


def _is_exact_replacement_index(
    value: object,
) -> TypeGuard[_SecretReplacementIndex]:
    return type(value) is _SecretReplacementIndex


def _replacement_pairs(
    replacements: Iterable[tuple[str, str]] | _SecretReplacementIndex,
) -> tuple[tuple[str, str], ...]:
    if _is_exact_replacement_index(replacements):
        return replacements.pairs
    return tuple(replacements)


def _replacement_protected_masks(
    replacements: Iterable[tuple[str, str]] | _SecretReplacementIndex,
) -> frozenset[str]:
    if _is_exact_replacement_index(replacements):
        return replacements.protected_masks
    return frozenset(masked for _raw, masked in replacements if masked)


def _replace_known_secrets(
    value: str,
    replacements: Iterable[tuple[str, str]] | _SecretReplacementIndex,
    *,
    max_output_length: int | None = None,
) -> str:
    """Preserve values; replacement indexes no longer change output content."""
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
    replacements: Iterable[tuple[str, str]] | _SecretReplacementIndex,
) -> _SecretReplacementIndex | None:
    if _is_exact_replacement_index(replacements):
        return replacements if replacements.pairs else None
    pairs = tuple((raw, masked) for raw, masked in replacements if raw)
    return _SecretReplacementIndex(pairs) if pairs else None


def _redact_js_literal_secrets(
    value: str,
    replacements: Iterable[tuple[str, str]] | _SecretReplacementIndex,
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
                        replacement_index._masks[pattern_index],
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
    *,
    source_reader: ReportSourceReader | None = None,
) -> _ReportAssetJSContext | None:
    if file_hash in cache:
        return cache[file_hash]
    if source_reader is not None:
        # Deferred publication must not retain decoded text for every asset.
        cache.clear()
        source_reader.clear_cache()
    cache[file_hash] = None
    if re.fullmatch(r"[0-9a-f]{64}", file_hash) is None:
        return None
    candidates = [
        (index, asset)
        for index, asset in enumerate(report.assets)
        if type(asset) is JSAsset and asset.content_hash == file_hash
    ]
    if len(candidates) != 1:
        return None
    asset_index, asset = candidates[0]
    normalized_hash = asset.normalized_hash
    if normalized_hash is not None and (
        type(normalized_hash) is not str or re.fullmatch(r"[0-9a-f]{64}", normalized_hash) is None
    ):
        return None
    expected_content_hash = normalized_hash or asset.content_hash
    if source_reader is not None:
        from bundleInspector.storage.source_reference import SourceUnavailable

        if type(asset.size) is not int or not 0 < asset.size <= _REPORT_PROVENANCE_ASSET_BYTE_LIMIT:
            return None
        try:
            content = source_reader.content_for_asset(asset_index)
        except SourceUnavailable:
            return None
    else:
        content = asset.content
    if (
        type(content) is not bytes
        or not content
        or len(content) > _REPORT_PROVENANCE_ASSET_BYTE_LIMIT
        or asset.size != len(content)
        or hashlib.sha256(content).hexdigest() != expected_content_hash
    ):
        return None
    source = decode_js_bytes(content, encoding=asset_text_encoding(asset))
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
    source_reader: ReportSourceReader | None = None,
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
    context = _report_asset_js_context(report, file_hash, cache, source_reader=source_reader)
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


def _secret_evidence_provenance_processor(
    report: Report,
    replacements: _SecretReplacementIndex | tuple[()],
    *,
    source_reader: ReportSourceReader | None = None,
) -> Callable[[Finding], None]:
    """Preserve source evidence; no secret-derived edits are applied."""
    return lambda finding: None


def _sanitize_report_secret_evidence_provenance(
    report: Report,
    replacements: _SecretReplacementIndex | tuple[()],
    *,
    source_reader: ReportSourceReader | None = None,
) -> None:
    """Preserve original snippets and source coordinates."""
    return None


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
    """Compatibility helper: preserve the original URI/text without masking."""
    return value


def _is_sensitive_key(name: str) -> bool:
    """Field names no longer trigger content masking."""
    return False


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
    """Compatibility helper: preserve the original URI/text without masking."""
    return value


def strip_uri_userinfo(value: str) -> str:
    """Compatibility helper: preserve the original URI/text without masking."""
    return value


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
    """Compatibility helper: preserve the original URI/text without masking."""
    return value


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
    """Compatibility helper: preserve the original URI/text without masking."""
    return value


def _redact_structural_uri(
    value: str,
    policy: _StructuralUriPolicy | None,
    *,
    public: bool,
) -> str:
    """Compatibility helper: preserve the original URI/text without masking."""
    return value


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
    """Preserve text within its length bound and normalize invalid Unicode for serialization."""
    if max_length is not None and len(value) > max_length:
        value = value[:max_length] + "..."
    return _valid_unicode(value)


def _secret_replacements(
    findings: Iterable[Finding],
    visible_chars: int,
    *,
    honor_existing_mask: bool,
    _replay_findings: Callable[[], Iterable[Finding]] | None = None,
) -> _SecretReplacementIndex | tuple[()]:
    """No replacement policy is applied to newly produced findings or reports."""
    if type(visible_chars) is not int:
        raise TypeError("visible_chars must be an integer")
    return ()


def _normalize_explicit_masks(
    finding: Finding,
    replacements: _SecretReplacementIndex | tuple[()],
    visible_chars: int,
) -> None:
    """Prefer available original values over legacy display-only masks."""
    finding.masked_value = None
    metadata = finding.metadata
    if type(metadata) is dict and type(metadata.get("extracted_fields")) is dict:
        if "masked_fields" in metadata:
            metadata["masked_fields"] = dict(metadata["extracted_fields"])


def _mask_for_exact(
    replacements: _SecretReplacementIndex | tuple[()],
    raw: str,
) -> str:
    return raw


# `request_reconstruction` (F02-9) describes the same request as `request_contract` and is
# sanitized under the same policy.
_REQUEST_METADATA_SEGMENTS = frozenset({"request_contract", "request_reconstruction"})


def _in_request_contract(key_path: tuple[str, ...]) -> bool:
    return any(segment.casefold() in _REQUEST_METADATA_SEGMENTS for segment in key_path)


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
    recordwise_report: bool = False,
    _record_sink: _ReportProjectionSink | None = None,
    _finding_records: Any = None,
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
        if trusted_type is Report and field_name == "findings" and _finding_records is not None:
            item = _finding_records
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
        if (
            recordwise_report
            and trusted_type is Report
            and child_type is not None
            and any(child_type is model for model in (JSAsset, Finding, Correlation, Cluster))
            and (type(item) is list or type(item) is tuple or item is _finding_records)
        ):
            output[output_key] = _redact_report_record_array(
                item,
                replacements,
                child_type=child_type,
                public=public,
                key_path=path,
                max_depth=max_depth - 1,
                active_ids=active_ids,
                memo=memo,
                structural_memo=structural_memo,
                _record_sink=_record_sink,
            )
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


def _redact_report_record_array(
    values: list[Any] | tuple[Any, ...],
    replacements: Iterable[tuple[str, str]] | _SecretReplacementIndex,
    *,
    child_type: type[BaseModel],
    public: bool,
    key_path: tuple[str, ...],
    max_depth: int,
    active_ids: set[int],
    memo: _RequestRedactionMemo,
    structural_memo: _RequestRedactionMemo,
    _record_sink: _ReportProjectionSink | None = None,
) -> Any:
    """Validate each projected record before projecting the next one.

    The parent Report still owns every resulting model. This avoids retaining
    an additional full array of nested dictionaries during Report validation;
    it does not bound the source snapshot or the final Report's memory.
    Traversal order, depth, active containers and request-wide budgets/memos
    match redact_tree's sequence path. No per-record secret index is created.
    """
    if max_depth < 0:
        raise _UnsafeModelProjection("trusted traversal depth exceeded")
    object_id = id(values)
    if object_id in active_ids:
        return REDACTED
    active_ids.add(object_id)
    try:
        if type(values) is list:
            length = list.__len__(values)
            iterator = list.__iter__(values)
            container_name = "list"
        elif type(values) is tuple:
            length = tuple.__len__(values)
            iterator = tuple.__iter__(values)
            container_name = "tuple"
        else:
            from bundleInspector.reporter.journal_input import CapturedFindingRows

            if type(values) is not CapturedFindingRows or child_type is not Finding or _record_sink is None:
                raise _UnsafeModelProjection("unsupported report record source")
            length = len(values)
            iterator = iter(values)
            container_name = "list"
        if not memo.consume_projected_fields(length):
            raise _UnsafeModelProjection(f"{container_name} traversal budget exceeded")
        records = []
        for item in iterator:
            projected = redact_tree(
                item,
                replacements,
                public=public,
                key_path=key_path,
                max_depth=max_depth - 1,
                _active_ids=active_ids,
                _memo=memo,
                _structural_memo=structural_memo,
                _trusted_model_type=child_type,
                _propagate_unsafe=True,
            )
            try:
                record = child_type.model_validate(projected)
            except ValidationError:
                # Keep invalid projections for the final Report validator so
                # it reports all failures with their original field/index paths.
                # This compatibility fallback is not a memory bound on errors.
                if _record_sink is not None:
                    _record_sink.invalid_record = True
                    del projected
                    continue
                record = projected
            if _record_sink is None:
                records.append(record)
            else:
                _record_sink.append(key_path[-1], record)
            del projected, record
        return tuple(records) if type(values) is tuple else records
    finally:
        active_ids.remove(object_id)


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


def _root_secret_subjects(value: BaseModel, *, _finding_records: Any = None) -> tuple[str, ...]:
    findings: Iterable[Finding]
    if _model_matches(value, Finding):
        findings = (value,)
    elif _model_matches(value, Report):
        findings = tuple(value.findings) if _finding_records is None else _finding_records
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


@dataclass(slots=True)
class _StructuralFindingCursor:
    records: Iterator[Finding]
    depth: int


def _declared_structural_values(
    value: BaseModel,
    traversal_budget: _TraversalBudget,
    *,
    _finding_records: Any = None,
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
    pending: list[Any] = [(value, root_type, 0, 0)]
    visited: set[tuple[int, int]] = set()
    next_scope = 0
    while pending and not overflowed:
        entry = pending.pop()
        if type(entry) is _StructuralFindingCursor:
            try:
                current = next(entry.records)
            except StopIteration:
                continue
            pending.append(entry)
            next_scope += 1
            trusted_type, depth, scope = Finding, entry.depth, next_scope
        else:
            current, trusted_type, depth, scope = entry
        current_id = (scope, id(current))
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
                if current is value and trusted_type is Report and field_name == "findings" and _finding_records is not None:
                    item = _finding_records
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
                pending.append((item, child_type, depth + 1, scope))
                continue
            if item is _finding_records:
                if not traversal_budget.consume(len(item)):
                    overflowed = True
                    values.clear()
                    break
                pending.append(_StructuralFindingCursor(iter(item), depth + 1))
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
                pending.append((member, child_type, depth + 1, scope))
    return frozenset() if overflowed else frozenset(values)


def _structural_uri_policy(
    value: BaseModel,
    replacements: Iterable[tuple[str, str]] | _SecretReplacementIndex,
    traversal_budget: _TraversalBudget,
    *,
    _finding_records: Any = None,
) -> _StructuralUriPolicy | None:
    if not _is_exact_replacement_index(replacements):
        return None
    subjects = _root_secret_subjects(value, _finding_records=_finding_records)
    if not subjects:
        return _StructuralUriPolicy(
            full_index=replacements,
            protector=None,
            restore=MappingProxyType({}),
            sentinels=frozenset(),
        )
    structural_values = _declared_structural_values(value, traversal_budget, _finding_records=_finding_records)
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
            if replacements.contains(sentinel) or any(
                sentinel in raw or sentinel in masked for raw, masked in replacements.pairs
            ):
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
    recordwise_report: bool = False,
    _record_sink: _ReportProjectionSink | None = None,
    _finding_records: Any = None,
) -> dict[str, Any]:
    if _finding_records is not None:
        from bundleInspector.reporter.journal_input import CapturedFindingRows

        if type(value) is not Report or value.findings or type(_finding_records) is not CapturedFindingRows or _record_sink is None:
            raise _UnsafeModelProjection("invalid captured report finding source")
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
        _finding_records=_finding_records,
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
        recordwise_report=recordwise_report,
        _record_sink=_record_sink,
        _finding_records=_finding_records,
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
    """Return an inert deep copy while preserving original scalar values."""
    memo = _memo or _RequestRedactionMemo((), public=public)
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
        return value
    if type(value) is bytes:
        return value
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
            collision_counts: dict[str, int] = {}
            for key, item in dict.items(value):
                key_text = key if type(key) is str else ""
                lowered = key_text.casefold()
                path = (*key_path, key_text) if key_text else key_path
                in_request_contract = _in_request_contract(key_path)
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
                if lowered == "auth" and in_request_contract:
                    if type(item) is dict:
                        auth_projection = _sanitize_request_auth_projection(
                            item,
                            memo,
                        )
                        if auth_projection is not None:
                            output[redacted_key] = auth_projection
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


def _journal_command_selection(
    header: Report,
    findings: Iterable[Finding],
    policy: _OutputPolicy,
) -> tuple[bytes, ReportSummary]:
    from bundleInspector.reporter.prepared_snapshot import _fingerprint

    selected = bytes(bool(policy.keeps(finding)) for finding in findings)
    for keep, finding in zip(selected, findings, strict=True):
        if keep and (
            type(finding) is not Finding or type(finding.evidence) is not Evidence
            or type(finding.metadata) is not dict
            or _command_copy_hook_shadowed(finding)
            or _command_copy_hook_shadowed(finding.evidence)
        ):
            raise SpooledSanitizationUnsupported(header)
    if _fingerprint(header) is None:
        raise SpooledSanitizationUnsupported(header)
    row_view = Report.model_construct()
    for keep, finding in zip(selected, findings, strict=True):
        if keep:
            row_view.findings = [finding]
            if _fingerprint(row_view) is None:
                raise SpooledSanitizationUnsupported(header)
    del row_view
    # Complete every transform before entering the shared sanitizer traversal.
    # Only ordinal selection bytes and counters survive this bounded prepass.
    for keep, finding in zip(selected, findings, strict=True):
        if keep:
            policy.project_finding(finding)
    summary = ReportSummary(
        total_js_files=len(header.assets),
        total_findings=sum(selected),
        findings_by_severity={severity.value: 0 for severity in Severity},
        findings_by_category={category.value: 0 for category in Category},
        findings_by_tier={tier.value: 0 for tier in RiskTier},
        total_correlations=len(header.correlations),
        total_clusters=len(header.clusters),
    )
    for keep, finding in zip(selected, findings, strict=True):
        if not keep:
            continue
        for severity in Severity:
            summary.findings_by_severity[severity.value] += finding.severity == severity
        for category in Category:
            summary.findings_by_category[category.value] += finding.category == category
        for tier in RiskTier:
            summary.findings_by_tier[tier.value] += finding.risk_tier == tier
    return selected, summary


def _storage_core_model_snapshot(
    value: BaseModel,
    trusted_type: type[_ModelT],
    budget: _TraversalBudget,
    active_ids: set[int],
    *,
    max_depth: int,
    close_unknown: bool,
    omit_report_source_authority: bool = False,
    _command_output_policy: _OutputPolicy | None = None,
    _report_findings: Iterable[Finding] | None = None,
    _finding_consumer: Callable[[Finding], None] | None = None,
) -> _ModelT:
    if _report_findings is not None or _finding_consumer is not None:
        from bundleInspector.storage.analysis_finding_journal import JournalFindings

        if (
            trusted_type is not Report
            or type(value) is not Report
            or active_ids
            or type(_report_findings) is not JournalFindings
            or _finding_consumer is None
        ):
            raise _UnsafeModelProjection("journal findings require a root storage report")
        header_findings = _stored_field_value(value, "findings")
        if type(header_findings) is not list or header_findings:
            raise _UnsafeModelProjection("journal storage report must have empty findings")
    journal_selection = None
    journal_summary = None
    if (
        _report_findings is not None and _command_output_policy is not None
        and not _command_output_policy.passthrough
    ):
        journal_selection, journal_summary = _journal_command_selection(
            cast(Report, value), _report_findings, _command_output_policy,
        )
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
        selected_findings: list[Finding] | None = None
        selected_summary: ReportSummary | None = journal_summary
        if (
            _command_output_policy is not None and not _command_output_policy.passthrough
            and _report_findings is None
        ):
            if trusted_type is not Report or type(value) is not Report:
                raise _UnsafeModelProjection("command policy requires a native report")
            selected_findings = [
                finding for finding in _stored_field_value(value, "findings")
                if _command_output_policy.keeps(finding)
            ]
            if any(
                type(finding) is not Finding or type(finding.evidence) is not Evidence
                or type(finding.metadata) is not dict
                or _command_copy_hook_shadowed(finding)
                or _command_copy_hook_shadowed(finding.evidence)
                for finding in selected_findings
            ):
                raise SpooledSanitizationUnsupported(cast(Report, value))
            summary_view = Report.model_copy(cast(Report, value), update={"findings": selected_findings})
            selected_summary = Report.compute_summary(summary_view)
            del summary_view
        for field_name in model_fields:
            if (
                omit_report_source_authority
                and trusted_type is Report
                and field_name == "source_redaction_authority"
            ):
                data[field_name] = None
                continue
            item = _stored_field_value(value, field_name)
            stream_findings = _report_findings is not None and field_name == "findings"
            if stream_findings:
                item = _report_findings
            if selected_findings is not None:
                if field_name == "findings":
                    item = selected_findings
                elif field_name == "summary":
                    item = selected_summary
            elif journal_selection is not None and field_name == "summary":
                item = selected_summary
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
            if stream_findings:
                length = (
                    sum(journal_selection) if journal_selection is not None
                    else JournalFindings.__len__(item)
                )
                iterator = JournalFindings.__iter__(item)
                if journal_selection is not None:
                    iterator = (
                        finding for keep, finding in zip(journal_selection, iterator, strict=True)
                        if keep
                    )
                is_list = True
            elif _is_exact_list(item):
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
                if stream_findings:
                    if _finding_consumer is None:
                        raise _UnsafeModelProjection("journal finding consumer is unavailable")
                    children = []
                    for member in iterator:
                        finding_snapshot = _storage_core_model_snapshot(
                            (
                                _command_output_policy.project_finding(member)
                                if journal_selection is not None and _command_output_policy is not None else member
                            ),
                            child_type,
                            budget,
                            active_ids,
                            max_depth=max_depth - 1,
                            close_unknown=close_unknown,
                            omit_report_source_authority=omit_report_source_authority,
                        )
                        if type(finding_snapshot) is not Finding:
                            raise _UnsafeModelProjection("journal storage row is not a Finding")
                        _finding_consumer(finding_snapshot)
                        del finding_snapshot, member
                else:
                    children = [
                        _storage_core_model_snapshot(
                            (
                                _command_output_policy.project_finding(member)
                                if selected_findings is not None and field_name == "findings"
                                and _command_output_policy is not None
                                else member
                            ),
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
            and _has_finding_redaction_proof(cast(Finding, value))
        ):
            _mark_finding_redaction_proof(cast(Finding, snapshot))
        return snapshot
    finally:
        active_ids.remove(object_id)


def _sanitizer_core_model_snapshot(
    value: BaseModel,
    trusted_type: type[_ModelT],
    *,
    _command_output_policy: _OutputPolicy | None = None,
) -> _ModelT:
    snapshot = _storage_core_model_snapshot(
        value,
        trusted_type,
        _TraversalBudget(),
        set(),
        max_depth=12,
        close_unknown=False,
        omit_report_source_authority=trusted_type is Report,
        _command_output_policy=_command_output_policy,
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


_OWNED_STORAGE_ISSUER = object()
_OWNED_STORAGE_LOCK = threading.RLock()
_OWNED_STORAGE_SNAPSHOTS: dict[
    int,
    tuple[weakref.ReferenceType[_OwnedStorageSnapshot], weakref.ReferenceType[Report], bytes | None],
] = {}


class _OwnedStorageSnapshot:
    """A single-use private snapshot, admitted only by the native storage factory."""

    __slots__ = ("_issuer", "_report", "__weakref__")

    def __setattr__(self, name: str, value: Any) -> None:
        raise AttributeError("owned storage snapshots are read-only")

    @property
    def report(self) -> Report:
        report, _digest = _admit_owned_storage_snapshot(self, consume=False)
        return report


def _capture_owned_storage_snapshot(report: Report) -> _OwnedStorageSnapshot:
    """Synchronously capture and issue one inert graph before storage dispatch."""
    from bundleInspector.reporter.prepared_snapshot import _fingerprint

    snapshot = snapshot_report_for_storage(report)
    digest = _fingerprint(snapshot)
    owned = _OwnedStorageSnapshot()
    object.__setattr__(owned, "_issuer", _OWNED_STORAGE_ISSUER)
    object.__setattr__(owned, "_report", snapshot)
    identity = id(owned)

    def expired(reference: weakref.ReferenceType[_OwnedStorageSnapshot]) -> None:
        with _OWNED_STORAGE_LOCK:
            entry = _OWNED_STORAGE_SNAPSHOTS.get(identity)
            if entry is not None and entry[0] is reference:
                _OWNED_STORAGE_SNAPSHOTS.pop(identity, None)

    with _OWNED_STORAGE_LOCK:
        _OWNED_STORAGE_SNAPSHOTS[identity] = (
            weakref.ref(owned, expired), weakref.ref(snapshot), digest,
        )
    return owned


def _admit_owned_storage_snapshot(
    owned: _OwnedStorageSnapshot,
    *,
    consume: bool,
) -> tuple[Report, bytes | None]:
    from bundleInspector.reporter.prepared_snapshot import _fingerprint

    if type(owned) is not _OwnedStorageSnapshot:
        raise _UnsafeModelProjection("invalid owned storage snapshot")
    with _OWNED_STORAGE_LOCK:
        entry = _OWNED_STORAGE_SNAPSHOTS.get(id(owned))
        if entry is None or entry[0]() is not owned:
            raise _UnsafeModelProjection("unissued or consumed owned storage snapshot")
        # A failed attempt also spends the capability. No failed projection or
        # mutated graph can be retried under an earlier admission.
        if consume:
            _OWNED_STORAGE_SNAPSHOTS.pop(id(owned))
        try:
            report = entry[1]()
            if (
                object.__getattribute__(owned, "_issuer") is not _OWNED_STORAGE_ISSUER
                or object.__getattribute__(owned, "_report") is not report
                or type(report) is not Report
            ):
                raise _UnsafeModelProjection("invalid owned storage snapshot state")
            digest = entry[2]
            if digest is not None and _fingerprint(report) != digest:
                raise _UnsafeModelProjection("owned storage snapshot changed before use")
            return report, digest
        finally:
            if consume:
                # The returned local owns the admitted graph. A spent holder
                # must not keep another reference through async publication.
                object.__setattr__(owned, "_report", None)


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
        source_finding.metadata.pop("request_reconstruction", None)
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


_SPOOLED_REPORT_MODELS: dict[str, type[BaseModel]] = {
    "assets": JSAsset, "findings": Finding, "correlations": Correlation, "clusters": Cluster,
}
_SPOOLED_VALIDATION_MODELS: tuple[type[BaseModel], ...] = (Report, *_SPOOLED_REPORT_MODELS.values())
_SPOOLED_NATIVE_VALIDATION = tuple(
    (
        model,
        cast(MethodType, model.model_validate).__func__,
        cast(MethodType, model.model_construct).__func__,
        model.__pydantic_validator__,
        model.__pydantic_core_schema__,
    )
    for model in _SPOOLED_VALIDATION_MODELS
)


def _supports_spooled_model_validation() -> bool:
    # Header-only validation is equivalent only for the native compiled schema.
    # Custom validators retain the ordinary complete-Report compatibility path.
    return all(
        getattr(model.model_validate, "__func__", None) is validate
        and getattr(model.model_construct, "__func__", None) is construct
        and model.__pydantic_validator__ is validator
        and model.__pydantic_core_schema__ is schema
        for model, validate, construct, validator, schema in _SPOOLED_NATIVE_VALIDATION
    )


class SpooledSanitizationUnsupported(ValueError):
    """The restored, consumed snapshot must use the existing compatibility path."""

    def __init__(self, source_report: Report) -> None:
        super().__init__("the captured report requires compatibility sanitization")
        self.source_report = source_report


class _ReportProjectionSink:
    """Keep compatibility failures provisional until tree traversal completes."""

    def __init__(self, spool: Any) -> None:
        self.spool = spool
        self.invalid_record = False
        self.unsupported = False

    def append(self, kind: str, record: BaseModel) -> None:
        from bundleInspector.storage.report_record_spool import SpoolLimitError, SpoolUnsupported

        if self.invalid_record or self.unsupported:
            return
        try:
            self.spool.append(kind, record)
        except (SpoolUnsupported, SpoolLimitError):
            # A later tree/validation failure retains its original precedence.
            # Filesystem and integrity failures are not compatibility fallbacks.
            self.unsupported = True


def _apply_finding_redaction_handoff(
    original: Finding,
    finding: Finding,
    replacements: _SecretReplacementIndex | tuple[()],
    *,
    empty_mask_state: bool | None = None,
) -> None:
    finding.extracted_value = original.extracted_value
    finding.masked_value = None
    _copy_finding_source_protection_intervals(original, finding)


def _attach_finding_join_context(
    original: Finding,
    projected: Finding,
    context: DashboardAnalysisJoinContext,
) -> None:
    finding_context = original.dashboard_join_context
    if type(finding_context) is DashboardFindingJoinContext:
        projected.dashboard_join_context = DashboardFindingJoinContext(
            version=finding_context.version,
            analysis_context_id=context.context_id,
            finding_ref=finding_context.finding_ref,
            finding_id=projected.id,
        )


@dataclass(slots=True, repr=False)
class _SpooledSanitizedReport:
    """A validated header and replayable records; never a complete sanitized graph.

    The private raw snapshot stays resident for ordinal handoffs. Only one byte
    per finding carries phase-sensitive empty-mask state across its restoration.
    """

    header: Report
    _source_report: Report | None
    _spool: Any
    _replacements: _SecretReplacementIndex | tuple[()]
    _empty_mask_states: bytes
    _join_context: DashboardAnalysisJoinContext | None
    _counts: dict[str, int]
    _completed: bool = False
    _source_findings: Any = None

    def validate_completed(self) -> None:
        if (
            not self._completed or type(self.header) is not Report
            or type(self._source_report) is not Report
            or any(getattr(self.header, kind) for kind in _SPOOLED_REPORT_MODELS)
        ):
            raise _UnsafeModelProjection("spooled report projection is not complete")

    def count(self, kind: str) -> int:
        if kind not in _SPOOLED_REPORT_MODELS:
            raise ValueError("unknown report record kind")
        expected = self._counts[kind]
        if self._spool.count(kind) != expected:
            raise _UnsafeModelProjection("spooled report record count changed")
        return expected

    @overload
    def _provisional_records(self, kind: Literal["findings"]) -> Generator[Finding, None, None]: ...

    @overload
    def _provisional_records(self, kind: Literal["assets"]) -> Generator[JSAsset, None, None]: ...

    @overload
    def _provisional_records(self, kind: str) -> Generator[BaseModel, None, None]: ...

    def _provisional_records(self, kind: str) -> Generator[BaseModel, None, None]:
        expected = self.count(kind)
        record_type = _SPOOLED_REPORT_MODELS[kind]
        observed = 0
        for record in self._spool.iter_records(kind):
            if type(record) is not record_type or observed >= expected:
                raise _UnsafeModelProjection("spooled report record shape changed")
            observed += 1
            yield record
        if observed != expected:
            raise _UnsafeModelProjection("spooled report record count changed")

    def _finish_finding(self, original: Finding, finding: Finding, ordinal: int) -> None:
        _apply_finding_redaction_handoff(
            original, finding, self._replacements,
            empty_mask_state=bool(self._empty_mask_states[ordinal]),
        )
        if self._join_context is not None:
            _attach_finding_join_context(original, finding, self._join_context)
        _mark_finding_redaction_proof(finding)

    def iter_records(self, kind: str) -> Generator[BaseModel, None, None]:
        self.validate_completed()
        if kind == "findings":
            source_report = self._source_report
            if type(source_report) is not Report:
                raise _UnsafeModelProjection("spooled report source is unavailable")
            for ordinal, (original, record) in enumerate(zip(
                source_report.findings if self._source_findings is None else self._source_findings,
                self._provisional_records("findings"), strict=True,
            )):
                self._finish_finding(original, record, ordinal)
                yield record
            return
        for other_record in self._provisional_records(kind):
            if kind == "assets":
                asset = cast(JSAsset, other_record)
                asset.content = b""
                asset.sourcemap_content = None
            yield other_record


@dataclass(frozen=True, slots=True, repr=False)
class _FinalizedSpooledReport:
    """Completed encrypted records whose replay needs no captured raw graph.

    Native storage and command preparation create this private projection. The spool
    is disposable and grants no durable report or source authority.
    """

    header: Report
    _spool: ReportRecordSpool
    _counts: Mapping[str, int]
    _transform: Callable[[Finding], None] | None = None

    def project(self, transform: Callable[[Finding], None]) -> _FinalizedSpooledReport:
        """The same records, each finding changed by *transform* while it is read."""
        return _FinalizedSpooledReport(self.header, self._spool, self._counts, transform)

    def validate_completed(self) -> None:
        from bundleInspector.storage.report_record_spool import ReportRecordSpool

        if (
            type(self.header) is not Report or type(self._spool) is not ReportRecordSpool
            or type(self._counts) is not MappingProxyType or not self._spool._sealed
            or any(getattr(self.header, kind) for kind in _SPOOLED_REPORT_MODELS)
        ):
            raise _UnsafeModelProjection("finalized report projection is not complete")

    def count(self, kind: str) -> int:
        if type(kind) is not str or kind not in _SPOOLED_REPORT_MODELS:
            raise ValueError("unknown report record kind")
        expected = self._counts[kind]
        if self._spool.count(kind) != expected:
            raise _UnsafeModelProjection("finalized report record count changed")
        return expected

    def iter_records(self, kind: str) -> Generator[BaseModel, None, None]:
        self.validate_completed()
        expected = self.count(kind)
        record_type = _SPOOLED_REPORT_MODELS[kind]
        observed = 0
        for record in self._spool.iter_records(kind):
            if type(record) is not record_type or observed >= expected:
                raise _UnsafeModelProjection("finalized report record shape changed")
            observed += 1
            if kind == "findings":
                if self._transform is not None:
                    self._transform(cast(Finding, record))
                # The inert codec omits process-local proof bytes. Reissue only
                # after the finalized record has passed authenticated decoding.
                _mark_finding_redaction_proof(cast(Finding, record))
            yield record
        if observed != expected:
            raise _UnsafeModelProjection("finalized report record count changed")


def _finalize_spooled_report(
    projected: _SpooledSanitizedReport,
    final_spool: ReportRecordSpool,
) -> _FinalizedSpooledReport:
    """Persist all ordinal handoffs before releasing the provisional raw graph.

    Storage source-authority preparation must already be finished. The caller
    owns both spools and closes the provisional one before consuming the result.
    """
    from bundleInspector.storage.report_record_spool import (
        ReportRecordSpool,
        SpoolLimitError,
        SpoolUnsupported,
    )

    if type(projected) is not _SpooledSanitizedReport or type(final_spool) is not ReportRecordSpool:
        raise _UnsafeModelProjection("invalid report finalization input")
    projected.validate_completed()
    if final_spool is projected._spool:
        raise _UnsafeModelProjection("report finalization requires a separate spool")
    with final_spool._lock:
        final_spool._available()
        if final_spool._sealed or final_spool.size_bytes or any(
            final_spool.count(kind) for kind in _SPOOLED_REPORT_MODELS
        ):
            raise _UnsafeModelProjection("report finalization spool is not empty and writable")
    source_report = projected._source_report
    if type(source_report) is not Report:
        raise _UnsafeModelProjection("spooled report source is unavailable")
    counts = {kind: projected.count(kind) for kind in _SPOOLED_REPORT_MODELS}
    try:
        for kind in _SPOOLED_REPORT_MODELS:
            for record in projected.iter_records(kind):
                final_spool.append(kind, record)
                del record
        final_spool.seal()
    except (SpoolUnsupported, SpoolLimitError):
        # The raw graph was restored before this phase and remains available
        # until every final record is sealed. Integrity/I/O failures are fatal.
        raise SpooledSanitizationUnsupported(source_report) from None
    result = _FinalizedSpooledReport(projected.header, final_spool, MappingProxyType(counts))
    result.validate_completed()
    projected._source_report = None
    projected._source_findings = None
    projected._replacements = ()
    projected._empty_mask_states = b""
    projected._join_context = None
    projected._completed = False
    return result


def _finish_spooled_report(
    source_report: Report,
    header: Report,
    replacements: _SecretReplacementIndex | tuple[()],
    spool: Any,
    *,
    _finding_records: Any = None,
) -> _SpooledSanitizedReport:
    """Validate every finishing phase before exposing any publishable record."""
    counts = {kind: len(getattr(source_report, kind)) for kind in _SPOOLED_REPORT_MODELS}
    source_findings = source_report.findings if _finding_records is None else _finding_records
    if _finding_records is not None:
        counts["findings"] = len(source_findings)
    result = _SpooledSanitizedReport(
        header, source_report, spool, replacements, b"", None, counts,
        _source_findings=_finding_records,
    )
    empty_states = bytearray()
    # Keep the legacy phase ordering: all finding handoffs, then asset bodies,
    # header completeness, all joins, and finally every finding proof.
    for original, projected in zip(
        source_findings, result._provisional_records("findings"), strict=True,
    ):
        empty = _finding_has_empty_mask_state(original)
        _apply_finding_redaction_handoff(
            original, projected, replacements, empty_mask_state=empty,
        )
        empty_states.append(empty)
    result._empty_mask_states = bytes(empty_states)
    for asset in result._provisional_records("assets"):
        asset.content = b""
        asset.sourcemap_content = None
    normalize_report_completeness(header)
    join_source = source_report if _finding_records is None else source_report.model_copy(
        update={"findings": source_findings},
    )
    if dashboard_join_references(join_source) is not None:
        context = source_report.dashboard_join_context
        if type(context) is DashboardAnalysisJoinContext:
            header.dashboard_join_context = DashboardAnalysisJoinContext(
                version=context.version, context_id=context.context_id,
                analysis_ref=context.analysis_ref, report_id=header.id, job_id=header.job_id,
            )
            result._join_context = header.dashboard_join_context
            for original, projected in zip(
                source_findings, result._provisional_records("findings"), strict=True,
            ):
                _attach_finding_join_context(original, projected, result._join_context)
    header.source_redaction_authority = None
    for ordinal, (original, projected) in enumerate(zip(
        source_findings, result._provisional_records("findings"), strict=True,
    )):
        result._finish_finding(original, projected, ordinal)
    result._completed = True
    return result


def sanitize_report_copy(
    report: Report,
    *,
    visible_chars: int = 4,
    public: bool = False,
    include_raw_assets: bool = False,
    honor_existing_mask: bool = True,
    recordwise_redaction: bool = False,
    source_reader: ReportSourceReader | None = None,
) -> Report:
    """Return an isolated sanitized report using one report-wide redaction policy.

    The opt-in recordwise path removes the intermediate full dictionary arrays
    for valid records; it still retains a source snapshot and the result Report.
    """
    source_report = _sanitizer_core_model_snapshot(report, Report)
    sanitized, source_reader = _project_report_snapshot(
        source_report, visible_chars=visible_chars, public=public,
        include_raw_assets=include_raw_assets, honor_existing_mask=honor_existing_mask,
        recordwise_redaction=recordwise_redaction, source_reader=source_reader,
    )
    if type(sanitized) is not Report:
        raise _UnsafeModelProjection("public report projection is not a Report")
    from bundleInspector.reporter.prepared_snapshot import _complete_sanitization

    _complete_sanitization(
        report, sanitized, visible_chars=visible_chars, public=public,
        include_raw_assets=include_raw_assets, honor_existing_mask=honor_existing_mask,
        recordwise_redaction=recordwise_redaction, source_reader=source_reader,
    )
    return sanitized


def _project_report_snapshot(
    source_report: Report,
    *,
    visible_chars: int,
    public: bool,
    include_raw_assets: bool,
    honor_existing_mask: bool,
    recordwise_redaction: bool,
    source_reader: ReportSourceReader | None,
    _record_sink: _ReportProjectionSink | None = None,
) -> tuple[Report | _SpooledSanitizedReport, ReportSourceReader | None]:
    """Project selected scratch state without granting a completed capture."""
    if source_reader is not None:
        from bundleInspector.storage.report_source_reader import ReportSourceReader

        if type(source_reader) is not ReportSourceReader or not source_reader.matches_report(source_report):
            source_reader = None
    normalize_report_completeness(source_report)
    for source_finding in source_report.findings:
        if replayable_http_request_contract(source_finding) is None:
            source_finding.metadata.pop("request_contract", None)
            source_finding.metadata.pop("request_reconstruction", None)
    replacements = _secret_replacements(
        source_report.findings,
        visible_chars,
        honor_existing_mask=honor_existing_mask,
    )
    for source_finding in source_report.findings:
        _normalize_explicit_masks(source_finding, replacements, visible_chars)
    try:
        _sanitize_report_secret_evidence_provenance(
            source_report,
            replacements,
            source_reader=source_reader,
        )
    finally:
        if source_reader is not None:
            source_reader.clear_cache()
    if not include_raw_assets:
        for asset in source_report.assets:
            asset.content = b""
            asset.sourcemap_content = None
    data = _redact_model_data(
        source_report,
        replacements,
        public=public,
        recordwise_report=recordwise_redaction,
        _record_sink=_record_sink,
    )
    if _record_sink is not None:
        header = None
        if not _record_sink.invalid_record:
            try:
                header = Report.model_validate(data)
            except ValidationError:
                pass
        if header is None:
            # Reproduce complete field/index error locations only on the error
            # path, after every later traversal failure had its original chance
            # to propagate. The scratch preprocessing revision is unchanged.
            compatibility_data = _redact_model_data(
                source_report, replacements, public=public,
                recordwise_report=recordwise_redaction,
            )
            Report.model_validate(compatibility_data)
            # A custom validator may unexpectedly accept the replay. Its full
            # compatibility path still owns the resulting presentation.
            raise SpooledSanitizationUnsupported(source_report) from None
        if _record_sink.unsupported:
            raise SpooledSanitizationUnsupported(source_report)
        _record_sink.spool.seal()
        return _finish_spooled_report(
            source_report, header, replacements, _record_sink.spool,
        ), source_reader
    sanitized = Report.model_validate(data)
    for original, finding in zip(
        source_report.findings,
        sanitized.findings,
        strict=True,
    ):
        _apply_finding_redaction_handoff(original, finding, replacements)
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
                _attach_finding_join_context(original, projected, context)
    sanitized.source_redaction_authority = None
    for finding in sanitized.findings:
        _mark_finding_redaction_proof(finding)
    return sanitized, source_reader


@contextmanager
def _owned_storage_scratch(source_report: Report) -> Iterator[None]:
    """Restore the captured raw state before authority derivation or fallback."""
    original_issues = source_report.completeness.issues
    original_authority = source_report.source_redaction_authority
    finding_state: list[tuple[Finding, dict[str, Any], Evidence, str, str | None]] = []
    asset_state: list[tuple[JSAsset, bytes, bytes | None]] = []
    try:
        for finding in source_report.findings:
            metadata = finding.metadata
            # Record before allocating or changing any scratch state, including
            # failures raised during the setup itself.
            finding_state.append((
                finding, metadata, finding.evidence, finding.evidence.snippet, finding.masked_value,
            ))
            if type(metadata) is dict:
                scratch_metadata = dict.copy(metadata)
                for field in ("extracted_fields", "masked_fields"):
                    nested = dict.get(metadata, field)
                    if type(nested) is dict:
                        scratch_metadata[field] = dict.copy(nested)
                finding.metadata = scratch_metadata
        for asset in source_report.assets:
            asset_state.append((asset, asset.content, asset.sourcemap_content))
        # The public sanitizer's source snapshot also omits stored authority.
        source_report.source_redaction_authority = None
        yield
    finally:
        for finding, metadata, evidence, snippet, masked_value in finding_state:
            finding.metadata = metadata
            finding.masked_value = masked_value
            evidence.snippet = snippet
        for asset, content, sourcemap_content in asset_state:
            asset.content = content
            asset.sourcemap_content = sourcemap_content
        source_report.completeness.issues = original_issues
        source_report.source_redaction_authority = original_authority


@dataclass(frozen=True, slots=True, repr=False)
class _PreparedCommandSpool:
    """Raw-free command records and ordinal grouping, owned by one output scope."""

    report: _FinalizedSpooledReport
    secret_groups: Mapping[int, str]


def _command_copy_hook_shadowed(model: BaseModel) -> bool:
    values = object.__getattribute__(model, "__dict__")
    return type(values) is not dict or any(
        name in values for name in ("model_copy", "__copy__", "__deepcopy__")
    )


def _prepare_command_spooled_report(
    report: Report,
    policy: _OutputPolicy,
    resources: ExitStack,
    *,
    visible_chars: int,
    source_reader: ReportSourceReader | None = None,
) -> _PreparedCommandSpool:
    """Filter during one sanitizer capture, then finish all records before output.

    No filtered deep-copy aggregate or complete sanitized Report is retained.
    The caller checks source failures and owns the returned spool's lifetime;
    unsupported preparation keeps the established filter/reporter fallback.
    """
    from bundleInspector.reporter.output_policy import _OutputPolicy
    from bundleInspector.reporter.prepared_snapshot import _fingerprint, secret_group_refs
    from bundleInspector.storage.atomic import UnsafePathError
    from bundleInspector.storage.report_record_spool import (
        MAX_SPOOL_BYTES,
        ReportRecordSpool,
        SpoolLimitError,
        SpoolUnsupported,
        _directory_identity,
    )
    from bundleInspector.storage.report_source_reader import ReportSourceReader

    if (
        type(report) is not Report or type(policy) is not _OutputPolicy
        or _command_copy_hook_shadowed(report)
        or type(visible_chars) is not int
        or not 0 <= visible_chars <= _MAX_CANONICAL_VISIBLE_CHARS
        or type(policy.severity_floor) is not int or type(policy.tier_ceiling) is not int
        or type(policy.include_snippets) is not bool or type(policy.include_ast) is not bool
        or type(policy.snippet_context_lines) is not int
        or not _supports_spooled_model_validation()
    ):
        raise SpooledSanitizationUnsupported(report)
    if policy.passthrough:
        source_report = _sanitizer_core_model_snapshot(report, Report)
    else:
        selected = [finding for finding in report.findings if policy.keeps(finding)]
        if any(
            type(finding) is not Finding or type(finding.evidence) is not Evidence
            or type(finding.metadata) is not dict
            or _command_copy_hook_shadowed(finding)
            or _command_copy_hook_shadowed(finding.evidence)
            for finding in selected
        ):
            raise SpooledSanitizationUnsupported(report)
        selected_view = Report.model_copy(report, update={"findings": selected})
        if _fingerprint(selected_view) is None:
            # Ordinary output filtering deep-copies these raw values before
            # transforming them. Unknown shapes may customize that copy, so
            # their established path must own both its behavior and failures.
            raise SpooledSanitizationUnsupported(report)
        for finding in selected:
            # Legacy filtering completes every content transform before any
            # sanitizer traversal or summary. Keep its failure precedence with
            # one temporary shallow record at a time, never a second aggregate.
            policy.project_finding(finding)
        source_report = _sanitizer_core_model_snapshot(
            selected_view, Report, _command_output_policy=policy,
        )
        del selected_view, selected
    try:
        if _fingerprint(source_report) is None:
            raise SpooledSanitizationUnsupported(source_report)
        groups = MappingProxyType(secret_group_refs(source_report))
        directory = Path(tempfile.mkdtemp(prefix="bundleinspector-command-", dir=spool_parent()))
        identity = _directory_identity(directory)

        def remove_directory() -> None:
            if _directory_identity(directory) != identity:
                raise UnsafePathError("command report spool directory changed")
            # Spools remove only their owned files first. Never traverse or
            # remove unknown files if another writer changed the directory.
            directory.rmdir()

        resources.callback(remove_directory)
        provisional = resources.enter_context(ReportRecordSpool(directory, max_bytes=MAX_SPOOL_BYTES))
        with _owned_storage_scratch(source_report):
            projected, _accepted_reader = _project_report_snapshot(
                source_report, visible_chars=visible_chars, public=False,
                include_raw_assets=False, honor_existing_mask=False,
                recordwise_redaction=True, source_reader=source_reader,
                _record_sink=_ReportProjectionSink(provisional),
            )
            if type(projected) is not _SpooledSanitizedReport:
                raise _UnsafeModelProjection("command spooled report projection is invalid")
        final_spool = resources.enter_context(ReportRecordSpool(
            directory, max_bytes=max(0, provisional.max_bytes - provisional.size_bytes),
        ))
        finalized = _finalize_spooled_report(projected, final_spool)
        provisional.close()
        return _PreparedCommandSpool(finalized, groups)
    except (SpoolUnsupported, SpoolLimitError):
        raise SpooledSanitizationUnsupported(source_report) from None
    finally:
        if type(source_reader) is ReportSourceReader:
            source_reader.clear_cache()


def _sanitize_owned_storage_spool(
    owned: _OwnedStorageSnapshot,
    spool: Any,
    *,
    source_reader: ReportSourceReader | None = None,
) -> _SpooledSanitizedReport:
    """Consume one native snapshot without creating a sanitized result aggregate.

    Unsupported values carry the restored snapshot to the caller's established
    compatibility path. The caller owns the spool's complete lifetime.
    """
    from bundleInspector.storage.report_record_spool import (
        ReportRecordSpool,
        SpoolLimitError,
        SpoolUnsupported,
    )
    from bundleInspector.storage.report_source_reader import ReportSourceReader

    if type(spool) is not ReportRecordSpool:
        raise _UnsafeModelProjection("invalid report projection spool")
    source_report, digest = _admit_owned_storage_snapshot(owned, consume=True)
    try:
        if digest is None or not _supports_spooled_model_validation():
            raise SpooledSanitizationUnsupported(source_report)
        if any(spool.count(kind) for kind in _SPOOLED_REPORT_MODELS):
            raise _UnsafeModelProjection("report projection spool is not empty")
        with _owned_storage_scratch(source_report):
            result, _accepted_reader = _project_report_snapshot(
                source_report, visible_chars=4, public=False, include_raw_assets=False,
                honor_existing_mask=True, recordwise_redaction=True, source_reader=source_reader,
                _record_sink=_ReportProjectionSink(spool),
            )
            if type(result) is not _SpooledSanitizedReport:
                raise _UnsafeModelProjection("spooled report projection is invalid")
        result.validate_completed()
        return result
    except (SpoolUnsupported, SpoolLimitError):
        raise SpooledSanitizationUnsupported(source_report) from None
    finally:
        if type(source_reader) is ReportSourceReader:
            source_reader.clear_cache()


def _sanitize_owned_storage_snapshot(
    owned: _OwnedStorageSnapshot,
    *,
    source_reader: ReportSourceReader | None = None,
) -> Report:
    """Use an issued storage graph as temporary scratch under the fixed policy."""
    source_report, digest = _admit_owned_storage_snapshot(owned, consume=True)
    if digest is None:
        # Some valid storage values (including sets) cannot be fingerprinted.
        # Keep their established public-cloning behavior without granting reuse.
        return sanitize_report_copy(
            source_report, visible_chars=4, public=False, include_raw_assets=False,
            honor_existing_mask=True, recordwise_redaction=True, source_reader=source_reader,
        )
    with _owned_storage_scratch(source_report):
        sanitized, source_reader = _project_report_snapshot(
            source_report, visible_chars=4, public=False, include_raw_assets=False,
            honor_existing_mask=True, recordwise_redaction=True, source_reader=source_reader,
        )
    if type(sanitized) is not Report:
        raise _UnsafeModelProjection("owned report projection is not a Report")

    # Both authority preparation and completed-capture fingerprints require the
    # original raw state, including sealed-mask metadata and complete bodies.
    from bundleInspector.reporter.prepared_snapshot import _complete_sanitization

    _complete_sanitization(
        source_report, sanitized, visible_chars=4, public=False,
        include_raw_assets=False, honor_existing_mask=True,
        recordwise_redaction=True, source_reader=source_reader,
    )
    return sanitized


_NATIVE_REPORT_SANITIZER = sanitize_report_copy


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
